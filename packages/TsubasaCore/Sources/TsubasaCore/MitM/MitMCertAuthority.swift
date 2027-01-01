// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CommonCrypto
import CryptoKit
import Foundation
import os
import Security

/// Pure-Swift ECDSA P-256 X.509 v3 Root CA + Leaf Certificate minter + PKCS#12 (`SecIdentity`) builder.
/// Zero OpenSSL / Go dependencies; runs cleanly inside iOS Network Extension sandbox.
public final class MitMCertAuthority: @unchecked Sendable {
    public struct GeneratedCA: Sendable {
        public let certPEM: String
        public let keyPEM: String
        public let fingerprintSHA256: String

        public init(certPEM: String, keyPEM: String, fingerprintSHA256: String) {
            self.certPEM = certPEM
            self.keyPEM = keyPEM
            self.fingerprintSHA256 = fingerprintSHA256
        }
    }

    private let caCertDER: Data
    private let caKey: P256.Signing.PrivateKey
    private let caSubjectDER: Data
    private let caSKI: Data
    private let caNotBefore: Date
    private let caNotAfter: Date
    public let caCertPEM: String
    public let fingerprintSHA256: String

    private struct CacheState {
        var map: [String: SecIdentity] = [:]
        var order: [String] = []
    }

    private let cacheLock = OSAllocatedUnfairLock(initialState: CacheState())
    private let maxCachedLeaves = 64

    // MARK: - Root CA Generation & Loading

    public static func generateRootCA(commonName: String = "Yamabiko MitM Root CA") throws -> GeneratedCA {
        let key = P256.Signing.PrivateKey()
        let now = Date()
        let notBefore = now.addingTimeInterval(-3600)
        let notAfter = now.addingTimeInterval(10 * 365 * 86400)
        let serial = randomSerial()
        let subjectDER = ASN1.name(commonName: commonName, org: "Yamabiko")
        let pubKeyDER = key.publicKey.derRepresentation
        let ski = Data(SHA256.hash(data: key.publicKey.x963Representation).prefix(20))

        let basicConstraints = ASN1.extensionItem(oid: ASN1.oidBasicConstraints, critical: true, value: ASN1.sequence([
            ASN1.boolean(true),
        ]))
        let keyUsage = ASN1.extensionItem(oid: ASN1.oidKeyUsage, critical: true, value: ASN1.bitString(bytes: [0x06], unusedBits: 1)) // keyCertSign(5) + cRLSign(6)
        let skiExt = ASN1.extensionItem(oid: ASN1.oidSubjectKeyIdentifier, critical: false, value: ASN1.octetString(ski))

        let tbs = ASN1.sequence([
            ASN1.contextConstructed(0, ASN1.integer(2)), // v3
            ASN1.integerBytes(serial),
            ASN1.ecdsaSHA256AlgId(),
            subjectDER,
            ASN1.validity(notBefore: notBefore, notAfter: notAfter),
            subjectDER,
            pubKeyDER,
            ASN1.contextConstructed(3, ASN1.sequence([basicConstraints, keyUsage, skiExt])),
        ])

        let sig = try key.signature(for: tbs).derRepresentation
        let certDER = ASN1.sequence([
            tbs,
            ASN1.ecdsaSHA256AlgId(),
            ASN1.bitString(bytes: Array(sig), unusedBits: 0),
        ])

        let certPEM = pemEncode(label: "CERTIFICATE", der: certDER)
        let keyPEM = key.pemRepresentation
        let fp = SHA256.hash(data: certDER).map { String(format: "%02x", $0) }.joined()
        return GeneratedCA(certPEM: certPEM, keyPEM: keyPEM, fingerprintSHA256: fp)
    }

    public static func buildMobileConfigXML(certPEM: String, commonName: String = "Yamabiko MitM Root CA") -> String {
        guard let certDER = pemDecode(certPEM) else { return "" }
        let b64 = certDER.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        let payloadUUID = UUID().uuidString.uppercased()
        let rootUUID = UUID().uuidString.uppercased()
        let commonName = commonName
            .replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;")
        return """
        <?xml version="1.0" encoding="UTF-8"?>
        <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
        <plist version="1.0">
        <dict>
          <key>PayloadContent</key>
          <array>
            <dict>
              <key>PayloadCertificateFileName</key>
              <string>Yamabiko-MitM-CA.cer</string>
              <key>PayloadContent</key>
              <data>
        \(b64)
              </data>
              <key>PayloadDescription</key>
              <string>用于选择性 HTTPS 解密与 URL 重写的本地根证书</string>
              <key>PayloadDisplayName</key>
              <string>\(commonName)</string>
              <key>PayloadIdentifier</key>
              <string>com.yamabiko.mitm.ca.\(payloadUUID)</string>
              <key>PayloadType</key>
              <string>com.apple.security.root</string>
              <key>PayloadUUID</key>
              <string>\(payloadUUID)</string>
              <key>PayloadVersion</key>
              <integer>1</integer>
            </dict>
          </array>
          <key>PayloadDescription</key>
          <string>安装后请在 设置 → 通用 → 关于本机 → 证书信任设置 中开启完全信任。</string>
          <key>PayloadDisplayName</key>
          <string>\(commonName)</string>
          <key>PayloadIdentifier</key>
          <string>com.yamabiko.mitm.profile.\(rootUUID)</string>
          <key>PayloadRemovalDisallowed</key>
          <false/>
          <key>PayloadType</key>
          <string>Configuration</string>
          <key>PayloadUUID</key>
          <string>\(rootUUID)</string>
          <key>PayloadVersion</key>
          <integer>1</integer>
        </dict>
        </plist>
        """
    }

    public init(certPEM: String, keyPEM: String) throws {
        guard let der = Self.pemDecode(certPEM) else {
            throw NSError(domain: "MitMCertAuthority", code: 1, userInfo: [NSLocalizedDescriptionKey: "无效的 CA 证书 PEM"])
        }
        let key = try P256.Signing.PrivateKey(pemRepresentation: keyPEM)
        // The key must match the certificate and the CA must be
        // currently valid (R9): minting leaves from a mismatched or
        // expired CA only produces identities clients reject, after
        // traffic has already been diverted into MitM.
        guard let spki = Self.extractSPKIDER(from: der),
              spki == key.publicKey.derRepresentation else {
            throw NSError(domain: "MitMCertAuthority", code: 2,
                          userInfo: [NSLocalizedDescriptionKey: "CA 私钥与证书不匹配"])
        }
        guard let validity = Self.extractValidity(from: der) else {
            throw NSError(domain: "MitMCertAuthority", code: 3,
                          userInfo: [NSLocalizedDescriptionKey: "CA 证书有效期无法解析"])
        }
        let now = Date()
        guard validity.0 <= now, now < validity.1 else {
            throw NSError(domain: "MitMCertAuthority", code: 4,
                          userInfo: [NSLocalizedDescriptionKey: "CA 证书已过期或尚未生效"])
        }
        self.caNotBefore = validity.0
        self.caNotAfter = validity.1
        self.caCertDER = der
        self.caKey = key
        self.caCertPEM = certPEM
        self.caSubjectDER = Self.extractSubjectDER(from: der) ?? ASN1.name(commonName: "Yamabiko MitM Root CA", org: "Yamabiko")
        self.caSKI = Data(SHA256.hash(data: key.publicKey.x963Representation).prefix(20))
        self.fingerprintSHA256 = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }

    public func identity(forHost rawHost: String) throws -> SecIdentity {
        let norm = HostnameMatcher.normalizeHost(rawHost)
        guard norm.count <= 253,
              norm.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7F }) else {
            throw NSError(domain: "MitMCertAuthority", code: 5,
                          userInfo: [NSLocalizedDescriptionKey: "无效的主机名"])
        }
        let host = norm.isEmpty ? "localhost" : norm

        if let cached = cacheLock.withLock({ $0.map[host] }) {
            return cached
        }

        let (leafCertDER, leafKeyDER) = try mintLeafCertificate(for: host)
        let password = UUID().uuidString
        // Prefer legacy PBES1 3DES-CBC + SHA1 PKCS#12 for maximum iOS SecPKCS12Import compatibility,
        // falling back to PBES2 AES-256-CBC + HMAC-SHA256 if needed.
        let legacyP12 = PKCS12Builder.buildLegacy3DES(
            certDER: leafCertDER,
            privateKeyPKCS8DER: leafKeyDER,
            password: password,
            friendlyName: host
        )
        let opts: NSDictionary = [kSecImportExportPassphrase as String: password]
        var itemsRef: CFArray?
        var status = SecPKCS12Import(legacyP12 as CFData, opts, &itemsRef)
        if status != errSecSuccess {
            let legacyStatus = status
            itemsRef = nil
            let pbes2P12 = PKCS12Builder.build(
                certDER: leafCertDER,
                privateKeyPKCS8DER: leafKeyDER,
                password: password,
                friendlyName: host
            )
            status = SecPKCS12Import(pbes2P12 as CFData, opts, &itemsRef)
            if status != errSecSuccess {
                throw NSError(
                    domain: "MitMCertAuthority",
                    code: Int(status),
                    userInfo: [NSLocalizedDescriptionKey: "SecPKCS12Import 失败 (legacy=\(legacyStatus), pbes2=\(status))"]
                )
            }
        }
        guard let items = itemsRef as? [[String: Any]],
              let rawIdentity = items.first?[kSecImportItemIdentity as String] else {
            throw NSError(
                domain: "MitMCertAuthority",
                code: Int(status),
                userInfo: [NSLocalizedDescriptionKey: "SecPKCS12Import 未返回 SecIdentity"]
            )
        }
        let identity = rawIdentity as! SecIdentity

        cacheLock.withLock { st in
            if st.map[host] == nil {
                st.order.append(host)
                if st.order.count > maxCachedLeaves {
                    let evicted = st.order.removeFirst()
                    st.map.removeValue(forKey: evicted)
                }
            }
            st.map[host] = identity
        }
        return identity
    }

    public func mintLeafCertificate(for host: String) throws -> (certDER: Data, pkcs8KeyDER: Data) {
        let leafKey = P256.Signing.PrivateKey()
        let now = Date()
        // Leaf validity is intersected with the CA's (R9).
        let notBefore = max(now.addingTimeInterval(-3600), caNotBefore)
        let notAfter = min(now.addingTimeInterval(365 * 86400), caNotAfter)
        guard notAfter > now else {
            throw NSError(domain: "MitMCertAuthority", code: 4,
                          userInfo: [NSLocalizedDescriptionKey: "CA 证书已过期"])
        }
        let serial = Self.randomSerial()
        let subjectDER = ASN1.name(commonName: host, org: "Yamabiko")
        let pubKeyDER = leafKey.publicKey.derRepresentation

        let bc = ASN1.extensionItem(oid: ASN1.oidBasicConstraints, critical: true, value: ASN1.sequence([])) // CA:FALSE
        let ku = ASN1.extensionItem(oid: ASN1.oidKeyUsage, critical: true, value: ASN1.bitString(bytes: [0x80], unusedBits: 7)) // digitalSignature(0)
        let eku = ASN1.extensionItem(oid: ASN1.oidExtKeyUsage, critical: false, value: ASN1.sequence([
            ASN1.oid(ASN1.oidEKUServerAuth),
        ]))
        let sanEntry: Data
        if let ipBytes = Self.parseIPBytes(host) {
            sanEntry = ASN1.contextPrimitive(7, ipBytes) // iPAddress
        } else {
            sanEntry = ASN1.contextPrimitive(2, Data(host.utf8)) // dNSName
        }
        let san = ASN1.extensionItem(oid: ASN1.oidSubjectAltName, critical: false, value: ASN1.sequence([sanEntry]))
        let aki = ASN1.extensionItem(oid: ASN1.oidAuthorityKeyIdentifier, critical: false, value: ASN1.sequence([
            ASN1.contextPrimitive(0, caSKI),
        ]))

        let tbs = ASN1.sequence([
            ASN1.contextConstructed(0, ASN1.integer(2)), // v3
            ASN1.integerBytes(serial),
            ASN1.ecdsaSHA256AlgId(),
            caSubjectDER,
            ASN1.validity(notBefore: notBefore, notAfter: notAfter),
            subjectDER,
            pubKeyDER,
            ASN1.contextConstructed(3, ASN1.sequence([bc, ku, eku, san, aki])),
        ])

        let sig = try caKey.signature(for: tbs).derRepresentation
        let certDER = ASN1.sequence([
            tbs,
            ASN1.ecdsaSHA256AlgId(),
            ASN1.bitString(bytes: Array(sig), unusedBits: 0),
        ])
        return (certDER, leafKey.derRepresentation)
    }

    // MARK: - Helpers

    private static func randomSerial() -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        bytes[0] &= 0x7F
        if bytes[0] == 0 { bytes[0] = 0x01 }
        return bytes
    }

    private static func parseIPBytes(_ s: String) -> Data? {
        var v4 = in_addr()
        if s.withCString({ inet_pton(AF_INET, $0, &v4) == 1 }) {
            return withUnsafeBytes(of: &v4) { Data($0) }
        }
        var v6 = in6_addr()
        if s.withCString({ inet_pton(AF_INET6, $0, &v6) == 1 }) {
            return withUnsafeBytes(of: &v6) { Data($0) }
        }
        return nil
    }

    private static func extractSubjectDER(from certDER: Data) -> Data? {
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        // TBSCertificate ::= SEQUENCE { [0] version, serial, sigAlg, issuer, validity, subject, ... }
        guard let outer = ASN1.parseChildren(of: certDER, expectedTag: 0x30), !outer.isEmpty,
              let tbsChildren = ASN1.parseChildren(of: outer[0], expectedTag: 0x30) else {
            return nil
        }
        // If explicit [0] version is present (tag 0xA0), subject is index 5; otherwise index 4.
        let hasVersion = !tbsChildren.isEmpty && tbsChildren[0].first == 0xA0
        let idx = hasVersion ? 5 : 4
        guard idx < tbsChildren.count else { return nil }
        return tbsChildren[idx]
    }

    private static func tbsChildren(from certDER: Data) -> [Data]? {
        guard let outer = ASN1.parseChildren(of: certDER, expectedTag: 0x30), !outer.isEmpty else {
            return nil
        }
        return ASN1.parseChildren(of: outer[0], expectedTag: 0x30)
    }

    private static func extractSPKIDER(from certDER: Data) -> Data? {
        guard let children = tbsChildren(from: certDER) else { return nil }
        let hasVersion = !children.isEmpty && children[0].first == 0xA0
        let idx = hasVersion ? 6 : 5
        guard idx < children.count else { return nil }
        return children[idx]
    }

    private static func extractValidity(from certDER: Data) -> (Date, Date)? {
        guard let children = tbsChildren(from: certDER) else { return nil }
        let hasVersion = !children.isEmpty && children[0].first == 0xA0
        let idx = hasVersion ? 4 : 3
        guard idx < children.count,
              let times = ASN1.parseChildren(of: children[idx], expectedTag: 0x30),
              times.count == 2,
              let nb = parseASN1Time(times[0]),
              let na = parseASN1Time(times[1]) else { return nil }
        return (nb, na)
    }

    private static func parseASN1Time(_ tlv: Data) -> Date? {
        let b = [UInt8](tlv)
        guard b.count >= 2 else { return nil }
        let tag = b[0]
        // Content after tag+length (short form only for times).
        guard b[1] < 0x80, b.count == 2 + Int(b[1]) else { return nil }
        let s = String(decoding: b[2...], as: UTF8.self)
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        if tag == 0x17 { // UTCTime yyMMddHHmmssZ
            fmt.dateFormat = "yyMMddHHmmss'Z'"
            guard let d = fmt.date(from: s) else { return nil }
            // RFC 5280: 50-99 => 1950-1999, 00-49 => 2000-2049.
            let yy = Int(s.prefix(2)) ?? 0
            if yy >= 50 {
                return Calendar(identifier: .gregorian).date(byAdding: .year, value: -100, to: d)
            }
            return d
        }
        if tag == 0x18 { // GeneralizedTime
            fmt.dateFormat = "yyyyMMddHHmmss'Z'"
            return fmt.date(from: s)
        }
        return nil
    }

    public static func pemEncode(label: String, der: Data) -> String {
        let b64 = der.base64EncodedString(options: [.lineLength64Characters, .endLineWithLineFeed])
        return "-----BEGIN \(label)-----\n\(b64)\n-----END \(label)-----\n"
    }

    public static func pemDecode(_ pem: String) -> Data? {
        guard pem.count <= 65_536 else { return nil }
        let lines = pem.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty && !$0.hasPrefix("-----") }
        guard !lines.isEmpty else { return nil }
        return Data(base64Encoded: lines.joined())
    }
}

// MARK: - Minimal ASN.1 DER Encoder & Reader

private enum ASN1 {
    static let oidECPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01] // 1.2.840.10045.2.1
    static let oidPrime256v1: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07] // 1.2.840.10045.3.1.7
    static let oidECDSASHA256: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02] // 1.2.840.10045.4.3.2
    static let oidCN: [UInt8] = [0x55, 0x04, 0x03]
    static let oidOrg: [UInt8] = [0x55, 0x04, 0x0A]
    static let oidBasicConstraints: [UInt8] = [0x55, 0x1D, 0x13]
    static let oidKeyUsage: [UInt8] = [0x55, 0x1D, 0x0F]
    static let oidSubjectAltName: [UInt8] = [0x55, 0x1D, 0x11]
    static let oidSubjectKeyIdentifier: [UInt8] = [0x55, 0x1D, 0x0E]
    static let oidAuthorityKeyIdentifier: [UInt8] = [0x55, 0x1D, 0x23]
    static let oidExtKeyUsage: [UInt8] = [0x55, 0x1D, 0x25]
    static let oidEKUServerAuth: [UInt8] = [0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]

    // PKCS#7 / PKCS#12 / PBES2 OIDs
    static let oidPKCS7Data: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01] // 1.2.840.113549.1.7.1
    static let oidPKCS7EncryptedData: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06] // 1.2.840.113549.1.7.6
    static let oidKeyBag: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x01]
    static let oidPKCS8ShroudedKeyBag: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x02]
    static let oidCertBag: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x03]
    static let oidX509Certificate: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01]
    static let oidLocalKeyID: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x15]
    static let oidFriendlyName: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x14]
    static let oidPBES2: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D]
    static let oidPBKDF2: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C]
    static let oidHMACSHA256: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09]
    static let oidAES256CBC: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A]
    static let oidSHA256: [UInt8] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
    static let oidPBEWithSHA1And3Key3DES: [UInt8] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x03]
    static let oidSHA1: [UInt8] = [0x2B, 0x0E, 0x03, 0x02, 0x1A]

    static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data()
        out.append(tag)
        let len = content.count
        if len < 0x80 {
            out.append(UInt8(len))
        } else if len <= 0xFF {
            out.append(0x81)
            out.append(UInt8(len))
        } else if len <= 0xFFFF {
            out.append(0x82)
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        } else {
            out.append(0x83)
            out.append(UInt8((len >> 16) & 0xFF))
            out.append(UInt8((len >> 8) & 0xFF))
            out.append(UInt8(len & 0xFF))
        }
        out.append(content)
        return out
    }

    static func sequence(_ items: [Data]) -> Data {
        var buf = Data()
        for item in items { buf.append(item) }
        return tlv(tag: 0x30, content: buf)
    }

    static func set(_ items: [Data]) -> Data {
        var buf = Data()
        for item in items { buf.append(item) }
        return tlv(tag: 0x31, content: buf)
    }

    static func null() -> Data {
        Data([0x05, 0x00])
    }

    static func boolean(_ value: Bool) -> Data {
        tlv(tag: 0x01, content: Data([value ? 0xFF : 0x00]))
    }

    static func integer(_ value: Int) -> Data {
        if value == 0 { return tlv(tag: 0x02, content: Data([0])) }
        var v = value
        var bytes: [UInt8] = []
        while v > 0 {
            bytes.insert(UInt8(v & 0xFF), at: 0)
            v >>= 8
        }
        if (bytes[0] & 0x80) != 0 { bytes.insert(0, at: 0) }
        return tlv(tag: 0x02, content: Data(bytes))
    }

    static func integerBytes(_ bytes: [UInt8]) -> Data {
        var b = bytes
        while b.count > 1 && b[0] == 0 && (b[1] & 0x80) == 0 { b.removeFirst() }
        if (b[0] & 0x80) != 0 { b.insert(0, at: 0) }
        return tlv(tag: 0x02, content: Data(b))
    }

    static func octetString(_ data: Data) -> Data {
        tlv(tag: 0x04, content: data)
    }

    static func bitString(bytes: [UInt8], unusedBits: UInt8) -> Data {
        var d = Data([unusedBits])
        d.append(contentsOf: bytes)
        return tlv(tag: 0x03, content: d)
    }

    static func oid(_ bytes: [UInt8]) -> Data {
        tlv(tag: 0x06, content: Data(bytes))
    }

    static func utf8String(_ s: String) -> Data {
        tlv(tag: 0x0C, content: Data(s.utf8))
    }

    static func bmpString(_ s: String) -> Data {
        var d = Data()
        for unit in s.utf16 {
            d.append(UInt8((unit >> 8) & 0xFF))
            d.append(UInt8(unit & 0xFF))
        }
        return tlv(tag: 0x1E, content: d)
    }

    static func contextConstructed(_ num: UInt8, _ inner: Data) -> Data {
        tlv(tag: 0xA0 | num, content: inner)
    }

    static func contextPrimitive(_ num: UInt8, _ content: Data) -> Data {
        tlv(tag: 0x80 | num, content: content)
    }

    static func ecdsaSHA256AlgId() -> Data {
        sequence([oid(oidECDSASHA256)])
    }

    static func name(commonName: String, org: String) -> Data {
        let rdnOrg = set([sequence([oid(oidOrg), utf8String(org)])])
        let rdnCN = set([sequence([oid(oidCN), utf8String(commonName)])])
        return sequence([rdnOrg, rdnCN])
    }

    static func validity(notBefore: Date, notAfter: Date) -> Data {
        sequence([time(notBefore), time(notAfter)])
    }

    static func time(_ date: Date) -> Data {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        let year = Calendar(identifier: .gregorian).component(.year, from: date)
        if year >= 2050 {
            fmt.dateFormat = "yyyyMMddHHmmss'Z'"
            return tlv(tag: 0x18, content: Data(fmt.string(from: date).utf8))
        }
        fmt.dateFormat = "yyMMddHHmmss'Z'"
        return tlv(tag: 0x17, content: Data(fmt.string(from: date).utf8))
    }

    static func extensionItem(oid oidBytes: [UInt8], critical: Bool, value: Data) -> Data {
        if critical {
            return sequence([oid(oidBytes), boolean(true), octetString(value)])
        }
        return sequence([oid(oidBytes), octetString(value)])
    }

    static func parseChildren(of data: Data, expectedTag: UInt8) -> [Data]? {
        let b = [UInt8](data)
        guard b.count >= 2, b[0] == expectedTag else { return nil }
        guard let (start, end) = readTLVRange(b, at: 0) else { return nil }
        var out: [Data] = []
        var idx = start
        while idx < end {
            guard let (_, cEnd) = readTLVRange(b, at: idx), cEnd <= end else { return nil }
            out.append(Data(b[idx..<cEnd]))
            idx = cEnd
        }
        return out
    }

    private static func readTLVRange(_ b: [UInt8], at off: Int) -> (contentStart: Int, end: Int)? {
        guard off + 2 <= b.count else { return nil }
        let lenByte = b[off + 1]
        var idx = off + 2
        let len: Int
        if (lenByte & 0x80) == 0 {
            len = Int(lenByte)
        } else {
            let nBytes = Int(lenByte & 0x7F)
            guard nBytes > 0, nBytes <= 4, idx + nBytes <= b.count else { return nil }
            var val = 0
            for i in 0..<nBytes {
                val = (val << 8) | Int(b[idx + i])
            }
            idx += nBytes
            len = val
        }
        guard idx + len <= b.count else { return nil }
        return (idx, idx + len)
    }
}

// MARK: - Pure-Swift PKCS#12 (PBES2 / PBKDF2-HMAC-SHA256 / AES-256-CBC / HMAC-SHA256)

private enum PKCS12Builder {
    /// Legacy iOS-compatible PKCS#12 using PBES1 (pbeWithSHA1And3-KeyTripleDES-CBC) + HMAC-SHA1 MAC.
    static func buildLegacy3DES(certDER: Data, privateKeyPKCS8DER: Data, password: String, friendlyName: String) -> Data {
        let localKeyID = Data([0x01, 0x02, 0x03, 0x04])
        let iterations = 2048

        let attrs = ASN1.set([
            ASN1.sequence([ASN1.oid(ASN1.oidLocalKeyID), ASN1.set([ASN1.octetString(localKeyID)])]),
            ASN1.sequence([ASN1.oid(ASN1.oidFriendlyName), ASN1.set([ASN1.bmpString(friendlyName)])]),
        ])

        // 1. Key SafeContents (Shrouded PKCS#8 private key encrypted with PBE-SHA1-3DES)
        let (keyEncAlg, keyCipher) = pbes1SHA13DESEncrypt(plaintext: privateKeyPKCS8DER, password: password, iterations: iterations)
        let shroudedKeyInfo = ASN1.sequence([keyEncAlg, ASN1.octetString(keyCipher)])
        let keyBag = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS8ShroudedKeyBag),
            ASN1.contextConstructed(0, shroudedKeyInfo),
            attrs,
        ])
        let keySafeContents = ASN1.sequence([keyBag])
        let keyContentInfo = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7Data),
            ASN1.contextConstructed(0, ASN1.octetString(keySafeContents)),
        ])

        // 2. Cert SafeContents (PKCS#7 EncryptedData with PBE-SHA1-3DES)
        let certValue = ASN1.sequence([
            ASN1.oid(ASN1.oidX509Certificate),
            ASN1.contextConstructed(0, ASN1.octetString(certDER)),
        ])
        let certBag = ASN1.sequence([
            ASN1.oid(ASN1.oidCertBag),
            ASN1.contextConstructed(0, certValue),
            attrs,
        ])
        let certSafeContents = ASN1.sequence([certBag])
        let (certEncAlg, certCipher) = pbes1SHA13DESEncrypt(plaintext: certSafeContents, password: password, iterations: iterations)
        let encContentInfo = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7Data),
            certEncAlg,
            ASN1.contextPrimitive(0, certCipher),
        ])
        let encData = ASN1.sequence([
            ASN1.integer(0),
            encContentInfo,
        ])
        let certContentInfo = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7EncryptedData),
            ASN1.contextConstructed(0, encData),
        ])

        // 3. AuthenticatedSafe
        let authSafeBytes = ASN1.sequence([keyContentInfo, certContentInfo])
        let authSafeCI = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7Data),
            ASN1.contextConstructed(0, ASN1.octetString(authSafeBytes)),
        ])

        // 4. MacData (HMAC-SHA1 using RFC 7292 PKCS#12 KDF)
        let macSalt = randomBytes(8)
        let macKey = pkcs12KDFSHA1(password: password, salt: macSalt, iterations: iterations, id: 3, outLen: 20)
        let macDigest = hmacSHA1(key: macKey, data: authSafeBytes)
        let macData = ASN1.sequence([
            ASN1.sequence([
                ASN1.sequence([ASN1.oid(ASN1.oidSHA1), ASN1.null()]),
                ASN1.octetString(macDigest),
            ]),
            ASN1.octetString(macSalt),
            ASN1.integer(iterations),
        ])

        // 5. PFX
        return ASN1.sequence([
            ASN1.integer(3),
            authSafeCI,
            macData,
        ])
    }

    static func build(certDER: Data, privateKeyPKCS8DER: Data, password: String, friendlyName: String) -> Data {
        let localKeyID = Data([0x01, 0x02, 0x03, 0x04])
        let iterations = 2048

        let attrs = ASN1.set([
            ASN1.sequence([ASN1.oid(ASN1.oidLocalKeyID), ASN1.set([ASN1.octetString(localKeyID)])]),
            ASN1.sequence([ASN1.oid(ASN1.oidFriendlyName), ASN1.set([ASN1.bmpString(friendlyName)])]),
        ])

        // 1. Key SafeContents (Shrouded PKCS#8 private key encrypted with PBES2)
        let (keyEncAlg, keyCipher) = pbes2Encrypt(plaintext: privateKeyPKCS8DER, password: password, iterations: iterations)
        let shroudedKeyInfo = ASN1.sequence([keyEncAlg, ASN1.octetString(keyCipher)])
        let keyBag = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS8ShroudedKeyBag),
            ASN1.contextConstructed(0, shroudedKeyInfo),
            attrs,
        ])
        let keySafeContents = ASN1.sequence([keyBag])
        let keyContentInfo = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7Data),
            ASN1.contextConstructed(0, ASN1.octetString(keySafeContents)),
        ])

        // 2. Cert SafeContents (PKCS#7 EncryptedData containing X.509 certBag)
        let certValue = ASN1.sequence([
            ASN1.oid(ASN1.oidX509Certificate),
            ASN1.contextConstructed(0, ASN1.octetString(certDER)),
        ])
        let certBag = ASN1.sequence([
            ASN1.oid(ASN1.oidCertBag),
            ASN1.contextConstructed(0, certValue),
            attrs,
        ])
        let certSafeContents = ASN1.sequence([certBag])
        let (certEncAlg, certCipher) = pbes2Encrypt(plaintext: certSafeContents, password: password, iterations: iterations)
        let encContentInfo = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7Data),
            certEncAlg,
            ASN1.contextPrimitive(0, certCipher),
        ])
        let encData = ASN1.sequence([
            ASN1.integer(0),
            encContentInfo,
        ])
        let certContentInfo = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7EncryptedData),
            ASN1.contextConstructed(0, encData),
        ])

        // 3. AuthenticatedSafe
        let authSafeBytes = ASN1.sequence([keyContentInfo, certContentInfo])
        let authSafeCI = ASN1.sequence([
            ASN1.oid(ASN1.oidPKCS7Data),
            ASN1.contextConstructed(0, ASN1.octetString(authSafeBytes)),
        ])

        // 4. MacData (HMAC-SHA256 using RFC 7292 PKCS#12 KDF)
        let macSalt = randomBytes(16)
        let macKey = pkcs12KDF(password: password, salt: macSalt, iterations: iterations, id: 3, outLen: 32)
        let macDigest = hmacSHA256(key: macKey, data: authSafeBytes)
        let macData = ASN1.sequence([
            ASN1.sequence([
                ASN1.sequence([ASN1.oid(ASN1.oidSHA256), ASN1.null()]),
                ASN1.octetString(macDigest),
            ]),
            ASN1.octetString(macSalt),
            ASN1.integer(iterations),
        ])

        // 5. PFX
        return ASN1.sequence([
            ASN1.integer(3),
            authSafeCI,
            macData,
        ])
    }

    private static func pbes2Encrypt(plaintext: Data, password: String, iterations: Int) -> (algId: Data, ciphertext: Data) {
        let salt = randomBytes(16)
        let iv = randomBytes(16)
        let pwBytes = Array(password.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        _ = salt.withUnsafeBytes { saltPtr in
            CCKeyDerivationPBKDF(
                CCPBKDFAlgorithm(kCCPBKDF2),
                pwBytes.withUnsafeBufferPointer { $0.baseAddress },
                pwBytes.count,
                saltPtr.bindMemory(to: UInt8.self).baseAddress,
                salt.count,
                CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                UInt32(iterations),
                &derived,
                derived.count
            )
        }
        let ciphertext = aes256CBCEncrypt(plaintext: plaintext, key: Data(derived), iv: iv)
        let kdfParams = ASN1.sequence([
            ASN1.octetString(salt),
            ASN1.integer(iterations),
            ASN1.sequence([ASN1.oid(ASN1.oidHMACSHA256), ASN1.null()]),
        ])
        let kdfAlg = ASN1.sequence([ASN1.oid(ASN1.oidPBKDF2), kdfParams])
        let encScheme = ASN1.sequence([ASN1.oid(ASN1.oidAES256CBC), ASN1.octetString(iv)])
        let pbes2Alg = ASN1.sequence([ASN1.oid(ASN1.oidPBES2), ASN1.sequence([kdfAlg, encScheme])])
        return (pbes2Alg, ciphertext)
    }

    private static func aes256CBCEncrypt(plaintext: Data, key: Data, iv: Data) -> Data {
        let outCap = plaintext.count + kCCBlockSizeAES128
        var out = Data(count: outCap)
        var outMoved = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            plaintext.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress, key.count,
                            ivPtr.baseAddress,
                            inPtr.baseAddress, plaintext.count,
                            outPtr.baseAddress, outCap,
                            &outMoved
                        )
                    }
                }
            }
        }
        precondition(status == kCCSuccess, "CCCrypt AES-256-CBC failed: \(status)")
        out.count = outMoved
        return out
    }

    private static func pbes1SHA13DESEncrypt(plaintext: Data, password: String, iterations: Int) -> (algId: Data, ciphertext: Data) {
        let salt = randomBytes(8)
        let key = pkcs12KDFSHA1(password: password, salt: salt, iterations: iterations, id: 1, outLen: kCCKeySize3DES)
        let iv = pkcs12KDFSHA1(password: password, salt: salt, iterations: iterations, id: 2, outLen: kCCBlockSize3DES)
        let ciphertext = des3CBCEncrypt(plaintext: plaintext, key: key, iv: iv)
        let params = ASN1.sequence([ASN1.octetString(salt), ASN1.integer(iterations)])
        let algId = ASN1.sequence([ASN1.oid(ASN1.oidPBEWithSHA1And3Key3DES), params])
        return (algId, ciphertext)
    }

    private static func des3CBCEncrypt(plaintext: Data, key: Data, iv: Data) -> Data {
        let outCap = plaintext.count + kCCBlockSize3DES
        var out = Data(count: outCap)
        var outMoved = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            plaintext.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    iv.withUnsafeBytes { ivPtr in
                        CCCrypt(
                            CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithm3DES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress, key.count,
                            ivPtr.baseAddress,
                            inPtr.baseAddress, plaintext.count,
                            outPtr.baseAddress, outCap,
                            &outMoved
                        )
                    }
                }
            }
        }
        precondition(status == kCCSuccess, "CCCrypt 3DES-CBC failed: \(status)")
        out.count = outMoved
        return out
    }

    private static func hmacSHA1(key: Data, data: Data) -> Data {
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        key.withUnsafeBytes { kPtr in
            data.withUnsafeBytes { dPtr in
                CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), kPtr.baseAddress, key.count, dPtr.baseAddress, data.count, &mac)
            }
        }
        return Data(mac)
    }

    private static func sha1(_ bytes: [UInt8]) -> [UInt8] {
        var digest = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        bytes.withUnsafeBytes { ptr in
            _ = CC_SHA1(ptr.baseAddress, CC_LONG(bytes.count), &digest)
        }
        return digest
    }

    /// RFC 7292 Appendix B.2 Key Derivation Function (SHA-1: v=64, u=20).
    private static func pkcs12KDFSHA1(password: String, salt: Data, iterations: Int, id: UInt8, outLen: Int) -> Data {
        let v = 64
        var passBytes: [UInt8] = []
        for unit in password.utf16 {
            passBytes.append(UInt8((unit >> 8) & 0xFF))
            passBytes.append(UInt8(unit & 0xFF))
        }
        passBytes.append(0)
        passBytes.append(0)

        let D = [UInt8](repeating: id, count: v)
        let S = repeatToMultiple(Array(salt), v: v)
        let P = repeatToMultiple(passBytes, v: v)
        var I = S + P

        var derived: [UInt8] = []
        while derived.count < outLen {
            var A = sha1(D + I)
            for _ in 1..<iterations {
                A = sha1(A)
            }
            derived.append(contentsOf: A)
            if derived.count >= outLen { break }

            let B = repeatToMultiple(A, v: v)
            var nextI = [UInt8]()
            nextI.reserveCapacity(I.count)
            var off = 0
            while off < I.count {
                var sum = addMod2v(Array(I[off..<(off + v)]), B)
                if sum.count > v { sum.removeFirst(sum.count - v) }
                nextI.append(contentsOf: sum)
                off += v
            }
            I = nextI
        }
        return Data(derived.prefix(outLen))
    }

    private static func hmacSHA256(key: Data, data: Data) -> Data {
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        key.withUnsafeBytes { kPtr in
            data.withUnsafeBytes { dPtr in
                CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA256), kPtr.baseAddress, key.count, dPtr.baseAddress, data.count, &mac)
            }
        }
        return Data(mac)
    }

    /// RFC 7292 Appendix B.2 Key Derivation Function (SHA-256: v=64, u=32).
    private static func pkcs12KDF(password: String, salt: Data, iterations: Int, id: UInt8, outLen: Int) -> Data {
        let v = 64
        var passBytes: [UInt8] = []
        for unit in password.utf16 {
            passBytes.append(UInt8((unit >> 8) & 0xFF))
            passBytes.append(UInt8(unit & 0xFF))
        }
        passBytes.append(0)
        passBytes.append(0)

        let D = [UInt8](repeating: id, count: v)
        let S = repeatToMultiple(Array(salt), v: v)
        let P = repeatToMultiple(passBytes, v: v)
        var I = S + P

        var derived: [UInt8] = []
        while derived.count < outLen {
            var A = sha256(D + I)
            for _ in 1..<iterations {
                A = sha256(A)
            }
            derived.append(contentsOf: A)
            if derived.count >= outLen { break }

            let B = repeatToMultiple(A, v: v)
            var nextI = [UInt8]()
            nextI.reserveCapacity(I.count)
            var off = 0
            while off < I.count {
                var sum = addMod2v(Array(I[off..<(off + v)]), B)
                if sum.count > v { sum.removeFirst(sum.count - v) }
                nextI.append(contentsOf: sum)
                off += v
            }
            I = nextI
        }
        return Data(derived.prefix(outLen))
    }

    private static func repeatToMultiple(_ src: [UInt8], v: Int) -> [UInt8] {
        guard !src.isEmpty else { return [] }
        let k = v * ((src.count + v - 1) / v)
        var out = [UInt8](repeating: 0, count: k)
        for i in 0..<k {
            out[i] = src[i % src.count]
        }
        return out
    }

    private static func addMod2v(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var res = a
        var carry: Int = 1
        for i in stride(from: res.count - 1, through: 0, by: -1) {
            let s = Int(res[i]) + Int(b[i]) + carry
            res[i] = UInt8(s & 0xFF)
            carry = s >> 8
        }
        return res
    }

    private static func sha256(_ bytes: [UInt8]) -> [UInt8] {
        Array(SHA256.hash(data: Data(bytes)))
    }

    private static func randomBytes(_ count: Int) -> Data {
        var out = [UInt8](repeating: 0, count: count)
        _ = SecRandomCopyBytes(kSecRandomDefault, count, &out)
        return Data(out)
    }
}
