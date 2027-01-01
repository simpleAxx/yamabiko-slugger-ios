// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Darwin
import Foundation

// MARK: - Raw Base64URL Codec (RFC 4648 §5, unpadded — matches Go `base64.RawURLEncoding`)

public enum MeshBase64URL {
    public static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decode(_ raw: String) -> Data? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return Data() }
        // Reject standard base64 chars or padding to match Go `base64.RawURLEncoding`.
        if s.contains("+") || s.contains("/") || s.contains("=") {
            return nil
        }
        var padded = s
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let rem = padded.count % 4
        if rem == 1 { return nil }
        if rem > 0 {
            padded.append(String(repeating: "=", count: 4 - rem))
        }
        return Data(base64Encoded: padded)
    }
}

// MARK: - Errors

public enum MeshError: Error, LocalizedError, Equatable, Sendable {
    case invalidKeyLength
    case invalidNetworkLine
    case invalidOwnerLine
    case invalidLinePrefix(String)
    case invalidBase64
    case cutShort
    case badName(String)
    case tooManyItems
    case badBehind(String)
    case whatTooLong(String)
    case badWhat(String)
    case badSignature(String)
    case noSelfCert
    case wrongOwnerKey
    case selfCannotElevate
    case cannotAdmit
    case higherOrEqualRank(String)
    case noMachine(String)
    case duplicateName
    case notExit(String)
    case cannotGrant
    case notBehind(String, String)
    case nobodyReachable
    case alreadyInNetwork
    case notInNetwork
    case invitationExpired
    case invitationInvalid
    case invalidAsk(String)
    case staleWord(String)
    case noWord
    case notPermitted(String)
    case invalidAddress(String)

    public var errorDescription: String? {
        switch self {
        case .invalidKeyLength: return "mesh: a node's key is 32 bytes"
        case .invalidNetworkLine: return "mesh: the network's line is cut short"
        case .invalidOwnerLine: return "mesh: the network's key is cut short"
        case .invalidLinePrefix(let p): return "mesh: a line that begins with \"\(p)\" is wanted"
        case .invalidBase64: return "mesh: invalid base64url encoding"
        case .cutShort: return "mesh: cut short"
        case .badName(let s): return "mesh: \"\(s)\" is no name for a machine: a to z, 0 to 9 and -, 63 at most"
        case .tooManyItems: return "mesh: too many behind networks, addresses, or grants"
        case .badBehind(let s): return "mesh: \(s) is no network to have behind a node"
        case .whatTooLong(let s): return "mesh: \"\(s)\" is too long"
        case .badWhat(let s): return "mesh: \"\(s)\" is nothing to be given"
        case .badSignature(let s): return "mesh: invalid signature (\(s))"
        case .noSelfCert: return "mesh: no certificate that holds is this node's"
        case .wrongOwnerKey: return "mesh: that is another network's key"
        case .selfCannotElevate: return "mesh: what this machine may do, and what is behind it, is for one that came before it to say"
        case .cannotAdmit: return "mesh: this machine may not say who is in the network, or as what"
        case .higherOrEqualRank(let n): return "mesh: \(n) came before this machine, and is not its to change"
        case .noMachine(let s): return "mesh: the network has no machine \"\(s)\""
        case .duplicateName: return "mesh: another machine of the network has this name"
        case .notExit(let n): return "mesh: \(n) takes nobody's traffic out"
        case .cannotGrant: return "mesh: this machine may not have that itself, and so not give it"
        case .notBehind(let ip, let n): return "mesh: \(ip) is on no network that is said to be behind \(n)"
        case .nobodyReachable: return "mesh: no machine of the network can be reached from outside"
        case .alreadyInNetwork: return "mesh: this machine has a network already"
        case .notInNetwork: return "mesh: this machine is in no network"
        case .invitationExpired: return "mesh: an invitation is used that is good no longer"
        case .invitationInvalid: return "mesh: the invitation is cut short"
        case .invalidAsk(let s): return "mesh: \(s)"
        case .staleWord(let n): return "mesh: what was signed of \(n) does not hold: there is a later word"
        case .noWord: return "mesh: that is no word of the node's"
        case .notPermitted(let s): return "mesh: \(s)"
        case .invalidAddress(let s): return "mesh: invalid address \"\(s)\""
        }
    }
}

/// Certificate serials are epoch seconds in a UInt32. Converting an
/// out-of-range epoch (year 2106+, or a clock set far into the future)
/// with `UInt32(...)` traps; clamp instead.
public enum MeshSerial {
    public static func clamped(_ date: Date) -> UInt32 {
        let secs = date.timeIntervalSince1970
        if !(secs > 0) { return 0 }
        if secs >= Double(UInt32.max) { return UInt32.max }
        return UInt32(secs)
    }
}

/// Monotonic clock for runtime ages (session rx/tx, dial throttles,
/// spoken-since, backoff). Wall-clock jumps (NTP/manual) previously
/// pruned every session on a forward jump and froze keepalive/prune/
/// throttle on a backward jump. Anchored once to wall time so values
/// stay comparable with `Date`s handed to the map, then advanced only
/// by `ContinuousClock` (which also counts device sleep).
public enum MeshClock {
    private struct Anchor: Sendable {
        let wall: Date
        let mono: ContinuousClock.Instant
    }
    private static let anchor = Anchor(wall: Date(), mono: .now)

    public static func now() -> Date {
        let elapsed = anchor.mono.duration(to: .now)
        let secs = Double(elapsed.components.seconds)
            + Double(elapsed.components.attoseconds) / 1e18
        return anchor.wall.addingTimeInterval(max(0, secs))
    }
}

// MARK: - Network Address Primitives (IPv4 & IPv6, matching Go `net/netip`)

public struct MeshIP: Hashable, Comparable, Sendable, CustomStringConvertible {
    /// Raw bytes in network order: 4 bytes for IPv4, 16 bytes for IPv6 (always unmapped).
    public let bytes: Data

    public init?(bytes: Data) {
        if bytes.count == 4 {
            self.bytes = Data(bytes)
        } else if bytes.count == 16 {
            // Unmap IPv4-mapped IPv6 (`::ffff:a.b.c.d`) just like Go `netip.Addr.Unmap()`.
            let b = [UInt8](bytes)
            if b[0..<10].allSatisfy({ $0 == 0 }) && b[10] == 0xFF && b[11] == 0xFF {
                self.bytes = Data(b[12..<16])
            } else {
                self.bytes = Data(b)
            }
        } else {
            return nil
        }
    }

    public init(ipv4HostOrder v: UInt32) {
        self.bytes = Data([
            UInt8((v >> 24) & 0xFF),
            UInt8((v >> 16) & 0xFF),
            UInt8((v >> 8) & 0xFF),
            UInt8(v & 0xFF),
        ])
    }

    public init(v4 a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) {
        self.bytes = Data([a, b, c, d])
    }

    public static func parse(_ raw: String) -> MeshIP? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        var a4 = in_addr()
        if s.withCString({ inet_pton(AF_INET, $0, &a4) == 1 }) {
            return withUnsafeBytes(of: &a4) { MeshIP(bytes: Data($0)) }
        }
        var a6 = in6_addr()
        if s.withCString({ inet_pton(AF_INET6, $0, &a6) == 1 }) {
            return withUnsafeBytes(of: &a6) { MeshIP(bytes: Data($0)) }
        }
        return nil
    }

    public var isIPv4: Bool { bytes.count == 4 }
    public var isIPv6: Bool { bytes.count == 16 }
    public var bitLength: Int { bytes.count * 8 }

    public var ipv4HostOrder: UInt32? {
        guard bytes.count == 4 else { return nil }
        let b = bytes.startIndex
        return (UInt32(bytes[b]) << 24)
            | (UInt32(bytes[b + 1]) << 16)
            | (UInt32(bytes[b + 2]) << 8)
            | UInt32(bytes[b + 3])
    }

    public var isUnspecified: Bool {
        bytes.allSatisfy { $0 == 0 }
    }

    public var isLoopback: Bool {
        if let v = ipv4HostOrder {
            return (v >> 24) == 127
        }
        let b = [UInt8](bytes)
        return b[0..<15].allSatisfy({ $0 == 0 }) && b[15] == 1
    }

    public var isMulticast: Bool {
        guard let first = bytes.first else { return false }
        if isIPv4 { return (first & 0xF0) == 0xE0 }
        return first == 0xFF
    }

    public var isLinkLocalUnicast: Bool {
        if let v = ipv4HostOrder {
            return (v >> 16) == 0xA9FE // 169.254.0.0/16
        }
        let b = [UInt8](bytes)
        return b[0] == 0xFE && (b[1] & 0xC0) == 0x80 // fe80::/10
    }

    public var isPrivate: Bool {
        if let v = ipv4HostOrder {
            let b0 = (v >> 24) & 0xFF
            let b1 = (v >> 16) & 0xFF
            return b0 == 10
                || (b0 == 172 && (b1 & 0xF0) == 16)
                || (b0 == 192 && b1 == 168)
        }
        let b0 = bytes[bytes.startIndex]
        return (b0 & 0xFE) == 0xFC // fc00::/7
    }

    public var isGlobalUnicast: Bool {
        if isIPv4 {
            guard let v = ipv4HostOrder else { return false }
            if v == 0 || v == 0xFFFF_FFFF { return false }
            return !isLoopback && !isMulticast && !isLinkLocalUnicast
        }
        return !isUnspecified && !isLoopback && !isMulticast && !isLinkLocalUnicast
    }

    /// Upstream `v314.03` (`relay/forhost.go:hostsOwn`): cloud instance metadata endpoints
    /// that must never be reached or accepted as self-reported peer addresses.
    public var isCloudMetadata: Bool {
        if let v = ipv4HostOrder {
            switch v {
            case 0xA9FE_A9FE, // 169.254.169.254 (AWS/GCP/Azure/DO/etc.)
                 0xA9FE_AA02, // 169.254.170.2 (AWS ECS)
                 0xA9FE_AA17, // 169.254.170.23 (AWS EKS Pod Identity)
                 0xA9FE_0017, // 169.254.0.23 (Tencent Cloud)
                 0x6464_64C8, // 100.100.100.200 (Alibaba Cloud)
                 0xA83F_8110, // 168.63.129.16 (Azure WireServer)
                 0xC000_00C0: // 192.0.0.192 (Oracle Cloud)
                return true
            default:
                return false
            }
        }
        let b = [UInt8](bytes)
        guard b.count == 16, b[0] == 0xFD else { return false }
        // fd00:ec2::254, fd00:ec2::23 (AWS), fd20:ce::254 (GCP), fd00:a9fe:a9fe::1 (Akamai)
        if b == [0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54] { return true }
        if b == [0xFD, 0x00, 0x0E, 0xC2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x23] { return true }
        if b == [0xFD, 0x20, 0x00, 0xCE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54] { return true }
        if b == [0xFD, 0x00, 0xA9, 0xFE, 0xA9, 0xFE, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01] { return true }
        return false
    }

    /// Matches Go `relay.open(a)` (`v314.03`): globally routable outside RFC1918, CGNAT (`100.64.0.0/10`),
    /// `0.0.0.0/8`, and cloud instance metadata (`hostsOwn`).
    public var isPubliclyReachable: Bool {
        guard isGlobalUnicast && !isPrivate && !isCloudMetadata else { return false }
        if let v = ipv4HostOrder {
            let b0 = (v >> 24) & 0xFF
            let b1 = (v >> 16) & 0xFF
            if b0 == 100 && (b1 & 0xC0) == 64 { return false } // 100.64.0.0/10
            if b0 == 0 { return false } // 0.0.0.0/8
            if b0 == 198 && (b1 & 0xFE) == 18 { return false } // 198.18.0.0/15 benchmarking
            if b0 >= 240 { return false } // 240.0.0.0/4 reserved (incl. broadcast)
            // Documentation ranges are not dial targets either; treating
            // them as public let a self-report aim handshakes/knocks (or
            // an exit dial) at addresses that can only be local traps.
            if (b0 == 192 && b1 == 0 && ((v >> 8) & 0xFF) == 2)      // 192.0.2.0/24
                || (b0 == 198 && b1 == 51 && ((v >> 8) & 0xFF) == 100) // 198.51.100.0/24
                || (b0 == 203 && b1 == 0 && ((v >> 8) & 0xFF) == 113) { // 203.0.113.0/24
                return false
            }
        }
        return true
    }

    /// Matches Go `dht.public(a)`: public IPv4 excluding RFC1918, `0/8`, `100.64/10`, `198.18/15`, `240/4`.
    public var isDHTPublicIPv4: Bool {
        guard isIPv4, let v = ipv4HostOrder, isGlobalUnicast, !isPrivate else { return false }
        let b0 = (v >> 24) & 0xFF
        let b1 = (v >> 16) & 0xFF
        if b0 == 0 { return false }                         // 0.0.0.0/8
        if b0 == 100 && (b1 & 0xC0) == 64 { return false }  // 100.64.0.0/10
        if b0 == 198 && (b1 & 0xFE) == 18 { return false }  // 198.18.0.0/15
        if b0 >= 240 { return false }                       // 240.0.0.0/4
        return true
    }

    public var description: String {
        if let v = ipv4HostOrder {
            return "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
        }
        var addr6 = in6_addr()
        bytes.withUnsafeBytes { raw in
            withUnsafeMutableBytes(of: &addr6) { dst in
                dst.copyBytes(from: raw.prefix(16))
            }
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        if inet_ntop(AF_INET6, &addr6, &buf, socklen_t(buf.count)) != nil {
            return String(cString: buf)
        }
        return "::"
    }

    public static func < (lhs: MeshIP, rhs: MeshIP) -> Bool {
        if lhs.bytes.count != rhs.bytes.count {
            return lhs.bytes.count < rhs.bytes.count
        }
        return lhs.bytes.lexicographicallyPrecedes(rhs.bytes)
    }
}

public struct MeshAddrPort: Hashable, Comparable, Sendable, CustomStringConvertible {
    public let ip: MeshIP
    public let port: UInt16

    public init(ip: MeshIP, port: UInt16) {
        self.ip = ip
        self.port = port
    }

    public static func parse(_ raw: String) -> MeshAddrPort? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            let ipStr = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), let ip = MeshIP.parse(ipStr), ip.isIPv6 else {
                return nil
            }
            return MeshAddrPort(ip: ip, port: port)
        }
        guard let colon = s.lastIndex(of: ":") else { return nil }
        let ipStr = String(s[..<colon])
        let portStr = String(s[s.index(after: colon)...])
        guard !ipStr.contains(":"), let port = UInt16(portStr), let ip = MeshIP.parse(ipStr), ip.isIPv4 else {
            return nil
        }
        return MeshAddrPort(ip: ip, port: port)
    }

    public var description: String {
        ip.isIPv6 ? "[\(ip.description)]:\(port)" : "\(ip.description):\(port)"
    }

    public static func < (lhs: MeshAddrPort, rhs: MeshAddrPort) -> Bool {
        if lhs.ip != rhs.ip { return lhs.ip < rhs.ip }
        return lhs.port < rhs.port
    }
}

public struct MeshPrefix: Hashable, Comparable, Sendable, CustomStringConvertible {
    public let ip: MeshIP
    public let bits: UInt8

    public init?(ip: MeshIP, bits: UInt8) {
        guard Int(bits) <= ip.bitLength else { return nil }
        self.ip = ip
        self.bits = bits
    }

    public static func parse(_ raw: String) -> MeshPrefix? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = s.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let ip = MeshIP.parse(String(parts[0])),
              let bits = UInt8(parts[1]),
              Int(bits) <= ip.bitLength else {
            return nil
        }
        return MeshPrefix(ip: ip, bits: bits)
    }

    public func masked() -> MeshPrefix {
        var b = [UInt8](ip.bytes)
        let full = Int(bits) / 8
        let rem = Int(bits) % 8
        if full < b.count {
            if rem > 0 {
                let mask: UInt8 = ~UInt8((1 << (8 - rem)) - 1)
                b[full] &= mask
                for i in (full + 1)..<b.count { b[i] = 0 }
            } else {
                for i in full..<b.count { b[i] = 0 }
            }
        }
        return MeshPrefix(ip: MeshIP(bytes: Data(b))!, bits: bits)!
    }

    public func contains(_ addr: MeshIP) -> Bool {
        guard addr.bytes.count == ip.bytes.count else { return false }
        let a = [UInt8](ip.bytes)
        let b = [UInt8](addr.bytes)
        let full = Int(bits) / 8
        let rem = Int(bits) % 8
        for i in 0..<full {
            if a[i] != b[i] { return false }
        }
        if rem > 0 {
            let mask: UInt8 = ~UInt8((1 << (8 - rem)) - 1)
            if (a[full] & mask) != (b[full] & mask) { return false }
        }
        return true
    }

    public func overlaps(_ other: MeshPrefix) -> Bool {
        guard ip.bytes.count == other.ip.bytes.count else { return false }
        if bits <= other.bits {
            return contains(other.ip)
        }
        return other.contains(ip)
    }

    /// Matches Go `goodBehind(p)`: masked, bits >= 8, not loopback/multicast/link-local.
    public var isGoodBehind: Bool {
        self == masked()
            && bits >= 8
            && !ip.isLoopback
            && !ip.isMulticast
            && !ip.isLinkLocalUnicast
    }

    public var description: String {
        "\(ip.description)/\(bits)"
    }

    public static func < (lhs: MeshPrefix, rhs: MeshPrefix) -> Bool {
        if lhs.ip != rhs.ip { return lhs.ip < rhs.ip }
        return lhs.bits < rhs.bits
    }
}

// MARK: - Node ID, Network, Owner & Node Keys (100% compatible with Go `mesh/owner.go` & `mesh/identity.go`)

/// 8-byte Node ID = `SHA-256(Public.Sign)[0..<8]`.
public struct MeshID: Hashable, Comparable, Sendable, CustomStringConvertible, Codable {
    public static let size = 8
    public static let zero = MeshID(unchecked: Data(repeating: 0, count: 8))
    public static let ofRecord = MeshID(unchecked: Data(repeating: 0xFF, count: 8))

    public let raw: Data

    public init?(data: Data) {
        guard data.count == Self.size else { return nil }
        self.raw = Data(data)
    }

    public init?(hex: String) {
        guard let d = ConfigParsers.decodeHex(hex), d.count == Self.size else { return nil }
        self.raw = d
    }

    fileprivate init(unchecked data: Data) {
        self.raw = data
    }

    public var hexString: String {
        raw.map { String(format: "%02x", $0) }.joined()
    }

    public var description: String { hexString }

    public static func < (lhs: MeshID, rhs: MeshID) -> Bool {
        lhs.raw.lexicographicallyPrecedes(rhs.raw)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        let s = try c.decode(String.self)
        guard let id = MeshID(hex: s) else {
            throw DecodingError.dataCorruptedError(in: c, debugDescription: "Invalid MeshID hex")
        }
        self = id
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        try c.encode(hexString)
    }
}

/// Network identity: 32-byte Ed25519 public key of the Owner root key.
public struct MeshNetwork: Hashable, Sendable, CustomStringConvertible {
    public let owner: Data // 32 bytes Ed25519 public key

    public init(owner: Data) throws {
        guard owner.count == 32 else { throw MeshError.invalidNetworkLine }
        // Validate it is a valid Ed25519 public key.
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: owner)
        self.owner = Data(owner)
    }

    /// Signature domain message: `label || owner[32] || body`.
    public func over(label: String, body: Data) -> Data {
        var msg = Data(capacity: label.utf8.count + owner.count + body.count)
        msg.append(contentsOf: label.utf8)
        msg.append(owner)
        msg.append(body)
        return msg
    }

    /// Verifies trailing 64-byte Ed25519 signature over `label || owner[32] || body`.
    public func verify(label: String, raw: Data, publicKey: Data) -> Bool {
        guard raw.count >= 64, publicKey.count == 32 else { return false }
        let body = Data(raw[raw.startIndex..<(raw.endIndex - 64)])
        let sig = Data(raw[(raw.endIndex - 64)..<raw.endIndex])
        guard let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else {
            return false
        }
        return pub.isValidSignature(sig, for: over(label: label, body: body))
    }

    public var lineString: String {
        MeshText.netLine + MeshBase64URL.encode(owner)
    }

    public var description: String { lineString }
}

/// Root Owner key (`Ed25519` 32-byte seed). Shown once (`tsubasa-owner:...`) and never stored on disk.
public struct MeshOwner: Sendable {
    public let seed: Data // 32 bytes
    public let signingKey: Curve25519.Signing.PrivateKey

    public init() {
        let key = Curve25519.Signing.PrivateKey()
        self.signingKey = key
        self.seed = Data(key.rawRepresentation)
    }

    public init(seed: Data) throws {
        guard seed.count == 32 else { throw MeshError.invalidOwnerLine }
        self.signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
        self.seed = Data(seed)
    }

    public var network: MeshNetwork {
        try! MeshNetwork(owner: Data(signingKey.publicKey.rawRepresentation))
    }

    public var lineString: String {
        MeshText.ownerLine + MeshBase64URL.encode(seed)
    }

    public func sign(cert: MeshCert) throws -> Data {
        var c = cert
        c.by = .zero
        return try c.sign(net: network, signingKey: signingKey)
    }
}

/// Node public keys: 32-byte Ed25519 signing key + 32-byte X25519 agreement key.
public struct MeshPublic: Hashable, Sendable {
    public let sign: Data  // 32 bytes
    public let agree: Data // 32 bytes

    public init(sign: Data, agree: Data) throws {
        guard sign.count == 32, agree.count == 32 else { throw MeshError.invalidKeyLength }
        self.sign = Data(sign)
        self.agree = Data(agree)
    }

    public var id: MeshID {
        let digest = SHA256.hash(data: sign)
        return MeshID(unchecked: Data(digest.prefix(MeshID.size)))
    }
}

/// Node secret key derived deterministically from a 32-byte random seed via HKDF-SHA256.
public struct MeshKey: Sendable {
    public let seed: Data // 32 bytes
    public let signingKey: Curve25519.Signing.PrivateKey
    public let agreementKey: Curve25519.KeyAgreement.PrivateKey

    public init() {
        var raw = [UInt8](repeating: 0, count: 32)
        let rc = SecRandomCopyBytes(kSecRandomDefault, 32, &raw)
        precondition(rc == errSecSuccess, "SecRandomCopyBytes failed")
        try! self.init(seed: Data(raw))
    }

    public init(seed: Data) throws {
        guard seed.count == 32 else { throw MeshError.invalidKeyLength }
        self.seed = Data(seed)
        let ikm = SymmetricKey(data: seed)
        // Go `hkdf.Key(sha256.New, seed, nil, "tsubasa node sign 1", 32)` uses 32 zero bytes as default salt (RFC 5869 §2.2),
        // identical to CryptoKit `HKDF<SHA256>.deriveKey(inputKeyMaterial:salt:Data(),info:outputByteCount:32)`.
        let signSeed = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: Data(),
            info: Data("tsubasa node sign 1".utf8),
            outputByteCount: 32
        )
        let agreeSeed = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: ikm,
            salt: Data(),
            info: Data("tsubasa node agree 1".utf8),
            outputByteCount: 32
        )
        let signData = signSeed.withUnsafeBytes { Data($0) }
        let agreeData = agreeSeed.withUnsafeBytes { Data($0) }
        self.signingKey = try Curve25519.Signing.PrivateKey(rawRepresentation: signData)
        self.agreementKey = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: agreeData)
    }

    public var publicKey: MeshPublic {
        try! MeshPublic(
            sign: Data(signingKey.publicKey.rawRepresentation),
            agree: Data(agreementKey.publicKey.rawRepresentation)
        )
    }

    public var id: MeshID { publicKey.id }

    /// Pairwise 32-byte session PSK (`Key.Shared` in `mesh/identity.go`), zero Argon2id cost!
    public func shared(net: MeshNetwork, peer: MeshPublic) throws -> Data {
        try shared(net: net, peerID: peer.id, peerAgree: peer.agree)
    }

    public func shared(net: MeshNetwork, peerID: MeshID, peerAgree: Data) throws -> Data {
        guard peerAgree.count == 32 else { throw MeshError.invalidKeyLength }
        let peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerAgree)
        let secret = try agreementKey.sharedSecretFromKeyAgreement(with: peerPub)
        let mine = id
        let (lo, hi) = mine < peerID ? (mine, peerID) : (peerID, mine)
        var info = Data("tsubasa node pair 1|".utf8)
        info.append(lo.raw)
        info.append(hi.raw)
        let derived = secret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: net.owner,
            sharedInfo: info,
            outputByteCount: 32
        )
        return derived.withUnsafeBytes { Data($0) }
    }
}

// MARK: - Binary Wire Reader / Writer Helpers

struct MeshWireReader {
    let bytes: [UInt8]
    var offset: Int = 0
    var bad: Bool = false

    init(_ data: Data) {
        self.bytes = [UInt8](data)
    }

    var remaining: Int { max(0, bytes.count - offset) }

    mutating func take(_ n: Int) -> Data {
        if n < 0 || offset + n > bytes.count {
            bad = true
            offset = bytes.count
            return Data(repeating: 0, count: max(0, n))
        }
        let d = Data(bytes[offset..<(offset + n)])
        offset += n
        return d
    }

    mutating func u8() -> UInt8 {
        if offset >= bytes.count {
            bad = true
            return 0
        }
        let v = bytes[offset]
        offset += 1
        return v
    }

    mutating func u16() -> UInt16 {
        let d = take(2)
        return (UInt16(d[0]) << 8) | UInt16(d[1])
    }

    mutating func u32() -> UInt32 {
        let d = take(4)
        return (UInt32(d[0]) << 24) | (UInt32(d[1]) << 16) | (UInt32(d[2]) << 8) | UInt32(d[3])
    }

    mutating func count(max most: Int) -> Int {
        let n = Int(u8())
        if n > most {
            bad = true
            return 0
        }
        return n
    }

    mutating func addr() -> MeshIP? {
        let n = Int(u8())
        guard n == 4 || n == 16 else {
            bad = true
            return nil
        }
        let raw = take(n)
        guard !bad else { return nil }
        return MeshIP(bytes: raw)
    }

    mutating func places() -> [MeshPlace] {
        let n = count(max: MeshCert.maxPlaces)
        var out: [MeshPlace] = []
        out.reserveCapacity(n)
        for _ in 0..<n {
            guard let ip = addr() else { return [] }
            let port = u16()
            let how = u8()
            // Upstream v314.03 (`mesh/whereabouts.go:places`): drop port 0, unspecified, multicast, or link-local addresses.
            if port != 0 && (ip.isGlobalUnicast || ip.isLoopback) {
                out.append(MeshPlace(
                    addr: MeshAddrPort(ip: ip, port: port),
                    seen: (how & 1) != 0,
                    near: (how & 2) != 0,
                    moves: (how & 4) != 0
                ))
            }
        }
        return out
    }
}

enum MeshWireWriter {
    static func appendBE16(_ out: inout Data, _ v: UInt16) {
        out.append(UInt8(truncatingIfNeeded: v >> 8))
        out.append(UInt8(truncatingIfNeeded: v))
    }

    static func appendBE32(_ out: inout Data, _ v: UInt32) {
        out.append(UInt8(truncatingIfNeeded: v >> 24))
        out.append(UInt8(truncatingIfNeeded: v >> 16))
        out.append(UInt8(truncatingIfNeeded: v >> 8))
        out.append(UInt8(truncatingIfNeeded: v))
    }

    static func appendBE64(_ out: inout Data, _ v: UInt64) {
        appendBE32(&out, UInt32(truncatingIfNeeded: v >> 32))
        appendBE32(&out, UInt32(truncatingIfNeeded: v))
    }

    static func appendAddr(_ out: inout Data, _ ip: MeshIP) {
        out.append(UInt8(ip.bytes.count))
        out.append(ip.bytes)
    }

    static func appendPlaces(_ out: inout Data, _ places: [MeshPlace]) {
        let capped = places.prefix(MeshCert.maxPlaces)
        out.append(UInt8(capped.count))
        for p in capped {
            appendAddr(&out, p.addr.ip)
            appendBE16(&out, p.addr.port)
            let flags: UInt8 = (p.seen ? 1 : 0) | (p.near ? 2 : 0) | (p.moves ? 4 : 0)
            out.append(flags)
        }
    }
}
