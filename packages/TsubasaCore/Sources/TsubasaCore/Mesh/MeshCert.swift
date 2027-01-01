// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation

// MARK: - Rights Bitmask (matches Go `mesh/cert.go`)

public struct MeshRights: OptionSet, Hashable, Sendable {
    public let rawValue: UInt16

    public init(rawValue: UInt16) {
        self.rawValue = rawValue
    }

    public static let relay   = MeshRights(rawValue: 1 << 0)  // 0x0001
    public static let exit    = MeshRights(rawValue: 1 << 1)  // 0x0002
    public static let open    = MeshRights(rawValue: 1 << 2)  // 0x0004
    public static let leave   = MeshRights(rawValue: 1 << 3)  // 0x0008
    public static let manage  = MeshRights(rawValue: 1 << 4)  // 0x0010
    public static let admit   = MeshRights(rawValue: 1 << 5)  // 0x0020
    public static let invited = MeshRights(rawValue: 1 << 14) // 0x4000
    public static let revoked = MeshRights(rawValue: 1 << 15) // 0x8000

    /// Personal workstation/phone preset (`0x003C`): `open | leave | manage | admit`.
    public static let own: MeshRights = [.open, .leave, .manage, .admit]
    /// Server preset (`0x000B`): `relay | exit | leave`.
    public static let serves: MeshRights = [.relay, .exit, .leave]
    /// Owner sentinel rights (`0xFFFF`).
    public static let allOwner = MeshRights(rawValue: UInt16.max)

    private static let table: [(MeshRights, String)] = [
        (.relay, "relay"),
        (.exit, "exit"),
        (.open, "open"),
        (.leave, "leave"),
        (.manage, "manage"),
        (.admit, "admit"),
        (.own, "own"),
        (.serves, "server"),
    ]

    public var stringValue: String {
        if contains(.revoked) { return "out" }
        var parts: [String] = []
        for (r, name) in Self.table.prefix(6) where contains(r) {
            parts.append(name)
        }
        return parts.joined(separator: ",")
    }

    public static func parse(_ raw: String) throws -> MeshRights {
        var result: MeshRights = []
        let tokens = raw.split { $0 == "," || $0 == " " || $0 == "\t" || $0 == "\n" }
        for tok in tokens {
            let name = String(tok)
            guard let match = table.first(where: { $0.1 == name }) else {
                throw MeshError.invalidAsk("\"\(name)\" is no right of a machine's")
            }
            result.formUnion(match.0)
        }
        return result
    }
}

// MARK: - Grants

public let meshAnywhere = "*"

public struct MeshGrant: Hashable, Sendable {
    public let of: MeshID
    public let what: String

    public init(of: MeshID, what: String) {
        self.of = of
        self.what = what
    }

    /// Validates a grant target string (`*`, `:PORT`, `udp::PORT`, `IP:PORT`, `udp:IP:PORT`, `[IPv6]:PORT`, `udp:[IPv6]:PORT`),
    /// matching Go `mesh/guest.go:goodWhat`.
    public static func validateWhat(_ s: String) throws {
        if s == meshAnywhere { return }
        let stripped = s.hasPrefix("udp:") ? String(s.dropFirst(4)) : s
        let host: String
        let portStr: String
        if stripped.contains("[") {
            guard let colon = stripped.lastIndex(of: ":") else {
                throw MeshError.badWhat(s)
            }
            host = String(stripped[..<colon])
            portStr = String(stripped[stripped.index(after: colon)...])
        } else {
            guard let colon = stripped.firstIndex(of: ":") else {
                throw MeshError.badWhat(s)
            }
            host = String(stripped[..<colon])
            portStr = String(stripped[stripped.index(after: colon)...])
        }
        guard let portNum = UInt16(portStr), portNum > 0, String(portNum) == portStr else {
            throw MeshError.badWhat(s)
        }
        if !host.isEmpty {
            let combined = "\(host):\(portStr)"
            guard let ap = MeshAddrPort.parse(combined), ap.description == combined else {
                throw MeshError.badWhat(s)
            }
        }
    }
}

// MARK: - Certificate (`kindCert = 0x01`)

public struct MeshCert: Equatable, Sendable {
    public static let kindCert: UInt8 = 1
    public static let kindRecord: UInt8 = 2
    public static let kindList: UInt8 = 3

    public static let certLabel = "tsubasa node certificate 1|"
    public static let recordLabel = "tsubasa node record 1|"

    public static let maxBehind = 8
    public static let maxPlaces = 8
    public static let maxGrants = 16
    public static let maxWhat = 64
    public static let invitedForSeconds: TimeInterval = 24 * 3600

    public var rank: UInt32
    public var serial: UInt32
    public var can: MeshRights
    public var key: MeshPublic
    public var by: MeshID
    public var name: String
    public var behind: [MeshPrefix]
    public var at: [MeshAddrPort]
    public var only: [MeshGrant]

    public init(
        rank: UInt32 = 0,
        serial: UInt32 = 0,
        can: MeshRights = [],
        key: MeshPublic,
        by: MeshID = .zero,
        name: String,
        behind: [MeshPrefix] = [],
        at: [MeshAddrPort] = [],
        only: [MeshGrant] = []
    ) {
        self.rank = rank
        self.serial = serial
        self.can = can
        self.key = key
        self.by = by
        self.name = name
        self.behind = behind
        self.at = at
        self.only = only
    }

    public var isGuest: Bool {
        can.subtracting(.invited).isEmpty && !only.isEmpty
    }

    public var until: Date {
        Date(timeIntervalSince1970: TimeInterval(serial) + Self.invitedForSeconds)
    }

    /// Lowercase DNS label `[a-z0-9-]`, 1..63 chars, no leading or trailing `-`.
    public static func isGoodName(_ s: String) -> Bool {
        let utf8 = Array(s.utf8)
        guard !utf8.isEmpty && utf8.count <= 63 else { return false }
        if utf8.first == 0x2D || utf8.last == 0x2D { return false }
        for b in utf8 {
            let ok = (b >= 0x61 && b <= 0x7A) || (b >= 0x30 && b <= 0x39) || b == 0x2D
            if !ok { return false }
        }
        return true
    }

    /// Sanitizes an arbitrary hostname/device name into a valid mesh DNS label.
    public static func sanitizeName(_ raw: String) -> String {
        let firstLabel = raw.split(separator: ".", maxSplits: 1).first.map(String.init) ?? raw
        var out = ""
        for scalar in firstLabel.unicodeScalars {
            let v = scalar.value
            if v >= 65 && v <= 90 {
                out.append(Character(UnicodeScalar(v + 32)!))
            } else if (v >= 97 && v <= 122) || (v >= 48 && v <= 57) {
                out.append(Character(scalar))
            } else {
                out.append("-")
            }
        }
        let clipped = String(out.prefix(63)).trimmingCharacters(in: CharacterSet(charactersIn: "-"))
        return clipped.isEmpty ? "machine" : clipped
    }

    /// Serializes and signs the certificate (`cert.sign` in `mesh/cert.go`).
    public func sign(net: MeshNetwork, signingKey: Curve25519.Signing.PrivateKey) throws -> Data {
        guard Self.isGoodName(name) else { throw MeshError.badName(name) }
        guard behind.count <= Self.maxBehind, at.count <= Self.maxPlaces, only.count <= Self.maxGrants else {
            throw MeshError.tooManyItems
        }
        var body = Data()
        body.append(Self.kindCert)
        MeshWireWriter.appendBE32(&body, rank)
        MeshWireWriter.appendBE32(&body, serial)
        MeshWireWriter.appendBE16(&body, can.rawValue)
        body.append(key.sign)
        body.append(key.agree)
        body.append(by.raw)
        let nameBytes = Data(name.utf8)
        body.append(UInt8(nameBytes.count))
        body.append(nameBytes)
        body.append(UInt8(behind.count))
        for p in behind {
            guard p.isGoodBehind else { throw MeshError.badBehind(p.description) }
            MeshWireWriter.appendAddr(&body, p.ip)
            body.append(p.bits)
        }
        body.append(UInt8(at.count))
        for a in at {
            MeshWireWriter.appendAddr(&body, a.ip)
            MeshWireWriter.appendBE16(&body, a.port)
        }
        body.append(UInt8(only.count))
        for g in only {
            let wb = Data(g.what.utf8)
            guard wb.count <= Self.maxWhat else { throw MeshError.whatTooLong(g.what) }
            body.append(g.of.raw)
            body.append(UInt8(wb.count))
            body.append(wb)
        }
        let sig = try signingKey.signature(for: net.over(label: Self.certLabel, body: body))
        var out = Data(capacity: body.count + 64)
        out.append(body)
        out.append(sig)
        return out
    }

    /// Decodes a wire certificate (signature verification is done separately by `MeshNetwork.verify`).
    public static func parse(_ raw: Data) throws -> MeshCert {
        guard raw.count >= 1 + 64, raw[raw.startIndex] == kindCert else {
            throw MeshError.cutShort
        }
        let body = Data(raw[(raw.startIndex + 1)..<(raw.endIndex - 64)])
        var r = MeshWireReader(body)
        let rank = r.u32()
        let serial = r.u32()
        let can = MeshRights(rawValue: r.u16())
        let signKey = r.take(32)
        let agreeKey = r.take(32)
        let byRaw = r.take(8)
        let nameLen = Int(r.u8())
        let nameData = r.take(nameLen)
        guard let name = String(data: nameData, encoding: .utf8) else {
            throw MeshError.cutShort
        }
        let behindN = r.count(max: maxBehind)
        var behind: [MeshPrefix] = []
        behind.reserveCapacity(behindN)
        for _ in 0..<behindN {
            guard let ip = r.addr() else { throw MeshError.cutShort }
            let bits = r.u8()
            guard let pref = MeshPrefix(ip: ip, bits: bits) else { throw MeshError.cutShort }
            behind.append(pref)
        }
        let atN = r.count(max: maxPlaces)
        var at: [MeshAddrPort] = []
        at.reserveCapacity(atN)
        for _ in 0..<atN {
            guard let ip = r.addr() else { throw MeshError.cutShort }
            let port = r.u16()
            // A cert.at with port 0 (or a loopback/multicast/link-local
            // address) can never be dialed, yet made `isReached` true
            // and flipped makes(); drop it like places() does. Private
            // addresses stay (owner-signed LAN servers are legitimate);
            // the dial-candidate filter decides same-LAN use.
            if port != 0 && ip.isGlobalUnicast {
                at.append(MeshAddrPort(ip: ip, port: port))
            }
        }
        let onlyN = r.count(max: maxGrants)
        var only: [MeshGrant] = []
        only.reserveCapacity(onlyN)
        for _ in 0..<onlyN {
            let ofRaw = r.take(8)
            let wLen = Int(r.u8())
            let wData = r.take(wLen)
            guard let ofID = MeshID(data: ofRaw), let what = String(data: wData, encoding: .utf8) else {
                throw MeshError.cutShort
            }
            // An over-long or malformed grant can never match a request
            // exactly, but keeping it only bloats every digest/list;
            // drop it rather than rejecting the whole certificate.
            if wLen <= maxWhat, (try? MeshGrant.validateWhat(what)) != nil {
                only.append(MeshGrant(of: ofID, what: what))
            }
        }
        guard !r.bad,
              isGoodName(name),
              behind.allSatisfy({ $0.isGoodBehind }),
              let pub = try? MeshPublic(sign: signKey, agree: agreeKey),
              let byID = MeshID(data: byRaw) else {
            throw MeshError.cutShort
        }
        return MeshCert(
            rank: rank,
            serial: serial,
            can: can,
            key: pub,
            by: byID,
            name: name,
            behind: behind,
            at: at,
            only: only
        )
    }
}

// MARK: - Human-Exchanged Text Lines (`mesh/text.go`)

public enum MeshText {
    public static let netLine    = "tsubasa-net:"
    public static let ownerLine  = "tsubasa-owner:"
    public static let inviteLine = "tsubasa-join:"
    public static let shareLine  = "tsubasa-share:"
    public static let certLine   = "tsubasa-cert:"

    public static func encodeLine(prefix: String, data: Data) -> String {
        prefix + MeshBase64URL.encode(data)
    }

    public static func decodeLine(prefix: String, text: String) throws -> Data {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(prefix) else {
            throw MeshError.invalidLinePrefix(prefix)
        }
        let rest = String(trimmed.dropFirst(prefix.count))
        guard let decoded = MeshBase64URL.decode(rest) else {
            throw MeshError.invalidBase64
        }
        return decoded
    }

    public static func isShare(_ s: String) -> Bool {
        s.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(shareLine)
    }

    public static func isInvite(_ s: String) -> Bool {
        s.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix(inviteLine)
    }

    public static func isJoinOrShare(_ s: String) -> Bool {
        isInvite(s) || isShare(s)
    }

    public static func parseNetwork(_ s: String) throws -> MeshNetwork {
        let raw = try decodeLine(prefix: netLine, text: s)
        return try MeshNetwork(owner: raw)
    }

    public static func parseOwner(_ s: String) throws -> MeshOwner {
        let raw = try decodeLine(prefix: ownerLine, text: s)
        return try MeshOwner(seed: raw)
    }

    public static func certLine(_ raw: Data) -> String {
        encodeLine(prefix: certLine, data: raw)
    }

    public static func parseCert(_ s: String) throws -> Data {
        try decodeLine(prefix: certLine, text: s)
    }
}
