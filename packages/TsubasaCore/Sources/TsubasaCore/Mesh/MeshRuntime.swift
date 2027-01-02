// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Darwin
import Foundation
import os

// MARK: - Snapshot DTOs (shared between Core, macOS Daemon HTTP API, iOS IPC & SwiftUI UI)

public struct MeshLinkSnapshot: Codable, Equatable, Hashable, Sendable {
    public var to: String
    public var name: String
    public var rttMs: Double
    public var loss: Double
    public var rateMbps: Double
    public var via: Bool
    public var by: String?

    public init(
        to: String,
        name: String,
        rttMs: Double,
        loss: Double,
        rateMbps: Double,
        via: Bool,
        by: String? = nil
    ) {
        self.to = to
        self.name = name
        self.rttMs = rttMs
        self.loss = loss
        self.rateMbps = rateMbps
        self.via = via
        self.by = by
    }
}

public struct MeshPeerSnapshot: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var can: String
    public var rank: UInt32
    public var by: String
    public var inside: String
    public var behind: [String]
    public var signedAt: [String]
    public var at: [String]
    public var runs: String
    public var said: UInt32
    public var online: Bool
    public var direct: Bool
    public var viaRelay: String?
    public var rttMs: Double
    public var loss: Double
    public var guest: Bool
    public var only: [MeshGiven]
    public var links: [MeshLinkSnapshot]
    public var isSelf: Bool
    public var sharedID: String?

    public init(
        id: String,
        name: String,
        can: String,
        rank: UInt32,
        by: String,
        inside: String,
        behind: [String] = [],
        signedAt: [String] = [],
        at: [String] = [],
        runs: String = "",
        said: UInt32 = 0,
        online: Bool = false,
        direct: Bool = false,
        viaRelay: String? = nil,
        rttMs: Double = 0,
        loss: Double = 0,
        guest: Bool = false,
        only: [MeshGiven] = [],
        links: [MeshLinkSnapshot] = [],
        isSelf: Bool = false,
        sharedID: String? = nil
    ) {
        self.id = id
        self.name = name
        self.can = can
        self.rank = rank
        self.by = by
        self.inside = inside
        self.behind = behind
        self.signedAt = signedAt
        self.at = at
        self.runs = runs
        self.said = said
        self.online = online
        self.direct = direct
        self.viaRelay = viaRelay
        self.rttMs = rttMs
        self.loss = loss
        self.guest = guest
        self.only = only
        self.links = links
        self.isSelf = isSelf
        self.sharedID = sharedID
    }

    public var dnsName: String { "\(name).internal" }
    public var canExit: Bool { can.split(separator: ",").contains("exit") }
    public var canRelay: Bool { can.split(separator: ",").contains("relay") }
    public var canManage: Bool { can.split(separator: ",").contains("manage") }
    public var canAdmit: Bool { can.split(separator: ",").contains("admit") }
    public var isRevoked: Bool { can == "out" }
}

public struct MeshInvitationSnapshot: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var can: String
    public var until: String
    public var guest: Bool
    public var only: [MeshGiven]

    public init(id: String, can: String, until: String, guest: Bool, only: [MeshGiven] = []) {
        self.id = id
        self.can = can
        self.until = until
        self.guest = guest
        self.only = only
    }
}

public struct MeshSharedGroupSnapshot: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var state: String
    public var selfID: String
    public var peers: [MeshPeerSnapshot]

    public init(id: String, state: String, selfID: String, peers: [MeshPeerSnapshot]) {
        self.id = id
        self.state = state
        self.selfID = selfID
        self.peers = peers
    }
}

public struct MeshStatusSnapshot: Codable, Equatable, Sendable {
    public var state: String // "off" | "coming" | "in" | "out" | "late"
    public var selfID: String
    public var selfName: String
    public var selfInside: String
    public var digest: String
    public var networkLine: String
    public var findEnabled: Bool
    public var activeExit: String // "" | "NAME.internal" | "BY>NAME.internal"
    public var laneExits: [String] // rule-selected lane exits, same spec format, sorted
    public var handedOnBytes: UInt64
    public var mapSent: UInt64
    public var nodes: [MeshPeerSnapshot]
    public var invitations: [MeshInvitationSnapshot]
    public var shared: [MeshSharedGroupSnapshot]
    public var insideCIDRs: [String]

    public init(
        state: String = "off",
        selfID: String = "",
        selfName: String = "",
        selfInside: String = "",
        digest: String = "",
        networkLine: String = "",
        findEnabled: Bool = true,
        activeExit: String = "",
        laneExits: [String] = [],
        handedOnBytes: UInt64 = 0,
        mapSent: UInt64 = 0,
        nodes: [MeshPeerSnapshot] = [],
        invitations: [MeshInvitationSnapshot] = [],
        shared: [MeshSharedGroupSnapshot] = [],
        insideCIDRs: [String] = []
    ) {
        self.state = state
        self.selfID = selfID
        self.selfName = selfName
        self.selfInside = selfInside
        self.digest = digest
        self.networkLine = networkLine
        self.findEnabled = findEnabled
        self.activeExit = activeExit
        self.laneExits = laneExits
        self.handedOnBytes = handedOnBytes
        self.mapSent = mapSent
        self.nodes = nodes
        self.invitations = invitations
        self.shared = shared
        self.insideCIDRs = insideCIDRs
    }
    enum CodingKeys: String, CodingKey {
        case state, selfID, selfName, selfInside, digest, networkLine, findEnabled
        case activeExit, laneExits, handedOnBytes, mapSent, nodes, invitations, shared, insideCIDRs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        state = try c.decode(String.self, forKey: .state)
        selfID = try c.decode(String.self, forKey: .selfID)
        selfName = try c.decode(String.self, forKey: .selfName)
        selfInside = try c.decode(String.self, forKey: .selfInside)
        digest = try c.decode(String.self, forKey: .digest)
        networkLine = try c.decode(String.self, forKey: .networkLine)
        findEnabled = try c.decode(Bool.self, forKey: .findEnabled)
        activeExit = try c.decode(String.self, forKey: .activeExit)
        laneExits = try c.decodeIfPresent([String].self, forKey: .laneExits) ?? []
        handedOnBytes = try c.decode(UInt64.self, forKey: .handedOnBytes)
        mapSent = try c.decode(UInt64.self, forKey: .mapSent)
        nodes = try c.decode([MeshPeerSnapshot].self, forKey: .nodes)
        invitations = try c.decode([MeshInvitationSnapshot].self, forKey: .invitations)
        shared = try c.decode([MeshSharedGroupSnapshot].self, forKey: .shared)
        insideCIDRs = try c.decode([String].self, forKey: .insideCIDRs)
    }
}

// MARK: - Mesh Relay & Talk Token Helpers (`relay/via.go`, `relay/talk.go`)

public enum MeshWireHelpers {
    public static let aTalk: UInt32 = 1 << 31
    public static let besideIt: UInt32 = 1 << 30
    public static let wayRoom: Int = TsubasaLink.wayRoom // 80
    public static let wayLossCostSeconds: Double = PathSet.wayLossCostSeconds // 0.100
    public static let maxWays: Int = 2
    public static let openEverySeconds: TimeInterval = 10.0

    /// Synthetic IPv6 address representing relay `r` (`[fd 76 69 61 00 00 00 00 || r[0..7]]:1`).
    public static func byWay(_ r: MeshID) -> MeshAddrPort {
        var bytes = Data([0xFD, 0x76, 0x69, 0x61, 0x00, 0x00, 0x00, 0x00])
        bytes.append(r.raw)
        return MeshAddrPort(ip: MeshIP(bytes: bytes)!, port: 1)
    }

    public static func wayOf(_ addr: MeshAddrPort) -> MeshID? {
        guard addr.ip.isIPv6 else { return nil }
        let b = addr.ip.bytes
        let prefix = Data([0xFD, 0x76, 0x69, 0x61, 0x00, 0x00, 0x00, 0x00])
        guard b.prefix(8) == prefix else { return nil }
        return MeshID(data: Data(b.suffix(8)))
    }

    /// Computes canonical talk token from `bits` (`aTalk` set, `besideIt` clear, low byte in `1...255`).
    public static func tokenOf(_ bits: UInt32) -> UInt32 {
        let masked = aTalk | (bits & ~(aTalk | besideIt | 0xFF))
        return masked | (1 + (bits & 0xFF) % 255)
    }

    /// Computes the main pairwise talk token (`named(lower, higher)` in `relay/talk.go`).
    public static func talkToken(selfID: MeshID, peerID: MeshID, selfHalf: UInt32, peerHalf: UInt32) -> UInt32 {
        let (lo, hi) = selfID < peerID ? (selfHalf, peerHalf) : (peerHalf, selfHalf)
        var buf = Data(capacity: 8)
        MeshWireWriter.appendBE32(&buf, lo)
        MeshWireWriter.appendBE32(&buf, hi)
        let h = Array(SHA256.hash(data: buf))
        let bits = (UInt32(h[0]) << 24) | (UInt32(h[1]) << 16) | (UInt32(h[2]) << 8) | UInt32(h[3])
        return tokenOf(bits)
    }

    /// Computes a `beside` talk token for forced 2-hop relay exits (`BY>NAME.internal`).
    public static func besideToken(half: UInt32) -> UInt32 {
        let rnd = UInt32.random(in: 0...UInt32.max)
        return tokenOf(((half & 0x3FFF) << 16) | (rnd & 0xFFFF)) | besideIt
    }

    public static func isBeside(_ token: UInt32) -> Bool {
        (token & besideIt) != 0
    }

    public static func isBesideOf(token: UInt32, half: UInt32) -> Bool {
        ((token >> 16) & 0x3FFF) == (half & 0x3FFF)
    }

    /// Evaluates reflexive NAT address consensus (`agreed()` in
    /// `relay/door.go`): votes are counted by IP, not by exact
    /// address:port — a symmetric-NAT router shows a different port to
    /// each peer, so exact counting never agreed and nothing was
    /// advertised. When the winning IP's port is said by only one
    /// reporter the place is `moves` (address right, port not stable).
    /// Reporters on this side of the router (non-public reports) have
    /// no say when any outside report exists. Port 0 reports are lies
    /// or bugs and never count.
    public static func agreedPlace(_ seen: [MeshID: MeshAddrPort]) -> MeshPlace? {
        let reports = seen.values.filter { $0.port != 0 }
        guard !reports.isEmpty else { return nil }
        let hasOutside = reports.contains { $0.ip.isPubliclyReachable }
        let pool = reports.filter { $0.ip.isPubliclyReachable || !hasOutside }
        var byIP: [MeshIP: Int] = [:]
        var byAddr: [MeshAddrPort: Int] = [:]
        for ap in pool {
            byIP[ap.ip, default: 0] += 1
            byAddr[ap, default: 0] += 1
        }
        var best: MeshAddrPort?
        var says = 0
        var portSays = 0
        for (ap, n) in byAddr {
            let h = byIP[ap.ip] ?? 0
            if h > says || (h == says && (n > portSays || (n == portSays && (best == nil || ap < best!)))) {
                best = ap
                says = h
                portSays = n
            }
        }
        guard let best, says > 1 || says == pool.count else { return nil }
        return MeshPlace(addr: best, seen: true, near: false, moves: says > 1 && portSays == 1)
    }

    public static func agreedReflexive(_ seen: [MeshID: MeshAddrPort]) -> MeshAddrPort? {
        agreedPlace(seen)?.addr
    }

    /// Generates an 8..16-byte cryptographically random UDP knock packet (`knock()` in `relay/door.go`).
    public static func randomKnockPacket() -> Data {
        let len = Int.random(in: 8...16)
        var buf = [UInt8](repeating: 0, count: len)
        _ = SecRandomCopyBytes(kSecRandomDefault, len, &buf)
        return Data(buf)
    }

    /// RFC 1624 incremental IPv4 header checksum update when rewriting `srcIP` or `dstIP` (`readdress` in `relay/adapter.go`).
    public static func rewriteIPv4Address(in pkt: inout Data, offset: Int, newIP: MeshIP) {
        guard pkt.count >= 20, offset == 12 || offset == 16, newIP.isIPv4 else { return }
        let b = [UInt8](newIP.bytes)
        pkt.withUnsafeMutableBytes { raw in
            guard let p = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            var sum = UInt32(~((UInt16(p[10]) << 8) | UInt16(p[11])))
            for i in stride(from: 0, to: 4, by: 2) {
                let oldWord = (UInt16(p[offset + i]) << 8) | UInt16(p[offset + i + 1])
                let newWord = (UInt16(b[i]) << 8) | UInt16(b[i + 1])
                sum &+= UInt32(~oldWord) &+ UInt32(newWord)
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16)
            }
            let finalSum = ~UInt16(sum & 0xFFFF)
            p[offset] = b[0]
            p[offset + 1] = b[1]
            p[offset + 2] = b[2]
            p[offset + 3] = b[3]
            p[10] = UInt8(truncatingIfNeeded: finalSum >> 8)
            p[11] = UInt8(truncatingIfNeeded: finalSum)
        }
    }

    /// Parses an exit selector string: `""` -> direct, `"NAME.internal"` -> `(name, nil)`, `"BY>NAME.internal"` -> `(name, by)`.
    public static func parseExitSpec(_ raw: String) -> (target: String, relay: String?)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmed.isEmpty else { return nil }
        let suffix = ".internal"
        let body = trimmed.hasSuffix(suffix) ? String(trimmed.dropLast(suffix.count)) : trimmed
        guard !body.isEmpty else { return nil }
        if let gt = body.firstIndex(of: ">") {
            let by = String(body[..<gt]).trimmingCharacters(in: .whitespaces)
            let to = String(body[body.index(after: gt)...]).trimmingCharacters(in: .whitespaces)
            guard MeshCert.isGoodName(by), MeshCert.isGoodName(to) else { return nil }
            return (to, by)
        }
        guard MeshCert.isGoodName(body) else { return nil }
        return (body, nil)
    }
}

// MARK: - Single Lazy UDP Door Socket (`relay/door.go`)

/// Single lazy UDP socket shared by outbound mesh dials, inbound peer handshakes, UDP knocks, and BEP 5/44 DHT.
public final class MeshDoor: @unchecked Sendable {
    private struct State {
        var fd: Int32 = -1
        var boundPort: UInt16 = 0
        var isIPv6: Bool = false
        var closed: Bool = false
        var readSource: DispatchSourceRead?
        var generation: UInt64 = 0
        var consecutiveSendErrors: Int = 0
        var lastAutoRebindAt: Date = Date(timeIntervalSince1970: 0)
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let queue: DispatchQueue
    private let bindInterfaceIndex: (@Sendable () -> UInt32?)?
    private let onPacket: @Sendable (Data, MeshAddrPort) -> Void

    public init(
        queue: DispatchQueue,
        bindInterfaceIndex: (@Sendable () -> UInt32?)? = nil,
        onPacket: @escaping @Sendable (Data, MeshAddrPort) -> Void
    ) {
        self.queue = queue
        self.bindInterfaceIndex = bindInterfaceIndex
        self.onPacket = onPacket
    }

    public var localPort: UInt16 {
        lock.withLock { $0.boundPort }
    }

    public var isOpen: Bool {
        lock.withLock { $0.fd >= 0 && !$0.closed }
    }

    /// Lazily binds the door socket (reusing it once open). Optionally binds a specific forwarded port.
    @discardableResult
    public func ensureOpen(port: UInt16 = 0, bindInterface: Bool = true) throws -> UInt16 {
        try lock.withLock { st in
            if st.closed { throw MeshError.notInNetwork }
            if st.fd >= 0 && (port == 0 || st.boundPort == port) {
                return st.boundPort
            }
            if st.fd >= 0 {
                st.readSource?.cancel()
                st.readSource = nil
                st.fd = -1
            }

            // Dual-stack IPv6 wildcard socket (IPV6_V6ONLY = 0) handles both IPv4-mapped & IPv6 packets on Darwin.
            var fd = Darwin.socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
            var isV6 = true
            if fd >= 0 {
                var zero: Int32 = 0
                _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, socklen_t(MemoryLayout<Int32>.size))
            } else {
                fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
                isV6 = false
            }
            guard fd >= 0 else {
                throw NSError(domain: "MeshDoor", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "socket() failed (errno=\(errno))"])
            }

            var one: Int32 = 1
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
            #if os(iOS)
            var bufSize: Int32 = 1 * 1024 * 1024
            #else
            var bufSize: Int32 = 4 * 1024 * 1024
            #endif
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))
            _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &bufSize, socklen_t(MemoryLayout<Int32>.size))

            if bindInterface, let ifIdx = bindInterfaceIndex?(), ifIdx > 0 {
                var idx = ifIdx
                _ = Darwin.setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                if isV6 {
                    _ = Darwin.setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                }
            }

            let bindRC: Int32
            if isV6 {
                var sa6 = sockaddr_in6()
                sa6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                sa6.sin6_family = sa_family_t(AF_INET6)
                sa6.sin6_port = port.bigEndian
                sa6.sin6_addr = in6addr_any
                bindRC = withUnsafePointer(to: &sa6) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                    }
                }
            } else {
                var sa4 = sockaddr_in()
                sa4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                sa4.sin_family = sa_family_t(AF_INET)
                sa4.sin_port = port.bigEndian
                sa4.sin_addr = in_addr(s_addr: INADDR_ANY)
                bindRC = withUnsafePointer(to: &sa4) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            guard bindRC == 0 else {
                let e = errno
                Darwin.close(fd)
                throw NSError(domain: "MeshDoor", code: Int(e), userInfo: [NSLocalizedDescriptionKey: "bind() failed (errno=\(e))"])
            }

            var actualPort: UInt16 = port
            if isV6 {
                var sa6 = sockaddr_in6()
                var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
                _ = withUnsafeMutablePointer(to: &sa6) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) }
                }
                actualPort = UInt16(bigEndian: sa6.sin6_port)
            } else {
                var sa4 = sockaddr_in()
                var len = socklen_t(MemoryLayout<sockaddr_in>.size)
                _ = withUnsafeMutablePointer(to: &sa4) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(fd, $0, &len) }
                }
                actualPort = UInt16(bigEndian: sa4.sin_port)
            }

            let flags = fcntl(fd, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

            let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
            let callback = self.onPacket
            st.generation &+= 1
            let generation = st.generation
            src.setEventHandler { [weak self] in
                guard let self else { return }
                // Collect under the door lock: recvfrom on an fd that a
                // concurrent rebind/close just closed (and the OS then
                // reused for an unrelated socket/file) would read from
                // the wrong descriptor. The lock serializes recv with
                // send/rebind/close; callbacks run after unlocking
                // (they may send replies through this same door).
                let packets: [(Data, MeshAddrPort)] = self.lock.withLock { cur in
                    guard cur.fd == fd, cur.generation == generation, !cur.closed else { return [] }
                    var out: [(Data, MeshAddrPort)] = []
                    var bytes = [UInt8](repeating: 0, count: 2048)
                    for _ in 0..<64 {
                        var storage = sockaddr_storage()
                        var slen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                        let n = bytes.withUnsafeMutableBytes { raw in
                            withUnsafeMutablePointer(to: &storage) { sp in
                                sp.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                    Darwin.recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &slen)
                                }
                            }
                        }
                        if n <= 0 { break }
                        guard let from = Self.parseSockaddr(storage) else { continue }
                        out.append((Data(bytes[0..<n]), from))
                    }
                    return out
                }
                for (pkt, from) in packets {
                    callback(pkt, from)
                }
            }
            src.setCancelHandler {
                Darwin.close(fd)
            }
            src.resume()

            st.fd = fd
            st.boundPort = actualPort
            st.isIPv6 = isV6
            st.readSource = src
            return actualPort
        }
    }

    /// Rebinds the door socket after an OS network transition (Wi-Fi <-> 5G / Ethernet).
    public func rebindAfterNetworkChange(bindInterface: Bool = true) {
        let port = lock.withLock { st -> UInt16? in
            guard st.fd >= 0 && !st.closed else { return nil }
            let p = st.boundPort
            st.readSource?.cancel()
            st.readSource = nil
            st.fd = -1
            st.boundPort = 0
            return p
        }
        if let port {
            // Rebind the SAME port first: cert.at forwarding and every
            // advertised place name this port; rebinding ephemeral
            // silently invalidated all of them on every network change.
            if (try? ensureOpen(port: port, bindInterface: bindInterface)) == nil {
                _ = try? ensureOpen(port: 0, bindInterface: bindInterface)
            }
        }
    }

    /// Allows a stopped runtime's door to open again on restart
    /// (`close()` used to be terminal for the runtime's lifetime).
    public func reopen() {
        lock.withLock { $0.closed = false }
    }

    public var isClosed: Bool {
        lock.withLock { $0.closed }
    }

    @discardableResult
    public func send(_ data: Data, to addr: MeshAddrPort) -> Bool {
        // sendto under the door lock: grabbing the fd and sending after
        // unlocking raced rebind/close — the packet could go out on a
        // closed-and-reused descriptor (wrong socket, or EBADF feeding
        // the auto-rebind counter). UDP sendto is non-blocking here.
        let (ok, shouldRebind): (Bool, Bool) = lock.withLock { st in
            let fd = st.fd
            guard fd >= 0, !st.closed else { return (false, false) }
            let sent: Int
            var sendErr: Int32 = 0
            if st.isIPv6 {
                var sa6 = sockaddr_in6()
                sa6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                sa6.sin6_family = sa_family_t(AF_INET6)
                sa6.sin6_port = addr.port.bigEndian
                if addr.ip.isIPv4 {
                    var mapped = [UInt8](repeating: 0, count: 16)
                    mapped[10] = 0xFF
                    mapped[11] = 0xFF
                    let v4 = [UInt8](addr.ip.bytes)
                    mapped[12] = v4[0]; mapped[13] = v4[1]; mapped[14] = v4[2]; mapped[15] = v4[3]
                    withUnsafeMutableBytes(of: &sa6.sin6_addr) { dst in
                        dst.copyBytes(from: mapped)
                    }
                } else {
                    let v6 = [UInt8](addr.ip.bytes)
                    withUnsafeMutableBytes(of: &sa6.sin6_addr) { dst in
                        dst.copyBytes(from: v6)
                    }
                }
                sent = data.withUnsafeBytes { raw in
                    withUnsafePointer(to: &sa6) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            let n = Darwin.sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in6>.size))
                            if n < 0 { sendErr = errno }
                            return n
                        }
                    }
                }
            } else {
                guard addr.ip.isIPv4, let v4 = addr.ip.ipv4HostOrder else { return (false, false) }
                var sa4 = sockaddr_in()
                sa4.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
                sa4.sin_family = sa_family_t(AF_INET)
                sa4.sin_port = addr.port.bigEndian
                sa4.sin_addr = in_addr(s_addr: v4.bigEndian)
                sent = data.withUnsafeBytes { raw in
                    withUnsafePointer(to: &sa4) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                            let n = Darwin.sendto(fd, raw.baseAddress, raw.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                            if n < 0 { sendErr = errno }
                            return n
                        }
                    }
                }
            }
            if sent == data.count {
                st.consecutiveSendErrors = 0
                return (true, false)
            }
            if sent < 0 {
                let isFatal = sendErr == EBADF
                    || sendErr == ENETDOWN
                    || sendErr == EADDRNOTAVAIL
                    || sendErr == EINVAL
                    || sendErr == ENETUNREACH
                    || sendErr == EHOSTUNREACH
                if isFatal {
                    st.consecutiveSendErrors += 1
                    let now = MeshClock.now()
                    if st.consecutiveSendErrors >= 3 && now.timeIntervalSince(st.lastAutoRebindAt) >= 5.0 {
                        st.consecutiveSendErrors = 0
                        st.lastAutoRebindAt = now
                        return (false, true)
                    }
                }
            }
            return (false, false)
        }
        if shouldRebind {
            queue.async { [weak self] in
                self?.rebindAfterNetworkChange()
            }
        }
        return ok
    }

    public func close() {
        lock.withLock { st in
            st.closed = true
            st.generation &+= 1
            st.readSource?.cancel()
            st.readSource = nil
            st.fd = -1
            st.boundPort = 0
        }
    }

    private static func parseSockaddr(_ storage: sockaddr_storage) -> MeshAddrPort? {
        let fam = Int32(storage.ss_family)
        var copy = storage
        return withUnsafePointer(to: &copy) { ptr -> MeshAddrPort? in
            if fam == AF_INET {
                return ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    let ip = MeshIP(ipv4HostOrder: UInt32(bigEndian: sin.pointee.sin_addr.s_addr))
                    return MeshAddrPort(ip: ip, port: UInt16(bigEndian: sin.pointee.sin_port))
                }
            } else if fam == AF_INET6 {
                return ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    let raw = withUnsafeBytes(of: sin6.pointee.sin6_addr) { Data($0) }
                    guard let ip = MeshIP(bytes: raw) else { return nil }
                    return MeshAddrPort(ip: ip, port: UInt16(bigEndian: sin6.pointee.sin6_port))
                }
            }
            return nil
        }
    }
}

// MARK: - Live Peer-to-Peer Mesh Runtime (`relay/{mesh,door,talk,via,find,asked,nodeexit,adapter}.go`)

/// Classification of a mesh session decode failure for retirement purposes.
///
/// Only `.authFailed` proves the session keys no longer match the peer's:
/// the AEAD open itself failed. Replay duplicates / too-old counters and
/// `firstKeys` are all thrown *after* a successful AEAD open (see
/// `TsubasaSession.openPacket` / `TsubasaLink.decodeWithPath`), so they prove
/// the keys still match — e.g. six duplicated datagrams on a lossy path must
/// never retire a healthy session. Short / wrong-session packets are stray
/// traffic that says nothing about this session's keys either.
///
/// `.phaseNotReady` is the two-step PQ upgrade race (Build 100): we dialed
/// plain and sent the KEM key, the peer collected it and upgraded to phase 1
/// immediately, but the ciphertext symbols back to us are still incomplete,
/// so every phase-1 packet hits a missing phase-1 key. That is the upgrade
/// working as designed, not key divergence — counting it retired the session
/// in ~1 s, far inside the official 8 s PQ recovery window, and the
/// re-handshake looped forever. It must never count toward retirement; the
/// fix is to drive `pqTick()` (kemHave) so the ciphertext completes.
enum MeshDecodeFailureKind: String, Equatable, Sendable {
    case authFailed
    case phaseNotReady
    case replayDuplicate
    case replayTooOld
    case firstKeys
    case shortPacket
    case wrongSession
    case other

    static func classify(_ error: Error) -> MeshDecodeFailureKind {
        if let e = error as? TsubasaCryptoError {
            switch e {
            case .authFailed: return .authFailed
            case .phaseNotReady: return .phaseNotReady
            case .replayDuplicate: return .replayDuplicate
            case .replayTooOld: return .replayTooOld
            case .shortPacket: return .shortPacket
            case .wrongSession: return .wrongSession
            default: return .other
            }
        }
        if let e = error as? TsubasaLinkError, e == .firstKeys {
            return .firstKeys
        }
        return .other
    }

    /// Whether this failure was thrown after a successful AEAD open and so
    /// proves the session keys still match the peer's.
    var provesKeysMatch: Bool {
        switch self {
        case .replayDuplicate, .replayTooOld, .firstKeys:
            return true
        case .authFailed, .phaseNotReady, .shortPacket, .wrongSession, .other:
            return false
        }
    }
}

/// Consecutive-auth-failure counter driving mesh session retirement.
///
/// Retirement needs `retireThreshold` *consecutive* `.authFailed` failures.
/// A successful decode — or a failure that proves the keys match (replay /
/// firstKeys) — resets the streak; stray short / wrong-session / other
/// packets neither advance nor reset it. Per-kind totals are kept for the
/// life of the session purely as log diagnostics.
struct MeshDecodeFailureTracker: Equatable, Sendable {
    static let retireThreshold = 6

    private(set) var consecutiveAuthFailures = 0
    private(set) var authFailedTotal = 0
    private(set) var phaseNotReadyTotal = 0
    private(set) var replayTotal = 0
    private(set) var firstKeysTotal = 0
    private(set) var otherTotal = 0

    /// Records one decode failure; returns true when the session should be
    /// retired (the auth-failure streak reached the threshold).
    mutating func noteFailure(_ kind: MeshDecodeFailureKind) -> Bool {
        switch kind {
        case .authFailed:
            authFailedTotal += 1
            consecutiveAuthFailures += 1
        case .phaseNotReady:
            // Peer upgraded ahead of us mid-PQ-exchange: neither advances nor
            // resets the auth streak (the packet was never opened, so it
            // proves nothing either way). Recovery is pqTick/kemHave plus
            // the 8 s pending timeout, not retirement.
            phaseNotReadyTotal += 1
        case .replayDuplicate, .replayTooOld:
            replayTotal += 1
            consecutiveAuthFailures = 0
        case .firstKeys:
            firstKeysTotal += 1
            consecutiveAuthFailures = 0
        case .shortPacket, .wrongSession, .other:
            otherTotal += 1
        }
        return consecutiveAuthFailures >= Self.retireThreshold
    }

    mutating func noteSuccess() {
        consecutiveAuthFailures = 0
    }

    /// Compact `key=value` diagnostics for decode-failure / retirement logs.
    var diagnostic: String {
        "authStreak=\(consecutiveAuthFailures)/\(Self.retireThreshold)"
            + " authTotal=\(authFailedTotal) phaseNotReadyTotal=\(phaseNotReadyTotal) replayTotal=\(replayTotal)"
            + " firstKeysTotal=\(firstKeysTotal) otherTotal=\(otherTotal)"
    }
}

/// Pure decision logic for driving a mesh session's two-step PQ upgrade
/// (Build 100). `completeOutboundSession` fires the KEM key first flight via
/// `pqInitiate()`, but nothing used to drive `pqTick()` afterwards, so lost
/// ciphertext symbols were never re-requested (kemHave) and the upgrade
/// stalled until auth-failure retirement looped the re-handshake. The tunnel
/// path drives `pqTick()` on a `pqWaitSeconds` cadence with an 8 s timeout
/// (`TsubasaLink.pqTimeoutSeconds`); mesh now does the same from
/// `maintenanceTick`, plus an immediate throttled tick when a phase-1 packet
/// arrives before our phase-1 keys exist.
enum MeshPQRecovery {
    /// Official PQ recovery window: a session still PQ-pending after this
    /// long (or with a PQ error) is retired and re-dialed.
    static let pendingTimeout: TimeInterval = TsubasaLink.pqTimeoutSeconds

    enum Action: Equatable, Sendable {
        case none
        case tick
        case retire
    }

    /// Build 103: only the initiating end drives or gives up the exchange
    /// (official `relay/pq.go`: "how long the initiating end gives the
    /// post-quantum exchange before it gives the session up"). The responder
    /// is PQ-pending until the initiator's KEM flight lands; retiring it on
    /// the same 8 s clock killed inbound sessions the peer was still
    /// upgrading (or had not started), and its pqTick is a no-op anyway.
    /// A responder that truly dies is reaped by the silent criterion.
    static func action(isPQPending: Bool, hasError: Bool, age: TimeInterval, mine: Bool) -> Action {
        guard isPQPending else { return .none }
        // A PQ error is terminal on either end: the responder used to
        // keep the session forever (never upgraded, talk packets
        // dropped as notReady) waiting for a silent verdict.
        if hasError { return .retire }
        if mine {
            return age >= pendingTimeout ? .retire : .tick
        }
        // Responder: the initiator drives and gives up at
        // pendingTimeout; if twice that passes with no KEM flight
        // completing, this is a zombie (peer rejected/abandoned the
        // session) — retire so a fresh handshake can replace it.
        return age >= pendingTimeout * 2 ? .retire : .none
    }

    /// Minimum spacing between `pqTick()` flights for one session, mirroring
    /// the tunnel's RTT-based wait so event-driven ticks (maintenance runs
    /// off many triggers, and every undecodable phase-1 packet asks for one)
    /// cannot flood the peer with kemHave frames.
    static func tickInterval(rttSeconds: Double) -> TimeInterval {
        TsubasaLink.pqWaitSeconds(rttSeconds: rttSeconds)
    }

    static func shouldTick(lastTickAt: Date?, now: Date, rttSeconds: Double) -> Bool {
        guard let lastTickAt else { return true }
        return now.timeIntervalSince(lastTickAt) >= tickInterval(rttSeconds: rttSeconds)
    }
}

/// Build 103 pure session-keeping decisions, aligned with official
/// `relay/mesh.go` / `link/paths.go`. Kept side-effect free for tests.
enum MeshSessionPolicy {
    enum PruneAction: Equatable, Sendable {
        case keep
        /// Anomalous but not proven dead: ask on every path first and let
        /// the probabilistic silent criterion (`deadChance` questions
        /// unanswered) decide, instead of pruning on a wall-clock guess.
        case ask
        case prune
    }

    /// Officially a session leaves `neighbour.on` only when `Silent()`
    /// (every heard path dead by the 1e-6 question count, or `Over()`);
    /// 25 s of quiet (`nodeQuiet`) earns an ask, not a removal. The old
    /// tick pruned on unanswered>=4 s / rxAge>25 s / superseded-by-fresh
    /// alone, which mis-pruned live sessions after sleep, roaming, or a
    /// burst of loss and forced needless re-handshakes. Now anomalies ask
    /// first; pruning needs silence, a 120 s hard cap (nothing heard and
    /// asks unanswered that long is not chance), or a superseded/stale
    /// duplicate still unheard 10 s after its first anomaly ask.
    static func pruneAction(
        isSilent: Bool,
        rxAge: TimeInterval,
        unanswered: TimeInterval,
        superseded: Bool,
        anomalyAskAge: TimeInterval?
    ) -> PruneAction {
        if isSilent { return .prune }
        let anomalous = unanswered >= 4.0 || rxAge > 25.0 || superseded
        guard anomalous else { return .keep }
        // Hard cap only after we have actually asked and heard nothing:
        // rxAge alone also measures device sleep / process suspension,
        // and pruning every session on wake forced a full re-handshake
        // storm even though one ask round proves liveness.
        if rxAge > 120.0, let anomalyAskAge, anomalyAskAge >= 10.0 {
            return .prune
        }
        if superseded, rxAge > 25.0, let anomalyAskAge, anomalyAskAge >= 10.0 {
            return .prune
        }
        return .ask
    }

    /// Non-best sessions get a low-frequency all-path ask so they stay
    /// provably alive (NAT mapping, peer's neighbour set) and can become
    /// spoken without a re-handshake: official maker keepalive is 10 s and
    /// the other end asks after 25 s quiet; for a session nobody speaks on
    /// 20 s tx / 25 s rx is enough and saves power.
    /// Build 114: direct-dial cadence. No fresh session: dial now.
    /// Fresh relay only: background direct upgrade at most 1/min
    /// (official redial keeps one dialing client per peer; dialling
    /// every candidate every tick created a session storm).
    static func directUpgradeDue(hasFreshAny: Bool, lastDirectDialAge: TimeInterval?) -> Bool {
        if !hasFreshAny { return true }
        guard let lastDirectDialAge else { return true }
        return lastDirectDialAge >= 60.0
    }

    static func nonBestAskDue(txAge: TimeInterval, rxAge: TimeInterval) -> Bool {
        txAge >= 20.0 || (rxAge >= 25.0 && txAge >= 5.0)
    }

    /// Official `neighbour.other`: a have said on a session other than the
    /// spoken one means the peer speaks on that one — of the same sessions
    /// both ends would take the same spoken, so it has none of ours; it
    /// began anew and its keepOver was lost. Retire our spoken only once
    /// it has been spoken for at least the longer answer time, so a have
    /// that merely crossed in flight does not kill it.
    static func otherShouldRetire(
        saidHave: Bool,
        spokenAge: TimeInterval,
        spokenAnswerTime: TimeInterval,
        otherAnswerTime: TimeInterval,
        haveOnForcedRelay: Bool = false
    ) -> Bool {
        // P0 (Build 104): a have on a forced-relay (lane/exit entry)
        // session is not evidence the peer speaks there. Older fork builds
        // said have on the forced relay alongside the spoken direct
        // session, and `other` retiring the spoken direct session for it
        // ping-ponged direct<->relay on every digest/half change. A peer
        // that truly began anew and only has the relay left is still
        // caught by the silent criterion retiring the dead spoken session.
        saidHave && !haveOnForcedRelay && spokenAge >= max(spokenAnswerTime, otherAnswerTime, 2.0)
    }

    /// P0 (Build 104): whether an `.authFailed` decode failure may count
    /// toward session retirement. The obfuscator unwrap is unauthenticated
    /// (CTR XOR), so anyone who captured a packet knows the session ID and
    /// can replay a mutated copy from a spoofed source; counting those let
    /// six forged datagrams retire a healthy session. Only a failure
    /// arriving from the session's known remote address counts. Relayed
    /// sessions (`source == nil`) never count: the relay sees the bare
    /// datagram (and its SID) and could inject garbage through `via`.
    /// A genuinely diverged relayed session is still reaped by the silent
    /// criterion / PQ timeout. A peer that roamed proves its new address
    /// with the first successfully decoded packet (which is also the only
    /// thing that may move `remoteAddr`), after which failures from that
    /// address count again.
    static func authFailureCounts(source: MeshAddrPort?, known: MeshAddrPort?) -> Bool {
        guard let source, let known else { return false }
        return source == known
    }

    /// P0 (Build 104): official `Mesh.lessens` (`relay/talk.go`): a peer
    /// whose certificate now grants it less here than it did — it lost
    /// `open`/`leave`/`manage`, lost a grant `only` naming this node, or
    /// gained `revoked`/`invited` — has everything it has open over: main
    /// and beside talks are forgotten and our half is redrawn, so streams
    /// opened under the old rights cannot outlive the downgrade. First
    /// sight of a certificate (`was == nil`) never lessens.
    static func lessened(was: MeshCert?, now: MeshCert, selfID: MeshID) -> Bool {
        guard let was else { return false }
        let has: MeshRights = [.open, .leave, .manage]
        if !was.can.subtracting(now.can).intersection(has).isEmpty { return true }
        if now.can.subtracting(was.can).intersection([.revoked, .invited]).isEmpty == false { return true }
        return was.only.contains { grant in
            grant.of == selfID && !now.only.contains(grant)
        }
    }

    /// P0 (Build 104): beside-talk admission caps. A beside talk is a full
    /// `StreamConn` plus accept loop; unbounded creation by any
    /// authenticated peer (arbitrary beside tokens) is a memory-exhaustion
    /// vector under the iOS jetsam limit. Legitimate use is one beside
    /// per forced relay lane to a peer, so a small per-peer cap plus a
    /// global cap leaves ample headroom. Reusing an existing token is
    /// always admitted (it allocates nothing).
    static let maxBesideTalksPerPeer = 4
    static let maxBesideTalksTotal = 16

    static func besideAdmission(existingForPeer: Int, existingTotal: Int, isExistingToken: Bool) -> Bool {
        if isExistingToken { return true }
        return existingForPeer < maxBesideTalksPerPeer && existingTotal < maxBesideTalksTotal
    }

    /// P0 (Build 104): exit/behind dial policy applied to the *resolved*
    /// address, not the requested hostname (official `asked.go` re-checks
    /// after resolution in the dialer). A hostname resolving into a
    /// behind prefix needs the behind grant; resolving to a non-public
    /// address outside any behind prefix is always refused (SSRF into the
    /// LAN / cloud metadata via DNS or rebinding); a public address
    /// needs the exit grant.
    static func exitAddressAllowed(isBehind: Bool, isPubliclyReachable: Bool, mayBehind: Bool, mayOut: Bool) -> Bool {
        if isBehind { return mayBehind }
        if !isPubliclyReachable { return false }
        return mayOut
    }

    /// Official `Mesh.doubt`: the peer's own record (new version) lists no
    /// link to us, yet we hold a session spoken on for >=3 s — it started
    /// anew and would only be missed at the next keepalive, so ask now,
    /// once per record version.
    static func doubtDue(
        askedVersion: UInt32?,
        saidVersion: UInt32,
        spokenAge: TimeInterval,
        peerListsUs: Bool
    ) -> Bool {
        askedVersion != saidVersion && spokenAge >= 3.0 && !peerListsUs
    }

    /// Official `Mesh.makes`: of two ends the one that cannot be sent to
    /// makes the sessions; if both or neither can, the lower ID does.
    static func makes(myReached: Bool, peerReached: Bool, myIDIsLower: Bool) -> Bool {
        if myReached != peerReached { return !myReached }
        return myIDIsLower
    }

    /// A node can be sent to where its owner says (`cert.at`, trusted as
    /// written) or where it says itself (`said.at`) with neither seen nor
    /// near and a publicly reachable address (official `reachedAt` +
    /// `open`): a self-reported private/CGNAT address must not flip
    /// `makes()` at one end only.
    static func isReached(certAt: [MeshAddrPort], saidAt: [MeshPlace]) -> Bool {
        if !certAt.isEmpty { return true }
        return saidAt.contains { !$0.seen && !$0.near && $0.addr.ip.isPubliclyReachable }
    }

    // MARK: Dial policy (makes / pending / offline backoff)

    /// How long a pending handshake may live before it counts as a
    /// failed dial. The hello is resent (same initiator) meanwhile, so
    /// a handshake RTT above the old fixed 3 s throttle no longer
    /// livelocks by overwriting the initiator the reply belongs to.
    static let pendingDialTimeout: TimeInterval = 12.0
    static let pendingResendInterval: TimeInterval = 2.0

    /// Exponential dial backoff for an offline/stopped peer:
    /// 3 s doubling to a 60 s cap (forced exit/lane relays cap at
    /// 30 s — the user is actively waiting on those).
    static func dialBackoff(failures: Int, forced: Bool) -> TimeInterval {
        let shift = min(max(failures, 0), 5)
        let base = 3.0 * Double(1 << shift)
        return min(base, forced ? 30.0 : 60.0)
    }

    /// Who dials: the maker (official `makes`), always for a forced
    /// relay lane, and the non-maker only as a fallback after waiting
    /// in vain — places propagation can make the two ends disagree on
    /// makes for a while, and the official redial covers exactly that.
    /// Dialing from both ends unconditionally only manufactured
    /// duplicate sessions for canonical rejection to clean up.
    static func shouldDial(makes: Bool, forced: Bool, secondsWithoutSession: TimeInterval, relayOnlyWithCandidates: Bool = false) -> Bool {
        if makes || forced { return true }
        // Build 115 (official redial): spoken goes by way of others
        // alone and the peer has reached addresses — look for a way
        // with none between even as non-maker. Cadence is gated by
        // directUpgradeDue (1/min while relay is fresh).
        if relayOnlyWithCandidates { return true }
        return secondsWithoutSession >= 10.0
    }

    // MARK: Keepalive

    /// Best-session ask due: idle tx, or rx quiet long enough that
    /// continuous tx must not mask a dead receive path forever.
    /// `lastAskAge` throttles the rx-quiet branch.
    static func keepaliveDue(txAge: TimeInterval, rxAge: TimeInterval, lastAskAge: TimeInterval) -> Bool {
        if txAge >= 10.0 { return true }
        if rxAge >= 25.0 && txAge >= 2.0 { return true }
        if rxAge >= 25.0 && lastAskAge >= 5.0 { return true }
        return false
    }

    // MARK: Direct candidates

    enum CandidateSource: Equatable, Sendable {
        case cert
        case said
        case dht
    }

    /// Whether a direct dial/knock target may be sent to at all.
    /// Metadata/loopback/link-local/multicast/unspecified and port 0
    /// never; public addresses yes; private/CGNAT only when it is a
    /// near (same-router) place AND one of our own LAN addresses is in
    /// the same /24 — otherwise a peer's 192.168.x.x report aims our
    /// handshake/knock at an unrelated device on our LAN.
    static func candidateAllowed(
        _ ap: MeshAddrPort,
        seen: Bool,
        near: Bool,
        moves: Bool,
        myLAN: [MeshIP]
    ) -> Bool {
        guard ap.port != 0 else { return false }
        let ip = ap.ip
        if ip.isLoopback || ip.isMulticast || ip.isLinkLocalUnicast
            || ip.isUnspecified || ip.isCloudMetadata {
            return false
        }
        if ip.isIPv6 {
            // Global unicast only (2000::/3); ULA/link-local dropped.
            let b0 = ip.bytes[ip.bytes.startIndex]
            return (b0 & 0xE0) == 0x20
        }
        if ip.isPubliclyReachable { return true }
        guard near, let v = ip.ipv4HostOrder else { return false }
        return myLAN.contains { lan in
            guard let lv = lan.ipv4HostOrder else { return false }
            return (v >> 8) == (lv >> 8)
        }
    }

    /// Interleaves candidate classes so stale IPv6 entries cannot
    /// crowd every reachable IPv4 target out of the dial list.
    static func rankCandidates(
        v6: [MeshAddrPort], pubV4: [MeshAddrPort],
        seenV4: [MeshAddrPort], lanV4: [MeshAddrPort],
        limit: Int = 6
    ) -> [MeshAddrPort] {
        var out: [MeshAddrPort] = []
        var seen = Set<MeshAddrPort>()
        let classes = [v6, pubV4, seenV4, lanV4]
        var idx = 0
        while out.count < limit {
            var progressed = false
            for cls in classes where idx < cls.count {
                progressed = true
                if seen.insert(cls[idx]).inserted {
                    out.append(cls[idx])
                    if out.count >= limit { break }
                }
            }
            if !progressed { break }
            idx += 1
        }
        return out
    }

    // MARK: DHT whereabouts freshness

    /// A found whereabouts word is trusted for at most this long;
    /// after that the peer may have moved and DHT must be asked again
    /// (previously one stale find locked rendezvous forever).
    static let dhtFoundMaxAge: TimeInterval = 1800.0

    static func dhtFoundFresh(when: Date, now: Date) -> Bool {
        let age = now.timeIntervalSince(when)
        // Future-dated words (clock skew / forgery within the pairwise
        // key) get a small allowance, not indefinite trust.
        return age >= -300.0 && age <= dhtFoundMaxAge
    }

    /// Next talk half, never equal to the one it replaces (a rotation
    /// that redraws the same value leaves the peer's overHalf blocking
    /// the talk it was meant to unblock).
    static func nextHalf(excluding old: UInt32?) -> UInt32 {
        var h = UInt32.random(in: 1...UInt32.max)
        while h == old {
            h = UInt32.random(in: 1...UInt32.max)
        }
        return h
    }
}

/// Live Mesh runtime for a single network (`MeshDir` + `MeshMap` + `MeshDoor` + `MeshDHTNode` + Talks + Via Relay).
///
/// **iOS 50 MiB Jetsam Discipline (`#if os(iOS)`)**:
/// - Lazy per-peer `StreamConn` allocation: gossip runs on lightweight `TsubasaLink` (~20 KiB),
///   and a `StreamConn` talk is allocated ONLY when traffic opens or arrives;
/// - Non-exit talks cap windows at `1 MiB connWindow / 512 KiB streamWindow / 4096 maxRecvSpan / 128 maxRecvSets`;
/// - Idle non-exit talks with 0 open streams are automatically reaped after 60s.
public final class MeshRuntime: @unchecked Sendable {
    public static let meshCaps: UInt64 =
        TsubasaCrypto.capPQ
        | TsubasaCrypto.capStream
        | TsubasaCrypto.capDatagram
        | TsubasaCrypto.cap310
        | TsubasaCrypto.cap312
        | TsubasaCrypto.capWaits
        | TsubasaCrypto.capDatagramPacket
        | TsubasaCrypto.capAnyCut
        | TsubasaCrypto.capProbed
        // Mesh talks ride the same TsubasaLink gather/told as the tunnel,
        // so FieldBrief is read and written there too.
        | TsubasaCrypto.capBrief

    #if os(iOS)
    public static let nonExitConnWindow: UInt64 = 1 << 20    // 1 MiB
    public static let nonExitStreamWindow: UInt64 = 512 << 10 // 512 KiB
    public static let nonExitMaxRecvSpan: Int = 4096
    public static let nonExitMaxRecvSets: Int = 128
    public static let nonExitSendBuffer: Int = 256 << 10
    public static let nonExitDatagramBytes: Int = 128 << 10
    public static let idleTalkReapSeconds: TimeInterval = 60.0
    #else
    public static let nonExitConnWindow: UInt64 = 16 << 20
    public static let nonExitStreamWindow: UInt64 = 8 << 20
    public static let nonExitMaxRecvSpan: Int = 65536
    public static let nonExitMaxRecvSets: Int = 1024
    public static let nonExitSendBuffer: Int = 2 << 20
    public static let nonExitDatagramBytes: Int = 2 << 20
    public static let idleTalkReapSeconds: TimeInterval = 300.0
    #endif

    private final class PeerSession: @unchecked Sendable {
        let peerID: MeshID
        let psk: Data
        let mine: Bool
        let link: TsubasaLink
        let shaper: any WireShaper
        let relayBy: MeshID?
        let createdAt: Date = MeshClock.now()
        var isDirect: Bool { relayBy == nil }

        /// Mutable session state is touched from ioQueue, StreamConn
        /// send queues and caller threads (openStream/snapshot); guard
        /// it with its own lock instead of relying on "mostly ioQueue"
        /// (Swift data race / torn Date reads). Lock order: stateLock
        /// may be held while taking this lock; never the reverse —
        /// each accessor is a single get/set.
        private struct Mutable {
            var remoteAddr: MeshAddrPort?
            var lastRX: Date = MeshClock.now()
            var lastTX: Date = MeshClock.now()
            var peerHaveDigest: MeshDigest?
            var peerHalf: UInt32 = 0
            var peerHasSaidHave: Bool = false
            var lastKnockAt: Date = Date(timeIntervalSince1970: 0)
            var firstAnomalyAskAt: Date?
            var lastAnomalyAskAt: Date?
            var lastAskAt: Date?
        }
        private let mutableLock: OSAllocatedUnfairLock<Mutable>

        var remoteAddr: MeshAddrPort? {
            get { mutableLock.withLock { $0.remoteAddr } }
            set { mutableLock.withLock { $0.remoteAddr = newValue } }
        }
        var lastRX: Date {
            get { mutableLock.withLock { $0.lastRX } }
            set { mutableLock.withLock { $0.lastRX = newValue } }
        }
        var lastTX: Date {
            get { mutableLock.withLock { $0.lastTX } }
            set { mutableLock.withLock { $0.lastTX = newValue } }
        }
        var peerHaveDigest: MeshDigest? {
            get { mutableLock.withLock { $0.peerHaveDigest } }
            set { mutableLock.withLock { $0.peerHaveDigest = newValue } }
        }
        var peerHalf: UInt32 {
            get { mutableLock.withLock { $0.peerHalf } }
            set { mutableLock.withLock { $0.peerHalf = newValue } }
        }
        var peerHasSaidHave: Bool {
            get { mutableLock.withLock { $0.peerHasSaidHave } }
            set { mutableLock.withLock { $0.peerHasSaidHave = newValue } }
        }
        var lastKnockAt: Date {
            get { mutableLock.withLock { $0.lastKnockAt } }
            set { mutableLock.withLock { $0.lastKnockAt = newValue } }
        }
        var firstAnomalyAskAt: Date? {
            get { mutableLock.withLock { $0.firstAnomalyAskAt } }
            set { mutableLock.withLock { $0.firstAnomalyAskAt = newValue } }
        }
        var lastAnomalyAskAt: Date? {
            get { mutableLock.withLock { $0.lastAnomalyAskAt } }
            set { mutableLock.withLock { $0.lastAnomalyAskAt = newValue } }
        }
        var lastAskAt: Date? {
            get { mutableLock.withLock { $0.lastAskAt } }
            set { mutableLock.withLock { $0.lastAskAt = newValue } }
        }

        private let livenessLock = OSAllocatedUnfairLock<Date?>(initialState: nil)
        private let decodeFailureLock = OSAllocatedUnfairLock(initialState: MeshDecodeFailureTracker())
        private let pqTickLock = OSAllocatedUnfairLock<Date?>(initialState: nil)

        /// Consecutive *auth* failures on this session (see
        /// `MeshDecodeFailureTracker`). Returns the tracker snapshot
        /// and whether retirement is due.
        func noteDecodeFailure(_ kind: MeshDecodeFailureKind) -> (tracker: MeshDecodeFailureTracker, shouldRetire: Bool) {
            decodeFailureLock.withLock { tracker in
                let retire = tracker.noteFailure(kind)
                return (tracker, retire)
            }
        }

        func noteDecodeSuccess() {
            decodeFailureLock.withLock { $0.noteSuccess() }
        }

        func claimPQTick(now: Date = MeshClock.now()) -> Bool {
            let rtt = max(link.minRTTSeconds(), link.handshakeRTTSeconds())
            return pqTickLock.withLock { last in
                guard MeshPQRecovery.shouldTick(lastTickAt: last, now: now, rttSeconds: rtt) else { return false }
                last = now
                return true
            }
        }

        func markTX(now: Date = MeshClock.now()) {
            livenessLock.withLock { st in
                if st == nil { st = now }
            }
        }

        func markRX() {
            livenessLock.withLock { $0 = nil }
        }

        func unansweredDuration(now: Date = MeshClock.now()) -> TimeInterval? {
            livenessLock.withLock { st in
                st.map { now.timeIntervalSince($0) }
            }
        }

        init(peerID: MeshID, psk: Data, mine: Bool, link: TsubasaLink, shaper: any WireShaper, remoteAddr: MeshAddrPort?, relayBy: MeshID?) {
            self.peerID = peerID
            self.psk = psk
            self.mine = mine
            self.link = link
            self.shaper = shaper
            self.relayBy = relayBy
            var m = Mutable()
            m.remoteAddr = remoteAddr
            self.mutableLock = OSAllocatedUnfairLock(initialState: m)
        }
    }

    private final class PendingDial: @unchecked Sendable {
        let peerID: MeshID
        let psk: Data
        let obfs: Obfuscator
        let initiator: TsubasaInitiator
        let targetAddr: MeshAddrPort?
        let relayBy: MeshID?
        /// The exact hello datagram (bare, pre-obfs) so retries resend
        /// the SAME handshake instead of minting a new initiator that
        /// invalidates the reply already in flight.
        let hello: Data
        let startedAt: Date = MeshClock.now()
        private let sentLock = OSAllocatedUnfairLock<Date>(initialState: Date(timeIntervalSince1970: 0))
        var lastSentAt: Date {
            get { sentLock.withLock { $0 } }
            set { sentLock.withLock { $0 = newValue } }
        }

        init(peerID: MeshID, psk: Data, obfs: Obfuscator, initiator: TsubasaInitiator, targetAddr: MeshAddrPort?, relayBy: MeshID?, hello: Data) {
            self.peerID = peerID
            self.psk = psk
            self.obfs = obfs
            self.initiator = initiator
            self.targetAddr = targetAddr
            self.relayBy = relayBy
            self.hello = hello
        }
    }

    private final class TalkBox: @unchecked Sendable {
        let peerID: MeshID
        let token: UInt32
        let isClient: Bool
        let isBeside: Bool
        let isExitBudget: Bool
        let relayBy: MeshID?
        let conn: StreamConn
        private struct Mutable {
            var peerHalf: UInt32
            var lastActiveAt: Date = MeshClock.now()
            var openStreamCount: Int = 0
        }
        private let mutableLock: OSAllocatedUnfairLock<Mutable>
        var peerHalf: UInt32 {
            get { mutableLock.withLock { $0.peerHalf } }
            set { mutableLock.withLock { $0.peerHalf = newValue } }
        }
        var lastActiveAt: Date {
            get { mutableLock.withLock { $0.lastActiveAt } }
            set { mutableLock.withLock { $0.lastActiveAt = newValue } }
        }
        var openStreamCount: Int {
            get { mutableLock.withLock { $0.openStreamCount } }
            set { mutableLock.withLock { $0.openStreamCount = newValue } }
        }
        func noteStreamOpened(now: Date = MeshClock.now()) {
            mutableLock.withLock { st in
                st.lastActiveAt = now
                st.openStreamCount += 1
            }
        }

        init(peerID: MeshID, token: UInt32, isClient: Bool, isBeside: Bool, isExitBudget: Bool, relayBy: MeshID? = nil, conn: StreamConn, peerHalf: UInt32) {
            self.peerID = peerID
            self.token = token
            self.isClient = isClient
            self.isBeside = isBeside
            self.isExitBudget = isExitBudget
            self.relayBy = relayBy
            self.conn = conn
            self.mutableLock = OSAllocatedUnfairLock(initialState: Mutable(peerHalf: peerHalf))
        }
    }

    private final class WholeStreamBox: @unchecked Sendable {
        let lock = OSAllocatedUnfairLock(initialState: WholeState())
        struct WholeState {
            var stream: TsubasaStream? = nil
            var opening: Bool = false
            var closed: Bool = false
            var pending: [Data] = []
            var seq: UInt8 = 0
            var lastActive: Date = MeshClock.now()
            var attached: Bool = false
        }
    }

    private struct TalkKey: Hashable {
        let peerID: MeshID
        let token: UInt32
    }

    private struct DialKey: Hashable {
        let peerID: MeshID
        let isRelay: Bool
        let target: MeshAddrPort?
        let relayBy: MeshID?

        init(peerID: MeshID, isRelay: Bool, target: MeshAddrPort? = nil, relayBy: MeshID? = nil) {
            self.peerID = peerID
            self.isRelay = isRelay
            self.target = target
            self.relayBy = relayBy
        }
    }

    private struct State {
        var running: Bool = false
        var map: MeshMap
        var sessionsBySID: [UInt32: PeerSession] = [:]
        var peerSessions: [MeshID: [PeerSession]] = [:]
        var pendingDials: [DialKey: PendingDial] = [:]
        var peerLastDeadAt: [MeshID: Date] = [:]
        var responders: [MeshID: (psk: Data, obfs: Obfuscator, short: ShortObfuscator, resp: TsubasaResponder)] = [:]
        var halves: [MeshID: UInt32] = [:]
        var talks: [MeshID: TalkBox] = [:]
        var besideTalks: [TalkKey: TalkBox] = [:]
        var wholeStreams: [MeshID: WholeStreamBox] = [:]
        var seenReflexive: [MeshID: MeshAddrPort] = [:]
        var lastAdvertisedPlaces: [MeshPlace] = []
        var lastLocalAddrScan: Date = Date(timeIntervalSince1970: 0)
        var lastLocalPort: UInt16 = 0
        var dhtSeen: MeshAddrPort?
        var dhtFound: [MeshID: MeshWhereabouts] = [:]
        var lastDHTSearch: [MeshID: Date] = [:]
        var lastDHTPublish: [MeshID: Date] = [:]
        var lastKeepDigest: MeshDigest = .zero
        var lastKeepSigned: Int = 0
        var keepDueAt: Date?
        var findEnabled: Bool = true
        var activeExitPeerID: MeshID?
        var activeExitRelayID: MeshID?
        /// Rule-selected lane exits (Lanes): additional exit peers kept warm in
        /// parallel with the single default `activeExit`. `laneExitRelays` maps
        /// a lane peer to its forced relay (entry) when the lane spec is
        /// `ENTRY>NAME`; a bare `NAME` lane has no entry here and dials direct.
        var laneExitPeers: Set<MeshID> = []
        var laneExitRelays: [MeshID: MeshID] = [:]

        /// Default exit or any lane exit: full talk budget, no idle talk reap.
        func isExitPeer(_ pid: MeshID) -> Bool {
            pid == activeExitPeerID || laneExitPeers.contains(pid)
        }

        /// Forced relay (entry) IDs whose relayed session to `pid` must be kept
        /// alongside any direct session: the default exit's relay plus the
        /// lane relay when both target the same peer via different entries.
        func forcedRelayIDs(for pid: MeshID) -> Set<MeshID> {
            var out: Set<MeshID> = []
            if pid == activeExitPeerID, let r = activeExitRelayID { out.insert(r) }
            if let r = laneExitRelays[pid] { out.insert(r) }
            return out
        }

        func isForcedRelaySession(_ pid: MeshID, relayBy: MeshID?) -> Bool {
            guard let relayBy else { return false }
            return forcedRelayIDs(for: pid).contains(relayBy)
        }
        var handedOnBytes: UInt64 = 0
        var mapSent: UInt64 = 0
        var adapterIP: MeshIP = MeshIP(v4: 10, 9, 0, 2)
        var sleepStartedAt: Date? = nil
        var lastStaleFarewellAt: [UInt32: Date] = [:]
        var lastAnyPeerRXAt: Date = MeshClock.now()
        var lastDoorRecoveryAt: Date = Date(timeIntervalSince1970: 0)
        var silentDoorRecoveryCount: Int = 0
        var lastDecodeErrorLogAt: Date = Date(timeIntervalSince1970: 0)
        var overHalf: [MeshID: UInt32] = [:]
        /// Build 103 spoken-session record (official `neighbour.at`/`since`):
        /// which session both ends speak on and since when, per peer. Drives
        /// talk astray/ping on change, `other()` and `doubt()`.
        var spokenSID: [MeshID: UInt32] = [:]
        var spokenSince: [MeshID: Date] = [:]
        /// Last peer record version doubt-asked about (official `asked`).
        var doubtAskedVersion: [MeshID: UInt32] = [:]
        /// Build 103 log counters per peer: haves received, keepOvers sent
        /// (per session event, however many paths) and received.
        var haveRxCount: [MeshID: Int] = [:]
        var keepOverTxCount: [MeshID: Int] = [:]
        var keepOverRxCount: [MeshID: Int] = [:]
        /// A fast pqDrive wakeup is already scheduled (Build 103).
        var pqDriveScheduled: Bool = false
        /// The peer's talk half as last said on the spoken (best) session
        /// (official `talksOn(with:theirs:)`): a half belongs to the peer
        /// incarnation, not to whichever session happened to carry a have.
        var peerHalves: [MeshID: UInt32] = [:]
        var lastTalkDropLogAt: Date = Date(timeIntervalSince1970: 0)
        /// P0 (Build 104): each peer's certificate as last seen (official
        /// `Mesh.may`), so `rebuildPeerKeys` can tell when a peer may have
        /// less here than it did and forget its talks (`lessens`).
        var mayCerts: [MeshID: MeshCert] = [:]
        /// Offline/stopped-peer dial backoff (see dialBackoff).
        var peerDialFailures: [MeshID: Int] = [:]
        var peerNextDialAt: [MeshID: Date] = [:]
        /// Since when a peer has had no session (non-maker fallback).
        var peerWithoutSessionSince: [MeshID: Date] = [:]
        /// Build 114: last direct-dial attempt per peer while a relay
        /// session is fresh (official redial is one client per peer;
        /// dialling every candidate every tick stormed sessions).
        var peerLastDirectDialAt: [MeshID: Date] = [:]
        /// Build 114: mesh log rate-limit windows key -> (start, shown, suppressed).
        var meshLogWindows: [String: (start: Date, shown: Int, suppressed: Int)] = [:]
        /// Peers present only as `outs` (revoked/ended): they may be
        /// told the map, but may not use talk/via business paths.
        var outPeerIDs: Set<MeshID> = []
        /// Demux fast path: last authenticated source -> session SID.
        var demuxSourceSID: [MeshAddrPort: UInt32] = [:]
        /// Unauthenticated demux budget window (flood guard).
        var demuxWindowStart: Date = Date(timeIntervalSince1970: 0)
        var demuxWindowCount: Int = 0
        /// Via-forward rate window per source peer: (start, packets, bytes).
        var viaForwardWindow: [MeshID: (start: Date, packets: Int, bytes: Int)] = [:]
        var pqDriveScheduledAt: Date?
        var dhtInFlight: Set<MeshID> = []
        var lastAdvertisedChangeAt: Date = Date(timeIntervalSince1970: 0)
        var pendingAdvertisedPlaces: [MeshPlace]? = nil
        var pendingAdvertisedSince: Date = Date(timeIntervalSince1970: 0)
    }

    public let dir: MeshDir
    public let runsName: String
    private let stateLock: OSAllocatedUnfairLock<State>
    private let ioQueue = DispatchQueue(label: "com.yamabiko.mesh.io", qos: .userInitiated)
    private let dhtQueue = DispatchQueue(label: "com.yamabiko.mesh.dht", qos: .utility)
    private let acceptQueue = DispatchQueue(label: "com.yamabiko.mesh.accept", qos: .utility, attributes: .concurrent)
    /// Assigned once in `init` before the runtime is published; never reassigned.
    private var door: MeshDoor!
    /// `tickTimer`/`dhtNode` are touched from caller threads (`start`/`stop`),
    /// `ioQueue` (sleep/wake, door datagrams) and `dhtQueue` (node creation),
    /// so the references themselves are lock-guarded. Slow work (DHT bootstrap,
    /// timer creation) stays outside the lock.
    private struct Lifecycle {
        var tickTimer: DispatchSourceTimer?
        var dhtNode: MeshDHTNode?
    }
    private let lifecycleLock = OSAllocatedUnfairLock(initialState: Lifecycle())
    private let thingsFinder = MeshThingsFinder()
    private let onMapChanged: (@Sendable () -> Void)?
    private let onWholePacket: (@Sendable (Data) -> Void)?
    private let localKeeperHandler: (@Sendable (_ method: String, _ path: String, _ body: Data) -> (Int, Data))?
    private let bindInterfaceIndex: (@Sendable () -> UInt32?)?
    private let canUseDHTNow: (@Sendable () -> Bool)?
    private let logger: (@Sendable (String) -> Void)?
    private let advertiseSeen: Bool

    public init(
        dir: MeshDir,
        map: MeshMap,
        runsName: String = "yamabiko 314.67",
        findEnabled: Bool = true,
        advertiseSeen: Bool = true,
        bindInterfaceIndex: (@Sendable () -> UInt32?)? = nil,
        canUseDHTNow: (@Sendable () -> Bool)? = nil,
        localKeeperHandler: (@Sendable (_ method: String, _ path: String, _ body: Data) -> (Int, Data))? = nil,
        onWholePacket: (@Sendable (Data) -> Void)? = nil,
        logger: (@Sendable (String) -> Void)? = nil,
        onMapChanged: (@Sendable () -> Void)? = nil
    ) {
        self.dir = dir
        self.runsName = runsName
        self.advertiseSeen = advertiseSeen
        self.bindInterfaceIndex = bindInterfaceIndex
        self.canUseDHTNow = canUseDHTNow
        self.localKeeperHandler = localKeeperHandler
        self.onWholePacket = onWholePacket
        self.logger = logger
        self.onMapChanged = onMapChanged

        map.setFinds(findEnabled)
        map.setRuns(runsName, now: MeshClock.now())
        var initial = State(map: map)
        initial.findEnabled = findEnabled
        initial.lastKeepDigest = map.digest
        initial.lastKeepSigned = map.signed
        self.stateLock = OSAllocatedUnfairLock(initialState: initial)

        self.door = MeshDoor(queue: ioQueue, bindInterfaceIndex: bindInterfaceIndex) { [weak self] pkt, from in
            self?.handleDoorDatagram(pkt, from: from)
        }
    }

    public func setAdapterIP(_ ip: MeshIP) {
        stateLock.withLock { $0.adapterIP = ip }
    }

    public func setFindEnabled(_ enabled: Bool) {
        stateLock.withLock { st in
            st.findEnabled = enabled
            st.map.setFinds(enabled)
        }
    }

    public func setTakenCallback(_ fn: ((MeshIP, MeshID) -> Bool)?) {
        stateLock.withLock { $0.map.setTaken(fn) }
    }

    /// Starts the Mesh runtime (opens lazy door only when peers exist, starts 500ms maintenance loop).
    public func start(bindPort: UInt16 = 0) throws {
        let shouldStart = stateLock.withLock { st -> Bool in
            if st.running { return false }
            st.running = true
            return true
        }
        guard shouldStart else { return }
        // A stopped runtime can start again: its door was closed by
        // stop() and used to stay closed (ensureOpen threw forever).
        if door.isClosed { door.reopen() }
        rebuildPeerKeys()
        let needDoorNow = stateLock.withLock { st -> Bool in
            let now = MeshClock.now()
            let nodes = st.map.allNodes()
            let hasInv = !st.map.invitations(now: now).isEmpty
            let hasAt = !(st.map.node(st.map.selfID)?.cert.at.isEmpty ?? true)
            return nodes.count > 1 || !st.map.isIn || hasInv || hasAt || bindPort > 0
        }
        if needDoorNow {
            _ = try? door.ensureOpen(port: bindPort)
        }

        armMaintenanceTimer()
    }

    private func armMaintenanceTimer() {
        lifecycleLock.withLock { cur -> DispatchSourceTimer? in
            let old = cur.tickTimer
            cur.tickTimer = nil
            return old
        }?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: ioQueue)
        // Keepalive/dial work is due in whole seconds. A 2 Hz unconditional tick kept the
        // extension awake in the background and amplified digest/topology chatter; 1 Hz is
        // ample for mesh maintenance and still retires idle talks promptly.
        timer.schedule(deadline: .now() + .milliseconds(100), repeating: .milliseconds(1000), leeway: .milliseconds(100))
        timer.setEventHandler { [weak self] in
            self?.maintenanceTick()
        }
        lifecycleLock.withLock { $0.tickTimer = timer }
        timer.resume()
    }

    /// Pauses maintenance during Apple NE device sleep without tearing down the mesh graph.
    /// On wake, rebinds the UDP door after longer sleeps, probes active sessions, retires
    /// stale/closed talks with `fGone` + half rotation, and calls `astray()` on live talks.
    public func setDeviceSleeping(_ sleeping: Bool) {
        ioQueue.async { [weak self] in
            guard let self else { return }
            let running = self.stateLock.withLock { $0.running }
            guard running else { return }
            if sleeping {
                self.stateLock.withLock { $0.sleepStartedAt = MeshClock.now() }
                self.lifecycleLock.withLock { cur -> DispatchSourceTimer? in
                    let old = cur.tickTimer
                    cur.tickTimer = nil
                    return old
                }?.cancel()
            } else if self.lifecycleLock.withLock({ $0.tickTimer == nil }) {
                let now = MeshClock.now()
                let sleepDur = self.stateLock.withLock { st -> TimeInterval in
                    let dur = st.sleepStartedAt.map { now.timeIntervalSince($0) } ?? 0
                    st.sleepStartedAt = nil
                    return dur
                }
                if sleepDur >= 15.0 {
                    self.door.rebindAfterNetworkChange(bindInterface: true)
                }
                let (toSend, talksToClose, talksToWake) = self.stateLock.withLock { st -> ([(Data, PeerSession)], [TalkBox], [TalkBox]) in
                    var sendQueue: [(Data, PeerSession)] = []
                    var closeQueue: [TalkBox] = []
                    var wakeQueue: [TalkBox] = []

                    if sleepDur >= 15.0 {
                        st.seenReflexive.removeAll()
                        st.pendingDials.removeAll()
                        st.lastAnyPeerRXAt = now
                        st.silentDoorRecoveryCount = 0
                        st.lastLocalAddrScan = Date(timeIntervalSince1970: 0)
                        st.lastLocalPort = 0
                        self.refreshLocalReachedLocked(&st, now: now, force: true)
                        // Do NOT retire sessions for rx age here: sleep
                        // duration is not evidence the peer died. The ask
                        // round below + ask-before-prune policy prove
                        // liveness; retiring everything on wake forced a
                        // full re-handshake/talk-astray storm after every
                        // long sleep. Anomaly bookkeeping restarts so the
                        // prune hard cap measures asked-and-unanswered
                        // time from wake, not sleep.
                        for list in st.peerSessions.values {
                            for s in list {
                                s.firstAnomalyAskAt = nil
                                s.lastAnomalyAskAt = nil
                            }
                        }
                    }

                    for (_, list) in st.peerSessions {
                        for s in list where !s.link.isSilent {
                            // Build 103: ask() already covers every open
                            // path; the extra path-0 keepalive was redundant.
                            for wire in s.link.ask() {
                                sendQueue.append((wire, s))
                            }
                        }
                    }

                    let fwPkt = StreamConn.farewell()
                    for (pid, tb) in st.talks {
                        if tb.conn.isClosed {
                            var wires: [(PeerSession, Data)] = []
                            closeQueue.append(contentsOf: self.talkEndedLocked(&st, for: pid, wires: &wires))
                            for (sess, wire) in wires { sendQueue.append((wire, sess)) }
                        } else if (st.peerSessions[pid] ?? []).isEmpty {
                            continue
                        } else if tb.conn.openStreamCount > 0 {
                            wakeQueue.append(tb)
                        } else {
                            if sleepDur >= 15.0 {
                                tb.conn.rest()
                            }
                            wakeQueue.append(tb)
                        }
                    }

                    for (tk, tb) in st.besideTalks {
                        if tb.conn.isClosed {
                            st.besideTalks.removeValue(forKey: tk)
                            closeQueue.append(tb)
                            if let sess = self.bestSessionLocked(&st, for: tb.peerID),
                               let wire = try? sess.link.encodeStream(token: tb.token, packet: fwPkt, filler: true) {
                                sendQueue.append((wire, sess))
                            }
                        } else if (st.peerSessions[tb.peerID] ?? []).isEmpty {
                            continue
                        } else if tb.conn.openStreamCount > 0 {
                            wakeQueue.append(tb)
                        } else {
                            if sleepDur >= 15.0 {
                                tb.conn.rest()
                            }
                            wakeQueue.append(tb)
                        }
                    }

                    return (sendQueue, closeQueue, wakeQueue)
                }
                for (wire, sess) in toSend {
                    self.sendSealed(wire, on: sess)
                }
                for tb in talksToClose {
                    tb.conn.close()
                }
                for tb in talksToWake {
                    tb.conn.astray()
                }
                self.maintenanceTick()
                self.armMaintenanceTimer()
            }
        }
    }

    public func stop() {
        let (talksToClose, besideToClose, wholeToClose, farewells, keepOvers, finalMap) = stateLock.withLock { st -> ([TalkBox], [TalkBox], [WholeStreamBox], [(PeerSession, Data)], [(PeerSession, Data)], MeshMap?) in
            guard st.running else { return ([], [], [], [], [], nil) }
            st.running = false
            let t1 = Array(st.talks.values)
            let t2 = Array(st.besideTalks.values)
            let ws = Array(st.wholeStreams.values)
            let fwPkt = StreamConn.farewell()
            var fwWires: [(PeerSession, Data)] = []
            for t in t1 + t2 {
                // Beside farewell rides its relay session, not whatever
                // happens to be best; main farewell the spoken session.
                guard let sess = bestSessionLocked(&st, for: t.peerID, preferredRelay: t.relayBy) else { continue }
                for _ in 0..<2 {
                    if let wire = try? sess.link.encodeStream(token: t.token, packet: fwPkt, filler: true) {
                        fwWires.append((sess, wire))
                    }
                }
            }
            var koWires: [(PeerSession, Data)] = []
            for (_, list) in st.peerSessions {
                for s in list {
                    // All paths, PQ-aware (single-path encodeKeepOver
                    // missed when path 0 was the dead one).
                    for wire in keepOverWiresLocked(&st, s, anew: false) {
                        koWires.append((s, wire))
                    }
                }
            }
            st.talks.removeAll()
            st.besideTalks.removeAll()
            st.wholeStreams.removeAll()
            st.sessionsBySID.removeAll()
            st.peerSessions.removeAll()
            st.pendingDials.removeAll()
            // The peer records our half as over on farewell; restarting
            // with the same half would be refused forever. Rotate all
            // halves and forget spoken/peer-half state.
            for pid in Array(st.halves.keys) {
                st.halves[pid] = MeshSessionPolicy.nextHalf(excluding: st.halves[pid])
            }
            st.spokenSID.removeAll()
            st.spokenSince.removeAll()
            st.peerHalves.removeAll()
            st.doubtAskedVersion.removeAll()
            st.pqDriveScheduled = false
            st.pqDriveScheduledAt = nil
            st.demuxSourceSID.removeAll()
            return (t1, t2, ws, fwWires, koWires, st.map)
        }
        lifecycleLock.withLock { cur -> DispatchSourceTimer? in
            let old = cur.tickTimer
            cur.tickTimer = nil
            return old
        }?.cancel()
        for (sess, wire) in farewells {
            sendSealed(wire, on: sess)
        }
        for (sess, wire) in keepOvers {
            sendSealed(wire, on: sess)
        }
        for t in talksToClose { t.conn.close() }
        for t in besideToClose { t.conn.close() }
        for box in wholeToClose {
            let s = box.lock.withLock { st -> TsubasaStream? in
                st.closed = true
                st.pending.removeAll()
                let cur = st.stream
                st.stream = nil
                return cur
            }
            s?.close()
        }
        if let dhtNode = lifecycleLock.withLock({ $0.dhtNode }) {
            dir.keepTable(dhtNode.knownNodes())
        }
        door.close()
        if let finalMap {
            try? dir.keep(finalMap)
        }
    }

    public func handleNetworkPathChange() {
        ioQueue.async { [weak self] in
            guard let self else { return }
            self.door.rebindAfterNetworkChange(bindInterface: true)
            // P0 (Build 104): collect the ask wires under the lock and send
            // after unlocking. Sending inside `stateLock` self-deadlocked
            // whenever a relay session existed: sendSealed -> sendVia
            // re-enters the non-reentrant stateLock to find the relay's
            // direct session. Wi-Fi<->cellular switches hit this in the
            // forced-relay/lane configuration every time.
            let asks: [(Data, PeerSession)] = self.stateLock.withLock { st in
                st.seenReflexive.removeAll()
                st.lastDHTSearch.removeAll()
                st.lastLocalAddrScan = Date(timeIntervalSince1970: 0)
                st.lastLocalPort = 0
                st.lastAnyPeerRXAt = MeshClock.now()
                st.silentDoorRecoveryCount = 0
                self.refreshLocalReachedLocked(&st, now: MeshClock.now(), force: true)
                // Mark inbound sessions stale and re-initiate outbound dials
                var wires: [(Data, PeerSession)] = []
                for (_, list) in st.peerSessions {
                    for s in list {
                        for wire in s.link.ask() {
                            wires.append((wire, s))
                        }
                    }
                }
                return wires
            }
            for (wire, sess) in asks {
                self.sendSealed(wire, on: sess)
            }
            self.maintenanceTick()
        }
    }

    /// Forces a clean in-place Mesh reconnect: rebinds the UDP door socket, retires all
    /// sessions and talks with `fGone`, rotates talk halves, refreshes advertised addresses,
    /// and immediately re-dials all peers without tearing down the parent VPN tunnel.
    public func forceReconnectAll() {
        ioQueue.async { [weak self] in
            guard let self else { return }
            let running = self.stateLock.withLock { $0.running }
            guard running else { return }
            self.door.rebindAfterNetworkChange(bindInterface: true)
            let now = MeshClock.now()
            let (farewells, keepOvers, talksToClose) = self.stateLock.withLock { st -> ([(PeerSession, Data)], [(PeerSession, Data)], [TalkBox]) in
                let t1 = Array(st.talks.values)
                let t2 = Array(st.besideTalks.values)
                let fwPkt = StreamConn.farewell()
                var fwWires: [(PeerSession, Data)] = []
                for t in t1 + t2 {
                    if let sess = self.bestSessionLocked(&st, for: t.peerID, preferredRelay: t.relayBy),
                       let wire = try? sess.link.encodeStream(token: t.token, packet: fwPkt, filler: true) {
                        fwWires.append((sess, wire))
                    }
                }
                var koWires: [(PeerSession, Data)] = []
                for (_, list) in st.peerSessions {
                    for s in list {
                        for wire in self.keepOverWiresLocked(&st, s, anew: false) {
                            koWires.append((s, wire))
                        }
                    }
                }
                st.talks.removeAll()
                st.besideTalks.removeAll()
                st.overHalf.removeAll()
                // Rotate the half for EVERY peer we have state for, not
                // only those with a live session: a talk-only peer's
                // peer recorded our old half as over on farewell, and
                // re-saying the same half was refused permanently.
                var rotateIDs = Set(st.halves.keys)
                rotateIDs.formUnion(st.peerSessions.keys)
                rotateIDs.formUnion(st.peerHalves.keys)
                rotateIDs.formUnion(t1.map(\.peerID))
                rotateIDs.formUnion(t2.map(\.peerID))
                for pid in rotateIDs {
                    st.halves[pid] = MeshSessionPolicy.nextHalf(excluding: st.halves[pid])
                }
                for pid in st.peerSessions.keys {
                    st.map.down(pid, now: now)
                }
                st.spokenSID.removeAll()
                st.spokenSince.removeAll()
                st.peerHalves.removeAll()
                st.doubtAskedVersion.removeAll()
                st.peerDialFailures.removeAll()
                st.peerNextDialAt.removeAll()
                st.peerWithoutSessionSince.removeAll()
                st.demuxSourceSID.removeAll()
                st.peerSessions.removeAll()
                st.sessionsBySID.removeAll()
                st.pendingDials.removeAll()
                st.seenReflexive.removeAll()
                st.lastLocalAddrScan = Date(timeIntervalSince1970: 0)
                st.lastLocalPort = 0
                st.lastAnyPeerRXAt = now
                st.lastDoorRecoveryAt = now
                st.silentDoorRecoveryCount = 0
                self.refreshLocalReachedLocked(&st, now: now, force: true)
                return (fwWires, koWires, t1 + t2)
            }
            for (sess, wire) in farewells {
                self.sendSealed(wire, on: sess)
            }
            for (sess, wire) in keepOvers {
                self.sendSealed(wire, on: sess)
            }
            for tb in talksToClose {
                tb.conn.close()
            }
            self.maintenanceTick()
            self.onMapChanged?()
        }
    }

    public var doorPort: UInt16 { door.localPort }

    @discardableResult
    public func ensureDoorOpen(port: UInt16 = 0) throws -> UInt16 {
        try door.ensureOpen(port: port)
    }

    // MARK: - Map Queries, Actions & Snapshots

    public func withMap<T>(_ body: (MeshMap) throws -> T) rethrows -> T {
        try stateLock.withLock { try body($0.map) }
    }

    public func doAsk(_ ask: MeshAsk) throws -> MeshAnswer {
        let ans = try stateLock.withLock { st -> MeshAnswer in
            st.map.setFinds(st.findEnabled)
            let out = try st.map.doAsk(ask, now: Date())
            try? dir.keep(st.map)
            return out
        }
        rebuildPeerKeys()
        ioQueue.async { [weak self] in self?.maintenanceTick() }
        onMapChanged?()
        return ans
    }

    public func resolveInsideIP(forHost host: String) -> MeshIP? {
        let lower = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let label: String
        if lower.hasSuffix(".internal") {
            label = String(lower.dropLast(".internal".count))
        } else if !lower.contains(".") {
            label = lower
        } else {
            return nil
        }
        guard !label.isEmpty else { return nil }
        return stateLock.withLock { st in
            guard let n = st.map.findNode(namedOrID: label) else { return nil }
            if n.id == st.map.selfID { return st.adapterIP }
            return n.inside
        }
    }

    public func peerForInsideIP(_ ip: MeshIP) -> (peerID: MeshID, behind: Bool)? {
        stateLock.withLock { st in
            let (ids, behind) = st.map.at(ip)
            guard !ids.isEmpty else { return nil }
            // Pick fastest online peer among candidates.
            var bestID = ids[0]
            var bestRTT = Int64.max
            for id in ids {
                if let s = bestSessionLocked(&st, for: id) {
                    let rtt = Int64(s.link.minRTTSeconds() * 1e9)
                    if rtt > 0 && rtt < bestRTT {
                        bestRTT = rtt
                        bestID = id
                    } else if bestRTT == Int64.max {
                        bestID = id
                    }
                }
            }
            return (bestID, behind)
        }
    }

    public func isStraight(peerID: MeshID) -> Bool {
        stateLock.withLock { st in
            (st.peerSessions[peerID] ?? []).contains { $0.isDirect }
        }
    }

    /// Selects an exit peer (`NAME.internal` or `BY>NAME.internal`), promoting its talk window budget on iOS.
    public func selectExit(targetName: String?, relayName: String?) throws {
        try stateLock.withLock { st in
            guard let targetName, !targetName.isEmpty else {
                st.activeExitPeerID = nil
                st.activeExitRelayID = nil
                return
            }
            guard let target = st.map.findNode(namedOrID: targetName) else {
                throw MeshError.noMachine(targetName)
            }
            guard target.cert.can.contains(.exit) && !target.cert.can.contains(.revoked) else {
                throw MeshError.notExit(target.cert.name)
            }
            guard st.map.has(of: target.id, kind: .outOfIt, what: "") else {
                throw MeshError.notPermitted("this node may not use \(target.cert.name) as an exit")
            }
            var relayID: MeshID? = nil
            if let relayName, !relayName.isEmpty {
                guard let rel = st.map.findNode(namedOrID: relayName) else {
                    throw MeshError.noMachine(relayName)
                }
                guard rel.cert.can.contains(.relay) && !rel.cert.can.contains(.revoked) else {
                    throw MeshError.notPermitted("\(rel.cert.name) is not a relay")
                }
                relayID = rel.id
            }
            st.activeExitPeerID = target.id
            st.activeExitRelayID = relayID
        }
        ioQueue.async { [weak self] in
            self?.maintenanceTick()
        }
    }

    /// Validates one exit selection against the current map (shared by the
    /// default exit and lane exits). Returns resolved IDs or throws.
    private func resolveExitLocked(_ st: State, targetName: String, relayName: String?) throws -> (target: MeshID, relay: MeshID?) {
        guard let target = st.map.findNode(namedOrID: targetName) else {
            throw MeshError.noMachine(targetName)
        }
        guard target.cert.can.contains(.exit) && !target.cert.can.contains(.revoked) else {
            throw MeshError.notExit(target.cert.name)
        }
        guard st.map.has(of: target.id, kind: .outOfIt, what: "") else {
            throw MeshError.notPermitted("this node may not use \(target.cert.name) as an exit")
        }
        var relayID: MeshID? = nil
        if let relayName, !relayName.isEmpty {
            guard let rel = st.map.findNode(namedOrID: relayName) else {
                throw MeshError.noMachine(relayName)
            }
            guard rel.cert.can.contains(.relay) && !rel.cert.can.contains(.revoked) else {
                throw MeshError.notPermitted("\(rel.cert.name) is not a relay")
            }
            relayID = rel.id
        }
        return (target.id, relayID)
    }

    /// Replaces the set of rule-selected lane exits kept warm in parallel with
    /// the default exit. Each lane gets the same session maintenance, forced
    /// relay (entry) session and talk budget as the default exit, so flows
    /// routed to different lanes egress concurrently via independent
    /// Mesh sessions (`ENTRY>EXIT` beside talks or direct main talks).
    /// Invalid lanes are skipped and returned as `(spec, error)` pairs rather
    /// than failing the whole set — one stale rule must not kill other lanes.
    @discardableResult
    public func setLaneExits(_ lanes: [(target: String, relay: String?)]) -> [(target: String, relay: String?, error: Error)] {
        var failures: [(target: String, relay: String?, error: Error)] = []
        stateLock.withLock { st in
            var peers: Set<MeshID> = []
            var relays: [MeshID: MeshID] = [:]
            for lane in lanes {
                do {
                    let resolved = try resolveExitLocked(st, targetName: lane.target, relayName: lane.relay)
                    peers.insert(resolved.target)
                    if let relay = resolved.relay { relays[resolved.target] = relay }
                } catch {
                    failures.append((lane.target, lane.relay, error))
                }
            }
            st.laneExitPeers = peers
            st.laneExitRelays = relays
        }
        ioQueue.async { [weak self] in
            self?.maintenanceTick()
        }
        return failures
    }

    /// Currently registered lane exits as canonical specs (`NAME` / `ENTRY>NAME`).
    public var laneExitSpecs: [String] {
        stateLock.withLock { st in
            let namesByID = Dictionary(uniqueKeysWithValues: st.map.allNodes().map { ($0.id, $0.cert.name) })
            return st.laneExitPeers.map { pid in
                let to = namesByID[pid] ?? pid.hexString
                if let relay = st.laneExitRelays[pid] {
                    return "\(namesByID[relay] ?? relay.hexString)>\(to)"
                }
                return to
            }.sorted()
        }
    }

    private func nudgePeerDial(_ peerID: MeshID) {
        // User traffic is waiting: clear dial backoff and let the
        // non-maker fallback fire now, but do NOT delete in-flight
        // handshakes (their replies were then unmatchable) and do not
        // mark the peer recently-dead.
        stateLock.withLock { st in
            st.peerDialFailures[peerID] = 0
            st.peerNextDialAt.removeValue(forKey: peerID)
            if st.peerWithoutSessionSince[peerID] == nil {
                st.peerWithoutSessionSince[peerID] = MeshClock.now().addingTimeInterval(-60)
            }
        }
        ioQueue.async { [weak self] in
            self?.maintenanceTick()
        }
    }

    /// Opens a bidirectional stream to peer `to` for target `what` (`:port`, `udp::port`, `host:port`, `tsubasa:`, `:`, `ip:`).
    public func openStream(to peerID: MeshID, what: String, viaRelay relayID: MeshID? = nil, timeoutSeconds: Double = 8.0) throws -> TsubasaStream {
        let deadline = MeshClock.now().addingTimeInterval(timeoutSeconds)
        var nudged = false
        while true {
            if let conn = getOrCreateTalk(for: peerID, viaRelay: relayID) {
                if let s = try? conn.open(addr: what) {
                    stateLock.withLock { st in
                        if let t = st.talks[peerID], t.conn === conn {
                            t.noteStreamOpened()
                        }
                    }
                    return s
                }
            } else if !nudged {
                nudged = true
                nudgePeerDial(peerID)
            }
            if MeshClock.now() >= deadline {
                throw StreamError.unavailable
            }
            Thread.sleep(forTimeInterval: 0.100)
        }
    }

    /// Sends a raw connectionless IPv4 packet (e.g. ICMP `ping`) to `peerID` over the cached `"ip:"` stream (`relay/adapter.go:sendWhole`).
    public func sendWholePacket(to peerID: MeshID, packet: Data) {
        guard packet.count >= 20, (packet[packet.startIndex] >> 4) == 4 else { return }
        let (adapterIP, meInside) = stateLock.withLock { ($0.adapterIP, $0.map.inside($0.map.selfID)) }
        var rewritten = packet
        let srcIP = MeshIP(bytes: Data(rewritten[(rewritten.startIndex + 12)..<(rewritten.startIndex + 16)]))
        if srcIP == adapterIP, let meInside {
            MeshWireHelpers.rewriteIPv4Address(in: &rewritten, offset: 12, newIP: meInside)
        }
        let finalPkt = rewritten

        let (box, shouldOpen): (WholeStreamBox, Bool) = stateLock.withLock { st in
            let b: WholeStreamBox
            if let existing = st.wholeStreams[peerID] {
                b = existing
            } else {
                b = WholeStreamBox()
                st.wholeStreams[peerID] = b
            }
            let openNow = b.lock.withLock { ws -> Bool in
                if ws.closed { return false }
                ws.lastActive = MeshClock.now()
                if ws.stream != nil { return false }
                if ws.pending.count >= 64 { ws.pending.removeFirst() }
                ws.pending.append(finalPkt)
                if ws.opening { return false }
                ws.opening = true
                return true
            }
            return (b, openNow)
        }

        if shouldOpen {
            acceptQueue.async { [weak self] in
                guard let self else { return }
                guard let stream = try? self.openStream(to: peerID, what: "ip:", timeoutSeconds: 8.0) else {
                    self.stateLock.withLock { st in
                        if st.wholeStreams[peerID] === box { st.wholeStreams.removeValue(forKey: peerID) }
                    }
                    box.lock.withLock { ws in
                        ws.opening = false
                        ws.closed = true
                        ws.pending.removeAll()
                    }
                    return
                }
                self.attachAndRunWholeStream(peerID: peerID, box: box, stream: stream)
            }
            return
        }

        let liveStream: (TsubasaStream, [Data])? = box.lock.withLock { ws in
            guard let s = ws.stream, !ws.closed else { return nil }
            ws.lastActive = MeshClock.now()
            guard let pieces = MeshDatagramCodec.encode(finalPkt, maxDatagram: 1000, nextSeq: &ws.seq) else { return nil }
            return (s, pieces)
        }
        if let (s, pieces) = liveStream {
            for piece in pieces {
                try? s.sendDatagram(piece)
            }
        }
    }

    private func attachAndRunWholeStream(peerID: MeshID, box: WholeStreamBox, stream: TsubasaStream) {
        // Claim the box: inbound + outbound whole streams racing used
        // to attach two reader loops to one box (duplicate delivery,
        // seq interleaving). The loser is closed.
        let claimed = box.lock.withLock { ws -> Bool in
            if ws.attached || ws.closed { return false }
            ws.attached = true
            return true
        }
        guard claimed else {
            stream.close()
            return
        }
        defer {
            box.lock.withLock { $0.attached = false }
        }
        let initialBatch: [Data] = box.lock.withLock { ws in
            ws.opening = false
            ws.stream = stream
            ws.lastActive = MeshClock.now()
            let queued = ws.pending
            ws.pending.removeAll()
            var encoded: [Data] = []
            for p in queued {
                if let pieces = MeshDatagramCodec.encode(p, maxDatagram: 1000, nextSeq: &ws.seq) {
                    encoded.append(contentsOf: pieces)
                }
            }
            return encoded
        }
        for piece in initialBatch {
            if (try? stream.sendDatagram(piece)) == nil { break }
        }

        var reasm = MeshDatagramCodec.Reassembler()
        while let raw = try? stream.readDatagram(timeoutSeconds: 120.0), !raw.isEmpty {
            box.lock.withLock { $0.lastActive = MeshClock.now() }
            if let pkt = reasm.push(raw) {
                deliverWholePacket(from: peerID, rawPacket: pkt)
            }
        }
        stream.close()
        box.lock.withLock { ws in
            if ws.stream === stream {
                ws.stream = nil
                ws.closed = true
            }
            ws.pending.removeAll()
        }
        stateLock.withLock { st in
            if st.wholeStreams[peerID] === box {
                st.wholeStreams.removeValue(forKey: peerID)
            }
        }
    }

    /// Fetches discovered services (`Things`) from peer `to` over the `:` stream.
    public func fetchThings(of peerID: MeshID, timeoutSeconds: Double = 6.0) throws -> [MeshThing] {
        let isSelf = stateLock.withLock { $0.map.selfID == peerID }
        if isSelf {
            let ip = stateLock.withLock { $0.adapterIP.description }
            return thingsFinder.discover(adapterIP: ip)
        }
        let s = try openStream(to: peerID, what: MeshHTTPClient.thingsAddr, timeoutSeconds: timeoutSeconds)
        defer { s.close() }
        var raw = Data()
        let deadline = MeshClock.now().addingTimeInterval(timeoutSeconds)
        while raw.count < (1 << 20) {
            let rem = deadline.timeIntervalSinceNow
            if rem <= 0 { break }
            do {
                let chunk = try s.read(maxBytes: 16384, timeoutSeconds: min(rem, 2.0))
                if chunk.isEmpty { break }
                raw.append(chunk)
            } catch {
                break
            }
        }
        return (try? JSONDecoder().decode([MeshThing].self, from: raw)) ?? []
    }

    /// Performs an HTTP/1.1 remote management request to peer `to` over `tsubasa:`.
    public func remoteRequest(
        to peerID: MeshID,
        method: String,
        path: String,
        body: Data? = nil,
        timeoutSeconds: Double = 15.0
    ) throws -> MeshHTTPResponse {
        try MeshHTTPClient.request(
            openStream: { what in try self.openStream(to: peerID, what: what, timeoutSeconds: 8.0) },
            method: method,
            path: path,
            body: body,
            timeoutSeconds: timeoutSeconds
        )
    }

    /// Builds a complete JSON-serializable snapshot of this Mesh network.
    public func snapshot(sharedID: String? = nil) -> MeshStatusSnapshot {
        stateLock.withLock { st in
            let now = Date() // invitation expiry display is wall-clock
            let m = st.map
            let me = m.node(m.selfID)
            let stateStr: String
            if m.isLate(now: now) {
                stateStr = "late"
            } else if !m.isIn {
                stateStr = "coming"
            } else if me?.cert.can.contains(.revoked) == true {
                stateStr = "out"
            } else {
                stateStr = "in"
            }

            let nodes = m.allNodes()
            var namesByID: [MeshID: String] = [:]
            for n in nodes { namesByID[n.id] = n.cert.name }

            var peerSnaps: [MeshPeerSnapshot] = []
            var insideCIDRs: [String] = []
            let iso = ISO8601DateFormatter()

            for n in nodes {
                let isSelf = (n.id == m.selfID)
                let activeSess = bestSessionLocked(&st, for: n.id)
                let online = isSelf || (activeSess != nil)
                let direct = isSelf || (activeSess?.isDirect ?? false)
                let viaRelayName: String? = activeSess?.relayBy.map { namesByID[$0] ?? $0.hexString }
                let rttMs: Double = {
                    if let s = activeSess {
                        let r = s.link.minRTTSeconds() * 1000.0
                        return r > 0 ? r : s.link.handshakeRTTSeconds() * 1000.0
                    }
                    return m.way(from: m.selfID, to: n.id)?.rttMs ?? 0
                }()
                let loss = activeSess?.link.inboundLoss() ?? m.way(from: m.selfID, to: n.id)?.loss ?? 0
                let linksSrc = isSelf ? m.currentLinks() : n.said.links
                let linkSnaps: [MeshLinkSnapshot] = linksSrc.map { l in
                    let byName = isSelf ? (bestSessionLocked(&st, for: l.to)?.relayBy.map { namesByID[$0] ?? $0.hexString }) : nil
                    return MeshLinkSnapshot(
                        to: l.to.hexString,
                        name: namesByID[l.to] ?? l.to.hexString,
                        rttMs: l.rttMs,
                        loss: l.loss,
                        rateMbps: l.rate * 8.0 / 1_000_000.0,
                        via: l.via,
                        by: byName
                    )
                }
                let onlyGivens = n.cert.only.map { MeshGiven(of: namesByID[$0.of] ?? $0.of.hexString, what: $0.what) }
                var atAll = n.cert.at.map(\.description)
                for p in n.said.at where !atAll.contains(p.addr.description) {
                    atAll.append(p.addr.description)
                }
                if !isSelf, let insideIP = n.inside, !n.cert.can.contains(.revoked) {
                    insideCIDRs.append("\(insideIP.description)/32")
                    for p in n.cert.behind {
                        insideCIDRs.append(p.description)
                    }
                }
                peerSnaps.append(MeshPeerSnapshot(
                    id: n.id.hexString,
                    name: n.cert.name,
                    can: n.cert.can.stringValue,
                    rank: n.cert.rank,
                    by: namesByID[n.cert.by] ?? (n.cert.by == .zero ? "owner" : n.cert.by.hexString),
                    inside: n.inside?.description ?? "",
                    behind: n.cert.behind.map(\.description),
                    signedAt: n.cert.at.map(\.description),
                    at: atAll,
                    runs: n.said.runs,
                    said: n.said.version,
                    online: online,
                    direct: direct,
                    viaRelay: viaRelayName,
                    rttMs: rttMs,
                    loss: loss,
                    guest: n.cert.isGuest,
                    only: onlyGivens,
                    links: linkSnaps,
                    isSelf: isSelf,
                    sharedID: sharedID
                ))
            }

            let invSnaps: [MeshInvitationSnapshot] = m.invitations(now: now).map { inv in
                MeshInvitationSnapshot(
                    id: inv.id.hexString,
                    can: inv.cert.can.stringValue,
                    until: iso.string(from: inv.cert.until),
                    guest: inv.cert.isGuest,
                    only: inv.cert.only.map { MeshGiven(of: namesByID[$0.of] ?? $0.of.hexString, what: $0.what) }
                )
            }

            let laneLabels: [String] = st.laneExitPeers.map { pid in
                let toName = namesByID[pid] ?? pid.hexString
                if let byID = st.laneExitRelays[pid] {
                    return "\(namesByID[byID] ?? byID.hexString)>\(toName).internal"
                }
                return "\(toName).internal"
            }.sorted()
            var exitLabel = ""
            if let exitID = st.activeExitPeerID {
                let toName = namesByID[exitID] ?? exitID.hexString
                if let byID = st.activeExitRelayID {
                    let byName = namesByID[byID] ?? byID.hexString
                    exitLabel = "\(byName)>\(toName).internal"
                } else {
                    exitLabel = "\(toName).internal"
                }
            }

            return MeshStatusSnapshot(
                state: stateStr,
                selfID: m.selfID.hexString,
                selfName: me?.cert.name ?? "",
                selfInside: me?.inside?.description ?? "",
                digest: m.digest.hexString,
                networkLine: m.network.lineString,
                findEnabled: st.findEnabled,
                activeExit: exitLabel,
                laneExits: laneLabels,
                handedOnBytes: st.handedOnBytes,
                mapSent: st.mapSent,
                nodes: peerSnaps,
                invitations: invSnaps,
                shared: [],
                insideCIDRs: Array(Set(insideCIDRs)).sorted()
            )
        }
    }

    // MARK: - Internal Peer Key Management & Maintenance Loop

    private func rebuildPeerKeys() {
        let (staleTalks, lessenedWires): ([TalkBox], [(PeerSession, Data)]) = stateLock.withLock { st in
            let now = MeshClock.now()
            let m = st.map
            var desired: [MeshID: Data] = [:]
            for n in m.allNodes() where n.id != m.selfID {
                if let psk = m.shared(with: n.id) { desired[n.id] = psk }
            }
            for inv in m.invitations(now: now) {
                if let psk = m.shared(with: inv.id) { desired[inv.id] = psk }
            }
            var outIDs: Set<MeshID> = []
            for (oid, psk) in m.outs(now: now) where desired[oid] == nil {
                desired[oid] = psk
                outIDs.insert(oid)
            }
            st.outPeerIDs = outIDs

            // Update responders map
            var nextResp: [MeshID: (psk: Data, obfs: Obfuscator, short: ShortObfuscator, resp: TsubasaResponder)] = [:]
            for (pid, psk) in desired {
                if let existing = st.responders[pid], existing.psk == psk {
                    nextResp[pid] = existing
                } else if let resp = try? TsubasaResponder(psk: psk, caps: Self.meshCaps) {
                    let obf = Obfuscator(psk: psk, mode: .plain)
                    nextResp[pid] = (psk, obf, obf.short(), resp)
                }
            }
            st.responders = nextResp

            // P0 (Build 104): official `lessens`. A peer whose certificate
            // now grants it less here than it did (lost open/leave/manage,
            // lost a grant naming us, gained revoked/invited), or that has
            // left the map entirely, has everything it has open over: main
            // and beside talks are forgotten and our half is redrawn, so
            // streams opened under the old rights cannot outlive the
            // downgrade. The new half is said on the spoken session so the
            // peer re-names its talk. First sight never lessens.
            var closedTalks: [TalkBox] = []
            var lessenedWires: [(PeerSession, Data)] = []
            var currentCerts: [MeshID: MeshCert] = [:]
            for n in m.allNodes() where n.id != m.selfID {
                currentCerts[n.id] = n.cert
            }
            for inv in m.invitations(now: now) {
                currentCerts[inv.id] = inv.cert
            }
            for (pid, was) in st.mayCerts {
                let lessened: Bool
                if let cur = currentCerts[pid] {
                    lessened = MeshSessionPolicy.lessened(was: was, now: cur, selfID: m.selfID)
                } else {
                    lessened = true // peer gone from the map entirely
                }
                guard lessened else { continue }
                closedTalks.append(contentsOf: forgetTalksLocked(&st, for: pid))
                st.halves.removeValue(forKey: pid)
                if let spoken = bestSessionLocked(&st, for: pid) {
                    let digest = m.digestFor(pid)
                    spoken.link.sayHave(digest: digest.raw, half: halfLocked(&st, for: pid))
                    for wire in spoken.link.tell() {
                        lessenedWires.append((spoken, wire))
                    }
                }
            }
            st.mayCerts = currentCerts

            // Drop sessions & pending dials whose PSK changed (e.g. invitation door.key -> permanent self.key after enter())
            // or whose peer was removed/unshared.
            for (pid, list) in st.peerSessions {
                let wantPSK = desired[pid]
                var kept: [PeerSession] = []
                for s in list {
                    if let wantPSK, s.psk == wantPSK {
                        kept.append(s)
                    } else {
                        st.sessionsBySID.removeValue(forKey: s.link.id)
                    }
                }
                if kept.isEmpty {
                    st.peerSessions.removeValue(forKey: pid)
                    // P0 (Build 104): beside talks go with the main talk
                    // when the peer's sessions are dropped (PSK change /
                    // removal); they used to survive and resume later.
                    closedTalks.append(contentsOf: forgetTalksLocked(&st, for: pid))
                    m.down(pid, now: now)
                } else if kept.count != list.count {
                    st.peerSessions[pid] = kept
                }
            }
            for (dk, pending) in st.pendingDials {
                if desired[dk.peerID] != pending.psk {
                    st.pendingDials.removeValue(forKey: dk)
                }
            }
            return (closedTalks, lessenedWires)
        }
        for (sess, wire) in lessenedWires {
            sendSealed(wire, on: sess)
        }
        for tb in staleTalks {
            tb.conn.close()
        }
    }

    private func flushDueMapsNow() {
        let now = MeshClock.now()
        let outWires: [(Data, PeerSession)] = stateLock.withLock { st in
            var wires: [(Data, PeerSession)] = []
            let dueOuts = st.map.due(now: now) { _ in FrameCodec.mapRoom }
            for out in dueOuts {
                let msgs = Self.unpackLengthPrefixed(out.msgs)
                if msgs.isEmpty { continue }
                // Best session may be PQ-pending (encodeMap throws
                // notReady) while another session is upgraded; try
                // every session, and if none can encode, deferDue so
                // the consumed sync is regenerated in ~1 s instead of
                // waiting out the neighbour backoff.
                var sent = false
                let ordered = (st.peerSessions[out.to] ?? []).sorted { a, b in
                    (a.link.isPQPending ? 1 : 0) < (b.link.isPQPending ? 1 : 0)
                }
                for s in ordered where !s.link.isSilent {
                    if let wire = try? s.link.encodeMap(msgs) {
                        wires.append((wire, s))
                        st.mapSent &+= 1
                        sent = true
                        break
                    }
                }
                if !sent {
                    st.map.deferDue(to: out.to, now: now)
                }
            }
            return wires
        }
        for (wire, sess) in outWires {
            sendSealed(wire, on: sess)
        }
    }

    /// Official `neighbour.best()` (`relay/mesh.go`): a session with a direct
    /// path outranks one without (+2), and of like ones the last made by the
    /// end whose it is to make wins (+1); ties go to the newest session
    /// (iteration is newest-first with a strict greater-than). Freshness and
    /// said-have deliberately carry no weight: both ends must pick the same
    /// spoken session from the same session set, or have/talk halves are
    /// said on a session the peer does not speak on and the talk token
    /// never lines up.
    static func sessionPreferenceScore(isDirect: Bool, matchesInitiator: Bool) -> Int {
        (isDirect ? 2 : 0) + (matchesInitiator ? 1 : 0)
    }

    /// What a closed main talk means for the halves (official `Mesh.ended`):
    /// ended there -> remember the peer half as over and let the sessions go,
    /// without rotating our half; ended here -> rotate our half and say it
    /// again, without marking the peer half over. Doing both (the old
    /// rotateClosedTalk) blocked receiveTalk for the peer's unchanged half
    /// forever and farewelled the peer's replacement talk.
    enum TalkEndedAction: Equatable {
        case peerHalfOver
        case rotateOwnHalf
    }

    static func talkEndedAction(endedThere: Bool) -> TalkEndedAction {
        endedThere ? .peerHalfOver : .rotateOwnHalf
    }

    /// Build 103: index of the best candidate — highest score, ties to the
    /// newest (`createdAt`, then later list position). Official `best()`
    /// gets newest-wins from `neighbour.on` append order iterated
    /// backwards; our list is NOT append-ordered (a completed direct
    /// session is prepended ahead of kept forced relays), so the tie-break
    /// is explicit here instead of relying on position alone.
    static func bestCandidateIndex(candidates: [(score: Int, createdAt: Date)]) -> Int? {
        bestCandidateIndex(candidates: candidates.map { (score: $0.score, createdAt: $0.createdAt, sid: UInt32(0)) })
    }

    /// Tie-break with cross-end determinism: sessions created within
    /// a second of each other are ordered by SID (identical at both
    /// ends), because local creation order can invert across the
    /// wire (relay delay/reordering) and the two ends then speak on
    /// different sessions. Clearly newer still wins.
    static func bestCandidateIndex(candidates: [(score: Int, createdAt: Date, sid: UInt32)]) -> Int? {
        var best: Int? = nil
        for (i, c) in candidates.enumerated() {
            guard let b = best else { best = i; continue }
            let cur = candidates[b]
            if c.score != cur.score {
                if c.score > cur.score { best = i }
                continue
            }
            let dt = c.createdAt.timeIntervalSince(cur.createdAt)
            if dt > 1.0 {
                best = i
            } else if dt >= -1.0 {
                if c.sid > cur.sid || (c.sid == cur.sid && dt >= 0) {
                    best = i
                }
            }
        }
        return best
    }

    private func bestSessionLocked(_ st: inout State, for peerID: MeshID, preferredRelay: MeshID? = nil) -> PeerSession? {
        guard let list = st.peerSessions[peerID], !list.isEmpty else { return nil }
        let makes = shouldInitiateLocked(&st, peerID: peerID)
        var sessions: [PeerSession] = []
        var candidates: [(score: Int, createdAt: Date, sid: UInt32)] = []
        for s in list where !s.link.isSilent {
            if let preferredRelay, s.relayBy != preferredRelay { continue }
            sessions.append(s)
            candidates.append((
                score: Self.sessionPreferenceScore(
                    isDirect: s.isDirect,
                    matchesInitiator: s.mine == makes
                ),
                createdAt: s.createdAt,
                sid: s.link.id
            ))
        }
        guard let i = Self.bestCandidateIndex(candidates: candidates) else { return nil }
        return sessions[i]
    }

    /// Build 103: records the spoken session for a peer (official
    /// `neighbour.at`/`since`, set in `stands`/`round` via `speakOn`).
    /// Returns the talk action when the spoken session changed: astray
    /// when there was none or the old one fell silent/went away (what was
    /// on its way is sent again), ping on a clean switch (official
    /// `talk.goOn`). Caller holds stateLock; act on the talk after unlock.
    private enum SpokenChange {
        case none
        case astray(TalkBox)
        case ping(TalkBox)
    }

    @discardableResult
    private func noteSpokenLocked(_ st: inout State, for peerID: MeshID, best: PeerSession?, now: Date) -> (change: SpokenChange, log: String?) {
        let wasSID = st.spokenSID[peerID]
        let newSID = best?.link.id
        guard wasSID != newSID else { return (.none, nil) }
        if let newSID {
            st.spokenSID[peerID] = newSID
            st.spokenSince[peerID] = now
        } else {
            st.spokenSID.removeValue(forKey: peerID)
            st.spokenSince.removeValue(forKey: peerID)
        }
        let log = "mesh-spoken: peer=\(peerID.hexString.prefix(8)) sid=\(newSID.map(String.init) ?? "none") was=\(wasSID.map(String.init) ?? "none")"
            + " mine=\(best?.mine ?? false) direct=\(best?.isDirect ?? false) sessions=\(st.peerSessions[peerID]?.count ?? 0)"
            + " haveRx=\(st.haveRxCount[peerID] ?? 0) keepTx=\(st.keepOverTxCount[peerID] ?? 0) keepRx=\(st.keepOverRxCount[peerID] ?? 0)"
        guard let talk = st.talks[peerID], !talk.conn.isClosed, best != nil else {
            return (.none, log)
        }
        let was = wasSID.flatMap { sid in (st.peerSessions[peerID] ?? []).first { $0.link.id == sid } }
        if wasSID == nil || was == nil || was!.link.isSilent {
            return (.astray(talk), log)
        }
        return (.ping(talk), log)
    }

    private static func isPhysicalInterfaceName(_ name: String) -> Bool {
        let n = name.lowercased()
        guard !n.isEmpty else { return false }
        for prefix in ["utun", "lo", "awdl", "llw", "anpi", "ipsec", "bridge", "ap"] {
            if n.hasPrefix(prefix) { return false }
        }
        return true
    }

    /// Returns `(seen, near)` flags matching upstream Go `door.go:263`:
    /// non-server (client/NAT) nodes advertise global IPv6 with `seen: true` so public servers
    /// do not treat them as static listeners and flip `makes()`.
    static func advertisedPlaceFlags(isIPv6: Bool, isPublicServer: Bool) -> (seen: Bool, near: Bool) {
        if isIPv6 {
            return (seen: !isPublicServer, near: false)
        }
        return (seen: false, near: true)
    }

    /// Enumerates physical interface global unicast IPv6 (`2000::/3`) and private LAN IPv4 addresses
    /// paired with `door.localPort` so peers can establish direct IPv6 / LAN P2P tunnels.
    private static func localInterfacePlaces(port: UInt16, isPublicServer: Bool) -> [MeshPlace] {
        guard port > 0 else { return [] }
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let first = ifaddrsPtr else { return [] }
        defer { freeifaddrs(first) }

        var v6Places: [MeshPlace] = []
        var v4LanPlaces: [MeshPlace] = []
        var seenAddrs = Set<MeshAddrPort>()

        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let addr = cur {
            defer { cur = addr.pointee.ifa_next }
            let flags = Int32(addr.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0,
                  (flags & IFF_RUNNING) != 0,
                  (flags & IFF_LOOPBACK) == 0,
                  let namePtr = addr.pointee.ifa_name,
                  let sa = addr.pointee.ifa_addr else {
                continue
            }
            let name = String(cString: namePtr)
            guard isPhysicalInterfaceName(name) else { continue }
            let fam = Int32(sa.pointee.sa_family)
            if fam == AF_INET6 {
                var sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                let raw = withUnsafeBytes(of: &sin6.sin6_addr) { Data($0) }
                guard raw.count == 16 else { continue }
                let b0 = raw[raw.startIndex]
                // Global unicast IPv6 (`2000::/3`) only; skip link-local `fe80::`, ULA `fc00::/7`, multicast `ff00::/8`.
                guard (b0 & 0xE0) == 0x20 else { continue }
                if let ip = MeshIP(bytes: raw) {
                    let ap = MeshAddrPort(ip: ip, port: port)
                    if seenAddrs.insert(ap).inserted {
                        let fl = advertisedPlaceFlags(isIPv6: true, isPublicServer: isPublicServer)
                        v6Places.append(MeshPlace(addr: ap, seen: fl.seen, near: fl.near))
                    }
                }
            } else if fam == AF_INET {
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = MeshIP(ipv4HostOrder: UInt32(bigEndian: sin.sin_addr.s_addr))
                let b = [UInt8](ip.bytes)
                // Advertise LAN IPv4 (192.168.0.0/16, 172.16.0.0/12) as `near: true`; skip 10.0.0.0/8 (TUN/Mesh) & 169.254.0.0/16.
                let isLan = (b[0] == 192 && b[1] == 168) || (b[0] == 172 && (b[1] >= 16 && b[1] <= 31))
                if isLan {
                    let ap = MeshAddrPort(ip: ip, port: port)
                    if seenAddrs.insert(ap).inserted {
                        let fl = advertisedPlaceFlags(isIPv6: false, isPublicServer: isPublicServer)
                        v4LanPlaces.append(MeshPlace(addr: ap, seen: fl.seen, near: fl.near))
                    }
                }
            }
        }
        // Deterministic order: getifaddrs order churn (privacy-address
        // rotation) otherwise flapped the advertised set, record
        // version and digest on every scan.
        v6Places.sort { $0.addr < $1.addr }
        v4LanPlaces.sort { $0.addr < $1.addr }
        return Array(v6Places.prefix(2)) + Array(v4LanPlaces.prefix(2))
    }

    private func refreshLocalReachedLocked(_ st: inout State, now: Date, force: Bool = false) {
        let port = door.localPort
        guard port > 0 else { return }
        if !force && st.lastLocalPort == port && now.timeIntervalSince(st.lastLocalAddrScan) < 15.0 {
            return
        }
        st.lastLocalPort = port
        st.lastLocalAddrScan = now

        let isPublicServer = !(st.map.node(st.map.selfID)?.cert.at.isEmpty ?? true)
        var places: [MeshPlace] = []
        if advertiseSeen, let agreed = MeshWireHelpers.agreedPlace(st.seenReflexive) {
            places.append(agreed)
        }
        for p in Self.localInterfacePlaces(port: port, isPublicServer: isPublicServer) {
            if !places.contains(where: { $0.addr == p.addr }) {
                places.append(p)
            }
        }
        // Empty clears: roaming to a network with no v6/LAN used to
        // keep advertising the old places forever (makes/dialing on
        // stale addresses). Hysteresis: a change must persist across
        // two scans (or be forced) so address churn does not flap
        // the record version/digest.
        if places == st.lastAdvertisedPlaces {
            st.pendingAdvertisedPlaces = nil
        } else if force || st.lastAdvertisedPlaces.isEmpty {
            st.pendingAdvertisedPlaces = nil
            st.lastAdvertisedPlaces = places
            st.lastAdvertisedChangeAt = now
            st.map.setReached(places, now: now)
        } else if st.pendingAdvertisedPlaces == places {
            // Same candidate on a later scan spanning >=15 s: apply.
            if now.timeIntervalSince(st.pendingAdvertisedSince) >= 15.0 {
                st.pendingAdvertisedPlaces = nil
                st.lastAdvertisedPlaces = places
                st.lastAdvertisedChangeAt = now
                st.map.setReached(places, now: now)
            }
        } else {
            st.pendingAdvertisedPlaces = places
            st.pendingAdvertisedSince = now
        }
    }

    /// Build 103: official `Mesh.makes`/`reachedAt`, symmetric at both
    /// ends. Each end must compute the same answer from the same map, so
    /// "can be sent to" is judged the same way for self and peer:
    /// `cert.at` as written, plus self-reported `said.at` places that are
    /// neither seen nor near AND publicly reachable. The old form counted
    /// any peer `!seen && !near` place (a private/CGNAT self-report
    /// flipped makes here but not there) and never counted our own
    /// self-reported public places (official `x.at`, here the advertised
    /// places while in the network), so the two ends could disagree on
    /// who makes the session and on the spoken session.
    private func shouldInitiateLocked(_ st: inout State, peerID: MeshID) -> Bool {
        let me = st.map.node(st.map.asID)
        let peer = st.map.node(peerID)
        var myReached = MeshSessionPolicy.isReached(certAt: me?.cert.at ?? [], saidAt: me?.said.at ?? [])
        if !myReached, st.map.isIn {
            // Official `x.m.In() && len(x.at) > 0`: places where this
            // machine is reached beside what its certificate says.
            myReached = MeshSessionPolicy.isReached(certAt: [], saidAt: st.lastAdvertisedPlaces)
        }
        let peerReached = MeshSessionPolicy.isReached(certAt: peer?.cert.at ?? [], saidAt: peer?.said.at ?? [])
        return MeshSessionPolicy.makes(
            myReached: myReached,
            peerReached: peerReached,
            myIDIsLower: st.map.asID < peerID
        )
    }

    private func halfLocked(_ st: inout State, for peerID: MeshID) -> UInt32 {
        if let h = st.halves[peerID] { return h }
        let h = MeshSessionPolicy.nextHalf(excluding: nil)
        st.halves[peerID] = h
        return h
    }

    private struct TickWork {
        var openDoor: Bool = false
        var rebindDoorMode: Bool? = nil
        var toSend: [(Data, PeerSession)] = []
        var knocks: [MeshAddrPort] = []
        var dialJobs: [(MeshID, Data, MeshAddrPort?, MeshID?)] = []
        var dhtLookPeers: [MeshID] = []
        var dhtLeavePeers: [MeshID] = []
        var shouldKeepMap: MeshMap? = nil
        var expiredTalks: [TalkBox] = []
        var pqLogs: [String] = []
        var logs: [String] = []
        var talkAstrays: [TalkBox] = []
        var talkPings: [TalkBox] = []
        var schedulePQDrive: Bool = false
    }


    /// Build 114: rate-limit repetitive mesh session logs per peer+kind
    /// (max 3 per 30 s, then a suppressed count on the next shown line)
    /// so a churn loop cannot overflow the core log buffer.
    private func meshLogLine(_ line: String) -> String? {
        guard line.hasPrefix("mesh-link: session established")
            || line.hasPrefix("mesh-spoken:")
            || line.hasPrefix("mesh-link: pruned session")
            || line.hasPrefix("mesh-link: canonical retire") else { return line }
        let kind = String(line.prefix(24))
        let peer = line.components(separatedBy: "peer=").dropFirst().first.map { String($0.prefix(8)) } ?? "?"
        let key = kind + peer
        let now = MeshClock.now()
        return stateLock.withLock { st in
            var w = st.meshLogWindows[key] ?? (start: now, shown: 0, suppressed: 0)
            if now.timeIntervalSince(w.start) >= 30.0 {
                let suppressed = w.suppressed
                st.meshLogWindows[key] = (start: now, shown: 1, suppressed: 0)
                return suppressed > 0 ? line + " suppressed=\(suppressed)" : line
            }
            if w.shown < 3 {
                w.shown += 1
                st.meshLogWindows[key] = w
                return line
            }
            w.suppressed += 1
            st.meshLogWindows[key] = w
            return nil
        }
    }

    private func maintenanceTick() {
        let now = MeshClock.now()
        let work: TickWork = stateLock.withLock { st in
            var w = TickWork()
            guard st.running else { return w }
            let m = st.map
            if !door.isOpen {
                let hasPeers = m.allNodes().count > 1 || !m.isIn
                let hasInv = !m.invitations(now: now).isEmpty
                let hasAt = !(m.node(m.selfID)?.cert.at.isEmpty ?? true)
                if hasPeers || hasInv || hasAt {
                    w.openDoor = true
                }
            }

            // 0. Refresh advertised local global IPv6 + LAN IPv4 addresses when door is open
            if door.isOpen {
                refreshLocalReachedLocked(&st, now: now)
            }

            // 1. Prune dead sessions (Build 103, MeshSessionPolicy.pruneAction):
            // only the probabilistic silent criterion (or a 120 s hard cap /
            // long-unheard superseded duplicate) prunes. Anomalies that used
            // to prune on the spot (unanswered>=4 s, rxAge>25 s, superseded
            // by a fresh session) ask on every path first, at answer-time
            // spacing, so a live session answers and clears the anomaly
            // instead of being mis-pruned after sleep/roam/loss bursts.
            var prunedDeadPeers = 0
            for (pid, list) in st.peerSessions {
                let hasFreshDirect = list.contains { $0.isDirect && !$0.link.isSilent && now.timeIntervalSince($0.lastRX) <= 15.0 }
                let hasFreshRelay = list.contains { !$0.isDirect && !$0.link.isSilent && now.timeIntervalSince($0.lastRX) <= 10.0 }
                var alive: [PeerSession] = []
                var lostDead = false
                for s in list {
                    let rxAge = now.timeIntervalSince(s.lastRX)
                    let unanswered = s.unansweredDuration(now: now) ?? 0
                    let isForcedExitRelay = st.isForcedRelaySession(pid, relayBy: s.relayBy)
                    let supersededRelay = !s.isDirect && hasFreshDirect && !isForcedExitRelay
                    let staleDirect = s.isDirect && hasFreshRelay && rxAge > 15.0
                    let staleDuplicateRelay = !s.isDirect && !isForcedExitRelay && list.count > 1 && hasFreshRelay && rxAge > 12.0
                    // A superseded relay heard from recently is healthy, not
                    // anomalous: only ask after it when it goes stale.
                    let superseded = (supersededRelay && rxAge > 12.0) || staleDirect || staleDuplicateRelay
                    // An answer since the first anomaly ask clears it.
                    if let firstAsk = s.firstAnomalyAskAt, s.lastRX > firstAsk {
                        s.firstAnomalyAskAt = nil
                        s.lastAnomalyAskAt = nil
                    }
                    let action = MeshSessionPolicy.pruneAction(
                        isSilent: s.link.isSilent,
                        rxAge: rxAge,
                        unanswered: unanswered,
                        superseded: superseded,
                        anomalyAskAge: s.firstAnomalyAskAt.map { now.timeIntervalSince($0) }
                    )
                    switch action {
                    case .prune:
                        st.sessionsBySID.removeValue(forKey: s.link.id)
                        lostDead = true
                        let reason = s.link.isSilent ? "silent" : (rxAge > 120.0 ? "hardTimeout" : "supersededUnheard")
                        w.logs.append("mesh-link: pruned session peer=\(pid.hexString.prefix(8)) sid=\(s.link.id) reason=\(reason) mine=\(s.mine) direct=\(s.isDirect) rxAge=\(Int(rxAge))s unanswered=\(Int(unanswered))s haveRx=\(st.haveRxCount[pid] ?? 0) keepTx=\(st.keepOverTxCount[pid] ?? 0) keepRx=\(st.keepOverRxCount[pid] ?? 0)")
                    case .ask:
                        alive.append(s)
                        let spacing = max(0.5, min(2.0, s.link.answerTimeSeconds()))
                        if s.lastAnomalyAskAt.map({ now.timeIntervalSince($0) >= spacing }) ?? true {
                            if s.firstAnomalyAskAt == nil { s.firstAnomalyAskAt = now }
                            s.lastAnomalyAskAt = now
                            for wire in s.link.ask() {
                                w.toSend.append((wire, s))
                            }
                        }
                    case .keep:
                        alive.append(s)
                    }
                }
                if lostDead {
                    prunedDeadPeers += 1
                    st.peerLastDeadAt[pid] = now
                    // In-flight redials survive: deleting pending here
                    // made their replies unmatchable. Backoff is set
                    // below only when no session remains.
                    if alive.isEmpty {
                        let failures = (st.peerDialFailures[pid] ?? 0) + 1
                        st.peerDialFailures[pid] = failures
                        st.peerNextDialAt[pid] = now.addingTimeInterval(
                            MeshSessionPolicy.dialBackoff(failures: failures, forced: st.isExitPeer(pid)))
                    }
                }
                if alive.isEmpty {
                    st.peerSessions.removeValue(forKey: pid)
                    m.down(pid, now: now)
                    // Talk/beside talks survive session loss with both halves
                    // unchanged (official goOn(nil)); closed talks are ended
                    // in section 4 below. Deleting + rotating the half here
                    // desynced the token from the peer on every churn.
                } else {
                    st.peerSessions[pid] = alive
                }
            }

            // 1a. Drive two-step PQ upgrades (Build 100): pqInitiate() only sent the KEM key
            // first flight; without periodic pqTick() the kemHave re-requests that recover
            // lost ciphertext symbols never happened, the peer upgraded to phase 1 alone,
            // and its packets auth-failed us into a re-handshake loop. pqTick() is a no-op
            // for the responder side (only the initiator drives), so tick every pending
            // session. Build 103: only initiator (mine) sessions tick/retire —
            // the responder waits for the initiator's KEM flight. Pending past
            // the official 8 s window, or with a PQ error, retires
            // here so section 3 below re-dials in the same tick. No keepOver on retire:
            // still PQ-pending means phase-0-sealed, which the peer drops as firstKeys.
            for (pid, list) in st.peerSessions {
                var alive: [PeerSession] = []
                var retiredAny = false
                for s in list {
                    let age = now.timeIntervalSince(s.createdAt)
                    switch MeshPQRecovery.action(isPQPending: s.link.isPQPending, hasError: s.link.pqError() != nil, age: age, mine: s.mine) {
                    case .none:
                        alive.append(s)
                    case .tick:
                        alive.append(s)
                        if s.claimPQTick(now: now) {
                            for pkt in s.link.pqTick() {
                                w.toSend.append((pkt, s))
                            }
                        }
                    case .retire:
                        retiredAny = true
                        st.sessionsBySID.removeValue(forKey: s.link.id)
                        let reason = s.link.pqError() != nil ? "pqError" : "pqPendingTimeout"
                        w.pqLogs.append("mesh-link: retired PQ-pending session peer=\(pid.hexString.prefix(8)) sid=\(s.link.id) reason=\(reason) mine=\(s.mine) age=\(Int(age))s, will re-handshake")
                    }
                }
                if retiredAny {
                    if alive.isEmpty {
                        st.peerSessions.removeValue(forKey: pid)
                        m.down(pid, now: now)
                    } else {
                        st.peerSessions[pid] = alive
                    }
                }
            }

            // Build 114: no canonical retirement. Official mesh keeps
            // every answering session and only `other()`/silent prune;
            // retiring duplicates here killed the peer's spoken session,
            // it redialled, newest-wins flipped spoken, and the loop
            // stormed session-established logs (keepTx in the dozens).

            // Build 103: pqTick at RTT cadence, not just the 1 Hz tick —
            // schedule the fast drive while an initiator PQ exchange pends.
            // Watchdog: a scheduled drive that never fired (stop/start
            // race) must not leave the flag set forever.
            if st.pqDriveScheduled,
               let at = st.pqDriveScheduledAt,
               now.timeIntervalSince(at) > 5.0 {
                st.pqDriveScheduled = false
                st.pqDriveScheduledAt = nil
            }
            if !st.pqDriveScheduled,
               st.peerSessions.values.contains(where: { list in list.contains { $0.mine && $0.link.isPQPending } }) {
                st.pqDriveScheduled = true
                st.pqDriveScheduledAt = now
                w.schedulePQDrive = true
            }

            // 1b. Multi-peer / all-peers-silent UDP door watchdog: recovers from silently defunct iOS UDP sockets
            // where sendto() returns success (errno=0) yet recvfrom() delivers nothing.
            // A single peer going quiet is that peer being offline, not
            // evidence our socket died: rebind only when at least two
            // peers are silent/dead at once. Real network changes and
            // fatal send errors have their own rebind paths.
            let peersWithSessions = st.peerSessions.count
            let allSilentTrigger = peersWithSessions >= 2 && now.timeIntervalSince(st.lastAnyPeerRXAt) >= 20.0 && now.timeIntervalSince(st.lastDoorRecoveryAt) >= 20.0
            let fastDeadTrigger = prunedDeadPeers >= 2 && now.timeIntervalSince(st.lastDoorRecoveryAt) >= 10.0
            if allSilentTrigger || fastDeadTrigger {
                st.lastDoorRecoveryAt = now
                st.silentDoorRecoveryCount += 1
                // Alternate bound (active NWPath interface) vs unbound socket to survive IP_BOUND_IF quirks.
                let useBoundIface = (st.silentDoorRecoveryCount % 2 == 1)
                st.seenReflexive.removeAll()
                // Sessions and pending dials survive the rebind (same
                // port): deleting rx>15 s sessions here turned a
                // suspected socket fault into certain session loss.
                st.lastLocalAddrScan = Date(timeIntervalSince1970: 0)
                st.lastLocalPort = 0
                w.rebindDoorMode = useBoundIface
            }

            // 2. pathProbes() + FlagWant keepalive + due declarations + TypeMap gossip on canonical best session (plus forced exit relay)
            for (pid, list) in st.peerSessions {
                var targets: [PeerSession] = []
                let bestNow = bestSessionLocked(&st, for: pid)
                // Build 103: record spoken changes (official speakOn/goOn):
                // log with have/keep counters, talk astray/ping on switch.
                let spoken = noteSpokenLocked(&st, for: pid, best: bestNow, now: now)
                if let log = spoken.log { w.logs.append(log) }
                switch spoken.change {
                case .none: break
                case .astray(let talk): w.talkAstrays.append(talk)
                case .ping(let talk): w.talkPings.append(talk)
                }
                if let best = bestNow {
                    targets.append(best)
                }
                for forcedRelay in st.forcedRelayIDs(for: pid) {
                    if let relSess = list.first(where: { !$0.link.isSilent && $0.relayBy == forcedRelay }),
                       !targets.contains(where: { $0 === relSess }) {
                        targets.append(relSess)
                    }
                }
                guard let best = targets.first else { continue }
                let digest = m.digestFor(pid)
                let half = halfLocked(&st, for: pid)
                for sess in targets {
                    // P0 (Build 104): say have ONLY on the spoken (best)
                    // session, as official `neighbour.send` does. Saying it
                    // on the forced-relay session too made the peer's
                    // `other` retire its spoken direct session, then ours,
                    // ping-ponging direct<->relay on every digest/half
                    // change. The forced relay still gets tell/probes/ask
                    // below so the lane stays warm and provably alive.
                    if sess === best {
                        sess.link.sayHave(digest: digest.raw, half: half)
                    }
                    let txAge = now.timeIntervalSince(sess.lastTX)
                    let rxAge = now.timeIntervalSince(sess.lastRX)
                    // Build 97 Mesh idle gate (official 314.67: an unused mesh
                    // stops spraying packets): with no data crossing and nothing
                    // due to declare, skip tell/probes this tick — the 10 s
                    // keepalive below still proves liveness, and a digest change
                    // makes the link due, so gossip is not delayed.
                    let idle = !sess.link.isBusy && !sess.link.isDue && rxAge < 12.0 && txAge < 10.0
                    if !idle {
                        for pkt in sess.link.tell() {
                            w.toSend.append((pkt, sess))
                        }
                        for probe in sess.link.pathProbes() {
                            w.toSend.append((probe, sess))
                        }
                        // `CapProbed` PMTU bursts queued on this link (see Engine fast tick).
                        for probe in sess.link.reachProbes() {
                            w.toSend.append((probe.wire, sess))
                        }
                    }
                    let lastAskAge = sess.lastAskAt.map { now.timeIntervalSince($0) } ?? .infinity
                    if MeshSessionPolicy.keepaliveDue(txAge: txAge, rxAge: rxAge, lastAskAge: lastAskAge),
                       canSendLocked(&st, on: sess) {
                        // Ask on every open path (official link.Ask).
                        // canSend first: ask() counts questions in the
                        // link, and counting questions that never left
                        // the device fed the silent criterion.
                        sess.lastAskAt = now
                        for wire in sess.link.ask() {
                            w.toSend.append((wire, sess))
                        }
                    }
                }
                // Build 103: non-best sessions are kept provably alive with
                // a low-frequency all-path ask (they used to get nothing,
                // went stale, and were pruned / could not become spoken).
                for sess in list where !sess.link.isSilent && !targets.contains(where: { $0 === sess }) {
                    let txAge = now.timeIntervalSince(sess.lastTX)
                    let rxAge = now.timeIntervalSince(sess.lastRX)
                    if MeshSessionPolicy.nonBestAskDue(txAge: txAge, rxAge: rxAge),
                       canSendLocked(&st, on: sess) {
                        sess.lastAskAt = now
                        for wire in sess.link.ask() {
                            w.toSend.append((wire, sess))
                        }
                    }
                }
                // Build 103: official Mesh.doubt — peer's newest record
                // lists no link to us while we speak on a session >=3 s:
                // it began anew; ask the spoken session once per version.
                if let node = m.node(pid),
                   MeshSessionPolicy.doubtDue(
                       askedVersion: st.doubtAskedVersion[pid],
                       saidVersion: node.said.version,
                       spokenAge: st.spokenSince[pid].map { now.timeIntervalSince($0) } ?? 0,
                       peerListsUs: node.said.links.contains { $0.to == m.selfID }
                   ) {
                    st.doubtAskedVersion[pid] = node.said.version
                    for wire in best.link.ask() {
                        w.toSend.append((wire, best))
                    }
                    w.logs.append("mesh-doubt: peer=\(pid.hexString.prefix(8)) sid=\(best.link.id) saidVersion=\(node.said.version) haveRx=\(st.haveRxCount[pid] ?? 0) keepTx=\(st.keepOverTxCount[pid] ?? 0) keepRx=\(st.keepOverRxCount[pid] ?? 0)")
                }
                let rttNs = Int64(max(best.link.minRTTSeconds(), best.link.handshakeRTTSeconds()) * 1e9)
                m.measured(MeshLink(to: pid, rttNs: rttNs, loss: best.link.inboundLoss(), rate: best.link.btlBwBytesPerSec(), via: !best.isDirect), now: now)

                // NAT / IPv6 firewall hole-punching knock when relayed-only.
                // Build 97: 5 s unconditional → 10 s, and only while a talk is
                // open or the peer was heard from recently (idle mesh power).
                let talkBusy = (st.talks[pid]?.conn.openStreamCount ?? 0) > 0
                if !best.isDirect && now.timeIntervalSince(best.lastKnockAt) >= 10.0
                    && (talkBusy || now.timeIntervalSince(best.lastRX) < 30.0) {
                    best.lastKnockAt = now
                    // Build 115: knock seen/moves reflexive addresses
                    // too (official opens/meet), not only dial candidates.
                    var knockTargets = meetAddrsLocked(&st, peerID: pid)
                    if let node = m.node(pid) {
                        for ap in directCandidatesLocked(&st, for: node) where !knockTargets.contains(ap) {
                            knockTargets.append(ap)
                        }
                    }
                    w.knocks.append(contentsOf: knockTargets)
                }
            }

            let dueOuts = m.due(now: now) { _ in FrameCodec.mapRoom }
            for out in dueOuts {
                let msgs = Self.unpackLengthPrefixed(out.msgs)
                if msgs.isEmpty { continue }
                var sent = false
                let ordered = (st.peerSessions[out.to] ?? []).sorted { a, b in
                    (a.link.isPQPending ? 1 : 0) < (b.link.isPQPending ? 1 : 0)
                }
                for s in ordered where !s.link.isSilent {
                    if let wire = try? s.link.encodeMap(msgs) {
                        w.toSend.append((wire, s))
                        st.mapSent &+= 1
                        sent = true
                        break
                    }
                }
                if !sent {
                    m.deferDue(to: out.to, now: now)
                }
            }

            // 2c. Expire pending handshakes: a dial that produced no
            // session in pendingDialTimeout counts as a failure and
            // backs off (offline/stopped peers were re-dialed every 3 s
            // on every candidate + relay + knock + DHT forever).
            for (dk, pending) in st.pendingDials
            where now.timeIntervalSince(pending.startedAt) > MeshSessionPolicy.pendingDialTimeout {
                st.pendingDials.removeValue(forKey: dk)
                if (st.peerSessions[dk.peerID] ?? []).isEmpty {
                    let failures = (st.peerDialFailures[dk.peerID] ?? 0) + 1
                    st.peerDialFailures[dk.peerID] = failures
                    let forced = st.isExitPeer(dk.peerID)
                        || st.isForcedRelaySession(dk.peerID, relayBy: dk.relayBy)
                    st.peerNextDialAt[dk.peerID] = now.addingTimeInterval(
                        MeshSessionPolicy.dialBackoff(failures: failures, forced: forced))
                }
            }
            // Purge stale DHT finds so rendezvous can look again.
            for (pid, found) in st.dhtFound
            where !MeshSessionPolicy.dhtFoundFresh(when: found.when, now: Date()) {
                st.dhtFound.removeValue(forKey: pid)
            }

            // 3. Dial missing or stale peers. Only the maker dials
            // (official makes/redial); the other end waits, with a
            // timed fallback for places-propagation disagreement.
            // Forced exit/lane relays always dial. Offline peers back
            // off exponentially instead of a fixed 3 s hammer.
            let selfRevoked = m.node(m.selfID)?.cert.can.contains(.revoked) ?? false
            for n in m.allNodes() where n.id != m.selfID {
                guard !selfRevoked, let psk = m.shared(with: n.id) else { continue }
                let existingSessions = st.peerSessions[n.id] ?? []
                if existingSessions.isEmpty {
                    if st.peerWithoutSessionSince[n.id] == nil {
                        st.peerWithoutSessionSince[n.id] = now
                    }
                } else {
                    st.peerWithoutSessionSince.removeValue(forKey: n.id)
                }
                let withoutFor = st.peerWithoutSessionSince[n.id].map { now.timeIntervalSince($0) } ?? 0
                let makes = shouldInitiateLocked(&st, peerID: n.id)
                let backoffUntil = st.peerNextDialAt[n.id] ?? Date(timeIntervalSince1970: 0)
                let inBackoff = now < backoffUntil && existingSessions.isEmpty
                let hasFreshDirect = existingSessions.contains { $0.isDirect && !$0.link.isSilent && now.timeIntervalSince($0.lastRX) <= 22.0 }
                let hasFreshAny = existingSessions.contains { !$0.link.isSilent && now.timeIntervalSince($0.lastRX) <= 22.0 }
                func dialDue(_ key: DialKey) -> Bool {
                    guard let pending = st.pendingDials[key] else { return true }
                    return now.timeIntervalSince(pending.lastSentAt)
                        >= MeshSessionPolicy.pendingResendInterval
                }
                for forcedRelay in st.forcedRelayIDs(for: n.id) {
                    let hasFreshForced = existingSessions.contains { $0.relayBy == forcedRelay && !$0.link.isSilent && now.timeIntervalSince($0.lastRX) <= 22.0 }
                    if !hasFreshForced && !inBackoff {
                        let rk = DialKey(peerID: n.id, isRelay: true, target: nil, relayBy: forcedRelay)
                        if dialDue(rk) {
                            w.dialJobs.append((n.id, psk, nil, forcedRelay))
                        }
                    }
                }
                if hasFreshDirect {
                    continue
                }
                let directTargets = directCandidatesLocked(&st, for: n)
                let mayDial = MeshSessionPolicy.shouldDial(
                    makes: makes,
                    forced: st.isExitPeer(n.id),
                    secondsWithoutSession: withoutFor,
                    relayOnlyWithCandidates: hasFreshAny && !hasFreshDirect && !directTargets.isEmpty)
                // Build 114: with a fresh relay session, direct attempts
                // are a background upgrade probe at most once a minute,
                // not every tick on every candidate (official redial:
                // one dialing client per peer). No session at all keeps
                // the fast path.
                let directUpgradeDue = MeshSessionPolicy.directUpgradeDue(
                    hasFreshAny: hasFreshAny,
                    lastDirectDialAge: st.peerLastDirectDialAt[n.id].map { now.timeIntervalSince($0) })
                if mayDial && !inBackoff && directUpgradeDue {
                    if hasFreshAny { st.peerLastDirectDialAt[n.id] = now }
                    for addr in directTargets {
                        let dk = DialKey(peerID: n.id, isRelay: false, target: addr)
                        if dialDue(dk) {
                            w.dialJobs.append((n.id, psk, addr, nil))
                        }
                    }
                    if !hasFreshAny {
                        for relayID in bestRelaysLocked(&st, to: n.id).prefix(2) {
                            let rk = DialKey(peerID: n.id, isRelay: true, target: nil, relayBy: relayID)
                            if dialDue(rk) {
                                w.dialJobs.append((n.id, psk, nil, relayID))
                            }
                        }
                    }
                }
                // DHT rendezvous: look when we have no fresh session
                // and either no direct target or the found word is
                // stale — not only when targets happen to be empty.
                // Accounting (lastDHTSearch/Publish) is stamped by
                // runDHTRendezvous after the attempt actually runs;
                // stamping here consumed the publish slot even when
                // canUseDHTNow refused or no places existed.
                if !hasFreshAny && st.findEnabled && !st.dhtInFlight.contains(n.id) {
                    let foundFresh = st.dhtFound[n.id].map {
                        MeshSessionPolicy.dhtFoundFresh(when: $0.when, now: Date())
                    } ?? false
                    let lastLook = st.lastDHTSearch[n.id] ?? Date(timeIntervalSince1970: 0)
                    let lookInterval: TimeInterval = directTargets.isEmpty ? 15.0 : 60.0
                    if (!foundFresh || directTargets.isEmpty)
                        && now.timeIntervalSince(lastLook) >= lookInterval {
                        w.dhtLookPeers.append(n.id)
                    }
                    let lastLeave = st.lastDHTPublish[n.id] ?? Date(timeIntervalSince1970: 0)
                    if existingSessions.isEmpty
                        && now.timeIntervalSince(lastLeave) >= 3000.0 {
                        w.dhtLeavePeers.append(n.id)
                    }
                }
            }
            for pid in w.dhtLookPeers + w.dhtLeavePeers {
                st.dhtInFlight.insert(pid)
            }

            // 4. Closed talk cleanup (official Mesh.ended) + idle rest()
            for (pid, tb) in st.talks {
                let isExit = st.isExitPeer(pid)
                if tb.conn.isClosed {
                    var wires: [(PeerSession, Data)] = []
                    w.expiredTalks.append(contentsOf: talkEndedLocked(&st, for: pid, wires: &wires))
                    for (sess, wire) in wires { w.toSend.append((wire, sess)) }
                } else if !isExit && tb.conn.openStreamCount == 0 && now.timeIntervalSince(tb.lastActiveAt) >= Self.idleTalkReapSeconds {
                    tb.conn.rest()
                    tb.lastActiveAt = now
                }
            }
            for (tk, tb) in st.besideTalks where tb.conn.isClosed {
                st.besideTalks.removeValue(forKey: tk)
                w.expiredTalks.append(tb)
            }

            // 5. Persist map immediately on cert change or debounced 60s on record change
            if m.signed != st.lastKeepSigned {
                st.lastKeepSigned = m.signed
                st.lastKeepDigest = m.digest
                st.keepDueAt = nil
                w.shouldKeepMap = m
            } else if m.digest != st.lastKeepDigest {
                if st.keepDueAt == nil {
                    st.keepDueAt = now.addingTimeInterval(60.0)
                }
                if let due = st.keepDueAt, now >= due {
                    st.lastKeepDigest = m.digest
                    st.keepDueAt = nil
                    w.shouldKeepMap = m
                }
            }
            return w
        }

        for line in work.pqLogs {
            logger?(line)
        }
        for line in work.logs {
            if let line = meshLogLine(line) { logger?(line) }
        }
        for talk in work.talkAstrays {
            talk.conn.astray()
        }
        for talk in work.talkPings {
            talk.conn.ping()
        }
        if work.schedulePQDrive {
            schedulePQDrive()
        }
        if let bindIface = work.rebindDoorMode {
            door.rebindAfterNetworkChange(bindInterface: bindIface)
            stateLock.withLock { st in
                refreshLocalReachedLocked(&st, now: now, force: true)
            }
        } else if work.openDoor {
            _ = try? door.ensureOpen()
        }
        for (wire, sess) in work.toSend {
            sendSealed(wire, on: sess)
        }
        for addr in work.knocks {
            _ = try? door.ensureOpen()
            door.send(MeshWireHelpers.randomKnockPacket(), to: addr)
        }
        for (pid, psk, addr, relay) in work.dialJobs {
            initiateDial(peerID: pid, psk: psk, addr: addr, relayBy: relay)
        }
        for tb in work.expiredTalks {
            tb.conn.close()
        }
        if let mapToSave = work.shouldKeepMap {
            try? dir.keep(mapToSave)
        }
        if !work.dhtLookPeers.isEmpty || !work.dhtLeavePeers.isEmpty {
            runDHTRendezvous(lookPeers: work.dhtLookPeers, leavePeers: work.dhtLeavePeers)
        }
    }

    /// Build 103: drives initiator PQ exchanges at the RTT-based
    /// `pqWaitSeconds` cadence (official `upgradeLink` waits pqWait(rtt)
    /// between flights), instead of only the 1 Hz maintenance tick — on a
    /// 200 ms path that is ~4x faster kemHave recovery inside the 8 s
    /// window. Self-reschedules while any initiator session is pending;
    /// claimPQTick still throttles each session. Retirement stays with
    /// the maintenance tick.
    private func schedulePQDrive() {
        let delay: TimeInterval = stateLock.withLock { st in
            var wait = 1.0
            for list in st.peerSessions.values {
                for sess in list where sess.mine && sess.link.isPQPending {
                    let rtt = max(sess.link.minRTTSeconds(), sess.link.handshakeRTTSeconds())
                    wait = min(wait, MeshPQRecovery.tickInterval(rttSeconds: rtt))
                }
            }
            return max(0.06, wait)
        }
        ioQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self else { return }
            let (wires, again): ([(Data, PeerSession)], Bool) = self.stateLock.withLock { st in
                var out: [(Data, PeerSession)] = []
                var pending = false
                if st.running {
                    for list in st.peerSessions.values {
                        for sess in list where sess.mine && sess.link.isPQPending {
                            pending = true
                            if sess.claimPQTick() {
                                for pkt in sess.link.pqTick() {
                                    out.append((pkt, sess))
                                }
                            }
                        }
                    }
                }
                if !pending {
                    st.pqDriveScheduled = false
                    st.pqDriveScheduledAt = nil
                } else {
                    st.pqDriveScheduledAt = MeshClock.now()
                }
                return (out, pending)
            }
            for (wire, sess) in wires {
                self.sendSealed(wire, on: sess)
            }
            if again {
                self.schedulePQDrive()
            }
        }
    }

    /// Our own LAN IPv4 addresses (for same-router near checks).
    private func myLANIPsLocked(_ st: inout State) -> [MeshIP] {
        st.lastAdvertisedPlaces.filter { $0.near }.map(\.addr.ip)
    }

    /// Collects direct candidate endpoints for a peer, filtered by
    /// `MeshSessionPolicy.candidateAllowed` (metadata/private/CGNAT
    /// self-reports must not aim handshakes at our LAN or cloud
    /// metadata; near places only on the same /24) and interleaved
    /// across classes so stale v6 cannot crowd out reachable v4.
    /// A `moves` place's port is unstable: it is a knock target, not
    /// a dial target, so it is excluded here.
    private func directCandidatesLocked(_ st: inout State, for n: MeshNode) -> [MeshAddrPort] {
        var v6: [MeshAddrPort] = []
        var pubV4: [MeshAddrPort] = []
        var seenV4: [MeshAddrPort] = []
        var lanV4: [MeshAddrPort] = []
        var added = Set<MeshAddrPort>()
        let myLAN = myLANIPsLocked(&st)

        func classify(_ ap: MeshAddrPort, seen: Bool, near: Bool, moves: Bool) {
            guard !moves,
                  MeshSessionPolicy.candidateAllowed(ap, seen: seen, near: near, moves: moves, myLAN: myLAN),
                  added.insert(ap).inserted else { return }
            if ap.ip.isIPv6 {
                v6.append(ap)
            } else if near {
                lanV4.append(ap)
            } else if seen {
                seenV4.append(ap)
            } else {
                pubV4.append(ap)
            }
        }

        for ap in n.cert.at { classify(ap, seen: false, near: false, moves: false) }
        for p in n.said.at { classify(p.addr, seen: p.seen, near: p.near, moves: p.moves) }
        if let found = st.dhtFound[n.id],
           MeshSessionPolicy.dhtFoundFresh(when: found.when, now: Date()) {
            for p in found.at { classify(p.addr, seen: true, near: p.near, moves: p.moves) }
        }
        return MeshSessionPolicy.rankCandidates(v6: v6, pubV4: pubV4, seenV4: seenV4, lanV4: lanV4)
    }

    private func meetAddrsLocked(_ st: inout State, peerID: MeshID) -> [MeshAddrPort] {
        var out: [MeshAddrPort] = []
        let myLAN = myLANIPsLocked(&st)
        func add(_ ap: MeshAddrPort, seen: Bool, near: Bool, moves: Bool) {
            // Knock targets get the same filtering as dial targets:
            // a knock is still a packet aimed at the address.
            guard MeshSessionPolicy.candidateAllowed(ap, seen: seen, near: near, moves: moves, myLAN: myLAN),
                  !out.contains(ap) else { return }
            out.append(ap)
        }
        if let n = st.map.node(peerID) {
            for p in n.said.at where p.seen {
                add(p.addr, seen: p.seen, near: p.near, moves: p.moves)
            }
        }
        if let found = st.dhtFound[peerID],
           MeshSessionPolicy.dhtFoundFresh(when: found.when, now: Date()) {
            for p in found.at {
                add(p.addr, seen: true, near: p.near, moves: p.moves)
            }
        }
        return out
    }

    /// Selects up to `maxWays = 2` relays ranked by cost. A relay is
    /// only usable if the guest/deal rules let it forward between us
    /// and the target (otherwise every via dial is dropped by the
    /// relay's deal check and retried forever) and our direct session
    /// to it is fresh, non-silent and PQ-complete (encodeVia throws
    /// while PQ-pending).
    private func bestRelaysLocked(_ st: inout State, to target: MeshID) -> [MeshID] {
        let now = MeshClock.now()
        var candidates: [(id: MeshID, cost: Double)] = []
        for n in st.map.allNodes() {
            guard n.id != target, n.id != st.map.selfID,
                  n.cert.can.contains(.relay),
                  !n.cert.can.contains(.revoked),
                  st.map.deal(a: n.id, b: target),
                  st.map.deal(a: st.map.selfID, b: n.id),
                  let hop2 = st.map.way(from: n.id, to: target),
                  !hop2.via else {
                continue
            }
            let directSess = (st.peerSessions[n.id] ?? [])
                .filter {
                    $0.isDirect && !$0.link.isSilent && !$0.link.isPQPending
                        && now.timeIntervalSince($0.lastRX) <= 25.0
                }
                .min { a, b in
                    max(a.link.minRTTSeconds(), a.link.handshakeRTTSeconds())
                        < max(b.link.minRTTSeconds(), b.link.handshakeRTTSeconds())
                }
            guard let directSess else { continue }
            let rtt1 = max(directSess.link.minRTTSeconds(), directSess.link.handshakeRTTSeconds())
            let loss1 = directSess.link.inboundLoss()
            let rtt2 = Double(hop2.rttNs) / 1e9
            let cost = rtt1 + rtt2 + (loss1 + hop2.loss) * MeshWireHelpers.wayLossCostSeconds
            candidates.append((n.id, cost))
        }
        candidates.sort { $0.cost < $1.cost }
        return Array(candidates.prefix(MeshWireHelpers.maxWays).map(\.id))
    }

    // MARK: - Handshake Dialing, Inbound Demux & TypeVia Relay

    private func initiateDial(peerID: MeshID, psk: Data, addr: MeshAddrPort?, relayBy: MeshID?) {
        let key = DialKey(peerID: peerID, isRelay: relayBy != nil, target: addr, relayBy: relayBy)
        // Never overwrite an in-flight initiator: the reply to the
        // first hello cannot finish a second initiator, so replacing
        // it every throttle interval livelocked dials whose handshake
        // RTT exceeded the throttle. Resend the same hello instead.
        if let existing = stateLock.withLock({ $0.pendingDials[key] }) {
            existing.lastSentAt = MeshClock.now()
            if let addr {
                _ = try? door.ensureOpen()
                door.send(existing.obfs.wrap(existing.hello), to: addr)
            } else if let relayBy {
                sendVia(relayID: relayBy, targetID: peerID, how: 0, bareDatagram: existing.hello)
            }
            return
        }
        guard let initr = try? TsubasaInitiator(psk: psk, caps: Self.meshCaps) else { return }
        guard let hello = try? initr.makeHello() else { return }
        let obfs = Obfuscator(psk: psk, mode: .plain)
        let pending = PendingDial(peerID: peerID, psk: psk, obfs: obfs, initiator: initr, targetAddr: addr, relayBy: relayBy, hello: hello)
        pending.lastSentAt = MeshClock.now()
        let inserted = stateLock.withLock { st -> Bool in
            guard st.running, st.pendingDials[key] == nil else { return false }
            st.pendingDials[key] = pending
            return true
        }
        guard inserted else { return }

        if let addr {
            _ = try? door.ensureOpen()
            door.send(obfs.wrap(hello), to: addr)
        } else if let relayBy {
            sendVia(relayID: relayBy, targetID: peerID, how: 0, bareDatagram: hello)
        }
    }

    /// keepOver wire for retiring/rejecting a session, or nil when sending one
    /// would be pointless: while a session is still PQ-pending and un-upgraded,
    /// keepOver seals under phase-0 keys and the peer — which expects KEM
    /// frames until the upgrade completes — drops it as `firstKeys`. Sending
    /// it anyway only looked like a farewell in our logs while the peer kept
    /// a zombie session (suspected in the win-asu talk down=0 reports), so
    /// skip it and let the peer's own timeout / our re-handshake replace it.
    /// Once upgraded (or on a plain non-PQ session) keepOver decodes normally.
    /// Build 103: keepOver datagrams for every open path of the session
    /// (official `link.Farewell`), empty while PQ-pending (see above).
    private func keepOverWires(_ sess: PeerSession, anew: Bool) -> [Data] {
        guard !sess.link.isPQPending else { return [] }
        return sess.link.encodeKeepOverAllPaths(anew: anew)
    }

    /// keepOverWires + Build 103 keep counter. Caller holds stateLock.
    private func keepOverWiresLocked(_ st: inout State, _ sess: PeerSession, anew: Bool) -> [Data] {
        let wires = keepOverWires(sess, anew: anew)
        if !wires.isEmpty {
            st.keepOverTxCount[sess.peerID, default: 0] += 1
        }
        return wires
    }

    /// Whether a packet generated for `sess` could actually leave:
    /// checked before generating asks, whose question counters must
    /// not advance for packets that never left the device.
    /// Caller holds stateLock.
    private func canSendLocked(_ st: inout State, on sess: PeerSession) -> Bool {
        if let relayID = sess.relayBy {
            return (st.peerSessions[relayID] ?? []).contains {
                $0.isDirect && !$0.link.isSilent && !$0.link.isPQPending
            }
        }
        return door.isOpen && sess.remoteAddr != nil
    }

    /// Sends one sealed datagram; returns whether it actually left.
    /// lastTX/unanswered bookkeeping only advances on success — a
    /// failed send previously counted as "asked, unanswered" and fed
    /// the silent criterion that retired healthy sessions.
    @discardableResult
    private func sendSealed(_ wire: Data, on sess: PeerSession) -> Bool {
        let sent: Bool
        if let relayID = sess.relayBy {
            let how: UInt8 = sess.mine ? 0 : FrameCodec.viaToMaker
            sent = sendVia(relayID: relayID, targetID: sess.peerID, how: how, bareDatagram: wire)
        } else if let addr = sess.remoteAddr {
            sent = door.send(sess.shaper.wrap(wire), to: addr)
        } else {
            sent = false
        }
        if sent {
            let now = MeshClock.now()
            sess.lastTX = now
            sess.markTX(now: now)
        }
        return sent
    }

    @discardableResult
    private func sendVia(relayID: MeshID, targetID: MeshID, how: UInt8, bareDatagram: Data) -> Bool {
        // Try every direct session to the relay, healthiest first: the
        // first-listed could be silent/PQ-pending (encodeVia throws)
        // while another direct session was usable.
        let now = MeshClock.now()
        let relays: [PeerSession] = stateLock.withLock { st in
            (st.peerSessions[relayID] ?? [])
                .filter { $0.isDirect && !$0.link.isSilent }
                .sorted { a, b in
                    let ap = a.link.isPQPending ? 1 : 0
                    let bp = b.link.isPQPending ? 1 : 0
                    if ap != bp { return ap < bp }
                    return now.timeIntervalSince(a.lastRX) < now.timeIntervalSince(b.lastRX)
                }
        }
        for directRelay in relays {
            if let viaWire = try? directRelay.link.encodeVia(node: targetID.raw, how: how, datagram: bareDatagram),
               sendSealed(viaWire, on: directRelay) {
                return true
            }
        }
        return false
    }

    private func peekSID(_ shaper: any WireShaper, _ pkt: Data) -> UInt32? {
        if let short = shaper as? ShortObfuscator {
            return short.peekSID(pkt)
        }
        if let full = shaper as? Obfuscator {
            return full.peekSID(pkt)
        }
        return nil
    }

    private func handleDoorDatagram(_ pkt: Data, from: MeshAddrPort) {
        // 1. Check BEP 5/43/44 DHT packets first (bencoded dict starting with 'd').
        if let dht = lifecycleLock.withLock({ $0.dhtNode }), !pkt.isEmpty, pkt[pkt.startIndex] == UInt8(ascii: "d"), dht.take(from: from, packet: pkt) {
            return
        }
        // Ignore knock packets and anything oversized for a mesh wire.
        if pkt.count < Obfuscator.overhead || pkt.count > 2048 { return }
        guard stateLock.withLock({ $0.running }) else { return }

        // 2. Fast path: source last authenticated as a session. Then
        // SID-peek routing: only the session whose SID the packet
        // names gets a full unwrap, instead of unwrapping with every
        // session/pending/responder key per packet (O(N) crypto on
        // ioQueue, an unauthenticated-flood amplifier).
        let hinted: PeerSession? = stateLock.withLock { st in
            guard let sid = st.demuxSourceSID[from] else { return nil }
            return st.sessionsBySID[sid]
        }
        if let s = hinted, s.isDirect, peekSID(s.shaper, pkt) == s.link.id,
           let inner = try? s.shaper.unwrap(pkt) {
            processSessionInner(inner, on: s, from: from)
            return
        }
        let sessions = stateLock.withLock { Array($0.sessionsBySID.values) }
        for s in sessions where s.isDirect {
            if peekSID(s.shaper, pkt) == s.link.id,
               let inner = try? s.shaper.unwrap(pkt) {
                // remoteAddr moves only after AEAD success inside
                // processSessionInner (P0).
                processSessionInner(inner, on: s, from: from)
                return
            }
        }

        // 3. Unauthenticated remainder (handshake replies/hellos and
        // garbage): rate-limit the expensive finish/accept attempts.
        // Legitimate handshakes are a few packets per dial; a flood
        // must not starve maintenance/talk on ioQueue.
        let allowed: Bool = stateLock.withLock { st in
            let now = MeshClock.now()
            if now.timeIntervalSince(st.demuxWindowStart) >= 1.0 {
                st.demuxWindowStart = now
                st.demuxWindowCount = 0
            }
            st.demuxWindowCount += 1
            return st.demuxWindowCount <= 200
        }
        guard allowed else { return }

        // Pending replies: the dial aimed at this source first.
        let pendings = stateLock.withLock { Array($0.pendingDials.values) }
            .filter { $0.relayBy == nil }
            .sorted { a, b in
                (a.targetAddr == from ? 0 : 1) < (b.targetAddr == from ? 0 : 1)
            }
        for p in pendings {
            if let inner = try? p.obfs.unwrap(pkt),
               let session = try? p.initiator.finish(response: inner) {
                completeOutboundSession(pending: p, session: session, remoteAddr: from, relayBy: nil)
                return
            }
        }

        // Inbound hellos: peek the first 4 inner bytes (isInit is
        // 00 00 00 00) before a full unwrap + accept per responder.
        let resps = stateLock.withLock { Array($0.responders) }
        for (pid, entry) in resps {
            guard entry.obfs.peekSID(pkt) == 0,
                  let inner = try? entry.obfs.unwrap(pkt), TsubasaCrypto.isInit(inner),
                  let (responses, maybeSess) = try? entry.resp.acceptPieces(hello: inner, from: from.ip.description) else {
                continue
            }
            for r in responses {
                door.send(entry.obfs.wrap(r), to: from)
            }
            if let sess = maybeSess {
                completeInboundSession(peerID: pid, psk: entry.psk, obfs: entry.obfs, session: sess, remoteAddr: from, relayBy: nil)
            }
            return
        }
    }

    private func handleInboundVia(from relayID: MeshID, node otherRaw: Data, how: UInt8, datagram: Data) {
        guard let otherID = MeshID(data: otherRaw) else { return }
        // Bare via datagrams are one mesh wire; anything larger is not.
        guard datagram.count <= 1600 else { return }
        if (how & FrameCodec.viaPassedOn) == 0 {
            // Strict 1-hop blind relay forwarding (`relay/via.go`),
            // rate-limited per source so an authenticated peer cannot
            // spend unbounded relay bandwidth/battery through us.
            let canForward = stateLock.withLock { st -> Bool in
                guard let me = st.map.node(st.map.selfID),
                      me.cert.can.contains(.relay),
                      !me.cert.can.contains(.revoked),
                      !st.outPeerIDs.contains(relayID),
                      st.map.deal(a: relayID, b: otherID) else {
                    return false
                }
                let now = MeshClock.now()
                var win = st.viaForwardWindow[relayID] ?? (start: now, packets: 0, bytes: 0)
                if now.timeIntervalSince(win.start) >= 1.0 {
                    win = (start: now, packets: 0, bytes: 0)
                }
                win.packets += 1
                win.bytes += datagram.count
                st.viaForwardWindow[relayID] = win
                return win.packets <= 2000 && win.bytes <= 2 * 1024 * 1024
            }
            if canForward && sendVia(relayID: otherID, targetID: relayID, how: how | FrameCodec.viaPassedOn, bareDatagram: datagram) {
                stateLock.withLock { $0.handedOnBytes &+= UInt64(datagram.count) }
            }
            return
        }

        // Packet was relayed once and is destined for us. Deliver only
        // to a session that actually belongs to this relay/direction:
        // a via packet must not be injected into a direct session.
        let toMaker = (how & FrameCodec.viaToMaker) != 0
        if toMaker {
            let pending = stateLock.withLock { $0.pendingDials[DialKey(peerID: otherID, isRelay: true, target: nil, relayBy: relayID)] }
            if let p = pending, let sess = try? p.initiator.finish(response: datagram) {
                completeOutboundSession(pending: p, session: sess, remoteAddr: nil, relayBy: relayID)
                return
            }
            if datagram.count >= 4 {
                let sid = (UInt32(datagram[datagram.startIndex]) << 24)
                    | (UInt32(datagram[datagram.startIndex + 1]) << 16)
                    | (UInt32(datagram[datagram.startIndex + 2]) << 8)
                    | UInt32(datagram[datagram.startIndex + 3])
                if let sess = stateLock.withLock({ $0.sessionsBySID[sid] }),
                   sess.peerID == otherID, sess.relayBy == relayID, sess.mine {
                    processSessionInner(datagram, on: sess, from: nil)
                }
            }
        } else {
            if TsubasaCrypto.isInit(datagram) {
                let entry = stateLock.withLock { st -> (psk: Data, obfs: Obfuscator, short: ShortObfuscator, resp: TsubasaResponder)? in
                    guard !st.outPeerIDs.contains(otherID),
                          st.map.deal(a: relayID, b: otherID) else { return nil }
                    return st.responders[otherID]
                }
                if let entry,
                   let (responses, maybeSess) = try? entry.resp.acceptPieces(hello: datagram, from: "via:\(relayID.hexString)") {
                    for r in responses {
                        sendVia(relayID: relayID, targetID: otherID, how: FrameCodec.viaToMaker, bareDatagram: r)
                    }
                    if let sess = maybeSess {
                        completeInboundSession(peerID: otherID, psk: entry.psk, obfs: entry.obfs, session: sess, remoteAddr: nil, relayBy: relayID)
                    }
                }
            } else if datagram.count >= 4 {
                let sid = (UInt32(datagram[datagram.startIndex]) << 24)
                    | (UInt32(datagram[datagram.startIndex + 1]) << 16)
                    | (UInt32(datagram[datagram.startIndex + 2]) << 8)
                    | UInt32(datagram[datagram.startIndex + 3])
                if let sess = stateLock.withLock({ $0.sessionsBySID[sid] }),
                   sess.peerID == otherID, sess.relayBy == relayID, !sess.mine {
                    processSessionInner(datagram, on: sess, from: nil)
                }
            }
        }
    }

    /// Shared session acceptance. No canonical rejection at
    /// completion: rejecting a PQ-pending session stranded the peer
    /// with a zombie (keepOver is undecodable pre-upgrade) and
    /// retiring the old sessions for an unproven new one blackholed
    /// the peer if the new session died. Sessions coexist (bounded)
    /// and the tick's canonical sweep retires duplicates once a
    /// healthy canonical session is proven. Caller holds stateLock.
    /// Returns retire wires for sessions evicted by the per-peer cap.
    private func acceptSessionLocked(
        _ st: inout State, _ ps: PeerSession, now: Date
    ) -> (accepted: Bool, retireWires: [(PeerSession, Data)], talk: TalkBox?) {
        guard st.running else { return (false, [], nil) }
        // SID collision: never overwrite another session's demux entry
        // (packets would decode against the wrong peer's keys).
        if let existing = st.sessionsBySID[ps.link.id], existing !== ps {
            return (false, [], nil)
        }
        var list = st.peerSessions[ps.peerID] ?? []
        var retiring: [(PeerSession, Data)] = []
        // Per-peer cap: evict oldest non-forced, non-spoken sessions
        // whose keepOver is decodable; if none can go, reject new.
        while list.count >= 8 {
            let spokenSID = st.spokenSID[ps.peerID]
            guard let victim = list
                .filter({
                    !st.isForcedRelaySession(ps.peerID, relayBy: $0.relayBy)
                        && $0.link.id != spokenSID
                        && (!$0.link.isPQPending
                            || now.timeIntervalSince($0.createdAt) >= 16.0)
                })
                .min(by: { $0.createdAt < $1.createdAt }) else {
                return (false, retiring, nil)
            }
            list.removeAll { $0 === victim }
            st.sessionsBySID.removeValue(forKey: victim.link.id)
            // Build 115: local Over only, NO keepOver wire. Official
            // stands() never farewells duplicates; a keepOver makes the
            // official client redial immediately with no backoff, which
            // fed the session-storm loop. Zombie dies by silent rule.
        }
        list.append(ps)
        st.peerSessions[ps.peerID] = list
        st.sessionsBySID[ps.link.id] = ps
        st.map.up(ps.peerID, now: now)
        st.peerDialFailures[ps.peerID] = 0
        st.peerNextDialAt.removeValue(forKey: ps.peerID)
        st.peerWithoutSessionSince.removeValue(forKey: ps.peerID)
        // Record spoken immediately (spokenSince must date from the
        // switch, not the next tick, or other/doubt misjudge age).
        let best = bestSessionLocked(&st, for: ps.peerID)
        _ = noteSpokenLocked(&st, for: ps.peerID, best: best, now: now)
        if best === ps {
            let digest = st.map.digestFor(ps.peerID)
            ps.link.sayHave(digest: digest.raw, half: halfLocked(&st, for: ps.peerID))
        }
        return (true, retiring, st.talks[ps.peerID])
    }

    private func completeOutboundSession(pending: PendingDial, session: TsubasaSession, remoteAddr: MeshAddrPort?, relayBy: MeshID?) {
        // The dial must still be current: a stop/revoke/PSK rotation
        // since the hello must not resurrect a session afterwards.
        let stillCurrent = stateLock.withLock { st in
            st.running
                && st.pendingDials.values.contains { $0 === pending }
                && st.responders[pending.peerID]?.psk == pending.psk
        }
        guard stillCurrent else { return }
        let baseWire = relayBy == nil ? 1360 : (1360 - MeshWireHelpers.wayRoom)
        let maxWire = max(PathReach.reachMin, baseWire)
        guard let link = try? TsubasaLink(session: session, maxWire: maxWire) else { return }
        let shaper: any WireShaper = session.hasCapability(TsubasaCrypto.cap312) ? pending.obfs.short() : pending.obfs
        link.setObfsOverhead(relayBy == nil ? shaper.overhead : 0)
        link.setPathByWay(0, isRelay: relayBy != nil)
        link.wantReports(PathSet.reportEverySeconds)
        link.setHandshakeRTT(MeshClock.now().timeIntervalSince(pending.startedAt))

        // PQ initiation is not swallowed: a throw used to leave a
        // PQ-pending session with no initiator flag that pqTick could
        // never drive. Abort the completion and let dial retry.
        let pqFrames: [Data]
        do {
            pqFrames = try link.pqInitiate()
        } catch {
            logger?("mesh-link: pqInitiate failed peer=\(pending.peerID.hexString.prefix(8)): \(error.localizedDescription)")
            stateLock.withLock { st in
                st.pendingDials = st.pendingDials.filter { $0.value !== pending }
            }
            return
        }
        if link.isPQPending && pqFrames.isEmpty {
            logger?("mesh-link: pqInitiate produced no frames peer=\(pending.peerID.hexString.prefix(8))")
            stateLock.withLock { st in
                st.pendingDials = st.pendingDials.filter { $0.value !== pending }
            }
            return
        }
        let ps = PeerSession(peerID: pending.peerID, psk: pending.psk, mine: true, link: link, shaper: shaper, remoteAddr: remoteAddr, relayBy: relayBy)
        let now = MeshClock.now()
        let (accepted, retireWires, talkToWake) = stateLock.withLock { st in
            st.pendingDials.removeValue(forKey: DialKey(peerID: pending.peerID, isRelay: relayBy != nil, target: pending.targetAddr, relayBy: relayBy))
            return acceptSessionLocked(&st, ps, now: now)
        }
        for (oldSess, koWire) in retireWires { sendSealed(koWire, on: oldSess) }
        guard accepted else {
            // Rejected after PQ initiation (cap/SID): the peer holds a
            // responder zombie until its PQ timeout; nothing decodable
            // can tell it sooner. Log for diagnosis.
            logger?("mesh-link: outbound session not accepted peer=\(pending.peerID.hexString.prefix(8)) sid=\(link.id)")
            return
        }
        if let line = meshLogLine("mesh-link: session established peer=\(pending.peerID.hexString.prefix(8)) sid=\(link.id) mine=true pqPending=\(link.isPQPending) relay=\(relayBy != nil)") { logger?(line) }
        if link.isPQPending {
            let needDrive = stateLock.withLock { st -> Bool in
                if st.pqDriveScheduled { return false }
                st.pqDriveScheduled = true
                st.pqDriveScheduledAt = MeshClock.now()
                return true
            }
            if needDrive { schedulePQDrive() }
        }
        if !pqFrames.isEmpty {
            for f in pqFrames { sendSealed(f, on: ps) }
        } else {
            for w in link.tell() { sendSealed(w, on: ps) }
        }
        talkToWake?.conn.astray()
        onMapChanged?()
    }

    private func completeInboundSession(peerID: MeshID, psk: Data, obfs: Obfuscator, session: TsubasaSession, remoteAddr: MeshAddrPort?, relayBy: MeshID?) {
        let stillCurrent = stateLock.withLock { st in
            st.running && st.responders[peerID]?.psk == psk
        }
        guard stillCurrent else { return }
        let baseWire = relayBy == nil ? 1360 : (1360 - MeshWireHelpers.wayRoom)
        let maxWire = max(PathReach.reachMin, baseWire)
        guard let link = try? TsubasaLink(session: session, maxWire: maxWire) else { return }
        let shaper: any WireShaper = session.hasCapability(TsubasaCrypto.cap312) ? obfs.short() : obfs
        link.setObfsOverhead(relayBy == nil ? shaper.overhead : 0)
        link.setPathByWay(0, isRelay: relayBy != nil)
        link.wantReports(PathSet.reportEverySeconds)
        if let remoteAddr {
            link.sayFrom(ip: remoteAddr.ip.bytes, port: remoteAddr.port)
        }
        let ps = PeerSession(peerID: peerID, psk: psk, mine: false, link: link, shaper: shaper, remoteAddr: remoteAddr, relayBy: relayBy)
        let now = MeshClock.now()
        let (accepted, retireWires, talkToWake) = stateLock.withLock { st in
            acceptSessionLocked(&st, ps, now: now)
        }
        for (oldSess, koWire) in retireWires { sendSealed(koWire, on: oldSess) }
        guard accepted else {
            logger?("mesh-link: inbound session not accepted peer=\(peerID.hexString.prefix(8)) sid=\(link.id)")
            return
        }
        if let line = meshLogLine("mesh-link: session established peer=\(peerID.hexString.prefix(8)) sid=\(link.id) mine=false pqPending=\(link.isPQPending) relay=\(relayBy != nil)") { logger?(line) }
        for w in link.tell() { sendSealed(w, on: ps) }
        talkToWake?.conn.astray()
        onMapChanged?()
    }

    /// `from` is the UDP source for direct sessions, nil for relayed
    /// (`via`) delivery. It is unauthenticated until the AEAD decode
    /// succeeds: it may only move `remoteAddr` after success, and an
    /// `.authFailed` from an unknown source never counts toward
    /// retirement (see `MeshSessionPolicy.authFailureCounts`).
    private func processSessionInner(_ inner: Data, on ps: PeerSession, from: MeshAddrPort?) {
        let wasPQPending = ps.link.isPQPending
        let path: UInt8
        let events: [LinkEvent]
        do {
            let decoded = try ps.link.decodeWithPath(inner)
            path = decoded.path
            events = decoded.events
            // Build 115 (official relay.go ByWay per packet): a relay
            // session's path>0 must not look direct just because it was
            // auto-opened on first packet with byWay=false.
            ps.link.setPathByWay(path, isRelay: from == nil)
        } catch {
            // Only authFailed counts toward retirement: replay/firstKeys are
            // thrown after a successful AEAD open (keys still match),
            // phaseNotReady means the peer upgraded to phase 1 before our PQ
            // ciphertext completed (never opened, proves nothing), and
            // short/wrong-session packets are stray traffic. Counting every
            // decode error let six duplicated datagrams retire a healthy
            // session and force a needless re-handshake.
            let kind = MeshDecodeFailureKind.classify(error)
            // P0 (Build 104): an auth failure from a source other than the
            // session's known remote address (or via a relay, which sees
            // the SID in the bare datagram) is forgeable by anyone who
            // captured a packet; record it as stray traffic so it can
            // never retire a healthy session.
            // Inside the PQ window an authFailed may just be a phase-1
            // packet classified before our keys exist; counting it
            // retired the session inside the 8 s recovery window.
            let countedKind: MeshDecodeFailureKind =
                (kind == .authFailed
                    && (ps.link.isPQPending
                        || !MeshSessionPolicy.authFailureCounts(source: from, known: ps.remoteAddr)))
                ? .phaseNotReady : kind
            let (tracker, shouldRetire) = ps.noteDecodeFailure(countedKind)
            // Peer is already sending phase-1 traffic while our upgrade is
            // still pending: immediately re-request the missing ciphertext
            // symbols (kemHave via pqTick, throttled) instead of waiting for
            // the next 1 Hz maintenance tick.
            if (kind == .phaseNotReady || kind == .authFailed), ps.mine, ps.link.isPQPending, ps.claimPQTick() {
                for w in ps.link.pqTick() { sendSealed(w, on: ps) }
            }
            let shouldLog = stateLock.withLock { st -> Bool in
                let now = MeshClock.now()
                guard now.timeIntervalSince(st.lastDecodeErrorLogAt) >= 1.0 else { return false }
                st.lastDecodeErrorLogAt = now
                return true
            }
            if shouldLog {
                let age = Int(MeshClock.now().timeIntervalSince(ps.createdAt))
                logger?("mesh-link: decode failed peer=\(ps.peerID.hexString.prefix(8)) sid=\(ps.link.id) kind=\(kind.rawValue) pqPending=\(ps.link.isPQPending) upgraded=\(ps.link.isSecured) mine=\(ps.mine) age=\(age)s \(tracker.diagnostic): \(error.localizedDescription)")
            }
            // A few auth failures can be stray/corrupt packets, but a run of
            // them means this session's keys no longer match the peer's: it
            // will never decode again, and keeping it blocks re-handshake
            // (the peer sees a live session and keeps using it). Retire it
            // the same way keepOver does; maintenance then re-dials the peer.
            if shouldRetire {
                let retired = stateLock.withLock { st -> Bool in
                    guard st.sessionsBySID[ps.link.id] === ps else { return false }
                    st.sessionsBySID.removeValue(forKey: ps.link.id)
                    if var list = st.peerSessions[ps.peerID] {
                        list.removeAll { $0 === ps }
                        if list.isEmpty {
                            st.peerSessions.removeValue(forKey: ps.peerID)
                            st.peerLastDeadAt[ps.peerID] = MeshClock.now()
                            st.map.down(ps.peerID, now: MeshClock.now())
                        } else {
                            st.peerSessions[ps.peerID] = list
                        }
                    }
                    return true
                }
                if retired {
                    // Tell the peer to drop its side too (anew: we will
                    // re-handshake) — but only when the session had upgraded
                    // / is not PQ-pending, else the phase-0 keepOver is
                    // dropped by the peer as firstKeys (see keepOverWires).
                    let keepOvers = keepOverWires(ps, anew: true)
                    for ko in keepOvers { sendSealed(ko, on: ps) }
                    let keepOverSent = !keepOvers.isEmpty
                    if keepOverSent {
                        stateLock.withLock { $0.keepOverTxCount[ps.peerID, default: 0] += 1 }
                    }
                    logger?("mesh-link: retired undecodable session peer=\(ps.peerID.hexString.prefix(8)) sid=\(ps.link.id) reason=consecutiveAuthFailed keepOver=\(keepOverSent) \(tracker.diagnostic), will re-handshake")
                    ioQueue.async { [weak self] in self?.maintenanceTick() }
                }
            }
            return
        }
        ps.noteDecodeSuccess()
        // P0 (Build 104): only a successfully authenticated packet may
        // move the session's remote address (peer roaming / NAT rebinding).
        if let from, ps.isDirect {
            ps.remoteAddr = from
        }
        let now = MeshClock.now()
        ps.lastRX = now
        ps.markRX()
        stateLock.withLock { st in
            st.lastAnyPeerRXAt = now
            st.silentDoorRecoveryCount = 0
            if let from, ps.isDirect {
                if st.demuxSourceSID.count > 256 {
                    st.demuxSourceSID.removeAll()
                }
                st.demuxSourceSID[from] = ps.link.id
            }
        }
        if wasPQPending && !ps.link.isPQPending {
            logger?("mesh-link: pq complete peer=\(ps.peerID.hexString.prefix(8)) sid=\(ps.link.id) mine=\(ps.mine) age=\(Int(now.timeIntervalSince(ps.createdAt)))s")
            for w in ps.link.tell() { sendSealed(w, on: ps) }
        }

        var wakeConns: [StreamConn] = []
        for ev in events {
            switch ev {
            case .reply(let frames):
                for f in frames { sendSealed(f, on: ps) }
                // Once PQ finishes, emit initial FieldHave immediately.
                if !ps.link.isPQPending {
                    for w in ps.link.tell() { sendSealed(w, on: ps) }
                }

            case .answer(let p):
                if let rep = ps.link.tellOn(path: p) {
                    sendSealed(rep, on: ps)
                }

            case .keepOver(let anew):
                let (becameEmpty, keepLog) = stateLock.withLock { st -> (Bool, String) in
                    st.keepOverRxCount[ps.peerID, default: 0] += 1
                    st.sessionsBySID.removeValue(forKey: ps.link.id)
                    var empty = false
                    if var list = st.peerSessions[ps.peerID] {
                        list.removeAll { $0 === ps }
                        if list.isEmpty {
                            st.peerSessions.removeValue(forKey: ps.peerID)
                            st.map.down(ps.peerID, now: now)
                            empty = true
                        } else {
                            st.peerSessions[ps.peerID] = list
                        }
                    }
                    _ = noteSpokenLocked(&st, for: ps.peerID,
                                          best: bestSessionLocked(&st, for: ps.peerID), now: now)
                    if empty && !anew {
                        // Peer stopped for good: back off redial instead
                        // of hammering a stopped node every few seconds.
                        let failures = max(st.peerDialFailures[ps.peerID] ?? 0, 2)
                        st.peerDialFailures[ps.peerID] = failures
                        st.peerNextDialAt[ps.peerID] = now.addingTimeInterval(
                            MeshSessionPolicy.dialBackoff(failures: failures, forced: st.isExitPeer(ps.peerID)))
                        st.peerLastDeadAt[ps.peerID] = now
                    }
                    let log = "mesh-link: keepOver rx peer=\(ps.peerID.hexString.prefix(8)) sid=\(ps.link.id) mine=\(ps.mine) direct=\(ps.isDirect) spoken=\(st.spokenSID[ps.peerID].map(String.init) ?? "none") sessions=\(st.peerSessions[ps.peerID]?.count ?? 0) haveRx=\(st.haveRxCount[ps.peerID] ?? 0) keepTx=\(st.keepOverTxCount[ps.peerID] ?? 0) keepRx=\(st.keepOverRxCount[ps.peerID] ?? 0)"
                    return (empty, log)
                }
                logger?(keepLog)
                if becameEmpty {
                    onMapChanged?()
                    ioQueue.async { [weak self] in self?.maintenanceTick() }
                }

            case .ack:
                let conns = stateLock.withLock { st -> [StreamConn] in
                    var out: [StreamConn] = []
                    if let tb = st.talks[ps.peerID] { out.append(tb.conn) }
                    for (k, tb) in st.besideTalks where k.peerID == ps.peerID {
                        out.append(tb.conn)
                    }
                    return out
                }
                wakeConns.append(contentsOf: conns)

            case .have(let digestRaw, let peerHalf):
                guard let d = MeshDigest(data: digestRaw) else { continue }
                let (enteredNow, digestChanged, existingTalk, talkToAstray, talkToPing, haveLogs) = stateLock.withLock { st -> (Bool, Bool, TalkBox?, TalkBox?, TalkBox?, [String]) in
                    let wasIn = st.map.isIn
                    let prevDigest = ps.peerHaveDigest
                    let wasSaidHave = ps.peerHasSaidHave
                    ps.peerHaveDigest = d
                    ps.peerHalf = peerHalf
                    ps.peerHasSaidHave = true
                    st.haveRxCount[ps.peerID, default: 0] += 1
                    // map.have only from the spoken session (below):
                    // a non-spoken digest entering the sync state
                    // machine caused spurious list exchanges.
                    var justEntered = false
                    var logs: [String] = []
                    var pingTalk: TalkBox? = nil
                    var astrayTalk: TalkBox? = nil
                    // Official heard()/have(): only the spoken (best) session's
                    // have names the talk. A have on another session is stored
                    // on that session (link.Had) for when it becomes spoken,
                    // but must not tear down the talk or move the peer half:
                    // a stale relay/old-incarnation session doing so was
                    // killing the live talk and desyncing the token.
                    // Build 103 exception, official neighbour.other(): if the
                    // spoken session has been spoken long enough that a have
                    // crossing in flight cannot explain this, the peer speaks
                    // on THIS session and has none of our spoken one (it began
                    // anew; its keepOver was lost) — retire the spoken one
                    // (local Over, no farewell) and let this have name the talk.
                    var spoken = bestSessionLocked(&st, for: ps.peerID)
                    // Refresh spokenSince at the moment of switch so
                    // other/doubt ages are not stale by up to a tick.
                    let preNoted = noteSpokenLocked(&st, for: ps.peerID, best: spoken, now: now)
                    if let log = preNoted.log { logs.append(log) }
                    switch preNoted.change {
                    case .none: break
                    case .astray(let t): astrayTalk = t
                    case .ping(let t): pingTalk = t
                    }
                    if let cur = spoken, cur !== ps {
                        let spokenAge = st.spokenSince[ps.peerID].map { now.timeIntervalSince($0) } ?? 0
                        if MeshSessionPolicy.otherShouldRetire(
                            saidHave: !wasSaidHave && now.timeIntervalSince(cur.lastRX) > max(cur.link.answerTimeSeconds(), 1.0),
                            spokenAge: spokenAge,
                            spokenAnswerTime: cur.link.answerTimeSeconds(),
                            otherAnswerTime: ps.link.answerTimeSeconds(),
                            haveOnForcedRelay: st.isForcedRelaySession(ps.peerID, relayBy: ps.relayBy)
                        ) {
                            st.sessionsBySID.removeValue(forKey: cur.link.id)
                            if var list = st.peerSessions[ps.peerID] {
                                list.removeAll { $0 === cur }
                                st.peerSessions[ps.peerID] = list.isEmpty ? nil : list
                            }
                            logs.append("mesh-other: peer=\(ps.peerID.hexString.prefix(8)) retiredSpoken=\(cur.link.id) haveOn=\(ps.link.id) spokenAge=\(Int(spokenAge))s haveRx=\(st.haveRxCount[ps.peerID] ?? 0) keepTx=\(st.keepOverTxCount[ps.peerID] ?? 0) keepRx=\(st.keepOverRxCount[ps.peerID] ?? 0)")
                            spoken = bestSessionLocked(&st, for: ps.peerID)
                            let noted = noteSpokenLocked(&st, for: ps.peerID, best: spoken, now: now)
                            if let log = noted.log { logs.append(log) }
                            switch noted.change {
                            case .none: break
                            case .astray(let t): astrayTalk = t
                            case .ping(let t): pingTalk = t
                            }
                            // Say have on the new spoken at once (speakOn).
                            if let spoken {
                                let digest = st.map.digestFor(ps.peerID)
                                spoken.link.sayHave(digest: digest.raw, half: halfLocked(&st, for: ps.peerID))
                            }
                        }
                    }
                    // spoken == nil means every session is silent,
                    // including this one: its have is stored on the
                    // session but must not name the talk or enter map
                    // sync as if spoken.
                    guard spoken === ps else {
                        return (false, prevDigest != d, nil, astrayTalk, pingTalk, logs)
                    }
                    st.map.have(from: ps.peerID, digest: d, now: now)
                    justEntered = !wasIn && st.map.isIn
                    st.peerDialFailures[ps.peerID] = 0
                    st.peerNextDialAt.removeValue(forKey: ps.peerID)
                    if let over = st.overHalf[ps.peerID], over != peerHalf {
                        st.overHalf.removeValue(forKey: ps.peerID)
                    }
                    st.peerHalves[ps.peerID] = peerHalf
                    // If an existing talk has a mismatched token (peer restarted), tear it down so it re-establishes cleanly.
                    let expectedTok = MeshWireHelpers.talkToken(
                        selfID: st.map.selfID,
                        peerID: ps.peerID,
                        selfHalf: halfLocked(&st, for: ps.peerID),
                        peerHalf: peerHalf
                    )
                    if let cur = st.talks[ps.peerID] {
                        if cur.token != expectedTok {
                            st.talks.removeValue(forKey: ps.peerID)
                            return (justEntered, prevDigest != d, cur, astrayTalk, pingTalk, logs)
                        }
                        if !wasSaidHave && !cur.conn.isClosed {
                            return (justEntered, prevDigest != d, nil, astrayTalk ?? cur, pingTalk, logs)
                        }
                    }
                    return (justEntered, prevDigest != d, nil, astrayTalk, pingTalk, logs)
                }
                for line in haveLogs { logger?(line) }
                if haveLogs.contains(where: { $0.hasPrefix("mesh-other:") }) {
                    // speakOn: our have goes out on the new spoken now.
                    for w in ps.link.tell() { sendSealed(w, on: ps) }
                    ioQueue.async { [weak self] in self?.maintenanceTick() }
                }
                existingTalk?.conn.close()
                talkToAstray?.conn.astray()
                talkToPing?.conn.ping()
                if enteredNow {
                    rebuildPeerKeys()
                    onMapChanged?()
                }
                if enteredNow || digestChanged {
                    // Immediately flush any due map sync frames when peer digest changed.
                    ioQueue.async { [weak self] in self?.maintenanceTick() }
                }

            case .from(let ipBytes, let port):
                // Reflexive reports steer our advertised place: only a
                // public IPv4 with a real port, from a direct session,
                // counts. (Consensus across reporters is in
                // agreedPlace; a lone reporter is still trusted only
                // as far as official doorAt trusts it.)
                if advertiseSeen, ps.isDirect, port != 0,
                   let ip = MeshIP(bytes: ipBytes), ip.isIPv4, ip.isPubliclyReachable {
                    stateLock.withLock { st in
                        st.seenReflexive[ps.peerID] = MeshAddrPort(ip: ip, port: port)
                        refreshLocalReachedLocked(&st, now: now, force: true)
                    }
                }

            case .map(let msgs):
                let changed = stateLock.withLock { st -> Bool in
                    let wasIn = st.map.isIn
                    let ch = (try? st.map.hear(from: ps.peerID, messages: msgs, now: now)) ?? false
                    if !wasIn && st.map.isIn { return true }
                    return ch
                }
                if changed {
                    // Flush any due TypeMap frames (e.g. newly admitted peer's Cert) BEFORE tearing down stale-PSK sessions!
                    flushDueMapsNow()
                    rebuildPeerKeys()
                    onMapChanged?()
                    ioQueue.async { [weak self] in self?.maintenanceTick() }
                }

            case .via(let node, let how, let dgram):
                // Outs peers may be told the map (that is what outs is
                // for) but may not use relay/talk business paths.
                if !stateLock.withLock({ $0.outPeerIDs.contains(ps.peerID) }) {
                    handleInboundVia(from: ps.peerID, node: node, how: how, datagram: dgram)
                }

            case .stream(let token, let data):
                let (talkConn, dropReason) = receiveTalk(for: ps.peerID, token: token, session: ps, isFarewell: StreamConn.isFarewell(data))
                if let conn = talkConn {
                    let wasClosed = conn.isClosed
                    conn.receive(data, path: path)
                    if !wasClosed && conn.isClosed && !MeshWireHelpers.isBeside(token) {
                        talkEnded(for: ps.peerID)
                    }
                } else if !StreamConn.isFarewell(data) {
                    // Official said(): a packet for a talk that is over, or
                    // whose name this end has yet to hear, is dropped
                    // silently. Farewelling it killed the peer's replacement
                    // talk (same token after a half rotation) and deadlocked
                    // the pair into rx-drop/down=0.
                    let shouldLog: Bool = stateLock.withLock { st in
                        guard now.timeIntervalSince(st.lastTalkDropLogAt) >= 5.0 else { return false }
                        st.lastTalkDropLogAt = now
                        return true
                    }
                    if shouldLog {
                        logger?("mesh-talk: rx drop peer=\(ps.peerID.hexString.prefix(6)) reason=\(dropReason ?? "unknown") sid=\(ps.link.id) mine=\(ps.mine) relay=\(ps.relayBy != nil)")
                    }
                }

            case .data(let payload, _, _):
                // CapDatagramPacket direct UDP stream datagram demux (`0x01 | token | streamID | payload`).
                if let dg = DatagramPacketCodec.decode(payload),
                   let conn = receiveTalk(for: ps.peerID, token: dg.token, session: ps).conn {
                    conn.deliverDatagram(streamID: dg.streamID, payload: dg.payload)
                }

            default:
                break
            }
        }
        for conn in wakeConns {
            conn.wake()
        }
    }

    // MARK: - Lazy Bidirectional StreamConn Talks (`relay/talk.go`, `relay/asked.go`)

    private struct TalkSpec {
        let peerID: MeshID
        let token: UInt32
        let isClient: Bool
        let isBeside: Bool
        let isExit: Bool
        let relayBy: MeshID?
        let peerHalf: UInt32
        let overhead: Int
    }

    private func getOrCreateTalk(for peerID: MeshID, viaRelay: MeshID? = nil) -> StreamConn? {
        enum Lookup {
            case existing(TalkBox, staleSession: (PeerSession, [Data])?, needRelayNudge: Bool)
            case create(TalkSpec, flushWires: [(PeerSession, Data)], needRelayNudge: Bool, closeTalks: [TalkBox] = [])
            case unavailable(needRelayNudge: Bool, wires: [(PeerSession, Data)] = [], closeTalks: [TalkBox] = [])
        }
        let effRelay = (viaRelay != nil && viaRelay != .zero) ? viaRelay : nil
        let lookup: Lookup = stateLock.withLock { st in
            guard st.map.knows(peerID), let sess = bestSessionLocked(&st, for: peerID, preferredRelay: effRelay) else {
                return .unavailable(needRelayNudge: effRelay != nil)
            }
            let needNudge = (effRelay != nil && sess.relayBy != effRelay)
            let now = MeshClock.now()
            if let effRelay {
                if let existing = st.besideTalks.values.first(where: { $0.peerID == peerID && $0.relayBy == effRelay }) {
                    if !existing.conn.isClosed,
                       MeshWireHelpers.isBesideOf(token: existing.token, half: halfLocked(&st, for: peerID)) {
                        existing.lastActiveAt = now
                        let staleProbe = now.timeIntervalSince(sess.lastRX) > 6.0 ? (sess, sess.link.ask()) : nil
                        return .existing(existing, staleSession: staleProbe, needRelayNudge: needNudge)
                    }
                    let closedKeys = st.besideTalks.filter { $0.value === existing }.map(\.key)
                    for k in closedKeys { st.besideTalks.removeValue(forKey: k) }
                }
                // P0 (Build 104): beside admission cap (see
                // MeshSessionPolicy.besideAdmission).
                let forPeer = st.besideTalks.values.filter { $0.peerID == peerID && !$0.conn.isClosed }.count
                guard MeshSessionPolicy.besideAdmission(existingForPeer: forPeer, existingTotal: st.besideTalks.count, isExistingToken: false) else {
                    return .unavailable(needRelayNudge: needNudge)
                }
                // Beside token space is small (14-bit half + 16-bit
                // random): redraw on collision with a live token.
                var tok = MeshWireHelpers.besideToken(half: halfLocked(&st, for: peerID))
                var redraws = 0
                while st.besideTalks[TalkKey(peerID: peerID, token: tok)] != nil && redraws < 8 {
                    tok = MeshWireHelpers.besideToken(half: halfLocked(&st, for: peerID))
                    redraws += 1
                }
                return .create(TalkSpec(peerID: peerID, token: tok, isClient: true, isBeside: true, isExit: true, relayBy: effRelay, peerHalf: st.peerHalves[peerID] ?? sess.peerHalf, overhead: sess.link.streamOverhead()), flushWires: [], needRelayNudge: needNudge)
            }
            var flushWires: [(PeerSession, Data)] = []
            var closeTalks: [TalkBox] = []
            if let existing = st.talks[peerID] {
                if !existing.conn.isClosed {
                    // Verify the token still names the current halves:
                    // opening streams on a dead token blackholed until
                    // stream timeout when the peer had rotated its half.
                    if let peerHalf = st.peerHalves[peerID] {
                        let expected = MeshWireHelpers.talkToken(
                            selfID: st.map.selfID, peerID: peerID,
                            selfHalf: halfLocked(&st, for: peerID), peerHalf: peerHalf)
                        if existing.token != expected {
                            closeTalks = forgetTalksLocked(&st, for: peerID)
                            // fall through to create with current halves
                        } else {
                            existing.lastActiveAt = now
                            let staleProbe = now.timeIntervalSince(sess.lastRX) > 6.0 ? (sess, sess.link.ask()) : nil
                            return .existing(existing, staleSession: staleProbe, needRelayNudge: false)
                        }
                    } else {
                        existing.lastActiveAt = now
                        let staleProbe = now.timeIntervalSince(sess.lastRX) > 6.0 ? (sess, sess.link.ask()) : nil
                        return .existing(existing, staleSession: staleProbe, needRelayNudge: false)
                    }
                }
                // Official Mesh.ended: ended-there marks the peer half over
                // and lets the sessions go (wait for the peer's new half);
                // ended-here rotates our half and says it again.
                if existing.conn.isClosed {
                    let endedThere = existing.conn.endedThere
                    closeTalks.append(contentsOf: talkEndedLocked(&st, for: peerID, wires: &flushWires))
                    if endedThere {
                        return .unavailable(needRelayNudge: false, wires: flushWires, closeTalks: closeTalks)
                    }
                }
            }
            guard let peerHalf = knownPeerHalfLocked(&st, for: peerID, session: sess) else {
                return .unavailable(needRelayNudge: false, wires: flushWires, closeTalks: closeTalks)
            }
            // Official talksOn refuses a peer half that is over: no talk
            // until the peer comes back with another half.
            if st.overHalf[peerID] == peerHalf {
                return .unavailable(needRelayNudge: false, wires: flushWires, closeTalks: closeTalks)
            }
            let selfHalf = halfLocked(&st, for: peerID)
            let tok = MeshWireHelpers.talkToken(selfID: st.map.selfID, peerID: peerID, selfHalf: selfHalf, peerHalf: peerHalf)
            let isClient = st.map.selfID < peerID
            let isExit = st.isExitPeer(peerID)
            return .create(TalkSpec(peerID: peerID, token: tok, isClient: isClient, isBeside: false, isExit: isExit, relayBy: nil, peerHalf: peerHalf, overhead: sess.link.streamOverhead()), flushWires: flushWires, needRelayNudge: false, closeTalks: closeTalks)
        }

        switch lookup {
        case .unavailable(let needRelayNudge, let wires, let closeTalks):
            for (sess, wire) in wires { sendSealed(wire, on: sess) }
            for tb in closeTalks { tb.conn.close() }
            if needRelayNudge || !wires.isEmpty {
                ioQueue.async { [weak self] in self?.maintenanceTick() }
            }
            return nil
        case .existing(let box, let staleProbe, let needRelayNudge):
            if needRelayNudge {
                ioQueue.async { [weak self] in self?.maintenanceTick() }
            }
            if let (sess, kas) = staleProbe {
                for ka in kas { sendSealed(ka, on: sess) }
                box.conn.astray()
                ioQueue.async { [weak self] in self?.maintenanceTick() }
            }
            return box.conn
        case .create(let spec, let flushWires, let needRelayNudge, let closeTalks):
            if needRelayNudge {
                ioQueue.async { [weak self] in self?.maintenanceTick() }
            }
            for (sess, wire) in flushWires {
                sendSealed(wire, on: sess)
            }
            for tb in closeTalks { tb.conn.close() }
            // Construct StreamConn OUTSIDE stateLock because StreamConn.init synchronously invokes config.path()!
            let candidate = buildTalk(spec: spec)
            let (winner, won, displaced): (TalkBox?, Bool, TalkBox?) = stateLock.withLock { st in
                if spec.isBeside {
                    // P0 (Build 104): dedup atomically by (peer, relay),
                    // not just by token. Concurrent openStream(viaRelay:)
                    // calls each minted a random token and both inserted,
                    // leaving two beside talks for one lane with streams
                    // split between them. The cap is re-checked here too,
                    // since the lookup check races other creators.
                    if let cur = st.besideTalks.values.first(where: { $0.peerID == spec.peerID && $0.relayBy == spec.relayBy && !$0.conn.isClosed }) {
                        return (cur, false, nil)
                    }
                    let forPeer = st.besideTalks.values.filter { $0.peerID == spec.peerID && !$0.conn.isClosed }.count
                    guard MeshSessionPolicy.besideAdmission(existingForPeer: forPeer, existingTotal: st.besideTalks.count, isExistingToken: false) else {
                        return (nil, false, nil)
                    }
                    let k = TalkKey(peerID: spec.peerID, token: spec.token)
                    st.besideTalks[k] = candidate
                    return (candidate, true, nil)
                } else {
                    if let cur = st.talks[spec.peerID], cur.token == spec.token { return (cur, false, nil) }
                    let old = st.talks[spec.peerID]
                    st.talks[spec.peerID] = candidate
                    return (candidate, true, old)
                }
            }
            displaced?.conn.close()
            guard let winner else {
                candidate.conn.close()
                return nil
            }
            if won {
                startAcceptLoop(for: winner)
            } else {
                candidate.conn.close()
            }
            return winner.conn
        }
    }

    /// The peer half that names the main talk: as last said on the spoken
    /// session, falling back to this session's stored have only when no
    /// spoken half is known yet. A half belongs to the peer incarnation,
    /// not to the session that carried it.
    private func knownPeerHalfLocked(_ st: inout State, for peerID: MeshID, session: PeerSession) -> UInt32? {
        if session.peerHasSaidHave, bestSessionLocked(&st, for: peerID) === session {
            st.peerHalves[peerID] = session.peerHalf
            return session.peerHalf
        }
        // No fallback to a non-spoken session's stored half: that may
        // be an old incarnation's, and building the talk on it
        // blackholed streams until the spoken have arrived.
        return st.peerHalves[peerID]
    }

    /// Official `Mesh.forget(with, all)`: removes the main talk and every
    /// beside talk with the peer. Caller holds stateLock and must close
    /// the returned boxes after unlocking (close can re-enter via send).
    private func forgetTalksLocked(_ st: inout State, for peerID: MeshID) -> [TalkBox] {
        var out: [TalkBox] = []
        if let main = st.talks.removeValue(forKey: peerID) {
            out.append(main)
        }
        for (k, tb) in st.besideTalks where k.peerID == peerID {
            st.besideTalks.removeValue(forKey: k)
            out.append(tb)
        }
        return out
    }

    /// Official `Mesh.ended` for a closed main talk (see TalkEndedAction).
    /// Caller holds stateLock; wires are sent and the returned talks
    /// (main + beside, official `forget(with, all)` in both branches)
    /// are closed by the caller after unlocking.
    @discardableResult
    private func talkEndedLocked(_ st: inout State, for peerID: MeshID, wires: inout [(PeerSession, Data)]) -> [TalkBox] {
        guard let cur = st.talks[peerID], cur.conn.isClosed else { return [] }
        // P0 (Build 104): beside talks end with the main talk. They used
        // to survive peer-half-over / peer removal and could resume on a
        // later session under the old token.
        let forgotten = forgetTalksLocked(&st, for: peerID)
        switch Self.talkEndedAction(endedThere: cur.conn.endedThere) {
        case .peerHalfOver:
            st.overHalf[peerID] = cur.peerHalf
            // The peer ended it and lets every session of the two go
            // (official link.Over on all): retire ours so maintenance
            // re-dials and the peer returns with another half.
            for s in st.peerSessions[peerID] ?? [] {
                st.sessionsBySID.removeValue(forKey: s.link.id)
                for ko in keepOverWiresLocked(&st, s, anew: true) { wires.append((s, ko)) }
            }
            st.peerSessions.removeValue(forKey: peerID)
            st.map.down(peerID, now: MeshClock.now())
        case .rotateOwnHalf:
            let newHalf = MeshSessionPolicy.nextHalf(excluding: st.halves[peerID])
            st.halves[peerID] = newHalf
            // P0 (Build 104): re-say the new half only on the spoken
            // session (official `ended` -> `have(spoken)`); saying it on
            // every session let a have on a non-spoken session trigger
            // the peer's `other` retirement of its spoken session.
            if let spoken = bestSessionLocked(&st, for: peerID) {
                let digest = st.map.digestFor(peerID)
                spoken.link.sayHave(digest: digest.raw, half: newHalf)
                for wire in spoken.link.tell() {
                    wires.append((spoken, wire))
                }
            }
        }
        return forgotten
    }

    private func talkEnded(for peerID: MeshID) {
        var wires: [(PeerSession, Data)] = []
        let ended = stateLock.withLock { st -> [TalkBox] in
            talkEndedLocked(&st, for: peerID, wires: &wires)
        }
        guard let main = ended.first else { return }
        for (sess, wire) in wires { sendSealed(wire, on: sess) }
        for tb in ended { tb.conn.close() }
        logger?("mesh-talk: ended peer=\(peerID.hexString.prefix(6)) endedThere=\(main.conn.endedThere) forgotten=\(ended.count)")
        ioQueue.async { [weak self] in self?.maintenanceTick() }
        onMapChanged?()
    }

    private func receiveTalk(for peerID: MeshID, token: UInt32, session: PeerSession, isFarewell: Bool = false) -> (conn: StreamConn?, dropReason: String?) {
        enum Lookup {
            case existing(TalkBox)
            case create(TalkSpec, displaced: [TalkBox], wires: [(PeerSession, Data)])
            case unavailable(String, wires: [(PeerSession, Data)], closeTalks: [TalkBox] = [])
        }
        let lookup: Lookup = stateLock.withLock { st in
            // P0 (Build 104): `knows` first, including for an existing
            // beside token — a peer that was revoked/downgraded must not
            // keep feeding a talk created under its old rights.
            guard st.map.knows(peerID) else { return .unavailable("unknown-peer", wires: []) }
            if MeshWireHelpers.isBeside(token) {
                let k = TalkKey(peerID: peerID, token: token)
                if let existing = st.besideTalks[k] {
                    if !existing.conn.isClosed {
                        existing.lastActiveAt = MeshClock.now()
                        return .existing(existing)
                    }
                    st.besideTalks.removeValue(forKey: k)
                }
                // A farewell for a talk we do not have allocates nothing.
                if isFarewell { return .unavailable("beside-farewell-unknown", wires: []) }
                // The beside token embeds the maker's half (official
                // `isOf`): when the peer's half is known, a token naming
                // another half is not theirs to open. Unknown half (the
                // stream beat the have) is admitted under the cap below.
                if let peerHalf = st.peerHalves[peerID] ?? (session.peerHasSaidHave ? session.peerHalf : nil),
                   !MeshWireHelpers.isBesideOf(token: token, half: peerHalf) {
                    return .unavailable("beside-token-half-mismatch", wires: [])
                }
                // P0 (Build 104): beside admission cap — arbitrary beside
                // tokens from one authenticated peer must not allocate
                // unbounded StreamConns (iOS jetsam).
                let forPeer = st.besideTalks.values.filter { $0.peerID == peerID && !$0.conn.isClosed }.count
                guard MeshSessionPolicy.besideAdmission(existingForPeer: forPeer, existingTotal: st.besideTalks.count, isExistingToken: false) else {
                    return .unavailable("beside-cap", wires: [])
                }
                return .create(TalkSpec(peerID: peerID, token: token, isClient: false, isBeside: true, isExit: false, relayBy: session.relayBy, peerHalf: st.peerHalves[peerID] ?? session.peerHalf, overhead: session.link.streamOverhead()), displaced: [], wires: [])
            }
            if let existing = st.talks[peerID], existing.token == token {
                if !existing.conn.isClosed {
                    existing.lastActiveAt = MeshClock.now()
                    return .existing(existing)
                }
                var wires: [(PeerSession, Data)] = []
                let endedThere = existing.conn.endedThere
                let forgotten = talkEndedLocked(&st, for: peerID, wires: &wires)
                return .unavailable(endedThere ? "talk-ended-there" : "talk-ended-here", wires: wires, closeTalks: forgotten)
            }
            guard let peerHalf = knownPeerHalfLocked(&st, for: peerID, session: session) else {
                return .unavailable("no-peer-half", wires: [])
            }
            if st.overHalf[peerID] == peerHalf {
                return .unavailable("peer-half-over", wires: [])
            }
            let expected = MeshWireHelpers.talkToken(
                selfID: st.map.selfID,
                peerID: peerID,
                selfHalf: halfLocked(&st, for: peerID),
                peerHalf: peerHalf
            )
            guard token == expected else { return .unavailable("token-mismatch", wires: []) }
            if isFarewell { return .unavailable("farewell-unknown-talk", wires: []) }
            // Token names the current halves but the stored talk is from an
            // older pair (stream beat the have that would have replaced it):
            // replace it, as official talksOn/forget does — beside talks
            // of the old pair go with it.
            let displaced = forgetTalksLocked(&st, for: peerID)
            let isClient = st.map.selfID < peerID
            let isExit = st.isExitPeer(peerID)
            return .create(TalkSpec(peerID: peerID, token: token, isClient: isClient, isBeside: false, isExit: isExit, relayBy: nil, peerHalf: peerHalf, overhead: session.link.streamOverhead()), displaced: displaced, wires: [])
        }

        switch lookup {
        case .unavailable(let reason, let wires, let closeTalks):
            for (sess, wire) in wires { sendSealed(wire, on: sess) }
            for tb in closeTalks { tb.conn.close() }
            if !wires.isEmpty {
                ioQueue.async { [weak self] in self?.maintenanceTick() }
            }
            return (nil, reason)
        case .existing(let box):
            return (box.conn, nil)
        case .create(let spec, let displaced, let wires):
            for (sess, wire) in wires { sendSealed(wire, on: sess) }
            for tb in displaced { tb.conn.close() }
            let candidate = buildTalk(spec: spec)
            let (winner, won, raced): (TalkBox?, Bool, [TalkBox]) = stateLock.withLock { st in
                if spec.isBeside {
                    let k = TalkKey(peerID: spec.peerID, token: spec.token)
                    if let cur = st.besideTalks[k], !cur.conn.isClosed { return (cur, false, []) }
                    // Cap re-checked at insertion: the lookup check races
                    // concurrent creators on other sessions/threads.
                    let forPeer = st.besideTalks.values.filter { $0.peerID == spec.peerID && !$0.conn.isClosed }.count
                    guard MeshSessionPolicy.besideAdmission(existingForPeer: forPeer, existingTotal: st.besideTalks.count, isExistingToken: false) else {
                        return (nil, false, [])
                    }
                    st.besideTalks[k] = candidate
                    return (candidate, true, [])
                } else {
                    if let cur = st.talks[spec.peerID], cur.token == spec.token { return (cur, false, []) }
                    let old = forgetTalksLocked(&st, for: spec.peerID)
                    st.talks[spec.peerID] = candidate
                    return (candidate, true, old)
                }
            }
            for tb in raced { tb.conn.close() }
            guard let winner else {
                candidate.conn.close()
                return (nil, "beside-cap")
            }
            if won {
                startAcceptLoop(for: winner)
            } else {
                candidate.conn.close()
            }
            return (winner.conn, nil)
        }
    }

    private func buildTalk(spec: TalkSpec) -> TalkBox {
        let peerID = spec.peerID
        let token = spec.token
        let isClient = spec.isClient
        let isBeside = spec.isBeside
        let isExit = spec.isExit
        let relayBy = spec.relayBy
        let cfg = StreamConfig(
            client: isClient,
            send: { [weak self] pkt, filler in
                guard let self else { return false }
                return self.sendTalkPacket(peerID: peerID, token: token, packet: pkt, filler: filler, relayBy: relayBy)
            },
            // Cap312 lane wiring, same as the main tunnel: without it mesh
            // stream ACKs/data all ride the steady path of the best session.
            sendOnPath: { [weak self] path, pkt, filler in
                guard let self else { return false }
                return self.sendTalkPacket(peerID: peerID, token: token, on: path, packet: pkt, filler: filler, relayBy: relayBy)
            },
            overhead: spec.overhead,
            path: { [weak self] in
                guard let self else { return PathEstimator() }
                return self.stateLock.withLock { s in
                    self.bestSessionLocked(&s, for: peerID, preferredRelay: relayBy)?.link.steadyEstimator() ?? PathEstimator()
                }
            },
            paths: { [weak self] in
                guard let self else { return [] }
                return self.stateLock.withLock { s in
                    guard let link = self.bestSessionLocked(&s, for: peerID, preferredRelay: relayBy)?.link else { return [] }
                    return link.streamPaths().paths.map { (id: $0, account: link.estimator(on: $0)) }
                }
            },
            spread: { [weak self] in
                guard let self else { return 0 }
                return self.stateLock.withLock { s in
                    self.bestSessionLocked(&s, for: peerID, preferredRelay: relayBy)?.link.streamPaths().most ?? 0
                }
            },
            reads310: { true },
            reads312: { true },
            reporting: { [weak self] path, again in
                guard let self else { return }
                self.stateLock.withLock { s in
                    self.bestSessionLocked(&s, for: peerID, preferredRelay: relayBy)?.link.reportNow(path: path, again: again)
                }
            },
            owed: { [weak self] in
                guard let self else { return 0 }
                return self.stateLock.withLock { s in
                    self.bestSessionLocked(&s, for: peerID, preferredRelay: relayBy)?.link.owedBytes() ?? 0
                }
            },
            maxPacket: { [weak self] in
                guard let self else { return 1100 }
                return self.stateLock.withLock { s in
                    let p = self.bestSessionLocked(&s, for: peerID, preferredRelay: relayBy)?.link.maxStreamPayload(token: token) ?? 1100
                    return max(256, p)
                }
            },
            streamWindow: isExit ? nil : Self.nonExitStreamWindow,
            connWindow: isExit ? nil : Self.nonExitConnWindow,
            sendBuffer: isExit ? nil : Self.nonExitSendBuffer,
            maxRecvSpan: isExit ? nil : Self.nonExitMaxRecvSpan,
            maxRecvSets: isExit ? nil : Self.nonExitMaxRecvSets,
            maxDatagramsInBytes: isExit ? nil : Self.nonExitDatagramBytes,
            maxDatagramsYetBytes: isExit ? nil : min(64 << 10, Self.nonExitDatagramBytes),
            idleTimeoutSeconds: isBeside && !isClient ? 120.0 : 0.0,
            log: { [weak self] msg in
                self?.logger?("mesh-stream[\(peerID.hexString.prefix(6))]: \(msg)")
            }
        )
        let conn = StreamConn(config: cfg)
        return TalkBox(peerID: peerID, token: token, isClient: isClient, isBeside: isBeside, isExitBudget: isExit, relayBy: relayBy, conn: conn, peerHalf: spec.peerHalf)
    }

    private func sendTalkPacket(peerID: MeshID, token: UInt32, on path: UInt8? = nil, packet: Data, filler: Bool, relayBy: MeshID? = nil) -> Bool {
        let (pair, dropReason, shouldLog): ((PeerSession, Data)?, String?, Bool) = stateLock.withLock { st in
            guard let sess = bestSessionLocked(&st, for: peerID, preferredRelay: relayBy) else {
                let now = MeshClock.now()
                let logNow = now.timeIntervalSince(st.lastTalkDropLogAt) >= 5.0
                if logNow { st.lastTalkDropLogAt = now }
                return (nil, "no-session", logNow)
            }
            do {
                let wire = try (path.map { try sess.link.encodeStream(on: $0, token: token, packet: packet, filler: filler) } ?? sess.link.encodeStream(token: token, packet: packet, filler: filler))
                return ((sess, wire), nil, false)
            } catch {
                let now = MeshClock.now()
                let logNow = now.timeIntervalSince(st.lastTalkDropLogAt) >= 5.0
                if logNow { st.lastTalkDropLogAt = now }
                return (nil, error.localizedDescription, logNow)
            }
        }
        guard let (sess, wire) = pair else {
            if shouldLog, let dropReason {
                logger?("mesh-talk: send dropped peer=\(peerID.hexString.prefix(6)) reason=\(dropReason)")
            }
            return false
        }
        // Report actual delivery: claiming success for a packet that
        // never left suppressed StreamConn astray/retransmit logic.
        return sendSealed(wire, on: sess)
    }

    private func startAcceptLoop(for box: TalkBox) {
        acceptQueue.async { [weak self, weak box] in
            while let self, let box {
                do {
                    let stream = try box.conn.accept()
                    self.acceptQueue.async {
                        self.handleAcceptedStream(from: box.peerID, stream: stream)
                    }
                } catch {
                    break
                }
            }
        }
    }

    /// Handles inbound mesh streams (`:`, `tsubasa:`, `ip:`, `:port`, `udp::port`, `behind:port`, `host:port`).
    /// Denies unauthorized callers with `StreamResetCode.notGiven (5)`.
    private func handleAcceptedStream(from peerID: MeshID, stream: TsubasaStream) {
        let what = stream.addr
        if what == MeshHTTPClient.thingsAddr {
            let adapterIP = stateLock.withLock { $0.adapterIP.description }
            let all = thingsFinder.discover(adapterIP: adapterIP)
            let filtered = stateLock.withLock { st in
                all.filter { st.map.may(from: peerID, kind: .itsOwn, what: ":\($0.port)") }
            }
            if let data = try? JSONEncoder().encode(filtered) {
                try? stream.write(data)
            }
            stream.close()
            return
        }

        if what == MeshHTTPClient.keeperAddr {
            let allowed = stateLock.withLock { $0.map.may(from: peerID, kind: .itsKeeper, what: what) }
            handleKeeperStream(stream: stream, allowed: allowed)
            return
        }

        if what == "ip:" {
            handleWholePacketStream(from: peerID, stream: stream)
            return
        }

        // TCP/UDP port or behind/exit dial
        let isUDP = what.hasPrefix("udp:")
        let target = isUDP ? String(what.dropFirst(4)) : what
        if target.hasPrefix(":") {
            // Local host port (`:port` / `udp::port`)
            let allowed = stateLock.withLock { $0.map.may(from: peerID, kind: .itsOwn, what: what) }
            guard allowed, let port = UInt16(target.dropFirst()), port > 0 else {
                stream.reset(code: StreamResetCode.notGiven)
                return
            }
            #if os(macOS)
            let host = stateLock.withLock { $0.adapterIP.description }
            if isUDP {
                bridgeUDPStream(stream: stream, host: host, port: port)
            } else {
                bridgeTCPStream(stream: stream, host: host, port: port)
            }
            #else
            // iOS sandbox is consumer-only (cannot originate local host connections).
            _ = port
            stream.reset(code: StreamResetCode.notGiven)
            #endif
            return
        }

        // Host:port (`Behind` or `Exit`)
        guard let ep = ServerEndpoint.parse(target) else {
            stream.reset(code: StreamResetCode.dialFailed)
            return
        }
        // P0 (Build 104): snapshot the grants and behind prefixes; the
        // bridge re-checks every *resolved* address against them before
        // connecting. Checking only an IP literal here let a hostname
        // resolving to a private/metadata address (or DNS rebinding)
        // SSRF into the LAN under an exit grant.
        let (mayBehind, mayOut, behindPrefixes) = stateLock.withLock { st -> (Bool, Bool, [MeshPrefix]) in
            (
                st.map.may(from: peerID, kind: .behindIt, what: what),
                st.map.may(from: peerID, kind: .outOfIt, what: what),
                st.map.node(st.map.selfID)?.cert.behind ?? []
            )
        }
        guard mayBehind || mayOut else {
            stream.reset(code: StreamResetCode.notGiven)
            return
        }
        let validate: @Sendable (MeshIP) -> Bool = { ip in
            MeshSessionPolicy.exitAddressAllowed(
                isBehind: behindPrefixes.contains(where: { $0.contains(ip) }),
                isPubliclyReachable: ip.isPubliclyReachable,
                mayBehind: mayBehind,
                mayOut: mayOut
            )
        }
        if isUDP {
            bridgeUDPStream(stream: stream, host: ep.host, port: ep.port, validate: validate)
        } else {
            bridgeTCPStream(stream: stream, host: ep.host, port: ep.port, validate: validate)
        }
    }

    private func handleKeeperStream(stream: TsubasaStream, allowed: Bool) {
        defer { stream.close() }
        guard let raw = try? stream.read(maxBytes: 65536, timeoutSeconds: 5.0), !raw.isEmpty else { return }
        if !allowed {
            let body = Data("the machine that asks is not one that may see to this one\n".utf8)
            let resp = "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            try? stream.write(Data(resp.utf8) + body)
            return
        }
        guard let handler = localKeeperHandler else {
            let body = Data("{\"error\":\"not found\"}\n".utf8)
            let resp = "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
            try? stream.write(Data(resp.utf8) + body)
            return
        }
        let sep = Data("\r\n\r\n".utf8)
        let headerData: Data
        let bodyData: Data
        if let r = raw.range(of: sep) {
            headerData = Data(raw[raw.startIndex..<r.lowerBound])
            bodyData = Data(raw[r.upperBound..<raw.endIndex])
        } else {
            headerData = raw
            bodyData = Data()
        }
        let firstLine = String(data: headerData, encoding: .utf8)?.components(separatedBy: "\r\n").first ?? ""
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return }
        let method = String(parts[0]).uppercased()
        let path = String(parts[1])
        let (code, respBody) = handler(method, path, bodyData)
        let reason = (code == 200) ? "OK" : ((code == 403) ? "Forbidden" : ((code == 404) ? "Not Found" : "Error"))
        let hdr = "HTTP/1.1 \(code) \(reason)\r\nContent-Type: application/json\r\nContent-Length: \(respBody.count)\r\nConnection: close\r\n\r\n"
        try? stream.write(Data(hdr.utf8) + respBody)
    }

    private func handleWholePacketStream(from peerID: MeshID, stream: TsubasaStream) {
        let box: WholeStreamBox = stateLock.withLock { st in
            if let existing = st.wholeStreams[peerID] {
                return existing
            }
            let b = WholeStreamBox()
            st.wholeStreams[peerID] = b
            return b
        }
        attachAndRunWholeStream(peerID: peerID, box: box, stream: stream)
    }

    /// Validates & delivers a connectionless IPv4 packet (e.g., ICMP Echo Request/Reply) received on `"ip:"` (`relay/adapter.go:tookWhole`).
    private func deliverWholePacket(from peerID: MeshID, rawPacket: Data) {
        var pkt = rawPacket
        guard pkt.count >= 20, (pkt[pkt.startIndex] >> 4) == 4 else { return }
        let base = pkt.startIndex
        let proto = pkt[base + 9]
        if proto == 6 || proto == 17 { return }
        let src = MeshIP(bytes: Data(pkt[(base + 12)..<(base + 16)]))!
        let dst = MeshIP(bytes: Data(pkt[(base + 16)..<(base + 20)]))!

        let isICMPAnswer: Bool = {
            guard proto == 1 else { return false }
            let frag = ((UInt16(pkt[base + 6]) << 8) | UInt16(pkt[base + 7])) & 0x1FFF
            guard frag == 0 else { return false }
            let ihl = Int(pkt[base] & 0x0F) * 4
            guard ihl >= 20, pkt.count > ihl else { return false }
            let kind = pkt[base + ihl]
            return kind == 0 || kind == 3 || kind == 11
        }()

        let (meInside, adapterIP, allowed) = stateLock.withLock { st -> (MeshIP?, MeshIP, Bool) in
            let meIn = st.map.inside(st.map.selfID)
            let theirs = st.map.inside(peerID)
            let kind: MeshAccessKind
            if let meIn, dst == meIn {
                kind = .itsOwn
            } else if st.map.node(st.map.selfID)?.cert.behind.contains(where: { $0.contains(dst) }) == true {
                kind = .behindIt
            } else if dst.isPubliclyReachable {
                kind = .outOfIt
            } else {
                return (meIn, st.adapterIP, false)
            }
            let byRule = (theirs == src) && st.map.may(from: peerID, kind: kind, what: "ip:")
            let byAnswer = (meIn == dst) && isICMPAnswer && (theirs == src || st.map.at(src).0.isEmpty)
            return (meIn, st.adapterIP, byRule || byAnswer)
        }
        guard allowed else { return }
        if let meInside, dst == meInside {
            MeshWireHelpers.rewriteIPv4Address(in: &pkt, offset: 16, newIP: adapterIP)
        }
        onWholePacket?(pkt)
    }

    /// P0 (Build 104): resolves `host` (v4+v6) and connects to the first
    /// address `validate` accepts, connecting to the validated sockaddr
    /// itself so DNS cannot rebind between check and connect. Returns
    /// the connected fd, or -1 with `anyAllowed` distinguishing "every
    /// resolved address was refused by policy" from a plain dial failure.
    /// `validate == nil` is the trusted local-host (`:port`) bridge.
    private func connectValidated(host: String, port: UInt16, socktype: Int32, validate: (@Sendable (MeshIP) -> Bool)?) -> (fd: Int32, anyAllowed: Bool) {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = socktype
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, String(port), &hints, &res) == 0, let first = res else {
            return (-1, false)
        }
        defer { freeaddrinfo(res) }
        var anyAllowed = false
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let ai = cur {
            cur = ai.pointee.ai_next
            guard let addr = ai.pointee.ai_addr else { continue }
            if let validate {
                guard let ip = Self.meshIP(fromSockaddr: addr), validate(ip) else { continue }
            }
            anyAllowed = true
            let fd = Darwin.socket(ai.pointee.ai_family, socktype, 0)
            guard fd >= 0 else { continue }
            if socktype == SOCK_STREAM {
                // Bounded connect: a blackholed target previously
                // blocked the accept queue for the OS TCP timeout.
                let flags = fcntl(fd, F_GETFL, 0)
                if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }
                let rc = Darwin.connect(fd, addr, ai.pointee.ai_addrlen)
                var connected = (rc == 0)
                if !connected && errno == EINPROGRESS {
                    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
                    if poll(&pfd, 1, 10_000) > 0 {
                        var err: Int32 = 0
                        var len = socklen_t(MemoryLayout<Int32>.size)
                        if getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0 {
                            connected = true
                        }
                    }
                }
                if flags >= 0 { _ = fcntl(fd, F_SETFL, flags) }
                if connected {
                    return (fd, true)
                }
                Darwin.close(fd)
                continue
            }
            if Darwin.connect(fd, addr, ai.pointee.ai_addrlen) == 0 {
                return (fd, true)
            }
            Darwin.close(fd)
        }
        return (-1, anyAllowed)
    }

    private static func meshIP(fromSockaddr addr: UnsafeMutablePointer<sockaddr>) -> MeshIP? {
        switch Int32(addr.pointee.sa_family) {
        case AF_INET:
            return addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                MeshIP(ipv4HostOrder: UInt32(bigEndian: sin.pointee.sin_addr.s_addr))
            }
        case AF_INET6:
            return addr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                let raw = withUnsafeBytes(of: sin6.pointee.sin6_addr) { Data($0) }
                return MeshIP(bytes: raw)
            }
        default:
            return nil
        }
    }

    private func bridgeTCPStream(stream: TsubasaStream, host: String, port: UInt16, validate: (@Sendable (MeshIP) -> Bool)? = nil) {
        let (fd, anyAllowed) = connectValidated(host: host, port: port, socktype: SOCK_STREAM, validate: validate)
        guard fd >= 0 else {
            stream.reset(code: anyAllowed ? StreamResetCode.dialFailed : StreamResetCode.notGiven)
            return
        }
        let closedFlag = OSAllocatedUnfairLock(initialState: false)
        var tv = timeval(tv_sec: 120, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        acceptQueue.async {
            var buf = [UInt8](repeating: 0, count: 16384)
            while true {
                let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
                if n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if closedFlag.withLock({ $0 }) { break }
                    continue
                }
                if n <= 0 { break }
                do {
                    try stream.write(Data(buf[0..<n]))
                } catch {
                    break
                }
            }
            stream.closeWrite()
        }
        while true {
            do {
                let data = try stream.read(maxBytes: 16384, timeoutSeconds: 60.0)
                if data.isEmpty { break }
                let ok = data.withUnsafeBytes { raw -> Bool in
                    guard let base = raw.baseAddress else { return true }
                    var sent = 0
                    while sent < raw.count {
                        let n = Darwin.send(fd, base.advanced(by: sent), raw.count - sent, 0)
                        if n <= 0 { return false }
                        sent += n
                    }
                    return true
                }
                if !ok { break }
            } catch StreamError.timeout {
                continue
            } catch {
                break
            }
        }
        if closedFlag.withLock({ let w = $0; $0 = true; return !w }) {
            // shutdown wakes the recv thread before close, so it cannot
            // recv on a closed-and-reused fd.
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
        stream.close()
    }

    private func bridgeUDPStream(stream: TsubasaStream, host: String, port: UInt16, validate: (@Sendable (MeshIP) -> Bool)? = nil) {
        let (fd, anyAllowed) = connectValidated(host: host, port: port, socktype: SOCK_DGRAM, validate: validate)
        guard fd >= 0 else {
            stream.reset(code: anyAllowed ? StreamResetCode.dialFailed : StreamResetCode.notGiven)
            stream.close()
            return
        }
        defer {
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
            stream.close()
        }
        var tv = timeval(tv_sec: 30, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        acceptQueue.async {
            var buf = [UInt8](repeating: 0, count: 4096)
            var seq: UInt8 = 0
            while true {
                let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
                if n <= 0 { break }
                if let pieces = MeshDatagramCodec.encode(Data(buf[0..<n]), maxDatagram: 1000, nextSeq: &seq) {
                    for p in pieces {
                        try? stream.sendDatagram(p)
                    }
                }
            }
        }
        var reasm = MeshDatagramCodec.Reassembler()
        while let raw = try? stream.readDatagram(timeoutSeconds: 60.0), !raw.isEmpty {
            if let payload = reasm.push(raw) {
                _ = payload.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }
            }
        }
    }

    // MARK: - BEP 5/43/44 DHT Rendezvous

    private func runDHTRendezvous(lookPeers: [MeshID], leavePeers: [MeshID]) {
        // Accounting happens here, on completion — not in the tick.
        // Stamping lastDHTSearch/Publish at dispatch meant a refused
        // or failed run consumed the slot (publish: ~50 min of no
        // whereabouts after one transient failure).
        if let canUse = canUseDHTNow, !canUse() {
            stateLock.withLock { st in
                for pid in lookPeers + leavePeers {
                    st.dhtInFlight.remove(pid)
                }
            }
            return
        }
        dhtQueue.async { [weak self] in
            guard let self else { return }
            defer {
                self.stateLock.withLock { st in
                    for pid in lookPeers + leavePeers {
                        st.dhtInFlight.remove(pid)
                    }
                }
            }
            let node = self.ensureDHTNode()
            for pid in lookPeers {
                let spots = self.stateLock.withLock { $0.map.spotsWhereabouts(of: pid, now: Date()) }
                var attempted = false
                for pub in spots {
                    attempted = true
                    if let (val, _) = try? node.get(publicKey: pub) {
                        self.stateLock.withLock { st in
                            if let w = try? st.map.foundWhereabouts(of: pid, word: val, now: Date()),
                               MeshSessionPolicy.dhtFoundFresh(when: w.when, now: Date()) {
                                st.dhtFound[pid] = w
                            }
                        }
                        break
                    }
                }
                if attempted {
                    self.stateLock.withLock { $0.lastDHTSearch[pid] = MeshClock.now() }
                }
            }
            for pid in leavePeers {
                let maybeLeave = self.stateLock.withLock { st -> (Curve25519.Signing.PrivateKey, Data)? in
                    let places: [MeshPlace]
                    if let agreed = MeshWireHelpers.agreedPlace(st.seenReflexive) {
                        places = [agreed]
                    } else if let seen = st.dhtSeen {
                        places = [MeshPlace(addr: seen, seen: true)]
                    } else {
                        places = []
                    }
                    guard !places.isEmpty else { return nil }
                    return st.map.leaveWhereabouts(to: pid, at: places, now: Date())
                }
                var published = false
                if let (signKey, word) = maybeLeave {
                    published = (try? node.put(signingKey: signKey, say: {
                        (Int64(Date().timeIntervalSince1970 * 1000.0), word)
                    })) != nil
                }
                self.stateLock.withLock { st in
                    if published {
                        st.lastDHTPublish[pid] = MeshClock.now()
                    } else {
                        // Retry in ~60 s instead of consuming the
                        // 50-minute publish slot on a transient miss.
                        st.lastDHTPublish[pid] = MeshClock.now().addingTimeInterval(-2940)
                    }
                }
            }
            if let (reflected, agreed) = node.seenAddress(), agreed {
                self.stateLock.withLock { st in
                    st.dhtSeen = reflected
                    if st.seenReflexive.isEmpty {
                        st.map.setReached([MeshPlace(addr: reflected, seen: true)], now: MeshClock.now())
                    }
                }
            }
        }
    }

    private func ensureDHTNode() -> MeshDHTNode {
        if let existing = lifecycleLock.withLock({ $0.dhtNode }) { return existing }
        _ = try? door.ensureOpen()
        var seeds = dir.loadTable()
        for fallback in MeshDHTNode.bootstrapFallbackIPs where !seeds.contains(fallback) {
            seeds.append(fallback)
        }
        // Resolve official DHT bootstrap hostnames in parallel with a 3s ceiling (matching `relay/find.go:286`)
        // so poisoned or slow system DNS never stalls DHT rendezvous for 60+ seconds.
        let resolvedBox = OSAllocatedUnfairLock<[MeshAddrPort]>(initialState: [])
        let group = DispatchGroup()
        for entry in MeshDHTNode.bootstrapEntries {
            guard let ep = ServerEndpoint.parse(entry) else { continue }
            group.enter()
            DispatchQueue.global(qos: .utility).async {
                defer { group.leave() }
                var hints = addrinfo()
                hints.ai_family = AF_INET
                hints.ai_socktype = SOCK_DGRAM
                var res: UnsafeMutablePointer<addrinfo>?
                if getaddrinfo(ep.host, nil, &hints, &res) == 0, let first = res {
                    var found: [MeshAddrPort] = []
                    var cur: UnsafeMutablePointer<addrinfo>? = first
                    while let node = cur {
                        if let sa = node.pointee.ai_addr {
                            sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                                let ip = MeshIP(ipv4HostOrder: UInt32(bigEndian: sin.pointee.sin_addr.s_addr))
                                if ip.isDHTPublicIPv4 {
                                    found.append(MeshAddrPort(ip: ip, port: ep.port))
                                }
                            }
                        }
                        cur = node.pointee.ai_next
                    }
                    freeaddrinfo(res)
                    if !found.isEmpty {
                        let resolved = found
                        resolvedBox.withLock { $0.append(contentsOf: resolved) }
                    }
                }
            }
        }
        _ = group.wait(timeout: .now() + .seconds(3))
        for ap in resolvedBox.withLock({ $0 }) where !seeds.contains(ap) {
            seeds.append(ap)
        }
        let d = MeshDHTNode(send: { [weak self] to, pkt in
            _ = self?.door.send(pkt, to: to)
        }, known: seeds)
        // Creation is serialized on `dhtQueue`; publish under the lock so
        // `ioQueue`/`stop()` readers never race the reference write.
        return lifecycleLock.withLock { cur in
            if let existing = cur.dhtNode { return existing }
            cur.dhtNode = d
            return d
        }
    }

    private static func unpackLengthPrefixed(_ data: Data) -> [Data] {
        var out: [Data] = []
        var idx = data.startIndex
        while data.endIndex - idx >= 2 {
            let n = (Int(data[idx]) << 8) | Int(data[idx + 1])
            if n == 0 || idx + 2 + n > data.endIndex { break }
            out.append(Data(data[(idx + 2)..<(idx + 2 + n)]))
            idx += 2 + n
        }
        return out
    }
}

// MARK: - Multi-Network Mesh Manager + TUN Packet Router (`internal/yamabiko/{meshes,meshnode}.go`)

/// Coordinates 0–1 owner network (`mesh/`) + unlimited isolated guest shares (`shared/*`),
/// `*.internal` DNS lookup, TUN outbound interception (`10.a.b.c` & `Behind` -> `LocalTCPBridge` -> `MeshTalk`),
/// and `NAME.internal` / `BY>NAME.internal` exit switching.
public final class MeshManager: @unchecked Sendable {
    private struct State {
        var primary: MeshRuntime?
        var shared: [String: MeshRuntime] = [:]
        var activeExit: String = "" // "" | "NAME.internal" | "BY>NAME.internal"
        var laneExits: [String] = [] // canonical lane specs, entry spliced ("BY>NAME" / "NAME")
        var findEnabled: Bool = true
        var adapterIP: MeshIP = MeshIP(v4: 10, 9, 0, 2)
        var tcpBridge: LocalTCPBridge?
        var udpBridge: MeshUDPBridge?
        var deliverToTUN: (@Sendable ([Data]) -> Void)?
    }

    public let store: MeshDirectoryStore
    private let runsName: String
    private let lock: OSAllocatedUnfairLock<State>
    private let bindInterfaceIndex: (@Sendable () -> UInt32?)?
    private let canUseDHTNow: (@Sendable () -> Bool)?
    private let onChanged: (@Sendable () -> Void)?
    private let logger: (@Sendable (String) -> Void)?

    public init(
        rootURL: URL,
        runsName: String = "yamabiko 314.67",
        findEnabled: Bool = true,
        bindInterfaceIndex: (@Sendable () -> UInt32?)? = nil,
        canUseDHTNow: (@Sendable () -> Bool)? = nil,
        logger: (@Sendable (String) -> Void)? = nil,
        onChanged: (@Sendable () -> Void)? = nil
    ) {
        self.store = MeshDirectoryStore(rootURL: rootURL)
        self.runsName = runsName
        self.lock = OSAllocatedUnfairLock(initialState: State(findEnabled: findEnabled))
        self.bindInterfaceIndex = bindInterfaceIndex
        self.canUseDHTNow = canUseDHTNow
        self.logger = logger
        self.onChanged = onChanged
    }

    /// Loads and starts any persisted primary network and guest shares from disk.
    public func loadAndStart() {
        // Idempotent: a second loadAndStart must not spawn a second
        // runtime with the same identity beside the first (two
        // doors, split sessions, have ping-pong).
        let findEnabled = lock.withLock { $0.findEnabled }
        let hasPrimary = lock.withLock { $0.primary != nil }
        if !hasPrimary, store.primaryDir.isIn, let map = try? store.primaryDir.open() {
            let rt = makeRuntime(dir: store.primaryDir, map: map, findEnabled: findEnabled)
            lock.withLock { $0.primary = rt }
            try? rt.start()
        }
        for (sid, sdir) in store.sharedDirs() {
            if lock.withLock({ $0.shared[sid] != nil }) { continue }
            if let map = try? sdir.open() {
                let rt = makeRuntime(dir: sdir, map: map, findEnabled: findEnabled)
                lock.withLock { $0.shared[sid] = rt }
                try? rt.start()
            }
        }
        refreshTakenCallbacks()
        let lanes = lock.withLock { $0.laneExits }
        if !lanes.isEmpty { setLaneExits(lanes) }
    }

    public func stop() {
        let (p, sh, br, udp) = lock.withLock { st -> (MeshRuntime?, [MeshRuntime], LocalTCPBridge?, MeshUDPBridge?) in
            let out = (st.primary, Array(st.shared.values), st.tcpBridge, st.udpBridge)
            st.primary = nil
            st.shared.removeAll()
            st.tcpBridge = nil
            st.udpBridge = nil
            return out
        }
        br?.stop()
        udp?.stop()
        p?.stop()
        for r in sh { r.stop() }
    }

    public func handleNetworkPathChange() {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes { rt.handleNetworkPathChange() }
    }

    public func setDeviceSleeping(_ sleeping: Bool) {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes { rt.setDeviceSleeping(sleeping) }
    }

    public func forceReconnectAll() {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes { rt.forceReconnectAll() }
    }

    /// Attaches a TUN adapter for outbound `10.a.b.c` / `Behind` TCP interception & `ip:` delivery.
    public func attachTUN(adapterIP: String, mtu: Int, deliverToTUN: @escaping @Sendable ([Data]) -> Void) {
        let ip = MeshIP.parse(adapterIP) ?? MeshIP(v4: 10, 9, 0, 2)
        let (oldBridge, oldUDP) = lock.withLock { st -> (LocalTCPBridge?, MeshUDPBridge?) in
            st.adapterIP = ip
            st.deliverToTUN = deliverToTUN
            st.primary?.setAdapterIP(ip)
            for r in st.shared.values { r.setAdapterIP(ip) }
            let prev = st.tcpBridge
            st.tcpBridge = LocalTCPBridge(
                tunMTU: mtu,
                openStream: { [weak self] addr in
                    guard let self else { throw StreamError.closed }
                    return try self.openMeshDestinationStream(addr: addr)
                },
                defaultAction: "mesh",
                logger: { [weak self] msg in self?.logger?("mesh-tcp: \(msg)") },
                deliverToTUN: deliverToTUN
            )
            let prevUDP = st.udpBridge
            st.udpBridge = MeshUDPBridge(
                openDatagramStream: { [weak self] addr in
                    guard let self else { throw StreamError.closed }
                    return try self.openMeshDatagramStream(addr: addr)
                },
                deliverToTUN: deliverToTUN,
                logger: { [weak self] msg in self?.logger?(msg) }
            )
            return (prev, prevUDP)
        }
        oldBridge?.stop()
        oldUDP?.stop()
    }

    public func detachTUN() {
        let (old, oldUDP) = lock.withLock { st -> (LocalTCPBridge?, MeshUDPBridge?) in
            let b = st.tcpBridge
            let u = st.udpBridge
            st.tcpBridge = nil
            st.udpBridge = nil
            st.deliverToTUN = nil
            return (b, u)
        }
        old?.stop()
        oldUDP?.stop()
    }

    /// Intercepts outbound TUN IPv4 packets destined to any Mesh `10.a.b.c` peer or `Behind` subnet.
    /// Returns remaining packets to pass to regular VPN exit / `TsubasaEngine`.
    public func interceptTUNOutbound(_ packets: [Data]) -> [Data] {
        let (bridge, udpBridge, hasAnyMesh) = lock.withLock { ($0.tcpBridge, $0.udpBridge, $0.primary != nil || !$0.shared.isEmpty) }
        guard hasAnyMesh else { return packets }

        var meshTCP: [Data] = []
        var meshUDP: [Data] = []
        var passthrough: [Data] = []
        passthrough.reserveCapacity(packets.count)

        for pkt in packets {
            if pkt.count >= 20, (pkt[pkt.startIndex] >> 4) == 4 {
                let proto = pkt[pkt.startIndex + 9]
                let dst = MeshIP(bytes: Data(pkt[(pkt.startIndex + 16)..<(pkt.startIndex + 20)]))!
                if let (rt, pid, _) = resolvePeer(forInsideIP: dst) {
                    if proto == 6 {
                        let tcp = pkt.startIndex + Int(pkt[pkt.startIndex] & 0x0F) * 4
                        if tcp + 14 <= pkt.endIndex, (pkt[tcp + 13] & 0x02) != 0 {
                            TunnelTraceLog.shared.record("mesh-classify", "MATCH dst=\(dst) port=\((UInt16(pkt[tcp + 2]) << 8) | UInt16(pkt[tcp + 3]))")
                        }
                        meshTCP.append(pkt)
                    } else if proto == 17 {
                        meshUDP.append(pkt)
                    } else {
                        rt.sendWholePacket(to: pid, packet: pkt)
                    }
                    continue
                }
                let b = dst.bytes
                if b[0] == 10, b[1] != 9, proto == 6 {
                    let tcp = pkt.startIndex + Int(pkt[pkt.startIndex] & 0x0F) * 4
                    if tcp + 14 <= pkt.endIndex, (pkt[tcp + 13] & 0x02) != 0 {
                        let msg = "private SYN not a current inside IP dst=\(dst.description)"
                        TunnelTraceLog.shared.record("mesh-classify", msg)
                        logger?("mesh-route: \(msg)")
                    }
                }
            }
            passthrough.append(pkt)
        }
        if !meshTCP.isEmpty, let bridge {
            for pkt in meshTCP where pkt.count >= 40 {
                let base = pkt.startIndex
                let tcp = base + Int(pkt[base] & 0x0F) * 4
                if tcp + 14 <= pkt.endIndex, (pkt[tcp + 13] & 0x02) != 0 {
                    let srcPort = (UInt16(pkt[tcp]) << 8) | UInt16(pkt[tcp + 1])
                    let dstPort = (UInt16(pkt[tcp + 2]) << 8) | UInt16(pkt[tcp + 3])
                    logger?("mesh-tcp: intercept SYN \(Self.ipv4String(bytes: pkt, offset: base + 12)):\(srcPort) -> \(Self.ipv4String(bytes: pkt, offset: base + 16)):\(dstPort)")
                }
            }
            _ = bridge.interceptOutbound(meshTCP, allowNewStreams: true)
        }
        if !meshUDP.isEmpty, let udpBridge {
            udpBridge.interceptOutbound(meshUDP)
        }
        return passthrough
    }

    /// Resolves `NAME.internal` (or single-label `NAME`) to host-order IPv4 `10.a.b.c` for `PacketDNSInterceptor`.
    public func resolveInternalIPv4(_ qname: String) -> UInt32? {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes {
            if let ip = rt.resolveInsideIP(forHost: qname), let v4 = ip.ipv4HostOrder {
                return v4
            }
        }
        return nil
    }

    public var isActive: Bool {
        lock.withLock { $0.primary != nil || !$0.shared.isEmpty }
    }

    public func statusSnapshot() -> MeshStatusSnapshot {
        let (primary, sharedMap, activeExit, findEnabled) = lock.withLock {
            ($0.primary, $0.shared, $0.activeExit, $0.findEnabled)
        }
        var snap = primary?.snapshot() ?? MeshStatusSnapshot(state: "off", findEnabled: findEnabled)
        snap.activeExit = activeExit
        var laneSet = Set(snap.laneExits)
        snap.findEnabled = findEnabled
        var allCIDRs = Set(snap.insideCIDRs)
        var groups: [MeshSharedGroupSnapshot] = []
        for (sid, rt) in sharedMap.sorted(by: { $0.key < $1.key }) {
            let sSnap = rt.snapshot(sharedID: sid)
            for c in sSnap.insideCIDRs { allCIDRs.insert(c) }
            laneSet.formUnion(sSnap.laneExits)
            groups.append(MeshSharedGroupSnapshot(
                id: sid,
                state: sSnap.state,
                selfID: sSnap.selfID,
                peers: sSnap.nodes.filter { !$0.isSelf }
            ))
        }
        snap.shared = groups
        snap.laneExits = laneSet.sorted()
        snap.insideCIDRs = allCIDRs.sorted()
        return snap
    }

    // MARK: - Network Lifecycle Operations

    public func createNetwork(name: String) throws -> String {
        let safeName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? MeshDir.defaultHostName()
            : MeshCert.sanitizeName(name)
        let owner = try store.primaryDir.found(name: safeName, can: .own)
        let map = try store.primaryDir.open()
        let findEnabled = lock.withLock { $0.findEnabled }
        let rt = makeRuntime(dir: store.primaryDir, map: map, findEnabled: findEnabled)
        // Stop the old runtime before starting the new one: never two
        // live runtimes with one identity.
        let old = lock.withLock { st -> MeshRuntime? in
            let prev = st.primary
            st.primary = nil
            return prev
        }
        old?.stop()
        lock.withLock { $0.primary = rt }
        try rt.start()
        refreshTakenCallbacks()
        onChanged?()
        return owner.lineString
    }

    public func join(line: String, name: String = "") throws {
        let cleaned = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let safeName = name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? MeshDir.defaultHostName()
            : MeshCert.sanitizeName(name)
        let findEnabled = lock.withLock { $0.findEnabled }

        if MeshText.isShare(cleaned) {
            let (sid, sdir) = try store.addShared(line: cleaned, name: safeName)
            if lock.withLock({ $0.shared[sid] != nil }) {
                // Same share joined twice: keep the live runtime.
                refreshTakenCallbacks()
                onChanged?()
                return
            }
            let map = try sdir.open()
            let rt = makeRuntime(dir: sdir, map: map, findEnabled: findEnabled)
            lock.withLock { $0.shared[sid] = rt }
            try rt.start()
        } else {
            try store.primaryDir.join(invitation: cleaned, name: safeName)
            let map = try store.primaryDir.open()
            let rt = makeRuntime(dir: store.primaryDir, map: map, findEnabled: findEnabled)
            let old = lock.withLock { st -> MeshRuntime? in
                let prev = st.primary
                st.primary = nil
                return prev
            }
            old?.stop()
            lock.withLock { $0.primary = rt }
            try rt.start()
        }
        refreshTakenCallbacks()
        onChanged?()
    }

    public func leave(sharedID: String? = nil) throws {
        if let sharedID, !sharedID.isEmpty {
            let rt = lock.withLock { $0.shared.removeValue(forKey: sharedID) }
            rt?.stop()
            try store.removeShared(id: sharedID)
        } else {
            let rt = lock.withLock { st -> MeshRuntime? in
                let prev = st.primary
                st.primary = nil
                st.activeExit = ""
                return prev
            }
            rt?.stop()
            try store.primaryDir.leave()
        }
        refreshTakenCallbacks()
        onChanged?()
    }

    public func doAsk(_ ask: MeshAsk) throws -> MeshAnswer {
        guard let primary = lock.withLock({ $0.primary }) else {
            throw MeshError.notInNetwork
        }
        return try primary.doAsk(ask)
    }

    public func setFindEnabled(_ enabled: Bool) {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            st.findEnabled = enabled
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes { rt.setFindEnabled(enabled) }
        onChanged?()
    }

    public func selectExit(_ spec: String) throws {
        let trimmed = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            lock.withLock { st in
                st.activeExit = ""
                try? st.primary?.selectExit(targetName: nil, relayName: nil)
                for r in st.shared.values { try? r.selectExit(targetName: nil, relayName: nil) }
            }
            onChanged?()
            return
        }
        guard let parsed = MeshWireHelpers.parseExitSpec(trimmed) else {
            throw MeshError.invalidAsk("invalid exit name \"\(trimmed)\" (use NAME.internal or BY>NAME.internal)")
        }
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        var lastErr: Error = MeshError.noMachine(parsed.target)
        for rt in runtimes {
            do {
                try rt.selectExit(targetName: parsed.target, relayName: parsed.relay)
                let canonical = parsed.relay.map { "\($0)>\(parsed.target).internal" } ?? "\(parsed.target).internal"
                lock.withLock { $0.activeExit = canonical }
                onChanged?()
                return
            } catch {
                lastErr = error
            }
        }
        throw lastErr
    }

    /// Opens an internet egress stream via the currently selected mesh exit (`NAME.internal` or `BY>NAME.internal`).
    public func openExitStream(addr: String) throws -> TsubasaStream {
        let (spec, runtimes) = lock.withLock { st -> (String, [MeshRuntime]) in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return (st.activeExit, arr)
        }
        guard let parsed = MeshWireHelpers.parseExitSpec(spec) else {
            throw StreamError.unavailable
        }
        for rt in runtimes {
            if let target = rt.withMap({ $0.findNode(namedOrID: parsed.target) }) {
                let relayID = parsed.relay.flatMap { r in rt.withMap { $0.findNode(namedOrID: r)?.id } }
                return try rt.openStream(to: target.id, what: addr, viaRelay: relayID, timeoutSeconds: 1.5)
            }
        }
        throw StreamError.unavailable
    }

    /// Registers rule-selected lane exits on whichever runtime (primary or
    /// guest share) knows each target, replacing the previous lane set.
    /// Specs are canonical `NAME` / `ENTRY>NAME` (entry already spliced by the
    /// caller, mirroring the default exit's `ENTRY>EXIT` relay construction).
    /// Returns specs that no runtime accepted (unknown node, no exit grant…)
    /// so the caller can log them; accepted lanes are kept warm in parallel.
    @discardableResult
    public func setLaneExits(_ specs: [String]) -> [String] {
        let canonical = Array(Set(specs.compactMap { CustomRuleEngine.canonicalLaneSpec($0) })).sorted()
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            st.laneExits = canonical
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        // Distribute: a lane belongs to the first runtime that validates it.
        var remaining = canonical
        var perRuntime: [ObjectIdentifier: [(target: String, relay: String?)]] = [:]
        for spec in canonical {
            guard let parsed = MeshWireHelpers.parseExitSpec(spec) else { continue }
            for rt in runtimes {
                let failures = rt.setLaneExits(
                    (perRuntime[ObjectIdentifier(rt)] ?? []) + [(parsed.target, parsed.relay)]
                )
                if failures.isEmpty {
                    perRuntime[ObjectIdentifier(rt), default: []].append((parsed.target, parsed.relay))
                    remaining.removeAll { $0 == spec }
                    break
                }
            }
        }
        // Runtimes that ended with no lanes must drop any previous registration.
        for rt in runtimes where perRuntime[ObjectIdentifier(rt)] == nil {
            rt.setLaneExits([])
        }
        if !canonical.isEmpty || !remaining.isEmpty { onChanged?() }
        return remaining
    }

    /// Desired lane specs as last set via `setLaneExits` (canonical form).
    public var desiredLaneExits: [String] {
        lock.withLock { $0.laneExits }
    }

    /// Opens an internet egress stream via a rule-selected lane exit,
    /// independent of (and parallel to) the default `activeExit` session.
    /// The lane is (re)registered first so its session stays warm; validation
    /// failures throw instead of falling back to another exit.
    public func openLaneStream(spec: String, addr: String) throws -> TsubasaStream {
        guard let canonical = CustomRuleEngine.canonicalLaneSpec(spec),
              let parsed = MeshWireHelpers.parseExitSpec(canonical) else {
            throw StreamError.unavailable
        }
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        var lastErr: Error = StreamError.unavailable
        for rt in runtimes {
            guard let target = rt.withMap({ $0.findNode(namedOrID: parsed.target) }) else { continue }
            // Ensure this lane is registered (idempotent) without dropping others.
            let current = rt.laneExitSpecs
            if !current.contains(canonical) {
                let merged = current + [canonical]
                let lanes: [(target: String, relay: String?)] = merged.compactMap { sp in
                    MeshWireHelpers.parseExitSpec(sp).map { ($0.target, $0.relay) }
                }
                let failures = rt.setLaneExits(lanes)
                if let failure = failures.first(where: { $0.target == parsed.target }) {
                    lastErr = failure.error
                    continue
                }
            }
            let relayID = parsed.relay.flatMap { r in rt.withMap { $0.findNode(namedOrID: r)?.id } }
            if parsed.relay != nil && relayID == nil {
                lastErr = MeshError.noMachine(parsed.relay!)
                continue
            }
            return try rt.openStream(to: target.id, what: addr, viaRelay: relayID, timeoutSeconds: 4.0)
        }
        throw lastErr
    }

    public func inspectRemoteNode(nameOrID: String) -> RemoteNodeInspectSnapshot {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            return RemoteNodeInspectSnapshot(error: "未找到机器「\(nameOrID)」")
        }
        let dec = JSONDecoder()
        var about: RemoteAbout?
        var update: RemoteUpdateInfo?
        var settings: RemoteSettingsView?
        var users: [RemoteUserItem] = []
        var flows: [RemoteFlowItem] = []
        var logs: [String] = []
        var errMsg: String?

        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/about", timeoutSeconds: 6.0) {
            if r.statusCode == 200 {
                about = try? dec.decode(RemoteAbout.self, from: r.body)
            } else {
                errMsg = "HTTP \(r.statusCode): \(r.bodyString)"
            }
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/update", timeoutSeconds: 6.0), r.statusCode == 200 {
            update = try? dec.decode(RemoteUpdateInfo.self, from: r.body)
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/settings", timeoutSeconds: 6.0), r.statusCode == 200 {
            settings = try? dec.decode(RemoteSettingsView.self, from: r.body)
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/users", timeoutSeconds: 6.0), r.statusCode == 200 {
            users = (try? dec.decode([RemoteUserItem].self, from: r.body)) ?? []
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/flows", timeoutSeconds: 6.0), r.statusCode == 200 {
            flows = (try? dec.decode([RemoteFlowItem].self, from: r.body)) ?? []
        }
        if let r = try? rt.remoteRequest(to: peerID, method: "GET", path: "/v1/logs", timeoutSeconds: 6.0), r.statusCode == 200 {
            logs = r.bodyString.components(separatedBy: .newlines).filter { !$0.isEmpty }
        }
        let things = (try? rt.fetchThings(of: peerID, timeoutSeconds: 4.0)) ?? []
        return RemoteNodeInspectSnapshot(
            about: about,
            update: update,
            settings: settings,
            users: users,
            flows: flows,
            logs: logs,
            things: things,
            error: errMsg
        )
    }

    public func triggerRemoteUpdate(nameOrID: String) throws -> RemoteTrialResult {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            throw MeshError.noMachine(nameOrID)
        }
        return try MeshHTTPClient.tryAfar(
            openStream: { what in try rt.openStream(to: peerID, what: what, timeoutSeconds: 10.0) },
            isStraight: { rt.isStraight(peerID: peerID) },
            actionPath: "/v1/update",
            body: Data("{}".utf8),
            requestTimeoutSeconds: 180.0
        )
    }

    public func applyRemoteSettings(nameOrID: String, changes: [String: String?]) throws -> RemoteTrialResult {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            throw MeshError.noMachine(nameOrID)
        }
        let body = try JSONEncoder().encode(changes)
        return try MeshHTTPClient.tryAfar(
            openStream: { what in try rt.openStream(to: peerID, what: what, timeoutSeconds: 10.0) },
            isStraight: { rt.isStraight(peerID: peerID) },
            actionPath: "/v1/settings",
            body: body,
            requestTimeoutSeconds: 30.0
        )
    }

    public func triggerRemoteRestart(nameOrID: String) throws {
        guard let (rt, peerID) = locatePeer(nameOrID: nameOrID) else {
            throw MeshError.noMachine(nameOrID)
        }
        let resp = try rt.remoteRequest(to: peerID, method: "POST", path: "/v1/restart", body: Data("{}".utf8), timeoutSeconds: 10.0)
        guard resp.statusCode >= 200 && resp.statusCode < 300 else {
            throw MeshRemoteError.httpStatus(resp.statusCode, resp.bodyString)
        }
    }

    // MARK: - Helpers

    private func makeRuntime(dir: MeshDir, map: MeshMap, findEnabled: Bool) -> MeshRuntime {
        let rt = MeshRuntime(
            dir: dir,
            map: map,
            runsName: runsName,
            findEnabled: findEnabled,
            bindInterfaceIndex: bindInterfaceIndex,
            canUseDHTNow: canUseDHTNow,
            onWholePacket: { [weak self] pkt in
                let deliver = self?.lock.withLock { $0.deliverToTUN }
                deliver?([pkt])
            },
            logger: logger,
            onMapChanged: onChanged
        )
        let ip = lock.withLock { $0.adapterIP }
        rt.setAdapterIP(ip)
        return rt
    }

    private func refreshTakenCallbacks() {
        let (primary, sharedList) = lock.withLock { ($0.primary, Array($0.shared.values)) }
        guard let primary else { return }
        for s in sharedList {
            s.setTakenCallback { ip, _ in
                primary.withMap { m in
                    let (ids, behind) = m.at(ip)
                    return !behind && !ids.isEmpty
                }
            }
        }
    }

    private func locatePeer(nameOrID: String) -> (MeshRuntime, MeshID)? {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes {
            if let n = rt.withMap({ $0.findNode(namedOrID: nameOrID) }) {
                return (rt, n.id)
            }
        }
        return nil
    }

    private func resolvePeer(forInsideIP ip: MeshIP) -> (MeshRuntime, MeshID, Bool)? {
        let runtimes = lock.withLock { st -> [MeshRuntime] in
            var arr: [MeshRuntime] = []
            if let p = st.primary { arr.append(p) }
            arr.append(contentsOf: st.shared.values)
            return arr
        }
        for rt in runtimes {
            if let (pid, behind) = rt.peerForInsideIP(ip) {
                return (rt, pid, behind)
            }
        }
        return nil
    }

    private func openMeshDestinationStream(addr: String) throws -> TsubasaStream {
        guard let ep = ServerEndpoint.parse(addr), let ip = MeshIP.parse(ep.host),
              let (rt, pid, behind) = resolvePeer(forInsideIP: ip) else {
            throw StreamError.unavailable
        }
        let what = behind ? addr : ":\(ep.port)"
        do {
            let s = try rt.openStream(to: pid, what: what, timeoutSeconds: 3.0)
            TunnelTraceLog.shared.record("mesh-open-ok", "\(addr) as \(what)")
            logger?("mesh-tcp: opened stream \(addr) as \(what)")
            return s
        } catch {
            TunnelTraceLog.shared.record("mesh-open-fail", "\(addr): \(error.localizedDescription)")
            logger?("mesh-tcp: open \(addr) failed: \(error.localizedDescription)")
            throw error
        }
    }

    private func openMeshDatagramStream(addr: String) throws -> TsubasaStream {
        // addr is "udp:HOST:PORT" (IPv4 literal), as used by bridgeUDPStream on the peer.
        guard addr.hasPrefix("udp:") else { throw StreamError.unavailable }
        let target = String(addr.dropFirst(4))
        guard let ep = ServerEndpoint.parse(target), let ip = MeshIP.parse(ep.host),
              let (rt, pid, behind) = resolvePeer(forInsideIP: ip) else {
            throw StreamError.unavailable
        }
        let what = behind ? addr : "udp::\(ep.port)"
        return try rt.openStream(to: pid, what: what, timeoutSeconds: 4.0)
    }

    private static func ipv4String(bytes pkt: Data, offset: Int) -> String {
        let s = pkt.startIndex + offset
        return "\(pkt[s]).\(pkt[s + 1]).\(pkt[s + 2]).\(pkt[s + 3])"
    }
}
