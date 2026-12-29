// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation
import os

// MARK: - Bencode Codec (matches Go `internal/dht/bencode.go`)

public enum Bencode {
    /// Splits `b` after its leading bencode value.
    public static func cut(_ b: Data) -> (one: Data, rest: Data)? {
        let bytes = [UInt8](b)
        var i = 0
        var depth = 0
        while i < bytes.count {
            switch bytes[i] {
            case UInt8(ascii: "d"), UInt8(ascii: "l"):
                depth += 1
                i += 1
            case UInt8(ascii: "e"):
                depth -= 1
                if depth < 0 { return nil }
                i += 1
            case UInt8(ascii: "i"):
                guard let endIdx = bytes[i...].firstIndex(of: UInt8(ascii: "e")) else { return nil }
                i = endIdx + 1
            default:
                guard let (_, n) = headBytes(bytes, from: i) else { return nil }
                i += n
            }
            if depth == 0 {
                return (Data(bytes[0..<i]), Data(bytes[i...]))
            }
        }
        return nil
    }

    private static func headBytes(_ bytes: [UInt8], from start: Int) -> (Data, Int)? {
        let limit = min(bytes.count, start + 6)
        guard start < limit else { return nil }
        var colon = -1
        for idx in start..<limit {
            if bytes[idx] == UInt8(ascii: ":") {
                colon = idx
                break
            }
        }
        guard colon > start else { return nil }
        guard let lenStr = String(bytes: bytes[start..<colon], encoding: .ascii),
              let size = UInt16(lenStr) else { return nil }
        let total = (colon - start) + 1 + Int(size)
        guard start + total <= bytes.count else { return nil }
        return (Data(bytes[(colon + 1)..<(start + total)]), total)
    }

    public static func head(_ b: Data) -> (s: Data, consumed: Int)? {
        headBytes([UInt8](b), from: 0)
    }

    public static func text(_ b: Data?) -> Data? {
        guard let b, let (s, n) = head(b), n == b.count else { return nil }
        return s
    }

    public static func number(_ b: Data?) -> Int64? {
        guard let b, b.count >= 3 else { return nil }
        let bytes = [UInt8](b)
        guard bytes.first == UInt8(ascii: "i"), bytes.last == UInt8(ascii: "e") else { return nil }
        guard let str = String(bytes: bytes[1..<(bytes.count - 1)], encoding: .ascii) else { return nil }
        return Int64(str)
    }

    public static func dict(_ b: Data?) -> [String: Data]? {
        guard let b, !b.isEmpty, b[b.startIndex] == UInt8(ascii: "d") else { return nil }
        var rest = Data(b.dropFirst())
        var out: [String: Data] = [:]
        while !rest.isEmpty && rest[rest.startIndex] != UInt8(ascii: "e") {
            guard let (nameData, n) = head(rest),
                  let name = String(data: nameData, encoding: .utf8) else { return nil }
            let afterName = Data(rest.dropFirst(n))
            guard let (v, tail) = cut(afterName) else { return nil }
            out[name] = v
            rest = tail
        }
        guard !rest.isEmpty else { return nil }
        return out
    }

    public static func compactIPv4Port(_ b: Data) -> MeshAddrPort? {
        guard b.count == 6 else { return nil }
        let base = b.startIndex
        let ip = MeshIP(v4: b[base], b[base + 1], b[base + 2], b[base + 3])
        let port = (UInt16(b[base + 4]) << 8) | UInt16(b[base + 5])
        return MeshAddrPort(ip: ip, port: port)
    }

    public static func encodeBytes(_ d: Data) -> Data {
        var out = Data("\(d.count):".utf8)
        out.append(d)
        return out
    }

    /// Canonical BEP 44 signed payload: `3:seqi<seq>e1:v<len>:<v>`.
    public static func bep44Signed(seq: Int64, bencodedV: Data) -> Data {
        var out = Data("3:seqi\(seq)e1:v".utf8)
        out.append(bencodedV)
        return out
    }
}

// MARK: - Read-Only BitTorrent DHT Node (BEP 5 / BEP 43 / BEP 44, matches `internal/dht/dht.go`)

public enum MeshDHTError: Error, LocalizedError, Equatable, Sendable {
    case alone
    case none
    case newer
    case valueTooLarge(Int)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .alone: return "dht: no node answers"
        case .none: return "dht: nothing is there"
        case .newer: return "dht: what is there is newer"
        case .valueTooLarge(let n): return "dht: \(n) bytes do not fit"
        case .cancelled: return "dht: cancelled"
        }
    }
}

/// Pure Swift read-only BitTorrent DHT rendezvous client (`ro=1` per BEP 43, mutable items per BEP 44).
/// Uses `CryptoKit.Insecure.SHA1` for BEP 44 target hashing and `Curve25519.Signing` for signatures.
public final class MeshDHTNode: @unchecked Sendable {
    public static let bootstrapEntries: [String] = [
        "router.bittorrent.com:6881",
        "router.utorrent.com:6881",
        "dht.transmissionbt.com:6881",
        "dht.libtorrent.org:25401",
    ]

    /// Direct IPv4 fallback seeds for the 4 official BitTorrent DHT bootstrap routers,
    /// ensuring immediate DHT bootstrap even when system DNS is poisoned or slow behind a VPN.
    public static let bootstrapFallbackIPs: [MeshAddrPort] = [
        MeshAddrPort(ip: MeshIP(v4: 87, 98, 162, 88), port: 6881),     // dht.transmissionbt.com
        MeshAddrPort(ip: MeshIP(v4: 212, 129, 33, 59), port: 6881),    // dht.transmissionbt.com
        MeshAddrPort(ip: MeshIP(v4: 185, 157, 221, 247), port: 25401), // dht.libtorrent.org
        MeshAddrPort(ip: MeshIP(v4: 52, 72, 53, 129), port: 6881),     // router.bittorrent.com
        MeshAddrPort(ip: MeshIP(v4: 52, 72, 45, 48), port: 6881),      // router.utorrent.com
    ]

    public static let maxValueBytes = 996
    public static let copies = 8
    public static let wide = 12
    public static let slowSeconds: TimeInterval = 0.300
    public static let lateSeconds: TimeInterval = 0.600
    public static let mostQueries = 100 - copies // 92
    public static let withinSeconds: TimeInterval = 8.0
    public static let keeps = 100

    private struct NodeID: Hashable {
        let bytes: [UInt8] // 20 bytes
        static let zero = NodeID(bytes: [UInt8](repeating: 0, count: 20))
        var isZero: Bool { bytes.allSatisfy { $0 == 0 } }
        func xor(_ other: NodeID) -> [UInt8] {
            var out = [UInt8](repeating: 0, count: 20)
            for i in 0..<20 { out[i] = bytes[i] ^ other.bytes[i] }
            return out
        }
    }

    private struct Host {
        let at: MeshAddrPort
        var id: NodeID
    }

    private struct Question: Hashable {
        let to: MeshAddrPort
        let tx: Data // 4 bytes
    }

    private final class AnswerBox: @unchecked Sendable {
        private let cond = NSCondition()
        private var queue: [(from: MeshAddrPort, says: [String: Data]?)] = []

        func push(from: MeshAddrPort, says: [String: Data]?) {
            cond.lock()
            queue.append((from, says))
            cond.signal()
            cond.unlock()
        }

        func pop(until deadline: Date) -> (from: MeshAddrPort, says: [String: Data]?)? {
            cond.lock()
            defer { cond.unlock() }
            while queue.isEmpty {
                if Date() >= deadline { return nil }
                cond.wait(until: deadline)
            }
            return queue.removeFirst()
        }
    }

    private struct Asked {
        let at: Date
        let box: AnswerBox
    }

    private struct State {
        var out: [Question: Asked] = [:]
        var known: [Host] = []
        var seen: [MeshAddrPort] = []
    }

    private let sendPacket: @Sendable (MeshAddrPort, Data) -> Void
    private let selfID: Data // 20 bytes
    private let lock = OSAllocatedUnfairLock(initialState: State())

    public init(send: @escaping @Sendable (MeshAddrPort, Data) -> Void, known: [MeshAddrPort] = []) {
        self.sendPacket = send
        var idBytes = [UInt8](repeating: 0, count: 20)
        _ = SecRandomCopyBytes(kSecRandomDefault, 20, &idBytes)
        self.selfID = Data(idBytes)
        let validKnown = known.filter { $0.ip.isDHTPublicIPv4 && $0.port > 0 }.map { Host(at: $0, id: .zero) }
        self.lock.withLock { $0.known = Array(validKnown.prefix(Self.keeps)) }
    }

    public func knownNodes() -> [MeshAddrPort] {
        lock.withLock { $0.known.map(\.at) }
    }

    /// Opportunistic BEP 5 reflexive IP:port voting (`Node.Seen()` in `dht.go`).
    public func seenAddress() -> (addr: MeshAddrPort, agreed: Bool)? {
        lock.withLock { st in
            guard !st.seen.isEmpty else { return nil }
            var votes: [MeshAddrPort: Int] = [:]
            var best: MeshAddrPort?
            var bestCount = 0
            for a in st.seen {
                let c = (votes[a] ?? 0) + 1
                votes[a] = c
                if c > bestCount {
                    bestCount = c
                    best = a
                }
            }
            guard let best else { return nil }
            return (best, bestCount > 2 && bestCount * 2 > st.seen.count)
        }
    }

    /// Inspects an incoming UDP datagram from `from`; returns `true` if consumed as DHT traffic.
    @discardableResult
    public func take(from: MeshAddrPort, packet: Data) -> Bool {
        guard !packet.isEmpty, packet[packet.startIndex] == UInt8(ascii: "d"),
              let d = Bencode.dict(packet) else {
            return false
        }
        // Read-only BEP 43: silently consume incoming queries without replying.
        if let kind = Bencode.text(d["y"]), kind == Data("q".utf8) {
            return true
        }
        guard let tx = Bencode.text(d["t"]), tx.count == 4 else { return false }
        let q = Question(to: from, tx: tx)
        let says = Bencode.dict(d["r"])

        let box: AnswerBox? = lock.withLock { st in
            guard let asked = st.out.removeValue(forKey: q) else { return nil }
            if let own = Bencode.text(says?["id"]), own.count == 20 {
                st.known.removeAll { $0.at == q.to }
                st.known.insert(Host(at: q.to, id: NodeID(bytes: [UInt8](own))), at: 0)
                if st.known.count > Self.keeps { st.known.removeLast(st.known.count - Self.keeps) }
            }
            if let ipRaw = Bencode.text(d["ip"]), let reflected = Bencode.compactIPv4Port(ipRaw) {
                st.seen.insert(reflected, at: 0)
                if st.seen.count > 2 * Self.copies { st.seen.removeLast(st.seen.count - 2 * Self.copies) }
            }
            return asked.box
        }
        guard let box else { return false }
        box.push(from: from, says: says)
        return true
    }

    private func ask(to: MeshAddrPort, box: AnswerBox, verb: String, restArgs: Data) {
        var txBytes = [UInt8](repeating: 0, count: 4)
        _ = SecRandomCopyBytes(kSecRandomDefault, 4, &txBytes)
        let tx = Data(txBytes)
        let q = Question(to: to, tx: tx)
        lock.withLock { $0.out[q] = Asked(at: Date(), box: box) }

        var msg = Data()
        msg.append(contentsOf: "d1:ad2:id20:".utf8)
        msg.append(selfID)
        msg.append(restArgs)
        msg.append(contentsOf: "e1:q\(verb.utf8.count):\(verb)2:roi1e1:t4:".utf8)
        msg.append(tx)
        msg.append(contentsOf: "1:y1:qe".utf8)
        sendPacket(to, msg)
    }

    /// Computes BEP 44 target `SHA-1(ed25519Pub32)`.
    public static func targetHash(for publicKey: Data) -> Data {
        Data(Insecure.SHA1.hash(data: publicKey))
    }

    /// Verifies a BEP 44 mutable item response dictionary against `publicKey`.
    public static func verifyItem(says: [String: Data]?, publicKey: Data) -> (value: Data, seq: Int64)? {
        guard let says,
              let k = Bencode.text(says["k"]), k == publicKey,
              let sig = Bencode.text(says["sig"]), sig.count == 64,
              let seq = Bencode.number(says["seq"]),
              let rawV = says["v"],
              let v = Bencode.text(rawV),
              let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else {
            return nil
        }
        let signedPayload = Bencode.bep44Signed(seq: seq, bencodedV: rawV)
        guard pub.isValidSignature(sig, for: signedPayload) else { return nil }
        return (v, seq)
    }

    /// Fetches the latest signed BEP 44 mutable item stored under 32-byte Ed25519 `publicKey`.
    public func get(publicKey: Data, isCancelled: @Sendable () -> Bool = { false }) throws -> (value: Data, seq: Int64) {
        let place = try look(publicKey: publicKey, isCancelled: isCancelled)
        guard let v = place.v else { throw MeshDHTError.none }
        return (v, place.seq)
    }

    /// Stores a signed BEP 44 mutable item under `signingKey` across up to 8 closest nodes.
    @discardableResult
    public func put(
        signingKey: Curve25519.Signing.PrivateKey,
        say: () -> (seq: Int64, value: Data?)?,
        isCancelled: @Sendable () -> Bool = { false }
    ) throws -> Int {
        let pub = Data(signingKey.publicKey.rawRepresentation)
        let place = try look(publicKey: pub, isCancelled: isCancelled)
        guard let payload = say(), let val = payload.value else { return 0 }
        guard val.count <= Self.maxValueBytes else { throw MeshDHTError.valueTooLarge(val.count) }
        if let cur = place.v, place.seq > payload.seq || (place.seq == payload.seq && cur != val) {
            throw MeshDHTError.newer
        }
        let bencodedV = Bencode.encodeBytes(val)
        let sig = try signingKey.signature(for: Bencode.bep44Signed(seq: payload.seq, bencodedV: bencodedV))
        let answers = AnswerBox()
        for s in place.near {
            guard let tok = s.token else { continue }
            var args = Data()
            args.append(contentsOf: "1:k32:".utf8)
            args.append(pub)
            args.append(contentsOf: "3:seqi\(payload.seq)e3:sig64:".utf8)
            args.append(sig)
            args.append(contentsOf: "5:token\(tok.count):".utf8)
            args.append(tok)
            args.append(contentsOf: "1:v".utf8)
            args.append(bencodedV)
            ask(to: s.at, box: answers, verb: "put", restArgs: args)
        }
        let deadline = Date().addingTimeInterval(Self.lateSeconds)
        var kept = 0
        for _ in 0..<place.near.count {
            if isCancelled() { throw MeshDHTError.cancelled }
            guard let ans = answers.pop(until: deadline) else { break }
            if ans.says != nil { kept += 1 }
        }
        if kept == 0 { throw MeshDHTError.alone }
        return kept
    }

    private final class Spot {
        let at: MeshAddrPort
        var id: NodeID
        var asked: Date?
        var told: Bool = false
        var token: Data?

        init(host: Host) {
            self.at = host.at
            self.id = host.id
        }
    }

    private struct PlaceResult {
        var near: [Spot] = []
        var v: Data?
        var seq: Int64 = 0
    }

    private func look(publicKey: Data, isCancelled: @Sendable () -> Bool) throws -> PlaceResult {
        let targetBytes = [UInt8](Self.targetHash(for: publicKey))
        let target = NodeID(bytes: targetBytes)
        var all: [Spot] = []
        var byNet24: [UInt32: Spot] = [:]

        func net24(_ ap: MeshAddrPort) -> UInt32 {
            (ap.ip.ipv4HostOrder ?? 0) & 0xFFFF_FF00
        }

        func addHost(_ h: Host) {
            guard h.at.ip.isDHTPublicIPv4 && h.at.port > 0 else { return }
            let key = net24(h.at)
            if let existing = byNet24[key] {
                if existing.at == h.at && existing.id.isZero && existing.asked == nil {
                    existing.id = h.id
                }
            } else {
                let s = Spot(host: h)
                byNet24[key] = s
                all.append(s)
            }
        }

        func sortSpots() {
            all.sort { a, b in
                if a.id.isZero || b.id.isZero {
                    return !a.id.isZero && b.id.isZero
                }
                return a.id.xor(target).lexicographicallyPrecedes(b.id.xor(target))
            }
        }

        let nowStart = Date()
        let initialKnown: [Host] = lock.withLock { st in
            st.out = st.out.filter { nowStart.timeIntervalSince($0.value.at) <= Self.withinSeconds }
            return st.known
        }
        for h in initialKnown { addHost(h) }
        sortSpots()

        let answers = AnswerBox()
        var alone = true
        let hardDeadline = nowStart.addingTimeInterval(Self.withinSeconds)
        var sent = 0
        var result = PlaceResult()

        while true {
            if isCancelled() { throw MeshDHTError.cancelled }
            let now = Date()
            if now >= hardDeadline { sent = Self.mostQueries }

            var nextSpot: Spot?
            var silent: [Spot] = []
            result.near.removeAll(keepingCapacity: true)
            var busy = 0
            var waits = 0
            var soon = Self.lateSeconds

            for s in all {
                if let askedAt = s.asked {
                    let since = now.timeIntervalSince(askedAt)
                    if s.token != nil {
                        result.near.append(s)
                    } else if s.told {
                        // already responded without token
                    } else if since < Self.slowSeconds {
                        busy += 1
                        waits += 1
                        soon = min(soon, Self.slowSeconds - since)
                    } else if since < Self.lateSeconds {
                        waits += 1
                        soon = min(soon, Self.lateSeconds - since)
                    } else {
                        silent.append(s)
                    }
                } else if nextSpot == nil {
                    nextSpot = s
                }
                if result.near.count == Self.copies { break }
            }

            if let nxt = nextSpot, busy < Self.wide, sent < Self.mostQueries {
                let verb = nxt.id.isZero ? "find_node" : "get"
                nxt.asked = now
                var args = Data("6:target20:".utf8)
                args.append(contentsOf: targetBytes)
                ask(to: nxt.at, box: answers, verb: verb, restArgs: args)
                sent += 1
                continue
            }
            if waits == 0 {
                if result.near.count < Self.copies && !silent.isEmpty && sent < Self.mostQueries {
                    for s in silent { s.asked = nil }
                    continue
                }
                if alone { throw MeshDHTError.alone }
                return result
            }

            let waitUntil = min(hardDeadline, now.addingTimeInterval(max(0.010, soon)))
            guard let ans = answers.pop(until: waitUntil) else { continue }
            guard let s = byNet24[net24(ans.from)] else { continue }
            s.told = true
            alone = false
            guard let says = ans.says,
                  let own = Bencode.text(says["id"]), own.count == 20 else {
                continue
            }
            if s.id.isZero {
                s.asked = nil
                s.told = false
            }
            s.id = NodeID(bytes: [UInt8](own))
            s.token = Bencode.text(says["token"])
            if let verified = Self.verifyItem(says: says, publicKey: publicKey),
               result.v == nil || verified.seq > result.seq {
                result.v = verified.value
                result.seq = verified.seq
            }
            if let nodesRaw = Bencode.text(says["nodes"]) {
                var off = nodesRaw.startIndex
                while nodesRaw.endIndex - off >= 26 {
                    let nid = NodeID(bytes: [UInt8](nodesRaw[off..<(off + 20)]))
                    if let ap = Bencode.compactIPv4Port(Data(nodesRaw[(off + 20)..<(off + 26)])) {
                        addHost(Host(at: ap, id: nid))
                    }
                    off += 26
                }
            }
            sortSpots()
        }
    }
}
