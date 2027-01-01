// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation

// MARK: - Place, Link & Node Record (`mesh/record.go`)

public struct MeshPlace: Equatable, Hashable, Sendable {
    public var addr: MeshAddrPort
    public var seen: Bool // reflexive NAT address as seen by peers
    public var near: Bool // LAN address behind the same router
    /// Official `Place.Moves`: the router shows this node at another port
    /// to each peer it sends to; the address is right, the port is one of
    /// them and must not be treated as a stable dial target.
    public var moves: Bool

    public init(addr: MeshAddrPort, seen: Bool = false, near: Bool = false, moves: Bool = false) {
        self.addr = addr
        self.seen = seen
        self.near = near
        self.moves = moves
    }
}

public struct MeshLink: Equatable, Sendable {
    public var to: MeshID
    /// Round-trip time in nanoseconds (quantized on wire to 100µs units).
    public var rttNs: Int64
    /// Fractional loss in `[0, 1]` (quantized on wire to 0..255).
    public var loss: Double
    /// Observed throughput in bytes/sec (quantized on wire as `round(8 * log2(kbps))`).
    public var rate: Double
    /// `true` when there is currently no direct path (only relayed via a 3rd node).
    public var via: Bool

    public init(to: MeshID, rttNs: Int64 = 0, loss: Double = 0, rate: Double = 0, via: Bool = false) {
        self.to = to
        self.rttNs = rttNs
        self.loss = loss
        self.rate = rate
        self.via = via
    }

    public var rttMs: Double { Double(rttNs) / 1_000_000.0 }

    /// Exact quantization matching Go `Link.coarse()` in `mesh/record.go`.
    public func coarse() -> (rtt: UInt16, loss: UInt8, rate: UInt8) {
        let ticks = rttNs / 100_000 // 100µs units
        let rttU16 = UInt16(min(max(ticks, 0), Int64(UInt16.max)))
        let clampedLoss = min(max(loss, 0.0), 1.0)
        // Go `math.Round` rounds half away from zero (Swift `.rounded()`).
        let lossU8 = UInt8(min(max((255.0 * clampedLoss).rounded(), 0.0), 255.0))
        var rateU8: UInt8 = 0
        let kbps = rate * 8.0 / 1000.0
        if kbps > 1.0 {
            let v = (8.0 * log2(kbps)).rounded()
            rateU8 = UInt8(min(max(v, 0.0), 255.0))
        }
        return (rttU16, lossU8, rateU8)
    }

    public static func fine(to: MeshID, rtt: UInt16, loss: UInt8, rate: UInt8, via: Bool) -> MeshLink {
        let rateBps: Double = rate > 0 ? (exp2(Double(rate) / 8.0) * 1000.0 / 8.0) : 0.0
        return MeshLink(
            to: to,
            rttNs: Int64(rtt) * 100_000,
            loss: Double(loss) / 255.0,
            rate: rateBps,
            via: via
        )
    }

    /// Matches Go `Link.moved(was)`: >=5ms & >=10% RTT, >=0.02 loss, or >1.25x rate.
    public func moved(from was: MeshLink) -> Bool {
        let d = abs(rttNs - was.rttNs)
        let hi = max(rate, was.rate)
        let lo = min(rate, was.rate)
        return (d >= 5_000_000 && d * 10 >= was.rttNs)
            || abs(loss - was.loss) >= 0.02
            || hi > 1.25 * lo
    }
}

public struct MeshRecord: Equatable, Sendable {
    public static let maxLinks = 48
    public static let maxWants = 8
    public static let maxRuns = 40

    public var node: MeshID
    public var version: UInt32
    public var at: [MeshPlace]
    public var links: [MeshLink]
    public var wants: [MeshID]
    public var runs: String

    public init(
        node: MeshID = .zero,
        version: UInt32 = 0,
        at: [MeshPlace] = [],
        links: [MeshLink] = [],
        wants: [MeshID] = [],
        runs: String = ""
    ) {
        self.node = node
        self.version = version
        self.at = at
        self.links = links
        self.wants = wants
        self.runs = runs
    }

    /// Serializes and signs the record (`Record.sign` in `mesh/record.go`).
    public func sign(net: MeshNetwork, key: MeshKey) throws -> Data {
        var body = Data()
        body.append(MeshCert.kindRecord)
        body.append(node.raw)
        MeshWireWriter.appendBE32(&body, version)
        MeshWireWriter.appendPlaces(&body, at)
        let cappedLinks = links.prefix(Self.maxLinks)
        body.append(UInt8(cappedLinks.count))
        for l in cappedLinks {
            let (rtt, loss, rate) = l.coarse()
            body.append(l.to.raw)
            MeshWireWriter.appendBE16(&body, rtt)
            body.append(loss)
            body.append(rate)
            body.append(l.via ? 1 : 0)
        }
        let cappedWants = wants.prefix(Self.maxWants)
        body.append(UInt8(cappedWants.count))
        for w in cappedWants {
            body.append(w.raw)
        }
        // Truncate on a UTF-8 scalar boundary: cutting mid-scalar made
        // our own record unparseable (parse requires valid UTF-8), so
        // `say` silently never produced a record.
        var runsText = runs
        while runsText.utf8.count > Self.maxRuns {
            runsText.removeLast()
        }
        let runsBytes = Data(runsText.utf8)
        body.append(UInt8(runsBytes.count))
        body.append(runsBytes)

        let sig = try key.signingKey.signature(for: net.over(label: MeshCert.recordLabel, body: body))
        var out = Data(capacity: body.count + 64)
        out.append(body)
        out.append(sig)
        return out
    }

    public static func parse(_ raw: Data) throws -> MeshRecord {
        guard raw.count >= 1 + 64, raw[raw.startIndex] == MeshCert.kindRecord else {
            throw MeshError.cutShort
        }
        let body = Data(raw[(raw.startIndex + 1)..<(raw.endIndex - 64)])
        var r = MeshWireReader(body)
        let nodeRaw = r.take(8)
        let version = r.u32()
        let at = r.places()
        let linksN = r.count(max: maxLinks)
        var links: [MeshLink] = []
        links.reserveCapacity(linksN)
        for _ in 0..<linksN {
            let toRaw = r.take(8)
            let rtt = r.u16()
            let loss = r.u8()
            let rate = r.u8()
            let via = (r.u8() & 1) != 0
            guard let toID = MeshID(data: toRaw) else { throw MeshError.cutShort }
            links.append(MeshLink.fine(to: toID, rtt: rtt, loss: loss, rate: rate, via: via))
        }
        let wantsN = r.count(max: maxWants)
        var wants: [MeshID] = []
        wants.reserveCapacity(wantsN)
        for _ in 0..<wantsN {
            guard let wID = MeshID(data: r.take(8)) else { throw MeshError.cutShort }
            wants.append(wID)
        }
        let runsLen = Int(r.u8())
        guard runsLen <= Self.maxRuns else { throw MeshError.cutShort }
        let runsData = r.take(runsLen)
        guard !r.bad,
              let nodeID = MeshID(data: nodeRaw),
              let runs = String(data: runsData, encoding: .utf8) else {
            throw MeshError.cutShort
        }
        return MeshRecord(node: nodeID, version: version, at: at, links: links, wants: wants, runs: runs)
    }

    /// Matches Go `Record.same(was)`: returns `(topologySame, figuresSame)`.
    public func same(as was: MeshRecord) -> (topology: Bool, figures: Bool) {
        let linksTopologySame = links.count == was.links.count && zip(links, was.links).allSatisfy {
            $0.to == $1.to && $0.via == $1.via
        }
        let topology = at == was.at && wants == was.wants && runs == was.runs && linksTopologySame
        if !topology { return (false, false) }
        let figures = !links.contains { l in
            guard let prev = was.links.first(where: { $0.to == l.to }) else { return true }
            return l.moved(from: prev)
        }
        return (true, figures)
    }
}
