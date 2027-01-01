// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

public enum FrameType: UInt8, Sendable {
    /// No frame: a datagram made to carry trailing TLV fields when nothing else is going.
    case none = 0x00
    case data = 0x01
    case frag = 0x02
    case keepalive = 0x03
    case probeReq = 0x04
    case probe = 0x05
    case fecData = 0x07
    case fecRepair = 0x08
    case nack = 0x0D
    case kem = 0x0E
    case stream = 0x0F
    // v313.05 Mesh frames (v313_mesh_spec.md §1.4.1)
    case map = 0x11
    case via = 0x12
    // Cap312 short tunnel frames (no length field, no padding).
    case streamShort = 0x13
    case dataShort = 0x14
    case fecDataShort = 0x15
    case fecRepairShort = 0x16
    // v313.05 CapAlong streaming UDP FEC frames (`internal/frame/frame.go`)
    case source = 0x17
    case repair = 0x18
}

public enum FrameError: Error, LocalizedError, Equatable {
    case truncated
    case unknownType(UInt8)
    case outOfBounds
    case fieldsOutOfBounds

    public var errorDescription: String? {
        switch self {
        case .truncated: return "frame: truncated"
        case .unknownType(let t): return "frame: unknown type 0x\(String(format: "%02x", t))"
        case .outOfBounds: return "frame: field out of bounds"
        case .fieldsOutOfBounds: return "frame: fields out of bounds"
        }
    }
}

public struct ProbeSpec: Equatable, Sendable {
    public let size: UInt16
    public let count: UInt8
    public init(size: UInt16, count: UInt8) {
        self.size = size
        self.count = count
    }
}

public struct NackEntry: Equatable, Sendable {
    public let gen: UInt32
    public let have: UInt16
    public let tryNum: UInt8
    public init(gen: UInt32, have: UInt16, tryNum: UInt8) {
        self.gen = gen
        self.have = have
        self.tryNum = tryNum
    }
}

/// One end's `FieldReport` value: what has arrived on one path of a session.
public struct AckPayload: Equatable, Sendable {
    public let path: UInt8
    public let ctr: UInt64
    public let packets: UInt64
    public let bytes: UInt64
    public let recvAtMicros: UInt64
    public let holdMicros: UInt32
    /// v313.05 128-bit arrival bitmap (`Came[0]`, `Came[1]`) for `CapAlong` / `CapProbed`.
    /// Bit `d` of `came.0` (0..63) and `d - 64` of `came.1` (64..127) records wire packet `N - d`.
    public let came0: UInt64
    public let came1: UInt64

    public var hasCame: Bool { came0 != 0 || came1 != 0 }

    public init(
        path: UInt8,
        ctr: UInt64,
        packets: UInt64,
        bytes: UInt64,
        recvAtMicros: UInt64,
        holdMicros: UInt32,
        came0: UInt64 = 0,
        came1: UInt64 = 0
    ) {
        self.path = path
        self.ctr = ctr
        self.packets = packets
        self.bytes = bytes
        self.recvAtMicros = recvAtMicros
        self.holdMicros = holdMicros
        self.came0 = came0
        self.came1 = came1
    }
}

public struct ParsedFrame: Sendable {
    public var type: FrameType
    /// `true` when decoded from a `Cap312` short frame (`0x13`..`0x16`): `seq`, `fecGen`, and `token` hold truncated low bytes and `fecSeed` must be reconstructed via `FECEncoder.repairSeed`.
    public var isShort: Bool = false
    public var data: Data = Data()
    public var seq: UInt32 = 0
    public var msgID: UInt16 = 0
    public var off: UInt16 = 0
    public var total: UInt16 = 0

    // Control
    public var gen: UInt32 = 0
    public var probeSize: UInt16 = 0
    public var specs: [ProbeSpec] = []

    // FEC
    public var fecGen: UInt32 = 0
    public var fecIdx: UInt16 = 0
    public var fecK: UInt16 = 0
    public var fecE: UInt16 = 0
    public var fecSeed: UInt32 = 0
    public var nacks: [NackEntry] = []

    // KEM
    public var kemKind: UInt8 = 0
    public var kemN: UInt8 = 0
    public var kemIdx: UInt8 = 0
    public var kemSeed: UInt32 = 0

    // STREAM / KEEPALIVE
    public var token: UInt32 = 0
    public var keep: UInt8 = 0
    public var anew: Bool = false

    // CapAlong streaming FEC (`TypeSource = 0x17`, `TypeRepair = 0x18`)
    public var sourceNum: UInt32 = 0
    public var repairLast: UInt16 = 0
    public var repairHow: UInt16 = 0

    // Mesh (`TypeMap = 0x11`, `TypeVia = 0x12`)
    public var mapMessages: [Data] = []
    public var viaNode: Data = Data()
    public var viaHow: UInt8 = 0
}

public enum FrameCodec {
    // Wire v2 header flags in plain[0]
    public static let flagFields: UInt8 = 0x80
    public static let flagWant: UInt8 = 0x40
    public static let typeBits: UInt8 = 0x3F

    // Wire v2 TLV field tags
    public static let fieldReport: UInt8 = 0x01
    public static let fieldSeen: UInt8 = 0x02
    public static let fieldWantHops: UInt8 = 0x03
    public static let fieldHops: UInt8 = 0x04
    /// Short-form `FieldReport` (`frame.FieldBrief`), used only where both
    /// ends announced `CapBrief`: of each number the last bytes alone.
    public static let fieldBrief: UInt8 = 0x05

    // Versioned declaration tags (0x10...0x19)
    public static let fieldFEC: UInt8 = 0x10
    public static let fieldShape: UInt8 = 0x11
    public static let fieldCarry: UInt8 = 0x12
    public static let fieldPorts: UInt8 = 0x13
    public static let fieldAddrs4: UInt8 = 0x14
    public static let fieldAddrs6: UInt8 = 0x15
    public static let fieldPlace: UInt8 = 0x16
    public static let fieldEvery: UInt8 = 0x17
    // v313.05 Mesh declaration tags
    public static let fieldHave: UInt8 = 0x18
    public static let fieldFrom: UInt8 = 0x19
    // v314.67 declaration tags (`internal/frame/frame.go`)
    public static let fieldCredit: UInt8 = 0x1a
    public static let fieldLine: UInt8 = 0x1b
    /// n x (port u16 | server port u16 | nonce u16): ask server to begin flows.
    public static let fieldKnock: UInt8 = 0x1c
    /// Same shape: knocks the server has sent (server port 0 = refused).
    public static let fieldKnocked: UInt8 = 0x1d
    public static let knockMax = 8

    public static let fieldDeclLo: UInt8 = fieldFEC
    public static let fieldDeclHi: UInt8 = fieldKnocked

    public static let hopLen = 13
    /// FieldReport value length: path(1) + ctr(8) + packets(8) + bytes(8) + recvAt(8) + hold(4) = 37B.
    public static let ackLen = 37
    /// FieldBrief value length: path(1) + ctr(3) + packets(3) + bytes(4) +
    /// recvAt(3) + hold(3) = 17B, 20B shorter than `ackLen`.
    public static let briefLen = 17
    /// Extended `FieldReport` trailing `Came` bitmap (`2 * u64 BE = 16B`, total `53B`).
    public static let cameLen = 16
    public static let ackCameLen = ackLen + cameLen // 53
    public static let briefCameLen = briefLen + cameLen // 33
    /// Largest value a 24-bit brief field says; a `hold` at it means longer.
    public static let briefMask: UInt32 = (1 << 24) - 1

    public static let dataHdr = 7
    public static let fragHdr = 13
    public static let probeReqHdr = 6
    public static let probeHdr = 7
    public static let fecDataHdr = 7
    public static let fecRepairHdr = 13
    public static let nackHdr = 2
    public static let nackEntryLen = 7
    public static let kemHdr = 9
    public static let streamHdr = 7
    public static let streamShortHdr = 2
    public static let dataShortHdr = 4
    public static let fecDataShortHdr = 4
    public static let fecRepairShortHdr = 5
    // v313.05 CapAlong & Mesh frame headers
    public static let sourceHdr = 4
    public static let repairHdr = 5
    public static let viaHdr = 12
    public static let mapRoom = 1100
    public static let viaToMaker: UInt8 = 1 << 0
    public static let viaPassedOn: UInt8 = 1 << 1

    /// Canonical frame type of a plaintext (maps `Cap312` short frame opcodes `0x13`..`0x16` to their base types).
    public static func canonicalType(of plain: Data) -> FrameType? {
        guard let first = plain.first, let ft = FrameType(rawValue: first & typeBits) else { return nil }
        switch ft {
        case .streamShort: return .stream
        case .dataShort: return .data
        case .fecDataShort: return .fecData
        case .fecRepairShort: return .fecRepair
        default: return ft
        }
    }

    public static let fecCfgHARQ: UInt8 = 1 << 0
    public static let fecCfgRest: UInt8 = 1 << 1
    public static let fecCfgKeep: UInt8 = 1 << 2
    public static let fecCfgWide: UInt8 = 1 << 3

    public static let keepMoved: UInt8 = 1
    public static let keepOver: UInt8 = 2
    public static let maxPorts = 64

    public static let kemKeySource: UInt8 = 1
    public static let kemKeyRepair: UInt8 = 2
    public static let kemCipherSource: UInt8 = 3
    public static let kemCipherRepair: UInt8 = 4
    public static let kemHave: UInt8 = 5

    // MARK: - Wire v2 Trailing TLV Fields

    /// Splits a Wire v2 plaintext into `(body, fields, want)` without losing zero padding.
    /// `body[0]` has the high flag bits masked off (`& 0x3F`).
    public static func splitFields(_ plain: Data) throws -> (body: Data, fields: Data, want: Bool) {
        guard !plain.isEmpty else { throw FrameError.truncated }
        let base = plain.startIndex
        let first = plain[base]
        // Zero-copy fast path: 99% of data/stream packets carry neither trailing fields nor flagWant.
        if (first & (flagFields | flagWant)) == 0 {
            return (plain, Data(), false)
        }
        let want = (first & flagWant) != 0
        var body: Data
        let fields: Data
        if (first & flagFields) != 0 {
            guard plain.count >= 3 else { throw FrameError.fieldsOutOfBounds }
            let n = Int(readBE16(plain, base + plain.count - 2))
            guard n <= plain.count - 3 else { throw FrameError.fieldsOutOfBounds }
            let splitEnd = base + plain.count - 2 - n
            fields = Data(plain[splitEnd..<(base + plain.count - 2)])
            body = Data(plain[base..<splitEnd])
        } else {
            fields = Data()
            body = Data(plain)
        }
        body[body.startIndex] = first & typeBits
        return (body, fields, want)
    }

    /// How many bytes appending `fields` adds to a plaintext (0 when empty, else `fields.count + 2`).
    public static func fieldsLen(_ fields: [UInt8]) -> Int {
        fields.isEmpty ? 0 : fields.count + 2
    }

    public static func fieldsLen(_ fields: Data) -> Int {
        fields.isEmpty ? 0 : fields.count + 2
    }

    /// Appends trailing TLV `fields` + `fieldsLen u16 BE` behind `body` and sets `flagFields` in byte 0.
    public static func joinFields(body: Data, fields: [UInt8]) -> Data {
        guard !fields.isEmpty else { return body }
        guard !body.isEmpty && fields.count <= 0xFFFF else { return body }
        var out = Data(capacity: body.count + fields.count + 2)
        out.append(body)
        out.append(contentsOf: fields)
        out.append(UInt8(truncatingIfNeeded: fields.count >> 8))
        out.append(UInt8(truncatingIfNeeded: fields.count))
        out[out.startIndex] |= flagFields
        return out
    }

    public static func joinFields(body: Data, fields: Data) -> Data {
        guard !fields.isEmpty else { return body }
        guard !body.isEmpty && fields.count <= 0xFFFF else { return body }
        var out = Data(capacity: body.count + fields.count + 2)
        out.append(body)
        out.append(fields)
        out.append(UInt8(truncatingIfNeeded: fields.count >> 8))
        out.append(UInt8(truncatingIfNeeded: fields.count))
        out[out.startIndex] |= flagFields
        return out
    }

    /// Appends one TLV field (`tag u8 | len u8 | value[len]`).
    public static func appendField(_ b: inout [UInt8], tag: UInt8, value: [UInt8]) {
        let value = Array(value.prefix(255))
        b.append(tag)
        b.append(UInt8(value.count))
        b.append(contentsOf: value)
    }

    /// Appends one TLV field from a `Data` value.
    public static func appendField(_ b: inout [UInt8], tag: UInt8, value: Data) {
        let value = Array(value.prefix(255))
        b.append(tag)
        b.append(UInt8(value.count))
        b.append(contentsOf: value)
    }

    /// Reads the next TLV field from `b`, returning `(tag, value, rest)` or `nil` when empty/truncated.
    public static func nextField(_ b: Data) -> (tag: UInt8, value: Data, rest: Data)? {
        guard b.count >= 2 else { return nil }
        let base = b.startIndex
        let tag = b[base]
        let len = Int(b[base + 1])
        guard b.count >= 2 + len else { return nil }
        let val = b[(base + 2)..<(base + 2 + len)]
        let rest = b[(base + 2 + len)..<b.endIndex]
        return (tag, val, rest)
    }

    /// Encodes `AckPayload` as a 37-byte (or 53-byte when `includeCame` is true) `FieldReport` value.
    public static func appendAck(_ b: inout [UInt8], _ a: AckPayload, includeCame: Bool = false) {
        b.append(a.path)
        appendBE64(&b, a.ctr)
        appendBE64(&b, a.packets)
        appendBE64(&b, a.bytes)
        appendBE64(&b, a.recvAtMicros)
        appendBE32(&b, a.holdMicros)
        if includeCame {
            appendBE64(&b, a.came0)
            appendBE64(&b, a.came1)
        }
    }

    /// Decodes a 37-byte or 53-byte `FieldReport` value into `AckPayload`.
    public static func parseAck(_ v: Data) -> AckPayload? {
        guard v.count >= ackLen else { return nil }
        let base = v.startIndex
        let came0: UInt64
        let came1: UInt64
        if v.count >= ackCameLen {
            came0 = readBE64(v, base + ackLen)
            came1 = readBE64(v, base + ackLen + 8)
        } else {
            came0 = 0
            came1 = 0
        }
        return AckPayload(
            path: v[base],
            ctr: readBE64(v, base + 1),
            packets: readBE64(v, base + 9),
            bytes: readBE64(v, base + 17),
            recvAtMicros: readBE64(v, base + 25),
            holdMicros: readBE32(v, base + 33),
            came0: came0,
            came1: came1
        )
    }

    /// Encodes `AckPayload` as a 17-byte `FieldBrief` value (official
    /// `frame.AppendBrief`): path u8 | ctr u24 | packets u24 | bytes u32 |
    /// recvAt u24 | hold u24 (clamped to `briefMask`), then the `Came`
    /// bitmap when `includeCame` and it says anything, as Go's `appendCame`.
    /// Only the last bytes of each number go; the reader restores the rest
    /// (`near`, and the counter by what it has sent on the path).
    public static func appendBrief(_ b: inout [UInt8], _ a: AckPayload, includeCame: Bool = false) {
        appendBE32(&b, (UInt32(a.path) << 24) | (UInt32(truncatingIfNeeded: a.ctr) & briefMask))
        appendBE32(&b, (UInt32(truncatingIfNeeded: a.packets) << 8)
            | (UInt32(truncatingIfNeeded: a.bytes >> 24) & 0xff))
        b.append(UInt8(truncatingIfNeeded: a.bytes >> 16))
        b.append(UInt8(truncatingIfNeeded: a.bytes >> 8))
        b.append(UInt8(truncatingIfNeeded: a.bytes))
        b.append(UInt8(truncatingIfNeeded: a.recvAtMicros >> 16))
        b.append(UInt8(truncatingIfNeeded: a.recvAtMicros >> 8))
        b.append(UInt8(truncatingIfNeeded: a.recvAtMicros))
        let hold = min(a.holdMicros, briefMask)
        b.append(UInt8(truncatingIfNeeded: hold >> 16))
        b.append(UInt8(truncatingIfNeeded: hold >> 8))
        b.append(UInt8(truncatingIfNeeded: hold))
        if includeCame && a.hasCame {
            appendBE64(&b, a.came0)
            appendBE64(&b, a.came1)
        }
    }

    /// Decodes a 17-byte (or 33-byte with `Came`) `FieldBrief` value
    /// (official `frame.ParseBrief`). The numbers are but their last bytes;
    /// restoring them is the link's work. A `hold` of `briefMask` reads as
    /// `UInt32.max`: longer than the field can say.
    public static func parseBrief(_ v: Data) -> AckPayload? {
        guard v.count >= briefLen else { return nil }
        let base = v.startIndex
        func u24(_ i: Int) -> UInt64 {
            (UInt64(v[base + i]) << 16) | (UInt64(v[base + i + 1]) << 8) | UInt64(v[base + i + 2])
        }
        let hold = UInt32(u24(14))
        let came0: UInt64
        let came1: UInt64
        if v.count >= briefCameLen {
            came0 = readBE64(v, base + briefLen)
            came1 = readBE64(v, base + briefLen + 8)
        } else {
            came0 = 0
            came1 = 0
        }
        return AckPayload(
            path: v[base],
            ctr: u24(1),
            packets: u24(4),
            bytes: UInt64(readBE32(v, base + 7)),
            recvAtMicros: u24(11),
            holdMicros: hold == briefMask ? UInt32.max : hold,
            came0: came0,
            came1: came1
        )
    }

    /// The number nearest to `by` whose last `bits` bits are those of `low`
    /// (official `frame.Near`), wrapping as Go's unsigned arithmetic does.
    public static func near(by: UInt64, low: UInt64, bits: Int) -> UInt64 {
        // Audit P0-10: bits outside 1...63 trapped the shift.
        let bits = max(1, min(63, bits))
        let half = UInt64(1) << UInt64(bits - 1)
        return by &- half &+ ((low &- by &+ half) & (2 &* half &- 1))
    }

    // MARK: - Frame Builders

    public static func buildNone(padTo: Int = 1) -> Data {
        let len = min(max(1, padTo), 65_507)
        var out = Data(count: len)
        out[0] = FrameType.none.rawValue
        return out
    }

    public static func buildData(_ data: Data, seq: UInt32, padTo: Int = 0) throws -> Data {
        guard data.count <= 0xFFFF else { throw FrameError.outOfBounds }
        let need = dataHdr + data.count
        let totalLen = max(min(padTo, 65_507), need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.data.rawValue
            putBE16(p, 1, UInt16(data.count))
            putBE32(p, 3, seq)
        }
        if !data.isEmpty {
            out.replaceSubrange(dataHdr..<(dataHdr + data.count), with: data)
        }
        return out
    }

    public static func buildFrag(
        msgID: UInt16,
        seq: UInt32,
        off: UInt16,
        total: UInt16,
        data: Data,
        padTo: Int = 0
    ) throws -> Data {
        guard data.count <= 0xFFFF, Int(off) + data.count <= Int(total) else {
            throw FrameError.outOfBounds
        }
        let need = fragHdr + data.count
        let totalLen = max(min(padTo, 65_507), need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.frag.rawValue
            putBE16(p, 1, msgID)
            putBE32(p, 3, seq)
            putBE16(p, 7, off)
            putBE16(p, 9, total)
            putBE16(p, 11, UInt16(data.count))
        }
        if !data.isEmpty {
            out.replaceSubrange(fragHdr..<(fragHdr + data.count), with: data)
        }
        return out
    }

    public static func buildKeepalive(padTo: Int = 1) -> Data {
        let len = min(max(1, padTo), 65_507)
        var out = Data(count: len)
        out[0] = FrameType.keepalive.rawValue
        return out
    }

    public static func buildKeepMoved(sid: UInt32) -> Data {
        var out = Data(count: 6)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.keepalive.rawValue
            p[1] = keepMoved
            putBE32(p, 2, sid)
        }
        return out
    }

    /// Builds a v313.05 `KeepOver = 0x02` graceful shutdown / live-reload frame:
    /// `[0x03][0x02][anew u8][0..7 zero padding]`.
    public static func buildKeepOver(anew: Bool, pad: Int = 0) -> Data {
        let extra = max(0, min(pad, 7))
        var out = Data(count: 3 + extra)
        out[0] = FrameType.keepalive.rawValue
        out[1] = keepOver
        out[2] = anew ? 1 : 0
        return out
    }

    public static func buildProbeReq(gen: UInt32, specs: [ProbeSpec], padTo: Int = 0) throws -> Data {
        guard specs.count <= 255 else { throw FrameError.outOfBounds }
        let need = probeReqHdr + 3 * specs.count
        let totalLen = max(min(padTo, 65_507), need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.probeReq.rawValue
            putBE32(p, 1, gen)
            p[5] = UInt8(specs.count)
            for (i, sp) in specs.enumerated() {
                let o = probeReqHdr + 3 * i
                putBE16(p, o, sp.size)
                p[o + 2] = sp.count
            }
        }
        return out
    }

    public static func buildProbe(gen: UInt32, size: UInt16, padTo: Int = 0) -> Data {
        let totalLen = max(padTo, probeHdr)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.probe.rawValue
            putBE32(p, 1, gen)
            putBE16(p, 5, size)
        }
        return out
    }

    public static func buildFecData(gen: UInt32, idx: UInt16, inner: Data) -> Data {
        var out = Data(count: fecDataHdr + inner.count)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.fecData.rawValue
            putBE32(p, 1, gen)
            putBE16(p, 5, idx)
        }
        if !inner.isEmpty {
            out.replaceSubrange(fecDataHdr..<(fecDataHdr + inner.count), with: inner)
        }
        return out
    }

    public static func buildFecRepair(
        gen: UInt32,
        k: UInt16,
        e: UInt16,
        seed: UInt32,
        coded: Data,
        padTo: Int = 0
    ) -> Data {
        let coded = e > 0 ? coded.prefix(Int(e)) : coded.prefix(65_535)
        let need = fecRepairHdr + coded.count
        let totalLen = max(min(padTo, 65_507), need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.fecRepair.rawValue
            putBE32(p, 1, gen)
            putBE16(p, 5, k)
            putBE16(p, 7, e)
            putBE32(p, 9, seed)
        }
        if !coded.isEmpty {
            out.replaceSubrange(fecRepairHdr..<(fecRepairHdr + coded.count), with: coded)
        }
        return out
    }

    public static func buildNack(_ entries: [NackEntry], padTo: Int = 0) throws -> Data {
        guard entries.count <= 255 else { throw FrameError.outOfBounds }
        let need = nackHdr + nackEntryLen * entries.count
        let totalLen = max(min(padTo, 65_507), need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.nack.rawValue
            p[1] = UInt8(entries.count)
            for (i, e) in entries.enumerated() {
                let o = nackHdr + nackEntryLen * i
                putBE32(p, o, e.gen)
                putBE16(p, o + 4, e.have)
                p[o + 6] = e.tryNum
            }
        }
        return out
    }

    public static func buildKEM(
        kind: UInt8,
        n: UInt8,
        idx: UInt8,
        seed: UInt32,
        data: Data,
        padTo: Int = 0
    ) throws -> Data {
        guard data.count <= 255 else { throw FrameError.outOfBounds }
        let need = kemHdr + data.count
        let totalLen = max(min(padTo, 65_507), need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.kem.rawValue
            p[1] = kind
            p[2] = n
            p[3] = idx
            putBE32(p, 4, seed)
            p[8] = UInt8(data.count)
        }
        if !data.isEmpty {
            out.replaceSubrange(kemHdr..<(kemHdr + data.count), with: data)
        }
        return out
    }

    public static func buildStream(token: UInt32, data: Data, padTo: Int = 0) throws -> Data {
        guard data.count <= 0xFFFF else { throw FrameError.outOfBounds }
        let need = streamHdr + data.count
        let totalLen = max(min(padTo, 65_507), need)
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.stream.rawValue
            putBE16(p, 1, UInt16(data.count))
            putBE32(p, 3, token)
        }
        if !data.isEmpty {
            out.replaceSubrange(streamHdr..<(streamHdr + data.count), with: data)
        }
        return out
    }

    public static func buildStreamShort(token: UInt32, data: Data) -> Data {
        let n = data.count
        var out = Data(count: streamShortHdr + n)
        out.withUnsafeMutableBytes { outRaw in
            guard let dst = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[0] = FrameType.streamShort.rawValue
            dst[1] = UInt8(truncatingIfNeeded: token)
            if n > 0 {
                data.withUnsafeBytes { srcRaw in
                    if let src = srcRaw.baseAddress {
                        memcpy(dst.advanced(by: streamShortHdr), src, n)
                    }
                }
            }
        }
        return out
    }

    public static func buildDataShort(_ data: Data, seq: UInt32) -> Data {
        var out = Data(capacity: dataShortHdr + data.count)
        out.append(FrameType.dataShort.rawValue)
        out.append(UInt8(truncatingIfNeeded: seq >> 16))
        out.append(UInt8(truncatingIfNeeded: seq >> 8))
        out.append(UInt8(truncatingIfNeeded: seq))
        out.append(data)
        return out
    }

    public static func buildFecDataShort(gen: UInt32, idx: UInt8, inner: Data) -> Data {
        var out = Data(capacity: fecDataShortHdr + inner.count)
        out.append(FrameType.fecDataShort.rawValue)
        out.append(UInt8(truncatingIfNeeded: gen >> 8))
        out.append(UInt8(truncatingIfNeeded: gen))
        out.append(idx)
        out.append(inner)
        return out
    }

    public static func buildFecRepairShort(gen: UInt32, k: UInt16, idx: UInt8, coded: Data) -> Data {
        var out = Data(capacity: fecRepairShortHdr + coded.count)
        out.append(FrameType.fecRepairShort.rawValue)
        out.append(UInt8(truncatingIfNeeded: gen >> 8))
        out.append(UInt8(truncatingIfNeeded: gen))
        out.append(UInt8(truncatingIfNeeded: k &- 1))
        out.append(idx)
        out.append(coded)
        return out
    }

    // MARK: - v313.05 CapAlong (`TypeSource = 0x17`, `TypeRepair = 0x18`) & Mesh (`TypeMap = 0x11`, `TypeVia = 0x12`) Builders

    public static func buildSource(num: UInt32, inner: Data) -> Data {
        var out = Data(capacity: sourceHdr + inner.count)
        out.append(FrameType.source.rawValue)
        out.append(UInt8(truncatingIfNeeded: num >> 16))
        out.append(UInt8(truncatingIfNeeded: num >> 8))
        out.append(UInt8(truncatingIfNeeded: num))
        out.append(inner)
        return out
    }

    public static func buildRepair(last: UInt16, how: UInt16, coded: Data, padTo: Int = 0) -> Data {
        let need = repairHdr + coded.count
        let total = max(min(padTo, 65_507), need)
        var out = Data(count: total)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.repair.rawValue
            putBE16(p, 1, last)
            putBE16(p, 3, how)
        }
        if !coded.isEmpty {
            out.replaceSubrange(repairHdr..<(repairHdr + coded.count), with: coded)
        }
        return out
    }

    public static func buildMap(_ messages: [Data], padTo: Int = 0) throws -> Data {
        var need = 1
        for m in messages {
            guard !m.isEmpty && m.count <= 0xFFFF else { throw FrameError.outOfBounds }
            need += 2 + m.count
        }
        let total = max(min(padTo, 65_507), need)
        var out = Data(count: total)
        out[0] = FrameType.map.rawValue
        var off = 1
        for m in messages {
            out[off] = UInt8(truncatingIfNeeded: m.count >> 8)
            out[off + 1] = UInt8(truncatingIfNeeded: m.count)
            off += 2
            out.replaceSubrange(off..<(off + m.count), with: m)
            off += m.count
        }
        return out
    }

    public static func buildVia(node: Data, how: UInt8, datagram: Data, padTo: Int = 0) throws -> Data {
        guard node.count == 8, datagram.count <= 0xFFFF else {
            throw FrameError.outOfBounds
        }
        let need = viaHdr + datagram.count
        let total = max(min(padTo, 65_507), need)
        var out = Data(count: total)
        out.withUnsafeMutableBytes { raw in
            let p = raw.bindMemory(to: UInt8.self)
            p[0] = FrameType.via.rawValue
            putBE16(p, 1, UInt16(datagram.count))
            p[11] = how
        }
        out.replaceSubrange(3..<11, with: node)
        if !datagram.isEmpty {
            out.replaceSubrange(viaHdr..<(viaHdr + datagram.count), with: datagram)
        }
        return out
    }

    // MARK: - Parser

    public static func parse(_ plain: Data) throws -> ParsedFrame {
        let count = plain.count
        guard count >= 1 else { throw FrameError.truncated }
        let base = plain.startIndex
        let rawType = plain[base]
        guard let ft = FrameType(rawValue: rawType) else {
            throw FrameError.unknownType(rawType)
        }

        switch ft {
        case .none:
            return ParsedFrame(type: .none)

        case .data:
            guard count >= dataHdr else { throw FrameError.truncated }
            let n = Int(readBE16(plain, base + 1))
            guard dataHdr + n <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .data)
            f.seq = readBE32(plain, base + 3)
            f.data = Data(plain[(base + dataHdr)..<(base + dataHdr + n)])
            return f

        case .frag:
            guard count >= fragHdr else { throw FrameError.truncated }
            let msgID = readBE16(plain, base + 1)
            let seq = readBE32(plain, base + 3)
            let off = readBE16(plain, base + 7)
            let total = readBE16(plain, base + 9)
            let n = Int(readBE16(plain, base + 11))
            guard fragHdr + n <= count, Int(off) + n <= Int(total) else {
                throw FrameError.outOfBounds
            }
            var f = ParsedFrame(type: .frag)
            f.msgID = msgID
            f.seq = seq
            f.off = off
            f.total = total
            f.data = Data(plain[(base + fragHdr)..<(base + fragHdr + n)])
            return f

        case .keepalive:
            var f = ParsedFrame(type: .keepalive)
            if count >= 3 && plain[base + 1] == keepOver {
                f.keep = keepOver
                f.anew = plain[base + 2] != 0
            } else if count >= 6 && plain[base + 1] == keepMoved {
                f.keep = keepMoved
                f.token = readBE32(plain, base + 2)
            }
            return f

        case .probeReq:
            guard count >= probeReqHdr else { throw FrameError.truncated }
            let gen = readBE32(plain, base + 1)
            let n = Int(plain[base + 5])
            guard probeReqHdr + 3 * n <= count else { throw FrameError.outOfBounds }
            var specs: [ProbeSpec] = []
            specs.reserveCapacity(n)
            for i in 0..<n {
                let o = base + probeReqHdr + 3 * i
                specs.append(ProbeSpec(size: readBE16(plain, o), count: plain[o + 2]))
            }
            var f = ParsedFrame(type: .probeReq)
            f.gen = gen
            f.specs = specs
            return f

        case .probe:
            guard count >= probeHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .probe)
            f.gen = readBE32(plain, base + 1)
            f.probeSize = readBE16(plain, base + 5)
            return f

        case .fecData:
            guard count >= fecDataHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .fecData)
            f.fecGen = readBE32(plain, base + 1)
            f.fecIdx = readBE16(plain, base + 5)
            f.data = Data(plain[(base + fecDataHdr)..<(base + count)])
            return f

        case .fecRepair:
            guard count >= fecRepairHdr else { throw FrameError.truncated }
            let e = Int(readBE16(plain, base + 7))
            guard fecRepairHdr + e <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .fecRepair)
            f.fecGen = readBE32(plain, base + 1)
            f.fecK = readBE16(plain, base + 5)
            f.fecE = UInt16(e)
            f.fecSeed = readBE32(plain, base + 9)
            f.data = Data(plain[(base + fecRepairHdr)..<(base + fecRepairHdr + e)])
            return f

        case .nack:
            guard count >= nackHdr else { throw FrameError.truncated }
            let n = Int(plain[base + 1])
            guard nackHdr + nackEntryLen * n <= count else { throw FrameError.outOfBounds }
            var nacks: [NackEntry] = []
            nacks.reserveCapacity(n)
            for i in 0..<n {
                let o = base + nackHdr + nackEntryLen * i
                nacks.append(NackEntry(
                    gen: readBE32(plain, o),
                    have: readBE16(plain, o + 4),
                    tryNum: plain[o + 6]
                ))
            }
            var f = ParsedFrame(type: .nack)
            f.nacks = nacks
            return f

        case .kem:
            guard count >= kemHdr else { throw FrameError.truncated }
            let n = Int(plain[base + 8])
            guard kemHdr + n <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .kem)
            f.kemKind = plain[base + 1]
            f.kemN = plain[base + 2]
            f.kemIdx = plain[base + 3]
            f.kemSeed = readBE32(plain, base + 4)
            f.data = Data(plain[(base + kemHdr)..<(base + kemHdr + n)])
            return f

        case .stream:
            guard count >= streamHdr else { throw FrameError.truncated }
            let n = Int(readBE16(plain, base + 1))
            guard streamHdr + n <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .stream)
            f.token = readBE32(plain, base + 3)
            f.data = plain[(base + streamHdr)..<(base + streamHdr + n)]
            return f

        case .streamShort:
            guard count >= streamShortHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .stream)
            f.isShort = true
            f.token = UInt32(plain[base + 1])
            f.data = plain[(base + streamShortHdr)..<(base + count)]
            return f

        case .dataShort:
            guard count >= dataShortHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .data)
            f.isShort = true
            f.seq = (UInt32(plain[base + 1]) << 16)
                | (UInt32(plain[base + 2]) << 8)
                | UInt32(plain[base + 3])
            f.data = Data(plain[(base + dataShortHdr)..<(base + count)])
            return f

        case .fecDataShort:
            guard count >= fecDataShortHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .fecData)
            f.isShort = true
            f.fecGen = UInt32(readBE16(plain, base + 1))
            f.fecIdx = UInt16(plain[base + 3])
            f.data = Data(plain[(base + fecDataShortHdr)..<(base + count)])
            return f

        case .fecRepairShort:
            guard count >= fecRepairShortHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .fecRepair)
            f.isShort = true
            f.fecGen = UInt32(readBE16(plain, base + 1))
            f.fecK = UInt16(plain[base + 3]) &+ 1
            f.fecIdx = UInt16(plain[base + 4])
            let codedLen = count - fecRepairShortHdr
            // Audit P0-10: fecE must describe the data actually
            // carried; truncating it desynced decoder expectations.
            guard codedLen <= 0xFFFF else { throw FrameError.outOfBounds }
            f.fecE = UInt16(codedLen)
            f.data = Data(plain[(base + fecRepairShortHdr)..<(base + count)])
            return f

        case .source:
            guard count >= sourceHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .source)
            f.sourceNum = (UInt32(plain[base + 1]) << 16)
                | (UInt32(plain[base + 2]) << 8)
                | UInt32(plain[base + 3])
            f.data = Data(plain[(base + sourceHdr)..<(base + count)])
            return f

        case .repair:
            guard count >= repairHdr else { throw FrameError.truncated }
            var f = ParsedFrame(type: .repair)
            f.repairLast = readBE16(plain, base + 1)
            f.repairHow = readBE16(plain, base + 3)
            f.data = Data(plain[(base + repairHdr)..<(base + count)])
            return f

        case .map:
            var msgs: [Data] = []
            var pos = base + 1
            let end = base + count
            while pos + 2 <= end {
                let n = Int(readBE16(plain, pos))
                pos += 2
                if n == 0 { break }
                guard pos + n <= end else { throw FrameError.outOfBounds }
                msgs.append(Data(plain[pos..<(pos + n)]))
                pos += n
            }
            var f = ParsedFrame(type: .map)
            f.mapMessages = msgs
            return f

        case .via:
            guard count >= viaHdr else { throw FrameError.truncated }
            let n = Int(readBE16(plain, base + 1))
            guard viaHdr + n <= count else { throw FrameError.outOfBounds }
            var f = ParsedFrame(type: .via)
            f.viaNode = Data(plain[(base + 3)..<(base + 11)])
            f.viaHow = plain[base + 11]
            f.data = Data(plain[(base + viaHdr)..<(base + viaHdr + n)])
            return f
        }
    }

    // MARK: - Big-Endian Helpers

    @inline(__always)
    public static func appendBE16(_ b: inout [UInt8], _ v: UInt16) {
        b.append(UInt8(truncatingIfNeeded: v >> 8))
        b.append(UInt8(truncatingIfNeeded: v))
    }

    @inline(__always)
    public static func appendBE32(_ b: inout [UInt8], _ v: UInt32) {
        b.append(UInt8(truncatingIfNeeded: v >> 24))
        b.append(UInt8(truncatingIfNeeded: v >> 16))
        b.append(UInt8(truncatingIfNeeded: v >> 8))
        b.append(UInt8(truncatingIfNeeded: v))
    }

    @inline(__always)
    public static func appendBE64(_ b: inout [UInt8], _ v: UInt64) {
        b.append(UInt8(truncatingIfNeeded: v >> 56))
        b.append(UInt8(truncatingIfNeeded: v >> 48))
        b.append(UInt8(truncatingIfNeeded: v >> 40))
        b.append(UInt8(truncatingIfNeeded: v >> 32))
        b.append(UInt8(truncatingIfNeeded: v >> 24))
        b.append(UInt8(truncatingIfNeeded: v >> 16))
        b.append(UInt8(truncatingIfNeeded: v >> 8))
        b.append(UInt8(truncatingIfNeeded: v))
    }

    @inline(__always)
    private static func putBE16(_ p: UnsafeMutableBufferPointer<UInt8>, _ off: Int, _ v: UInt16) {
        p[off] = UInt8(truncatingIfNeeded: v >> 8)
        p[off + 1] = UInt8(truncatingIfNeeded: v)
    }

    @inline(__always)
    private static func putBE32(_ p: UnsafeMutableBufferPointer<UInt8>, _ off: Int, _ v: UInt32) {
        p[off] = UInt8(truncatingIfNeeded: v >> 24)
        p[off + 1] = UInt8(truncatingIfNeeded: v >> 16)
        p[off + 2] = UInt8(truncatingIfNeeded: v >> 8)
        p[off + 3] = UInt8(truncatingIfNeeded: v)
    }

    @inline(__always)
    public static func readBE16(_ d: Data, _ idx: Data.Index) -> UInt16 {
        (UInt16(d[idx]) << 8) | UInt16(d[idx + 1])
    }

    @inline(__always)
    public static func readBE32(_ d: Data, _ idx: Data.Index) -> UInt32 {
        (UInt32(d[idx]) << 24) | (UInt32(d[idx + 1]) << 16) | (UInt32(d[idx + 2]) << 8) | UInt32(d[idx + 3])
    }

    @inline(__always)
    public static func readBE64(_ d: Data, _ idx: Data.Index) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<8 {
            v = (v << 8) | UInt64(d[idx + i])
        }
        return v
    }
}
