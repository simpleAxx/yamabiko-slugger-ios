// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

// MARK: - Stream Wire Framing & Data Structures (100% bit-exact with `tsubasa/internal/stream/wire.go` v312.25)
//
// Packet wire layout (v312.25):
//   packet = [ 0x00 | n uv | report[n] ] [ pn uv | below uv | frame... ]
//   report = TALLY (0x0D) | GONE (0x0F) | AGAIN (0x12) | WAYS (0x13) | COPY (0x15)
//
// Reports carry no packet number, ask for no acknowledgement, and are excluded
// from stripe FEC coding (`ownPart` strips the `0x00 | n | report[n]` prefix).

enum StreamFrameType: UInt8, Sendable {
    case stream = 0x01
    case maxData = 0x03
    case reset = 0x04
    case open = 0x05
    case ping = 0x06
    case repair = 0x07
    case ackFreq = 0x09
    case datagram = 0x0A
    case member = 0x0B
    case tally = 0x0D
    case windows = 0x0E
    case gone = 0x0F

    // Cap312 (v312.25) frames (`0x10`–`0x1F`)
    case briefMember = 0x10
    case briefRepair = 0x11
    case again = 0x12
    case ways = 0x13
    case wholeRepair = 0x14
    case copy = 0x15
    case last = 0x18
    case lastRepair = 0x1C

    @inline(__always)
    var isReport: Bool {
        self == .tally || self == .gone || self == .again || self == .ways || self == .copy
    }

    @inline(__always)
    static func isReportByte(_ b: UInt8) -> Bool {
        b == StreamFrameType.tally.rawValue
            || b == StreamFrameType.gone.rawValue
            || b == StreamFrameType.again.rawValue
            || b == StreamFrameType.ways.rawValue
            || b == StreamFrameType.copy.rawValue
    }
}

/// Stream reset reason codes (`v313.05`).
public enum StreamResetCode {
    public static let normal: UInt8 = 0
    public static let dialFailed: UInt8 = 1
    public static let flowControl: UInt8 = 2
    public static let cut: UInt8 = 3
    public static let stopped: UInt8 = 4
    /// Peer-to-peer mesh authorization denied (`resetNotGiven = 5`, `v313_mesh_spec.md`).
    public static let notGiven: UInt8 = 5
}

enum StreamWireConstants {
    static let flagFIN: UInt8 = 0x01
    static let flagUncut: UInt8 = 0x01
    static let flagBrief: UInt8 = 0x02
    static let streamFrameOverhead = 1 + 1 + 10 + 10 + 10 // 32 bytes worst-case
    static let memberRoom = 1 + 2 + 3                     // 6 bytes worst-case (`fMember | index | off`)
    static let lastTail = 1 + 2                           // 3 bytes (`index u8 | off u16`)
    static let repairHeader = 1 + 10 + 2 + 2 + 4 + 3      // 22 bytes (`fRepair | first | span | k | seed | len`)
    static let lastRepairHeader = 1 + 3 + 2 + 1 + 2       // 9 bytes (`fLastRepair | back u24 | span u16 | k-1 u8 | r u16`)
    static let datagramOverhead = 64
    static let maxDatagramsOut = 64
    static let maxDatagramsIn = 64
    static let datagramPacketPrefix: UInt8 = 0x01
    static let datagramMaxAgeSec: Double = 0.050
    static let maxEarlyDatagrams = 64
    static let earlyDatagramMaxAgeSec: Double = 2.0
    static let quicFixedBit: UInt8 = 0x40
    static let quicAlwaysBytes = 1200
    static let quicIPHeadBytes = 28
    /// Upstream `v314.03` (`internal/stream/wire.go:lastNumber`): QUIC-aligned 62-bit packet number cap
    /// so nothing added to a packet number can overflow `UInt64` (single hostile packet hang guard).
    static let lastNumber: UInt64 = (1 << 62) - 1
}

/// Wire helpers for `CapDatagramPacket` (bit 19, `v313.05`) and Mesh UDP stream datagram chunking.
public enum DatagramPacketCodec {
    public static let prefix: UInt8 = StreamWireConstants.datagramPacketPrefix

    /// Encodes `[0x01] [token u32 BE] [stream_id uvarint] [payload...]`.
    public static func encode(token: UInt32, streamID: UInt64, payload: Data) -> Data {
        var out: [UInt8] = []
        out.reserveCapacity(1 + 4 + StreamWireCodec.uvLen(streamID) + payload.count)
        out.append(prefix)
        StreamWireCodec.appendBE32(&out, token)
        StreamWireCodec.appendUvarint(&out, streamID)
        out.append(contentsOf: payload)
        return Data(out)
    }

    /// Decodes `[0x01] [token u32 BE] [stream_id uvarint] [payload...]`.
    public static func decode(_ data: Data) -> (token: UInt32, streamID: UInt64, payload: Data)? {
        guard data.count >= 6, data[data.startIndex] == prefix else { return nil }
        return data.withUnsafeBytes { raw -> (UInt32, UInt64, Data)? in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let token = (UInt32(base[1]) << 24)
                | (UInt32(base[2]) << 16)
                | (UInt32(base[3]) << 8)
                | UInt32(base[4])
            var r = StreamWireReader(base: base, count: raw.count, idx: 5, failed: false)
            let streamID = r.readUv()
            guard !r.failed else { return nil }
            let rem = raw.count - r.idx
            let payload = rem > 0 ? Data(bytes: base.advanced(by: r.idx), count: rem) : Data()
            return (token, streamID, payload)
        }
    }

    /// RFC 9000 §14 QUIC PMTU guard (`relay/streams.go:tooLong`, `v313.05`):
    /// returns `true` when `payload` is a `>1200B` QUIC packet (`p[0] & 0x40 != 0`) that would
    /// require fragmentation under the current link MTU (`!whole(payload.count + 28)`).
    public static func shouldDropQUIC(_ payload: Data, fitsWhole: (_ appLen: Int) -> Bool) -> Bool {
        guard payload.count > StreamWireConstants.quicAlwaysBytes,
              (payload[payload.startIndex] & StreamWireConstants.quicFixedBit) != 0 else {
            return false
        }
        return !fitsWhole(payload.count + StreamWireConstants.quicIPHeadBytes)
    }
}

/// Mesh node-to-node UDP/IP stream datagram fragmentation (`relay/datagrams.go`, `v313_mesh_spec.md`).
/// - Whole: `[0x00] || payload`
/// - Fragmented (`1..255` pieces): `[msgSeq (1..255)] [pieceIdx (0..count-1)] [count] || slice`
public enum MeshDatagramCodec {
    public static let pieceHeader = 3

    public static func encode(_ payload: Data, maxDatagram: Int, nextSeq: inout UInt8) -> [Data]? {
        guard maxDatagram > pieceHeader else { return nil }
        if payload.count + 1 <= maxDatagram {
            var whole = Data(capacity: 1 + payload.count)
            whole.append(0x00)
            whole.append(payload)
            return [whole]
        }
        let chunkMax = maxDatagram - pieceHeader
        let count = (payload.count + chunkMax - 1) / chunkMax
        guard count >= 1 && count <= 255 else { return nil }
        nextSeq &+= 1
        if nextSeq == 0 { nextSeq = 1 }
        let seq = nextSeq
        var out: [Data] = []
        out.reserveCapacity(count)
        let base = payload.startIndex
        for idx in 0..<count {
            let off = idx * chunkMax
            let end = min(off + chunkMax, payload.count)
            var piece = Data(capacity: pieceHeader + (end - off))
            piece.append(seq)
            piece.append(UInt8(idx))
            piece.append(UInt8(count))
            piece.append(payload[(base + off)..<(base + end)])
            out.append(piece)
        }
        return out
    }

    public struct Reassembler: Sendable {
        private var currentSeq: UInt8 = 0
        private var expectedCount: Int = 0
        private var pieces: [Data?] = []
        private var received: Int = 0

        public init() {}

        public mutating func push(_ frame: Data) -> Data? {
            guard !frame.isEmpty else { return nil }
            let base = frame.startIndex
            let tag = frame[base]
            if tag == 0x00 {
                return Data(frame[(base + 1)..<frame.endIndex])
            }
            guard frame.count >= pieceHeader else { return nil }
            let idx = Int(frame[base + 1])
            let count = Int(frame[base + 2])
            guard count >= 1, idx < count else { return nil }
            if tag != currentSeq || count != expectedCount {
                currentSeq = tag
                expectedCount = count
                pieces = [Data?](repeating: nil, count: count)
                received = 0
            }
            if pieces[idx] == nil {
                pieces[idx] = Data(frame[(base + pieceHeader)..<frame.endIndex])
                received += 1
            }
            if received == expectedCount {
                var total = 0
                for p in pieces { total += p?.count ?? 0 }
                var joined = Data(capacity: total)
                for p in pieces {
                    if let p { joined.append(p) }
                }
                currentSeq = 0
                expectedCount = 0
                pieces.removeAll(keepingCapacity: true)
                received = 0
                return joined
            }
            return nil
        }
    }
}

@inline(__always)
func durationSeconds(_ d: Duration) -> Double {
    let (s, a) = d.components
    return Double(s) + Double(a) * 1e-18
}

@inline(__always)
func streamDurationFromSeconds(_ s: Double) -> Duration {
    // Audit P0-10: Int64(NaN / infinity / huge) traps. Clamp to a
    // finite, sane scheduling horizon first.
    let clamped = SafeNumeric.seconds(s, cap: 3600)
    return .nanoseconds(Int64(clamped * 1_000_000_000.0))
}

struct StreamWireFrame: Sendable {
    var type: StreamFrameType
    var brief: Bool = false
    var uncut: Bool = false
    var id: UInt64 = 0
    var off: UInt64 = 0
    var fin: Bool = false
    var data: Data = Data()
    var max: UInt64 = 0
    var code: UInt8 = 0
    var addr: String = ""
    var seed: UInt32 = 0
    var tally: StreamTally? = nil
}

struct StreamWireReader {
    let base: UnsafePointer<UInt8>
    let count: Int
    var idx: Int = 0
    var pn: UInt64 = 0
    var failed: Bool = false

    var remaining: Int { count - idx }

    mutating func readUv() -> UInt64 {
        if failed { return 0 }
        var x: UInt64 = 0
        var s: UInt64 = 0
        var i = 0
        while idx < count {
            let b = base[idx]
            idx += 1
            if i == 9 && b > 1 {
                failed = true
                return 0
            }
            if b < 0x80 {
                return x | (UInt64(b) << s)
            }
            x |= UInt64(b & 0x7F) << s
            s += 7
            i += 1
            if i > 9 {
                failed = true
                return 0
            }
        }
        failed = true
        return 0
    }

    mutating func readByte() -> UInt8 {
        guard !failed, idx < count else {
            failed = true
            return 0
        }
        let b = base[idx]
        idx += 1
        return b
    }

    mutating func readBytes(_ n: Int) -> Data? {
        guard !failed, n >= 0, idx + n <= count else {
            failed = true
            return nil
        }
        let d = Data(bytes: base.advanced(by: idx), count: n)
        idx += n
        return d
    }

    mutating func readBE32() -> UInt32 {
        guard !failed, idx + 4 <= count else {
            failed = true
            return 0
        }
        let v = (UInt32(base[idx]) << 24)
            | (UInt32(base[idx + 1]) << 16)
            | (UInt32(base[idx + 2]) << 8)
            | UInt32(base[idx + 3])
        idx += 4
        return v
    }
}

enum StreamWireCodec {
    @inline(__always)
    static func uvLen(_ value: UInt64) -> Int {
        var v = value
        var n = 1
        while v >= 0x80 {
            v >>= 7
            n += 1
        }
        return n
    }

    @inline(__always)
    static func appendUvarint(_ out: inout [UInt8], _ value: UInt64) {
        var v = value
        while v >= 0x80 {
            out.append(UInt8(v & 0x7F) | 0x80)
            v >>= 7
        }
        out.append(UInt8(v))
    }

    @inline(__always)
    static func appendBE32(_ out: inout [UInt8], _ v: UInt32) {
        out.append(UInt8(truncatingIfNeeded: v >> 24))
        out.append(UInt8(truncatingIfNeeded: v >> 16))
        out.append(UInt8(truncatingIfNeeded: v >> 8))
        out.append(UInt8(truncatingIfNeeded: v))
    }

    @inline(__always)
    static func appendReportPart(_ out: inout [UInt8], reports: [UInt8]) {
        guard !reports.isEmpty else { return }
        out.append(0x00)
        appendUvarint(&out, UInt64(reports.count))
        out.append(contentsOf: reports)
    }

    static func reportPart(_ reports: [UInt8]) -> Data {
        guard !reports.isEmpty else { return Data() }
        var out: [UInt8] = []
        out.reserveCapacity(1 + uvLen(UInt64(reports.count)) + reports.count)
        appendReportPart(&out, reports: reports)
        return Data(out)
    }

    /// Strips any leading `[0x00 | n uv | report[n]]` prefix and returns the numbered
    /// `ownPart` of `packet` (zero-copy `Data` slice; empty `Data` for report-only packets, `nil` if malformed).
    static func ownPart(_ packet: Data) -> Data? {
        guard !packet.isEmpty else { return packet }
        if packet[packet.startIndex] != 0 {
            return packet
        }
        let startOffset: Int? = packet.withUnsafeBytes { raw -> Int? in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            var r = StreamWireReader(base: base, count: raw.count, idx: 1, failed: false)
            let n = r.readUv()
            if r.failed || n > UInt64(r.remaining) {
                return nil
            }
            return r.idx + Int(n)
        }
        guard let off = startOffset else { return nil }
        if off >= packet.count { return Data() }
        return packet[(packet.startIndex + off)..<packet.endIndex]
    }

    static func appendStreamHeader(_ out: inout [UInt8], id: UInt64, off: UInt64, length: UInt64, fin: Bool) {
        out.append(StreamFrameType.stream.rawValue)
        out.append(fin ? StreamWireConstants.flagFIN : 0)
        appendUvarint(&out, id)
        appendUvarint(&out, off)
        appendUvarint(&out, length)
    }

    static func appendStream(_ out: inout [UInt8], id: UInt64, off: UInt64, data: Data, fin: Bool) {
        appendStreamHeader(&out, id: id, off: off, length: UInt64(data.count), fin: fin)
        out.append(contentsOf: data)
    }

    /// Writes the header of a `Cap312` `fLast` (`0x18..0x1B`) stream frame that runs to the packet end;
    /// caller MUST finish it with `endLast(_:at:index:brief:off:)`.
    static func appendLast(_ out: inout [UInt8], id: UInt64, off: UInt64, fin: Bool) {
        var typ = StreamFrameType.last.rawValue
        if fin { typ |= StreamWireConstants.flagFIN }
        out.append(typ)
        appendUvarint(&out, id)
        appendUvarint(&out, off)
    }

    static func endLast(_ out: inout [UInt8], at: Int, index: Int, brief: Bool, off: UInt64) {
        if brief {
            out[at] |= StreamWireConstants.flagBrief
        }
        out.append(UInt8(truncatingIfNeeded: index))
        out.append(UInt8(truncatingIfNeeded: off >> 8))
        out.append(UInt8(truncatingIfNeeded: off))
    }

    static func appendRepair(
        _ out: inout [UInt8],
        first: UInt64,
        span: UInt64,
        k: Int,
        seed: UInt32,
        coded: Data,
        brief: Bool = false,
        uncut: Bool = false
    ) {
        var typ = StreamFrameType.repair.rawValue
        var kField = UInt64(max(0, k))
        if brief {
            typ = StreamFrameType.briefRepair.rawValue
            kField = (kField << 1) | (uncut ? 1 : 0)
        } else if uncut {
            typ = StreamFrameType.wholeRepair.rawValue
        }
        out.append(typ)
        appendUvarint(&out, first)
        appendUvarint(&out, span)
        appendUvarint(&out, kField)
        appendBE32(&out, seed)
        appendUvarint(&out, UInt64(coded.count))
        out.append(contentsOf: coded)
    }

    /// Writes a `Cap312` compact `fLastRepair` (`0x1C..0x1F`) frame running to the packet end.
    static func appendLastRepair(
        _ out: inout [UInt8],
        back: UInt64,
        span: UInt64,
        k: Int,
        brief: Bool,
        uncut: Bool,
        r: Int,
        coded: Data
    ) {
        var typ = StreamFrameType.lastRepair.rawValue
        if brief { typ |= StreamWireConstants.flagBrief }
        if uncut { typ |= StreamWireConstants.flagUncut }
        out.append(typ)
        let backC = min(back, 0xFF_FFFF)
        let spanC = min(span, 0xFFFF)
        let kC = min(max(k, 1), 256)
        let rC = min(max(r, 0), 0xFFFF)
        out.append(UInt8(truncatingIfNeeded: backC >> 16))
        out.append(UInt8(truncatingIfNeeded: backC >> 8))
        out.append(UInt8(truncatingIfNeeded: backC))
        out.append(UInt8(truncatingIfNeeded: spanC >> 8))
        out.append(UInt8(truncatingIfNeeded: spanC))
        out.append(UInt8(truncatingIfNeeded: kC - 1))
        out.append(UInt8(truncatingIfNeeded: rC >> 8))
        out.append(UInt8(truncatingIfNeeded: rC))
        out.append(contentsOf: coded)
    }

    static func appendMember(_ out: inout [UInt8], index: Int, off: UInt64, brief: Bool = false) {
        out.append(brief ? StreamFrameType.briefMember.rawValue : StreamFrameType.member.rawValue)
        appendUvarint(&out, UInt64(max(0, index)))
        appendUvarint(&out, off)
    }

    static func appendAgain(_ out: inout [UInt8], thousandths: UInt64) {
        out.append(StreamFrameType.again.rawValue)
        appendUvarint(&out, thousandths)
    }

    static func appendWays(_ out: inout [UInt8], entries: [(path: UInt8, short: UInt64)]) {
        guard !entries.isEmpty else { return }
        out.append(StreamFrameType.ways.rawValue)
        appendUvarint(&out, UInt64(entries.count))
        for e in entries {
            out.append(e.path)
            appendUvarint(&out, e.short)
        }
    }

    static func appendCopy(_ out: inout [UInt8]) {
        out.append(StreamFrameType.copy.rawValue)
    }

    static func isIdle(_ packet: Data) -> Bool {
        guard let own = ownPart(packet), !own.isEmpty else { return true }
        return own.withUnsafeBytes { raw -> Bool in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return true }
            var r = StreamWireReader(base: base, count: raw.count)
            _ = r.readUv() // pn
            _ = r.readUv() // below
            if r.failed { return true }
            return r.remaining == 1 && base[r.idx] == StreamFrameType.ping.rawValue
        }
    }

    static func isAckEliciting(_ packet: Data) -> Bool {
        guard let own = ownPart(packet) else { return false }
        return !own.isEmpty
    }

    static func appendDatagram(_ out: inout [UInt8], id: UInt64, payload: Data) {
        out.append(StreamFrameType.datagram.rawValue)
        appendUvarint(&out, id)
        appendUvarint(&out, UInt64(payload.count))
        out.append(contentsOf: payload)
    }

    static func appendOpen(_ out: inout [UInt8], id: UInt64, addr: String) {
        let utf8 = Array(addr.utf8)
        var n = min(utf8.count, 255)
        // Never split a multi-byte UTF-8 sequence at the 255 cap:
        // the peer would decode the address as empty/garbled.
        while n > 0, n < utf8.count, (utf8[n] & 0xC0) == 0x80 {
            n -= 1
        }
        out.append(StreamFrameType.open.rawValue)
        appendUvarint(&out, id)
        out.append(UInt8(n))
        if n > 0 {
            out.append(contentsOf: utf8.prefix(n))
        }
    }

    static func appendWindows(_ out: inout [UInt8], stream: UInt64, conn: UInt64) {
        out.append(StreamFrameType.windows.rawValue)
        appendUvarint(&out, stream)
        appendUvarint(&out, conn)
    }

    static func appendMaxData(_ out: inout [UInt8], id: UInt64, max: UInt64) {
        out.append(StreamFrameType.maxData.rawValue)
        appendUvarint(&out, id)
        appendUvarint(&out, max)
    }

    static func appendAckFreq(_ out: inout [UInt8], seq: UInt64, every: UInt64, delayUs: UInt64) {
        out.append(StreamFrameType.ackFreq.rawValue)
        appendUvarint(&out, seq)
        appendUvarint(&out, every)
        appendUvarint(&out, delayUs)
    }

    static func appendReset(_ out: inout [UInt8], id: UInt64, code: UInt8) {
        out.append(StreamFrameType.reset.rawValue)
        appendUvarint(&out, id)
        out.append(code)
    }

    static func parsePacket(_ packet: Data) -> (pn: UInt64, below: UInt64, frames: [StreamWireFrame])? {
        var out: [StreamWireFrame] = []
        out.reserveCapacity(4)
        guard let (pn, below) = parsePacketInto(packet, into: &out) else {
            return nil
        }
        return (pn, below, out)
    }

    /// Parses a stream packet into a caller-reused `out` frame buffer (0 heap allocation per packet
    /// once warmed up; matching upstream `parsePacketInto`).
    static func parsePacketInto(
        _ packet: Data,
        into out: inout [StreamWireFrame]
    ) -> (pn: UInt64, below: UInt64)? {
        out.removeAll(keepingCapacity: true)
        guard !packet.isEmpty else { return nil }
        return packet.withUnsafeBytes { raw -> (UInt64, UInt64)? in
            guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            let count = raw.count
            var r = StreamWireReader(base: base, count: count, idx: 0, failed: false)

            if base[0] == 0 {
                _ = r.readByte()
                let n = r.readUv()
                if r.failed || n > UInt64(r.remaining) {
                    return nil
                }
                var repReader = StreamWireReader(base: base.advanced(by: r.idx), count: Int(n), idx: 0, failed: false)
                guard parseFrames(&repReader, source: packet, sourceOffset: r.idx, into: &out, reports: true) else {
                    return nil
                }
                r.idx += Int(n)
                if r.remaining == 0 {
                    return (0, 0)
                }
            }

            let pn = r.readUv()
            let below = r.readUv()
            if r.failed || pn == 0 || pn > StreamWireConstants.lastNumber {
                return nil
            }
            r.pn = pn
            guard parseFrames(&r, source: packet, sourceOffset: 0, into: &out, reports: false) else {
                return nil
            }
            return (pn, below)
        }
    }

    private static func parseFrames(
        _ r: inout StreamWireReader,
        source: Data,
        sourceOffset: Int,
        into out: inout [StreamWireFrame],
        reports: Bool
    ) -> Bool {
        let srcBase = source.startIndex + sourceOffset
        while r.remaining > 0 && !r.failed {
            // A packet is at most a few KiB; thousands of 1-byte
            // frames are a CPU/memory amplification attempt.
            if out.count > 8192 { return false }
            let rawType = r.readByte()
            if r.failed { return false }
            if StreamFrameType.isReportByte(rawType) != reports {
                return false
            }

            // Cap312 fLast (`0x18..0x1B`): stream frame running to packet end + trailing 3B member
            if (rawType & 0xFC) == StreamFrameType.last.rawValue {
                let fin = (rawType & StreamWireConstants.flagFIN) != 0
                let brief = (rawType & StreamWireConstants.flagBrief) != 0
                let id = r.readUv()
                let off = r.readUv()
                if r.failed || r.remaining < StreamWireConstants.lastTail {
                    return false
                }
                let dataLen = r.remaining - StreamWireConstants.lastTail
                let payStart = r.idx
                r.idx += dataLen
                let tailIdx = r.idx
                r.idx += StreamWireConstants.lastTail
                if r.failed { return false }

                var sf = StreamWireFrame(type: .stream)
                sf.fin = fin
                sf.id = id
                sf.off = off
                sf.data = dataLen > 0 ? source[(srcBase + payStart)..<(srcBase + payStart + dataLen)] : Data()
                out.append(sf)

                var mf = StreamWireFrame(type: .member)
                mf.brief = brief
                mf.id = UInt64(r.base[tailIdx])
                mf.off = (UInt64(r.base[tailIdx + 1]) << 8) | UInt64(r.base[tailIdx + 2])
                out.append(mf)
                continue
            }

            // Cap312 fLastRepair (`0x1C..0x1F`): compact repair frame running to packet end
            if (rawType & 0xFC) == StreamFrameType.lastRepair.rawValue {
                guard let hdr = r.readBytes(8) else { return false }
                let hb = hdr.startIndex
                let back = (UInt64(hdr[hb]) << 16) | (UInt64(hdr[hb + 1]) << 8) | UInt64(hdr[hb + 2])
                let span = (UInt64(hdr[hb + 3]) << 8) | UInt64(hdr[hb + 4])
                let k = UInt64(hdr[hb + 5]) &+ 1
                let rIdx = (Int(hdr[hb + 6]) << 8) | Int(hdr[hb + 7])
                guard let coded = r.readBytes(r.remaining), !r.failed else { return false }
                var f = StreamWireFrame(type: .repair)
                f.brief = (rawType & StreamWireConstants.flagBrief) != 0
                f.uncut = (rawType & StreamWireConstants.flagUncut) != 0
                f.off = r.pn &- min(back, r.pn)
                f.max = span
                f.id = k
                f.seed = FECEncoder.repairSeed(gen: 0, r: rIdx)
                f.data = coded
                out.append(f)
                continue
            }

            guard let ft = StreamFrameType(rawValue: rawType) else {
                return false
            }
            var f = StreamWireFrame(type: ft)
            switch ft {
            case .stream:
                let flags = r.readByte()
                f.fin = (flags & StreamWireConstants.flagFIN) != 0
                f.id = r.readUv()
                f.off = r.readUv()
                let n = r.readUv()
                if r.failed || n > UInt64(r.remaining) { return false }
                let len = Int(n)
                let payStart = r.idx
                r.idx += len
                f.data = len > 0 ? source[(srcBase + payStart)..<(srcBase + payStart + len)] : Data()

            case .maxData, .windows:
                f.id = r.readUv()
                f.max = r.readUv()

            case .reset:
                f.id = r.readUv()
                f.code = r.readByte()

            case .open:
                f.id = r.readUv()
                let n = Int(r.readByte())
                guard let rawAddr = r.readBytes(n) else { return false }
                f.addr = String(data: rawAddr, encoding: .utf8) ?? ""

            case .ping, .gone, .copy:
                break

            case .again:
                f.id = r.readUv()

            case .ways:
                let startIdx = r.idx
                let count = r.readUv()
                if r.failed || count > 64 { return false }
                for _ in 0..<count {
                    _ = r.readByte()
                    _ = r.readUv()
                    if r.failed { return false }
                }
                let endIdx = r.idx
                f.data = Data(bytes: r.base.advanced(by: startIdx), count: endIdx - startIdx)

            case .tally:
                guard let t = StreamTallyCodec.readTally(&r) else { return false }
                f.tally = t

            case .ackFreq:
                f.id = r.readUv()
                f.max = r.readUv()
                f.off = r.readUv()

            case .datagram:
                f.id = r.readUv()
                let n = r.readUv()
                if r.failed || n > UInt64(r.remaining) { return false }
                guard let payload = r.readBytes(Int(n)) else { return false }
                f.data = payload

            case .member, .briefMember:
                f.type = .member
                f.brief = (ft == .briefMember)
                f.id = r.readUv()
                f.off = r.readUv()

            case .repair, .briefRepair, .wholeRepair:
                f.type = .repair
                f.brief = (ft == .briefRepair)
                f.uncut = (ft == .wholeRepair)
                let rawOff = r.readUv()
                // Upstream v314.03: a repair always follows what it repairs; clamp invalid offsets >= r.pn.
                f.off = rawOff >= r.pn ? 0 : rawOff
                f.max = r.readUv()
                f.id = r.readUv()
                if f.brief {
                    f.uncut = (f.id & 1) != 0
                    f.id >>= 1
                }
                f.seed = r.readBE32()
                let rawLen = r.readUv()
                // Audit P0-10: truncating an over-long repair to
                // 64 KiB left the surplus bytes to be parsed as
                // further frames (desync). Reject the packet.
                if r.failed || rawLen > 65_536 || rawLen > UInt64(r.remaining) {
                    return false
                }
                guard let coded = r.readBytes(Int(rawLen)) else { return false }
                f.data = coded

            case .last, .lastRepair:
                return false
            }
            if r.failed {
                return false
            }
            out.append(f)
        }
        return !r.failed
    }
}

// MARK: - Chunked FIFO Byte Queue (Zero O(N) Shifts)

struct StreamByteQueue {
    private var chunks: [Data] = []
    private var headChunk: Int = 0
    private var headOffset: Int = 0
    private(set) var count: Int = 0

    mutating func push(_ data: Data) {
        guard !data.isEmpty else { return }
        // Audit P0-7: coalesce tiny pushes into the tail chunk so a
        // peer drip-feeding 1-byte writes cannot grow the chunk
        // array (and its per-chunk overhead) without bound. The
        // tail chunk is only mutated when it is not the head chunk
        // being read from, and only up to ~4 KiB to avoid O(n^2)
        // copying on the hot path.
        if data.count < 4096, let last = chunks.last,
           chunks.count - 1 > headChunk || headOffset == 0,
           last.count + data.count <= 4096 {
            chunks[chunks.count - 1].append(data)
            count += data.count
            return
        }
        chunks.append(data)
        count += data.count
    }

    /// Number of live chunks (diagnostics/tests).
    var chunkCount: Int { chunks.count - headChunk }

    mutating func read(maxBytes: Int) -> Data {
        guard count > 0, maxBytes > 0 else { return Data() }
        let take = min(count, maxBytes)
        if headChunk < chunks.count {
            let first = chunks[headChunk]
            let avail = first.count - headOffset
            if take <= avail {
                // Zero-copy fast path when consuming a whole chunk (most common upload/download path).
                if headOffset == 0 && take == first.count {
                    chunks[headChunk] = Data()
                    headChunk += 1
                    count -= take
                    compactIfNeeded()
                    return first
                }
                let start = first.startIndex.advanced(by: headOffset)
                let slice = Data(first[start..<start.advanced(by: take)])
                headOffset += take
                count -= take
                if headOffset >= first.count {
                    chunks[headChunk] = Data()
                    headChunk += 1
                    headOffset = 0
                    compactIfNeeded()
                }
                return slice
            }
        }
        var out = Data(capacity: take)
        var rem = take
        while rem > 0 && headChunk < chunks.count {
            let c = chunks[headChunk]
            let avail = c.count - headOffset
            let n = min(rem, avail)
            let start = c.startIndex.advanced(by: headOffset)
            out.append(c[start..<start.advanced(by: n)])
            headOffset += n
            rem -= n
            count -= n
            if headOffset >= c.count {
                chunks[headChunk] = Data()
                headChunk += 1
                headOffset = 0
            }
        }
        compactIfNeeded()
        return out
    }

    mutating func discard(_ nRaw: Int) {
        var rem = min(nRaw, count)
        while rem > 0 && headChunk < chunks.count {
            let c = chunks[headChunk]
            let avail = c.count - headOffset
            if rem >= avail {
                rem -= avail
                count -= avail
                chunks[headChunk] = Data()
                headChunk += 1
                headOffset = 0
            } else {
                headOffset += rem
                count -= rem
                rem = 0
            }
        }
        compactIfNeeded()
    }

    func appendAt(into out: inout [UInt8], offset: Int, length: Int) {
        guard length > 0, offset >= 0, offset + length <= count else { return }
        var skip = offset
        var idx = headChunk
        var off = headOffset
        while idx < chunks.count {
            let avail = chunks[idx].count - off
            if skip < avail {
                off += skip
                break
            }
            skip -= avail
            idx += 1
            off = 0
        }
        var rem = length
        while rem > 0 && idx < chunks.count {
            let c = chunks[idx]
            let avail = c.count - off
            let n = min(rem, avail)
            c.withUnsafeBytes { raw in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                out.append(contentsOf: UnsafeBufferPointer(start: base.advanced(by: off), count: n))
            }
            rem -= n
            idx += 1
            off = 0
        }
    }

    mutating func reset() {
        chunks.removeAll(keepingCapacity: false)
        headChunk = 0
        headOffset = 0
        count = 0
    }

    mutating func trimIdleCapacity() {
        if count == 0 {
            if !chunks.isEmpty || chunks.capacity > 32 {
                chunks.removeAll(keepingCapacity: false)
            }
            headChunk = 0
            headOffset = 0
        } else if headChunk > 0 {
            chunks.removeFirst(headChunk)
            headChunk = 0
        }
    }

    private mutating func compactIfNeeded() {
        if count == 0 {
            if chunks.capacity > 64 {
                chunks.removeAll(keepingCapacity: false)
            } else {
                chunks.removeAll(keepingCapacity: true)
            }
            headChunk = 0
            headOffset = 0
        } else if headChunk > 0 && headChunk >= chunks.count - headChunk {
            chunks.removeFirst(headChunk)
            headChunk = 0
        }
    }
}
