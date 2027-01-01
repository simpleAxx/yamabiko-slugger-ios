// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation
import os

public enum TsubasaCryptoError: Error, LocalizedError, Equatable {
    case shortPacket
    case notInit
    case authFailed
    /// Packet is sealed under a key phase this session has not installed yet
    /// (phase 1 before the PQ ciphertext completed, or phase 0 after it was
    /// dropped). Distinct from `authFailed`: the AEAD open was never tried,
    /// so this says nothing about whether the session keys match — during a
    /// two-step PQ upgrade the peer legitimately upgrades first and its
    /// phase-1 packets arrive while we still lack phase-1 keys.
    case phaseNotReady
    case staleTimestamp
    case replayDuplicate
    case replayTooOld
    case wrongSession
    case malformedHandshake
    case invalidPSKLength
    case unsupportedVersion(peerMin: UInt8, peerMax: UInt8)
    case invalidPublicKey
    case noUpgrade
    case invalidKEMKey
    case needMore

    public var errorDescription: String? {
        switch self {
        case .shortPacket: return "crypto: short packet"
        case .notInit: return "crypto: not a handshake-init"
        case .authFailed: return "crypto: authentication failed"
        case .phaseNotReady: return "crypto: packet under a key phase not yet installed (PQ upgrade pending)"
        case .staleTimestamp: return "crypto: stale handshake timestamp"
        case .replayDuplicate: return "crypto: replayed packet"
        case .replayTooOld: return "crypto: packet counter older than replay window"
        case .wrongSession: return "crypto: wrong session id"
        case .malformedHandshake: return "crypto: malformed handshake"
        case .invalidPSKLength: return "crypto: PSK must be 32 bytes"
        case .unsupportedVersion(let lo, let hi): return "crypto: unsupported protocol version (peer supports v\(lo)...v\(hi), local requires v\(TsubasaCrypto.minProtocolVersion)...v\(TsubasaCrypto.protocolVersion))"
        case .invalidPublicKey: return "crypto: invalid X25519 public key"
        case .noUpgrade: return "crypto: the session takes no upgrade"
        case .invalidKEMKey: return "crypto: invalid ML-KEM-768 key"
        case .needMore: return "crypto: waiting for more handshake pieces"
        }
    }
}

public enum TsubasaCrypto {
    /// Cleartext wire header lengths: 12B full (`sid[4] | ctr[8]`) and 8B `Cap312` short (`sid[4] | ctr[0] | ctr[5..7]`).
    public static let headerSize = 12
    public static let shortHeader = 8
    /// Wire bytes added by AEAD data framing: full 28B (12B header + 16B tag), short 24B (8B header + 16B tag).
    public static let overhead = headerSize + tagSize       // 28
    public static let shortOverhead = shortHeader + tagSize // 24
    public static let hsPadMin = 128
    public static let hsPadMax = 280
    public static let pskSize = 32
    public static let maxPaths = 16
    public static let protocolVersion: UInt8 = 2
    public static let minProtocolVersion: UInt8 = 2

    public static let capPQ: UInt64 = 1 << 0
    public static let capStream: UInt64 = 1 << 3
    public static let capDatagram: UInt64 = 1 << 4
    public static let capCarry: UInt64 = 1 << 5
    public static let capHops: UInt64 = 1 << 6
    public static let cap310: UInt64 = (1 << 7) | (1 << 8)
    public static let capBack: UInt64 = 1 << 12
    public static let cap312: UInt64 = 1 << 15
    // v313.05 capability bits 16..21 (`crypto/crypto.go`)
    public static let capTwoKeys: UInt64 = 1 << 16
    /// Interleaved streaming UDP FEC; NOT in default `allCapabilities` (added only when FEC is enabled).
    public static let capAlong: UInt64 = 1 << 17
    public static let capWaits: UInt64 = 1 << 18
    public static let capDatagramPacket: UInt64 = 1 << 19
    public static let capAnyCut: UInt64 = 1 << 20
    public static let capProbed: UInt64 = 1 << 21
    /// v313.33 `CapElsewhere`: server shares spare ports (`fieldSpare = 6`) and answers per-flow look sites.
    public static let capElsewhere: UInt64 = 1 << 22
    // v313.70/313.90 capability bits 23...28 (`crypto/crypto.go` at v313.91).
    // Defined for peer-capability recognition; of these only CapBrief is
    // implemented here (FieldBrief encode/decode + whole-number restore in
    // the link), so only it is advertised. Advertising the rest would
    // invite FieldCredit etc. that this build does not read.
    public static let capNamed: UInt64 = 1 << 23      // dns:RESOLVER/NAME:PORT streams
    public static let capThirds: UInt64 = 1 << 24     // handshake read in thirds
    public static let capBrief: UInt64 = 1 << 25      // short-form path report (FieldBrief)
    public static let capRuns: UInt64 = 1 << 26       // carried traffic in bursts (with CapCarry)
    public static let capOutsiders: UInt64 = 1 << 27  // mesh ViaOutsider hand-on
    public static let capCredit: UInt64 = 1 << 28     // per-path flow credit (FieldCredit, 313.90)
    public static let capLine: UInt64 = 1 << 29       // line-rate report (FieldLine, 314.67); not implemented/advertised
    /// v314.67 `CapKnock`: server begins a flow (FieldKnock/FieldKnocked) so a
    /// network that cuts client-begun flows after a few datagrams lets it be.
    public static let capKnock: UInt64 = 1 << 31
    /// Go v313.91 `crypto.Capabilities` (`0x1FFD_9199`), for reference only.
    public static let officialCapabilities31391: UInt64 = 0x1FFD_9199
    /// Advertised tunnel capabilities (`0x827D_9199`); add `capAlong` when FEC is enabled.
    /// This is the implemented subset of Go v313.91 `crypto.Capabilities`
    /// (`0x1FFD_9199`): of bits 23...28 only CapBrief is implemented and
    /// advertised; the rest are deliberately not. A session's `caps` is the
    /// intersection of both ends' announcements, so FieldBrief is used
    /// exactly where both ends announced CapBrief, and nowhere else.
    public static let allCapabilities: UInt64 =
        capPQ | capStream | capDatagram | cap310 | capBack | cap312
        | capTwoKeys | capWaits | capDatagramPacket | capAnyCut | capProbed | capElsewhere
        | capBrief | capKnock

    static let pubSize = 32
    static let nonceSize = 12
    static let tagSize = 16
    static let maxSkewSeconds: Int64 = 120

    static let hsInitHead = 4 + pubSize + nonceSize // 48
    static let hsRespHead = pubSize + nonceSize     // 44
    public static let hsInitMin = hsInitHead + 8 + tagSize // 72
    static let hsRespMin = hsRespHead + 8 + 4 + tagSize    // 72

    static let phaseBit: UInt64 = 1 << 63
    static let pathShift: UInt64 = 56
    static let numberMask: UInt64 = (1 << 56) - 1
    static let shortNumbers: UInt64 = 1 << 24

    public static let hybridKEMKeySize = MLKEM768.encapsulationKeySize
    public static let hybridKEMCipherSize = MLKEM768.ciphertextSize
    public static let hybridInitMin = 8 + 16 + tagSize       // 40
    public static let hybridReplyMin = 8 + 4 + 16 + tagSize  // 44
    public static let hybridLabel = "tsubasa-hybrid-v1|"

    static let fieldEnd: UInt8 = 0
    static let fieldVersions: UInt8 = 1
    static let fieldCaps: UInt8 = 2
    static let fieldPath: UInt8 = 3
    static let fieldHere: UInt8 = 4
    static let fieldPiece: UInt8 = 5
    static let fieldSpare: UInt8 = 6

    /// Reconstructs a 56-bit packet number from its low 24 bits (`Cap312` `ShortHeader`),
    /// choosing the candidate nearest to `next` (matching `third_party/tsubasa/crypto/crypto.go:nearest`).
    public static func nearestPacketNumber(next: UInt64, low: UInt64) -> UInt64 {
        var n = (next & ~(shortNumbers - 1)) | (low & (shortNumbers - 1))
        if n &+ (shortNumbers / 2) <= next {
            n &+= shortNumbers
        } else if n > next &+ (shortNumbers / 2) && n >= shortNumbers {
            n &-= shortNumbers
        }
        return n & numberMask
    }

    /// Extracts the path ID from a sealed wire packet regardless of 8B or 12B header length.
    public static func path(of wire: Data) -> UInt8 {
        guard wire.count > 4 else { return 0 }
        return wire[wire.startIndex + 4] & 0x7F
    }

    /// Matches Go's `crypto/hkdf.Expand(sha256.New, prk, info, 32)` directly
    /// (NO Extract step — `prk` is used verbatim as the HMAC-SHA256 key!).
    public static func hkdfExpandSHA256(prk: Data, info: Data, length: Int = 32) -> Data {
        let length = min(max(length, 0), 255 * 32)
        let prkKey = SymmetricKey(data: prk)
        var out = Data()
        out.reserveCapacity(length)
        var prev = Data()
        var counter: UInt8 = 1
        while out.count < length {
            var hmac = HMAC<SHA256>(key: prkKey)
            if !prev.isEmpty {
                hmac.update(data: prev)
            }
            hmac.update(data: info)
            hmac.update(data: Data([counter]))
            let block = Data(hmac.finalize())
            prev = block
            let need = min(block.count, length - out.count)
            out.append(block.prefix(need))
            counter &+= 1
        }
        return out
    }

    /// Matches Go's `crypto/hkdf.Extract(sha256.New, secret, salt)`.
    public static func hkdfExtractSHA256(secret: Data, salt: Data) -> Data {
        let saltKey = SymmetricKey(data: salt)
        var hmac = HMAC<SHA256>(key: saltKey)
        hmac.update(data: secret)
        return Data(hmac.finalize())
    }

    /// Matches Go's `handshakeKey(psk, bind)`:
    /// `hkdf.Expand(sha256.New, psk, "tsubasa-handshake-v1|" + bind, 32)`.
    public static func handshakeKey(psk: Data, bind: Data) -> SymmetricKey {
        var info = Data("tsubasa-handshake-v1|".utf8)
        info.append(bind)
        return SymmetricKey(data: hkdfExpandSHA256(prk: psk, info: info, length: 32))
    }

    static func randomBytes(_ count: Int) -> Data {
        let count = min(max(count, 0), 1_048_576)
        var bytes = [UInt8](repeating: 0, count: count)
        if count == 0 { return Data() }
        let rc = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        precondition(rc == errSecSuccess, "SecRandomCopyBytes failed")
        return Data(bytes)
    }

    static func randHandshakeLen(atLeast least: Int = hsPadMin) -> Int {
        let lo = min(max(hsPadMin, least), hsPadMax)
        let span = max(1, hsPadMax - lo + 1)
        let rb = randomBytes(2)
        let v = (Int(rb[0]) << 8) | Int(rb[1])
        return lo + (v % span)
    }

    @discardableResult
    static func putFields(into buf: inout [UInt8], offset: Int, versions: [UInt8], caps: UInt64, piece: [UInt8]? = nil) -> Int {
        let need = 2 + versions.count + 2 + 8 + (piece.map { $0.count <= 255 ? 2 + $0.count : 0 } ?? 0)
        guard offset >= 0, versions.count <= 255, offset + need <= buf.count else {
            return offset
        }
        var off = offset
        buf[off] = fieldVersions
        buf[off + 1] = UInt8(versions.count)
        off += 2
        for b in versions {
            buf[off] = b
            off += 1
        }
        buf[off] = fieldCaps
        buf[off + 1] = 8
        off += 2
        var le = caps.littleEndian
        withUnsafeBytes(of: &le) { raw in
            for i in 0..<8 {
                buf[off + i] = raw[i]
            }
        }
        off += 8
        if let piece, piece.count <= 255 {
            buf[off] = fieldPiece
            buf[off + 1] = UInt8(piece.count)
            off += 2
            for b in piece {
                buf[off] = b
                off += 1
            }
        }
        return off
    }

    static func parseFields(_ slice: ArraySlice<UInt8>) -> (versions: [UInt8], caps: UInt64, piece: [UInt8]?, ok: Bool) {
        var versions: [UInt8] = []
        var caps: UInt64 = 0
        var piece: [UInt8]? = nil
        var idx = slice.startIndex
        let end = slice.endIndex
        while end - idx >= 2 && slice[idx] != fieldEnd {
            let t = slice[idx]
            let l = Int(slice[idx + 1])
            if idx + 2 + l > end {
                return ([], 0, nil, false)
            }
            let vStart = idx + 2
            let vEnd = vStart + l
            switch t {
            case fieldVersions:
                versions = Array(slice[vStart..<vEnd])
            case fieldCaps:
                var cBytes = [UInt8](repeating: 0, count: 8)
                let copyN = min(8, l)
                for i in 0..<copyN {
                    cBytes[i] = slice[vStart + i]
                }
                var val: UInt64 = 0
                for i in 0..<8 {
                    val |= UInt64(cBytes[i]) << UInt64(i * 8)
                }
                caps = val
            case fieldPiece:
                piece = Array(slice[vStart..<vEnd])
            default:
                break
            }
            idx = vEnd
        }
        return (versions, caps, piece, true)
    }

    public static func isInit(_ pkt: Data) -> Bool {
        pkt.count >= 4 && pkt[pkt.startIndex] == 0 && pkt[pkt.startIndex + 1] == 0
            && pkt[pkt.startIndex + 2] == 0 && pkt[pkt.startIndex + 3] == 0
    }
}

// MARK: - Packet Header & RFC 6479 Replay Window

public struct TsubasaPacketHeader: Sendable {
    public let path: UInt8
    public let upgraded: Bool
    public let number: UInt64
    public let counter: UInt64

    public static func parse(counter ctr: UInt64) -> TsubasaPacketHeader {
        TsubasaPacketHeader(
            path: UInt8((ctr >> TsubasaCrypto.pathShift) & 0x7F),
            upgraded: (ctr & TsubasaCrypto.phaseBit) != 0,
            number: ctr & TsubasaCrypto.numberMask,
            counter: ctr
        )
    }
}

/// RFC 6479 sliding 8128-counter anti-replay ring buffer.
public struct ReplayWindow: Sendable {
    private static let blockBits: UInt64 = 64
    private static let ringBlocks = 128
    private static let windowSize: UInt64 = UInt64(ringBlocks - 1) * blockBits // 8128

    private var last: UInt64 = 0
    private var ring = [UInt64](repeating: 0, count: ringBlocks)
    private var initialized = false
    public private(set) var got: UInt64 = 0

    public var isInitialized: Bool { initialized }
    public var highestCounter: UInt64 { last }

    public init() {}

    public enum Verdict: Equatable, Sendable {
        case accepted
        case duplicate
        case tooOld
    }

    public mutating func admit(_ ctr: UInt64) -> Verdict {
        let v = verdict(ctr)
        if v == .accepted {
            got &+= 1
        }
        return v
    }

    private mutating func verdict(_ ctr: UInt64) -> Verdict {
        if !initialized {
            // A first counter astronomically ahead would make
            // every real packet tooOld (H13). Session counters
            // start near zero; 2^24 is a generous ceiling.
            guard ctr <= 1 << 24 else { return .tooOld }
            initialized = true
            last = ctr
            mark(ctr)
            return .accepted
        }
        if ctr > last {
            let cur = last / Self.blockBits
            let next = ctr / Self.blockBits
            var b = cur + 1
            var cleared = 0
            while b <= next && cleared < Self.ringBlocks {
                ring[Int(b % UInt64(Self.ringBlocks))] = 0
                b += 1
                cleared += 1
            }
            last = ctr
            mark(ctr)
            return .accepted
        }
        if last - ctr >= Self.windowSize {
            return .tooOld
        }
        let idx = Int((ctr / Self.blockBits) % UInt64(Self.ringBlocks))
        let bit: UInt64 = 1 << (ctr % Self.blockBits)
        if (ring[idx] & bit) != 0 {
            return .duplicate
        }
        ring[idx] |= bit
        return .accepted
    }

    private mutating func mark(_ ctr: UInt64) {
        let idx = Int((ctr / Self.blockBits) % UInt64(Self.ringBlocks))
        ring[idx] |= 1 << (ctr % Self.blockBits)
    }
}

// MARK: - Session (Data Plane)

public final class TsubasaSession: @unchecked Sendable {
    public let id: UInt32
    public let isInitiator: Bool
    public let version: UInt8
    public let caps: UInt64
    public let peerCaps: UInt64
    /// Server spare ports announced in a hybrid handshake reply (`fieldSpare = 6`, `CapElsewhere`).
    public let sparePorts: [UInt16]

    private struct PhaseKeys {
        let send: SymmetricKey
        let recv: SymmetricKey
    }

    private struct MutableState {
        var phase: [PhaseKeys?]
        var sendNum: [[UInt64]]
        var windows: [[ReplayWindow?]]
        var chain: Data?
        var upgraded: Bool = false
    }
    private let state: OSAllocatedUnfairLock<MutableState>

    init(
        psk: Data,
        dh: Data,
        ephC: Data,
        ephS: Data,
        sid: UInt32,
        initiator: Bool,
        version: UInt8,
        caps: UInt64,
        peerCaps: UInt64 = 0,
        sparePorts: [UInt16] = []
    ) {
        let prk = TsubasaCrypto.hkdfExtractSHA256(secret: dh, salt: psk)
        var transcript = Data()
        transcript.reserveCapacity(ephC.count + ephS.count + 1)
        transcript.append(ephC)
        transcript.append(ephS)
        transcript.append(version)

        let p0 = Self.makeDirectionalKeys(prk: prk, context: Data("v0|".utf8) + transcript, initiator: initiator)
        var chainKey: Data? = nil
        if (caps & TsubasaCrypto.capPQ) != 0 {
            var chainInfo = Data("tsubasa chain v1|".utf8)
            chainInfo.append(transcript)
            var le = caps.littleEndian
            withUnsafeBytes(of: &le) { chainInfo.append(contentsOf: $0) }
            chainKey = TsubasaCrypto.hkdfExpandSHA256(prk: prk, info: chainInfo, length: 32)
        }

        self.id = sid
        self.isInitiator = initiator
        self.version = version
        self.caps = caps
        self.peerCaps = peerCaps
        self.sparePorts = sparePorts
        let emptyNums = [UInt64](repeating: 0, count: TsubasaCrypto.maxPaths)
        let emptyWins = [ReplayWindow?](repeating: nil, count: TsubasaCrypto.maxPaths)
        self.state = OSAllocatedUnfairLock(initialState: MutableState(
            phase: [p0, nil],
            sendNum: [emptyNums, emptyNums],
            windows: [emptyWins, emptyWins],
            chain: chainKey,
            upgraded: false
        ))
    }

    private static func makeDirectionalKeys(prk: Data, context: Data, initiator: Bool) -> PhaseKeys {
        var c2sInfo = Data("tsubasa key c2s ".utf8)
        c2sInfo.append(context)
        var s2cInfo = Data("tsubasa key s2c ".utf8)
        s2cInfo.append(context)
        let kC2S = SymmetricKey(data: TsubasaCrypto.hkdfExpandSHA256(prk: prk, info: c2sInfo, length: 32))
        let kS2C = SymmetricKey(data: TsubasaCrypto.hkdfExpandSHA256(prk: prk, info: s2cInfo, length: 32))
        return PhaseKeys(send: initiator ? kC2S : kS2C, recv: initiator ? kS2C : kC2S)
    }

    public func hasCapability(_ cap: UInt64) -> Bool {
        (caps & cap) == cap
    }

    public func peerAnnounced(_ cap: UInt64) -> Bool {
        (peerCaps & cap) != 0
    }

    /// The counter of the last packet sealed for `path` whose number ends in
    /// the three bytes of `low24`, or `nil` if there is none (official
    /// `Session.Sent`). Restores a `FieldBrief` report's counter by what
    /// this end has sent on the path; nothing is guessed past the last
    /// packet actually sealed.
    public func sentCounter(path: UInt8, low24: UInt32) -> UInt64? {
        guard Int(path) < TsubasaCrypto.maxPaths else { return nil }
        return state.withLock { st -> UInt64? in
            let ph = st.upgraded ? 1 : 0
            let next = st.sendNum[ph][Int(path)]
            guard next > 0 else { return nil }
            // numberBy(next-1, low): the number at or before next-1 ending so.
            let by = next - 1
            let num = by &- ((by &- UInt64(low24 & 0xFF_FFFF)) & (TsubasaCrypto.shortNumbers - 1))
            guard num < next else { return nil }
            let phaseMask: UInt64 = ph != 0 ? TsubasaCrypto.phaseBit : 0
            return phaseMask | (UInt64(path) << TsubasaCrypto.pathShift) | num
        }
    }

    /// Cleartext wire header length for this session (8B when `Cap312` is negotiated, else 12B).
    public var headerSize: Int {
        hasCapability(TsubasaCrypto.cap312) ? TsubasaCrypto.shortHeader : TsubasaCrypto.headerSize
    }

    /// Total AEAD wire overhead for this session (`headerSize + 16B GCM tag`: 24B for `Cap312`, else 28B).
    public var overhead: Int {
        headerSize + TsubasaCrypto.tagSize
    }

    public var isUpgraded: Bool {
        state.withLock { $0.upgraded }
    }

    /// Installs phase-1 post-quantum traffic keys derived from `chain` and `shared`, bound to `transcript`.
    public func upgrade(shared: Data, transcript: Data) throws {
        let initFlag = isInitiator
        try state.withLock { st in
            guard let chain = st.chain else {
                throw TsubasaCryptoError.noUpgrade
            }
            let prk2 = TsubasaCrypto.hkdfExtractSHA256(secret: shared, salt: chain)
            let h = Data(SHA256.hash(data: transcript))
            var ctx = Data("pq v1|".utf8)
            ctx.append(h)
            st.phase[1] = Self.makeDirectionalKeys(prk: prk2, context: ctx, initiator: initFlag)
            st.upgraded = true
            st.chain = nil
        }
    }

    /// Removes phase-0 keys on a 1-RTT hybrid session so packets under phase 0 can never authenticate.
    func dropInitialKeys() {
        state.withLock { $0.phase[0] = nil }
    }

    /// Counts the peer's packets admitted across all paths and both key phases (`got`), and how many
    /// numbers the peer had used by the highest admitted counter on each (`of`),
    /// matching Go `crypto.Session.Arrived()`.
    public func arrived() -> (got: UInt64, of: UInt64) {
        state.withLock { st in
            var got: UInt64 = 0
            var of: UInt64 = 0
            for ph in 0..<2 {
                for w in st.windows[ph] {
                    if let w, w.isInitialized {
                        got &+= w.got
                        of &+= (w.highestCounter &+ 1)
                    }
                }
            }
            return (got, of)
        }
    }

    public func seal(path: UInt8 = 0, plaintext: Data) -> Data {
        sealInternal(path: path, initial: false, plaintext: plaintext).wire
    }

    /// Seals a frame on `path` and returns both the wire packet and the full 64-bit packet counter
    /// (needed under `Cap312` where the 8B short wire header only carries 24 low number bits).
    public func sealWithCounter(path: UInt8 = 0, plaintext: Data) -> (wire: Data, counter: UInt64) {
        sealInternal(path: path, initial: false, plaintext: plaintext)
    }

    /// Seals a frame under phase-0 keys on path 0, even after `upgrade(...)` has run
    /// (for two-step `TypeKEM` exchange frames).
    public func sealInitial(plaintext: Data) -> Data {
        sealInternal(path: 0, initial: true, plaintext: plaintext).wire
    }

    /// Seals a batch of frames on `path` with a single `state` lock acquisition to reserve contiguous counters.
    public func sealBatchWithCounters(path: UInt8 = 0, plaintexts: [Data]) -> [(wire: Data, counter: UInt64)] {
        guard !plaintexts.isEmpty else { return [] }
        precondition(Int(path) < TsubasaCrypto.maxPaths, "crypto: path out of range")
        let count = plaintexts.count
        let (ph, sendKey, baseNum): (Int, SymmetricKey, UInt64) = state.withLock { st in
            let p = st.upgraded ? 1 : 0
            guard let k = st.phase[p] else {
                preconditionFailure("crypto: the session has no keys of phase \(p)")
            }
            let n = st.sendNum[p][Int(path)]
            st.sendNum[p][Int(path)] = n + UInt64(count)
            return (p, k.send, n)
        }
        precondition(baseNum + UInt64(count) - 1 <= TsubasaCrypto.numberMask, "crypto: packet numbers exhausted")
        let phaseMask: UInt64 = (ph != 0) ? TsubasaCrypto.phaseBit : 0
        let pathBits: UInt64 = UInt64(path) << TsubasaCrypto.pathShift
        let prefixBits = phaseMask | pathBits
        let headLen = headerSize

        var results: [(wire: Data, counter: UInt64)] = []
        results.reserveCapacity(count)
        for i in 0..<count {
            let ctr = prefixBits | (baseNum + UInt64(i))
            let wire = sealPrepared(ctr: ctr, headLen: headLen, sendKey: sendKey, plaintext: plaintexts[i])
            results.append((wire: wire, counter: ctr))
        }
        return results
    }

    private func sealInternal(path: UInt8, initial: Bool, plaintext: Data) -> (wire: Data, counter: UInt64) {
        precondition(Int(path) < TsubasaCrypto.maxPaths, "crypto: path out of range")
        let (ph, sendKey, num): (Int, SymmetricKey, UInt64) = state.withLock { st in
            let p = (st.upgraded && !initial) ? 1 : 0
            guard let k = st.phase[p] else {
                preconditionFailure("crypto: the session has no keys of phase \(p)")
            }
            let n = st.sendNum[p][Int(path)]
            st.sendNum[p][Int(path)] = n + 1
            return (p, k.send, n)
        }
        precondition(num <= TsubasaCrypto.numberMask, "crypto: packet numbers exhausted")
        let phaseMask: UInt64 = (ph != 0) ? TsubasaCrypto.phaseBit : 0
        let pathBits: UInt64 = UInt64(path) << TsubasaCrypto.pathShift
        let ctr: UInt64 = phaseMask | pathBits | num
        let wire = sealPrepared(ctr: ctr, headLen: headerSize, sendKey: sendKey, plaintext: plaintext)
        return (wire, ctr)
    }

    @inline(__always)
    private func sealPrepared(ctr: UInt64, headLen: Int, sendKey: SymmetricKey, plaintext: Data) -> Data {
        let ptCount = plaintext.count
        var out = Data(count: headLen + ptCount + TsubasaCrypto.tagSize)
        out.withUnsafeMutableBytes { outRaw in
            guard let outPtr = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            outPtr[0] = UInt8(truncatingIfNeeded: id >> 24)
            outPtr[1] = UInt8(truncatingIfNeeded: id >> 16)
            outPtr[2] = UInt8(truncatingIfNeeded: id >> 8)
            outPtr[3] = UInt8(truncatingIfNeeded: id)
            if headLen == TsubasaCrypto.shortHeader {
                outPtr[4] = UInt8(truncatingIfNeeded: ctr >> TsubasaCrypto.pathShift)
                outPtr[5] = UInt8(truncatingIfNeeded: ctr >> 16)
                outPtr[6] = UInt8(truncatingIfNeeded: ctr >> 8)
                outPtr[7] = UInt8(truncatingIfNeeded: ctr)
            } else {
                outPtr[4] = UInt8(truncatingIfNeeded: ctr >> 56)
                outPtr[5] = UInt8(truncatingIfNeeded: ctr >> 48)
                outPtr[6] = UInt8(truncatingIfNeeded: ctr >> 40)
                outPtr[7] = UInt8(truncatingIfNeeded: ctr >> 32)
                outPtr[8] = UInt8(truncatingIfNeeded: ctr >> 24)
                outPtr[9] = UInt8(truncatingIfNeeded: ctr >> 16)
                outPtr[10] = UInt8(truncatingIfNeeded: ctr >> 8)
                outPtr[11] = UInt8(truncatingIfNeeded: ctr)
            }
            let aadBuf = UnsafeRawBufferPointer(start: outPtr, count: headLen)
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 12) { nonceBuf in
                nonceBuf[0] = 0; nonceBuf[1] = 0; nonceBuf[2] = 0; nonceBuf[3] = 0
                nonceBuf[4] = UInt8(truncatingIfNeeded: ctr >> 56)
                nonceBuf[5] = UInt8(truncatingIfNeeded: ctr >> 48)
                nonceBuf[6] = UInt8(truncatingIfNeeded: ctr >> 40)
                nonceBuf[7] = UInt8(truncatingIfNeeded: ctr >> 32)
                nonceBuf[8] = UInt8(truncatingIfNeeded: ctr >> 24)
                nonceBuf[9] = UInt8(truncatingIfNeeded: ctr >> 16)
                nonceBuf[10] = UInt8(truncatingIfNeeded: ctr >> 8)
                nonceBuf[11] = UInt8(truncatingIfNeeded: ctr)
                let nonce = try! AES.GCM.Nonce(data: UnsafeRawBufferPointer(nonceBuf))
                let sealed = plaintext.withUnsafeBytes { ptRaw in
                    try! AES.GCM.seal(ptRaw, using: sendKey, nonce: nonce, authenticating: aadBuf)
                }
                sealed.ciphertext.withUnsafeBytes { ctRaw in
                    if let src = ctRaw.baseAddress, ctRaw.count > 0 {
                        memcpy(outPtr.advanced(by: headLen), src, ctRaw.count)
                    }
                }
                sealed.tag.withUnsafeBytes { tagRaw in
                    if let src = tagRaw.baseAddress, tagRaw.count > 0 {
                        memcpy(outPtr.advanced(by: headLen + ptCount), src, tagRaw.count)
                    }
                }
            }
        }
        return out
    }

    public func openPacket(_ wire: Data) throws -> (plaintext: Data, header: TsubasaPacketHeader) {
        let headLen = headerSize
        let count = wire.count
        if count < headLen + TsubasaCrypto.tagSize {
            throw TsubasaCryptoError.shortPacket
        }
        let base = wire.startIndex
        let b0 = UInt32(wire[base]) << 24
        let b1 = UInt32(wire[base + 1]) << 16
        let b2 = UInt32(wire[base + 2]) << 8
        let b3 = UInt32(wire[base + 3])
        let pktID: UInt32 = b0 | b1 | b2 | b3
        if pktID != id {
            throw TsubasaCryptoError.wrongSession
        }

        let pathByte = wire[base + 4]
        let path = pathByte & 0x7F
        let ph = Int(pathByte >> 7)
        guard Int(path) < TsubasaCrypto.maxPaths else {
            throw TsubasaCryptoError.authFailed
        }

        let (recvKeyOpt, nextNum): (SymmetricKey?, UInt64) = state.withLock { st in
            let k = st.phase[ph]?.recv
            var nxt: UInt64 = 0
            if let w = st.windows[ph][Int(path)], w.isInitialized {
                nxt = w.highestCounter &+ 1
            }
            return (k, nxt)
        }
        guard let recvKey = recvKeyOpt else {
            // No keys for this phase yet (peer upgraded to phase 1 before our
            // PQ ciphertext completed). Not an authentication failure: the
            // packet was never opened, so callers must not count it as proof
            // the session keys diverged.
            throw TsubasaCryptoError.phaseNotReady
        }

        let ctr: UInt64
        if headLen == TsubasaCrypto.shortHeader {
            let low = (UInt64(wire[base + 5]) << 16) | (UInt64(wire[base + 6]) << 8) | UInt64(wire[base + 7])
            ctr = (UInt64(pathByte) << TsubasaCrypto.pathShift) | TsubasaCrypto.nearestPacketNumber(next: nextNum, low: low)
        } else {
            var full: UInt64 = 0
            for i in 0..<8 {
                full = (full << 8) | UInt64(wire[base + 4 + i])
            }
            ctr = full
        }
        let pk = TsubasaPacketHeader.parse(counter: ctr)

        let nonce: AES.GCM.Nonce = try withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 12) { nonceBuf in
            nonceBuf[0] = 0; nonceBuf[1] = 0; nonceBuf[2] = 0; nonceBuf[3] = 0
            nonceBuf[4] = UInt8(truncatingIfNeeded: ctr >> 56)
            nonceBuf[5] = UInt8(truncatingIfNeeded: ctr >> 48)
            nonceBuf[6] = UInt8(truncatingIfNeeded: ctr >> 40)
            nonceBuf[7] = UInt8(truncatingIfNeeded: ctr >> 32)
            nonceBuf[8] = UInt8(truncatingIfNeeded: ctr >> 24)
            nonceBuf[9] = UInt8(truncatingIfNeeded: ctr >> 16)
            nonceBuf[10] = UInt8(truncatingIfNeeded: ctr >> 8)
            nonceBuf[11] = UInt8(truncatingIfNeeded: ctr)
            return try AES.GCM.Nonce(data: UnsafeRawBufferPointer(nonceBuf))
        }
        let pt: Data = try wire.withUnsafeBytes { raw in
            guard let ptr = raw.baseAddress else { throw TsubasaCryptoError.shortPacket }
            let ctLen = count - headLen - TsubasaCrypto.tagSize
            let aadBuf = UnsafeRawBufferPointer(start: ptr, count: headLen)
            let ctBuf = UnsafeRawBufferPointer(start: ptr.advanced(by: headLen), count: ctLen)
            let tagBuf = UnsafeRawBufferPointer(start: ptr.advanced(by: headLen + ctLen), count: TsubasaCrypto.tagSize)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ctBuf, tag: tagBuf)
            do {
                return try AES.GCM.open(box, using: recvKey, authenticating: aadBuf)
            } catch {
                throw TsubasaCryptoError.authFailed
            }
        }

        let verdict: ReplayWindow.Verdict = state.withLock { st in
            let pIdx = Int(pk.path)
            if st.windows[ph][pIdx] == nil {
                st.windows[ph][pIdx] = ReplayWindow()
            }
            return st.windows[ph][pIdx]!.admit(pk.number)
        }
        switch verdict {
        case .accepted:
            return (pt, pk)
        case .duplicate:
            throw TsubasaCryptoError.replayDuplicate
        case .tooOld:
            throw TsubasaCryptoError.replayTooOld
        }
    }
}

// MARK: - Handshake: Initiator (Client, 1-RTT X25519 + PSK or 1-RTT PQ `InPieces`)

public final class TsubasaInitiator {
    private let psk: Data
    private let privKey: Curve25519.KeyAgreement.PrivateKey
    private let minVer: UInt8
    private let maxVer: UInt8
    private let caps: UInt64

    // 1-RTT ML-KEM-768 `InPieces` state (`crypto/pieces.go`, v313.05)
    private var dk: MLKEM768.DecapsulationKey?
    private var outPieces: HandshakePieceCutter?
    private var inPieces: HandshakePieceCollector?
    private var respEphS: Data?
    private var finished = false

    public var isInPieces: Bool { outPieces != nil }
    public var piecesCount: Int { outPieces?.n ?? 1 }

    /// `caps = 0` performs the clean 1-RTT X25519+PSK handshake (omitting `CapPQ`).
    /// Pass `inPieces: true` (or call `enableInPieces()`) with `capPQ | cap312` for v313 1-RTT PQ.
    public init(
        psk: Data,
        caps: UInt64 = 0,
        minVersion: UInt8 = TsubasaCrypto.minProtocolVersion,
        maxVersion: UInt8 = TsubasaCrypto.protocolVersion,
        inPieces: Bool = false
    ) throws {
        guard psk.count == TsubasaCrypto.pskSize else {
            throw TsubasaCryptoError.invalidPSKLength
        }
        self.psk = psk
        self.privKey = Curve25519.KeyAgreement.PrivateKey()
        self.minVer = minVersion
        self.maxVer = maxVersion
        self.caps = caps
        if inPieces {
            try enableInPieces()
        }
    }

    /// Enables v313.05 1-RTT PQ `InPieces` (`fieldPiece = 0x05`) when `capPQ | cap312` are announced.
    /// Safe to call unconditionally: does nothing if either capability is absent.
    public func enableInPieces(pieceCount forcedN: Int? = nil) throws {
        guard (caps & (TsubasaCrypto.capPQ | TsubasaCrypto.cap312)) == (TsubasaCrypto.capPQ | TsubasaCrypto.cap312) else {
            return
        }
        if outPieces != nil { return }
        let decapsKey = try MLKEM768.generateKey()
        let n: Int
        if let forcedN, forcedN >= 1 && forcedN <= HandshakePiecesConstants.maxPieces {
            n = forcedN
        } else {
            n = Int.random(in: HandshakePiecesConstants.piecesLeast...HandshakePiecesConstants.piecesMost)
        }
        self.dk = decapsKey
        self.outPieces = HandshakePieceCutter(blob: decapsKey.encapsulationKey.bytes, n: n)
    }

    public func makeHello(nowUnix: Int64 = Int64(Date().timeIntervalSince1970)) throws -> Data {
        let ephC = privKey.publicKey.rawRepresentation
        let key = TsubasaCrypto.handshakeKey(psk: psk, bind: ephC)
        let nonceData = TsubasaCrypto.randomBytes(TsubasaCrypto.nonceSize)
        let nonce = try AES.GCM.Nonce(data: nonceData)

        let pieceField = outPieces?.nextFieldValue()
        let fieldsMin = 8 + (2 + 2) + (2 + 8) + (pieceField.map { 2 + $0.count } ?? 0)
        let leastWire = TsubasaCrypto.hsInitHead + fieldsMin + TsubasaCrypto.tagSize
        let targetLen = TsubasaCrypto.randHandshakeLen(atLeast: leastWire)
        let ptLen = max(fieldsMin, targetLen - TsubasaCrypto.hsInitHead - TsubasaCrypto.tagSize)
        var pt = [UInt8](repeating: 0, count: ptLen)
        let ts = UInt64(bitPattern: nowUnix)
        for i in 0..<8 {
            pt[i] = UInt8(truncatingIfNeeded: ts >> UInt64((7 - i) * 8))
        }
        TsubasaCrypto.putFields(into: &pt, offset: 8, versions: [minVer, maxVer], caps: caps, piece: pieceField)

        let sealed = try AES.GCM.seal(pt, using: key, nonce: nonce, authenticating: ephC)
        var out = Data(capacity: TsubasaCrypto.hsInitHead + ptLen + TsubasaCrypto.tagSize)
        out.append(contentsOf: [0, 0, 0, 0])
        out.append(ephC)
        out.append(nonceData)
        out.append(sealed.ciphertext)
        out.append(sealed.tag)
        return out
    }

    public func finish(response resp: Data, nowUnix: Int64 = Int64(Date().timeIntervalSince1970)) throws -> TsubasaSession {
        guard !finished else { throw TsubasaCryptoError.malformedHandshake }
        guard resp.count >= TsubasaCrypto.hsRespMin else {
            throw TsubasaCryptoError.shortPacket
        }
        let base = resp.startIndex
        let ephS = Data(resp[base..<(base + TsubasaCrypto.pubSize)])
        let nonceData = resp[(base + TsubasaCrypto.pubSize)..<(base + TsubasaCrypto.hsRespHead)]
        let ctStart = base + TsubasaCrypto.hsRespHead
        let tagStart = base + resp.count - TsubasaCrypto.tagSize
        let ct = resp[ctStart..<tagStart]
        let tag = resp[tagStart..<(base + resp.count)]

        let ephC = privKey.publicKey.rawRepresentation
        var bind = Data(capacity: ephC.count + ephS.count)
        bind.append(ephC)
        bind.append(ephS)
        let key = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)

        let nonce = try AES.GCM.Nonce(data: nonceData)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        let ptData: Data
        do {
            ptData = try AES.GCM.open(box, using: key, authenticating: ephS)
        } catch {
            throw TsubasaCryptoError.authFailed
        }

        let pt = Array(ptData)
        guard pt.count >= 12 else {
            throw TsubasaCryptoError.malformedHandshake
        }
        var rawTS: UInt64 = 0
        for i in 0..<8 {
            rawTS = (rawTS << 8) | UInt64(pt[i])
        }
        guard rawTS <= UInt64(Int64.max) else {
            throw TsubasaCryptoError.staleTimestamp
        }
        let ts = Int64(rawTS)
        if ts < nowUnix - TsubasaCrypto.maxSkewSeconds || ts > nowUnix + TsubasaCrypto.maxSkewSeconds {
            throw TsubasaCryptoError.staleTimestamp
        }

        let sid: UInt32 = (UInt32(pt[8]) << 24)
            | (UInt32(pt[9]) << 16)
            | (UInt32(pt[10]) << 8)
            | UInt32(pt[11])
        let parsed = TsubasaCrypto.parseFields(pt[12...])
        guard parsed.ok else {
            throw TsubasaCryptoError.malformedHandshake
        }
        if sid == 0 {
            if parsed.versions.count == 2 {
                throw TsubasaCryptoError.unsupportedVersion(peerMin: parsed.versions[0], peerMax: parsed.versions[1])
            }
            throw TsubasaCryptoError.malformedHandshake
        }
        guard parsed.versions.count == 1,
              parsed.versions[0] >= minVer,
              parsed.versions[0] <= maxVer else {
            throw TsubasaCryptoError.malformedHandshake
        }

        // 1-RTT PQ `fieldPiece` response collection (v313.05); if absent, fall through to legacy phase-0 session!
        if let pieceVal = parsed.piece, let dk = self.dk {
            guard pieceVal.count >= 2 else {
                throw TsubasaCryptoError.malformedHandshake
            }
            let pieceN = pieceVal[0]
            let which = pieceVal[1]
            let pieceData = Data(pieceVal[2...])
            guard pieceN > 0 && Int(pieceN) <= HandshakePiecesConstants.maxPieces else {
                throw TsubasaCryptoError.malformedHandshake
            }
            if respEphS != ephS || inPieces == nil || inPieces!.n != Int(pieceN) {
                respEphS = ephS
                inPieces = HandshakePieceCollector(size: TsubasaCrypto.hybridKEMCipherSize, n: Int(pieceN))
            }
            let res = inPieces!.take(n: pieceN, which: which, piece: pieceData)
            if res == .invalid {
                throw TsubasaCryptoError.malformedHandshake
            }
            guard let kemCT = inPieces!.whole() else {
                throw TsubasaCryptoError.needMore
            }
            let peerPub: Curve25519.KeyAgreement.PublicKey
            do {
                peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephS)
            } catch {
                throw TsubasaCryptoError.invalidPublicKey
            }
            let sharedSecret = try privKey.sharedSecretFromKeyAgreement(with: peerPub)
            let dh = sharedSecret.withUnsafeBytes { Data($0) }
            let sharedPQ: Data
            do {
                sharedPQ = try dk.decapsulate(ciphertext: kemCT)
            } catch {
                throw TsubasaCryptoError.authFailed
            }
            finished = true
            return try HybridInitiator.makeHybridSession(
                psk: psk,
                dh: dh,
                ephC: ephC,
                ephS: ephS,
                sid: sid,
                initiator: true,
                version: parsed.versions[0],
                mine: caps,
                peer: parsed.caps,
                shared: sharedPQ,
                kemKey: dk.encapsulationKey.bytes,
                kemCipher: kemCT
            )
        }

        // PQ downgrade guard (H13): we offered InPieces and the
        // peer claims capPQ|cap312, but sent no piece — refuse
        // the silent legacy fallback.
        if dk != nil,
           (parsed.caps & (TsubasaCrypto.capPQ | TsubasaCrypto.cap312))
               == (TsubasaCrypto.capPQ | TsubasaCrypto.cap312) {
            throw TsubasaCryptoError.malformedHandshake
        }
        let peerPub: Curve25519.KeyAgreement.PublicKey
        do {
            peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephS)
        } catch {
            throw TsubasaCryptoError.invalidPublicKey
        }
        let sharedSecret = try privKey.sharedSecretFromKeyAgreement(with: peerPub)
        let dh = sharedSecret.withUnsafeBytes { Data($0) }

        finished = true
        return TsubasaSession(
            psk: psk,
            dh: dh,
            ephC: ephC,
            ephS: ephS,
            sid: sid,
            initiator: true,
            version: parsed.versions[0],
            caps: caps & parsed.caps,
            peerCaps: parsed.caps
        )
    }
}

// MARK: - Handshake: Responder (Server-side 1-RTT X25519 + PSK & 1-RTT PQ `InPieces`, for tests & loopback)

public final class TsubasaResponder: @unchecked Sendable {
    private final class BeganPieces {
        let from: String
        let collector: HandshakePieceCollector
        var out: HandshakePieceCutter?
        var ephS: Data = Data()
        var sid: UInt32 = 0
        var chosenVer: UInt8 = TsubasaCrypto.protocolVersion

        init(from: String, n: Int) {
            self.from = from
            self.collector = HandshakePieceCollector(size: TsubasaCrypto.hybridKEMKeySize, n: n)
        }
    }

    private struct SeenEntry {
        var at: Int64
        var began: BeganPieces?
    }

    private let psk: Data
    private let minVer: UInt8
    private let maxVer: UInt8
    private let caps: UInt64
    private let seenLock = OSAllocatedUnfairLock<[Data: SeenEntry]>(initialState: [:])
    /// Optional lookup reporting whether a returning `PathJoin(back: true)` session ID is still live
    /// (writes `fieldHere = 1` if true / unset, or `0` if false).
    /// Lock-backed: settable from any thread while handshakes read it concurrently.
    /// Nominal box (not a bare closure generic) per the `DeliverBox` rule in
    /// `TsubasaEngine`: bare-closure `OSAllocatedUnfairLock` state can stack
    /// reabstraction thunks on every `withLock { $0 }` read.
    private struct HasSessionBox: Sendable {
        var callback: (@Sendable (UInt32) -> Bool)?
    }
    private let hasSessionLock = OSAllocatedUnfairLock(initialState: HasSessionBox())
    public var hasSession: (@Sendable (UInt32) -> Bool)? {
        get { hasSessionLock.withLock { $0.callback } }
        set { hasSessionLock.withLock { $0.callback = newValue } }
    }

    public init(
        psk: Data,
        caps: UInt64 = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram,
        minVersion: UInt8 = TsubasaCrypto.minProtocolVersion,
        maxVersion: UInt8 = TsubasaCrypto.protocolVersion
    ) throws {
        guard psk.count == TsubasaCrypto.pskSize else {
            throw TsubasaCryptoError.invalidPSKLength
        }
        self.psk = psk
        self.minVer = minVersion
        self.maxVer = maxVersion
        self.caps = caps
    }

    private func sealPieceResponse(
        ephC: Data,
        ephS: Data,
        sid: UInt32,
        chosenVer: UInt8,
        pieceField: [UInt8],
        nowUnix: Int64
    ) throws -> Data {
        let respNonceData = TsubasaCrypto.randomBytes(TsubasaCrypto.nonceSize)
        let respNonce = try AES.GCM.Nonce(data: respNonceData)
        let fieldsMin = 12 + (2 + 1) + (2 + 8) + (2 + pieceField.count)
        let leastWire = TsubasaCrypto.hsRespHead + fieldsMin + TsubasaCrypto.tagSize
        let targetLen = TsubasaCrypto.randHandshakeLen(atLeast: leastWire)
        let respPtLen = max(fieldsMin, targetLen - TsubasaCrypto.hsRespHead - TsubasaCrypto.tagSize)
        var respPt = [UInt8](repeating: 0, count: respPtLen)
        let nowU = UInt64(bitPattern: nowUnix)
        for i in 0..<8 {
            respPt[i] = UInt8(truncatingIfNeeded: nowU >> UInt64((7 - i) * 8))
        }
        respPt[8] = UInt8(truncatingIfNeeded: sid >> 24)
        respPt[9] = UInt8(truncatingIfNeeded: sid >> 16)
        respPt[10] = UInt8(truncatingIfNeeded: sid >> 8)
        respPt[11] = UInt8(truncatingIfNeeded: sid)
        TsubasaCrypto.putFields(into: &respPt, offset: 12, versions: [chosenVer], caps: caps, piece: pieceField)

        var bind = Data(capacity: ephC.count + ephS.count)
        bind.append(ephC)
        bind.append(ephS)
        let respKey = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
        let sealed = try AES.GCM.seal(respPt, using: respKey, nonce: respNonce, authenticating: ephS)

        var respOut = Data(capacity: TsubasaCrypto.hsRespHead + respPtLen + TsubasaCrypto.tagSize)
        respOut.append(ephS)
        respOut.append(respNonceData)
        respOut.append(sealed.ciphertext)
        respOut.append(sealed.tag)
        return respOut
    }

    /// Accepts either a plain 1-packet Init OR a v313.05 1-RTT PQ `fieldPiece` Init datagram.
    /// - Returns `([], nil)` (or throws `needMore` via `accept`) while waiting for more init pieces.
    /// - Returns `(n responses, session)` on the `n`-th independent init piece.
    /// - Returns `([1 more response], nil)` on subsequent valid new-`which` init pieces from the same `from` IP.
    /// - Throws `replayDuplicate` on any replayed `which` or mismatched `from` IP.
    public func acceptPieces(
        hello pkt: Data,
        from: String = "",
        nowUnix: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> (responses: [Data], session: TsubasaSession?) {
        guard pkt.count >= TsubasaCrypto.hsInitMin else {
            throw TsubasaCryptoError.shortPacket
        }
        guard TsubasaCrypto.isInit(pkt) else {
            throw TsubasaCryptoError.notInit
        }
        let base = pkt.startIndex
        let ephC = Data(pkt[(base + 4)..<(base + 4 + TsubasaCrypto.pubSize)])
        let nonceData = pkt[(base + 4 + TsubasaCrypto.pubSize)..<(base + TsubasaCrypto.hsInitHead)]
        let ctStart = base + TsubasaCrypto.hsInitHead
        let tagStart = base + pkt.count - TsubasaCrypto.tagSize
        let ct = pkt[ctStart..<tagStart]
        let tag = pkt[tagStart..<(base + pkt.count)]

        let initKey = TsubasaCrypto.handshakeKey(psk: psk, bind: ephC)
        let initNonce = try AES.GCM.Nonce(data: nonceData)
        let initBox = try AES.GCM.SealedBox(nonce: initNonce, ciphertext: ct, tag: tag)
        let ptData: Data
        do {
            ptData = try AES.GCM.open(initBox, using: initKey, authenticating: ephC)
        } catch {
            throw TsubasaCryptoError.authFailed
        }

        let pt = Array(ptData)
        guard pt.count >= 8 else {
            throw TsubasaCryptoError.malformedHandshake
        }
        var rawTS: UInt64 = 0
        for i in 0..<8 {
            rawTS = (rawTS << 8) | UInt64(pt[i])
        }
        guard rawTS <= UInt64(Int64.max) else {
            throw TsubasaCryptoError.staleTimestamp
        }
        let ts = Int64(rawTS)
        if ts < nowUnix - TsubasaCrypto.maxSkewSeconds || ts > nowUnix + TsubasaCrypto.maxSkewSeconds {
            throw TsubasaCryptoError.staleTimestamp
        }
        let parsed = TsubasaCrypto.parseFields(pt[8...])
        guard parsed.ok, parsed.versions.count == 2, parsed.versions[0] <= parsed.versions[1] else {
            throw TsubasaCryptoError.malformedHandshake
        }

        let chosenVer = min(parsed.versions[1], maxVer)
        guard chosenVer >= parsed.versions[0], chosenVer >= minVer else {
            throw TsubasaCryptoError.unsupportedVersion(peerMin: parsed.versions[0], peerMax: parsed.versions[1])
        }

        // Handle v313.05 `fieldPiece` 1-RTT PQ handshake when responder announces `capPQ | cap312`.
        if let pieceVal = parsed.piece,
           (caps & (TsubasaCrypto.capPQ | TsubasaCrypto.cap312)) == (TsubasaCrypto.capPQ | TsubasaCrypto.cap312)
        {
            guard pieceVal.count >= 2 else {
                throw TsubasaCryptoError.malformedHandshake
            }
            let pieceN = pieceVal[0]
            let which = pieceVal[1]
            let pieceBytes = Data(pieceVal[2...])
            guard pieceN > 0 && Int(pieceN) <= HandshakePiecesConstants.maxPieces else {
                throw TsubasaCryptoError.malformedHandshake
            }

            enum PieceOutcome {
                case waitMore
                case replay
                case invalid
                case completed(ek: Data, began: BeganPieces)
                case extraPiece(ephS: Data, sid: UInt32, ver: UInt8, field: [UInt8])
            }

            let outcome: PieceOutcome = seenLock.withLock { seen in
                // Evict stale replay entries (>240s) and clear expired `began` state (>30s).
                for k in Array(seen.keys) {
                    guard var e = seen[k] else { continue }
                    if nowUnix - e.at > 2 * TsubasaCrypto.maxSkewSeconds {
                        seen.removeValue(forKey: k)
                    } else if e.began != nil && nowUnix - e.at > HandshakePiecesConstants.answeredForSeconds {
                        e.began = nil
                        seen[k] = e
                    }
                }
                let began: BeganPieces
                if let existing = seen[ephC] {
                    guard let b = existing.began, b.from == from else {
                        return .replay
                    }
                    began = b
                } else {
                    began = BeganPieces(from: from, n: Int(pieceN))
                    seen[ephC] = SeenEntry(at: nowUnix, began: began)
                }

                let takeRes = began.collector.take(n: pieceN, which: which, piece: pieceBytes)
                switch takeRes {
                case .replay: return .replay
                case .invalid: return .invalid
                case .accepted: break
                }

                if let out = began.out {
                    return .extraPiece(ephS: began.ephS, sid: began.sid, ver: began.chosenVer, field: out.nextFieldValue())
                }
                guard let ek = began.collector.whole() else {
                    return .waitMore
                }
                return .completed(ek: ek, began: began)
            }

            switch outcome {
            case .replay:
                throw TsubasaCryptoError.replayDuplicate
            case .invalid:
                throw TsubasaCryptoError.malformedHandshake
            case .waitMore:
                return ([], nil)
            case .extraPiece(let ephS, let sid, let ver, let field):
                let resp = try sealPieceResponse(ephC: ephC, ephS: ephS, sid: sid, chosenVer: ver, pieceField: field, nowUnix: nowUnix)
                return ([resp], nil)
            case .completed(let ekBytes, let began):
                let ek: MLKEM768.EncapsulationKey
                do {
                    ek = try MLKEM768.EncapsulationKey(bytes: ekBytes)
                } catch {
                    throw TsubasaCryptoError.malformedHandshake
                }
                let privKey = Curve25519.KeyAgreement.PrivateKey()
                let ephS = privKey.publicKey.rawRepresentation
                let peerPub: Curve25519.KeyAgreement.PublicKey
                do {
                    peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephC)
                } catch {
                    throw TsubasaCryptoError.invalidPublicKey
                }
                let dh = try privKey.sharedSecretFromKeyAgreement(with: peerPub).withUnsafeBytes { Data($0) }
                let (sharedPQ, kemCT) = try ek.encapsulate()

                var sid: UInt32 = 0
                while sid == 0 {
                    let rb = TsubasaCrypto.randomBytes(4)
                    sid = (UInt32(rb[0]) << 24) | (UInt32(rb[1]) << 16) | (UInt32(rb[2]) << 8) | UInt32(rb[3])
                }

                let finalSid = sid
                let sess = try HybridInitiator.makeHybridSession(
                    psk: psk,
                    dh: dh,
                    ephC: ephC,
                    ephS: ephS,
                    sid: finalSid,
                    initiator: false,
                    version: chosenVer,
                    mine: caps,
                    peer: parsed.caps,
                    shared: sharedPQ,
                    kemKey: ekBytes,
                    kemCipher: kemCT
                )
                let outCutter = HandshakePieceCutter(blob: kemCT, n: began.collector.n)
                let fieldsToSend: [[UInt8]] = seenLock.withLock { _ in
                    began.collector.releasePayloads()
                    began.out = outCutter
                    began.ephS = ephS
                    began.sid = finalSid
                    began.chosenVer = chosenVer
                    var out: [[UInt8]] = []
                    out.reserveCapacity(outCutter.n)
                    for _ in 0..<outCutter.n {
                        out.append(outCutter.nextFieldValue())
                    }
                    return out
                }
                var resps: [Data] = []
                resps.reserveCapacity(fieldsToSend.count)
                for f in fieldsToSend {
                    resps.append(try sealPieceResponse(ephC: ephC, ephS: ephS, sid: finalSid, chosenVer: chosenVer, pieceField: f, nowUnix: nowUnix))
                }
                return (resps, sess)
            }
        }

        let isDup = seenLock.withLock { seen -> Bool in
            seen = seen.filter { nowUnix - $0.value.at <= 2 * TsubasaCrypto.maxSkewSeconds }
            if seen[ephC] != nil { return true }
            seen[ephC] = SeenEntry(at: nowUnix, began: nil)
            return false
        }
        if isDup {
            throw TsubasaCryptoError.replayDuplicate
        }

        let privKey = Curve25519.KeyAgreement.PrivateKey()
        let ephS = privKey.publicKey.rawRepresentation
        let peerPub: Curve25519.KeyAgreement.PublicKey
        do {
            peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephC)
        } catch {
            throw TsubasaCryptoError.invalidPublicKey
        }
        let sharedSecret = try privKey.sharedSecretFromKeyAgreement(with: peerPub)
        let dh = sharedSecret.withUnsafeBytes { Data($0) }

        var sid: UInt32 = 0
        while sid == 0 {
            let rb = TsubasaCrypto.randomBytes(4)
            sid = (UInt32(rb[0]) << 24) | (UInt32(rb[1]) << 16) | (UInt32(rb[2]) << 8) | UInt32(rb[3])
        }

        let sess = TsubasaSession(
            psk: psk,
            dh: dh,
            ephC: ephC,
            ephS: ephS,
            sid: sid,
            initiator: false,
            version: chosenVer,
            caps: caps & parsed.caps,
            peerCaps: parsed.caps
        )

        let respNonceData = TsubasaCrypto.randomBytes(TsubasaCrypto.nonceSize)
        let respNonce = try AES.GCM.Nonce(data: respNonceData)
        let targetLen = TsubasaCrypto.randHandshakeLen()
        let respPtLen = targetLen - TsubasaCrypto.hsRespHead - TsubasaCrypto.tagSize
        var respPt = [UInt8](repeating: 0, count: respPtLen)
        let nowU = UInt64(bitPattern: nowUnix)
        for i in 0..<8 {
            respPt[i] = UInt8(truncatingIfNeeded: nowU >> UInt64((7 - i) * 8))
        }
        respPt[8] = UInt8(truncatingIfNeeded: sid >> 24)
        respPt[9] = UInt8(truncatingIfNeeded: sid >> 16)
        respPt[10] = UInt8(truncatingIfNeeded: sid >> 8)
        respPt[11] = UInt8(truncatingIfNeeded: sid)
        TsubasaCrypto.putFields(into: &respPt, offset: 12, versions: [chosenVer], caps: caps)

        var bind = Data(capacity: ephC.count + ephS.count)
        bind.append(ephC)
        bind.append(ephS)
        let respKey = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
        let sealed = try AES.GCM.seal(respPt, using: respKey, nonce: respNonce, authenticating: ephS)

        var respOut = Data(capacity: targetLen)
        respOut.append(ephS)
        respOut.append(respNonceData)
        respOut.append(sealed.ciphertext)
        respOut.append(sealed.tag)
        return ([respOut], sess)
    }

    public func accept(hello pkt: Data, nowUnix: Int64 = Int64(Date().timeIntervalSince1970)) throws -> (response: Data, session: TsubasaSession) {
        let (resps, sess) = try acceptPieces(hello: pkt, from: "", nowUnix: nowUnix)
        guard let first = resps.first, let sess else {
            throw TsubasaCryptoError.needMore
        }
        return (first, sess)
    }

    /// Like `accept(hello:nowUnix:)`, but on protocol version mismatch returns an authenticated
    /// `sid = 0` rejection response advertising `[minVer, maxVer]` and `nil` session (matching Go `Responder.Accept`).
    public func acceptAllowingReject(
        hello pkt: Data,
        nowUnix: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> (response: Data, session: TsubasaSession?) {
        do {
            let (resp, sess) = try accept(hello: pkt, nowUnix: nowUnix)
            return (resp, sess)
        } catch TsubasaCryptoError.unsupportedVersion {
            let base = pkt.startIndex
            let ephC = Data(pkt[(base + 4)..<(base + 4 + TsubasaCrypto.pubSize)])
            let ephS = Curve25519.KeyAgreement.PrivateKey().publicKey.rawRepresentation
            let respNonceData = TsubasaCrypto.randomBytes(TsubasaCrypto.nonceSize)
            let respNonce = try AES.GCM.Nonce(data: respNonceData)
            let targetLen = TsubasaCrypto.randHandshakeLen()
            let respPtLen = targetLen - TsubasaCrypto.hsRespHead - TsubasaCrypto.tagSize
            var respPt = [UInt8](repeating: 0, count: respPtLen)
            let nowU = UInt64(bitPattern: nowUnix)
            for i in 0..<8 {
                respPt[i] = UInt8(truncatingIfNeeded: nowU >> UInt64((7 - i) * 8))
            }
            // sid == 0 signals a version rejection advertising [minVer, maxVer].
            TsubasaCrypto.putFields(into: &respPt, offset: 12, versions: [minVer, maxVer], caps: caps)

            var bind = Data(capacity: ephC.count + ephS.count)
            bind.append(ephC)
            bind.append(ephS)
            let respKey = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
            let sealed = try AES.GCM.seal(respPt, using: respKey, nonce: respNonce, authenticating: ephS)

            var respOut = Data(capacity: targetLen)
            respOut.append(ephS)
            respOut.append(respNonceData)
            respOut.append(sealed.ciphertext)
            respOut.append(sealed.tag)
            return (respOut, nil)
        }
    }

    /// Server-side 1-RTT hybrid handshake accept (matching Go `Responder.AcceptHybridPath`),
    /// used by unit tests and loopback verification.
    public func acceptHybridPath(
        initMsg: HybridInit,
        replyLen: Int,
        nowUnix: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> (reply: HybridReply, session: TsubasaSession?, path: PathJoin?) {
        guard initMsg.x25519.count == TsubasaCrypto.pubSize,
              initMsg.kemKey.count == TsubasaCrypto.hybridKEMKeySize,
              initMsg.nonce.count == TsubasaCrypto.nonceSize,
              initMsg.sealed.count >= TsubasaCrypto.hybridInitMin,
              replyLen >= TsubasaCrypto.hybridReplyMin else {
            throw TsubasaCryptoError.shortPacket
        }

        let initKey = HybridInitiator.hybridInitKey(psk: psk, ephC: initMsg.x25519)
        let initNonce = try AES.GCM.Nonce(data: initMsg.nonce)
        let ctEnd = initMsg.sealed.count - TsubasaCrypto.tagSize
        let ct = initMsg.sealed.prefix(ctEnd)
        let tag = initMsg.sealed.suffix(TsubasaCrypto.tagSize)
        var aad = Data(capacity: initMsg.x25519.count + initMsg.kemKey.count)
        aad.append(initMsg.x25519)
        aad.append(initMsg.kemKey)
        let box = try AES.GCM.SealedBox(nonce: initNonce, ciphertext: ct, tag: tag)
        let ptData: Data
        do {
            ptData = try AES.GCM.open(box, using: initKey, authenticating: aad)
        } catch {
            throw TsubasaCryptoError.authFailed
        }

        let pt = Array(ptData)
        guard pt.count >= 8 else { throw TsubasaCryptoError.malformedHandshake }
        var rawTS: UInt64 = 0
        for i in 0..<8 { rawTS = (rawTS << 8) | UInt64(pt[i]) }
        guard rawTS <= UInt64(Int64.max) else { throw TsubasaCryptoError.staleTimestamp }
        let ts = Int64(rawTS)
        if ts < nowUnix - TsubasaCrypto.maxSkewSeconds || ts > nowUnix + TsubasaCrypto.maxSkewSeconds {
            throw TsubasaCryptoError.staleTimestamp
        }
        let parsed = TsubasaCrypto.parseFields(pt[8...])
        guard parsed.ok, parsed.versions.count == 2, parsed.versions[0] <= parsed.versions[1] else {
            throw TsubasaCryptoError.malformedHandshake
        }
        let pathJoin = HybridInitiator.parsePathJoin(pt[8...])

        let isDup = seenLock.withLock { seen -> Bool in
            seen = seen.filter { nowUnix - $0.value.at <= 2 * TsubasaCrypto.maxSkewSeconds }
            if seen[initMsg.x25519] != nil { return true }
            seen[initMsg.x25519] = SeenEntry(at: nowUnix, began: nil)
            return false
        }
        if isDup { throw TsubasaCryptoError.replayDuplicate }

        let chosenVer = min(parsed.versions[1], maxVer)
        if chosenVer < parsed.versions[0] || chosenVer < minVer {
            let randEphS = TsubasaCrypto.randomBytes(TsubasaCrypto.pubSize)
            let randCT = TsubasaCrypto.randomBytes(TsubasaCrypto.hybridKEMCipherSize)
            let reply = try makeHybridReply(
                ephC: initMsg.x25519,
                ephS: randEphS,
                ct: randCT,
                nowUnix: nowUnix,
                sid: 0,
                versions: [minVer, maxVer],
                replyLen: replyLen
            )
            return (reply, nil, pathJoin)
        }

        let ek: MLKEM768.EncapsulationKey
        do {
            ek = try MLKEM768.EncapsulationKey(bytes: initMsg.kemKey)
        } catch {
            throw TsubasaCryptoError.malformedHandshake
        }

        let privKey = Curve25519.KeyAgreement.PrivateKey()
        let ephS = privKey.publicKey.rawRepresentation
        let peerPub: Curve25519.KeyAgreement.PublicKey
        do {
            peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: initMsg.x25519)
        } catch {
            throw TsubasaCryptoError.invalidPublicKey
        }
        let dh = try privKey.sharedSecretFromKeyAgreement(with: peerPub).withUnsafeBytes { Data($0) }
        let (shared, kemCT) = try ek.encapsulate()

        var sid: UInt32 = 0
        while sid == 0 {
            let rb = TsubasaCrypto.randomBytes(4)
            let b0 = UInt32(rb[0]) << 24
            let b1 = UInt32(rb[1]) << 16
            let b2 = UInt32(rb[2]) << 8
            let b3 = UInt32(rb[3])
            sid = b0 | b1 | b2 | b3
        }

        let sess = try HybridInitiator.makeHybridSession(
            psk: psk,
            dh: dh,
            ephC: initMsg.x25519,
            ephS: ephS,
            sid: sid,
            initiator: false,
            version: chosenVer,
            mine: caps,
            peer: parsed.caps,
            shared: shared,
            kemKey: initMsg.kemKey,
            kemCipher: kemCT
        )
        var here: UInt8? = nil
        if let pj = pathJoin, pj.back {
            here = (hasSession?(pj.sid) ?? true) ? 1 : 0
        }
        let reply = try makeHybridReply(
            ephC: initMsg.x25519,
            ephS: ephS,
            ct: kemCT,
            nowUnix: nowUnix,
            sid: sid,
            versions: [chosenVer],
            here: here,
            replyLen: replyLen
        )
        return (reply, sess, pathJoin)
    }

    private func makeHybridReply(
        ephC: Data,
        ephS: Data,
        ct: Data,
        nowUnix: Int64,
        sid: UInt32,
        versions: [UInt8],
        here: UInt8? = nil,
        sparePorts: [UInt16] = [],
        replyLen: Int
    ) throws -> HybridReply {
        let nonceData = TsubasaCrypto.randomBytes(TsubasaCrypto.nonceSize)
        let nonce = try AES.GCM.Nonce(data: nonceData)
        var pt = [UInt8](repeating: 0, count: replyLen - TsubasaCrypto.tagSize)
        let nowU = UInt64(bitPattern: nowUnix)
        for i in 0..<8 {
            pt[i] = UInt8(truncatingIfNeeded: nowU >> UInt64((7 - i) * 8))
        }
        pt[8] = UInt8(truncatingIfNeeded: sid >> 24)
        pt[9] = UInt8(truncatingIfNeeded: sid >> 16)
        pt[10] = UInt8(truncatingIfNeeded: sid >> 8)
        pt[11] = UInt8(truncatingIfNeeded: sid)
        TsubasaCrypto.putFields(into: &pt, offset: 12, versions: versions, caps: caps)
        var at = 12 + 2 + versions.count + 2 + 8
        if let here, pt.count >= at + 3 {
            pt[at] = TsubasaCrypto.fieldHere
            pt[at + 1] = 1
            pt[at + 2] = here
            at += 3
        }
        if !sparePorts.isEmpty {
            let maxPorts = min(sparePorts.count, 127)
            let need = 2 + maxPorts * 2
            if pt.count >= at + need {
                pt[at] = TsubasaCrypto.fieldSpare
                pt[at + 1] = UInt8(maxPorts * 2)
                var pos = at + 2
                for p in sparePorts.prefix(maxPorts) {
                    pt[pos] = UInt8(p >> 8)
                    pt[pos + 1] = UInt8(p & 0xFF)
                    pos += 2
                }
            }
        }

        let key = HybridInitiator.hybridReplyKey(psk: psk, ephC: ephC, ephS: ephS)
        var aad = Data(capacity: ephS.count + ct.count)
        aad.append(ephS)
        aad.append(ct)
        let sealed = try AES.GCM.seal(pt, using: key, nonce: nonce, authenticating: aad)
        var combined = Data(capacity: sealed.ciphertext.count + sealed.tag.count)
        combined.append(sealed.ciphertext)
        combined.append(sealed.tag)
        return HybridReply(x25519: ephS, kemCipher: ct, nonce: nonceData, sealed: combined)
    }
}

// MARK: - 1-RTT Hybrid Handshake (X25519 + ML-KEM-768, matching `third_party/tsubasa/crypto/hybrid.go`)

public struct PathJoin: Equatable, Sendable {
    public let sid: UInt32
    public let path: UInt8
    public let back: Bool

    public init(sid: UInt32, path: UInt8, back: Bool = false) {
        self.sid = sid
        self.path = path
        self.back = back
    }
}

public struct HybridInit: Sendable {
    public let x25519: Data   // 32 bytes
    public let kemKey: Data   // 1184 bytes
    public let nonce: Data    // 12 bytes
    public let sealed: Data   // ciphertext || 16-byte tag

    public init(x25519: Data, kemKey: Data, nonce: Data, sealed: Data) {
        self.x25519 = x25519
        self.kemKey = kemKey
        self.nonce = nonce
        self.sealed = sealed
    }
}

public struct HybridReply: Sendable {
    public let x25519: Data    // 32 bytes
    public let kemCipher: Data // 1088 bytes
    public let nonce: Data     // 12 bytes
    public let sealed: Data    // ciphertext || 16-byte tag

    public init(x25519: Data, kemCipher: Data, nonce: Data, sealed: Data) {
        self.x25519 = x25519
        self.kemCipher = kemCipher
        self.nonce = nonce
        self.sealed = sealed
    }
}

public final class HybridInitiator {
    private let psk: Data
    private let privKey: Curve25519.KeyAgreement.PrivateKey
    private let dk: MLKEM768.DecapsulationKey
    private let minVer: UInt8
    private let maxVer: UInt8
    private let caps: UInt64
    private var pathJoin: PathJoin?
    private var gone: Bool = false

    public var clientPublicKey: Data { privKey.publicKey.rawRepresentation }
    public var kemEncapsulationKey: Data { dk.encapsulationKey.bytes }
    /// Reports, after `finish(reply:)` succeeds on a `PathJoin(back: true)` handshake,
    /// that the responder no longer holds that session (`fieldHere == 0`).
    public var isGone: Bool { gone }

    public init(
        psk: Data,
        caps: UInt64 = TsubasaCrypto.allCapabilities,
        minVersion: UInt8 = TsubasaCrypto.minProtocolVersion,
        maxVersion: UInt8 = TsubasaCrypto.protocolVersion,
        pathJoin: PathJoin? = nil
    ) throws {
        guard psk.count == TsubasaCrypto.pskSize else {
            throw TsubasaCryptoError.invalidPSKLength
        }
        self.psk = psk
        self.privKey = Curve25519.KeyAgreement.PrivateKey()
        self.dk = try MLKEM768.generateKey()
        self.minVer = minVersion
        self.maxVer = maxVersion
        self.caps = caps
        self.pathJoin = pathJoin
    }

    public func forPath(_ join: PathJoin) {
        self.pathJoin = join
    }

    static func hybridInitKey(psk: Data, ephC: Data) -> SymmetricKey {
        var bind = Data((TsubasaCrypto.hybridLabel + "init|").utf8)
        bind.append(ephC)
        return TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
    }

    static func hybridReplyKey(psk: Data, ephC: Data, ephS: Data) -> SymmetricKey {
        var bind = Data((TsubasaCrypto.hybridLabel + "reply|").utf8)
        bind.append(ephC)
        bind.append(ephS)
        return TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
    }

    static func fieldValue(_ slice: ArraySlice<UInt8>, tag target: UInt8) -> [UInt8]? {
        var idx = slice.startIndex
        let end = slice.endIndex
        while end - idx >= 2 && slice[idx] != TsubasaCrypto.fieldEnd {
            let t = slice[idx]
            let l = Int(slice[idx + 1])
            if idx + 2 + l > end { return nil }
            if t == target {
                return Array(slice[(idx + 2)..<(idx + 2 + l)])
            }
            idx += 2 + l
        }
        return nil
    }

    static func parsePathJoin(_ slice: ArraySlice<UInt8>) -> PathJoin? {
        guard let v = fieldValue(slice, tag: TsubasaCrypto.fieldPath) else { return nil }
        let back = v.count == 6 && v[5] == 1
        guard v.count == 5 || back else { return nil }
        let s0 = UInt32(v[0]) << 24
        let s1 = UInt32(v[1]) << 16
        let s2 = UInt32(v[2]) << 8
        let s3 = UInt32(v[3])
        return PathJoin(sid: s0 | s1 | s2 | s3, path: v[4], back: back)
    }

    static func parsePorts(_ bytes: [UInt8]?) -> [UInt16] {
        guard let bytes, bytes.count >= 2 else { return [] }
        var out: [UInt16] = []
        out.reserveCapacity(bytes.count / 2)
        var i = 0
        while i + 1 < bytes.count {
            out.append((UInt16(bytes[i]) << 8) | UInt16(bytes[i + 1]))
            i += 2
        }
        return out
    }

    static func makeHybridSession(
        psk: Data,
        dh: Data,
        ephC: Data,
        ephS: Data,
        sid: UInt32,
        initiator: Bool,
        version: UInt8,
        mine: UInt64,
        peer: UInt64,
        shared: Data,
        kemKey: Data,
        kemCipher: Data,
        sparePorts: [UInt16] = []
    ) throws -> TsubasaSession {
        let mCaps = mine | TsubasaCrypto.capPQ
        let pCaps = peer | TsubasaCrypto.capPQ
        let sess = TsubasaSession(
            psk: psk,
            dh: dh,
            ephC: ephC,
            ephS: ephS,
            sid: sid,
            initiator: initiator,
            version: version,
            caps: mCaps & pCaps,
            peerCaps: pCaps,
            sparePorts: sparePorts
        )
        var transcript = Data(TsubasaCrypto.hybridLabel.utf8)
        transcript.append(kemKey)
        transcript.append(kemCipher)
        try sess.upgrade(shared: shared, transcript: transcript)
        sess.dropInitialKeys()
        return sess
    }

    public func makeInit(
        sealedLen: Int,
        nowUnix: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> HybridInit {
        guard sealedLen >= TsubasaCrypto.hybridInitMin else {
            throw TsubasaCryptoError.malformedHandshake
        }
        let ephC = privKey.publicKey.rawRepresentation
        let ek = dk.encapsulationKey.bytes
        let key = Self.hybridInitKey(psk: psk, ephC: ephC)
        let nonceData = TsubasaCrypto.randomBytes(TsubasaCrypto.nonceSize)
        let nonce = try AES.GCM.Nonce(data: nonceData)

        var pt = [UInt8](repeating: 0, count: sealedLen - TsubasaCrypto.tagSize)
        let ts = UInt64(bitPattern: nowUnix)
        for i in 0..<8 {
            pt[i] = UInt8(truncatingIfNeeded: ts >> UInt64((7 - i) * 8))
        }
        TsubasaCrypto.putFields(into: &pt, offset: 8, versions: [minVer, maxVer], caps: caps)
        if let pj = pathJoin {
            let at = 8 + 4 + 10
            guard pt.count >= at + 8 else {
                throw TsubasaCryptoError.malformedHandshake
            }
            pt[at] = TsubasaCrypto.fieldPath
            pt[at + 1] = pj.back ? 6 : 5
            pt[at + 2] = UInt8(truncatingIfNeeded: pj.sid >> 24)
            pt[at + 3] = UInt8(truncatingIfNeeded: pj.sid >> 16)
            pt[at + 4] = UInt8(truncatingIfNeeded: pj.sid >> 8)
            pt[at + 5] = UInt8(truncatingIfNeeded: pj.sid)
            pt[at + 6] = pj.path
            if pj.back {
                pt[at + 7] = 1
            }
        }

        var aad = Data(capacity: ephC.count + ek.count)
        aad.append(ephC)
        aad.append(ek)
        let sealed = try AES.GCM.seal(pt, using: key, nonce: nonce, authenticating: aad)
        var combined = Data(capacity: sealed.ciphertext.count + sealed.tag.count)
        combined.append(sealed.ciphertext)
        combined.append(sealed.tag)
        return HybridInit(x25519: ephC, kemKey: ek, nonce: nonceData, sealed: combined)
    }

    public func finish(
        reply: HybridReply,
        nowUnix: Int64 = Int64(Date().timeIntervalSince1970)
    ) throws -> TsubasaSession {
        guard reply.x25519.count == TsubasaCrypto.pubSize,
              reply.kemCipher.count == TsubasaCrypto.hybridKEMCipherSize,
              reply.nonce.count == TsubasaCrypto.nonceSize,
              reply.sealed.count >= TsubasaCrypto.hybridReplyMin else {
            throw TsubasaCryptoError.shortPacket
        }

        let ephC = privKey.publicKey.rawRepresentation
        let key = Self.hybridReplyKey(psk: psk, ephC: ephC, ephS: reply.x25519)
        let nonce = try AES.GCM.Nonce(data: reply.nonce)
        let ctEnd = reply.sealed.count - TsubasaCrypto.tagSize
        let ct = reply.sealed.prefix(ctEnd)
        let tag = reply.sealed.suffix(TsubasaCrypto.tagSize)
        var aad = Data(capacity: reply.x25519.count + reply.kemCipher.count)
        aad.append(reply.x25519)
        aad.append(reply.kemCipher)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
        let ptData: Data
        do {
            ptData = try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw TsubasaCryptoError.authFailed
        }

        let pt = Array(ptData)
        guard pt.count >= 12 else { throw TsubasaCryptoError.malformedHandshake }
        var rawTS: UInt64 = 0
        for i in 0..<8 { rawTS = (rawTS << 8) | UInt64(pt[i]) }
        guard rawTS <= UInt64(Int64.max) else { throw TsubasaCryptoError.staleTimestamp }
        let ts = Int64(rawTS)
        if ts < nowUnix - TsubasaCrypto.maxSkewSeconds || ts > nowUnix + TsubasaCrypto.maxSkewSeconds {
            throw TsubasaCryptoError.staleTimestamp
        }

        let s0 = UInt32(pt[8]) << 24
        let s1 = UInt32(pt[9]) << 16
        let s2 = UInt32(pt[10]) << 8
        let s3 = UInt32(pt[11])
        let sid = s0 | s1 | s2 | s3
        let parsed = TsubasaCrypto.parseFields(pt[12...])
        guard parsed.ok else { throw TsubasaCryptoError.malformedHandshake }

        if sid == 0 {
            if parsed.versions.count == 2 {
                throw TsubasaCryptoError.unsupportedVersion(peerMin: parsed.versions[0], peerMax: parsed.versions[1])
            }
            throw TsubasaCryptoError.malformedHandshake
        }
        guard parsed.versions.count == 1,
              parsed.versions[0] >= minVer,
              parsed.versions[0] <= maxVer else {
            throw TsubasaCryptoError.malformedHandshake
        }
        if let here = Self.fieldValue(pt[12...], tag: TsubasaCrypto.fieldHere), here == [0] {
            self.gone = true
        } else {
            self.gone = false
        }
        let sparePorts = Self.parsePorts(Self.fieldValue(pt[12...], tag: TsubasaCrypto.fieldSpare))

        let peerPub: Curve25519.KeyAgreement.PublicKey
        do {
            peerPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: reply.x25519)
        } catch {
            throw TsubasaCryptoError.invalidPublicKey
        }
        let dh = try privKey.sharedSecretFromKeyAgreement(with: peerPub).withUnsafeBytes { Data($0) }
        let shared: Data
        do {
            shared = try dk.decapsulate(ciphertext: reply.kemCipher)
        } catch {
            throw TsubasaCryptoError.authFailed
        }

        return try Self.makeHybridSession(
            psk: psk,
            dh: dh,
            ephC: ephC,
            ephS: reply.x25519,
            sid: sid,
            initiator: true,
            version: parsed.versions[0],
            mine: caps,
            peer: parsed.caps,
            shared: shared,
            kemKey: dk.encapsulationKey.bytes,
            kemCipher: reply.kemCipher,
            sparePorts: sparePorts
        )
    }
}
