// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// GF(256) piece splitter & collector for 1-RTT post-quantum handshakes (`fieldPiece = 0x05`),
/// matching `tsubasa/crypto/pieces.go` (`v313.05`) bit-for-bit.
public enum HandshakePiecesConstants {
    public static let piecesLeast = 8
    public static let piecesMost = 10
    public static let maxPieces = 2 * piecesMost // 20
    public static let answeredForSeconds: Int64 = 30
}

/// Splits an ML-KEM-768 encapsulation key (`1184B`) or ciphertext (`1088B`) into `n` systematic
/// source pieces (`each = ceil(len/n)` bytes, no length header) followed by on-demand GF(256)
/// repair pieces (`each + 2` bytes, `RepairSeed(0, which - n)` + `fillCoeffsMixed`).
public final class HandshakePieceCutter {
    public let n: Int
    public let each: Int
    private let sources: [Data]
    private var block: FECBlock?
    private var nextIdx: Int = 0

    public init(blob: Data, n rawN: Int) {
        let n = min(max(rawN, 1), HandshakePiecesConstants.maxPieces)
        let blob = blob.prefix(65_536)
        let each = (blob.count + n - 1) / n
        var padded = Data(count: n * each)
        if !blob.isEmpty {
            padded.replaceSubrange(0..<blob.count, with: blob)
        }
        var srcs: [Data] = []
        srcs.reserveCapacity(n)
        for i in 0..<n {
            let start = i * each
            srcs.append(Data(padded[start..<(start + each)]))
        }
        self.n = n
        self.each = each
        self.sources = srcs
    }

    /// Emits the next `(n, which, piece)` tuple, advancing `which = (next++) & 0xFF`.
    public func nextPiece() -> (n: UInt8, which: UInt8, piece: Data) {
        let which = UInt8(truncatingIfNeeded: nextIdx)
        nextIdx &+= 1
        let w = Int(which)
        if w < n {
            return (UInt8(n), which, sources[w])
        }
        if block == nil {
            block = FECBlock(sources: sources)
        }
        let (_, coded) = block!.repair(w - n)
        return (UInt8(n), which, coded)
    }

    /// Convenience helper encoding the `fieldPiece` TLV value (`n | which | piece`).
    public func nextFieldValue() -> [UInt8] {
        let p = nextPiece()
        var v = [UInt8](repeating: 0, count: 2 + p.piece.count)
        v[0] = p.n
        v[1] = p.which
        if !p.piece.isEmpty {
            p.piece.withUnsafeBytes { raw in
                if let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) {
                    for i in 0..<p.piece.count {
                        v[2 + i] = ptr[i]
                    }
                }
            }
        }
        return v
    }
}

/// Collects systematic + GF(256) repair `fieldPiece` values until `n` linearly independent pieces
/// reconstruct the original `size`-byte blob (ML-KEM-768 `ek` 1184B or `ct` 1088B).
public final class HandshakePieceCollector {
    public enum TakeResult: Equatable {
        case accepted
        case replay
        case invalid
    }

    public let size: Int
    public private(set) var n: Int
    public private(set) var each: Int
    private var have: [Data?]
    private var haveCount: Int = 0
    private var repairs: [FECRepair] = []
    private var had: (UInt64, UInt64, UInt64, UInt64) = (0, 0, 0, 0)
    private var finished: Bool = false

    public init(size: Int, n: Int) {
        let clampedN = max(1, min(n, HandshakePiecesConstants.maxPieces))
        self.size = size
        self.n = clampedN
        self.each = (size + clampedN - 1) / clampedN
        self.have = [Data?](repeating: nil, count: clampedN)
    }

    @inline(__always)
    private func hasBit(_ which: UInt8) -> Bool {
        let bit = UInt64(1) << UInt64(which & 63)
        switch which >> 6 {
        case 0: return (had.0 & bit) != 0
        case 1: return (had.1 & bit) != 0
        case 2: return (had.2 & bit) != 0
        default: return (had.3 & bit) != 0
        }
    }

    @inline(__always)
    private func setBit(_ which: UInt8) {
        let bit = UInt64(1) << UInt64(which & 63)
        switch which >> 6 {
        case 0: had.0 |= bit
        case 1: had.1 |= bit
        case 2: had.2 |= bit
        default: had.3 |= bit
        }
    }

    /// Validates and records a piece (also used after completion solely for replay dedup).
    public func take(n pieceN: UInt8, which: UInt8, piece: Data) -> TakeResult {
        guard Int(pieceN) == n else { return .invalid }
        let w = Int(which)
        let expectedLen = (w < n) ? each : (each + FECConstants.symLenHdr)
        guard piece.count == expectedLen else { return .invalid }
        if hasBit(which) {
            return .replay
        }
        setBit(which)
        if finished {
            return .accepted
        }
        if w < n {
            if have[w] == nil {
                have[w] = piece
                haveCount += 1
            }
        } else {
            let seed = FECEncoder.repairSeed(gen: 0, r: w - n)
            repairs.append(FECRepair(seed: seed, coded: piece))
        }
        return .accepted
    }

    /// Attempts to assemble/reconstruct the complete `size`-byte blob.
    /// Returns `nil` if fewer than `n` linearly independent pieces have arrived.
    public func whole() -> Data? {
        guard !finished else { return nil }
        if haveCount == n {
            return assemble()
        }
        guard haveCount + repairs.count >= n else { return nil }
        guard let rebuilt = FECBlock.rebuild(have: have, repairs: repairs, e: each + FECConstants.symLenHdr) else {
            return nil
        }
        for (idx, chunk) in rebuilt {
            guard idx >= 0 && idx < n && chunk.count == each else { return nil }
            if have[idx] == nil {
                have[idx] = chunk
                haveCount += 1
            }
        }
        guard haveCount == n else { return nil }
        return assemble()
    }

    /// Drops retained source/repair buffers after reconstruction while keeping `had` dedup bitmask.
    public func releasePayloads() {
        finished = true
        have.removeAll(keepingCapacity: false)
        repairs.removeAll(keepingCapacity: false)
    }

    private func assemble() -> Data {
        var out = Data(capacity: n * each)
        for i in 0..<n {
            if let s = have[i] {
                out.append(s)
            }
        }
        return Data(out.prefix(size))
    }
}
