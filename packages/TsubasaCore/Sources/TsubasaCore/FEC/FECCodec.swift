// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import CTsubasaGF
import Foundation
import os

/// Generation-based & stripe-block random linear FEC codec over GF(256), bit-for-bit
/// compatible with `tsubasa/internal/fec` (`rc.3`).
///
/// Hardened for iOS 50 MiB `NEPacketTunnelProvider` Jetsam ceiling & 200+ Mbps bursts:
/// - ARM64 NEON `vqtbl1q_u8` 16-byte nibble table lookup (`CTsubasaGF`)
/// - Missing-only `m x m` echelon + Gauss-Jordan solver (`rebuild`, matching `fec.go:873`):
///   solves 256-packet stripes (<0.3 ms, <100 KB working memory!)
/// - `FECBlock` (`block.go`) for on-demand stripe repair generation (`repairSeed(0, r)` + `genCoeffsMixed`)
/// - Strict `maxBytes` cap on both `FECEncoder` and `FECDecoder`
public enum FECConstants {
    public static let symLenHdr = 2
    public static let symOverhead = symLenHdr
    public static let maxGenK = 1024
    public static let maxSymE = 65535
}

public struct RepairMeta: Equatable, Sendable {
    public let gen: UInt32
    public let k: UInt16
    public let e: UInt16
    public let seed: UInt32
    public let mixed: Bool
    public let r: Int

    public init(gen: UInt32, k: UInt16, e: UInt16, seed: UInt32, mixed: Bool = false, r: Int = 0) {
        self.gen = gen
        self.k = k
        self.e = e
        self.seed = seed
        self.mixed = mixed
        self.r = r
    }
}

public struct RecoveredSymbol: Sendable {
    public let gen: UInt32
    public let idx: Int
    public let payload: Data
    public let reconstructed: Bool
}

public struct FECShortfall: Sendable {
    public let gen: UInt32
    public let have: Int
    public let k: Int
    public let age: TimeInterval
    public let idle: TimeInterval
    public let unseen: Bool
}

/// One received repair symbol of a `FECBlock` (`internal/fec/block.go`).
public struct FECRepair: Sendable {
    public let seed: UInt32
    public let coded: Data

    public init(seed: UInt32, coded: Data) {
        self.seed = seed
        self.coded = coded
    }
}

struct InternalRepairRow {
    let seed: UInt32
    let mixed: Bool
    let coded: Data
}

// MARK: - Block (rc.3 Stripe On-Demand FEC Block, matching `internal/fec/block.go` & `fec.go:873`)

public final class FECBlock: @unchecked Sendable {
    public let k: Int
    public let e: Int
    private let syms: [UInt8] // k * e contiguous flat bytes: [u16 len | payload | zero pad]

    public init(sources: [Data]) {
        // Defensive caps (theory): k/e feed UInt16 wire fields and a
        // flat k*e allocation; an oversized block degrades to empty
        // (no repairs) instead of trapping or allocating unboundedly.
        let count = min(sources.count, 8192)
        var maxSym = 0
        for s in sources.prefix(count) {
            let l = min(s.count, FECConstants.maxSymE - FECConstants.symLenHdr) + FECConstants.symLenHdr
            if l > maxSym { maxSym = l }
        }
        if count * max(1, maxSym) > 16 * 1024 * 1024 { maxSym = 0 }
        self.k = count
        self.e = maxSym
        if count == 0 || maxSym == 0 {
            self.syms = []
            return
        }
        var flat = [UInt8](repeating: 0, count: count * maxSym)
        flat.withUnsafeMutableBufferPointer { dstBuf in
            guard let dstBase = dstBuf.baseAddress else { return }
            for (i, s) in sources.prefix(count).enumerated() {
                let row = dstBase.advanced(by: i * maxSym)
                let n = min(s.count, maxSym - FECConstants.symLenHdr)
                row[0] = UInt8(truncatingIfNeeded: n >> 8)
                row[1] = UInt8(truncatingIfNeeded: n)
                if n > 0 {
                    s.withUnsafeBytes { raw in
                        if let srcPtr = raw.baseAddress {
                            memcpy(row.advanced(by: FECConstants.symLenHdr), srcPtr, n)
                        }
                    }
                }
            }
        }
        self.syms = flat
    }

    /// Generates repair `r` of the block using `repairSeed(0, r)` and `genCoeffsMixed`,
    /// matching Go `Block.Repair(r)` bit-for-bit.
    public func repair(_ r: Int) -> (seed: UInt32, coded: Data) {
        let seed = FECEncoder.repairSeed(gen: 0, r: r)
        guard k > 0 && e > 0 else {
            return (seed, Data(count: max(0, e)))
        }
        let coeffs = GF256.genCoeffsMixed(seed: seed, count: k)
        var out = Data(count: e)
        let symSize = e
        let symCount = k
        out.withUnsafeMutableBytes { outRaw in
            guard let dstPtr = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            syms.withUnsafeBufferPointer { symBuf in
                coeffs.withUnsafeBufferPointer { cBuf in
                    guard let symBase = symBuf.baseAddress, let cPtr = cBuf.baseAddress else { return }
                    GF256.sumAddStrided(dst: dstPtr, base: symBase, stride: symSize, count: symCount, coeffs: cPtr)
                }
            }
        }
        return (seed, out)
    }

    /// Reconstructs ONLY the missing sources (`have[i] == nil`) from `repairs` of `e` bytes
    /// by solving an `m x m` linear system over GF(256) (where `m` is the missing count),
    /// matching Go `fec.Rebuild(have, repairs, e)` (`fec.go:873`) bit-for-bit.
    /// Returns `nil` if the repairs do not yet have rank `m`.
    public static func rebuild(have: [Data?], repairs: [FECRepair], e: Int) -> [Int: Data]? {
        var rows: [InternalRepairRow] = []
        rows.reserveCapacity(repairs.count)
        for r in repairs {
            rows.append(InternalRepairRow(seed: r.seed, mixed: true, coded: r.coded))
        }
        return fecRebuildMissing(have: have, repairs: rows, e: e)
    }
}

/// Core missing-only `m x m` GF(256) echelon rank selection + Gauss-Jordan solver (`fec.go:873`).
/// Allocates only `2 * m * m + m * e` bytes (e.g. ~41 KB for 10% loss on a 256-packet stripe!).
func fecRebuildMissing(have: [Data?], repairs: [InternalRepairRow], e: Int) -> [Int: Data]? {
    guard e >= FECConstants.symLenHdr, e <= FECConstants.maxSymE,
          have.count <= 8192, repairs.count <= have.count + 64 else { return nil }
    let n = have.count
    var missing: [Int32] = []
    for i in 0..<n where have[i] == nil {
        missing.append(Int32(i))
    }
    let m = missing.count
    let numRepairs = repairs.count
    if m == 0 || m > 2048 || numRepairs < m {
        return nil
    }

    var seeds = [UInt32](repeating: 0, count: numRepairs)
    var mixedFlags = [UInt8](repeating: 0, count: numRepairs)
    var validFlags = [UInt8](repeating: 0, count: numRepairs)
    for (idx, rp) in repairs.enumerated() {
        seeds[idx] = rp.seed
        mixedFlags[idx] = rp.mixed ? 1 : 0
        validFlags[idx] = (rp.coded.count == e) ? 1 : 0
    }

    // Single contiguous uninitialized workspace (< 100 KB):
    // [a (m*m) | rowCoeffs (m*n) | b (m*bStride) | batchSrc (batchCap*payloadStride)]
    let maxPayload = e - FECConstants.symLenHdr
    let payloadStride = (maxPayload + 63) & ~63
    let bStride = FECConstants.symLenHdr + payloadStride
    let batchCap = min(max(1, n - m), 48)
    let aBytes = m * m
    let rcBytes = m * n
    let bBytes = m * bStride
    let batchBytes = batchCap * payloadStride
    let totalWsBytes = aBytes + rcBytes + bBytes + batchBytes
    guard totalWsBytes <= 32 * 1024 * 1024 else { return nil }

    var pickedIndices = [Int32](repeating: 0, count: m)
    var batchLens = [UInt16](repeating: 0, count: batchCap)
    var batchCols = [Int32](repeating: 0, count: batchCap)
    var workspace = [UInt8](unsafeUninitializedCapacity: totalWsBytes) { _, count in
        count = totalWsBytes
    }

    let solvedOK: Bool = workspace.withUnsafeMutableBufferPointer { wsBuf in
        guard let wsBase = wsBuf.baseAddress else { return false }
        let aPtr = wsBase
        let rcPtr = wsBase.advanced(by: aBytes)
        let bPtr = wsBase.advanced(by: aBytes + rcBytes)
        let batchSrcPtr = wsBase.advanced(by: aBytes + rcBytes + bBytes)

        let rankOK: Bool = missing.withUnsafeBufferPointer { missBuf in
            seeds.withUnsafeBufferPointer { seedBuf in
                mixedFlags.withUnsafeBufferPointer { mixBuf in
                    validFlags.withUnsafeBufferPointer { valBuf in
                        pickedIndices.withUnsafeMutableBufferPointer { pickBuf in
                            tsubasa_gf256_select_repairs(
                                n,
                                m,
                                missBuf.baseAddress,
                                numRepairs,
                                seedBuf.baseAddress,
                                mixBuf.baseAddress,
                                valBuf.baseAddress,
                                aPtr,
                                rcPtr,
                                pickBuf.baseAddress
                            ) != 0
                        }
                    }
                }
            }
        }
        guard rankOK else { return false }

        // 1. Initialize RHS `b` rows with picked repair symbols (zero-padding up to `bStride`)
        let padB = bStride - e
        for j in 0..<m {
            let rp = repairs[Int(pickedIndices[j])]
            let rhs = bPtr.advanced(by: j * bStride)
            rp.coded.withUnsafeBytes { raw in
                if let srcPtr = raw.baseAddress {
                    memcpy(rhs, srcPtr, e)
                }
            }
            if padB > 0 {
                memset(rhs.advanced(by: e), 0, padB)
            }
        }

        // 2. Subtract arrived sources in L1-resident batches of 48 using 4-row x 64B NEON register accumulators
        batchLens.withUnsafeMutableBufferPointer { lenBuf in
            batchCols.withUnsafeMutableBufferPointer { colBuf in
                guard let lenPtr = lenBuf.baseAddress, let colPtr = colBuf.baseAddress else { return }
                var batchCount = 0
                for i in 0..<n {
                    guard let p = have[i] else { continue }
                    let pLen = p.count
                    let copyN = min(pLen, maxPayload)
                    if payloadStride > 0 {
                        let slot = batchSrcPtr.advanced(by: batchCount * payloadStride)
                        if copyN > 0 {
                            p.withUnsafeBytes { pRaw in
                                if let pPtr = pRaw.baseAddress {
                                    memcpy(slot, pPtr, copyN)
                                }
                            }
                        }
                        if copyN < payloadStride {
                            memset(slot.advanced(by: copyN), 0, payloadStride - copyN)
                        }
                    }
                    lenPtr[batchCount] = UInt16(truncatingIfNeeded: pLen)
                    colPtr[batchCount] = Int32(i)
                    batchCount += 1
                    if batchCount == batchCap {
                        tsubasa_gf256_sub_batch(
                            bPtr, m, n, bStride, payloadStride,
                            batchSrcPtr, lenPtr, colPtr, batchCount, rcPtr
                        )
                        batchCount = 0
                    }
                }
                if batchCount > 0 {
                    tsubasa_gf256_sub_batch(
                        bPtr, m, n, bStride, payloadStride,
                        batchSrcPtr, lenPtr, colPtr, batchCount, rcPtr
                    )
                }
            }
        }

        // 3. Gauss-Jordan elimination on `m x m` matrix `a` and strided `m x e` RHS `b`
        return tsubasa_gf256_gauss_jordan_strided(aPtr, bPtr, m, e, bStride) != 0
    }
    guard solvedOK else { return nil }

    var out: [Int: Data] = [:]
    out.reserveCapacity(m)
    let bOffset = aBytes + rcBytes
    let corrupt: Bool = workspace.withUnsafeBufferPointer { wsBuf in
        guard let wsBase = wsBuf.baseAddress else { return true }
        let bPtr = wsBase.advanced(by: bOffset)
        for (t, idx32) in missing.enumerated() {
            let row = bPtr.advanced(by: t * bStride)
            let pLen = (Int(row[0]) << 8) | Int(row[1])
            if FECConstants.symLenHdr + pLen > e {
                return true
            }
            out[Int(idx32)] = Data(bytes: row.advanced(by: FECConstants.symLenHdr), count: pLen)
        }
        return false
    }
    if corrupt { return nil }
    return out
}

// MARK: - Tail Redundancy Math

public enum FECMath {
    /// Residual source loss probability for generation of `k` sources + `r` repairs at erasure rate `p`.
    public static func residualLoss(p rawP: Double, k rawK: Int, r: Int) -> Double {
        let p = SafeNumeric.ratio(rawP)
        let k = min(max(rawK, 0), 65_536)
        if k <= 0 || p <= 0 { return 0 }
        let rr = min(max(0, r), 65_536)
        if p >= 1 { return 1 }
        let n = k + rr
        let lp = log(p)
        let lq = log1p(-p)
        let lgN: Double = Darwin.lgamma(Double(n + 1))
        var s = 0.0
        if rr + 1 <= n {
            for j in (rr + 1)...n {
                let lgJ: Double = Darwin.lgamma(Double(j + 1))
                let lgR: Double = Darwin.lgamma(Double(n - j + 1))
                let exponent = lgN - lgJ - lgR + Double(j) * lp + Double(n - j) * lq
                s += exp(exponent) * Double(j)
            }
        }
        let out = s / Double(n)
        return out.isFinite ? min(max(out, 0), 1) : 1
    }

    public static func repairsFor(p rawP: Double, k: Int, target rawTarget: Double, minR: Int, maxR: Int) -> Int {
        let p = SafeNumeric.ratio(rawP)
        let target = SafeNumeric.clamp(rawTarget, min: 1e-9, max: 0.5, fallback: 0.001)
        let hiBound = max(0, maxR)
        let loBound = max(0, min(minR, hiBound))
        var lo = loBound
        var hi = hiBound
        while lo < hi {
            let mid = lo + (hi - lo) / 2
            if residualLoss(p: p, k: k, r: mid) <= target {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        return lo
    }

    /// Ask cap: repairs per generation must stay a bounded share of the
    /// generation, and the bound scales with measured loss. With tiny
    /// generations (k~1, flush remnants) an uncapped ask of 1-2/gen is
    /// 67-100% overhead and eats the throughput it protects (Build 76
    /// speedtest stall: loss 0%, overhead 67-100%) -- so at low loss the
    /// share stays at the historical 1/4. But a fixed 1/4 share pins the
    /// ask at 1/gen for k=2-3 no matter the loss: at 8.5% inbound loss
    /// (Build 91, jp-cloud-v6, RTT ~270ms) residual loss stayed ~3% and
    /// the download collapsed, while official Go asks RepairsFor's full
    /// answer there (~3-4/gen, relay/calm.go repairsFor for sparse
    /// generations; no share cap) and the server, once asked, stops
    /// applying its sparse-generation firstRepairs=3 default
    /// (link.closeGenLocked) -- asking 1 actively lowered protection.
    /// Share = clamp(12*loss, 1/4, 1): 8.5% loss allows up to the whole
    /// generation (ask 3 at k=3, residual ~0.1%), 2% keeps 1/4, and the
    /// ask never exceeds k, so overhead is bounded by 100% and only
    /// approaches it while generations are tiny *and* loss is high --
    /// exactly when the absolute rate is low and protection matters
    /// most. As throughput recovers generations widen toward fecGen and
    /// the same ask is a far smaller share. Clean path (loss 0 over a
    /// real sample) asks 0 -- official calm semantics for fec-min 0; a
    /// forced floor of 1 only applies while loss is actually measured.
    public static func cappedAsk(r: Int, k: Int, loss rawLoss: Double, symbols: Int, floorR: Int) -> Int {
        let loss = SafeNumeric.ratio(rawLoss)
        if loss <= 0 && symbols >= 64 { return 0 }
        let kk = max(1, k)
        let share = min(1.0, max(0.25, loss * 12.0))
        let shareCap = max(1, Int((Double(kk) * share).rounded(.up)))
        var out = min(max(0, r), shareCap)
        if loss > 0 { out = max(out, min(max(0, floorR), shareCap)) }
        return out
    }

    public static func wilsonUpper(p rawP: Double, n: Int, z: Double = 1.645) -> Double {
        if n <= 0 { return SafeNumeric.ratio(rawP) }
        let p = SafeNumeric.ratio(rawP)
        let nf = Double(min(n, 1_000_000_000))
        let zz = SafeNumeric.clamp(z, min: 0, max: 10, fallback: 1.645)
        let z2 = zz * zz
        let centre = p + z2 / (2 * nf)
        let margin = zz * sqrt(p * (1 - p) / nf + z2 / (4 * nf * nf))
        let out = (centre + margin) / (1 + z2 / nf)
        return out.isFinite ? min(max(out, 0), 1) : 1
    }

    /// Negative-binomial repair count `fec.Enough(loss, clump, k, miss)` (`v313.05` `internal/fec/along.go`).
    /// Returns the smallest `r >= 0` such that the probability of needing more than `r` repairs
    /// to recover `k` sources under loss rate `loss` and burst clumpiness `clump >= 1` is `<= miss`.
    public static func enough(loss rawLoss: Double, clump rawClump: Double, k: Int, miss: Double) -> Int {
        guard k > 0, k <= 65_536, rawLoss.isFinite, rawLoss > 0,
              miss.isFinite, miss > 0, miss < 1.0 else { return 0 }
        let loss = min(max(rawLoss, 0.0), 0.95)
        let clump = SafeNumeric.clamp(rawClump, min: 1, max: 1024, fallback: 1)
        let q = 1.0 - (1.0 - loss) / clump
        guard q > 0.0, q < 1.0 else { return 0 }
        let denom = clump - 1.0 + loss
        guard denom > 0.0 else { return 0 }
        let shape = Double(k) * loss / denom
        let maxR = min(max(k * 6, 512), 65_536)

        // Start in log-space when (1-q)^shape underflows Double, else direct recurrence.
        let logP0 = shape * log1p(-q)
        if logP0 > -700.0 {
            var p = exp(logP0)
            var cdf = p
            if 1.0 - cdf <= miss { return 0 }
            for r in 1...maxR {
                p *= (shape + Double(r - 1)) / Double(r) * q
                cdf += p
                if 1.0 - cdf <= miss {
                    return r
                }
            }
            return maxR
        }
        // Large-shape fallback: log-gamma PMF summation around the mean.
        let lgammaD: (Double) -> Double = Darwin.lgamma
        let lgShape = lgammaD(shape)
        let logQ = log(q)
        var cdf = 0.0
        for r in 0...maxR {
            let lp = lgammaD(shape + Double(r)) - lgammaD(Double(r + 1)) - lgShape + logP0 + Double(r) * logQ
            if lp > -745.0 {
                cdf += exp(lp)
            }
            if 1.0 - cdf <= miss {
                return r
            }
        }
        return maxR
    }
}

// MARK: - Encoder

public final class FECEncoder {
    private struct SealedGen {
        let gen: UInt32
        let src: [Data]
        let e: Int
        var nextR: Int
        let bytes: Int
        let at: ContinuousClock.Instant
    }

    private var gen: UInt32 = 0
    private var cur: [Data] = []
    private var coeffsScratch: [UInt8] = []
    public var mixed: Bool = false

    private var keepGens: Int = 0
    private var keepBytes: Int = 0
    private var keepAge: Duration = .zero
    private var kept: [SealedGen?] = []
    private var keptHead: Int = 0
    private var keptBytes: Int = 0

    public init() {}

    public func setRetention(gens: Int, maxBytes: Int, maxAge: Duration) {
        if gens <= 0 {
            keepGens = 0
            keepBytes = 0
            keepAge = .zero
            kept.removeAll()
            keptHead = 0
            keptBytes = 0
            return
        }
        keepGens = min(gens, 4096)
        keepBytes = min(max(0, maxBytes), 64 * 1024 * 1024)
        keepAge = maxAge < .zero ? .zero : min(maxAge, .seconds(3600))
        trimKept()
    }

    public func expire() { trimKept() }

    public var pending: Int { cur.count }

    public func addSource(_ payload: Data) -> (gen: UInt32, idx: Int) {
        let g = gen
        let idx = cur.count
        // Generation cap: beyond maxGenK the peer rejects the index
        // anyway; the source still travels as a normal frame, it is
        // just not FEC-covered. Oversized payloads are truncated to
        // the symbol ceiling so encodeRepair cannot overrun `e`.
        guard idx < FECConstants.maxGenK else { return (g, idx) }
        if payload.count > FECConstants.maxSymE - FECConstants.symLenHdr {
            cur.append(payload.prefix(FECConstants.maxSymE - FECConstants.symLenHdr))
        } else {
            cur.append(payload)
        }
        return (g, idx)
    }

    public func seal(repairs nRaw: Int) -> (metas: [RepairMeta], coded: [Data]) {
        let k = cur.count
        if k == 0 { return ([], []) }
        let n = min(max(0, nRaw), k + 8)
        let e = min(symbolSize(cur), FECConstants.maxSymE)

        var metas: [RepairMeta] = []
        var coded: [Data] = []
        if n > 0 {
            metas.reserveCapacity(n)
            coded.reserveCapacity(n)
            for r in 0..<n {
                let (m, c) = encodeRepair(gen: gen, r: r, src: cur, e: e)
                metas.append(m)
                coded.append(c)
            }
        }

        if keepGens > 0 {
            var totalBytes = 0
            for s in cur { totalBytes += s.count }
            let sg = SealedGen(gen: gen, src: cur, e: e, nextR: n, bytes: totalBytes, at: .now)
            kept.append(sg)
            keptBytes += totalBytes
            cur = []
            trimKept()
        } else {
            cur.removeAll(keepingCapacity: true)
        }
        gen &+= 1
        return (metas, coded)
    }

    public func keptSourceCount(for gen: UInt32) -> Int? {
        guard let idx = keptIndex(for: gen), let sg = kept[idx] else { return nil }
        return sg.src.count
    }

    public func moreRepairs(gen: UInt32, count nRaw: Int) -> (metas: [RepairMeta], coded: [Data]) {
        trimKept()
        guard let idx = keptIndex(for: gen), var sg = kept[idx] else {
            return ([], [])
        }
        let room = sg.src.count + 8 - sg.nextR
        let n = min(nRaw, room)
        if n <= 0 { return ([], []) }

        var metas: [RepairMeta] = []
        var coded: [Data] = []
        metas.reserveCapacity(n)
        coded.reserveCapacity(n)
        for _ in 0..<n {
            let (m, c) = encodeRepair(gen: sg.gen, r: sg.nextR, src: sg.src, e: sg.e)
            sg.nextR += 1
            metas.append(m)
            coded.append(c)
        }
        kept[idx] = sg
        return (metas, coded)
    }

    private func keptIndex(for gen: UInt32) -> Int? {
        let live = kept.count - keptHead
        guard live > 0, let oldest = kept[keptHead] else { return nil }
        let off = gen &- oldest.gen
        guard off < UInt32(live) else { return nil }
        let idx = keptHead + Int(off)
        guard let sg = kept[idx] else { return nil }
        if keepAge > .zero && (ContinuousClock.now - sg.at) > keepAge {
            return nil
        }
        return idx
    }

    private func trimKept() {
        let now: ContinuousClock.Instant = .now
        var live = kept.count - keptHead
        while live > 0, let sg = kept[keptHead] {
            let tooMany = live > keepGens
            let tooBig = keepBytes > 0 && keptBytes > keepBytes
            let tooOld = keepAge > .zero && (now - sg.at) > keepAge
            if !tooMany && !tooBig && !tooOld { break }
            keptBytes -= sg.bytes
            kept[keptHead] = nil
            keptHead += 1
            live -= 1
        }
        if keptHead > 0 && keptHead >= kept.count - keptHead {
            kept.removeFirst(keptHead)
            keptHead = 0
        }
    }

    private func symbolSize(_ src: [Data]) -> Int {
        var e = 0
        for s in src {
            let l = s.count + FECConstants.symLenHdr
            if l > e { e = l }
        }
        return e
    }

    public static func repairSeed(gen: UInt32, r: Int) -> UInt32 {
        // SplitMix64 finalizer (matching Go `internal/fec/fec.go`): eliminates GF(2)
        // arithmetic-progression linear dependence between consecutive repair seeds.
        var z: UInt64 = (UInt64(gen) << 32) | UInt64(UInt32(truncatingIfNeeded: r))
        z = (z ^ (z >> 33)) &* 0xff51_afd7_ed55_8ccd
        z = (z ^ (z >> 33)) &* 0xc4ce_b9fe_1a85_ec53
        z ^= z >> 33
        return UInt32(truncatingIfNeeded: z)
    }

    /// Zero-copy in-place repair encoding (matching upstream `v300.07` `internal/fec/fec.go:encodeRepairs`):
    /// XORs the 2-byte big-endian length header directly and runs NEON `addMulPtr` straight over each
    /// source payload without allocating or copying into a per-generation scratch buffer.
    private func encodeRepair(
        gen: UInt32,
        r: Int,
        src: [Data],
        e: Int
    ) -> (RepairMeta, Data) {
        let k = src.count
        let seed = Self.repairSeed(gen: gen, r: r)
        var c = Data(count: e)
        GF256.fillCoeffs(into: &coeffsScratch, seed: seed, count: k, mixed: mixed)
        c.withUnsafeMutableBytes { outRaw in
            guard let dstBase = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            let payloadDst = dstBase.advanced(by: FECConstants.symLenHdr)
            var maxPayload = 0
            for i in 0..<k {
                let f = coeffsScratch[i]
                if f == 0 { continue }
                let sLen = min(src[i].count, max(0, e - FECConstants.symLenHdr))
                if sLen > maxPayload { maxPayload = sLen }
                dstBase[0] ^= GF256.mul(f, UInt8(truncatingIfNeeded: sLen >> 8))
                dstBase[1] ^= GF256.mul(f, UInt8(truncatingIfNeeded: sLen))
            }
            if maxPayload > 0 {
                coeffsScratch.withUnsafeBufferPointer { cBuf in
                    if let cPtr = cBuf.baseAddress {
                        GF256.sumAddPtr(dst: payloadDst, dstLen: maxPayload, sources: src[0..<k], coeffs: cPtr)
                    }
                }
            }
        }
        return (RepairMeta(gen: gen, k: UInt16(truncatingIfNeeded: k), e: UInt16(truncatingIfNeeded: e), seed: seed, mixed: mixed, r: r), c)
    }
}

// MARK: - Decoder

public final class FECDecoder {
    private final class GenState {
        var k: Int = 0
        var e: Int = 0
        var known: Bool = false
        var have: [Int: Data] = [:]
        var repairs: [InternalRepairRow] = []
        var repairIDs: Set<UInt32> = []
        var delivered: Set<Int> = []
        var bytesHeld: Int = 0
        var solved: Bool = false
        var recovered: Bool = false
        var solveAttempts: Int = 0
        var lastSolveTotal: Int = -1
        var counted: Bool = false
        var arrived: Int = 0
        var seen: [UInt64] = []
        var nRepairs: Int = 0
        var solvedAt: ContinuousClock.Instant = .now
        var opened: ContinuousClock.Instant
        var last: ContinuousClock.Instant

        init(now: ContinuousClock.Instant) {
            self.opened = now
            self.last = now
        }

        func arrive(_ idx: Int) {
            let w = idx / 64
            while seen.count <= w { seen.append(0) }
            let bit: UInt64 = 1 << UInt64(idx % 64)
            if (seen[w] & bit) == 0 {
                seen[w] |= bit
                arrived += 1
            }
        }

        @discardableResult
        func release() -> Int {
            let freed = bytesHeld
            bytesHeld = 0
            have.removeAll(keepingCapacity: false)
            repairs.removeAll(keepingCapacity: false)
            repairIDs.removeAll(keepingCapacity: false)
            delivered.removeAll(keepingCapacity: false)
            return freed
        }
    }

    private final class RetiredGen {
        var k: Int = 0
        let all: Bool
        var delivered: [UInt64] = []

        init(all: Bool = false) {
            self.all = all
        }

        func take(_ idx: Int) -> Bool {
            if all || idx < 0 || (k > 0 && idx >= k) {
                return false
            }
            let w = idx / 64
            while delivered.count <= w { delivered.append(0) }
            let bit: UInt64 = 1 << UInt64(idx % 64)
            if (delivered[w] & bit) != 0 {
                return false
            }
            delivered[w] |= bit
            return true
        }
    }

    private static let retiredSolved = RetiredGen(all: true)
    /// Official `lateGrace` floor (200ms, `internal/fec/fec.go` v313.91):
    /// how long after a generation was rebuilt its own sources may still
    /// arrive and count as arrived. Raised with RTT (see `setLateGrace`) so
    /// high-RTT paths do not book merely-late sources as line loss, which
    /// pinned measured inbound loss and the repair ask at their caps.
    public static let lateGraceFloor: Duration = .milliseconds(200)
    public static let lateGraceCeiling: Duration = .milliseconds(1000)
    private var lateGrace: Duration = FECDecoder.lateGraceFloor

    /// RTT-adaptive late grace: `clamp(2.5 * RTT, 200ms, 1s)`.
    public func setLateGrace(rttSeconds: Double) {
        guard rttSeconds.isFinite, rttSeconds > 0 else { return }
        let ms = SafeNumeric.clamp(2.5 * rttSeconds * 1000.0, min: 200, max: 1000, fallback: 200)
        lateGrace = .milliseconds(Int(ms))
    }

    public var currentLateGrace: Duration { lateGrace }

    private var gens: [UInt32: GenState] = [:]
    private var order: [UInt32] = []
    private var orderHead: Int = 0
    private var maxGens: Int
    private var maxBytes: Int
    private var heldBytes: Int = 0
    private var maxAge: Duration = .zero
    private let budgetOwner = "fec-\(UUID().uuidString)"

    private var retired: [UInt32: RetiredGen] = [:]
    private var retiredList: [UInt32] = []
    private var retiredHead: Int = 0
    private var newest: UInt32 = 0
    private var seenAny: Bool = false
    private var rebuilt: [GenState?] = []
    private var rebuiltHead: Int = 0

    private struct LossStats {
        var lossExp: Int = 0
        var lossRcv: Int = 0
        var avgK: Double = 0
        var avgK2: Double = 0
    }
    private let lossLock = OSAllocatedUnfairLock(initialState: LossStats())

    public init(maxGens: Int = 64, maxBytes: Int = 4 * 1024 * 1024) {
        self.maxGens = min(max(maxGens, 1), 4096)
        // maxBytes <= 0 historically meant "unlimited"; keep that
        // only as a large finite ceiling so a single generation can
        // never grow without bound (audit M8).
        self.maxBytes = maxBytes > 0 ? min(maxBytes, 256 * 1024 * 1024) : 64 * 1024 * 1024
    }

    public func setRetention(maxGens: Int, maxAge: Duration, maxBytes: Int? = nil) {
        self.maxGens = min(max(maxGens, 1), 4096)
        self.maxAge = maxAge < .zero ? .zero : min(maxAge, .seconds(3600))
        if let mb = maxBytes {
            self.maxBytes = mb > 0 ? min(mb, 256 * 1024 * 1024) : 64 * 1024 * 1024
        }
        retireOld(now: .now)
    }

    public var currentHeldBytes: Int { heldBytes }

    public func expire() {
        let now: ContinuousClock.Instant = .now
        sweep(now: now)
        retireOld(now: now)
    }

    public func newestGen() -> (UInt32, Bool) { (newest, seenAny) }

    public func loss() -> Double {
        lossLock.withLock { st in
            guard st.lossExp > 0 else { return 0 }
            return max(0, 1.0 - Double(st.lossRcv) / Double(st.lossExp))
        }
    }

    public func lossSample() -> (loss: Double, symbols: Int) {
        lossLock.withLock { st in
            guard st.lossExp > 0 else { return (0, 0) }
            let l = max(0, 1.0 - Double(st.lossRcv) / Double(st.lossExp))
            return (l, st.lossExp)
        }
    }

    public func sourceK() -> Double {
        lossLock.withLock { st in
            guard st.avgK > 0 else { return 0 }
            return st.avgK2 / st.avgK
        }
    }

    public func shortfalls(max countMax: Int) -> [FECShortfall] {
        let liveOrder = order.count - orderHead
        guard countMax > 0, liveOrder > 0 else { return [] }
        let now: ContinuousClock.Instant = .now
        var low = newest
        for i in orderHead..<order.count {
            let g = order[i]
            if g < low { low = g }
        }
        let span = UInt32(min(4 * maxGens, 16_384))
        if newest &- low > span {
            low = newest &- span
        }
        var out: [FECShortfall] = []
        var g = low
        while out.count < countMax {
            if let gs = gens[g] {
                if !gs.solved {
                    out.append(FECShortfall(
                        gen: g,
                        have: gs.have.count + gs.repairs.count,
                        k: gs.k,
                        age: durationSeconds(now - gs.opened),
                        idle: durationSeconds(now - gs.last),
                        unseen: false
                    ))
                }
            } else if retired[g] == nil {
                out.append(FECShortfall(gen: g, have: 0, k: 0, age: 0, idle: 0, unseen: true))
            }
            if g == newest { break }
            g &+= 1
        }
        return out
    }

    public func addSource(gen: UInt32, idx: Int, payload: Data) -> [RecoveredSymbol] {
        guard idx >= 0 && idx < FECConstants.maxGenK,
              payload.count <= FECConstants.maxSymE else { return [] }
        let now: ContinuousClock.Instant = .now
        sweep(now: now)
        guard let gs = openGen(gen, now: now) else {
            if let rg = retired[gen], rg.take(idx) {
                return [RecoveredSymbol(gen: gen, idx: idx, payload: payload, reconstructed: false)]
            }
            return []
        }
        if gs.known && idx >= gs.k { return [] }
        if gs.solved {
            gs.arrive(idx)
            return []
        }
        gs.last = now
        var out: [RecoveredSymbol] = []
        if !gs.delivered.contains(idx) {
            gs.arrive(idx)
            let stored = Data(payload)
            // Audit P0-7 (M8): the current generation is not exempt
            // from maxBytes. Deliver the source (it is already
            // here) but only retain it for solving if it fits;
            // retire older generations first to make room.
            if maxBytes > 0 && heldBytes + stored.count > maxBytes {
                retireOld(now: now, protecting: gen)
            }
            if maxBytes <= 0 || heldBytes + stored.count <= maxBytes {
                gs.have[idx] = stored
                gs.bytesHeld += stored.count
                heldBytes += stored.count
            }
            gs.delivered.insert(idx)
            out.append(RecoveredSymbol(gen: gen, idx: idx, payload: stored, reconstructed: false))
        }
        out.append(contentsOf: trySolve(gen: gen, gs: gs, now: now))
        if maxBytes > 0 && heldBytes > maxBytes {
            retireOld(now: now)
        }
        return out
    }

    public func addRepair(_ m: RepairMeta, coded: Data) -> [RecoveredSymbol] {
        let k = Int(m.k)
        let e = Int(m.e)
        guard k > 0, k <= FECConstants.maxGenK, e > 0, e <= FECConstants.maxSymE, coded.count == e else {
            return []
        }
        let now: ContinuousClock.Instant = .now
        sweep(now: now)
        guard let gs = openGen(m.gen, now: now), !gs.solved else { return [] }
        if gs.known && (k != gs.k || e != gs.e) { return [] }
        if gs.repairIDs.contains(m.seed) { return [] }
        if gs.repairs.count >= k + 8 { return [] }
        // Audit M8: reject repairs that would push held bytes past
        // maxBytes (after retiring older generations), including
        // when this is the only live generation.
        if maxBytes > 0 && heldBytes + e > maxBytes {
            retireOld(now: now, protecting: m.gen)
            if heldBytes + e > maxBytes { return [] }
        }

        if !gs.known {
            observeK(k)
        }
        gs.known = true
        gs.k = k
        gs.e = e
        for idx in Array(gs.have.keys) where idx >= k {
            if let removed = gs.have.removeValue(forKey: idx) {
                gs.bytesHeld -= removed.count
                heldBytes -= removed.count
            }
        }
        gs.repairIDs.insert(m.seed)
        let storedCoded = Data(coded)
        gs.repairs.append(InternalRepairRow(seed: m.seed, mixed: m.mixed, coded: storedCoded))
        gs.bytesHeld += storedCoded.count
        heldBytes += storedCoded.count
        gs.last = now
        let out = trySolve(gen: m.gen, gs: gs, now: now)
        if maxBytes > 0 && heldBytes > maxBytes {
            retireOld(now: now)
        }
        return out
    }

    // MARK: - Internal

    private func openGen(_ g: UInt32, now: ContinuousClock.Instant) -> GenState? {
        if let gs = gens[g] { return gs }
        if retired[g] != nil { return nil }
        let gs = GenState(now: now)
        gens[g] = gs
        order.append(g)
        if !seenAny || g > newest {
            newest = g
            seenAny = true
        }
        retireOld(now: now, protecting: g)
        return gs
    }

    private func sweep(now: ContinuousClock.Instant) {
        while rebuiltHead < rebuilt.count, let first = rebuilt[rebuiltHead] {
            if (now - first.solvedAt) < lateGrace { break }
            finalize(first)
            rebuilt[rebuiltHead] = nil
            rebuiltHead += 1
        }
        if rebuiltHead > 0 && rebuiltHead >= rebuilt.count - rebuiltHead {
            rebuilt.removeFirst(rebuiltHead)
            rebuiltHead = 0
        }
    }

    private func finalize(_ gs: GenState) {
        guard !gs.counted else { return }
        gs.counted = true
        if !gs.known {
            lossLock.withLock { st in
                let k = Int(st.avgK + 0.5)
                if k > 0 {
                    let charge = max(k, gs.arrived)
                    st.lossExp += charge
                    st.lossRcv += gs.arrived
                    if st.lossExp > 4096 {
                        st.lossExp /= 2
                        st.lossRcv /= 2
                    }
                }
            }
            return
        }
        lossLock.withLock { st in
            st.lossExp += gs.k
            st.lossRcv += min(gs.arrived, gs.k)
            if st.lossExp > 4096 {
                st.lossExp /= 2
                st.lossRcv /= 2
            }
        }
    }

    private func observeK(_ k: Int) {
        let kf = Double(k)
        lossLock.withLock { st in
            if st.avgK == 0 {
                st.avgK = kf
                st.avgK2 = kf * kf
            } else {
                st.avgK += (kf - st.avgK) / 64.0
                st.avgK2 += (kf * kf - st.avgK2) / 64.0
            }
        }
    }

    private func retireOld(now: ContinuousClock.Instant, protecting: UInt32? = nil) {
        let retiredCap = min(4 * maxGens, 16_384)
        while orderHead < order.count {
            let liveOrder = order.count - orderHead
            let old = order[orderHead]
            if old == protecting { break }
            let gs = gens[old]
            let stale = maxAge > .zero && gs != nil && (now - gs!.opened) > maxAge
            // Audit M8: overBytes no longer requires a second live
            // generation — a single generation may not exceed the cap.
            let overBytes = maxBytes > 0 && heldBytes > maxBytes
            if liveOrder <= maxGens && !stale && !overBytes {
                break
            }
            orderHead += 1
            if let gs {
                finalize(gs)
                heldBytes -= gs.release()
                if heldBytes < 0 { heldBytes = 0 }
                gens.removeValue(forKey: old)
            }
            retired[old] = makeRetired(gs)
            retiredList.append(old)
            while (retiredList.count - retiredHead) > retiredCap {
                let evicted = retiredList[retiredHead]
                retiredHead += 1
                retired.removeValue(forKey: evicted)
            }
        }
        if orderHead > 0 && orderHead >= order.count - orderHead {
            order.removeFirst(orderHead)
            orderHead = 0
        }
        if retiredHead > 0 && retiredHead >= retiredList.count - retiredHead {
            retiredList.removeFirst(retiredHead)
            retiredHead = 0
        }
        NEMemoryBudget.shared.setAccounted(
            category: .fecRepair, owner: budgetOwner, bytes: heldBytes)
    }

    private func makeRetired(_ gs: GenState?) -> RetiredGen {
        guard let gs else { return RetiredGen() }
        if gs.solved { return Self.retiredSolved }
        let rg = RetiredGen()
        if gs.known { rg.k = gs.k }
        for idx in gs.delivered {
            _ = rg.take(idx)
        }
        return rg
    }

    private func trySolve(gen: UInt32, gs: GenState, now: ContinuousClock.Instant) -> [RecoveredSymbol] {
        guard gs.known && !gs.solved else { return [] }
        if gs.have.count >= gs.k {
            gs.solved = true
            finalize(gs)
            heldBytes -= gs.release()
            if heldBytes < 0 { heldBytes = 0 }
            return []
        }
        if gs.have.count + gs.repairs.count < gs.k {
            return []
        }

        // Rank-deficient rows must not trigger a full rebuild on
        // every arrival: only re-solve when the symbol total grew,
        // and cap attempts per generation (audit S11).
        let total = gs.have.count + gs.repairs.count
        guard total != gs.lastSolveTotal, gs.solveAttempts < 64 else { return [] }
        gs.lastSolveTotal = total
        gs.solveAttempts += 1
        var have = [Data?](repeating: nil, count: gs.k)
        for (idx, payload) in gs.have where idx < gs.k {
            have[idx] = payload
        }
        guard let sol = fecRebuildMissing(have: have, repairs: gs.repairs, e: gs.e) else {
            return []
        }

        gs.solved = true
        gs.recovered = true
        gs.nRepairs = gs.repairs.count
        gs.solvedAt = now
        rebuilt.append(gs)

        var out: [RecoveredSymbol] = []
        for idx in 0..<gs.k {
            guard let payload = sol[idx], !gs.delivered.contains(idx) else { continue }
            gs.delivered.insert(idx)
            out.append(RecoveredSymbol(gen: gen, idx: idx, payload: payload, reconstructed: true))
        }
        heldBytes -= gs.release()
        if heldBytes < 0 { heldBytes = 0 }
        return out
    }
}
