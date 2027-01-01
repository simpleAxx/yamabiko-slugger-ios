// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Interleaved streaming UDP FEC (`CapAlong`, bit 17) bit-exact with `tsubasa/internal/fec/along.go` (`v313.05`).
public enum AlongHow {
    public static let newest = 32
    public static let maxV = 63
    public static let maxThin = 7
    public static let maxSeedID = 127

    /// Reach (source window size) encoded in `v = how >> 10` (`0..63`).
    @inline(__always)
    public static func reach(v: Int) -> Int {
        guard v >= 0 && v <= maxV else { return 0 }
        if v < 16 { return v }
        return (8 + (v & 7)) << ((v >> 3) - 1)
    }

    @inline(__always)
    public static func reach(how: UInt16) -> Int {
        reach(v: Int(how >> 10))
    }

    @inline(__always)
    public static func thin(how: UInt16) -> Int {
        Int((how >> 7) & 0x07)
    }

    @inline(__always)
    public static func seedID(how: UInt16) -> Int {
        Int(how & 0x7F)
    }

    @inline(__always)
    public static func make(v: Int, thin: Int, seedID: Int) -> UInt16 {
        (UInt16(v & 0x3F) << 10) | (UInt16(thin & 0x07) << 7) | UInt16(seedID & 0x7F)
    }

    /// Largest `v` (`0..63`) whose `reach(v) <= k`.
    public static func vFor(k: Int) -> Int {
        if k <= 0 { return 0 }
        if k < 16 { return k }
        var best = 16
        for v in 16...maxV {
            if reach(v: v) <= k {
                best = v
            } else {
                break
            }
        }
        return best
    }

    /// Chooses `how` covering up to `k` sources while capping per-source read load under `reads`.
    public static func howFor(k: Int, share: Double, reads: Double, seedID: Int) -> UInt16 {
        let v = vFor(k: k)
        let r = reach(v: v)
        var t = 0
        if r > newest && share > 0 && reads > 0 {
            let near = newest
            while t < maxThin {
                let far = (r - near) >> t
                if Double(near + far) * share <= reads {
                    break
                }
                t += 1
            }
        }
        return make(v: v, thin: t, seedID: seedID)
    }
}

/// Deterministic source-offset & GF(256) coefficient picker matching `internal/fec/along.go:picks.pick`.
public struct AlongPicks: Sendable {
    public private(set) var back: [Int] = []
    public private(set) var coeffs: [UInt8] = []
    private var buf: [UInt8] = []

    public init() {}

    /// Populates `back` (newest-first offsets from `last`) and `coeffs` (`back.count` non-zero GF(256) bytes).
    @discardableResult
    public mutating func pick(how: UInt16, last: UInt16) -> Int {
        let r = AlongHow.reach(how: how)
        back.removeAll(keepingCapacity: true)
        coeffs.removeAll(keepingCapacity: true)
        guard r > 0 else { return 0 }

        let t = AlongHow.thin(how: how)
        let near = min(r, AlongHow.newest)
        let far = (r - near) >> t
        let n = near + far

        let seed = FECEncoder.repairSeed(gen: UInt32(last), r: Int(how))
        GF256.fillCoeffs(into: &buf, seed: seed, count: n + far, mixed: true)

        back.reserveCapacity(n)
        coeffs.reserveCapacity(n)
        for i in 0..<near {
            back.append(i)
            coeffs.append(buf[i])
        }
        let shift = 8 - t
        for i in 0..<far {
            let which = Int(buf[n + i])
            let b = near + (i << t) + (which >> shift)
            back.append(b)
            coeffs.append(buf[near + i])
        }
        return n
    }
}

/// Sender sliding ring of source inner frames for `CapAlong` streaming UDP FEC (`fec.Sent`).
public final class AlongSent {
    #if os(iOS)
    public static let keepMost = 2048
    #else
    public static let keepMost = 4096
    #endif
    public static let keepStart = 64
    public static let keepForSeconds: Double = 0.400

    private struct Slot {
        var n: UInt64 = 0
        var has: Bool = false
        var at: ContinuousClock.Instant = .now
        var data: Data = Data()
    }

    private var ring: [Slot] = []
    private var nextNum: UInt64 = 0
    private var haveCount: Int = 0
    private var lastRepairN: UInt64 = UInt64.max
    private var seedID: Int = 0
    private var lastAddAt: ContinuousClock.Instant? = nil
    private var picks = AlongPicks()

    public init() {}

    public var count: Int { haveCount }
    public var lastAdded: UInt64? { nextNum > 0 ? (nextNum - 1) : nil }
    public var lastActivity: ContinuousClock.Instant? { lastAddAt }

    /// Appends one source inner frame and returns its monotonically increasing 64-bit source number.
    @discardableResult
    public func add(_ payload: Data, now: ContinuousClock.Instant = .now) -> UInt64 {
        let n = nextNum
        nextNum &+= 1
        lastAddAt = now

        if ring.isEmpty {
            ring = [Slot](repeating: Slot(), count: Self.keepStart)
        } else {
            let idx = Int(n & UInt64(ring.count - 1))
            if ring[idx].has && durationSeconds(now - ring[idx].at) < Self.keepForSeconds && ring.count < Self.keepMost {
                grow()
            }
        }
        let idx = Int(n & UInt64(ring.count - 1))
        if !ring[idx].has {
            haveCount += 1
        }
        ring[idx] = Slot(n: n, has: true, at: now, data: payload.prefix(65_535))
        return n
    }

    /// Number of retained sources sent at or after `cutoff`.
    public func since(_ cutoff: ContinuousClock.Instant) -> Int {
        guard !ring.isEmpty, nextNum > 0 else { return 0 }
        let mask = UInt64(ring.count - 1)
        let cap = min(ring.count, Int(min(nextNum, UInt64(ring.count))))
        var c = 0
        for back in 0..<cap {
            let n = nextNum &- 1 &- UInt64(back)
            let sl = ring[Int(n & mask)]
            if !sl.has || sl.n != n || sl.at < cutoff {
                break
            }
            c += 1
        }
        return c
    }

    /// Emits one streaming repair covering up to `k` sources ending at `last`.
    public func repair(last: UInt64, k rawK: Int, share: Double, reads: Double) -> (how: UInt16, coded: Data)? {
        guard !ring.isEmpty, rawK > 0 else { return nil }
        let mask = UInt64(ring.count - 1)
        // Determine how many contiguous sources ending at `last` are actually held in the ring.
        let maxAvail = min(rawK, ring.count, Int(min(last &+ 1, UInt64(ring.count))))
        var avail = 0
        while avail < maxAvail {
            let n = last &- UInt64(avail)
            let sl = ring[Int(n & mask)]
            if !sl.has || sl.n != n { break }
            avail += 1
        }
        guard avail > 0 else { return nil }

        if last != lastRepairN {
            lastRepairN = last
            seedID = 0
        }
        let how = AlongHow.howFor(k: avail, share: share, reads: reads, seedID: seedID)
        seedID = (seedID + 1) & AlongHow.maxSeedID

        let last16 = UInt16(truncatingIfNeeded: last)
        let pickedCount = picks.pick(how: how, last: last16)
        guard pickedCount > 0 else { return nil }

        var srcs: [Data] = []
        var cs: [UInt8] = []
        srcs.reserveCapacity(pickedCount)
        cs.reserveCapacity(pickedCount)
        var maxInner = 0
        var h0: UInt8 = 0
        var h1: UInt8 = 0

        for j in 0..<pickedCount {
            let b = picks.back[j]
            guard UInt64(b) <= last else { return nil }
            let n = last &- UInt64(b)
            let sl = ring[Int(n & mask)]
            guard sl.has && sl.n == n else { return nil }
            let c = picks.coeffs[j]
            let sLen = sl.data.count
            if sLen > maxInner { maxInner = sLen }
            h0 ^= GF256.mul(c, UInt8(truncatingIfNeeded: sLen >> 8))
            h1 ^= GF256.mul(c, UInt8(truncatingIfNeeded: sLen))
            srcs.append(sl.data)
            cs.append(c)
        }

        var out = Data(count: FECConstants.symLenHdr + maxInner)
        out.withUnsafeMutableBytes { outRaw in
            guard let dstBase = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dstBase[0] = h0
            dstBase[1] = h1
            if maxInner > 0 {
                cs.withUnsafeBufferPointer { cBuf in
                    if let cPtr = cBuf.baseAddress {
                        GF256.sumAddPtr(
                            dst: dstBase.advanced(by: FECConstants.symLenHdr),
                            dstLen: maxInner,
                            sources: srcs[0..<srcs.count],
                            coeffs: cPtr
                        )
                    }
                }
            }
        }
        return (how, out)
    }

    /// Drops retained source ring after idle timeout (`alongKeep = 400ms`).
    public func forget(now: ContinuousClock.Instant = .now) {
        guard !ring.isEmpty, let last = lastAddAt else { return }
        if durationSeconds(now - last) >= Self.keepForSeconds {
            ring.removeAll(keepingCapacity: false)
            haveCount = 0
        }
    }

    private func grow() {
        let newLen = min(ring.count * 2, Self.keepMost)
        var next = [Slot](repeating: Slot(), count: newLen)
        let mask = UInt64(newLen - 1)
        for sl in ring where sl.has {
            next[Int(sl.n & mask)] = sl
        }
        ring = next
    }
}

/// Receiver sliding ring + on-the-fly Gauss-Jordan RREF solver for `CapAlong` streaming UDP FEC (`fec.Came`).
public final class AlongCame {
    #if os(iOS)
    public static let keepMost = 2048
    #else
    public static let keepMost = 4096
    #endif
    public static let keepStart = 64
    public static let keepForSeconds: Double = 0.400
    public static let lackMost = 512

    private struct Slot {
        var n: UInt64 = 0
        var has: Bool = false
        var at: ContinuousClock.Instant = .now
        var data: Data = Data()
    }

    private struct Lacking {
        let n: UInt64
        let since: ContinuousClock.Instant
    }

    private struct Row {
        var of: [UInt64]   // sorted ascending missing source numbers
        var c: [UInt8]     // GF(256) coefficients, with c[0] == 1 once reduced
        var b: [UInt8]     // [u16 BE len | inner payload], length-prefixed symbol RHS
    }

    private static let initialBase: UInt64 = 1 << 24

    private var ring: [Slot] = []
    private var top: UInt64 = (1 << 24) - 1
    private var low: UInt64 = 1 << 24
    private var started: Bool = false
    private var lack: [Lacking] = []
    private var rows: [Row] = []
    private var picks = AlongPicks()

    public init() {}

    public var lackCount: Int { lack.count }
    public var activeRowCount: Int { rows.count }
    public var oldestMissingSince: ContinuousClock.Instant? { lack.first?.since }

    /// Sequence unwrapping nearest to `top` for `bits`-wide wrapped numbers (24 for `TypeSource`, 16 for `TypeRepair`).
    @inline(__always)
    public func near(_ n: UInt32, bits: Int) -> UInt64 {
        let shift = 32 - bits
        let diff = Int32(bitPattern: (n &- UInt32(truncatingIfNeeded: top)) << shift) >> shift
        return UInt64(bitPattern: Int64(bitPattern: top) &+ Int64(diff))
    }

    /// Feeds an arriving `TypeSource (0x17)` frame.
    /// Returns any additional inner frames recovered via back-substitution, whether this source
    /// was new (`first`), and how long it had been missing (`late`).
    public func source(
        n rawN: UInt32,
        payload: Data,
        now: ContinuousClock.Instant = .now
    ) -> (recovered: [Data], first: Bool, late: Duration) {
        guard payload.count <= 65_535 else { return ([], false, .zero) }
        let at: UInt64
        if !started {
            started = true
            let candidate = Self.initialBase | UInt64(rawN & 0x00FF_FFFF)
            if candidate > top &+ UInt64(Self.lackMost) {
                // Mid-stream join: start cleanly at `candidate` without fabricating >512 holes.
                top = candidate &- 1
                low = candidate
            }
            at = near(rawN, bits: 24)
        } else {
            at = near(rawN, bits: 24)
        }

        if at > top {
            upTo(at, now: now)
            // `at` itself arrived, so remove it from `lack` (it was the last element added by upTo, or don't add it).
            if let last = lack.last, last.n == at {
                lack.removeLast()
            }
            store(n: at, payload: payload, now: now)
            return ([], true, .zero)
        }

        if let existing = slotFor(at), existing.has {
            return ([], false, .zero)
        }

        let lackedIdx = lackIndex(of: at)
        if at < low || lackedIdx == nil {
            // Already settled or evicted; deliver directly without solving.
            store(n: at, payload: payload, now: now)
            return ([], true, .zero)
        }

        let late = now - lack[lackedIdx!].since
        lack.remove(at: lackedIdx!)
        store(n: at, payload: payload, now: now)

        // Substitute `at` out of every active linear equation containing it.
        var loose: [Row] = []
        var kept: [Row] = []
        kept.reserveCapacity(rows.count)
        for var r in rows {
            if let pos = binarySearch(r.of, target: at) {
                let coef = r.c[pos]
                subtractSymbol(rhs: &r.b, inner: payload, coeff: coef)
                r.of.remove(at: pos)
                r.c.remove(at: pos)
                if r.of.isEmpty {
                    continue
                }
                if pos == 0 {
                    loose.append(r)
                } else {
                    kept.append(r)
                }
            } else {
                kept.append(r)
            }
        }
        rows = kept
        for r in loose {
            put(r)
        }
        let recs = found(now: now)
        return (recs, true, late)
    }

    /// Feeds an arriving `TypeRepair (0x18)` frame and returns all newly recovered inner frames.
    public func repair(
        last: UInt16,
        how: UInt16,
        coded: Data,
        now: ContinuousClock.Instant = .now
    ) -> [Data] {
        let k = AlongHow.reach(how: how)
        guard k >= 1, coded.count >= FECConstants.symLenHdr, coded.count <= 65_537,
              rows.count < 1024 else { return [] }
        let end = near(UInt32(last), bits: 16)
        guard end <= top &+ UInt64(Self.lackMost) else { return [] }
        if !started {
            started = true
        }
        if end > top {
            upTo(end, now: now)
        }

        // Fast exit if no lacking entry lies in [end + 1 - k .. end].
        let windowStart = end &+ 1 >= UInt64(k) ? (end &+ 1 &- UInt64(k)) : 0
        var hasLackInWindow = false
        for l in lack {
            if l.n > end { break }
            if l.n >= windowStart {
                hasLackInWindow = true
                break
            }
        }
        guard hasLackInWindow else { return [] }

        let pickedCount = picks.pick(how: how, last: last)
        guard pickedCount > 0 else { return [] }

        var unknownOf: [UInt64] = []
        var unknownC: [UInt8] = []
        var knownData: [Data] = []
        var knownC: [UInt8] = []

        for j in 0..<pickedCount {
            let b = picks.back[j]
            guard UInt64(b) <= end else { return [] }
            let n = end &- UInt64(b)
            let coef = picks.coeffs[j]
            if let sl = slotFor(n), sl.has {
                knownData.append(sl.data)
                knownC.append(coef)
            } else {
                // If already settled (n < low) or evicted while missing, this equation is unsolvable.
                guard n >= low, lackIndex(of: n) != nil else {
                    return []
                }
                unknownOf.append(n)
                unknownC.append(coef)
            }
        }
        guard !unknownOf.isEmpty else { return [] }

        // Reverse unknowns so `of` is strictly ascending (picks iterates newest-first).
        unknownOf.reverse()
        unknownC.reverse()

        var rhs = Array(coded)
        if !knownData.isEmpty {
            subtractSymbolsBatch(rhs: &rhs, inners: knownData, coeffs: knownC)
        }

        put(Row(of: unknownOf, c: unknownC, b: rhs))
        return found(now: now)
    }

    /// Settles anything missing longer than `before` (e.g. `now - 400ms`).
    public func giveUp(before cutoff: ContinuousClock.Instant) {
        var dropTo: UInt64 = low
        for l in lack {
            if l.since < cutoff {
                dropTo = l.n &+ 1
            } else {
                break
            }
        }
        if dropTo > low {
            settle(to: dropTo)
        }
    }

    /// Collects the next NACK lot of missing sources older than `before` with `n > after`.
    /// Returns `(askedTo, span, count)` where `span <= maxSpan (256)` and `count <= maxCount (16)`.
    ///
    /// Like official Go `Came.Wanted`, the count is capped at how short the
    /// receiver actually is: `lack.count - rows.count`, minus the entries
    /// already asked for (`n <= after`). Each held equation row already
    /// covers one missing source once the rest arrive, so asking for the
    /// full missing count on top of held rows over-asks — the peer then
    /// sends repairs beyond need (Build 94 log: egress repairs > sources
    /// by 1.5x), burning its HARQ token budget and amplifying bursts.
    public func missingLot(
        before cutoff: ContinuousClock.Instant,
        after: UInt64,
        maxCount: Int = 16,
        maxSpan: Int = 256
    ) -> (askedTo: UInt64, span: Int, count: Int)? {
        let maxCount = min(max(maxCount, 0), 512)
        let maxSpan = min(max(maxSpan, 1), 4096)
        guard maxCount > 0 else { return nil }
        var firstMissing: UInt64 = 0
        var lastMissing: UInt64 = 0
        var cnt = 0
        var alreadyAsked = 0
        for l in lack {
            if l.n <= after {
                alreadyAsked += 1
                continue
            }
            if l.since > cutoff { break }
            // Shortfall budget, recomputed as alreadyAsked settles: held
            // rows cover part of the lack, so only ask for the remainder.
            let budget = min(maxCount, lack.count - rows.count - alreadyAsked)
            if budget <= 0 { return nil }
            if cnt == 0 {
                firstMissing = l.n
                lastMissing = l.n
                cnt = 1
            } else {
                if l.n &- firstMissing >= UInt64(maxSpan) || cnt >= budget {
                    break
                }
                lastMissing = l.n
                cnt += 1
            }
        }
        guard cnt > 0 else { return nil }
        return (lastMissing, Int(lastMissing &- firstMissing) + 1, cnt)
    }

    // MARK: - Internal Ring & On-the-Fly Gauss-Jordan RREF

    private func upTo(_ target: UInt64, now: ContinuousClock.Instant) {
        guard target > top else { return }
        if target &- top > UInt64(Self.lackMost) {
            settle(to: target &- UInt64(Self.lackMost) &+ 1)
            top = target &- UInt64(Self.lackMost)
        }
        var n = top &+ 1
        while n <= target {
            lack.append(Lacking(n: n, since: now))
            n &+= 1
        }
        top = target
        if lack.count > Self.lackMost {
            let cut = lack[lack.count - Self.lackMost].n
            settle(to: cut)
        }
    }

    private func settle(to target: UInt64) {
        guard target > low else { return }
        low = target
        while let first = lack.first, first.n < low {
            lack.removeFirst()
        }
        rows.removeAll { r in
            guard let pivot = r.of.first else { return true }
            return pivot < low
        }
    }

    private func slotFor(_ n: UInt64) -> Slot? {
        guard !ring.isEmpty else { return nil }
        let sl = ring[Int(n & UInt64(ring.count - 1))]
        return (sl.has && sl.n == n) ? sl : nil
    }

    private func store(n: UInt64, payload: Data, now: ContinuousClock.Instant) {
        if ring.isEmpty {
            ring = [Slot](repeating: Slot(), count: Self.keepStart)
        } else {
            let idx = Int(n & UInt64(ring.count - 1))
            if ring[idx].has && ring[idx].n != n && durationSeconds(now - ring[idx].at) < Self.keepForSeconds && ring.count < Self.keepMost {
                grow()
            }
        }
        let idx = Int(n & UInt64(ring.count - 1))
        ring[idx] = Slot(n: n, has: true, at: now, data: payload)
    }

    private func grow() {
        let newLen = min(ring.count * 2, Self.keepMost)
        var next = [Slot](repeating: Slot(), count: newLen)
        let mask = UInt64(newLen - 1)
        for sl in ring where sl.has {
            next[Int(sl.n & mask)] = sl
        }
        ring = next
    }

    private func lackIndex(of n: UInt64) -> Int? {
        var lo = 0
        var hi = lack.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if lack[mid].n < n {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return (lo < lack.count && lack[lo].n == n) ? lo : nil
    }

    private func binarySearch(_ arr: [UInt64], target: UInt64) -> Int? {
        var lo = 0
        var hi = arr.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if arr[mid] < target {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return (lo < arr.count && arr[lo] == target) ? lo : nil
    }

    /// Inserts equation `row` maintaining reduced row-echelon invariant:
    /// every row `o` in `rows` has unique leading unknown `o.of[0]` with `o.c[0] == 1`,
    /// and no other row contains `o.of[0]`.
    private func put(_ initial: Row) {
        var r = initial
        guard !r.of.isEmpty else { return }

        // 1. Eliminate every existing pivot present in `r`.
        for o in rows {
            guard let piv = o.of.first else { continue }
            if let pos = binarySearch(r.of, target: piv) {
                let f = r.c[pos]
                eliminateRow(&r, using: o, factor: f)
                if r.of.isEmpty { return }
            }
        }

        // 2. Normalize `r` so `r.c[0] == 1`.
        let leadCoef = r.c[0]
        if leadCoef == 0 { return }
        if leadCoef != 1 {
            let inv = GF256.inv(leadCoef)
            for i in 0..<r.c.count {
                r.c[i] = GF256.mul(r.c[i], inv)
            }
            GF256.scale(&r.b, c: inv)
        }

        // 3. Back-eliminate `r.of[0]` from every existing row containing it.
        let newPiv = r.of[0]
        for i in 0..<rows.count {
            if let pos = binarySearch(rows[i].of, target: newPiv) {
                let f = rows[i].c[pos]
                eliminateRow(&rows[i], using: r, factor: f)
            }
        }
        rows.append(r)
    }

    private func eliminateRow(_ dst: inout Row, using src: Row, factor f: UInt8) {
        guard f != 0 else { return }
        if dst.b.count < src.b.count {
            dst.b.append(contentsOf: repeatElement(UInt8(0), count: src.b.count - dst.b.count))
        }
        GF256.addMul(dst: &dst.b, src: src.b, c: f)

        // Merge sorted sparse coefficient vectors: dst += f * src
        var newOf: [UInt64] = []
        var newC: [UInt8] = []
        newOf.reserveCapacity(dst.of.count + src.of.count)
        newC.reserveCapacity(dst.of.count + src.of.count)
        var i = 0
        var j = 0
        while i < dst.of.count && j < src.of.count {
            let di = dst.of[i]
            let sj = src.of[j]
            if di < sj {
                newOf.append(di)
                newC.append(dst.c[i])
                i += 1
            } else if sj < di {
                let v = GF256.mul(src.c[j], f)
                if v != 0 {
                    newOf.append(sj)
                    newC.append(v)
                }
                j += 1
            } else {
                let v = dst.c[i] ^ GF256.mul(src.c[j], f)
                if v != 0 {
                    newOf.append(di)
                    newC.append(v)
                }
                i += 1
                j += 1
            }
        }
        while i < dst.of.count {
            newOf.append(dst.of[i])
            newC.append(dst.c[i])
            i += 1
        }
        while j < src.of.count {
            let v = GF256.mul(src.c[j], f)
            if v != 0 {
                newOf.append(src.of[j])
                newC.append(v)
            }
            j += 1
        }
        dst.of = newOf
        dst.c = newC
    }

    private func found(now: ContinuousClock.Instant) -> [Data] {
        var solved: [(n: UInt64, data: Data)] = []
        var remain: [Row] = []
        remain.reserveCapacity(rows.count)
        for r in rows {
            if r.of.count == 1 {
                if r.b.count >= FECConstants.symLenHdr {
                    let l = (Int(r.b[0]) << 8) | Int(r.b[1])
                    if l + FECConstants.symLenHdr <= r.b.count {
                        let inner = Data(r.b[FECConstants.symLenHdr..<(FECConstants.symLenHdr + l)])
                        solved.append((r.of[0], inner))
                    }
                }
            } else if !r.of.isEmpty {
                remain.append(r)
            }
        }
        rows = remain
        guard !solved.isEmpty else { return [] }
        solved.sort { $0.n < $1.n }
        var out: [Data] = []
        out.reserveCapacity(solved.count)
        for item in solved {
            store(n: item.n, payload: item.data, now: now)
            if let idx = lackIndex(of: item.n) {
                lack.remove(at: idx)
            }
            out.append(item.data)
        }
        return out
    }

    private func subtractSymbol(rhs: inout [UInt8], inner: Data, coeff c: UInt8) {
        guard c != 0 else { return }
        let sLen = inner.count
        let need = FECConstants.symLenHdr + sLen
        if rhs.count < need {
            rhs.append(contentsOf: repeatElement(UInt8(0), count: need - rhs.count))
        }
        rhs[0] ^= GF256.mul(c, UInt8(truncatingIfNeeded: sLen >> 8))
        rhs[1] ^= GF256.mul(c, UInt8(truncatingIfNeeded: sLen))
        if sLen > 0 {
            rhs.withUnsafeMutableBufferPointer { rBuf in
                inner.withUnsafeBytes { sRaw in
                    guard let d = rBuf.baseAddress, let s = sRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                    GF256.addMulPtr(dst: d.advanced(by: FECConstants.symLenHdr), src: s, len: sLen, c: c)
                }
            }
        }
    }

    private func subtractSymbolsBatch(rhs: inout [UInt8], inners: [Data], coeffs: [UInt8]) {
        var maxPayload = 0
        for i in 0..<inners.count {
            let c = coeffs[i]
            if c == 0 { continue }
            let sLen = inners[i].count
            if sLen > maxPayload { maxPayload = sLen }
            rhs[0] ^= GF256.mul(c, UInt8(truncatingIfNeeded: sLen >> 8))
            rhs[1] ^= GF256.mul(c, UInt8(truncatingIfNeeded: sLen))
        }
        let need = FECConstants.symLenHdr + maxPayload
        if rhs.count < need {
            rhs.append(contentsOf: repeatElement(UInt8(0), count: need - rhs.count))
        }
        if maxPayload > 0 {
            rhs.withUnsafeMutableBufferPointer { rBuf in
                coeffs.withUnsafeBufferPointer { cBuf in
                    guard let d = rBuf.baseAddress, let cPtr = cBuf.baseAddress else { return }
                    GF256.sumAddPtr(
                        dst: d.advanced(by: FECConstants.symLenHdr),
                        dstLen: maxPayload,
                        sources: inners[0..<inners.count],
                        coeffs: cPtr
                    )
                }
            }
        }
    }
}
