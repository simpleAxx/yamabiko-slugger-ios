// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Per-path weather snapshot produced by `FatesEstimator` (`link/fates.go`, v313.05).
public struct WeatherSnapshot: Equatable, Sendable {
    public var loss: Double
    public var clump: Double
    public var full: Bool
    public var samples: Double

    public init(loss: Double = 0, clump: Double = 1.0, full: Bool = false, samples: Double = 0) {
        self.loss = loss
        self.clump = clump
        self.full = full
        self.samples = samples
    }

    /// Lone-packet loss rate `loss / clump`.
    public var lone: Double {
        clump > 0 ? (loss / clump) : loss
    }
}

/// Weather & burst-clumpiness estimator from 128-bit `FieldReport.Came` bitmaps
/// matching `tsubasa/link/fates.go` (`v313.05`).
public final class FatesEstimator {
    public static let ringBits = 32768
    private static let ringWords = ringBits / 64 // 512 UInt64 words = 4 KiB per active path
    private static let keepTauSec: Double = 2.0
    private static let reorderHoldSec: Double = 0.003
    private static let maxGapSec: Double = 0.020
    private static let queueThresholdSec: Double = 0.003
    private static let queueReports = 4

    private struct Tally {
        var n: Double = 0
        var lost: Double = 0
        var holes: Double = 0
        var inHole: Bool = false

        var loss: Double {
            n > 0 ? min(1.0, max(0.0, lost / n)) : 0
        }

        var clump: Double {
            holes > 0 ? max(1.0, lost / holes) : 1.0
        }

        mutating func decay(factor: Double) {
            n *= factor
            lost *= factor
            holes *= factor
        }

        mutating func add(arrived: Bool) {
            n += 1.0
            if !arrived {
                lost += 1.0
                if !inHole {
                    holes += 1.0
                    inHole = true
                }
            } else {
                inHole = false
            }
        }

        mutating func reset() {
            n = 0
            lost = 0
            holes = 0
            inHole = false
        }
    }

    private struct PathFates {
        var rested: [UInt64] = [] // lazily allocated 4 KiB bitring
        var lastSendAt: ContinuousClock.Instant? = nil
        var gapSec: Double = 0.005
        var judged: UInt64 = 0
        var haveJudged: Bool = false
        var all = Tally()
        var after = Tally()
        var decayedAt: ContinuousClock.Instant? = nil
        var queuedStreak: Int = 0
        var activeAt: ContinuousClock.Instant? = nil
    }

    private var paths: [PathFates] = [PathFates](repeating: PathFates(), count: TsubasaCrypto.maxPaths)

    public init() {}

    /// Records a sent wire packet number `number` on `path`, marking it "rested" if sent after a pause > EMA(gap).
    public func onSend(path: UInt8, number: UInt64, now: ContinuousClock.Instant = .now) {
        let idx = Int(path)
        guard idx < paths.count else { return }
        if paths[idx].rested.isEmpty {
            paths[idx].rested = [UInt64](repeating: 0, count: Self.ringWords)
        }
        var isRested = false
        if let prev = paths[idx].lastSendAt {
            let gap = min(max(0.0, durationSeconds(now - prev)), Self.maxGapSec)
            isRested = gap > paths[idx].gapSec
            paths[idx].gapSec += (gap - paths[idx].gapSec) / 32.0
        } else {
            isRested = true
        }
        paths[idx].lastSendAt = now
        let slot = Int(number & UInt64(Self.ringBits - 1))
        let word = slot >> 6
        let bit = UInt64(1) << UInt64(slot & 63)
        if isRested {
            paths[idx].rested[word] |= bit
        } else {
            paths[idx].rested[word] &= ~bit
        }
    }

    /// Evaluates a received `FieldReport` carrying a 128-bit `Came` arrival bitmap for `path`.
    public func onReport(
        path: UInt8,
        highNumber n: UInt64,
        came0: UInt64,
        came1: UInt64,
        queueSeconds: Double,
        now: ContinuousClock.Instant = .now
    ) {
        let idx = Int(path)
        guard idx < paths.count, (came0 != 0 || came1 != 0) else { return }
        paths[idx].activeAt = now

        if queueSeconds >= Self.queueThresholdSec {
            paths[idx].queuedStreak = min(paths[idx].queuedStreak + 1, Self.queueReports + 2)
        } else {
            paths[idx].queuedStreak = 0
        }

        if let prev = paths[idx].decayedAt {
            let dt = durationSeconds(now - prev)
            if dt > 0 {
                let factor = exp(-dt / Self.keepTauSec)
                paths[idx].all.decay(factor: factor)
                paths[idx].after.decay(factor: factor)
            }
        }
        paths[idx].decayedAt = now

        if !paths[idx].haveJudged {
            paths[idx].judged = n >= 127 ? (n - 127) : 0
            paths[idx].haveJudged = true
        }
        let gap = max(paths[idx].gapSec, 0.000_05)
        let holdBack = min(
            UInt64(Self.reorderHoldSec / gap),
            n > paths[idx].judged ? ((n - paths[idx].judged) / 2) : 0,
            64
        )
        let to = n >= holdBack ? (n - holdBack) : 0
        let fromLo = n >= 127 ? (n - 127) : 0
        let start = max(paths[idx].judged &+ 1, fromLo)
        guard to >= start else { return }

        // First scan contiguous holes in this report to detect sudden loss spikes.
        var reportHoles = 0.0
        var reportN = 0.0
        var prevMissing = false
        var num = start
        while num <= to {
            let arrived = Self.cameBit(high: n, target: num, came0: came0, came1: came1)
            reportN += 1.0
            if !arrived {
                if !prevMissing { reportHoles += 1.0 }
                prevMissing = true
            } else {
                prevMissing = false
            }
            num &+= 1
        }
        if paths[idx].all.n >= 16.0 {
            let usualRate = paths[idx].all.holes / paths[idx].all.n
            let usual = usualRate * reportN
            if reportHoles > usual + 4.0 * sqrt(max(usual, 0.0)) + 1.0 {
                paths[idx].all.reset()
                paths[idx].after.reset()
            }
        }

        let hasRing = !paths[idx].rested.isEmpty
        num = start
        while num <= to {
            let arrived = Self.cameBit(high: n, target: num, came0: came0, came1: came1)
            paths[idx].all.add(arrived: arrived)
            if hasRing {
                let slot = Int(num & UInt64(Self.ringBits - 1))
                let isRested = (paths[idx].rested[slot >> 6] & (UInt64(1) << UInt64(slot & 63))) != 0
                if isRested {
                    paths[idx].after.add(arrived: arrived)
                }
            }
            num &+= 1
        }
        paths[idx].judged = to
    }

    /// Computes aggregate weather across active paths with one-sided 95% Wilson upper bound (`z = 1.645`).
    public func weather(activePaths: [UInt8], now: ContinuousClock.Instant = .now) -> WeatherSnapshot {
        var totN = 0.0
        var totLost = 0.0
        var totHoles = 0.0
        var full = false

        let indices: [Int] = activePaths.isEmpty ? [0] : activePaths.map { Int($0) }.filter { $0 < paths.count }
        for idx in indices {
            let pf = paths[idx]
            if let at = pf.activeAt, durationSeconds(now - at) > 10.0 {
                continue
            }
            let useAfter: Bool
            if pf.after.n >= 8.0 && pf.all.n >= 16.0 {
                let allLoss = pf.all.loss
                let se = sqrt(max(0.0, allLoss * (1.0 - allLoss) * pf.after.clump / pf.after.n))
                useAfter = (pf.after.loss + 2.0 * se) < allLoss
            } else {
                useAfter = false
            }
            if useAfter || pf.queuedStreak >= Self.queueReports {
                full = true
            }
            let src = useAfter ? pf.after : pf.all
            totN += src.n
            totLost += src.lost
            totHoles += src.holes
        }

        guard totN > 0 else {
            return WeatherSnapshot(loss: 0, clump: 1.0, full: full, samples: 0)
        }
        let rawLoss = min(1.0, max(0.0, totLost / totN))
        let clump = totHoles > 0 ? max(1.0, totLost / totHoles) : 1.0
        let effN = max(1, Int((totN / clump).rounded()))
        let upper = FECMath.wilsonUpper(p: rawLoss, n: effN, z: 1.645)
        let clampedLoss = min(upper, max(0.10, 1.5 * rawLoss), 0.60)
        return WeatherSnapshot(loss: rawLoss > 0 ? clampedLoss : 0.0, clump: clump, full: full, samples: totN)
    }

    @inline(__always)
    public static func cameBit(high: UInt64, target: UInt64, came0: UInt64, came1: UInt64) -> Bool {
        guard target <= high else { return false }
        let d = high - target
        if d < 64 {
            return (came0 & (UInt64(1) << d)) != 0
        }
        if d < 128 {
            return (came1 & (UInt64(1) << (d - 64))) != 0
        }
        return false
    }
}

/// Per-link `CapAlong` streaming UDP FEC & HARQ coordinator (`link/along.go`, v313.05).
final class AlongLinkState {
    static let reportsEverySec: Double = 0.020 // 20ms
    static let keepForSec: Double = 0.400      // 400ms
    static let soonSec: Double = 0.008         // 8ms fast recovery target
    static let sureSec: Double = 0.040         // 40ms reorder deadline target
    static let coverSec: Double = 0.060        // 60ms repair reach horizon
    static let quietSec: Double = 0.002        // 2ms tail flush delay
    static let laterSec: Double = 0.025        // 25ms delayed burst repair
    static let asksEverySec: Double = 0.012    // 12ms NACK trigger cadence
    static let fewK = 16
    static let readsMax = 32.0
    static let atOnceMax = 16
    static let lotMax = 16
    static let longSpan = 256
    static let harqShare = 0.5
    static let harqBurst = 256.0

    let sent = AlongSent()
    let came = AlongCame()
    let fates = FatesEstimator()

    private var requestedReports = false
    private var credit: Double = 0
    private var share: Double = 0
    private var reads: Double = readsMax
    private var sizedAt: ContinuousClock.Instant? = nil
    private var sizedFor: Int = 0

    private var lastSourceAt: ContinuousClock.Instant? = nil
    private var sendGapSec: Double = 0.002
    private var openRun = false
    private var tailFlushedAt: ContinuousClock.Instant? = nil
    private var burstDueAt: ContinuousClock.Instant? = nil
    private var burstLastNum: UInt64 = 0

    // HARQ responder state (`answerAlong`)
    private var answeredLot: UInt16 = 0
    private var hasAnsweredLot = false
    private var harqTokens: Double = harqBurst

    // HARQ requester state (`askAlong`)
    private var nextLot: UInt16 = 1
    private var askedTo: UInt64 = 0
    private var roundAt: ContinuousClock.Instant? = nil
    private var lastAskAt: ContinuousClock.Instant? = nil
    private var prevLots: [NackEntry] = []
    private var arrivalsSinceAsk: Int = 0
    // Official `lateness` (link/link.go v313.91): most-late of the last two
    // 512-arrival spans; wait is that times 9/8. The old never-decaying
    // lateMax pinned the ask wait at its historical worst forever.
    private var lateMostSec: Double = 0
    private var lateWasSec: Double = 0
    private var lateSpanCount: Int = 0
    private func lateArrived() {
        lateSpanCount += 1
        if lateSpanCount >= 512 {
            lateWasSec = lateMostSec
            lateMostSec = 0
            lateSpanCount = 0
        }
    }
    private var lateWaitSec: Double { max(lateMostSec, lateWasSec) * 9.0 / 8.0 }

    // Counters
    var repairsMade: UInt64 = 0
    var sourcesSent: UInt64 = 0
    var harqAnswered: UInt64 = 0
    var nacksSent: UInt64 = 0

    /// Returns whether `wantReports(20ms)` should be invoked now (true only on first call).
    func markReportsRequested() -> Bool {
        if requestedReports { return false }
        requestedReports = true
        return true
    }

    var hasPendingWork: Bool {
        openRun || burstDueAt != nil || came.lackCount > 0 || !prevLots.isEmpty
    }

    /// Soonest time `flush`/`askLots` can emit something new, mirroring
    /// their gates exactly so the alarm never wakes into a no-op round:
    /// tail flush at `lastSourceAt + wait`, delayed burst at `burstDueAt`,
    /// and a HARQ ask at the later of the 12ms cadence gate and the oldest
    /// missing symbol ageing past the ask wait. `nil` when idle.
    func nextDeadline(now: ContinuousClock.Instant, slowestRTTSeconds: Double) -> ContinuousClock.Instant? {
        var best: ContinuousClock.Instant?
        func consider(_ at: ContinuousClock.Instant?) {
            guard let at else { return }
            if best == nil || at < best! { best = at }
        }
        if openRun, let lastAt = lastSourceAt {
            let waitSec: Double
            if sendGapSec >= Self.soonSec {
                waitSec = Self.quietSec
            } else {
                waitSec = min(max(sendGapSec * 1.25, Self.quietSec), Self.soonSec)
            }
            consider(lastAt + streamDurationFromSeconds(waitSec))
        }
        consider(burstDueAt)
        if came.lackCount > 0 || !prevLots.isEmpty {
            let cadence = lastAskAt.map { $0 + streamDurationFromSeconds(Self.asksEverySec) } ?? now
            let waitSec = max(Self.asksEverySec, lateWaitSec)
            if !prevLots.isEmpty {
                // The repeat lot goes out on cadence alone.
                consider(cadence)
            } else if came.missingLot(
                before: now - streamDurationFromSeconds(waitSec),
                after: askedTo,
                maxCount: Self.lotMax,
                maxSpan: Self.longSpan
            ) != nil {
                consider(cadence)
            } else if let oldest = came.oldestMissingSince,
                      oldest + streamDurationFromSeconds(waitSec) > now {
                // Nothing askable until the oldest lack ages past the wait.
                consider(max(cadence, oldest + streamDurationFromSeconds(waitSec)))
            } else if let roundAt {
                // Everything askable was already asked this round; the next
                // ask is when the round expires and askedTo resets. Naming
                // a past time here would spin the alarm at its 1ms floor
                // for a whole RTT.
                consider(max(cadence, roundAt + streamDurationFromSeconds(slowestRTTSeconds + 0.024)))
            }
            // Otherwise held rows already cover the lack (ask budget <= 0):
            // only an arrival changes that, so no time is named.
        }
        return best
    }

    func encodeSource(
        inner: Data,
        activePaths: [UInt8],
        now: ContinuousClock.Instant
    ) -> (frames: [Data], sourceNum: UInt64) {
        let n = sent.add(inner, now: now)
        sourcesSent &+= 1
        harqTokens = min(Self.harqBurst, harqTokens + Self.harqShare)

        if let prev = lastSourceAt {
            let g = min(max(0.0, durationSeconds(now - prev)), 0.020)
            sendGapSec += (g - sendGapSec) / 8.0
        }
        lastSourceAt = now
        openRun = true
        tailFlushedAt = nil
        burstDueAt = nil

        let run = max(1, sent.since(now - streamDurationFromSeconds(Self.soonSec)))
        sizeIfNeeded(run: run, activePaths: activePaths, now: now)

        var frames: [Data] = [FrameCodec.buildSource(num: UInt32(truncatingIfNeeded: n), inner: inner)]
        credit += share
        while credit >= 1.0 {
            credit -= 1.0
            let k = max(1, sent.since(now - streamDurationFromSeconds(Self.coverSec)))
            if let rep = sent.repair(last: n, k: k, share: share, reads: reads) {
                frames.append(FrameCodec.buildRepair(last: UInt16(truncatingIfNeeded: n), how: rep.how, coded: rep.coded))
                repairsMade &+= 1
            } else {
                break
            }
        }
        return (frames, n)
    }

    func flush(activePaths: [UInt8], now: ContinuousClock.Instant) -> [Data] {
        var out: [Data] = []
        if openRun, let lastAt = lastSourceAt, let lastN = sent.lastAdded {
            let waitSec: Double
            if sendGapSec >= Self.soonSec {
                waitSec = Self.quietSec
            } else {
                waitSec = min(max(sendGapSec * 1.25, Self.quietSec), Self.soonSec)
            }
            if durationSeconds(now - lastAt) >= waitSec {
                openRun = false
                tailFlushedAt = now
                let w = fates.weather(activePaths: activePaths, now: now)
                if w.loss > 0 {
                    // Official `flushAlong` (link/along.go v313.91): emit the
                    // largest single-horizon deficit, not the sum over
                    // horizons (the sum multiplied tail repairs several-fold).
                    let horizonK = max(1, sent.since(lastAt - streamDurationFromSeconds(Self.soonSec)))
                    var n = 0
                    var j = 1
                    while j <= horizonK {
                        let miss = min(0.002 * Double(j), 0.01)
                        let need = FECMath.enough(loss: w.loss, clump: w.clump, k: j, miss: miss)
                        n = max(n, min(need, Self.atOnceMax))
                        j += 1 + j / 4
                    }
                    let coverK = max(1, sent.since(now - streamDurationFromSeconds(Self.coverSec)))
                    let flushShare = share + Double(n) / Double(coverK)
                    for _ in 0..<n {
                        if let rep = sent.repair(last: lastN, k: coverK, share: flushShare, reads: reads) {
                            out.append(FrameCodec.buildRepair(last: UInt16(truncatingIfNeeded: lastN), how: rep.how, coded: rep.coded))
                            repairsMade &+= 1
                        } else {
                            break
                        }
                    }
                    if FECMath.enough(loss: w.loss, clump: w.clump, k: 1, miss: 0.002) > 0 {
                        burstDueAt = lastAt + streamDurationFromSeconds(Self.laterSec)
                        burstLastNum = lastN
                    }
                }
            }
        }

        if let bDue = burstDueAt, now >= bDue {
            burstDueAt = nil
            let k = max(1, sent.since(now - streamDurationFromSeconds(Self.coverSec)))
            if let rep = sent.repair(last: burstLastNum, k: k, share: max(share, 0.25), reads: reads) {
                out.append(FrameCodec.buildRepair(last: UInt16(truncatingIfNeeded: burstLastNum), how: rep.how, coded: rep.coded))
                repairsMade &+= 1
            }
        }

        sent.forget(now: now)
        came.giveUp(before: now - streamDurationFromSeconds(Self.keepForSec))
        return out
    }

    func onSource(num: UInt32, inner: Data, now: ContinuousClock.Instant) -> (deliver: [Data], recovered: [Data]) {
        arrivalsSinceAsk += 1
        lateArrived()
        let res = came.source(n: num, payload: inner, now: now)
        if res.late > .zero {
            lateMostSec = max(lateMostSec, durationSeconds(res.late))
        }
        let deliver = res.first ? [inner] : []
        return (deliver, res.recovered)
    }

    func onRepair(last: UInt16, how: UInt16, coded: Data, now: ContinuousClock.Instant) -> [Data] {
        arrivalsSinceAsk += 1
        lateArrived()
        return came.repair(last: last, how: how, coded: coded, now: now)
    }

    /// Generates `CapAlong` lot-format NACK entries (repeating previous lot list once for 2x reliability).
    func askLots(slowestRTTSeconds: Double, now: ContinuousClock.Instant) -> [NackEntry] {
        came.giveUp(before: now - streamDurationFromSeconds(Self.keepForSec))
        if let last = lastAskAt, durationSeconds(now - last) < Self.asksEverySec {
            return []
        }
        if let rAt = roundAt, durationSeconds(now - rAt) > slowestRTTSeconds + 0.024 {
            askedTo = 0
            roundAt = nil
        }

        let waitSec = max(Self.asksEverySec, lateWaitSec)
        let cutoff = now - streamDurationFromSeconds(waitSec)
        let cap = max(Self.lotMax, arrivalsSinceAsk)

        var fresh: [NackEntry] = []
        var totalRequested = 0
        var cursor = askedTo
        while totalRequested < cap,
              let lot = came.missingLot(before: cutoff, after: cursor, maxCount: min(Self.lotMax, cap - totalRequested), maxSpan: Self.longSpan)
        {
            let lotID = nextLot
            nextLot &+= 1
            if nextLot == 0 { nextLot = 1 }
            let genField = (UInt32(lotID) << 16) | UInt32(lot.askedTo & 0xFFFF)
            fresh.append(NackEntry(
                gen: genField,
                have: UInt16(min(lot.span, Self.longSpan)),
                tryNum: UInt8(min(lot.count, Self.lotMax))
            ))
            cursor = lot.askedTo
            totalRequested += lot.count
        }

        let combined = prevLots + fresh
        if combined.isEmpty {
            return []
        }
        if !fresh.isEmpty {
            askedTo = cursor
            if roundAt == nil { roundAt = now }
            arrivalsSinceAsk = 0
        }
        prevLots = fresh
        lastAskAt = now
        nacksSent &+= UInt64(fresh.count)
        return combined
    }

    /// Answers incoming `CapAlong` lot-format `TypeNack (0x0D)` entries using HARQ token budget.
    func answerLots(_ entries: [NackEntry], activePaths: [UInt8], now: ContinuousClock.Instant) -> [Data] {
        guard let newest = sent.lastAdded else { return [] }
        let w = fates.weather(activePaths: activePaths, now: now)
        var out: [Data] = []
        for e in entries {
            let lot = UInt16(truncatingIfNeeded: e.gen >> 16)
            if hasAnsweredLot && Int16(bitPattern: lot &- answeredLot) <= 0 {
                continue
            }
            let last16 = UInt16(truncatingIfNeeded: e.gen & 0xFFFF)
            let span = max(1, min(Int(e.have), Self.longSpan))
            let missing = max(1, min(Int(e.tryNum), Self.lotMax))

            let diff = Int16(bitPattern: last16 &- UInt16(truncatingIfNeeded: newest))
            let targetLast = UInt64(bitPattern: Int64(bitPattern: newest) &+ Int64(diff))
            guard targetLast <= newest else { continue }

            let extra = FECMath.enough(loss: w.lone, clump: 1.0, k: missing, miss: 0.05)
            let want = min(missing + extra, Int(harqTokens))
            guard want > 0 else { break }

            hasAnsweredLot = true
            answeredLot = lot
            for _ in 0..<want {
                if let rep = sent.repair(last: targetLast, k: span, share: Double(want) / Double(span), reads: Self.readsMax) {
                    out.append(FrameCodec.buildRepair(last: last16, how: rep.how, coded: rep.coded))
                    harqTokens -= 1.0
                    harqAnswered &+= 1
                    repairsMade &+= 1
                } else {
                    break
                }
            }
        }
        return out
    }

    private func sizeIfNeeded(run: Int, activePaths: [UInt8], now: ContinuousClock.Instant) {
        if let sAt = sizedAt, durationSeconds(now - sAt) < 0.001, run < sizedFor + max(1, sizedFor / 8) {
            return
        }
        sizedAt = now
        sizedFor = run
        let w = fates.weather(activePaths: activePaths, now: now)
        if w.loss <= 0 {
            share = 0
            reads = Self.readsMax
            return
        }
        let sureRun = max(run, sent.since(now - streamDurationFromSeconds(Self.sureSec)))
        let rSoon = FECMath.enough(loss: w.loss, clump: w.clump, k: run, miss: min(0.002 * Double(run), 0.02))
        let rSure = FECMath.enough(loss: w.loss, clump: w.clump, k: sureRun, miss: min(0.0001 * Double(sureRun), 0.001))
        var s = max(Double(rSoon) / Double(max(1, run)), Double(rSure) / Double(max(1, sureRun)))
        if run > Self.fewK && !w.full {
            let rFew = FECMath.enough(loss: w.lone, clump: 1.0, k: Self.fewK, miss: 0.01)
            s = max(s, Double(rFew) / Double(Self.fewK))
        }
        let cap = max(1.0, 16.0 / Double(max(1, run)), 2.0 * w.loss / max(0.05, 1.0 - w.loss))
        share = min(s, cap)
        reads = min(Self.readsMax, 100_000.0 * Self.soonSec / Double(max(1, run)))
    }
}
