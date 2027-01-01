// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation

// MARK: - Stripe Erasure Coding, LossShare & Receiver Store (`tsubasa/internal/stream/stripe.go` v310.29)

enum StreamStripeConstants {
    static let stripeMin = 64
    static let stripeMax = 256
    static let maxStripeSpan: UInt64 = 4 * 256 // 1024
    static let stripeQuietSec: Double = 0.002
    static let briefSpanSec: Double = 0.008
    static let datagramLifeSec: Double = 1.0
    static let spellSpanSec: Double = 10.0
    static let bulk: Double = 0.5
    static let sure: Double = 0.97
    static let doubt: Double = 1.0 - 0.97
    static let smallBytes = 512
    static let certain: Double = 0.999
    static let maxLoss: Double = 0.8
    static let reportRepeat = 3
    static let reportMost = 16
    static let markDelaySec: Double = 1.0
    static let lossSpan = 512
    static let lossRecent = 64
    static let lossHint = 64
    /// Packets the rate control always lets be on their way (official
    /// `atOnce`): a waited-for answer no longer than this passes a full
    /// window, and a sooner stripe of at most this many is made certain.
    static let atOnce = 4
}

/// Sooner/beside classification of what a stream sends next (official
/// `Conn.fill` + `Conn.waited`): a stream that has sent less than half as
/// much lately as the busiest goes sooner; if somebody waits for it — no
/// more than one round trip's worth (`worth`, the path's BDP) sent since
/// the far end last spoke on it — it goes beside a download, in a stripe
/// of its own (the brief kind on the wire, `BMEMBER`), so a small answer
/// lost beside a download does not wait for the download stripe's last
/// packet and its many repairs. Only where the peer reads 312: the brief
/// stripe kind is a 312 form.
enum StreamSoonerBeside {
    static func classify(
        lately: UInt64, busiest: UInt64, answer: UInt64, worth: UInt64, reads312: Bool
    ) -> (sooner: Bool, beside: Bool) {
        let sooner = lately &* 2 < busiest
        let beside = sooner && reads312 && answer < worth
        return (sooner, beside)
    }

    /// Official `Conn.waits`: the next stream's remainder is all there, a
    /// few packets, and of a stream that sent less than half the busiest.
    static func waits(lately: UInt64, busiest: UInt64, remaining: UInt64, maxPacket: Int) -> Bool {
        lately &* 2 < busiest
            && remaining <= UInt64(StreamStripeConstants.atOnce * max(0, maxPacket))
    }
}

// MARK: - Adaptive 512/64 Loss Share Estimator (with Exact Binomial Step-Change Reset)

struct StreamLossShare {
    var share: Double = 0
    var seen: Int = 0
    private var recent: UInt64 = 0
    private var filled: Int = 0
    private var settle: Int = 0

    init(share: Double = 0, seen: Int = 0) {
        self.share = share
        self.seen = seen
    }

    mutating func fates(n: Int, lost: Int) {
        guard n > 0 else { return }
        for i in 0..<n {
            fate(lost: lost > 0 && ((i + 1) * lost) / n > (i * lost) / n)
        }
    }

    mutating func fate(lost: Bool) {
        let x = lost ? 1.0 : 0.0
        if seen < StreamStripeConstants.lossSpan {
            seen += 1
        }
        share += (x - share) / Double(seen)
        recent = (recent << 1) | (lost ? 1 : 0)
        if filled < StreamStripeConstants.lossRecent {
            filled += 1
        }
        if filled < StreamStripeConstants.lossRecent {
            return
        }
        let k = recent.nonzeroBitCount
        if settle > 0 {
            settle -= 1
            if settle == 0 {
                share = Double(k) / Double(StreamStripeConstants.lossRecent)
                seen = StreamStripeConstants.lossRecent
            }
            return
        }
        if seen <= StreamStripeConstants.lossRecent {
            return
        }
        let edge = 1.0 / Double(StreamStripeConstants.lossSpan)
        let p = min(max(share, edge), 1.0 - edge)
        if CCChance.tooFew(n: StreamStripeConstants.lossRecent, k: k, q: p)
            || CCChance.tooMany(n: StreamStripeConstants.lossRecent, k: k, q: p)
        {
            share = Double(k) / Double(StreamStripeConstants.lossRecent)
            seen = StreamStripeConstants.lossRecent
            settle = StreamStripeConstants.lossRecent
        }
    }

    mutating func remember(_ loss: Double) {
        if loss > 0 && seen == 0 {
            share = min(loss, 1.0)
            seen = StreamStripeConstants.lossHint
        }
    }

    func sized(margin: Bool) -> Double {
        var p = share
        if margin && seen > 0 && p > 0 && p < 1.0 {
            p += (p * (1.0 - p) / Double(seen)).squareRoot()
        }
        return min(p, StreamStripeConstants.maxLoss)
    }
}

// MARK: - Binomial Coverage Probability (`covered` & `binomRow`)

enum StreamStripeMath {
    /// Probability that a stripe short of `need` symbols (`cut` symbols per packet: `2` for halves, `1` for uncut)
    /// receives enough symbols from `reps` repairs in flight and `srcs` source packets in flight.
    static func covered(p: Double, need: Int, srcs: Int, reps: Int, cut: Int = 2) -> Double {
        if need <= 0 && srcs == 0 {
            return 1.0
        }
        if p <= 0.0 {
            return reps >= need ? 1.0 : 0.0
        }
        if p >= 1.0 || reps < need {
            return 0.0
        }
        // v313.05 O(n) fast path when `cut == 1` (uncut packets): need >= need + srcs arrivals out of reps + srcs.
        if cut == 1 && srcs > 0 {
            let needTotal = need + srcs
            if needTotal <= 0 { return 1.0 }
            let nTotal = reps + srcs
            if needTotal > nTotal { return 0.0 }
            let row = binomRow(n: nTotal, q: 1.0 - p)
            var sum = 0.0
            for j in needTotal...nTotal {
                sum += row[j]
            }
            return min(1.0, sum)
        }
        var atLeast = binomRow(n: reps, q: 1.0 - p)
        var sum = 0.0
        for m in stride(from: reps, through: 0, by: -1) {
            sum += atLeast[m]
            atLeast[m] = sum
        }
        @inline(__always)
        func at(_ m: Int) -> Double {
            if m <= 0 { return 1.0 }
            if m > reps { return 0.0 }
            return atLeast[m]
        }
        if srcs == 0 {
            return at(need)
        }
        var chance = 0.0
        let srcLost = binomRow(n: srcs, q: p)
        for (y, py) in srcLost.enumerated() where py > 0 {
            chance += py * at(need + cut * y)
        }
        return chance
    }

    /// Spell-aware coverage probability (`brief.go:coveredSpells`, v312.25).
    static func coveredSpells(p: Double, q: Double, cut: Int, need: Int, srcs: Int, reps: Int) -> Double {
        if need > 0 || q <= 0 {
            return covered(p: q, need: need, srcs: srcs, reps: reps, cut: cut)
        }
        return 1.0 - (p / q) * (1.0 - covered(p: q, need: 0, srcs: srcs, reps: reps, cut: cut))
    }

    static func binomRow(n: Int, q: Double) -> [Double] {
        if n == 0 { return [1.0] }
        if q <= 0.0 {
            var row = [Double](repeating: 0, count: n + 1)
            row[0] = 1.0
            return row
        }
        if q >= 1.0 {
            var row = [Double](repeating: 0, count: n + 1)
            row[n] = 1.0
            return row
        }
        return CCChance.binomRow(n: n, q: q)
    }
}

// MARK: - Receiver Watermark Store & Unfinished Stripe Sets

struct StreamRecvSlot {
    var got: Bool = false
    var bytes: Data? = nil
    var first: UInt64 = 0
    var index: Int = 0
}

/// Flat-slot receiver store. Unlike upstream's block table there is no signed block
/// index to overflow (v314.03 `stripe.go:block` unsigned-offset fix): every offset is
/// `pn - base` in `UInt64`, range-checked against `maxSpan`/the live slot count before
/// any `Int` conversion, so extreme packet numbers up to `lastNumber` are safe.
struct StreamRecvStore {
    private(set) var base: UInt64 = 0
    let maxSpan: UInt64
    private var slots: [StreamRecvSlot] = []
    private var slotsHead: Int = 0
    private(set) var held: Int = 0

    var trackedCount: Int { slots.count - slotsHead }

    init(maxSpan: Int) {
        self.maxSpan = UInt64(max(1024, maxSpan))
    }

    mutating func advance(_ w: UInt64) {
        guard w > base else { return }
        let avail = UInt64(slots.count - slotsHead)
        let n = Int(min(w - base, avail))
        for k in 0..<n {
            if let b = slots[slotsHead + k].bytes {
                held -= b.count
            }
            slots[slotsHead + k] = StreamRecvSlot()
        }
        slotsHead += n
        if slotsHead == slots.count {
            slots.removeAll(keepingCapacity: true)
            slotsHead = 0
        } else if slotsHead >= 1024 && slotsHead >= slots.count - slotsHead {
            slots.removeFirst(slotsHead)
            slotsHead = 0
        }
        base = w
    }

    @inline(__always)
    func got(_ pn: UInt64) -> Bool {
        if pn < base { return true }
        let off = pn - base
        let avail = UInt64(slots.count - slotsHead)
        return off < avail && slots[slotsHead + Int(off)].got
    }

    mutating func put(pn: UInt64, bytes: Data?, first: UInt64, index: Int) -> Bool {
        if pn < base {
            return true
        }
        let off = pn - base
        if off >= maxSpan {
            return false
        }
        let i = Int(off)
        while (slots.count - slotsHead) <= i {
            slots.append(StreamRecvSlot())
        }
        if !slots[slotsHead + i].got {
            slots[slotsHead + i] = StreamRecvSlot(got: true, bytes: bytes, first: first, index: index)
            if let b = bytes {
                held += b.count
            }
        }
        return true
    }

    @inline(__always)
    func slot(_ pn: UInt64) -> StreamRecvSlot? {
        if pn < base { return nil }
        let off = pn - base
        let avail = UInt64(slots.count - slotsHead)
        guard off < avail else { return nil }
        return slots[slotsHead + Int(off)]
    }

    mutating func releaseStripeBytes(first: UInt64, span: UInt64) {
        let startPN = max(first, base)
        let endPN = first &+ span
        guard startPN <= endPN else { return }
        let avail = UInt64(slots.count - slotsHead)
        var pn = startPN
        while pn <= endPN {
            let off = pn - base
            if off >= avail { break }
            let idx = slotsHead + Int(off)
            if slots[idx].first == first, let b = slots[idx].bytes {
                held -= b.count
                slots[idx].bytes = nil
            }
            pn &+= 1
        }
    }
}

struct StreamRecvRepair {
    let seed: UInt32
    let coded: Data
}

final class StreamRecvSet {
    let first: UInt64
    var span: UInt64 = 0
    /// Upstream v314.03 (PR #91/#92): packet number of the last member taken at the
    /// frontier, and `first` of the next stripe of the same kind once it has begun
    /// (`0` while unknown). Together they bound the range `setBare` may release.
    var last: UInt64 = 0
    var end: UInt64 = 0
    var k: Int = 0
    var e: Int = 0
    var got: Int = 0
    var next: Int = 0
    var path: UInt8 = 0
    var whole: Bool = false
    /// Kept bytes already released by `setBare`; never re-checked or re-freed.
    var bare: Bool = false
    var brief: Bool = false
    var uncut: Bool = false
    var repairs: [StreamRecvRepair] = []

    init(first: UInt64) {
        self.first = first
    }

    /// Whether `setBare` may release this stripe's kept bytes (see `StreamConn.setBare`).
    /// The `sl.first != first` leg is the PR #91 duplicate-copy guard: an own packet in
    /// `last+1..<end` arrived as a copy and proves nothing about the places before it.
    func bareReady(in store: StreamRecvStore) -> Bool {
        guard end > 0, !bare, !whole, got >= next else { return false }
        if last &+ 1 < end {
            var pn = last &+ 1
            while pn < end {
                guard let sl = store.slot(pn), sl.got, sl.first != first else {
                    return false
                }
                pn &+= 1
            }
        }
        return true
    }
}

/// Long-window exponentially decayed loss tracker (`spells` in `brief.go`, v312.25).
struct StreamSpells {
    private var n: Double = 0
    private var lost: Double = 0
    private var at: ContinuousClock.Instant? = nil

    mutating func add(n dn: Double, lost dl: Double, now: ContinuousClock.Instant) {
        if let prev = at {
            let dt = durationSeconds(now - prev)
            if dt > 0 {
                let k = exp(-dt / StreamStripeConstants.spellSpanSec)
                n *= k
                lost *= k
            }
        }
        n += dn
        lost += dl
        at = now
    }

    func share() -> Double {
        guard n > 0 else { return 0 }
        return min(lost / n, StreamStripeConstants.maxLoss)
    }
}

/// Adaptive post-rest burst pacer (`haste` in `third_party/tsubasa/internal/stream/haste.go`, v312.25).
struct StreamHaste {
    static let firstBurst = 256 << 10
    static let hasteMore = 1.25
    static let hasteWhole = 1.0 / 1.25
    static let hastePackets = 10
    static let hasteBrief = 32
    static let hasteBursts = 16

    struct Fared {
        let speed: Double
        let lost: Double
        let bytes: Int
    }

    var rate: Double = 0
    var held: Bool = false
    var after: Int = 0
    var well: Int = 0
    var ill: Int = 0
    var again: Double = 0
    var past: [Fared] = []

    var on: Bool = false
    var over: Bool = false
    var more: Bool = false
    var pace: Double = 0
    var at: ContinuousClock.Instant = .now
    var last: ContinuousClock.Instant = .now
    var n: Int = 0
    var bytes: Int = 0
    var trail: Int = 0
    var behind: Int = 0
    var told: Int = 0
    var gone: Double = 0
    var queueNs: Int64 = -1

    mutating func begin(rate curRate: Double, first: Double, now: ContinuousClock.Instant) {
        on = true
        over = false
        more = false
        at = now
        last = now
        n = 0
        bytes = 0
        trail = 0
        behind = 0
        told = 0
        gone = 0
        queueNs = -1

        pace = rate
        if rate == 0 {
            pace = max(curRate, first)
        } else if again > 0 {
            pace = again
            more = true
        } else if !held {
            pace = max(curRate, CCRate.bbrHighGain * rate)
            more = true
        } else if well >= after {
            pace = Self.hasteMore * rate
            more = true
        }
    }

    mutating func sent(size: Int, data: Bool, now: ContinuousClock.Instant) {
        trail += 1
        behind += size
        if data {
            n += trail
            bytes += behind
            last = now
            trail = 0
            behind = 0
        }
    }

    mutating func fates(n dn: Int, lost: Int, view v: CCView) {
        guard on, told < n, dn > 0 else { return }
        if queueNs < 0 {
            queueNs = v.queueNs
        }
        let of = min(dn, n - told)
        told += of
        gone += Double(lost) * Double(of) / Double(dn)
        judge(view: v)
    }

    mutating func end(view v: CCView) {
        if on && !over {
            over = true
            judge(view: v)
        }
    }

    private mutating func judge(view v: CCView) {
        guard on && over && told >= n else { return }
        on = false
        let cameBytes = Double(bytes) * (Double(n) - gone) / Double(max(n, 1))
        guard cameBytes >= Double(Self.hastePackets * v.mss), pace > 0 else { return }

        let wallSec = max(0.0, durationSeconds(last - at))
        let pacedSec = Double(bytes) / pace
        let tookSec = max(wallSec, pacedSec)
        guard tookSec > 0 else { return }
        let went = Double(bytes) / tookSec
        let share = gone / Double(max(n, 1))
        let ownLoss = own(speed: went, share: share)
        past.append(Fared(speed: went, lost: share, bytes: bytes))
        if past.count > Self.hasteBursts {
            past.removeFirst()
        }
        let rawGrewSec = Double(max(0, v.queueNs - queueNs)) * 1e-9
        let grewSec = rawGrewSec < max(0.001, tookSec / 4.0) ? 0.0 : rawGrewSec
        let through = min((1.0 - share) / (1.0 - min(ownLoss, StreamStripeConstants.maxLoss)), 1.0) * (tookSec / (tookSec + grewSec))
        let came = max(went * through, v.bandwidth)
        let whole = through >= Self.hasteWhole
        let brief = v.srttSeconds > 0 && tookSec < v.srttSeconds / Double(Self.hasteBrief)
        if whole && went < Self.hasteWhole * pace {
            return
        }
        if whole {
            ill = 0
        } else {
            ill += 1
        }
        if !held && whole {
            again = 0
            if !brief {
                rate = came
            } else if rate == 0 {
                rate = came / CCRate.bbrHighGain
            }
        } else if !held && ill < 2 {
            again = pace
        } else if !held {
            held = true
            after = 1
            set(rate: came)
        } else if more && whole && came > rate * (1.0 + Self.hasteMore) / 2.0 {
            after = 1
            set(rate: came)
        } else if more {
            after = min(2 * after, 64)
            well = 0
            ill = 0
        } else if ill > 2 || (ill > 1 && well == 0) {
            set(rate: came)
        } else if whole && !brief {
            well += 1
        }
    }

    private mutating func set(rate newRate: Double) {
        rate = newRate
        again = 0
        well = 0
        ill = 0
    }

    private func own(speed: Double, share: Double) -> Double {
        var slower = 1.0
        var faster = 1.0
        for b in past {
            if b.speed * Self.hasteMore <= speed {
                slower = min(slower, b.lost)
            } else if b.speed >= speed * Self.hasteMore && b.bytes >= bytes {
                faster = min(faster, b.lost)
            }
        }
        if faster < 1.0 && share >= Self.hasteWhole * faster {
            return share
        }
        return slower < 1.0 ? slower : 0.0
    }
}

/// Multi-path stream lane scoreboard & shared-bottleneck covariance detector
/// (`lane.go`): which paths help the main one, which are being tried for
/// that, and how far one that has come to share the main path's queue gives
/// way (`yields`). `helps` is persistent state, not re-chosen per turn: a
/// path earns it by being heard on a line of its own (`beside`) or by a
/// trial, and loses it only when it gives way all the way for a whole gain
/// cycle (`pinned`) or its flow is exchanged (`laneGone` in StreamConn).
final class StreamLane {
    static let outsKept = 128
    static let outsFew = 4
    static let outsEveryNs: Int64 = 4_000_000_000 / Int64(outsKept)
    /// Official `tryTrip`: the shortest round trip a few tens of reports
    /// tell of. Also the floor in `beside`'s seen threshold.
    static let tryTripSec: Double = 0.020
    /// Official `tryShare`: of the main path's rate, what a trial is sent.
    static let tryShare: Double = 0.25
    /// Official `yieldsMost`: a helping path that shares the main queue
    /// gives way to at most this share of its rate, never to nothing.
    static let yieldsMost: Double = 1.0 / 16.0
    /// Official `cc.FullRounds` / `cc.CycleRounds`.
    static let fullRounds: Double = 3
    static let cycleRounds: Double = 8
    /// Official `cc.StartGain` (`bbrHighGain`).
    static let startGain: Double = 2.885

    struct OutSample {
        var atNs: Int64 = 0
        var outNs: Int64 = 0
    }

    let id: UInt8
    var here: Bool = false
    var path: PathEstimator? = nil
    var pv = CCView()
    var changes: UInt64 = 0
    var fated: UInt64 = 0
    var lostSeen: UInt64 = 0
    var nextSend: ContinuousClock.Instant = .now
    var loss = StreamLossShare()
    var spells = StreamSpells()
    var haste = StreamHaste()

    var outs = [OutSample](repeating: OutSample(), count: StreamLane.outsKept)
    var outN: Int = 0
    var seenShared: Bool = false
    var alikeShared: Bool = false

    /// It takes from the end of the line beside the main path (`widen`).
    var helps: Bool = false
    /// Since when it has given way all the way (`yields` at the floor).
    var pinnedAt: ContinuousClock.Instant? = nil
    /// When it may be tried for helping again, and how long it was not to
    /// be (official `tryAt`/`tryIn`: 10s, doubling to 10min, in `noHelp`).
    var tryAt: ContinuousClock.Instant? = nil
    var tryInSec: Double = 0
    /// Less to send than fills the path, as its account was last told.
    var limited: Bool = false
    /// When the pacing last held back what there was to send on it.
    var heldAt: ContinuousClock.Instant? = nil
    /// Shortest queue seen on it within the last round trip (official
    /// `View.Stood`, which the Swift account does not expose: tracked here
    /// from `queueNs` samples at each look, reset once a round trip old).
    var stoodNs: Int64 = 0
    var stoodAt: ContinuousClock.Instant? = nil
    /// When the first of what is on its way went, and when a report last
    /// advanced `delivered` (official `View.Since`/`Heard`, approximated
    /// from in-flight/delivered changes at each look).
    var sinceAt: ContinuousClock.Instant? = nil
    var heardAt: ContinuousClock.Instant? = nil
    var lastDelivered: UInt64 = 0

    init(id: UInt8) {
        self.id = id
    }

    /// The tunnel no longer has it (official `laneGone` state reset):
    /// the next flow under its number is another.
    func openReset() {
        path = nil
        outN = 0
        seenShared = false
        alikeShared = false
        helps = false
        pinnedAt = nil
        tryAt = nil
        tryInSec = 0
        sinceAt = nil
        heardAt = nil
        stoodAt = nil
    }

    /// Official `View.Steady`: rate finding is done and its queue is gone
    /// (`mode == probeBW` in the Go account).
    var steady: Bool { pv.mode == "probe-bw" }

    func recordOut(everyNs: Int64) -> Bool {
        guard here, pv.outKnown else { return false }
        if outN > 0 {
            let last = outs[(outN + Self.outsKept - 1) % Self.outsKept].atNs
            if pv.atNs < last {
                outN = 0
            } else if pv.atNs - last < everyNs {
                return false
            }
        }
        outs[outN % Self.outsKept] = OutSample(atNs: pv.atNs, outNs: pv.outNs)
        outN += 1
        return true
    }

    /// Folds the account as it stands into `stoodNs`/`sinceAt`/`heardAt`.
    func noteAccount(now: ContinuousClock.Instant) {
        if pv.delivered != lastDelivered {
            lastDelivered = pv.delivered
            heardAt = now
        }
        if pv.inFlight <= 0 {
            sinceAt = nil
        } else if sinceAt == nil {
            sinceAt = now
        }
        let srtt = pv.srttSeconds
        if let at = stoodAt, srtt <= 0 || durationSeconds(now - at) <= srtt {
            stoodNs = min(stoodNs, pv.queueNs)
        } else {
            stoodNs = pv.queueNs
            stoodAt = now
        }
    }

    /// Evaluates queue covariance against `main`: `alike == true` indicates a shared bottleneck.
    func beside(main: StreamLane) -> (seen: Bool, alike: Bool) {
        guard self !== main, here, main.here else { return (false, false) }
        var n = 0.0, x = 0.0, y = 0.0, xx = 0.0, yy = 0.0, xy = 0.0
        var j = main.outN - 2
        let minMain = max(main.outN - Self.outsKept, 0)
        let minSelf = max(outN - Self.outsKept, 0)
        var i = outN - 1
        while i >= minSelf {
            let o = outs[i % Self.outsKept]
            while j >= minMain && main.outs[j % Self.outsKept].atNs > o.atNs {
                j -= 1
            }
            if j < minMain { break }
            let from = main.outs[j % Self.outsKept]
            let to = main.outs[(j + 1) % Self.outsKept]
            if to.atNs >= o.atNs && to.atNs > from.atNs {
                let frac = Double(o.atNs - from.atNs) / Double(to.atNs - from.atNs)
                let interpOut = Double(from.outNs) + Double(to.outNs - from.outNs) * frac
                let a = (interpOut - Double(main.pv.outNs)) * 1e-9
                let b = Double(o.outNs - pv.outNs) * 1e-9
                n += 1; x += a; y += b; xx += a * a; yy += b * b; xy += a * b
            }
            i -= 1
        }
        guard n >= Double(Self.outsFew) else { return (false, false) }
        xx = xx / n - (x / n) * (x / n)
        yy = yy / n - (y / n) * (y / n)
        xy = xy / n - (x / n) * (y / n)
        let refTrip = max(main.pv.minRTTSeconds, Self.tryTripSec)
        return (sqrt(max(0, xx)) > refTrip * Self.tryShare / 2.0, 4.0 * xy > xx + yy)
    }

    // MARK: - bring / done (official `lane.bring`/`surely`/`done`/`word`)

    /// What the path carries, bytes/s: seen to, and no less than the first
    /// window each round trip. The Swift account exposes no `First`; the
    /// window stands in for it before a rate is known.
    func rate() -> Double {
        let rtt = pv.srttSeconds > 0 ? pv.srttSeconds : 0.300
        return max(pv.bandwidth, Double(max(0, pv.window)) / rtt)
    }

    func takes(size: Int) -> Double {
        let r = rate()
        return r > 0 ? Double(size) / r : 0
    }

    /// How long until word of the first of what is on its way is due, and
    /// how overdue silence is beyond round-trip variation (official
    /// `word`): a path that has died is left within a round trip or two.
    func word(now: ContinuousClock.Instant) -> (due: Double, late: Double) {
        guard let since = sinceAt else { return (0, 0) }
        let due = durationSeconds(since - now) + pv.srttSeconds
        let heardAge = heardAt.map { durationSeconds(now - $0) } ?? 0
        let late = max(min(-due, heardAge) - max(4 * pv.rttVarSeconds, pv.srttSeconds / 4), 0)
        return (max(due, 0), late)
    }

    /// Seconds from now until `size` more bytes handed to the path are at
    /// the far end: pacing/queue wait, its own time, the way out, and the
    /// round trip its loss costs. Compared between paths only.
    func bring(size: Int, windows: Int, now: ContinuousClock.Instant) -> Double {
        let (wordDue, late) = word(now: now)
        var wait = max(durationSeconds(nextSend - now),
                       Double(pv.outNs - pv.outLeastNs) * 1e-9, late)
        if pv.window > 0 && pv.inFlight + size > windows * pv.window {
            wait = max(wait, wordDue)
        }
        return wait + takes(size: size)
            + Double(pv.outLeastNs) * 1e-9
            + loss.share * pv.srttSeconds
    }

    /// `bring` for all that is known: while its rate is still to be found,
    /// what it cannot have carried since the last report may be queued.
    func surely(size: Int, windows: Int, now: ContinuousClock.Instant) -> Double {
        var t = bring(size: size, windows: windows, now: now)
        if !pv.filled, let since = sinceAt {
            t += max(takes(size: pv.inFlight) - durationSeconds(now - since), 0)
        }
        return t
    }

    /// How long the path is about sending `size` bytes more, if it does as
    /// well as it may: at its rate, or while that is still to be found at
    /// the pace it goes at now for a round trip, faster in each after.
    func done(size: Int) -> Double {
        if pv.filled || pv.srttSeconds <= 0 || pv.pacing <= 0 {
            return takes(size: size)
        }
        var left = Double(size)
        var pace = pv.pacing
        var t = 0.0
        let trip = pv.srttSeconds
        while left > pace * trip {
            left -= pace * trip
            t += trip
            pace *= Self.startGain
        }
        return t + left / pace
    }

    // MARK: - yields / shared (official `Conn.yields`/`shared`)

    /// The queue this path has in common with the main one, ns: as much of
    /// what stood on each all through its last round trip as is more than
    /// they differ by, beyond what the rate control keeps there. Zero
    /// unless `beside` hears them waiting in one line.
    func sharedNs(main: StreamLane) -> Int64 {
        guard alikeShared else { return 0 }
        let its = stoodNs
        let mains = main.stoodNs
        return min(its, mains) - abs(its - mains) - pv.keepNs
    }

    /// The share of its rate a helping path is sent at: all of it, but for
    /// one that helps while as long a queue stands on it as on the main
    /// path — they wait in one line then, and it gives way, all the way
    /// (to `yieldsMost`) if the queue is what a rate probe makes.
    /// share = min(max(1 - 4*shared/(minRTT+1ns), 1/16), 1).
    func yieldsShare(main: StreamLane?) -> Double {
        guard helps, let main, self !== main else { return 1 }
        let shared = Double(sharedNs(main: main))
        return min(max(1 - 4 * shared / Double(pv.minRTTNs + 1), Self.yieldsMost), 1)
    }

    // MARK: - pacing (official `lane.paced`/`waits`)

    /// Has the next packet wait until `size` bytes have gone at `rate`.
    func paced(size: Int, rate: Double, now: ContinuousClock.Instant) {
        guard rate > 0, size > 0 else { return }
        let floor = now - .milliseconds(2)
        if nextSend < floor { nextSend = floor }
        nextSend = nextSend + streamDurationFromSeconds(Double(size) / rate)
    }

    /// Sends nothing for `seconds` (a pinned help's shared queue, waited
    /// out by the main path in `widen`).
    func waits(seconds: Double, now: ContinuousClock.Instant) {
        if nextSend < now { nextSend = now }
        nextSend = nextSend + streamDurationFromSeconds(max(0, seconds))
    }

    /// Estimated delivery completion time for one additional packet on
    /// this lane, at `share` of its pacing rate (yields / trial cap).
    func etaSeconds(now: ContinuousClock.Instant, packetBytes: Int, share: Double = 1) -> Double {
        let wait = max(0.0, durationSeconds(nextSend - now))
        let rtt = pv.srttSeconds > 0 ? pv.srttSeconds : 0.100
        let queue = pv.queueSeconds
        let rate = (pv.pacing > 0 ? pv.pacing : 1_000_000.0) * max(share, 0.0001)
        return wait + rtt / 2.0 + queue + Double(packetBytes) / rate
    }
}

/// Per-lane quiet/certify state (official `lane.quietDue/quietHeld/
/// quietDone` + `Conn.certify`, kept per path here so one lane's stop
/// neither closes another lane's open stripe nor certifies its stripes).
struct StreamLaneQuiet {
    var due: ContinuousClock.Instant? = nil
    var held: Bool = false
    var done: Bool = false
    var certify: Bool = false

    /// Notes the sender stopped on this lane: nothing more to send, or
    /// with `held` the window holds back what it has. Returns false when
    /// the stop is already acted on or the lane has no stripes.
    @discardableResult
    mutating func note(now: ContinuousClock.Instant, held: Bool, hasStripes: Bool) -> Bool {
        if done || !hasStripes { return false }
        if due == nil {
            due = now + streamDurationFromSeconds(StreamStripeConstants.stripeQuietSec)
            self.held = held
        } else if !held {
            self.held = false
        }
        return true
    }

    /// A member went on the lane: the sender has not stopped.
    mutating func memberWent() {
        due = nil
        done = false
    }

    /// Whether the stop has lasted long enough to act on; consumes it.
    mutating func fire(now: ContinuousClock.Instant) -> Bool {
        guard let due, now >= due else { return false }
        self.due = nil
        done = true
        return true
    }
}

/// A path being tried as a help to the others (official `trial`): what it
/// sends goes in place of as much of the main path's (main-charge in
/// StreamConn), so a line they share is none the fuller for it, until it
/// carries a quarter of what the main path does or all that it can. Then
/// in every other round trip it goes on top (`top`, counted as `loan`
/// instead of charging the main path). If more arrives in the on-top
/// trips, by half of what the path brings at least, it helps (`says`).
struct StreamTrial {
    static let tryPairs = 8
    static let tryForSec: Double = 5
    static let tryAgainSec: Double = 10
    static let tryAgainMostSec: Double = 600

    struct Heard {
        var lane: StreamLane
        var ends: Int = 0
        var then: UInt64 = 0
        var atNs: Int64 = 0
    }

    var of: StreamLane? = nil
    var began: ContinuousClock.Instant? = nil
    /// When the first measured round trip began; nil while the path is
    /// still getting to a quarter of the main path's rate.
    var from: ContinuousClock.Instant? = nil
    var tripSec: Double = StreamLane.tryTripSec
    var top: Bool = false
    var loan: Int = 0
    var heard: [Heard] = []
    var got: [(all: Double, its: Double)] = [(Double, Double)](
        repeating: (0, 0), count: 2 * StreamTrial.tryPairs)
    var pairs: Int = 0
    var n: Int = 0
    var sum: Double = 0
    var sq: Double = 0

    /// What the pairs say so far: 1 helps, -1 does not, 0 differ too much.
    func says() -> Int {
        guard n >= 2 else { return 0 }
        let nf = Double(n)
        let mean = sum / nf
        let off = sqrt(max(sq / nf - mean * mean, 0) / (nf - 1)) * (1 + 2 / (nf - 1))
        if mean > off { return 1 }
        if mean < -off { return -1 }
        return 0
    }

    /// Begins the measured round trips (official `ask`): the paths in use
    /// and the trial path, each trip the longest min-RTT among them.
    mutating func ask(lanes: [StreamLane], main: StreamLane, now: ContinuousClock.Instant) {
        let keepOf = of
        let keepBegan = began
        let keepLoan = loan
        let keepN = n, keepSum = sum, keepSq = sq
        self = StreamTrial()
        of = keepOf
        began = keepBegan
        loan = keepLoan
        n = keepN; sum = keepSum; sq = keepSq
        from = now
        tripSec = StreamLane.tryTripSec
        for lane in lanes where lane.here && (lane === main || lane.helps || lane === of) {
            heard.append(Heard(lane: lane))
            tripSec = max(tripSec, lane.pv.minRTTSeconds)
        }
    }

    /// Takes what the paths have told of the round trips since (official
    /// `weigh`): delivered rates per trip from the far end's clock, paired
    /// beside/on-top, `more = top.all - beside.all - top.its/2`.
    mutating func weigh(now: ContinuousClock.Instant) {
        guard let from else { return }
        var told = got.count
        for i in heard.indices {
            while heard[i].ends <= got.count {
                let end = from + streamDurationFromSeconds(Double(heard[i].ends) * tripSec)
                let lane = heard[i].lane
                // Not yet ended, or the lane's last report predates the
                // end: nothing told of this trip yet. `atNs == 0` is the
                // Swift account's no-report-yet mark.
                if now < end { break }
                if lane.pv.atNs == 0 { break }
                // No newer report than the last trip told of: wait for
                // one, rather than consuming trips on stale counts
                // (official guards this with `View.Since`).
                if heard[i].ends > 0 && lane.pv.atNs <= heard[i].atNs { break }
                if heard[i].ends > 0 && lane.pv.atNs > heard[i].atNs {
                    let dt = Double(lane.pv.atNs - heard[i].atNs) * 1e-9
                    if dt > 0 && lane.pv.delivered >= heard[i].then {
                        let rate = Double(lane.pv.delivered - heard[i].then) / dt
                        got[heard[i].ends - 1].all += rate
                        if lane === of {
                            got[heard[i].ends - 1].its = rate
                        }
                    }
                }
                heard[i].then = lane.pv.delivered
                heard[i].atNs = lane.pv.atNs
                heard[i].ends += 1
            }
            told = min(told, heard[i].ends - 1)
        }
        while 2 * pairs + 2 <= told && n < Self.tryPairs {
            let beside = got[2 * pairs]
            let onTop = got[2 * pairs + 1]
            let more = onTop.all - beside.all - onTop.its / 2
            n += 1
            sum += more
            sq += more * more
            pairs += 1
        }
    }

    /// Fallback verdict when pairs never separated (official `widen`):
    /// what the paths carry changed by more than the trial did; paths on
    /// one line see the queue change alike, so alike with no gain is no.
    func fallbackHelps() -> Bool {
        guard let of else { return false }
        return sum > 0 || (!of.alikeShared && of.pv.bandwidth > 0)
    }
}

/// Admission of further lanes (official `Conn.gets`/`another`/`pick`/
/// `noHelp`), as pure decisions over the lane scoreboard.
enum StreamLaneGate {
    /// Whether a path other than `first` takes from the end of the line:
    /// the main path always may; a non-help that is not on trial may only
    /// when the main path is overdue word of what it sent; and only when
    /// it surely brings a packet before the main path would have come to
    /// the end of the backlog.
    static func gets(
        _ lane: StreamLane, first: StreamLane?, main: StreamLane?,
        trialOf: StreamLane?, backlog: UInt64, size: Int,
        now: ContinuousClock.Instant
    ) -> Bool {
        guard lane !== first, lane.here, backlog > 0, let main else { return false }
        if lane === main { return true }
        if !lane.helps && lane !== trialOf && main.word(now: now).late == 0 {
            return false
        }
        let all = Int(min(backlog, UInt64(1 << 30)))
        return lane.surely(size: size, windows: 1, now: now)
            < main.bring(size: size, windows: 1, now: now) + main.done(size: all)
    }

    /// A path that has room and gets something, `first` having none: the
    /// soonest-bringing admitted lane whose pacing is due within two
    /// quanta; a pacing-held candidate is noted in `heldAt` and skipped.
    /// Nil for none — the caller then waits for `first`.
    static func another(
        lanes: [StreamLane], first: StreamLane?, main: StreamLane?,
        trialOf: StreamLane?, backlog: UInt64, size: Int,
        now: ContinuousClock.Instant
    ) -> StreamLane? {
        guard lanes.filter(\.here).count > 1 else { return nil }
        var best: StreamLane? = nil
        var soonest = Double.greatestFiniteMagnitude
        for lane in lanes {
            guard gets(lane, first: first, main: main, trialOf: trialOf,
                       backlog: backlog, size: size, now: now) else { continue }
            if lane.pv.window > 0 && lane.pv.inFlight + size > lane.pv.window { continue }
            if durationSeconds(lane.nextSend - now) > 0.002 {
                if lane.heldAt == nil { lane.heldAt = now }
                continue
            }
            let t = lane.bring(size: size, windows: 1, now: now)
            if best == nil || t < soonest {
                best = lane
                soonest = t
            }
        }
        return best
    }

    /// The quickest path that might help: with `own`, of those heard to be
    /// on a line that is not the main path's. One that was no help is not
    /// picked again until its `tryAt`.
    static func pick(
        lanes: [StreamLane], main: StreamLane, own: Bool,
        now: ContinuousClock.Instant
    ) -> StreamLane? {
        var best: StreamLane? = nil
        for lane in lanes {
            guard lane.here, lane !== main, !lane.helps else { continue }
            if let tryAt = lane.tryAt, now < tryAt { continue }
            if own && !(lane.seenShared && !lane.alikeShared) { continue }
            if best == nil || lane.pv.outLeastNs < best!.pv.outLeastNs {
                best = lane
            }
        }
        return best
    }

    /// It helps no more, and is not tried again for 10s, twice as long
    /// each time, to 10min (official `noHelp`).
    static func noHelp(_ lane: StreamLane, now: ContinuousClock.Instant) {
        lane.helps = false
        lane.pinnedAt = nil
        lane.tryInSec = min(max(2 * lane.tryInSec, StreamTrial.tryAgainSec),
                            StreamTrial.tryAgainMostSec)
        lane.tryAt = now + streamDurationFromSeconds(lane.tryInSec)
    }
}
