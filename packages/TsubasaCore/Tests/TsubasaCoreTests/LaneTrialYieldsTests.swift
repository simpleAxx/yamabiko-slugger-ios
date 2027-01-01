import Foundation
import XCTest
@testable import TsubasaCore

/// Trial/yields per-lane gating against official Go
/// `internal/stream/lane.go` (`trial`/`says`/`verdict` fallback,
/// `yields`/`shared`, `gets`/`another`/`pick`/`noHelp`) and per-lane
/// quiet/certify state (`lane.quiet*`).
final class LaneTrialYieldsTests: XCTestCase {

    private func lane(
        _ id: UInt8, outLeastMs: Int64 = 25, minRTTMs: Int64 = 50,
        srttMs: Int64 = 50, pacing: Double = 1_000_000,
        bandwidth: Double = 1_000_000, window: Int = 100_000,
        inFlight: Int = 0
    ) -> StreamLane {
        let l = StreamLane(id: id)
        l.here = true
        l.pv.outKnown = true
        l.pv.outLeastNs = outLeastMs * 1_000_000
        l.pv.outNs = outLeastMs * 1_000_000
        l.pv.minRTTNs = minRTTMs * 1_000_000
        l.pv.srttNs = srttMs * 1_000_000
        l.pv.rttVarNs = 5_000_000
        l.pv.pacing = pacing
        l.pv.bandwidth = bandwidth
        l.pv.window = window
        l.pv.inFlight = inFlight
        l.pv.filled = true
        l.pv.mode = "probe-bw"
        l.nextSend = .now - .seconds(1)
        return l
    }

    // MARK: yields / shared

    func testYieldsOnlyForHelpsSharingMainQueue() {
        let main = lane(0)
        let help = lane(1)
        main.stoodNs = 10_000_000
        help.stoodNs = 10_000_000
        help.pv.minRTTNs = 100_000_000
        // Not helping yet, and helping but not heard alike: full rate.
        XCTAssertEqual(help.yieldsShare(main: main), 1)
        help.helps = true
        XCTAssertEqual(help.yieldsShare(main: main), 1)
        // Alike with 10ms shared on a 100ms min-RTT: 1 - 4*10/100 = 0.6.
        help.alikeShared = true
        XCTAssertEqual(help.sharedNs(main: main), 10_000_000)
        XCTAssertEqual(help.yieldsShare(main: main), 0.6, accuracy: 1e-6) // minRTT+1ns
        // The main lane itself never yields.
        main.helps = true
        main.alikeShared = true
        XCTAssertEqual(main.yieldsShare(main: main), 1)
    }

    func testYieldsFloorAndSharedDifferenceAndKeep() {
        let main = lane(0)
        let help = lane(1)
        help.helps = true
        help.alikeShared = true
        help.pv.minRTTNs = 100_000_000
        // 30ms shared: 1 - 4*30/100 < 0, floored at 1/16, never zero.
        main.stoodNs = 30_000_000
        help.stoodNs = 30_000_000
        XCTAssertEqual(help.yieldsShare(main: main), 1.0 / 16.0, accuracy: 1e-12)
        // Queues differing by more than the smaller: nothing in common
        // beyond keep, so no giving way (share capped at 1).
        main.stoodNs = 10_000_000
        help.stoodNs = 4_000_000
        help.pv.keepNs = 1_000_000
        XCTAssertEqual(help.sharedNs(main: main), -3_000_000)
        XCTAssertEqual(help.yieldsShare(main: main), 1)
        // Keep is subtracted: shared 10ms - keep 5ms = 5ms -> 0.8.
        help.stoodNs = 10_000_000
        help.pv.keepNs = 5_000_000
        XCTAssertEqual(help.sharedNs(main: main), 5_000_000)
        XCTAssertEqual(help.yieldsShare(main: main), 0.8, accuracy: 1e-6)
    }

    // MARK: gets / another / pick

    func testGetsAdmission() {
        let now: ContinuousClock.Instant = .now
        let main = lane(0)
        let other = lane(1, outLeastMs: 10)
        // No backlog, or itself first: gets nothing.
        XCTAssertFalse(StreamLaneGate.gets(
            other, first: main, main: main, trialOf: nil,
            backlog: 0, size: 1200, now: now))
        XCTAssertFalse(StreamLaneGate.gets(
            other, first: other, main: main, trialOf: nil,
            backlog: 1_000_000, size: 1200, now: now))
        // A non-help not on trial gets nothing while the main path is
        // not overdue word of what it sent.
        XCTAssertFalse(StreamLaneGate.gets(
            other, first: main, main: main, trialOf: nil,
            backlog: 1_000_000, size: 1200, now: now))
        // On trial, or helping, it takes from the end of the line.
        XCTAssertTrue(StreamLaneGate.gets(
            other, first: main, main: main, trialOf: other,
            backlog: 1_000_000, size: 1200, now: now))
        other.helps = true
        XCTAssertTrue(StreamLaneGate.gets(
            other, first: main, main: main, trialOf: nil,
            backlog: 1_000_000, size: 1200, now: now))
        // The main lane itself gets when another lane is first.
        XCTAssertTrue(StreamLaneGate.gets(
            main, first: other, main: main, trialOf: nil,
            backlog: 1_000_000, size: 1200, now: now))
        // Main overdue word: even a non-help may take something.
        other.helps = false
        main.sinceAt = now - .milliseconds(200)
        main.heardAt = now - .milliseconds(200)
        XCTAssertGreaterThan(main.word(now: now).late, 0)
        XCTAssertTrue(StreamLaneGate.gets(
            other, first: main, main: main, trialOf: nil,
            backlog: 1_000_000, size: 1200, now: now))
    }

    func testAnotherNeedsRoomGetsAndPacingDue() {
        let now: ContinuousClock.Instant = .now
        let main = lane(0)
        let slow = lane(1, outLeastMs: 40)
        let fast = lane(2, outLeastMs: 10)
        slow.helps = true
        fast.helps = true
        // Soonest-bringing admitted lane wins.
        XCTAssertTrue(StreamLaneGate.another(
            lanes: [main, slow, fast], first: main, main: main,
            trialOf: nil, backlog: 1_000_000, size: 1200, now: now) === fast)
        // No room on the fast lane: the slow one goes.
        fast.pv.inFlight = fast.pv.window
        XCTAssertTrue(StreamLaneGate.another(
            lanes: [main, slow, fast], first: main, main: main,
            trialOf: nil, backlog: 1_000_000, size: 1200, now: now) === slow)
        // Pacing-held candidate is skipped and its hold noted; none left.
        slow.nextSend = now + .milliseconds(50)
        XCTAssertNil(StreamLaneGate.another(
            lanes: [main, slow, fast], first: main, main: main,
            trialOf: nil, backlog: 1_000_000, size: 1200, now: now))
        XCTAssertNotNil(slow.heldAt)
        // A lane that does not get something is never another.
        let idle = lane(3, outLeastMs: 5)
        XCTAssertNil(StreamLaneGate.another(
            lanes: [main, idle], first: main, main: main,
            trialOf: nil, backlog: 1_000_000, size: 1200, now: now))
    }

    func testPickOwnLineAndTryAtAndNoHelpBackoff() {
        let now: ContinuousClock.Instant = .now
        let main = lane(0)
        let alike = lane(1, outLeastMs: 5)
        alike.seenShared = true
        alike.alikeShared = true
        let own = lane(2, outLeastMs: 30)
        own.seenShared = true
        own.alikeShared = false
        let unheard = lane(3, outLeastMs: 10)
        // Own-line pick: only heard-and-not-alike, however slow.
        XCTAssertTrue(StreamLaneGate.pick(
            lanes: [main, alike, own, unheard], main: main,
            own: true, now: now) === own)
        // Trial pick: quickest of the rest.
        XCTAssertTrue(StreamLaneGate.pick(
            lanes: [main, alike, own, unheard], main: main,
            own: false, now: now) === alike)
        // noHelp: helps cleared, retry in 10s, doubling to a 10min cap.
        alike.helps = true
        alike.pinnedAt = now
        StreamLaneGate.noHelp(alike, now: now)
        XCTAssertFalse(alike.helps)
        XCTAssertNil(alike.pinnedAt)
        XCTAssertEqual(alike.tryInSec, 10)
        XCTAssertTrue(StreamLaneGate.pick(
            lanes: [main, alike, unheard], main: main,
            own: false, now: now) === unheard)
        StreamLaneGate.noHelp(alike, now: now)
        XCTAssertEqual(alike.tryInSec, 20)
        alike.tryInSec = 400
        StreamLaneGate.noHelp(alike, now: now)
        XCTAssertEqual(alike.tryInSec, 600)
        // After tryAt it may be picked again.
        XCTAssertTrue(StreamLaneGate.pick(
            lanes: [main, alike], main: main, own: false,
            now: now + .seconds(601)) === alike)
    }

    // MARK: trial says / weigh / fallback

    func testTrialSays() {
        var t = StreamTrial()
        XCTAssertEqual(t.says(), 0)
        t.n = 1; t.sum = 100; t.sq = 10_000
        XCTAssertEqual(t.says(), 0)
        // Four pairs each +100: mean clear of its standard error.
        t.n = 4; t.sum = 400; t.sq = 40_000
        XCTAssertEqual(t.says(), 1)
        t.sum = -400
        XCTAssertEqual(t.says(), -1)
        // Pairs differing too much among themselves say nothing.
        t.sum = 20; t.sq = 36_200
        XCTAssertEqual(t.says(), 0)
    }

    func testTrialWeighPairsAndAsk() {
        let main = lane(0, minRTTMs: 20)
        let help = lane(1, minRTTMs: 30)
        help.helps = true
        let tried = lane(2, minRTTMs: 20)
        let idle = lane(3, minRTTMs: 90)
        for l in [main, help, tried, idle] {
            l.pv.atNs = 1_000_000_000
            l.pv.delivered = 0
        }
        let t0: ContinuousClock.Instant = .now
        var trial = StreamTrial(of: tried, began: t0)
        trial.ask(lanes: [main, help, tried, idle], main: main, now: t0)
        // Heard: main + helps + trial, not idle; trip is the longest
        // min-RTT among them (the help's 30ms).
        XCTAssertEqual(trial.heard.count, 3)
        XCTAssertEqual(trial.tripSec, 0.030, accuracy: 1e-12)
        trial.weigh(now: t0) // baselines
        // Two beside/on-top pairs. Beside: main 1MB/s, help 0, trial
        // 250kB/s. On top: main 1.25MB/s, trial 500kB/s, so
        // more = 1.75M - 1.25M - 250k = +250kB/s each pair.
        let tripNs: Int64 = 30_000_000
        var now = t0
        for pair in 0..<2 {
            _ = pair
            for (mainBytes, trialBytes) in [(30_000, 7_500), (37_500, 15_000)] {
                now = now + .milliseconds(30)
                main.pv.atNs += tripNs
                help.pv.atNs += tripNs
                tried.pv.atNs += tripNs
                main.pv.delivered += UInt64(mainBytes)
                tried.pv.delivered += UInt64(trialBytes)
                trial.weigh(now: now)
            }
        }
        XCTAssertEqual(trial.pairs, 2)
        XCTAssertEqual(trial.n, 2)
        XCTAssertEqual(trial.sum, 500_000, accuracy: 1)
        XCTAssertEqual(trial.says(), 1)
    }

    func testTrialFallbackHelps() {
        let tried = lane(1)
        var trial = StreamTrial(of: tried, began: .now)
        trial.sum = 1
        tried.alikeShared = true
        XCTAssertTrue(trial.fallbackHelps())
        trial.sum = -1
        XCTAssertFalse(trial.fallbackHelps())
        tried.alikeShared = false
        XCTAssertTrue(trial.fallbackHelps()) // own line, bandwidth known
        tried.pv.bandwidth = 0
        XCTAssertFalse(trial.fallbackHelps())
    }

    // MARK: quiet / certify per lane, pacing

    func testLaneQuietPerLane() {
        let t0: ContinuousClock.Instant = .now
        var a = StreamLaneQuiet()
        var b = StreamLaneQuiet()
        // No stripes on the lane: no stop noted.
        XCTAssertFalse(a.note(now: t0, held: false, hasStripes: false))
        XCTAssertNil(a.due)
        XCTAssertTrue(a.note(now: t0, held: true, hasStripes: true))
        XCTAssertTrue(a.held)
        // A later unheld note clears held; the due stands.
        let due = a.due
        XCTAssertTrue(a.note(now: t0, held: false, hasStripes: true))
        XCTAssertFalse(a.held)
        XCTAssertEqual(a.due, due)
        // Not yet lasted; then fires once and is done.
        XCTAssertFalse(a.fire(now: t0))
        XCTAssertTrue(a.fire(now: t0 + .milliseconds(3)))
        XCTAssertTrue(a.done)
        XCTAssertFalse(a.note(now: t0, held: false, hasStripes: true))
        // The other lane is untouched, certify included.
        XCTAssertNil(b.due)
        XCTAssertFalse(b.done)
        a.certify = true
        XCTAssertFalse(b.certify)
        // A member going resets the stop.
        a.memberWent()
        XCTAssertFalse(a.done)
        XCTAssertNil(a.due)
        XCTAssertTrue(b.note(now: t0, held: false, hasStripes: true))
    }

    func testLanePacedAndWaits() {
        let now: ContinuousClock.Instant = .now
        let l = lane(1)
        l.nextSend = now - .seconds(10)
        // A quiet spell earns no more than a 2ms burst: 1000B at 1MB/s
        // from the floor lands 1ms before now.
        l.paced(size: 1000, rate: 1_000_000, now: now)
        XCTAssertEqual(durationSeconds(l.nextSend - now), -0.001, accuracy: 0.0005)
        l.paced(size: 2000, rate: 1_000_000, now: now)
        XCTAssertEqual(durationSeconds(l.nextSend - now), 0.001, accuracy: 0.0005)
        // Waits pushes from no earlier than now.
        l.waits(seconds: 0.010, now: now)
        XCTAssertEqual(durationSeconds(l.nextSend - now), 0.011, accuracy: 0.0005)
        let m = lane(2)
        m.nextSend = now - .seconds(1)
        m.waits(seconds: 0.005, now: now)
        XCTAssertEqual(durationSeconds(m.nextSend - now), 0.005, accuracy: 0.0005)
    }
}
