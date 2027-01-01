import Foundation
import XCTest
@testable import TsubasaCore

/// Build 99: mesh retirement counts only auth failures, and the restricted
/// deadline alarm aggregates `nextDeadline` under the retained 8ms cap.
final class MeshDeadlineAlarmTests: XCTestCase {

    // MARK: - Mesh decode-failure classification / retirement

    func testClassifyDecodeFailures() {
        XCTAssertEqual(MeshDecodeFailureKind.classify(TsubasaCryptoError.authFailed), .authFailed)
        XCTAssertEqual(MeshDecodeFailureKind.classify(TsubasaCryptoError.replayDuplicate), .replayDuplicate)
        XCTAssertEqual(MeshDecodeFailureKind.classify(TsubasaCryptoError.replayTooOld), .replayTooOld)
        XCTAssertEqual(MeshDecodeFailureKind.classify(TsubasaLinkError.firstKeys), .firstKeys)
        XCTAssertEqual(MeshDecodeFailureKind.classify(TsubasaCryptoError.shortPacket), .shortPacket)
        XCTAssertEqual(MeshDecodeFailureKind.classify(TsubasaCryptoError.wrongSession), .wrongSession)
        XCTAssertEqual(MeshDecodeFailureKind.classify(FrameError.unknownType(0x7f)), .other)
        // Replay / firstKeys are thrown after a successful AEAD open.
        XCTAssertTrue(MeshDecodeFailureKind.replayDuplicate.provesKeysMatch)
        XCTAssertTrue(MeshDecodeFailureKind.firstKeys.provesKeysMatch)
        XCTAssertFalse(MeshDecodeFailureKind.authFailed.provesKeysMatch)
    }

    func testSixReplayDuplicatesNeverRetire() {
        var tracker = MeshDecodeFailureTracker()
        for _ in 0..<12 {
            XCTAssertFalse(tracker.noteFailure(.replayDuplicate))
        }
        XCTAssertEqual(tracker.consecutiveAuthFailures, 0)
        XCTAssertEqual(tracker.replayTotal, 12)
    }

    func testFirstKeysAndStrayPacketsNeverRetire() {
        var tracker = MeshDecodeFailureTracker()
        for _ in 0..<6 {
            XCTAssertFalse(tracker.noteFailure(.firstKeys))
            XCTAssertFalse(tracker.noteFailure(.shortPacket))
            XCTAssertFalse(tracker.noteFailure(.wrongSession))
            XCTAssertFalse(tracker.noteFailure(.other))
        }
        XCTAssertEqual(tracker.consecutiveAuthFailures, 0)
        XCTAssertEqual(tracker.firstKeysTotal, 6)
        XCTAssertEqual(tracker.otherTotal, 18)
    }

    func testSixConsecutiveAuthFailuresRetire() {
        var tracker = MeshDecodeFailureTracker()
        for i in 1..<MeshDecodeFailureTracker.retireThreshold {
            XCTAssertFalse(tracker.noteFailure(.authFailed), "auth failure \(i) must not retire yet")
        }
        XCTAssertTrue(tracker.noteFailure(.authFailed))
        XCTAssertEqual(tracker.authFailedTotal, MeshDecodeFailureTracker.retireThreshold)
        XCTAssertTrue(tracker.diagnostic.contains("authStreak=6/6"))
    }

    func testReplayOrSuccessResetsAuthStreak() {
        var tracker = MeshDecodeFailureTracker()
        for _ in 0..<5 { XCTAssertFalse(tracker.noteFailure(.authFailed)) }
        // A replayed packet authenticated fine: keys still match.
        XCTAssertFalse(tracker.noteFailure(.replayTooOld))
        XCTAssertEqual(tracker.consecutiveAuthFailures, 0)
        for _ in 0..<5 { XCTAssertFalse(tracker.noteFailure(.authFailed)) }
        tracker.noteSuccess()
        XCTAssertEqual(tracker.consecutiveAuthFailures, 0)
        for _ in 0..<5 { XCTAssertFalse(tracker.noteFailure(.authFailed)) }
        XCTAssertTrue(tracker.noteFailure(.authFailed))
    }

    func testStrayPacketsNeitherAdvanceNorResetAuthStreak() {
        var tracker = MeshDecodeFailureTracker()
        for _ in 0..<5 { XCTAssertFalse(tracker.noteFailure(.authFailed)) }
        XCTAssertFalse(tracker.noteFailure(.shortPacket))
        XCTAssertEqual(tracker.consecutiveAuthFailures, 5)
        XCTAssertTrue(tracker.noteFailure(.authFailed))
    }

    // MARK: - Deadline alarm aggregation / clamping

    func testWakeDelayClampsToFloorAndCap() {
        let now = ContinuousClock.Instant.now
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: now, deadline: nil), 8)
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: now, deadline: now - .seconds(1)), 1)
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: now, deadline: now), 1)
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: now, deadline: now + .milliseconds(2)), 2)
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: now, deadline: now + .milliseconds(7)), 7)
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: now, deadline: now + .milliseconds(8)), 8)
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: now, deadline: now + .seconds(5)), 8)
    }

    func testEarliestPicksSoonestNonNil() {
        let now = ContinuousClock.Instant.now
        XCTAssertNil(DeadlineAlarm.earliest([nil, nil]))
        XCTAssertEqual(
            DeadlineAlarm.earliest([nil, now + .milliseconds(30), now + .milliseconds(12)]),
            now + .milliseconds(12)
        )
    }

    private func makeLink() throws -> TsubasaLink {
        let psk = Data(repeating: 0x42, count: 32)
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let hello = try initr.makeHello()
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: hello)
        _ = try initr.finish(response: reply)
        return try TsubasaLink(session: srvSess, maxWire: 1360)
    }

    func testLinkNextDeadlineNilWhenIdleThenDeclarationRetell() throws {
        let link = try makeLink()
        XCTAssertNil(link.nextDeadline())

        // A fresh declaration is due at once...
        link.wantReports(0.25)
        let now = ContinuousClock.Instant.now
        let due = try XCTUnwrap(link.nextDeadline(now: now))
        XCTAssertLessThanOrEqual(due, now + .milliseconds(1))

        // ...and after tell() sends it, the next deadline is its retell
        // time (20ms floor with no measured RTT), beyond the 8ms cap.
        XCTAssertFalse(link.tell().isEmpty)
        let after = ContinuousClock.Instant.now
        let retell = try XCTUnwrap(link.nextDeadline(now: after))
        XCTAssertGreaterThan(retell, after + .milliseconds(8))
        XCTAssertLessThan(retell, after + .milliseconds(100))
        XCTAssertEqual(DeadlineAlarm.wakeDelayMs(now: after, deadline: retell), 8)
    }

    func testLinkNextDeadlineOpenFECGenerationDueNow() throws {
        let link = try makeLink()
        link.enableFEC(maxGen: 16, redundancy: 1)
        XCTAssertNil(link.nextDeadline())
        _ = try link.encode(Data("tail".utf8))
        let now = ContinuousClock.Instant.now
        let due = try XCTUnwrap(link.nextDeadline(now: now))
        XCTAssertLessThanOrEqual(due, now + .milliseconds(1))
        // Flushing closes the generation; no deadline remains.
        _ = link.flush()
        XCTAssertNil(link.nextDeadline())
    }
}
