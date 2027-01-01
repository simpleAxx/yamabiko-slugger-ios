import Foundation
import os
import XCTest
@testable import TsubasaCore

/// Build 96: lane aggregate pacing/window, spread limit, per-lane stripes,
/// diagnostic counters and flow close reasons.
final class LaneAggregateTests: XCTestCase {

    /// Estimator with one acked packet so `view().outKnown == true`
    /// (a lane only counts as "here" once its one-way delay is known).
    private func makeEstimator() -> PathEstimator {
        let est = PathEstimator()
        let t0: ContinuousClock.Instant = .now
        est.onSend(ctr: 1, bytes: 1200, now: t0, filler: false)
        _ = est.onAck(
            PathAck(ctr: 1, number: 1, packets: 1, bytes: 1200, recvAtMicros: 46_000, holdMicros: 5_000),
            now: t0 + .milliseconds(45)
        )
        return est
    }

    private func makeConn(
        spread: Int,
        sentPaths: OSAllocatedUnfairLock<[UInt8]>
    ) -> StreamConn {
        let ests = [makeEstimator(), makeEstimator(), makeEstimator()]
        return StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            sendOnPath: { path, _, _ in
                sentPaths.withLock { $0.append(path) }
                return true
            },
            overhead: 64,
            path: { ests[0] },
            paths: { [(id: UInt8(0), account: ests[0]), (id: UInt8(1), account: ests[1]), (id: UInt8(2), account: ests[2])] },
            spread: { spread },
            reads312: { true },
            maxPacket: { 1280 },
            initialRTTSeconds: 0.05,
            initialMSS: 1200
        ))
    }

    func testSpreadOneKeepsDataOnMainLaneAndDiagReportsIt() throws {
        let sentPaths = OSAllocatedUnfairLock<[UInt8]>(initialState: [])
        let conn = makeConn(spread: 1, sentPaths: sentPaths)
        defer { conn.close() }
        let s = try conn.open(addr: "spread.test:443")
        try s.write(Data(repeating: 0xAB, count: 64 * 1024))
        Thread.sleep(forTimeInterval: 0.15)
        let paths = sentPaths.withLock { $0 }
        XCTAssertFalse(paths.isEmpty)
        XCTAssertTrue(paths.allSatisfy { $0 == 0 }, "spread=1 must keep stream data on the main lane, got \(Set(paths))")
        let stats = conn.stats
        XCTAssertEqual(stats.spread, 1)
        XCTAssertTrue(stats.diag.contains("spread 1"), stats.diag)
        XCTAssertTrue(stats.diag.contains("p0/main"), stats.diag)
        XCTAssertTrue(stats.diag.contains("held"), stats.diag)
        s.close()
    }

    func testSpreadTwoUsesAtMostTwoDataLanes() throws {
        let sentPaths = OSAllocatedUnfairLock<[UInt8]>(initialState: [])
        let conn = makeConn(spread: 2, sentPaths: sentPaths)
        defer { conn.close() }
        let s = try conn.open(addr: "spread2.test:443")
        try s.write(Data(repeating: 0xCD, count: 256 * 1024))
        Thread.sleep(forTimeInterval: 0.2)
        let used = Set(sentPaths.withLock { $0 })
        XCTAssertFalse(used.isEmpty)
        XCTAssertLessThanOrEqual(used.count, 2, "spread=2 must cap data lanes at 2, got \(used)")
        XCTAssertEqual(conn.stats.spread, 2)
        s.close()
    }

    func testFlowCloseReasonRecorded() {
        let tracker = FlowTracker()
        let id = tracker.open(addr: "example.com:443", host: "example.com", action: "proxy")
        tracker.close(id: id, reason: "retx-exhausted")
        let snap = tracker.snapshot()
        XCTAssertEqual(snap.flows.first { $0.id == id }?.closeReason, "retx-exhausted")
    }
}
