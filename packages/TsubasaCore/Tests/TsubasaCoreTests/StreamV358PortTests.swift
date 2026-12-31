import Foundation
import XCTest
@testable import TsubasaCore

/// Upstream theslugger v3.5.8 / tsubasa v314.03 Stream ports:
/// PR #90 tellDue fast-path, PR #91/#92 setBare/setBegun duplicate-copy guard,
/// PR #97 sendQ release on reset, RecvStore unsigned offsets at extreme pns.
final class StreamV358PortTests: XCTestCase {

    private func makeConn() -> StreamConn {
        StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            maxPacket: { 1200 },
            initialRTTSeconds: 0.05,
            initialMSS: 1200
        ))
    }

    private func waitUntil(_ timeout: TimeInterval = 2.0, _ condition: () -> Bool) -> Bool {
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if condition() { return true }
            Thread.sleep(forTimeInterval: 0.01)
        }
        return condition()
    }

    // MARK: - PR #90 tellDue fast-path

    func testTellDueFastPathAndWindowLeg() throws {
        let conn = makeConn()
        defer { conn.close() }
        let s = try conn.open(addr: "example.com:443")
        // All mutations + reads under one lock so a conn turn cannot interleave.
        let results = s.withLock { () -> (Bool, Bool, Bool) in
            s.consumed = 1000
            s.recvNext = 1000
            s.recvHigh = 1000 // kept == 1000
            s.recvMax = 1 << 60 // window leg cannot fire
            s.said = 0
            s.step = 1000
            let fastPath = s.tellDueLocked(maxPacket: 1200) // kept >= said + step
            s.said = 1000
            let neither = s.tellDueLocked(maxPacket: 1200) // kept < said + step, window leg no
            s.recvMax = 0
            let windowLeg = s.tellDueLocked(maxPacket: 1200) // kept + win >= win / step
            return (fastPath, neither, windowLeg)
        }
        XCTAssertTrue(results.0)
        XCTAssertFalse(results.1)
        XCTAssertTrue(results.2)
    }

    // MARK: - PR #91/#92 setBare duplicate-copy guard

    /// Stripe at first=100, frontier last=109 (next=got=10), next stripe begins at end=120.
    private func makeBareFixture(gapFirst: UInt64?) -> (store: StreamRecvStore, set: StreamRecvSet) {
        var store = StreamRecvStore(maxSpan: 65536)
        for pn in UInt64(100)...UInt64(109) {
            XCTAssertTrue(store.put(pn: pn, bytes: Data(repeating: 0x41, count: 10),
                                    first: 100, index: Int(pn - 100)))
        }
        if let gapFirst {
            for pn in UInt64(110)..<UInt64(120) {
                // The packet at 115 carries `gapFirst`; the rest belong to the next stripe.
                let first: UInt64 = pn == 115 ? gapFirst : 200
                XCTAssertTrue(store.put(pn: pn, bytes: Data(repeating: 0x42, count: 1),
                                        first: first, index: 0))
            }
        }
        let set = StreamRecvSet(first: 100)
        set.last = 109
        set.end = 120
        set.next = 10
        set.got = 10
        return (store, set)
    }

    func testSetBareDuplicateCopyDoesNotReleaseEarly() {
        // Gap range filled, but 115 is an own duplicate copy (first == set.first):
        // it proves nothing about the places before it, so bytes must be kept.
        var (store, set) = makeBareFixture(gapFirst: 100)
        XCTAssertFalse(set.bareReady(in: store))
        let heldBefore = store.held
        XCTAssertEqual(heldBefore, 10 * 10 + 10)
        // setBare would not run; held bytes stay for a possible rebuild.
        XCTAssertEqual(store.held, heldBefore)
        _ = store
    }

    func testSetBareReleasesWhenGapBelongsToNextStripe() {
        var (store, set) = makeBareFixture(gapFirst: 200)
        XCTAssertTrue(set.bareReady(in: store))
        // Mirror StreamConn.setFree(set, last: set.last): span = last - first.
        store.releaseStripeBytes(first: set.first, span: set.last - set.first)
        XCTAssertEqual(store.held, 10) // only the next stripe's gap packets remain
        XCTAssertNil(store.slot(100)?.bytes)
        XCTAssertNotNil(store.slot(115)?.bytes)
    }

    func testSetBareNotReadyWhenGapMissingOrIncomplete() {
        let (storeMissing, setMissing) = makeBareFixture(gapFirst: nil)
        XCTAssertFalse(setMissing.bareReady(in: storeMissing))

        var (store, set) = makeBareFixture(gapFirst: 200)
        set.got = 9 // one source place still missing
        XCTAssertFalse(set.bareReady(in: store))
        set.got = 10
        set.end = 0 // next stripe not begun yet
        XCTAssertFalse(set.bareReady(in: store))
        set.end = 120
        set.whole = true
        XCTAssertFalse(set.bareReady(in: store))
        set.whole = false
        set.bare = true
        XCTAssertFalse(set.bareReady(in: store))
        _ = store
    }

    // MARK: - RecvStore unsigned offsets at extreme packet numbers

    func testRecvStoreExtremePacketNumbers() {
        let last = StreamWireConstants.lastNumber
        var store = StreamRecvStore(maxSpan: 65536)
        XCTAssertFalse(store.got(last))
        XCTAssertNil(store.slot(last))
        XCTAssertFalse(store.put(pn: last, bytes: Data([1]), first: 0, index: 0))

        store.advance(last - 10)
        XCTAssertTrue(store.got(last - 11)) // below watermark
        XCTAssertNil(store.slot(last - 11))
        XCTAssertFalse(store.put(pn: (last - 10) &+ store.maxSpan, bytes: Data([1]), first: 0, index: 0))
        XCTAssertTrue(store.put(pn: last, bytes: Data(repeating: 0x43, count: 3),
                                first: last - 10, index: 0))
        XCTAssertEqual(store.held, 3)
        XCTAssertTrue(store.got(last))
        store.releaseStripeBytes(first: last - 10, span: 10)
        XCTAssertEqual(store.held, 0)
    }

    // MARK: - PR #97 sendQ release on reset

    /// Queue 4096 bytes that cannot drain (peer window pinned to 0).
    private func queuedStream(_ conn: StreamConn) throws -> TsubasaStream {
        let s = try conn.open(addr: "example.com:443")
        s.withLock {
            s.peerMax = 0
            s.peerTold = true
        }
        XCTAssertEqual(s.writeNonBlocking(Data(repeating: 0x44, count: 4096)), 4096)
        XCTAssertEqual(s.bufferedSendBytes, 4096)
        return s
    }

    func testPeerResetReleasesSendQueue() throws {
        let conn = makeConn()
        defer { conn.close() }
        let s = try queuedStream(conn)
        var b: [UInt8] = []
        StreamWireCodec.appendUvarint(&b, 1) // pn
        StreamWireCodec.appendUvarint(&b, 0) // below
        StreamWireCodec.appendReset(&b, id: s.id, code: 0)
        conn.receive(Data(b))
        XCTAssertTrue(waitUntil { s.bufferedSendBytes == 0 },
                      "peer RESET must release buffered send bytes")
    }

    func testCutResetStreamReleasesSendQueue() throws {
        let conn = makeConn()
        defer { conn.close() }
        let s = try queuedStream(conn)
        // Ordered cut: peer window is exhausted (0), so the conn escalates to
        // resetStream, which must drop what is still queued beyond the limit.
        s.cut()
        XCTAssertTrue(waitUntil { s.bufferedSendBytes == 0 },
                      "resetStream must release buffered send bytes")
    }
}
