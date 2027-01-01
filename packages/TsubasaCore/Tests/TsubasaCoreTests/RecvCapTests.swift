import Foundation
import XCTest
@testable import TsubasaCore

/// Build 94 regression: iOS recvCap was hard-capped at 16 MiB while the
/// advertised connWindow stayed 32 MiB, and a Swift-only fuse sent GONE and
/// closed the connection after >=128 cap drops over >=4 s at one watermark.
/// On jp-cloud-v6 (RTT ~270 ms, 8-12% loss) one hole held >16 MiB behind
/// it, cap drops widened the hole, and downloads interrupted while official
/// Go clients (recvCap 68 MiB, no fuse) on the same path did not.
final class RecvCapTests: XCTestCase {
    func testIOSRecvCapRaisedTo24MiB() {
        XCTAssertEqual(StreamConn.iosRecvCapLimit, 24 << 20)
        // Default 32 MiB window: raw official formula is 68 MiB, iOS caps at 24.
        XCTAssertEqual(
            StreamConn.computeRecvCap(connWindow: StreamConfig.iosDefaultConnWindow, isIOS: true),
            24 << 20)
    }

    func testNonIOSRecvCapMatchesOfficialFormula() {
        // Official Go stripe.go: recvCap = 2*ConnWindow + 4 MiB, uncapped.
        XCTAssertEqual(
            StreamConn.computeRecvCap(connWindow: 32 << 20, isIOS: false),
            68 << 20)
    }

    func testSmallWindowRecvCapUncappedByIOSLimit() {
        // Mesh non-exit talks (16 MiB window): raw 36 MiB still above the cap;
        // a 4 MiB window stays at the raw formula value.
        XCTAssertEqual(
            StreamConn.computeRecvCap(connWindow: 4 << 20, isIOS: true),
            12 << 20)
    }

    func testIOSRecvSpanAndSetsDoubledTowardOfficial() {
        XCTAssertEqual(StreamConfig.iosDefaultMaxRecvSpan, 131072)
        XCTAssertEqual(StreamConfig.iosDefaultMaxRecvSets, 2048)
        // Still below desktop/official defaults for the 50 MiB NE ceiling.
        XCTAssertLessThan(StreamConfig.iosDefaultMaxRecvSpan, StreamConfig.macDefaultMaxRecvSpan)
        XCTAssertLessThan(StreamConfig.iosDefaultMaxRecvSets, StreamConfig.macDefaultMaxRecvSets)
    }
}
