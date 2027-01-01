import XCTest
@testable import YamabikoShared

final class AutoRefreshPolicyTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    func testNeverCheckedIsDue() {
        XCTAssertTrue(AutoRefreshPolicy.isDue(lastCheckAt: nil, now: now, interval: 3600))
    }

    func testRecentCheckIsThrottled() {
        let last = now.addingTimeInterval(-3599)
        XCTAssertFalse(AutoRefreshPolicy.isDue(lastCheckAt: last, now: now, interval: 3600))
    }

    func testElapsedIntervalIsDue() {
        let last = now.addingTimeInterval(-3600)
        XCTAssertTrue(AutoRefreshPolicy.isDue(lastCheckAt: last, now: now, interval: 3600))
    }

    func testFutureTimestampIsDueForRestamp() {
        let last = now.addingTimeInterval(7200)
        XCTAssertTrue(AutoRefreshPolicy.isDue(lastCheckAt: last, now: now, interval: 3600))
    }

    func testNonPositiveIntervalAlwaysDue() {
        XCTAssertTrue(AutoRefreshPolicy.isDue(lastCheckAt: now, now: now, interval: 0))
    }
}
