import XCTest
@testable import YamabikoShared

final class DisconnectReasonTests: XCTestCase {
    func testManual() {
        let r = DisconnectClassifier.classify(userInitiated: true, plannedStop: false,
                                              wasActiveOrConnecting: true)
        XCTAssertEqual(r?.kind, .manual)
        XCTAssertEqual(r?.cause, "user")
    }
    func testPlannedRestartWinsOverUserFlag() {
        let r = DisconnectClassifier.classify(userInitiated: true, plannedStop: true,
                                              wasActiveOrConnecting: true)
        XCTAssertEqual(r?.kind, .planned)
    }
    func testPassiveExtensionTerminated() {
        let r = DisconnectClassifier.classify(userInitiated: false, plannedStop: false,
                                              wasActiveOrConnecting: true,
                                              lastErrorDomain: "NEVPNConnectionErrorDomain",
                                              lastErrorCode: 12,
                                              lastErrorMessage: "session interrupted")
        XCTAssertEqual(r?.kind, .passive)
        XCTAssertEqual(r?.cause, "extension-terminated")
        XCTAssertTrue(r?.logLine(previousStatus: "connected", desiredConnected: true,
                                 activeNode: "jp-aliyun").contains("kind=passive") == true)
    }
    func testPassiveNoErrorIsUnknownNotGuessed() {
        let r = DisconnectClassifier.classify(userInitiated: false, plannedStop: false,
                                              wasActiveOrConnecting: true)
        XCTAssertEqual(r?.cause, "unknown-no-error")
    }
    func testInactiveNoRecord() {
        XCTAssertNil(DisconnectClassifier.classify(userInitiated: false, plannedStop: false,
                                                   wasActiveOrConnecting: false))
    }
    func testStopReasonNames() {
        XCTAssertEqual(DisconnectClassifier.stopReasonName(1), "userInitiated")
        XCTAssertEqual(DisconnectClassifier.stopReasonName(3), "noNetworkAvailable")
        XCTAssertEqual(DisconnectClassifier.stopReasonName(15), "sleep")
        XCTAssertFalse(DisconnectClassifier.stopReasonIsPassive(1))
        XCTAssertTrue(DisconnectClassifier.stopReasonIsPassive(2))
    }
    func testAppendingCoreLineAlignsTimestamp() {
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let next = LogHistory.appendingCoreLine("disconnect kind=manual cause=user",
                                                to: PersistedLogState(coreLines: ["a"],
                                                                      coreLineTimestamps: [1]),
                                                now: now)
        XCTAssertEqual(next.coreLines.count, 2)
        XCTAssertEqual(next.coreLineTimestamps.last, now.timeIntervalSince1970)
    }
}
