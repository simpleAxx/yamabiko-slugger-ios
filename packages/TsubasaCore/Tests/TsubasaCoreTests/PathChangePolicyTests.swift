import XCTest
@testable import TsubasaCore

final class PathChangePolicyTests: XCTestCase {
    func testSignatureIgnoresEverythingExceptPrimaryInterfaceAndIPv4() {
        let a = PathChangePolicy.signature(
            status: "satisfied", isExpensive: false,
            primaryInterface: "en0", primaryIPv4: "192.168.1.5"
        )
        // Same primary interface + IPv4 -> identical signature regardless of
        // IPv6 rotation / non-primary churn (those never enter the inputs).
        let b = PathChangePolicy.signature(
            status: "satisfied", isExpensive: false,
            primaryInterface: "en0", primaryIPv4: "192.168.1.5"
        )
        XCTAssertEqual(a, b)
        XCTAssertFalse(PathChangePolicy.shouldAct(previous: a, current: b, satisfied: true))
    }

    func testRealTransitionsAct() {
        let wifi = PathChangePolicy.signature(
            status: "satisfied", isExpensive: false,
            primaryInterface: "en0", primaryIPv4: "192.168.1.5"
        )
        let cellular = PathChangePolicy.signature(
            status: "satisfied", isExpensive: true,
            primaryInterface: "pdp_ip0", primaryIPv4: "10.0.0.2"
        )
        let wifiNewNetwork = PathChangePolicy.signature(
            status: "satisfied", isExpensive: false,
            primaryInterface: "en0", primaryIPv4: "172.16.0.9"
        )
        XCTAssertTrue(PathChangePolicy.shouldAct(previous: wifi, current: cellular, satisfied: true))
        XCTAssertTrue(PathChangePolicy.shouldAct(previous: wifi, current: wifiNewNetwork, satisfied: true))
    }

    func testFirstObservationAndUnsatisfiedNeverAct() {
        let sig = PathChangePolicy.signature(
            status: "satisfied", isExpensive: false,
            primaryInterface: "en0", primaryIPv4: "192.168.1.5"
        )
        XCTAssertFalse(PathChangePolicy.shouldAct(previous: "", current: sig, satisfied: true))
        XCTAssertFalse(PathChangePolicy.shouldAct(previous: sig, current: "other", satisfied: false))
    }

    func testProbeVerdict() {
        // Download still flowing -> skip.
        XCTAssertTrue(PathChangePolicy.shouldSkipReconnect(
            bytesDownBefore: 1_000, bytesDownAfter: 2_000, progressAdvanced: false
        ))
        // Idle but keepalive echo / ACK progress -> skip.
        XCTAssertTrue(PathChangePolicy.shouldSkipReconnect(
            bytesDownBefore: 1_000, bytesDownAfter: 1_000, progressAdvanced: true
        ))
        // Silent session -> reconnect.
        XCTAssertFalse(PathChangePolicy.shouldSkipReconnect(
            bytesDownBefore: 1_000, bytesDownAfter: 1_000, progressAdvanced: false
        ))
    }

    func testDebounceAndProbeWindows() {
        XCTAssertGreaterThanOrEqual(PathChangePolicy.debounceSeconds, 3)
        XCTAssertLessThanOrEqual(PathChangePolicy.debounceSeconds, 5)
        XCTAssertGreaterThan(PathChangePolicy.probeWaitSeconds, 0)
        XCTAssertLessThanOrEqual(PathChangePolicy.probeWaitSeconds, 2)
    }
}
