import XCTest
@testable import YamabikoShared

final class IPCPolicyTests: XCTestCase {
    private let t0 = Date(timeIntervalSince1970: 1_800_000_000)

    // MARK: - Channel selection

    func testXPCFirstUntilItFailsThenLoopbackPreferred() {
        var policy = TunnelIPCChannelPolicy()
        XCTAssertEqual(policy.order(cmd: "status", hasSession: true, hasLoopbackToken: true, now: t0),
                       [.xpc, .loopback])
        policy.recordXPCFailure(now: t0)
        XCTAssertTrue(policy.preferLoopback)
        XCTAssertEqual(policy.order(cmd: "status", hasSession: true, hasLoopbackToken: true, now: t0.addingTimeInterval(1)),
                       [.loopback, .xpc])
        XCTAssertEqual(policy.order(cmd: "logs", hasSession: true, hasLoopbackToken: true, now: t0.addingTimeInterval(1)),
                       [.loopback, .xpc])
    }

    func testXPCReprobeOnlyOnStatusAfterInterval() {
        var policy = TunnelIPCChannelPolicy()
        policy.recordXPCFailure(now: t0)
        // Side-effect commands never probe first, even after the interval.
        let later = t0.addingTimeInterval(TunnelIPCChannelPolicy.xpcProbeInterval + 1)
        XCTAssertEqual(policy.order(cmd: "switch:abc", hasSession: true, hasLoopbackToken: true, now: later),
                       [.loopback, .xpc])
        XCTAssertEqual(policy.order(cmd: "mesh:reconnect", hasSession: true, hasLoopbackToken: true, now: later),
                       [.loopback, .xpc])
        // Status re-probes XPC once the interval has elapsed.
        XCTAssertEqual(policy.order(cmd: "status", hasSession: true, hasLoopbackToken: true, now: later),
                       [.xpc, .loopback])
        // A failed probe re-arms the interval.
        policy.recordXPCFailure(now: later)
        XCTAssertEqual(policy.order(cmd: "status", hasSession: true, hasLoopbackToken: true, now: later.addingTimeInterval(30)),
                       [.loopback, .xpc])
    }

    func testXPCSuccessRestoresPreference() {
        var policy = TunnelIPCChannelPolicy()
        policy.recordXPCFailure(now: t0)
        policy.recordXPCSuccess()
        XCTAssertFalse(policy.preferLoopback)
        XCTAssertEqual(policy.order(cmd: "status", hasSession: true, hasLoopbackToken: true, now: t0),
                       [.xpc, .loopback])
    }

    func testMissingTokenOrSession() {
        var policy = TunnelIPCChannelPolicy()
        policy.recordXPCFailure(now: t0)
        XCTAssertEqual(policy.order(cmd: "status", hasSession: true, hasLoopbackToken: false, now: t0),
                       [.xpc])
        XCTAssertEqual(policy.order(cmd: "status", hasSession: false, hasLoopbackToken: true, now: t0),
                       [.loopback])
        XCTAssertEqual(policy.order(cmd: "status", hasSession: false, hasLoopbackToken: false, now: t0),
                       [])
    }

    // MARK: - Toast grace

    func testTransientFailureNeverToasts() {
        var policy = IPCErrorToastPolicy()
        XCTAssertFalse(policy.shouldToast(message: "xpc empty", now: t0, suppressed: false))
        XCTAssertFalse(policy.shouldToast(message: "xpc empty", now: t0.addingTimeInterval(3), suppressed: false))
        policy.recordSuccess()
        // Clock reset: a later isolated failure starts a fresh grace.
        XCTAssertFalse(policy.shouldToast(message: "xpc empty", now: t0.addingTimeInterval(30), suppressed: false))
        XCTAssertFalse(policy.shouldToast(message: "xpc empty", now: t0.addingTimeInterval(35), suppressed: false))
    }

    func testPersistentFailureToastsOnceAfterGrace() {
        var policy = IPCErrorToastPolicy()
        XCTAssertFalse(policy.shouldToast(message: "dual fail", now: t0, suppressed: false))
        XCTAssertFalse(policy.shouldToast(message: "dual fail", now: t0.addingTimeInterval(9), suppressed: false))
        XCTAssertTrue(policy.shouldToast(message: "dual fail", now: t0.addingTimeInterval(10), suppressed: false))
        // Same message does not re-toast.
        XCTAssertFalse(policy.shouldToast(message: "dual fail", now: t0.addingTimeInterval(11), suppressed: false))
        // A distinct message after the grace toasts again.
        XCTAssertTrue(policy.shouldToast(message: "other fail", now: t0.addingTimeInterval(12), suppressed: false))
    }

    func testSuppressedWindowNeverStartsClock() {
        var policy = IPCErrorToastPolicy()
        // Extension restart window: failures while suppressed.
        XCTAssertFalse(policy.shouldToast(message: "dual fail", now: t0, suppressed: true))
        XCTAssertFalse(policy.shouldToast(message: "dual fail", now: t0.addingTimeInterval(30), suppressed: true))
        // Once unsuppressed the grace runs from the first real failure.
        XCTAssertFalse(policy.shouldToast(message: "dual fail", now: t0.addingTimeInterval(31), suppressed: false))
        XCTAssertFalse(policy.shouldToast(message: "dual fail", now: t0.addingTimeInterval(40), suppressed: false))
        XCTAssertTrue(policy.shouldToast(message: "dual fail", now: t0.addingTimeInterval(41), suppressed: false))
    }
}
