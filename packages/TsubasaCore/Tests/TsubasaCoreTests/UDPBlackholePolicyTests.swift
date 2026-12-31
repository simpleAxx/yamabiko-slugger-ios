import XCTest
@testable import TsubasaCore

final class UDPBlackholePolicyTests: XCTestCase {
    // MARK: - Mode eligibility

    func testUDPFirstModesRunCanaryEscalateAndRecover() {
        for mode in ["auto", "udp", "faketcp-auto", " UDP ", "Auto", ""] {
            XCTAssertTrue(UDPBlackholePolicy.isUDPFirstMode(mode), mode)
            XCTAssertTrue(UDPBlackholePolicy.shouldRunCanary(mode: mode), mode)
            XCTAssertTrue(UDPBlackholePolicy.shouldProbeUDPRecovery(mode: mode), mode)
            XCTAssertTrue(
                UDPBlackholePolicy.shouldEscalateToStream(
                    mode: mode, consecutiveDeadUDPs: UDPBlackholePolicy.escalationThreshold
                ),
                mode
            )
        }
    }

    func testNonUDPPrimaryModesNeverEnterBlackholeMachinery() {
        for mode in ["tcp", "faketcp", "TCP"] {
            XCTAssertFalse(UDPBlackholePolicy.isUDPFirstMode(mode), mode)
            XCTAssertFalse(UDPBlackholePolicy.shouldRunCanary(mode: mode), mode)
            XCTAssertFalse(UDPBlackholePolicy.shouldProbeUDPRecovery(mode: mode), mode)
            XCTAssertFalse(
                UDPBlackholePolicy.shouldEscalateToStream(mode: mode, consecutiveDeadUDPs: 99),
                mode
            )
        }
    }

    func testEscalationRequiresThresholdStreak() {
        XCTAssertFalse(UDPBlackholePolicy.shouldEscalateToStream(mode: "udp", consecutiveDeadUDPs: 0))
        XCTAssertFalse(UDPBlackholePolicy.shouldEscalateToStream(mode: "udp", consecutiveDeadUDPs: 1))
        XCTAssertTrue(UDPBlackholePolicy.shouldEscalateToStream(mode: "udp", consecutiveDeadUDPs: 2))
        XCTAssertTrue(UDPBlackholePolicy.shouldEscalateToStream(mode: "udp", consecutiveDeadUDPs: 3))
    }

    // MARK: - Dead-session counting

    /// Build 82 field sequence on a `transport=udp` node: a healthy session
    /// dies after ~43 min in the background, then fresh sessions handshake
    /// fine but deliver zero downstream bytes. The second consecutive
    /// zero-progress death must escalate to TCP/TLS.
    func testBuild82SequenceEscalatesOnSecondZeroProgressSession() {
        // Healthy long-lived session (substantial traffic) dies: first strike.
        var streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: 0,
            sessionAgeSeconds: 43 * 60,
            sessionBytesDown: 50_000_000,
            canaryVerified: true
        )
        XCTAssertEqual(streak, 1)
        XCTAssertFalse(UDPBlackholePolicy.shouldEscalateToStream(mode: "udp", consecutiveDeadUDPs: streak))

        // Fresh session handshakes + canary verifies, but data plane is
        // blackholed (down=0) and failover declares it dead after ~7 s.
        streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: streak,
            sessionAgeSeconds: 7,
            sessionBytesDown: 0,
            canaryVerified: true
        )
        XCTAssertEqual(streak, 2)
        XCTAssertTrue(UDPBlackholePolicy.shouldEscalateToStream(mode: "udp", consecutiveDeadUDPs: streak))
    }

    func testCanaryUnackedSessionsExtendStreak() {
        var streak = 0
        streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: streak, sessionAgeSeconds: 4, sessionBytesDown: 0, canaryVerified: false
        )
        XCTAssertEqual(streak, 1)
        streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: streak, sessionAgeSeconds: 4, sessionBytesDown: 128, canaryVerified: false
        )
        XCTAssertEqual(streak, 2)
        XCTAssertTrue(UDPBlackholePolicy.shouldEscalateToStream(mode: "auto", consecutiveDeadUDPs: streak))
    }

    func testTrickleDataDoesNotBreakStreak() {
        // A few hundred bytes (e.g. one DNS reply) is not data-plane recovery.
        let streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: 1, sessionAgeSeconds: 9, sessionBytesDown: 512, canaryVerified: true
        )
        XCTAssertEqual(streak, 2)
        XCTAssertFalse(UDPBlackholePolicy.shouldResetDeadCount(sessionBytesDown: 512))
    }

    func testSubstantialTrafficSessionDeathIsFirstStrike() {
        let streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: 5,
            sessionAgeSeconds: 60,
            sessionBytesDown: UDPBlackholePolicy.substantialProgressBytes,
            canaryVerified: true
        )
        XCTAssertEqual(streak, 1)
        XCTAssertTrue(
            UDPBlackholePolicy.shouldResetDeadCount(
                sessionBytesDown: UDPBlackholePolicy.substantialProgressBytes
            )
        )
    }

    func testLongLivedVerifiedLowTrafficSessionDeathIsFirstStrike() {
        // Idle/low-traffic but verified for a long time: healthy session,
        // its death retries UDP first instead of escalating immediately.
        let streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: 1,
            sessionAgeSeconds: UDPBlackholePolicy.longLivedSessionSeconds,
            sessionBytesDown: 1024,
            canaryVerified: true
        )
        XCTAssertEqual(streak, 1)
    }

    func testLongLivedUnverifiedSessionStillExtendsStreak() {
        // Never verified and near-zero downstream: no evidence it ever worked.
        let streak = UDPBlackholePolicy.recordDeadSession(
            previousCount: 1,
            sessionAgeSeconds: 600,
            sessionBytesDown: 0,
            canaryVerified: false
        )
        XCTAssertEqual(streak, 2)
    }

    func testResetThresholdBoundary() {
        XCTAssertFalse(
            UDPBlackholePolicy.shouldResetDeadCount(
                sessionBytesDown: UDPBlackholePolicy.substantialProgressBytes - 1
            )
        )
        XCTAssertTrue(
            UDPBlackholePolicy.shouldResetDeadCount(
                sessionBytesDown: UDPBlackholePolicy.substantialProgressBytes
            )
        )
    }
}
