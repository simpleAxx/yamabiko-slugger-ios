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

    /// Build 85 field sequence (2026-12-31, jp-aliyun): UDP handshakes
    /// fine (rtt 71-175 ms) but every session delivers down=0, and every
    /// TCP/TLS escalation dial times out after ~10 s because the node
    /// serves UDP only. After the first failed escalation the cooldown
    /// must suppress further escalations so UDP retries immediately;
    /// once it lapses, one escalation probe is allowed again.
    func testFailedStreamEscalationSuppressesFurtherEscalationsDuringCooldown() {
        let cooldown = UDPBlackholePolicy.streamEscalationCooldownSeconds
        // No prior failure: escalation allowed at threshold.
        XCTAssertTrue(UDPBlackholePolicy.shouldEscalateToStream(
            mode: "udp", consecutiveDeadUDPs: 25,
            lastStreamEscalationFailureAgeSeconds: nil
        ))
        XCTAssertFalse(UDPBlackholePolicy.streamEscalationInCooldown(
            lastStreamEscalationFailureAgeSeconds: nil
        ))
        // Just failed / inside cooldown: suppressed however long the streak.
        for age in [0.0, 14.0, cooldown - 1] {
            XCTAssertFalse(UDPBlackholePolicy.shouldEscalateToStream(
                mode: "udp", consecutiveDeadUDPs: 25,
                lastStreamEscalationFailureAgeSeconds: age
            ), "age=\(age)")
            XCTAssertTrue(UDPBlackholePolicy.streamEscalationInCooldown(
                lastStreamEscalationFailureAgeSeconds: age
            ), "age=\(age)")
        }
        // Cooldown lapsed: probe again.
        XCTAssertTrue(UDPBlackholePolicy.shouldEscalateToStream(
            mode: "udp", consecutiveDeadUDPs: 25,
            lastStreamEscalationFailureAgeSeconds: cooldown
        ))
        XCTAssertFalse(UDPBlackholePolicy.streamEscalationInCooldown(
            lastStreamEscalationFailureAgeSeconds: cooldown
        ))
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

    // MARK: - Node switch + reconnect backoff (log id=47)

    func testNodeSwitchRequiresStreakFallbackAndCooldown() {
        XCTAssertFalse(UDPBlackholePolicy.shouldSwitchNode(
            mode: "udp", consecutiveDeadUDPs: 3, hasFallback: true, secondsSinceLastSwitch: .infinity))
        XCTAssertTrue(UDPBlackholePolicy.shouldSwitchNode(
            mode: "udp", consecutiveDeadUDPs: 4, hasFallback: true, secondsSinceLastSwitch: .infinity))
        XCTAssertFalse(UDPBlackholePolicy.shouldSwitchNode(
            mode: "udp", consecutiveDeadUDPs: 9, hasFallback: false, secondsSinceLastSwitch: .infinity))
        XCTAssertFalse(UDPBlackholePolicy.shouldSwitchNode(
            mode: "udp", consecutiveDeadUDPs: 9, hasFallback: true, secondsSinceLastSwitch: 60))
        XCTAssertTrue(UDPBlackholePolicy.shouldSwitchNode(
            mode: "auto", consecutiveDeadUDPs: 9, hasFallback: true,
            secondsSinceLastSwitch: UDPBlackholePolicy.nodeSwitchCooldownSeconds))
        XCTAssertFalse(UDPBlackholePolicy.shouldSwitchNode(
            mode: "tcp", consecutiveDeadUDPs: 9, hasFallback: true, secondsSinceLastSwitch: .infinity))
    }

    func testReconnectBackoffLadderCapsAt30s() {
        XCTAssertEqual(UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: 0), 0)
        XCTAssertEqual(UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: 2), 0)
        XCTAssertEqual(UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: 3), 2)
        XCTAssertEqual(UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: 4), 5)
        XCTAssertEqual(UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: 5), 10)
        XCTAssertEqual(UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: 6), 20)
        XCTAssertEqual(UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: 26), 30)
    }

    func testTunnelConfigFallbacksRoundTripAndOldPayload() throws {
        var cfg = TunnelConfig(name: "jp-aliyun", server: "8.209.253.31:16100", pskHex: String(repeating: "ab", count: 32))
        cfg.fallbacks = [TunnelConfig(name: "jp-cloud-v6", server: "[2001:db8::1]:16100", pskHex: String(repeating: "cd", count: 32))]
        let data = try JSONEncoder().encode(cfg)
        let back = try JSONDecoder().decode(TunnelConfig.self, from: data)
        XCTAssertEqual(back.fallbacks.count, 1)
        XCTAssertEqual(back.fallbacks.first?.name, "jp-cloud-v6")
        // Old payload without fallback_nodes decodes as none.
        let old = #"{"name":"a","server":"1.2.3.4:16100","psk_hex":""# + String(repeating: "ab", count: 32) + "\"}"
        let decoded = try JSONDecoder().decode(TunnelConfig.self, from: Data(old.utf8))
        XCTAssertTrue(decoded.fallbacks.isEmpty)
    }
}
