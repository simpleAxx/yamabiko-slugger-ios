import XCTest
@testable import TsubasaCore

final class AdaptivePathPolicyTests: XCTestCase {
    func testTargetPathsLadder() {
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 4, frequentCount: 0), 4)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 4, frequentCount: 1), 4)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 4, frequentCount: 2), 2)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 4, frequentCount: 3), 2)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 4, frequentCount: 4), 1)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 8, frequentCount: 2), 4)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 8, frequentCount: 3), 2)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 2, frequentCount: 2), 1)
        XCTAssertEqual(AdaptivePathPolicy.targetPaths(configuredPaths: 1, frequentCount: 9), 1)
    }

    func testFrequentBlackholesAutoReduce() {
        var state = AdaptivePathPolicy.State(configuredPaths: 4)
        var decision = AdaptivePathPolicy.recordBlackhole(state: &state, now: 1_000)
        XCTAssertEqual(decision.frequentCount, 1)
        XCTAssertFalse(decision.reduced)
        XCTAssertFalse(decision.recommendFewerPaths)
        XCTAssertEqual(state.effectivePaths, 4)

        decision = AdaptivePathPolicy.recordBlackhole(state: &state, now: 1_060)
        XCTAssertEqual(decision.frequentCount, 2)
        XCTAssertTrue(decision.reduced)
        XCTAssertTrue(decision.recommendFewerPaths)
        XCTAssertEqual(state.effectivePaths, 2)

        decision = AdaptivePathPolicy.recordBlackhole(state: &state, now: 1_120)
        XCTAssertEqual(state.effectivePaths, 2)
        decision = AdaptivePathPolicy.recordBlackhole(state: &state, now: 1_180)
        XCTAssertEqual(decision.frequentCount, 4)
        XCTAssertEqual(state.effectivePaths, 1)
    }

    func testBlackholesOutsideWindowDoNotAccumulate() {
        var state = AdaptivePathPolicy.State(configuredPaths: 4)
        _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: 0)
        let decision = AdaptivePathPolicy.recordBlackhole(
            state: &state, now: AdaptivePathPolicy.frequentWindowSeconds + 1
        )
        XCTAssertEqual(decision.frequentCount, 1)
        XCTAssertEqual(state.effectivePaths, 4)
    }

    func testConfiguredCeilingNeverExceeded() {
        var state = AdaptivePathPolicy.State(configuredPaths: 2)
        _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: 0)
        _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: 10)
        XCTAssertEqual(state.effectivePaths, 1)
        let decision = AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 1_000,
            sessionAgeSeconds: AdaptivePathPolicy.healthySessionSeconds,
            sessionBytesDown: AdaptivePathPolicy.healthyBytesDown,
            canaryVerified: true
        )
        XCTAssertTrue(decision.raised)
        XCTAssertEqual(state.effectivePaths, 2)
    }

    func testHealthySessionStepsBackUpOneRung() {
        var state = AdaptivePathPolicy.State(configuredPaths: 4)
        for t in [0.0, 10.0, 20.0, 30.0] {
            _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: t)
        }
        XCTAssertEqual(state.effectivePaths, 1)
        var decision = AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 1_000,
            sessionAgeSeconds: 600,
            sessionBytesDown: 10_000_000,
            canaryVerified: true
        )
        XCTAssertTrue(decision.raised)
        XCTAssertEqual(state.effectivePaths, 2)
        // Cooldown blocks an immediate second step-up.
        decision = AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 1_100,
            sessionAgeSeconds: 600,
            sessionBytesDown: 10_000_000,
            canaryVerified: true
        )
        XCTAssertFalse(decision.raised)
        XCTAssertEqual(state.effectivePaths, 2)
        decision = AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 1_000 + AdaptivePathPolicy.raiseCooldownSeconds,
            sessionAgeSeconds: 600,
            sessionBytesDown: 10_000_000,
            canaryVerified: true
        )
        XCTAssertTrue(decision.raised)
        XCTAssertEqual(state.effectivePaths, 4)
    }

    func testUnhealthySessionDoesNotRaise() {
        var state = AdaptivePathPolicy.State(configuredPaths: 4)
        _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: 0)
        _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: 10)
        XCTAssertEqual(state.effectivePaths, 2)
        // Too young.
        XCTAssertFalse(AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 1_000, sessionAgeSeconds: 60,
            sessionBytesDown: 10_000_000, canaryVerified: true
        ).raised)
        // Too little downstream proof.
        XCTAssertFalse(AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 1_000, sessionAgeSeconds: 600,
            sessionBytesDown: 8_192, canaryVerified: true
        ).raised)
        // Canary never verified.
        XCTAssertFalse(AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 1_000, sessionAgeSeconds: 600,
            sessionBytesDown: 10_000_000, canaryVerified: false
        ).raised)
        // Blackhole too recent.
        XCTAssertFalse(AdaptivePathPolicy.recordHealthySession(
            state: &state, now: 100, sessionAgeSeconds: 600,
            sessionBytesDown: 10_000_000, canaryVerified: true
        ).raised)
        XCTAssertEqual(state.effectivePaths, 2)
    }

    func testUpdateConfiguredPathsKeepsHistoryAndClamps() {
        var state = AdaptivePathPolicy.State(configuredPaths: 4)
        _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: 0)
        _ = AdaptivePathPolicy.recordBlackhole(state: &state, now: 10)
        XCTAssertEqual(state.effectivePaths, 2)
        state.updateConfiguredPaths(8)
        XCTAssertEqual(state.configuredPaths, 8)
        XCTAssertEqual(state.effectivePaths, 2)
        XCTAssertEqual(state.blackholeEvents.count, 2)
        state.updateConfiguredPaths(1)
        XCTAssertEqual(state.effectivePaths, 1)
    }
}
