import XCTest
@testable import TsubasaCore

/// 2026-12-31 field log: hotSwitch to jp-cloud-v6 canary-verified at
/// 15:29:06, then the *old* session's TCP/TLS escalation failure
/// callback fired at 15:29:10 and its reconnect overwrote the new good
/// session. `running` cannot distinguish the two (hotSwitch sets it
/// back to true), so stale work is keyed on `SessionGeneration`.
final class StaleReconnectAndHopPolicyTests: XCTestCase {

    func testHotSwitchInvalidatesOldReconnectGeneration() {
        var gen = SessionGeneration()
        let oldReconnect = gen.value
        XCTAssertTrue(gen.isCurrent(oldReconnect, running: true))

        // hotSwitch: stop() invalidates, start() runs the new session.
        gen.invalidate()
        XCTAssertFalse(
            gen.isCurrent(oldReconnect, running: true),
            "old reconnect/escalation callback must stay stale even though the new session is running")
        XCTAssertFalse(gen.owns(oldReconnect),
                       "stale reconnect must not clear the new session's reconnecting flag")

        let newSession = gen.value
        XCTAssertTrue(gen.isCurrent(newSession, running: true))
        XCTAssertTrue(gen.owns(newSession))
    }

    func testStoppedEngineRejectsEveryGeneration() {
        var gen = SessionGeneration()
        let captured = gen.value
        gen.invalidate() // stop()
        XCTAssertFalse(gen.isCurrent(captured, running: false))
        XCTAssertFalse(gen.isCurrent(gen.value, running: false))
    }

    func testReconnectWithinSameSessionKeepsGeneration() {
        // Path changes / failover reconnects do not invalidate: only
        // stop/start (hotSwitch) does, so a reconnect may install its
        // replacement session under the captured generation.
        let gen = SessionGeneration()
        XCTAssertTrue(gen.isCurrent(gen.value, running: true))
    }

    // MARK: - Port-hop anchoring

    func testDefaultConfigHasNoPortHop() {
        // Client default / subscription without hop= anchors on the
        // base port; hop is opt-in via an explicit range only.
        let cfg = TunnelConfig(server: "example.com:16100", pskHex: "00")
        XCTAssertEqual(cfg.portHop, "")
    }

    func testRoutineHopRotationNeverScheduled() {
        // Even with an explicit hop range + interval (existing configs
        // keep working), routine rotation must not gamble a live path
        // on a fresh port; QUIC/Chrome mimicry is the cover now.
        XCTAssertFalse(UDPMultiPath.shouldScheduleRoutineHop(hasHopRange: true, intervalSeconds: 120))
        XCTAssertFalse(UDPMultiPath.shouldScheduleRoutineHop(hasHopRange: true, intervalSeconds: 30))
        XCTAssertFalse(UDPMultiPath.shouldScheduleRoutineHop(hasHopRange: false, intervalSeconds: 120))
    }

    func testDeadPathFastRehopKeptWithHopRange() {
        XCTAssertTrue(UDPMultiPath.shouldFastRehopDeadPath(hasHopRange: true))
        XCTAssertFalse(UDPMultiPath.shouldFastRehopDeadPath(hasHopRange: false))
    }

    func testDispersedAnchorStillWorksWithHopRange() {
        // Existing hop configs retain dispersed placement: path 1
        // anchors on the base port outside the hop range.
        let p = UDPMultiPath.dispersedPort(
            pathIndex: 1, pathCount: 2, basePort: 16100,
            hopRange: (15000, 15999), existingPorts: [15234])
        XCTAssertEqual(p, 16100)
    }
}
