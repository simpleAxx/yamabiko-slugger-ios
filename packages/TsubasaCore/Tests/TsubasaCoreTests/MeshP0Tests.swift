import XCTest
@testable import TsubasaCore

/// Build 104 P0 Mesh fixes (boundary audit 2027-01-01, part 1):
/// 1. network-change self-deadlock (collect-then-send; policy-free, the
///    regression is structural — `sendSealed` is no longer called under
///    `stateLock` in `handleNetworkPathChange`),
/// 2. unauthenticated packets moving `remoteAddr` / counting auth failures,
/// 3. forced-relay have triggering `other` ping-pong,
/// 4. revocation/downgrade (`lessens`) + beside cleanup,
/// 5. exit SSRF via hostname resolution,
/// 6. beside-talk unbounded allocation + concurrent duplicate creation.
/// The decision logic lives in `MeshSessionPolicy` pure functions so it
/// is testable without a two-runtime harness.
final class MeshP0Tests: XCTestCase {

    // MARK: - 2. Unauthenticated source must not count auth failures

    func testAuthFailureCountsOnlyFromKnownAddress() throws {
        let known = MeshAddrPort(ip: try XCTUnwrap(MeshIP.parse("203.0.113.7")), port: 51820)
        let spoofed = MeshAddrPort(ip: try XCTUnwrap(MeshIP.parse("198.51.100.9")), port: 51820)
        let roamedPort = MeshAddrPort(ip: known.ip, port: 40000)

        XCTAssertTrue(MeshSessionPolicy.authFailureCounts(source: known, known: known))
        // Replay from a spoofed source: never counts toward retirement.
        XCTAssertFalse(MeshSessionPolicy.authFailureCounts(source: spoofed, known: known))
        // Same IP, new port (NAT rebinding) is unproven until a packet
        // from it decodes successfully and moves remoteAddr.
        XCTAssertFalse(MeshSessionPolicy.authFailureCounts(source: roamedPort, known: known))
        // Relayed (via) delivery: the relay sees the SID in the bare
        // datagram and could inject garbage; never counts.
        XCTAssertFalse(MeshSessionPolicy.authFailureCounts(source: nil, known: known))
        XCTAssertFalse(MeshSessionPolicy.authFailureCounts(source: known, known: nil))
        XCTAssertFalse(MeshSessionPolicy.authFailureCounts(source: nil, known: nil))
    }

    // MARK: - 3. Forced-relay have must not retire the spoken session

    func testOtherDoesNotRetireOnForcedRelayHave() {
        // Old behaviour: have on any other session, spoken long enough,
        // retires the spoken session.
        XCTAssertTrue(MeshSessionPolicy.otherShouldRetire(
            saidHave: true, spokenAge: 30, spokenAnswerTime: 2, otherAnswerTime: 5))
        // P0: the same have arriving on a forced-relay (lane) session is
        // not evidence the peer speaks there — no retirement, no ping-pong.
        XCTAssertFalse(MeshSessionPolicy.otherShouldRetire(
            saidHave: true, spokenAge: 30, spokenAnswerTime: 2, otherAnswerTime: 5,
            haveOnForcedRelay: true))
        // Crossing-in-flight protection is unchanged.
        XCTAssertFalse(MeshSessionPolicy.otherShouldRetire(
            saidHave: true, spokenAge: 1, spokenAnswerTime: 2, otherAnswerTime: 5))
        XCTAssertFalse(MeshSessionPolicy.otherShouldRetire(
            saidHave: false, spokenAge: 30, spokenAnswerTime: 2, otherAnswerTime: 5))
    }

    // MARK: - 4. lessens (revocation / downgrade)

    private func cert(can: MeshRights, only: [MeshGrant] = []) throws -> MeshCert {
        MeshCert(
            can: can,
            key: try MeshPublic(sign: Data(repeating: 1, count: 32),
                                agree: Data(repeating: 2, count: 32)),
            name: "peer",
            only: only
        )
    }

    func testLessenedDetectsDowngrade() throws {
        let me = MeshID.zero
        let full = try cert(can: [.open, .leave, .manage, .admit])
        // First sight never lessens.
        XCTAssertFalse(MeshSessionPolicy.lessened(was: nil, now: full, selfID: me))
        // Unchanged / upgraded rights do not lessen.
        XCTAssertFalse(MeshSessionPolicy.lessened(was: full, now: full, selfID: me))
        let upgraded = try cert(can: [.open, .leave, .manage, .admit, .exit])
        XCTAssertFalse(MeshSessionPolicy.lessened(was: full, now: upgraded, selfID: me))
        // Losing any of open/leave/manage lessens.
        for lost in [MeshRights.open, .leave, .manage] {
            let downgraded = try cert(can: full.can.subtracting(lost))
            XCTAssertTrue(
                MeshSessionPolicy.lessened(was: full, now: downgraded, selfID: me),
                "losing \(lost) must lessen")
        }
        // Losing admit/exit/relay (what others have of it) does not.
        let noAdmit = try cert(can: [.open, .leave, .manage])
        XCTAssertFalse(MeshSessionPolicy.lessened(was: full, now: noAdmit, selfID: me))
        // Gaining revoked/invited lessens even if rights are kept.
        let revoked = try cert(can: full.can.union(.revoked))
        XCTAssertTrue(MeshSessionPolicy.lessened(was: full, now: revoked, selfID: me))
        let invited = try cert(can: full.can.union(.invited))
        XCTAssertTrue(MeshSessionPolicy.lessened(was: full, now: invited, selfID: me))
    }

    func testLessenedDetectsLostGrantNamingUs() throws {
        let me = try XCTUnwrap(MeshID(hex: "0102030405060708"))
        let other = try XCTUnwrap(MeshID(hex: "1112131415161718"))
        let grantToMe = MeshGrant(of: me, what: ":22")
        let grantElsewhere = MeshGrant(of: other, what: ":22")
        let guest = try cert(can: [], only: [grantToMe, grantElsewhere])
        // Losing the grant that names this node lessens.
        let lostMine = try cert(can: [], only: [grantElsewhere])
        XCTAssertTrue(MeshSessionPolicy.lessened(was: guest, now: lostMine, selfID: me))
        // Losing a grant naming someone else does not.
        let lostTheirs = try cert(can: [], only: [grantToMe])
        XCTAssertFalse(MeshSessionPolicy.lessened(was: guest, now: lostTheirs, selfID: me))
        // Gaining grants does not lessen.
        XCTAssertFalse(MeshSessionPolicy.lessened(was: lostMine, now: guest, selfID: me))
    }

    // MARK: - 5. Exit/behind resolved-address policy (SSRF)

    func testExitAddressAllowed() {
        // Public address + exit grant: allowed.
        XCTAssertTrue(MeshSessionPolicy.exitAddressAllowed(
            isBehind: false, isPubliclyReachable: true, mayBehind: false, mayOut: true))
        // Hostname resolving to a private/metadata address under only an
        // exit grant: refused (the SSRF case).
        XCTAssertFalse(MeshSessionPolicy.exitAddressAllowed(
            isBehind: false, isPubliclyReachable: false, mayBehind: false, mayOut: true))
        XCTAssertFalse(MeshSessionPolicy.exitAddressAllowed(
            isBehind: false, isPubliclyReachable: false, mayBehind: true, mayOut: true))
        // Behind prefix needs the behind grant, exit grant is not enough.
        XCTAssertFalse(MeshSessionPolicy.exitAddressAllowed(
            isBehind: true, isPubliclyReachable: false, mayBehind: false, mayOut: true))
        XCTAssertTrue(MeshSessionPolicy.exitAddressAllowed(
            isBehind: true, isPubliclyReachable: false, mayBehind: true, mayOut: false))
        // Behind prefix that is also public still needs the behind grant.
        XCTAssertFalse(MeshSessionPolicy.exitAddressAllowed(
            isBehind: true, isPubliclyReachable: true, mayBehind: false, mayOut: true))
        // No grants at all.
        XCTAssertFalse(MeshSessionPolicy.exitAddressAllowed(
            isBehind: false, isPubliclyReachable: true, mayBehind: false, mayOut: false))
    }

    func testMetadataAndPrivateAddressesAreNotPubliclyReachable() throws {
        for literal in ["169.254.169.254", "10.0.0.5", "192.168.1.1", "172.16.0.1",
                        "100.64.0.1", "127.0.0.1", "0.0.0.0"] {
            let ip = try XCTUnwrap(MeshIP.parse(literal), literal)
            XCTAssertFalse(ip.isPubliclyReachable, literal)
            XCTAssertFalse(MeshSessionPolicy.exitAddressAllowed(
                isBehind: false, isPubliclyReachable: ip.isPubliclyReachable,
                mayBehind: false, mayOut: true), literal)
        }
    }

    // MARK: - 6. Beside admission caps

    func testBesideAdmissionCaps() {
        XCTAssertTrue(MeshSessionPolicy.besideAdmission(
            existingForPeer: 0, existingTotal: 0, isExistingToken: false))
        XCTAssertTrue(MeshSessionPolicy.besideAdmission(
            existingForPeer: MeshSessionPolicy.maxBesideTalksPerPeer - 1,
            existingTotal: MeshSessionPolicy.maxBesideTalksTotal - 1,
            isExistingToken: false))
        // Per-peer cap.
        XCTAssertFalse(MeshSessionPolicy.besideAdmission(
            existingForPeer: MeshSessionPolicy.maxBesideTalksPerPeer,
            existingTotal: MeshSessionPolicy.maxBesideTalksPerPeer,
            isExistingToken: false))
        // Global cap binds even for a peer with none of its own.
        XCTAssertFalse(MeshSessionPolicy.besideAdmission(
            existingForPeer: 0,
            existingTotal: MeshSessionPolicy.maxBesideTalksTotal,
            isExistingToken: false))
        // Reusing an existing token allocates nothing: always admitted.
        XCTAssertTrue(MeshSessionPolicy.besideAdmission(
            existingForPeer: MeshSessionPolicy.maxBesideTalksPerPeer,
            existingTotal: MeshSessionPolicy.maxBesideTalksTotal,
            isExistingToken: true))
    }

    func testBesideTokenHalfCheck() {
        // The receiveTalk isBesideOf gate: a token minted from the peer's
        // half passes, one minted from another half does not.
        let peerHalf: UInt32 = 0x1234_5678
        let token = MeshWireHelpers.besideToken(half: peerHalf)
        XCTAssertTrue(MeshWireHelpers.isBeside(token))
        XCTAssertTrue(MeshWireHelpers.isBesideOf(token: token, half: peerHalf))
        XCTAssertFalse(MeshWireHelpers.isBesideOf(token: token, half: peerHalf ^ 0x0001))
    }
}
