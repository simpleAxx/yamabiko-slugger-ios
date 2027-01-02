import XCTest
@testable import TsubasaCore

/// Build 103: Mesh session-keeping alignment items 1-7 (official
/// `relay/mesh.go` best/makes/reachedAt/other/doubt, `link/paths.go`
/// Silent/Ask/Farewell, `relay/pq.go` initiator-only PQ).
final class MeshSessionAlignmentTests: XCTestCase {

    // MARK: 1. bestSession tie-break: same score, newest wins, any order

    func testBestCandidateTieBreakNewestWinsRegardlessOfOrder() {
        let t0 = Date(timeIntervalSince1970: 1_000)
        let t1 = t0.addingTimeInterval(10)
        let t2 = t0.addingTimeInterval(20)
        // List order is not append order (direct completion prepends), so
        // every permutation of equal scores must pick the newest (t2).
        let orders: [[(score: Int, createdAt: Date)]] = [
            [(3, t0), (3, t1), (3, t2)],
            [(3, t2), (3, t1), (3, t0)],
            [(3, t1), (3, t2), (3, t0)],
            [(3, t2), (3, t0), (3, t1)],
        ]
        for cands in orders {
            let i = MeshRuntime.bestCandidateIndex(candidates: cands)
            XCTAssertNotNil(i)
            XCTAssertEqual(cands[i!].createdAt, t2)
        }
        // Score still dominates age: an older direct+initiator (3) beats a
        // newer relay+peer-made (0).
        let mixed: [(score: Int, createdAt: Date)] = [(0, t2), (3, t0), (2, t1)]
        XCTAssertEqual(MeshRuntime.bestCandidateIndex(candidates: mixed), 1)
        // Equal score and equal creation time: later position wins
        // (official backward iteration over append order).
        let same: [(score: Int, createdAt: Date)] = [(2, t0), (2, t0)]
        XCTAssertEqual(MeshRuntime.bestCandidateIndex(candidates: same), 1)
        XCTAssertNil(MeshRuntime.bestCandidateIndex(candidates: [(score: Int, createdAt: Date)]()))
    }

    // MARK: 2. shouldInitiate: official makes/reachedAt

    func testMakesTruthTable() {
        // The end that cannot be sent to makes the sessions.
        XCTAssertTrue(MeshSessionPolicy.makes(myReached: false, peerReached: true, myIDIsLower: false))
        XCTAssertFalse(MeshSessionPolicy.makes(myReached: true, peerReached: false, myIDIsLower: true))
        // Both or neither reached: lower ID makes, from either side the
        // two answers are opposite (exactly one maker).
        XCTAssertTrue(MeshSessionPolicy.makes(myReached: true, peerReached: true, myIDIsLower: true))
        XCTAssertFalse(MeshSessionPolicy.makes(myReached: true, peerReached: true, myIDIsLower: false))
        XCTAssertTrue(MeshSessionPolicy.makes(myReached: false, peerReached: false, myIDIsLower: true))
        XCTAssertFalse(MeshSessionPolicy.makes(myReached: false, peerReached: false, myIDIsLower: false))
    }

    func testIsReachedSelfReportedMustBePublic() {
        func place(_ ip: MeshIP, seen: Bool = false, near: Bool = false) -> MeshPlace {
            MeshPlace(addr: MeshAddrPort(ip: ip, port: 16100), seen: seen, near: near)
        }
        let pub = MeshIP(v4: 45, 196, 237, 235)
        // cert.at is trusted as written.
        XCTAssertTrue(MeshSessionPolicy.isReached(certAt: [MeshAddrPort(ip: MeshIP(v4: 10, 0, 0, 1), port: 1)], saidAt: []))
        // Self-reported public, neither seen nor near: reached.
        XCTAssertTrue(MeshSessionPolicy.isReached(certAt: [], saidAt: [place(pub)]))
        // Seen (reflexive) or near (LAN) self-reports do not count.
        XCTAssertFalse(MeshSessionPolicy.isReached(certAt: [], saidAt: [place(pub, seen: true)]))
        XCTAssertFalse(MeshSessionPolicy.isReached(certAt: [], saidAt: [place(pub, near: true)]))
        // Self-reported private / CGNAT / loopback must not flip makes().
        XCTAssertFalse(MeshSessionPolicy.isReached(certAt: [], saidAt: [place(MeshIP(v4: 192, 168, 1, 2))]))
        XCTAssertFalse(MeshSessionPolicy.isReached(certAt: [], saidAt: [place(MeshIP(v4: 100, 64, 1, 2))]))
        XCTAssertFalse(MeshSessionPolicy.isReached(certAt: [], saidAt: [place(MeshIP(v4: 127, 0, 0, 1))]))
        XCTAssertFalse(MeshSessionPolicy.isReached(certAt: [], saidAt: []))
    }

    // MARK: 3. Prune: silent probability decides, anomalies ask first

    func testPruneActionAsksBeforePruning() {
        typealias P = MeshSessionPolicy
        // Healthy: keep.
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 5, unanswered: 0, superseded: false, anomalyAskAge: nil), .keep)
        // Old mis-prune triggers now ask instead of pruning.
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 5, unanswered: 4, superseded: false, anomalyAskAge: nil), .ask)
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 26, unanswered: 0, superseded: false, anomalyAskAge: nil), .ask)
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 1, unanswered: 0, superseded: true, anomalyAskAge: nil), .ask)
        // Even long-asked, a non-superseded session is not pruned on
        // wall-clock alone inside the hard cap: silence decides.
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 60, unanswered: 30, superseded: false, anomalyAskAge: 55), .ask)
        // Silent (probabilistic need met / Over) prunes at once.
        XCTAssertEqual(P.pruneAction(isSilent: true, rxAge: 1, unanswered: 0, superseded: false, anomalyAskAge: nil), .prune)
        // Hard cap and long-unheard superseded duplicates prune.
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 121, unanswered: 0, superseded: false, anomalyAskAge: 100), .prune)
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 30, unanswered: 0, superseded: true, anomalyAskAge: 10), .prune)
        XCTAssertEqual(P.pruneAction(isSilent: false, rxAge: 30, unanswered: 0, superseded: true, anomalyAskAge: 9), .ask)
    }

    // MARK: 5. Non-best low-frequency ask

    func testNonBestAskDue() {
        XCTAssertFalse(MeshSessionPolicy.nonBestAskDue(txAge: 10, rxAge: 10))
        XCTAssertTrue(MeshSessionPolicy.nonBestAskDue(txAge: 20, rxAge: 0))
        XCTAssertTrue(MeshSessionPolicy.nonBestAskDue(txAge: 5, rxAge: 25))
        XCTAssertFalse(MeshSessionPolicy.nonBestAskDue(txAge: 4, rxAge: 25))
    }

    // MARK: 6. other / doubt

    func testOtherShouldRetire() {
        // Have on the other session, spoken long enough: retire spoken.
        XCTAssertTrue(MeshSessionPolicy.otherShouldRetire(
            saidHave: true, spokenAge: 2.0, spokenAnswerTime: 0.5, otherAnswerTime: 1.0))
        // Spoken only just now: the have may have crossed in flight.
        XCTAssertFalse(MeshSessionPolicy.otherShouldRetire(
            saidHave: true, spokenAge: 0.5, spokenAnswerTime: 0.5, otherAnswerTime: 1.0))
        XCTAssertFalse(MeshSessionPolicy.otherShouldRetire(
            saidHave: false, spokenAge: 60, spokenAnswerTime: 0.5, otherAnswerTime: 1.0))
    }

    func testDoubtDue() {
        // New record version, spoken >=3 s, peer lists no link to us.
        XCTAssertTrue(MeshSessionPolicy.doubtDue(askedVersion: 1, saidVersion: 2, spokenAge: 3, peerListsUs: false))
        XCTAssertTrue(MeshSessionPolicy.doubtDue(askedVersion: nil, saidVersion: 2, spokenAge: 10, peerListsUs: false))
        // Once per version.
        XCTAssertFalse(MeshSessionPolicy.doubtDue(askedVersion: 2, saidVersion: 2, spokenAge: 10, peerListsUs: false))
        // Too soon after speakOn, or peer does list us.
        XCTAssertFalse(MeshSessionPolicy.doubtDue(askedVersion: 1, saidVersion: 2, spokenAge: 2.9, peerListsUs: false))
        XCTAssertFalse(MeshSessionPolicy.doubtDue(askedVersion: 1, saidVersion: 2, spokenAge: 10, peerListsUs: true))
    }

    // MARK: 6. keepOver on every open path

    func testKeepOverAllPaths() throws {
        let psk = Data(repeating: 0x42, count: 32)
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let hello = try initr.makeHello()
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, _) = try resp.accept(hello: hello)
        let cliSess = try initr.finish(response: reply)
        let link = try TsubasaLink(session: cliSess, maxWire: 1360)
        let wires = link.encodeKeepOverAllPaths(anew: true)
        // At least the one open path, each a distinct sealed datagram.
        XCTAssertFalse(wires.isEmpty)
        XCTAssertEqual(Set(wires).count, wires.count)
        // ask() likewise covers every open path (keepalive alignment).
        XCTAssertEqual(link.ask().count, wires.count)
    }

    func testDirectUpgradeDialCadence() {
        // No session: dial immediately.
        XCTAssertTrue(MeshSessionPolicy.directUpgradeDue(hasFreshAny: false, lastDirectDialAge: 0))
        // Fresh relay, never tried direct: try once.
        XCTAssertTrue(MeshSessionPolicy.directUpgradeDue(hasFreshAny: true, lastDirectDialAge: nil))
        // Fresh relay, tried 10 s ago: wait (was: every tick = storm).
        XCTAssertFalse(MeshSessionPolicy.directUpgradeDue(hasFreshAny: true, lastDirectDialAge: 10))
        XCTAssertTrue(MeshSessionPolicy.directUpgradeDue(hasFreshAny: true, lastDirectDialAge: 60))
    }

    func testRelayOnlyRedialAndOtherGuards() {
        XCTAssertTrue(MeshSessionPolicy.shouldDial(makes: false, forced: false, secondsWithoutSession: 0, relayOnlyWithCandidates: true))
        XCTAssertFalse(MeshSessionPolicy.shouldDial(makes: false, forced: false, secondsWithoutSession: 0))
        // other(): spoken younger than 2 s never retires (was: 20 ms floor).
        XCTAssertFalse(MeshSessionPolicy.otherShouldRetire(saidHave: true, spokenAge: 0.5, spokenAnswerTime: 0.02, otherAnswerTime: 0.02))
        XCTAssertTrue(MeshSessionPolicy.otherShouldRetire(saidHave: true, spokenAge: 3, spokenAnswerTime: 0.02, otherAnswerTime: 0.02))
    }
}
