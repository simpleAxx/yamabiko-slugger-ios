import Foundation
import XCTest
@testable import TsubasaCore

/// P1/P2 Mesh boundary-audit fixes (2027-01-01): pure-policy coverage
/// for dial backoff/makes gating, candidate filtering, agreedPlace
/// moves, keepalive, DHT freshness, best-session SID tie-break, serial
/// clamping, whereabouts day window, shared-id validation and record
/// runs truncation.
final class MeshP1P2Tests: XCTestCase {
    typealias P = MeshSessionPolicy

    // MARK: Prune after sleep: ask before pruning

    func testPruneAfterSleepAsksFirst() {
        // rxAge huge (device slept) but never asked since: ask, not prune.
        XCTAssertEqual(
            P.pruneAction(isSilent: false, rxAge: 3600, unanswered: 0,
                          superseded: false, anomalyAskAge: nil),
            .ask)
        // Asked recently, still inside the proof window: keep asking.
        XCTAssertEqual(
            P.pruneAction(isSilent: false, rxAge: 3600, unanswered: 0,
                          superseded: false, anomalyAskAge: 5),
            .ask)
        // Asked >=10 s ago and still unheard past the hard cap: prune.
        XCTAssertEqual(
            P.pruneAction(isSilent: false, rxAge: 3600, unanswered: 0,
                          superseded: false, anomalyAskAge: 10),
            .prune)
    }

    // MARK: PQ responder zombie

    func testPQResponderRetiresOnErrorAndZombieTimeout() {
        XCTAssertEqual(
            MeshPQRecovery.action(isPQPending: true, hasError: true, age: 0.5, mine: false),
            .retire)
        XCTAssertEqual(
            MeshPQRecovery.action(isPQPending: true, hasError: false, age: 15.9, mine: false),
            .none)
        XCTAssertEqual(
            MeshPQRecovery.action(isPQPending: true, hasError: false, age: 16.0, mine: false),
            .retire)
        // Initiator behaviour unchanged.
        XCTAssertEqual(
            MeshPQRecovery.action(isPQPending: true, hasError: false, age: 0, mine: true),
            .tick)
        XCTAssertEqual(
            MeshPQRecovery.action(isPQPending: true, hasError: false, age: 8.0, mine: true),
            .retire)
    }

    // MARK: Dial backoff / makes gating

    func testDialBackoff() {
        XCTAssertEqual(P.dialBackoff(failures: 0, forced: false), 3)
        XCTAssertEqual(P.dialBackoff(failures: 1, forced: false), 6)
        XCTAssertEqual(P.dialBackoff(failures: 3, forced: false), 24)
        XCTAssertEqual(P.dialBackoff(failures: 10, forced: false), 60)
        XCTAssertEqual(P.dialBackoff(failures: 10, forced: true), 30)
        XCTAssertEqual(P.dialBackoff(failures: -2, forced: false), 3)
    }

    func testShouldDialMakesGating() {
        XCTAssertTrue(P.shouldDial(makes: true, forced: false, secondsWithoutSession: 0))
        XCTAssertTrue(P.shouldDial(makes: false, forced: true, secondsWithoutSession: 0))
        XCTAssertFalse(P.shouldDial(makes: false, forced: false, secondsWithoutSession: 9.9))
        XCTAssertTrue(P.shouldDial(makes: false, forced: false, secondsWithoutSession: 10))
    }

    // MARK: Keepalive

    func testKeepaliveDue() {
        XCTAssertTrue(P.keepaliveDue(txAge: 10, rxAge: 0, lastAskAge: 0))
        XCTAssertFalse(P.keepaliveDue(txAge: 2, rxAge: 12, lastAskAge: 0)) // Build 115: official 25 s quiet
        XCTAssertTrue(P.keepaliveDue(txAge: 2, rxAge: 25, lastAskAge: 0))
        // Continuous tx must not mask a dead rx path forever.
        XCTAssertTrue(P.keepaliveDue(txAge: 0.5, rxAge: 25, lastAskAge: 5))
        XCTAssertFalse(P.keepaliveDue(txAge: 0.5, rxAge: 25, lastAskAge: 1))
        XCTAssertFalse(P.keepaliveDue(txAge: 1, rxAge: 5, lastAskAge: 100))
    }

    // MARK: Candidate filtering

    private func ap(_ ip: MeshIP, _ port: UInt16 = 16100) -> MeshAddrPort {
        MeshAddrPort(ip: ip, port: port)
    }

    func testCandidateAllowed() {
        let lan = [MeshIP(v4: 192, 168, 1, 10)]
        // Public v4 always.
        XCTAssertTrue(P.candidateAllowed(ap(MeshIP(v4: 45, 196, 237, 235)),
                                         seen: false, near: false, moves: false, myLAN: lan))
        // Port 0 never.
        XCTAssertFalse(P.candidateAllowed(ap(MeshIP(v4: 45, 196, 237, 235), 0),
                                          seen: false, near: false, moves: false, myLAN: lan))
        // Metadata / loopback / link-local never.
        XCTAssertFalse(P.candidateAllowed(ap(MeshIP(v4: 169, 254, 169, 254)),
                                          seen: false, near: true, moves: false, myLAN: lan))
        XCTAssertFalse(P.candidateAllowed(ap(MeshIP(v4: 127, 0, 0, 1)),
                                          seen: false, near: true, moves: false, myLAN: lan))
        // Private near on same /24 only.
        XCTAssertTrue(P.candidateAllowed(ap(MeshIP(v4: 192, 168, 1, 20)),
                                         seen: false, near: true, moves: false, myLAN: lan))
        XCTAssertFalse(P.candidateAllowed(ap(MeshIP(v4: 192, 168, 2, 20)),
                                          seen: false, near: true, moves: false, myLAN: lan))
        XCTAssertFalse(P.candidateAllowed(ap(MeshIP(v4: 192, 168, 1, 20)),
                                          seen: false, near: false, moves: false, myLAN: lan))
        // CGNAT is not a LAN dial target.
        XCTAssertFalse(P.candidateAllowed(ap(MeshIP(v4: 100, 64, 1, 2)),
                                          seen: false, near: true, moves: false, myLAN: lan))
        // IPv6: global unicast only.
        let v6 = MeshIP.parse("2606:4700:4700::1111")!
        XCTAssertTrue(P.candidateAllowed(ap(v6), seen: false, near: false, moves: false, myLAN: lan))
        let ula = MeshIP.parse("fd00::1")!
        XCTAssertFalse(P.candidateAllowed(ap(ula), seen: false, near: true, moves: false, myLAN: lan))
        let ll = MeshIP.parse("fe80::1")!
        XCTAssertFalse(P.candidateAllowed(ap(ll), seen: false, near: true, moves: false, myLAN: lan))
    }

    func testRankCandidatesInterleaves() {
        let v6 = (1...6).map { ap(MeshIP.parse("2606:4700:4700::\($0)")!) }
        let pub = [ap(MeshIP(v4: 45, 196, 237, 235))]
        let ranked = P.rankCandidates(v6: v6, pubV4: pub, seenV4: [], lanV4: [], limit: 6)
        XCTAssertEqual(ranked.count, 6)
        // The reachable v4 is not crowded out by stale v6 entries.
        XCTAssertTrue(ranked.contains(pub[0]))
        XCTAssertEqual(ranked[1], pub[0])
    }

    // MARK: agreedPlace / moves

    func testAgreedPlaceMoves() {
        let a = MeshID(data: Data(repeating: 1, count: 8))!
        let b = MeshID(data: Data(repeating: 2, count: 8))!
        let ip = MeshIP(v4: 45, 196, 237, 235)
        // Same IP, different ports: NAT moves.
        let moves = MeshWireHelpers.agreedPlace([
            a: MeshAddrPort(ip: ip, port: 1000),
            b: MeshAddrPort(ip: ip, port: 2000),
        ])
        XCTAssertEqual(moves?.addr.ip, ip)
        XCTAssertEqual(moves?.moves, true)
        // Same IP and port from two reporters: stable.
        let stable = MeshWireHelpers.agreedPlace([
            a: MeshAddrPort(ip: ip, port: 1000),
            b: MeshAddrPort(ip: ip, port: 1000),
        ])
        XCTAssertEqual(stable?.moves, false)
        XCTAssertEqual(stable?.addr.port, 1000)
        // Port 0 reports do not vote.
        XCTAssertNil(MeshWireHelpers.agreedPlace([a: MeshAddrPort(ip: ip, port: 0)]))
        // A private report loses to a public one.
        let mixed = MeshWireHelpers.agreedPlace([
            a: MeshAddrPort(ip: MeshIP(v4: 192, 168, 1, 5), port: 1000),
            b: MeshAddrPort(ip: ip, port: 1000),
        ])
        XCTAssertEqual(mixed?.addr.ip, ip)
    }

    // MARK: DHT freshness

    func testDHTFoundFresh() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertTrue(P.dhtFoundFresh(when: now.addingTimeInterval(-1799), now: now))
        XCTAssertFalse(P.dhtFoundFresh(when: now.addingTimeInterval(-1801), now: now))
        XCTAssertTrue(P.dhtFoundFresh(when: now.addingTimeInterval(299), now: now))
        XCTAssertFalse(P.dhtFoundFresh(when: now.addingTimeInterval(301), now: now))
    }

    // MARK: Best candidate SID tie-break

    func testBestCandidateSIDTieBreakIsOrderIndependent() {
        let t0 = Date(timeIntervalSince1970: 1_000)
        let cands: [(score: Int, createdAt: Date, sid: UInt32)] = [
            (3, t0, 100),
            (3, t0.addingTimeInterval(0.5), 200),
        ]
        XCTAssertEqual(MeshRuntime.bestCandidateIndex(candidates: cands), 1)
        XCTAssertEqual(MeshRuntime.bestCandidateIndex(candidates: Array(cands.reversed())), 0)
        // Clearly newer wins over SID.
        let newer: [(score: Int, createdAt: Date, sid: UInt32)] = [
            (3, t0, 999),
            (3, t0.addingTimeInterval(5), 1),
        ]
        XCTAssertEqual(MeshRuntime.bestCandidateIndex(candidates: newer), 1)
    }

    // MARK: Serial clamp / nextHalf

    func testMeshSerialClamped() {
        XCTAssertEqual(MeshSerial.clamped(Date(timeIntervalSince1970: -100)), 0)
        XCTAssertEqual(MeshSerial.clamped(Date(timeIntervalSince1970: 1_800_000_000)), 1_800_000_000)
        XCTAssertEqual(
            MeshSerial.clamped(Date(timeIntervalSince1970: 9_999_999_999)),
            UInt32.max)
    }

    func testNextHalfNeverEqualsOld() {
        for _ in 0..<200 {
            XCTAssertNotEqual(P.nextHalf(excluding: 42), 42)
            XCTAssertNotEqual(P.nextHalf(excluding: nil), 0)
        }
    }

    // MARK: Whereabouts day window

    func testWhereaboutsDaysWindow() {
        // 2027-01-02 03:00 UTC: yesterday included (within 6 h).
        let early = Date(timeIntervalSince1970: 1_798_761_600 + 3 * 3600)
        let earlyDays = MeshWhereaboutsCodec.days(of: early)
        XCTAssertEqual(earlyDays.count, 2)
        XCTAssertEqual(earlyDays[1], earlyDays[0] - 1)
        // 21:00 UTC: tomorrow included (within 6 h of midnight).
        let late = Date(timeIntervalSince1970: 1_798_761_600 + 21 * 3600)
        let lateDays = MeshWhereaboutsCodec.days(of: late)
        XCTAssertEqual(lateDays.count, 2)
        XCTAssertEqual(lateDays[1], lateDays[0] + 1)
        // Midday: today only.
        let mid = Date(timeIntervalSince1970: 1_798_761_600 + 12 * 3600)
        XCTAssertEqual(MeshWhereaboutsCodec.days(of: mid).count, 1)
    }

    // MARK: Shared id validation / removeShared safety

    func testSharedIDValidation() {
        XCTAssertTrue(MeshDirectoryStore.isValidSharedID("abc-123_XYZ"))
        XCTAssertFalse(MeshDirectoryStore.isValidSharedID(""))
        XCTAssertFalse(MeshDirectoryStore.isValidSharedID("."))
        XCTAssertFalse(MeshDirectoryStore.isValidSharedID(".."))
        XCTAssertFalse(MeshDirectoryStore.isValidSharedID("a/b"))
        XCTAssertFalse(MeshDirectoryStore.isValidSharedID(String(repeating: "a", count: 65)))
    }

    func testRemoveSharedDotDoesNotDeleteRoot() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("mesh-p1p2-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let store = MeshDirectoryStore(rootURL: root)
        try store.removeShared(id: ".")
        try store.removeShared(id: "..")
        XCTAssertTrue(FileManager.default.fileExists(atPath: root.path))
    }

    // MARK: Record runs truncation on scalar boundary

    func testRecordRunsMultibyteTruncationRoundTrips() throws {
        let key = MeshKey()
        let net = try MeshNetwork(owner: key.signingKey.publicKey.rawRepresentation)
        let node = MeshID(data: Data(repeating: 7, count: 8))!
        // Long multibyte runs string: truncation must not split a scalar.
        let runs = String(repeating: "黄", count: 200)
        let record = MeshRecord(node: node, version: 1, runs: runs)
        let raw = try record.sign(net: net, key: key)
        let parsed = try MeshRecord.parse(raw)
        XCTAssertLessThanOrEqual(parsed.runs.utf8.count, MeshRecord.maxRuns)
        XCTAssertFalse(parsed.runs.isEmpty)
    }

    // MARK: Public-reachable exclusions

    func testIsPubliclyReachableExclusions() {
        XCTAssertFalse(MeshIP(v4: 198, 18, 0, 1).isPubliclyReachable)
        XCTAssertFalse(MeshIP(v4: 240, 0, 0, 1).isPubliclyReachable)
        XCTAssertFalse(MeshIP(v4: 192, 0, 2, 1).isPubliclyReachable)
        XCTAssertFalse(MeshIP(v4: 198, 51, 100, 1).isPubliclyReachable)
        XCTAssertFalse(MeshIP(v4: 203, 0, 113, 1).isPubliclyReachable)
        XCTAssertTrue(MeshIP(v4: 45, 196, 237, 235).isPubliclyReachable)
    }
}
