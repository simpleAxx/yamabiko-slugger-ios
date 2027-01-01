import Foundation
import XCTest
@testable import TsubasaCore

/// Build 100: mesh two-step PQ upgrade recovery.
///
/// Root cause (log id66): iOS dials plain, `pqInitiate()` sends the KEM key
/// first flight, the Go peer collects it and upgrades to phase 1 at once, but
/// MeshRuntime never drove `pqTick()` to re-request lost ciphertext symbols.
/// With phase-1 keys still missing locally, every phase-1 packet threw
/// authFailed and six in a row (~1 s) retired the session — far inside the
/// official 8 s PQ recovery window — so re-handshakes looped forever.
final class MeshPQRecoveryTests: XCTestCase {

    // MARK: - phaseNotReady classification / tracker

    func testClassifyPhaseNotReady() {
        XCTAssertEqual(MeshDecodeFailureKind.classify(TsubasaCryptoError.phaseNotReady), .phaseNotReady)
        XCTAssertFalse(MeshDecodeFailureKind.phaseNotReady.provesKeysMatch)
    }

    func testPhaseNotReadyNeverRetires() {
        var tracker = MeshDecodeFailureTracker()
        for _ in 0..<50 {
            XCTAssertFalse(tracker.noteFailure(.phaseNotReady))
        }
        XCTAssertEqual(tracker.consecutiveAuthFailures, 0)
        XCTAssertEqual(tracker.phaseNotReadyTotal, 50)
        XCTAssertTrue(tracker.diagnostic.contains("phaseNotReadyTotal=50"))
    }

    func testPhaseNotReadyNeitherAdvancesNorResetsAuthStreak() {
        var tracker = MeshDecodeFailureTracker()
        for _ in 0..<5 { XCTAssertFalse(tracker.noteFailure(.authFailed)) }
        XCTAssertFalse(tracker.noteFailure(.phaseNotReady))
        XCTAssertEqual(tracker.consecutiveAuthFailures, 5)
        // A genuine auth failure (keys installed, AEAD open failed) still retires.
        XCTAssertTrue(tracker.noteFailure(.authFailed))
    }

    // MARK: - PQ recovery decision

    func testPQRecoveryAction() {
        // Not pending: nothing to drive, however old / errored.
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: false, hasError: false, age: 0, mine: true), .none)
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: false, hasError: true, age: 60, mine: true), .none)
        // Pending inside the official 8 s window: keep ticking.
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: false, age: 0, mine: true), .tick)
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: false, age: 7.9, mine: true), .tick)
        // Pending past the window, or PQ error: retire and re-dial.
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: false, age: 8.0, mine: true), .retire)
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: false, age: 30, mine: true), .retire)
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: true, age: 0.5, mine: true), .retire)
        XCTAssertEqual(MeshPQRecovery.pendingTimeout, TsubasaLink.pqTimeoutSeconds)
        // Responder waits for the initiator's KEM flight, but a PQ
        // error is terminal and twice the initiator window with no
        // completion is a zombie: retire either way (P1/P2 audit).
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: false, age: 0, mine: false), .none)
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: false, age: 15.9, mine: false), .none)
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: false, age: 30, mine: false), .retire)
        XCTAssertEqual(MeshPQRecovery.action(isPQPending: true, hasError: true, age: 30, mine: false), .retire)
    }

    func testPQTickThrottle() {
        let now = Date()
        XCTAssertTrue(MeshPQRecovery.shouldTick(lastTickAt: nil, now: now, rttSeconds: 0.2))
        // Inside the RTT-based interval: no second flight.
        XCTAssertFalse(MeshPQRecovery.shouldTick(lastTickAt: now, now: now.addingTimeInterval(0.05), rttSeconds: 0.2))
        // Past it: tick again.
        XCTAssertTrue(MeshPQRecovery.shouldTick(lastTickAt: now, now: now.addingTimeInterval(1.0), rttSeconds: 0.2))
        XCTAssertEqual(MeshPQRecovery.tickInterval(rttSeconds: 0.2), TsubasaLink.pqWaitSeconds(rttSeconds: 0.2))
    }

    // MARK: - End-to-end: peer upgrades first, pqTick recovers the ciphertext

    /// Reproduces id66 exactly: deliver the whole KEM key flight to the peer
    /// (it upgrades immediately), drop every ciphertext symbol on the way
    /// back, then the peer's phase-1 traffic must surface as phaseNotReady —
    /// not authFailed — and a pqTick kemHave must recover the upgrade.
    func testPhase1BeforeCiphertextIsPhaseNotReadyAndPqTickRecovers() throws {
        let psk = Data(repeating: 0x42, count: 32)
        let caps = TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let hello = try initr.makeHello()
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: hello)
        let cliSess = try initr.finish(response: reply)
        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        XCTAssertTrue(cliLink.isPQPending)

        // KEM key flight reaches the peer; ciphertext flight is lost entirely.
        var ctFlight: [Data] = []
        for p in try cliLink.pqInitiate() {
            for ev in try srvLink.decode(p) {
                if case .reply(let frames) = ev { ctFlight.append(contentsOf: frames) }
            }
        }
        XCTAssertTrue(srvLink.isSecured, "peer upgrades as soon as the key completes")
        XCTAssertFalse(ctFlight.isEmpty)
        XCTAssertTrue(cliLink.isPQPending, "ciphertext never arrived: still pending")
        XCTAssertFalse(cliLink.isSecured)

        // Peer phase-1 traffic now hits our missing phase-1 keys.
        let phase1 = try srvLink.encode(Data("mesh gossip".utf8))
        XCTAssertFalse(phase1.isEmpty)
        for w in phase1 {
            XCTAssertThrowsError(try cliLink.decode(w)) { err in
                XCTAssertEqual(err as? TsubasaCryptoError, .phaseNotReady)
                XCTAssertEqual(MeshDecodeFailureKind.classify(err), .phaseNotReady)
            }
        }
        // Even a flood of them must not retire the session.
        var tracker = MeshDecodeFailureTracker()
        for _ in 0..<20 { XCTAssertFalse(tracker.noteFailure(.phaseNotReady)) }

        // pqTick (kemHave) asks the peer to re-send ciphertext; deliver the
        // replies (plus the originally lost flight is NOT used) until done.
        var rounds = 0
        while cliLink.isPQPending && rounds < 24 {
            rounds += 1
            let tick = cliLink.pqTick()
            XCTAssertFalse(tick.isEmpty, "initiator pqTick must emit kemHave/key frames")
            var back: [Data] = []
            for p in tick {
                for ev in try srvLink.decode(p) {
                    if case .reply(let frames) = ev { back.append(contentsOf: frames) }
                }
            }
            for p in back {
                _ = try cliLink.decode(p)
            }
        }
        XCTAssertFalse(cliLink.isPQPending, "pqTick recovery must complete the upgrade")
        XCTAssertTrue(cliLink.isSecured)

        // Phase-1 data flows both ways after recovery.
        var got: Data?
        for w in try srvLink.encode(Data("after-recovery".utf8)) {
            for ev in try cliLink.decode(w) {
                if case .data(let payload, _, _) = ev { got = payload }
            }
        }
        XCTAssertEqual(got, Data("after-recovery".utf8))
    }

    /// pqTick is initiator-only: the responder side has nothing to drive
    /// (maintenance ticks every pending session; this must stay a no-op).
    func testResponderPqTickIsNoOp() throws {
        let psk = Data(repeating: 0x42, count: 32)
        let caps = TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let hello = try initr.makeHello()
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: hello)
        _ = try initr.finish(response: reply)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        XCTAssertTrue(srvLink.isPQPending)
        XCTAssertTrue(srvLink.pqTick().isEmpty)
    }
}
