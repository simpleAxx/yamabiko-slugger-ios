import XCTest
@testable import TsubasaCore

/// Build 102: Mesh talk token / bestSession alignment with official
/// `neighbour.best()`, `Mesh.ended`, and `Conn.EndedThere`.
final class MeshTalkTokenTests: XCTestCase {

    func testBestScoreDirectOutranksRelayAndInitiatorBreaksTies() {
        // Official best(): direct +2, mine == first +1, newest wins ties.
        XCTAssertEqual(MeshRuntime.sessionPreferenceScore(isDirect: true, matchesInitiator: true), 3)
        XCTAssertEqual(MeshRuntime.sessionPreferenceScore(isDirect: true, matchesInitiator: false), 2)
        XCTAssertEqual(MeshRuntime.sessionPreferenceScore(isDirect: false, matchesInitiator: true), 1)
        XCTAssertEqual(MeshRuntime.sessionPreferenceScore(isDirect: false, matchesInitiator: false), 0)
        // A direct session the peer made still outranks a relayed session
        // we made: both ends must agree on the spoken session.
        XCTAssertGreaterThan(
            MeshRuntime.sessionPreferenceScore(isDirect: true, matchesInitiator: false),
            MeshRuntime.sessionPreferenceScore(isDirect: false, matchesInitiator: true)
        )
    }

    func testTalkEndedActionIsExclusive() {
        // Ended there: peer half goes over, own half is NOT rotated.
        XCTAssertEqual(MeshRuntime.talkEndedAction(endedThere: true), .peerHalfOver)
        // Ended here: own half rotates, peer half is NOT marked over.
        // Doing both blocked receiveTalk for the peer's unchanged half.
        XCTAssertEqual(MeshRuntime.talkEndedAction(endedThere: false), .rotateOwnHalf)
    }

    func testFarewellMarksEndedThere() throws {
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            maxPacket: { 1200 }
        ))
        XCTAssertFalse(conn.endedThere)
        XCTAssertFalse(conn.isClosed)
        conn.receive(StreamConn.farewell())
        // Receive is processed on the conn queue; poll briefly.
        let deadline = Date().addingTimeInterval(2.0)
        while !conn.isClosed && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertTrue(conn.isClosed)
        XCTAssertTrue(conn.endedThere)
    }

    func testLocalCloseDoesNotMarkEndedThere() {
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            maxPacket: { 1200 }
        ))
        conn.close()
        XCTAssertTrue(conn.isClosed)
        XCTAssertFalse(conn.endedThere)
    }
}
