import Foundation
import XCTest
@testable import TsubasaCore

/// CapBrief (`frame.FieldBrief`) wire vectors and sooner/beside stripe
/// classification, against official Go `internal/frame/frame.go`,
/// `link/fields.go` and `internal/stream/{conn,stripe,brief}.go`.
final class CapBriefBesideTests: XCTestCase {

    private func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// Go `AppendBrief` vectors: path|ctr24, packets24|bytes-top,
    /// bytes-low24, recvAt24, hold24 clamped to briefMask.
    func testBriefEncodeGoVectors() {
        var b: [UInt8] = []
        FrameCodec.appendBrief(&b, AckPayload(
            path: 3, ctr: 0x1234_5678, packets: 0x9ABC_DEF0,
            bytes: 0x1122_3344_5566_7788, recvAtMicros: 0x99AA_BBCC_DDEE_FF00,
            holdMicros: 0x0102_0304
        ))
        XCTAssertEqual(b.count, FrameCodec.briefLen)
        XCTAssertEqual(FrameCodec.briefLen, FrameCodec.ackLen - 20)
        XCTAssertEqual(hex(b), "03345678bcdef055667788eeff00ffffff")

        var c: [UInt8] = []
        FrameCodec.appendBrief(&c, AckPayload(
            path: 0, ctr: 1, packets: 1, bytes: 1400,
            recvAtMicros: 123_456_789, holdMicros: 250,
            came0: 0x8000_0000_0000_0001, came1: 2
        ), includeCame: true)
        XCTAssertEqual(c.count, FrameCodec.briefCameLen)
        XCTAssertEqual(
            hex(c),
            "00000001000001000005785bcd150000fa"
                + "80000000000000010000000000000002"
        )

        // Came that says nothing is not written (Go appendCame).
        var d: [UInt8] = []
        FrameCodec.appendBrief(&d, AckPayload(
            path: 15, ctr: (1 << 56) - 1, packets: (1 << 40) + 5,
            bytes: (1 << 33) + 7, recvAtMicros: (1 << 48) + 9,
            holdMicros: UInt32.max
        ), includeCame: true)
        XCTAssertEqual(d.count, FrameCodec.briefLen)
        XCTAssertEqual(hex(d), "0fffffff00000500000007000009ffffff")
    }

    func testBriefParseLowBytesAndHoldSaturation() {
        let v = Data([0x03, 0x34, 0x56, 0x78, 0xBC, 0xDE, 0xF0, 0x55,
                      0x66, 0x77, 0x88, 0xEE, 0xFF, 0x00, 0xFF, 0xFF, 0xFF])
        let a = FrameCodec.parseBrief(v)
        XCTAssertEqual(a?.path, 3)
        XCTAssertEqual(a?.ctr, 0x34_5678)
        XCTAssertEqual(a?.packets, 0xBC_DEF0)
        XCTAssertEqual(a?.bytes, 0x5566_7788)
        XCTAssertEqual(a?.recvAtMicros, 0xEE_FF00)
        XCTAssertEqual(a?.holdMicros, UInt32.max) // briefMask: longer than it can say
        XCTAssertEqual(a?.hasCame, false)
        XCTAssertNil(FrameCodec.parseBrief(Data(v.prefix(16))))
        XCTAssertEqual(FrameCodec.fieldBrief, 0x05)
    }

    /// Go `frame.Near`, including the wrapping cases `whole` relies on.
    func testNear() {
        XCTAssertEqual(FrameCodec.near(by: 0x100_0000, low: 5, bits: 24), 0x100_0005)
        XCTAssertEqual(FrameCodec.near(by: 100, low: 0xFF_FFF0, bits: 24), UInt64.max - 15)
        XCTAssertEqual(FrameCodec.near(by: 1 << 32, low: 7, bits: 32), (1 << 32) + 7)
        XCTAssertEqual(FrameCodec.near(by: 0, low: 0, bits: 24), 0)
    }

    /// Brief is used exactly where both ends announced it: session caps
    /// are the intersection, so a peer without CapBrief never sees one
    /// and its (never-sent) brief reports would not be read.
    func testBriefGateIsCapsIntersection() throws {
        let psk = Data(repeating: 0x42, count: 32)
        func session(peerCaps: UInt64) throws -> TsubasaSession {
            let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.allCapabilities)
            let resp = try TsubasaResponder(psk: psk, caps: peerCaps)
            let (reply, _) = try resp.accept(hello: try initr.makeHello())
            return try initr.finish(response: reply)
        }
        let both = try session(peerCaps: TsubasaCrypto.allCapabilities)
        XCTAssertTrue(both.hasCapability(TsubasaCrypto.capBrief))
        let peerWithout = try session(
            peerCaps: TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capBrief
        )
        XCTAssertFalse(peerWithout.hasCapability(TsubasaCrypto.capBrief))
        XCTAssertFalse(peerWithout.peerAnnounced(TsubasaCrypto.capBrief))
    }

    /// `Session.Sent` restore: only counters actually sealed, by low 24.
    func testSentCounterRestore() throws {
        let psk = Data(repeating: 0x24, count: 32)
        let caps = TsubasaCrypto.allCapabilities
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, _) = try resp.accept(hello: try initr.makeHello())
        let sess = try initr.finish(response: reply)
        XCTAssertNil(sess.sentCounter(path: 0, low24: 0)) // nothing sent yet
        _ = sess.seal(path: 0, plaintext: Data([1]))
        _ = sess.seal(path: 0, plaintext: Data([2]))
        let ctr = sess.sentCounter(path: 0, low24: 1)
        XCTAssertNotNil(ctr)
        XCTAssertEqual(ctr.map { TsubasaPacketHeader.parse(counter: $0).number }, 1)
        // A low24 ahead of everything sent names no packet: no guessing.
        XCTAssertNil(sess.sentCounter(path: 0, low24: 5))
        XCTAssertNil(sess.sentCounter(path: 1, low24: 0))
    }

    /// Official `fill`/`waited`: sooner is less than half the busiest
    /// lately; beside adds waited-for (answer < one round trip's worth)
    /// and a 312-reading peer.
    func testSoonerBesideClassify() {
        let worth: UInt64 = 100_000
        // Small answer beside a download: beside.
        var r = StreamSoonerBeside.classify(
            lately: 1_000, busiest: 1_000_000, answer: 2_000, worth: worth, reads312: true)
        XCTAssertTrue(r.sooner && r.beside)
        // Same stream after a round trip's worth: sooner, not beside.
        r = StreamSoonerBeside.classify(
            lately: 1_000, busiest: 1_000_000, answer: worth, worth: worth, reads312: true)
        XCTAssertTrue(r.sooner && !r.beside)
        // The download itself: neither.
        r = StreamSoonerBeside.classify(
            lately: 1_000_000, busiest: 1_000_000, answer: 0, worth: worth, reads312: true)
        XCTAssertFalse(r.sooner || r.beside)
        // Exactly half is not sooner; no 312, no beside stripe kind.
        r = StreamSoonerBeside.classify(
            lately: 500, busiest: 1_000, answer: 0, worth: worth, reads312: true)
        XCTAssertFalse(r.sooner)
        r = StreamSoonerBeside.classify(
            lately: 1, busiest: 1_000, answer: 0, worth: worth, reads312: false)
        XCTAssertTrue(r.sooner && !r.beside)
        // Nothing known of the path (worth 0): not waited-for.
        r = StreamSoonerBeside.classify(
            lately: 1, busiest: 1_000, answer: 0, worth: 0, reads312: true)
        XCTAssertFalse(r.beside)
    }

    func testWaitsNext() {
        XCTAssertTrue(StreamSoonerBeside.waits(
            lately: 10, busiest: 10_000, remaining: 4 * 1200, maxPacket: 1200))
        XCTAssertFalse(StreamSoonerBeside.waits(
            lately: 10, busiest: 10_000, remaining: 4 * 1200 + 1, maxPacket: 1200))
        XCTAssertFalse(StreamSoonerBeside.waits(
            lately: 10_000, busiest: 10_000, remaining: 100, maxPacket: 1200))
    }
}
