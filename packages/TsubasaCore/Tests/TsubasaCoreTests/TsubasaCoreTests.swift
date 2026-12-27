import Darwin
import Foundation
import os
import XCTest
@testable import TsubasaCore

final class TsubasaCoreTests: XCTestCase {
    func testArgon2idGoldenVectorsMatchGoDerivePSK() {
        let cases: [(String, String)] = [
            ("", "907a115508b7acec14018bb840ec9cde066b1182a99971c0a05e1c9f3f6e713b"),
            ("yamabiko-test-secret", "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"),
            ("你好世界-tsubasa-2026!", "48b8bd514d5226deca9d903a311c180d00cb409f430ea3e8ebb91b1f261cf878"),
        ]
        for (pw, expectedHex) in cases {
            XCTAssertEqual(Argon2id.derivePSKHex(password: pw), expectedHex)
        }
    }

    func testHKDFAndObfuscatorMatchGo() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let bind = Data("0123456789abcdef0123456789abcdef".utf8)
        let key = TsubasaCrypto.handshakeKey(psk: psk, bind: bind)
        let hex = key.withUnsafeBytes { raw in raw.map { String(format: "%02x", $0) }.joined() }
        XCTAssertEqual(hex, "e1d8acb3ce5085ef80b00f00d08af6cfbe2626a1148e3d4cd239cd2445bf6139")

        let expectedInner = try XCTUnwrap(ConfigParsers.decodeHex("12345678aabbccdd0102030405060708090a"))
        let goWrapped = try XCTUnwrap(ConfigParsers.decodeHex("645a6326041809ec03458a0f4953e321f05e8ed74963570849597f81cb36606a7b2e47"))
        let obf = Obfuscator(psk: psk, mode: .quic)
        XCTAssertEqual(try obf.unwrap(goWrapped), expectedInner)
        for i in 0..<32 {
            let payload = Data((0..<(17 + i * 19)).map { UInt8(($0 &* 31 &+ i) & 0xFF) })
            let w = obf.wrap(payload)
            XCTAssertEqual(try obf.unwrap(w), payload)
        }
        XCTAssertEqual(try obf.unwrap(goWrapped), expectedInner)
    }

    func testWireV2HandshakeVersionNegotiationAndV1Rejection() throws {
        XCTAssertEqual(TsubasaEngine.engineVersion, "3.4.0-swift")
        XCTAssertEqual(TsubasaCrypto.protocolVersion, 2)
        XCTAssertEqual(TsubasaCrypto.minProtocolVersion, 2)
        XCTAssertEqual(TsubasaCrypto.capHops, 1 << 6)

        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        for _ in 0..<16 {
            let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
            let hello = try initr.makeHello()
            XCTAssertGreaterThanOrEqual(hello.count, TsubasaCrypto.hsPadMin)
            XCTAssertLessThanOrEqual(hello.count, TsubasaCrypto.hsPadMax)
        }

        let initV2 = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let hello = try initV2.makeHello()
        let respV2 = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (reply, srvSess) = try respV2.accept(hello: hello)
        let cliSess = try initV2.finish(response: reply)
        XCTAssertEqual(cliSess.version, 2)
        XCTAssertEqual(srvSess.version, 2)
        XCTAssertTrue(cliSess.hasCapability(TsubasaCrypto.capStream))

        // v2 initiator vs v1-only responder must throw unsupportedVersion(peerMin: 1, peerMax: 1)
        let initMismatch = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream)
        let helloMismatch = try initMismatch.makeHello()
        let respV1 = try TsubasaResponder(psk: psk, caps: 0, minVersion: 1, maxVersion: 1)
        let (rejectReply, rejectSess) = try respV1.acceptAllowingReject(hello: helloMismatch)
        XCTAssertNil(rejectSess)
        XCTAssertThrowsError(try initMismatch.finish(response: rejectReply)) { err in
            if case TsubasaCryptoError.unsupportedVersion(let lo, let hi) = err {
                XCTAssertEqual(lo, 1)
                XCTAssertEqual(hi, 1)
            } else {
                XCTFail("Expected unsupportedVersion(1, 1), got \(err)")
            }
        }
    }

    func testWireV2FrameFlagsTrailingFieldsAndLinkFieldsStateMachine() throws {
        let body = FrameCodec.buildKeepalive(padTo: 1)
        var tlv: [UInt8] = []
        FrameCodec.appendField(&tlv, tag: FrameCodec.fieldSeen, value: [0x10, 0x00, 0x01])
        let joined = FrameCodec.joinFields(body: body, fields: tlv)
        XCTAssertEqual(joined[joined.startIndex] & FrameCodec.flagFields, FrameCodec.flagFields)

        let (splitBody, splitFields, want) = try FrameCodec.splitFields(joined)
        XCTAssertFalse(want)
        XCTAssertEqual(splitBody[splitBody.startIndex] & FrameCodec.typeBits, FrameType.keepalive.rawValue)
        XCTAssertEqual(splitFields, Data(tlv))

        // Full two-sided LinkFields roundtrip: FieldEvery, FieldShape, FieldReport, FieldSeen, 41B reserve
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let initr = try TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let hello = try initr.makeHello()
        let resp = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (reply, srvSess) = try resp.accept(hello: hello)
        let cliSess = try initr.finish(response: reply)

        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        cliLink.wantReports(0.250)
        srvLink.wantReports(0.250)

        let maxBefore = srvLink.maxStreamPayload()
        let (kaWire, _) = cliLink.keepaliveOn(path: 0)
        let srvEvs = try srvLink.decode(kaWire)
        XCTAssertTrue(srvEvs.contains { if case .answer(path: 0) = $0 { return true }; return false })
        // v313.05: maxStreamPayload() stays full-size; owedBytes() reports the 41B reservation for StreamConn.
        XCTAssertEqual(srvLink.maxStreamPayload(), maxBefore)
        XCTAssertEqual(srvLink.owedBytes(), 2 + FrameCodec.ackLen + 2)

        let srvReply = try XCTUnwrap(srvLink.tellOn(path: 0))
        let cliEvs = try cliLink.decode(srvReply)
        XCTAssertTrue(cliEvs.contains { if case .ack(path: 0, number: _) = $0 { return true }; return false })
        // Send FieldSeen back so both sides settle with isDue == false
        if let seenBack = cliLink.tellOn(path: 0) {
            _ = try srvLink.decode(seenBack)
        }
        XCTAssertFalse(cliLink.isDue)
        XCTAssertFalse(srvLink.isDue)

        // ProbeReq & Probe still decode cleanly under Wire v2
        let req = try FrameCodec.buildProbeReq(gen: 0, specs: [ProbeSpec(size: 64, count: 2)])
        let parsedReq = try FrameCodec.parse(req)
        XCTAssertEqual(parsedReq.type, .probeReq)
        XCTAssertEqual(parsedReq.specs.first?.size, 64)
    }

    func testFECAndFramesMatchGo() throws {
        let enc = FECEncoder()
        let s0 = Data("packet-zero-hello".utf8)
        let s1 = Data("packet-one-world-longer-payload!".utf8)
        let s2 = Data("pkt2".utf8)
        _ = enc.addSource(s0)
        _ = enc.addSource(s1)
        _ = enc.addSource(s2)
        let (metas, coded) = enc.seal(repairs: 2)
        XCTAssertEqual(metas[0], RepairMeta(gen: 0, k: 3, e: 34, seed: 0, mixed: false, r: 0))
        XCTAssertEqual(metas[1], RepairMeta(gen: 0, k: 3, e: 34, seed: 885_181_228, mixed: false, r: 1))
        XCTAssertEqual(coded[0].map { String(format: "%02x", $0) }.joined(), "004971f5d5b10000003cf1be0f59dabe00320f6eadec9f1da3a22104526ead045c89")
        XCTAssertEqual(coded[1].map { String(format: "%02x", $0) }.joined(), "00ca85e85e095d3604573da1af654abefbfeafb5d0f3d59370be361f10b5d01fb037")

        let dec = FECDecoder()
        _ = dec.addSource(gen: 0, idx: 1, payload: s1)
        _ = dec.addRepair(metas[0], coded: coded[0])
        let rec = dec.addRepair(metas[1], coded: coded[1])
        XCTAssertEqual(rec.count, 2)

        let encMixed = FECEncoder()
        encMixed.mixed = true
        _ = encMixed.addSource(s0)
        _ = encMixed.addSource(s1)
        _ = encMixed.addSource(s2)
        let (mMixed, cMixed) = encMixed.seal(repairs: 2)
        XCTAssertEqual(cMixed[0].map { String(format: "%02x", $0) }.joined(), "00614e40f2988e821c76e2c6d7dc179bdbfdd780ca07ec6b7e60f9781280ca78a655")
        XCTAssertEqual(cMixed[1].map { String(format: "%02x", $0) }.joined(), "0009c329485f6f8e80c57a35b05bfbf216c7b09256e187f469e31a127c92561243d4")
        let decMixed = FECDecoder()
        _ = decMixed.addSource(gen: 0, idx: 2, payload: s2)
        _ = decMixed.addRepair(mMixed[0], coded: cMixed[0])
        let recMixed = decMixed.addRepair(mMixed[1], coded: cMixed[1])
        XCTAssertEqual(recMixed.count, 2)
    }

    func testReorderBufferFixedRingAndNextDeadlineDisarm() {
        let rb = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
        XCTAssertEqual(rb.capacity, 256)
        XCTAssertNil(rb.nextDeadline)
        let t0: ContinuousClock.Instant = .now

        let r0 = rb.push(seq: 0, payload: Data([10]), now: t0)
        XCTAssertEqual(r0.count, 1)
        XCTAssertNil(rb.nextDeadline)

        let r2 = rb.push(seq: 2, payload: Data([12]), now: t0 + .milliseconds(5))
        XCTAssertTrue(r2.isEmpty)
        XCTAssertEqual(rb.pendingCount, 1)
        XCTAssertNotNil(rb.nextDeadline)

        let r1 = rb.push(seq: 1, payload: Data([11]), now: t0 + .milliseconds(10))
        XCTAssertEqual(r1, [Data([11]), Data([12])])
        XCTAssertEqual(rb.pendingCount, 0)
        XCTAssertNil(rb.nextDeadline)
    }

    func testRefuser6TCPv6RSTICMPv6AndRateLimit() {
        func makeV6(next: UInt8, src: [UInt8], dst: [UInt8], payload: [UInt8]) -> Data {
            var pkt = [UInt8](repeating: 0, count: 40 + payload.count)
            pkt[0] = 0x60
            pkt[4] = UInt8((payload.count >> 8) & 0xFF)
            pkt[5] = UInt8(payload.count & 0xFF)
            pkt[6] = next
            pkt[7] = 64
            for i in 0..<16 {
                pkt[8 + i] = src[i]
                pkt[24 + i] = dst[i]
            }
            for i in 0..<payload.count { pkt[40 + i] = payload[i] }
            return Data(pkt)
        }
        let src: [UInt8] = [0xFD, 0x00, 0x00, 0x10, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        let dst: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11]
        let refuser = Refuser6()
        let now: ContinuousClock.Instant = .now

        var syn = [UInt8](repeating: 0, count: 20)
        syn[0] = 0xC0; syn[1] = 0x01; syn[2] = 0x01; syn[3] = 0xBB
        syn[7] = 10; syn[12] = 0x50; syn[13] = 0x02
        let rst = refuser.refuse(makeV6(next: 6, src: src, dst: dst, payload: syn), now: now)
        XCTAssertNotNil(rst)
        XCTAssertEqual(rst?[53], 0x14) // RST | ACK
        XCTAssertEqual(rst?[51], 11)   // ack = seq + 1

        var rstIn = syn; rstIn[13] = 0x04
        XCTAssertNil(refuser.refuse(makeV6(next: 6, src: src, dst: dst, payload: rstIn), now: now))

        let udp = makeV6(next: 17, src: src, dst: dst, payload: [UInt8](repeating: 0x22, count: 16))
        let udpReply = refuser.refuse(udp, now: now)
        XCTAssertEqual(udpReply?[6], 58)
        XCTAssertEqual(udpReply?[40], 1)
        XCTAssertEqual(udpReply?[41], 4)

        let echo6 = makeV6(next: 58, src: src, dst: dst, payload: [128, 0, 0, 0, 0, 1, 0, 1])
        let echoReply = refuser.refuse(echo6, now: now)
        XCTAssertEqual(echoReply?[40], 1)
        XCTAssertEqual(echoReply?[41], 0)

        var icmpCount = 0
        for _ in 0..<80 {
            if refuser.refuse(udp, now: now) != nil { icmpCount += 1 }
        }
        XCTAssertEqual(icmpCount, 62) // 64 initial bucket minus 2 already sent
        XCTAssertNotNil(refuser.refuse(makeV6(next: 6, src: src, dst: dst, payload: syn), now: now))
    }

    func testSizeWindowCalibratorDiscoversDropWindow() {
        var settings = SizeWindowCalibrator.Settings(maxWire: 1360)
        settings.initialDelay = 0.0
        settings.roundTimeout = 0.02
        settings.interval = 60.0

        final class ResultBox: @unchecked Sendable {
            let lock = OSAllocatedUnfairLock<(win: DropWindow, maxWire: Int, cal: SizeWindowCalibrator?)>(
                initialState: (DropWindow(), 0, nil)
            )
        }
        let box = ResultBox()
        let done = DispatchSemaphore(value: 0)

        let cal = SizeWindowCalibrator(
            settings: settings,
            sendReq: { gen, specs in
                DispatchQueue.global(qos: .userInitiated).async {
                    let c = box.lock.withLock { $0.cal }
                    for sp in specs {
                        let sz = Int(sp.size)
                        if sz >= 300 && sz <= 550 { continue }
                        for _ in 0..<Int(sp.count) {
                            c?.onProbe(gen: gen, size: sz)
                        }
                    }
                }
                return true
            },
            onResult: { win, maxWire in
                box.lock.withLock {
                    $0.win = win
                    $0.maxWire = maxWire
                }
                done.signal()
            },
            log: { _ in }
        )
        box.lock.withLock { $0.cal = cal }
        cal.start()
        XCTAssertEqual(done.wait(timeout: .now() + 5.0), .success)
        cal.stop()
        box.lock.withLock { $0.cal = nil }

        let (discoveredWin, discoveredMax) = box.lock.withLock { ($0.win, $0.maxWire) }
        XCTAssertEqual(discoveredWin, DropWindow(lo: 300, hi: 550))
        XCTAssertEqual(discoveredMax, 1360)
    }

    func testStreamOutlivesDeallocatedConnWithoutCrashing() throws {
        var stream: TsubasaStream?
        do {
            let conn = StreamConn(config: StreamConfig(
                send: { _, _ in true },
                maxPacket: { 1200 },
                initialMSS: 1200
            ))
            stream = try conn.open(addr: "example.com:443")
            conn.close()
        }
        let s = try XCTUnwrap(stream)
        s.closeWrite()
        s.reset(code: 4)
        s.close()
        XCTAssertEqual(s.writeNonBlocking(Data([1, 2, 3])), -1)
        XCTAssertThrowsError(try s.write(Data([1, 2, 3])))
    }

    func testCCChanceBinomialAndFisherExact() {
        XCTAssertTrue(CCChance.tooMany(n: 40, k: 20, q: 0.05))
        XCTAssertFalse(CCChance.tooMany(n: 40, k: 2, q: 0.05))
        XCTAssertTrue(CCChance.tooFew(n: 60, k: 0, q: 0.25))
        XCTAssertLessThan(CCChance.moreThan(n1: 50, k1: 25, n2: 50, k2: 1), CCChance.lossAlarm)
        XCTAssertGreaterThan(CCChance.moreThan(n1: 50, k1: 3, n2: 50, k2: 2), CCChance.lossAlarm)
    }

    func testCCRateProbeRTTAndStartupQueueExit() {
        let rate = CCRate(mss: 1200)
        var now: ContinuousClock.Instant = .now
        var delivered: UInt64 = 0
        let rtt100: Int64 = 100_000_000

        rate.fateOf(phase: CCRate.phaseUncounted, delivered: 1200, lost: 0)
        delivered += 1200
        now = now + .milliseconds(100)
        rate.onAck(
            now: now,
            delivered: delivered,
            rs: CCRateSample(rate: 12_000, priorDelivered: 0, appLimited: false, rttNs: rtt100, outNs: rtt100, queueNs: 0),
            inflight: 0
        )
        XCTAssertFalse(rate.filled)
        XCTAssertEqual(rate.mode, .startup)

        // 3 consecutive inflated queue rounds (> 25% of minRTT + 2ms) exit Startup
        for _ in 0..<3 {
            let prior = delivered
            rate.fateOf(phase: CCRate.phaseUncounted, delivered: Double(8 * 1200), lost: 0)
            delivered += UInt64(8 * 1200)
            now = now + .milliseconds(160)
            rate.onAck(
                now: now,
                delivered: delivered,
                rs: CCRateSample(rate: 1_000_000, priorDelivered: prior, appLimited: false, rttNs: 160_000_000, outNs: 160_000_000, queueNs: 60_000_000),
                inflight: 16 * 1200
            )
        }
        XCTAssertTrue(rate.filled, "3 consecutive inflated queue rounds must exit Startup")
    }

    func testStreamTallyWireV2ThreeUvarintsAndExactBinomialLossShare() {
        let tally = StreamTally(
            largest: 300,
            settled: 295,
            next: 240,
            stripes: [
                StreamHeldStripe(first: 200, whole: false, packets: 58, repairs: 6),
                StreamHeldStripe(first: 264, whole: true, packets: 0, repairs: 0),
            ],
            more: false
        )
        var repBuf: [UInt8] = []
        StreamTallyCodec.appendTally(&repBuf, tally)

        var pkt: [UInt8] = []
        StreamWireCodec.appendReportPart(&pkt, reports: repBuf)
        StreamWireCodec.appendUvarint(&pkt, 42)
        StreamWireCodec.appendUvarint(&pkt, 10)
        StreamWireCodec.appendWindows(&pkt, stream: 4 << 20, conn: 6 << 20)
        StreamWireCodec.appendMember(&pkt, index: 0, off: 0)

        let parsed = StreamWireCodec.parsePacket(Data(pkt))
        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.pn, 42)
        XCTAssertEqual(parsed?.below, 10)
        XCTAssertEqual(parsed?.frames.count, 3)
        XCTAssertEqual(parsed?.frames[0].tally, tally)
        XCTAssertEqual(parsed?.frames[1].type, .windows)
        XCTAssertEqual(parsed?.frames[1].id, 4 << 20)
        XCTAssertEqual(parsed?.frames[1].max, 6 << 20)

        if let own = StreamWireCodec.ownPart(Data(pkt)), let ownParsed = StreamWireCodec.parsePacket(own) {
            XCTAssertEqual(ownParsed.pn, 42)
            XCTAssertEqual(ownParsed.frames.count, 2)
        } else {
            XCTFail("ownPart must strip 0x00 report prefix cleanly")
        }

        // Exact binomial StreamLossShare step-change reset when loss drops from 75% to 0%
        var ls = StreamLossShare()
        ls.fates(n: 256, lost: 192)
        XCTAssertGreaterThan(ls.share, 0.70)
        ls.fates(n: 128, lost: 0)
        XCTAssertLessThan(ls.share, 0.05)
    }

    func testPathEstimatorLazyRingFillerExclusionAndPlatformCap() {
        let est = PathEstimator()
        XCTAssertEqual(est.currentRingCapacity, 0)

        let t0: ContinuousClock.Instant = .now
        let ackBefore = PathAck(ctr: 1, number: 1, packets: 1, bytes: 64, recvAtMicros: 1000, holdMicros: 0)
        let r0 = est.onAck(ackBefore, now: t0)
        XCTAssertEqual(r0.rttSeconds, 0)
        XCTAssertEqual(est.currentRingCapacity, 0)

        est.onSend(ctr: 1, bytes: 1200, now: t0, filler: false)
        est.onSend(ctr: 2, bytes: 60, now: t0, filler: true)
        XCTAssertGreaterThan(est.currentRingCapacity, 0)
        XCTAssertEqual(est.view().inFlight, 1200, "filler packets must be excluded from inFlight")
        #if os(iOS)
        XCTAssertLessThanOrEqual(est.currentRingCapacity, 16384)
        #else
        XCTAssertLessThanOrEqual(est.currentRingCapacity, 65536)
        #endif

        let t1 = t0 + .milliseconds(45)
        let ackAfter = PathAck(ctr: 1, number: 1, packets: 1, bytes: 1200, recvAtMicros: 46_000, holdMicros: 5_000)
        let r1 = est.onAck(ackAfter, now: t1)
        XCTAssertEqual(r1.rttSeconds, 0.040, accuracy: 0.002)
        XCTAssertEqual(est.minRTTSeconds(), 0.040, accuracy: 0.002)
    }

    func testPathSetZeroHzIdleSuppression() {
        let ps = PathSet()
        let ests = (0..<TsubasaCrypto.maxPaths).map { _ in PathEstimator() }
        let inbound = Array(repeating: (loss: 0.0, n: 0.0), count: TsubasaCrypto.maxPaths)
        let t0: ContinuousClock.Instant = .now
        ps.openPaths(4)
        // After 3s while never busy and never asked, strictly 0 Hz (no 5s standby probeIdle!)
        let (askAfter, probeAfter) = ps.dueProbes(
            timed: true,
            retell1Ns: 100_000_000,
            estimators: ests,
            inboundLosses: inbound,
            now: t0 + .seconds(10)
        )
        XCTAssertTrue(askAfter.isEmpty)
        XCTAssertTrue(probeAfter.isEmpty, "Idle PathSet must emit 0 probes after bootstrap window (0 Hz redline)")
    }

    func testTCPTLSStreamExtractFramesCompactsWithoutMemoryGrowth() {
        let payloadLen = 1317
        var framed = Data(capacity: 2 + payloadLen)
        framed.append(UInt8((payloadLen >> 8) & 0xFF))
        framed.append(UInt8(payloadLen & 0xFF))
        framed.append(Data(repeating: 0x5A, count: payloadLen))

        var streamChunk = Data()
        for _ in 0..<50 { streamChunk.append(framed) }
        let chunkBytes = [UInt8](streamChunk)

        var recvBuf: [UInt8] = []
        var offset = 0
        var extracted = 0
        var pos = 0
        let totalTarget = 32 * 1024 * 1024
        var fed = 0
        while fed < totalTarget {
            let take = 16384
            var slice = Data(capacity: take)
            var rem = take
            while rem > 0 {
                let avail = chunkBytes.count - pos
                let n = min(rem, avail)
                slice.append(contentsOf: chunkBytes[pos..<(pos + n)])
                pos = (pos + n) % chunkBytes.count
                rem -= n
            }
            let msgs = TCPTLSStream.extractFrames(from: &recvBuf, offset: &offset, appending: slice)
            for m in msgs {
                XCTAssertEqual(m.count, payloadLen)
            }
            extracted += msgs.count
            fed += take
            XCTAssertLessThan(recvBuf.count, 131_072)
        }
        XCTAssertGreaterThan(extracted, 24_000)
    }

    func testNEONGF256AllLengths0To2048AndFECBlockRebuild() {
        #if arch(arm64)
        XCTAssertTrue(GF256.kernelName.contains("neon"))
        #endif
        let allInputs = (0..<256).map { UInt8($0) }
        for c in 0...255 {
            let coef = UInt8(c)
            var neonDst = [UInt8](repeating: 0x3C, count: 256)
            var refDst = neonDst
            GF256.addMul(dst: &neonDst, src: allInputs, c: coef)
            GF256.addMulTableReference(dst: &refDst, src: allInputs, c: coef)
            XCTAssertEqual(neonDst, refDst)
        }
        let srcAll = (0..<2048).map { UInt8(($0 &* 73 &+ 19) & 0xFF) }
        for len in 0...2048 {
            let src = Array(srcAll[0..<len])
            let coef = UInt8((len * 37 + 1) & 0xFF)
            var d1 = [UInt8](repeating: 0x5A, count: len)
            var d2 = d1
            GF256.addMul(dst: &d1, src: src, c: coef)
            GF256.addMulTableReference(dst: &d2, src: src, c: coef)
            XCTAssertEqual(d1, d2)
        }

        let sources = (0..<512).map { idx in
            Data((0..<580).map { j in UInt8((idx &* 41 &+ j &* 7) & 0xFF) })
        }
        let block = FECBlock(sources: sources)
        let missingIndices: Set<Int> = [0, 1, 34, 35, 128, 129, 256, 257, 400, 401, 510, 511]
        let have: [Data?] = sources.enumerated().map { missingIndices.contains($0.offset) ? nil : $0.element }
        var reps: [FECRepair] = []
        for r in 0..<(missingIndices.count + 2) {
            let (seed, coded) = block.repair(r)
            reps.append(FECRepair(seed: seed, coded: coded))
        }
        let rebuilt = FECBlock.rebuild(have: have, repairs: reps, e: reps[0].coded.count)
        XCTAssertNotNil(rebuilt)
        for idx in missingIndices {
            XCTAssertEqual(rebuilt?[idx], sources[idx])
        }
    }

    func testStreamOOOCapAndWireV2StripeCountReap() throws {
        let sentWire = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                sentWire.withLock { $0.append(pkt) }
                return true
            },
            maxPacket: { 1280 },
            initialRTTSeconds: 0.01,
            initialMSS: 1200,
            tailRepair: false,
            idleTimeoutSeconds: 0.0,
            keepaliveSeconds: 25.0
        ))
        defer { conn.close() }

        let s = try conn.open(addr: "reap.test:443")
        try s.write(Data(repeating: 0xAB, count: 1600))
        s.closeWrite()
        Thread.sleep(forTimeInterval: 0.03)

        let outPkts = sentWire.withLock { $0 }
        XCTAssertGreaterThanOrEqual(outPkts.count, 2)
        var stripeFirst: UInt64 = 0
        var memberCount = 0
        var maxPN: UInt64 = 0
        for pkt in outPkts {
            guard let parsed = StreamWireCodec.parsePacket(pkt) else { continue }
            if parsed.pn > maxPN { maxPN = parsed.pn }
            for f in parsed.frames where f.type == .member {
                let first = parsed.pn - f.off
                if stripeFirst == 0 { stripeFirst = first }
                if first == stripeFirst { memberCount += 1 }
            }
        }
        XCTAssertGreaterThan(stripeFirst, 0)
        XCTAssertGreaterThanOrEqual(memberCount, 2)

        var finPkt: [UInt8] = []
        StreamWireCodec.appendUvarint(&finPkt, 1)
        StreamWireCodec.appendUvarint(&finPkt, 0)
        StreamWireCodec.appendStream(&finPkt, id: s.id, off: 0, data: Data(), fin: true)
        conn.receive(Data(finPkt))
        let eofChunk = try s.read(maxBytes: 64, timeoutSeconds: 1.0)
        XCTAssertTrue(eofChunk.isEmpty)
        s.close()

        var partialRep: [UInt8] = []
        StreamTallyCodec.appendTally(&partialRep, StreamTally(
            largest: maxPN,
            settled: maxPN + 1,
            next: stripeFirst,
            stripes: [StreamHeldStripe(first: stripeFirst, whole: false, packets: memberCount - 1, repairs: 0)],
            more: false
        ))
        conn.receive(Data(StreamWireCodec.reportPart(partialRep)))
        Thread.sleep(forTimeInterval: 0.03)
        XCTAssertEqual(conn.stats.streams, 1)

        var fullCountRep: [UInt8] = []
        StreamTallyCodec.appendTally(&fullCountRep, StreamTally(
            largest: maxPN,
            settled: maxPN + 1,
            next: stripeFirst,
            stripes: [StreamHeldStripe(first: stripeFirst, whole: false, packets: memberCount, repairs: 0)],
            more: false
        ))
        conn.receive(Data(StreamWireCodec.reportPart(fullCountRep)))
        Thread.sleep(forTimeInterval: 0.04)
        XCTAssertEqual(conn.stats.streams, 0)

        // parsePacketInto reuses capacity cleanly
        var scratch: [StreamWireFrame] = []
        scratch.reserveCapacity(8)
        let capBefore = scratch.capacity
        for pkt in outPkts {
            let expected = StreamWireCodec.parsePacket(pkt)
            let got = StreamWireCodec.parsePacketInto(pkt, into: &scratch)
            XCTAssertEqual(got?.pn, expected?.pn)
            XCTAssertEqual(scratch.count, expected?.frames.count)
            XCTAssertGreaterThanOrEqual(scratch.capacity, capBefore)
        }
    }

    func testLocalTCPBridgeBatchCapTimestampsSACKAndNewReno() throws {
        func buildTestTCP(
            srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16,
            seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16,
            options: [UInt8] = [], payload: Data = Data()
        ) -> Data {
            let optPad = (options.count + 3) & ~3
            let tcpHdr = 20 + optPad
            let total = 20 + tcpHdr + payload.count
            var b = [UInt8](repeating: 0, count: total)
            b[0] = 0x45
            b[2] = UInt8((total >> 8) & 0xFF); b[3] = UInt8(total & 0xFF)
            b[8] = 64; b[9] = 6
            b[12] = UInt8((srcIP >> 24) & 0xFF); b[13] = UInt8((srcIP >> 16) & 0xFF)
            b[14] = UInt8((srcIP >> 8) & 0xFF); b[15] = UInt8(srcIP & 0xFF)
            b[16] = UInt8((dstIP >> 24) & 0xFF); b[17] = UInt8((dstIP >> 16) & 0xFF)
            b[18] = UInt8((dstIP >> 8) & 0xFF); b[19] = UInt8(dstIP & 0xFF)
            b[20] = UInt8(srcPort >> 8); b[21] = UInt8(srcPort & 0xFF)
            b[22] = UInt8(dstPort >> 8); b[23] = UInt8(dstPort & 0xFF)
            b[24] = UInt8((seq >> 24) & 0xFF); b[25] = UInt8((seq >> 16) & 0xFF)
            b[26] = UInt8((seq >> 8) & 0xFF); b[27] = UInt8(seq & 0xFF)
            b[28] = UInt8((ack >> 24) & 0xFF); b[29] = UInt8((ack >> 16) & 0xFF)
            b[30] = UInt8((ack >> 8) & 0xFF); b[31] = UInt8(ack & 0xFF)
            b[32] = UInt8((tcpHdr / 4) << 4)
            b[33] = flags
            b[34] = UInt8(window >> 8); b[35] = UInt8(window & 0xFF)
            for i in 0..<options.count { b[40 + i] = options[i] }
            if !payload.isEmpty { payload.copyBytes(to: &b[20 + tcpHdr], count: payload.count) }
            return Data(b)
        }

        struct CapturedPkt: Sendable {
            let seq: UInt32
            let ack: UInt32
            let flags: UInt8
            let totalLen: Int
            let payloadLen: Int
            let sackPerm: Bool
            let tsVal: UInt32?
            let tsEcr: UInt32?
        }

        let inspect: @Sendable (Data) -> CapturedPkt = { pkt in
            let ihl = Int(pkt[0] & 0x0F) * 4
            let total = Int((UInt16(pkt[2]) << 8) | UInt16(pkt[3]))
            let tcpHdr = Int((pkt[ihl + 12] >> 4) & 0x0F) * 4
            let seq = (UInt32(pkt[ihl + 4]) << 24) | (UInt32(pkt[ihl + 5]) << 16) | (UInt32(pkt[ihl + 6]) << 8) | UInt32(pkt[ihl + 7])
            let ack = (UInt32(pkt[ihl + 8]) << 24) | (UInt32(pkt[ihl + 9]) << 16) | (UInt32(pkt[ihl + 10]) << 8) | UInt32(pkt[ihl + 11])
            let flags = pkt[ihl + 13]
            var sackPerm = false
            var tsVal: UInt32?
            var tsEcr: UInt32?
            var oi = ihl + 20
            let end = ihl + tcpHdr
            while oi < end {
                let k = pkt[oi]
                if k == 0 { break }
                if k == 1 { oi += 1; continue }
                let len = Int(pkt[oi + 1])
                if k == 4 && len == 2 { sackPerm = true }
                if k == 8 && len == 10 {
                    tsVal = (UInt32(pkt[oi + 2]) << 24) | (UInt32(pkt[oi + 3]) << 16) | (UInt32(pkt[oi + 4]) << 8) | UInt32(pkt[oi + 5])
                    tsEcr = (UInt32(pkt[oi + 6]) << 24) | (UInt32(pkt[oi + 7]) << 16) | (UInt32(pkt[oi + 8]) << 8) | UInt32(pkt[oi + 9])
                }
                oi += max(1, len)
            }
            return CapturedPkt(seq: seq, ack: ack, flags: flags, totalLen: total, payloadLen: total - ihl - tcpHdr, sackPerm: sackPerm, tsVal: tsVal, tsEcr: tsEcr)
        }

        let conn = StreamConn(config: StreamConfig(send: { _, _ in true }, maxPacket: { 1200 }, initialMSS: 1200))
        defer { conn.close() }
        let createdStreams = OSAllocatedUnfairLock<[TsubasaStream]>(initialState: [])
        let delivered = OSAllocatedUnfairLock<([CapturedPkt], Int)>(initialState: ([], 0))
        let rxSem = DispatchSemaphore(value: 0)

        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in
                let s = try conn.open(addr: addr)
                createdStreams.withLock { $0.append(s) }
                return s
            },
            deliverToTUN: { batch in
                let parsed = batch.map(inspect)
                delivered.withLock { st in
                    st.0.append(contentsOf: parsed)
                    if batch.count > st.1 { st.1 = batch.count }
                }
                rxSem.signal()
            }
        )
        defer { bridge.stop() }

        let srcIP: UInt32 = 0x0A09_002A
        let dstIP: UInt32 = 0x0101_0101
        let clientTS: UInt32 = 0x1122_3344
        let synOpts: [UInt8] = [
            2, 4, 0x04, 0xD8,
            4, 2,
            8, 10, 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0,
            1, 3, 3, 7,
        ]
        let syn = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1000, ack: 0, flags: 0x02, window: 65535, options: synOpts)
        XCTAssertTrue(bridge.interceptOutbound([syn], allowNewStreams: true).isEmpty)
        XCTAssertEqual(rxSem.wait(timeout: .now() + 2.0), .success)

        let synAck = try XCTUnwrap(delivered.withLock { $0.0.first })
        XCTAssertEqual(synAck.flags & 0x12, 0x12)
        XCTAssertTrue(synAck.sackPerm)
        XCTAssertEqual(synAck.tsEcr, clientTS)

        let ackOpts: [UInt8] = [1, 1, 8, 10, 0x11, 0x22, 0x33, 0x55, 0, 0, 0, 1]
        let hsAck = buildTestTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 1001, ack: synAck.seq &+ 1, flags: 0x10, window: 4096, options: ackOpts)
        _ = bridge.interceptOutbound([hsAck], allowNewStreams: true)
        Thread.sleep(forTimeInterval: 0.02)

        let s = try XCTUnwrap(createdStreams.withLock { $0.first })
        let payload100K = Data(repeating: 0x55, count: 100 * 1024)
        let ing = s.ingestData(off: 0, data: payload100K, fin: false)
        ing.notify?()

        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline {
            let count = delivered.withLock { $0.0.filter { $0.payloadLen > 0 }.count }
            if count >= 80 { break }
            Thread.sleep(forTimeInterval: 0.01)
        }
        let (allPkts, maxBatch) = delivered.withLock { $0 }
        let dataPkts = allPkts.filter { $0.payloadLen > 0 }
        XCTAssertGreaterThanOrEqual(dataPkts.count, 80)
        XCTAssertLessThanOrEqual(maxBatch, 32)
    }

    func testPhase2SplitRulesPrivacyDNSAndRedaction() {
        XCTAssertEqual(SplitRules.proxyDomainSuffixes.count, 61)
        XCTAssertTrue(SplitRules.shared.matchesProxyDomain("api.openai.com"))
        XCTAssertTrue(SplitRules.shared.matchesProxyDomain("github.com"))
        XCTAssertFalse(SplitRules.shared.matchesProxyDomain("taobao.com"))
        XCTAssertTrue(SplitRules.ruleUpdateURLs.allSatisfy { $0.absoluteString.contains("gaoyifan/china-operator-ip") && $0.absoluteString.hasSuffix("/china.txt") })

        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x0000_0000, prefixLen: 1)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x0A00_0000, prefixLen: 8)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0xAC00_0000, prefixLen: 8)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0xC0A8_0100, prefixLen: 24)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x7F00_0000, prefixLen: 8)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0xA9FE_0000, prefixLen: 16)))
        XCTAssertFalse(SplitRules.isValidPublicBypassCIDR(IPv4CIDR(network: 0x6440_0000, prefixLen: 10)))
        XCTAssertTrue(SplitRules.shared.allCIDRs.allSatisfy { SplitRules.isValidPublicBypassCIDR($0) })

        let secret = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        let cfg = TunnelConfig(name: "n", server: "198.51.100.1:443", pskHex: secret)
        XCTAssertFalse(String(reflecting: cfg).contains(secret))
        XCTAssertFalse(String(describing: cfg).contains(secret))
    }

    // MARK: - v3.2.0 Cutting-Edge Protocol Unit Tests

    func testKeccakAndMLKEM768GoFIPS1403CAST() throws {
        func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

        // FIPS 202 empty-input golden vectors
        XCTAssertEqual(hex(KeccakHash.sha3_256(Data())), "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a")
        XCTAssertEqual(hex(KeccakHash.sha3_512(Data())), "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26")
        XCTAssertEqual(hex(KeccakHash.shake128(Data(), outputLength: 32)), "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26")
        XCTAssertEqual(hex(KeccakHash.shake256(Data(), outputLength: 32)), "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f")

        // Go 1.27.4 crypto/internal/fips140/mlkem/cast.go ML-KEM-768 CAST
        let seed = Data((1...64).map { UInt8($0) })
        let m = Data((0x41...0x60).map { UInt8($0) })
        let dk = try MLKEM768.DecapsulationKey(seed: seed)
        XCTAssertEqual(dk.encapsulationKey.bytes.count, 1184)
        XCTAssertEqual(dk.expandedBytes.count, 2400)

        let (kEnc, ct) = try dk.encapsulationKey.encapsulate(randomness: m)
        XCTAssertEqual(ct.count, 1088)
        let kDec = try dk.decapsulate(ciphertext: ct)
        XCTAssertEqual(hex(kEnc), "5501fc523b745f41762a188de44a59b920f430146204ee4e793732396df7aa48")
        XCTAssertEqual(kDec, kEnc)

        let kImplicit = try dk.decapsulate(ciphertext: Data(count: 1088))
        XCTAssertEqual(hex(kImplicit), "01a1033a2e6833807fd39180be3b4f0a1f6f505167569d0e5e5e1fdb52a910ec")

        // Modulus check: coefficient 3329 (0x0D01 little-endian 12-bit) MUST fail validation
        var badEK = Array(dk.encapsulationKey.bytes)
        badEK[0] = 0x01
        badEK[1] = (badEK[1] & 0xF0) | 0x0D
        XCTAssertThrowsError(try MLKEM768.EncapsulationKey(bytes: Data(badEK))) { err in
            XCTAssertEqual(err as? MLKEMError, .invalidEncapsulationKey)
        }
    }

    func testCapPQDualPhaseUpgradeTwoStepLossyAndHybrid1RTT() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let caps = TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram

        // 1. Two-step CapPQ upgrade over 30% packet loss
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let hello = try initr.makeHello()
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: hello)
        let cliSess = try initr.finish(response: reply)

        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        XCTAssertTrue(cliLink.isPQPending)
        XCTAssertFalse(cliLink.isSecured)
        XCTAssertThrowsError(try cliLink.encode(Data("blocked".utf8))) { err in
            XCTAssertEqual(err as? TsubasaLinkError, .notReady)
        }

        var c2s = try cliLink.pqInitiate()
        var s2c: [Data] = []
        var pktNum = 0
        for round in 0..<24 where cliLink.isPQPending || srvLink.isPQPending {
            var nextS2C: [Data] = []
            for p in c2s {
                pktNum += 1
                if pktNum % 3 == 0 { continue } // ~33% drop
                let evs = try srvLink.decode(p)
                for ev in evs {
                    if case .reply(let frames) = ev { nextS2C.append(contentsOf: frames) }
                }
            }
            s2c.append(contentsOf: nextS2C)
            c2s.removeAll()
            for p in s2c {
                pktNum += 1
                if pktNum % 4 == 0 { continue } // ~25% drop
                let evs = try cliLink.decode(p)
                for ev in evs {
                    if case .reply(let frames) = ev { c2s.append(contentsOf: frames) }
                }
            }
            s2c.removeAll()
            if cliLink.isPQPending && round > 0 {
                c2s.append(contentsOf: cliLink.pqTick())
            }
        }
        XCTAssertTrue(cliLink.isSecured)
        XCTAssertTrue(srvLink.isSecured)
        XCTAssertFalse(cliLink.isPQPending)

        // Phase-1 application data works, while late phase-0 data after upgrade is rejected with .firstKeys
        let appMsg = Data("post-quantum-protected-payload".utf8)
        let wires = try cliLink.encode(appMsg)
        var gotApp: Data?
        for w in wires {
            for ev in try srvLink.decode(w) {
                if case .data(let payload, _, _) = ev { gotApp = payload }
            }
        }
        XCTAssertEqual(gotApp, appMsg)

        // Phase-0 packet sent after server saw phase-1 must trigger ErrFirstKeys
        let stalePhase0 = cliSess.sealInitial(plaintext: FrameCodec.buildKeepalive(padTo: 1))
        XCTAssertThrowsError(try srvLink.decode(stalePhase0)) { err in
            XCTAssertEqual(err as? TsubasaLinkError, .firstKeys)
        }

        // 2. Hybrid 1-RTT handshake
        let hi = try HybridInitiator(psk: psk, caps: caps)
        let hInit = try hi.makeInit(sealedLen: 144)
        let hResp = try TsubasaResponder(psk: psk, caps: caps)
        let (hReply, hSrvSessOpt, hPath) = try hResp.acceptHybridPath(initMsg: hInit, replyLen: 64)
        let hSrvSess = try XCTUnwrap(hSrvSessOpt)
        XCTAssertNil(hPath)
        let hCliSess = try hi.finish(reply: hReply)
        XCTAssertTrue(hCliSess.isUpgraded)
        XCTAssertTrue(hSrvSess.isUpgraded)
        let sealed = hCliSess.seal(path: 0, plaintext: Data("hybrid-1rtt".utf8))
        let (opened, openHdr) = try hSrvSess.openPacket(sealed)
        XCTAssertTrue(openHdr.upgraded)
        XCTAssertEqual(opened, Data("hybrid-1rtt".utf8))
    }

    func testRFC9001VectorsChromeTemplatesAndMimicDataShaper() throws {
        func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

        let dcid = try XCTUnwrap(ConfigParsers.decodeHex("8394c8f03e515708"))
        let secs = QUICInitialSecrets.derive(dcid: dcid)
        XCTAssertEqual(hex(secs.initialSecret), "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
        XCTAssertEqual(hex(secs.client.key), "1f369613dd76d5467730efcbe3b1a22d")
        XCTAssertEqual(hex(secs.client.iv), "fa044b2f42a3fd3b46fb255c")
        XCTAssertEqual(hex(secs.client.hpKey), "9f50449e04a0e810283a1e9933adedd2")
        XCTAssertEqual(hex(secs.server.key), "cf3a5331653c364c88f0f379b6067e37")
        XCTAssertEqual(hex(secs.server.iv), "0ac1493ca1905853b0bba03e")
        XCTAssertEqual(hex(secs.server.hpKey), "c206b8d9b9f0f37644430b490eeaa314")

        let cliSample = try XCTUnwrap(ConfigParsers.decodeHex("d1b1c98dd7689fb8ec11d242b123dc9b"))
        XCTAssertEqual(hex(Data(secs.client.headerMask(sample: Array(cliSample)))), "437b9aec36")
        let srvSample = try XCTUnwrap(ConfigParsers.decodeHex("2cd0991cd25b0aac406a5816b6394100"))
        XCTAssertEqual(hex(Data(secs.server.headerMask(sample: Array(srvSample)))), "2ec0d8356a")

        // RFC 9001 Appendix A.2 Client Initial & A.3 Server Initial seal/open exact match
        let cliHdr = try XCTUnwrap(ConfigParsers.decodeHex("c300000001088394c8f03e5157080000449e00000002"))
        var cliPayload = try XCTUnwrap(ConfigParsers.decodeHex(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868"
                + "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578"
                + "616d706c652e636f6dff01000100000a00080006001d00170018001000070005"
                + "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba"
                + "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400"
                + "0d0010000e0403050306030203080408050806002d00020101001c0002400100"
                + "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000"
                + "75300901100f088394c8f03e51570806048000ffff"
        ))
        cliPayload.append(Data(count: 1200 - cliHdr.count - cliPayload.count - 16))
        let sealedCli = try secs.client.seal(header: cliHdr, pnLen: 4, pn: 2, payload: cliPayload)
        XCTAssertEqual(sealedCli.count, 1200)
        XCTAssertEqual(hex(sealedCli.prefix(32)), "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11")
        let (_, openCliPN, openCliPlain) = try secs.client.open(packet: sealedCli, pnOff: cliHdr.count - 4)
        XCTAssertEqual(openCliPN, 2)
        XCTAssertEqual(openCliPlain, cliPayload)

        let srvHdr = try XCTUnwrap(ConfigParsers.decodeHex("c1000000010008f067a5502a4262b50040750001"))
        let srvPayload = try XCTUnwrap(ConfigParsers.decodeHex(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"
                + "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"
                + "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00"
                + "020304"
        ))
        let expectedSrvPkt = try XCTUnwrap(ConfigParsers.decodeHex(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a"
                + "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3"
                + "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84"
                + "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4"
                + "2158407dd074ee"
        ))
        let sealedSrv = try secs.server.seal(header: srvHdr, pnLen: 2, pn: 1, payload: srvPayload)
        XCTAssertEqual(sealedSrv, expectedSrvPkt)

        // MimicDataShaper asymmetric 9B C->S / 1B S->C + phase bit 63 masked out of ConnID
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let cliShaper = MimicDataShaper(psk: psk, isClient: true)
        let srvShaper = MimicDataShaper(psk: psk, isClient: false)
        XCTAssertEqual(cliShaper.overhead, 9)
        XCTAssertEqual(srvShaper.overhead, 1)

        var pktPhase0 = Data(count: 64)
        pktPhase0[0] = 0x11; pktPhase0[1] = 0x22; pktPhase0[2] = 0x33; pktPhase0[3] = 0x44
        pktPhase0[4] = 0x02 // path 2, phase 0
        var pktPhase1 = pktPhase0
        pktPhase1[4] = 0x82 // path 2, phase 1 (bit 63 set)

        let w0 = cliShaper.wrap(pktPhase0)
        let w1 = cliShaper.wrap(pktPhase1)
        XCTAssertEqual(w0.count, pktPhase0.count + 9)
        XCTAssertEqual(w0[1..<9], w1[1..<9], "ConnID must mask off key-phase bit 63")
        XCTAssertEqual(srvShaper.peekSID(w0), 0x1122_3344)
        XCTAssertEqual(try srvShaper.unwrap(w0), pktPhase0)
        XCTAssertEqual(try srvShaper.unwrap(w1), pktPhase1)

        let sw = srvShaper.wrap(pktPhase1)
        XCTAssertEqual(sw.count, pktPhase1.count + 1)
        XCTAssertEqual(try cliShaper.unwrap(sw), pktPhase1)
    }

    func testSayAddrsAndSayInPlaceOfRoundTrip() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram
        let init1 = try TsubasaInitiator(psk: psk, caps: caps)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (r1, srvS1) = try resp.accept(hello: try init1.makeHello())
        let cliS1 = try init1.finish(response: r1)
        let cliL1 = try TsubasaLink(session: cliS1, maxWire: 1360)
        let srvL1 = try TsubasaLink(session: srvS1, maxWire: 1360)

        XCTAssertTrue(cliL1.sayAddrs(["10.9.0.42/24", "fd00:10:9::2/64"]))
        let wire1 = try XCTUnwrap(cliL1.tellOn(path: 0))
        let evs1 = try srvL1.decode(wire1)
        var gotAddrs: [String] = []
        for ev in evs1 {
            if case .addrs(let prefixes, _) = ev { gotAddrs.append(contentsOf: prefixes) }
        }
        XCTAssertEqual(gotAddrs, ["10.9.0.42/24", "fd00:10:9::2/64"])

        // Make-before-break sayInPlaceOf
        let init2 = try TsubasaInitiator(psk: psk, caps: caps)
        let (r2, srvS2) = try resp.accept(hello: try init2.makeHello())
        let cliS2 = try init2.finish(response: r2)
        let cliL2 = try TsubasaLink(session: cliS2, maxWire: 1360)
        let srvL2 = try TsubasaLink(session: srvS2, maxWire: 1360)
        XCTAssertTrue(cliL2.sayInPlaceOf(cliL1))
        let wire2 = try XCTUnwrap(cliL2.tellOn(path: 0))
        _ = try srvL2.decode(wire2)
        XCTAssertFalse(wire2.isEmpty)
    }

    func testFakeTCPWireRFC5961SynTokenRecordShaperAndAutoWire() throws {
        let cliIP: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
        let srvIP: (UInt8, UInt8, UInt8, UInt8) = (198, 51, 100, 1)
        let cliEP = FakeTCPEndpoint(localIP: cliIP, localPort: 45000, remoteIP: srvIP, remotePort: 443, isn: 0x1000_0001, isServer: false)
        let srvEP = FakeTCPEndpoint(localIP: srvIP, localPort: 443, remoteIP: cliIP, remotePort: 45000, isn: 0x2000_0001, isServer: true)

        // 3-way handshake
        let syn = try XCTUnwrap(cliEP.open())
        let parsedSyn = try FakeTCPWire.parsePacket(syn)
        XCTAssertEqual(parsedSyn.ttl, FakeTCPConstants.dialerTTL)
        let (srvReply1, _) = srvEP.onPacket(syn)
        XCTAssertEqual(srvReply1.count, 1)
        let (cliReply1, _) = cliEP.onPacket(srvReply1[0])
        XCTAssertTrue(cliEP.isEstablished)
        XCTAssertEqual(cliReply1.count, 1)
        _ = srvEP.onPacket(cliReply1[0])
        XCTAssertTrue(srvEP.isEstablished)

        // Data segment round-trip
        let msg = Data("faketcp-datagram-payload".utf8)
        let seg = try XCTUnwrap(cliEP.seal(msg))
        let (_, delivered) = srvEP.onPacket(seg)
        XCTAssertEqual(delivered, [msg])

        // RFC 5961 RST resistance: in-window non-exact RST must emit challenge ACK and keep endpoint established!
        let badRST = try XCTUnwrap(FakeTCPWire.buildPacket(FakeTCPSegment(
            srcIP: srvIP, dstIP: cliIP, srcPort: 443, dstPort: 45000,
            seq: 0x2000_0010, ack: 0, flags: FakeTCPConstants.flagRST, window: 0, ttl: 64
        )))
        let (challenge, _) = cliEP.onPacket(badRST)
        XCTAssertTrue(cliEP.isEstablished)
        XCTAssertEqual(challenge.count, 1)

        // Out-of-window RST silently dropped
        let oowRST = try XCTUnwrap(FakeTCPWire.buildPacket(FakeTCPSegment(
            srcIP: srvIP, dstIP: cliIP, srcPort: 443, dstPort: 45000,
            seq: 0x2000_0001 &+ 0x4000_0000, ack: 0, flags: FakeTCPConstants.flagRST, window: 0, ttl: 64
        )))
        let (oowReply, _) = cliEP.onPacket(oowRST)
        XCTAssertTrue(cliEP.isEstablished)
        XCTAssertTrue(oowReply.isEmpty)

        // SynToken (v312.25: ALWAYS signed regardless of lookEnabled) + RecordShaper
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let nowUnix: Int64 = 1_770_000_000
        let tokenISN = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: true, nowUnix: nowUnix)
        let tokenISNNoLook = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: false, nowUnix: nowUnix)
        XCTAssertTrue(FakeTCPSynToken.verify(isn: tokenISN, psk: psk, nowUnix: nowUnix + 60))
        XCTAssertTrue(FakeTCPSynToken.verify(isn: tokenISNNoLook, psk: psk, nowUnix: nowUnix + 60))
        XCTAssertFalse(FakeTCPSynToken.verify(isn: tokenISN, psk: psk, nowUnix: nowUnix + 600))
        XCTAssertFalse(FakeTCPSynToken.verify(isn: tokenISN, psk: Data(repeating: 0x55, count: 32), nowUnix: nowUnix))

        let recShaper = FakeTCPRecordShaper(psk: psk)
        XCTAssertEqual(recShaper.overhead, 5)
        var inner = Data(count: 48)
        inner[0] = 0xAA; inner[1] = 0xBB; inner[2] = 0xCC; inner[3] = 0xDD
        let wrapped = recShaper.wrap(inner)
        XCTAssertEqual(wrapped.count, inner.count + 5)
        XCTAssertEqual(wrapped[0], MimicTLSRecord.applicationData)
        XCTAssertEqual(try recShaper.unwrap(wrapped), inner)

        // AutoWireStateMachine switches to Fake-TCP when UDP is carrying (4 ticks) + lossy and probe comes up
        let aw = AutoWireStateMachine()
        _ = aw.step(.init(bytes: 0, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 600_000, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 1_200_000, tookSeconds: 2.0, rttSeconds: 0.05))
        _ = aw.step(.init(bytes: 1_800_000, tookSeconds: 2.0, rttSeconds: 0.05))
        let a1 = aw.step(.init(bytes: 2_400_000, tookSeconds: 2.0, rttSeconds: 0.05, lossy: true))
        XCTAssertEqual(a1, .startProbe)
        let a2 = aw.step(.init(bytes: 3_000_000, tookSeconds: 2.0, rttSeconds: 0.05, lossy: true, probeUp: true))
        XCTAssertEqual(a2, .toFakeTCP)
        XCTAssertTrue(aw.isFakeTCP)
    }

    func testFakeTCPEndpointExactRSTClosesAndBlocksSeal() throws {
        let cliIP: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
        let srvIP: (UInt8, UInt8, UInt8, UInt8) = (104, 251, 234, 43)
        let cliEP = FakeTCPEndpoint(localIP: cliIP, localPort: 36675, remoteIP: srvIP, remotePort: 443, isn: 0x3000_0001, isServer: false)
        let srvEP = FakeTCPEndpoint(localIP: srvIP, localPort: 443, remoteIP: cliIP, remotePort: 36675, isn: 0x4000_0001, isServer: true)

        let syn = try XCTUnwrap(cliEP.open())
        let (synAck, _) = srvEP.onPacket(syn)
        let (ack, _) = cliEP.onPacket(try XCTUnwrap(synAck.first))
        _ = srvEP.onPacket(try XCTUnwrap(ack.first))
        XCTAssertTrue(cliEP.isEstablished)
        XCTAssertFalse(cliEP.isClosed)

        // Exact-seq RST from peer/middlebox MUST transition endpoint to .closed and make seal() return nil.
        let exactRST = try XCTUnwrap(FakeTCPWire.buildPacket(FakeTCPSegment(
            srcIP: srvIP, dstIP: cliIP, srcPort: 443, dstPort: 36675,
            seq: 0x4000_0002, ack: 0, flags: FakeTCPConstants.flagRST, window: 0, ttl: 64
        )))
        let (reply, delivered) = cliEP.onPacket(exactRST)
        XCTAssertTrue(reply.isEmpty)
        XCTAssertTrue(delivered.isEmpty)
        XCTAssertTrue(cliEP.isClosed)
        XCTAssertFalse(cliEP.isEstablished)
        XCTAssertEqual(cliEP.currentState, .closed)
        XCTAssertNil(cliEP.seal(Data("tx-after-rst".utf8)), "seal() must return nil once FakeTCPEndpoint is closed")
    }

    func testFakeTCPWarningMatchesUpstreamWarnGo() {
        let w1 = TsubasaEngine.fakeTCPWarning(
            transport: "faketcp",
            obfsEnabled: true,
            obfsPrefix: "quic",
            look: "",
            serverAddr: "203.0.113.43:443"
        )
        XCTAssertNotNil(w1)
        XCTAssertTrue(w1?.contains("203.0.113.43:443") == true)
        XCTAssertTrue(w1?.contains("look random") == true)

        let w2 = TsubasaEngine.fakeTCPWarning(
            transport: "faketcp-auto",
            obfsEnabled: true,
            obfsPrefix: "dtls",
            look: "",
            serverAddr: "198.51.100.1:443"
        )
        XCTAssertNotNil(w2)

        // Suppressed when look is configured, obfsPrefix == "tls", obfs is off, non-faketcp transport, or loopback.
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "quic", serverAddr: "203.0.113.43:443"))
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "tls", serverAddr: "203.0.113.43:443"))
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "tls", look: "", serverAddr: "203.0.113.43:443"))
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: false, obfsPrefix: "quic", look: "", serverAddr: "203.0.113.43:443"))
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "auto", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "203.0.113.43:443"))
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "127.0.0.1:443"))
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "localhost:443"))
        XCTAssertNil(TsubasaEngine.fakeTCPWarning(transport: "faketcp", obfsEnabled: true, obfsPrefix: "quic", look: "", serverAddr: "[::1]:443"))
    }

    func testFakeTCPDisconnectCallbackReconnectsWithBoundedBackoffAndResetsAfterHealthyTraffic() throws {
        final class MockFakeTCPWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let serverLink: TsubasaLink
            let onDatagramBatch: @Sendable ([Data]) -> Void
            let ioQueue: DispatchQueue
            private struct State {
                var closed = false
                var disconnectFired = false
                var onDisconnect: (@Sendable (String) -> Void)?
                var sentPackets: [Data] = []
            }
            private let lock: OSAllocatedUnfairLock<State>

            init(
                serverLink: TsubasaLink,
                ioQueue: DispatchQueue,
                onDatagramBatch: @escaping @Sendable ([Data]) -> Void,
                onDisconnect: @escaping @Sendable (String) -> Void
            ) {
                self.serverLink = serverLink
                self.ioQueue = ioQueue
                self.onDatagramBatch = onDatagramBatch
                self.lock = OSAllocatedUnfairLock(initialState: State(onDisconnect: onDisconnect))
            }

            @discardableResult
            func send(_ sealed: Data) -> Bool {
                lock.withLock { st in
                    guard !st.closed else { return false }
                    st.sentPackets.append(sealed)
                    return true
                }
            }

            @discardableResult
            func sendBatch(_ sealedBatch: [Data]) -> Bool {
                var ok = true
                for s in sealedBatch {
                    if !send(s) { ok = false }
                }
                return ok
            }

            func close() {
                lock.withLock { st in
                    st.closed = true
                    st.disconnectFired = true
                    st.onDisconnect = nil
                }
            }

            func simulatePeerRST(reason: String = "Fake-TCP reset (RST)") {
                let cb = lock.withLock { st -> (@Sendable (String) -> Void)? in
                    guard !st.closed && !st.disconnectFired else { return nil }
                    st.closed = true
                    st.disconnectFired = true
                    let fn = st.onDisconnect
                    st.onDisconnect = nil
                    return fn
                }
                if let cb {
                    ioQueue.async { cb(reason) }
                }
            }

            func injectServerIPv4Packets(_ packets: [Data]) throws {
                var wires: [Data] = []
                for p in packets {
                    wires.append(contentsOf: try serverLink.encode(p))
                }
                let batch = wires
                ioQueue.async { [onDatagramBatch] in
                    onDatagramBatch(batch)
                }
            }

            var sentCount: Int { lock.withLock { $0.sentPackets.count } }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let psk = try XCTUnwrap(ConfigParsers.decodeHex(pskHex))

        struct DialRecord: Sendable {
            let wire: MockFakeTCPWire
            let at: ContinuousClock.Instant
        }
        let recordsLock = OSAllocatedUnfairLock<[DialRecord]>(initialState: [])
        let dialSem = DispatchSemaphore(value: 0)

        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, ioQueue, _, makeLink, onDatagramBatch, onDisconnect in
            let caps = TsubasaCrypto.capDatagram
            let initr = try TsubasaInitiator(psk: dialPSK, caps: caps)
            let resp = try TsubasaResponder(psk: dialPSK, caps: caps)
            let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 20)
            let srvLink = try TsubasaLink(session: srvSess, win: DropWindow(), maxWire: 1348, policy: .auto)
            let wire = MockFakeTCPWire(
                serverLink: srvLink,
                ioQueue: ioQueue,
                onDatagramBatch: onDatagramBatch,
                onDisconnect: onDisconnect
            )
            recordsLock.withLock { $0.append(DialRecord(wire: wire, at: .now)) }
            dialSem.signal()
            return (cliLink, wire, 20)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        defer { engine.stop() }

        let deliveredBytesLock = OSAllocatedUnfairLock<Int>(initialState: 0)
        let healthySem = DispatchSemaphore(value: 0)
        let cfg = TunnelConfig(
            name: "FakeTCP-RST-Test",
            server: "203.0.113.43:15300",
            pskHex: pskHex,
            transport: "faketcp",
            portHop: "",
            paths: 1,
            obfsEnabled: true,
            obfsPrefix: "quic",
            pqEnabled: false,
            fakeTCPPort: 443,
            fecEnabled: false
        )
        try engine.start(config: cfg) { pkts in
            let crossed = deliveredBytesLock.withLock { total -> Bool in
                let prev = total
                for p in pkts { total += p.count }
                return prev < 8192 && total >= 8192
            }
            if crossed { healthySem.signal() }
        }
        XCTAssertEqual(dialSem.wait(timeout: .now() + 2.0), .success)

        // Verify upstream FakeTCPWarning was logged for non-loopback non-TLS obfs Fake-TCP.
        let initialLogs = engine.logsSnapshot().logs.joined(separator: "\n")
        XCTAssertTrue(initialLogs.contains("warning: fake-TCP flows to 203.0.113.43:443"), "Expected FakeTCPWarning in engine logs")
        XCTAssertEqual(engine.telemetrySnapshot().transport, "faketcp")

        // 1st RST (invoke twice to assert once-only guard) -> ~250ms backoff -> dial #2.
        let rec1 = try XCTUnwrap(recordsLock.withLock { $0.first })
        let rst1At: ContinuousClock.Instant = .now
        rec1.wire.simulatePeerRST()
        rec1.wire.simulatePeerRST()
        XCTAssertEqual(dialSem.wait(timeout: .now() + 3.0), .success)
        let rec2 = try XCTUnwrap(recordsLock.withLock { $0.count >= 2 ? $0[1] : nil })
        let delay1 = Double((rec2.at - rst1At).components.seconds) + Double((rec2.at - rst1At).components.attoseconds) * 1e-18
        XCTAssertGreaterThanOrEqual(delay1, 0.20, "1st RST backoff should wait ~250ms")

        // 2nd consecutive RST without healthy traffic -> ~500ms backoff -> dial #3.
        let rst2At: ContinuousClock.Instant = .now
        rec2.wire.simulatePeerRST()
        XCTAssertEqual(dialSem.wait(timeout: .now() + 3.0), .success)
        let rec3 = try XCTUnwrap(recordsLock.withLock { $0.count >= 3 ? $0[2] : nil })
        let delay2 = Double((rec3.at - rst2At).components.seconds) + Double((rec3.at - rst2At).components.attoseconds) * 1e-18
        XCTAssertGreaterThanOrEqual(delay2, 0.43, "2nd consecutive RST backoff should double to ~500ms")

        // Flow >= 8 KiB healthy IPv4 traffic on wire #3 so reset backoff resets back to 250ms.
        var fakeIPv4 = [UInt8](repeating: 0, count: 1024)
        fakeIPv4[0] = 0x45
        fakeIPv4[2] = UInt8((1024 >> 8) & 0xFF)
        fakeIPv4[3] = UInt8(1024 & 0xFF)
        fakeIPv4[8] = 64
        fakeIPv4[9] = 17
        let healthyPkts = Array(repeating: Data(fakeIPv4), count: 10)
        try rec3.wire.injectServerIPv4Packets(healthyPkts)
        XCTAssertEqual(healthySem.wait(timeout: .now() + 2.0), .success)

        // 3rd RST after healthy traffic -> backoff reset to ~250ms (well below 1000ms).
        let rst3At: ContinuousClock.Instant = .now
        rec3.wire.simulatePeerRST()
        XCTAssertEqual(dialSem.wait(timeout: .now() + 3.0), .success)
        let rec4 = try XCTUnwrap(recordsLock.withLock { $0.count >= 4 ? $0[3] : nil })
        let delay3 = Double((rec4.at - rst3At).components.seconds) + Double((rec4.at - rst3At).components.attoseconds) * 1e-18
        XCTAssertGreaterThanOrEqual(delay3, 0.20)
        XCTAssertLessThan(delay3, 0.80, "Healthy traffic must reset Fake-TCP RST backoff back to 250ms")

        // Intentional stop() MUST NOT trigger any further reconnects.
        _ = psk
        engine.stop()
        rec4.wire.simulatePeerRST()
        Thread.sleep(forTimeInterval: 0.4)
        XCTAssertEqual(recordsLock.withLock { $0.count }, 4)
    }

    func testFakeTCPFailoverWatchdogProbesKeepaliveAndReconnectsOnSilence() throws {
        final class BlackholeFakeTCPWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let serverLink: TsubasaLink
            private let lock = OSAllocatedUnfairLock<(closed: Bool, keepalivesSeen: Int, totalSent: Int)>(
                initialState: (false, 0, 0)
            )

            init(serverLink: TsubasaLink) {
                self.serverLink = serverLink
            }

            @discardableResult
            func send(_ sealed: Data) -> Bool {
                let active = lock.withLock { st -> Bool in
                    guard !st.closed else { return false }
                    st.totalSent += 1
                    return true
                }
                guard active else { return false }
                if let evs = try? serverLink.decode(sealed) {
                    for ev in evs {
                        if case .keepalive = ev {
                            lock.withLock { $0.keepalivesSeen += 1 }
                        }
                    }
                }
                return true
            }

            @discardableResult
            func sendBatch(_ sealedBatch: [Data]) -> Bool {
                var ok = true
                for s in sealedBatch {
                    if !send(s) { ok = false }
                }
                return ok
            }

            func close() {
                lock.withLock { $0.closed = true }
            }

            var keepalivesSeen: Int { lock.withLock { $0.keepalivesSeen } }
        }

        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let wiresLock = OSAllocatedUnfairLock<[BlackholeFakeTCPWire]>(initialState: [])
        let dialSem = DispatchSemaphore(value: 0)

        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, _, _, makeLink, _, _ in
            let caps = TsubasaCrypto.capDatagram
            let initr = try TsubasaInitiator(psk: dialPSK, caps: caps)
            let resp = try TsubasaResponder(psk: dialPSK, caps: caps)
            let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 20)
            let srvLink = try TsubasaLink(session: srvSess, win: DropWindow(), maxWire: 1348, policy: .auto)
            let wire = BlackholeFakeTCPWire(serverLink: srvLink)
            wiresLock.withLock { $0.append(wire) }
            dialSem.signal()
            return (cliLink, wire, 20)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        // Exercise the real 25ms fastTimer -> 1s onFailoverTick() cadence quickly:
        // Tick #40 (~1.0s) sees unansweredSec >= 0.45 * 1.4s (~0.63s) and sends a keepalive probe;
        // Tick #80 (~2.0s) sees unansweredSec > 1.4s and triggers make-before-break Fake-TCP reconnect.
        engine.setFailoverSilentLimitForTesting(1.4)
        defer { engine.stop() }

        let cfg = TunnelConfig(
            name: "FakeTCP-Failover-Test",
            server: "127.0.0.1:15300",
            pskHex: pskHex,
            transport: "faketcp",
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: false,
            fakeTCPPort: 443,
            fecEnabled: false
        )
        try engine.start(config: cfg) { _ in }
        XCTAssertEqual(dialSem.wait(timeout: .now() + 2.0), .success)

        // Feed active outbound IPv4 traffic while blackholing all inbound replies.
        var pkt = [UInt8](repeating: 0, count: 64)
        pkt[0] = 0x45; pkt[3] = 64; pkt[8] = 64; pkt[9] = 17
        let outPkt = Data(pkt)
        let pushDone = OSAllocatedUnfairLock<Bool>(initialState: false)
        DispatchQueue.global(qos: .userInitiated).async {
            for _ in 0..<18 {
                if pushDone.withLock({ $0 }) { break }
                engine.pushPackets([outPkt])
                Thread.sleep(forTimeInterval: 0.2)
            }
        }
        defer { pushDone.withLock { $0 = true } }

        XCTAssertEqual(dialSem.wait(timeout: .now() + 4.5), .success, "onFailoverTick must trigger make-before-break Fake-TCP reconnect on uplink silence")
        pushDone.withLock { $0 = true }

        let firstWire = try XCTUnwrap(wiresLock.withLock { $0.first })
        XCTAssertGreaterThanOrEqual(firstWire.keepalivesSeen, 1, "onFailoverTick must emit a keepalive probe at ~45% of silentLimit")
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        XCTAssertTrue(logs.contains("Fake-TCP uplink silent"), "Expected Fake-TCP uplink silent log, got:\n\(logs)")
        XCTAssertTrue(logs.contains("make-before-break Fake-TCP reconnect"))
    }

    func testFakeTCPAutoConsecutiveResetsEscalateToTCPFallback() throws {
        final class ResettableMockWire: FakeTCPWireBackend, @unchecked Sendable {
            let shaperOverhead: Int = 0
            let ioQueue: DispatchQueue
            private let lock: OSAllocatedUnfairLock<(closed: Bool, onDisconnect: (@Sendable (String) -> Void)?)>

            init(ioQueue: DispatchQueue, onDisconnect: @escaping @Sendable (String) -> Void) {
                self.ioQueue = ioQueue
                self.lock = OSAllocatedUnfairLock(initialState: (false, onDisconnect))
            }

            @discardableResult func send(_ sealed: Data) -> Bool { !lock.withLock { $0.closed } }
            @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool { !lock.withLock { $0.closed } }
            func close() { lock.withLock { $0.closed = true; $0.onDisconnect = nil } }

            func simulateRST() {
                let cb = lock.withLock { st -> (@Sendable (String) -> Void)? in
                    guard !st.closed else { return nil }
                    st.closed = true
                    let fn = st.onDisconnect
                    st.onDisconnect = nil
                    return fn
                }
                if let cb {
                    ioQueue.async { cb("Fake-TCP reset (RST)") }
                }
            }
        }

        // Start a minimal loopback length-delimited Tsubasa TCP server on an OS-assigned ephemeral port.
        let pskHex = "9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"
        let psk = try XCTUnwrap(ConfigParsers.decodeHex(pskHex))

        let listenFD = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        XCTAssertGreaterThanOrEqual(listenFD, 0)
        var one: Int32 = 1
        setsockopt(listenFD, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = 0
        _ = "127.0.0.1".withCString { inet_pton(AF_INET, $0, &sin.sin_addr) }
        let bindRC = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(listenFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) }
        }
        XCTAssertEqual(bindRC, 0)
        XCTAssertEqual(Darwin.listen(listenFD, 8), 0)
        var boundAddr = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &boundAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.getsockname(listenFD, $0, &boundLen) }
        }
        let tcpPort = UInt16(bigEndian: boundAddr.sin_port)

        let serverStop = OSAllocatedUnfairLock<Bool>(initialState: false)
        let streamAcceptedSem = DispatchSemaphore(value: 0)
        let acceptedFDs = OSAllocatedUnfairLock<[Int32]>(initialState: [])

        DispatchQueue.global(qos: .userInitiated).async {
            while !serverStop.withLock({ $0 }) {
                var pfd = pollfd(fd: listenFD, events: Int16(POLLIN), revents: 0)
                if Darwin.poll(&pfd, 1, 100) <= 0 { continue }
                let cfd = Darwin.accept(listenFD, nil, nil)
                if cfd < 0 { continue }
                acceptedFDs.withLock { $0.append(cfd) }
                DispatchQueue.global(qos: .userInitiated).async {
                    func readExact(_ fd: Int32, _ n: Int) -> Data? {
                        var buf = [UInt8](repeating: 0, count: n)
                        var off = 0
                        while off < n {
                            let r = buf.withUnsafeMutableBytes { raw in
                                Darwin.read(fd, raw.baseAddress!.advanced(by: off), n - off)
                            }
                            if r <= 0 { return nil }
                            off += r
                        }
                        return Data(buf)
                    }
                    // Reject TLS ClientHello (first byte 0x16) with a TLS Fatal Alert so TCPTLSStream immediately falls back to plaintext Tsubasa TCP.
                    guard let hdr = readExact(cfd, 2) else { Darwin.close(cfd); return }
                    if hdr[0] == 0x16 {
                        let alert: [UInt8] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]
                        _ = alert.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress, $0.count) }
                        Darwin.close(cfd)
                        return
                    }
                    let msgLen = (Int(hdr[0]) << 8) | Int(hdr[1])
                    guard msgLen > 0 && msgLen <= 65535, let hello = readExact(cfd, msgLen) else {
                        Darwin.close(cfd)
                        return
                    }
                    if let resp = try? TsubasaResponder(psk: psk, caps: 0),
                       let (reply, _) = try? resp.accept(hello: hello) {
                        var framed = Data(capacity: 2 + reply.count)
                        framed.append(UInt8((reply.count >> 8) & 0xFF))
                        framed.append(UInt8(reply.count & 0xFF))
                        framed.append(reply)
                        _ = framed.withUnsafeBytes { raw in
                            Darwin.write(cfd, raw.baseAddress, raw.count)
                        }
                        streamAcceptedSem.signal()
                        // Keep socket open until test finishes
                        while !serverStop.withLock({ $0 }) {
                            Thread.sleep(forTimeInterval: 0.05)
                        }
                    }
                    Darwin.close(cfd)
                }
            }
        }
        defer {
            serverStop.withLock { $0 = true }
            Darwin.close(listenFD)
            for fd in acceptedFDs.withLock({ $0 }) { Darwin.close(fd) }
        }

        let wiresLock = OSAllocatedUnfairLock<[ResettableMockWire]>(initialState: [])
        let fakeDialSem = DispatchSemaphore(value: 0)
        let dialer: FakeTCPDialer = { _, dialPSK, _, _, _, _, _, _, _, ioQueue, _, makeLink, _, onDisconnect in
            let initr = try TsubasaInitiator(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let resp = try TsubasaResponder(psk: dialPSK, caps: TsubasaCrypto.capDatagram)
            let (reply, _) = try resp.accept(hello: try initr.makeHello())
            let cliSess = try initr.finish(response: reply)
            let cliLink = try makeLink(cliSess, 15)
            let wire = ResettableMockWire(ioQueue: ioQueue, onDisconnect: onDisconnect)
            wiresLock.withLock { $0.append(wire) }
            fakeDialSem.signal()
            return (cliLink, wire, 15)
        }

        let engine = TsubasaEngine(fakeTCPDialer: dialer)
        defer { engine.stop() }
        let cfg = TunnelConfig(
            name: "FakeTCP-Auto-Fallback-Test",
            server: "127.0.0.1:\(tcpPort)",
            pskHex: pskHex,
            transport: "faketcp-auto",
            tcpSNI: "",
            tcpInsecure: true,
            portHop: "",
            paths: 1,
            obfsEnabled: false,
            pqEnabled: false,
            fakeTCPPort: Int(tcpPort),
            fecEnabled: false
        )
        // Initial start in faketcp-auto: UDP fails (nothing on UDP tcpPort -> 6s) -> switches to Fake-TCP #1.
        try engine.start(config: cfg) { _ in }
        XCTAssertEqual(fakeDialSem.wait(timeout: .now() + 2.0), .success)
        XCTAssertEqual(engine.telemetrySnapshot().transport, "faketcp")

        // 1st RST -> reconnects Fake-TCP #2 after 250ms.
        let w1 = try XCTUnwrap(wiresLock.withLock { $0.first })
        w1.simulateRST()
        XCTAssertEqual(fakeDialSem.wait(timeout: .now() + 3.0), .success)

        // 2nd consecutive RST -> faketcp-auto escalates to TCP/TLS stream fallback!
        let w2 = try XCTUnwrap(wiresLock.withLock { $0.count >= 2 ? $0[1] : nil })
        w2.simulateRST()
        XCTAssertEqual(streamAcceptedSem.wait(timeout: .now() + 5.0), .success, "faketcp-auto must fall back to TCP/TLS after consecutive Fake-TCP resets")

        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline && engine.telemetrySnapshot().transport != "tcp/tls" {
            Thread.sleep(forTimeInterval: 0.05)
        }
        XCTAssertEqual(engine.telemetrySnapshot().transport, "tcp/tls")
        let logs = engine.logsSnapshot().logs.joined(separator: "\n")
        XCTAssertTrue(logs.contains("falling back to TCP/TLS"), "Expected faketcp-auto fallback log, got:\n\(logs)")
    }

    // MARK: - v3.3.0 (tsubasa v312.25 + yamabiko v312.25) P0 + P1 Unit Tests

    func testV312P0FiltersConfigAndStreamFixes() throws {
        // Default fecMin == 0 and allowHTTP3 == false
        let cfg = TunnelConfig(server: "198.51.100.1:443", pskHex: String(repeating: "aa", count: 32))
        XCTAssertEqual(cfg.fecMin, 0)
        XCTAssertFalse(cfg.allowHTTP3)

        // HTTP3Refuser (noHTTP3): IPv4 & IPv6 UDP:443 QUIC Initial (>= 1200 B) -> RFC 9000 VN
        func makeQUICInitialIPv4(version: UInt32, dstPort: UInt16 = 443, payloadLen: Int = 1200) -> Data {
            var quic = [UInt8](repeating: 0xAA, count: payloadLen)
            quic[0] = 0xC0
            quic[1] = UInt8((version >> 24) & 0xFF)
            quic[2] = UInt8((version >> 16) & 0xFF)
            quic[3] = UInt8((version >> 8) & 0xFF)
            quic[4] = UInt8(version & 0xFF)
            quic[5] = 8 // DCID len
            for i in 0..<8 { quic[6 + i] = UInt8(0x10 + i) }
            quic[14] = 4 // SCID len
            for i in 0..<4 { quic[15 + i] = UInt8(0x20 + i) }
            return PacketDNSInterceptor.buildIPv4UDP(
                srcIP: 0x0A09_002A, srcPort: 54321, dstIP: 0x0101_0101, dstPort: dstPort, payload: Data(quic)
            )
        }
        let vn4 = try XCTUnwrap(HTTP3Refuser.refuse(makeQUICInitialIPv4(version: 1)))
        XCTAssertEqual(vn4[0] >> 4, 4)
        XCTAssertEqual(vn4[28], 0xC0)
        XCTAssertEqual(vn4[29..<33], Data([0, 0, 0, 0])) // version 0
        XCTAssertEqual(vn4.suffix(4), Data([0x1a, 0x2a, 0x3a, 0x4a]))
        let vn4Alt = try XCTUnwrap(HTTP3Refuser.refuse(makeQUICInitialIPv4(version: HTTP3Refuser.reservedVersionPrimary)))
        XCTAssertEqual(vn4Alt.suffix(4), Data([0x5a, 0x6a, 0x7a, 0x8a]))
        XCTAssertNil(HTTP3Refuser.refuse(makeQUICInitialIPv4(version: 1, dstPort: 8443)))
        XCTAssertNil(HTTP3Refuser.refuse(makeQUICInitialIPv4(version: 1, payloadLen: 800)))

        // LinkOnlyFilter: drops IPv4 multicast 224.0.0.0/4, broadcast 10.9.0.255, IPv6 ff00::/8 & fe80::/10
        let filter = LinkOnlyFilter(tunAddrCIDR: "10.9.0.42/24")
        func makeV4(dst: UInt32) -> Data {
            var b = [UInt8](repeating: 0, count: 28)
            b[0] = 0x45; b[3] = 28; b[8] = 64; b[9] = 17
            b[12] = 10; b[13] = 9; b[14] = 0; b[15] = 42
            b[16] = UInt8((dst >> 24) & 0xFF); b[17] = UInt8((dst >> 16) & 0xFF)
            b[18] = UInt8((dst >> 8) & 0xFF); b[19] = UInt8(dst & 0xFF)
            return Data(b)
        }
        XCTAssertFalse(filter.shouldForwardOutbound(makeV4(dst: 0xE000_00FB))) // 224.0.0.251 mDNS
        XCTAssertFalse(filter.shouldForwardOutbound(makeV4(dst: 0xFFFF_FFFF))) // 255.255.255.255
        XCTAssertFalse(filter.shouldForwardOutbound(makeV4(dst: 0x0A09_00FF))) // 10.9.0.255 subnet broadcast
        XCTAssertTrue(filter.shouldForwardOutbound(makeV4(dst: 0x0101_0101)))  // 1.1.1.1 unicast
        var v6Mcast = [UInt8](repeating: 0, count: 48); v6Mcast[0] = 0x60; v6Mcast[24] = 0xFF; v6Mcast[25] = 0x02
        var v6LL = [UInt8](repeating: 0, count: 48); v6LL[0] = 0x60; v6LL[24] = 0xFE; v6LL[25] = 0x80
        var v6Pub = [UInt8](repeating: 0, count: 48); v6Pub[0] = 0x60; v6Pub[24] = 0x26; v6Pub[25] = 0x06
        XCTAssertFalse(filter.shouldForwardOutbound(Data(v6Mcast)))
        XCTAssertFalse(filter.shouldForwardOutbound(Data(v6LL)))
        XCTAssertTrue(filter.shouldForwardOutbound(Data(v6Pub)))

        // TunAddressHelper: detects masked prefix `.0/24` and picks valid host
        XCTAssertTrue(TunAddressHelper.isMaskedIPv4Prefix("10.9.0.0/24"))
        XCTAssertFalse(TunAddressHelper.isMaskedIPv4Prefix("10.9.0.42/24"))
        let picked = TunAddressHelper.pickRandomHost(inMaskedPrefix: "10.9.0.0/24")
        XCTAssertFalse(TunAddressHelper.isMaskedIPv4Prefix(picked))
        XCTAssertTrue(TunAddressHelper.isHost(picked, insideSubnet: "10.9.0.0/24"))

        // StreamConn PR #26 & StreamBBR PR #30 (cr.sent == 0 retreat + seeded prior cleanup)
        let rate = CCRate(mss: 1200)
        let now: ContinuousClock.Instant = .now
        rate.crStart(CCResume(bandwidth: 500_000, minRTTNs: 40_000_000, loss: 0.05))
        rate.minRTTNs = 40_000_000
        rate.crCheck(now: now, waiting: rate.initCwnd + 1)
        XCTAssertEqual(rate.cr.state, .unvalidated)
        XCTAssertTrue(rate.cr.seeded)
        rate.crCheck(now: now.advanced(by: .nanoseconds(50_000_000)), waiting: 0) // cr.sent == 0 must retreat cleanly
        XCTAssertEqual(rate.cr.state, .done)
        XCTAssertEqual(rate.cr.outcome, "retreated")
        XCTAssertFalse(rate.cr.seeded)
        XCTAssertEqual(rate.fateRuns, 0)
        XCTAssertEqual(rate.lossDown, 0)
        XCTAssertEqual(rate.mode, .startup)
    }

    func testV312Cap312ShortHeaderShortObfsShortFramesAndFakeTCPBatch() throws {
        // 24-bit nearestPacketNumber wraparound
        XCTAssertEqual(TsubasaCrypto.nearestPacketNumber(next: 0x01_00_0002, low: 0x00_FFFFFE), 0x00_FFFFFE)
        XCTAssertEqual(TsubasaCrypto.nearestPacketNumber(next: 0x00_FFFFFE, low: 0x00_000002), 0x01_00_0002)

        // Cap312 session uses 8B ShortHeader (24B overhead) and short tunnel frames 0x13-0x16
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram | TsubasaCrypto.cap310 | TsubasaCrypto.cap312
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
        let cliSess = try initr.finish(response: reply)
        XCTAssertEqual(cliSess.headerSize, TsubasaCrypto.shortHeader)
        XCTAssertEqual(cliSess.overhead, TsubasaCrypto.shortOverhead)

        let plain = Data("cap312-short-header-payload".utf8)
        let sealed = cliSess.seal(path: 2, plaintext: plain)
        XCTAssertEqual(sealed.count, plain.count + 24)
        let (opened, hdr) = try srvSess.openPacket(sealed)
        XCTAssertEqual(opened, plain)
        XCTAssertEqual(hdr.path, 2)

        // ShortObfuscator: 0B plain, 5B TLS, supportsCap312 false for .quic/.dtls
        let obfsPlain = Obfuscator(psk: psk, mode: .plain)
        let obfsTLS = Obfuscator(psk: psk, mode: .tls)
        let obfsQUIC = Obfuscator(psk: psk, mode: .quic)
        let obfsDTLS = Obfuscator(psk: psk, mode: .dtls)
        XCTAssertTrue(obfsPlain.supportsCap312)
        XCTAssertTrue(obfsTLS.supportsCap312)
        XCTAssertFalse(obfsQUIC.supportsCap312)
        XCTAssertFalse(obfsDTLS.supportsCap312)

        let sp = obfsPlain.short()
        let st = obfsTLS.short()
        XCTAssertEqual(sp.overhead, 0)
        XCTAssertEqual(st.overhead, 5)
        let wPlain = sp.wrap(sealed)
        XCTAssertEqual(wPlain.count, sealed.count)
        XCTAssertEqual(wPlain.dropFirst(8), sealed.dropFirst(8)) // masks ONLY 8B header!
        XCTAssertEqual(try sp.unwrap(wPlain), sealed)
        let wTLS = st.wrap(sealed)
        XCTAssertEqual(wTLS.count, sealed.count + 5)
        XCTAssertEqual(wTLS[0], 0x17)
        XCTAssertEqual(try st.unwrap(wTLS), sealed)

        // Short tunnel frames through TsubasaLink (0x14 DataShort, 0x15 FecDataShort, 0x16 FecRepairShort)
        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        cliLink.enableFEC(maxGen: 4, redundancy: 1)
        let wires = try cliLink.encode(Data("short-frame-ipv4".utf8))
        var got: Data?
        for w in wires {
            for ev in try srvLink.decode(w) {
                if case .data(let d, _, _) = ev { got = d }
            }
        }
        XCTAssertEqual(got, Data("short-frame-ipv4".utf8))

        // FakeTCPWire.cutCoalesced & FakeTCPEndpoint.sealBatch(joined: true) PSH elision
        var r1 = Data([0x17, 0x03, 0x03, 0x00, 0x04]); r1.append(Data([1, 2, 3, 4]))
        var r2 = Data([0x17, 0x03, 0x03, 0x00, 0x03]); r2.append(Data([5, 6, 7]))
        var coalesced = Data(); coalesced.append(r1); coalesced.append(r2)
        XCTAssertEqual(FakeTCPWire.cutCoalesced(coalesced), [r1, r2])

        let cliIP: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
        let srvIP: (UInt8, UInt8, UInt8, UInt8) = (198, 51, 100, 1)
        let cEP = FakeTCPEndpoint(localIP: cliIP, localPort: 45100, remoteIP: srvIP, remotePort: 443, isn: 1000, isServer: false)
        let sEP = FakeTCPEndpoint(localIP: srvIP, localPort: 443, remoteIP: cliIP, remotePort: 45100, isn: 2000, isServer: true)
        let syn = try XCTUnwrap(cEP.open())
        let (sa, _) = sEP.onPacket(syn)
        let (ack, _) = cEP.onPacket(sa[0])
        _ = sEP.onPacket(ack[0])
        let batch = cEP.sealBatch([r1, r2], joined: true)
        XCTAssertEqual(batch.count, 2)
        let p0 = try FakeTCPWire.parsePacket(batch[0])
        let p1 = try FakeTCPWire.parsePacket(batch[1])
        XCTAssertEqual(p0.flags & FakeTCPConstants.flagPSH, 0, "Interior TLS record segment must elide PSH")
        XCTAssertNotEqual(p1.flags & FakeTCPConstants.flagPSH, 0, "Final segment in batch must set PSH")
    }

    func testV312CapBackFlowCIDEarlyDataCCLengthsStreamWireAndAutoWire() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))

        // MimicDataShaper.short() + per-flow CID + 0xD0 early data
        let flowID = MimicDataShaper.flowID(psk: psk, x25519: Data(repeating: 0x33, count: 32))
        let cliShp = MimicDataShaper(psk: psk, isClient: true).short().withFlow(flowID)
        let srvShp = MimicDataShaper(psk: psk, isClient: false).short()
        var pkt = Data(count: 48)
        pkt[0] = 0xAA; pkt[1] = 0xBB; pkt[2] = 0xCC; pkt[3] = 0xDD; pkt[4] = 0x01
        let wrapped = cliShp.wrap(pkt)
        XCTAssertEqual(srvShp.peekSID(wrapped), 0xAABB_CCDD)
        XCTAssertEqual(try srvShp.unwrap(wrapped), pkt)

        let early = cliShp.wrapEarly(dcid: Data(repeating: 0x77, count: 8), pkt: pkt)
        XCTAssertTrue(MimicDataShaper.isEarly(early))
        XCTAssertEqual(try srvShp.unwrap(early), pkt)

        // CCLengths passive length-drop detection across 3+ reports
        var lengths = CCLengths()
        var vanished = 0
        for _ in 0..<8 {
            for _ in 0..<20 { lengths.add(bytes: 128, early: false) }
            for _ in 0..<6 { lengths.add(bytes: 960, early: false) }
            let v = lengths.judge(lost: 6, lostBytes: 6 * 960)
            if v > 0 { vanished = v; break }
        }
        XCTAssertGreaterThanOrEqual(vanished, 928)
        XCTAssertLessThanOrEqual(vanished, 992)

        // StreamWire v312 frames (0x10-0x1F) round-trip
        var rep: [UInt8] = []
        StreamWireCodec.appendAgain(&rep, thousandths: 125)
        StreamWireCodec.appendWays(&rep, entries: [(path: 0, short: 42), (path: 2, short: 17)])
        StreamWireCodec.appendCopy(&rep)
        var spkt: [UInt8] = []
        StreamWireCodec.appendReportPart(&spkt, reports: rep)
        StreamWireCodec.appendUvarint(&spkt, 100)
        StreamWireCodec.appendUvarint(&spkt, 90)
        StreamWireCodec.appendMember(&spkt, index: 1, off: 5, brief: true)
        StreamWireCodec.appendLastRepair(&spkt, back: 10, span: 12, k: 4, brief: true, uncut: true, r: 2, coded: Data(repeating: 0xEE, count: 32))
        let parsed = try XCTUnwrap(StreamWireCodec.parsePacket(Data(spkt)))
        XCTAssertEqual(parsed.pn, 100)
        XCTAssertTrue(parsed.frames.contains { $0.type == .again && $0.id == 125 })
        XCTAssertTrue(parsed.frames.contains { $0.type == .ways && $0.data.count >= 2 })
        XCTAssertTrue(parsed.frames.contains { $0.type == .copy })
        XCTAssertTrue(parsed.frames.contains { $0.type == .member && $0.brief })
        XCTAssertTrue(parsed.frames.contains { $0.type == .repair && $0.brief && $0.uncut && $0.data.count == 32 })

        // AutoWire v312: sustained stream download triggers Fake-TCP trial at 0% loss, plus pause() & back
        let aw = AutoWireStateMachine()
        _ = aw.step(.init(bytes: 0, streams: 0, tookSeconds: 2.0, rttSeconds: 0.05))
        var totalB: UInt64 = 0
        var act: AutoWireStateMachine.Action = .none
        for _ in 0..<5 {
            totalB += 2_000_000
            act = aw.step(.init(bytes: totalB, streams: totalB, tookSeconds: 2.0, rttSeconds: 0.05, lossy: false))
            if act == .startProbe { break }
        }
        XCTAssertEqual(act, .startProbe, "v312 AutoWire must probe Fake-TCP on sustained stream transfer even at 0% loss")
        aw.pause(seconds: 10.0)
        // Silent UDP -> Fake-TCP -> fast return via back=true
        let aw2 = AutoWireStateMachine()
        XCTAssertEqual(aw2.step(.init(bytes: 0, tookSeconds: 2.0, silent: true)), .startProbe)
        XCTAssertEqual(aw2.step(.init(bytes: 0, tookSeconds: 2.0, silent: true, probeUp: true)), .toFakeTCP)
        XCTAssertTrue(aw2.isFakeTCP)
        XCTAssertEqual(aw2.step(.init(bytes: 1000, tookSeconds: 2.0, silent: false, back: true)), .toUDP)
        XCTAssertFalse(aw2.isFakeTCP)
    }

    // MARK: - v3.3.2 P0 Regression Tests (fWays, per-path batch, uncut->halve, iOS Jetsam cap)

    func testV332WaysEncodingDecodingAndPerPathLoss() throws {
        // 1. StreamArrivals.waysEntries(): filters strictly o.below > settled and emits relative (top + 1 - o.below).
        var arr = StreamArrivals()
        let t0: ContinuousClock.Instant = .now
        // Path 0 delivers packets 10, 20, 30 quickly; Path 1 is slower and only delivered packet 5 so far.
        arr.add(pn: 5, now: t0, fresh: true)
        arr.addBy(path: 1, pn: 5, now: t0)
        arr.add(pn: 10, now: t0 + .milliseconds(10), fresh: true)
        arr.addBy(path: 0, pn: 10, now: t0 + .milliseconds(10))
        arr.add(pn: 20, now: t0 + .milliseconds(20), fresh: true)
        arr.addBy(path: 0, pn: 20, now: t0 + .milliseconds(20))
        arr.add(pn: 30, now: t0 + .milliseconds(30), fresh: true)
        arr.addBy(path: 0, pn: 30, now: t0 + .milliseconds(30))

        // At t0 + 40ms with 200ms trip: both paths active (< 200ms), so global settled stays at min(o0.below, o1.below) = 6,
        // while path 0 (0 lateness) advances o0.below to 31 == top + 1!
        _ = arr.settle(now: t0 + .milliseconds(40), tripSeconds: 0.200)
        XCTAssertEqual(arr.top, 30)
        XCTAssertEqual(arr.settled, 6)

        let entries = arr.waysEntries()
        // Path 1 has o1.below == 6 == settled -> MUST be excluded (strictly o.below > settled).
        // Path 0 has o0.below == 31 > 6 -> MUST be emitted as short = 30 + 1 - 31 = 0 (NOT raw 31!).
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].path, 0)
        XCTAssertEqual(entries[0].short, 0)

        // Add another higher packet on path 2 at t0 + 45ms so path 0's below (31) is strictly < top + 1 (51),
        // giving non-zero relative short = 50 + 1 - 31 = 20.
        arr.add(pn: 50, now: t0 + .milliseconds(45), fresh: true)
        arr.addBy(path: 2, pn: 50, now: t0 + .milliseconds(45))
        _ = arr.settle(now: t0 + .milliseconds(46), tripSeconds: 0.200)
        XCTAssertEqual(arr.top, 50)
        XCTAssertEqual(arr.settled, 6)

        let entries2 = arr.waysEntries()
        // Path 0: below=31 -> short = 50 + 1 - 31 = 20; Path 2: below=51 -> short = 50 + 1 - 51 = 0; Path 1: below=6 == settled -> excluded.
        XCTAssertEqual(entries2.map(\.path), [0, 2])
        XCTAssertEqual(entries2.map(\.short), [20, 0])

        // Wire round-trip through appendWays -> parsePacket -> StreamTallyCodec.readWays(largest:)
        var rep: [UInt8] = []
        StreamWireCodec.appendWays(&rep, entries: entries2)
        let pkt = StreamWireCodec.reportPart(rep)
        let parsed = try XCTUnwrap(StreamWireCodec.parsePacket(pkt))
        let waysFrame = try XCTUnwrap(parsed.frames.first { $0.type == .ways })
        let decoded = StreamTallyCodec.readWays(waysFrame.data, largest: arr.top)
        XCTAssertEqual(decoded.count, 2)
        XCTAssertEqual(decoded[0].path, 0)
        XCTAssertEqual(decoded[0].below, 31)
        XCTAssertEqual(decoded[1].path, 2)
        XCTAssertEqual(decoded[1].below, 51)

        // Invalid short > largest + 1 must be rejected cleanly by readWays
        var badRep: [UInt8] = []
        StreamWireCodec.appendWays(&badRep, entries: [(path: 0, short: 52)])
        let badParsed = try XCTUnwrap(StreamWireCodec.parsePacket(StreamWireCodec.reportPart(badRep)))
        let badFrame = try XCTUnwrap(badParsed.frames.first { $0.type == .ways })
        XCTAssertTrue(StreamTallyCodec.readWays(badFrame.data, largest: 50).isEmpty)

        // 2. Sender-side StreamConn inbound fWays decoding updates ways[path] = max(ways[path], largest + 1 - short).
        let sentCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let sender = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in
                sentCount.withLock { $0 += 1 }
                return true
            },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1200 },
            initialMSS: 1200
        ))
        defer { sender.close() }
        let st = try sender.open(addr: "example.com:443")
        try st.write(Data(repeating: 0x41, count: 6000))
        let deadline = Date().addingTimeInterval(2.0)
        while Date() < deadline && sentCount.withLock({ $0 }) < 5 {
            Thread.sleep(forTimeInterval: 0.01)
        }
        let sentN = sentCount.withLock { $0 }
        XCTAssertGreaterThanOrEqual(sentN, 5)

        // Feed a report with TALLY(largest=5, settled=1, next=1) + WAYS(path=0, short=1 => below = 5 + 1 - 1 = 5).
        var repBytes: [UInt8] = []
        StreamTallyCodec.appendTally(&repBytes, StreamTally(largest: 5, settled: 1, next: 1, stripes: [], more: false))
        StreamWireCodec.appendWays(&repBytes, entries: [(path: 0, short: 1)])
        sender.receive(StreamWireCodec.reportPart(repBytes))
        let waysSnap = sender.waysSnapshotForTesting()
        XCTAssertEqual(waysSnap[0], 5, "Inbound fWays must decode below = largest + 1 - short into sender ways[path]")
    }

    func testV332OnRepairUncutToHalveAndMultiPathSetsBelow() throws {
        // 1. Verify onRepair uncut -> halved transition rebuilds missing packets without deadlock.
        let recvConn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1300 },
            initialMSS: 1200
        ))
        defer { recvConn.close() }

        let stream = try recvConn.open(addr: "halve-test.local:443")
        let chunkLen = 900
        let k = 4
        var chunks: [Data] = []
        var ownPackets: [Data] = []
        for i in 0..<k {
            let chunk = Data((0..<chunkLen).map { UInt8((i &* 53 &+ $0 &* 11 &+ 3) & 0xFF) })
            chunks.append(chunk)
            let pn = UInt64(i + 1)
            var b: [UInt8] = []
            StreamWireCodec.appendUvarint(&b, pn)
            StreamWireCodec.appendUvarint(&b, pn - 1) // watermark = 1
            StreamWireCodec.appendStream(&b, id: stream.id, off: UInt64(i * chunkLen), data: chunk, fin: i == k - 1)
            StreamWireCodec.appendMember(&b, index: i, off: pn - 1, brief: false)
            ownPackets.append(Data(b))
        }

        // Deliver packets 0 and 3 (pn=1 and pn=4), dropping pn=2 and pn=3 (2 missing packets!).
        recvConn.receiveBatch([(path: 0, data: ownPackets[0]), (path: 0, data: ownPackets[3])])

        // Phase A: Send 1 WHOLE repair (uncut=true, brief=false) — not enough to solve 2 missing packets,
        // locking receiver's set into set.uncut == true, set.e == wholeE.
        let wholeBlock = FECBlock(sources: ownPackets)
        let wholeRep0 = wholeBlock.repair(0)
        var wholeRepPkt: [UInt8] = []
        StreamWireCodec.appendUvarint(&wholeRepPkt, 5)
        StreamWireCodec.appendUvarint(&wholeRepPkt, 4) // watermark = 1
        StreamWireCodec.appendLastRepair(
            &wholeRepPkt,
            back: 4, // first = 5 - 4 = 1
            span: 3,
            k: k,
            brief: false,
            uncut: true,
            r: 0,
            coded: wholeRep0.coded
        )
        recvConn.receive(Data(wholeRepPkt), path: 0)

        // Phase B: Simulate Go `c.halve(s)` — re-encode same 4 packets in HALVES (8 symbols) and send 4 halved repairs
        // (plus 1 stale in-flight whole repair interleaved to confirm it is safely ignored after transition).
        var halves: [Data] = []
        halves.reserveCapacity(2 * k)
        for p in ownPackets {
            let h = (p.count + 1) / 2
            halves.append(Data(p[p.startIndex..<p.startIndex.advanced(by: h)]))
            halves.append(Data(p[p.startIndex.advanced(by: h)...]))
        }
        let halfBlock = FECBlock(sources: halves)
        var nextPN: UInt64 = 6
        for r in 0..<4 {
            let hr = halfBlock.repair(r)
            var hp: [UInt8] = []
            StreamWireCodec.appendUvarint(&hp, nextPN)
            StreamWireCodec.appendUvarint(&hp, nextPN - 1)
            StreamWireCodec.appendLastRepair(
                &hp,
                back: nextPN - 1,
                span: 3,
                k: k,
                brief: false,
                uncut: false,
                r: r,
                coded: hr.coded
            )
            recvConn.receive(Data(hp), path: 0)
            nextPN += 1

            if r == 1 {
                // Inject stale whole repair mid-halved stream: must be ignored without resetting halved repairs!
                let staleWhole = wholeBlock.repair(1)
                var swp: [UInt8] = []
                StreamWireCodec.appendUvarint(&swp, nextPN)
                StreamWireCodec.appendUvarint(&swp, nextPN - 1)
                StreamWireCodec.appendLastRepair(
                    &swp,
                    back: nextPN - 1,
                    span: 3,
                    k: k,
                    brief: false,
                    uncut: true,
                    r: 1,
                    coded: staleWhole.coded
                )
                recvConn.receive(Data(swp), path: 0)
                nextPN += 1
            }
        }

        var received = Data()
        while true {
            let piece = try stream.read(maxBytes: 8192, timeoutSeconds: 3.0)
            if piece.isEmpty { break }
            received.append(piece)
        }
        var expected = Data()
        for c in chunks { expected.append(c) }
        XCTAssertEqual(received, expected, "uncut -> halve() transition must rebuild both missing packets byte-exact")
        let pubDeadline = Date().addingTimeInterval(0.5)
        while Date() < pubDeadline && recvConn.stats.rebuilt < 2 {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(recvConn.stats.rebuilt, 2)

        // 2. Verify multi-path setsBelow does NOT evict an unfinished stripe on path 0 when path 1 opens a newer stripe <= next.
        let mpConn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1300 },
            initialMSS: 1200
        ))
        defer { mpConn.close() }
        let mpStream = try mpConn.open(addr: "mp-setsbelow.local:443")

        func makeMemberPkt(pn: UInt64, first: UInt64, idx: Int, off: UInt64, payload: Data, fin: Bool = false) -> Data {
            var b: [UInt8] = []
            StreamWireCodec.appendUvarint(&b, pn)
            StreamWireCodec.appendUvarint(&b, pn - 1)
            StreamWireCodec.appendStream(&b, id: mpStream.id, off: off, data: payload, fin: fin)
            StreamWireCodec.appendMember(&b, index: idx, off: pn - first, brief: false)
            return Data(b)
        }
        let d0 = Data(repeating: 0x10, count: 200)
        let d1 = Data(repeating: 0x20, count: 200)
        let d2 = Data(repeating: 0x30, count: 200)
        let d3 = Data(repeating: 0x40, count: 200)
        let d4 = Data(repeating: 0x50, count: 200)

        // Stripe A (path 0, first=1): members at pn=1 (idx 0), pn=3 (idx 1), pn=5 (idx 2, DROPPED!)
        let a0 = makeMemberPkt(pn: 1, first: 1, idx: 0, off: 0, payload: d0)
        let a1 = makeMemberPkt(pn: 3, first: 1, idx: 1, off: 400, payload: d2)
        let a2 = makeMemberPkt(pn: 5, first: 1, idx: 2, off: 800, payload: d4, fin: true)
        // Stripe B (path 1, first=2): members at pn=2 (idx 0), pn=4 (idx 1)
        let b0 = makeMemberPkt(pn: 2, first: 2, idx: 0, off: 200, payload: d1)
        let b1 = makeMemberPkt(pn: 4, first: 2, idx: 1, off: 600, payload: d3)

        // Deliver pn=1,2,3,4 across paths 0 & 1 (so recvNext()==5 and Stripe B first=2 <= 5).
        // Add extra packets to force an immediate report turn running setsBelow(5).
        mpConn.receiveBatch([
            (path: 0, data: a0),
            (path: 1, data: b0),
            (path: 0, data: a1),
            (path: 1, data: b1),
        ])
        Thread.sleep(forTimeInterval: 0.05) // allow ackDue report + setsBelow(5) to execute

        // Now send whole repair for Stripe A (first=1, span=4, k=3) to rebuild missing pn=5.
        let aBlock = FECBlock(sources: [a0, a1, a2])
        let aRep = aBlock.repair(0)
        var repA: [UInt8] = []
        StreamWireCodec.appendUvarint(&repA, 6)
        StreamWireCodec.appendUvarint(&repA, 5)
        StreamWireCodec.appendLastRepair(&repA, back: 5, span: 4, k: 3, brief: false, uncut: true, r: 0, coded: aRep.coded)
        mpConn.receive(Data(repA), path: 0)

        var mpGot = Data()
        while true {
            let chunk = try mpStream.read(maxBytes: 4096, timeoutSeconds: 3.0)
            if chunk.isEmpty { break }
            mpGot.append(chunk)
        }
        var mpExpected = Data()
        mpExpected.append(d0); mpExpected.append(d1); mpExpected.append(d2); mpExpected.append(d3); mpExpected.append(d4)
        XCTAssertEqual(mpGot, mpExpected, "Multi-path setsBelow must not drop path 0's unfinished stripe when path 1 starts a later stripe <= next")
        let mpPubDeadline = Date().addingTimeInterval(0.5)
        while Date() < mpPubDeadline && mpConn.stats.rebuilt < 1 {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(mpConn.stats.rebuilt, 1)
        XCTAssertEqual(mpConn.stats.repairsLate, 0)
    }

    func testV332PerPathReceiveBatchAndDecodeWithPath() throws {
        // 1. StreamConn.receiveBatch([(path, data)]) must record distinct arriving path IDs per datagram.
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            reads310: { true },
            reads312: { true },
            maxPacket: { 1280 }
        ))
        defer { conn.close() }

        func makePingPkt(pn: UInt64) -> Data {
            var b: [UInt8] = []
            StreamWireCodec.appendUvarint(&b, pn)
            StreamWireCodec.appendUvarint(&b, 0)
            b.append(StreamFrameType.ping.rawValue)
            return Data(b)
        }
        conn.receiveBatch([
            (path: 0, data: makePingPkt(pn: 10)),
            (path: 2, data: makePingPkt(pn: 11)),
            (path: 1, data: makePingPkt(pn: 12)),
            (path: 3, data: makePingPkt(pn: 13)),
        ])
        let tops = conn.arrivalPathTopsForTesting()
        XCTAssertEqual(tops[0], 10)
        XCTAssertEqual(tops[2], 11)
        XCTAssertEqual(tops[1], 12)
        XCTAssertEqual(tops[3], 13)

        // 2. TsubasaLink.decodeWithPath preserves exact per-datagram path across a multi-path batch.
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.capDatagram | TsubasaCrypto.cap310 | TsubasaCrypto.cap312
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
        let cliSess = try initr.finish(response: reply)
        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        cliLink.openPaths(4)
        srvLink.openPaths(4)

        let tok: UInt32 = 0x1234_5678
        let expectedPaths: [UInt8] = [0, 3, 1, 2]
        let wires = try expectedPaths.enumerated().map { idx, p in
            try srvLink.encodeStream(on: p, token: tok, packet: makePingPkt(pn: UInt64(idx + 1)))
        }
        let decodedPaths = try wires.map { try cliLink.decodeWithPath($0).path }
        XCTAssertEqual(decodedPaths, expectedPaths)
    }

    func testV332iOSJetsamConfigRecvCapAndPromptWindows() throws {
        // 1. Verify tightened iOS Jetsam constants and recvCap bounds.
        XCTAssertEqual(StreamConfig.iosDefaultConnWindow, 6 << 20)
        XCTAssertEqual(StreamConfig.iosDefaultStreamWindow, 4 << 20)
        XCTAssertEqual(StreamConfig.iosDefaultMaxRecvSpan, 32768)
        XCTAssertEqual(StreamConfig.iosDefaultMaxRecvSets, 512)
        XCTAssertEqual(StreamConn.iosRecvCapLimit, 14 << 20)

        XCTAssertEqual(StreamConn.computeRecvCap(connWindow: StreamConfig.iosDefaultConnWindow, isIOS: true), 14 << 20)
        XCTAssertEqual(StreamConn.computeRecvCap(connWindow: 32 << 20, isIOS: true), 14 << 20)
        XCTAssertEqual(StreamConn.computeRecvCap(connWindow: 4 << 20, isIOS: true), 12 << 20)
        XCTAssertEqual(StreamConn.computeRecvCap(connWindow: 32 << 20, isIOS: false), 68 << 20)

        // Verify current platform's StreamConfig defaults.
        let defCfg = StreamConfig(send: { _, _ in true }, maxPacket: { 1280 })
        #if os(iOS)
        XCTAssertEqual(defCfg.connWindow, 6 << 20)
        XCTAssertEqual(defCfg.streamWindow, 4 << 20)
        XCTAssertEqual(defCfg.maxRecvSpan, 32768)
        XCTAssertEqual(defCfg.maxRecvSets, 512)
        let defConn = StreamConn(config: defCfg)
        defer { defConn.close() }
        XCTAssertLessThanOrEqual(defConn.recvCapForTesting(), 14 << 20)
        #else
        XCTAssertEqual(defCfg.connWindow, 32 << 20)
        XCTAssertEqual(defCfg.streamWindow, 16 << 20)
        XCTAssertEqual(defCfg.maxRecvSpan, 262_144)
        XCTAssertEqual(defCfg.maxRecvSets, 4096)
        let defConn = StreamConn(config: defCfg)
        defer { defConn.close() }
        XCTAssertEqual(defConn.recvCapForTesting(), 68 << 20)
        #endif

        // 2. Verify StreamConn configured with iOS windows promptly advertises fWindows(4M, 6M) on packet #1 before fOpen.
        let firstPktSem = DispatchSemaphore(value: 0)
        let capturedFirst = OSAllocatedUnfairLock<Data?>(initialState: nil)
        let iosConn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                let isFirst = capturedFirst.withLock { box -> Bool in
                    if box == nil { box = pkt; return true }
                    return false
                }
                if isFirst { firstPktSem.signal() }
                return true
            },
            maxPacket: { 1280 },
            streamWindow: StreamConfig.iosDefaultStreamWindow,
            connWindow: StreamConfig.iosDefaultConnWindow,
            maxRecvSpan: StreamConfig.iosDefaultMaxRecvSpan,
            maxRecvSets: StreamConfig.iosDefaultMaxRecvSets
        ))
        defer { iosConn.close() }

        let s = try iosConn.open(addr: "ios-windows.local:443")
        try s.write(Data("GET / HTTP/1.1\r\n\r\n".utf8))
        XCTAssertEqual(firstPktSem.wait(timeout: .now() + 2.0), .success)

        let pkt1 = try XCTUnwrap(capturedFirst.withLock { $0 })
        let parsed = try XCTUnwrap(StreamWireCodec.parsePacket(pkt1))
        XCTAssertEqual(parsed.pn, 1)
        let winIdx = try XCTUnwrap(parsed.frames.firstIndex { $0.type == .windows })
        let openIdx = try XCTUnwrap(parsed.frames.firstIndex { $0.type == .open })
        XCTAssertLessThan(winIdx, openIdx, "fWindows must precede fOpen on packet #1 so server respects 6M/4M immediately")
        XCTAssertEqual(parsed.frames[winIdx].id, 4 << 20)
        XCTAssertEqual(parsed.frames[winIdx].max, 6 << 20)
    }

    // MARK: - v313.05 Core Protocol, Exact Go Vectors, PR #45 Chrome 159, CapAlong, CapProbed, CapDatagramPacket, PMULL+EOR3 & Mesh Hooks

    func testV313CapabilitiesAnd1RTTPQInPieces() throws {
        XCTAssertEqual(TsubasaCrypto.capTwoKeys, 1 << 16)
        XCTAssertEqual(TsubasaCrypto.capAlong, 1 << 17)
        XCTAssertEqual(TsubasaCrypto.capWaits, 1 << 18)
        XCTAssertEqual(TsubasaCrypto.capDatagramPacket, 1 << 19)
        XCTAssertEqual(TsubasaCrypto.capAnyCut, 1 << 20)
        XCTAssertEqual(TsubasaCrypto.capProbed, 1 << 21)
        XCTAssertEqual(TsubasaCrypto.allCapabilities, 0x003D_9199)
        XCTAssertEqual(TsubasaCrypto.allCapabilities | TsubasaCrypto.capAlong, 0x003F_9199)

        // Go vector #1: pieces.go RepairSeed & fillCoeffsMixed
        XCTAssertEqual(FECEncoder.repairSeed(gen: 0, r: 0), 0x0000_0000)
        var c0: [UInt8] = []
        GF256.fillCoeffs(into: &c0, seed: 0x0000_0000, count: 10, mixed: true)
        XCTAssertEqual(Data(c0).map { String(format: "%02x", $0) }.joined(), "afcd1d7b39a820e2f465")
        XCTAssertEqual(FECEncoder.repairSeed(gen: 0, r: 1), 0x34C2_CB2C)
        var c1: [UInt8] = []
        GF256.fillCoeffs(into: &c1, seed: 0x34C2_CB2C, count: 10, mixed: true)
        XCTAssertEqual(Data(c1).map { String(format: "%02x", $0) }.joined(), "4db7e92eeee63397177a")

        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let caps = TsubasaCrypto.allCapabilities | TsubasaCrypto.capAlong
        let initr = try TsubasaInitiator(psk: psk, caps: caps, inPieces: true)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let n = initr.piecesCount
        XCTAssertTrue((8...10).contains(n))

        var hellos: [Data] = []
        for _ in 0..<(n + 4) {
            let h = try initr.makeHello()
            XCTAssertTrue((TsubasaCrypto.hsPadMin...TsubasaCrypto.hsPadMax).contains(h.count))
            hellos.append(h)
        }
        let fromIP = "198.51.100.7"
        var srvSess: TsubasaSession? = nil
        var resps: [Data] = []
        for (idx, h) in hellos.enumerated() where idx != 0 && idx != 2 {
            let (outResps, sess) = try resp.acceptPieces(hello: h, from: fromIP)
            resps.append(contentsOf: outResps)
            if let s = sess { srvSess = s }
            if idx == 1 {
                XCTAssertThrowsError(try resp.acceptPieces(hello: h, from: fromIP)) { err in
                    XCTAssertEqual(err as? TsubasaCryptoError, .replayDuplicate)
                }
            }
        }
        var cliSess: TsubasaSession? = nil
        for (idx, r) in resps.enumerated() where idx != 0 {
            do {
                cliSess = try initr.finish(response: r)
                break
            } catch TsubasaCryptoError.needMore {
                continue
            }
        }
        let unwrappedCli = try XCTUnwrap(cliSess)
        let unwrappedSrv = try XCTUnwrap(srvSess)
        XCTAssertTrue(unwrappedCli.isUpgraded)
        XCTAssertTrue(unwrappedSrv.isUpgraded)
        let sealed = unwrappedCli.seal(path: 0, plaintext: Data("v313-1rtt-pq".utf8))
        XCTAssertEqual(try unwrappedSrv.openPacket(sealed).plaintext, Data("v313-1rtt-pq".utf8))

        // Clean 2-RTT fallback for <=312.25 responders
        let initLeg = try TsubasaInitiator(psk: psk, caps: caps, inPieces: true)
        let respLeg = try TsubasaResponder(psk: psk, caps: TsubasaCrypto.capPQ | TsubasaCrypto.capStream | TsubasaCrypto.capDatagram)
        let (legRep, legSrv) = try respLeg.accept(hello: try initLeg.makeHello())
        let legCli = try initLeg.finish(response: legRep)
        XCTAssertFalse(legCli.isUpgraded)
        XCTAssertFalse(legSrv.isUpgraded)
        XCTAssertTrue(try TsubasaLink(session: legCli, maxWire: 1360).isPQPending)
    }

    func testV313CapAlongVectorsAndHARQ() throws {
        // Go vector #2: AlongHow.reach
        for v in 0...15 { XCTAssertEqual(AlongHow.reach(v: v), v) }
        XCTAssertEqual(AlongHow.reach(v: 16), 16)
        XCTAssertEqual(AlongHow.reach(v: 17), 18)
        XCTAssertEqual(AlongHow.reach(v: 23), 30)
        XCTAssertEqual(AlongHow.reach(v: 24), 32)
        XCTAssertEqual(AlongHow.reach(v: 31), 60)
        XCTAssertEqual(AlongHow.reach(v: 32), 64)
        XCTAssertEqual(AlongHow.reach(v: 40), 128)
        XCTAssertEqual(AlongHow.reach(v: 48), 256)
        XCTAssertEqual(AlongHow.reach(v: 56), 512)
        XCTAssertEqual(AlongHow.reach(v: 62), 896)
        XCTAssertEqual(AlongHow.reach(v: 63), 960)

        // Go vector #3: AlongPicks.pick
        var p1 = AlongPicks()
        XCTAssertEqual(p1.pick(how: 0x4000, last: 0x0020), 16)
        XCTAssertEqual(FECEncoder.repairSeed(gen: 0x0020, r: 0x4000), 0x8E88_ED73)
        XCTAssertEqual(p1.back, Array(0..<16))
        XCTAssertEqual(Data(p1.coeffs[0..<4]).map { String(format: "%02x", $0) }.joined(), "c1276b0a")
        XCTAssertEqual(Data(p1.coeffs[12..<16]).map { String(format: "%02x", $0) }.joined(), "b86f639b")

        var p2 = AlongPicks()
        XCTAssertEqual(p2.pick(how: 0x8105, last: 0x1234), 40)
        XCTAssertEqual(FECEncoder.repairSeed(gen: 0x1234, r: 0x8105), 0x7F64_DEE9)
        XCTAssertEqual(Array(p2.back[0..<4]), [0, 1, 2, 3])
        XCTAssertEqual(Array(p2.back[36..<40]), [49, 53, 59, 62])
        XCTAssertEqual(Data(p2.coeffs[0..<4]).map { String(format: "%02x", $0) }.joined(), "09730f46")
        XCTAssertEqual(Data(p2.coeffs[36..<40]).map { String(format: "%02x", $0) }.joined(), "c13d856b")

        // Go vector #4: Sent.Repair + Came.Repair
        let s0 = try XCTUnwrap(ConfigParsers.decodeHex("1400000068656c6c6f"))
        let s1 = try XCTUnwrap(ConfigParsers.decodeHex("14000001776f726c6421"))
        let sent = AlongSent()
        XCTAssertEqual(sent.add(s0), 0)
        XCTAssertEqual(sent.add(s1), 1)
        let rep = try XCTUnwrap(sent.repair(last: 1, k: 2, share: 0.25, reads: 32))
        XCTAssertEqual(rep.how, 0x0800)
        XCTAssertEqual(rep.coded.map { String(format: "%02x", $0) }.joined(), "0005580000bb1c9ae6950d45")
        let came = AlongCame()
        XCTAssertTrue(came.source(n: 0, payload: s0).first)
        XCTAssertEqual(came.repair(last: 1, how: rep.how, coded: rep.coded), [s1])
    }

    func testV313CapWaitsKeepOverChrome159AndCapProbed() throws {
        // Go vector #7: KeepOver
        XCTAssertEqual(FrameCodec.buildKeepOver(anew: true, pad: 0).map { String(format: "%02x", $0) }.joined(), "030201")
        XCTAssertEqual(FrameCodec.buildKeepOver(anew: false, pad: 0).map { String(format: "%02x", $0) }.joined(), "030200")
        XCTAssertEqual(TsubasaEngine.streamsWaitSeconds(hasCapWaits: true), 86_400.0)
        XCTAssertEqual(TsubasaEngine.streamsWaitSeconds(hasCapWaits: false), 120.0)
        XCTAssertEqual(StreamConn.farewell().map { String(format: "%02x", $0) }.joined(), "00010f")

        // Go vector #5: multi-range ackFrame
        XCTAssertEqual(QUICInitialAssembler.ackFrame(numbers: [1, 2]).map { String(format: "%02x", $0) }.joined(), "0202000001")
        XCTAssertEqual(QUICInitialAssembler.ackFrame(numbers: [1, 3, 4]).map { String(format: "%02x", $0) }.joined(), "02040001010000")

        // PR #45 Chrome 159 look + spin bit + hello=browser + wire-adaptive ?obfs=tls
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let shp = MimicDataShaper(psk: psk, isClient: true).short()
        let wrapped = shp.wrap(Data(repeating: 0xAA, count: 64))
        XCTAssertEqual(wrapped[wrapped.startIndex] & 0x20, 0, "QUIC spin bit must be 0")

        let (_, flightB) = try MimicClientHandshake.start(psk: psk, serverName: "example.com", oneKey: false)
        let openedB = try QUICInitialAssembler.openInitial(datagrams: flightB, keyedDCID: nil, useServerKeys: false)
        let (chB, _) = try ClientHello.parse(openedB.stream)
        let ksB = chB.keyShares()
        let x25519B = try XCTUnwrap(ksB.first(where: { $0.group == MimicConstants.groupX25519 })?.key)
        let hybridTailB = Data(try XCTUnwrap(ksB.first(where: { $0.group == MimicConstants.groupX25519MLKEM768 })?.key.suffix(32)))
        XCTAssertNotEqual(x25519B, hybridTailB)
        let sfFresh = try MimicClientHandshake.buildSecondFlight(
            hpKey: Data(repeating: 0x33, count: 16),
            dcid: openedB.dcid,
            serverSCID: Data(repeating: 0x44, count: 8),
            suite: MimicConstants.suiteAES128GCMSHA256,
            heard: [1, 2],
            isReturning: false
        )
        XCTAssertEqual(sfFresh.count, 3)
        XCTAssertEqual(sfFresh[0].count, 1250)
        XCTAssertEqual(sfFresh[1].count, 39)
        XCTAssertEqual(sfFresh[2].count, 73)

        let uri = try ParsedTsubasaURI.parse("tsubasa://secret@198.51.100.1:15300?obfs=tls&hello=browser")
        XCTAssertTrue(uri.obfsEnabled)
        XCTAssertEqual(uri.obfsPrefix, "")
        XCTAssertEqual(uri.hello, "browser")
        XCTAssertEqual(ObfsMode.resolve(prefix: uri.obfsPrefix, isFakeTCP: false), .plain)
        XCTAssertEqual(ObfsMode.resolve(prefix: uri.obfsPrefix, isFakeTCP: true), .tls)

        // Go vector #6: CapDatagramPacket + QUIC PMTU drop + iOS Jetsam cap
        let dg = DatagramPacketCodec.encode(token: 0x1234_5678, streamID: 300, payload: Data("hi".utf8))
        XCTAssertEqual(dg.map { String(format: "%02x", $0) }.joined(), "0112345678ac026869")
        let dec = try XCTUnwrap(DatagramPacketCodec.decode(dg))
        XCTAssertEqual(dec.token, 0x1234_5678)
        XCTAssertEqual(dec.streamID, 300)
        XCTAssertEqual(dec.payload, Data("hi".utf8))
        XCTAssertEqual(StreamConfig.iosMaxDatagramsInBytes, 512 << 10)
        XCTAssertEqual(StreamConfig.iosMaxDatagramsYetBytes, 64 << 10)

        // CapProbed 10-probe PathReach convergence
        let pr = PathReach()
        let (_, burst1) = pr.onLengthSignal(path: 0, suspect: 1360, drops: 0, probed: true, baseMaxWire: 1360, obfsOverhead: 0)
        XCTAssertEqual(burst1.count, 10)
        XCTAssertTrue(burst1.last?.want == true)
    }

    func testV313MeshHooksAndBidirectionalAccept() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let capsMesh = TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capPQ
        let mi = try TsubasaInitiator(psk: psk, caps: capsMesh)
        let mr = try TsubasaResponder(psk: psk, caps: capsMesh)
        let (mRep, mSrvS) = try mr.accept(hello: try mi.makeHello())
        let mCliS = try mi.finish(response: mRep)
        let mCliL = try TsubasaLink(session: mCliS, maxWire: 1360 - TsubasaLink.wayRoom)
        let mSrvL = try TsubasaLink(session: mSrvS, maxWire: 1360 - TsubasaLink.wayRoom)

        let mapMsgs = [Data([0x01, 0xAA, 0xBB]), Data([0x02, 0xCC])]
        let mapEvs = try mSrvL.decode(try mCliL.encodeMap(mapMsgs))
        XCTAssertTrue(mapEvs.contains { if case .map(let m) = $0 { return m == mapMsgs }; return false })

        let node = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let viaW = try XCTUnwrap(try mCliL.encodeVia(node: node, how: FrameCodec.viaToMaker, datagram: Data("via".utf8)))
        let viaEvs = try mSrvL.decode(viaW)
        XCTAssertTrue(viaEvs.contains { if case .via(let n, let h, let d) = $0 { return n == node && h == FrameCodec.viaToMaker && d == Data("via".utf8) }; return false })

        let peerA = OSAllocatedUnfairLock<StreamConn?>(initialState: nil)
        let peerB = OSAllocatedUnfairLock<StreamConn?>(initialState: nil)
        let connA = StreamConn(config: StreamConfig(client: true, send: { pkt, _ in peerB.withLock { $0 }?.receive(pkt); return true }, reads310: { true }, reads312: { true }, maxPacket: { 1200 }))
        let connB = StreamConn(config: StreamConfig(client: false, send: { pkt, _ in peerA.withLock { $0 }?.receive(pkt); return true }, reads310: { true }, reads312: { true }, maxPacket: { 1200 }))
        peerA.withLock { $0 = connA }
        peerB.withLock { $0 = connB }
        defer { connA.close(); connB.close() }

        XCTAssertTrue(connA.isClient)
        XCTAssertFalse(connB.isClient)
        let sOut = try connB.open(addr: ":8096")
        try sOut.write(Data("peer-mesh".utf8))
        let sIn = try connA.accept(timeoutSeconds: 2.0)
        XCTAssertEqual(sIn.id, 2)
        XCTAssertEqual(sIn.addr, ":8096")
        XCTAssertEqual(try sIn.read(maxBytes: 64, timeoutSeconds: 2.0), Data("peer-mesh".utf8))
    }

    // MARK: - v313.05 Native Swift Mesh Core, CRDT, DHT, *.internal DNS & HTTP/1.1 Tests

    func testMeshGoV313GoldenVectorsBitExact() throws {
        func hex(_ d: Data) -> String { d.map { String(format: "%02x", $0) }.joined() }

        let ownerLine = "tsubasa-owner:ERITFBUWFxgZGhscHR4fICEiIyQlJicoKSorLC0uLzA"
        let expectedNetLine = "tsubasa-net:7VSln7GsOlEjk1E2KUG4aOhaYOPXskhdgogh3Hppwnk"
        let owner = try MeshText.parseOwner(ownerLine)
        XCTAssertEqual(owner.lineString, ownerLine)
        XCTAssertEqual(owner.network.lineString, expectedNetLine)
        XCTAssertEqual(try MeshText.parseNetwork(expectedNetLine), owner.network)

        let seedA = Data((0..<32).map { UInt8(0x41 + $0) })
        let seedB = Data((0..<32).map { UInt8(0x71 + $0) })
        let keyA = try MeshKey(seed: seedA)
        let keyB = try MeshKey(seed: seedB)

        XCTAssertEqual(keyA.id.hexString, "ac7662922d9fb222")
        XCTAssertEqual(hex(keyA.publicKey.sign), "cef44b347331b552af96ed2b7f3fa0f075f245374183b19f5096e1ef60d48e7b")
        XCTAssertEqual(hex(keyA.publicKey.agree), "8cd6be02f7716a1234ad58570ba7b07f634ed608d14213e6cd954bd50a73af0a")
        XCTAssertEqual(keyB.id.hexString, "7b0c8656f5dfe1d5")
        XCTAssertEqual(hex(keyB.publicKey.sign), "bd92e396a4c1e6b5d16428b486e07bd327eac1fb73fbb27da36e348462e1b31e")
        XCTAssertEqual(hex(keyB.publicKey.agree), "a92d0b531de5332255262e5235b9cf4825ba9754e1ef7498f0819cf3147b6f41")

        let pskAB = try keyA.shared(net: owner.network, peer: keyB.publicKey)
        let pskBA = try keyB.shared(net: owner.network, peer: keyA.publicKey)
        XCTAssertEqual(pskAB, pskBA)
        XCTAssertEqual(hex(pskAB), "6fa9853eef00834f06323664f5c9fdf67de3abd86cf86c5b852007aa117e4877")

        let ts = Date(timeIntervalSince1970: 1_750_000_000)
        let certA = MeshCert(
            rank: 1,
            serial: UInt32(ts.timeIntervalSince1970),
            can: .own,
            key: keyA.publicKey,
            by: .zero,
            name: "tokyo",
            behind: [try XCTUnwrap(MeshPrefix.parse("192.168.10.0/24"))],
            at: [try XCTUnwrap(MeshAddrPort.parse("203.0.113.10:15300"))]
        )
        let rawCertA = try owner.sign(cert: certA)
        let goCertALine = "tsubasa-cert:AQAAAAFoTuGAADzO9Es0czG1Uq-W7St_P6DwdfJFN0GDsZ9QluHvYNSOe4zWvgL3cWoSNK1YVwunsH9jTtYI0UIT5s2VS9UKc68KAAAAAAAAAAAFdG9reW8BBMCoCgAYAQTLAHEKO8QAv-rkGbTfco9s7acStCp_IheaCkKQ48Q5PHLk4NZFBPoXd15Jgs4xRLY-h8yAxPyk5fVAmgmPUENXTySYGHRLBg"
        let goCertA = try MeshText.parseCert(goCertALine)
        XCTAssertEqual(rawCertA.dropLast(64), goCertA.dropLast(64))
        XCTAssertTrue(owner.network.verify(label: MeshCert.certLabel, raw: rawCertA, publicKey: owner.network.owner))
        XCTAssertTrue(owner.network.verify(label: MeshCert.certLabel, raw: goCertA, publicKey: owner.network.owner))

        let mapA = try MeshMap.create(network: owner.network, key: keyA, certs: [goCertA], now: ts)
        XCTAssertEqual(mapA.inside(keyA.id)?.description, "10.163.252.4")
        XCTAssertEqual(mapA.digest.hexString, "f7e9ada1d04128e4")

        let mapASwiftB = try MeshMap.create(network: owner.network, key: keyA, certs: [goCertA], now: ts)
        try mapASwiftB.change(
            MeshCert(
                can: .serves,
                key: keyB.publicKey,
                name: "osaka",
                at: [try XCTUnwrap(MeshAddrPort.parse("198.51.100.20:15300"))]
            ),
            as: nil,
            now: ts
        )
        let goCertBLine = "tsubasa-cert:AQAAAAJoTuGAAAu9kuOWpMHmtdFkKLSG4HvTJ-rB-3P7sn2jbjSEYuGzHqktC1Md5TMiVSYuUjW5z0glupdU4e90mPCBnPMUe29BrHZiki2fsiIFb3Nha2EAAQTGM2QUO8QA5rLheukMkmeHTok6I0WVOLRa2ssvZxBPvn3Er-KrjUgSkwX1akCYwRxWMYG1e7XUACaUDoS5Os8x44QdIKQXAw"
        let goCertB = try MeshText.parseCert(goCertBLine)
        let certBFromMap = try XCTUnwrap(mapASwiftB.allMessages().first { $0.first == MeshCert.kindCert && $0 != goCertA })
        XCTAssertEqual(certBFromMap.dropLast(64), goCertB.dropLast(64))
        XCTAssertTrue(owner.network.verify(label: MeshCert.certLabel, raw: certBFromMap, publicKey: keyA.publicKey.sign))
        XCTAssertTrue(owner.network.verify(label: MeshCert.certLabel, raw: goCertB, publicKey: keyA.publicKey.sign))

        _ = try mapA.add(goCertB, now: ts)
        XCTAssertEqual(mapA.inside(keyB.id)?.description, "10.65.86.194")
        XCTAssertEqual(mapA.digest.hexString, "09a9835c6a00ba84")

        // BEP 44 daily slot derivation & AES-256-GCM decryption of Go-encrypted whereabouts!
        let spots = mapA.spotsWhereabouts(of: keyB.id, now: ts)
        XCTAssertEqual(spots.count, 1)
        XCTAssertEqual(hex(spots[0]), "ef8a151a380196578acd3856a8c17f15f56779d63d113e3aeaed8fd6ee6e644e")
        XCTAssertEqual(hex(MeshDHTNode.targetHash(for: spots[0])), "b3941b66d513264f30a0f66daa4e89aefb805904")

        let (leaveKeyA, _) = try XCTUnwrap(mapA.leaveWhereabouts(to: keyB.id, at: [MeshPlace(addr: try XCTUnwrap(MeshAddrPort.parse("203.0.113.10:15300")), seen: true)], now: ts))
        XCTAssertEqual(hex(Data(leaveKeyA.publicKey.rawRepresentation)), "cd8460ad0e8df699603b525719e42fc2e0e4115386047819c1c1e6e84e8fff2c")

        let mapB = try MeshMap.create(network: owner.network, key: keyB, certs: [rawCertA, try MeshText.parseCert(goCertBLine)], now: ts)
        let goLeaveWord = try XCTUnwrap(ConfigParsers.decodeHex("4e42fd60004ef1e9487f14de7d1efd02dece78ad9be41af32f5949bbef123aa2247c622cd6ac34821c6894716c"))
        let openedW = try mapB.foundWhereabouts(of: keyA.id, word: goLeaveWord, now: ts)
        XCTAssertEqual(openedW.at.count, 1)
        XCTAssertEqual(openedW.at[0].addr.description, "203.0.113.10:15300")
        XCTAssertTrue(openedW.at[0].seen)

        // Parse Go-generated `tsubasa-join:` and `tsubasa-share:` lines
        let goJoinLine = "tsubasa-join:7VSln7GsOlEjk1E2KUG4aOhaYOPXskhdgogh3Hppwnn96wz6EnntaEiWCbt9s1esAAAAA6x2YpItn7IijNa-AvdxahI0rVhXC6ewf2NO1gjRQhPmzZVL1QpzrwoEywBxCjvEewyGVvXf4dWpLQtTHeUzIlUmLlI1uc9IJbqXVOHvdJjwgZzzFHtvQQTGM2QUO8Q"
        let goShareLine = "tsubasa-share:7VSln7GsOlEjk1E2KUG4aOhaYOPXskhdgogh3Hppwnkoce_OS02d6ZMo5md7cME1AAAABHsMhlb13-HVqS0LUx3lMyJVJi5SNbnPSCW6l1Th73SY8IGc8xR7b0EExjNkFDvE"
        let joinKey = MeshKey()
        let invitedJoin = try MeshMap.invited(line: goJoinLine, key: joinKey)
        XCTAssertEqual(invitedJoin.network, owner.network)
        XCTAssertFalse(invitedJoin.isIn)
        XCTAssertTrue(invitedJoin.allNodes().contains { $0.id == keyA.id })
        XCTAssertTrue(invitedJoin.allNodes().contains { $0.id == keyB.id })

        let invitedShare = try MeshMap.invited(line: goShareLine, key: joinKey)
        XCTAssertEqual(invitedShare.network, owner.network)
        XCTAssertTrue(MeshText.isShare(goShareLine))
        XCTAssertTrue(invitedShare.allNodes().contains { $0.id == keyB.id })
    }

    func testMeshCRDTSettleGuestScopingRevocationAndInternalDNS() throws {
        let now = Date(timeIntervalSince1970: 1_750_000_100)
        let owner = MeshOwner()
        let keyA = MeshKey()
        let keyB = MeshKey()
        let keyC = MeshKey()
        let keyGuest = MeshKey()

        let certA = try owner.sign(cert: MeshCert(
            rank: 1, serial: UInt32(now.timeIntervalSince1970), can: .own, key: keyA.publicKey, name: "alpha",
            at: [try XCTUnwrap(MeshAddrPort.parse("203.0.113.1:15300"))]
        ))
        let mapA = try MeshMap.create(network: owner.network, key: keyA, certs: [certA], now: now)
        try mapA.change(MeshCert(can: .own, key: keyB.publicKey, name: "beta", at: [try XCTUnwrap(MeshAddrPort.parse("203.0.113.2:15300"))]), now: now)

        // B admits C
        let mapB = try MeshMap.create(network: owner.network, key: keyB, certs: mapA.allMessages(), now: now)
        try mapB.change(MeshCert(can: .serves, key: keyC.publicKey, name: "gamma", at: [try XCTUnwrap(MeshAddrPort.parse("203.0.113.3:15300"))]), now: now)
        for msg in mapB.allMessages() { _ = try mapA.add(msg, now: now) }

        XCTAssertEqual(mapA.with(keyB.id).map(\.id), [keyC.id], "Revoking B cascades to C unless rescued")
        // Rescue C while revoking B
        try mapA.putOut(keyB.id, stay: [keyC.id], now: now.addingTimeInterval(5))
        XCTAssertTrue(mapA.node(keyB.id)?.cert.can.contains(.revoked) == true)
        XCTAssertTrue(mapA.node(keyC.id)?.cert.can.contains(.revoked) == false)

        // Guest share with scoped grant (`Cert.Only`)
        let shareLine = try mapA.invite(can: [], only: [MeshGrant(of: keyC.id, what: ":8096")], now: now.addingTimeInterval(10))
        XCTAssertTrue(MeshText.isShare(shareLine))
        XCTAssertLessThanOrEqual(shareLine.utf8.count, 331, "Share line fits in QR v13 Level M (<=331B)")

        // Guest joining via shareLine
        let tmpDir = FileManager.default.temporaryDirectory.appendingPathComponent("yamabiko-mesh-test-\(UUID().uuidString)")
        defer { try? FileManager.default.removeItem(at: tmpDir) }
        let gDir = MeshDir(url: tmpDir)
        try gDir.join(invitation: shareLine, name: "guest-phone")
        let mapG = try gDir.open(now: now.addingTimeInterval(12))
        XCTAssertFalse(mapG.isIn)
        for msg in mapG.allMessages() { _ = try? mapA.add(msg, now: now.addingTimeInterval(15)) }
        _ = keyGuest

        // PacketDNSInterceptor `*.internal` synthetic A record (`TTL = 30s`)
        func buildDNSQuery(txID: UInt16, domain: String, qtype: UInt16) -> Data {
            var q: [UInt8] = [UInt8(txID >> 8), UInt8(txID & 0xFF), 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
            for label in domain.split(separator: ".") {
                let bytes = Array(label.utf8)
                q.append(UInt8(bytes.count))
                q.append(contentsOf: bytes)
            }
            q.append(0)
            q.append(contentsOf: [UInt8(qtype >> 8), UInt8(qtype & 0xFF), 0x00, 0x01])
            return Data(q)
        }
        let delivered = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let gammaIP = try XCTUnwrap(mapA.inside(keyC.id)?.ipv4HostOrder)
        let dns = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            internalResolver: { qname in
                qname == "gamma.internal" || qname == "gamma" ? gammaIP : nil
            },
            sendToTunnel: { _ in },
            deliverToTUN: { pkts in delivered.withLock { $0.append(contentsOf: pkts) } }
        )
        defer { dns.stop() }
        let qPkt = PacketDNSInterceptor.buildIPv4UDP(
            srcIP: 0x0A09_002A, srcPort: 50001, dstIP: 0x0A09_00FE, dstPort: 53,
            payload: buildDNSQuery(txID: 0x4242, domain: "gamma.internal", qtype: 1)
        )
        let passthrough = dns.interceptOutbound([qPkt])
        XCTAssertTrue(passthrough.isEmpty)
        let replies = delivered.withLock { $0 }
        XCTAssertEqual(replies.count, 1)
        let dnsPayload = Data(replies[0].dropFirst(28))
        let (rcode, ips) = PacketDNSInterceptor.extractARecords(from: dnsPayload)
        XCTAssertEqual(rcode, 0)
        XCTAssertEqual(ips, [gammaIP])

        // MeshHTTPClient request/response + chunked decoding
        let reqBytes = MeshHTTPClient.encodeRequest(method: "POST", path: "/v1/settings/keep", body: Data("{}".utf8))
        XCTAssertTrue(String(data: reqBytes, encoding: .utf8)?.contains("POST /v1/settings/keep HTTP/1.1\r\nHost: localhost") == true)
        let chunkedRaw = Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"ok\":t\r\n5\r\nrue}\n\r\n0\r\n\r\n".utf8)
        let parsedResp = try MeshHTTPClient.parseResponse(chunkedRaw)
        XCTAssertEqual(parsedResp.statusCode, 200)
        XCTAssertEqual(parsedResp.bodyString, "{\"ok\":true}\n")
    }
}
