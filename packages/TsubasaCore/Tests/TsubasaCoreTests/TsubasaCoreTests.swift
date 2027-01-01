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
        XCTAssertEqual(TsubasaEngine.engineVersion, "3.8.8-swift")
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
        XCTAssertLessThanOrEqual(srvLink.maxStreamPayload(), maxBefore)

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
            rs: CCRateSample(rate: 1_000_000, priorDelivered: 0, appLimited: false, rttNs: rtt100, outNs: rtt100, queueNs: 0),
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
        XCTAssertTrue(rate.filled, "3 inflated rounds with flat bw must exit Startup")
    }

    func testCCRateStartupInflatedButGrowingStaysInStartup() {
        // Official checkStartupQueue: inflated rounds while bw still grows
        // >25% mean the queue is other traffic's — do not exit startup.
        let rate = CCRate(mss: 1200)
        var now: ContinuousClock.Instant = .now
        var delivered: UInt64 = 0
        var bwSample = 250_000.0
        for _ in 0..<4 {
            let prior = delivered
            rate.fateOf(phase: CCRate.phaseUncounted, delivered: Double(8 * 1200), lost: 0)
            delivered += UInt64(8 * 1200)
            now = now + .milliseconds(160)
            rate.onAck(
                now: now,
                delivered: delivered,
                rs: CCRateSample(rate: bwSample, priorDelivered: prior, appLimited: false, rttNs: 160_000_000, outNs: 160_000_000, queueNs: 60_000_000),
                inflight: 16 * 1200
            )
            bwSample *= 2
        }
        XCTAssertFalse(rate.filled, "bw doubling through inflated rounds must stay in startup")
        XCTAssertEqual(rate.mode, .startup)
    }

    func testCCRateProbeRoseDoublesOverAndReprobes() {
        let rate = CCRate(mss: 1200)
        rate.mode = .probeBW
        rate.minRTTNs = 50_000_000
        rate.pacingGain = 1.25
        rate.probeBw = 1_000_000
        rate.probeQNs = 0
        var now: ContinuousClock.Instant = .now + .milliseconds(100)
        // Probe phase ends (elapsed > minRTT): probedNs recorded, drain gain.
        rate.onAck(now: now, delivered: 1200,
                   rs: CCRateSample(rate: 1_000_000, priorDelivered: 0, appLimited: false, rttNs: 50_000_000, outNs: 50_000_000, queueNs: 0, sentAtNs: 1_000, nowNs: 1_000),
                   inflight: 1200)
        XCTAssertEqual(rate.pacingGain, 0.75, accuracy: 0.001)
        // Ack of a packet sent after the probe, bw rose > over/2, no queue:
        // over doubles 0.25 -> 0.5 and it probes again immediately at 1.5.
        now = now + .milliseconds(60)
        rate.onAck(now: now, delivered: 2400,
                   rs: CCRateSample(rate: 1_200_000, priorDelivered: 1200, appLimited: false, rttNs: 50_000_000, outNs: 50_000_000, queueNs: 0, sentAtNs: 2_000, nowNs: 2_000),
                   inflight: 1200)
        XCTAssertEqual(rate.probeOverRate, 0.5, accuracy: 0.001)
        XCTAssertEqual(rate.pacingGain, 1.5, accuracy: 0.001)
    }

    func testCCRateProbeRoseFailureResetsOver() {
        let rate = CCRate(mss: 1200)
        rate.mode = .probeBW
        rate.minRTTNs = 50_000_000
        rate.pacingGain = 1.5
        rate.probeOverRate = 0.5
        rate.probeBw = 1_000_000
        var now: ContinuousClock.Instant = .now + .milliseconds(100)
        rate.onAck(now: now, delivered: 1200,
                   rs: CCRateSample(rate: 1_000_000, priorDelivered: 0, appLimited: false, rttNs: 50_000_000, outNs: 50_000_000, queueNs: 0, sentAtNs: 1_000, nowNs: 1_000),
                   inflight: 1200)
        now = now + .milliseconds(60)
        // bw barely rose (< over/2 = 25%): over resets to 0.25, no re-probe.
        rate.onAck(now: now, delivered: 2400,
                   rs: CCRateSample(rate: 1_050_000, priorDelivered: 1200, appLimited: false, rttNs: 50_000_000, outNs: 50_000_000, queueNs: 0, sentAtNs: 2_000, nowNs: 2_000),
                   inflight: 1200)
        XCTAssertEqual(rate.probeOverRate, 0.25, accuracy: 0.001)
        XCTAssertEqual(rate.pacingGain, 1.0, accuracy: 0.001, "cruise, no immediate re-probe")
    }

    func testCCRateHeldTriggersProbeRTT() {
        let rate = CCRate(mss: 1200)
        rate.mode = .probeBW
        rate.minRTTNs = 100_000_000
        rate.pacingGain = 1.0
        var now: ContinuousClock.Instant = .now + .milliseconds(200)
        // Prime minAt/trip at the 100ms baseline first.
        rate.onAck(now: now, delivered: 1200,
                   rs: CCRateSample(rate: 1_000_000, priorDelivered: 0, appLimited: false, rttNs: 100_000_000, outNs: 100_000_000, queueNs: 0, sentAtNs: 1_000, nowNs: 1_000),
                   inflight: 1200)
        XCTAssertEqual(rate.mode, .probeBW)
        now = now + .milliseconds(200)
        // trip 300ms >> minRTT + own + keep: window holds sender, ask(0.5)
        // immediately instead of waiting out the 10s minRTT window.
        rate.onAck(now: now, delivered: 2400,
                   rs: CCRateSample(rate: 1_000_000, priorDelivered: 1200, appLimited: false, rttNs: 300_000_000, outNs: 300_000_000, queueNs: 200_000_000, sentAtNs: 2_000, nowNs: 2_000),
                   inflight: 1200)
        XCTAssertEqual(rate.mode, .probeRTT)
        XCTAssertEqual(rate.cwndGain, 0.5, accuracy: 0.001)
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

        // SynToken + RecordShaper
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let nowUnix: Int64 = 1_770_000_000
        let tokenISN = FakeTCPSynToken.makeISN(psk: psk, lookEnabled: true, nowUnix: nowUnix)
        XCTAssertTrue(FakeTCPSynToken.verify(isn: tokenISN, psk: psk, nowUnix: nowUnix + 60))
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

    func testStreamFarewellAndResetDropsBufferedData() throws {
        let fw = StreamConn.farewell()
        XCTAssertTrue(StreamConn.isFarewell(fw))
        XCTAssertFalse(StreamConn.begins(fw))

        var openBuf: [UInt8] = []
        StreamWireCodec.appendUvarint(&openBuf, 1)
        StreamWireCodec.appendUvarint(&openBuf, 0)
        StreamWireCodec.appendOpen(&openBuf, id: 1, addr: "example.com:443")
        let openPkt = Data(openBuf)
        XCTAssertFalse(StreamConn.isFarewell(openPkt))
        XCTAssertTrue(StreamConn.begins(openPkt))

        var pingBuf: [UInt8] = []
        StreamWireCodec.appendUvarint(&pingBuf, 2)
        StreamWireCodec.appendUvarint(&pingBuf, 0)
        pingBuf.append(StreamFrameType.ping.rawValue)
        let pingPkt = Data(pingBuf)
        XCTAssertFalse(StreamConn.isFarewell(pingPkt))
        XCTAssertFalse(StreamConn.begins(pingPkt))

        let sentReset = OSAllocatedUnfairLock<UInt8?>(initialState: nil)
        let resetSem = DispatchSemaphore(value: 0)
        let conn = StreamConn(config: StreamConfig(
            send: { pkt, _ in
                if let parsed = StreamWireCodec.parsePacket(pkt),
                   let rf = parsed.frames.first(where: { $0.type == .reset }) {
                    sentReset.withLock { $0 = rf.code }
                    resetSem.signal()
                }
                return true
            },
            maxPacket: { 1200 },
            initialMSS: 1200
        ))
        defer { conn.close() }
        let s = try conn.open(addr: "example.com:443")
        try s.write(Data("buffered".utf8))
        let (_, _, _, ok1, _, _) = s.ingestData(off: 0, data: Data("hello".utf8), fin: false)
        XCTAssertTrue(ok1)

        s.reset(code: StreamResetCode.stopped)
        XCTAssertTrue(s.withLock { s.readClosed && s.writeClosed && s.wantReset })
        if case .error(.reset(let code)) = s.readNonBlocking(maxBytes: 16) {
            XCTAssertEqual(code, StreamResetCode.stopped)
        } else {
            XCTFail("Expected reset error after reset(code:)")
        }
        let (deltaHigh, resetCode, notify, accepted, _, _) = s.ingestData(off: 5, data: Data("world".utf8), fin: true)
        XCTAssertEqual(deltaHigh, 5)
        XCTAssertNil(resetCode)
        XCTAssertNil(notify)
        XCTAssertTrue(accepted)
        XCTAssertEqual(resetSem.wait(timeout: .now() + 2.0), .success)
        XCTAssertEqual(sentReset.withLock { $0 }, StreamResetCode.stopped)
    }

    func testLocalTCPBridgeZeroWindowProbeAndStopResetsStream() throws {
        final class FakeEndpoint: TCPStreamEndpoint, @unchecked Sendable {
            private let lock = NSLock()
            private var observer: (@Sendable () -> Void)?
            private var chunks: [Data] = []
            var resetCodes: [UInt8] = []
            var closed = false

            func enqueue(_ data: Data) {
                lock.lock()
                chunks.append(data)
                let obs = observer
                lock.unlock()
                obs?()
            }

            var availableWriteCapacity: Int { 65536 }
            func setEventObserver(_ handler: (@Sendable () -> Void)?) {
                lock.lock()
                observer = handler
                lock.unlock()
            }
            func writeNonBlocking(_ data: Data) -> Int { data.count }
            func readChunkAndState(maxBytes: Int) -> TsubasaStream.ReadAndStateResult {
                lock.lock()
                defer { lock.unlock() }
                if chunks.isEmpty {
                    return TsubasaStream.ReadAndStateResult(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: 65536)
                }
                let first = chunks.removeFirst()
                let rem = chunks.reduce(0) { $0 + $1.count }
                return TsubasaStream.ReadAndStateResult(result: .data(first), remainingReadBytes: rem, availableWriteCapacity: 65536)
            }
            func closeWrite() {}
            func close() {
                lock.lock()
                closed = true
                lock.unlock()
            }
            func reset(code: UInt8) {
                lock.lock()
                resetCodes.append(code)
                lock.unlock()
            }
        }

        func buildTCP(
            srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16,
            seq: UInt32, ack: UInt32, flags: UInt8, window: UInt16
        ) -> Data {
            var b = [UInt8](repeating: 0, count: 40)
            b[0] = 0x45; b[2] = 0; b[3] = 40; b[8] = 64; b[9] = 6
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
            b[32] = 0x50; b[33] = flags
            b[34] = UInt8(window >> 8); b[35] = UInt8(window & 0xFF)
            return Data(b)
        }

        let endpoints = OSAllocatedUnfairLock<[FakeEndpoint]>(initialState: [])
        let synAckSem = DispatchSemaphore(value: 0)
        let probeSem = DispatchSemaphore(value: 0)
        let captured = OSAllocatedUnfairLock<[(seq: UInt32, flags: UInt8)]>(initialState: [])
        let synAckSeq = OSAllocatedUnfairLock<UInt32?>(initialState: nil)

        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { _ in
                let ep = FakeEndpoint()
                endpoints.withLock { $0.append(ep) }
                return ep
            },
            deliverToTUN: { batch in
                for pkt in batch where pkt.count >= 40 {
                    let ihl = Int(pkt[0] & 0x0F) * 4
                    let seq = (UInt32(pkt[ihl + 4]) << 24) | (UInt32(pkt[ihl + 5]) << 16) | (UInt32(pkt[ihl + 6]) << 8) | UInt32(pkt[ihl + 7])
                    let flags = pkt[ihl + 13]
                    captured.withLock { $0.append((seq, flags)) }
                    if (flags & 0x12) == 0x12 {
                        synAckSeq.withLock { $0 = seq }
                        synAckSem.signal()
                    } else if (flags & 0x10) != 0 && pkt.count == ihl + 20 {
                        probeSem.signal()
                    }
                }
            }
        )

        let srcIP: UInt32 = 0x0A09_002A
        let dstIP: UInt32 = 0x0101_0101
        // Flow 1: establish with window=0 and enqueue downstream data to trigger ZWP -> RST resets stream(code: 4).
        _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 100, ack: 0, flags: 0x02, window: 0)], allowNewStreams: true)
        XCTAssertEqual(synAckSem.wait(timeout: .now() + 2.0), .success)
        let iss1 = try XCTUnwrap(synAckSeq.withLock { $0 })
        _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 101, ack: iss1 &+ 1, flags: 0x10, window: 0)], allowNewStreams: true)
        let ep1 = try XCTUnwrap(endpoints.withLock { $0.first })
        ep1.enqueue(Data("pending-data".utf8))
        XCTAssertEqual(probeSem.wait(timeout: .now() + 2.5), .success)
        _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50001, dstIP: dstIP, dstPort: 443, seq: 101, ack: iss1 &+ 1, flags: 0x04, window: 0)], allowNewStreams: true)
        Thread.sleep(forTimeInterval: 0.1)
        XCTAssertEqual(ep1.resetCodes, [StreamResetCode.stopped])

        // Flow 2: stop() must call reset(code: StreamResetCode.stopped) rather than close().
        synAckSeq.withLock { $0 = nil }
        _ = bridge.interceptOutbound([buildTCP(srcIP: srcIP, srcPort: 50002, dstIP: dstIP, dstPort: 443, seq: 200, ack: 0, flags: 0x02, window: 65535)], allowNewStreams: true)
        XCTAssertEqual(synAckSem.wait(timeout: .now() + 2.0), .success)
        let ep2 = try XCTUnwrap(endpoints.withLock { $0.last })
        bridge.stop()
        XCTAssertEqual(ep2.resetCodes, [StreamResetCode.stopped])
        XCTAssertFalse(ep2.closed)
    }

    func testIPv4CIDRSubtractionCarvesMeshRoutesOutOfDirectTenDotEight() {
        let tenDotEight = IPv4CIDR(network: 0x0A00_0000, prefixLen: 8)
        let tunNet = IPv4CIDR(network: 0x0A09_0000, prefixLen: 24)
        let winMesh = IPv4CIDR(network: 0x0AD4_25E0, prefixLen: 32)  // 10.212.37.224/32
        let jpMesh = IPv4CIDR(network: 0x0AB1_9AD2, prefixLen: 32)   // 10.177.154.210/32
        let deMesh = IPv4CIDR(network: 0x0AF8_8B5F, prefixLen: 32)   // 10.248.139.95/32
        let carveOuts = [tunNet, winMesh, jpMesh, deMesh]

        let pieces = IPv4CIDR.subtract(tenDotEight, excluding: carveOuts)
        XCTAssertFalse(pieces.isEmpty)

        // Carved-out Mesh and TUN addresses must never remain excluded.
        for ip in [0x0AD4_25E0 as UInt32, 0x0AB1_9AD2, 0x0AF8_8B5F, 0x0A09_0001] {
            XCTAssertFalse(pieces.contains(where: { $0.contains(ip) }), "Protected IP \(SplitRules.formatIPv4(ip)) remained excluded")
        }
        // Adjacent 10.x addresses remain excluded for LAN direct routing.
        for ip in [0x0A00_0001 as UInt32, 0x0AD4_25DF, 0x0AD4_25E1] {
            XCTAssertTrue(pieces.contains(where: { $0.contains(ip) }), "LAN IP \(SplitRules.formatIPv4(ip)) should remain excluded")
        }
        // Exact self-subtraction yields empty; disjoint block stays intact.
        XCTAssertTrue(IPv4CIDR.subtract(tenDotEight, excluding: tenDotEight).isEmpty)
        let lan192 = IPv4CIDR(network: 0xC0A8_0000, prefixLen: 16)
        XCTAssertEqual(IPv4CIDR.subtract(lan192, excluding: carveOuts), [lan192])
    }

    func testTunnelConfigRoutingPolicyModes() {
        let pskHex = String(repeating: "01", count: TsubasaCrypto.pskSize)
        let ruleCfg = TunnelConfig(server: "127.0.0.1:15300", pskHex: pskHex, routingPolicy: "rule")
        XCTAssertTrue(ruleCfg.isRuleMode)
        XCTAssertFalse(ruleCfg.isDirectMode)
        XCTAssertFalse(ruleCfg.isGlobalMode)

        let directCfg = TunnelConfig(server: "127.0.0.1:15300", pskHex: pskHex, routingPolicy: "direct")
        XCTAssertTrue(directCfg.isDirectMode)
        XCTAssertFalse(directCfg.isRuleMode)
        XCTAssertFalse(directCfg.isGlobalMode)

        let globalCfg = TunnelConfig(server: "127.0.0.1:15300", pskHex: pskHex, routingPolicy: "global")
        XCTAssertTrue(globalCfg.isGlobalMode)
        XCTAssertFalse(globalCfg.isRuleMode)
        XCTAssertFalse(globalCfg.isDirectMode)
    }

    func testMeshMapTidyDoesNotLoopOnOwnerSignedUsedInvitation() throws {
        let owner = MeshOwner()
        let selfKey = MeshKey()
        let invKey = MeshKey()
        let t0 = Date(timeIntervalSince1970: 1_760_000_000)

        let selfCert = MeshCert(
            rank: 1,
            serial: UInt32(t0.timeIntervalSince1970),
            can: .own,
            key: selfKey.publicKey,
            by: .zero,
            name: "admit-node"
        )
        let invCert = MeshCert(
            rank: 2,
            serial: UInt32(t0.timeIntervalSince1970),
            can: MeshRights.own.union(.invited),
            key: invKey.publicKey,
            by: .zero,
            name: "invitation"
        )
        let selfRaw = try owner.sign(cert: selfCert)
        let invRaw = try owner.sign(cert: invCert)
        let map = try MeshMap.create(network: owner.network, key: selfKey, certs: [selfRaw, invRaw], now: t0)
        let signedBefore = map.signed

        // Advance well past invitation expiry so tidy() wants to revoke it.
        let expiredAt = t0.addingTimeInterval(MeshCert.invitedForSeconds + 3600)
        _ = map.due(now: expiredAt, roomTo: { _ in 1200 })
        let signedAfterFirst = map.signed
        XCTAssertLessThanOrEqual(signedAfterFirst - signedBefore, 1)

        // Repeated ticks must NOT re-sign revocations against the active owner-signed invitation.
        for i in 1...5 {
            _ = map.due(now: expiredAt.addingTimeInterval(Double(i) * 2.0), roomTo: { _ in 1200 })
        }
        XCTAssertEqual(map.signed, signedAfterFirst, "tidy() must not loop re-signing revocations")
    }

    func testMeshSessionScoringPrefersFreshRelayOverStaleDirect() {
        let freshDirect = MeshRuntime.sessionPreferenceScore(
            isDirect: true,
            peerHasSaidHave: true,
            lastRXAge: 2.0,
            matchesInitiator: true
        )
        let freshRelay = MeshRuntime.sessionPreferenceScore(
            isDirect: false,
            peerHasSaidHave: true,
            lastRXAge: 2.0,
            matchesInitiator: true
        )
        let staleDirect = MeshRuntime.sessionPreferenceScore(
            isDirect: true,
            peerHasSaidHave: true,
            lastRXAge: 20.0,
            matchesInitiator: true
        )
        let staleRelay = MeshRuntime.sessionPreferenceScore(
            isDirect: false,
            peerHasSaidHave: true,
            lastRXAge: 20.0,
            matchesInitiator: true
        )
        XCTAssertGreaterThan(freshDirect, freshRelay)
        XCTAssertGreaterThan(freshRelay, staleDirect)
        XCTAssertGreaterThan(staleDirect, staleRelay)
    }

    func testStreamConnTriggersGoneOnRunawayBackfillWithZeroOpenStreams() throws {
        let sentBox = OSAllocatedUnfairLock<[Data]>(initialState: [])
        let closedSem = DispatchSemaphore(value: 0)
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                sentBox.withLock { $0.append(pkt) }
                if StreamConn.isFarewell(pkt) {
                    closedSem.signal()
                }
                return true
            },
            maxPacket: { 1200 },
            initialRTTSeconds: 0.05,
            initialMSS: 1200
        ))
        defer { conn.close() }

        // Build ~1100B valid stream member packets targeting stream 1 (closed / never opened on client)
        // with 0 open streams until total exceeds 2 MiB.
        let payload = Data(repeating: 0xAB, count: 1000)
        var batch: [Data] = []
        let pktCount = (2 * 1024 * 1024) / 1000 + 200
        batch.reserveCapacity(pktCount)
        for i in 1...pktCount {
            var b: [UInt8] = []
            b.reserveCapacity(1040)
            StreamWireCodec.appendUvarint(&b, UInt64(i))
            StreamWireCodec.appendUvarint(&b, UInt64(i - 1))
            StreamWireCodec.appendStream(&b, id: 1, off: UInt64((i - 1) * 1000), data: payload, fin: false)
            StreamWireCodec.appendMember(&b, index: 0, off: 0)
            batch.append(Data(b))
        }
        conn.receiveBatch(batch)

        XCTAssertEqual(closedSem.wait(timeout: .now() + 5.0), .success, "Expected StreamConn to send fGone farewell on runaway backfill with 0 open streams")
        XCTAssertTrue(conn.isClosed, "Expected StreamConn to close after triggering gone()")
    }

    func testStreamConnQueuesResetForLateDataOnClosedClientStream() throws {
        let initialResetSent = DispatchSemaphore(value: 0)
        let stoppedResetSem = DispatchSemaphore(value: 0)
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                if let parsed = StreamWireCodec.parsePacket(pkt) {
                    if parsed.frames.contains(where: { $0.type == .reset && $0.id == 1 && $0.code == StreamResetCode.normal }) {
                        initialResetSent.signal()
                    }
                    if parsed.frames.contains(where: { $0.type == .reset && $0.id == 1 && $0.code == StreamResetCode.stopped }) {
                        stoppedResetSem.signal()
                    }
                }
                return true
            },
            maxPacket: { 1200 },
            initialRTTSeconds: 0.05,
            initialMSS: 1200
        ))
        defer { conn.close() }

        // Open and immediately reset client stream id=1.
        let s = try conn.open(addr: "example.com:443")
        XCTAssertEqual(s.id, 1)
        s.reset(code: StreamResetCode.normal)
        XCTAssertEqual(initialResetSent.wait(timeout: .now() + 2.0), .success)

        // Acknowledge packet 1 (carrying fReset) via TALLY so stream 1 is reaped into `forgotten`.
        var ackBuf: [UInt8] = []
        StreamTallyCodec.appendTally(&ackBuf, StreamTally(largest: 1, settled: 2, next: 2))
        conn.receive(StreamWireCodec.reportPart(ackBuf))
        Thread.sleep(forTimeInterval: 0.15)
        XCTAssertEqual(conn.openStreamCount, 0, "Stream 1 should be reaped after its reset is acknowledged")

        // Inject inbound fStream payload for the already-reaped client stream id=1.
        var b: [UInt8] = []
        StreamWireCodec.appendUvarint(&b, 1) // pn
        StreamWireCodec.appendUvarint(&b, 0) // below
        StreamWireCodec.appendStream(&b, id: 1, off: 0, data: Data(repeating: 0x42, count: 256), fin: false)
        conn.receive(Data(b))

        XCTAssertEqual(stoppedResetSem.wait(timeout: .now() + 3.0), .success, "Expected StreamConn to send fReset(stopped) for late server data on closed client stream")
    }

    func testFilterOutboundMitMQUICAllowsVoIPAndBlocksMitMDomains() throws {
        let ca = try MitMCertAuthority.generateRootCA(commonName: "UnitTest MitM CA")
        let mitm = try MitMEngine(config: MitMConfig(
            enabled: true,
            caCertPEM: ca.certPEM,
            caKeyPEM: ca.keyPEM,
            hostnames: ["*.ads.example.com"]
        ))
        XCTAssertTrue(mitm.mitmReady)

        func makeUDP(dstIP: UInt32, dstPort: UInt16) -> Data {
            var p = Data(count: 28)
            p[0] = 0x45
            p[2] = 0; p[3] = 28
            p[9] = 17 // UDP
            p[12] = 10; p[13] = 9; p[14] = 0; p[15] = 42
            p[16] = UInt8((dstIP >> 24) & 0xFF)
            p[17] = UInt8((dstIP >> 16) & 0xFF)
            p[18] = UInt8((dstIP >> 8) & 0xFF)
            p[19] = UInt8(dstIP & 0xFF)
            p[20] = 0xC0; p[21] = 0x00 // srcPort 49152
            p[22] = UInt8((dstPort >> 8) & 0xFF)
            p[23] = UInt8(dstPort & 0xFF)
            p[24] = 0; p[25] = 8
            return p
        }

        let voipIP: UInt32 = 0x2F60_1234     // DingTalk/ARTC UDP:443 (non-MitM)
        let mitmIP: UInt32 = 0xCB00_710A     // resolves to tracker.ads.example.com (MitM)
        let fakeIP: UInt32 = 0xC612_0005     // 198.18.0.5 (FakeIP)

        let voipPkt = makeUDP(dstIP: voipIP, dstPort: 443)
        let mitmPkt = makeUDP(dstIP: mitmIP, dstPort: 443)
        let fakePkt = makeUDP(dstIP: fakeIP, dstPort: 443)
        let dnsPkt = makeUDP(dstIP: mitmIP, dstPort: 53)

        let kept = TsubasaEngine.filterOutboundMitMQUIC(
            [voipPkt, mitmPkt, fakePkt, dnsPkt],
            mitmEngine: mitm,
            domainLookup: { ip in
                if ip == mitmIP { return "tracker.ads.example.com" }
                if ip == voipIP { return "rtc.dingtalk.com" }
                return nil
            }
        )

        XCTAssertEqual(kept.count, 2, "Should keep VoIP UDP:443 and non-443 UDP while dropping MitM & FakeIP UDP:443")
        XCTAssertEqual(kept, [voipPkt, dnsPkt])
    }

    func testMeshClientIPv6AdvertisedAsSeen() {
        let clientV6 = MeshRuntime.advertisedPlaceFlags(isIPv6: true, isPublicServer: false)
        XCTAssertTrue(clientV6.seen)
        XCTAssertFalse(clientV6.near)

        let serverV6 = MeshRuntime.advertisedPlaceFlags(isIPv6: true, isPublicServer: true)
        XCTAssertFalse(serverV6.seen)
        XCTAssertFalse(serverV6.near)

        let lanV4 = MeshRuntime.advertisedPlaceFlags(isIPv6: false, isPublicServer: false)
        XCTAssertFalse(lanV4.seen)
        XCTAssertTrue(lanV4.near)
    }

    func testTsubasaLinkShortStreamExpandsFromHeardTokens() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.cap312
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let hello = try initr.makeHello()
        let (respHello, respSess) = try resp.accept(hello: hello)
        let initSess = try initr.finish(response: respHello)

        let clientLink = try TsubasaLink(session: initSess, maxWire: 1360)
        let serverLink = try TsubasaLink(session: respSess, maxWire: 1360)
        let token: UInt32 = 0x8123_4567

        // 1. Server sends full TypeStream frame so client records `token` in `heardTokens` ONLY (`saidTokens` stays empty).
        let fullWire = try serverLink.encodeStream(token: token, packet: Data("init".utf8), filler: false)
        let (_, evs1) = try clientLink.decodeWithPath(fullWire)
        guard case .stream(let gotTok1, let gotData1) = evs1.first(where: { if case .stream = $0 { return true }; return false }) else {
            return XCTFail("Expected full .stream event on clientLink")
        }
        XCTAssertEqual(gotTok1, token)
        XCTAssertEqual(gotData1, Data("init".utf8))

        // 2. Server sends a Cap312 TypeStreamShort frame before client ever sends that token; client MUST expand via `heardTokens`.
        let banner = Data("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n".utf8)
        let shortPlain = FrameCodec.buildStreamShort(token: token, data: banner)
        let shortWire = respSess.seal(path: 0, plaintext: shortPlain)
        let (_, evs2) = try clientLink.decodeWithPath(shortWire)
        guard case .stream(let gotTok2, let gotData2) = evs2.first(where: { if case .stream = $0 { return true }; return false }) else {
            return XCTFail("Expected short .stream event expanded from heardTokens")
        }
        XCTAssertEqual(gotTok2, token)
        XCTAssertEqual(gotData2, banner)
    }

    func testMeshLocalTCPBridgeReceivesServerFirstBanner() throws {
        let banner = Data("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n".utf8)
        XCTAssertEqual(banner.count, 42)

        final class ConnBox: @unchecked Sendable {
            var client: StreamConn?
            var server: StreamConn?
        }
        let box = ConnBox()
        let clientConn = StreamConn(config: StreamConfig(
            client: true,
            send: { pkt, _ in
                box.server?.receive(pkt, path: 0)
                return true
            },
            overhead: 64,
            maxPacket: { 1100 },
            streamWindow: MeshRuntime.nonExitStreamWindow,
            connWindow: MeshRuntime.nonExitConnWindow,
            sendBuffer: MeshRuntime.nonExitSendBuffer,
            maxRecvSpan: MeshRuntime.nonExitMaxRecvSpan,
            maxRecvSets: MeshRuntime.nonExitMaxRecvSets,
            initialRTTSeconds: 0.02,
            initialMSS: 1100
        ))
        let serverConn = StreamConn(config: StreamConfig(
            client: false,
            send: { pkt, _ in
                box.client?.receive(pkt, path: 0)
                return true
            },
            overhead: 64,
            maxPacket: { 1100 },
            streamWindow: MeshRuntime.nonExitStreamWindow,
            connWindow: MeshRuntime.nonExitConnWindow,
            sendBuffer: MeshRuntime.nonExitSendBuffer,
            maxRecvSpan: MeshRuntime.nonExitMaxRecvSpan,
            maxRecvSets: MeshRuntime.nonExitMaxRecvSets,
            initialRTTSeconds: 0.02,
            initialMSS: 1100
        ))
        box.client = clientConn
        box.server = serverConn
        defer {
            clientConn.close()
            serverConn.close()
        }

        // Server accepts immediately and sends banner before client sends any payload (server-first SSH).
        DispatchQueue.global(qos: .userInitiated).async {
            if let remote = try? serverConn.accept(timeoutSeconds: 3.0) {
                try? remote.write(banner)
            }
        }

        let synAckSem = DispatchSemaphore(value: 0)
        let bannerSem = DispatchSemaphore(value: 0)
        let captured = OSAllocatedUnfairLock<(synAckSeq: UInt32?, gotBanner: Data)>(initialState: (nil, Data()))

        func makeTCPPacket(srcIP: [UInt8], srcPort: UInt16, dstIP: [UInt8], dstPort: UInt16, seq: UInt32, ack: UInt32, flags: UInt8) -> Data {
            var pkt = [UInt8](repeating: 0, count: 40)
            pkt[0] = 0x45
            pkt[2] = 0; pkt[3] = 40
            pkt[6] = 0x40; pkt[8] = 64; pkt[9] = 6
            for i in 0..<4 { pkt[12 + i] = srcIP[i]; pkt[16 + i] = dstIP[i] }
            pkt[20] = UInt8(srcPort >> 8); pkt[21] = UInt8(srcPort & 0xFF)
            pkt[22] = UInt8(dstPort >> 8); pkt[23] = UInt8(dstPort & 0xFF)
            pkt[24] = UInt8((seq >> 24) & 0xFF); pkt[25] = UInt8((seq >> 16) & 0xFF)
            pkt[26] = UInt8((seq >> 8) & 0xFF); pkt[27] = UInt8(seq & 0xFF)
            pkt[28] = UInt8((ack >> 24) & 0xFF); pkt[29] = UInt8((ack >> 16) & 0xFF)
            pkt[30] = UInt8((ack >> 8) & 0xFF); pkt[31] = UInt8(ack & 0xFF)
            pkt[32] = 0x50; pkt[33] = flags
            pkt[34] = 0xFF; pkt[35] = 0xFF
            return Data(pkt)
        }

        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { _ in try clientConn.open(addr: ":22") },
            defaultAction: "mesh",
            deliverToTUN: { pkts in
                for p in pkts where p.count >= 40 && p[p.startIndex + 9] == 6 {
                    let b = p.startIndex
                    let ihl = Int(p[b] & 0x0F) * 4
                    let tcpHdr = Int((p[b + ihl + 12] >> 4) & 0x0F) * 4
                    let flags = p[b + ihl + 13]
                    if (flags & 0x12) == 0x12 {
                        let seq = (UInt32(p[b + ihl + 4]) << 24)
                            | (UInt32(p[b + ihl + 5]) << 16)
                            | (UInt32(p[b + ihl + 6]) << 8)
                            | UInt32(p[b + ihl + 7])
                        let first = captured.withLock { st -> Bool in
                            let wasNil = st.synAckSeq == nil
                            st.synAckSeq = seq
                            return wasNil
                        }
                        if first { synAckSem.signal() }
                    }
                    let payStart = b + ihl + tcpHdr
                    if payStart < p.endIndex {
                        let payload = Data(p[payStart..<p.endIndex])
                        let done = captured.withLock { st -> Bool in
                            st.gotBanner.append(payload)
                            return st.gotBanner.count >= banner.count
                        }
                        if done { bannerSem.signal() }
                    }
                }
            }
        )
        defer { bridge.stop() }

        let clientIP: [UInt8] = [10, 9, 0, 34]
        let peerIP: [UInt8] = [10, 177, 154, 210]
        let clientISN: UInt32 = 1000
        _ = bridge.interceptOutbound([makeTCPPacket(srcIP: clientIP, srcPort: 54321, dstIP: peerIP, dstPort: 22, seq: clientISN, ack: 0, flags: 0x02)], allowNewStreams: true)
        XCTAssertEqual(synAckSem.wait(timeout: .now() + 2.0), .success, "Expected SYN-ACK from LocalTCPBridge")

        let serverISS = try XCTUnwrap(captured.withLock { $0.synAckSeq })
        _ = bridge.interceptOutbound([makeTCPPacket(srcIP: clientIP, srcPort: 54321, dstIP: peerIP, dstPort: 22, seq: clientISN &+ 1, ack: serverISS &+ 1, flags: 0x10)], allowNewStreams: true)
        XCTAssertEqual(bannerSem.wait(timeout: .now() + 3.0), .success, "Expected server-first SSH banner from Mesh LocalTCPBridge")

        let received = captured.withLock { $0.gotBanner }
        XCTAssertEqual(received, banner)
    }

    func test31370DefaultsAndDHTFallbackSeeds() {
        XCTAssertEqual(TsubasaEngine.lookQUICMaxWire, 1250)
        XCTAssertEqual(SiteChooser.siteNames.count, 29)
        XCTAssertTrue(SiteChooser.siteNames.contains("www.dell.com"))
        XCTAssertEqual(MeshDHTNode.bootstrapFallbackIPs.count, 5)
    }

    func testUpstreamProxyTCPEndpointFramingAndHandshakes() throws {
        // Static frame builders
        XCTAssertEqual(UpstreamProxyTCPEndpoint.buildSOCKS5Greeting(hasAuth: false), Data([0x05, 0x01, 0x00]))
        XCTAssertEqual(UpstreamProxyTCPEndpoint.buildSOCKS5Greeting(hasAuth: true), Data([0x05, 0x02, 0x00, 0x02]))
        XCTAssertEqual(
            UpstreamProxyTCPEndpoint.buildSOCKS5Auth(username: "u1", password: "p2"),
            Data([0x01, 0x02, 0x75, 0x31, 0x02, 0x70, 0x32])
        )
        XCTAssertEqual(
            UpstreamProxyTCPEndpoint.buildSOCKS5Connect(host: "1.2.3.4", port: 443),
            Data([0x05, 0x01, 0x00, 0x01, 1, 2, 3, 4, 0x01, 0xBB])
        )
        let domainReq = UpstreamProxyTCPEndpoint.buildSOCKS5Connect(host: "a.io", port: 80)
        XCTAssertEqual(domainReq, Data([0x05, 0x01, 0x00, 0x03, 4, 0x61, 0x2e, 0x69, 0x6f, 0x00, 0x50]))

        let httpReq = String(data: UpstreamProxyTCPEndpoint.buildHTTPConnectRequest(
            host: "example.com", port: 443, username: "bob", password: "pw"
        ), encoding: .utf8) ?? ""
        XCTAssertTrue(httpReq.hasPrefix("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n"))
        XCTAssertTrue(httpReq.contains("Proxy-Authorization: Basic \(Data("bob:pw".utf8).base64EncodedString())\r\n"))

        // Mock underlying TCPStreamEndpoint for handshake verification
        final class MockUnderlyingEndpoint: TCPStreamEndpoint, @unchecked Sendable {
            private let lock = NSLock()
            private var observer: (@Sendable () -> Void)?
            private var rx = Data()
            var written: [Data] = []
            var resetCode: UInt8?
            var closed = false

            func pushFromServer(_ data: Data) {
                lock.lock()
                rx.append(data)
                let obs = observer
                lock.unlock()
                obs?()
            }

            var availableWriteCapacity: Int { 65536 }
            func setEventObserver(_ handler: (@Sendable () -> Void)?) {
                lock.lock()
                observer = handler
                lock.unlock()
            }
            func writeNonBlocking(_ data: Data) -> Int {
                lock.lock()
                written.append(data)
                lock.unlock()
                return data.count
            }
            func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
                lock.lock()
                defer { lock.unlock() }
                guard !rx.isEmpty else {
                    return .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: 65536)
                }
                let take = min(maxBytes, rx.count)
                let out = Data(rx.prefix(take))
                rx.removeFirst(take)
                return .init(result: .data(out), remainingReadBytes: rx.count, availableWriteCapacity: 65536)
            }
            func closeWrite() {}
            func close() {
                lock.lock()
                closed = true
                lock.unlock()
            }
            func reset(code: UInt8) {
                lock.lock()
                resetCode = code
                closed = true
                lock.unlock()
            }
        }

        // SOCKS5 auth + connect + buffered payload flush
        let mockS5 = MockUnderlyingEndpoint()
        let s5Cfg = UpstreamProxyConfig(protocol: "socks5", host: "127.0.0.1", port: 1080, username: "u", password: "p")
        let s5EP = UpstreamProxyTCPEndpoint(proxy: s5Cfg, targetAddr: "example.com:443", underlying: mockS5)
        XCTAssertEqual(mockS5.written.count, 1)
        XCTAssertEqual(mockS5.written[0], Data([0x05, 0x02, 0x00, 0x02]))
        XCTAssertEqual(s5EP.writeNonBlocking(Data("hello".utf8)), 5)
        mockS5.pushFromServer(Data([0x05, 0x02]))
        XCTAssertEqual(mockS5.written[1], UpstreamProxyTCPEndpoint.buildSOCKS5Auth(username: "u", password: "p"))
        mockS5.pushFromServer(Data([0x01, 0x00]))
        XCTAssertEqual(mockS5.written[2], UpstreamProxyTCPEndpoint.buildSOCKS5Connect(host: "example.com", port: 443))
        mockS5.pushFromServer(Data([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]) + Data("world".utf8))
        XCTAssertEqual(mockS5.written[3], Data("hello".utf8))
        if case .data(let got) = s5EP.readChunkAndState(maxBytes: 1024).result {
            XCTAssertEqual(got, Data("world".utf8))
        } else {
            XCTFail("Expected trailing SOCKS5 data 'world'")
        }
        s5EP.reset(code: 7)
        XCTAssertEqual(mockS5.resetCode, 7)

        // HTTP CONNECT + trailing data + TunnelConfig backward compatibility
        let mockHTTP = MockUnderlyingEndpoint()
        let httpCfg = UpstreamProxyConfig(protocol: "http", host: "127.0.0.1", port: 8080)
        let httpEP = UpstreamProxyTCPEndpoint(proxy: httpCfg, targetAddr: "1.1.1.1:443", underlying: mockHTTP)
        XCTAssertEqual(httpEP.writeNonBlocking(Data("ping".utf8)), 4)
        mockHTTP.pushFromServer(Data("HTTP/1.1 200 Connection Established\r\n\r\npong".utf8))
        XCTAssertEqual(mockHTTP.written.last, Data("ping".utf8))
        if case .data(let got) = httpEP.readChunkAndState(maxBytes: 1024).result {
            XCTAssertEqual(got, Data("pong".utf8))
        } else {
            XCTFail("Expected trailing HTTP CONNECT data 'pong'")
        }
        httpEP.close()
        XCTAssertTrue(mockHTTP.closed)

        let legacyJSON = #"{"name":"legacy","server":"1.2.3.4:443","psk_hex":"0000000000000000000000000000000000000000000000000000000000000000"}"#
        let decodedLegacy = try JSONDecoder().decode(TunnelConfig.self, from: Data(legacyJSON.utf8))
        XCTAssertNil(decodedLegacy.standaloneProxy)
        XCTAssertNil(decodedLegacy.chainedProxy)
        XCTAssertEqual(decodedLegacy.meshExitSpec, "")

        var fullCfg = decodedLegacy
        fullCfg.standaloneProxy = s5Cfg
        fullCfg.chainedProxy = httpCfg
        fullCfg.meshExitSpec = "jp-cloud"
        let roundTripped = try JSONDecoder().decode(TunnelConfig.self, from: JSONEncoder().encode(fullCfg))
        XCTAssertEqual(roundTripped.standaloneProxy, s5Cfg)
        XCTAssertEqual(roundTripped.chainedProxy, httpCfg)
        XCTAssertEqual(roundTripped.meshExitSpec, "jp-cloud")
    }

    func testMeshExitSpecParsingAndSessionPreferenceScore() {
        let relayed = MeshWireHelpers.parseExitSpec("jp-aliyun>jp-cloud.internal")
        XCTAssertEqual(relayed?.target, "jp-cloud")
        XCTAssertEqual(relayed?.relay, "jp-aliyun")

        let direct = MeshWireHelpers.parseExitSpec("hk-hytron.internal")
        XCTAssertEqual(direct?.target, "hk-hytron")
        XCTAssertNil(direct?.relay)

        let bare = MeshWireHelpers.parseExitSpec("racknerd")
        XCTAssertEqual(bare?.target, "racknerd")
        XCTAssertNil(bare?.relay)

        XCTAssertNil(MeshWireHelpers.parseExitSpec(""))
        XCTAssertNil(MeshWireHelpers.parseExitSpec("bad name>jp-cloud"))

        let freshDirect = MeshRuntime.sessionPreferenceScore(
            isDirect: true,
            peerHasSaidHave: true,
            lastRXAge: 2.0,
            matchesInitiator: true
        )
        let freshRelay = MeshRuntime.sessionPreferenceScore(
            isDirect: false,
            peerHasSaidHave: true,
            lastRXAge: 2.0,
            matchesInitiator: true
        )
        let staleDirect = MeshRuntime.sessionPreferenceScore(
            isDirect: true,
            peerHasSaidHave: true,
            lastRXAge: 30.0,
            matchesInitiator: true
        )
        XCTAssertGreaterThan(freshDirect, freshRelay)
        XCTAssertGreaterThan(freshRelay, staleDirect)
    }

    func testMeshPQFirstSayHaveDeferredUntilUpgraded() throws {
        let psk = try XCTUnwrap(ConfigParsers.decodeHex("9f2ee840e09cbe2d00c6f3d6982347a83ef08ecc8e975dad3e9179977099a039"))
        let initr = try TsubasaInitiator(psk: psk, caps: MeshRuntime.meshCaps)
        let resp = try TsubasaResponder(psk: psk, caps: MeshRuntime.meshCaps)
        let hello = try initr.makeHello()
        let (reply, srvSess) = try resp.accept(hello: hello)
        let cliSess = try initr.finish(response: reply)

        let cliLink = try TsubasaLink(session: cliSess, maxWire: 1360)
        let srvLink = try TsubasaLink(session: srvSess, maxWire: 1360)
        let pqFrames = try cliLink.pqInitiate()
        XCTAssertFalse(pqFrames.isEmpty)
        XCTAssertTrue(cliLink.isPQPending)

        // Calling sayHave while PQ is pending must not emit pre-PQ packets yet.
        let digest = Data([1, 2, 3, 4, 5, 6, 7, 8])
        cliLink.sayHave(digest: digest, half: 0x1234_5678)
        XCTAssertTrue(cliLink.tell().isEmpty)

        // Drive PQ handshake to completion.
        var toCli: [Data] = []
        for f in pqFrames {
            for ev in try srvLink.decode(f) {
                if case .reply(let frames) = ev { toCli.append(contentsOf: frames) }
            }
        }
        for f in toCli {
            _ = try cliLink.decode(f)
        }
        XCTAssertFalse(cliLink.isPQPending)

        // Immediately after PQ finishes, tell() emits FieldHave and server receives exact digest + half.
        let postPQ = cliLink.tell()
        XCTAssertFalse(postPQ.isEmpty)
        var gotHave = false
        for w in postPQ {
            for ev in try srvLink.decode(w) {
                if case .have(let d, let h) = ev {
                    XCTAssertEqual(d, digest)
                    XCTAssertEqual(h, 0x1234_5678)
                    gotHave = true
                }
            }
        }
        XCTAssertTrue(gotHave)
    }
}

final class CircuitBreakerWindowTests: XCTestCase {
    func testFailuresInsideWindowAccumulate() {
        var w = CircuitBreakerWindow(windowSeconds: 60)
        let t0 = ContinuousClock.Instant.now
        for i in 1...16 {
            XCTAssertEqual(w.record(now: t0 + .seconds(Double(i))), i)
        }
    }

    func testOldFailuresDecay() {
        var w = CircuitBreakerWindow(windowSeconds: 60)
        let t0 = ContinuousClock.Instant.now
        for i in 0..<15 {
            _ = w.record(now: t0 + .seconds(Double(i)))
        }
        // 61s after the first failure the early ones have aged out: no trip at 16.
        let count = w.record(now: t0 + .seconds(75))
        XCTAssertLessThan(count, 16)
    }

    func testSporadicFailuresNeverTrip() {
        var w = CircuitBreakerWindow(windowSeconds: 60)
        let t0 = ContinuousClock.Instant.now
        var maxCount = 0
        for i in 0..<100 {
            maxCount = max(maxCount, w.record(now: t0 + .seconds(Double(i) * 10)))
        }
        XCTAssertLessThan(maxCount, 16)
    }

    func testResetClears() {
        var w = CircuitBreakerWindow(windowSeconds: 60)
        let t0 = ContinuousClock.Instant.now
        _ = w.record(now: t0)
        w.reset()
        XCTAssertEqual(w.record(now: t0), 1)
    }

    func testOutOfOrderSegmentCountCapResetsStream() throws {
        // Build 98: count cap = max(1024, min(65536, connWindow/512));
        // small connWindow keeps it reachable for sparse-segment abuse.
        let conn = StreamConn(config: StreamConfig(
            send: { _, _ in true }, maxPacket: { 1200 },
            streamWindow: 1 << 20, connWindow: 64 << 10, maxRecvSets: 8, initialMSS: 1200))
        defer { conn.close() }
        let s = try conn.open(addr: "ooo.test:443")
        var resetCode: UInt8?
        var resetReason: String?
        for i in 0..<2000 {
            let r = s.ingestData(off: UInt64(2 + i * 2), data: Data([0x41]), fin: false)
            if let code = r.resetCode { resetCode = code; resetReason = r.resetReason; break }
        }
        XCTAssertEqual(resetCode, StreamResetCode.flowControl)
        XCTAssertTrue(resetReason?.contains("local-ooo-count") ?? false, "\(resetReason ?? "nil")")
        XCTAssertLessThanOrEqual(s.bufferedOutOfOrder.segments, 1024)
    }

    func testOutOfOrderOverlappingBytesAreUniqueNotReset() throws {
        // Build 98: shifted overlapping segments store unique bytes only.
        // The old accounting double-counted overlaps and reset a compliant
        // peer; official Go stores them bounded by the connection window.
        let conn = StreamConn(config: StreamConfig(
            send: { _, _ in true }, maxPacket: { 1200 },
            streamWindow: 4096, maxRecvSets: 100_000, initialMSS: 1200))
        defer { conn.close() }
        let s = try conn.open(addr: "ooo2.test:443")
        for i in 0..<2000 {
            let r = s.ingestData(off: UInt64(100 + i), data: Data(repeating: 0x42, count: 8000), fin: false)
            XCTAssertNil(r.resetCode, "i=\(i) reason=\(r.resetReason ?? "")")
        }
        // Unique span is 100..<8100+1999 = 9999 bytes in one merged segment.
        XCTAssertEqual(s.bufferedOutOfOrder.segments, 1)
        XCTAssertEqual(s.bufferedOutOfOrder.bytes, 9999)
    }

    func testOutOfOrderBurstBehindHoleDoesNotReset() throws {
        // Build 98 regression (Build 96 log id60): 12000 x 1200 B behind a
        // hole (~14.4 MiB, beyond the old 8192-segment cap) must not reset
        // under the default 32 MiB conn / 16 MiB stream windows; filling
        // the hole then delivers everything in order.
        let conn = StreamConn(config: StreamConfig(
            send: { _, _ in true }, maxPacket: { 1200 }, initialMSS: 1200))
        defer { conn.close() }
        let s = try conn.open(addr: "ooo-burst.test:443")
        let chunk = Data(repeating: 0x43, count: 1200)
        for i in 0..<12000 {
            let r = s.ingestData(off: UInt64(1200 + i * 1200), data: chunk, fin: false)
            XCTAssertNil(r.resetCode, "i=\(i) reason=\(r.resetReason ?? "")")
        }
        XCTAssertEqual(s.bufferedOutOfOrder.segments, 1)
        XCTAssertEqual(s.bufferedOutOfOrder.bytes, 12000 * 1200)
        let fill = s.ingestData(off: 0, data: chunk, fin: false)
        XCTAssertNil(fill.resetCode)
        XCTAssertEqual(s.bufferedOutOfOrder.segments, 0)
        XCTAssertEqual(s.bufferedOutOfOrder.bytes, 0)
    }

    func testStreamPastResetsWithoutCredit() throws {
        let conn = StreamConn(config: StreamConfig(
            send: { _, _ in true }, maxPacket: { 1200 },
            streamWindow: 4096, connWindow: 1 << 20, initialMSS: 1200))
        defer { conn.close() }
        let s = try conn.open(addr: "past.test:443")
        // recvMax starts at streamWindow=4096, grace 0 (4096 < 8 MiB initial
        // gives grace 8MiB-4096; use an offset beyond both).
        let beyond = UInt64(8 << 20) + 1
        let r = s.ingestData(off: beyond, data: Data([0x44]), fin: false)
        XCTAssertEqual(r.resetCode, StreamResetCode.flowControl)
        XCTAssertEqual(r.deltaHigh, 0)
        XCTAssertTrue(r.resetReason?.contains("local-stream-past") ?? false)
    }

    func testOutOfOrderWithinCapsStillDelivers() throws {
        let conn = StreamConn(config: StreamConfig(
            send: { _, _ in true }, maxPacket: { 1200 }, initialMSS: 1200))
        defer { conn.close() }
        let s = try conn.open(addr: "ooo3.test:443")
        XCTAssertNil(s.ingestData(off: 5, data: Data("world".utf8), fin: false).resetCode)
        XCTAssertNil(s.ingestData(off: 0, data: Data("hello".utf8), fin: false).resetCode)
        XCTAssertEqual(s.bufferedOutOfOrder.segments, 0)
        XCTAssertEqual(try s.read(maxBytes: 64, timeoutSeconds: 1.0), Data("helloworld".utf8))
    }
}
