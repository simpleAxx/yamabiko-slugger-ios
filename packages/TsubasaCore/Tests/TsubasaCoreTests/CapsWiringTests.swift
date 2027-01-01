import Foundation
import XCTest
@testable import TsubasaCore

/// Capability-bit wiring checks (`Cap312`/`CapTwoKeys`/`CapWaits`/
/// `CapDatagramPacket`/`CapAnyCut`/`CapProbed`/`CapElsewhere`) against
/// Go v313.91 `crypto/crypto.go` semantics.
final class CapsWiringTests: XCTestCase {

    func testAdvertisedCapabilitiesMatchImplementedSubset() {
        let all = TsubasaCrypto.allCapabilities
        for cap in [
            TsubasaCrypto.cap312, TsubasaCrypto.capTwoKeys, TsubasaCrypto.capWaits,
            TsubasaCrypto.capDatagramPacket, TsubasaCrypto.capAnyCut,
            TsubasaCrypto.capProbed, TsubasaCrypto.capElsewhere,
            TsubasaCrypto.capBrief,
        ] {
            XCTAssertEqual(all & cap, cap)
        }
        // Of Go v313.91 bits 23...28 only Brief (25) is implemented here;
        // Named/Thirds/Runs/Outsiders/Credit stay unadvertised.
        let newer: UInt64 = (1 << 23) | (1 << 24) | (1 << 26) | (1 << 27) | (1 << 28)
        XCTAssertEqual(all & newer, 0)
        XCTAssertEqual(TsubasaCrypto.capBrief, 1 << 25)
        XCTAssertEqual(TsubasaCrypto.capCredit, 1 << 28)
        XCTAssertEqual(TsubasaCrypto.officialCapabilities31391, 0x1FFD_9199)
        XCTAssertEqual((all & ~TsubasaCrypto.capKnock) | newer, TsubasaCrypto.officialCapabilities31391)
        XCTAssertEqual(all, 0x827D_9199)
        XCTAssertEqual(MeshRuntime.meshCaps & TsubasaCrypto.capBrief, TsubasaCrypto.capBrief)
        XCTAssertEqual(TsubasaCrypto.capKnock, 1 << 31)
        XCTAssertEqual(all & TsubasaCrypto.capKnock, TsubasaCrypto.capKnock)
        // Mesh advertises only what its talk path implements: no TwoKeys/Elsewhere.
        XCTAssertEqual(MeshRuntime.meshCaps & TsubasaCrypto.capTwoKeys, 0)
        XCTAssertEqual(MeshRuntime.meshCaps & TsubasaCrypto.capElsewhere, 0)
        XCTAssertEqual(
            MeshRuntime.meshCaps & TsubasaCrypto.capDatagramPacket,
            TsubasaCrypto.capDatagramPacket
        )
    }

    func testCap312ShortHeaderSealOpenRoundTrip() throws {
        let psk = Data(repeating: 0x42, count: 32)
        let caps = TsubasaCrypto.capStream | TsubasaCrypto.cap312
        let initr = try TsubasaInitiator(psk: psk, caps: caps)
        let resp = try TsubasaResponder(psk: psk, caps: caps)
        let (reply, srvSess) = try resp.accept(hello: try initr.makeHello())
        let cliSess = try initr.finish(response: reply)

        XCTAssertTrue(cliSess.hasCapability(TsubasaCrypto.cap312))
        XCTAssertEqual(cliSess.headerSize, TsubasaCrypto.shortHeader)
        XCTAssertEqual(cliSess.overhead, 24)

        let payload = Data("short-header".utf8)
        let wire = cliSess.seal(path: 3, plaintext: payload)
        XCTAssertEqual(wire.count, 24 + payload.count)
        let (opened, header) = try srvSess.openPacket(wire)
        XCTAssertEqual(opened, payload)
        XCTAssertEqual(header.path, 3)
    }

    func testDatagramPacketRouteDeliverDropAndIPPassthrough() {
        let token: UInt32 = 0x8123_4567
        let pkt = DatagramPacketCodec.encode(
            token: token, streamID: 7, payload: Data("dns".utf8)
        )
        XCTAssertEqual(
            TsubasaEngine.routeDatagramPacket(pkt, activeToken: token),
            .deliver(streamID: 7, payload: Data("dns".utf8))
        )
        // Another connection's datagram packet is dropped, never TUN-delivered.
        XCTAssertEqual(
            TsubasaEngine.routeDatagramPacket(pkt, activeToken: token &+ 1),
            .drop
        )
        XCTAssertEqual(
            TsubasaEngine.routeDatagramPacket(pkt, activeToken: nil),
            .drop
        )
        // A regular IPv4 tunnel packet is not a datagram packet.
        var ip = Data(count: 20)
        ip[0] = 0x45
        XCTAssertEqual(
            TsubasaEngine.routeDatagramPacket(ip, activeToken: token),
            .notDatagramPacket
        )
    }

    func testDeliverDatagramReachesOpenStream() throws {
        let conn = StreamConn(config: StreamConfig(
            client: true,
            send: { _, _ in true },
            overhead: 64,
            maxPacket: { 1100 }
        ))
        defer { conn.close() }
        let stream = try conn.open(addr: "udp:1.1.1.1:53")
        conn.deliverDatagram(streamID: stream.id, payload: Data("pong".utf8))
        XCTAssertEqual(try stream.readDatagram(timeoutSeconds: 2.0), Data("pong".utf8))
    }

    func testHelloCapabilityCacheTwoKeysLearning() {
        let cache = HelloCapabilityCache()
        // Unknown server: legacy one-key hello first (Go `Hellos.Take`).
        XCTAssertTrue(cache.useLegacyOneKey(server: "h:1"))
        // `hello=browser` forces the two-key browser hello until 20 misses.
        XCTAssertFalse(cache.useLegacyOneKey(server: "h:1", helloParam: "browser"))
        cache.recordHandshakeSuccess(server: "h:1", peerAnnouncedTwoKeys: true)
        XCTAssertFalse(cache.useLegacyOneKey(server: "h:1"))
        for _ in 0..<HelloCapabilityCache.unansweredThreshold {
            cache.recordUnanswered(server: "h:1")
        }
        XCTAssertTrue(cache.useLegacyOneKey(server: "h:1"))
        XCTAssertTrue(cache.useLegacyOneKey(server: "h:1", helloParam: "browser"))
        XCTAssertTrue(cache.useLegacyOneKey(server: "h:2", helloParam: "legacy"))
    }

    func testFieldPortsKeptForElsewhereRetry() {
        let chooser = SiteChooser()
        // Own ports, 0 separator, spare ports (Go `portsOf`); duplicates once.
        chooser.keepFieldPorts(server: "h:443", ports: [443, 8443, 0, 9001, 443, 9002])
        XCTAssertEqual(chooser.sparePorts(server: "h:443"), [443, 8443, 9001, 9002])
        chooser.keepFieldPorts(server: "h:443", ports: [0])
        XCTAssertEqual(chooser.sparePorts(server: "h:443"), [443, 8443, 9001, 9002])
    }

    func testProbedLengthSignalQueuesBurstAndReportRestoresCeiling() {
        let reach = PathReach()
        let base = 1360
        let (ceiling, probes) = reach.onLengthSignal(
            path: 0, suspect: 1300, drops: 0, probed: true,
            baseMaxWire: base, obfsOverhead: 0
        )
        XCTAssertEqual(ceiling, base / 2 + PathReach.reachRoom)
        XCTAssertEqual(probes.count, 10)
        XCTAssertEqual(reach.ceiling(for: 0, baseMaxWire: base), base / 2 + PathReach.reachRoom)

        // All ten probes arrived: the Came bitmap covers numbers 100...109.
        reach.recordSentProbes(
            path: 0,
            sent: probes.enumerated().map { (number: UInt64(100 + $0.offset), size: $0.element.size) }
        )
        let (updated, next) = reach.onReport(
            path: 0, highNumber: 109, came0: 0x3FF, came1: 0, baseMaxWire: base
        )
        XCTAssertEqual(updated, base)
        XCTAssertTrue(next.isEmpty)
        XCTAssertEqual(reach.ceiling(for: 0, baseMaxWire: base), base)
    }

    func testWaitsIdleBounds() {
        XCTAssertEqual(StreamConfig.idleTimeoutWaitsSeconds, 24.0 * 3600.0)
        XCTAssertEqual(StreamConfig.idleTimeoutDefaultSeconds, 120.0)
    }
}


/// FEC generation ask-cap + late-grace alignment with official v313.91.
final class FECGeneration31391Tests: XCTestCase {

    func testAskCapDefaultsToFullGeneration() {
        var cfg = TunnelConfig(server: "h:1", pskHex: String(repeating: "00", count: 32))
        XCTAssertEqual(cfg.fecMax, 0)
        XCTAssertEqual(cfg.fecMaxR, cfg.fecGen)
        cfg.fecMax = 4
        XCTAssertEqual(cfg.fecMaxR, 4)
        cfg.fecMax = 999
        XCTAssertEqual(cfg.fecMaxR, cfg.fecGen)
    }

    func testAskAt15PercentLossExceedsOldCapOf4() {
        // The observed field state: ~15% inbound loss, ask pinned at 4/gen.
        let p = FECMath.wilsonUpper(p: 0.15, n: 4096, z: 1.645)
        let capped = FECMath.repairsFor(p: p, k: 16, target: 0.001, minR: 1, maxR: 4)
        let official = FECMath.repairsFor(p: p, k: 16, target: 0.001, minR: 1, maxR: 16)
        XCTAssertEqual(capped, 4)
        XCTAssertGreaterThan(official, 4)
        XCTAssertLessThanOrEqual(official, 16)
    }

    func testLateGraceRTTAdaptiveClamp() {
        let dec = FECDecoder()
        XCTAssertEqual(dec.currentLateGrace, .milliseconds(200))
        dec.setLateGrace(rttSeconds: 0.04) // 2.5*40ms=100ms -> floor
        XCTAssertEqual(dec.currentLateGrace, .milliseconds(200))
        dec.setLateGrace(rttSeconds: 0.2) // 500ms
        XCTAssertEqual(dec.currentLateGrace, .milliseconds(500))
        dec.setLateGrace(rttSeconds: 2.0) // -> ceiling
        XCTAssertEqual(dec.currentLateGrace, .milliseconds(1000))
        dec.setLateGrace(rttSeconds: 0) // ignored
        XCTAssertEqual(dec.currentLateGrace, .milliseconds(1000))
    }
}

final class FECAskCapTests: XCTestCase {
    func testCleanPathAsksZero() {
        XCTAssertEqual(FECMath.cappedAsk(r: 2, k: 1, loss: 0, symbols: 128, floorR: 1), 0)
    }
    func testTinyGenerationCap() {
        XCTAssertEqual(FECMath.cappedAsk(r: 2, k: 1, loss: 0.01, symbols: 128, floorR: 1), 1)
        XCTAssertEqual(FECMath.cappedAsk(r: 8, k: 16, loss: 0.01, symbols: 128, floorR: 1), 4)
    }
    func testHighLossWiderCap() {
        XCTAssertEqual(FECMath.cappedAsk(r: 8, k: 16, loss: 0.2, symbols: 128, floorR: 1), 8)
    }
    // Build 91 regression: jp-cloud-v6, k~2-3, loss 7-8.5% pinned ask at
    // 1/gen by the old fixed k/4 share; residual loss ~3% collapsed the
    // download. The share now scales with loss (clamp(12*loss, 1/4, 1)).
    func testSparseGenerationHighLossAskScales() {
        XCTAssertEqual(FECMath.cappedAsk(r: 4, k: 3, loss: 0.085, symbols: 500, floorR: 1), 3)
        XCTAssertEqual(FECMath.cappedAsk(r: 3, k: 2, loss: 0.085, symbols: 500, floorR: 1), 2)
        XCTAssertEqual(FECMath.cappedAsk(r: 3, k: 3, loss: 0.07, symbols: 500, floorR: 1), 3)
        XCTAssertEqual(FECMath.cappedAsk(r: 3, k: 3, loss: 0.05, symbols: 500, floorR: 1), 2)
    }
    func testAskNeverExceedsGeneration() {
        for k in 1...16 {
            for loss in [0.0, 0.01, 0.03, 0.085, 0.2, 0.5] {
                let ask = FECMath.cappedAsk(r: 64, k: k, loss: loss, symbols: 500, floorR: 1)
                XCTAssertLessThanOrEqual(ask, k, "k=\(k) loss=\(loss)")
            }
        }
    }
    func testLowLossShareUnchanged() {
        // Historical 1/4 share at low loss: no overhead regression.
        XCTAssertEqual(FECMath.cappedAsk(r: 8, k: 16, loss: 0.02, symbols: 500, floorR: 1), 4)
        XCTAssertEqual(FECMath.cappedAsk(r: 2, k: 3, loss: 0.02, symbols: 500, floorR: 1), 1)
        XCTAssertEqual(FECMath.cappedAsk(r: 2, k: 1, loss: 0.085, symbols: 500, floorR: 1), 1)
    }
    func testAskMonotonicInLoss() {
        var prev = 0
        for loss in [0.005, 0.01, 0.02, 0.04, 0.06, 0.085, 0.12, 0.2] {
            let ask = FECMath.cappedAsk(r: 16, k: 8, loss: loss, symbols: 500, floorR: 1)
            XCTAssertGreaterThanOrEqual(ask, prev, "loss=\(loss)")
            prev = ask
        }
    }
}

extension CapsWiringTests {
    func testKnockCodecRoundTrip() {
        let ks = [Knock(port: 54321, server: 16100, nonce: 7),
                  Knock(port: 54322, server: 0, nonce: 8)]
        XCTAssertEqual(Knock.decode(Data(Knock.encode(ks))), ks)
        XCTAssertEqual(FrameCodec.fieldKnock, 0x1c)
        XCTAssertEqual(FrameCodec.fieldKnocked, 0x1d)
        XCTAssertEqual(FrameCodec.fieldDeclHi, FrameCodec.fieldKnocked)
        // truncated tail ignored, cap at knockMax
        XCTAssertEqual(Knock.decode(Data([0, 1, 2])).count, 0)
        let many = (0..<12).map { Knock(port: UInt16($0), server: 16100, nonce: UInt16($0)) }
        XCTAssertEqual(Knock.decode(Data(Knock.encode(many))).count, FrameCodec.knockMax)
    }
}
