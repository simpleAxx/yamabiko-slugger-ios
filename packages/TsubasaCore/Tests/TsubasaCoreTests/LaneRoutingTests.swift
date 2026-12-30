import Foundation
import os
import XCTest
@testable import TsubasaCore

/// Lanes: `lane:<exit-spec>` rule actions routing flows via a rule-selected
/// Mesh exit in parallel with the default exit.
final class LaneRoutingTests: XCTestCase {

    // MARK: - Action parsing / canonicalization

    func testLaneActionNormalization() {
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:osaka"), "lane:osaka")
        XCTAssertEqual(CustomRuleEngine.normalizeAction("LANE:Osaka"), "lane:osaka")
        XCTAssertEqual(CustomRuleEngine.normalizeAction(" lane:osaka.internal "), "lane:osaka")
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:hk-hytron>osaka"), "lane:hk-hytron>osaka")
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:hk-hytron>osaka.internal"), "lane:hk-hytron>osaka")
        // Entry == target collapses to the bare form.
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:osaka>osaka"), "lane:osaka")
        // Malformed lane actions are dropped like any unknown action.
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:"), "")
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:bad name"), "")
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:osaka>"), "")
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:>osaka"), "")
        XCTAssertEqual(CustomRuleEngine.normalizeAction("lane:osaka>tokyo>kyoto"), "")
        XCTAssertEqual(CustomRuleEngine.laneSpec(of: "lane:hk>osaka"), "hk>osaka")
        XCTAssertNil(CustomRuleEngine.laneSpec(of: "proxy"))
        XCTAssertNil(CustomRuleEngine.laneSpec(of: "lane:bad name"))
    }

    // MARK: - Rule engine decisions

    func testLaneRuleEngineDecisions() {
        let engine = CustomRuleEngine()
        engine.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "suffix", value: "netflix.com", action: "lane:osaka"),
            CustomRuleEntry(kind: "suffix", value: "youtube.com", action: "lane:hk-hytron>singapore"),
            CustomRuleEntry(kind: "cidr", value: "203.0.113.0/24", action: "lane:osaka", noResolve: true),
            CustomRuleEntry(kind: "suffix", value: "example.cn", action: "direct"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ]))

        XCTAssertTrue(engine.hasLaneRules)
        XCTAssertEqual(engine.laneExitSpecs, ["hk-hytron>singapore", "osaka"])
        XCTAssertEqual(engine.matchDomain("www.netflix.com")?.action, "lane:osaka")
        XCTAssertEqual(engine.matchDomain("www.youtube.com")?.action, "lane:hk-hytron>singapore")
        XCTAssertEqual(engine.matchDomain("example.cn")?.action, "direct")
        XCTAssertEqual(engine.evaluate(domain: "www.netflix.com").verdict, "lane:osaka")
        XCTAssertEqual(engine.evaluate(domain: "unlisted.example.org").verdict, "proxy")

        let laneIP = SplitRules.parseIPv4HostOrder("203.0.113.9")!
        XCTAssertEqual(engine.matchIPv4(laneIP)?.action, "lane:osaka")
        XCTAssertEqual(engine.matchOrdered(domain: nil, realIP: laneIP)?.action, "lane:osaka")
        // Hybrid fast-path must intercept lane IPs into the bridge.
        XCTAssertTrue(engine.shouldInterceptIPv4InFastPath(laneIP))

        engine.recordDecision(domain: "www.netflix.com", verdict: "lane:osaka", by: "suffix:netflix.com")
        engine.recordDecision(domain: "example.cn", verdict: "direct", by: "suffix:example.cn")
        let snap = engine.snapshot()
        XCTAssertEqual(snap.laneCount, 1)
        XCTAssertEqual(snap.directCount, 1)
        XCTAssertEqual(snap.proxyCount, 0)

        engine.reset()
        XCTAssertFalse(engine.hasLaneRules)
        XCTAssertEqual(engine.laneExitSpecs, [])
    }

    func testLanePayloadCompressionRoundTrip() {
        let payload = CustomRulePayload(rules: [
            CustomRuleEntry(kind: "suffix", value: "netflix.com", action: "lane:osaka"),
            CustomRuleEntry(kind: "domain", value: "www.youtube.com", action: "lane:hk-hytron>singapore"),
            CustomRuleEntry(kind: "suffix", value: "example.cn", action: "direct"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "lane:tokyo"),
        ])
        let encoded = payload.encodeCompressed()
        XCTAssertNotNil(encoded)
        let decoded = encoded.flatMap { CustomRulePayload.decodeCompressed($0) }
        XCTAssertNotNil(decoded)
        XCTAssertEqual(decoded?.rules.map(\.action), ["lane:osaka", "lane:hk-hytron>singapore", "direct", "lane:tokyo"])
        XCTAssertEqual(decoded?.rules.map(\.kind), ["suffix", "domain", "suffix", "match"])
    }

    // MARK: - GeoIP routing endpoint

    func testGeoIPRoutingEndpointLaneDialAndFailClosed() {
        defer { CustomRuleEngine.shared.reset() }
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "geoip", value: "GOOGLE", action: "lane:osaka"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ]))
        let googleIP = SplitRules.parseIPv4HostOrder("142.250.190.14")!

        // Lane hit dials the lane opener by hostname, never the default proxy.
        let laneDone = expectation(description: "lane dial captured")
        let captured = OSAllocatedUnfairLock<[(String, String)]>(initialState: [])
        let ep = GeoIPRoutingEndpoint(
            domain: "www.google.com",
            port: 443,
            fallbackAddr: "198.18.0.10:443",
            flowID: 101,
            resolveIPv4: { _ in googleIP },
            openStream: { _ in XCTFail("lane flow must not dial default proxy"); throw StreamError.closed },
            openDirect: { _ in XCTFail("lane flow must not dial direct"); return DirectTCPEndpoint(addr: "127.0.0.1:1") },
            openLane: { spec, addr in
                captured.withLock { $0.append((spec, addr)) }
                laneDone.fulfill()
                return StubEndpoint()
            },
            logger: nil
        )
        wait(for: [laneDone], timeout: 5.0)
        ep.close()
        XCTAssertEqual(captured.withLock { $0 }.map { "\($0.0)|\($0.1)" }, ["osaka|www.google.com:443"])

        // No lane opener: fail closed instead of leaking via the default exit.
        let failDone = expectation(description: "lane fail-closed observer")
        let ep2 = GeoIPRoutingEndpoint(
            domain: "www.google.com",
            port: 443,
            fallbackAddr: "198.18.0.10:443",
            flowID: 102,
            resolveIPv4: { _ in googleIP },
            openStream: { _ in XCTFail("lane flow must not fall back to default proxy"); throw StreamError.closed },
            openDirect: nil,
            openLane: nil,
            logger: nil
        )
        ep2.setEventObserver { failDone.fulfill() }
        wait(for: [failDone], timeout: 5.0)
        if case .error = ep2.readChunkAndState().result {} else {
            XCTFail("expected error state after lane fail-closed")
        }
        ep2.close()
    }

    // MARK: - LocalTCPBridge data plane

    func testBridgeRoutesParallelLanesAndFailsClosed() {
        defer {
            CustomRuleEngine.shared.reset()
            FakeIPPool.shared.reset()
            FakeIPPool.shared.configure(enabled: false)
        }
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "suffix", value: "netflix.com", action: "lane:osaka"),
            CustomRuleEntry(kind: "suffix", value: "youtube.com", action: "lane:singapore"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ]))
        FakeIPPool.shared.configure(enabled: true)
        let netflixFake = FakeIPPool.shared.allocate(domain: "www.netflix.com")
        let youtubeFake = FakeIPPool.shared.allocate(domain: "www.youtube.com")
        let otherFake = FakeIPPool.shared.allocate(domain: "www.example.org")

        let laneDials = OSAllocatedUnfairLock<[(String, String)]>(initialState: [])
        let proxyDials = OSAllocatedUnfairLock<[String]>(initialState: [])
        let deliveredFlags = OSAllocatedUnfairLock<[UInt8]>(initialState: [])
        let deliverSem = DispatchSemaphore(value: 0)

        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in
                proxyDials.withLock { $0.append(addr) }
                return StubEndpoint()
            },
            openLane: { spec, addr in
                laneDials.withLock { $0.append((spec, addr)) }
                return StubEndpoint()
            },
            enforceCustomRules: true,
            deliverToTUN: { batch in
                deliveredFlags.withLock { flags in
                    for pkt in batch where pkt.count >= 34 {
                        flags.append(pkt[pkt.startIndex + 33])
                    }
                }
                deliverSem.signal()
            }
        )
        defer { bridge.stop() }

        let srcIP: UInt32 = 0x0A09_002A
        func syn(dstIP: UInt32, srcPort: UInt16) -> Data {
            Self.buildTCP(srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: 443, seq: 1000, flags: 0x02)
        }
        // Two lane flows + one default-proxy flow in parallel.
        XCTAssertTrue(bridge.interceptOutbound([syn(dstIP: netflixFake, srcPort: 50001)], allowNewStreams: true).isEmpty)
        XCTAssertTrue(bridge.interceptOutbound([syn(dstIP: youtubeFake, srcPort: 50002)], allowNewStreams: true).isEmpty)
        XCTAssertTrue(bridge.interceptOutbound([syn(dstIP: otherFake, srcPort: 50003)], allowNewStreams: true).isEmpty)
        // Poll the dial/flag state rather than counting deliver batches:
        // maintenance retransmits may add extra batches on a slow runner.
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline,
              laneDials.withLock({ $0.count }) + proxyDials.withLock({ $0.count }) < 3
                || deliveredFlags.withLock({ $0.filter { $0 == 0x12 }.count }) < 3 {
            _ = deliverSem.wait(timeout: .now() + 0.1)
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(
            laneDials.withLock { $0 }.map { "\($0.0)|\($0.1)" }.sorted(),
            ["osaka|www.netflix.com:443", "singapore|www.youtube.com:443"]
        )
        XCTAssertEqual(proxyDials.withLock { $0 }, ["www.example.org:443"])
        // All three got SYN-ACK (0x12), none RST.
        XCTAssertGreaterThanOrEqual(deliveredFlags.withLock { $0 }.filter { $0 == 0x12 }.count, 3)
        XCTAssertFalse(deliveredFlags.withLock { $0 }.contains { $0 & 0x04 != 0 })
    }

    func testBridgeLaneDialFailureRSTsWithoutDefaultFallback() {
        defer {
            CustomRuleEngine.shared.reset()
            FakeIPPool.shared.reset()
            FakeIPPool.shared.configure(enabled: false)
        }
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "suffix", value: "netflix.com", action: "lane:osaka"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ]))
        FakeIPPool.shared.configure(enabled: true)
        let fake = FakeIPPool.shared.allocate(domain: "www.netflix.com")

        let proxyDials = OSAllocatedUnfairLock<[String]>(initialState: [])
        let deliveredFlags = OSAllocatedUnfairLock<[UInt8]>(initialState: [])
        let deliverSem = DispatchSemaphore(value: 0)
        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in
                proxyDials.withLock { $0.append(addr) }
                return StubEndpoint()
            },
            openLane: { _, _ in throw StreamError.unavailable },
            enforceCustomRules: true,
            deliverToTUN: { batch in
                deliveredFlags.withLock { flags in
                    for pkt in batch where pkt.count >= 34 {
                        flags.append(pkt[pkt.startIndex + 33])
                    }
                }
                deliverSem.signal()
            }
        )
        defer { bridge.stop() }

        let syn = Self.buildTCP(srcIP: 0x0A09_002A, srcPort: 50011, dstIP: fake, dstPort: 443, seq: 2000, flags: 0x02)
        XCTAssertTrue(bridge.interceptOutbound([syn], allowNewStreams: true).isEmpty)
        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline, deliveredFlags.withLock({ $0.isEmpty }) {
            _ = deliverSem.wait(timeout: .now() + 0.1)
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(proxyDials.withLock { $0 }, [], "lane failure must not fall back to default exit")
        XCTAssertTrue(deliveredFlags.withLock { $0 }.contains { $0 & 0x04 != 0 }, "expected RST")
    }

    // MARK: - Helpers

    private static func buildTCP(srcIP: UInt32, srcPort: UInt16, dstIP: UInt32, dstPort: UInt16, seq: UInt32, flags: UInt8) -> Data {
        let total = 40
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
        b[32] = 5 << 4
        b[33] = flags
        b[34] = 0xFF; b[35] = 0xFF
        return Data(b)
    }
}

private final class StubEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    var availableWriteCapacity: Int { 512 * 1024 }
    func setEventObserver(_ handler: (@Sendable () -> Void)?) {}
    func writeNonBlocking(_ data: Data) -> Int { data.count }
    func readChunkAndState(maxBytes: Int) -> TsubasaStream.ReadAndStateResult {
        .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: availableWriteCapacity)
    }
    func closeWrite() {}
    func close() {}
    func reset(code: UInt8) {}
}
