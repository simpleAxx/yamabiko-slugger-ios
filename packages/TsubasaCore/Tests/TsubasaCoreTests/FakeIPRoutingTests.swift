// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os
import XCTest
@testable import TsubasaCore

/// FakeIP routing fixes:
/// 1. FakeIP eligibility follows the MitM `hostnames` list alone, decoupled
///    from the decryption switch (`mitmReady`), and survives a nil engine.
/// 2. A FakeIP whose domain mapping was lost fails closed with RST; the raw
///    198.18.x.x address is never dialed via proxy/direct/lane.
final class FakeIPRoutingTests: XCTestCase {

    // MARK: - Eligibility decoupled from decryption

    func testShouldFakeIPIgnoresMitMReady() throws {
        let hostnames = ["*.ads.example.com", "exact.example.org", "-skip.ads.example.com"]

        // Decryption off entirely.
        let off = try MitMEngine(config: MitMConfig(enabled: false, hostnames: hostnames))
        XCTAssertFalse(off.mitmReady)
        XCTAssertFalse(off.shouldMitM(sni: "tracker.ads.example.com"))
        XCTAssertTrue(off.shouldFakeIP(host: "tracker.ads.example.com"))
        XCTAssertTrue(off.shouldFakeIP(host: "exact.example.org"))
        XCTAssertFalse(off.shouldFakeIP(host: "skip.ads.example.com"), "exclusion still applies")
        XCTAssertFalse(off.shouldFakeIP(host: "www.example.com"))
        XCTAssertFalse(off.shouldFakeIP(host: ""))

        // Decryption requested but CA missing (e.g. Keychain key unavailable).
        let noCA = try MitMEngine(config: MitMConfig(enabled: true, hostnames: hostnames))
        XCTAssertFalse(noCA.mitmReady)
        XCTAssertFalse(noCA.shouldMitM(sni: "tracker.ads.example.com"))
        XCTAssertTrue(noCA.shouldFakeIP(host: "tracker.ads.example.com"))
    }

    func testEngineRetainsMatcherWhenMitMEngineNil() {
        let engine = TsubasaEngine()
        XCTAssertFalse(engine.shouldFakeIPForMitM(host: "tracker.ads.example.com"))

        // Inactive config (decryption off, no rewrites): engine stays nil,
        // but the hostname matcher is retained for FakeIP eligibility.
        engine.setMitMConfig(MitMConfig(enabled: false, hostnames: ["*.ads.example.com"]))
        XCTAssertTrue(engine.shouldFakeIPForMitM(host: "tracker.ads.example.com"))
        XCTAssertFalse(engine.shouldFakeIPForMitM(host: "www.example.com"))

        // Enabled but no CA: still eligible by hostname list alone.
        engine.setMitMConfig(MitMConfig(enabled: true, hostnames: ["*.ads.example.com"]))
        XCTAssertTrue(engine.shouldFakeIPForMitM(host: "tracker.ads.example.com"))

        // Engine init failure (bad CA PEM): matcher retained, not cleared.
        engine.setMitMConfig(MitMConfig(
            enabled: true,
            caCertPEM: "not-a-pem",
            caKeyPEM: "not-a-pem",
            hostnames: ["*.ads.example.com"]
        ))
        XCTAssertTrue(engine.shouldFakeIPForMitM(host: "tracker.ads.example.com"))

        // A later config replaces the list; nil clears it.
        engine.setMitMConfig(MitMConfig(enabled: false, hostnames: ["other.example.net"]))
        XCTAssertFalse(engine.shouldFakeIPForMitM(host: "tracker.ads.example.com"))
        XCTAssertTrue(engine.shouldFakeIPForMitM(host: "other.example.net"))
        engine.setMitMConfig(nil)
        XCTAssertFalse(engine.shouldFakeIPForMitM(host: "other.example.net"))
    }

    func testPersistenceRestoresMappingsAcrossPoolInstances() throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("fakeip-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: url) }
        // Seed cache file as a previous extension process would have saved it.
        let seeded: [String: String] = [String(0xC612_1020): "www.example.com", String(0xC612_1021): "api.example.net"]
        try JSONSerialization.data(withJSONObject: seeded).write(to: url)
        let pool = FakeIPPool()
        pool.configurePersistence(fileURL: url)
        XCTAssertEqual(pool.lookupDomain(forIPv4: 0xC612_1020), "www.example.com")
        XCTAssertEqual(pool.allocate(domain: "www.example.com"), 0xC612_1020,
                       "restored domain keeps its cached FakeIP")
        XCTAssertNotEqual(pool.allocate(domain: "new.example.org"), 0xC612_1020)
    }

    // MARK: - Unmapped FakeIP fails closed

    func testBridgeRSTsUnmappedFakeIPWithoutDialing() {
        defer {
            CustomRuleEngine.shared.reset()
            FakeIPPool.shared.reset()
            FakeIPPool.shared.configure(enabled: false)
        }
        CustomRuleEngine.shared.reset()
        FakeIPPool.shared.reset()
        FakeIPPool.shared.configure(enabled: true)
        let mappedFake = FakeIPPool.shared.allocate(domain: "www.example.org")
        let unmappedFake: UInt32 = 0xC612_C8C8 // 198.18.200.200, never allocated
        XCTAssertNil(FakeIPPool.shared.lookupDomain(forIPv4: unmappedFake))

        let dials = OSAllocatedUnfairLock<[String]>(initialState: [])
        let deliveredFlags = OSAllocatedUnfairLock<[UInt8]>(initialState: [])
        let deliverSem = DispatchSemaphore(value: 0)
        let bridge = LocalTCPBridge(
            tunMTU: 1280,
            openStream: { addr in
                dials.withLock { $0.append("proxy:\(addr)") }
                return FakeIPStubEndpoint()
            },
            openDirect: { addr in
                dials.withLock { $0.append("direct:\(addr)") }
                return FakeIPStubEndpoint()
            },
            openLane: { spec, addr in
                dials.withLock { $0.append("lane:\(spec):\(addr)") }
                return FakeIPStubEndpoint()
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

        func syn(dstIP: UInt32, srcPort: UInt16) -> Data {
            Self.buildTCP(srcIP: 0x0A09_002A, srcPort: srcPort, dstIP: dstIP, dstPort: 443, seq: 1000, flags: 0x02)
        }
        // Unmapped FakeIP: captured and RST even when new streams are
        // unavailable, so it can never leak toward the proxy/tunnel.
        XCTAssertTrue(bridge.interceptOutbound([syn(dstIP: unmappedFake, srcPort: 51001)], allowNewStreams: true).isEmpty)
        XCTAssertTrue(bridge.interceptOutbound([syn(dstIP: unmappedFake, srcPort: 51002)], allowNewStreams: false).isEmpty)
        // Mapped FakeIP still routes by hostname as before.
        XCTAssertTrue(bridge.interceptOutbound([syn(dstIP: mappedFake, srcPort: 51003)], allowNewStreams: true).isEmpty)
        // Regression (Build 110): the handshake ACK / payload for a
        // mapped FakeIP flow must stay captured by the bridge. If the
        // SYN did not register its flow key, these packets leaked to
        // passthrough and every domain flow died retx-exhausted.
        let handshakeAck = Self.buildTCP(
            srcIP: 0x0A09_002A, srcPort: 51003, dstIP: mappedFake,
            dstPort: 443, seq: 1001, flags: 0x10)
        XCTAssertTrue(
            bridge.interceptOutbound([handshakeAck], allowNewStreams: true).isEmpty,
            "mapped FakeIP ACK must be captured, not passthrough")
        let payload = Self.buildTCP(
            srcIP: 0x0A09_002A, srcPort: 51003, dstIP: mappedFake,
            dstPort: 443, seq: 1001, flags: 0x18)
        XCTAssertTrue(
            bridge.interceptOutbound([payload], allowNewStreams: true).isEmpty,
            "mapped FakeIP payload must be captured, not passthrough")

        let deadline = Date().addingTimeInterval(5)
        while Date() < deadline,
              deliveredFlags.withLock({ $0.filter { $0 & 0x04 != 0 }.count }) < 2
                || dials.withLock({ $0.isEmpty }) {
            _ = deliverSem.wait(timeout: .now() + 0.1)
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertGreaterThanOrEqual(
            deliveredFlags.withLock { $0 }.filter { $0 & 0x04 != 0 }.count, 2,
            "both unmapped FakeIP SYNs must be RST"
        )
        XCTAssertEqual(
            dials.withLock { $0 }, ["proxy:www.example.org:443"],
            "only the mapped flow dials, by hostname; 198.18.x.x is never dialed"
        )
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

private final class FakeIPStubEndpoint: TCPStreamEndpoint, @unchecked Sendable {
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
