// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import XCTest
import os
@testable import TsubasaCore

final class UDPDirectRelayTests: XCTestCase {
    private func ip(_ s: String) -> UInt32 { SplitRules.parseIPv4HostOrder(s)! }

    private func classifier(
        unknownDirect: Bool = true,
        geoipCount: Int = 100,
        cn: Set<String> = ["223.5.5.0"],
        ruleHit: (String, String)? = nil,
        domain: String? = nil,
        orderedHit: (String, String)? = nil,
        knownDirect: Bool = false
    ) -> UDPFlowClassifier {
        let cnIPs = Set(cn.map { ip($0) })
        return UDPFlowClassifier(
            unknownDirectPreferred: unknownDirect,
            matchIPv4: { _ in ruleHit },
            isGeoIPCN: { cnIPs.contains($0 & 0xFFFF_FF00) },
            geoipCNCount: { geoipCount },
            lookupDomain: { _ in domain },
            matchOrdered: { _, _ in orderedHit },
            isKnownDirect: { _ in knownDirect }
        )
    }

    // MARK: - Classifier

    func testGeoIPCNUDPDirectEvenFineSegment() {
        // A /24-sized CN segment (finer than the old excludedRoutes ≤/22
        // subset) must still go direct via the full-table classifier.
        let d = classifier().decide(dstIP: ip("223.5.5.9"), dstPort: 3478)
        XCTAssertEqual(d, UDPFlowDecision(action: .direct, reason: "geoip-cn"))
    }

    func testExplicitProxyRuleBeatsGeoIPCN() {
        let d = classifier(ruleHit: ("proxy", "ip-cidr:223.5.5.0/24"))
            .decide(dstIP: ip("223.5.5.9"), dstPort: 3478)
        XCTAssertEqual(d.action, .proxy)
        XCTAssertEqual(d.reason, "rule:ip-cidr:223.5.5.0/24")
    }

    func testExplicitBlockAndLaneRules() {
        XCTAssertEqual(
            classifier(ruleHit: ("block", "geoip:CN")).decide(dstIP: ip("8.8.8.8"), dstPort: 443).action,
            .block
        )
        XCTAssertEqual(
            classifier(ruleHit: ("lane:osaka", "ip-cidr:8.8.8.0/24")).decide(dstIP: ip("8.8.8.8"), dstPort: 443).action,
            .proxy
        )
    }

    func testDomainRuleBeatsGeoIPAndMatchProxyFallsThrough() {
        let proxied = classifier(domain: "example.com", orderedHit: ("proxy", "domain-suffix:example.com"))
            .decide(dstIP: ip("223.5.5.9"), dstPort: 443)
        XCTAssertEqual(proxied.action, .proxy)

        // MATCH,proxy is a fallback, not a classification: CN still direct.
        let cn = classifier(domain: "unknown.example", orderedHit: ("proxy", "match"))
            .decide(dstIP: ip("223.5.5.9"), dstPort: 3478)
        XCTAssertEqual(cn, UDPFlowDecision(action: .direct, reason: "geoip-cn"))

        // MATCH,block / MATCH,direct are unambiguous and apply.
        XCTAssertEqual(
            classifier(domain: "x.example", orderedHit: ("block", "match"))
                .decide(dstIP: ip("8.8.8.8"), dstPort: 443).action,
            .block
        )
    }

    func testUnknownDirectPreferredDefaultOnAndOff() {
        let on = classifier(unknownDirect: true).decide(dstIP: ip("203.0.113.7"), dstPort: 50000)
        XCTAssertEqual(on, UDPFlowDecision(action: .direct, reason: "unknown-direct-preferred"))

        let off = classifier(unknownDirect: false).decide(dstIP: ip("203.0.113.7"), dstPort: 50000)
        XCTAssertEqual(off, UDPFlowDecision(action: .proxy, reason: "unknown-default-proxy"))
    }

    func testUnknownWithoutGeoIPDataReason() {
        let d = classifier(geoipCount: 0).decide(dstIP: ip("203.0.113.7"), dstPort: 50000)
        // P1/P2: no GEOIP table = no domestic signal, fail closed.
        XCTAssertEqual(d, UDPFlowDecision(action: .proxy, reason: "unknown-no-geoip-data"))
    }

    func testUnknownDNSNeverDirect() {
        let d = classifier().decide(dstIP: ip("203.0.113.53"), dstPort: 53)
        XCTAssertEqual(d, UDPFlowDecision(action: .proxy, reason: "unknown-dns-guard"))
        // But a CN resolver is direct.
        XCTAssertEqual(classifier().decide(dstIP: ip("223.5.5.5"), dstPort: 53).action, .direct)
    }

    func testFakeIPAndPrivatePassThrough() {
        XCTAssertEqual(classifier().decide(dstIP: ip("198.18.0.9"), dstPort: 443).action, .pass)
        XCTAssertEqual(classifier().decide(dstIP: ip("192.168.1.1"), dstPort: 443).action, .pass)
        XCTAssertEqual(classifier().decide(dstIP: ip("10.77.41.4"), dstPort: 21119).action, .pass)
    }

    func testKnownDirectIP() {
        let d = classifier(knownDirect: true).decide(dstIP: ip("203.0.113.7"), dstPort: 443)
        XCTAssertEqual(d, UDPFlowDecision(action: .direct, reason: "known-direct"))
    }

    // MARK: - Log limiter

    func testLogLimiterPerKeyAndGlobalCap() {
        let limiter = UDPDecisionLogLimiter(windowSeconds: 60, maxPerWindow: 2)
        let k1 = UDPDecisionLogLimiter.Key(dstIP: ip("223.5.5.5"), dstPort: 3478, action: .direct)
        let k2 = UDPDecisionLogLimiter.Key(dstIP: ip("223.5.5.6"), dstPort: 3478, action: .direct)
        let k3 = UDPDecisionLogLimiter.Key(dstIP: ip("223.5.5.7"), dstPort: 3478, action: .direct)

        XCTAssertTrue(limiter.shouldLog(key: k1, now: 0).emit)
        // Same flow again inside the window: suppressed.
        XCTAssertFalse(limiter.shouldLog(key: k1, now: 1).emit)
        XCTAssertTrue(limiter.shouldLog(key: k2, now: 2).emit)
        // Global cap reached.
        XCTAssertFalse(limiter.shouldLog(key: k3, now: 3).emit)
        // Next window: emits again and reports the suppressed count.
        let rolled = limiter.shouldLog(key: k1, now: 61)
        XCTAssertTrue(rolled.emit)
        XCTAssertEqual(rolled.suppressedSummary, 2)
    }

    // MARK: - Excluded-route planner

    func testPlannerMergesSiblingsExactly() {
        let merged = GeoIPExcludedRoutePlanner.mergeExact([
            IPv4CIDR(network: ip("223.5.4.0"), prefixLen: 23),
            IPv4CIDR(network: ip("223.5.6.0"), prefixLen: 23),
            IPv4CIDR(network: ip("223.5.5.0"), prefixLen: 24), // contained
            IPv4CIDR(network: ip("1.0.0.0"), prefixLen: 24),
        ])
        XCTAssertEqual(merged.map(\.cidrString), ["1.0.0.0/24", "223.5.4.0/22"])
    }

    func testPlannerDoesNotWidenCoverage() {
        // Non-sibling neighbours must not fuse into a wider block.
        let merged = GeoIPExcludedRoutePlanner.mergeExact([
            IPv4CIDR(network: ip("223.5.5.0"), prefixLen: 24),
            IPv4CIDR(network: ip("223.5.6.0"), prefixLen: 24),
        ])
        XCTAssertEqual(merged.count, 2)
    }

    func testPlannerBudgetLargestFirstAndCoverage() {
        var cidrs: [IPv4CIDR] = [IPv4CIDR(network: ip("1.0.0.0"), prefixLen: 16)]
        for i in 0..<10 {
            cidrs.append(IPv4CIDR(network: ip("223.\(i).0.0"), prefixLen: 24))
        }
        let sel = GeoIPExcludedRoutePlanner.select(cidrs: cidrs, budget: 3)
        XCTAssertEqual(sel.routes.count, 3)
        XCTAssertEqual(sel.routes.first?.cidrString, "1.0.0.0/16")
        XCTAssertEqual(sel.inputCount, 11)
        XCTAssertEqual(sel.coveredAddresses, 65536 + 512)
        XCTAssertEqual(sel.totalAddresses, 65536 + 2560)
    }

    func testPlannerZeroBudget() {
        let sel = GeoIPExcludedRoutePlanner.select(
            cidrs: [IPv4CIDR(network: ip("1.0.0.0"), prefixLen: 16)], budget: 0
        )
        XCTAssertTrue(sel.routes.isEmpty)
        XCTAssertEqual(sel.totalAddresses, 65536)
    }

    // MARK: - Relay intercept + loopback round trip

    func testRelayInterceptConsumesDirectAndBlockKeepsProxy() {
        let logs = OSAllocatedUnfairLock(initialState: [String]())
        let relay = DirectUDPRelay(
            classifier: classifier(),
            bindSocket: { _ in },
            deliverToTUN: { _ in },
            logger: { msg in logs.withLock { $0.append(msg) } }
        )
        defer { relay.stop() }
        let cnPkt = PacketDNSInterceptor.buildIPv4UDP(
            srcIP: ip("10.9.0.42"), srcPort: 50000,
            dstIP: ip("223.5.5.9"), dstPort: 3478, payload: Data([1, 2, 3])
        )
        let unknownPkt = PacketDNSInterceptor.buildIPv4UDP(
            srcIP: ip("10.9.0.42"), srcPort: 50001,
            dstIP: ip("203.0.113.7"), dstPort: 50000, payload: Data([4])
        )
        // Unknown-direct preferred on: both consumed, decision logged.
        XCTAssertTrue(relay.intercept([cnPkt, unknownPkt]).isEmpty)
        let lines = logs.withLock { $0 }
        XCTAssertTrue(lines.contains { $0.contains("223.5.5.9:3478 direct (geoip-cn)") }, "\(lines)")
        XCTAssertTrue(lines.contains { $0.contains("203.0.113.7:50000 direct (unknown-direct-preferred)") }, "\(lines)")

        // Toggle off: unknown stays for the tunnel.
        let relayOff = DirectUDPRelay(
            classifier: classifier(unknownDirect: false),
            bindSocket: { _ in }, deliverToTUN: { _ in }, logger: { _ in }
        )
        defer { relayOff.stop() }
        XCTAssertEqual(relayOff.intercept([unknownPkt]), [unknownPkt])
        XCTAssertTrue(relayOff.intercept([cnPkt]).isEmpty)
    }

    func testRelayLoopbackRoundTrip() throws {
        // Echo server on 127.0.0.1; classify it direct via explicit rule
        // (private destinations normally pass through untouched).
        let serverFD = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        XCTAssertGreaterThanOrEqual(serverFD, 0)
        defer { Darwin.close(serverFD) }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr = in_addr(s_addr: ip("127.0.0.1").bigEndian)
        let bindRC = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(serverFD, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindRC, 0)
        var bound = sockaddr_in()
        var boundLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &bound) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.getsockname(serverFD, $0, &boundLen)
            }
        }
        let serverPort = UInt16(bigEndian: bound.sin_port)
        XCTAssertGreaterThan(serverPort, 0)

        let echo = Thread {
            var buf = [UInt8](repeating: 0, count: 2048)
            var from = sockaddr_in()
            var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.recvfrom(serverFD, &buf, buf.count, 0, $0, &fromLen)
                }
            }
            if n > 0 {
                _ = withUnsafePointer(to: &from) {
                    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                        Darwin.sendto(serverFD, buf, n, 0, $0, fromLen)
                    }
                }
            }
        }
        echo.start()

        let delivered = OSAllocatedUnfairLock(initialState: [Data]())
        let relay = DirectUDPRelay(
            classifier: classifier(ruleHit: ("direct", "ip-cidr:127.0.0.0/8")),
            bindSocket: { _ in },
            deliverToTUN: { pkts in delivered.withLock { $0.append(contentsOf: pkts) } },
            logger: { _ in }
        )
        defer { relay.stop() }
        let pkt = PacketDNSInterceptor.buildIPv4UDP(
            srcIP: ip("10.9.0.42"), srcPort: 50000,
            dstIP: ip("127.0.0.1"), dstPort: serverPort, payload: Data("ping".utf8)
        )
        XCTAssertTrue(relay.intercept([pkt]).isEmpty)
        let deadline = Date().addingTimeInterval(3)
        while delivered.withLock({ $0 }).isEmpty, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        let replies = delivered.withLock { $0 }
        XCTAssertEqual(replies.count, 1)
        let reply = try XCTUnwrap(replies.first)
        let parsed = try XCTUnwrap(MeshUDPBridge.parseUDP(reply))
        XCTAssertEqual(parsed.key.srcIP, ip("127.0.0.1"))
        XCTAssertEqual(parsed.key.srcPort, serverPort)
        XCTAssertEqual(parsed.key.dstIP, ip("10.9.0.42"))
        XCTAssertEqual(parsed.key.dstPort, 50000)
        XCTAssertEqual(parsed.payload, Data("ping".utf8))
    }

    // MARK: - Config defaults

    func testTunnelConfigUDPUnknownDirectDefaultsOff() throws {
        let old = #"{"server":"198.51.100.1:443","psk_hex":"00","routing_policy":"rule"}"#
        let decoded = try JSONDecoder().decode(TunnelConfig.self, from: Data(old.utf8))
        XCTAssertFalse(decoded.udpUnknownDirectPreferred)

        var cfg = TunnelConfig(server: "198.51.100.1:443", pskHex: "00")
        XCTAssertFalse(cfg.udpUnknownDirectPreferred)
        cfg.udpUnknownDirectPreferred = true
        let back = try JSONDecoder().decode(
            TunnelConfig.self, from: JSONEncoder().encode(cfg)
        )
        XCTAssertTrue(back.udpUnknownDirectPreferred)
    }
}
