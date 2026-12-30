import Foundation
import os
import XCTest
@testable import TsubasaCore

final class DomainProbeTests: XCTestCase {
    private final class ClockBox: @unchecked Sendable {
        private let lock = NSLock()
        private var value: Date
        init(_ v: Date) { value = v }
        var now: Date { lock.lock(); defer { lock.unlock() }; return value }
        func set(_ v: Date) { lock.lock(); value = v; lock.unlock() }
        func advance(_ seconds: TimeInterval) { set(now.addingTimeInterval(seconds)) }
    }

    private var cnPacked: String {
        SplitRules.parseAndPackImportedCIDRs("223.5.5.0/24\n119.29.29.0/24\n")!.packedBase64
    }

    private func ip(_ s: String) -> UInt32 { SplitRules.parseIPv4HostOrder(s)! }

    // MARK: - Registrable domain

    func testRegistrableDomain() {
        XCTAssertEqual(RegistrableDomain.of("www.example.com"), "example.com")
        XCTAssertEqual(RegistrableDomain.of("a.b.c.example.com"), "example.com")
        XCTAssertEqual(RegistrableDomain.of("example.com"), "example.com")
        XCTAssertEqual(RegistrableDomain.of("WWW.Example.COM."), "example.com")
        XCTAssertEqual(RegistrableDomain.of("www.example.com.cn"), "example.com.cn")
        XCTAssertEqual(RegistrableDomain.of("a.b.example.co.uk"), "example.co.uk")
        XCTAssertEqual(RegistrableDomain.of("user.github.io"), "user.github.io")
        XCTAssertNil(RegistrableDomain.of("com.cn"))
        XCTAssertNil(RegistrableDomain.of("localhost"))
        XCTAssertNil(RegistrableDomain.of("printer.local"))
        XCTAssertNil(RegistrableDomain.of("223.5.5.5"))
        XCTAssertNil(RegistrableDomain.of("1.2.3.999"))
        XCTAssertNil(RegistrableDomain.of(""))
        XCTAssertNil(RegistrableDomain.of("bad..example.com"))
    }

    // MARK: - Classifier: only all-CN complete answers sort direct

    func testClassifier() {
        let isCN: (UInt32) -> Bool = { $0 == self.ip("223.5.5.5") || $0 == self.ip("119.29.29.29") }
        var r = DomainProbeClassifier.classify(
            answer: DomainProbeAnswer(rcode: 0, ipv4s: [ip("223.5.5.5"), ip("119.29.29.29")]),
            isGeoIPCN: isCN
        )
        XCTAssertEqual(r.verdict, .direct)
        XCTAssertTrue(r.definitive)

        // Mixed CN + non-CN -> proxy (definitive)
        r = DomainProbeClassifier.classify(
            answer: DomainProbeAnswer(rcode: 0, ipv4s: [ip("223.5.5.5"), ip("1.1.1.1")]),
            isGeoIPCN: isCN
        )
        XCTAssertEqual(r.verdict, .proxy)
        XCTAssertTrue(r.definitive)

        // Failure / timeout / NXDOMAIN / empty / truncated -> proxy, not definitive
        for ans in [
            nil,
            DomainProbeAnswer(rcode: 3, ipv4s: []),
            DomainProbeAnswer(rcode: 0, ipv4s: []),
            DomainProbeAnswer(rcode: 2, ipv4s: [ip("223.5.5.5")]),
            DomainProbeAnswer(rcode: 0, ipv4s: [ip("223.5.5.5")], truncated: true),
        ] as [DomainProbeAnswer?] {
            r = DomainProbeClassifier.classify(answer: ans, isGeoIPCN: isCN)
            XCTAssertEqual(r.verdict, .proxy)
            XCTAssertFalse(r.definitive)
        }
    }

    // MARK: - Store: whole-site 6h cache + persistence

    func testStoreWholeSiteTTLAndPersistence() throws {
        let clock = ClockBox(Date(timeIntervalSince1970: 1_700_000_000))
        let store = DomainProbeStore(now: { clock.now })
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("domain-probe-test-\(UUID().uuidString)")
        let file = dir.appendingPathComponent("cache.json")
        defer { try? FileManager.default.removeItem(at: dir) }
        store.configure(fileURL: file)

        store.record(
            registrableDomain: "example.com", probedHost: "www.example.com",
            verdict: .direct, ipv4s: [ip("223.5.5.5")], definitive: true
        )
        // Whole site: sibling subdomains share the verdict.
        XCTAssertEqual(store.freshVerdict(forHost: "api.example.com"), .direct)
        XCTAssertEqual(store.freshVerdict(forHost: "deep.sub.example.com"), .direct)
        XCTAssertNil(store.freshVerdict(forHost: "example.org"))

        // Still fresh just before 6h, expired just after.
        clock.advance(6 * 3600 - 60)
        XCTAssertEqual(store.freshVerdict(forHost: "www.example.com"), .direct)
        clock.advance(120)
        XCTAssertNil(store.freshVerdict(forHost: "www.example.com"))

        // Persistence round-trip into a fresh store.
        clock.set(Date(timeIntervalSince1970: 1_700_000_000))
        store.record(
            registrableDomain: "example.net", probedHost: "www.example.net",
            verdict: .proxy, ipv4s: [ip("1.1.1.1")], definitive: true
        )
        store.flush()
        let restored = DomainProbeStore(now: { clock.now })
        restored.configure(fileURL: file)
        XCTAssertEqual(restored.freshVerdict(forHost: "cdn.example.net"), .proxy)

        // Seed snapshot merge (providerConfiguration path).
        let seed = store.snapshotData()
        XCTAssertNotNil(seed)
        let seeded = DomainProbeStore(now: { clock.now })
        seeded.configure(fileURL: nil, seedData: seed)
        XCTAssertEqual(seeded.freshVerdict(forHost: "www.example.net"), .proxy)

        // Expired entries are pruned on load.
        clock.advance(7 * 3600)
        let stale = DomainProbeStore(now: { clock.now })
        stale.configure(fileURL: file)
        XCTAssertNil(stale.freshVerdict(forHost: "www.example.net"))
    }

    func testStoreNegativeCacheIsShortAndNotPersisted() throws {
        let clock = ClockBox(Date(timeIntervalSince1970: 1_700_000_000))
        let store = DomainProbeStore(now: { clock.now })
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("domain-probe-test-\(UUID().uuidString)")
        let file = dir.appendingPathComponent("cache.json")
        defer { try? FileManager.default.removeItem(at: dir) }
        store.configure(fileURL: file)

        store.record(
            registrableDomain: "example.com", probedHost: "www.flaky.example.com",
            verdict: .proxy, ipv4s: [], definitive: false
        )
        XCTAssertEqual(store.freshVerdict(forHost: "www.flaky.example.com"), .proxy)
        clock.advance(11 * 60)
        XCTAssertNil(store.freshVerdict(forHost: "www.flaky.example.com"))

        store.flush()
        let restored = DomainProbeStore(now: { clock.now })
        restored.configure(fileURL: file)
        XCTAssertNil(restored.freshVerdict(forHost: "www.flaky.example.com"))
    }

    // MARK: - Rule coverage

    func testUncoveredForProbe() {
        let engine = CustomRuleEngine()
        // No GEOIP-CN table -> never probe.
        engine.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ]))
        XCTAssertFalse(engine.isUncoveredForProbe(domain: "unknown.example.com"))

        // MATCH,proxy fallback only -> uncovered.
        engine.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.com"))
        XCTAssertTrue(engine.isGeoIPCNIPv4(ip("223.5.5.5")))
        XCTAssertFalse(engine.isGeoIPCNIPv4(ip("1.1.1.1")))
        XCTAssertFalse(engine.isGeoIPCNIPv4(ip("192.168.1.1")))

        // Domain rule covers.
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "suffix", value: "example.com", action: "proxy"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked
        ))
        XCTAssertFalse(engine.isUncoveredForProbe(domain: "www.example.com"))
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "www.other.com"))

        // Resolvable GEOIP rule covers (decided by real IP at connect time).
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "geoip", value: "CN", action: "direct"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked
        ))
        XCTAssertFalse(engine.isUncoveredForProbe(domain: "unknown.example.com"))

        // no-resolve IP rule does not cover a FakeIP domain.
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "cidr", value: "203.0.113.0/24", action: "block", noResolve: true),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked
        ))
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.com"))

        // MATCH,direct / MATCH,block are coverage, not fallback.
        for action in ["direct", "block"] {
            engine.apply(payload: CustomRulePayload(
                rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: action)],
                geoipCNPackedBase64: cnPacked
            ))
            XCTAssertFalse(engine.isUncoveredForProbe(domain: "unknown.example.com"), action)
        }

        // directCIDRs do not count as GEOIP-CN for probe sorting.
        engine.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            directCIDRs: ["198.51.100.0/24"],
            geoipCNPackedBase64: cnPacked
        ))
        XCTAssertTrue(engine.isImportedDirectIPv4(ip("198.51.100.7")))
        XCTAssertFalse(engine.isGeoIPCNIPv4(ip("198.51.100.7")))
    }

    // MARK: - Prober dedup + async verdict

    func testProberDedupAndVerdict() {
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        defer { CustomRuleEngine.shared.reset() }

        let store = DomainProbeStore()
        let prober = DomainProber(store: store)
        let calls = OSAllocatedUnfairLock(initialState: 0)
        let gate = DispatchSemaphore(value: 0)
        let token = prober.register { _ in
            calls.withLock { $0 += 1 }
            _ = gate.wait(timeout: .now() + 5)
            return DomainProbeAnswer(rcode: 0, ipv4s: [self.ip("223.5.5.5")])
        }
        defer { prober.unregister(token: token) }

        XCTAssertTrue(prober.kickIfNeeded(host: "www.example.com"))
        // Same registrable domain while in flight: deduplicated.
        XCTAssertFalse(prober.kickIfNeeded(host: "api.example.com"))
        XCTAssertFalse(prober.kickIfNeeded(host: "www.example.com"))
        gate.signal()

        let deadline = Date().addingTimeInterval(5)
        while store.freshVerdict(forHost: "cdn.example.com") == nil, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(store.freshVerdict(forHost: "cdn.example.com"), .direct)
        XCTAssertEqual(calls.withLock { $0 }, 1)
        // Fresh verdict suppresses re-probing.
        XCTAssertFalse(prober.kickIfNeeded(host: "www.example.com"))
    }

    func testProberFailureDefaultsProxy() {
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        defer { CustomRuleEngine.shared.reset() }

        let store = DomainProbeStore()
        let prober = DomainProber(store: store)
        let token = prober.register { _ in nil } // timeout / failure
        defer { prober.unregister(token: token) }

        XCTAssertTrue(prober.kickIfNeeded(host: "www.example.org"))
        let deadline = Date().addingTimeInterval(5)
        while store.freshVerdict(forHost: "www.example.org") == nil, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(store.freshVerdict(forHost: "www.example.org"), .proxy)
    }

    // MARK: - Interceptor: FakeIP answers immediately, probe runs async

    private func dnsQueryPacket(host: String, virtualDNS: UInt32) -> Data {
        var q: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
        for label in host.split(separator: ".") {
            q.append(UInt8(label.utf8.count))
            q.append(contentsOf: Array(label.utf8))
        }
        q.append(contentsOf: [0, 0, 1, 0, 1])
        return PacketDNSInterceptor.buildIPv4UDP(
            srcIP: ip("10.9.0.42"), srcPort: 53000,
            dstIP: virtualDNS, dstPort: 53,
            payload: Data(q)
        )
    }

    func testInterceptorFakeIPImmediateAndAsyncProbe() {
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            domesticDNS: ["223.5.5.5"],
            geoipCNPackedBase64: cnPacked
        ))
        DomainProbeStore.shared.reset()
        FakeIPPool.shared.reset()
        FakeIPPool.shared.configure(enabled: true)
        defer {
            CustomRuleEngine.shared.reset()
            DomainProbeStore.shared.reset()
            FakeIPPool.shared.reset()
            FakeIPPool.shared.configure(enabled: false)
        }

        let delivered = OSAllocatedUnfairLock(initialState: [Data]())
        let sentToTunnel = OSAllocatedUnfairLock(initialState: 0)
        let probeGate = DispatchSemaphore(value: 0)
        let interceptor = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            domesticDNS: ["223.5.5.5"],
            fakeIPEnabled: true,
            selectiveFakeIPForFastPath: true,
            probeQueryOverride: { _ in
                _ = probeGate.wait(timeout: .now() + 5)
                return DomainProbeAnswer(rcode: 0, ipv4s: [self.ip("223.5.5.5")])
            },
            sendToTunnel: { _ in sentToTunnel.withLock { $0 += 1 } },
            deliverToTUN: { pkts in delivered.withLock { $0.append(contentsOf: pkts) } }
        )
        defer { interceptor.stop() }
        XCTAssertTrue(interceptor.domainProbeEnabled)

        // Uncovered domain: FakeIP answer synchronously, probe still blocked.
        let pkt = dnsQueryPacket(host: "www.probe-example.com", virtualDNS: ip("10.9.0.254"))
        let passthrough = interceptor.interceptOutbound([pkt])
        XCTAssertTrue(passthrough.isEmpty)
        XCTAssertEqual(sentToTunnel.withLock { $0 }, 0)
        let answers = delivered.withLock { $0 }
        XCTAssertEqual(answers.count, 1)
        // Answer payload is a FakeIP A record.
        let dnsPayload = answers[0].suffix(from: answers[0].startIndex + 28)
        let (_, ips) = PacketDNSInterceptor.extractARecords(from: Data(dnsPayload))
        XCTAssertEqual(ips.count, 1)
        XCTAssertTrue(FakeIPPool.isFakeIP(ips[0]))
        XCTAssertNil(DomainProbeStore.shared.freshVerdict(forHost: "www.probe-example.com"))

        // Probe completes -> whole site sorted direct for subsequent connections.
        probeGate.signal()
        let deadline = Date().addingTimeInterval(5)
        while DomainProbeStore.shared.freshVerdict(forHost: "api.probe-example.com") == nil,
              Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(
            DomainProbeStore.shared.freshVerdict(forHost: "api.probe-example.com"), .direct
        )
    }

    // MARK: - Connect endpoint: probe-direct dials verified real IP, else proxy

    func testProbeDirectEndpoint() {
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        defer { CustomRuleEngine.shared.reset() }

        // Exact hostname resolves all-CN domestically -> dial real IP directly.
        let directDone = expectation(description: "probe direct dial")
        let lock = NSLock()
        var directDialed = ""
        let directEP = GeoIPRoutingEndpoint(
            domain: "www.example.com", port: 443,
            fallbackAddr: "198.18.0.10:443", flowID: 11,
            resolveIPv4: { _ in self.ip("223.5.5.5") },
            probeDirect: true,
            openStream: { _ in XCTFail("must not proxy"); throw StreamError.closed },
            openDirect: { addr in
                lock.lock(); directDialed = addr; lock.unlock()
                directDone.fulfill()
                return DirectTCPEndpoint(addr: "127.0.0.1:1")
            },
            logger: nil
        )
        wait(for: [directDone], timeout: 5)
        directEP.close()
        XCTAssertEqual(directDialed, "223.5.5.5:443")

        // Exact hostname now resolves non-CN (site moved) -> proxy by hostname.
        let proxyDone = expectation(description: "probe unverified proxy dial")
        var proxyDialed = ""
        let proxyEP = GeoIPRoutingEndpoint(
            domain: "www.example.com", port: 443,
            fallbackAddr: "198.18.0.10:443", flowID: 12,
            resolveIPv4: { _ in self.ip("1.1.1.1") },
            probeDirect: true,
            openStream: { addr in
                lock.lock(); proxyDialed = addr; lock.unlock()
                proxyDone.fulfill()
                throw StreamError.closed
            },
            openDirect: { _ in XCTFail("must not dial direct"); return DirectTCPEndpoint(addr: "127.0.0.1:1") },
            logger: nil
        )
        wait(for: [proxyDone], timeout: 5)
        proxyEP.close()
        XCTAssertEqual(proxyDialed, "www.example.com:443")

        // Domestic resolve failure at connect time -> proxy by hostname.
        let failDone = expectation(description: "probe resolve-fail proxy dial")
        var failDialed = ""
        let failEP = GeoIPRoutingEndpoint(
            domain: "www.example.com", port: 443,
            fallbackAddr: "198.18.0.10:443", flowID: 13,
            resolveIPv4: { _ in nil },
            probeDirect: true,
            openStream: { addr in
                lock.lock(); failDialed = addr; lock.unlock()
                failDone.fulfill()
                throw StreamError.closed
            },
            openDirect: { _ in XCTFail("must not dial direct"); return DirectTCPEndpoint(addr: "127.0.0.1:1") },
            logger: nil
        )
        wait(for: [failDone], timeout: 5)
        failEP.close()
        XCTAssertEqual(failDialed, "www.example.com:443")
    }

    func testInterceptorStrictPrivacyDisablesProbe() {
        let interceptor = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            strictPrivacyDNS: true,
            fakeIPEnabled: true,
            sendToTunnel: { _ in },
            deliverToTUN: { _ in }
        )
        defer { interceptor.stop() }
        XCTAssertFalse(interceptor.domainProbeEnabled)
    }
}
