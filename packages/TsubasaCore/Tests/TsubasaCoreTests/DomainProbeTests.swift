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

    // MARK: - CDN / scheduling cache-key normalization

    func testCDNCacheKeyNormalization() {
        // Plain subdomains keep the whole-site key.
        XCTAssertEqual(DomainProbeCacheKey.of("www.example.com"), "example.com")
        XCTAssertEqual(DomainProbeCacheKey.of("api.example.com"), "example.com")
        XCTAssertEqual(DomainProbeCacheKey.of("deep.sub.example.com"), "example.com")
        XCTAssertEqual(DomainProbeCacheKey.of("my-account.example.com"), "example.com")
        XCTAssertEqual(DomainProbeCacheKey.of("example.com"), "example.com")

        // CDN marker: rotating node labels left of the marker drop out.
        XCTAssertEqual(DomainProbeCacheKey.of("node1.cdn.example.com"), "example.com#cdn")
        XCTAssertEqual(DomainProbeCacheKey.of("node99.cdn.example.com"), "example.com#cdn")
        XCTAssertEqual(DomainProbeCacheKey.of("cdn.example.com"), "example.com#cdn")
        XCTAssertEqual(DomainProbeCacheKey.of("cdn123.example.com"), "example.com#cdn")
        XCTAssertEqual(DomainProbeCacheKey.of("x.cdn.sz.example.com"), "example.com#cdn.sz")
        XCTAssertEqual(DomainProbeCacheKey.of("vod.example.com"), "example.com#vod")
        XCTAssertEqual(DomainProbeCacheKey.of("edge01.example.com"), "example.com#edge")
        XCTAssertEqual(DomainProbeCacheKey.of("static.example.com"), "example.com#static")

        // Region pools stay apart; node numbers normalize away.
        XCTAssertEqual(DomainProbeCacheKey.of("sz-cdn-01.example.com"), "example.com#sz-cdn")
        XCTAssertEqual(DomainProbeCacheKey.of("sz-cdn-02.example.com"), "example.com#sz-cdn")
        XCTAssertEqual(DomainProbeCacheKey.of("bj-cdn-01.example.com"), "example.com#bj-cdn")

        // Distinct CDN services under one registrable domain stay apart.
        XCTAssertEqual(DomainProbeCacheKey.of("tcdn.qq.com"), "qq.com#tcdn")
        XCTAssertEqual(DomainProbeCacheKey.of("a.cdn.qq.com"), "qq.com#cdn")

        // Scheduling labels: digit runs strip, region / pool tokens remain.
        XCTAssertEqual(
            DomainProbeCacheKey.of("upos-sz-mirror08c.bilivideo.com"),
            "bilivideo.com#upos-sz-mirrorc"
        )
        XCTAssertEqual(
            DomainProbeCacheKey.of("upos-sz-mirror09c.bilivideo.com"),
            "bilivideo.com#upos-sz-mirrorc"
        )
        XCTAssertEqual(
            DomainProbeCacheKey.of("upos-hk-mirrorcos.bilivideo.com"),
            "bilivideo.com#upos-hk-mirrorcos"
        )
        XCTAssertEqual(DomainProbeCacheKey.of("v3-web.douyinvod.com"), "douyinvod.com#v-web")
        XCTAssertEqual(DomainProbeCacheKey.of("v26-web.douyinvod.com"), "douyinvod.com#v-web")
        XCTAssertEqual(
            DomainProbeCacheKey.of("cn-gdfs-ct-01-01.bilivideo.com"),
            "bilivideo.com#cn-gdfs-ct"
        )
        XCTAssertEqual(
            DomainProbeCacheKey.of("cn-gdfs-ct-02-03.bilivideo.com"),
            "bilivideo.com#cn-gdfs-ct"
        )

        // Hash-like rotating labels share one node bucket per site.
        XCTAssertEqual(DomainProbeCacheKey.of("a7f3c9e1b2d4.example.com"), "example.com#node")
        XCTAssertEqual(DomainProbeCacheKey.of("f00dbabe1234.example.com"), "example.com#node")

        // Registrable domain stays pure; the key adds the CDN identifier.
        XCTAssertEqual(RegistrableDomain.of("node1.cdn.example.com"), "example.com")
        XCTAssertEqual(
            DomainProbeCacheKey.registrableDomain(ofKey: "example.com#cdn"), "example.com"
        )
        XCTAssertEqual(DomainProbeCacheKey.registrableDomain(ofKey: "example.com"), "example.com")
    }

    func testSharedCDNSuffixRegistrableDomain() {
        // Customer label left of a shared CDN suffix is the registrable
        // domain; unrelated customers must not merge into one verdict.
        XCTAssertEqual(RegistrableDomain.of("cust-a.akamaized.net"), "cust-a.akamaized.net")
        XCTAssertEqual(RegistrableDomain.of("node.cust-a.akamaized.net"), "cust-a.akamaized.net")
        XCTAssertEqual(RegistrableDomain.of("cust-b.fastly.net"), "cust-b.fastly.net")
        XCTAssertNil(RegistrableDomain.of("akamaized.net"))

        // Longest suffix match: `cdn.dnsv1.com` / `global.fastly.net` win
        // over the two-label suffix.
        XCTAssertEqual(RegistrableDomain.of("cust.cdn.dnsv1.com"), "cust.cdn.dnsv1.com")
        XCTAssertEqual(RegistrableDomain.of("other.dnsv1.com"), "other.dnsv1.com")
        XCTAssertNil(RegistrableDomain.of("cdn.dnsv1.com"))
        XCTAssertEqual(RegistrableDomain.of("cust.global.fastly.net"), "cust.global.fastly.net")
        XCTAssertNil(RegistrableDomain.of("global.fastly.net"))

        // Subdomains of one customer still share its key.
        XCTAssertEqual(
            DomainProbeCacheKey.of("node1.cust-a.akamaized.net"), "cust-a.akamaized.net"
        )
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

    func testStoreCDNVerdictIsolatedSiteReusedAsFallback() throws {
        let clock = ClockBox(Date(timeIntervalSince1970: 1_700_000_000))
        let store = DomainProbeStore(now: { clock.now })
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("domain-probe-test-\(UUID().uuidString)")
        let file = dir.appendingPathComponent("cache.json")
        defer { try? FileManager.default.removeItem(at: dir) }
        store.configure(fileURL: file)

        // Site verdict is reused as fallback for CDN scheduling hostnames
        // of the same registrable domain until the pool itself is probed.
        store.record(
            registrableDomain: "example.com", probedHost: "www.example.com",
            verdict: .direct, ipv4s: [ip("223.5.5.5")], definitive: true
        )
        XCTAssertEqual(store.freshVerdict(forHost: "node1.cdn.example.com"), .direct)
        XCTAssertEqual(store.freshVerdict(forHost: "upos-sz-mirror08c.example.com"), .direct)

        // The CDN pool's own verdict overrides the fallback for every
        // rotating scheduling label, without touching the site verdict.
        store.record(
            registrableDomain: "example.com#cdn", probedHost: "node1.cdn.example.com",
            verdict: .proxy, ipv4s: [ip("1.1.1.1")], definitive: true
        )
        XCTAssertEqual(store.freshVerdict(forHost: "node99.cdn.example.com"), .proxy)
        XCTAssertEqual(store.freshVerdict(forHost: "www.example.com"), .direct)
        XCTAssertEqual(store.freshVerdict(forHost: "api.example.com"), .direct)

        // CDN keys persist like site keys.
        store.flush()
        let restored = DomainProbeStore(now: { clock.now })
        restored.configure(fileURL: file)
        XCTAssertEqual(restored.freshVerdict(forHost: "node7.cdn.example.com"), .proxy)
        XCTAssertEqual(restored.freshVerdict(forHost: "www.example.com"), .direct)

        // No reverse leak: a CDN-only verdict does not sort the site.
        let cdnOnly = DomainProbeStore(now: { clock.now })
        cdnOnly.record(
            registrableDomain: "example.org#cdn", probedHost: "node1.cdn.example.org",
            verdict: .direct, ipv4s: [ip("223.5.5.5")], definitive: true
        )
        XCTAssertEqual(cdnOnly.freshVerdict(forHost: "node2.cdn.example.org"), .direct)
        XCTAssertNil(cdnOnly.freshVerdict(forHost: "www.example.org"))

        // Shared-CDN customers are isolated; subdomains of one customer
        // reuse its verdict.
        let shared = DomainProbeStore(now: { clock.now })
        shared.record(
            registrableDomain: "cust-a.akamaized.net", probedHost: "cust-a.akamaized.net",
            verdict: .direct, ipv4s: [ip("223.5.5.5")], definitive: true
        )
        XCTAssertEqual(shared.freshVerdict(forHost: "node.cust-a.akamaized.net"), .direct)
        XCTAssertNil(shared.freshVerdict(forHost: "cust-b.akamaized.net"))
        XCTAssertNil(shared.freshVerdict(forHost: "node.cust-b.akamaized.net"))
    }

    func testStoreFailureShortCacheScopedToKey() {
        let clock = ClockBox(Date(timeIntervalSince1970: 1_700_000_000))
        let store = DomainProbeStore(now: { clock.now })

        store.record(
            registrableDomain: "example.com#cdn", probedHost: "node1.cdn.example.com",
            verdict: .proxy, ipv4s: [], definitive: false
        )
        // Failure pins only its own pool, briefly; the site is untouched.
        XCTAssertEqual(store.freshVerdict(forHost: "node2.cdn.example.com"), .proxy)
        XCTAssertNil(store.freshVerdict(forHost: "www.example.com"))
        clock.advance(119)
        XCTAssertEqual(store.freshVerdict(forHost: "node2.cdn.example.com"), .proxy)
        clock.advance(2)
        XCTAssertNil(store.freshVerdict(forHost: "node2.cdn.example.com"))
    }

    // MARK: - Rule coverage

    func testUncoveredForProbe() {
        let engine = CustomRuleEngine()
        // Empty imported GEOIP-CN table -> built-in fallback table, so
        // probing still works instead of being silently disabled.
        engine.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ]))
        XCTAssertTrue(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.geoipCNCount, SplitRules.shared.cidrCount)
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.com"))
        XCTAssertTrue(engine.isGeoIPCNIPv4(ip("223.5.5.5")))
        XCTAssertFalse(engine.isGeoIPCNIPv4(ip("1.1.1.1")))

        // MATCH,proxy fallback only -> uncovered.
        engine.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        XCTAssertFalse(engine.geoipCNIsBuiltinFallback)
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

        // Resolvable GEOIP rule does NOT globally veto probing: IP rules are
        // re-checked against the real IP at connect time, so their mere
        // presence must not disable probe sorting for every domain.
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "geoip", value: "CN", action: "direct"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked
        ))
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.com"))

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

    func testUncoveredForProbeIPRulesAndNegatedGeosite() {
        let engine = CustomRuleEngine()
        let geoCN = GeositeCategoryData(
            name: "geolocation-cn", suffixes: ["baidu.com", "example.cn"]
        ).minimized().packedBase64()!
        let netflix = GeositeCategoryData(
            name: "netflix", suffixes: ["netflix.com"]
        ).minimized().packedBase64()!

        // Any IP rule (resolvable CIDR / GEOIP, any action) leaves the
        // domain probe-eligible; enforcement happens at connect time.
        for rule in [
            CustomRuleEntry(kind: "cidr", value: "203.0.113.0/24", action: "proxy"),
            CustomRuleEntry(kind: "cidr", value: "203.0.113.0/24", action: "block"),
            CustomRuleEntry(kind: "geoip", value: "GOOGLE", action: "proxy"),
            CustomRuleEntry(kind: "geoip", value: "CN", action: "direct"),
        ] {
            engine.apply(payload: CustomRulePayload(
                rules: [rule, CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
                geoipCNPackedBase64: cnPacked
            ))
            XCTAssertTrue(
                engine.isUncoveredForProbe(domain: "unknown.example.com"),
                "\(rule.kind):\(rule.value),\(rule.action) must not veto probing"
            )
        }

        // Negated geosite proxy (`geolocation-!cn,proxy`) is fallback-shaped:
        // it does not veto probing for domains outside the category, while
        // domains inside it fall through to MATCH,proxy — also eligible.
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "geosite", value: "geolocation-!cn", action: "proxy"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked,
            geositePackedBase64: ["geolocation-cn": geoCN]
        ))
        XCTAssertEqual(engine.matchDomain("unknown.example.org")?.by, "geosite:geolocation-!cn")
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.org"))
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "www.baidu.com"))

        // Negated geosite with a non-proxy action is real coverage: veto.
        for action in ["direct", "block", "lane:osaka"] {
            engine.apply(payload: CustomRulePayload(
                rules: [
                    CustomRuleEntry(kind: "geosite", value: "geolocation-!cn", action: action),
                    CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
                ],
                geoipCNPackedBase64: cnPacked,
                geositePackedBase64: ["geolocation-cn": geoCN]
            ))
            XCTAssertFalse(
                engine.isUncoveredForProbe(domain: "unknown.example.org"),
                "negated geosite \(action) must veto probing"
            )
        }

        // Positive geosite proxy is explicit category coverage: veto.
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "geosite", value: "netflix", action: "proxy"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked,
            geositePackedBase64: ["netflix": netflix]
        ))
        XCTAssertFalse(engine.isUncoveredForProbe(domain: "www.netflix.com"))
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.org"))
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

    func testProberCDNSchedulingHostsShareOneProbeAndOverrideFallback() {
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        defer { CustomRuleEngine.shared.reset() }

        let store = DomainProbeStore()
        // Site already sorted direct; the CDN pool must still be probed on
        // its own (it may sort differently) instead of inheriting forever.
        store.record(
            registrableDomain: "example.com", probedHost: "www.example.com",
            verdict: .direct, ipv4s: [ip("223.5.5.5")], definitive: true
        )
        let prober = DomainProber(store: store)
        let calls = OSAllocatedUnfairLock(initialState: 0)
        let gate = DispatchSemaphore(value: 0)
        let token = prober.register { _ in
            calls.withLock { $0 += 1 }
            _ = gate.wait(timeout: .now() + 5)
            return DomainProbeAnswer(rcode: 0, ipv4s: [self.ip("1.1.1.1")])
        }
        defer { prober.unregister(token: token) }

        XCTAssertTrue(prober.kickIfNeeded(host: "node1.cdn.example.com"))
        // Rotating scheduling labels of the same pool deduplicate.
        XCTAssertFalse(prober.kickIfNeeded(host: "node99.cdn.example.com"))
        // Fresh site verdict suppresses re-probing the site itself.
        XCTAssertFalse(prober.kickIfNeeded(host: "www.example.com"))
        gate.signal()

        let deadline = Date().addingTimeInterval(5)
        while store.freshEntry(forCacheKey: "example.com#cdn") == nil, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(store.freshVerdict(forHost: "node2.cdn.example.com"), .proxy)
        XCTAssertEqual(store.freshVerdict(forHost: "www.example.com"), .direct)
        XCTAssertEqual(calls.withLock { $0 }, 1)
        XCTAssertFalse(prober.kickIfNeeded(host: "node3.cdn.example.com"))
    }

    func testProberFailureShortCacheThenReprobe() {
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        defer { CustomRuleEngine.shared.reset() }

        let clock = ClockBox(Date(timeIntervalSince1970: 1_700_000_000))
        let store = DomainProbeStore(now: { clock.now })
        let prober = DomainProber(store: store)
        let calls = OSAllocatedUnfairLock(initialState: 0)
        let token = prober.register { _ in
            calls.withLock { $0 += 1 }
            return nil // timeout / failure
        }
        defer { prober.unregister(token: token) }

        XCTAssertTrue(prober.kickIfNeeded(host: "node1.cdn.example.org"))
        var deadline = Date().addingTimeInterval(5)
        while store.freshVerdict(forHost: "node1.cdn.example.org") == nil, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(store.freshVerdict(forHost: "node2.cdn.example.org"), .proxy)
        XCTAssertNil(store.freshVerdict(forHost: "www.example.org"))
        // Short negative cache suppresses hammering the same pool…
        XCTAssertFalse(prober.kickIfNeeded(host: "node2.cdn.example.org"))
        XCTAssertEqual(calls.withLock { $0 }, 1)

        // …but only briefly: after expiry the next connection re-probes.
        clock.advance(DomainProbeStore.negativeTTL + 1)
        XCTAssertNil(store.freshVerdict(forHost: "node2.cdn.example.org"))
        XCTAssertTrue(prober.kickIfNeeded(host: "node2.cdn.example.org"))
        deadline = Date().addingTimeInterval(5)
        while calls.withLock({ $0 }) < 2, Date() < deadline {
            Thread.sleep(forTimeInterval: 0.01)
        }
        XCTAssertEqual(calls.withLock { $0 }, 2)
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

    // MARK: - AliDNS DoH request / HTTP response parsing (pure, no network)

    func testDoHRequestFormat() {
        XCTAssertEqual(PacketDNSInterceptor.probeDoHHost, "dns.alidns.com")
        XCTAssertEqual(PacketDNSInterceptor.probeDoHBootstrapIPs, ["223.5.5.5", "223.6.6.6"])
        let query = Data([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        let req = PacketDNSInterceptor.buildDoHRequest(query: query)
        let head = "POST /dns-query HTTP/1.1\r\n"
            + "Host: dns.alidns.com\r\n"
            + "Content-Type: application/dns-message\r\n"
            + "Accept: application/dns-message\r\n"
            + "Content-Length: \(query.count)\r\n"
            + "Connection: close\r\n\r\n"
        XCTAssertEqual(req, Data(head.utf8) + query)
    }

    func testDoHResponseContentLength() {
        let body = Data([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
            + "Content-Length: \(body.count)\r\n\r\n"
        let full = Data(head.utf8) + body
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(full), .complete(body))
        // Extra bytes past Content-Length are ignored.
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(full + Data([0xFF, 0xFF])),
            .complete(body)
        )
        // Truncated body: incomplete while streaming, invalid at EOF.
        let truncated = full.dropLast(3)
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(Data(truncated)), .incomplete)
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(Data(truncated), endOfStream: true),
            .invalid
        )
        // Header names are case-insensitive; media-type parameters tolerated.
        let lower = "HTTP/1.1 200 OK\r\ncontent-type: Application/DNS-Message; charset=binary\r\n"
            + "content-length: \(body.count)\r\n\r\n"
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(Data(lower.utf8) + body),
            .complete(body)
        )
        // Bad Content-Length values.
        for bad in ["-1", "99999999", "abc"] {
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: \(bad)\r\n\r\n"
            XCTAssertEqual(
                PacketDNSInterceptor.parseDoHHTTPResponse(Data(resp.utf8) + body),
                .invalid, bad
            )
        }
    }

    func testDoHResponseChunked() {
        let body = Data([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
        let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
            + "Transfer-Encoding: chunked\r\n\r\n"
        // Two chunks (one with an extension) + terminal chunk + trailer.
        var wire = Data(head.utf8)
        wire += Data("5\r\n".utf8) + body.prefix(5) + Data("\r\n".utf8)
        wire += Data("7;ext=1\r\n".utf8) + body.suffix(7) + Data("\r\n".utf8)
        wire += Data("0\r\nX-Trailer: 1\r\n\r\n".utf8)
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(wire), .complete(body))
        // Uppercase hex size and no trailers.
        var wire2 = Data(head.utf8)
        wire2 += Data("C\r\n".utf8) + body + Data("\r\n0\r\n\r\n".utf8)
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(wire2), .complete(body))
        // Stream closing right after the terminal chunk is tolerated.
        var wire3 = Data(head.utf8)
        wire3 += Data("C\r\n".utf8) + body + Data("\r\n0\r\n".utf8)
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(wire3), .incomplete)
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(wire3, endOfStream: true),
            .complete(body)
        )
        // Cut mid-chunk: incomplete while streaming, invalid at EOF.
        let cut = Data(head.utf8) + Data("C\r\n".utf8) + body.prefix(5)
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(cut), .incomplete)
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(cut, endOfStream: true),
            .invalid
        )
        // Malformed chunk size / missing CRLF after chunk data.
        let badSize = Data(head.utf8) + Data("zz\r\nhello\r\n0\r\n\r\n".utf8)
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(badSize), .invalid)
        var badCRLF = Data(head.utf8)
        badCRLF += Data("5\r\n".utf8) + body.prefix(5) + Data("XX0\r\n\r\n".utf8)
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(badCRLF), .invalid)
    }

    func testDoHResponseErrorsAndCloseDelimited() {
        let body = Data([0x12, 0x34, 0x81, 0x80])
        // Non-200 statuses are invalid even with a well-formed body.
        for status in [301, 400, 500] {
            let resp = "HTTP/1.1 \(status) Nope\r\nContent-Type: application/dns-message\r\n"
                + "Content-Length: \(body.count)\r\n\r\n"
            XCTAssertEqual(
                PacketDNSInterceptor.parseDoHHTTPResponse(Data(resp.utf8) + body),
                .invalid, "\(status)"
            )
        }
        // Wrong content type.
        let wrongType = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            + "Content-Length: \(body.count)\r\n\r\n"
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(Data(wrongType.utf8) + body),
            .invalid
        )
        // Malformed status line / header line.
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(Data("GARBAGE\r\n\r\n".utf8)),
            .invalid
        )
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(
                Data("HTTP/1.1 200 OK\r\nNoColonHere\r\n\r\n".utf8)
            ),
            .invalid
        )
        // Headers not yet terminated.
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(Data("HTTP/1.1 200 OK\r\nContent-".utf8)),
            .incomplete
        )
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(
                Data("HTTP/1.1 200 OK\r\nContent-".utf8), endOfStream: true
            ),
            .invalid
        )
        // No Content-Length / chunked: body is close-delimited.
        let closeDelimited = Data("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\n".utf8) + body
        XCTAssertEqual(PacketDNSInterceptor.parseDoHHTTPResponse(closeDelimited), .incomplete)
        XCTAssertEqual(
            PacketDNSInterceptor.parseDoHHTTPResponse(closeDelimited, endOfStream: true),
            .complete(body)
        )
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
