import Foundation
import XCTest
@testable import TsubasaCore

final class DNSSettingsTests: XCTestCase {

    // MARK: - Preset resolution

    func testAliyunIsDefaultAndMatchesHistoricalProbe() {
        let resolved = DNSSettings.default.effectiveResolved
        XCTAssertEqual(DNSSettings.default.preset, .aliyun)
        XCTAssertEqual(resolved.probeEndpoint.host, "dns.alidns.com")
        XCTAssertEqual(resolved.probeEndpoint.path, "/dns-query")
        XCTAssertEqual(resolved.probeEndpoint.port, 443)
        XCTAssertEqual(resolved.probeEndpoint.bootstrapIPs, ["223.5.5.5", "223.6.6.6"])
        // The interceptor's built-in defaults must stay the Aliyun probe.
        XCTAssertEqual(PacketDNSInterceptor.probeDoHHost, resolved.probeEndpoint.host)
        XCTAssertEqual(PacketDNSInterceptor.probeDoHBootstrapIPs, resolved.probeEndpoint.bootstrapIPs)
        XCTAssertEqual(resolved.domesticUDPServers, ["223.5.5.5", "223.6.6.6"])
        XCTAssertNil(DNSSettings.default.validationError)
    }

    func testTencentAndCloudflarePresets() {
        let tencent = DNSSettings(preset: .tencent).effectiveResolved
        XCTAssertEqual(tencent.probeEndpoint.urlString, "https://doh.pub/dns-query")
        XCTAssertEqual(tencent.probeEndpoint.bootstrapIPs, ["119.29.29.29", "119.28.28.28"])
        XCTAssertEqual(tencent.domesticUDPServers, ["119.29.29.29", "119.28.28.28"])

        let cloudflare = DNSSettings(preset: .cloudflare).effectiveResolved
        XCTAssertEqual(cloudflare.probeEndpoint.urlString, "https://cloudflare-dns.com/dns-query")
        XCTAssertEqual(cloudflare.probeEndpoint.bootstrapIPs, ["1.1.1.1", "1.0.0.1"])
        XCTAssertEqual(cloudflare.domesticUDPServers, ["1.1.1.1", "1.0.0.1"])
        XCTAssertEqual(cloudflare.bypassIPv4s, ["1.1.1.1", "1.0.0.1"])
    }

    func testProbeKeysDifferPerPreset() {
        let keys = DNSPreset.allCases
            .filter { $0 != .custom }
            .map { DNSSettings(preset: $0).effectiveResolved.probeKey }
        XCTAssertEqual(Set(keys).count, keys.count)
    }

    // MARK: - Custom validation

    func testCustomValid() {
        let settings = DNSSettings(
            preset: .custom,
            customDoHURL: "https://dns.example.com/dns-query",
            customBootstrapIP: "203.0.113.53"
        )
        XCTAssertNil(settings.validationError)
        let resolved = settings.effectiveResolved
        XCTAssertEqual(resolved.probeEndpoint.host, "dns.example.com")
        XCTAssertEqual(resolved.probeEndpoint.bootstrapIPs, ["203.0.113.53"])
        XCTAssertEqual(resolved.domesticUDPServers, ["203.0.113.53"])
    }

    func testCustomDefaultsPathAndParsesPortQueryAndMultipleBootstrap() {
        let noPath = DNSSettings(
            preset: .custom,
            customDoHURL: "https://dns.example.com",
            customBootstrapIP: "203.0.113.53, 203.0.113.54"
        )
        XCTAssertEqual(noPath.effectiveResolved.probeEndpoint.path, "/dns-query")
        XCTAssertEqual(noPath.effectiveResolved.probeEndpoint.bootstrapIPs,
                       ["203.0.113.53", "203.0.113.54"])

        let withPort = DNSSettings(
            preset: .custom,
            customDoHURL: "https://dns.example.com:8443/custom-doh?token=abc",
            customBootstrapIP: "192.168.1.53" // private bootstrap is allowed
        )
        XCTAssertNil(withPort.validationError)
        XCTAssertEqual(withPort.effectiveResolved.probeEndpoint.port, 8443)
        XCTAssertEqual(withPort.effectiveResolved.probeEndpoint.path, "/custom-doh?token=abc")
        XCTAssertEqual(withPort.effectiveResolved.probeEndpoint.urlString,
                       "https://dns.example.com:8443/custom-doh?token=abc")
    }

    func testCustomInvalid() {
        let cases: [(url: String, bootstrap: String)] = [
            ("", "223.5.5.5"),
            ("dns.example.com/dns-query", "223.5.5.5"),          // no scheme
            ("http://dns.example.com/dns-query", "223.5.5.5"),   // not https
            ("https://user:pw@dns.example.com/dns-query", "223.5.5.5"),
            ("https://dns.example.com/dns-query#frag", "223.5.5.5"),
            ("https://localhost/dns-query", "223.5.5.5"),        // single label
            ("https://bad..example.com/dns-query", "223.5.5.5"),
            ("https://dns.example.com:99999/dns-query", "223.5.5.5"),
            ("https://dns.example.com:0/dns-query", "223.5.5.5"),
            ("https://dns.example.com/dns-query", ""),           // missing bootstrap
            ("https://dns.example.com/dns-query", "999.1.1.1"),
            ("https://dns.example.com/dns-query", "223.5.5"),    // not a full IPv4
            ("https://dns.example.com/dns-query", "0.0.0.0"),
            ("https://dns.example.com/dns-query", "224.0.0.53"), // multicast
            ("https://dns.example.com/dns-query", "2001:db8::53"), // IPv6 unsupported
            ("https://dns.example.com/dns-query", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5"),
        ]
        for (url, bootstrap) in cases {
            let settings = DNSSettings(preset: .custom, customDoHURL: url, customBootstrapIP: bootstrap)
            XCTAssertNotNil(settings.validationError, "expected invalid: \(url) / \(bootstrap)")
            XCTAssertNil(settings.resolvedIfValid, "expected unresolved: \(url) / \(bootstrap)")
            // Effective resolution never breaks DNS: falls back to Aliyun.
            XCTAssertEqual(settings.effectiveResolved.preset, .aliyun)
        }
    }

    // MARK: - Tolerant decoding / old JSON

    func testDecodeTolerant() throws {
        let empty = try JSONDecoder().decode(DNSSettings.self, from: Data("{}".utf8))
        XCTAssertEqual(empty, .default)

        let unknown = try JSONDecoder().decode(
            DNSSettings.self, from: Data(#"{"preset":"quad9"}"#.utf8))
        XCTAssertEqual(unknown.preset, .aliyun)

        let wrongType = try JSONDecoder().decode(
            DNSSettings.self,
            from: Data(#"{"preset":42,"custom_doh_url":true,"custom_bootstrap_ip":7}"#.utf8))
        XCTAssertEqual(wrongType, .default)

        let custom = try JSONDecoder().decode(
            DNSSettings.self,
            from: Data(#"{"preset":"custom","custom_doh_url":"https://dns.example.com/dns-query","custom_bootstrap_ip":"203.0.113.53"}"#.utf8))
        XCTAssertEqual(custom.preset, .custom)
        XCTAssertNil(custom.validationError)
    }

    func testTunnelConfigOldJSONDefaultsToAliyun() throws {
        // Pre-settings payload: no dns_settings key at all.
        let old = #"{"server":"198.51.100.1:443","psk_hex":"00","strict_privacy_dns":true}"#
        let cfg = try JSONDecoder().decode(TunnelConfig.self, from: Data(old.utf8))
        XCTAssertEqual(cfg.dnsSettings, .default)
        XCTAssertTrue(cfg.strictPrivacyDNS)

        // Garbage dns_settings must not fail the whole tunnel config.
        let garbage = #"{"server":"198.51.100.1:443","psk_hex":"00","dns_settings":"nope"}"#
        let cfg2 = try JSONDecoder().decode(TunnelConfig.self, from: Data(garbage.utf8))
        XCTAssertEqual(cfg2.dnsSettings, .default)
    }

    func testTunnelConfigRoundTripsDNSSettings() throws {
        var cfg = TunnelConfig(server: "198.51.100.1:443", pskHex: "00")
        cfg.dnsSettings = DNSSettings(
            preset: .custom,
            customDoHURL: "https://dns.example.com/dns-query",
            customBootstrapIP: "203.0.113.53"
        )
        let data = try JSONEncoder().encode(cfg)
        let back = try JSONDecoder().decode(TunnelConfig.self, from: data)
        XCTAssertEqual(back.dnsSettings, cfg.dnsSettings)
    }

    // MARK: - DoH request shape per endpoint

    func testBuildDoHRequestCustomEndpoint() {
        let endpoint = DNSProbeEndpoint(
            host: "dns.example.com", path: "/custom-doh", port: 8443,
            bootstrapIPs: ["203.0.113.53"]
        )
        let req = PacketDNSInterceptor.buildDoHRequest(query: Data([0x12, 0x34]), endpoint: endpoint)
        let text = String(decoding: req, as: UTF8.self)
        XCTAssertTrue(text.hasPrefix("POST /custom-doh HTTP/1.1\r\nHost: dns.example.com:8443\r\n"))

        // Default request stays byte-identical to the historical AliDNS one.
        let def = PacketDNSInterceptor.buildDoHRequest(query: Data([0x12, 0x34]))
        let defText = String(decoding: def, as: UTF8.self)
        XCTAssertTrue(defText.hasPrefix("POST /dns-query HTTP/1.1\r\nHost: dns.alidns.com\r\n"))
    }

    // MARK: - Probe verdict cache invalidation on endpoint change

    private func tempCacheFile() -> (dir: URL, file: URL) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("dns-settings-test-\(UUID().uuidString)")
        return (dir, dir.appendingPathComponent("cache.json"))
    }

    func testProbeStoreDropsVerdictsFromOtherEndpoint() {
        let (dir, file) = tempCacheFile()
        defer { try? FileManager.default.removeItem(at: dir) }
        let aliyunKey = DNSSettings.default.effectiveResolved.probeKey
        let tencentKey = DNSSettings(preset: .tencent).effectiveResolved.probeKey

        let store = DomainProbeStore()
        store.configure(fileURL: file, probeKey: aliyunKey)
        store.record(
            registrableDomain: "example.com", probedHost: "www.example.com",
            verdict: .direct, ipv4s: [], definitive: true
        )
        store.flush()
        XCTAssertEqual(store.freshVerdict(forHost: "www.example.com"), .direct)

        // Same endpoint restores; a different preset must not inherit.
        let same = DomainProbeStore()
        same.configure(fileURL: file, probeKey: aliyunKey)
        XCTAssertEqual(same.freshVerdict(forHost: "www.example.com"), .direct)

        let other = DomainProbeStore()
        other.configure(fileURL: file, probeKey: tencentKey)
        XCTAssertNil(other.freshVerdict(forHost: "www.example.com"))

        // Reconfiguring a live store to another endpoint clears in-memory.
        store.configure(fileURL: file, probeKey: tencentKey)
        XCTAssertNil(store.freshVerdict(forHost: "www.example.com"))
    }

    func testProbeStoreLegacySnapshotCountsAsAliyun() {
        let (dir, file) = tempCacheFile()
        defer { try? FileManager.default.removeItem(at: dir) }
        // Pre-settings snapshot: no probeKey field.
        let now = Date().timeIntervalSince1970
        let legacy = """
        {"version":1,"entries":[{"domain":"example.com","verdict":"direct",\
        "host":"www.example.com","ipv4s":[],"at":\(now),"exp":\(now + 3600)}]}
        """
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? Data(legacy.utf8).write(to: file)

        let aliyun = DomainProbeStore()
        aliyun.configure(fileURL: file, probeKey: DNSSettings.default.effectiveResolved.probeKey)
        XCTAssertEqual(aliyun.freshVerdict(forHost: "www.example.com"), .direct)

        let tencent = DomainProbeStore()
        tencent.configure(
            fileURL: file,
            probeKey: DNSSettings(preset: .tencent).effectiveResolved.probeKey
        )
        XCTAssertNil(tencent.freshVerdict(forHost: "www.example.com"))
    }

    func testProbeStoreClearAllPersistsEmpty() {
        let (dir, file) = tempCacheFile()
        defer { try? FileManager.default.removeItem(at: dir) }
        let key = DNSSettings.default.effectiveResolved.probeKey
        let store = DomainProbeStore()
        store.configure(fileURL: file, probeKey: key)
        store.record(
            registrableDomain: "example.com", probedHost: "www.example.com",
            verdict: .direct, ipv4s: [], definitive: true
        )
        store.flush()
        store.clearAll()
        XCTAssertNil(store.freshVerdict(forHost: "www.example.com"))
        store.flush()

        let restored = DomainProbeStore()
        restored.configure(fileURL: file, probeKey: key)
        XCTAssertNil(restored.freshVerdict(forHost: "www.example.com"))
    }

    func testProberInvalidateDropsInFlightAnswer() {
        let cnPacked = SplitRules.parseAndPackImportedCIDRs("223.5.5.0/24\n")!.packedBase64
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")],
            geoipCNPackedBase64: cnPacked
        ))
        defer { CustomRuleEngine.shared.reset() }

        let store = DomainProbeStore()
        let prober = DomainProber(store: store)
        let gate = DispatchSemaphore(value: 0)
        let entered = DispatchSemaphore(value: 0)
        let token = prober.register { _ in
            entered.signal()
            _ = gate.wait(timeout: .now() + 5)
            return DomainProbeAnswer(
                rcode: 0,
                ipv4s: [SplitRules.parseIPv4HostOrder("223.5.5.5")!]
            )
        }
        defer { prober.unregister(token: token) }

        XCTAssertTrue(prober.kickIfNeeded(host: "www.example.com"))
        XCTAssertEqual(entered.wait(timeout: .now() + 5), .success)
        // Endpoint switches mid-flight: the old answer must not be recorded.
        prober.invalidateInFlight()
        gate.signal()
        Thread.sleep(forTimeInterval: 0.3)
        XCTAssertNil(store.freshVerdict(forHost: "www.example.com"))
    }
}
