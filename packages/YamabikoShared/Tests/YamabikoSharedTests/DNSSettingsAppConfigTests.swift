import Foundation
import TsubasaCore
import XCTest
@testable import YamabikoShared

final class DNSSettingsAppConfigTests: XCTestCase {

    func testOldAppConfigJSONDefaultsToAliyun() throws {
        // Pre-settings config.json: no dns_settings key.
        let old = #"{"active_id":"n1","routing_policy":"rule","strict_privacy_dns":false}"#
        let cfg = try JSONDecoder().decode(AppConfig.self, from: Data(old.utf8))
        XCTAssertEqual(cfg.dnsSettings, .default)
        XCTAssertEqual(cfg.dnsSettings.preset, .aliyun)
    }

    func testGarbageDNSSettingsDoesNotFailAppConfig() throws {
        let garbage = #"{"dns_settings":{"preset":"nope","custom_doh_url":123}}"#
        let cfg = try JSONDecoder().decode(AppConfig.self, from: Data(garbage.utf8))
        XCTAssertEqual(cfg.dnsSettings.preset, .aliyun)
        XCTAssertEqual(cfg.dnsSettings.customDoHURL, "")
    }

    func testAppConfigRoundTripsDNSSettings() throws {
        var cfg = AppConfig()
        cfg.dnsSettings = DNSSettings(preset: .tencent)
        cfg.strictPrivacyDNS = true
        let data = try JSONEncoder().encode(cfg)
        let back = try JSONDecoder().decode(AppConfig.self, from: data)
        XCTAssertEqual(back.dnsSettings, cfg.dnsSettings)
        XCTAssertTrue(back.strictPrivacyDNS)
    }

    func testToTunnelConfigCarriesDNSSettings() {
        let node = NodeConfig(id: "n1", name: "n", server: "198.51.100.1:443", password: "secret")
        let tunnel = node.toTunnelConfig(
            pskHex: "00",
            deviceTunAddr: "10.9.0.42/24",
            strictPrivacyDNS: true,
            dnsSettings: DNSSettings(preset: .cloudflare)
        )
        XCTAssertEqual(tunnel.dnsSettings.preset, .cloudflare)
        XCTAssertTrue(tunnel.strictPrivacyDNS)

        // Default stays the historical Aliyun probe.
        let plain = node.toTunnelConfig(pskHex: "00", deviceTunAddr: "10.9.0.42/24")
        XCTAssertEqual(plain.dnsSettings, .default)
    }

    func testDirectIPv6DefaultsOffAndRoundTrips() throws {
        // Pre-toggle config.json: no direct_ipv6_enabled key.
        let old = #"{"active_id":"n1","routing_policy":"rule"}"#
        let cfg = try JSONDecoder().decode(AppConfig.self, from: Data(old.utf8))
        XCTAssertFalse(cfg.directIPv6Enabled)

        var on = AppConfig()
        on.directIPv6Enabled = true
        let back = try JSONDecoder().decode(
            AppConfig.self,
            from: JSONEncoder().encode(on)
        )
        XCTAssertTrue(back.directIPv6Enabled)

        let node = NodeConfig(id: "n1", name: "n", server: "198.51.100.1:443", password: "secret")
        let tunnel = node.toTunnelConfig(
            pskHex: "00",
            deviceTunAddr: "10.9.0.42/24",
            directIPv6Enabled: true
        )
        XCTAssertTrue(tunnel.directIPv6Enabled)
        XCTAssertFalse(
            node.toTunnelConfig(pskHex: "00", deviceTunAddr: "10.9.0.42/24").directIPv6Enabled
        )
    }
}

extension DNSSettingsAppConfigTests {
    func testGeositeDownloadDefaultsOffAndRoundTrips() throws {
        XCTAssertFalse(AppConfig().geositeDownloadEnabled)
        let legacy = try JSONDecoder().decode(AppConfig.self, from: Data("{}".utf8))
        XCTAssertFalse(legacy.geositeDownloadEnabled)
        var cfg = AppConfig()
        cfg.geositeDownloadEnabled = true
        let back = try JSONDecoder().decode(AppConfig.self, from: JSONEncoder().encode(cfg))
        XCTAssertTrue(back.geositeDownloadEnabled)
    }
}

extension DNSSettingsAppConfigTests {
    func testUDPUnknownDirectPreferredDefaultsOffAndRoundTrips() throws {
        XCTAssertFalse(AppConfig().udpUnknownDirectPreferred)
        let legacy = try JSONDecoder().decode(AppConfig.self, from: Data("{}".utf8))
        XCTAssertFalse(legacy.udpUnknownDirectPreferred)
        var cfg = AppConfig()
        cfg.udpUnknownDirectPreferred = true
        let back = try JSONDecoder().decode(AppConfig.self, from: JSONEncoder().encode(cfg))
        XCTAssertTrue(back.udpUnknownDirectPreferred)

        let node = NodeConfig(id: "n1", name: "n", server: "198.51.100.1:443", password: "secret")
        XCTAssertFalse(node.toTunnelConfig(pskHex: "00", deviceTunAddr: "10.9.0.42/24").udpUnknownDirectPreferred)
        XCTAssertFalse(node.toTunnelConfig(
            pskHex: "00", deviceTunAddr: "10.9.0.42/24", udpUnknownDirectPreferred: false
        ).udpUnknownDirectPreferred)
    }
}
