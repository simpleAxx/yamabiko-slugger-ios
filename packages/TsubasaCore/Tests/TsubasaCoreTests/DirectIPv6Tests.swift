import Foundation
import XCTest
@testable import TsubasaCore

/// "直连支持 IPv6" opt-in: default off, AAAA only for positively
/// direct-judged domains, never in global/standalone/strict-privacy setups.
final class DirectIPv6Tests: XCTestCase {

    override func tearDown() {
        CustomRuleEngine.shared.reset()
        DomainProbeStore.shared.clearAll()
        FakeIPPool.shared.configure(enabled: false)
        super.tearDown()
    }

    private func makeInterceptor(
        directIPv6Enabled: Bool,
        directModeOnly: Bool = false,
        strictPrivacyDNS: Bool = false,
        shouldFakeIPForMitM: (@Sendable (String) -> Bool)? = nil
    ) -> PacketDNSInterceptor {
        PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            domainProbeEnabled: false,
            strictPrivacyDNS: strictPrivacyDNS,
            fakeIPEnabled: true,
            directModeOnly: directModeOnly,
            directIPv6Enabled: directIPv6Enabled,
            shouldFakeIPForMitM: shouldFakeIPForMitM,
            sendToTunnel: { _ in },
            deliverToTUN: { _ in }
        )
    }

    private func applyRules() {
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "suffix", value: "direct.example", action: "direct"),
            CustomRuleEntry(kind: "suffix", value: "proxy.example", action: "proxy"),
            CustomRuleEntry(kind: "suffix", value: "block.example", action: "block"),
            CustomRuleEntry(kind: "suffix", value: "lane.example", action: "lane:osaka"),
        ]))
    }

    func testEligibilityRequiresOptInAndDirectVerdict() {
        applyRules()

        let off = makeInterceptor(directIPv6Enabled: false)
        defer { off.stop() }
        XCTAssertFalse(off.directIPv6Enabled)
        XCTAssertFalse(off.isDirectIPv6Eligible(qname: "www.direct.example"))

        let on = makeInterceptor(directIPv6Enabled: true)
        defer { on.stop() }
        XCTAssertTrue(on.isDirectIPv6Eligible(qname: "www.direct.example"))
        XCTAssertFalse(on.isDirectIPv6Eligible(qname: "www.proxy.example"))
        XCTAssertFalse(on.isDirectIPv6Eligible(qname: "www.block.example"))
        XCTAssertFalse(on.isDirectIPv6Eligible(qname: "www.lane.example"))
        // Unknown domains are not positively direct: no AAAA, no leak.
        XCTAssertFalse(on.isDirectIPv6Eligible(qname: "www.unknown.example"))
    }

    func testDirectModeEligibleExceptBlockAndMitM() {
        applyRules()
        let on = makeInterceptor(
            directIPv6Enabled: true,
            directModeOnly: true,
            shouldFakeIPForMitM: { $0.hasSuffix("mitm.example") }
        )
        defer { on.stop() }
        XCTAssertTrue(on.isDirectIPv6Eligible(qname: "anything.example"))
        XCTAssertFalse(on.isDirectIPv6Eligible(qname: "www.block.example"))
        XCTAssertFalse(on.isDirectIPv6Eligible(qname: "www.mitm.example"))
    }

    func testStrictPrivacyDisablesDirectIPv6() {
        applyRules()
        let on = makeInterceptor(directIPv6Enabled: true, strictPrivacyDNS: true)
        defer { on.stop() }
        XCTAssertFalse(on.directIPv6Enabled)
        XCTAssertFalse(on.isDirectIPv6Eligible(qname: "www.direct.example"))
    }

    func testProbeDirectVerdictEligible() {
        applyRules()
        DomainProbeStore.shared.record(
            registrableDomain: "probed.example",
            probedHost: "www.probed.example",
            verdict: .direct,
            ipv4s: [],
            definitive: true
        )
        let on = makeInterceptor(directIPv6Enabled: true)
        defer { on.stop() }
        XCTAssertTrue(on.isDirectIPv6Eligible(qname: "www.probed.example"))
    }

    func testTunnelConfigDefaultsOffAndBypassGating() throws {
        // Old payload without the key decodes as off.
        let old = #"{"server":"198.51.100.1:443","psk_hex":"00","routing_policy":"rule"}"#
        let decoded = try JSONDecoder().decode(TunnelConfig.self, from: Data(old.utf8))
        XCTAssertFalse(decoded.directIPv6Enabled)
        XCTAssertFalse(decoded.directIPv6BypassEnabled)

        func cfg(policy: String, standalone: Bool = false) -> TunnelConfig {
            TunnelConfig(
                server: "198.51.100.1:443",
                pskHex: "00",
                routingPolicy: policy,
                directIPv6Enabled: true,
                standaloneProxy: standalone
                    ? UpstreamProxyConfig(host: "127.0.0.1", port: 1080)
                    : nil
            )
        }
        XCTAssertTrue(cfg(policy: "rule").directIPv6BypassEnabled)
        XCTAssertTrue(cfg(policy: "direct").directIPv6BypassEnabled)
        // Global mode must keep refusing IPv6 even with the toggle on.
        XCTAssertFalse(cfg(policy: "global").directIPv6BypassEnabled)
        XCTAssertFalse(cfg(policy: "rule", standalone: true).directIPv6BypassEnabled)

        // Round-trip keeps the flag.
        let data = try JSONEncoder().encode(cfg(policy: "rule"))
        let back = try JSONDecoder().decode(TunnelConfig.self, from: data)
        XCTAssertTrue(back.directIPv6Enabled)
    }
}
