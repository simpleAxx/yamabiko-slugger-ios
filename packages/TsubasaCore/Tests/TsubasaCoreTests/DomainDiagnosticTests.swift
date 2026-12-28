// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import XCTest
@testable import TsubasaCore

final class DomainDiagnosticTests: XCTestCase {
    private func engine(_ rules: [CustomRuleEntry], direct: [String] = []) -> CustomRuleEngine {
        let e = CustomRuleEngine()
        e.apply(payload: CustomRulePayload(rules: rules, directCIDRs: direct))
        return e
    }

    func testIPv4LiteralMatchesCIDRBeforeCatchAll() {
        let e = engine([
            CustomRuleEntry(kind: "cidr", value: "203.0.113.0/24", action: "proxy"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "direct"),
        ])
        let r = e.evaluate(domain: "203.0.113.42")
        XCTAssertEqual(r.verdict, "proxy")
        XCTAssertEqual(r.matchedBy, "cidr:203.0.113.0/24")
        XCTAssertEqual(e.evaluate(domain: "203.0.113.42:443").matchedBy, "cidr:203.0.113.0/24")
        XCTAssertEqual(e.evaluate(domain: "198.51.100.1").verdict, "direct")
        XCTAssertEqual(e.evaluate(domain: "198.51.100.1").matchedBy, "match (兜底)")
    }

    func testNoResolveCIDRStillMatchesLiteralIPAndImportedDirectCIDR() {
        let e = engine([
            CustomRuleEntry(kind: "ip-cidr", value: "192.0.2.0/24", action: "block", noResolve: true),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ], direct: ["198.51.100.0/24"])
        XCTAssertEqual(e.evaluate(domain: "192.0.2.8").matchedBy, "cidr:192.0.2.0/24")
        XCTAssertEqual(e.evaluate(domain: "192.0.2.8").verdict, "block")
        let direct = e.evaluate(domain: "198.51.100.8")
        XCTAssertEqual(direct.verdict, "direct")
        XCTAssertEqual(direct.matchedBy, "direct-cidr:198.51.100.0/24")
    }

    func testGeoIPAndDomainRulesRemainDistinct() {
        let e = engine([
            CustomRuleEntry(kind: "domain", value: "exact.example", action: "direct"),
            CustomRuleEntry(kind: "geoip", value: "GOOGLE", action: "proxy"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "direct"),
        ])
        XCTAssertEqual(e.evaluate(domain: "8.8.8.8").matchedBy, "geoip:google")
        XCTAssertEqual(e.evaluate(domain: "8.8.8.8").verdict, "proxy")
        XCTAssertEqual(e.evaluate(domain: "exact.example").matchedBy, "domain:exact.example")
        XCTAssertEqual(e.evaluate(domain: "exact.example").verdict, "direct")
    }

    func testObservedDomainCanUseItsResolvedAddressForIPRuleDiagnostic() {
        let e = engine([
            CustomRuleEntry(kind: "cidr", value: "203.0.113.0/24", action: "direct"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ])
        let ip = SplitRules.parseIPv4HostOrder("203.0.113.77")!
        e.recordDecision(domain: "observed.example", verdict: "proxy", by: "match", ipv4s: [ip])
        let r = e.evaluate(domain: "observed.example")
        XCTAssertEqual(r.verdict, "direct")
        XCTAssertEqual(r.matchedBy, "cidr:203.0.113.0/24")
    }
}
