import XCTest
@testable import YamabikoShared

final class SubscriptionResourcesTests: XCTestCase {
    private let sub = "https://panel.example.com/sub/abcdefgh12345678/nodes.txt"
    private let legacySub = "https://panel.example.com/abcdefgh12345678/nodes.txt"

    func testDerivedRulePackURL() {
        XCTAssertEqual(
            SubscriptionResources.derivedRulePackURL(subscriptionURL: sub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/rules.json")
        // Legacy subscription still derives the sturdy /sub/ form.
        XCTAssertEqual(
            SubscriptionResources.derivedRulePackURL(subscriptionURL: legacySub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/rules.json")
        XCTAssertNil(SubscriptionResources.derivedRulePackURL(subscriptionURL: ""))
        XCTAssertNil(SubscriptionResources.derivedRulePackURL(
            subscriptionURL: "http://panel.example.com/sub/abcdefgh12345678/nodes.txt"))
        XCTAssertNil(SubscriptionResources.derivedRulePackURL(
            subscriptionURL: "https://example.com/nodes.txt"))
    }

    func testResolveRulePackURL() {
        // Empty manual value rides along with the subscription.
        XCTAssertEqual(
            SubscriptionResources.resolveRulePackURL(manualURL: "", subscriptionURL: sub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/rules.json")
        // Stale panel token self-heals onto the current subscription token.
        XCTAssertEqual(
            SubscriptionResources.resolveRulePackURL(
                manualURL: "https://panel.example.com/sub/oldtoken99999999/rules.json",
                subscriptionURL: sub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/rules.json")
        XCTAssertEqual(
            SubscriptionResources.resolveRulePackURL(
                manualURL: "https://panel.example.com/oldtoken99999999/rules.json",
                subscriptionURL: sub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/rules.json")
        // External manual rule URL always wins.
        XCTAssertEqual(
            SubscriptionResources.resolveRulePackURL(
                manualURL: "https://rules.example.org/my.json",
                subscriptionURL: sub)?.absoluteString,
            "https://rules.example.org/my.json")
        // No subscription: manual value is used as-is.
        XCTAssertEqual(
            SubscriptionResources.resolveRulePackURL(
                manualURL: "https://rules.example.org/my.json",
                subscriptionURL: "")?.absoluteString,
            "https://rules.example.org/my.json")
        XCTAssertNil(SubscriptionResources.resolveRulePackURL(manualURL: "", subscriptionURL: ""))
    }

    func testRewrittenPanelResourceURL() {
        XCTAssertEqual(
            SubscriptionResources.rewrittenPanelResourceURL(
                URL(string: "https://panel.example.com/sub/oldtoken99999999/watermark.sgmodule")!,
                subscriptionURL: sub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/watermark.sgmodule")
        XCTAssertEqual(
            SubscriptionResources.rewrittenPanelResourceURL(
                URL(string: "https://panel.example.com/oldtoken99999999/adblock.js")!,
                subscriptionURL: sub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/adblock.js")
        // Already current: nothing to rewrite.
        XCTAssertNil(SubscriptionResources.rewrittenPanelResourceURL(
            URL(string: "https://panel.example.com/sub/abcdefgh12345678/watermark.sgmodule")!,
            subscriptionURL: sub))
        // External hosts and non-resource paths are never touched.
        XCTAssertNil(SubscriptionResources.rewrittenPanelResourceURL(
            URL(string: "https://modules.example.org/sub/oldtoken99999999/watermark.sgmodule")!,
            subscriptionURL: sub))
        XCTAssertNil(SubscriptionResources.rewrittenPanelResourceURL(
            URL(string: "https://panel.example.com/sub/oldtoken99999999/nodes.txt")!,
            subscriptionURL: sub))
        XCTAssertNil(SubscriptionResources.rewrittenPanelResourceURL(
            URL(string: "https://panel.example.com/a/b/c/watermark.sgmodule")!,
            subscriptionURL: sub))
    }

    func testGeositeFileURL() {
        XCTAssertEqual(
            SubscriptionResources.geositeFileURL(subscriptionURL: sub, category: "cn")?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/geosite/cn")
        XCTAssertEqual(
            SubscriptionResources.geositeFileURL(subscriptionURL: legacySub, category: "category-ai-!cn")?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/geosite/category-ai-!cn")
        XCTAssertNil(SubscriptionResources.geositeFileURL(subscriptionURL: sub, category: "../etc"))
        XCTAssertNil(SubscriptionResources.geositeFileURL(subscriptionURL: "", category: "cn"))
    }

    func testGeositeResolvedURL() {
        XCTAssertEqual(
            SubscriptionResources.geositeResolvedURL(subscriptionURL: sub, category: "cn")?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/geosite-resolved/cn")
        XCTAssertEqual(
            SubscriptionResources.geositeResolvedURL(subscriptionURL: legacySub, category: "category-ads-all")?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/geosite-resolved/category-ads-all")
        XCTAssertEqual(
            SubscriptionResources.geositeResolvedURL(subscriptionURL: sub, category: " CN ")?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/geosite-resolved/cn")
        XCTAssertNil(SubscriptionResources.geositeResolvedURL(subscriptionURL: sub, category: "../etc"))
        XCTAssertNil(SubscriptionResources.geositeResolvedURL(subscriptionURL: sub, category: ""))
        XCTAssertNil(SubscriptionResources.geositeResolvedURL(subscriptionURL: "", category: "cn"))
    }

    func testChinaIPURL() {
        XCTAssertEqual(
            SubscriptionResources.chinaIPURL(subscriptionURL: sub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/china-ip.txt")
        XCTAssertEqual(
            SubscriptionResources.chinaIPURL(subscriptionURL: legacySub)?.absoluteString,
            "https://panel.example.com/sub/abcdefgh12345678/china-ip.txt")
        XCTAssertNil(SubscriptionResources.chinaIPURL(subscriptionURL: ""))
        XCTAssertNil(SubscriptionResources.chinaIPURL(
            subscriptionURL: "http://panel.example.com/sub/abcdefgh12345678/nodes.txt"))
    }
}
