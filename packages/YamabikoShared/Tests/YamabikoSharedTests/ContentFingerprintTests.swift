import XCTest
@testable import YamabikoShared

/// Regression tests for the phantom 「订阅配置变更」 reconnect: rule /
/// module items get fresh UUIDs on every import, so content fingerprints
/// must ignore identity or every app launch tore the tunnel down.
final class ContentFingerprintTests: XCTestCase {

    private func encode<T: Encodable>(_ value: T) -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        return String(decoding: (try? encoder.encode(value)) ?? Data(), as: UTF8.self)
    }

    func testRuleFingerprintIgnoresUUID() {
        let a = RoutingRule(kind: .suffix, value: "example.com", action: "proxy")
        let b = RoutingRule(kind: .suffix, value: "example.com", action: "proxy")
        XCTAssertNotEqual(a.id, b.id)
        XCTAssertEqual(encode(a.normalizedForContentFingerprint),
                       encode(b.normalizedForContentFingerprint))
        let changed = RoutingRule(kind: .suffix, value: "example.com", action: "direct")
        XCTAssertNotEqual(encode(a.normalizedForContentFingerprint),
                          encode(changed.normalizedForContentFingerprint))
    }

    func testModuleFingerprintIgnoresNestedUUIDsAndUpdatedAt() {
        func makeModule(updatedAt: String) -> YamabikoModule {
            YamabikoModule(
                name: "adblock",
                sourceURL: "https://panel.example.com/sub/tok/adblock.sgmodule",
                rawContent: "[Rule]\nDOMAIN-SUFFIX,ads.example.com,REJECT",
                updatedAt: updatedAt,
                rules: [RoutingRule(kind: .suffix, value: "ads.example.com", action: "block")],
                mitmHostnames: ["ad.example.com"],
                rewrites: [RewriteRuleItem(pattern: "https://ad.example.com/.*")],
                scripts: [ModuleScriptItem(name: "clean", pattern: "https://ad.example.com/",
                                           scriptURL: "https://panel.example.com/clean.js")]
            )
        }
        let a = makeModule(updatedAt: "2026-12-31 22:00:00")
        let b = makeModule(updatedAt: "2026-12-31 23:00:00")
        XCTAssertNotEqual(a.id, b.id)
        XCTAssertEqual(encode(a.normalizedForContentFingerprint),
                       encode(b.normalizedForContentFingerprint))

        var changed = makeModule(updatedAt: "2026-12-31 23:00:00")
        changed.rules = [RoutingRule(kind: .suffix, value: "other.example.com", action: "block")]
        XCTAssertNotEqual(encode(a.normalizedForContentFingerprint),
                          encode(changed.normalizedForContentFingerprint))
    }

    func testNodeConnectionKeyCoversPanelPushedFields() {
        var node = NodeConfig.emptyTemplate(source: .subscription)
        node.name = "jp-aliyun"
        node.server = "203.0.113.10:16100"
        node.password = "secret"
        node.paths = 2
        var same = node
        same.id = "node-different"
        same.name = "renamed"
        XCTAssertEqual(node.connectionFingerprintKey, same.connectionFingerprintKey)

        var pathsChanged = node
        pathsChanged.paths = 4
        XCTAssertNotEqual(node.connectionFingerprintKey, pathsChanged.connectionFingerprintKey)

        var helloChanged = node
        helloChanged.hello = ""
        XCTAssertNotEqual(node.connectionFingerprintKey, helloChanged.connectionFingerprintKey)

        var portsChanged = node
        portsChanged.serverPorts = "443,8443"
        XCTAssertNotEqual(node.connectionFingerprintKey, portsChanged.connectionFingerprintKey)
    }
}
