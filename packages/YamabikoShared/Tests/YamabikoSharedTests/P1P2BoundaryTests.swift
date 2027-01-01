import Foundation
import XCTest
@testable import YamabikoShared

/// P1/P2 boundary-audit regressions (2027-01-01, second pass):
/// subscription ID/status/tun handling, https-only upload/rule
/// URLs, share-URI losslessness, import semantics, NaN formatters,
/// log seq overflow.
final class P1P2BoundaryTests: XCTestCase {

    func testSubscriptionUniqueIDsAndTunAddrAndHeaderStatus() {
        let body = """
        tsubasa://pw@a.example.com:443#A
        tsubasa://pw@a.example.com:443#A-2
        tsubasa://pw@a.example.com:443#A
        # tun-addr=10.9.0.99/24
        # status=disabled_or_quota_exceeded
        """
        let res = SubscriptionParser.parse(body: body, statusHeader: "ok")
        XCTAssertEqual(res.nodes.count, 3)
        XCTAssertEqual(Set(res.nodes.map(\.id)).count, 3)
        XCTAssertTrue(res.nodes.allSatisfy { $0.tunAddr == "10.9.0.99/24" })
        XCTAssertEqual(res.status, "ok")
        XCTAssertFalse(res.isDenied)
    }

    func testErrorLogManualURLHttpsOnly() {
        let sub = "https://panel.example/sub/abcDEF1234567890/nodes.txt"
        let http = ErrorLogUploadResolver.resolve(
            manualURL: "http://evil.example/error-logs", subscriptionURL: sub)
        XCTAssertEqual(http?.absoluteString,
                       "https://panel.example/sub/abcDEF1234567890/error-logs")
        let loop = ErrorLogUploadResolver.resolve(
            manualURL: "http://127.0.0.1:8080/error-logs", subscriptionURL: sub)
        XCTAssertEqual(loop?.absoluteString, "http://127.0.0.1:8080/error-logs")
        // Different port is not stale.
        let otherPort = URL(string: "https://panel.example:8443/sub/oldtoken123456/error-logs")!
        let derived = ErrorLogUploadResolver.derivedURL(subscriptionURL: sub)!
        XCTAssertFalse(ErrorLogUploadResolver.isStalePanelURL(otherPort, derived: derived))
    }

    func testRulePackURLHttpsOnly() {
        let sub = "https://panel.example/sub/abcDEF1234567890/nodes.txt"
        let resolved = SubscriptionResources.resolveRulePackURL(
            manualURL: "http://evil.example/rules.json", subscriptionURL: sub)
        XCTAssertEqual(resolved?.absoluteString,
                       "https://panel.example/sub/abcDEF1234567890/rules.json")
    }

    func testShareURIRoundTripTuningFields() throws {
        var node = NodeConfig.emptyTemplate()
        node.name = "n1"
        node.server = "a.example.com:443"
        node.password = "pw"
        node.fecEnabled = false
        node.fecGen = 32
        node.tunMTU = 1400
        node.tcpInsecure = true
        node.reorder = false
        node.keepalive = "30s"
        let back = try NodeConfig.parseImport(node.shareURI)
        XCTAssertFalse(back.fecEnabled)
        XCTAssertEqual(back.fecGen, 32)
        XCTAssertEqual(back.tunMTU, 1400)
        XCTAssertTrue(back.tcpInsecure)
        XCTAssertFalse(back.reorder)
        XCTAssertEqual(back.keepalive, "30s")
    }

    func testHTTPSProxyRejectedNotDowngraded() {
        XCTAssertThrowsError(try NodeConfig.parseImport("https://user:pw@a.example.com:443#x"))
    }

    func testImportValidation() {
        XCTAssertThrowsError(try NodeConfig.parseImport(
            "tsubasa://pw@a.example.com:443?sni=bad%20host"))
        XCTAssertThrowsError(try NodeConfig.parseImport(
            "tsubasa://pw@a.example.com:443?hop=abc"))
        XCTAssertThrowsError(try NodeConfig.parseImport(
            "tsubasa://pw@a.example.com:443?tun=10.0.0.1/99"))
    }

    func testSingBoxLogicalRuleSkippedAndOutboundTokens() {
        let json = """
        {"outbounds":[{"type":"direct","tag":"direct"}],
         "route":{"rules":[
           {"type":"logical","mode":"and","rules":[{"domain":["a.com"]}],"outbound":"direct"},
           {"domain":["b.com"],"outbound":"my-direct-out"},
           {"domain":["c.com"],"outbound":"indirect-proxy"}
         ]}}
        """
        let result = ClipboardImporter.parse(json)
        let rules = result.rulePack?.rules ?? []
        XCTAssertFalse(rules.contains { $0.value == "a.com" })
        XCTAssertEqual(rules.first { $0.value == "b.com" }?.action, "direct")
        XCTAssertEqual(rules.first { $0.value == "c.com" }?.action, "proxy")
    }

    func testFormattersNaN() {
        XCTAssertEqual(Formatters.rtt(.nan), "-- ms")
        XCTAssertEqual(Formatters.speedMbps(.infinity), "0 Kbps")
        XCTAssertEqual(Formatters.niceCeiling(.nan), 0.1)
        XCTAssertEqual(Formatters.axisSpeedLabel(.nan), "0")
        let summary = ScorecardSummary.compute(samples: [
            ScorecardSample(timestamp: Date(), rttMs: .nan, minRttMs: .nan,
                            lossRatio: .nan, delivered: 10, recovered: 1),
        ])
        XCTAssertFalse(summary.hasSamples)
    }

    func testLogMergeHugeSeqJump() {
        var state = PersistedLogState()
        state.coreLines = ["old"]
        state.lastFetchedCoreSeq = 5
        let merged = LogHistory.mergeCoreSnapshot(
            state: state, snapshotLines: ["new"],
            snapshotSeq: UInt64.max, separator: "---")
        XCTAssertTrue(merged.coreLines.contains("new"))
        XCTAssertEqual(merged.lastFetchedCoreSeq, UInt64.max)
    }
}
