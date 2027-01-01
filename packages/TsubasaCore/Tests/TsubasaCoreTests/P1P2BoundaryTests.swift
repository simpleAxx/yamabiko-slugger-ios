import Foundation
import XCTest
@testable import TsubasaCore

/// P1/P2 boundary-audit regressions (2027-01-01, second pass):
/// numeric clamps, rule MATCH/CIDR merge, MitM pattern/header
/// safety, chunked framing, hostname normalization, replay first
/// counter, obfs unknown mode, duration parsing.
final class P1P2BoundaryTests: XCTestCase {

    func testSafeNumericExtremeBounds() {
        XCTAssertEqual(SafeNumeric.int(.infinity, min: 0, max: Int.max), Int.max)
        XCTAssertEqual(SafeNumeric.int(-.infinity, min: Int.min, max: 0), Int.min)
        XCTAssertEqual(SafeNumeric.int(.nan, min: 10, max: 0, fallback: 3), 3)
        XCTAssertEqual(SafeNumeric.clamp(.nan, min: 5, max: 1, fallback: 2), 2)
        XCTAssertEqual(SafeNumeric.int64(1e30, min: 0, max: Int64.max), Int64.max)
    }

    func testMergedRangesOverlapAndAdjacency() {
        let cidrs = [
            IPv4CIDR(network: 0x0A00_0000, prefixLen: 8),
            IPv4CIDR(network: 0x0A01_0000, prefixLen: 16),
            IPv4CIDR(network: 0x0B00_0000, prefixLen: 8),
            IPv4CIDR(network: 0xC0A8_0000, prefixLen: 16),
        ]
        let merged = CustomRuleEngine.mergedRanges(cidrs)
        XCTAssertEqual(merged.count, 2)
        XCTAssertEqual(merged[0].0, 0x0A00_0000)
        XCTAssertEqual(merged[0].1, 0x0BFF_FFFF)
        XCTAssertTrue(CustomRuleEngine.mergedRanges([]).isEmpty)
    }

    func testMatchIsTerminal() {
        let payload = CustomRulePayload(rules: [
            CustomRuleEntry(kind: "match", value: "", action: "block"),
            CustomRuleEntry(kind: "domain", value: "example.com", action: "direct"),
        ])
        let engine = CustomRuleEngine()
        engine.apply(payload: payload)
        XCTAssertEqual(engine.rulesCount, 1)
        XCTAssertEqual(engine.evaluate(domain: "example.com").verdict, "block")
    }

    func testRuleValueInjectionRejected() {
        let payload = CustomRulePayload(rules: [
            CustomRuleEntry(kind: "domain", value: "a.com\nMATCH,block", action: "direct"),
            CustomRuleEntry(kind: "domain", value: "b.com", action: "direct"),
        ])
        let engine = CustomRuleEngine()
        engine.apply(payload: payload)
        XCTAssertEqual(engine.rulesCount, 1)
    }

    func testSafePatternAndHeaderSanitize() {
        XCTAssertFalse(HTTPRewriteEngine.isSafePattern("(a+)+$"))
        XCTAssertFalse(HTTPRewriteEngine.isSafePattern(String(repeating: "a", count: 2000)))
        XCTAssertTrue(HTTPRewriteEngine.isSafePattern("^https://example\\.com/.*"))
        XCTAssertEqual(HTTPRewriteEngine.sanitizedHeaderValue("ok\r\nInjected: 1"), "okInjected: 1")
        XCTAssertTrue(HTTPRewriteEngine.isValidHeaderName("X-Test"))
        XCTAssertFalse(HTTPRewriteEngine.isValidHeaderName("X Test"))
        XCTAssertFalse(HTTPRewriteEngine.isValidHeaderName("X:Test"))
    }

    func testChunkedMessageEndWalksFraming() {
        // Terminator bytes inside chunk data must not end the message.
        let body = Data("5\r\n0\r\n\r\nX\r\n0\r\n\r\n".utf8)
        XCTAssertEqual(ResponseModifierEngine.chunkedMessageEnd(body), body.count)
        XCTAssertNil(ResponseModifierEngine.chunkedMessageEnd(Data("5\r\nabc".utf8)))
        XCTAssertNil(ResponseModifierEngine.chunkedMessageEnd(Data("zz\r\nabc\r\n".utf8)))
    }

    func testHostnameNormalizeAndMatch() {
        XCTAssertEqual(HostnameMatcher.normalizeHost("Example.COM.:443"), "example.com")
        XCTAssertEqual(HostnameMatcher.normalizeHost("[::1]:8443"), "::1")
        let matcher = HostnameMatcher(patterns: ["*.example.com", "plain.org"])
        XCTAssertTrue(matcher.match("WWW.Example.com:443"))
        XCTAssertTrue(matcher.match("plain.org."))
        XCTAssertFalse(matcher.match("example.com.evil.org"))
    }

    func testReplayFirstCounterCeiling() {
        var window = ReplayWindow()
        XCTAssertEqual(window.admit(UInt64.max), .tooOld)
        XCTAssertFalse(window.isInitialized)
        XCTAssertEqual(window.admit(7), .accepted)
        XCTAssertEqual(window.admit(7), .duplicate)
        XCTAssertEqual(window.admit(8), .accepted)
    }

    func testObfsUnknownModeDoesNotDowngrade() {
        XCTAssertEqual(ObfsMode(fromWireName: "bogus"), .quic)
        XCTAssertEqual(ObfsMode(fromWireName: "none"), .plain)
        XCTAssertEqual(ObfsMode.resolve(prefix: "bogus", isFakeTCP: false), .quic)
        XCTAssertEqual(ObfsMode.resolve(prefix: "", isFakeTCP: false), .plain)
    }

    func testParseDurationClamps() {
        XCTAssertEqual(ConfigParsers.parseDurationSeconds("-5s", defaultSeconds: 15), 15)
        XCTAssertEqual(ConfigParsers.parseDurationSeconds("inf", defaultSeconds: 15), 15)
        XCTAssertEqual(ConfigParsers.parseDurationSeconds("nan", defaultSeconds: 15), 15)
        XCTAssertEqual(ConfigParsers.parseDurationSeconds("99999999s", defaultSeconds: 15), 86400)
        XCTAssertEqual(ConfigParsers.parseDurationSeconds("250ms", defaultSeconds: 15), 0.25)
        XCTAssertEqual(ConfigParsers.parseDurationSeconds("2m", defaultSeconds: 15), 120)
    }

    func testHARQConfigNormalized() {
        var cfg = HARQConfig()
        cfg.tries = 999
        cfg.keepBytes = Int.max
        cfg.share = .nan
        let n = cfg.normalized()
        XCTAssertEqual(n.tries, 16)
        XCTAssertEqual(n.keepBytes, 64 * 1024 * 1024)
        XCTAssertEqual(n.share, 0.5)
    }

    func testFECMathNaNGuards() {
        XCTAssertTrue(FECMath.residualLoss(p: .nan, k: 16, r: 4).isFinite)
        XCTAssertTrue(FECMath.wilsonUpper(p: .nan, n: 100, z: .infinity).isFinite)
        XCTAssertEqual(FECMath.enough(loss: .nan, clump: .nan, k: 0, miss: .nan), 0)
    }
}
