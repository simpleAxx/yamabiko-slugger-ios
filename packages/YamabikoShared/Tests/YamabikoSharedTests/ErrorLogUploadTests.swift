import XCTest
@testable import YamabikoShared

final class ErrorLogUploadTests: XCTestCase {

    // MARK: - URL derivation

    func testDeriveFromSubNodesTxt() {
        let url = ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://serve-sub.example.xyz/sub/abcDEF1234567890/nodes.txt")
        XCTAssertEqual(url?.absoluteString,
                       "https://serve-sub.example.xyz/sub/abcDEF1234567890/error-logs")
    }

    func testDeriveStripsQueryAndExtraPath() {
        let url = ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://panel.example:8443/sub/tok_12345678/nodes.txt?x=1#frag")
        XCTAssertEqual(url?.absoluteString,
                       "https://panel.example:8443/sub/tok_12345678/error-logs")
    }

    func testDeriveFromSubBareToken() {
        let url = ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://panel.example/sub/tok_12345678")
        XCTAssertEqual(url?.absoluteString,
                       "https://panel.example/sub/tok_12345678/error-logs")
    }

    func testDeriveLegacyTokenPath() {
        // Legacy subscription form derives the /sub/ upload form, never the
        // legacy /<token>/error-logs form (its route allowlist once 404'd).
        let url = ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://panel.example/legacyTOKEN123/nodes.txt")
        XCTAssertEqual(url?.absoluteString,
                       "https://panel.example/sub/legacyTOKEN123/error-logs")
    }

    func testDeriveRejectsNonPanelURLs() {
        XCTAssertNil(ErrorLogUploadResolver.derivedURL(subscriptionURL: ""))
        XCTAssertNil(ErrorLogUploadResolver.derivedURL(subscriptionURL: "not a url"))
        // Plain HTTP must not become a diagnostic upload target.
        XCTAssertNil(ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "http://panel.example/sub/tok_12345678/nodes.txt"))
        // No token segment.
        XCTAssertNil(ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://panel.example/sub/"))
        XCTAssertNil(ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://panel.example/nodes.txt"))
        // Implausibly short token.
        XCTAssertNil(ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://panel.example/sub/x/nodes.txt"))
        // Unrelated path without /sub/ or nodes.txt.
        XCTAssertNil(ErrorLogUploadResolver.derivedURL(
            subscriptionURL: "https://panel.example/some/other/path"))
    }

    // MARK: - Manual precedence

    func testManualURLWinsOverDerived() {
        let url = ErrorLogUploadResolver.resolve(
            manualURL: "https://logs.example.com/upload",
            subscriptionURL: "https://panel.example/sub/tok_12345678/nodes.txt")
        XCTAssertEqual(url?.absoluteString, "https://logs.example.com/upload")
    }

    func testEmptyOrInvalidManualFallsBackToDerived() {
        let sub = "https://panel.example/sub/tok_12345678/nodes.txt"
        XCTAssertEqual(ErrorLogUploadResolver.resolve(manualURL: "  ", subscriptionURL: sub)?.absoluteString,
                       "https://panel.example/sub/tok_12345678/error-logs")
        XCTAssertEqual(ErrorLogUploadResolver.resolve(manualURL: "not a url", subscriptionURL: sub)?.absoluteString,
                       "https://panel.example/sub/tok_12345678/error-logs")
    }

    func testStalePanelManualURLLosesToDerived() {
        let url = ErrorLogUploadResolver.resolve(
            manualURL: "https://panel.example/sub/oldTOKEN1234/error-logs",
            subscriptionURL: "https://panel.example/sub/tok_12345678/nodes.txt")
        XCTAssertEqual(url?.absoluteString, "https://panel.example/sub/tok_12345678/error-logs")
    }

    func testLegacyFormManualURLLosesToDerived() {
        // A manual URL saved in the legacy /<token>/error-logs form (same
        // token) is superseded by the derived /sub/ form.
        let url = ErrorLogUploadResolver.resolve(
            manualURL: "https://panel.example/legacyTOKEN123/error-logs",
            subscriptionURL: "https://panel.example/legacyTOKEN123/nodes.txt")
        XCTAssertEqual(url?.absoluteString,
                       "https://panel.example/sub/legacyTOKEN123/error-logs")
    }

    func testResolveNilWhenNothingConfigured() {
        XCTAssertNil(ErrorLogUploadResolver.resolve(manualURL: "", subscriptionURL: ""))
    }

    // MARK: - Throttle / dedup

    func testThrottleFirstUploadAllowedThenMinInterval() {
        var throttle = ErrorLogUploadThrottle(minInterval: 1800, dedupInterval: 21600)
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertTrue(throttle.shouldUpload(reportHash: "a", now: t0))
        throttle.recordUpload(reportHash: "a", now: t0)
        // Different report inside min interval: still throttled.
        XCTAssertFalse(throttle.shouldUpload(reportHash: "b", now: t0.addingTimeInterval(60)))
        // Different report after min interval: allowed.
        XCTAssertTrue(throttle.shouldUpload(reportHash: "b", now: t0.addingTimeInterval(1801)))
    }

    func testThrottleDedupsIdenticalReport() {
        var throttle = ErrorLogUploadThrottle(minInterval: 1800, dedupInterval: 21600)
        let t0 = Date(timeIntervalSince1970: 1_000_000)
        throttle.recordUpload(reportHash: "same", now: t0)
        // Past min interval but inside dedup window: identical report skipped.
        XCTAssertFalse(throttle.shouldUpload(reportHash: "same", now: t0.addingTimeInterval(3600)))
        // Past dedup window: allowed again.
        XCTAssertTrue(throttle.shouldUpload(reportHash: "same", now: t0.addingTimeInterval(21601)))
    }

    func testFingerprintStableAndDistinct() {
        XCTAssertEqual(ErrorLogUploadThrottle.fingerprint("abc"),
                       ErrorLogUploadThrottle.fingerprint("abc"))
        XCTAssertNotEqual(ErrorLogUploadThrottle.fingerprint("abc"),
                          ErrorLogUploadThrottle.fingerprint("abd"))
    }

    // MARK: - Config default

    func testAutoUploadDefaultsOnAndDecodesLegacyConfig() throws {
        XCTAssertTrue(AppConfig().errorUploadAutoEnabled)
        let legacy = Data(#"{"subscription_url":"https://panel.example/sub/tok_12345678/nodes.txt"}"#.utf8)
        let decoded = try JSONDecoder().decode(AppConfig.self, from: legacy)
        XCTAssertTrue(decoded.errorUploadAutoEnabled)
        let off = Data(#"{"error_upload_auto":false}"#.utf8)
        XCTAssertFalse(try JSONDecoder().decode(AppConfig.self, from: off).errorUploadAutoEnabled)
    }
}
