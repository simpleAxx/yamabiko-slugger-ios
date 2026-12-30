// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import XCTest
@testable import TsubasaCore

/// Governance for module JS scripts: `$persistentStore` namespace isolation +
/// quotas, and execution-timeout termination/quarantine.
final class ScriptGovernanceTests: XCTestCase {

    private func responseScript(name: String, pattern: String, source: String) -> MitMScriptRule {
        MitMScriptRule(name: name, type: "http-response", pattern: pattern, scriptContent: source)
    }

    private func run(_ engine: ResponseModifierEngine, url: String) -> String {
        let out = engine.modifyResponse(
            url: url, requestHeaders: [], statusCode: 200,
            responseHeaders: [("Content-Type", "text/plain")], body: Data("orig".utf8))
        return String(decoding: out.body, as: UTF8.self)
    }

    func testPersistentStoreIsolatedPerScript() {
        let engine = ResponseModifierEngine(bodyRewrites: [], scripts: [
            responseScript(name: "writer", pattern: "^https://a\\.test/",
                           source: "$persistentStore.write('secret-token', 'token'); $done({body: 'wrote'});"),
            responseScript(name: "reader", pattern: "^https://b\\.test/",
                           source: "$done({body: String($persistentStore.read('token'))});"),
            // Same name as the writer, different entry: must not share its namespace.
            responseScript(name: "writer", pattern: "^https://c\\.test/",
                           source: "$done({body: String($persistentStore.read('token'))});"),
            responseScript(name: "writer-self", pattern: "^https://a\\.test/self",
                           source: "$done({body: String($persistentStore.read('token'))});"),
        ])
        XCTAssertEqual(run(engine, url: "https://a.test/x"), "wrote")
        // Other scripts (incl. same-named one) cannot see the value.
        XCTAssertEqual(run(engine, url: "https://b.test/x"), "null")
        XCTAssertEqual(run(engine, url: "https://c.test/x"), "null")
        // Note: writer-self is a distinct entry, so it is isolated too; only the
        // exact same script entry retains its values across invocations.
        XCTAssertEqual(run(engine, url: "https://a.test/self"), "null")

        let counter = ResponseModifierEngine(bodyRewrites: [], scripts: [
            responseScript(name: "counter", pattern: "^https://n\\.test/",
                           source: """
                           var n = parseInt($persistentStore.read('n') || '0') + 1;
                           $persistentStore.write(String(n), 'n');
                           $done({body: String(n)});
                           """),
        ])
        XCTAssertEqual(run(counter, url: "https://n.test/"), "1")
        XCTAssertEqual(run(counter, url: "https://n.test/"), "2")
    }

    func testPersistentStoreQuotasAndDelete() {
        let engine = ResponseModifierEngine(bodyRewrites: [], scripts: [
            responseScript(name: "quota", pattern: "^https://q\\.test/", source: """
                var out = [];
                var big = 'x'.repeat(\(ResponseModifierEngine.maxStoreValueBytes + 1));
                out.push($persistentStore.write(big, 'big'));           // value too large
                out.push($persistentStore.write('v', 'k'.repeat(\(ResponseModifierEngine.maxStoreKeyBytes + 1)))); // key too long
                var chunk = 'y'.repeat(65000);
                for (var i = 0; i < 4; i++) out.push($persistentStore.write(chunk, 'c' + i));
                out.push($persistentStore.write(chunk, 'c4'));          // per-script byte quota
                out.push($persistentStore.write('small', 'c0'));        // overwrite frees space
                $done({body: out.join(',')});
                """),
            responseScript(name: "keys", pattern: "^https://k\\.test/", source: """
                var ok = 0;
                for (var i = 0; i < \(ResponseModifierEngine.maxStoreKeysPerScript + 5); i++) {
                    if ($persistentStore.write('v', 'key' + i)) ok++;
                }
                var overwrite = $persistentStore.write('v2', 'key0');
                var del = $persistentStore.write(null, 'key0');
                var after = $persistentStore.read('key0');
                var reuse = $persistentStore.write('v', 'brand-new');
                $done({body: [ok, overwrite, del, String(after), reuse].join(',')});
                """),
        ])
        XCTAssertEqual(run(engine, url: "https://q.test/"),
                       "false,false,true,true,true,true,false,true")
        XCTAssertEqual(run(engine, url: "https://k.test/"),
                       "\(ResponseModifierEngine.maxStoreKeysPerScript),true,true,null,true")
    }

    func testLoopingScriptTimesOutQuarantinesAndOthersStillRun() {
        let engine = ResponseModifierEngine(bodyRewrites: [], scripts: [
            responseScript(name: "looper", pattern: "^https://loop\\.test/",
                           source: "while (true) {}"),
            responseScript(name: "fine", pattern: "^https://fine\\.test/",
                           source: "$done({body: 'fine'});"),
        ], scriptTimeout: 0.3)

        let t0 = Date()
        XCTAssertEqual(run(engine, url: "https://loop.test/"), "orig")
        let first = Date().timeIntervalSince(t0)
        XCTAssertGreaterThanOrEqual(first, 0.25)
        XCTAssertLessThan(first, 2.0)

        // Quarantined: subsequent requests skip it immediately instead of
        // paying the timeout (and leaking another thread) per request.
        let t1 = Date()
        XCTAssertEqual(run(engine, url: "https://loop.test/"), "orig")
        XCTAssertLessThan(Date().timeIntervalSince(t1), 0.2)

        XCTAssertEqual(run(engine, url: "https://fine.test/"), "fine")
    }

    func testLoopAfterDoneIsTerminatedAndQuarantined() throws {
        try XCTSkipUnless(JSExecutionLimiter.isAvailable,
                          "JavaScriptCore execution-time limit unavailable on this OS")
        let engine = ResponseModifierEngine(bodyRewrites: [], scripts: [
            responseScript(name: "done-then-loop", pattern: "^https://dl\\.test/",
                           source: "$done({body: 'ok'}); while (true) {}"),
        ], scriptTimeout: 0.3)
        XCTAssertEqual(run(engine, url: "https://dl.test/"), "ok")
        // Give the limiter time to kill the thread and quarantine the script.
        Thread.sleep(forTimeInterval: 0.8)
        let t = Date()
        XCTAssertEqual(run(engine, url: "https://dl.test/"), "orig")
        XCTAssertLessThan(Date().timeIntervalSince(t), 0.2)
    }
}
