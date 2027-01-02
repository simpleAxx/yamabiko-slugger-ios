import Darwin
import Foundation
import Network
import Security
import XCTest
@testable import TsubasaCore

final class CustomFeaturesTests: XCTestCase {
    /// `SecPKCS12Import` materialises the leaf `SecIdentity` through the
    /// default keychain, which headless CI runners do not have: the import
    /// fails with `errSecNoDefaultKeychain` (-25307) even though the CA,
    /// leaf certificate and PKCS#12 blob are all fine. Probe the import up
    /// front and skip only for those keychain-environment statuses; any
    /// other failure (bad PKCS#12, broken leaf minting, ...) still fails
    /// the test. `MitMCertAuthority.identity` wraps both the legacy and
    /// PBES2 statuses into one error, so check the description as well as
    /// the error code.
    private func mitmIdentityOrSkip(ca: MitMCertAuthority, host: String) throws -> SecIdentity {
        let keychainUnavailable: [OSStatus] = [
            errSecNoDefaultKeychain,      // -25307: no default (GUI-session) keychain, e.g. CI
            errSecInteractionNotAllowed,  // -25308: keychain needs user interaction
            errSecNotAvailable,           // -25291: keychain service unavailable
        ]
        do {
            return try ca.identity(forHost: host)
        } catch let error as NSError where error.domain == "MitMCertAuthority" {
            let description = error.localizedDescription
            let environmentFailure = keychainUnavailable.contains { status in
                error.code == Int(status) || description.contains("=\(status)")
            }
            guard environmentFailure else { throw error }
            throw XCTSkip(
                "SecPKCS12Import unavailable in this environment (\(description)); " +
                "no usable keychain, skipping MitM TLS test"
            )
        }
    }

    func testCustomRuleEnginePriorityAndLookup() {
        let engine = CustomRuleEngine()
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "domain", value: "direct.example.com", action: "direct"),
                CustomRuleEntry(kind: "suffix", value: "example.com", action: "proxy"),
                CustomRuleEntry(kind: "keyword", value: "adservice", action: "block"),
                CustomRuleEntry(kind: "cidr", value: "203.0.113.0/24", action: "direct"),
            ],
            directCIDRs: ["198.51.100.0/24"]
        ))

        // Exact domain overrides suffix
        XCTAssertEqual(engine.matchDomain("direct.example.com")?.action, "direct")
        XCTAssertEqual(engine.matchDomain("sub.example.com")?.action, "proxy")
        XCTAssertEqual(engine.matchDomain("track.adservice.net")?.action, "block")
        XCTAssertNil(engine.matchDomain("unmatched-domain.test"))

        // CIDR matching
        let ip1 = SplitRules.parseIPv4HostOrder("203.0.113.5")!
        let ip2 = SplitRules.parseIPv4HostOrder("198.51.100.9")!
        XCTAssertEqual(engine.matchIPv4(ip1)?.action, "direct")
        XCTAssertEqual(engine.matchIPv4(ip2)?.action, "direct")

        // Decision & reverse IP->domain cache
        engine.recordDecision(domain: "www.example.com", verdict: "proxy", by: "suffix:example.com", ipv4s: [ip1])
        XCTAssertEqual(engine.lookupDomain(forIPv4: ip1), "www.example.com")
        let snap = engine.snapshot()
        XCTAssertEqual(snap.rulesCount, 4)
        XCTAssertEqual(snap.proxyCount, 1)
    }

    func testHostnameMatcherWildcardAndExclusion() {
        let m = HostnameMatcher(patterns: ["*.example.com", ".foo.org", "-api.example.com"])
        XCTAssertTrue(m.match("www.example.com"))
        XCTAssertTrue(m.match("a.b.example.com"))
        XCTAssertFalse(m.match("example.com"))
        XCTAssertFalse(m.match("api.example.com"))
        XCTAssertTrue(m.match("foo.org"))
        XCTAssertTrue(m.match("sub.foo.org"))
        XCTAssertFalse(m.match("bar.org"))
    }

    func testHTTPRewriteAllActions() {
        let rules = [
            RewriteRule(enabled: true, pattern: "^https://ad\\.test/block$", replacement: "", kind: "reject"),
            RewriteRule(enabled: true, pattern: "^https://ad\\.test/empty$", replacement: "", kind: "reject-200"),
            RewriteRule(enabled: true, pattern: "^https://ad\\.test/img$", replacement: "", kind: "reject-img"),
            RewriteRule(enabled: true, pattern: "^https://ad\\.test/dict$", replacement: "", kind: "reject-dict"),
            RewriteRule(enabled: true, pattern: "^https://ad\\.test/arr$", replacement: "", kind: "reject-array"),
            RewriteRule(enabled: true, pattern: "^https://old\\.test/(.*)$", replacement: "https://new.test/$1", kind: "302"),
            RewriteRule(enabled: true, pattern: "^https://tmp\\.test/(.*)$", replacement: "https://new.test/$1", kind: "307"),
            RewriteRule(enabled: true, pattern: "^https://rw\\.test/v1/(.*)$", replacement: "https://api.other.test/v2/$1", kind: "url"),
            RewriteRule(enabled: true, pattern: "^https://hdr\\.test/", replacement: "X-Custom: Hello", kind: "header-replace"),
            RewriteRule(enabled: true, pattern: "^https://hdr\\.test/", replacement: "X-Remove", kind: "header-del"),
        ]
        let rewriter = HTTPRewriteEngine(rules: rules)

        func req(_ path: String, host: String, extra: [String] = []) -> Data {
            var lines = ["GET \(path) HTTP/1.1", "Host: \(host)"]
            lines.append(contentsOf: extra)
            return Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        }

        let r1 = String(decoding: rewriter.evaluate(rawRequest: req("/block", host: "ad.test"), scheme: "https", fallbackHost: "ad.test")!.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(r1.hasPrefix("HTTP/1.1 403"))

        let r2 = String(decoding: rewriter.evaluate(rawRequest: req("/empty", host: "ad.test"), scheme: "https", fallbackHost: "ad.test")!.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(r2.hasPrefix("HTTP/1.1 200") && r2.contains("Content-Length: 0"))

        let r3 = rewriter.evaluate(rawRequest: req("/img", host: "ad.test"), scheme: "https", fallbackHost: "ad.test")!.syntheticResponse!
        XCTAssertTrue(String(decoding: r3.prefix(80), as: UTF8.self).contains("image/gif"))

        let r4 = String(decoding: rewriter.evaluate(rawRequest: req("/dict", host: "ad.test"), scheme: "https", fallbackHost: "ad.test")!.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(r4.hasSuffix("\r\n\r\n{}"))

        let r5 = String(decoding: rewriter.evaluate(rawRequest: req("/arr", host: "ad.test"), scheme: "https", fallbackHost: "ad.test")!.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(r5.hasSuffix("\r\n\r\n[]"))

        let r6 = String(decoding: rewriter.evaluate(rawRequest: req("/a", host: "old.test"), scheme: "https", fallbackHost: "old.test")!.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(r6.hasPrefix("HTTP/1.1 302") && r6.contains("Location: https://new.test/a"))

        let r7 = String(decoding: rewriter.evaluate(rawRequest: req("/b", host: "tmp.test"), scheme: "https", fallbackHost: "tmp.test")!.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(r7.hasPrefix("HTTP/1.1 307") && r7.contains("Location: https://new.test/b"))

        let r8 = rewriter.evaluate(rawRequest: req("/v1/info?x=1", host: "rw.test"), scheme: "https", fallbackHost: "rw.test")!
        XCTAssertEqual(r8.targetHost, "api.other.test")
        XCTAssertEqual(r8.targetPort, 443)
        let r8Text = String(decoding: r8.rewrittenRequest!, as: UTF8.self)
        XCTAssertTrue(r8Text.hasPrefix("GET /v2/info?x=1 HTTP/1.1"))
        XCTAssertTrue(r8Text.contains("Host: api.other.test"))

        let r9 = rewriter.evaluate(rawRequest: req("/check", host: "hdr.test", extra: ["X-Remove: secret", "X-Custom: Old"]), scheme: "https", fallbackHost: "hdr.test")!
        let r9Text = String(decoding: r9.rewrittenRequest!, as: UTF8.self)
        XCTAssertTrue(r9Text.contains("X-Custom: Hello"))
        XCTAssertFalse(r9Text.contains("X-Remove"))

        // Default :443 port in Host header must normalize before regex matching
        let r10Rewriter = HTTPRewriteEngine(rules: [
            RewriteRule(enabled: true, pattern: "^https?://(www\\.)?example\\.cn", replacement: "https://www.example.com", kind: "302"),
        ])
        let r10 = r10Rewriter.evaluate(rawRequest: req("/search?q=1", host: "www.example.cn:443"), scheme: "https", fallbackHost: "www.example.cn")!
        let r10Text = String(decoding: r10.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(r10Text.contains("HTTP/1.1 302"))
        XCTAssertTrue(r10Text.contains("Location: https://www.example.com/search?q=1"))

        // forceConnectionClose injects Connection: close for keep-alive requests
        let closedReq = String(decoding: HTTPRewriteEngine.forceConnectionClose(in: req("/p", host: "example.com", extra: ["Connection: keep-alive"])), as: UTF8.self)
        XCTAssertTrue(closedReq.contains("Connection: close"))
        XCTAssertFalse(closedReq.contains("keep-alive"))
    }

    func testMitMCAGenerationLeafPKCS12AndLoopbackTLS() throws {
        let generated = try MitMCertAuthority.generateRootCA(commonName: "Yamabiko Test CA")
        XCTAssertTrue(generated.certPEM.contains("BEGIN CERTIFICATE"))
        XCTAssertTrue(generated.keyPEM.contains("BEGIN PRIVATE KEY"))
        XCTAssertEqual(generated.fingerprintSHA256.count, 64)

        let mobileConfig = MitMCertAuthority.buildMobileConfigXML(certPEM: generated.certPEM, commonName: "Yamabiko Test CA")
        XCTAssertTrue(mobileConfig.contains("com.apple.security.root"))
        XCTAssertTrue(mobileConfig.contains("Yamabiko Test CA"))

        let ca = try MitMCertAuthority(certPEM: generated.certPEM, keyPEM: generated.keyPEM)
        // Skips (instead of failing) when SecPKCS12Import has no keychain
        // to import into, e.g. headless CI; CA assertions above still run.
        let identity = try mitmIdentityOrSkip(ca: ca, host: "mitm.example.test")

        // Verify cached identity returns cleanly and can terminate a real loopback TLS handshake
        let cached = try ca.identity(forHost: "mitm.example.test")
        XCTAssertTrue(CFGetTypeID(identity) == SecIdentityGetTypeID())
        XCTAssertTrue(CFGetTypeID(cached) == SecIdentityGetTypeID())

        // Verify root CA DER parses via Security.framework
        guard let rootDER = MitMCertAuthority.pemDecode(generated.certPEM),
              let rootCert = SecCertificateCreateWithData(nil, rootDER as CFData) else {
            return XCTFail("Failed to parse generated root CA DER with SecCertificateCreateWithData")
        }

        // Loopback TLS handshake verifying leaf cert chains to generated root CA
        let secID = sec_identity_create(identity)!
        let serverTLS = NWProtocolTLS.Options()
        sec_protocol_options_set_local_identity(serverTLS.securityProtocolOptions, secID)
        sec_protocol_options_add_tls_application_protocol(serverTLS.securityProtocolOptions, "http/1.1")
        let lParams = NWParameters(tls: serverTLS)
        lParams.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)

        let listener = try NWListener(using: lParams)
        let queue = DispatchQueue(label: "test.mitm.tls")
        let done = expectation(description: "TLS MitM handshake and HTTP rewrite reply")
        let rewriter = HTTPRewriteEngine(rules: [RewriteRule(enabled: true, pattern: "^https://mitm\\.example\\.test/ad$", replacement: "", kind: "reject-dict")])

        listener.newConnectionHandler = { conn in
            conn.start(queue: queue)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, _ in
                guard let data, let out = rewriter.evaluate(rawRequest: data, scheme: "https", fallbackHost: "mitm.example.test"),
                      let resp = out.syntheticResponse else {
                    conn.cancel()
                    return
                }
                conn.send(content: resp, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                    conn.cancel()
                })
            }
        }

        listener.stateUpdateHandler = { state in
            guard case .ready = state, let port = listener.port else { return }
            let clientTLS = NWProtocolTLS.Options()
            sec_protocol_options_set_tls_server_name(clientTLS.securityProtocolOptions, "mitm.example.test")
            sec_protocol_options_add_tls_application_protocol(clientTLS.securityProtocolOptions, "http/1.1")
            sec_protocol_options_set_verify_block(clientTLS.securityProtocolOptions, { _, trust, complete in
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                SecTrustSetAnchorCertificates(secTrust, [rootCert] as CFArray)
                SecTrustSetAnchorCertificatesOnly(secTrust, true)
                var err: CFError?
                complete(SecTrustEvaluateWithError(secTrust, &err))
            }, queue)

            let client = NWConnection(host: .ipv4(.loopback), port: port, using: NWParameters(tls: clientTLS))
            client.start(queue: queue)
            client.send(content: Data("GET /ad HTTP/1.1\r\nHost: mitm.example.test\r\n\r\n".utf8), completion: .contentProcessed { _ in })
            client.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, _, _ in
                let text = data.map { String(decoding: $0, as: UTF8.self) } ?? ""
                XCTAssertTrue(text.contains("HTTP/1.1 200") && text.hasSuffix("{}"))
                client.cancel()
                listener.cancel()
                done.fulfill()
            }
        }
        listener.start(queue: queue)
        wait(for: [done], timeout: 10.0)
    }

    func testTLSSNIExtractor() {
        // Minimal valid TLS ClientHello carrying SNI "example.com"
        let hostBytes = Array("example.com".utf8)
        let sniEntry: [UInt8] = [0x00, 0x00, UInt8(hostBytes.count)] + hostBytes
        let sniList: [UInt8] = [0x00, UInt8(sniEntry.count)] + sniEntry
        let sniExt: [UInt8] = [0x00, 0x00, 0x00, UInt8(sniList.count)] + sniList
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 0xAA, count: 32)
        body += [0x00] // session id len
        body += [0x00, 0x02, 0x13, 0x01] // cipher suites
        body += [0x01, 0x00] // compression methods
        body += [0x00, UInt8(sniExt.count)] + sniExt
        let hs: [UInt8] = [0x01, 0x00, UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)] + body
        let record = Data([0x16, 0x03, 0x01, UInt8((hs.count >> 8) & 0xFF), UInt8(hs.count & 0xFF)] + hs)
        XCTAssertEqual(TLSSNIExtractor.extract(from: record), "example.com")
    }

    /// Build 116 regression: today-ha.xhey.top was on the MitM list
    /// and the bridge knew the host, but the ClientHello carried no
    /// extractable SNI, so the flow silently passthrough as proxy.
    /// Missing SNI + known host on the list must intercept via the
    /// known-host fallback; a present-but-different SNI must never
    /// be force-intercepted under the known host (shared IP).
    func testMitMKnownHostFallbackWhenSNIMissing() {
        // ClientHello with no extensions at all -> no SNI.
        var body: [UInt8] = [0x03, 0x03] + [UInt8](repeating: 0xAA, count: 32)
        body += [0x00] // session id len
        body += [0x00, 0x02, 0x13, 0x01] // cipher suites
        body += [0x01, 0x00] // compression methods
        body += [0x00, 0x00] // extensions len = 0
        let hs: [UInt8] = [0x01, 0x00, UInt8((body.count >> 8) & 0xFF), UInt8(body.count & 0xFF)] + body
        let record = Data([0x16, 0x03, 0x01, UInt8((hs.count >> 8) & 0xFF), UInt8(hs.count & 0xFF)] + hs)
        XCTAssertNil(TLSSNIExtractor.extract(from: record))

        let onList: (String) -> Bool = { $0 == "today-ha.xhey.top" }

        // SNI missing + known host on list -> fallback intercept.
        let fallback = MitMStreamEndpoint.mitmDecision(
            sni: TLSSNIExtractor.extract(from: record),
            knownHost: "today-ha.xhey.top",
            shouldMitM: onList)
        XCTAssertEqual(fallback?.host, "today-ha.xhey.top")
        XCTAssertEqual(fallback?.knownHostFallback, true)

        // SNI missing + known host not on list -> no intercept.
        XCTAssertNil(MitMStreamEndpoint.mitmDecision(
            sni: nil, knownHost: "other.example.com", shouldMitM: onList))
        // SNI missing + no known host -> no intercept.
        XCTAssertNil(MitMStreamEndpoint.mitmDecision(
            sni: nil, knownHost: nil, shouldMitM: onList))

        // SNI present but different and not on list: known host on
        // the list must NOT force interception.
        XCTAssertNil(MitMStreamEndpoint.mitmDecision(
            sni: "shared.example.com",
            knownHost: "today-ha.xhey.top",
            shouldMitM: onList))

        // SNI present and on list -> intercept under SNI itself.
        let bySNI = MitMStreamEndpoint.mitmDecision(
            sni: "today-ha.xhey.top",
            knownHost: "shared.example.com",
            shouldMitM: onList)
        XCTAssertEqual(bySNI?.host, "today-ha.xhey.top")
        XCTAssertEqual(bySNI?.knownHostFallback, false)
    }

    func testSingleHostCIDRAndTelemetrySnapshotsEncodeCleanly() throws {
        XCTAssertEqual(TsubasaEngine.singleHostCIDR("10.9.0.2/24"), "10.9.0.2/32")
        XCTAssertEqual(TsubasaEngine.singleHostCIDR("10.9.0.2"), "10.9.0.2/32")
        XCTAssertEqual(TsubasaEngine.singleHostCIDR("fd09::2/64"), "fd09::2/128")
        XCTAssertEqual(TsubasaEngine.singleHostCIDR("   "), "")

        let engine = TsubasaEngine()
        let enc = JSONEncoder()
        let dec = JSONDecoder()

        let telData = try enc.encode(engine.telemetrySnapshot())
        let telDecoded = try dec.decode(TelemetrySnapshot.self, from: telData)
        XCTAssertFalse(telDecoded.running)
        XCTAssertTrue(telDecoded.memoryHeadroomMB.isFinite)

        let logData = try enc.encode(engine.logsSnapshot())
        let logDecoded = try dec.decode(LogsSnapshot.self, from: logData)
        XCTAssertEqual(logDecoded.logs.count, 0)

        engine.logExternal("test milestone")
        let logAfter = engine.logsSnapshot().logs
        XCTAssertTrue(logAfter.contains { $0.contains("test milestone") })

        // IPv6 single and double bracket parsing resilience (RFC 3849 doc address)
        XCTAssertEqual(
            ServerEndpoint.parse("[2001:db8::1]:15300"),
            ServerEndpoint(host: "2001:db8::1", port: 15300)
        )
        XCTAssertEqual(
            ServerEndpoint.parse("[[2001:db8::1]]:15300"),
            ServerEndpoint(host: "2001:db8::1", port: 15300)
        )
    }

    func testProbeServerRTTValidationAndLoopback() throws {
        let psk = Data((0..<TsubasaCrypto.pskSize).map { UInt8($0 + 1) })
        let pskHex = psk.map { String(format: "%02x", $0) }.joined()

        // Invalid address and key
        let badAddr = TsubasaEngine.probeServerRTT(server: "invalid", pskHex: pskHex, obfsEnabled: true, obfsPrefix: "tls")
        XCTAssertFalse(badAddr.ok)
        XCTAssertEqual(badAddr.message, "地址无效")

        let badKey = TsubasaEngine.probeServerRTT(server: "127.0.0.1:15300", pskHex: "abcd", obfsEnabled: true, obfsPrefix: "tls")
        XCTAssertFalse(badKey.ok)
        XCTAssertEqual(badKey.message, "密钥无效")

        // Closed localhost UDP port must NEVER return a fake 1ms success
        let closedFD = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        XCTAssertGreaterThanOrEqual(closedFD, 0)
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = 0
        sin.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bindRC = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(closedFD, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bindRC, 0)
        var sinLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(closedFD, sa, &sinLen)
            }
        }
        let closedPort = UInt16(bigEndian: sin.sin_port)
        Darwin.close(closedFD)

        let closedRes = TsubasaEngine.probeServerRTT(
            server: "127.0.0.1:\(closedPort)",
            pskHex: pskHex,
            obfsEnabled: true,
            obfsPrefix: "tls",
            timeoutSeconds: 0.6
        )
        XCTAssertFalse(closedRes.ok)

        // Live loopback UDP TsubasaResponder with TLS obfuscation must succeed with real RTT >= 1ms
        let serverFD = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        XCTAssertGreaterThanOrEqual(serverFD, 0)
        defer { Darwin.close(serverFD) }
        var srvAddr = sockaddr_in()
        srvAddr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        srvAddr.sin_family = sa_family_t(AF_INET)
        srvAddr.sin_port = 0
        srvAddr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let sBindRC = withUnsafePointer(to: &srvAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(serverFD, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(sBindRC, 0)
        var srvLen = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &srvAddr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(serverFD, sa, &srvLen)
            }
        }
        let serverPort = UInt16(bigEndian: srvAddr.sin_port)
        let responder = try TsubasaResponder(psk: psk)
        let shaper = Obfuscator(psk: psk, mode: .tls)
        let serverDone = expectation(description: "loopback responder handled hello")

        DispatchQueue.global(qos: .userInitiated).async {
            var pfd = pollfd(fd: serverFD, events: Int16(POLLIN), revents: 0)
            if Darwin.poll(&pfd, 1, 2000) > 0 {
                var buf = [UInt8](repeating: 0, count: 4096)
                var peer = sockaddr_storage()
                var peerLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let n = buf.withUnsafeMutableBytes { raw in
                    withUnsafeMutablePointer(to: &peer) { p in
                        p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            Darwin.recvfrom(serverFD, raw.baseAddress, raw.count, 0, sa, &peerLen)
                        }
                    }
                }
                if n > 0,
                   let inner = try? shaper.unwrap(Data(bytes: buf, count: n)),
                   let (resp, _) = try? responder.accept(hello: inner) {
                    let wire = shaper.wrap(resp)
                    _ = wire.withUnsafeBytes { raw in
                        withUnsafePointer(to: &peer) { p in
                            p.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                Darwin.sendto(serverFD, raw.baseAddress, raw.count, 0, sa, peerLen)
                            }
                        }
                    }
                }
            }
            serverDone.fulfill()
        }

        let liveRes = TsubasaEngine.probeServerRTT(
            server: "127.0.0.1:\(serverPort)",
            pskHex: pskHex,
            obfsEnabled: true,
            obfsPrefix: "tls",
            timeoutSeconds: 2.0
        )
        wait(for: [serverDone], timeout: 3.0)
        XCTAssertTrue(liveRes.ok, "Expected loopback handshake probe to succeed, got: \(liveRes.message)")
        XCTAssertGreaterThanOrEqual(liveRes.rttMs, 1)
    }

    func testDirectTCPEndpointLoopback() throws {
        let listener = try NWListener(using: .tcp, on: .any)
        let q = DispatchQueue(label: "test.direct.tcp.echo")
        let ready = expectation(description: "echo listener ready")
        let echoed = expectation(description: "echo data received")

        listener.stateUpdateHandler = { state in
            if case .ready = state { ready.fulfill() }
        }
        listener.newConnectionHandler = { conn in
            conn.start(queue: q)
            conn.receive(minimumIncompleteLength: 1, maximumLength: 1024) { data, _, _, _ in
                if let data {
                    conn.send(content: data, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                        conn.cancel()
                    })
                } else {
                    conn.cancel()
                }
            }
        }
        listener.start(queue: q)
        wait(for: [ready], timeout: 5.0)
        defer { listener.cancel() }

        guard let port = listener.port?.rawValue else {
            return XCTFail("Missing ephemeral port")
        }
        let ep = DirectTCPEndpoint(addr: "127.0.0.1:\(port)")
        defer { ep.close() }

        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var data = Data()
            var done = false
        }
        let box = Box()
        ep.setEventObserver {
            while true {
                let r = ep.readChunkAndState(maxBytes: 1024).result
                switch r {
                case .data(let chunk):
                    box.lock.lock()
                    box.data.append(chunk)
                    if box.data.count >= 12 && !box.done {
                        box.done = true
                        box.lock.unlock()
                        echoed.fulfill()
                    } else {
                        box.lock.unlock()
                    }
                case .eof, .error, .wouldBlock:
                    return
                }
            }
        }
        let payload = Data("hello-direct".utf8)
        XCTAssertEqual(ep.writeNonBlocking(payload), payload.count)
        wait(for: [echoed], timeout: 5.0)
        XCTAssertEqual(String(decoding: box.data, as: UTF8.self), "hello-direct")
    }

    func testMitMSplitClientHelloAnd302Redirect() throws {
        final class DummyStream: TCPStreamEndpoint, @unchecked Sendable {
            var availableWriteCapacity: Int { 65536 }
            func setEventObserver(_ handler: (@Sendable () -> Void)?) {}
            func writeNonBlocking(_ data: Data) -> Int { data.count }
            func readChunkAndState(maxBytes: Int) -> TsubasaStream.ReadAndStateResult {
                .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: 65536)
            }
            func closeWrite() {}
            func close() {}
            func reset(code: UInt8) {}
        }

        let generated = try MitMCertAuthority.generateRootCA(commonName: "Yamabiko Split Test CA")
        guard let rootDER = MitMCertAuthority.pemDecode(generated.certPEM),
              let rootCert = SecCertificateCreateWithData(nil, rootDER as CFData) else {
            return XCTFail("Failed to decode test CA")
        }

        let mitmCfg = MitMConfig(
            enabled: true,
            caCertPEM: generated.certPEM,
            caKeyPEM: generated.keyPEM,
            hostnames: [".example.cn"],
            skipVerify: true,
            rewrites: [
                RewriteRule(enabled: true, pattern: "^https?://(www\\.)?example\\.cn", replacement: "https://www.example.com", kind: "302")
            ]
        )
        let mitmEngine = try MitMEngine(config: mitmCfg)

        // The endpoint swallows leaf-identity failures and falls back to
        // passthrough, so without a keychain for SecPKCS12Import (headless
        // CI) this test would only fail as a 302-expectation timeout.
        // Probe the same import up front: skip on keychain-environment
        // statuses, fail on anything else. Also warms the leaf cache.
        guard let engineCA = mitmEngine.ca else {
            return XCTFail("MitMEngine did not build a CA from the test config")
        }
        _ = try mitmIdentityOrSkip(ca: engineCA, host: "www.example.cn")

        // Relay loopback listener that splits the very first TLS ClientHello into two segments
        // and feeds them straight into MitMStreamEndpoint with 0ms gap.
        let relay = try NWListener(using: .tcp, on: .any)
        let q = DispatchQueue(label: "test.mitm.split")
        let relayReady = expectation(description: "relay ready")
        let got302 = expectation(description: "client received 302 redirect")

        relay.stateUpdateHandler = { state in
            if case .ready = state { relayReady.fulfill() }
        }
        relay.newConnectionHandler = { conn in
            conn.start(queue: q)
            let endpoint = MitMStreamEndpoint(
                engine: mitmEngine,
                upstream: DummyStream(),
                dstAddr: "198.51.100.10:443",
                flowID: 1,
                openUpstream: { _ in throw StreamError.closed },
                enforceCustomRules: false
            )
            endpoint.setEventObserver {
                q.async {
                    while true {
                        let r = endpoint.readChunkAndState(maxBytes: 32768).result
                        switch r {
                        case .data(let chunk):
                            conn.send(content: chunk, completion: .contentProcessed { _ in })
                        case .eof:
                            conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                                conn.cancel()
                            })
                            return
                        case .error:
                            conn.cancel()
                            return
                        case .wouldBlock:
                            return
                        }
                    }
                }
            }

            func pumpClient(first: Bool) {
                conn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { data, _, isComplete, _ in
                    if let data, !data.isEmpty {
                        if first && data.count > 10 {
                            let splitAt = data.count - 5
                            let part1 = Data(data.prefix(splitAt))
                            let part2 = Data(data.suffix(from: data.startIndex + splitAt))
                            _ = endpoint.writeNonBlocking(part1)
                            // Immediately deliver tail while NWListener is still binding!
                            _ = endpoint.writeNonBlocking(part2)
                        } else {
                            _ = endpoint.writeNonBlocking(data)
                        }
                    }
                    if isComplete {
                        endpoint.closeWrite()
                        return
                    }
                    pumpClient(first: false)
                }
            }
            pumpClient(first: true)
        }
        relay.start(queue: q)
        wait(for: [relayReady], timeout: 5.0)
        defer { relay.cancel() }

        guard let port = relay.port else { return XCTFail("Missing relay port") }
        let clientTLS = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(clientTLS.securityProtocolOptions, "www.example.cn")
        sec_protocol_options_add_tls_application_protocol(clientTLS.securityProtocolOptions, "http/1.1")
        sec_protocol_options_set_verify_block(clientTLS.securityProtocolOptions, { _, trust, complete in
            let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
            SecTrustSetAnchorCertificates(secTrust, [rootCert] as CFArray)
            SecTrustSetAnchorCertificatesOnly(secTrust, true)
            var err: CFError?
            complete(SecTrustEvaluateWithError(secTrust, &err))
        }, q)

        let client = NWConnection(host: .ipv4(.loopback), port: port, using: NWParameters(tls: clientTLS))
        client.start(queue: q)
        defer { client.cancel() }

        client.send(content: Data("GET /search?q=yamabiko HTTP/1.1\r\nHost: www.example.cn\r\nConnection: close\r\n\r\n".utf8), completion: .contentProcessed { _ in })

        final class RespBox: @unchecked Sendable {
            var buf = Data()
            var fulfilled = false
        }
        let respBox = RespBox()
        func readResp() {
            client.receive(minimumIncompleteLength: 1, maximumLength: 8192) { data, _, isComplete, _ in
                if let data, !data.isEmpty {
                    respBox.buf.append(data)
                }
                let text = String(decoding: respBox.buf, as: UTF8.self)
                if !respBox.fulfilled && text.contains("HTTP/1.1 302") && text.contains("Location: https://www.example.com/search?q=yamabiko") {
                    respBox.fulfilled = true
                    got302.fulfill()
                    return
                }
                if !isComplete {
                    readResp()
                }
            }
        }
        readResp()
        wait(for: [got302], timeout: 10.0)
    }

    func testFakeIPPoolAndFilterWildcards() {
        let pool = FakeIPPool()
        pool.configure(enabled: true, filterPatterns: ["+.internal.test", "time.*.example", "stun.*.*"])

        XCTAssertTrue(pool.matchesFilter("internal.test"))
        XCTAssertTrue(pool.matchesFilter("a.b.internal.test"))
        XCTAssertTrue(pool.matchesFilter("foo.local"))
        XCTAssertTrue(pool.matchesFilter("time.asia.example"))
        XCTAssertTrue(pool.matchesFilter("stun.l.google"))
        XCTAssertFalse(pool.matchesFilter("www.example.com"))

        let ip1 = pool.allocate(domain: "www.example.com")
        let ip2 = pool.allocate(domain: "www.example.com")
        let ip3 = pool.allocate(domain: "api.example.org")
        XCTAssertTrue(FakeIPPool.isFakeIP(ip1))
        XCTAssertEqual(ip1, ip2)
        XCTAssertNotEqual(ip1, ip3)
        XCTAssertEqual(pool.lookupDomain(forIPv4: ip1), "www.example.com")
        XCTAssertEqual(pool.lookupDomain(forIPv4: ip3), "api.example.org")

        // Verify DNS A record synthesis for FakeIP
        let query = Data([
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x03, 0x77, 0x77, 0x77, 0x07, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 0x03, 0x63, 0x6F, 0x6D, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ])
        let resp = PacketDNSInterceptor.buildAResponse(for: query, ipv4HostOrder: ip1, ttl: 1)!
        XCTAssertEqual(resp[0], 0x12)
        XCTAssertEqual(resp[1], 0x34)
        let (_, ips) = PacketDNSInterceptor.extractARecords(from: resp)
        XCTAssertEqual(ips, [ip1])
    }

    func testOrderedClashRulesNoResolveGeoIPAndMatch() {
        let cnPacked = SplitRules.parseAndPackImportedCIDRs("223.5.5.0/24\n")!.packedBase64
        let engine = CustomRuleEngine()
        engine.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "cidr", value: "198.51.100.0/24", action: "direct", noResolve: true),
                CustomRuleEntry(kind: "suffix", value: "example.cn", action: "direct"),
                CustomRuleEntry(kind: "suffix", value: "cn", action: "direct"),
                CustomRuleEntry(kind: "suffix", value: "override.example.cn", action: "proxy"),
                CustomRuleEntry(kind: "geoip", value: "GOOGLE", action: "proxy"),
                CustomRuleEntry(kind: "geoip", value: "CN", action: "direct"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked
        ))

        // First matching rule wins strictly in list order (`example.cn` beats later `override.example.cn`)
        XCTAssertEqual(engine.matchDomain("sub.example.cn")?.action, "direct")
        XCTAssertEqual(engine.matchDomain("override.example.cn")?.action, "direct")
        XCTAssertEqual(engine.matchDomain("foo.cn")?.action, "direct")

        // `no-resolve` CIDR matches real IP without forcing DNS lookup on FakeIP domains
        XCTAssertFalse(engine.needsIPResolution(forDomain: "sub.example.cn"))
        XCTAssertTrue(engine.needsIPResolution(forDomain: "unknown.global.test"))

        let noResolveIP = SplitRules.parseIPv4HostOrder("198.51.100.20")!
        XCTAssertEqual(engine.matchOrdered(domain: nil, realIP: noResolveIP)?.action, "direct")

        let googleIP = SplitRules.parseIPv4HostOrder("142.250.190.14")!
        XCTAssertEqual(engine.matchOrdered(domain: "unknown.global.test", realIP: googleIP)?.by, "geoip:google")

        let cnIP = SplitRules.parseIPv4HostOrder("223.5.5.5")!
        XCTAssertEqual(engine.matchOrdered(domain: "unknown.cn-cdn.test", realIP: cnIP)?.action, "direct")

        // Final MATCH fallback
        XCTAssertEqual(engine.evaluate(domain: "completely-unlisted.example.org").verdict, "proxy")
    }

    func testExternalOnlyDomainRulesWithBuiltinGeoIPCNFallback() {
        let engine = CustomRuleEngine()
        // Without imported rules, built-in *domain* lists must NOT auto-match.
        XCTAssertEqual(engine.evaluate(domain: "taobao.com").verdict, "proxy")
        XCTAssertEqual(engine.evaluate(domain: "taobao.com").matchedBy, "未导入规则（默认走代理）")
        XCTAssertEqual(engine.evaluate(domain: "openai.com").verdict, "proxy")
        XCTAssertEqual(engine.evaluate(domain: "openai.com").matchedBy, "未导入规则（默认走代理）")
        // The China IP table is the one exception: a fresh engine already
        // carries the built-in table so domestic direct/probe sorting is
        // never silently dead for lack of an imported table.
        XCTAssertTrue(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.geoipCNCount, SplitRules.shared.cidrCount)
        XCTAssertGreaterThan(engine.geoipCNCount, 2000)
        XCTAssertTrue(engine.isGeoIPCNIPv4(SplitRules.parseIPv4HostOrder("223.5.5.5")!))
        XCTAssertTrue(engine.isImportedDirectIPv4(SplitRules.parseIPv4HostOrder("223.5.5.5")!))
        XCTAssertFalse(engine.isGeoIPCNIPv4(SplitRules.parseIPv4HostOrder("1.1.1.1")!))

        let packed = SplitRules.parseAndPackImportedCIDRs("# test\n223.5.5.0/24\n10.0.0.0/8\n")!
        XCTAssertEqual(packed.count, 1) // private 10.0.0.0/8 filtered out
        engine.apply(payload: CustomRulePayload(
            rules: [CustomRuleEntry(kind: "geoip", value: "CN", action: "direct")],
            geoipCNPackedBase64: packed.packedBase64
        ))
        XCTAssertFalse(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.geoipCNCount, 1)
        XCTAssertTrue(engine.isImportedDirectIPv4(SplitRules.parseIPv4HostOrder("223.5.5.5")!))
        XCTAssertEqual(engine.matchOrdered(domain: nil, realIP: SplitRules.parseIPv4HostOrder("223.5.5.5")!)?.by, "geoip:cn")
        XCTAssertNil(engine.matchOrdered(domain: nil, realIP: SplitRules.parseIPv4HostOrder("1.1.1.1")!))
        // A usable import replaces the fallback, it does not merge with it:
        // 114.114.114.114 is in the built-in table but not in this import.
        XCTAssertFalse(engine.isGeoIPCNIPv4(SplitRules.parseIPv4HostOrder("114.114.114.114")!))
    }

    func testGeoIPCNBuiltinFallbackOnEmptyOrInvalidImport() {
        let engine = CustomRuleEngine()
        let cnIP = SplitRules.parseIPv4HostOrder("223.5.5.5")!
        let foreignIP = SplitRules.parseIPv4HostOrder("1.1.1.1")!
        let matchProxy = [CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy")]

        // Empty imported table: built-in fallback keeps probe sorting and
        // GEOIP-CN matching alive (regression: this used to disable both).
        engine.apply(payload: CustomRulePayload(rules: matchProxy))
        XCTAssertTrue(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.geoipCNCount, SplitRules.shared.cidrCount)
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.com"))
        XCTAssertTrue(engine.isGeoIPCNIPv4(cnIP))
        XCTAssertFalse(engine.isGeoIPCNIPv4(foreignIP))
        XCTAssertFalse(engine.isGeoIPCNIPv4(SplitRules.parseIPv4HostOrder("192.168.1.1")!))

        // A GEOIP,CN rule resolves against the fallback table.
        engine.apply(payload: CustomRulePayload(rules: [
            CustomRuleEntry(kind: "geoip", value: "CN", action: "direct"),
            CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
        ]))
        XCTAssertTrue(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.matchOrdered(domain: nil, realIP: cnIP)?.by, "geoip:cn")
        XCTAssertEqual(engine.matchOrdered(domain: nil, realIP: foreignIP)?.action, "proxy")

        // Undecodable, or decodable but entirely filtered out (10.0.0.0/8
        // is not a valid public bypass CIDR): still the fallback, never an
        // empty table.
        for bad in ["!!!not-base64!!!", Data([10, 0, 0, 0, 8]).base64EncodedString()] {
            engine.apply(payload: CustomRulePayload(
                rules: matchProxy,
                geoipCNPackedBase64: bad
            ))
            XCTAssertTrue(engine.geoipCNIsBuiltinFallback, bad)
            XCTAssertEqual(engine.geoipCNCount, SplitRules.shared.cidrCount, bad)
            XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.com"), bad)
            XCTAssertTrue(engine.isGeoIPCNIPv4(cnIP), bad)
        }

        // Valid import clears the flag; re-applying an empty import restores
        // the fallback instead of keeping the stale imported table.
        let packed = SplitRules.parseAndPackImportedCIDRs("223.5.5.0/24\n")!
        engine.apply(payload: CustomRulePayload(
            rules: matchProxy,
            geoipCNPackedBase64: packed.packedBase64
        ))
        XCTAssertFalse(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.geoipCNCount, 1)
        engine.apply(payload: CustomRulePayload(rules: matchProxy))
        XCTAssertTrue(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.geoipCNCount, SplitRules.shared.cidrCount)
        XCTAssertTrue(engine.isGeoIPCNIPv4(SplitRules.parseIPv4HostOrder("114.114.114.114")!))

        // reset() (e.g. tunnel started with no rules payload at all) also
        // lands on the fallback, not on an empty table.
        engine.apply(payload: CustomRulePayload(
            rules: matchProxy,
            geoipCNPackedBase64: packed.packedBase64
        ))
        XCTAssertFalse(engine.geoipCNIsBuiltinFallback)
        engine.reset()
        XCTAssertTrue(engine.geoipCNIsBuiltinFallback)
        XCTAssertEqual(engine.geoipCNCount, SplitRules.shared.cidrCount)
        XCTAssertTrue(engine.isUncoveredForProbe(domain: "unknown.example.com"))
        XCTAssertTrue(engine.isGeoIPCNIPv4(cnIP))
    }

    func testCustomRulePayloadZlibCompressionAndSizeBudget() {
        var rules: [CustomRuleEntry] = []
        rules.reserveCapacity(5010)
        for i in 0..<5000 {
            rules.append(CustomRuleEntry(kind: "suffix", value: "rule-\(i % 4000).example.test", action: i % 3 == 0 ? "block" : (i % 2 == 0 ? "direct" : "proxy")))
        }
        rules.append(CustomRuleEntry(kind: "geoip", value: "CN", action: "direct"))
        rules.append(CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"))

        let cidrLines = (0..<4000).map { i -> String in
            let a = 1 + ((i >> 8) % 200)
            let b = i & 0xFF
            if a == 10 || a == 100 || a == 127 || a == 172 || a == 192 || a == 198 {
                return "203.0.\(b).0/24"
            }
            return "\(a).\(b).0.0/16"
        }.joined(separator: "\n")
        let packedCN = SplitRules.parseAndPackImportedCIDRs(cidrLines)!.packedBase64

        let payload = CustomRulePayload(
            rules: rules,
            directCIDRs: ["192.168.0.0/16", "10.0.0.0/8"],
            suppressHTTPS: true,
            fakeIPEnabled: true,
            fakeIPFilter: ["+.local", "*.lan"],
            geoipCNPackedBase64: packedCN
        )

        let encoded = payload.encodeCompressed()
        XCTAssertNotNil(encoded)
        guard let encoded else { return }
        XCTAssertLessThan(encoded.utf8.count, 150_000, "Compressed payload must stay far under Apple's 512 KiB cap")

        let decoded = CustomRulePayload.decodeCompressed(encoded)
        XCTAssertNotNil(decoded)
        guard let decoded else { return }
        XCTAssertEqual(decoded.rules.count, 4002) // 4000 deduped suffix + geoip + match
        XCTAssertEqual(decoded.directCIDRs, payload.directCIDRs)
        XCTAssertEqual(decoded.fakeIPFilter, payload.fakeIPFilter)
        XCTAssertEqual(decoded.geoipCNPackedBase64, payload.geoipCNPackedBase64)
        XCTAssertEqual(decoded.rules.last?.kind, "match")
    }

    func testGeoIPRoutingEndpointProxyUsesDomainNotPoisonedIP() {
        defer { CustomRuleEngine.shared.reset() }
        let cnPacked = SplitRules.parseAndPackImportedCIDRs("223.5.5.0/24\n")!.packedBase64
        CustomRuleEngine.shared.apply(payload: CustomRulePayload(
            rules: [
                CustomRuleEntry(kind: "geoip", value: "CN", action: "direct"),
                CustomRuleEntry(kind: "match", value: "MATCH", action: "proxy"),
            ],
            geoipCNPackedBase64: cnPacked
        ))

        let proxyDone = expectation(description: "proxy dial captured")
        let lock = NSLock()
        var proxyDialed = ""
        let proxyEP = GeoIPRoutingEndpoint(
            domain: "x.example.com",
            port: 443,
            fallbackAddr: "198.18.0.10:443",
            flowID: 1,
            resolveIPv4: { _ in SplitRules.parseIPv4HostOrder("198.51.100.99") },
            openStream: { addr in
                lock.lock(); proxyDialed = addr; lock.unlock()
                proxyDone.fulfill()
                throw StreamError.closed
            },
            openDirect: { _ in XCTFail("Should not dial direct for non-CN IP"); return DirectTCPEndpoint(addr: "127.0.0.1:1") },
            logger: nil
        )
        wait(for: [proxyDone], timeout: 5.0)
        proxyEP.close()
        XCTAssertEqual(proxyDialed, "x.example.com:443")

        let directDone = expectation(description: "direct dial captured")
        var directDialed = ""
        let directEP = GeoIPRoutingEndpoint(
            domain: "cn.example.com",
            port: 443,
            fallbackAddr: "198.18.0.11:443",
            flowID: 2,
            resolveIPv4: { _ in SplitRules.parseIPv4HostOrder("223.5.5.5") },
            openStream: { _ in XCTFail("Should not dial proxy for CN IP"); throw StreamError.closed },
            openDirect: { addr in
                lock.lock(); directDialed = addr; lock.unlock()
                directDone.fulfill()
                return DirectTCPEndpoint(addr: "127.0.0.1:1")
            },
            logger: nil
        )
        wait(for: [directDone], timeout: 5.0)
        directEP.close()
        XCTAssertEqual(directDialed, "223.5.5.5:443")
    }

    func testMitMConfigZlibCompressionAndBodyRewriteJsonDel() {
        let cfg = MitMConfig(
            enabled: true,
            caCertPEM: "CERT",
            caKeyPEM: "KEY",
            hostnames: ["*.example.test"],
            skipVerify: false,
            rewrites: [RewriteRule(pattern: "^https://ads\\.example\\.test/", replacement: "{\"status\":200,\"body\":\"{\\\"ok\\\":true}\"}", kind: "map-local")],
            bodyRewrites: [
                BodyRewriteRule(urlPattern: "^https://api\\.example\\.test/feed", matchPattern: "data.ad_info,data.items.ad", mode: "json-del"),
                BodyRewriteRule(urlPattern: "^https://api\\.example\\.test/text", matchPattern: "PROMO_[0-9]+", replacement: "", mode: "regex"),
            ],
            scripts: [
                MitMScriptRule(name: "strip-ads", type: "http-response", pattern: "^https://api\\.example\\.test/", scriptContent: "var d = JSON.parse($response.body); delete d.ad; $done({body: JSON.stringify(d)});")
            ]
        )
        let z = cfg.encodeCompressed()
        XCTAssertNotNil(z)
        let decoded = MitMConfig.decodeCompressed(z!)
        XCTAssertEqual(decoded, cfg)

        // Verify Map Local evaluation
        let rwEngine = HTTPRewriteEngine(rules: cfg.rewrites)
        let mapReq = Data("GET /banner HTTP/1.1\r\nHost: ads.example.test\r\n\r\n".utf8)
        let mapOut = rwEngine.evaluate(rawRequest: mapReq, scheme: "https", fallbackHost: "ads.example.test")
        XCTAssertNotNil(mapOut?.syntheticResponse)
        let mapText = String(decoding: mapOut!.syntheticResponse!, as: UTF8.self)
        XCTAssertTrue(mapText.contains("HTTP/1.1 200"))
        XCTAssertTrue(mapText.contains("{\"ok\":true}"))

        // Verify ResponseModifierEngine json-del + regex
        let modEngine = ResponseModifierEngine(bodyRewrites: cfg.bodyRewrites, scripts: [])
        let feedJSON = Data("{\"data\":{\"book\":\"ok\",\"ad_info\":{\"x\":1},\"items\":[{\"title\":\"a\",\"ad\":\"banner\"},{\"title\":\"b\"}]}}".utf8)
        let feedMod = modEngine.modifyResponse(url: "https://api.example.test/feed", requestHeaders: [], statusCode: 200, responseHeaders: [("Content-Type", "application/json")], body: feedJSON)
        XCTAssertTrue(feedMod.modified)
        let feedStr = String(decoding: feedMod.body, as: UTF8.self)
        XCTAssertTrue(feedStr.contains("\"book\":\"ok\""))
        XCTAssertFalse(feedStr.contains("ad_info"))
        XCTAssertFalse(feedStr.contains("\"banner\""))

        let textMod = modEngine.modifyResponse(url: "https://api.example.test/text", requestHeaders: [], statusCode: 200, responseHeaders: [], body: Data("hello PROMO_123 world".utf8))
        XCTAssertTrue(textMod.modified)
        XCTAssertEqual(String(decoding: textMod.body, as: UTF8.self), "hello  world")
    }

    func testResponseModifierGzipChunkedAndJavaScriptCoreHooks() throws {
        // Compress sample JSON payload with zlib/gzip framing via compression stream test + verify HTTPResponseCodec chunked
        let sample = "{\"code\":0,\"book\":\"chapter1\",\"ad_info\":{\"banner\":\"promo\"},\"ads\":[{\"id\":1}]}"
        let sampleData = Data(sample.utf8)
        let chunked = Data(("\(String(sampleData.count, radix: 16))\r\n\(sample)\r\n0\r\n\r\n").utf8)
        let rawHTTP = Data("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n".utf8) + chunked
        XCTAssertTrue(HTTPResponseCodec.isComplete(raw: rawHTTP))
        let parsed = HTTPResponseCodec.parse(raw: rawHTTP)!
        let unchunked = HTTPResponseCodec.decodeChunked(parsed.rawBody)
        XCTAssertEqual(unchunked, sampleData)

        let engine = ResponseModifierEngine(
            bodyRewrites: [],
            scripts: [
                MitMScriptRule(
                    name: "req-block",
                    type: "http-request",
                    pattern: "^https://api\\.example\\.test/splash",
                    scriptContent: "$done({response:{status:200,headers:{'Content-Type':'application/json'},body:'{\"blocked\":true}'}});"
                ),
                MitMScriptRule(
                    name: "resp-strip",
                    type: "http-response",
                    pattern: "^https://api\\.example\\.test/book",
                    scriptContent: "let obj = JSON.parse($response.body); delete obj.ad_info; obj.ads = []; $done({body: JSON.stringify(obj)});"
                ),
            ]
        )

        // Request script short-circuit
        let reqSynth = engine.evaluateRequestScripts(method: "GET", url: "https://api.example.test/splash", headers: [], body: Data())
        XCTAssertNotNil(reqSynth)
        XCTAssertTrue(String(decoding: reqSynth!, as: UTF8.self).contains("{\"blocked\":true}"))

        // Response script over chunked JSON
        let mod = engine.modifyResponse(
            url: "https://api.example.test/book",
            requestHeaders: [("User-Agent", "Test")],
            statusCode: 200,
            responseHeaders: [("Content-Type", "application/json")],
            body: unchunked
        )
        XCTAssertTrue(mod.modified)
        let rebuilt = HTTPResponseCodec.rebuild(statusCode: mod.statusCode, statusLine: parsed.statusLine, headers: mod.headers, body: mod.body)
        let outText = String(decoding: rebuilt, as: UTF8.self)
        XCTAssertTrue(outText.contains("HTTP/1.1 200 OK"))
        XCTAssertTrue(outText.contains("\"book\":\"chapter1\""))
        XCTAssertFalse(outText.contains("ad_info"))
        XCTAssertTrue(outText.contains("\"ads\":[]"))
        XCTAssertFalse(outText.lowercased().contains("transfer-encoding:"))
    }
}
