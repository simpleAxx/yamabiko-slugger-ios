import XCTest
@testable import YamabikoShared

final class ClipboardImportTests: XCTestCase {
    // MARK: URL vs HTTP proxy

    func testSubscriptionURLIsImportURL() {
        let result = ClipboardImporter.parse("https://panel.example.com/sub/token123/nodes.txt")
        XCTAssertEqual(result.kind, .url)
        XCTAssertEqual(result.url?.host, "panel.example.com")
    }

    func testBareHTTPSHostIsImportURL() {
        XCTAssertEqual(ClipboardImporter.parse("https://example.com").kind, .url)
    }

    func testHTTPProxyLinkIsNodeNotURL() {
        let result = ClipboardImporter.parse("http://user:pass@203.0.113.7:8080#hk-http")
        XCTAssertEqual(result.kind, .proxyLinks)
        XCTAssertEqual(result.nodes.count, 1)
        XCTAssertEqual(result.nodes.first?.nodeType, .http)
        XCTAssertEqual(result.nodes.first?.server, "203.0.113.7:8080")
        XCTAssertTrue(result.unsupportedLinks.isEmpty)
    }

    func testHTTPSProxyRecognisedButUnsupported() {
        // TLS-to-proxy: engine speaks plain HTTP CONNECT, must not become
        // a plaintext node.
        let result = ClipboardImporter.parse("https://user:pass@203.0.113.7:8443#tls-proxy")
        XCTAssertEqual(result.kind, .proxyLinks)
        XCTAssertTrue(result.nodes.isEmpty)
        XCTAssertEqual(result.unsupportedLinks.first?.scheme, "https")
        XCTAssertEqual(result.unsupportedLinks.first?.port, 8443)
    }

    func testInstallConfigWrapperExtractsURL() {
        let result = ClipboardImporter.parse(
            "clash://install-config?url=https%3A%2F%2Fexample.com%2Fsub.yaml")
        XCTAssertEqual(result.kind, .url)
        XCTAssertEqual(result.url?.absoluteString, "https://example.com/sub.yaml")
    }

    // MARK: Proxy links

    func testVMessBase64JSONRecognised() {
        let json = #"{"v":"2","ps":"tokyo-vmess","add":"vm.example.com","port":"443","id":"00000000-0000-0000-0000-000000000001","aid":"0","net":"ws","tls":"tls"}"#
        let link = "vmess://" + Data(json.utf8).base64EncodedString()
        let result = ClipboardImporter.parse(link)
        XCTAssertEqual(result.kind, .proxyLinks)
        XCTAssertTrue(result.nodes.isEmpty)
        XCTAssertEqual(result.unsupportedLinks.first?.scheme, "vmess")
        XCTAssertEqual(result.unsupportedLinks.first?.name, "tokyo-vmess")
        XCTAssertEqual(result.unsupportedLinks.first?.host, "vm.example.com")
        XCTAssertEqual(result.unsupportedLinks.first?.port, 443)
    }

    func testVLESSAndTrojanRecognised() {
        let text = """
        vless://00000000-0000-0000-0000-000000000002@vl.example.com:443?security=tls&sni=vl.example.com#osaka-vless
        trojan://secret@tj.example.com:443?sni=tj.example.com#kyoto-trojan
        """
        let result = ClipboardImporter.parse(text)
        XCTAssertEqual(result.kind, .proxyLinks)
        XCTAssertEqual(result.unsupportedLinks.map(\.scheme), ["vless", "trojan"])
        XCTAssertEqual(result.unsupportedLinks.map(\.name), ["osaka-vless", "kyoto-trojan"])
        XCTAssertTrue(result.unsupportedLinks.allSatisfy(\.isWellFormed))
    }

    func testShadowsocksSIP002AndLegacyRecognised() {
        let userinfo = Data("aes-256-gcm:secret".utf8).base64EncodedString()
        let sip002 = ClipboardImporter.parse("ss://\(userinfo)@ss.example.com:8388#ss-node")
        XCTAssertEqual(sip002.unsupportedLinks.first?.host, "ss.example.com")
        XCTAssertEqual(sip002.unsupportedLinks.first?.port, 8388)
        XCTAssertEqual(sip002.unsupportedLinks.first?.name, "ss-node")

        let legacyBody = Data("aes-256-gcm:secret@ss2.example.com:8389".utf8).base64EncodedString()
        let legacy = ClipboardImporter.parse("ss://\(legacyBody)#legacy")
        XCTAssertEqual(legacy.unsupportedLinks.first?.host, "ss2.example.com")
        XCTAssertEqual(legacy.unsupportedLinks.first?.port, 8389)
    }

    func testHysteria2TuicAnyTLSRecognised() {
        let text = """
        hysteria2://pass@hy.example.com:443?sni=hy.example.com#hy2-node
        tuic://00000000-0000-0000-0000-000000000003:pass@tuic.example.com:443#tuic-node
        anytls://pass@at.example.com:8443?sni=at.example.com#anytls-node
        """
        let result = ClipboardImporter.parse(text)
        XCTAssertEqual(result.unsupportedLinks.map(\.scheme), ["hysteria2", "tuic", "anytls"])
    }

    func testSupportedAndUnsupportedMixedLinks() {
        let text = """
        socks5://user:pass@198.51.100.9:1080#socks-node
        vless://00000000-0000-0000-0000-000000000004@vl.example.com:443#vless-node
        """
        let result = ClipboardImporter.parse(text)
        XCTAssertEqual(result.nodes.count, 1)
        XCTAssertEqual(result.nodes.first?.nodeType, .socks5)
        XCTAssertEqual(result.unsupportedLinks.count, 1)
    }

    func testBase64SubscriptionBlobDecoded() {
        let inner = """
        socks5://198.51.100.10:1080#a
        trojan://secret@tj.example.com:443#b
        """
        let blob = Data(inner.utf8).base64EncodedString()
        let result = ClipboardImporter.parse(blob)
        XCTAssertEqual(result.kind, .proxyLinks)
        XCTAssertEqual(result.nodes.count, 1)
        XCTAssertEqual(result.unsupportedLinks.first?.scheme, "trojan")
    }

    // MARK: Config content

    func testClashYAMLProxiesAndRules() {
        let yaml = """
        mixed-port: 7890
        proxies:
          - name: hk-socks
            type: socks5
            server: 198.51.100.20
            port: 1080
            username: u
            password: p
          - {name: jp-vmess, type: vmess, server: vm.example.com, port: 443, uuid: x}
        rules:
          - DOMAIN-SUFFIX,example.com,DIRECT
          - MATCH,PROXY
        """
        let result = ClipboardImporter.parse(yaml)
        XCTAssertEqual(result.kind, .config)
        XCTAssertEqual(result.nodes.count, 1)
        XCTAssertEqual(result.nodes.first?.name, "hk-socks")
        XCTAssertEqual(result.unsupportedLinks.first?.scheme, "vmess")
        XCTAssertEqual(result.rulePack?.rules?.count, 2)
        XCTAssertEqual(result.rulePack?.rules?.first?.action, "direct")
    }

    func testSingBoxJSONOutboundsAndRouteRules() {
        let json = """
        {"outbounds":[
          {"type":"socks","tag":"socks-out","server":"198.51.100.30","server_port":1080,"username":"u","password":"p"},
          {"type":"vless","tag":"vless-out","server":"vl.example.com","server_port":443,"uuid":"x"},
          {"type":"direct","tag":"direct"}
        ],
        "route":{"rules":[
          {"domain_suffix":["example.com"],"outbound":"direct"},
          {"domain_keyword":["ads"],"outbound":"block"}
        ]}}
        """
        let result = ClipboardImporter.parse(json)
        XCTAssertEqual(result.kind, .config)
        XCTAssertEqual(result.nodes.count, 1)
        XCTAssertEqual(result.unsupportedLinks.first?.scheme, "vless")
        XCTAssertEqual(result.rulePack?.rules?.count, 2)
        XCTAssertEqual(result.rulePack?.rules?.last?.action, "block")
    }

    func testSurgeConfigProxyAndRules() {
        let text = """
        [Proxy]
        hk-socks = socks5, 198.51.100.40, 1080, user, pass
        jp-trojan = trojan, tj.example.com, 443, password=secret
        [Rule]
        DOMAIN-SUFFIX,example.com,DIRECT
        FINAL,hk-socks
        """
        let result = ClipboardImporter.parse(text)
        XCTAssertEqual(result.kind, .config)
        XCTAssertEqual(result.nodes.count, 1)
        XCTAssertEqual(result.unsupportedLinks.first?.scheme, "trojan")
        XCTAssertNotNil(result.module)
    }

    func testModuleText() {
        let text = """
        #!name=去广告模块
        [Rule]
        DOMAIN-SUFFIX,ads.example.com,REJECT
        [MITM]
        hostname = *.example.com
        """
        let result = ClipboardImporter.parse(text)
        XCTAssertEqual(result.kind, .module)
        XCTAssertEqual(result.module?.name, "去广告模块")
        XCTAssertEqual(result.module?.mitmHostnames, ["*.example.com"])
    }

    func testPlainRuleLines() {
        let text = """
        DOMAIN-SUFFIX,example.com,DIRECT
        IP-CIDR,203.0.113.0/24,PROXY,no-resolve
        DOMAIN-KEYWORD,tracker,REJECT
        """
        let result = ClipboardImporter.parse(text)
        XCTAssertEqual(result.kind, .rulePack)
        XCTAssertEqual(result.rulePack?.rules?.map(\.action), ["direct", "proxy", "block"])
        XCTAssertEqual(result.rulePack?.rules?.last?.kind, "keyword")
    }

    func testRewriteLines() {
        let result = ClipboardImporter.parse("^https://ads\\.example\\.com/.* reject-dict")
        XCTAssertEqual(result.kind, .rewrites)
        XCTAssertEqual(result.rewrites.first?.kind, .rejectDict)
    }

    func testHostnameListContext() {
        let text = "*.example.com\napi.example.org"
        XCTAssertEqual(ClipboardImporter.parse(text, context: .mitm).kind, .mitmHostnames)
        XCTAssertEqual(ClipboardImporter.parse(text, context: .rules).kind, .rulePack)
    }

    func testUnknownText() {
        XCTAssertEqual(ClipboardImporter.parse("hello world, nothing importable").kind, .unknown)
        XCTAssertEqual(ClipboardImporter.parse("   ").kind, .unknown)
    }
}
