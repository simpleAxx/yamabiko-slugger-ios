import XCTest
@testable import YamabikoShared

/// Upstream v3.5.8 `ports=` multi-port: NodeConfig parse/export round-trip.
final class NodeConfigPortsTests: XCTestCase {

    func testParseImportPortsAndShareURIRoundTrip() throws {
        let node = try NodeConfig.parseImport(
            "tsubasa://secret@example.com:443?transport=udp&ports=443,8443#hk")
        XCTAssertEqual(node.serverPorts, "443,8443")
        XCTAssertTrue(node.shareURI.contains("ports=443,8443") || node.shareURI.contains("ports=443%2C8443"),
                      node.shareURI)
        let reparsed = try NodeConfig.parseImport(node.shareURI)
        XCTAssertEqual(reparsed.serverPorts, "443,8443")
        XCTAssertEqual(reparsed.toTunnelConfig(pskHex: "00", deviceTunAddr: "10.9.0.42/24").serverPorts,
                       [443, 8443])
    }

    func testParseImportWithoutPortsStaysUnset() throws {
        let node = try NodeConfig.parseImport("tsubasa://secret@example.com:443#hk")
        XCTAssertEqual(node.serverPorts, "")
        XCTAssertFalse(node.shareURI.contains("ports="), node.shareURI)
    }

    func testParseImportRejectsBadPorts() {
        for uri in ["tsubasa://secret@example.com:443?ports=0#hk",
                    "tsubasa://secret@example.com:443?ports=443,443#hk",
                    "tsubasa://secret@example.com:443?ports=1,2,3,4,5,6,7,8,9#hk",
                    "tsubasa://secret@example.com:443?transport=tcp&ports=443,8443#hk",
                    "tsubasa://secret@example.com:443?transport=faketcp&ports=443#hk"] {
            XCTAssertThrowsError(try NodeConfig.parseImport(uri), uri)
        }
    }

    func testToTunnelConfigCarriesHello() throws {
        let node = try NodeConfig.parseImport(
            "tsubasa://secret@example.com:443?look=quic&hello=browser#hk")
        XCTAssertEqual(node.hello, "browser")
        XCTAssertEqual(node.toTunnelConfig(pskHex: "00", deviceTunAddr: "10.9.0.42/24").hello,
                       "browser")
        // No look/hello in the link: import stays auto/legacy, not the
        // new-node template's browser default.
        let plain = try NodeConfig.parseImport("tsubasa://secret@example.com:443#hk")
        XCTAssertEqual(plain.toTunnelConfig(pskHex: "00", deviceTunAddr: "10.9.0.42/24").hello, "")
    }

    func testClipboardConfigProxyDraftClearsLookHello() {
        let yaml = """
        proxies:
          - name: hk-socks
            type: socks5
            server: 198.51.100.20
            port: 1080
          - name: jp-http
            type: http
            server: 198.51.100.21
            port: 8080
        """
        let nodes = ClipboardImporter.parse(yaml).nodes
        XCTAssertEqual(nodes.count, 2)
        for node in nodes {
            XCTAssertEqual(node.look, "", node.name)
            XCTAssertEqual(node.hello, "", node.name)
        }
    }

    func testShareURIRoundTripsPathsTransportHello() throws {
        // Panel subscription may push paths=/transport=/hello=; App share
        // export must not drop them (paths was previously lost).
        let node = try NodeConfig.parseImport(
            "tsubasa://secret@example.com:443?look=quic&hello=legacy&transport=auto&paths=2#hk")
        XCTAssertEqual(node.paths, 2)
        let reparsed = try NodeConfig.parseImport(node.shareURI)
        XCTAssertEqual(reparsed.paths, 2)
        XCTAssertEqual(reparsed.transport, "auto")
        XCTAssertEqual(reparsed.hello, "legacy")
    }

    func testNodeConfigServerPortsCodableRoundTrip() throws {
        var node = NodeConfig.emptyTemplate()
        node.serverPorts = "443,8443"
        let data = try JSONEncoder().encode(node)
        XCTAssertEqual(try JSONDecoder().decode(NodeConfig.self, from: data).serverPorts, "443,8443")
    }
}
