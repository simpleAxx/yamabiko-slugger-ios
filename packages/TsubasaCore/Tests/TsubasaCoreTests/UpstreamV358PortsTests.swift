import Foundation
import XCTest
@testable import TsubasaCore

/// Upstream theslugger v3.5.8 / tsubasa v314.03 port: `ports=` multi-port
/// dialing (`ConfigParsers.parsePorts`) and SiteChooser `atPort`/`odd` guard.
final class UpstreamV358PortsTests: XCTestCase {

    // MARK: parsePorts

    func testParsePortsValid() throws {
        XCTAssertEqual(try ConfigParsers.parsePorts(""), [])
        XCTAssertEqual(try ConfigParsers.parsePorts("  "), [])
        XCTAssertEqual(try ConfigParsers.parsePorts("443"), [443])
        XCTAssertEqual(try ConfigParsers.parsePorts("443,8443"), [443, 8443])
        XCTAssertEqual(try ConfigParsers.parsePorts(" 443 , 8443 ,9001 "), [443, 8443, 9001])
        XCTAssertEqual(try ConfigParsers.parsePorts("1,2,3,4,5,6,7,65535").count, ConfigParsers.portsMost)
    }

    func testParsePortsRejects() {
        for raw in ["0", "65536", "-1", "abc", "443,443", "443,,8443", "443,", ",443",
                    "1,2,3,4,5,6,7,8,9"] { // 9 > portsMost
            XCTAssertThrowsError(try ConfigParsers.parsePorts(raw), raw)
        }
    }

    func testTunnelConfigServerPortsCodableRoundTrip() throws {
        var cfg = TunnelConfig(server: "example.com:443", serverPorts: [443, 8443], pskHex: "00")
        let data = try JSONEncoder().encode(cfg)
        cfg = try JSONDecoder().decode(TunnelConfig.self, from: data)
        XCTAssertEqual(cfg.serverPorts, [443, 8443])
        // Payloads from before `server_ports` existed decode as unset.
        let legacy = #"{"server":"example.com:443","psk_hex":"00"}"#.data(using: .utf8)!
        XCTAssertEqual(try JSONDecoder().decode(TunnelConfig.self, from: legacy).serverPorts, [])
    }

    func testTunnelConfigHelloCodableRoundTripAndLegacy() throws {
        var cfg = TunnelConfig(server: "example.com:443", pskHex: "00",
                               look: "quic", hello: "browser")
        cfg = try JSONDecoder().decode(TunnelConfig.self, from: JSONEncoder().encode(cfg))
        XCTAssertEqual(cfg.hello, "browser")
        // Payloads from before `hello` existed decode as auto/legacy ("").
        let legacy = #"{"server":"example.com:443","psk_hex":"00"}"#.data(using: .utf8)!
        XCTAssertEqual(try JSONDecoder().decode(TunnelConfig.self, from: legacy).hello, "")
    }

    // MARK: atPort / spends

    func testAtPortKeying() {
        XCTAssertEqual(SiteChooser.atPort("www.dell.com", port: 0), "www.dell.com")
        XCTAssertEqual(SiteChooser.atPort("www.dell.com", port: 443), "www.dell.com:443")
        XCTAssertNotEqual(SiteChooser.atPort("www.dell.com", port: 443),
                          SiteChooser.atPort("www.dell.com", port: 8443))
    }

    func testSpends() {
        // max((credit - max(credit/5, 4)) / 2, 1)
        XCTAssertEqual(SiteChooser.spends(100), 40)
        XCTAssertEqual(SiteChooser.spends(10), 3)
        XCTAssertEqual(SiteChooser.spends(0), 1)
        XCTAssertEqual(SiteChooser.spends(800), 320)
    }

    // MARK: odd guard band

    /// Establishes a believed cut rule (median 100) without blaming any site:
    /// empty-name cuts only feed the cut statistics.
    private func establishRule(_ chooser: SiteChooser, kind: String, at t0: Date) {
        chooser.noteFlowCut(kind: kind, name: "", packets: 100, begun: t0, fell: t0.addingTimeInterval(10))
        chooser.noteFlowCut(kind: kind, name: "", packets: 100,
                            begun: t0.addingTimeInterval(20), fell: t0.addingTimeInterval(30))
        let (usual, isRule) = chooser.far(kind: kind, now: t0.addingTimeInterval(30)).count()
        XCTAssertEqual(usual, 100)
        XCTAssertTrue(isRule)
    }

    func testOddGuardFirstEarlyCutDoesNotBlacklist() {
        let chooser = SiteChooser()
        let kind = "example.com udp"
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        establishRule(chooser, kind: kind, at: t0)
        // spends(100)=40, early = packets < 80. First early cut on (site, 443):
        // odd guard absorbs it — no `off` entry at all.
        chooser.noteFlowCut(kind: kind, name: "www.dell.com", port: 443, packets: 10,
                            begun: t0.addingTimeInterval(40), fell: t0.addingTimeInterval(50))
        var far = chooser.far(kind: kind, now: t0.addingTimeInterval(50))
        XCTAssertNil(far.off["www.dell.com:443"])
        XCTAssertNil(far.off["www.dell.com"])
        // Second early cut on the same (site, port) blacklists only that pair,
        // with a shortened cool-off (expiry = fell + time-since-first-anomaly).
        chooser.noteFlowCut(kind: kind, name: "www.dell.com", port: 443, packets: 10,
                            begun: t0.addingTimeInterval(60), fell: t0.addingTimeInterval(70))
        far = chooser.far(kind: kind, now: t0.addingTimeInterval(70))
        let offAt = far.off["www.dell.com:443"]
        XCTAssertNotNil(offAt)
        XCTAssertNil(far.off["www.dell.com:8443"], "other ports stay usable")
        XCTAssertNil(far.off["www.dell.com"], "plain site key untouched")
        // Shortened: off timestamp is backdated by (24h - 20s), so it expires
        // 20s after the second cut instead of a full 24h later.
        if let offAt {
            XCTAssertEqual(offAt.timeIntervalSince(t0), 70 + 20 - SiteChooser.siteCutForSeconds, accuracy: 0.001)
            let later = chooser.far(kind: kind, now: t0.addingTimeInterval(70 + 21))
            XCTAssertNil(later.off["www.dell.com:443"], "shortened cool-off already expired")
        }
    }

    func testOddGuardProtectsKnownGoodSitePort() {
        let chooser = SiteChooser()
        let kind = "example.com udp"
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        establishRule(chooser, kind: kind, at: t0)
        XCTAssertTrue(chooser.noteFlowWentOn(kind: kind, name: "www.dell.com", port: 8443,
                                             now: t0.addingTimeInterval(40)))
        // Non-early cut (100 >= 80, < 800) on a known-good (site, port) is
        // still absorbed once by the odd guard.
        chooser.noteFlowCut(kind: kind, name: "www.dell.com", port: 8443, packets: 100,
                            begun: t0.addingTimeInterval(50), fell: t0.addingTimeInterval(60))
        var far = chooser.far(kind: kind, now: t0.addingTimeInterval(60))
        XCTAssertNotNil(far.on["www.dell.com:8443"])
        XCTAssertNil(far.off["www.dell.com:8443"])
        // A repeat cut removes it from `on` and blacklists the pair for 24h.
        chooser.noteFlowCut(kind: kind, name: "www.dell.com", port: 8443, packets: 100,
                            begun: t0.addingTimeInterval(70), fell: t0.addingTimeInterval(80))
        far = chooser.far(kind: kind, now: t0.addingTimeInterval(80))
        XCTAssertNil(far.on["www.dell.com:8443"])
        XCTAssertEqual(far.off["www.dell.com:8443"], t0.addingTimeInterval(80))
    }

    func testFlowWentOnClearsOddAndOffForPairOnly() {
        let chooser = SiteChooser()
        let kind = "example.com udp"
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        establishRule(chooser, kind: kind, at: t0)
        // Two early cuts blacklist (site, 443); going on afterwards clears it.
        chooser.noteFlowCut(kind: kind, name: "www.dell.com", port: 443, packets: 10,
                            begun: t0.addingTimeInterval(40), fell: t0.addingTimeInterval(50))
        chooser.noteFlowCut(kind: kind, name: "www.dell.com", port: 443, packets: 10,
                            begun: t0.addingTimeInterval(60), fell: t0.addingTimeInterval(70))
        XCTAssertNotNil(chooser.far(kind: kind, now: t0.addingTimeInterval(70)).off["www.dell.com:443"])
        chooser.noteFlowWentOn(kind: kind, name: "www.dell.com", port: 443, now: t0.addingTimeInterval(80))
        let far = chooser.far(kind: kind, now: t0.addingTimeInterval(80))
        XCTAssertNil(far.off["www.dell.com:443"])
        XCTAssertNotNil(far.on["www.dell.com:443"])
        XCTAssertNil(far.on["www.dell.com:8443"])
    }

    func testPrimarySitePrefersKnownGoodSiteOnSamePortOnly() {
        let chooser = SiteChooser()
        let kind = "example.com udp"
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
        establishRule(chooser, kind: kind, at: t0)
        let psk = Data(repeating: 7, count: 32)
        let list = chooser.names(given: "", psk: psk, server: "example.com:443", now: t0)
        let good = list[5]
        chooser.noteFlowWentOn(kind: kind, name: good, port: 8443, now: t0.addingTimeInterval(40))
        XCTAssertEqual(
            chooser.primarySite(given: "", psk: psk, server: "example.com:443",
                                kind: kind, port: 8443, now: t0.addingTimeInterval(50)),
            good)
        // On a different port the known-good pair does not apply; first fresh site wins.
        XCTAssertEqual(
            chooser.primarySite(given: "", psk: psk, server: "example.com:443",
                                kind: kind, port: 443, now: t0.addingTimeInterval(50)),
            list[0])
    }
}
