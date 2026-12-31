import Foundation
import XCTest
@testable import TsubasaCore

/// Upstream theslugger v3.5.8 / tsubasa v314.03 hardening ports:
/// cloud-metadata blacklist, Mesh places filter inputs, DNS bypassDomains.
final class UpstreamV358HardeningTests: XCTestCase {

    func testCloudMetadataBlacklist() throws {
        for raw in ["169.254.169.254", "169.254.170.2", "169.254.170.23",
                    "169.254.0.23",       // Tencent Cloud
                    "100.100.100.200",    // Alibaba Cloud
                    "168.63.129.16", "192.0.0.192",
                    "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "fd00:a9fe:a9fe::1"] {
            let ip = try XCTUnwrap(MeshIP.parse(raw), raw)
            XCTAssertTrue(ip.isCloudMetadata, raw)
            XCTAssertFalse(ip.isPubliclyReachable, raw)
        }
        for raw in ["8.8.8.8", "203.0.113.10", "100.100.100.201", "169.254.169.253"] {
            let ip = try XCTUnwrap(MeshIP.parse(raw), raw)
            XCTAssertFalse(ip.isCloudMetadata, raw)
        }
        XCTAssertTrue(try XCTUnwrap(MeshIP.parse("8.8.8.8")).isPubliclyReachable)
        // Private / CGNAT self-reported addresses stay unreachable (reachedAt filter).
        XCTAssertFalse(try XCTUnwrap(MeshIP.parse("192.168.1.1")).isPubliclyReachable)
        XCTAssertFalse(try XCTUnwrap(MeshIP.parse("100.64.1.1")).isPubliclyReachable)
    }

    func testBypassDomainsNormalization() {
        let interceptor = PacketDNSInterceptor(
            virtualDNS: "10.9.0.254",
            domainProbeEnabled: false,
            bypassDomains: ["VPN.Example.COM.", "203.0.113.10", "[2001:db8::1]", ""],
            sendToTunnel: { _ in },
            deliverToTUN: { _ in }
        )
        defer { interceptor.stop() }
        XCTAssertTrue(interceptor.isBypassDomain("vpn.example.com"))
        XCTAssertTrue(interceptor.isBypassDomain("VPN.EXAMPLE.COM."))
        XCTAssertFalse(interceptor.isBypassDomain("other.example.com"))
        XCTAssertFalse(interceptor.isBypassDomain("203.0.113.10"))
        interceptor.setBypassDomains(["alt.example.com"])
        XCTAssertFalse(interceptor.isBypassDomain("vpn.example.com"))
        XCTAssertTrue(interceptor.isBypassDomain("alt.example.com"))
    }
}
