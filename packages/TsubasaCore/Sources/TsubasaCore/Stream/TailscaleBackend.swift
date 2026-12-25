// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Configuration for connecting to a Tailscale / Headscale mesh node inside the tunnel extension.
public struct TailscaleConfig: Codable, Equatable, Sendable {
    public var name: String
    public var authKey: String
    public var controlURL: String
    public var hostname: String
    public var tailnetDomain: String
    public var routes: [String]
    public var exitNode: String
    public var ephemeral: Bool
    public var acceptRoutes: Bool
    public var mode: String

    enum CodingKeys: String, CodingKey {
        case name
        case authKey = "auth_key"
        case controlURL = "control_url"
        case hostname
        case tailnetDomain = "tailnet_domain"
        case routes
        case exitNode = "exit_node"
        case ephemeral
        case acceptRoutes = "accept_routes"
        case mode
    }

    public init(
        name: String = "tailscale",
        authKey: String = "",
        controlURL: String = "",
        hostname: String = "",
        tailnetDomain: String = "",
        routes: [String] = ["100.64.0.0/10"],
        exitNode: String = "",
        ephemeral: Bool = true,
        acceptRoutes: Bool = true,
        mode: String = "on_demand"
    ) {
        self.name = name
        self.authKey = authKey
        self.controlURL = controlURL
        self.hostname = hostname
        self.tailnetDomain = tailnetDomain
        self.routes = routes
        self.exitNode = exitNode
        self.ephemeral = ephemeral
        self.acceptRoutes = acceptRoutes
        self.mode = mode
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? "tailscale"
        authKey = try c.decodeIfPresent(String.self, forKey: .authKey) ?? ""
        controlURL = try c.decodeIfPresent(String.self, forKey: .controlURL) ?? ""
        hostname = try c.decodeIfPresent(String.self, forKey: .hostname) ?? ""
        tailnetDomain = try c.decodeIfPresent(String.self, forKey: .tailnetDomain) ?? ""
        routes = try c.decodeIfPresent([String].self, forKey: .routes) ?? ["100.64.0.0/10"]
        exitNode = try c.decodeIfPresent(String.self, forKey: .exitNode) ?? ""
        ephemeral = try c.decodeIfPresent(Bool.self, forKey: .ephemeral) ?? true
        acceptRoutes = try c.decodeIfPresent(Bool.self, forKey: .acceptRoutes) ?? true
        mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "on_demand"
    }
}

/// Factory closure dialing a TCP flow over the embedded Tailscale mesh network.
public typealias TailscaleTCPDialer = @Sendable (String) throws -> any TCPStreamEndpoint

/// Pure routing helpers for automatic Tailscale CGNAT, subnet, and MagicDNS matching.
public enum TailscaleRouting {
    public static let cgnatCIDR = IPv4CIDR(network: 0x6440_0000, prefixLen: 10) // 100.64.0.0/10

    public static func isTailscaleCGNAT(_ ip: UInt32) -> Bool {
        (ip & 0xFFC0_0000) == 0x6440_0000
    }

    public static func parseCIDRs(_ raw: [String], alwaysIncludeCGNAT: Bool = true) -> [IPv4CIDR] {
        var out: [IPv4CIDR] = []
        var seen = Set<String>()
        if alwaysIncludeCGNAT {
            out.append(cgnatCIDR)
            seen.insert(cgnatCIDR.cidrString)
        }
        for item in raw {
            guard let cidr = CustomRuleEngine.parseCIDR(item) else { continue }
            if seen.insert(cidr.cidrString).inserted {
                out.append(cidr)
            }
        }
        return out
    }

    public static func matchesIP(_ ip: UInt32, routes: [IPv4CIDR]) -> Bool {
        if isTailscaleCGNAT(ip) { return true }
        for c in routes {
            if ip >= c.network && ip <= c.end { return true }
        }
        return false
    }

    public static func matchesHost(_ rawHost: String, suffixes: [String]) -> Bool {
        let host = rawHost
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else { return false }
        if host == "ts.net" || host.hasSuffix(".ts.net") {
            return true
        }
        for raw in suffixes {
            let s = raw
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            guard !s.isEmpty else { continue }
            let clean = s.hasPrefix("*.") ? String(s.dropFirst(2)) : (s.hasPrefix("+.") ? String(s.dropFirst(2)) : s)
            guard !clean.isEmpty else { continue }
            if host == clean || host.hasSuffix(".\(clean)") {
                return true
            }
        }
        return false
    }
}

/// Pluggable Tailscale backend implemented by the iOS extension's embedded Go `tsnet` archive.
public protocol TailscaleBackend: AnyObject, Sendable {
    func start(config: TailscaleConfig, stateDir: String, logger: @escaping @Sendable (String) -> Void) throws
    func stop()
    func dialTCP(addr: String) throws -> any TCPStreamEndpoint
    func lookupIPv4(host: String) -> UInt32?
    func statusSummary() -> String
    func setDefaultInterface(name: String, index: UInt32)
    func ensureStartedAsync()
}

public extension TailscaleBackend {
    func setDefaultInterface(name: String, index: UInt32) {}
    func ensureStartedAsync() {}
}
