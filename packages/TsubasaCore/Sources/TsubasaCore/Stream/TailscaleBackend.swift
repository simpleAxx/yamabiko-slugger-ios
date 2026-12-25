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
        acceptRoutes: Bool = true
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
    }
}

/// Factory closure dialing a TCP flow over the embedded Tailscale mesh network.
public typealias TailscaleTCPDialer = @Sendable (String) throws -> any TCPStreamEndpoint

/// Pluggable Tailscale backend implemented by the iOS extension's embedded Go `tsnet` archive.
public protocol TailscaleBackend: AnyObject, Sendable {
    func start(config: TailscaleConfig, stateDir: String, logger: @escaping @Sendable (String) -> Void) throws
    func stop()
    func dialTCP(addr: String) throws -> any TCPStreamEndpoint
    func lookupIPv4(host: String) -> UInt32?
    func statusSummary() -> String
}
