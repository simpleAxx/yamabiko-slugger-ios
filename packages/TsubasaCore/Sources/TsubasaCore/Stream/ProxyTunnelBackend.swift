// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Telemetry snapshot returned by an embedded Go `yamabiko` (`312.25+`) proxy backend.
public struct ProxyTunnelTelemetry: Sendable {
    public var active: String
    public var version: String
    public var secured: Bool
    public var stats: TunnelStatsSnapshot
    public var paths: [PathStat]

    public init(
        active: String = "",
        version: String = "",
        secured: Bool = false,
        stats: TunnelStatsSnapshot = TunnelStatsSnapshot(),
        paths: [PathStat] = []
    ) {
        self.active = active
        self.version = version
        self.secured = secured
        self.stats = stats
        self.paths = paths
    }
}

/// Pluggable proxy tunnel backend (e.g., official Go `yamabiko v1.312.25` embedded inside the iOS extension).
/// Preserves the entire Swift routing/FakeIP/MitM/module/Tailscale layer while delegating the wire protocol
/// to the official Go engine (Bit 15 short headers, multi-path lane striping, new BBR rate control).
public protocol ProxyTunnelBackend: AnyObject, Sendable {
    var supportsRawIPFastPath: Bool { get }
    func start(
        config: TunnelConfig,
        allowHTTP3: Bool,
        deliverPackets: @escaping @Sendable ([Data]) -> Void,
        logger: @escaping @Sendable (String) -> Void
    ) throws
    func pushPackets(_ packets: [Data])
    func stop()
    func dialTCP(addr: String) throws -> any TCPStreamEndpoint
    func queryDNS(server: String, query: Data, timeoutMs: Int) -> Data?
    func telemetry() -> ProxyTunnelTelemetry?
    func engineVersionString() -> String
}

public extension ProxyTunnelBackend {
    var supportsRawIPFastPath: Bool { false }
    func pushPackets(_ packets: [Data]) {}
}
