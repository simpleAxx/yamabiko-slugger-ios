// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Configuration serialized from the Main App into `PacketTunnelProvider`.
/// `pskHex` is pre-derived via Argon2id in the Main App so the 50 MiB iOS
/// Network Extension NEVER allocates 64 MiB for key derivation.
public struct TunnelConfig: Codable, Equatable, Sendable {
    public var name: String
    public var server: String
    /// Optional explicit server UDP ports (`ports=443,8443`, max 8, v314.03):
    /// when set, UDP dialing is restricted to these ports (no random port-hop).
    public var serverPorts: [UInt16]
    public var pskHex: String
    public var tunAddr: String
    public var tunMTU: Int
    public var transport: String        // "auto" | "udp" | "tcp" | "faketcp" | "faketcp-auto"
    public var tcpSNI: String
    public var tcpInsecure: Bool
    public var portHop: String
    public var portHopInterval: String
    public var paths: Int
    public var obfsEnabled: Bool
    public var obfsPrefix: String       // "quic" | "dtls" | "tls" | "none"
    public var look: String             // "" | "quic" | "tls"
    public var lookName: String         // cover domain for -look (e.g. "www.cloudflare.com"); "" = SiteChooser rotates the built-in pool
    public var hello: String            // "" (auto/legacy negotiation) | "browser" (CapTwoKeys two-key hello) | "legacy"
    public var pqEnabled: Bool          // post-quantum ML-KEM-768 (CapPQ), default true
    public var fakeTCPPort: Int         // optional separate Fake-TCP server port (0 = reuse server port)
    public var fecEnabled: Bool
    public var fecGen: Int
    public var fecMin: Int
    public var fecMax: Int
    public var fecTarget: Double
    public var fecHARQ: Bool
    /// Repairs-per-generation ask cap, official `FECConfig.maxR()` semantics
    /// (v313.91 `relay/config.go`): unset means a full generation, an explicit
    /// value is clamped to the generation size. The old fixed cap of 4 left
    /// residual loss unrecovered at ~15% line loss (ask stuck at 4/gen).
    public var fecMaxR: Int {
        let gen = fecGen > 0 ? fecGen : 16
        return fecMax > 0 ? min(fecMax, gen) : gen
    }
    public var reorder: Bool
    public var keepalive: String
    public var dns: [String]
    public var maxWire: Int
    public var routingPolicy: String    // "rule" | "global" | "direct"
    public var strictPrivacyDNS: Bool
    /// "启用 IPv6" opt-in (default off): in rule/direct mode, domains
    /// judged direct get real AAAA answers and IPv6 traffic bypasses utun
    /// natively instead of being claimed + refused. Global mode and
    /// standalone-proxy tunnels always keep the refuse behaviour so proxy
    /// traffic can never leak over IPv6. Absent in old payloads = off.
    public var directIPv6Enabled: Bool
    /// "无法判定 UDP 直连优先" (default on): in rule mode, outbound UDP that
    /// no explicit rule and no GEOIP-CN entry can classify is relayed
    /// directly instead of entering the proxy tunnel (domestic RTC/VoIP
    /// media). Off restores default-proxy for unknown UDP. Absent in old
    /// payloads = on. See `UDPFlowClassifier`.
    public var udpUnknownDirectPreferred: Bool
    /// Probe DoH + domestic UDP preset (see `DNSSettings`); absent in old
    /// payloads, which decode as the historical `aliyun` default.
    public var dnsSettings: DNSSettings
    public var standaloneProxy: UpstreamProxyConfig?
    public var chainedProxy: UpstreamProxyConfig?
    public var meshExitSpec: String
    /// Mesh name of the entry node for this tunnel. Bare lane specs
    /// (`lane:osaka`) are spliced to `entry>osaka` at dial time, mirroring
    /// the default exit's ENTRY>EXIT relay construction; empty = dial the
    /// lane exit directly.
    public var meshEntryName: String
    /// Fallback node configs (IPv6 nodes first, built by the App) the
    /// engine switches to when this node's UDP data plane stays
    /// blackholed through TCP/TLS escalation (see UDPBlackholePolicy
    /// node-switch threshold). Their own `fallbacks` are stripped by
    /// the App; the engine re-attaches the previous node so a later
    /// blackhole can switch back. Absent in old payloads = none.
    public var fallbacks: [TunnelConfig]

    public var isRuleMode: Bool {
        routingPolicy.lowercased() == "rule"
    }

    public var isDirectMode: Bool {
        routingPolicy.lowercased() == "direct"
    }

    /// Effective IPv6-direct bypass for this tunnel (see
    /// `directIPv6Enabled`): only rule/direct modes without a standalone
    /// proxy may let IPv6 go native-direct.
    public var directIPv6BypassEnabled: Bool {
        directIPv6Enabled && !isGlobalMode && standaloneProxy == nil
    }

    public var isGlobalMode: Bool {
        let p = routingPolicy.lowercased()
        return p != "rule" && p != "direct"
    }

    enum CodingKeys: String, CodingKey {
        case name
        case server
        case serverPorts = "server_ports"
        case pskHex = "psk_hex"
        case tunAddr = "tun_addr"
        case tunMTU = "tun_mtu"
        case transport
        case tcpSNI = "tcp_sni"
        case tcpInsecure = "tcp_insecure"
        case portHop = "port_hop"
        case portHopInterval = "port_hop_interval"
        case paths
        case obfsEnabled = "obfs_enabled"
        case obfsPrefix = "obfs_prefix"
        case look
        case lookName = "look_name"
        case hello
        case pqEnabled = "pq_enabled"
        case fakeTCPPort = "faketcp_port"
        case fecEnabled = "fec_enabled"
        case fecGen = "fec_gen"
        case fecMin = "fec_min"
        case fecMax = "fec_max"
        case fecTarget = "fec_target"
        case fecHARQ = "fec_harq"
        case reorder
        case keepalive
        case dns
        case maxWire = "max_wire"
        case routingPolicy = "routing_policy"
        case strictPrivacyDNS = "strict_privacy_dns"
        case directIPv6Enabled = "direct_ipv6_enabled"
        case udpUnknownDirectPreferred = "udp_unknown_direct_preferred"
        case dnsSettings = "dns_settings"
        case standaloneProxy = "standalone_proxy"
        case chainedProxy = "chained_proxy"
        case meshExitSpec = "mesh_exit_spec"
        case meshEntryName = "mesh_entry_name"
        case fallbacks = "fallback_nodes"
    }

    public init(
        name: String = "",
        server: String,
        serverPorts: [UInt16] = [],
        pskHex: String,
        tunAddr: String = "10.9.0.42/24",
        tunMTU: Int = 1280,
        transport: String = "auto",
        tcpSNI: String = "",
        tcpInsecure: Bool = false,
        portHop: String = "", // anchored on the base port unless a hop range is explicitly configured
        portHopInterval: String = "120s",
        paths: Int = 4,
        obfsEnabled: Bool = true,
        obfsPrefix: String = "quic",
        look: String = "",
        lookName: String = "",
        hello: String = "",
        pqEnabled: Bool = true,
        fakeTCPPort: Int = 0,
        fecEnabled: Bool = true,
        fecGen: Int = 16,
        fecMin: Int = 1,
        fecMax: Int = 0, // 0 = fecGen (official FECConfig.maxR)
        fecTarget: Double = 0.001,
        fecHARQ: Bool = true,
        reorder: Bool = true,
        keepalive: String = "15s",
        dns: [String] = ["1.1.1.1", "8.8.8.8"],
        maxWire: Int = 1360,
        routingPolicy: String = "rule",
        strictPrivacyDNS: Bool = false,
        directIPv6Enabled: Bool = false,
        udpUnknownDirectPreferred: Bool = false,
        dnsSettings: DNSSettings = .default,
        standaloneProxy: UpstreamProxyConfig? = nil,
        chainedProxy: UpstreamProxyConfig? = nil,
        meshExitSpec: String = "",
        meshEntryName: String = "",
        fallbacks: [TunnelConfig] = []
    ) {
        self.name = name
        self.server = server
        self.serverPorts = serverPorts
        self.pskHex = pskHex
        self.tunAddr = tunAddr
        self.tunMTU = tunMTU
        self.transport = transport
        self.tcpSNI = tcpSNI
        self.tcpInsecure = tcpInsecure
        self.portHop = portHop
        self.portHopInterval = portHopInterval
        self.paths = paths
        self.obfsEnabled = obfsEnabled
        self.obfsPrefix = obfsPrefix
        self.look = look
        self.lookName = lookName
        self.hello = hello
        self.pqEnabled = pqEnabled
        self.fakeTCPPort = fakeTCPPort
        self.fecEnabled = fecEnabled
        self.fecGen = fecGen
        self.fecMin = fecMin
        self.fecMax = fecMax
        self.fecTarget = fecTarget
        self.fecHARQ = fecHARQ
        self.reorder = reorder
        self.keepalive = keepalive
        self.dns = dns
        self.maxWire = maxWire
        self.routingPolicy = routingPolicy
        self.strictPrivacyDNS = strictPrivacyDNS
        self.directIPv6Enabled = directIPv6Enabled
        self.udpUnknownDirectPreferred = udpUnknownDirectPreferred
        self.dnsSettings = dnsSettings
        self.standaloneProxy = standaloneProxy
        self.chainedProxy = chainedProxy
        self.meshExitSpec = meshExitSpec
        self.meshEntryName = meshEntryName
        self.fallbacks = fallbacks
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        server = try c.decode(String.self, forKey: .server)
        serverPorts = try c.decodeIfPresent([UInt16].self, forKey: .serverPorts) ?? []
        pskHex = try c.decode(String.self, forKey: .pskHex)
        tunAddr = try c.decodeIfPresent(String.self, forKey: .tunAddr) ?? "10.9.0.42/24"
        tunMTU = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 1280
        transport = try c.decodeIfPresent(String.self, forKey: .transport) ?? "auto"
        tcpSNI = try c.decodeIfPresent(String.self, forKey: .tcpSNI) ?? ""
        tcpInsecure = try c.decodeIfPresent(Bool.self, forKey: .tcpInsecure) ?? false
        portHop = try c.decodeIfPresent(String.self, forKey: .portHop) ?? ""
        portHopInterval = try c.decodeIfPresent(String.self, forKey: .portHopInterval) ?? "120s"
        paths = try c.decodeIfPresent(Int.self, forKey: .paths) ?? 4
        obfsEnabled = try c.decodeIfPresent(Bool.self, forKey: .obfsEnabled) ?? true
        obfsPrefix = try c.decodeIfPresent(String.self, forKey: .obfsPrefix) ?? "quic"
        look = try c.decodeIfPresent(String.self, forKey: .look) ?? ""
        lookName = try c.decodeIfPresent(String.self, forKey: .lookName) ?? ""
        // Absent in old payloads = auto/legacy negotiation (pre-hello behaviour).
        hello = try c.decodeIfPresent(String.self, forKey: .hello) ?? ""
        pqEnabled = try c.decodeIfPresent(Bool.self, forKey: .pqEnabled) ?? true
        fakeTCPPort = try c.decodeIfPresent(Int.self, forKey: .fakeTCPPort) ?? 0
        fecEnabled = try c.decodeIfPresent(Bool.self, forKey: .fecEnabled) ?? true
        fecGen = try c.decodeIfPresent(Int.self, forKey: .fecGen) ?? 16
        fecMin = try c.decodeIfPresent(Int.self, forKey: .fecMin) ?? 1
        fecMax = try c.decodeIfPresent(Int.self, forKey: .fecMax) ?? 0
        fecTarget = try c.decodeIfPresent(Double.self, forKey: .fecTarget) ?? 0.001
        fecHARQ = try c.decodeIfPresent(Bool.self, forKey: .fecHARQ) ?? true
        reorder = try c.decodeIfPresent(Bool.self, forKey: .reorder) ?? true
        keepalive = try c.decodeIfPresent(String.self, forKey: .keepalive) ?? "15s"
        dns = try c.decodeIfPresent([String].self, forKey: .dns) ?? ["1.1.1.1", "8.8.8.8"]
        maxWire = try c.decodeIfPresent(Int.self, forKey: .maxWire) ?? 1360
        routingPolicy = try c.decodeIfPresent(String.self, forKey: .routingPolicy) ?? "rule"
        strictPrivacyDNS = try c.decodeIfPresent(Bool.self, forKey: .strictPrivacyDNS) ?? false
        directIPv6Enabled = try c.decodeIfPresent(Bool.self, forKey: .directIPv6Enabled) ?? false
        udpUnknownDirectPreferred = try c.decodeIfPresent(Bool.self, forKey: .udpUnknownDirectPreferred) ?? false
        dnsSettings = (try? c.decodeIfPresent(DNSSettings.self, forKey: .dnsSettings)) ?? .default
        standaloneProxy = try c.decodeIfPresent(UpstreamProxyConfig.self, forKey: .standaloneProxy)
        chainedProxy = try c.decodeIfPresent(UpstreamProxyConfig.self, forKey: .chainedProxy)
        meshExitSpec = try c.decodeIfPresent(String.self, forKey: .meshExitSpec) ?? ""
        meshEntryName = try c.decodeIfPresent(String.self, forKey: .meshEntryName) ?? ""
        fallbacks = try c.decodeIfPresent([TunnelConfig].self, forKey: .fallbacks) ?? []
        // Range ceilings at the decode boundary (theory): nested
        // fallbacks are stripped, counts and numerics clamped so a
        // hostile/corrupt payload cannot drive huge allocations.
        if fallbacks.count > 16 { fallbacks = Array(fallbacks.prefix(16)) }
        for i in fallbacks.indices { fallbacks[i].fallbacks = [] }
        if serverPorts.count > 64 { serverPorts = Array(serverPorts.prefix(64)) }
        serverPorts = serverPorts.filter { $0 != 0 }
        tunMTU = min(max(tunMTU, 576), 9000)
        paths = min(max(paths, 1), 16)
        fakeTCPPort = (fakeTCPPort >= 1 && fakeTCPPort <= 65535) ? fakeTCPPort : 0
        fecGen = min(max(fecGen, 1), 256)
        fecMin = min(max(fecMin, 0), 256)
        fecMax = min(max(fecMax, 0), 256)
        fecTarget = SafeNumeric.clamp(fecTarget, min: 0, max: 1, fallback: 0.001)
        maxWire = min(max(maxWire, 576), 65507)
        if dns.count > 8 { dns = Array(dns.prefix(8)) }
        name = String(name.prefix(256))
        server = String(server.prefix(512))
        pskHex = String(pskHex.prefix(4096))
        tcpSNI = String(tcpSNI.prefix(253))
        lookName = String(lookName.prefix(253))
        meshExitSpec = String(meshExitSpec.prefix(1024))
        meshEntryName = String(meshEntryName.prefix(256))
    }
}

extension TunnelConfig: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { debugDescription }

    public var debugDescription: String {
        let pskState = pskHex.isEmpty ? "<empty>" : "<redacted>"
        return "TunnelConfig(name: \(name), server: \(server), serverPorts: \(serverPorts), pskHex: \(pskState), tunAddr: \(tunAddr), tunMTU: \(tunMTU), transport: \(transport), tcpSNI: \(tcpSNI), tcpInsecure: \(tcpInsecure), portHop: \(portHop), paths: \(paths), obfs: \(obfsEnabled ? obfsPrefix : "off"), look: \(look.isEmpty ? "off" : "\(look)(\(lookName))"), hello: \(hello.isEmpty ? "auto" : hello), pq: \(pqEnabled), fakeTCPPort: \(fakeTCPPort), fec: \(fecEnabled), routingPolicy: \(routingPolicy), strictPrivacyDNS: \(strictPrivacyDNS), directIPv6: \(directIPv6Enabled), udpUnknownDirect: \(udpUnknownDirectPreferred), dnsPreset: \(dnsSettings.preset.rawValue))"
    }
}

public struct ServerEndpoint: Equatable, Sendable {
    public let host: String
    public let port: UInt16

    public static func parse(_ raw: String) -> ServerEndpoint? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        if s.hasPrefix("[") {
            guard let closeIdx = s.lastIndex(of: "]") else { return nil }
            let rawHost = String(s[s.index(after: s.startIndex)..<closeIdx])
            let host = rawHost.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            let rest = s[s.index(after: closeIdx)...]
            guard !host.isEmpty, rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0 else { return nil }
            return ServerEndpoint(host: host, port: port)
        }
        guard let colon = s.lastIndex(of: ":") else { return nil }
        let host = String(s[..<colon])
        let portStr = String(s[s.index(after: colon)...])
        guard !host.isEmpty, let port = UInt16(portStr), port > 0 else { return nil }
        return ServerEndpoint(host: host, port: port)
    }
}

public enum ConfigParsers {
    public static func decodeHex(_ hex: String) -> Data? {
        let s = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count % 2 == 0, s.count <= 8192 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let byte = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        return out
    }

    /// Upstream `v314.03` (`subscribe/subscribe.go:ParsePorts`): comma-separated
    /// unique UDP ports (`1...65535`, at most `portsMost`). Empty input = unset.
    public static let portsMost = 8

    public static func parsePorts(_ raw: String) throws -> [UInt16] {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return [] }
        var ports: [UInt16] = []
        var seen = Set<UInt16>()
        for part in s.split(separator: ",", omittingEmptySubsequences: false) {
            let tok = part.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let p = UInt16(tok), p > 0, seen.insert(p).inserted else {
                throw TsubasaEngineError.invalidConfig("ports 必须是 1-65535 的不重复端口（如 ports=443,8443）")
            }
            ports.append(p)
        }
        guard ports.count <= portsMost else {
            throw TsubasaEngineError.invalidConfig("ports 最多接受 \(portsMost) 个端口")
        }
        return ports
    }

    public static func parsePortRange(_ raw: String) throws -> (lo: UInt16, hi: UInt16)? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty { return nil }
        let parts = s.split(separator: "-", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let lo = UInt16(parts[0].trimmingCharacters(in: .whitespaces)),
              let hi = UInt16(parts[1].trimmingCharacters(in: .whitespaces)),
              lo > 0, hi >= lo else {
            throw TsubasaEngineError.invalidConfig("端口跳跃范围格式应为 起始端口-结束端口（如 15000-15999）")
        }
        return (lo, hi)
    }

    public static func parseDurationSeconds(_ raw: String, defaultSeconds: Double) -> Double {
        let fallback = SafeNumeric.clamp(defaultSeconds, min: 0, max: 86400, fallback: 0)
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.isEmpty || s.count > 32 { return fallback }
        let parsed: Double?
        if s.hasSuffix("ms") { parsed = Double(s.dropLast(2)).map { $0 / 1000.0 } }
        else if s.hasSuffix("s") { parsed = Double(s.dropLast()) }
        else if s.hasSuffix("m") { parsed = Double(s.dropLast()).map { $0 * 60.0 } }
        else { parsed = Double(s) }
        guard let v = parsed, v.isFinite, v >= 0 else { return fallback }
        return min(v, 86400)
    }
}

// MARK: - v313.05 Hello Capability Cache (`CapTwoKeys`)

public final class HelloCapabilityCache: @unchecked Sendable {
    public static let shared = HelloCapabilityCache()
    public static let unansweredThreshold = 20

    private struct Entry {
        var supportsTwoKeys: Bool = false
        var unanswered: Int = 0
    }

    private let lock = OSAllocatedUnfairLock<[String: Entry]>(initialState: [:])

    public init() {}

    /// Returns `true` if the client should send a legacy duplicate X25519 share (`oneKey = true`),
    /// or `false` to send the Chrome 159 independent X25519 key share (`hello=browser` / `CapTwoKeys`).
    public func useLegacyOneKey(server: String, helloParam: String = "") -> Bool {
        let h = helloParam.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if h == "legacy" || h == "onekey" {
            return true
        }
        if h == "browser" {
            return lock.withLock { st in
                if let e = st[server], e.unanswered >= Self.unansweredThreshold {
                    return true
                }
                return false
            }
        }
        return lock.withLock { st in
            guard let e = st[server] else { return true }
            if e.unanswered >= Self.unansweredThreshold { return true }
            return !e.supportsTwoKeys
        }
    }

    /// Records the negotiated peer `CapTwoKeys` support after a successful handshake.
    public func recordHandshakeSuccess(server: String, peerAnnouncedTwoKeys: Bool) {
        guard server.count <= 512 else { return }
        lock.withLock { st in
            if st.count >= 256, st[server] == nil, let k = st.keys.first { st.removeValue(forKey: k) }
            var e = st[server] ?? Entry()
            e.supportsTwoKeys = peerAnnouncedTwoKeys
            e.unanswered = 0
            st[server] = e
        }
    }

    /// Records an unanswered browser-hello attempt; after 20 consecutive misses falls back to `oneKey = true`.
    public func recordUnanswered(server: String) {
        guard server.count <= 512 else { return }
        lock.withLock { st in
            if st.count >= 256, st[server] == nil, let k = st.keys.first { st.removeValue(forKey: k) }
            var e = st[server] ?? Entry()
            e.unanswered += 1
            if e.unanswered >= Self.unansweredThreshold {
                e.supportsTwoKeys = false
            }
            st[server] = e
        }
    }

    public func reset() {
        lock.withLock { $0.removeAll() }
    }
}

// MARK: - Split Telemetry vs Logs IPC Payloads

public struct TunnelStatsSnapshot: Codable, Equatable, Sendable {
    public var rttMs: Double
    public var minRttMs: Double
    public var btlBwMbps: Double
    public var lossPct: Double
    public var maxWire: Int
    public var delivered: UInt64
    public var recovered: UInt64
    public var bytesUp: UInt64
    public var bytesDown: UInt64
    public var harqNacks: UInt64
    public var harqAnswered: UInt64

    enum CodingKeys: String, CodingKey {
        case rttMs = "rtt_ms"
        case minRttMs = "min_rtt_ms"
        case btlBwMbps = "btlbw_mbps"
        case lossPct = "loss_pct"
        case maxWire = "max_wire"
        case delivered
        case recovered
        case bytesUp = "bytes_up"
        case bytesDown = "bytes_down"
        case harqNacks = "harq_nacks"
        case harqAnswered = "harq_answered"
    }

    public init(
        rttMs: Double = 0,
        minRttMs: Double = 0,
        btlBwMbps: Double = 0,
        lossPct: Double = 0,
        maxWire: Int = 0,
        delivered: UInt64 = 0,
        recovered: UInt64 = 0,
        bytesUp: UInt64 = 0,
        bytesDown: UInt64 = 0,
        harqNacks: UInt64 = 0,
        harqAnswered: UInt64 = 0
    ) {
        self.rttMs = rttMs
        self.minRttMs = minRttMs
        self.btlBwMbps = btlBwMbps
        self.lossPct = lossPct
        self.maxWire = maxWire
        self.delivered = delivered
        self.recovered = recovered
        self.bytesUp = bytesUp
        self.bytesDown = bytesDown
        self.harqNacks = harqNacks
        self.harqAnswered = harqAnswered
    }
}

/// Compact telemetry IPC payload (NO logs array!) sent at ~1 Hz while foregrounded.
public struct TelemetrySnapshot: Codable, Equatable, Sendable {
    public var running: Bool
    public var active: String
    public var transport: String
    public var uptimeSeconds: Int
    public var engineVersion: String
    public var memoryHeadroomMB: Double
    public var stats: TunnelStatsSnapshot
    public var paths: [PathStat]
    public var logSeq: UInt64
    public var logCount: Int
    public var logCap: Int
    public var pqSecured: Bool = false
    public var meshStatus: String = ""
    public var meshPeers: [String] = []
    /// Hot-switch responses only: true when the extension applied
    /// the envelope's rules/MitM payloads (audit P0-12). The app
    /// marks rules/modules/MitM fingerprints applied only then.
    public var hotSwitchApplied: Bool? = nil

    enum CodingKeys: String, CodingKey {
        case running
        case active
        case transport
        case uptimeSeconds = "uptime_s"
        case engineVersion = "version"
        case memoryHeadroomMB = "mem_headroom_mb"
        case stats
        case paths
        case logSeq = "log_seq"
        case logCount = "log_count"
        case logCap = "log_cap"
        case pqSecured = "pq_secured"
        case meshStatus = "mesh_status"
        case meshPeers = "mesh_peers"
        case hotSwitchApplied = "hot_switch_applied"
    }

    public init(
        running: Bool,
        active: String,
        transport: String,
        uptimeSeconds: Int,
        engineVersion: String,
        memoryHeadroomMB: Double,
        stats: TunnelStatsSnapshot,
        paths: [PathStat],
        logSeq: UInt64,
        logCount: Int,
        logCap: Int,
        pqSecured: Bool = false,
        meshStatus: String = "",
        meshPeers: [String] = [],
        hotSwitchApplied: Bool? = nil
    ) {
        self.running = running
        self.active = active
        self.transport = transport
        self.uptimeSeconds = uptimeSeconds
        self.engineVersion = engineVersion
        self.memoryHeadroomMB = memoryHeadroomMB
        self.stats = stats
        self.paths = paths
        self.logSeq = logSeq
        self.logCount = logCount
        self.logCap = logCap
        self.pqSecured = pqSecured
        self.meshStatus = meshStatus
        self.meshPeers = meshPeers
        self.hotSwitchApplied = hotSwitchApplied
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        running = try c.decode(Bool.self, forKey: .running)
        active = try c.decode(String.self, forKey: .active)
        transport = try c.decode(String.self, forKey: .transport)
        uptimeSeconds = try c.decode(Int.self, forKey: .uptimeSeconds)
        engineVersion = try c.decode(String.self, forKey: .engineVersion)
        memoryHeadroomMB = try c.decode(Double.self, forKey: .memoryHeadroomMB)
        stats = try c.decode(TunnelStatsSnapshot.self, forKey: .stats)
        paths = try c.decode([PathStat].self, forKey: .paths)
        logSeq = try c.decode(UInt64.self, forKey: .logSeq)
        logCount = try c.decode(Int.self, forKey: .logCount)
        logCap = try c.decode(Int.self, forKey: .logCap)
        pqSecured = try c.decodeIfPresent(Bool.self, forKey: .pqSecured) ?? false
        meshStatus = try c.decodeIfPresent(String.self, forKey: .meshStatus) ?? ""
        meshPeers = try c.decodeIfPresent([String].self, forKey: .meshPeers) ?? []
        hotSwitchApplied = try c.decodeIfPresent(Bool.self, forKey: .hotSwitchApplied)
    }
}

/// Separate diagnostics logs IPC payload — fetched on-demand when Settings/Logs is opened.
public struct LogsSnapshot: Codable, Equatable, Sendable {
    public var logs: [String]
    public var logSeq: UInt64
    public var logCap: Int

    enum CodingKeys: String, CodingKey {
        case logs
        case logSeq = "log_seq"
        case logCap = "log_cap"
    }
}

// MARK: - Circular Ring Logger + os.Logger

public final class RingLogger: @unchecked Sendable {
    public static let defaultCapacity = 120
    private static let maxLineLength = 320

    private struct State {
        var buf: [String]
        var head: Int = 0
        var count: Int = 0
        var seq: UInt64 = 0
    }

    public let capacity: Int
    private let lock: OSAllocatedUnfairLock<State>
    private let osLog = Logger(subsystem: "com.theslugger.yamabiko", category: "TsubasaCore")
    private let formatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm:ss"
        return f
    }()

    public init(capacity: Int = RingLogger.defaultCapacity) {
        let cap = max(16, capacity)
        self.capacity = cap
        self.lock = OSAllocatedUnfairLock(initialState: State(buf: [String](repeating: "", count: cap)))
    }

    public func log(_ message: String) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        osLog.notice("\(trimmed, privacy: .private)")

        let ts = formatter.string(from: Date())
        var line = "\(ts) \(trimmed)"
        if line.count > Self.maxLineLength {
            line = String(line.prefix(Self.maxLineLength)) + "…"
        }
        let finalLine = line
        lock.withLock { st in
            st.buf[st.head] = finalLine
            st.head = (st.head + 1) % capacity
            if st.count < capacity {
                st.count += 1
            }
            st.seq &+= 1
        }
    }

    public func meta() -> (count: Int, seq: UInt64, cap: Int) {
        lock.withLock { ($0.count, $0.seq, capacity) }
    }

    public func snapshot() -> LogsSnapshot {
        lock.withLock { st in
            var out: [String] = []
            out.reserveCapacity(st.count)
            let start = (st.head - st.count + capacity) % capacity
            for i in 0..<st.count {
                out.append(st.buf[(start + i) % capacity])
            }
            return LogsSnapshot(logs: out, logSeq: st.seq, logCap: capacity)
        }
    }
}

public struct ServerProbeResult: Sendable, Equatable {
    public let ok: Bool
    public let rttMs: Int
    public let message: String

    public init(ok: Bool, rttMs: Int, message: String) {
        self.ok = ok
        self.rttMs = rttMs
        self.message = message
    }
}

public enum TsubasaEngineError: Error, LocalizedError {
    case invalidConfig(String)
    case dnsFailed(String)
    case socketFailed(String)
    case handshakeTimeout
    case handshakeFailed(String)
    case cancelled

    public var errorDescription: String? {
        switch self {
        case .invalidConfig(let m): return m
        case .dnsFailed(let m): return "DNS 解析失败: \(m)"
        case .socketFailed(let m): return "套接字初始化失败: \(m)"
        case .handshakeTimeout: return "握手超时，服务器无响应"
        case .handshakeFailed(let m): return "握手失败: \(m)"
        case .cancelled: return "连接已取消"
        }
    }
}

/// Available memory headroom before iOS Jetsam terminates the Network Extension (in MB).
/// On macOS returns 0.0 (unconstrained).
public func currentProcessMemoryHeadroomMB() -> Double {
    #if os(iOS)
    let bytes = os_proc_available_memory()
    return Double(bytes) / (1024.0 * 1024.0)
    #else
    return 0
    #endif
}
