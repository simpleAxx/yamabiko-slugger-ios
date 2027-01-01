import Foundation
import TsubasaCore

public enum NodeType: String, Codable, CaseIterable, Equatable, Sendable {
    case tsubasa
    case socks5
    case http

    public var title: String {
        switch self {
        case .tsubasa: return "Tsubasa"
        case .socks5: return "SOCKS5"
        case .http: return "HTTP"
        }
    }
}

public enum NodeSource: String, Codable, Equatable, Sendable {
    case subscription
    case manual

    public var title: String {
        switch self {
        case .subscription: return "订阅"
        case .manual: return "手动"
        }
    }
}

public enum RewriteKind: String, CaseIterable, Codable, Identifiable, Sendable {
    case reject
    case reject200 = "reject-200"
    case rejectImg = "reject-img"
    case rejectDict = "reject-dict"
    case rejectArray = "reject-array"
    case redirect302 = "302"
    case redirect307 = "307"
    case url
    case headerReplace = "header-replace"
    case headerDel = "header-del"
    case mapLocal = "map-local"

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .reject: return "拒绝 (403)"
        case .reject200: return "空响应 (200)"
        case .rejectImg: return "空白图 (1x1 GIF)"
        case .rejectDict: return "空对象 ({})"
        case .rejectArray: return "空数组 ([])"
        case .redirect302: return "302 重定向"
        case .redirect307: return "307 重定向"
        case .url: return "URL 透明重写"
        case .headerReplace: return "替换请求头"
        case .headerDel: return "删除请求头"
        case .mapLocal: return "本地映射 (map-local)"
        }
    }

    public var replacementPlaceholder: String {
        switch self {
        case .redirect302, .redirect307, .url: return "https://example.com/$1"
        case .headerReplace: return "User-Agent: CustomUA/1.0"
        case .headerDel: return "X-Requested-With"
        case .mapLocal: return "{\"status\":200,\"body\":\"{}\"}"
        default: return "（无需填写）"
        }
    }

    public var needsReplacement: Bool {
        switch self {
        case .redirect302, .redirect307, .url, .headerReplace, .headerDel, .mapLocal: return true
        default: return false
        }
    }
}

public struct RewriteRuleItem: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var enabled: Bool
    public var pattern: String
    public var replacement: String
    public var kind: RewriteKind

    public init(id: UUID = UUID(), enabled: Bool = true, pattern: String, replacement: String = "", kind: RewriteKind = .reject) {
        self.id = id
        self.enabled = enabled
        self.pattern = pattern
        self.replacement = replacement
        self.kind = kind
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        pattern = try c.decode(String.self, forKey: .pattern)
        replacement = try c.decodeIfPresent(String.self, forKey: .replacement) ?? ""
        kind = try c.decodeIfPresent(RewriteKind.self, forKey: .kind) ?? .reject
    }
}

public struct MitMSettings: Codable, Equatable, Sendable {
    public var enabled: Bool = false
    public var skipVerify: Bool = false
    public var caCertPEM: String = ""
    /// CA private key, held in memory only. `VPNManager.saveConfig` strips it
    /// from the persisted `config.json` once the key is verified in the
    /// Keychain (shared app/extension group, private group as fallback); it is
    /// only written back to disk if every Keychain write fails, so an existing
    /// trusted CA is never lost. Legacy config files may still contain it and
    /// are migrated on load.
    public var caKeyPEM: String = ""
    public var caFingerprint: String = ""
    public var hostnames: [String] = []
    public var rewrites: [RewriteRuleItem] = []

    public var hasCA: Bool {
        !caCertPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !caKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public init(
        enabled: Bool = false,
        skipVerify: Bool = false,
        caCertPEM: String = "",
        caKeyPEM: String = "",
        caFingerprint: String = "",
        hostnames: [String] = [],
        rewrites: [RewriteRuleItem] = []
    ) {
        self.enabled = enabled
        self.skipVerify = skipVerify
        self.caCertPEM = caCertPEM
        self.caKeyPEM = caKeyPEM
        self.caFingerprint = caFingerprint
        self.hostnames = hostnames
        self.rewrites = rewrites
    }

    public func toCoreConfig() -> MitMConfig {
        MitMConfig(
            enabled: enabled && hasCA,
            caCertPEM: caCertPEM,
            caKeyPEM: caKeyPEM,
            caKeyFingerprint: caFingerprint,
            hostnames: hostnames,
            skipVerify: skipVerify,
            rewrites: rewrites.map {
                RewriteRule(enabled: $0.enabled, pattern: $0.pattern, replacement: $0.replacement, kind: $0.kind.rawValue)
            }
        )
    }
}

public struct ModuleScriptItem: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var enabled: Bool
    public var name: String
    public var type: String // "http-response" | "http-request"
    public var pattern: String
    public var requiresBody: Bool
    public var maxSize: Int
    public var scriptURL: String
    public var scriptContent: String
    public var argument: String

    public init(
        id: UUID = UUID(),
        enabled: Bool = true,
        name: String,
        type: String = "http-response",
        pattern: String,
        requiresBody: Bool = true,
        maxSize: Int = 524_288,
        scriptURL: String = "",
        scriptContent: String = "",
        argument: String = ""
    ) {
        self.id = id
        self.enabled = enabled
        self.name = name
        self.type = type
        self.pattern = pattern
        self.requiresBody = requiresBody
        self.maxSize = maxSize > 0 ? maxSize : 524_288
        self.scriptURL = scriptURL
        self.scriptContent = scriptContent
        self.argument = argument
    }
}

public struct YamabikoModule: Identifiable, Codable, Equatable, Sendable {
    public var id: String
    public var enabled: Bool
    public var name: String
    public var desc: String
    public var author: String
    public var sourceURL: String
    public var rawContent: String
    public var updatedAt: String
    public var rules: [RoutingRule]
    public var mitmHostnames: [String]
    public var rewrites: [RewriteRuleItem]
    public var bodyRewrites: [BodyRewriteRule]
    public var scripts: [ModuleScriptItem]

    public init(
        id: String = "mod-\(UUID().uuidString.prefix(8).lowercased())",
        enabled: Bool = true,
        name: String,
        desc: String = "",
        author: String = "",
        sourceURL: String = "",
        rawContent: String = "",
        updatedAt: String = "",
        rules: [RoutingRule] = [],
        mitmHostnames: [String] = [],
        rewrites: [RewriteRuleItem] = [],
        bodyRewrites: [BodyRewriteRule] = [],
        scripts: [ModuleScriptItem] = []
    ) {
        self.id = id
        self.enabled = enabled
        self.name = name
        self.desc = desc
        self.author = author
        self.sourceURL = sourceURL
        self.rawContent = rawContent
        self.updatedAt = updatedAt
        self.rules = rules
        self.mitmHostnames = mitmHostnames
        self.rewrites = rewrites
        self.bodyRewrites = bodyRewrites
        self.scripts = scripts
    }
}

public enum RuleKind: String, CaseIterable, Codable, Identifiable, Sendable {
    case suffix
    case domain
    case keyword
    case cidr
    case cidr6
    case geoip
    case geosite
    case match
    case list

    public var id: String { rawValue }

    public var title: String {
        switch self {
        case .suffix: return "域名后缀 (suffix)"
        case .domain: return "精确域名 (domain)"
        case .keyword: return "关键词 (keyword)"
        case .cidr: return "IP 网段 (cidr)"
        case .cidr6: return "IPv6 网段 (cidr6)"
        case .geoip: return "GeoIP 国家/组 (geoip)"
        case .geosite: return "Geosite 分类 (geosite)"
        case .match: return "兜底规则 (match)"
        case .list: return "规则列表 (list)"
        }
    }

    public var shortTitle: String {
        switch self {
        case .suffix: return "后缀"
        case .domain: return "域名"
        case .keyword: return "关键词"
        case .cidr: return "CIDR"
        case .cidr6: return "IPv6 CIDR"
        case .geoip: return "GeoIP"
        case .geosite: return "Geosite"
        case .match: return "兜底"
        case .list: return "列表"
        }
    }

    public var placeholder: String {
        switch self {
        case .suffix: return "example.com"
        case .domain: return "www.example.com"
        case .keyword: return "tracker"
        case .cidr: return "203.0.113.0/24"
        case .cidr6: return "2001:db8::/32"
        case .geoip: return "CN / GOOGLE / PRIVATE"
        case .geosite: return "netflix / cn / geolocation-!cn"
        case .match: return "MATCH"
        case .list: return "https://.../rules.txt"
        }
    }
}

public struct RoutingRule: Identifiable, Codable, Equatable, Sendable {
    public var id: UUID
    public var enabled: Bool
    public var kind: RuleKind
    public var value: String
    public var action: String  // "direct" | "proxy" | "block" | "lane:<mesh-exit-name>"
    public var noResolve: Bool

    enum CodingKeys: String, CodingKey {
        case id, enabled, kind, value, action
        case noResolve = "no_resolve"
    }

    public init(id: UUID = UUID(), enabled: Bool = true, kind: RuleKind, value: String, action: String, noResolve: Bool = false) {
        self.id = id
        self.enabled = enabled
        self.kind = kind
        self.value = value
        self.action = action
        self.noResolve = noResolve
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(UUID.self, forKey: .id) ?? UUID()
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        kind = try c.decode(RuleKind.self, forKey: .kind)
        value = try c.decode(String.self, forKey: .value)
        action = try c.decode(String.self, forKey: .action)
        noResolve = try c.decodeIfPresent(Bool.self, forKey: .noResolve) ?? false
    }
}

/// One user-configured exit node. Stored cleanly with zero pre-populated servers or secrets.
public struct NodeConfig: Codable, Equatable, Identifiable, Sendable {
    public var id: String
    public var source: NodeSource
    public var name: String
    public var server: String
    /// Explicit server UDP ports as written (`ports=443,8443`, max 8, v314.03); "" = unset.
    public var serverPorts: String
    public var password: String
    public var tunAddr: String
    public var tunMTU: Int
    public var transport: String
    public var tcpSNI: String
    public var tcpInsecure: Bool
    public var portHop: String
    public var portHopInterval: String
    public var paths: Int
    public var obfsEnabled: Bool
    public var obfsPrefix: String
    public var look: String
    public var lookName: String
    /// Browser-hello mode (`hello=browser` = CapTwoKeys independent X25519 share); "" = auto/legacy negotiation.
    public var hello: String
    public var pqEnabled: Bool
    public var fakeTCPPort: Int
    public var fecEnabled: Bool
    public var fecGen: Int
    public var fecMin: Int
    public var fecTarget: Double
    public var fecHARQ: Bool
    public var reorder: Bool
    public var keepalive: String
    public var dns: [String]
    public var nodeType: NodeType
    public var proxyUsername: String
    public var exitSpec: String // "" | "mesh:<NAME or BY>NAME>" | "proxy:<nodeID>" | "proxy_uri:<uri>"
    public var exitIP: String   // Optional real public IPv4 / proxy host pushed by panel
    public var exitLabel: String // Optional exit node name / proxy name pushed by panel
    public var localExitOverride: Bool // true when user explicitly picked exitSpec inside the app

    enum CodingKeys: String, CodingKey {
        case id, source, name, server
        case serverPorts = "server_ports"
        case password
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
        case fecTarget = "fec_target"
        case fecHARQ = "fec_harq"
        case reorder, keepalive, dns
        case nodeType = "node_type"
        case proxyUsername = "proxy_username"
        case exitSpec = "exit_spec"
        case exitIP = "exit_ip"
        case exitLabel = "exit_label"
        case localExitOverride = "local_exit_override"
    }

    public static func emptyTemplate(source: NodeSource = .manual) -> NodeConfig {
        NodeConfig(
            id: "node-\(Int64(Date().timeIntervalSince1970 * 1_000_000))-\(Int.random(in: 100...999))",
            source: source,
            name: "",
            server: "",
            password: "",
            tunAddr: "",
            tunMTU: 1280,
            transport: "udp",
            tcpSNI: "",
            tcpInsecure: false,
            portHop: "",
            portHopInterval: "120s",
            paths: 4,
            obfsEnabled: false,
            obfsPrefix: "",
            look: "quic",
            lookName: "",
            hello: "browser",
            pqEnabled: true,
            fakeTCPPort: 0,
            fecEnabled: true,
            fecGen: 16,
            fecMin: 1,
            fecTarget: 0.001,
            fecHARQ: true,
            reorder: true,
            keepalive: "15s",
            dns: ["1.1.1.1", "8.8.8.8"]
        )
    }

    public init(
        id: String,
        source: NodeSource = .manual,
        name: String,
        server: String,
        serverPorts: String = "",
        password: String,
        tunAddr: String = "",
        tunMTU: Int = 1280,
        transport: String = "udp",
        tcpSNI: String = "",
        tcpInsecure: Bool = false,
        portHop: String = "",
        portHopInterval: String = "120s",
        paths: Int = 4,
        obfsEnabled: Bool = false,
        obfsPrefix: String = "",
        look: String = "quic",
        lookName: String = "",
        hello: String = "browser",
        pqEnabled: Bool = true,
        fakeTCPPort: Int = 0,
        fecEnabled: Bool = true,
        fecGen: Int = 16,
        fecMin: Int = 1,
        fecTarget: Double = 0.001,
        fecHARQ: Bool = true,
        reorder: Bool = true,
        keepalive: String = "15s",
        dns: [String] = ["1.1.1.1", "8.8.8.8"],
        nodeType: NodeType = .tsubasa,
        proxyUsername: String = "",
        exitSpec: String = "",
        exitIP: String = "",
        exitLabel: String = "",
        localExitOverride: Bool = false
    ) {
        self.id = id
        self.source = source
        self.name = name
        self.server = server
        self.serverPorts = serverPorts
        self.password = password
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
        self.fecTarget = fecTarget
        self.fecHARQ = fecHARQ
        self.reorder = reorder
        self.keepalive = keepalive
        self.dns = dns
        self.nodeType = nodeType
        self.proxyUsername = proxyUsername
        self.exitSpec = exitSpec
        self.exitIP = exitIP
        self.exitLabel = exitLabel
        self.localExitOverride = localExitOverride
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decodeIfPresent(String.self, forKey: .id) ?? "node-\(UUID().uuidString.prefix(8))"
        source = try c.decodeIfPresent(NodeSource.self, forKey: .source) ?? .manual
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        server = try c.decodeIfPresent(String.self, forKey: .server) ?? ""
        serverPorts = try c.decodeIfPresent(String.self, forKey: .serverPorts) ?? ""
        password = try c.decodeIfPresent(String.self, forKey: .password) ?? ""
        tunAddr = try c.decodeIfPresent(String.self, forKey: .tunAddr) ?? ""
        let mtu = try c.decodeIfPresent(Int.self, forKey: .tunMTU) ?? 1280
        tunMTU = (576...9000).contains(mtu) ? mtu : 1280
        transport = try c.decodeIfPresent(String.self, forKey: .transport) ?? "udp"
        tcpSNI = try c.decodeIfPresent(String.self, forKey: .tcpSNI) ?? ""
        tcpInsecure = try c.decodeIfPresent(Bool.self, forKey: .tcpInsecure) ?? false
        portHop = try c.decodeIfPresent(String.self, forKey: .portHop) ?? ""
        portHopInterval = try c.decodeIfPresent(String.self, forKey: .portHopInterval) ?? "120s"
        let p = try c.decodeIfPresent(Int.self, forKey: .paths) ?? 4
        paths = max(1, min(8, p))
        obfsEnabled = try c.decodeIfPresent(Bool.self, forKey: .obfsEnabled) ?? true
        obfsPrefix = try c.decodeIfPresent(String.self, forKey: .obfsPrefix) ?? "tls"
        look = try c.decodeIfPresent(String.self, forKey: .look) ?? ""
        lookName = try c.decodeIfPresent(String.self, forKey: .lookName) ?? ""
        hello = try c.decodeIfPresent(String.self, forKey: .hello) ?? ""
        pqEnabled = try c.decodeIfPresent(Bool.self, forKey: .pqEnabled) ?? true
        let rawFakeTCPPort = try c.decodeIfPresent(Int.self, forKey: .fakeTCPPort) ?? 0
        fakeTCPPort = (1...65535).contains(rawFakeTCPPort) ? rawFakeTCPPort : 0
        fecEnabled = try c.decodeIfPresent(Bool.self, forKey: .fecEnabled) ?? true
        fecGen = min(max(try c.decodeIfPresent(Int.self, forKey: .fecGen) ?? 16, 1), 256)
        fecMin = min(max(try c.decodeIfPresent(Int.self, forKey: .fecMin) ?? 1, 0), 256)
        let rawFecTarget = try c.decodeIfPresent(Double.self, forKey: .fecTarget) ?? 0.001
        fecTarget = rawFecTarget.isFinite ? min(max(rawFecTarget, 0), 1) : 0.001
        fecHARQ = try c.decodeIfPresent(Bool.self, forKey: .fecHARQ) ?? true
        reorder = try c.decodeIfPresent(Bool.self, forKey: .reorder) ?? true
        keepalive = try c.decodeIfPresent(String.self, forKey: .keepalive) ?? "15s"
        dns = Array((try c.decodeIfPresent([String].self, forKey: .dns) ?? ["1.1.1.1", "8.8.8.8"]).prefix(8))
        nodeType = try c.decodeIfPresent(NodeType.self, forKey: .nodeType) ?? .tsubasa
        proxyUsername = try c.decodeIfPresent(String.self, forKey: .proxyUsername) ?? ""
        exitSpec = try c.decodeIfPresent(String.self, forKey: .exitSpec) ?? ""
        exitIP = try c.decodeIfPresent(String.self, forKey: .exitIP) ?? ""
        exitLabel = try c.decodeIfPresent(String.self, forKey: .exitLabel) ?? ""
        localExitOverride = try c.decodeIfPresent(Bool.self, forKey: .localExitOverride) ?? false
    }

    public var obfsDisplayName: String {
        if nodeType == .socks5 { return "SOCKS5 代理" }
        if nodeType == .http { return "HTTP 代理" }
        switch look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "quic": return "QUIC 浏览器拟态 (Chrome)"
        case "tls": return "TLS 浏览器拟态 (Chrome)"
        default: break
        }
        switch obfsPrefix.lowercased() {
        case "quic": return "QUIC 伪装"
        case "dtls": return "DTLS 伪装"
        case "tls": return "TLS 伪装"
        case "none", "plain": return "随机流"
        default: return "QUIC 伪装"
        }
    }

    public var obfsShortName: String {
        if nodeType == .socks5 { return "SOCKS5" }
        if nodeType == .http { return "HTTP" }
        switch look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "quic": return "Chrome QUIC"
        case "tls": return "Chrome TLS"
        default: break
        }
        switch obfsPrefix.lowercased() {
        case "quic": return "QUIC"
        case "dtls": return "DTLS"
        case "tls": return "TLS"
        case "none", "plain": return "随机流"
        default: return "QUIC"
        }
    }

    /// Lossless `tsubasa://` share URI interoperable across iOS and macOS Yamabiko clients.
    public var shareURI: String {
        if nodeType == .socks5 || nodeType == .http {
            var comps = URLComponents()
            comps.scheme = nodeType.rawValue
            if let ep = ServerEndpoint.parse(server) {
                comps.host = ep.host
                comps.port = Int(ep.port)
            } else {
                comps.host = server
            }
            if !proxyUsername.isEmpty {
                comps.user = proxyUsername
                if !password.isEmpty { comps.password = password }
            }
            if !name.isEmpty { comps.fragment = name }
            return comps.string ?? "\(nodeType.rawValue)://\(server)"
        }
        var comps = URLComponents()
        comps.scheme = "tsubasa"
        var items: [URLQueryItem] = []
        let lookTrimmed = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let lookNameTrimmed = lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        let sniTrimmed = tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
        if !lookTrimmed.isEmpty {
            items.append(URLQueryItem(name: "look", value: lookTrimmed))
            let helloTrimmed = hello.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if helloTrimmed == "browser" || helloTrimmed == "legacy" {
                items.append(URLQueryItem(name: "hello", value: helloTrimmed))
            }
        } else if obfsEnabled {
            let p = obfsPrefix.isEmpty ? "quic" : obfsPrefix.lowercased()
            items.append(URLQueryItem(name: "obfs", value: p))
        }
        let trLower = transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        // auto must be explicit: re-import defaults to udp, so omitting
        // it would silently change the node's transport.
        if trLower == "auto" || trLower == "tcp" || trLower == "udp" || trLower == "faketcp" || trLower == "faketcp-auto" {
            items.append(URLQueryItem(name: "transport", value: trLower))
        }
        items.append(URLQueryItem(name: "paths", value: String(max(1, min(8, paths)))))
        if fakeTCPPort > 0 && fakeTCPPort <= 65535 {
            items.append(URLQueryItem(name: "faketcp", value: String(fakeTCPPort)))
        }
        if !pqEnabled {
            items.append(URLQueryItem(name: "pq", value: "0"))
        }
        let hopTrimmed = portHop.trimmingCharacters(in: .whitespacesAndNewlines)
        if !hopTrimmed.isEmpty {
            items.append(URLQueryItem(name: "hop", value: hopTrimmed))
        }
        if let parsedPorts = try? ConfigParsers.parsePorts(serverPorts), !parsedPorts.isEmpty {
            items.append(URLQueryItem(name: "ports", value: parsedPorts.map(String.init).joined(separator: ",")))
        }
        let effectiveSNI = !lookNameTrimmed.isEmpty ? lookNameTrimmed : sniTrimmed
        if !effectiveSNI.isEmpty {
            items.append(URLQueryItem(name: "sni", value: effectiveSNI))
        }
        // Non-default tuning fields ride along so share/import is
        // actually lossless (I12).
        if !fecEnabled { items.append(URLQueryItem(name: "fec", value: "0")) }
        if fecGen != 16 { items.append(URLQueryItem(name: "fec_gen", value: String(fecGen))) }
        if fecMin != 1 { items.append(URLQueryItem(name: "fec_min", value: String(fecMin))) }
        if fecTarget.isFinite, abs(fecTarget - 0.001) > 1e-12 {
            items.append(URLQueryItem(name: "fec_target", value: String(fecTarget)))
        }
        if !fecHARQ { items.append(URLQueryItem(name: "fec_harq", value: "0")) }
        if tunMTU != 1280 { items.append(URLQueryItem(name: "mtu", value: String(tunMTU))) }
        if dns != ["1.1.1.1", "8.8.8.8"], !dns.isEmpty {
            items.append(URLQueryItem(name: "dns", value: dns.joined(separator: ",")))
        }
        if keepalive != "15s", !keepalive.isEmpty {
            items.append(URLQueryItem(name: "keepalive", value: keepalive))
        }
        if tcpInsecure { items.append(URLQueryItem(name: "insecure", value: "1")) }
        if !reorder { items.append(URLQueryItem(name: "reorder", value: "0")) }
        if portHopInterval != "120s", !portHopInterval.isEmpty {
            items.append(URLQueryItem(name: "hop_interval", value: portHopInterval))
        }
        let tunTrimmed = tunAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        if !tunTrimmed.isEmpty {
            items.append(URLQueryItem(name: "tun", value: tunTrimmed))
        }
        let exTrimmed = exitSpec.trimmingCharacters(in: .whitespacesAndNewlines)
        if exTrimmed.lowercased().hasPrefix("mesh:") {
            items.append(URLQueryItem(name: "exit", value: exTrimmed))
        } else if exTrimmed.lowercased().hasPrefix("proxy_uri:") {
            items.append(URLQueryItem(name: "exit", value: String(exTrimmed.dropFirst(10))))
        }
        let exIPTrimmed = exitIP.trimmingCharacters(in: .whitespacesAndNewlines)
        let exLabelTrimmed = exitLabel.trimmingCharacters(in: .whitespacesAndNewlines)
        if !exTrimmed.isEmpty && !exIPTrimmed.isEmpty {
            items.append(URLQueryItem(name: "exit_ip", value: exIPTrimmed))
        } else {
            if !exIPTrimmed.isEmpty {
                items.append(URLQueryItem(name: "server_exit_ip", value: exIPTrimmed))
            }
            if !exLabelTrimmed.isEmpty {
                items.append(URLQueryItem(name: "server_exit_name", value: exLabelTrimmed))
            }
        }
        var queryPart = ""
        if !items.isEmpty {
            comps.queryItems = items
            if let q = comps.percentEncodedQuery, !q.isEmpty {
                queryPart = "?\(q)"
            }
        }
        var fragPart = ""
        if !name.isEmpty {
            comps.fragment = name
            if let f = comps.percentEncodedFragment, !f.isEmpty {
                fragPart = "#\(f)"
            }
        }
        if let ep = ServerEndpoint.parse(server) {
            let cleanHost = ep.host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            if cleanHost.contains(":") {
                var userPart = ""
                if !password.isEmpty {
                    var uc = URLComponents()
                    uc.user = password
                    if let eu = uc.percentEncodedUser, !eu.isEmpty {
                        userPart = "\(eu)@"
                    }
                }
                return "tsubasa://\(userPart)[\(cleanHost)]:\(ep.port)\(queryPart)\(fragPart)"
            }
            comps.host = cleanHost
            comps.port = Int(ep.port)
        } else {
            comps.host = server.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        }
        if !password.isEmpty {
            comps.user = password
        }
        return comps.string ?? "tsubasa://\(server)"
    }

    /// Parses `tsubasa://password@host:port?obfs=quic&hop=15000-15999&sni=example.com#Name`
    /// (plus v3.2.0 `look=quic|tls`, `transport=faketcp|faketcp-auto`, `faketcp=port`, `ip=` alias, `pq=0`)
    /// or `Name=host:port` or `host:port`.
    public static func parseImport(_ raw: String, customName: String = "") throws -> NodeConfig {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else {
            throw NSError(domain: "Yamabiko", code: 1, userInfo: [NSLocalizedDescriptionKey: "请输入 tsubasa:// 节点链接或 主机:端口"])
        }
        var n = NodeConfig.emptyTemplate()

        let lower = s.lowercased()
        if lower.hasPrefix("https://") {
            // No HTTPS-proxy client exists; importing as plain
            // HTTP would silently downgrade (I12).
            throw NSError(domain: "Yamabiko", code: 8, userInfo: [NSLocalizedDescriptionKey: "不支持 https:// 代理（不会降级为 http），请改用 http:// 或 socks5://"])
        }
        if lower.hasPrefix("socks5://") || lower.hasPrefix("socks5h://") || lower.hasPrefix("http://") {
            guard let comps = URLComponents(string: s),
                  let host = comps.host, !host.isEmpty else {
                throw NSError(domain: "Yamabiko", code: 2, userInfo: [NSLocalizedDescriptionKey: "无效的代理链接，请检查主机与端口"])
            }
            let isSOCKS = lower.hasPrefix("socks5")
            let port = comps.port ?? (isSOCKS ? 1080 : 8080)
            guard (1...65535).contains(port) else {
                throw NSError(domain: "Yamabiko", code: 2, userInfo: [NSLocalizedDescriptionKey: "代理端口无效"])
            }
            let cleanHost = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            n.nodeType = isSOCKS ? .socks5 : .http
            n.server = cleanHost.contains(":") ? "[\(cleanHost)]:\(port)" : "\(cleanHost):\(port)"
            n.proxyUsername = comps.user ?? ""
            n.password = comps.password ?? ""
            n.pqEnabled = false
            n.obfsEnabled = false
            n.look = ""
            n.hello = ""
            let fragName = comps.fragment?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let custom = customName.trimmingCharacters(in: .whitespacesAndNewlines)
            n.name = !custom.isEmpty ? custom : (!fragName.isEmpty ? fragName : "\(n.nodeType.title)-\(cleanHost)")
            return n
        }

        if s.lowercased().hasPrefix("tsubasa://") {
            guard let comps = URLComponents(string: s),
                  let host = comps.host, !host.isEmpty,
                  let port = comps.port, port > 0 else {
                throw NSError(domain: "Yamabiko", code: 2, userInfo: [NSLocalizedDescriptionKey: "无效的 tsubasa:// 链接，请检查主机与端口"])
            }
            let cleanHost = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            guard !cleanHost.isEmpty else {
                throw NSError(domain: "Yamabiko", code: 2, userInfo: [NSLocalizedDescriptionKey: "无效的 tsubasa:// 链接，请检查主机与端口"])
            }
            n.server = cleanHost.contains(":") ? "[\(cleanHost)]:\(port)" : "\(cleanHost):\(port)"
            if let user = comps.user {
                if let pw = comps.password {
                    n.password = "\(user):\(pw)"
                } else {
                    n.password = user
                }
            }
            // Import semantics are NOT the new-node template: omitting `look=`
            // means look/hello OFF, and omitting `obfs=` keeps the historical
            // fork default (obfs tls on) so subscription nodes are unchanged.
            n.obfsEnabled = true
            n.obfsPrefix = "tls"
            n.look = ""
            n.hello = ""
            var sawLook = false
            if let q = comps.queryItems {
                for item in q {
                    let k = item.name.lowercased()
                    let v = (item.value ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                    switch k {
                    case "look":
                        let lv = v.lowercased()
                        if lv == "quic" || lv == "tls" {
                            n.look = lv
                            n.obfsEnabled = false
                            sawLook = true
                        } else if !lv.isEmpty {
                            throw NSError(domain: "Yamabiko", code: 4, userInfo: [NSLocalizedDescriptionKey: "不支持的拟态协议 look=\(v)（仅支持 quic 或 tls）"])
                        }
                    case "hello":
                        let hv = v.lowercased()
                        if hv == "browser" || hv == "legacy" || hv == "onekey" {
                            n.hello = hv
                        }
                    case "obfs":
                        if !v.isEmpty && !sawLook {
                            let ov = v.lowercased()
                            if ov == "off" || ov == "false" || ov == "0" {
                                n.obfsEnabled = false
                                n.obfsPrefix = "none"
                            } else if ov == "quic" {
                                // tsubasa-tun 310.34 accepts tls|none; normalize legacy quic to tls
                                n.obfsEnabled = true
                                n.obfsPrefix = "tls"
                            } else {
                                n.obfsEnabled = true
                                n.obfsPrefix = ov
                            }
                        }
                    case "transport":
                        let tv = v.lowercased()
                        if tv == "auto" || tv == "udp" || tv == "tcp" || tv == "faketcp" || tv == "faketcp-auto" {
                            n.transport = tv
                        }
                    case "faketcp":
                        if let fp = Int(v), fp >= 1, fp <= 65535 {
                            n.fakeTCPPort = fp
                        }
                    case "pq":
                        let pv = v.lowercased()
                        if pv == "0" || pv == "false" || pv == "off" || pv == "no" {
                            n.pqEnabled = false
                        } else if pv == "1" || pv == "true" || pv == "on" || pv == "yes" {
                            n.pqEnabled = true
                        }
                    case "sni", "look_name":
                        if !v.isEmpty {
                            guard v.count <= 253,
                                  v.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "." || $0 == "-" || $0 == "_" }) else {
                                throw NSError(domain: "Yamabiko", code: 9, userInfo: [NSLocalizedDescriptionKey: "sni= 不是合法域名"])
                            }
                            n.tcpSNI = v
                            n.lookName = v
                            n.tcpInsecure = false
                        }
                    case "hop":
                        if v.lowercased() == "none" || v.lowercased() == "off" {
                            n.portHop = ""
                        } else if !v.isEmpty {
                            _ = try ConfigParsers.parsePortRange(v)
                            n.portHop = v
                        }
                    case "hop_interval":
                        if !v.isEmpty, v.count <= 32 { n.portHopInterval = v }
                    case "fec":
                        n.fecEnabled = !(v == "0" || v.lowercased() == "false" || v.lowercased() == "off")
                    case "fec_gen":
                        if let x = Int(v), (1...256).contains(x) { n.fecGen = x }
                    case "fec_min":
                        if let x = Int(v), (0...256).contains(x) { n.fecMin = x }
                    case "fec_target":
                        if let x = Double(v), x.isFinite, (0...1).contains(x) { n.fecTarget = x }
                    case "fec_harq":
                        n.fecHARQ = !(v == "0" || v.lowercased() == "false" || v.lowercased() == "off")
                    case "mtu":
                        if let x = Int(v), (576...9000).contains(x) { n.tunMTU = x }
                    case "dns":
                        let parts = v.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
                            .filter { !$0.isEmpty && $0.count <= 45 }
                        if !parts.isEmpty { n.dns = Array(parts.prefix(8)) }
                    case "keepalive":
                        if !v.isEmpty, v.count <= 32 { n.keepalive = v }
                    case "insecure":
                        n.tcpInsecure = (v == "1" || v.lowercased() == "true")
                    case "reorder":
                        n.reorder = !(v == "0" || v.lowercased() == "false" || v.lowercased() == "off")
                    case "ports":
                        if !v.isEmpty {
                            do {
                                let parsed = try ConfigParsers.parsePorts(v)
                                n.serverPorts = parsed.map(String.init).joined(separator: ",")
                            } catch {
                                throw NSError(domain: "Yamabiko", code: 6, userInfo: [NSLocalizedDescriptionKey: error.localizedDescription])
                            }
                        }
                    case "tun", "ip":
                        if !v.isEmpty {
                            let parts = v.split(separator: "/")
                            let ipOK = parts.count == 1 || parts.count == 2
                            let prefixOK = parts.count == 1
                                || (Int(parts[1]).map { (8...30).contains($0) } ?? false)
                            guard ipOK, prefixOK, v.count <= 64,
                                  v.allSatisfy({ $0.isNumber || $0 == "." || $0 == "/" || $0 == ":" || $0.isHexDigit }) else {
                                throw NSError(domain: "Yamabiko", code: 10, userInfo: [NSLocalizedDescriptionKey: "tun= 地址格式无效"])
                            }
                            n.tunAddr = v
                        }
                    case "paths":
                        if let p = Int(v), p >= 1, p <= 8 { n.paths = p }
                    case "exit":
                        let vl = v.lowercased()
                        if vl.hasPrefix("mesh:") {
                            n.exitSpec = v
                        } else if vl.hasPrefix("socks5://") || vl.hasPrefix("socks5h://") || vl.hasPrefix("http://") || vl.hasPrefix("https://") {
                            n.exitSpec = "proxy_uri:\(v)"
                        }
                    case "exit_ip":
                        if !v.isEmpty { n.exitIP = v }
                    case "server_exit_ip":
                        if !v.isEmpty && n.exitIP.isEmpty { n.exitIP = v }
                    case "server_exit_name", "exit_name":
                        if !v.isEmpty { n.exitLabel = v }
                    default:
                        break
                    }
                }
            }
            if !n.serverPorts.isEmpty && (n.transport == "tcp" || n.transport == "faketcp") {
                throw NSError(domain: "Yamabiko", code: 7, userInfo: [NSLocalizedDescriptionKey: "ports= 仅支持 UDP / auto / faketcp-auto 传输"])
            }
            if !n.look.isEmpty {
                // Empty lookName/tcpSNI is valid: SiteChooser rotates the
                // built-in Akamai site pool. Never substitute the server host.
                let cover = !n.lookName.isEmpty ? n.lookName : n.tcpSNI
                if !cover.isEmpty {
                    n.lookName = cover
                    n.tcpSNI = cover
                }
                n.obfsEnabled = false
            }
            let preferredName = customName.trimmingCharacters(in: .whitespacesAndNewlines)
            if !preferredName.isEmpty {
                n.name = preferredName
            } else if let frag = comps.fragment?.trimmingCharacters(in: .whitespacesAndNewlines), !frag.isEmpty {
                n.name = frag
            } else {
                n.name = cleanHost
            }
            return n
        }

        // `Name=host:port` / `host:port` shorthand is an import, not the
        // new-node template: keep historical obfs-tls semantics.
        n.obfsEnabled = true
        n.obfsPrefix = "tls"
        n.look = ""
        n.hello = ""
        if let eq = s.firstIndex(of: "=") {
            n.name = String(s[..<eq]).trimmingCharacters(in: .whitespacesAndNewlines)
            n.server = String(s[s.index(after: eq)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            n.server = s
            let preferredName = customName.trimmingCharacters(in: .whitespacesAndNewlines)
            n.name = preferredName.isEmpty ? (ServerEndpoint.parse(s)?.host ?? s) : preferredName
        }
        guard ServerEndpoint.parse(n.server) != nil else {
            throw NSError(domain: "Yamabiko", code: 3, userInfo: [NSLocalizedDescriptionKey: "格式错误：需要包含 主机:端口"])
        }
        return n
    }

    public func toTunnelConfig(
        pskHex: String,
        deviceTunAddr: String,
        routingPolicy: RoutingPolicy = .rule,
        strictPrivacyDNS: Bool = false,
        directIPv6Enabled: Bool = false,
        udpUnknownDirectPreferred: Bool = false,
        dnsSettings: DNSSettings = .default,
        standaloneProxy: UpstreamProxyConfig? = nil,
        chainedProxy: UpstreamProxyConfig? = nil,
        meshExitSpec: String = "",
        meshEntryName: String = ""
    ) -> TunnelConfig {
        let effectiveTun = tunAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? deviceTunAddr
            : tunAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveLookName = lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        return TunnelConfig(
            name: name.isEmpty ? server : name,
            server: server,
            serverPorts: (try? ConfigParsers.parsePorts(serverPorts)) ?? [],
            pskHex: pskHex,
            tunAddr: effectiveTun.isEmpty ? "10.9.0.42/24" : effectiveTun,
            tunMTU: tunMTU,
            transport: transport,
            tcpSNI: tcpSNI,
            tcpInsecure: tcpInsecure,
            portHop: portHop,
            portHopInterval: portHopInterval,
            paths: paths,
            obfsEnabled: obfsEnabled,
            obfsPrefix: obfsPrefix,
            look: look,
            lookName: effectiveLookName,
            hello: hello.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
            pqEnabled: pqEnabled,
            fakeTCPPort: fakeTCPPort,
            fecEnabled: fecEnabled,
            fecGen: fecGen,
            fecMin: fecMin,
            fecMax: 0, // 0 = fecGen (official maxR)
            fecTarget: fecTarget,
            fecHARQ: fecHARQ,
            reorder: reorder,
            keepalive: keepalive,
            dns: dns,
            maxWire: 1360,
            routingPolicy: routingPolicy.rawValue,
            strictPrivacyDNS: strictPrivacyDNS,
            directIPv6Enabled: directIPv6Enabled,
            udpUnknownDirectPreferred: udpUnknownDirectPreferred,
            dnsSettings: dnsSettings,
            standaloneProxy: standaloneProxy,
            chainedProxy: chainedProxy,
            meshExitSpec: meshExitSpec,
            meshEntryName: meshEntryName
        )
    }
}

extension NodeConfig: CustomStringConvertible, CustomDebugStringConvertible {
    public var description: String { debugDescription }

    public var debugDescription: String {
        let pwState = password.isEmpty ? "<empty>" : "<redacted>"
        let lookState = look.isEmpty ? (obfsEnabled ? obfsPrefix : "off") : "look:\(look)(\(lookName))"
        return "NodeConfig(id: \(id), name: \(name), server: \(server), password: \(pwState), tunAddr: \(tunAddr), tunMTU: \(tunMTU), transport: \(transport), tcpSNI: \(tcpSNI), tcpInsecure: \(tcpInsecure), portHop: \(portHop), paths: \(paths), obfs: \(lookState), pq: \(pqEnabled), fakeTCPPort: \(fakeTCPPort))"
    }
}

public enum RoutingPolicy: String, Codable, CaseIterable, Sendable {
    case rule
    case global
    case direct

    public var title: String {
        switch self {
        case .rule: return "规则"
        case .global: return "全局"
        case .direct: return "直连"
        }
    }

    public var subtitle: String {
        switch self {
        case .rule: return "按规则智能分流直连与代理"
        case .global: return "所有公网流量均经代理隧道传输"
        case .direct: return "所有公网流量直连，保留 Mesh 组网与去广告"
        }
    }
}

public enum AppearancePreference: String, Codable, CaseIterable, Sendable {
    case system
    case light
    case dark

    public var title: String {
        switch self {
        case .system: return "自动"
        case .light: return "浅色"
        case .dark: return "深色"
        }
    }
}

public struct LookTheme: Codable, Equatable, Sendable {
    public var line: Int = 0
    public var appearance: AppearancePreference = .system
    public var night: Bool?

    public init(line: Int = 0, appearance: AppearancePreference = .system) {
        self.line = line
        self.appearance = appearance
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        line = try c.decodeIfPresent(Int.self, forKey: .line) ?? 0
        if let app = try c.decodeIfPresent(AppearancePreference.self, forKey: .appearance) {
            appearance = app
        } else if let legacyNight = try c.decodeIfPresent(Bool.self, forKey: .night) {
            appearance = legacyNight ? .dark : .light
        } else {
            appearance = .system
        }
        night = nil
    }
}

public struct AppConfig: Codable, Equatable, Sendable {
    public var activeID: String = ""
    public var deviceTunAddr: String = AppConfig.generateDeviceTunAddr()
    public var routingPolicy: RoutingPolicy = .rule
    public var strictPrivacyDNS: Bool = false
    /// "启用 IPv6" opt-in, default off (historical behaviour: IPv6 is
    /// claimed into utun and refused, AAAA suppressed). On: direct-judged
    /// domains resolve real AAAA and IPv6 goes native-direct in rule/direct
    /// mode; global mode still refuses. See `TunnelConfig.directIPv6Enabled`.
    public var directIPv6Enabled: Bool = false
    /// Legacy field, no longer user-facing: UDP is auto-judged (domestic
    /// GEOIP-CN direct, foreign/unknown via proxy). Kept for config
    /// compatibility; VPNManager always passes false to the tunnel.
    public var udpUnknownDirectPreferred: Bool = false
    /// Probe DoH + domestic UDP preset; old config JSON without
    /// `dns_settings` decodes as the `aliyun` default.
    public var dnsSettings: DNSSettings = .default
    public var fakeIPEnabled: Bool = true
    /// Geosite category data is opt-in: only downloaded (per referenced
    /// category) after the user taps download / enables it. Default off
    /// so users with only their own rules never fetch it.
    public var geositeDownloadEnabled: Bool = false
    public var fakeIPFilter: [String] = []
    public var subscriptionURL: String = ""
    public var lastSubscriptionUpdate: String = ""
    public var checkIntervalHours: Int = 24
    public var nodes: [NodeConfig] = []
    public var meshEnabled: Bool = true
    public var customRules: [RoutingRule] = []
    public var directCIDRs: [String] = []
    public var rulePackURL: String = ""
    public var rulePackName: String = ""
    public var geoipCNPackedBase64: String = ""
    public var geoipCNCount: Int = 0
    public var mitm: MitMSettings = MitMSettings()
    public var modules: [YamabikoModule] = []
    public var errorUploadURL: String = ""
    public var errorUploadAuth: String = ""
    /// Automatically upload (sanitized, throttled) error logs to the panel
    /// derived from the current subscription URL. Manual URL still wins.
    public var errorUploadAutoEnabled: Bool = true
    /// Per-category log switches + retention days (see `LogSettings`).
    public var logSettings: LogSettings = LogSettings()
    public var look: LookTheme = LookTheme()

    enum CodingKeys: String, CodingKey {
        case activeID = "active_id"
        case deviceTunAddr = "device_tun_addr"
        case routingPolicy = "routing_policy"
        case strictPrivacyDNS = "strict_privacy_dns"
        case directIPv6Enabled = "direct_ipv6_enabled"
        case udpUnknownDirectPreferred = "udp_unknown_direct_preferred"
        case dnsSettings = "dns_settings"
        case fakeIPEnabled = "fake_ip_enabled"
        case geositeDownloadEnabled = "geosite_download_enabled"
        case fakeIPFilter = "fake_ip_filter"
        case subscriptionURL = "subscription_url"
        case lastSubscriptionUpdate = "last_subscription_update"
        case checkIntervalHours = "check_interval_hours"
        case nodes
        case meshEnabled = "mesh_enabled"
        case customRules = "custom_rules"
        case directCIDRs = "direct_cidrs"
        case rulePackURL = "rule_pack_url"
        case rulePackName = "rule_pack_name"
        case geoipCNPackedBase64 = "geoip_cn_b64"
        case geoipCNCount = "geoip_cn_count"
        case mitm
        case modules
        case errorUploadURL = "error_upload_url"
        case errorUploadAuth = "error_upload_auth"
        case errorUploadAutoEnabled = "error_upload_auto"
        case logSettings = "log_settings"
        case look
    }

    public init(
        activeID: String = "",
        deviceTunAddr: String = AppConfig.generateDeviceTunAddr(),
        routingPolicy: RoutingPolicy = .rule,
        strictPrivacyDNS: Bool = false,
        directIPv6Enabled: Bool = false,
        udpUnknownDirectPreferred: Bool = false,
        dnsSettings: DNSSettings = .default,
        fakeIPEnabled: Bool = true,
        geositeDownloadEnabled: Bool = false,
        fakeIPFilter: [String] = [],
        subscriptionURL: String = "",
        lastSubscriptionUpdate: String = "",
        checkIntervalHours: Int = 24,
        nodes: [NodeConfig] = [],
        meshEnabled: Bool = true,
        customRules: [RoutingRule] = [],
        directCIDRs: [String] = [],
        rulePackURL: String = "",
        rulePackName: String = "",
        geoipCNPackedBase64: String = "",
        geoipCNCount: Int = 0,
        mitm: MitMSettings = MitMSettings(),
        modules: [YamabikoModule] = [],
        errorUploadURL: String = "",
        errorUploadAuth: String = "",
        errorUploadAutoEnabled: Bool = true,
        logSettings: LogSettings = LogSettings(),
        look: LookTheme = LookTheme()
    ) {
        self.activeID = activeID
        self.deviceTunAddr = deviceTunAddr
        self.routingPolicy = routingPolicy
        self.strictPrivacyDNS = strictPrivacyDNS
        self.directIPv6Enabled = directIPv6Enabled
        self.udpUnknownDirectPreferred = udpUnknownDirectPreferred
        self.dnsSettings = dnsSettings
        self.fakeIPEnabled = fakeIPEnabled
        self.geositeDownloadEnabled = geositeDownloadEnabled
        self.fakeIPFilter = fakeIPFilter
        self.subscriptionURL = subscriptionURL
        self.lastSubscriptionUpdate = lastSubscriptionUpdate
        self.checkIntervalHours = checkIntervalHours
        self.nodes = nodes
        self.meshEnabled = meshEnabled
        self.customRules = customRules
        self.directCIDRs = directCIDRs
        self.rulePackURL = rulePackURL
        self.rulePackName = rulePackName
        self.geoipCNPackedBase64 = geoipCNPackedBase64
        self.geoipCNCount = geoipCNCount
        self.mitm = mitm
        self.modules = modules
        self.errorUploadURL = errorUploadURL
        self.errorUploadAuth = errorUploadAuth
        self.errorUploadAutoEnabled = errorUploadAutoEnabled
        self.logSettings = logSettings
        self.look = look
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        activeID = try c.decodeIfPresent(String.self, forKey: .activeID) ?? ""
        deviceTunAddr = try c.decodeIfPresent(String.self, forKey: .deviceTunAddr) ?? AppConfig.generateDeviceTunAddr()
        routingPolicy = try c.decodeIfPresent(RoutingPolicy.self, forKey: .routingPolicy) ?? .rule
        strictPrivacyDNS = try c.decodeIfPresent(Bool.self, forKey: .strictPrivacyDNS) ?? false
        directIPv6Enabled = try c.decodeIfPresent(Bool.self, forKey: .directIPv6Enabled) ?? false
        udpUnknownDirectPreferred = try c.decodeIfPresent(Bool.self, forKey: .udpUnknownDirectPreferred) ?? false
        dnsSettings = (try? c.decodeIfPresent(DNSSettings.self, forKey: .dnsSettings)) ?? .default
        fakeIPEnabled = try c.decodeIfPresent(Bool.self, forKey: .fakeIPEnabled) ?? true
        geositeDownloadEnabled = try c.decodeIfPresent(Bool.self, forKey: .geositeDownloadEnabled) ?? false
        fakeIPFilter = try c.decodeIfPresent([String].self, forKey: .fakeIPFilter) ?? []
        subscriptionURL = try c.decodeIfPresent(String.self, forKey: .subscriptionURL) ?? ""
        lastSubscriptionUpdate = try c.decodeIfPresent(String.self, forKey: .lastSubscriptionUpdate) ?? ""
        checkIntervalHours = max(1, min(168, try c.decodeIfPresent(Int.self, forKey: .checkIntervalHours) ?? 24))
        nodes = try c.decodeIfPresent([NodeConfig].self, forKey: .nodes) ?? []
        meshEnabled = try c.decodeIfPresent(Bool.self, forKey: .meshEnabled) ?? true
        customRules = try c.decodeIfPresent([RoutingRule].self, forKey: .customRules) ?? []
        directCIDRs = try c.decodeIfPresent([String].self, forKey: .directCIDRs) ?? []
        rulePackURL = try c.decodeIfPresent(String.self, forKey: .rulePackURL) ?? ""
        rulePackName = try c.decodeIfPresent(String.self, forKey: .rulePackName) ?? ""
        geoipCNPackedBase64 = try c.decodeIfPresent(String.self, forKey: .geoipCNPackedBase64) ?? ""
        geoipCNCount = try c.decodeIfPresent(Int.self, forKey: .geoipCNCount) ?? 0
        mitm = try c.decodeIfPresent(MitMSettings.self, forKey: .mitm) ?? MitMSettings()
        modules = try c.decodeIfPresent([YamabikoModule].self, forKey: .modules) ?? []
        errorUploadURL = try c.decodeIfPresent(String.self, forKey: .errorUploadURL) ?? ""
        errorUploadAuth = try c.decodeIfPresent(String.self, forKey: .errorUploadAuth) ?? ""
        errorUploadAutoEnabled = try c.decodeIfPresent(Bool.self, forKey: .errorUploadAutoEnabled) ?? true
        logSettings = (try? c.decodeIfPresent(LogSettings.self, forKey: .logSettings)) ?? LogSettings()
        look = try c.decodeIfPresent(LookTheme.self, forKey: .look) ?? LookTheme()
    }

    /// Allocates a persistent per-device inner IP in 10.9.0.16–250/24 so multiple
    /// devices sharing one VPS never collide without manual IP setup.
    public static func generateDeviceTunAddr() -> String {
        let host = Int.random(in: 16...250)
        return "10.9.0.\(host)/24"
    }

    public var activeNode: NodeConfig? {
        if let found = nodes.first(where: { $0.id == activeID }) {
            return found
        }
        return nodes.first
    }
}

// MARK: - Scorecard & Swift Charts Throughput Models

public struct ScorecardSample: Sendable {
    public let timestamp: Date
    public let rttMs: Double
    public let minRttMs: Double
    public let lossRatio: Double
    public let delivered: UInt64
    public let recovered: UInt64

    public init(timestamp: Date, rttMs: Double, minRttMs: Double, lossRatio: Double, delivered: UInt64, recovered: UInt64) {
        self.timestamp = timestamp
        self.rttMs = rttMs
        self.minRttMs = minRttMs
        self.lossRatio = lossRatio
        self.delivered = delivered
        self.recovered = recovered
    }
}

public struct ScorecardSummary: Equatable, Sendable {
    public var modeText: String = "未连接"
    public var rawLossPct: Double = 0
    public var maskedPct: Double = 0
    public var residualLossPct: Double = 0
    public var recoveredCount: UInt64 = 0
    public var score: Int = 100
    public var grade: String = "A"
    public var verdict: String = "链路健康"
    public var jitterMs: Double = 0
    public var hasSamples: Bool = false

    public init(
        modeText: String = "未连接",
        rawLossPct: Double = 0,
        maskedPct: Double = 0,
        residualLossPct: Double = 0,
        recoveredCount: UInt64 = 0,
        score: Int = 100,
        grade: String = "A",
        verdict: String = "链路健康",
        jitterMs: Double = 0,
        hasSamples: Bool = false
    ) {
        self.modeText = modeText
        self.rawLossPct = rawLossPct
        self.maskedPct = maskedPct
        self.residualLossPct = residualLossPct
        self.recoveredCount = recoveredCount
        self.score = score
        self.grade = grade
        self.verdict = verdict
        self.jitterMs = jitterMs
        self.hasSamples = hasSamples
    }

    public static func compute(samples: [ScorecardSample]) -> ScorecardSummary {
        guard let first = samples.first, let last = samples.last else {
            return ScorecardSummary()
        }
        let finiteSamples = samples.filter {
            $0.lossRatio.isFinite && $0.rttMs.isFinite && $0.minRttMs.isFinite
        }
        guard !finiteSamples.isEmpty else { return ScorecardSummary() }
        let avgLoss = min(max(finiteSamples.reduce(0.0) {
            $0 + min(max($1.lossRatio, 0), 1)
        } / Double(finiteSamples.count), 0), 1)
        let dDel = last.delivered >= first.delivered ? (last.delivered - first.delivered) : 0
        let dRec = last.recovered >= first.recovered ? (last.recovered - first.recovered) : 0

        let masked: Double
        let modeText: String
        if dDel >= 10 {
            masked = min(1.0, Double(dRec) / Double(dDel))
            modeText = "60s Δ\(Formatters.compactCount(dRec))/\(Formatters.compactCount(dDel))"
        } else if last.delivered > 0 {
            masked = min(1.0, Double(last.recovered) / Double(last.delivered))
            modeText = "累计 \(Formatters.compactCount(last.recovered))/\(Formatters.compactCount(last.delivered))"
        } else {
            masked = 0
            modeText = "采样中…"
        }

        let residual = max(0.0, avgLoss - masked)

        let rtts = finiteSamples.map(\.rttMs).filter { $0 > 0 && $0 < 600_000 }.sorted()
        let p95 = rtts.isEmpty ? last.rttMs : rtts[min(rtts.count - 1, Int(Double(rtts.count) * 0.95))]
        var winMin = last.minRttMs.isFinite ? last.minRttMs : 0
        for s in finiteSamples where s.minRttMs > 0 && s.minRttMs < 600_000 && (winMin == 0 || s.minRttMs < winMin) {
            winMin = s.minRttMs
        }

        var scoreDouble = 100.0 - min(60.0, residual * 100.0 * 12.0)
        var jitter = 0.0
        if winMin > 0 && p95 > winMin {
            jitter = p95 - winMin
            scoreDouble -= min(25.0, (jitter / winMin) * 100.0 * 0.5)
        }
        let score = scoreDouble.isFinite ? min(100, max(0, Int(scoreDouble.rounded()))) : 0

        let grade: String
        let verdict: String
        if score >= 90 { grade = "A"; verdict = "链路健康" }
        else if score >= 75 { grade = "B"; verdict = "链路良好" }
        else if score >= 60 { grade = "C"; verdict = "链路可用" }
        else if score >= 40 { grade = "D"; verdict = "链路降级" }
        else { grade = "F"; verdict = "链路较差" }

        return ScorecardSummary(
            modeText: modeText,
            rawLossPct: avgLoss * 100.0,
            maskedPct: masked * 100.0,
            residualLossPct: residual * 100.0,
            recoveredCount: last.recovered,
            score: score,
            grade: grade,
            verdict: verdict,
            jitterMs: jitter,
            hasSamples: true
        )
    }
}

public struct ThroughputPoint: Identifiable, Sendable {
    public let id = UUID()
    public let timestamp: Date
    public let downMbps: Double
    public let upMbps: Double

    public init(timestamp: Date, downMbps: Double, upMbps: Double) {
        self.timestamp = timestamp
        self.downMbps = downMbps
        self.upMbps = upMbps
    }
}

// MARK: - Formatting Helpers

public enum Formatters {
    public static func bytes(_ n: UInt64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var v = Double(n)
        var i = 0
        while v >= 1024.0 && i < units.count - 1 {
            v /= 1024.0
            i += 1
        }
        if i == 0 || v >= 100.0 {
            return String(format: "%.0f %@", v, units[i])
        }
        return String(format: "%.1f %@", v, units[i])
    }

    public static func compactCount(_ n: UInt64) -> String {
        if n < 10_000 { return "\(n)" }
        let d = Double(n)
        if d < 1_000_000 {
            return String(format: d >= 100_000 ? "%.0fK" : "%.1fK", d / 1_000.0)
        }
        if d < 1_000_000_000 {
            return String(format: d >= 100_000_000 ? "%.0fM" : "%.2fM", d / 1_000_000.0)
        }
        return String(format: "%.2fB", d / 1_000_000_000.0)
    }

    public static func rtt(_ ms: Double) -> String {
        if !ms.isFinite || ms <= 0 { return "-- ms" }
        if ms > 3_600_000 { return ">1 h" }
        if ms >= 10_000 { return String(format: "%.1f s", ms / 1000.0) }
        return "\(Int(ms.rounded())) ms"
    }

    public static func duration(_ sec: Int) -> String {
        if sec <= 0 { return "--" }
        let d = sec / 86400
        let h = (sec % 86400) / 3600
        let m = (sec % 3600) / 60
        let s = sec % 60
        if d > 0 { return "\(d)d \(h)h" }
        if h > 0 { return "\(h)h \(m)m" }
        if m > 0 { return "\(m)m \(s)s" }
        return "\(s)s"
    }

    public static func speedMbps(_ mbps: Double) -> String {
        if !mbps.isFinite || mbps < 0.001 { return "0 Kbps" }
        if mbps < 1.0 { return "\(Int((mbps * 1000.0).rounded())) Kbps" }
        if mbps < 10.0 { return String(format: "%.2f Mbps", mbps) }
        if mbps < 100.0 { return String(format: "%.1f Mbps", mbps) }
        return String(format: "%.0f Mbps", mbps)
    }

    public static func niceCeiling(_ peak: Double) -> Double {
        guard peak.isFinite, peak > 0 else { return 0.1 }
        let padded = max(0.1, min(peak, 1e9) * 1.25)
        let steps: [Double] = [0.1, 0.2, 0.5, 1, 2, 5, 10, 20, 50, 100, 200, 500, 1000]
        for s in steps where padded <= s {
            return s
        }
        return ceil(padded / 100.0) * 100.0
    }

    public static func axisSpeedLabel(_ mbps: Double) -> String {
        if !mbps.isFinite || mbps <= 0.0001 { return "0" }
        if mbps > 1e9 { return ">1G" }
        if mbps < 1.0 { return "\(Int((mbps * 1000.0).rounded()))K" }
        if mbps < 10.0 { return String(format: "%.1fM", mbps) }
        return "\(Int(mbps.rounded()))M"
    }
}

// MARK: - Content fingerprints (identity-free)

/// Zero UUID used to strip per-import identity from content fingerprints.
/// Rule/module/script items get a fresh UUID on every parse/import, so a
/// fingerprint over the raw JSON changed on every subscription sync even
/// when the panel content was identical — which tore the tunnel down on
/// every app launch (speed tests interrupted by a phantom
/// 「订阅配置变更」 reconnect).
public let yamabikoZeroUUID = UUID(uuidString: "00000000-0000-0000-0000-000000000000")!

extension RoutingRule {
    /// Copy with identity stripped, for content-change fingerprints.
    public var normalizedForContentFingerprint: RoutingRule {
        var copy = self
        copy.id = yamabikoZeroUUID
        return copy
    }
}

extension RewriteRuleItem {
    public var normalizedForContentFingerprint: RewriteRuleItem {
        var copy = self
        copy.id = yamabikoZeroUUID
        return copy
    }
}

extension ModuleScriptItem {
    public var normalizedForContentFingerprint: ModuleScriptItem {
        var copy = self
        copy.id = yamabikoZeroUUID
        return copy
    }
}

extension YamabikoModule {
    /// Copy with identity/re-stamp fields stripped (module id, updatedAt,
    /// and every nested rule/rewrite/script UUID), so re-downloading
    /// identical module content does not read as a change.
    public var normalizedForContentFingerprint: YamabikoModule {
        var copy = self
        copy.id = ""
        copy.updatedAt = ""
        copy.rules = rules.map(\.normalizedForContentFingerprint)
        copy.rewrites = rewrites.map(\.normalizedForContentFingerprint)
        copy.scripts = scripts.map(\.normalizedForContentFingerprint)
        return copy
    }
}

extension MitMSettings {
    /// Copy with the CA private key removed and rewrite identities
    /// stripped, for content-change fingerprints.
    public var normalizedForContentFingerprint: MitMSettings {
        var copy = self
        copy.caKeyPEM = ""
        copy.rewrites = rewrites.map(\.normalizedForContentFingerprint)
        return copy
    }
}

extension NodeConfig {
    /// Identity-free key over every field that affects the live tunnel
    /// (server, ports, paths, transport, hello, pq, look, FEC, exit…).
    /// Subscription refresh compares this instead of a hand-picked field
    /// subset, so panel-pushed paths/transport/hello/pq/ports changes
    /// actually take effect — and unchanged nodes do not reconnect.
    public var connectionFingerprintKey: String {
        var copy = self
        copy.id = ""
        copy.source = .manual
        copy.name = ""
        copy.localExitOverride = false
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = (try? encoder.encode(copy)) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}
