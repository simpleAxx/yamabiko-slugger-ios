// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// User-selectable DNS preset for the domain probe (DoH) and the domestic
/// UDP resolver used by `PacketDNSInterceptor`.
///
/// The probe sorts rule-uncovered domains by asking a resolver from a
/// *domestic* vantage point whether the site's A records are all CN IPs.
/// Only presets whose resolver actually answers from inside China
/// (`aliyun`, `tencent`, or a domestic custom endpoint) keep that verdict
/// meaningful; `cloudflare` answers from overseas, so nearly every site
/// sorts `proxy` and the probe effectively stops sorting (fail-closed,
/// never fail-open). The UI warns about this before the user picks it.
public enum DNSPreset: String, Codable, CaseIterable, Sendable {
    case aliyun
    case tencent
    case cloudflare
    case custom

    public var title: String {
        switch self {
        case .aliyun: return "阿里 DNS"
        case .tencent: return "腾讯 DNSPod"
        case .cloudflare: return "Cloudflare"
        case .custom: return "自定义"
        }
    }

    public var subtitle: String {
        switch self {
        case .aliyun: return "dns.alidns.com · 223.5.5.5"
        case .tencent: return "doh.pub · 119.29.29.29"
        case .cloudflare: return "cloudflare-dns.com · 1.1.1.1（探针失效）"
        case .custom: return "自填 DoH 地址与 Bootstrap IP"
        }
    }
}

/// One concrete DoH endpoint for the domain probe. Bootstrap IPs are dialed
/// directly (the resolver's own hostname is never resolved through DNS);
/// `host` is used for TLS SNI / certificate validation and the HTTP Host
/// header regardless of which bootstrap IP answers.
public struct DNSProbeEndpoint: Equatable, Sendable {
    public var host: String
    /// Request target: path plus optional query (e.g. `/dns-query`).
    public var path: String
    public var port: Int
    public var bootstrapIPs: [String]

    public init(host: String, path: String, port: Int = 443, bootstrapIPs: [String]) {
        self.host = host
        self.path = path
        self.port = port
        self.bootstrapIPs = bootstrapIPs
    }

    public var urlString: String {
        if port == 443 {
            return "https://\(host)\(path)"
        }
        return "https://\(host):\(port)\(path)"
    }

    /// Identity of the probe vantage point. Persisted probe verdicts are
    /// only valid for the endpoint that produced them, so the verdict
    /// cache is keyed (and invalidated) by this value.
    public var probeKey: String {
        "\(host.lowercased())|\(port)|\(path)|\(bootstrapIPs.joined(separator: ","))"
    }

    /// Historical default; must stay identical to the pre-settings probe
    /// (`PacketDNSInterceptor.probeDoHHost` / `probeDoHBootstrapIPs`).
    public static let aliyun = DNSProbeEndpoint(
        host: "dns.alidns.com",
        path: "/dns-query",
        bootstrapIPs: ["223.5.5.5", "223.6.6.6"]
    )
}

/// A `DNSSettings` value resolved to the concrete endpoints the tunnel
/// actually uses.
public struct ResolvedDNSConfig: Equatable, Sendable {
    public var preset: DNSPreset
    public var probeEndpoint: DNSProbeEndpoint
    /// Plaintext UDP resolvers for domestic/direct queries, in try order.
    public var domesticUDPServers: [String]

    public init(preset: DNSPreset, probeEndpoint: DNSProbeEndpoint, domesticUDPServers: [String]) {
        self.preset = preset
        self.probeEndpoint = probeEndpoint
        self.domesticUDPServers = domesticUDPServers
    }

    public var probeKey: String { probeEndpoint.probeKey }

    /// Every IPv4 literal the tunnel must keep outside `utun`
    /// (`excludedRoutes`): probe bootstrap IPs plus domestic UDP servers.
    public var bypassIPv4s: [String] {
        var seen = Set<String>()
        var out: [String] = []
        for ip in probeEndpoint.bootstrapIPs + domesticUDPServers where seen.insert(ip).inserted {
            out.append(ip)
        }
        return out
    }
}

/// Persisted DNS choice (AppConfig) and tunnel payload field
/// (TunnelConfig). Decoding is fully tolerant: a missing field, an unknown
/// preset string, or a wrong-typed value falls back to the `aliyun`
/// default instead of failing the whole config decode — old app/tunnel
/// JSON without `dns_settings` therefore keeps the historical behavior.
public struct DNSSettings: Codable, Equatable, Sendable {
    public var preset: DNSPreset
    /// Custom preset only: full DoH URL, e.g. `https://dns.example.com/dns-query`.
    public var customDoHURL: String
    /// Custom preset only: bootstrap IPv4 literal(s), comma/space separated.
    public var customBootstrapIP: String

    public init(
        preset: DNSPreset = .aliyun,
        customDoHURL: String = "",
        customBootstrapIP: String = ""
    ) {
        self.preset = preset
        self.customDoHURL = customDoHURL
        self.customBootstrapIP = customBootstrapIP
    }

    public static let `default` = DNSSettings()

    enum CodingKeys: String, CodingKey {
        case preset
        case customDoHURL = "custom_doh_url"
        case customBootstrapIP = "custom_bootstrap_ip"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        // Tolerant per-field: unknown preset / wrong type -> default,
        // never throw and take the enclosing config down with it.
        let rawPreset = (try? c.decodeIfPresent(String.self, forKey: .preset)) ?? nil
        preset = rawPreset.flatMap { DNSPreset(rawValue: $0.lowercased()) } ?? .aliyun
        customDoHURL = ((try? c.decodeIfPresent(String.self, forKey: .customDoHURL)) ?? nil) ?? ""
        customBootstrapIP = ((try? c.decodeIfPresent(String.self, forKey: .customBootstrapIP)) ?? nil) ?? ""
    }

    // MARK: - Resolution

    /// Resolved endpoints, or `nil` when the custom fields are invalid.
    public var resolvedIfValid: ResolvedDNSConfig? {
        switch preset {
        case .aliyun:
            return ResolvedDNSConfig(
                preset: .aliyun,
                probeEndpoint: .aliyun,
                domesticUDPServers: ["223.5.5.5", "223.6.6.6"]
            )
        case .tencent:
            return ResolvedDNSConfig(
                preset: .tencent,
                probeEndpoint: DNSProbeEndpoint(
                    host: "doh.pub",
                    path: "/dns-query",
                    bootstrapIPs: ["119.29.29.29", "119.28.28.28"]
                ),
                domesticUDPServers: ["119.29.29.29", "119.28.28.28"]
            )
        case .cloudflare:
            return ResolvedDNSConfig(
                preset: .cloudflare,
                probeEndpoint: DNSProbeEndpoint(
                    host: "cloudflare-dns.com",
                    path: "/dns-query",
                    bootstrapIPs: ["1.1.1.1", "1.0.0.1"]
                ),
                domesticUDPServers: ["1.1.1.1", "1.0.0.1"]
            )
        case .custom:
            guard case .success(let endpoint) = Self.parseCustomEndpoint(
                url: customDoHURL,
                bootstrapIP: customBootstrapIP
            ) else {
                return nil
            }
            return ResolvedDNSConfig(
                preset: .custom,
                probeEndpoint: endpoint,
                domesticUDPServers: endpoint.bootstrapIPs
            )
        }
    }

    /// What the tunnel actually runs with: an invalid custom config (only
    /// reachable via hand-edited JSON — the UI refuses to save one) falls
    /// back to the `aliyun` default rather than breaking DNS entirely.
    public var effectiveResolved: ResolvedDNSConfig {
        resolvedIfValid ?? DNSSettings.default.resolvedIfValid!
    }

    /// Human-readable validation problem for the custom fields, `nil` when
    /// the settings are usable. Non-custom presets are always valid.
    public var validationError: String? {
        guard preset == .custom else { return nil }
        if case .failure(let message) = Self.parseCustomEndpoint(
            url: customDoHURL,
            bootstrapIP: customBootstrapIP
        ) {
            return message
        }
        return nil
    }

    // MARK: - Custom endpoint parsing / validation

    private enum ParseResult {
        case success(DNSProbeEndpoint)
        case failure(String)
    }

    private static func parseCustomEndpoint(url rawURL: String, bootstrapIP rawBootstrap: String) -> ParseResult {
        let urlText = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !urlText.isEmpty else {
            return .failure("请填写自定义 DoH 地址（如 https://dns.example.com/dns-query）")
        }
        guard !urlText.contains(where: { $0.isWhitespace }),
              let comps = URLComponents(string: urlText),
              let scheme = comps.scheme?.lowercased() else {
            return .failure("DoH 地址格式无效")
        }
        guard scheme == "https" else {
            return .failure("DoH 地址必须使用 https://")
        }
        guard comps.user == nil, comps.password == nil else {
            return .failure("DoH 地址不能包含用户名或密码")
        }
        guard comps.fragment == nil else {
            return .failure("DoH 地址不能包含 # 片段")
        }
        guard let host = comps.host?.lowercased(), isValidDoHHost(host) else {
            return .failure("DoH 地址的主机名无效")
        }
        // URLComponents silently drops an out-of-range port; check the
        // authority text so `:99999` is rejected instead of becoming 443.
        let authority = urlText
            .components(separatedBy: "://").dropFirst().first?
            .split(whereSeparator: { $0 == "/" || $0 == "?" || $0 == "#" }).first
            .map(String.init) ?? ""
        if authority.contains(":"), comps.port == nil {
            return .failure("DoH 地址的端口无效")
        }
        let port = comps.port ?? 443
        guard (1...65535).contains(port) else {
            return .failure("DoH 地址的端口无效")
        }
        // Empty path means the conventional DoH path; an explicit path
        // (including "/") is kept as given.
        var path = comps.percentEncodedPath
        if path.isEmpty { path = "/dns-query" }
        if let query = comps.percentEncodedQuery, !query.isEmpty {
            path += "?\(query)"
        }

        let bootstrapText = rawBootstrap.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !bootstrapText.isEmpty else {
            return .failure("请填写 Bootstrap IP（DoH 服务器的 IPv4 地址）")
        }
        let parts = bootstrapText
            .split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace })
            .map(String.init)
        guard !parts.isEmpty, parts.count <= 4 else {
            return .failure("Bootstrap IP 最多填写 4 个")
        }
        var bootstrapIPs: [String] = []
        for part in parts {
            if part.contains(":") {
                return .failure("Bootstrap IP 暂只支持 IPv4 地址")
            }
            guard isValidBootstrapIPv4(part) else {
                return .failure("Bootstrap IP「\(part)」不是有效的 IPv4 地址")
            }
            if !bootstrapIPs.contains(part) {
                bootstrapIPs.append(part)
            }
        }

        return .success(DNSProbeEndpoint(
            host: host,
            path: path,
            port: port,
            bootstrapIPs: bootstrapIPs
        ))
    }

    /// Hostname or IPv4 literal suitable for TLS SNI / certificate checks.
    private static func isValidDoHHost(_ host: String) -> Bool {
        guard !host.isEmpty, host.count <= 253 else { return false }
        if SplitRules.parseIPv4HostOrder(host) != nil { return true }
        if host.contains(":") { return false } // IPv6 literal: probe dials IPv4 bootstrap only
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  !label.hasPrefix("-"), !label.hasSuffix("-"),
                  label.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-") })
            else { return false }
        }
        // All-numeric final label = malformed IPv4 literal, not a hostname.
        if let last = labels.last, last.allSatisfy({ $0.isNumber }) { return false }
        return true
    }

    private static func isValidBootstrapIPv4(_ text: String) -> Bool {
        guard let ip = SplitRules.parseIPv4HostOrder(text) else { return false }
        // Reject unspecified / multicast / broadcast; private addresses are
        // allowed (self-hosted resolver on the LAN).
        if ip == 0 || ip == 0xFFFF_FFFF { return false }
        if (ip >> 24) >= 224 { return false }
        // Reject non-canonical forms inet_pton would not produce back
        // (leading zeros are already rejected by inet_pton on Darwin).
        return SplitRules.formatIPv4(ip) == text
    }
}
