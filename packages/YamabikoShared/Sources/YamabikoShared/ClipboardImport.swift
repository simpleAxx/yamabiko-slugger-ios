import Foundation
import TsubasaCore

/// Where a clipboard import was triggered from. Only used to disambiguate
/// otherwise-identical text (plain hostname lists) and to decide whether a
/// fetched URL becomes the page's saved source address; recognition itself
/// is context-independent so pasting the "wrong" thing on a page still
/// routes it to the right place.
public enum ClipboardImportContext: String, Equatable, Sendable {
    case generic
    case nodes
    case rules
    case modules
    case mitm
}

/// One recognised proxy share link (`vmess://`, `vless://`, `ss://`,
/// `trojan://`, `tsubasa://`, `socks5://`, …). Links the tunnel engine can
/// actually run carry a ready-to-store `node`; the rest are still parsed
/// (name/host/port) so the UI can say exactly what was recognised instead
/// of a generic "unrecognised clipboard" error.
public struct RecognizedProxyLink: Equatable, Sendable {
    public var scheme: String
    public var name: String
    public var host: String
    public var port: Int
    public var node: NodeConfig?

    public var isSupported: Bool { node != nil }
    public var isWellFormed: Bool { !host.isEmpty && (1...65535).contains(port) }

    public var summary: String {
        let label = name.isEmpty ? scheme : "\(scheme)「\(name)」"
        return isWellFormed ? "\(label) \(host):\(port)" : "\(label)（格式不完整）"
    }

    public init(scheme: String, name: String, host: String, port: Int, node: NodeConfig? = nil) {
        self.scheme = scheme
        self.name = name
        self.host = host
        self.port = port
        self.node = node
    }
}

public enum ClipboardImportKind: String, Equatable, Sendable {
    case url
    case proxyLinks
    case rulePack
    case module
    case rewrites
    case mitmHostnames
    case config
    case unknown
}

/// Result of classifying clipboard text. A single paste can legitimately
/// carry several payloads at once (a full Clash/sing-box/Surge config has
/// proxies *and* rules), so every field is optional/empty-able and the
/// caller applies whatever is present.
public struct ClipboardImportResult: Equatable, Sendable {
    public var kind: ClipboardImportKind
    public var url: URL?
    public var nodes: [NodeConfig]
    public var unsupportedLinks: [RecognizedProxyLink]
    public var rulePack: RulePack?
    public var module: YamabikoModule?
    public var rewrites: [RewriteRuleItem]
    public var mitmHostnames: [String]

    public var hasImportableContent: Bool {
        url != nil || !nodes.isEmpty || rulePack != nil || module != nil
            || !rewrites.isEmpty || !mitmHostnames.isEmpty
    }

    public init(
        kind: ClipboardImportKind,
        url: URL? = nil,
        nodes: [NodeConfig] = [],
        unsupportedLinks: [RecognizedProxyLink] = [],
        rulePack: RulePack? = nil,
        module: YamabikoModule? = nil,
        rewrites: [RewriteRuleItem] = [],
        mitmHostnames: [String] = []
    ) {
        self.kind = kind
        self.url = url
        self.nodes = nodes
        self.unsupportedLinks = unsupportedLinks
        self.rulePack = rulePack
        self.module = module
        self.rewrites = rewrites
        self.mitmHostnames = mitmHostnames
    }
}

/// Unified clipboard recognition: import URLs (subscription / rule pack /
/// module), raw configuration content (Clash YAML, sing-box JSON, Surge /
/// Loon / QX config or module text, JSON rule packs, plain rule lists,
/// rewrite lines, base64 subscription blobs) and proxy share links
/// (`tsubasa` / `socks5` / `http` runnable; `vmess` / `vless` / `ss` /
/// `ssr` / `trojan` / `hysteria2` / `tuic` / `anytls` / … recognised and
/// reported, since the tunnel engine has no client for them yet).
public enum ClipboardImporter {
    /// Schemes recognised as proxy share links. `http`/`https` are handled
    /// separately because they are ambiguous with import URLs.
    public static let proxySchemes: Set<String> = [
        "tsubasa", "socks5", "socks5h", "socks4", "socks4a",
        "vmess", "vless", "ss", "ssr", "trojan", "trojan-go",
        "hysteria", "hysteria2", "hy2", "tuic", "anytls",
        "wireguard", "wg", "naive", "shadowtls", "snell",
    ]

    /// `clash://install-config?url=…`-style wrappers from other clients.
    private static let installConfigSchemes: Set<String> = [
        "clash", "clashmeta", "mihomo", "surge", "loon", "shadowrocket",
        "quantumult-x", "quantumult", "stash", "sing-box", "hiddify", "sub",
    ]

    public static func parse(_ raw: String, context: ClipboardImportContext = .generic) -> ClipboardImportResult {
        parse(raw, context: context, depth: 0)
    }

    private static func parse(_ raw: String, context: ClipboardImportContext, depth: Int) -> ClipboardImportResult {
        guard depth <= 3, raw.count <= 8_388_608 else {
            return ClipboardImportResult(kind: .unknown)
        }
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return ClipboardImportResult(kind: .unknown) }

        // Single-token pastes: an import URL, an install-config wrapper, or
        // one proxy link. Multi-line text never takes this path, so URLs
        // embedded in module/rule content are not mistaken for imports.
        if !text.contains(where: { $0.isWhitespace }) {
            if let inner = installConfigURL(text) {
                return ClipboardImportResult(kind: .url, url: inner)
            }
            if isImportURL(text), let url = URL(string: text) {
                return ClipboardImportResult(kind: .url, url: url)
            }
            if let link = parseProxyLink(text) {
                return proxyResult([link])
            }
        }

        // Base64 subscription blob (possibly line-wrapped / URL-safe).
        if let decoded = decodeBase64Blob(text), decoded != text {
            let inner = parse(decoded, context: context, depth: depth + 1)
            if inner.kind != .unknown { return inner }
        }

        // JSON content: sing-box / Clash-JSON proxies, or a JSON rule pack.
        if text.hasPrefix("{") || text.hasPrefix("[") {
            if let json = parseJSONConfig(text) { return json }
            if let pack = RulePresetImporter.parse(text: text) {
                return ClipboardImportResult(kind: .rulePack, rulePack: pack)
            }
        }

        // Surge / Loon / QX config or module text (section headers).
        if looksLikeModuleOrSurgeConfig(text) {
            let module = ModuleParser.parse(text: text)
            let surge = parseSurgeProxies(text)
            if module != nil || !surge.nodes.isEmpty || !surge.unsupported.isEmpty {
                let kind: ClipboardImportKind = (surge.nodes.isEmpty && surge.unsupported.isEmpty)
                    ? .module : .config
                return ClipboardImportResult(
                    kind: kind,
                    nodes: surge.nodes,
                    unsupportedLinks: surge.unsupported,
                    module: module
                )
            }
        }

        // Clash / Mihomo YAML: proxies and/or rules in one document.
        if looksLikeClashYAML(text) {
            let clash = parseClashProxies(text)
            let pack = RulePresetImporter.parse(text: text)
            if pack != nil || !clash.nodes.isEmpty || !clash.unsupported.isEmpty {
                let kind: ClipboardImportKind = (clash.nodes.isEmpty && clash.unsupported.isEmpty)
                    ? .rulePack : .config
                return ClipboardImportResult(
                    kind: kind,
                    nodes: clash.nodes,
                    unsupportedLinks: clash.unsupported,
                    rulePack: pack
                )
            }
        }

        // One or more proxy share links (also extracted from mixed text).
        let links = extractProxyLinks(text)
        if !links.isEmpty {
            return proxyResult(links)
        }

        // Plain Clash/Surge rule lines with an explicit policy column.
        if let pack = parsePlainRuleLines(text) {
            return ClipboardImportResult(kind: .rulePack, rulePack: pack)
        }

        // Rewrite lines (`^https://… reject-dict` etc.).
        let rewrites = RulePresetImporter.parseRewriteLines(text).filter {
            $0.pattern.contains("://") || $0.pattern.hasPrefix("^")
        }
        if !rewrites.isEmpty {
            return ClipboardImportResult(kind: .rewrites, rewrites: rewrites)
        }

        // Bare hostname list: MitM whitelist on the MitM page, domain-suffix
        // proxy rules elsewhere.
        let hostnames = parseHostnameList(text)
        if !hostnames.isEmpty {
            if context == .mitm {
                return ClipboardImportResult(kind: .mitmHostnames, mitmHostnames: hostnames)
            }
            let rules = hostnames.map {
                RulePackRule(enabled: true, kind: "suffix", value: $0, action: "proxy")
            }
            return ClipboardImportResult(
                kind: .rulePack,
                rulePack: RulePack(name: "剪贴板域名列表", rules: rules)
            )
        }

        // Last resort: the pre-existing JSON/YAML rule-pack parser.
        if let pack = RulePresetImporter.parse(text: text) {
            return ClipboardImportResult(kind: .rulePack, rulePack: pack)
        }
        return ClipboardImportResult(kind: .unknown)
    }

    private static func proxyResult(_ links: [RecognizedProxyLink]) -> ClipboardImportResult {
        ClipboardImportResult(
            kind: .proxyLinks,
            nodes: links.compactMap(\.node),
            unsupportedLinks: links.filter { !$0.isSupported }
        )
    }

    // MARK: - URL vs HTTP-proxy disambiguation

    /// Whether a single http(s) token is an import URL to fetch, as opposed
    /// to an HTTP proxy link (`http://user:pass@host:port`, no path).
    /// Heuristic: credentials without a real path = proxy; a real path,
    /// query, known config-file extension, or a bare https host = URL;
    /// a bare http host with an explicit port = proxy.
    public static func isImportURL(_ raw: String) -> Bool {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let comps = URLComponents(string: s),
              let scheme = comps.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = comps.host, !host.isEmpty else { return false }
        let path = comps.path
        let hasRealPath = !path.isEmpty && path != "/"
        let ext = (path as NSString).pathExtension.lowercased()
        let configExts: Set<String> = ["txt", "json", "yaml", "yml", "module", "sgmodule",
                                       "plugin", "list", "conf", "ini", "js"]
        if configExts.contains(ext) { return true }
        let hasCredentials = comps.user != nil || comps.password != nil
        if hasCredentials { return hasRealPath || comps.query != nil }
        if hasRealPath || comps.query != nil { return true }
        if scheme == "https" { return true }
        return comps.port == nil
    }

    /// Extracts the inner import URL from `clash://install-config?url=…`,
    /// `surge:///install-config?url=…`, `shadowrocket://add/sub://<b64>`, …
    public static func installConfigURL(_ raw: String) -> URL? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeEnd = s.range(of: "://") else { return nil }
        let scheme = s[..<schemeEnd.lowerBound].lowercased()
        guard installConfigSchemes.contains(scheme) else { return nil }
        if scheme == "sub" {
            let payload = String(s[schemeEnd.upperBound...])
            if let decoded = decodeBase64Loose(payload),
               let url = URL(string: decoded.trimmingCharacters(in: .whitespacesAndNewlines)),
               url.scheme == "http" || url.scheme == "https" {
                return url
            }
            return nil
        }
        guard let comps = URLComponents(string: s) else { return nil }
        for item in comps.queryItems ?? [] where ["url", "config", "subscription"].contains(item.name.lowercased()) {
            if let value = item.value, let url = URL(string: value),
               url.scheme == "http" || url.scheme == "https" {
                return url
            }
        }
        // shadowrocket://add/<percent-encoded or sub://…> form
        let rest = String(s[schemeEnd.upperBound...])
        if rest.lowercased().hasPrefix("add/") {
            let inner = String(rest.dropFirst(4)).removingPercentEncoding ?? String(rest.dropFirst(4))
            if inner.lowercased().hasPrefix("sub://") { return installConfigURL(inner) }
            if let url = URL(string: inner), url.scheme == "http" || url.scheme == "https" {
                return url
            }
        }
        return nil
    }

    // MARK: - Proxy share links

    /// Parses one proxy share link. Returns nil when the scheme is not a
    /// proxy scheme at all; a known scheme with a broken body still returns
    /// a (not well-formed) result so callers can report it precisely.
    public static func parseProxyLink(_ raw: String) -> RecognizedProxyLink? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeEnd = s.range(of: "://") else { return nil }
        let scheme = s[..<schemeEnd.lowerBound].lowercased()
        let isHTTPProxy = (scheme == "http" || scheme == "https") && !isImportURL(s)
        guard proxySchemes.contains(scheme) || isHTTPProxy else { return nil }

        // Runnable schemes go through the existing node parser, except
        // https:// proxies: the engine speaks plain HTTP CONNECT, so a
        // TLS-to-proxy link must not silently become a plaintext node.
        if ["tsubasa", "socks5", "socks5h", "http"].contains(scheme),
           var node = try? NodeConfig.parseImport(s) {
            node.source = .manual
            let ep = ServerEndpoint.parse(node.server)
            return RecognizedProxyLink(
                scheme: scheme,
                name: node.name,
                host: ep?.host ?? node.server,
                port: ep.map { Int($0.port) } ?? 0,
                node: node
            )
        }

        switch scheme {
        case "vmess":
            return parseVMessLink(s)
        case "ss":
            return parseShadowsocksLink(s)
        case "ssr":
            return parseSSRLink(s)
        default:
            return parseGenericProxyLink(s, scheme: scheme)
        }
    }

    /// Finds every proxy link in free text (one per line, or embedded).
    public static func extractProxyLinks(_ text: String) -> [RecognizedProxyLink] {
        var out: [RecognizedProxyLink] = []
        var seen = Set<String>()
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") { continue }
            // Whole-line link first; otherwise scan whitespace-separated
            // tokens so a link pasted inside prose is still found. Rule /
            // rewrite lines never reach here (classified earlier), and
            // their patterns contain "://" without a proxy scheme token.
            var candidates = [line]
            if line.contains(where: { $0.isWhitespace }) {
                candidates = line.split(whereSeparator: { $0.isWhitespace }).map(String.init)
            }
            for candidate in candidates {
                let token = candidate.trimmingCharacters(in: CharacterSet(charactersIn: "\"'<>()[]{}，,;；"))
                guard let link = parseProxyLink(token) else { continue }
                let key = "\(link.scheme)|\(link.host)|\(link.port)|\(link.name)"
                if seen.insert(key).inserted { out.append(link) }
            }
        }
        return out
    }

    private static func parseGenericProxyLink(_ s: String, scheme: String) -> RecognizedProxyLink {
        let comps = URLComponents(string: s)
        let host = (comps?.host ?? "").trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let name = comps?.fragment?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return RecognizedProxyLink(
            scheme: scheme,
            name: name.isEmpty ? host : name,
            host: host,
            port: comps?.port ?? defaultPort(for: scheme)
        )
    }

    private static func parseVMessLink(_ s: String) -> RecognizedProxyLink {
        let body = String(s.dropFirst("vmess://".count))
        // Classic form: vmess://base64({ps,add,port,id,…})
        if let decoded = decodeBase64Loose(body),
           let data = decoded.data(using: .utf8),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let host = (obj["add"] as? String) ?? ""
            let port: Int
            if let n = obj["port"] as? NSNumber { port = n.intValue }
            else { port = Int((obj["port"] as? String) ?? "") ?? 0 }
            let name = (obj["ps"] as? String) ?? ""
            return RecognizedProxyLink(
                scheme: "vmess",
                name: name.isEmpty ? host : name,
                host: host,
                port: port
            )
        }
        // Newer form: vmess://uuid@host:port?query#name
        return parseGenericProxyLink(s, scheme: "vmess")
    }

    private static func parseShadowsocksLink(_ s: String) -> RecognizedProxyLink {
        var body = String(s.dropFirst("ss://".count))
        var name = ""
        if let hash = body.firstIndex(of: "#") {
            name = String(body[body.index(after: hash)...]).removingPercentEncoding ?? ""
            body = String(body[..<hash])
        }
        if let q = body.firstIndex(of: "?") { body = String(body[..<q]) }
        // SIP002: ss://base64(method:password)@host:port
        if let at = body.lastIndex(of: "@") {
            let authority = String(body[body.index(after: at)...])
            if let ep = ServerEndpoint.parse(authority) {
                return RecognizedProxyLink(scheme: "ss", name: name.isEmpty ? ep.host : name,
                                           host: ep.host, port: Int(ep.port))
            }
        }
        // Legacy: ss://base64(method:password@host:port)
        if let decoded = decodeBase64Loose(body),
           let at = decoded.lastIndex(of: "@"),
           let ep = ServerEndpoint.parse(String(decoded[decoded.index(after: at)...])) {
            return RecognizedProxyLink(scheme: "ss", name: name.isEmpty ? ep.host : name,
                                       host: ep.host, port: Int(ep.port))
        }
        return RecognizedProxyLink(scheme: "ss", name: name, host: "", port: 0)
    }

    private static func parseSSRLink(_ s: String) -> RecognizedProxyLink {
        let body = String(s.dropFirst("ssr://".count))
        guard let decoded = decodeBase64Loose(body) else {
            return RecognizedProxyLink(scheme: "ssr", name: "", host: "", port: 0)
        }
        // host:port:protocol:method:obfs:base64(password)/?remarks=base64(…)
        let main = decoded.components(separatedBy: "/?").first ?? decoded
        let parts = main.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        var name = ""
        if let range = decoded.range(of: "remarks=") {
            let tail = decoded[range.upperBound...]
            let value = tail.split(separator: "&").first.map(String.init) ?? ""
            name = decodeBase64Loose(value) ?? ""
        }
        guard parts.count >= 2, let port = Int(parts[1]) else {
            return RecognizedProxyLink(scheme: "ssr", name: name, host: parts.first ?? "", port: 0)
        }
        return RecognizedProxyLink(scheme: "ssr", name: name.isEmpty ? parts[0] : name,
                                   host: parts[0], port: port)
    }

    private static func defaultPort(for scheme: String) -> Int {
        switch scheme {
        case "https": return 443
        case "http": return 8080
        case "socks4", "socks4a", "socks5", "socks5h": return 1080
        default: return 0
        }
    }

    // MARK: - Base64 helpers

    /// Loose base64/base64url decoding (missing padding tolerated).
    public static func decodeBase64Loose(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard !s.isEmpty else { return nil }
        let rem = s.count % 4
        if rem == 1 { return nil }
        if rem > 0 { s += String(repeating: "=", count: 4 - rem) }
        guard let data = Data(base64Encoded: s) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// Whole-text base64 blob, only accepted when it decodes to text that
    /// itself looks importable (guards against treating a long token or a
    /// hostname as a subscription).
    private static func decodeBase64Blob(_ text: String) -> String? {
        guard text.count <= 4_194_304 else { return nil }
        let compact = text.filter { !$0.isWhitespace }
        guard compact.count >= 24,
              compact.allSatisfy({ $0.isLetter || $0.isNumber || "+/=_-".contains($0) }),
              let decoded = decodeBase64Loose(compact) else { return nil }
        let low = decoded.lowercased()
        let markers = ["://", "proxies:", "outbounds", "[proxy]", "[rule]", "rules:"]
        guard markers.contains(where: { low.contains($0) }) else { return nil }
        return decoded
    }

    // MARK: - JSON config (sing-box / Clash JSON)

    private static func parseJSONConfig(_ text: String) -> ClipboardImportResult? {
        guard let data = text.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        var nodes: [NodeConfig] = []
        var unsupported: [RecognizedProxyLink] = []

        // sing-box: outbounds[] / endpoints[] with server + server_port.
        // Clash JSON: proxies[] with server + port.
        let entries = Array(((obj["outbounds"] as? [[String: Any]] ?? [])
            + (obj["endpoints"] as? [[String: Any]] ?? [])
            + (obj["proxies"] as? [[String: Any]] ?? [])).prefix(2000))
        for entry in entries {
            let type = ((entry["type"] as? String) ?? "").lowercased()
            guard !type.isEmpty, !["direct", "block", "dns", "selector", "urltest", "fallback"].contains(type) else { continue }
            let name = (entry["tag"] as? String) ?? (entry["name"] as? String) ?? ""
            let host = (entry["server"] as? String) ?? ""
            let port = (entry["server_port"] as? NSNumber)?.intValue
                ?? (entry["port"] as? NSNumber)?.intValue
                ?? Int((entry["port"] as? String) ?? "") ?? 0
            appendConfigProxy(
                type: type, name: name, host: host, port: port,
                username: (entry["username"] as? String) ?? "",
                password: (entry["password"] as? String) ?? "",
                nodes: &nodes, unsupported: &unsupported
            )
        }

        // sing-box route rules → rule pack (domain-ish matchers only).
        var pack: RulePack?
        if let route = obj["route"] as? [String: Any],
           let routeRules = route["rules"] as? [[String: Any]] {
            var rules: [RulePackRule] = []
            for rule in routeRules.prefix(20000) {
                // Logical (and/or/invert) rules cannot be flattened
                // into independent first-match rules; skip them
                // rather than silently changing semantics (I13).
                if rule["type"] != nil || rule["rules"] != nil || rule["invert"] != nil {
                    continue
                }
                let outbound = ((rule["outbound"] as? String) ?? "").lowercased()
                let tokens = outbound.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init)
                let action = tokens.contains("direct") ? "direct"
                    : (tokens.contains("block") || tokens.contains("reject")) ? "block" : "proxy"
                func add(_ key: String, _ kind: String) {
                    let values = (rule[key] as? [String]) ?? (rule[key] as? String).map { [$0] } ?? []
                    for v in values.prefix(10000) where !v.isEmpty && v.count <= 512 && rules.count < 100000 {
                        rules.append(RulePackRule(enabled: true, kind: kind, value: v, action: action))
                    }
                }
                add("domain", "domain")
                add("domain_suffix", "suffix")
                add("domain_keyword", "keyword")
                add("ip_cidr", "cidr")
            }
            if !rules.isEmpty { pack = RulePack(name: "导入的 sing-box 规则", rules: rules) }
        }

        guard !nodes.isEmpty || !unsupported.isEmpty || pack != nil else { return nil }
        return ClipboardImportResult(kind: .config, nodes: nodes,
                                     unsupportedLinks: unsupported, rulePack: pack)
    }

    // MARK: - Clash YAML proxies

    private static func looksLikeClashYAML(_ text: String) -> Bool {
        text.components(separatedBy: .newlines).contains { raw in
            let line = raw.trimmingCharacters(in: .whitespaces).lowercased()
            return line == "proxies:" || line == "rules:" || line == "rule-providers:"
                || line == "proxy-groups:" || line.hasPrefix("mixed-port:")
                || line.hasPrefix("external-controller:")
        }
    }

    private static func parseClashProxies(_ text: String) -> (nodes: [NodeConfig], unsupported: [RecognizedProxyLink]) {
        var nodes: [NodeConfig] = []
        var unsupported: [RecognizedProxyLink] = []
        var inProxies = false
        var current: [String: String] = [:]

        func flush() {
            guard !current.isEmpty else { return }
            appendConfigProxy(
                type: (current["type"] ?? "").lowercased(),
                name: current["name"] ?? "",
                host: current["server"] ?? "",
                port: Int(current["port"] ?? "") ?? 0,
                username: current["username"] ?? "",
                password: current["password"] ?? "",
                nodes: &nodes, unsupported: &unsupported
            )
            current = [:]
        }

        for raw in text.components(separatedBy: .newlines) {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            let indent = raw.prefix { $0 == " " }.count
            if indent == 0 && trimmed.hasSuffix(":") {
                flush()
                inProxies = trimmed.lowercased() == "proxies:"
                continue
            }
            guard inProxies, !trimmed.isEmpty, !trimmed.hasPrefix("#") else { continue }
            if trimmed.hasPrefix("-") {
                flush()
                let rest = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("{") {
                    // Flow style: - {name: x, type: socks5, server: h, port: 1080}
                    let inner = rest.trimmingCharacters(in: CharacterSet(charactersIn: "{}"))
                    for pair in inner.split(separator: ",") {
                        if let kv = splitYAMLKV(String(pair)) { current[kv.key] = kv.value }
                    }
                    flush()
                } else if let kv = splitYAMLKV(rest) {
                    current[kv.key] = kv.value
                }
            } else if let kv = splitYAMLKV(trimmed) {
                current[kv.key] = kv.value
            }
        }
        flush()
        return (nodes, unsupported)
    }

    private static func splitYAMLKV(_ line: String) -> (key: String, value: String)? {
        guard let idx = line.firstIndex(of: ":") else { return nil }
        let key = String(line[..<idx]).trimmingCharacters(in: .whitespaces).lowercased()
        var value = String(line[line.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
        if value.count >= 2, (value.hasPrefix("\"") && value.hasSuffix("\""))
            || (value.hasPrefix("'") && value.hasSuffix("'")) {
            value = String(value.dropFirst().dropLast())
        }
        guard !key.isEmpty else { return nil }
        return (key, value)
    }

    // MARK: - Surge / Loon / QX config proxies

    private static func looksLikeModuleOrSurgeConfig(_ text: String) -> Bool {
        text.components(separatedBy: .newlines).contains { raw in
            let line = raw.trimmingCharacters(in: .whitespaces).lowercased()
            if line.hasPrefix("#!name=") || line.hasPrefix("#!desc=") { return true }
            guard line.hasPrefix("[") && line.hasSuffix("]") else { return false }
            let section = String(line.dropFirst().dropLast())
            return ["rule", "mitm", "script", "url rewrite", "rewrite", "rewrite_local",
                    "body rewrite", "map local", "proxy", "proxy group", "server_local",
                    "filter_local", "general", "host"].contains(section)
        }
    }

    private static func parseSurgeProxies(_ text: String) -> (nodes: [NodeConfig], unsupported: [RecognizedProxyLink]) {
        var nodes: [NodeConfig] = []
        var unsupported: [RecognizedProxyLink] = []
        var section = ""
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") || line.hasPrefix("//") { continue }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces).lowercased()
                continue
            }
            if section == "proxy" {
                // name = socks5, host, port, username, password
                // name = vmess, host, port, username=uuid, …
                guard let eq = line.firstIndex(of: "=") else { continue }
                let name = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
                let rhs = String(line[line.index(after: eq)...])
                let parts = rhs.split(separator: ",", omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 3 else { continue }
                let type = parts[0].lowercased()
                let host = parts[1]
                let port = Int(parts[2]) ?? 0
                var username = ""
                var password = ""
                for extra in parts.dropFirst(3) {
                    if let kv = splitYAMLKV(extra.replacingOccurrences(of: "=", with: ":", options: [], range: extra.range(of: "="))) {
                        if kv.key == "username" { username = kv.value }
                        if kv.key == "password" { password = kv.value }
                    } else if username.isEmpty {
                        username = extra
                    } else if password.isEmpty {
                        password = extra
                    }
                }
                appendConfigProxy(type: type, name: name, host: host, port: port,
                                  username: username, password: password,
                                  nodes: &nodes, unsupported: &unsupported)
            } else if section == "server_local" {
                // QX: vmess=host:port, method=…, password=…, tag=name
                let parts = line.split(separator: ",", omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard let first = parts.first, let eq = first.firstIndex(of: "=") else { continue }
                let type = String(first[..<eq]).trimmingCharacters(in: .whitespaces).lowercased()
                let authority = String(first[first.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                guard let ep = ServerEndpoint.parse(authority) else { continue }
                var name = ""
                for extra in parts.dropFirst() where extra.lowercased().hasPrefix("tag=") {
                    name = String(extra.dropFirst(4)).trimmingCharacters(in: .whitespaces)
                }
                appendConfigProxy(type: type, name: name, host: ep.host, port: Int(ep.port),
                                  username: "", password: "",
                                  nodes: &nodes, unsupported: &unsupported)
            }
        }
        return (nodes, unsupported)
    }

    /// Shared tail for config-file proxies: socks5/http become runnable
    /// nodes, everything else is recognised-but-unsupported.
    private static func appendConfigProxy(
        type: String, name: String, host: String, port: Int,
        username: String, password: String,
        nodes: inout [NodeConfig], unsupported: inout [RecognizedProxyLink]
    ) {
        let cleanHost = host.trimmingCharacters(in: CharacterSet(charactersIn: "[] "))
        guard !type.isEmpty, !cleanHost.isEmpty, (1...65535).contains(port) else { return }
        let scheme: String
        switch type {
        case "socks", "socks5": scheme = "socks5"
        case "shadowsocks": scheme = "ss"
        case "hysteria2": scheme = "hysteria2"
        default: scheme = type
        }
        if scheme == "socks5" || scheme == "http" {
            var node = NodeConfig.emptyTemplate()
            node.nodeType = scheme == "socks5" ? .socks5 : .http
            node.server = cleanHost.contains(":") ? "[\(cleanHost)]:\(port)" : "\(cleanHost):\(port)"
            node.proxyUsername = username
            node.password = password
            node.pqEnabled = false
            node.obfsEnabled = false
            // emptyTemplate defaults to look=quic/hello=browser for tsubasa
            // nodes; standalone proxies must not carry that residue.
            node.look = ""
            node.hello = ""
            node.name = name.isEmpty ? "\(node.nodeType.title)-\(cleanHost)" : name
            nodes.append(node)
        } else {
            unsupported.append(RecognizedProxyLink(
                scheme: scheme,
                name: name.isEmpty ? cleanHost : name,
                host: cleanHost,
                port: port
            ))
        }
    }

    // MARK: - Plain rule lines & hostname lists

    /// `DOMAIN-SUFFIX,example.com,DIRECT` style lines (Clash classical /
    /// Surge), with the policy column honoured.
    public static func parsePlainRuleLines(_ text: String) -> RulePack? {
        var rules: [RulePackRule] = []
        var matched = 0
        var total = 0
        for raw in text.components(separatedBy: .newlines) {
            var line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") { continue }
            total += 1
            if line.hasPrefix("-") {
                line = String(line.dropFirst()).trimmingCharacters(in: .whitespaces)
            }
            line = line.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            let parts = line.split(separator: ",", omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count >= 2 else { continue }
            let kindRaw = parts[0].uppercased()
            if kindRaw == "MATCH" || kindRaw == "FINAL" {
                rules.append(RulePackRule(enabled: true, kind: "match", value: "MATCH",
                                          action: mapPolicy(parts[1])))
                matched += 1
                continue
            }
            guard parts.count >= 3 else { continue }
            let kind: String
            switch kindRaw {
            case "DOMAIN", "HOST": kind = "domain"
            case "DOMAIN-SUFFIX", "HOST-SUFFIX": kind = "suffix"
            case "DOMAIN-KEYWORD", "HOST-KEYWORD": kind = "keyword"
            case "IP-CIDR": kind = "cidr"
            case "IP-CIDR6", "IP6-CIDR": kind = "cidr6"
            case "GEOIP": kind = "geoip"
            case "GEOSITE": kind = "geosite"
            default: continue
            }
            let value = kind == "geoip" ? parts[1].uppercased()
                : kind == "geosite" ? parts[1].lowercased() : parts[1]
            guard !value.isEmpty else { continue }
            let noRes = parts.dropFirst(3).contains { $0.lowercased() == "no-resolve" }
            rules.append(RulePackRule(enabled: true, kind: kind, value: value,
                                      action: mapPolicy(parts[2]),
                                      noResolve: noRes ? true : nil))
            matched += 1
        }
        // Require the paste to be predominantly rule lines so arbitrary
        // comma-separated text is not swallowed as rules.
        guard !rules.isEmpty, matched * 2 >= total else { return nil }
        return RulePack(name: "剪贴板规则", rules: rules)
    }

    private static func mapPolicy(_ raw: String) -> String {
        let p = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if p.hasPrefix("lane:") {
            let spec = String(p.dropFirst(5)).trimmingCharacters(in: .whitespaces)
            let valid = !spec.isEmpty && spec.allSatisfy {
                $0.isLowercase || $0.isNumber || $0 == "-" || $0 == ">" || $0 == "."
            }
            return valid ? "lane:\(spec)" : "proxy"
        }
        if p == "direct" { return "direct" }
        if p == "reject" || p == "block" || p.contains("广告") { return "block" }
        return "proxy"
    }

    private static func parseHostnameList(_ text: String) -> [String] {
        var out: [String] = []
        for raw in text.components(separatedBy: CharacterSet(charactersIn: "\n,;")) {
            let host = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if host.isEmpty { continue }
            let bare = host.hasPrefix("*.") ? String(host.dropFirst(2))
                : host.hasPrefix("-") ? String(host.dropFirst()) : host
            let labels = bare.split(separator: ".")
            let valid = labels.count >= 2 && labels.allSatisfy { label in
                !label.isEmpty && label.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
            }
            guard valid else { return [] }
            if !out.contains(host) { out.append(host) }
        }
        return out.count >= 2 ? out : []
    }
}
