import Foundation

public struct RulePackRule: Codable, Equatable, Sendable {
    public var enabled: Bool?
    public var kind: String
    public var value: String
    public var action: String
    public var noResolve: Bool?

    enum CodingKeys: String, CodingKey {
        case enabled, kind, value, action
        case noResolve = "no_resolve"
    }

    public init(enabled: Bool? = true, kind: String, value: String, action: String, noResolve: Bool? = nil) {
        self.enabled = enabled
        self.kind = kind
        self.value = value
        self.action = action
        self.noResolve = noResolve
    }
}

public struct RulePack: Codable, Equatable, Sendable {
    public var name: String?
    public var domesticCountry: String?
    public var ipv6Mode: String?
    public var splitMode: String?
    public var fakeIPEnabled: Bool?
    public var fakeIPFilter: [String]?
    public var directCIDRs: [String]?
    public var geoipCNURL: String?
    public var geoipCNCIDRs: [String]?
    public var rules: [RulePackRule]?
    public var mitmHostnames: [String]?
    public var rewrites: [RewriteRuleItem]?

    enum CodingKeys: String, CodingKey {
        case name, domesticCountry, ipv6Mode, splitMode, directCIDRs, rules, mitmHostnames, rewrites
        case fakeIPEnabled = "fake_ip_enabled"
        case fakeIPFilter = "fake_ip_filter"
        case geoipCNURL = "geoip_cn_url"
        case geoipCNCIDRs = "geoip_cn_cidrs"
    }

    public init(
        name: String? = nil,
        domesticCountry: String? = nil,
        ipv6Mode: String? = nil,
        splitMode: String? = nil,
        fakeIPEnabled: Bool? = nil,
        fakeIPFilter: [String]? = nil,
        directCIDRs: [String]? = nil,
        geoipCNURL: String? = nil,
        geoipCNCIDRs: [String]? = nil,
        rules: [RulePackRule]? = nil,
        mitmHostnames: [String]? = nil,
        rewrites: [RewriteRuleItem]? = nil
    ) {
        self.name = name
        self.domesticCountry = domesticCountry
        self.ipv6Mode = ipv6Mode
        self.splitMode = splitMode
        self.fakeIPEnabled = fakeIPEnabled
        self.fakeIPFilter = fakeIPFilter
        self.directCIDRs = directCIDRs
        self.geoipCNURL = geoipCNURL
        self.geoipCNCIDRs = geoipCNCIDRs
        self.rules = rules
        self.mitmHostnames = mitmHostnames
        self.rewrites = rewrites
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name)
        domesticCountry = try c.decodeIfPresent(String.self, forKey: .domesticCountry)
        ipv6Mode = try c.decodeIfPresent(String.self, forKey: .ipv6Mode)
        splitMode = try c.decodeIfPresent(String.self, forKey: .splitMode)
        fakeIPEnabled = try c.decodeIfPresent(Bool.self, forKey: .fakeIPEnabled)
        fakeIPFilter = try c.decodeIfPresent([String].self, forKey: .fakeIPFilter)
        let ac = try decoder.container(keyedBy: AltCodingKeys.self)
        directCIDRs = try c.decodeIfPresent([String].self, forKey: .directCIDRs)
            ?? (try ac.decodeIfPresent([String].self, forKey: .directCIDRsSnake))
        geoipCNURL = try c.decodeIfPresent(String.self, forKey: .geoipCNURL)
        geoipCNCIDRs = try c.decodeIfPresent([String].self, forKey: .geoipCNCIDRs)
        rules = try c.decodeIfPresent([RulePackRule].self, forKey: .rules)
        mitmHostnames = try c.decodeIfPresent([String].self, forKey: .mitmHostnames)
            ?? (try ac.decodeIfPresent([String].self, forKey: .mitmHostnamesSnake))
        rewrites = try c.decodeIfPresent([RewriteRuleItem].self, forKey: .rewrites)
    }

    private enum AltCodingKeys: String, CodingKey {
        case directCIDRsSnake = "direct_cidrs"
        case mitmHostnamesSnake = "mitm_hostnames"
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encodeIfPresent(name, forKey: .name)
        try c.encodeIfPresent(domesticCountry, forKey: .domesticCountry)
        try c.encodeIfPresent(ipv6Mode, forKey: .ipv6Mode)
        try c.encodeIfPresent(splitMode, forKey: .splitMode)
        try c.encodeIfPresent(fakeIPEnabled, forKey: .fakeIPEnabled)
        try c.encodeIfPresent(fakeIPFilter, forKey: .fakeIPFilter)
        try c.encodeIfPresent(directCIDRs, forKey: .directCIDRs)
        try c.encodeIfPresent(geoipCNURL, forKey: .geoipCNURL)
        try c.encodeIfPresent(geoipCNCIDRs, forKey: .geoipCNCIDRs)
        try c.encodeIfPresent(rules, forKey: .rules)
        try c.encodeIfPresent(mitmHostnames, forKey: .mitmHostnames)
        try c.encodeIfPresent(rewrites, forKey: .rewrites)
    }
}

public enum RulePresets {
    /// Generic RFC 1918 / loopback direct template containing zero personal domains or credentials.
    public static let basicTemplate = RulePack(
        name: "基础内网直连模板",
        domesticCountry: "cn",
        ipv6Mode: "block",
        splitMode: "client",
        fakeIPEnabled: true,
        directCIDRs: [
            "192.168.0.0/16",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "127.0.0.0/8",
            "100.64.0.0/10",
        ],
        rules: []
    )
}

public enum RulePresetImporter {
    public static func parse(text: String) -> RulePack? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        if let data = trimmed.data(using: .utf8),
           let pack = try? JSONDecoder().decode(RulePack.self, from: data),
           (pack.rules?.isEmpty == false || pack.directCIDRs?.isEmpty == false || pack.rewrites?.isEmpty == false || pack.fakeIPFilter?.isEmpty == false || pack.geoipCNURL?.isEmpty == false || pack.geoipCNCIDRs?.isEmpty == false) {
            return pack
        }
        return parseClashYAML(trimmed)
    }

    /// Parses remote Clash `.list` / `.yaml` classical rule lists into `RulePackRule` entries.
    public static func parseRemoteRuleList(_ text: String, action: String) -> [RulePackRule] {
        var out: [RulePackRule] = []
        for raw in text.components(separatedBy: .newlines) {
            var line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") || line.lowercased().hasPrefix("payload:") { continue }
            if line.hasPrefix("-") {
                line = String(line.dropFirst()).trimmingCharacters(in: .whitespaces)
            }
            line = line.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            let parts = line.split(separator: ",", maxSplits: 4, omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count >= 2 else { continue }
            let kind = parts[0].uppercased()
            let val = parts[1]
            let noRes = parts.dropFirst(2).contains { $0.lowercased() == "no-resolve" }
            guard !val.isEmpty else { continue }
            switch kind {
            case "DOMAIN-SUFFIX":
                out.append(RulePackRule(enabled: true, kind: "suffix", value: val, action: action))
            case "DOMAIN":
                out.append(RulePackRule(enabled: true, kind: "domain", value: val, action: action))
            case "DOMAIN-KEYWORD":
                out.append(RulePackRule(enabled: true, kind: "keyword", value: val, action: action))
            case "IP-CIDR":
                out.append(RulePackRule(enabled: true, kind: "cidr", value: val, action: action, noResolve: noRes ? true : nil))
            case "IP-CIDR6", "IP6-CIDR":
                out.append(RulePackRule(enabled: true, kind: "cidr6", value: val, action: action, noResolve: noRes ? true : nil))
            case "GEOIP":
                out.append(RulePackRule(enabled: true, kind: "geoip", value: val.uppercased(), action: action, noResolve: noRes ? true : nil))
            case "GEOSITE":
                out.append(RulePackRule(enabled: true, kind: "geosite", value: val.lowercased(), action: action))
            default:
                continue
            }
        }
        return out
    }

    /// Parses full Clash / Mihomo YAML (strictly ignoring proxy credentials):
    /// - `dns.enhanced-mode` & `dns.fake-ip-filter`
    /// - `proxy-groups` classification (`REJECT`, `DIRECT`)
    /// - `rule-providers` URLs
    /// - Ordered `rules`: `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `RULE-SET`, `IP-CIDR`/`IP-CIDR6` (with `no-resolve`), `GEOIP`, `GEOSITE`, `MATCH`
    private static func parseClashYAML(_ text: String) -> RulePack? {
        var providers: [String: String] = [:]
        var rules: [RulePackRule] = []
        var directCIDRs: [String] = []
        var fakeIPEnabled: Bool?
        var fakeIPFilter: [String] = []
        var blockGroups = Set<String>()

        var section = ""
        var dnsSub = ""
        var currentProvider = ""
        var currentGroupName = ""
        var groupMembers: [String: [String]] = [:]

        let lines = text.components(separatedBy: .newlines)
        for raw in lines {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if trimmed.isEmpty || trimmed.hasPrefix("#") { continue }
            let indent = raw.prefix { $0 == " " }.count

            if indent == 0 && trimmed.hasSuffix(":") {
                section = String(trimmed.dropLast()).lowercased()
                dnsSub = ""
                currentProvider = ""
                currentGroupName = ""
                continue
            }

            if section == "dns" {
                if indent == 2 && trimmed.contains(":") {
                    let kv = splitKV(trimmed)
                    dnsSub = kv.key.lowercased()
                    if dnsSub == "enhanced-mode" {
                        fakeIPEnabled = (kv.val.lowercased() == "fake-ip")
                    }
                    continue
                }
                if dnsSub == "fake-ip-filter" && trimmed.hasPrefix("-") {
                    let pat = stripQuotes(String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces))
                    if !pat.isEmpty && !fakeIPFilter.contains(pat) {
                        fakeIPFilter.append(pat)
                    }
                }
                continue
            }

            if section == "proxy-groups" {
                if trimmed.hasPrefix("-") && indent <= 2 {
                    let rest = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
                    if rest.lowercased().hasPrefix("name:") {
                        currentGroupName = stripQuotes(splitKV(rest).val).lowercased()
                    }
                } else if !currentGroupName.isEmpty && trimmed.hasPrefix("-") {
                    let member = stripQuotes(String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)).lowercased()
                    groupMembers[currentGroupName, default: []].append(member)
                } else if trimmed.lowercased().hasPrefix("name:") {
                    currentGroupName = stripQuotes(splitKV(trimmed).val).lowercased()
                }
                continue
            }

            if section == "rule-providers" {
                if indent == 2 && trimmed.hasSuffix(":") {
                    currentProvider = stripQuotes(String(trimmed.dropLast()))
                } else if !currentProvider.isEmpty && trimmed.lowercased().hasPrefix("url:") {
                    let u = stripQuotes(String(trimmed.dropFirst(4)).trimmingCharacters(in: .whitespaces))
                    if u.hasPrefix("http") { providers[currentProvider] = u }
                }
                continue
            }

            if section == "rules" && trimmed.hasPrefix("-") {
                // Classify proxy groups once before processing rules
                if blockGroups.isEmpty && !groupMembers.isEmpty {
                    for (gName, members) in groupMembers {
                        if members.first == "reject" || gName.contains("广告") || gName.contains("reject") {
                            blockGroups.insert(gName)
                        }
                    }
                }
                var entry = stripQuotes(String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces))
                entry = stripQuotes(entry)
                let parts = entry.split(separator: ",", maxSplits: 4, omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 2 else { continue }
                let kind = parts[0].uppercased()
                let val = parts[1]

                if kind == "MATCH" || kind == "FINAL" {
                    let action = mapPolicy(val, blockGroups: blockGroups)
                    rules.append(RulePackRule(enabled: true, kind: "match", value: "MATCH", action: action))
                    continue
                }

                let policy = parts.count >= 3 ? parts[2] : "proxy"
                let noRes = parts.dropFirst(3).contains { $0.lowercased() == "no-resolve" }
                let action = mapPolicy(policy, blockGroups: blockGroups)

                switch kind {
                case "DOMAIN-SUFFIX":
                    rules.append(RulePackRule(enabled: true, kind: "suffix", value: val, action: action))
                case "DOMAIN":
                    rules.append(RulePackRule(enabled: true, kind: "domain", value: val, action: action))
                case "DOMAIN-KEYWORD":
                    rules.append(RulePackRule(enabled: true, kind: "keyword", value: val, action: action))
                case "RULE-SET":
                    if let url = providers[val] {
                        rules.append(RulePackRule(enabled: true, kind: "list", value: url, action: action))
                    }
                case "IP-CIDR":
                    rules.append(RulePackRule(enabled: true, kind: "cidr", value: val, action: action, noResolve: noRes ? true : nil))
                    if action == "direct" && !directCIDRs.contains(val) && val != "100.64.0.0/10" {
                        directCIDRs.append(val)
                    }
                case "IP-CIDR6", "IP6-CIDR":
                    rules.append(RulePackRule(enabled: true, kind: "cidr6", value: val, action: action, noResolve: noRes ? true : nil))
                    if action == "direct" && !directCIDRs.contains(val) {
                        directCIDRs.append(val)
                    }
                case "GEOIP":
                    rules.append(RulePackRule(enabled: true, kind: "geoip", value: val.uppercased(), action: action, noResolve: noRes ? true : nil))
                case "GEOSITE":
                    rules.append(RulePackRule(enabled: true, kind: "geosite", value: val.lowercased(), action: action))
                default:
                    continue
                }
            }
        }

        guard !rules.isEmpty || !directCIDRs.isEmpty || !fakeIPFilter.isEmpty else { return nil }
        return RulePack(
            name: "导入的 Clash 规则",
            domesticCountry: "cn",
            ipv6Mode: "block",
            splitMode: "client",
            fakeIPEnabled: fakeIPEnabled,
            fakeIPFilter: fakeIPFilter.isEmpty ? nil : fakeIPFilter,
            directCIDRs: directCIDRs.isEmpty ? nil : directCIDRs,
            rules: rules.isEmpty ? nil : rules
        )
    }

    private static func mapPolicy(_ raw: String, blockGroups: Set<String>) -> String {
        let p = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if p.hasPrefix("lane:") {
            let spec = String(p.dropFirst(5)).trimmingCharacters(in: .whitespaces)
            // Mesh names / entry>exit specs only; anything else degrades to proxy
            // rather than importing a rule the engine would silently drop.
            let valid = !spec.isEmpty && spec.allSatisfy { $0.isLowercase || $0.isNumber || $0 == "-" || $0 == ">" || $0 == "." }
            return valid ? "lane:\(spec)" : "proxy"
        }
        if p == "direct" { return "direct" }
        // Whole-token ad match only: "shadow"/"download" must not
        // become block just for containing the letters a-d (I13).
        let tokens = p.split(whereSeparator: { !$0.isLetter && !$0.isNumber }).map(String.init)
        let adTokens: Set<String> = ["ad", "ads", "advertising", "advertisement", "adblock"]
        if p == "reject" || p == "block" || blockGroups.contains(p)
            || p.contains("广告") || tokens.contains(where: { adTokens.contains($0) }) { return "block" }
        return "proxy"
    }

    private static func splitKV(_ line: String) -> (key: String, val: String) {
        guard let idx = line.firstIndex(of: ":") else { return (line, "") }
        let k = String(line[..<idx]).trimmingCharacters(in: .whitespaces)
        let v = String(line[line.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
        return (k, v)
    }

    private static func stripQuotes(_ s: String) -> String {
        s.trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
    }

    /// Parses Surge/QX-style URL rewrite lines.
    public static func parseRewriteLines(_ text: String) -> [RewriteRuleItem] {
        var out: [RewriteRuleItem] = []
        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") || line.hasPrefix("[") { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard parts.count >= 2 else { continue }

            if parts.count >= 3 && parts[1].lowercased() == "url" {
                let kindStr = parts[2].lowercased()
                let repl = parts.count >= 4 ? parts[3...].joined(separator: " ") : ""
                if let kind = RewriteKind(rawValue: kindStr) {
                    out.append(RewriteRuleItem(enabled: true, pattern: parts[0], replacement: repl, kind: kind))
                }
            } else if parts.count >= 3, let kind = RewriteKind(rawValue: parts.last!.lowercased()) {
                let repl = parts[1..<(parts.count - 1)].joined(separator: " ")
                out.append(RewriteRuleItem(enabled: true, pattern: parts[0], replacement: repl, kind: kind))
            } else if parts.count == 2, let kind = RewriteKind(rawValue: parts[1].lowercased()) {
                out.append(RewriteRuleItem(enabled: true, pattern: parts[0], replacement: "", kind: kind))
            }
        }
        return out
    }
}
