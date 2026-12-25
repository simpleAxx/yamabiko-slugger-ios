import Foundation

public struct RulePackRule: Codable, Equatable, Sendable {
    public var enabled: Bool?
    public var kind: String
    public var value: String
    public var action: String

    public init(enabled: Bool? = true, kind: String, value: String, action: String) {
        self.enabled = enabled
        self.kind = kind
        self.value = value
        self.action = action
    }
}

public struct RulePack: Codable, Equatable, Sendable {
    public var name: String?
    public var domesticCountry: String?
    public var ipv6Mode: String?
    public var splitMode: String?
    public var directCIDRs: [String]?
    public var rules: [RulePackRule]?
    public var mitmHostnames: [String]?
    public var rewrites: [RewriteRuleItem]?

    public init(
        name: String? = nil,
        domesticCountry: String? = nil,
        ipv6Mode: String? = nil,
        splitMode: String? = nil,
        directCIDRs: [String]? = nil,
        rules: [RulePackRule]? = nil,
        mitmHostnames: [String]? = nil,
        rewrites: [RewriteRuleItem]? = nil
    ) {
        self.name = name
        self.domesticCountry = domesticCountry
        self.ipv6Mode = ipv6Mode
        self.splitMode = splitMode
        self.directCIDRs = directCIDRs
        self.rules = rules
        self.mitmHostnames = mitmHostnames
        self.rewrites = rewrites
    }
}

public enum RulePresets {
    /// Generic RFC 1918 / loopback direct template containing zero personal domains or credentials.
    public static let basicTemplate = RulePack(
        name: "基础内网直连模板",
        domesticCountry: "cn",
        ipv6Mode: "block",
        splitMode: "client",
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
           (pack.rules?.isEmpty == false || pack.directCIDRs?.isEmpty == false || pack.rewrites?.isEmpty == false) {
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
            let parts = line.split(separator: ",", maxSplits: 3, omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count >= 2 else { continue }
            let kind = parts[0].uppercased()
            let val = parts[1]
            guard !val.isEmpty else { continue }
            switch kind {
            case "DOMAIN-SUFFIX":
                out.append(RulePackRule(enabled: true, kind: "suffix", value: val, action: action))
            case "DOMAIN":
                out.append(RulePackRule(enabled: true, kind: "domain", value: val, action: action))
            case "DOMAIN-KEYWORD":
                out.append(RulePackRule(enabled: true, kind: "keyword", value: val, action: action))
            case "IP-CIDR":
                out.append(RulePackRule(enabled: true, kind: "cidr", value: val, action: action))
            default:
                continue
            }
        }
        return out
    }

    private static func parseClashYAML(_ text: String) -> RulePack? {
        var providers: [String: String] = [:]
        var rules: [RulePackRule] = []
        var directCIDRs: [String] = []
        var section = ""
        var currentProvider = ""

        for raw in text.components(separatedBy: .newlines) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }

            if !raw.hasPrefix(" ") && !raw.hasPrefix("\t") && line.hasSuffix(":") {
                section = String(line.dropLast()).lowercased()
                currentProvider = ""
                continue
            }

            if section == "rule-providers" {
                if raw.hasPrefix("  ") && !raw.hasPrefix("    ") && line.hasSuffix(":") {
                    currentProvider = String(line.dropLast()).trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                } else if !currentProvider.isEmpty, line.lowercased().hasPrefix("url:") {
                    let u = line.dropFirst(4).trimmingCharacters(in: CharacterSet(charactersIn: " \"'"))
                    if u.hasPrefix("http") { providers[currentProvider] = u }
                }
                continue
            }

            if section == "rules" && line.hasPrefix("-") {
                var entry = String(line.dropFirst()).trimmingCharacters(in: .whitespaces)
                entry = entry.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                let parts = entry.split(separator: ",", maxSplits: 3, omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 2 else { continue }
                let kind = parts[0].uppercased()
                let val = parts[1]
                let policy = parts.count >= 3 ? parts[2] : "proxy"
                let action = mapPolicy(policy)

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
                    if action == "direct" {
                        if !directCIDRs.contains(val) { directCIDRs.append(val) }
                    } else {
                        rules.append(RulePackRule(enabled: true, kind: "cidr", value: val, action: action))
                    }
                default:
                    continue
                }
            }
        }

        guard !rules.isEmpty || !directCIDRs.isEmpty else { return nil }
        return RulePack(
            name: "导入的 Clash 规则",
            domesticCountry: "cn",
            ipv6Mode: "block",
            splitMode: "client",
            directCIDRs: directCIDRs.isEmpty ? nil : directCIDRs,
            rules: rules.isEmpty ? nil : rules
        )
    }

    private static func mapPolicy(_ raw: String) -> String {
        let p = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if p == "direct" || p == "backhome" { return "direct" }
        if p == "reject" || p.contains("广告") || p.contains("ad") { return "block" }
        return "proxy"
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
