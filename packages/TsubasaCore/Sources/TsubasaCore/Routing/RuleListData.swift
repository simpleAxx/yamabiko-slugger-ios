// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// One expanded entry from a remote rule list (`kind=list`, value=URL).
/// Action-agnostic on purpose: the list rule's own action is applied at
/// expansion time, so editing the rule's action does not need a refetch.
public struct RuleListEntry: Codable, Equatable, Sendable {
    public var kind: String   // suffix | domain | keyword | cidr | cidr6 | geoip | geosite
    public var value: String
    public var noResolve: Bool

    enum CodingKeys: String, CodingKey {
        case kind, value
        case noResolve = "no_resolve"
    }

    public init(kind: String, value: String, noResolve: Bool = false) {
        self.kind = kind
        self.value = value
        self.noResolve = noResolve
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        kind = try c.decode(String.self, forKey: .kind)
        value = try c.decode(String.self, forKey: .value)
        noResolve = try c.decodeIfPresent(Bool.self, forKey: .noResolve) ?? false
    }
}

/// App-side cache record for one list URL, with the fetch timestamp the
/// daily auto-refresh decision is based on.
public struct RuleListCacheEntry: Codable, Equatable, Sendable {
    public var fetchedAt: Double
    public var etag: String?
    public var entries: [RuleListEntry]

    public init(fetchedAt: Double, etag: String? = nil, entries: [RuleListEntry]) {
        self.fetchedAt = fetchedAt
        self.etag = etag
        self.entries = entries
    }

    public func isStale(now: Date = Date(), interval: TimeInterval = RuleListData.refreshInterval) -> Bool {
        now.timeIntervalSince1970 - fetchedAt >= interval
    }
}

public enum RuleListData {
    /// Daily auto-refresh cadence for list URLs (same as geosite).
    public static let refreshInterval: TimeInterval = 24 * 3600
    /// Hard cap per list so one huge provider cannot crowd out every other
    /// rule under the 512 KiB providerConfiguration budget. The payload
    /// encoder additionally trims expanded entries if still over budget.
    public static let maxEntriesPerList = 20_000

    /// Expands cached entries into ordered engine rules carrying the list
    /// rule's action. Callers splice the result in at the list rule's own
    /// position, so first-match ordering against surrounding rules holds.
    public static func expand(_ entries: [RuleListEntry], action: String) -> [CustomRuleEntry] {
        entries.map {
            CustomRuleEntry(kind: $0.kind, value: $0.value, action: action, noResolve: $0.noResolve)
        }
    }

    /// URLs from `list` rules whose cache is missing or older than the
    /// refresh interval. Pure function so the scheduling decision is testable
    /// without the App or the network.
    public static func staleURLs(
        listRuleValues: [String],
        cache: [String: RuleListCacheEntry],
        now: Date = Date(),
        interval: TimeInterval = refreshInterval
    ) -> [String] {
        var seen = Set<String>()
        var out: [String] = []
        for raw in listRuleValues {
            let url = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !url.isEmpty, seen.insert(url).inserted else { continue }
            if let entry = cache[url], !entry.isStale(now: now, interval: interval) { continue }
            out.append(url)
        }
        return out
    }

    /// Parses a remote rule list into expanded entries. Accepts the formats
    /// community lists actually ship in:
    /// - Clash classical: `DOMAIN-SUFFIX,x`, `DOMAIN,x`, `DOMAIN-KEYWORD,x`,
    ///   `IP-CIDR,x[,no-resolve]`, `IP-CIDR6,x`, `GEOIP,CN`, `GEOSITE,netflix`
    ///   (policy column, if present, is ignored — the list rule's action wins;
    ///   YAML `payload:` / `- '...'` framing is unwrapped)
    /// - Domain-set style: `+.example.com`, `.example.com`, `*.example.com`,
    ///   bare `example.com` — all suffixes
    /// - IP-set style: bare CIDRs and bare IPs (v4 and v6)
    /// `MATCH`/`FINAL` and nested `RULE-SET` lines are skipped: a list must
    /// not hijack the final fallback or recurse into another fetch.
    /// Order is preserved, duplicates dropped, result capped.
    public static func parse(_ text: String, maxEntries: Int = maxEntriesPerList) -> [RuleListEntry] {
        var out: [RuleListEntry] = []
        var seen = Set<String>()
        func append(_ kind: String, _ value: String, _ noResolve: Bool = false) {
            guard out.count < maxEntries, !value.isEmpty else { return }
            let key = "\(kind)|\(value)|\(noResolve ? 1 : 0)"
            guard seen.insert(key).inserted else { return }
            out.append(RuleListEntry(kind: kind, value: value, noResolve: noResolve))
        }

        for rawLine in text.components(separatedBy: .newlines) {
            if out.count >= maxEntries { break }
            var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") { continue }
            if line.lowercased().hasPrefix("payload:") { continue }
            if line.hasPrefix("-") {
                line = String(line.dropFirst()).trimmingCharacters(in: .whitespaces)
            }
            line = line.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            if line.isEmpty { continue }

            if line.contains(",") {
                let parts = line.split(separator: ",", maxSplits: 4, omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 2 else { continue }
                let kind = parts[0].uppercased()
                let val = parts[1]
                let noRes = parts.dropFirst(2).contains { $0.lowercased() == "no-resolve" }
                switch kind {
                case "DOMAIN-SUFFIX":
                    let v = GeositeData.normalizeDomain(val)
                    if isPlausibleDomain(v) { append("suffix", v) }
                case "DOMAIN":
                    let v = GeositeData.normalizeDomain(val)
                    if isPlausibleDomain(v) { append("domain", v) }
                case "DOMAIN-KEYWORD":
                    append("keyword", val.lowercased())
                case "IP-CIDR":
                    if let cidr = CustomRuleEngine.parseCIDR(val) {
                        append("cidr", cidr.cidrString, noRes)
                    } else if let cidr6 = IPv6CIDR.parse(val) {
                        append("cidr6", cidr6.cidrString, noRes)
                    }
                case "IP-CIDR6", "IP6-CIDR":
                    if let cidr6 = IPv6CIDR.parse(val) {
                        append("cidr6", cidr6.cidrString, noRes)
                    }
                case "GEOIP":
                    append("geoip", val.uppercased(), noRes)
                case "GEOSITE":
                    if let ref = GeositeRuleRef.parse(val) {
                        append("geosite", ref.value)
                    }
                default:
                    continue
                }
                continue
            }

            // Bare line: CIDR / IP first, then domain-set suffix.
            if let cidr = CustomRuleEngine.parseCIDR(line) {
                append("cidr", cidr.cidrString)
                continue
            }
            if line.contains(":"), let cidr6 = IPv6CIDR.parse(line) {
                append("cidr6", cidr6.cidrString)
                continue
            }
            let v = GeositeData.normalizeDomain(line)
            if isPlausibleDomain(v) {
                append("suffix", v)
            }
        }
        return out
    }

    static func isPlausibleDomain(_ s: String) -> Bool {
        guard !s.isEmpty, s.count <= 253, !s.contains(" "), !s.contains(":"),
              !s.contains("/"), !s.contains("*"), !s.contains(",") else { return false }
        return s.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "." || $0 == "_" }
    }
}
