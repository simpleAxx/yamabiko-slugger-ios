// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os
import Darwin

public struct CustomRuleEntry: Codable, Equatable, Sendable {
    public var kind: String      // "domain" | "suffix" | "keyword" | "cidr" | "geoip" | "geosite" | "match"
                                 // ("list" exists App-side only; it is expanded before reaching the engine)
    public var value: String
    public var action: String    // "direct" | "proxy" | "block" | "lane:<exit-spec>" (NAME or ENTRY>NAME)
    public var noResolve: Bool

    enum CodingKeys: String, CodingKey {
        case kind, value, action
        case noResolve = "no_resolve"
    }

    public init(kind: String, value: String, action: String, noResolve: Bool = false) {
        self.kind = kind
        self.value = value
        self.action = action
        self.noResolve = noResolve
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        kind = try c.decode(String.self, forKey: .kind)
        value = try c.decode(String.self, forKey: .value)
        action = try c.decode(String.self, forKey: .action)
        noResolve = try c.decodeIfPresent(Bool.self, forKey: .noResolve) ?? false
    }
}

public struct CustomRulePayload: Codable, Equatable, Sendable {
    public var rules: [CustomRuleEntry]
    public var directCIDRs: [String]
    public var domesticDNS: [String]
    public var remoteDNS: [String]
    public var suppressHTTPS: Bool
    public var fakeIPEnabled: Bool
    public var fakeIPFilter: [String]
    public var geoipCNPackedBase64: String
    /// Packed geosite categories keyed by `GeositeRuleRef.baseKey`
    /// (e.g. `netflix`, `geolocation-cn`, `google@ads`), `YGS1` format.
    /// Only categories referenced by `geosite` rules are shipped; the App
    /// downloads/refreshes them, the extension only matches against them.
    public var geositePackedBase64: [String: String]

    enum CodingKeys: String, CodingKey {
        case rules, directCIDRs, domesticDNS, remoteDNS, suppressHTTPS
        case fakeIPEnabled = "fake_ip_enabled"
        case fakeIPFilter = "fake_ip_filter"
        case geoipCNPackedBase64 = "geoip_cn_b64"
        case geositePackedBase64 = "geosite_b64"
    }

    public init(
        rules: [CustomRuleEntry] = [],
        directCIDRs: [String] = [],
        domesticDNS: [String] = [],
        remoteDNS: [String] = [],
        suppressHTTPS: Bool = true,
        fakeIPEnabled: Bool = true,
        fakeIPFilter: [String] = [],
        geoipCNPackedBase64: String = "",
        geositePackedBase64: [String: String] = [:]
    ) {
        self.rules = rules
        self.directCIDRs = directCIDRs
        self.domesticDNS = domesticDNS
        self.remoteDNS = remoteDNS
        self.suppressHTTPS = suppressHTTPS
        self.fakeIPEnabled = fakeIPEnabled
        self.fakeIPFilter = fakeIPFilter
        self.geoipCNPackedBase64 = geoipCNPackedBase64
        self.geositePackedBase64 = geositePackedBase64
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rules = try c.decodeIfPresent([CustomRuleEntry].self, forKey: .rules) ?? []
        directCIDRs = try c.decodeIfPresent([String].self, forKey: .directCIDRs) ?? []
        domesticDNS = try c.decodeIfPresent([String].self, forKey: .domesticDNS) ?? []
        remoteDNS = try c.decodeIfPresent([String].self, forKey: .remoteDNS) ?? []
        suppressHTTPS = try c.decodeIfPresent(Bool.self, forKey: .suppressHTTPS) ?? true
        fakeIPEnabled = try c.decodeIfPresent(Bool.self, forKey: .fakeIPEnabled) ?? true
        fakeIPFilter = try c.decodeIfPresent([String].self, forKey: .fakeIPFilter) ?? []
        geoipCNPackedBase64 = try c.decodeIfPresent(String.self, forKey: .geoipCNPackedBase64) ?? ""
        geositePackedBase64 = try c.decodeIfPresent([String: String].self, forKey: .geositePackedBase64) ?? [:]
    }

    private struct CompactMeta: Codable {
        var directCIDRs: [String]
        var domesticDNS: [String]
        var remoteDNS: [String]
        var suppressHTTPS: Bool
        var fakeIPEnabled: Bool
        var fakeIPFilter: [String]
        var geoipCNPackedBase64: String
        var geositePackedBase64: [String: String]

        enum CodingKeys: String, CodingKey {
            case directCIDRs, domesticDNS, remoteDNS, suppressHTTPS
            case fakeIPEnabled, fakeIPFilter, geoipCNPackedBase64, geositePackedBase64
        }

        // Tolerant decode: payloads written by older App builds have no
        // geosite field and must still load in a newer extension.
        init(directCIDRs: [String], domesticDNS: [String], remoteDNS: [String],
             suppressHTTPS: Bool, fakeIPEnabled: Bool, fakeIPFilter: [String],
             geoipCNPackedBase64: String, geositePackedBase64: [String: String]) {
            self.directCIDRs = directCIDRs
            self.domesticDNS = domesticDNS
            self.remoteDNS = remoteDNS
            self.suppressHTTPS = suppressHTTPS
            self.fakeIPEnabled = fakeIPEnabled
            self.fakeIPFilter = fakeIPFilter
            self.geoipCNPackedBase64 = geoipCNPackedBase64
            self.geositePackedBase64 = geositePackedBase64
        }

        init(from decoder: Decoder) throws {
            let c = try decoder.container(keyedBy: CodingKeys.self)
            directCIDRs = try c.decodeIfPresent([String].self, forKey: .directCIDRs) ?? []
            domesticDNS = try c.decodeIfPresent([String].self, forKey: .domesticDNS) ?? []
            remoteDNS = try c.decodeIfPresent([String].self, forKey: .remoteDNS) ?? []
            suppressHTTPS = try c.decodeIfPresent(Bool.self, forKey: .suppressHTTPS) ?? true
            fakeIPEnabled = try c.decodeIfPresent(Bool.self, forKey: .fakeIPEnabled) ?? true
            fakeIPFilter = try c.decodeIfPresent([String].self, forKey: .fakeIPFilter) ?? []
            geoipCNPackedBase64 = try c.decodeIfPresent(String.self, forKey: .geoipCNPackedBase64) ?? ""
            geositePackedBase64 = try c.decodeIfPresent([String: String].self, forKey: .geositePackedBase64) ?? [:]
        }
    }

    private static func kindCode(for kind: String) -> String? {
        switch kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "domain", "exact", "full": return "d"
        case "suffix", "domain-suffix": return "s"
        case "keyword", "domain-keyword": return "w"
        case "cidr", "ip-cidr": return "c"
        case "cidr6", "ip-cidr6", "ip6-cidr": return "6"
        case "geoip": return "g"
        case "geosite": return "t"
        case "match", "final": return "m"
        default: return nil
        }
    }

    private static func kindName(for code: String) -> String? {
        switch code {
        case "d": return "domain"
        case "s": return "suffix"
        case "w": return "keyword"
        case "c": return "cidr"
        case "6": return "cidr6"
        case "g": return "geoip"
        case "t": return "geosite"
        case "m": return "match"
        default: return nil
        }
    }

    private static func actionCode(for action: String) -> String? {
        let normalized = CustomRuleEngine.normalizeAction(action)
        switch normalized {
        case "direct": return "d"
        case "proxy": return "p"
        case "block": return "b"
        default:
            // Lane actions carry their exit spec inline: `l:osaka` / `l:entry>osaka`.
            // Mesh names are `[a-z0-9-]` only, so the spec never contains the `|` framing.
            if let spec = CustomRuleEngine.laneSpec(of: normalized) { return "l:\(spec)" }
            return nil
        }
    }

    private static func actionName(for code: String) -> String? {
        switch code {
        case "d": return "direct"
        case "p": return "proxy"
        case "b": return "block"
        default:
            if code.hasPrefix("l:") {
                let spec = String(code.dropFirst(2))
                return CustomRuleEngine.normalizeAction("lane:\(spec)").isEmpty ? nil : "lane:\(spec)"
            }
            return nil
        }
    }

    /// Encodes the rule payload using first-match-wins deduplication, compact line framing (`YMR1`),
    /// and native `zlib` compression to stay well under Apple's 512 KiB `providerConfiguration` cap
    /// without requiring App Group entitlements (enterprise re-sign safe).
    public func encodeCompressed() -> String? {
        let meta = CompactMeta(
            directCIDRs: directCIDRs,
            domesticDNS: domesticDNS,
            remoteDNS: remoteDNS,
            suppressHTTPS: suppressHTTPS,
            fakeIPEnabled: fakeIPEnabled,
            fakeIPFilter: fakeIPFilter,
            geoipCNPackedBase64: geoipCNPackedBase64,
            geositePackedBase64: geositePackedBase64
        )
        guard let metaData = try? JSONEncoder().encode(meta),
              let metaJSON = String(data: metaData, encoding: .utf8) else {
            return nil
        }

        var lines: [String] = []
        lines.reserveCapacity(rules.count + 2)
        lines.append("YMR1")
        lines.append(metaJSON)

        var seen = Set<String>()
        var sawMatch = false
        for r in rules {
            guard let kc = Self.kindCode(for: r.kind),
                  let ac = Self.actionCode(for: r.action) else { continue }
            if kc == "m" {
                if sawMatch { break }
                sawMatch = true
                lines.append("m|\(ac)|0|MATCH")
                // MATCH is terminal: rules after it can never win in
                // first-match semantics, so do not ship them (H1).
                break
            }
            let rawVal = r.value.trimmingCharacters(in: .whitespacesAndNewlines)
            // Framing/injection guard (D13): a value carrying a
            // newline or the field separator would forge extra rules.
            guard !rawVal.isEmpty, rawVal.count <= 512,
                  !rawVal.contains("\n"), !rawVal.contains("\r"),
                  !rawVal.contains("|") else { continue }
            let normVal = (kc == "g") ? rawVal.uppercased() : rawVal.lowercased()
            let key = "\(kc)|\(normVal)|\(r.noResolve ? "1" : "0")"
            guard seen.insert(key).inserted else { continue }
            lines.append("\(kc)|\(ac)|\(r.noResolve ? "1" : "0")|\(normVal)")
        }

        guard let raw = lines.joined(separator: "\n").data(using: .utf8),
              let compressed = try? (raw as NSData).compressed(using: .zlib) as Data else {
            return nil
        }
        return compressed.base64EncodedString()
    }

    public static func decodeCompressed(_ b64: String) -> CustomRulePayload? {
        // Audit P0-9: bounded inflate — a crafted payload must not
        // expand without limit inside the extension.
        guard let raw = BoundedDecompression.decodeBase64Zlib(b64),
              let text = String(data: raw, encoding: .utf8) else {
            return nil
        }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
        guard lines.count >= 2, lines[0] == "YMR1",
              let metaData = String(lines[1]).data(using: .utf8),
              let meta = try? JSONDecoder().decode(CompactMeta.self, from: metaData) else {
            return nil
        }

        guard lines.count <= 200_002 else { return nil }
        var rules: [CustomRuleEntry] = []
        rules.reserveCapacity(max(0, lines.count - 2))
        for line in lines.dropFirst(2) {
            if line.isEmpty { continue }
            let parts = line.split(separator: "|", maxSplits: 3, omittingEmptySubsequences: false)
            guard parts.count == 4,
                  let kind = kindName(for: String(parts[0])),
                  let action = actionName(for: String(parts[1])) else { continue }
            let noRes = (parts[2] == "1")
            let val = String(parts[3])
            guard val.count <= 512 else { continue }
            rules.append(CustomRuleEntry(kind: kind, value: val, action: action, noResolve: noRes))
            if kind == "match" { break }
        }

        return CustomRulePayload(
            rules: rules,
            directCIDRs: meta.directCIDRs,
            domesticDNS: meta.domesticDNS,
            remoteDNS: meta.remoteDNS,
            suppressHTTPS: meta.suppressHTTPS,
            fakeIPEnabled: meta.fakeIPEnabled,
            fakeIPFilter: meta.fakeIPFilter,
            geoipCNPackedBase64: meta.geoipCNPackedBase64,
            geositePackedBase64: meta.geositePackedBase64
        )
    }
}

/// Canonical IPv6 network used by the rule/diagnostic layer. The production TUN remains
/// IPv4-only and refuses IPv6 at the packet layer; this type lets imported IP-CIDR6 rules
/// be preserved, counted and explained by the diagnostic instead of silently falling to MATCH.
public struct IPv6CIDR: Equatable, Hashable, Sendable {
    public let network: [UInt8]
    public let prefixLen: Int

    public static func parse(_ raw: String) -> IPv6CIDR? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, !s.hasPrefix("["), !s.contains("%") else { return nil }
        let pieces = s.split(separator: "/", omittingEmptySubsequences: false)
        guard pieces.count == 1 || pieces.count == 2 else { return nil }
        guard var bytes = CustomRuleEngine.parseIPv6Bytes(String(pieces[0])), bytes.count == 16 else { return nil }
        let prefix: Int
        if pieces.count == 2 {
            guard let p = Int(pieces[1]), (0...128).contains(p), String(p) == String(pieces[1]) else { return nil }
            prefix = p
        } else {
            prefix = 128
        }
        // Normalize host bits exactly like IPv4CIDR(network:prefixLen:).
        for i in 0..<16 {
            let bitsHere = min(max(prefix - i * 8, 0), 8)
            let mask: UInt8 = bitsHere == 0 ? 0 : (bitsHere == 8 ? 0xFF : (~UInt8(0) << UInt8(8 - bitsHere)))
            bytes[i] &= mask
        }
        return IPv6CIDR(network: bytes, prefixLen: prefix)
    }

    public func contains(_ address: [UInt8]) -> Bool {
        guard address.count == 16, network.count == 16 else { return false }
        let whole = prefixLen / 8
        if whole > 0, Array(address[0..<whole]) != Array(network[0..<whole]) { return false }
        let rem = prefixLen % 8
        if rem > 0 {
            let mask: UInt8 = ~UInt8(0) << UInt8(8 - rem)
            if (address[whole] & mask) != (network[whole] & mask) { return false }
        }
        return true
    }

    public var cidrString: String {
        var addr = in6_addr()
        for i in 0..<16 { withUnsafeMutableBytes(of: &addr) { $0[i] = network[i] } }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = withUnsafePointer(to: &addr) { ptr in
            inet_ntop(AF_INET6, ptr, &buf, socklen_t(buf.count))
        }
        return "\(String(cString: buf))/\(prefixLen)"
    }
}

public struct NameDecision: Codable, Equatable, Identifiable, Sendable {
    public var id: String { "\(name)|\(timestamp)" }
    public let name: String
    public let verdict: String  // "direct" | "proxy" | "block" | "lane:<exit-spec>"
    public let by: String
    public let addrs: [String]
    public let timestamp: Double

    public init(name: String, verdict: String, by: String, addrs: [String] = [], timestamp: Double = Date().timeIntervalSince1970) {
        self.name = name
        self.verdict = verdict
        self.by = by
        self.addrs = addrs
        self.timestamp = timestamp
    }
}

public struct NameTryResult: Codable, Equatable, Sendable {
    public let name: String
    public let verdict: String
    public let matchedBy: String

    public init(name: String, verdict: String, matchedBy: String) {
        self.name = name
        self.verdict = verdict
        self.matchedBy = matchedBy
    }
}

public struct NamesSnapshot: Codable, Equatable, Sendable {
    public let rulesCount: Int
    public let questions: UInt64
    public let directCount: UInt64
    public let proxyCount: UInt64
    public let blockCount: UInt64
    public let laneCount: UInt64
    public let recent: [NameDecision]

    public init(
        rulesCount: Int,
        questions: UInt64,
        directCount: UInt64,
        proxyCount: UInt64,
        blockCount: UInt64,
        laneCount: UInt64 = 0,
        recent: [NameDecision]
    ) {
        self.rulesCount = rulesCount
        self.questions = questions
        self.directCount = directCount
        self.proxyCount = proxyCount
        self.blockCount = blockCount
        self.laneCount = laneCount
        self.recent = recent
    }

    enum CodingKeys: String, CodingKey {
        case rulesCount, questions, directCount, proxyCount, blockCount, laneCount, recent
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        rulesCount = try c.decode(Int.self, forKey: .rulesCount)
        questions = try c.decode(UInt64.self, forKey: .questions)
        directCount = try c.decode(UInt64.self, forKey: .directCount)
        proxyCount = try c.decode(UInt64.self, forKey: .proxyCount)
        blockCount = try c.decode(UInt64.self, forKey: .blockCount)
        laneCount = try c.decodeIfPresent(UInt64.self, forKey: .laneCount) ?? 0
        recent = try c.decode([NameDecision].self, forKey: .recent)
    }
}

/// Thread-safe strictly-ordered Clash rule matcher + DNS decision & IP->domain reverse cache.
/// Evaluates `domain` / `suffix` / `keyword` / `cidr` (with `no-resolve`) / `geoip` /
/// `geosite` / `match` strictly in rule-list order (lowest rule index wins).
public final class CustomRuleEngine: @unchecked Sendable {
    public static let shared = CustomRuleEngine()

    private struct DomainRuleHit {
        let priority: Int
        let action: String
        let by: String
        /// True only for a negated geosite hit (`geolocation-!cn`, `!cn`):
        /// "everything not in this category", i.e. a fallback-shaped rule
        /// rather than coverage of this specific domain.
        var isNegatedGeosite: Bool = false
    }

    private struct IPRule {
        let priority: Int
        let cidr: IPv4CIDR?
        let cidr6: IPv6CIDR?
        let geoip: String?
        let action: String
        let by: String
        let noResolve: Bool
    }

    private struct Snapshot {
        var exactMap: [String: DomainRuleHit] = [:]
        var suffixMap: [String: DomainRuleHit] = [:]
        var keywords: [(priority: Int, kw: String, action: String, by: String)] = []
        var geositeRules: [(priority: Int, ref: GeositeRuleRef, action: String)] = []
        var geositeMatchers: [String: GeositeMatcher] = [:]
        var ipRules: [IPRule] = []
        var matchRule: DomainRuleHit?
        var directCIDRs: [IPv4CIDR] = []
        var directCIDR6: [IPv6CIDR] = []
        var geoipCNCIDRs: [IPv4CIDR] = []
        var geoipCNStarts: [UInt32] = []
        var geoipCNEnds: [UInt32] = []
        /// True while `geoipCN*` holds the built-in China table
        /// (`SplitRuleData`, via `SplitRules.shared`) because no usable
        /// imported table was applied. Cleared only by a non-empty import.
        var geoipCNIsBuiltinFallback: Bool = true
        var domesticDNS: [String] = []
        var remoteDNS: [String] = []
        var suppressHTTPS: Bool = true
        var totalRules: Int = 0
        var laneSpecs: Set<String> = []

        /// Every snapshot starts with the built-in China CIDR table loaded,
        /// so GEOIP-CN matching and domain-probe sorting can never be
        /// silently dead just because the imported table is missing, empty,
        /// or undecodable. `apply(payload:)` replaces it only when the
        /// payload carries a non-empty imported table; `reset()` and a
        /// fresh engine therefore also report the fallback state.
        init() {
            let cn = SplitRules.shared.allCIDRs.sorted { $0.network < $1.network }
            geoipCNCIDRs = cn
            let ranges = CustomRuleEngine.mergedRanges(cn)
            geoipCNStarts = ranges.map(\.0)
            geoipCNEnds = ranges.map(\.1)
        }
    }

    private struct TrackerState {
        var questions: UInt64 = 0
        var directCount: UInt64 = 0
        var proxyCount: UInt64 = 0
        var blockCount: UInt64 = 0
        var laneCount: UInt64 = 0
        var recent: [NameDecision] = []
        var ipToDomain: [UInt32: String] = [:]
        var domainToIPv4: [String: [UInt32]] = [:]
        var directIPs: Set<UInt32> = []
    }

    /// Major Google public IPv4 blocks for `GEOIP,GOOGLE` matching.
    private static let googleIPv4CIDRs: [IPv4CIDR] = [
        "8.8.4.0/24", "8.8.8.0/24", "34.0.0.0/9", "34.128.0.0/10",
        "35.184.0.0/13", "35.192.0.0/14", "35.196.0.0/15", "35.198.0.0/16",
        "35.199.0.0/17", "35.199.128.0/18", "35.200.0.0/13", "35.208.0.0/12",
        "35.224.0.0/12", "35.240.0.0/13", "64.233.160.0/19", "66.102.0.0/20",
        "66.249.64.0/19", "72.14.192.0/18", "74.125.0.0/16", "108.177.0.0/17",
        "142.250.0.0/15", "172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16",
        "209.85.128.0/17", "216.58.192.0/19", "216.239.32.0/19",
    ].compactMap { CustomRuleEngine.parseCIDR($0) }

    private static let privateIPv4CIDRs: [IPv4CIDR] = [
        "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
        "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    ].compactMap { CustomRuleEngine.parseCIDR($0) }

    private static let privateIPv6CIDRs: [IPv6CIDR] = [
        "::1/128", "fc00::/7", "fe80::/10",
    ].compactMap { IPv6CIDR.parse($0) }

    private let lock = OSAllocatedUnfairLock(initialState: Snapshot())
    private let tracker = OSAllocatedUnfairLock(initialState: TrackerState())

    public init() {}

    public func reset() {
        lock.withLock { $0 = Snapshot() }
        tracker.withLock { $0 = TrackerState() }
        publishBudget()
    }

    /// Estimated resident bytes of the rule snapshot, published to
    /// the NE global budget (audit P0-7) so stream/bridge admission
    /// shrinks by what rules/geosite/geoip actually hold instead of
    /// assuming the whole Jetsam ceiling is free. Estimate, not an
    /// exact heap walk: per-entry overhead + string bytes.
    public var estimatedResidentBytes: Int {
        lock.withLock { snap in
            var bytes = 0
            for (k, hit) in snap.exactMap {
                bytes += 96 + k.utf8.count + hit.action.utf8.count + hit.by.utf8.count
            }
            for (k, hit) in snap.suffixMap {
                bytes += 96 + k.utf8.count + hit.action.utf8.count + hit.by.utf8.count
            }
            for kw in snap.keywords {
                bytes += 96 + kw.kw.utf8.count + kw.action.utf8.count + kw.by.utf8.count
            }
            bytes += snap.ipRules.count * 128
            bytes += snap.geositeRules.count * 96
            bytes += (snap.directCIDRs.count + snap.directCIDR6.count) * 32
            bytes += snap.geoipCNCIDRs.count * 24
                + (snap.geoipCNStarts.count + snap.geoipCNEnds.count) * 4
            for matcher in snap.geositeMatchers.values {
                // suffix/full sets duplicate the category strings.
                bytes += matcher.data.entryCount * 80
            }
            return bytes
        }
    }

    private func publishBudget() {
        // Only the shared engine represents process-resident rules;
        // test instances must not pollute the ledger.
        guard self === Self.shared else { return }
        NEMemoryBudget.shared.setAccounted(
            category: .rules, owner: "custom-rules",
            bytes: estimatedResidentBytes)
    }

    public func apply(payload: CustomRulePayload) {
        var snap = Snapshot()
        snap.domesticDNS = Array(payload.domesticDNS.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.prefix(8))
        snap.remoteDNS = Array(payload.remoteDNS.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.prefix(8))
        snap.suppressHTTPS = payload.suppressHTTPS

        for raw in payload.directCIDRs.prefix(10_000) {
            if let cidr = Self.parseCIDR(raw) {
                snap.directCIDRs.append(cidr)
            } else if let cidr6 = IPv6CIDR.parse(raw) {
                snap.directCIDR6.append(cidr6)
            }
        }
        // Imported China table wins when usable. Empty, undecodable, or
        // entirely filtered-out imports keep the built-in fallback already
        // loaded in the snapshot (`geoipCNIsBuiltinFallback` stays true so
        // callers can log a warning) instead of leaving GEOIP-CN matching
        // and domain-probe sorting with no table at all.
        if !payload.geoipCNPackedBase64.isEmpty {
            let cn = SplitRules.decodePackedBase64(payload.geoipCNPackedBase64)
                .filter { SplitRules.isValidPublicBypassCIDR($0) }
                .sorted { $0.network < $1.network }
            if !cn.isEmpty {
                snap.geoipCNCIDRs = cn
                let ranges = Self.mergedRanges(cn)
                snap.geoipCNStarts = ranges.map(\.0)
                snap.geoipCNEnds = ranges.map(\.1)
                snap.geoipCNIsBuiltinFallback = false
            }
        }

        for (key, packed) in payload.geositePackedBase64.prefix(64) {
            guard key.count <= 128, packed.count <= 8 * 1024 * 1024 else { continue }
            if let data = GeositeCategoryData.unpack(base64: packed), !data.isEmpty,
               data.name == key {
                snap.geositeMatchers[key] = GeositeMatcher(data: data)
            }
        }

        var idx = 0
        for r in payload.rules.prefix(200_000) {
            // MATCH is terminal (H1): later rules never win.
            if snap.matchRule != nil { break }
            let priority = idx
            idx += 1
            let kind = r.kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let val = r.value.trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let act = Self.normalizeAction(r.action)
            guard !act.isEmpty else { continue }
            // Framing/injection guard (D13) at apply time too: a
            // value carrying newline/CR/field-separator is forged.
            guard !val.contains("\n"), !val.contains("\r"),
                  !val.contains("|") else { continue }
            if let spec = Self.laneSpec(of: act) { snap.laneSpecs.insert(spec) }

            switch kind {
            case "domain", "exact", "full":
                guard !val.isEmpty else { continue }
                if snap.exactMap[val] == nil {
                    snap.exactMap[val] = DomainRuleHit(priority: priority, action: act, by: "domain:\(val)")
                    snap.totalRules += 1
                }
            case "suffix", "domain-suffix":
                let clean = val.hasPrefix("*.") ? String(val.dropFirst(2)) : (val.hasPrefix("+.") ? String(val.dropFirst(2)) : val)
                guard !clean.isEmpty else { continue }
                if snap.suffixMap[clean] == nil {
                    snap.suffixMap[clean] = DomainRuleHit(priority: priority, action: act, by: "suffix:\(clean)")
                    snap.totalRules += 1
                }
            case "keyword", "domain-keyword":
                guard !val.isEmpty, val.count <= 253, snap.keywords.count < 20_000 else { continue }
                snap.keywords.append((priority, val, act, "keyword:\(val)"))
                snap.totalRules += 1
            case "cidr", "ip-cidr":
                if let cidr = Self.parseCIDR(r.value) {
                    snap.ipRules.append(IPRule(
                        priority: priority,
                        cidr: cidr,
                        cidr6: nil,
                        geoip: nil,
                        action: act,
                        by: "cidr:\(cidr.cidrString)",
                        noResolve: r.noResolve
                    ))
                    snap.totalRules += 1
                } else if let cidr6 = IPv6CIDR.parse(r.value) {
                    snap.ipRules.append(IPRule(
                        priority: priority, cidr: nil, cidr6: cidr6, geoip: nil,
                        action: act, by: "cidr:\(cidr6.cidrString)", noResolve: r.noResolve
                    ))
                    snap.totalRules += 1
                }
            case "cidr6", "ip-cidr6", "ip6-cidr", "ip-cidr-v6":
                if let cidr6 = IPv6CIDR.parse(r.value) {
                    snap.ipRules.append(IPRule(
                        priority: priority, cidr: nil, cidr6: cidr6, geoip: nil,
                        action: act, by: "cidr:\(cidr6.cidrString)", noResolve: r.noResolve
                    ))
                    snap.totalRules += 1
                }
            case "geoip":
                let code = val.uppercased()
                // Unknown GEOIP codes silently never match (D13);
                // drop them at apply time instead of shipping dead rules.
                guard ["CN", "GOOGLE", "PRIVATE", "LAN"].contains(code) else { continue }
                snap.ipRules.append(IPRule(
                    priority: priority,
                    cidr: nil,
                    cidr6: nil,
                    geoip: code,
                    action: act,
                    by: "geoip:\(code.lowercased())",
                    noResolve: r.noResolve
                ))
                snap.totalRules += 1
            case "geosite":
                // Value is a category reference (`netflix`, `cn`,
                // `geolocation-!cn`, `google@ads`). The packed category data
                // ships in the payload; a rule whose data is missing simply
                // never matches (fail-closed, including negated refs).
                guard let ref = GeositeRuleRef.parse(r.value) else { continue }
                snap.geositeRules.append((priority: priority, ref: ref, action: act))
                snap.totalRules += 1
            case "match", "final":
                if snap.matchRule == nil {
                    snap.matchRule = DomainRuleHit(priority: priority, action: act, by: "match")
                    snap.totalRules += 1
                }
            default:
                continue
            }
        }

        let finalSnap = snap
        lock.withLock { $0 = finalSnap }
        // Tracker verdicts belong to the previous rule generation;
        // stale direct IPs must not keep routing after an update (D11).
        tracker.withLock { st in
            st.ipToDomain.removeAll()
            st.domainToIPv4.removeAll()
            st.directIPs.removeAll()
        }
        publishBudget()
    }

    public var directCIDRs: [IPv4CIDR] {
        lock.withLock { $0.directCIDRs }
    }

    public var geoipCNCIDRs: [IPv4CIDR] {
        lock.withLock { $0.geoipCNCIDRs }
    }

    public var geoipCNCount: Int {
        lock.withLock { $0.geoipCNCIDRs.count }
    }

    /// True when the GEOIP-CN table in use is the built-in China table
    /// (`SplitRuleData`, via `SplitRules.shared`) because the imported
    /// table was missing, empty, undecodable, or entirely filtered out —
    /// including a fresh/`reset()` engine that never applied a payload.
    /// Domestic direct/probe sorting still works in this state; callers
    /// should log a warning so a stale or missing import stays visible.
    public var geoipCNIsBuiltinFallback: Bool {
        lock.withLock { $0.geoipCNIsBuiltinFallback }
    }

    /// Number of geosite categories with data loaded in the current snapshot.
    public var geositeCategoryCount: Int {
        lock.withLock { $0.geositeMatchers.count }
    }

    /// Total packed entries across loaded geosite categories.
    public var geositeEntryCount: Int {
        lock.withLock { snap in snap.geositeMatchers.values.reduce(0) { $0 + $1.data.entryCount } }
    }

    /// Returns true iff `hostIP` matches the GEOIP-CN table in use (imported,
    /// or the built-in fallback when the import was empty — see
    /// `geoipCNIsBuiltinFallback`) or a public `directCIDRs` entry.
    public func isImportedDirectIPv4(_ hostIP: UInt32) -> Bool {
        if SplitRules.isLocalOrPrivateIPv4(hostIP) { return false }
        return lock.withLock { snap in
            if Self.binarySearchIPv4(hostIP, starts: snap.geoipCNStarts, ends: snap.geoipCNEnds) {
                return true
            }
            for c in snap.directCIDRs {
                if hostIP >= c.network && hostIP <= c.end {
                    return true
                }
            }
            return false
        }
    }

    /// Returns true iff `hostIP` is inside the GEOIP-CN table in use only
    /// (imported, or built-in fallback; not `directCIDRs`, never
    /// local/private). Domain-probe sorting requires
    /// every domestic answer to satisfy this before a site may go direct.
    public func isGeoIPCNIPv4(_ hostIP: UInt32) -> Bool {
        if SplitRules.isLocalOrPrivateIPv4(hostIP) { return false }
        return lock.withLock { snap in
            Self.binarySearchIPv4(hostIP, starts: snap.geoipCNStarts, ends: snap.geoipCNEnds)
        }
    }

    /// True when no imported rule covers `domain`, so domain-probe sorting may
    /// decide it: no domain/suffix/keyword/geosite hit, and no final `MATCH`
    /// forcing direct/block. Two fallback-shaped hits are not coverage —
    /// probing exists to sort exactly those domains, and only an all-CN
    /// domestic answer may override them to direct:
    /// - a `MATCH,proxy` fallback, and
    /// - a negated geosite proxy hit (`geosite:geolocation-!cn,proxy`:
    ///   "not known-CN, so proxy for now" is the question the probe answers).
    /// IP rules (`IP-CIDR`/`GEOIP`, with or without `no-resolve`) never veto
    /// probing globally: they are still enforced against the real IP at
    /// connect time (`GeoIPRoutingEndpoint` re-checks them before dialing
    /// direct, and the non-probe path runs ordered matching), so their mere
    /// presence must not disable probe sorting for every domain. Requires a
    /// non-empty GEOIP-CN table; the built-in fallback guarantees one even
    /// when the imported table is empty.
    public func isUncoveredForProbe(domain rawDomain: String) -> Bool {
        let host = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else { return false }
        return lock.withLock { snap in
            guard !snap.geoipCNCIDRs.isEmpty else { return false }
            if let hit = Self.bestDomainHit(host: host, snap: snap),
               !(hit.isNegatedGeosite && hit.action == "proxy") {
                return false
            }
            if let m = snap.matchRule, m.action != "proxy" {
                return false
            }
            return true
        }
    }

    public var customCIDRRules: [(cidr: IPv4CIDR, action: String)] {
        lock.withLock { snap in
            snap.ipRules.compactMap { rule in
                guard let c = rule.cidr else { return nil }
                return (c, rule.action)
            }
        }
    }

    public var rulesCount: Int {
        lock.withLock { $0.totalRules }
    }

    /// Distinct lane exit specs (`NAME` or `ENTRY>NAME`, canonical lowercase, no
    /// `.internal`) referenced by the currently applied rules, sorted for stable
    /// registration with the Mesh layer. Empty when no lane rules are configured.
    public var laneExitSpecs: [String] {
        lock.withLock { $0.laneSpecs.sorted() }
    }

    public var hasLaneRules: Bool {
        lock.withLock { !$0.laneSpecs.isEmpty }
    }

    public var domesticDNS: [String] {
        lock.withLock { $0.domesticDNS }
    }

    public var suppressHTTPS: Bool {
        lock.withLock { $0.suppressHTTPS }
    }

    /// Evaluates domain-only rules strictly by lowest rule index (first match in list wins).
    public func matchDomain(_ rawDomain: String) -> (action: String, by: String)? {
        let host = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else { return nil }
        return lock.withLock { snap in
            guard let hit = Self.bestDomainHit(host: host, snap: snap) else { return nil }
            return (hit.action, hit.by)
        }
    }

    /// Returns true if an IP-based rule (without `no-resolve`) appears strictly earlier than
    /// the best domain rule match for `domain`.
    public func needsIPResolution(forDomain rawDomain: String) -> Bool {
        let host = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        return lock.withLock { snap in
            let domPrio = host.isEmpty ? Int.max : (Self.bestDomainHit(host: host, snap: snap)?.priority ?? Int.max)
            for rule in snap.ipRules where rule.priority < domPrio && !rule.noResolve {
                // CIDR6-only rules cannot match an IPv4 resolution;
                // do not trigger a DNS lookup for them (D13).
                if rule.cidr == nil && rule.geoip == nil { continue }
                return true
            }
            return false
        }
    }

    /// Full ordered Clash rule evaluation combining domain rules, CIDR rules (respecting `no-resolve`),
    /// GEOIP rules (`CN`, `GOOGLE`, `PRIVATE`/`LAN`), and final `MATCH`.
    public func matchOrdered(
        domain rawDomain: String?,
        realIP: UInt32?,
        resolveIP: (() -> UInt32?)? = nil
    ) -> (action: String, by: String)? {
        let host = rawDomain?.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: ".")) ?? ""
        let snap = lock.withLock { $0 }
        let bestDom = host.isEmpty ? nil : Self.bestDomainHit(host: host, snap: snap)
        let domPrio = bestDom?.priority ?? Int.max

        var cachedIP: UInt32? = realIP
        var didResolve = (realIP != nil)

        for rule in snap.ipRules where rule.priority < domPrio {
            let ipToCheck: UInt32?
            if rule.noResolve {
                ipToCheck = realIP
            } else if didResolve {
                ipToCheck = cachedIP
            } else {
                cachedIP = resolveIP?()
                didResolve = true
                ipToCheck = cachedIP
            }
            guard let ip = ipToCheck else { continue }
            if Self.matchesIPRule(rule, ip: ip, snap: snap) {
                return (rule.action, rule.by)
            }
        }

        if let bestDom {
            return (bestDom.action, bestDom.by)
        }
        // A MATCH,block/direct is an explicit user decision; the
        // imported direct-CIDR table must not fail-open past it.
        // MATCH,proxy keeps the historical fallback semantics where
        // direct CIDRs still classify (see UDP classifier, H1/H2).
        if let m = snap.matchRule, m.action != "proxy" {
            return (m.action, m.by)
        }
        if let ip = cachedIP {
            for c in snap.directCIDRs {
                if ip >= c.network && ip <= c.end {
                    return ("direct", "direct-cidr:\(c.cidrString)")
                }
            }
        }
        if let m = snap.matchRule {
            return (m.action, m.by)
        }
        return nil
    }

    /// Evaluates a domain or IPv4 literal strictly against imported custom rules and `MATCH`
    /// (no built-in domain lists; only the GEOIP-CN table has a built-in
    /// fallback). For a domain previously observed with resolved addresses,
    /// the cached A records are used so ordered `IP-CIDR` / `GEOIP` rules can be diagnosed too.
    public func evaluate(domain rawDomain: String) -> NameTryResult {
        let rawTrimmed = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
        // Accept a literal IPv4 with an optional single :port, which is how users normally
        // copy a target from a client. CIDR rules are IP rules, so they must be evaluated
        // before the final MATCH fallback instead of treating the IP as a domain name.
        var ipLiteral = rawTrimmed
        if !ipLiteral.contains("/"), ipLiteral.filter({ $0 == ":" }).count == 1 {
            let parts = ipLiteral.split(separator: ":", omittingEmptySubsequences: false)
            if parts.count == 2, let port = UInt16(parts[1]), port > 0,
               SplitRules.parseIPv4HostOrder(String(parts[0])) != nil {
                ipLiteral = String(parts[0])
            }
        }
        if let ip = SplitRules.parseIPv4HostOrder(ipLiteral) {
            let normalizedIP = SplitRules.formatIPv4(ip)
            if let hit = matchOrdered(domain: nil, realIP: ip) {
                let by = hit.by == "match" ? "match (兜底)" : hit.by
                return NameTryResult(name: normalizedIP, verdict: hit.action, matchedBy: by)
            }
            return NameTryResult(name: normalizedIP, verdict: "proxy", matchedBy: "未命中 IP/兜底规则（默认走代理）")
        }
        if let ip6 = Self.parseIPv6Bytes(rawTrimmed) {
            let normalizedIP = Self.formatIPv6(ip6)
            if let hit = matchIPv6(ip6) {
                let by = hit.by == "match" ? "match (兜底)" : hit.by
                return NameTryResult(name: normalizedIP, verdict: hit.action, matchedBy: by)
            }
            return NameTryResult(name: normalizedIP, verdict: "proxy", matchedBy: "未命中 IP/兜底规则（默认走代理）")
        }
        let host = rawTrimmed.lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else {
            return NameTryResult(name: rawDomain, verdict: "invalid", matchedBy: "域名为空")
        }
        let observedIPv4 = tracker.withLock { $0.domainToIPv4[host] ?? [] }
        if let ip = observedIPv4.first, let ordered = matchOrdered(domain: host, realIP: ip) {
            let by = ordered.by == "match" ? "match (兜底)" : ordered.by
            return NameTryResult(name: host, verdict: ordered.action, matchedBy: by)
        }
        if let custom = matchDomain(host) {
            return NameTryResult(name: host, verdict: custom.action, matchedBy: custom.by)
        }
        if let m = lock.withLock({ $0.matchRule }) {
            return NameTryResult(name: host, verdict: m.action, matchedBy: "match (兜底)")
        }
        return NameTryResult(name: host, verdict: "proxy", matchedBy: "未导入规则（默认走代理）")
    }

    public func matchIPv4(_ ip: UInt32) -> (action: String, by: String)? {
        lock.withLock { snap in
            for rule in snap.ipRules {
                if Self.matchesIPRule(rule, ip: ip, snap: snap) {
                    return (rule.action, rule.by)
                }
            }
            if let m = snap.matchRule, m.action != "proxy" {
                return (m.action, m.by)
            }
            for c in snap.directCIDRs {
                if ip >= c.network && ip <= c.end {
                    return ("direct", "direct-cidr:\(c.cidrString)")
                }
            }
            if let m = snap.matchRule {
                return (m.action, m.by)
            }
            return nil
        }
    }

    /// Evaluates a literal IPv6 address for diagnostics against ordered `IP-CIDR6`,
    /// IPv6-aware `GEOIP:PRIVATE`, imported IPv6 direct networks and final MATCH.
    public func matchIPv6(_ address: [UInt8]) -> (action: String, by: String)? {
        guard address.count == 16 else { return nil }
        return lock.withLock { snap in
            for rule in snap.ipRules {
                if let c = rule.cidr6, c.contains(address) {
                    return (rule.action, rule.by)
                }
                if let g = rule.geoip, g == "PRIVATE" || g == "LAN" {
                    if Self.privateIPv6CIDRs.contains(where: { $0.contains(address) }) {
                        return (rule.action, rule.by)
                    }
                }
            }
            if let m = snap.matchRule, m.action != "proxy" { return (m.action, m.by) }
            for c in snap.directCIDR6 where c.contains(address) {
                return ("direct", "direct-cidr:\(c.cidrString)")
            }
            if let m = snap.matchRule { return (m.action, m.by) }
            return nil
        }
    }

    /// Parses an IPv6 literal (raw, bracketed or bracketed-with-port); a zone suffix is dropped
    /// before comparison. CIDR strings are parsed separately by `IPv6CIDR.parse`.
    static func parseIPv6Bytes(_ raw: String) -> [UInt8]? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("[") {
            guard let close = s.firstIndex(of: "]") else { return nil }
            let suffix = s[s.index(after: close)...]
            guard suffix.isEmpty || (suffix.hasPrefix(":") && UInt16(suffix.dropFirst()) != nil) else { return nil }
            s = String(s[s.index(after: s.startIndex)..<close])
        }
        if let pct = s.firstIndex(of: "%") { s = String(s[..<pct]) }
        guard s.contains(":") else { return nil }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, s, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }

    private static func formatIPv6(_ bytes: [UInt8]) -> String {
        guard bytes.count == 16 else { return "" }
        var addr = in6_addr()
        for i in 0..<16 { withUnsafeMutableBytes(of: &addr) { $0[i] = bytes[i] } }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        _ = withUnsafePointer(to: &addr) { ptr in
            inet_ntop(AF_INET6, ptr, &buf, socklen_t(buf.count))
        }
        return String(cString: buf)
    }

    public func recordDecision(domain: String, verdict: String, by: String, ipv4s: [UInt32] = []) {
        let host = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty, host.count <= 253 else { return }
        let boundedIPv4s = Array(ipv4s.prefix(8))
        let addrStrings = boundedIPv4s.prefix(4).map { SplitRules.formatIPv4($0) }
        let item = NameDecision(name: host, verdict: verdict, by: by, addrs: addrStrings)

        tracker.withLock { st in
            st.questions &+= 1
            switch verdict {
            case "direct": st.directCount &+= 1
            case "block": st.blockCount &+= 1
            default:
                if Self.laneSpec(of: verdict) != nil { st.laneCount &+= 1 } else { st.proxyCount &+= 1 }
            }
            if !boundedIPv4s.isEmpty {
                if st.ipToDomain.count > 2048 {
                    st.ipToDomain.removeAll(keepingCapacity: true)
                }
                if st.domainToIPv4.count > 512, st.domainToIPv4[host] == nil {
                    st.domainToIPv4.removeAll(keepingCapacity: true)
                }
                st.domainToIPv4[host] = boundedIPv4s
                if verdict == "direct" && st.directIPs.count > 4096 {
                    st.directIPs.removeAll(keepingCapacity: true)
                }
                for ip in boundedIPv4s {
                    st.ipToDomain[ip] = host
                    if verdict == "direct" {
                        st.directIPs.insert(ip)
                    } else if verdict == "proxy" || verdict == "block" || Self.laneSpec(of: verdict) != nil {
                        st.directIPs.remove(ip)
                    }
                }
            }
            st.recent.append(item)
            if st.recent.count > 120 {
                st.recent.removeFirst(st.recent.count - 120)
            }
        }
    }

    public func lookupDomain(forIPv4 ip: UInt32) -> String? {
        tracker.withLock { $0.ipToDomain[ip] }
    }

    public func isKnownDirectIPv4(_ ip: UInt32) -> Bool {
        if tracker.withLock({ $0.directIPs.contains(ip) }) {
            return true
        }
        return isImportedDirectIPv4(ip)
    }

    /// Returns true if an outbound IPv4 TCP SYN in Tier 3 Hybrid Fast-Path must be
    /// intercepted by Swift `LocalTCPBridge` (direct-rule or block IP).
    /// Ordinary proxy flows return false and ride the native tunnel path directly.
    public func shouldInterceptIPv4InFastPath(_ ip: UInt32) -> Bool {
        if tracker.withLock({ $0.directIPs.contains(ip) }) {
            return true
        }
        if let hit = matchIPv4(ip) {
            return hit.action == "direct" || hit.action == "block" || Self.laneSpec(of: hit.action) != nil
        }
        return false
    }

    public func snapshot() -> NamesSnapshot {
        let rc = lock.withLock { $0.totalRules }
        return tracker.withLock { st in
            NamesSnapshot(
                rulesCount: rc,
                questions: st.questions,
                directCount: st.directCount,
                proxyCount: st.proxyCount,
                blockCount: st.blockCount,
                laneCount: st.laneCount,
                recent: st.recent.reversed()
            )
        }
    }

    private static func bestDomainHit(host: String, snap: Snapshot) -> DomainRuleHit? {
        var best: DomainRuleHit?
        if let hit = snap.exactMap[host] {
            best = hit
        }
        var cur = host
        while true {
            if let hit = snap.suffixMap[cur] {
                if best == nil || hit.priority < best!.priority {
                    best = hit
                }
            }
            guard let dot = cur.firstIndex(of: ".") else { break }
            cur = String(cur[cur.index(after: dot)...])
        }
        let bestPrio = best?.priority ?? Int.max
        for kw in snap.keywords where kw.priority < bestPrio {
            if host.contains(kw.kw) {
                best = DomainRuleHit(priority: kw.priority, action: kw.action, by: kw.by)
                break
            }
        }
        // Geosite rules compete purely on list position: e.g.
        // `geosite:netflix,proxy` above `geosite:cn,direct` above
        // `geosite:geolocation-!cn,proxy` gives foreign-first proxying
        // without any built-in precedence between categories.
        let geoLimit = best?.priority ?? Int.max
        for rule in snap.geositeRules where rule.priority < geoLimit {
            guard let matcher = snap.geositeMatchers[rule.ref.baseKey] else { continue }
            let matched = matcher.match(host: host)
            if rule.ref.negated {
                if matched == nil {
                    best = DomainRuleHit(priority: rule.priority, action: rule.action,
                                         by: "geosite:\(rule.ref.value)",
                                         isNegatedGeosite: true)
                    break
                }
            } else if let matched {
                best = DomainRuleHit(priority: rule.priority, action: rule.action,
                                     by: "geosite:\(rule.ref.value) (\(matched))")
                break
            }
        }
        return best
    }

    /// Merges overlapping/adjacent CIDRs into disjoint ranges so
    /// `ends` is monotonic and binary search cannot false-negative
    /// on nested ranges (audit D12). The CIDR list itself is kept
    /// verbatim for excludedRoutes; only the search index merges.
    static func mergedRanges(_ input: [IPv4CIDR]) -> [(UInt32, UInt32)] {
        let sorted = input.sorted { ($0.network, $0.end) < ($1.network, $1.end) }
        var out: [(UInt32, UInt32)] = []
        out.reserveCapacity(sorted.count)
        for c in sorted {
            if let last = out.last,
               c.network <= last.1 || (last.1 < UInt32.max && c.network == last.1 + 1) {
                if c.end > last.1 { out[out.count - 1].1 = c.end }
            } else {
                out.append((c.network, c.end))
            }
        }
        return out
    }

    private static func binarySearchIPv4(_ ip: UInt32, starts: [UInt32], ends: [UInt32]) -> Bool {
        let n = starts.count
        if n == 0 { return false }
        var lo = 0
        var hi = n - 1
        while lo <= hi {
            let mid = (lo + hi) >> 1
            if ip < starts[mid] {
                if mid == 0 { return false }
                hi = mid - 1
            } else if ip > ends[mid] {
                lo = mid + 1
            } else {
                return true
            }
        }
        return false
    }

    private static func matchesIPRule(_ rule: IPRule, ip: UInt32, snap: Snapshot) -> Bool {
        if let c = rule.cidr {
            return ip >= c.network && ip <= c.end
        }
        if let g = rule.geoip {
            switch g {
            case "CN":
                if SplitRules.isLocalOrPrivateIPv4(ip) { return false }
                return binarySearchIPv4(ip, starts: snap.geoipCNStarts, ends: snap.geoipCNEnds)
            case "GOOGLE":
                return googleIPv4CIDRs.contains { ip >= $0.network && ip <= $0.end }
            case "PRIVATE", "LAN":
                return privateIPv4CIDRs.contains { ip >= $0.network && ip <= $0.end }
            default:
                return false
            }
        }
        return false
    }

    public static func normalizeAction(_ raw: String) -> String {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch s {
        case "direct", "allow", "pass", "bypass": return "direct"
        case "proxy", "tun", "tunnel", "global": return "proxy"
        case "block", "reject", "drop", "deny": return "block"
        default:
            if s.hasPrefix("lane:") {
                let spec = String(s.dropFirst(5)).trimmingCharacters(in: .whitespaces)
                if let canonical = canonicalLaneSpec(spec) { return "lane:\(canonical)" }
            }
            return ""
        }
    }

    /// Canonical lane exit spec: `NAME` or `ENTRY>NAME`, lowercase, `.internal`
    /// suffix stripped, both names valid Mesh labels. Nil when malformed — a bad
    /// lane action is dropped like any unknown action instead of misrouting.
    public static func canonicalLaneSpec(_ raw: String) -> String? {
        var body = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if body.hasSuffix(".internal") { body = String(body.dropLast(".internal".count)) }
        guard !body.isEmpty else { return nil }
        if let gt = body.firstIndex(of: ">") {
            let entry = String(body[..<gt]).trimmingCharacters(in: .whitespaces)
            var target = String(body[body.index(after: gt)...]).trimmingCharacters(in: .whitespaces)
            if target.hasSuffix(".internal") { target = String(target.dropLast(".internal".count)) }
            guard MeshCert.isGoodName(entry), MeshCert.isGoodName(target) else { return nil }
            return entry == target ? target : "\(entry)>\(target)"
        }
        guard MeshCert.isGoodName(body) else { return nil }
        return body
    }

    /// Extracts the canonical exit spec from a normalized `lane:<spec>` action.
    public static func laneSpec(of action: String) -> String? {
        let s = action.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard s.hasPrefix("lane:") else { return nil }
        return canonicalLaneSpec(String(s.dropFirst(5)))
    }

    public static func parseCIDR(_ raw: String) -> IPv4CIDR? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, !s.contains(":") else { return nil }
        if let slash = s.firstIndex(of: "/") {
            let ipStr = String(s[..<slash])
            let prefStr = String(s[s.index(after: slash)...])
            guard let ip = SplitRules.parseIPv4HostOrder(ipStr), let pref = UInt8(prefStr), pref <= 32 else {
                return nil
            }
            return IPv4CIDR(network: ip, prefixLen: pref)
        }
        guard let ip = SplitRules.parseIPv4HostOrder(s) else { return nil }
        return IPv4CIDR(network: ip, prefixLen: 32)
    }
}
