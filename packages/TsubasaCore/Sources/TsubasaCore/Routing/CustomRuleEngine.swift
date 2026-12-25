// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

public struct CustomRuleEntry: Codable, Equatable, Sendable {
    public var kind: String    // "domain" | "suffix" | "keyword" | "cidr"
    public var value: String
    public var action: String  // "direct" | "proxy" | "block"

    public init(kind: String, value: String, action: String) {
        self.kind = kind
        self.value = value
        self.action = action
    }
}

public struct CustomRulePayload: Codable, Equatable, Sendable {
    public var rules: [CustomRuleEntry]
    public var directCIDRs: [String]
    public var domesticDNS: [String]
    public var remoteDNS: [String]
    public var suppressHTTPS: Bool

    public init(
        rules: [CustomRuleEntry] = [],
        directCIDRs: [String] = [],
        domesticDNS: [String] = [],
        remoteDNS: [String] = [],
        suppressHTTPS: Bool = true
    ) {
        self.rules = rules
        self.directCIDRs = directCIDRs
        self.domesticDNS = domesticDNS
        self.remoteDNS = remoteDNS
        self.suppressHTTPS = suppressHTTPS
    }
}

public struct NameDecision: Codable, Equatable, Identifiable, Sendable {
    public var id: String { "\(name)|\(timestamp)" }
    public let name: String
    public let verdict: String  // "direct" | "proxy" | "block"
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
    public let recent: [NameDecision]

    public init(
        rulesCount: Int,
        questions: UInt64,
        directCount: UInt64,
        proxyCount: UInt64,
        blockCount: UInt64,
        recent: [NameDecision]
    ) {
        self.rulesCount = rulesCount
        self.questions = questions
        self.directCount = directCount
        self.proxyCount = proxyCount
        self.blockCount = blockCount
        self.recent = recent
    }
}

/// Thread-safe custom rule matcher + DNS decision & IP->domain reverse cache.
public final class CustomRuleEngine: @unchecked Sendable {
    public static let shared = CustomRuleEngine()

    private struct CompiledCIDR {
        let cidr: IPv4CIDR
        let action: String
    }

    private struct Snapshot {
        var exactMap: [String: (action: String, by: String)] = [:]
        var suffixMap: [String: (action: String, by: String)] = [:]
        var keywords: [(kw: String, action: String, by: String)] = []
        var cidrs: [CompiledCIDR] = []
        var directCIDRs: [IPv4CIDR] = []
        var domesticDNS: [String] = []
        var remoteDNS: [String] = []
        var suppressHTTPS: Bool = true
        var totalRules: Int = 0
    }

    private struct TrackerState {
        var questions: UInt64 = 0
        var directCount: UInt64 = 0
        var proxyCount: UInt64 = 0
        var blockCount: UInt64 = 0
        var recent: [NameDecision] = []
        var ipToDomain: [UInt32: String] = [:]
    }

    private let lock = OSAllocatedUnfairLock(initialState: Snapshot())
    private let tracker = OSAllocatedUnfairLock(initialState: TrackerState())

    public init() {}

    public func reset() {
        lock.withLock { $0 = Snapshot() }
        tracker.withLock { $0 = TrackerState() }
    }

    public func apply(payload: CustomRulePayload) {
        var snap = Snapshot()
        snap.domesticDNS = payload.domesticDNS.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        snap.remoteDNS = payload.remoteDNS.filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        snap.suppressHTTPS = payload.suppressHTTPS

        for raw in payload.directCIDRs {
            if let cidr = Self.parseCIDR(raw) {
                snap.directCIDRs.append(cidr)
            }
        }

        for r in payload.rules {
            let kind = r.kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let val = r.value.trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: "."))
            let act = Self.normalizeAction(r.action)
            guard !val.isEmpty, !act.isEmpty else { continue }

            switch kind {
            case "domain", "exact", "full":
                if snap.exactMap[val] == nil {
                    snap.exactMap[val] = (act, "domain:\(val)")
                    snap.totalRules += 1
                }
            case "suffix", "domain-suffix":
                let clean = val.hasPrefix("*.") ? String(val.dropFirst(2)) : val
                if !clean.isEmpty, snap.suffixMap[clean] == nil {
                    snap.suffixMap[clean] = (act, "suffix:\(clean)")
                    snap.totalRules += 1
                }
            case "keyword", "domain-keyword":
                snap.keywords.append((val, act, "keyword:\(val)"))
                snap.totalRules += 1
            case "cidr", "ip-cidr":
                if let cidr = Self.parseCIDR(r.value) {
                    snap.cidrs.append(CompiledCIDR(cidr: cidr, action: act))
                    snap.totalRules += 1
                }
            default:
                continue
            }
        }

        lock.withLock { $0 = snap }
    }

    public var directCIDRs: [IPv4CIDR] {
        lock.withLock { $0.directCIDRs }
    }

    public var customCIDRRules: [(cidr: IPv4CIDR, action: String)] {
        lock.withLock { $0.cidrs.map { ($0.cidr, $0.action) } }
    }

    public var rulesCount: Int {
        lock.withLock { $0.totalRules }
    }

    public var domesticDNS: [String] {
        lock.withLock { $0.domesticDNS }
    }

    public var suppressHTTPS: Bool {
        lock.withLock { $0.suppressHTTPS }
    }

    /// Evaluates custom rules in priority order: exact domain -> suffix (longest match) -> keyword.
    public func matchDomain(_ rawDomain: String) -> (action: String, by: String)? {
        let host = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else { return nil }

        return lock.withLock { snap in
            if let hit = snap.exactMap[host] {
                return hit
            }
            var cur = host
            while true {
                if let hit = snap.suffixMap[cur] {
                    return hit
                }
                guard let dot = cur.firstIndex(of: ".") else { break }
                cur = String(cur[cur.index(after: dot)...])
            }
            for kw in snap.keywords {
                if host.contains(kw.kw) {
                    return (kw.action, kw.by)
                }
            }
            return nil
        }
    }

    /// Evaluates a domain against both custom rules and built-in `SplitRules` for diagnostics UI.
    public func evaluate(domain rawDomain: String) -> NameTryResult {
        let host = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty else {
            return NameTryResult(name: rawDomain, verdict: "invalid", matchedBy: "域名为空")
        }
        if let custom = matchDomain(host) {
            return NameTryResult(name: host, verdict: custom.action, matchedBy: custom.by)
        }
        if SplitRules.shared.matchesProxyDomain(host) {
            return NameTryResult(name: host, verdict: "proxy", matchedBy: "内置海外域名库")
        }
        if SplitRules.shared.isDirectDomain(host) {
            return NameTryResult(name: host, verdict: "direct", matchedBy: "内置直连域名库")
        }
        return NameTryResult(name: host, verdict: "auto", matchedBy: "未命中规则（DNS 竞速自动分流）")
    }

    public func matchIPv4(_ ip: UInt32) -> (action: String, by: String)? {
        lock.withLock { snap in
            for c in snap.cidrs {
                if ip >= c.cidr.network && ip <= c.cidr.end {
                    return (c.action, "cidr:\(c.cidr.cidrString)")
                }
            }
            for c in snap.directCIDRs {
                if ip >= c.network && ip <= c.end {
                    return ("direct", "direct-cidr:\(c.cidrString)")
                }
            }
            return nil
        }
    }

    public func recordDecision(domain: String, verdict: String, by: String, ipv4s: [UInt32] = []) {
        let host = domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !host.isEmpty else { return }
        let addrStrings = ipv4s.prefix(4).map { SplitRules.formatIPv4($0) }
        let item = NameDecision(name: host, verdict: verdict, by: by, addrs: addrStrings)

        tracker.withLock { st in
            st.questions &+= 1
            switch verdict {
            case "direct": st.directCount &+= 1
            case "block": st.blockCount &+= 1
            default: st.proxyCount &+= 1
            }
            if !ipv4s.isEmpty {
                if st.ipToDomain.count > 2048 {
                    st.ipToDomain.removeAll(keepingCapacity: true)
                }
                for ip in ipv4s {
                    st.ipToDomain[ip] = host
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

    public func snapshot() -> NamesSnapshot {
        let rc = lock.withLock { $0.totalRules }
        return tracker.withLock { st in
            NamesSnapshot(
                rulesCount: rc,
                questions: st.questions,
                directCount: st.directCount,
                proxyCount: st.proxyCount,
                blockCount: st.blockCount,
                recent: st.recent.reversed()
            )
        }
    }

    public static func parseCIDR(_ raw: String) -> IPv4CIDR? {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty, !s.contains(":") else { return nil }
        let parts = s.split(separator: "/")
        guard parts.count == 2,
              let ip = SplitRules.parseIPv4HostOrder(String(parts[0])),
              let p = UInt8(parts[1]),
              p <= 32 else { return nil }
        return IPv4CIDR(network: ip, prefixLen: p)
    }

    private static func normalizeAction(_ raw: String) -> String {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "direct", "domestic": return "direct"
        case "block", "reject": return "block"
        case "proxy", "foreign": return "proxy"
        default: return "proxy"
        }
    }
}
