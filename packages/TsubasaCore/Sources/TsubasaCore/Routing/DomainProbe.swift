// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Domain-probe sorting for hostnames no imported rule covers.
///
/// Flow: DNS answers immediately with a FakeIP (never waits for the probe); an
/// asynchronous probe asks AliDNS over DoH (`https://dns.alidns.com/dns-query`,
/// bootstrap 223.5.5.5 / 223.6.6.6, direct local egress — never the tunnel,
/// never plaintext UDP) for the hostname's A records from a domestic vantage
/// point. Only when the answer is complete and *every* A record falls inside
/// the imported GEOIP-CN table is the site sorted `direct`; mixed / non-CN /
/// empty / truncated / NXDOMAIN / timeout / any failure all sort `proxy`
/// (fail-closed to the tunnel).
/// The verdict is cached per probe cache key (see `DomainProbeCacheKey`:
/// registrable domain, plus a CDN identifier for CDN / scheduling
/// hostnames) for 6 hours and persisted, so subsequent connections (and
/// later tunnel sessions) reuse it without re-probing. Rotating scheduling
/// labels (`node1.cdn.…`, `node2.cdn.…`, `upos-sz-mirror08c.…`) normalize
/// to one key and share one probe, while a CDN pool's verdict never
/// overwrites the main site's (or vice versa): a CDN hostname reuses the
/// site verdict only as a fallback until its own pool has been probed.
/// Definitive answers persist; probe failures only get a short (2 minute)
/// in-memory negative cache, scoped to the same key, so a transient outage
/// or an expired scheduling name cannot pin a site — or a whole CDN pool —
/// to the proxy for long or across restarts.
public enum DomainProbeVerdict: String, Codable, Sendable {
    case direct
    case proxy
}

/// Raw domestic-vantage (AliDNS DoH) probe answer. `nil` from a probe
/// function means the query itself failed or timed out; a non-nil answer may
/// still be unusable (non-zero rcode, truncation, no A records) and
/// classifies as `proxy`.
public struct DomainProbeAnswer: Sendable {
    public let rcode: Int
    public let ipv4s: [UInt32]
    public let truncated: Bool

    public init(rcode: Int, ipv4s: [UInt32], truncated: Bool = false) {
        self.rcode = rcode
        self.ipv4s = ipv4s
        self.truncated = truncated
    }
}

public enum DomainProbeClassifier {
    /// `direct` iff the domestic answer is a complete NOERROR response whose
    /// A records are non-empty and all inside the GEOIP-CN table.
    public static func classify(
        answer: DomainProbeAnswer?,
        isGeoIPCN: (UInt32) -> Bool
    ) -> (verdict: DomainProbeVerdict, definitive: Bool) {
        guard let answer else { return (.proxy, false) }
        guard answer.rcode == 0, !answer.truncated, !answer.ipv4s.isEmpty else {
            return (.proxy, false)
        }
        if answer.ipv4s.allSatisfy(isGeoIPCN) {
            return (.direct, true)
        }
        return (.proxy, true)
    }
}

/// Registrable-domain (eTLD+1) extraction with a small built-in list of common
/// two-level public suffixes plus shared CDN suffixes (below). This is a
/// heuristic, not the full Public Suffix List: unknown two-level suffixes
/// fall back to last-two-labels, which can merge sibling sites under one
/// cache key (verdict still requires an all-CN answer, and any mixed answer
/// sorts the merged key to proxy).
public enum RegistrableDomain {
    private static let sharedSuffixes: Set<String> = [
        // China
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "mil.cn",
        "ah.cn", "bj.cn", "cq.cn", "fj.cn", "gd.cn", "gs.cn", "gx.cn", "gz.cn",
        "ha.cn", "hb.cn", "he.cn", "hi.cn", "hl.cn", "hn.cn", "jl.cn", "js.cn",
        "jx.cn", "ln.cn", "nm.cn", "nx.cn", "qh.cn", "sc.cn", "sd.cn", "sh.cn",
        "sn.cn", "sx.cn", "tj.cn", "xj.cn", "xz.cn", "yn.cn", "zj.cn",
        "hk.cn", "mo.cn", "tw.cn",
        // Common international two-level suffixes
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
        "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk",
        "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw", "idv.tw",
        "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp", "ad.jp", "ed.jp",
        "co.kr", "or.kr", "ne.kr", "ac.kr", "go.kr",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "net.nz", "ac.nz", "govt.nz",
        "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
        "com.br", "org.br", "net.br", "gov.br",
        "com.mx", "org.mx", "gob.mx",
        "co.in", "com.in", "org.in", "net.in", "ac.in", "gov.in",
        "co.id", "or.id", "ac.id", "go.id",
        "com.my", "org.my", "net.my", "edu.my", "gov.my",
        "com.ph", "org.ph", "net.ph", "gov.ph",
        "com.vn", "org.vn", "net.vn", "edu.vn", "gov.vn",
        "co.th", "or.th", "ac.th", "go.th",
        "com.tr", "org.tr", "net.tr", "edu.tr", "gov.tr",
        "com.ar", "org.ar", "net.ar", "gob.ar",
        "com.co", "org.co", "net.co", "gov.co",
        "com.pl", "org.pl", "net.pl", "edu.pl", "gov.pl",
        "co.za", "org.za", "net.za", "ac.za", "gov.za",
        "com.ng", "org.ng", "net.ng", "gov.ng",
        "com.eg", "org.eg", "net.eg", "edu.eg", "gov.eg",
        "com.sa", "org.sa", "net.sa", "edu.sa", "gov.sa",
        "com.pk", "org.pk", "net.pk", "edu.pk", "gov.pk",
        "com.bd", "org.bd", "net.bd", "edu.bd", "gov.bd",
        "com.ua", "org.ua", "net.ua", "edu.ua", "gov.ua",
        "com.ru", "org.ru", "net.ru",
        "github.io", "gitlab.io", "appspot.com", "herokuapp.com",
        "netlify.app", "vercel.app", "pages.dev", "workers.dev",
        "s3.amazonaws.com", "cloudfront.net",
        // Shared CDN / cloud suffixes: the label left of the suffix is a
        // customer (or bucket / distribution), not a subdomain of one site.
        // Without these, every customer of the CDN merged into a single
        // verdict — one customer's all-CN answer sorted unrelated customers
        // direct, one mixed answer pinned them all to the proxy for 6h.
        // Three-label entries win over two-label ones (longest match).
        "akamaized.net", "akamai.net", "edgekey.net", "edgesuite.net",
        "akamaiedge.net", "fastly.net", "global.fastly.net",
        "azureedge.net", "azurefd.net", "trafficmanager.net",
        "storage.googleapis.com",
        "b-cdn.net", "cdn77.org", "kxcdn.com", "stackpathcdn.com",
        "hwcdn.net", "llnwd.net", "cdngc.net",
        // Tencent Cloud CDN scheduling (`<customer>.cdn.dnsv1.com`) and
        // other domestic CDN / object-storage customer suffixes.
        "dnsv1.com", "cdn.dnsv1.com", "myqcloud.com", "qcloudcdn.com",
        "qiniucdn.com", "clouddn.com", "wscdns.com", "wscloudcdn.com",
        "cdntip.com", "ufileos.com", "upaiyun.com",
    ]

    /// Validated labels plus how many trailing labels form the registrable
    /// domain, or `nil` when the host must never be probed.
    static func parse(_ rawHost: String) -> (labels: [String], registrableLabelCount: Int)? {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty, host.count <= 253 else { return nil }
        if SplitRules.parseIPv4HostOrder(host) != nil { return nil }
        if host.contains(":") { return nil }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard labels.count >= 2 else { return nil }
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  label.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") })
            else { return nil }
        }
        let last = labels[labels.count - 1]
        // All-numeric TLD is a malformed IPv4 literal, not a domain.
        if last.allSatisfy({ $0.isNumber }) { return nil }
        if ["local", "lan", "arpa", "internal", "home", "corp", "onion"].contains(last) {
            return nil
        }
        // The shared suffix itself is not a site.
        if sharedSuffixes.contains(labels.joined(separator: ".")) { return nil }
        // Longest shared-suffix match wins (`cdn.dnsv1.com` over `dnsv1.com`,
        // `global.fastly.net` over `fastly.net`); the registrable domain is
        // the suffix plus one customer / site label.
        for suffixCount in [3, 2] where labels.count > suffixCount {
            if sharedSuffixes.contains(labels.suffix(suffixCount).joined(separator: ".")) {
                return (labels, suffixCount + 1)
            }
        }
        return (labels, 2)
    }

    /// Returns the registrable domain for `host`, or `nil` when the host must
    /// never be probed (IP literal, single label, local suffix, public suffix
    /// itself, malformed labels).
    public static func of(_ rawHost: String) -> String? {
        guard let parsed = parse(rawHost) else { return nil }
        return parsed.labels.suffix(parsed.registrableLabelCount).joined(separator: ".")
    }
}

/// Normalized probe cache key: registrable domain, plus a CDN identifier
/// (`example.com#cdn`) for CDN / scheduling hostnames.
///
/// Plain subdomains (`www`, `api`, `deep.sub`) keep the whole-site key, so
/// one probe sorts the site. CDN hostnames get their own key so a CDN
/// pool's verdict cannot overwrite the site's, while the rotating parts of
/// scheduling names normalize away so every node of the pool reuses the
/// pool's single probe instead of re-probing (or inheriting a verdict
/// probed from a different pool / region):
///
/// - CDN marker label in the subdomain chain (`node1.cdn.example.com`,
///   `cdn123.example.com`, `tcdn.qq.com`, `sz-cdn-01.example.com`,
///   `vod.example.com`): labels left of the marker are rotating node names
///   and drop out; the marker (digits stripped) and any labels between it
///   and the registrable domain form the identifier.
/// - Scheduling label directly under the registrable domain (hyphenated,
///   with digits or a mirror/node token: `upos-sz-mirror08c.…`,
///   `v3-web.…`, `cn-gdfs-ct-01.…`): digit runs strip out, so
///   `v3-web` / `v26-web` and `…mirror08c` / `…mirror09c` share a key
///   while different regions (`upos-sz-…` vs `upos-hk-…`) stay apart.
/// - Hash-like label (long letter+digit token, each scheduling name
///   different): one `node` bucket per registrable domain.
///
/// Lookup is asymmetric (see `DomainProbeStore.freshEntry(forHost:)`): a
/// CDN hostname falls back to the site verdict until its pool is probed,
/// but a CDN verdict never leaks back to plain subdomains.
public enum DomainProbeCacheKey {
    private static let markerLabels: Set<String> = [
        "cdn", "cdns", "cache", "edge", "vod", "stream", "video",
        "static", "assets", "media", "download", "img", "image",
    ]
    private static let markerTokens: Set<String> = ["cdn", "cdns", "cache", "edge"]
    private static let schedulingTokens: Set<String> = [
        "mirror", "node", "upos", "vod", "stream",
    ]

    public static func of(_ rawHost: String) -> String? {
        guard let parsed = RegistrableDomain.parse(rawHost) else { return nil }
        let registrable = parsed.labels
            .suffix(parsed.registrableLabelCount)
            .joined(separator: ".")
        let chain = Array(parsed.labels.dropLast(parsed.registrableLabelCount))
        guard !chain.isEmpty else { return registrable }

        if let marker = chain.firstIndex(where: isCDNMarkerLabel) {
            let identifier = chain[marker...]
                .map(normalizedLabel)
                .filter { !$0.isEmpty }
                .joined(separator: ".")
            return identifier.isEmpty ? registrable : "\(registrable)#\(identifier)"
        }
        let nearest = chain[chain.count - 1]
        if isSchedulingLabel(nearest) {
            let identifier = normalizedLabel(nearest)
            return identifier.isEmpty ? registrable : "\(registrable)#\(identifier)"
        }
        if isHashLikeLabel(nearest) {
            return "\(registrable)#node"
        }
        return registrable
    }

    /// Registrable-domain part of a cache key (the key itself when plain).
    public static func registrableDomain(ofKey key: String) -> String {
        key.split(separator: "#", maxSplits: 1).first.map(String.init) ?? key
    }

    /// Drops digit runs and collapses separators: `cdn123` -> `cdn`,
    /// `sz-cdn-01` -> `sz-cdn`, `upos-sz-mirror08c` -> `upos-sz-mirrorc`.
    private static func normalizedLabel(_ label: String) -> String {
        var out = ""
        var lastWasSeparator = true // also trims a leading separator
        for ch in label where !ch.isNumber {
            if ch == "-" || ch == "_" {
                if !lastWasSeparator {
                    out.append("-")
                    lastWasSeparator = true
                }
            } else {
                out.append(ch)
                lastWasSeparator = false
            }
        }
        while out.hasSuffix("-") { out.removeLast() }
        return out
    }

    private static func tokens(of label: String) -> [String] {
        label.split(whereSeparator: { $0 == "-" || $0 == "_" })
            .map { normalizedLabel(String($0)) }
    }

    private static func isCDNMarkerLabel(_ label: String) -> Bool {
        let stripped = normalizedLabel(label)
        if markerLabels.contains(stripped) { return true }
        // `tcdn` / `xcdn` / `kcdn`: a short service label ending in `cdn`.
        if stripped.hasSuffix("cdn"), stripped.count <= 6,
           stripped.allSatisfy({ $0.isLetter }) {
            return true
        }
        return tokens(of: label).contains(where: markerTokens.contains)
    }

    private static func isSchedulingLabel(_ label: String) -> Bool {
        guard label.contains("-") else { return false }
        if label.contains(where: { $0.isNumber }) { return true }
        return tokens(of: label).contains(where: schedulingTokens.contains)
    }

    private static func isHashLikeLabel(_ label: String) -> Bool {
        label.count >= 12
            && !label.hasPrefix("www")
            && label.allSatisfy({ $0.isLetter || $0.isNumber })
            && label.contains(where: { $0.isNumber })
            && label.contains(where: { $0.isLetter })
    }
}

public struct DomainProbeEntry: Codable, Equatable, Sendable {
    /// Probe cache key (`DomainProbeCacheKey`): plain registrable domain,
    /// or registrable domain + `#` + CDN identifier. Field name kept for
    /// source / snapshot compatibility.
    public var registrableDomain: String
    public var verdict: DomainProbeVerdict
    /// Hostname that was actually probed (its A records are `ipv4s`).
    public var probedHost: String
    public var ipv4s: [UInt32]
    public var probedAt: Double
    public var expiresAt: Double

    enum CodingKeys: String, CodingKey {
        case registrableDomain = "domain"
        case verdict
        case probedHost = "host"
        case ipv4s
        case probedAt = "at"
        case expiresAt = "exp"
    }

    public init(
        registrableDomain: String,
        verdict: DomainProbeVerdict,
        probedHost: String,
        ipv4s: [UInt32],
        probedAt: Double,
        expiresAt: Double
    ) {
        self.registrableDomain = registrableDomain
        self.verdict = verdict
        self.probedHost = probedHost
        self.ipv4s = ipv4s
        self.probedAt = probedAt
        self.expiresAt = expiresAt
    }
}

/// Thread-safe probe-verdict cache (keyed by `DomainProbeCacheKey`) with
/// file persistence. Entries persisted by older builds under a plain
/// registrable domain stay valid as the whole-site / fallback entry;
/// merged shared-CDN entries (e.g. a bare `akamaized.net`) simply never
/// match a customer key again and expire on their own.
///
/// Persistence target is chosen by the caller: an App Group container file
/// when available, otherwise the extension's private container file; a seed
/// snapshot handed over via `providerConfiguration` can be merged at startup
/// (the extension cannot write `providerConfiguration` back, so the file is
/// the durable copy and the seed only covers first-run / reinstall gaps).
public final class DomainProbeStore: @unchecked Sendable {
    public static let shared = DomainProbeStore()

    public static let definitiveTTL: TimeInterval = 6 * 3600
    /// Failure verdicts are only a short anti-hammering cache: 2 minutes,
    /// in memory, scoped to the exact cache key that failed. A transient
    /// DoH outage or an expired scheduling name must not pin a site (or a
    /// CDN pool) to the proxy while streaming, and the next connection
    /// after expiry re-probes.
    public static let negativeTTL: TimeInterval = 2 * 60
    public static let maxEntries = 2048

    private struct Snapshot: Codable {
        var version: Int
        var entries: [DomainProbeEntry]
        /// Probe endpoint identity (`DNSProbeEndpoint.probeKey`) that
        /// produced these verdicts; absent in pre-settings snapshots,
        /// which were all produced by the default AliDNS probe.
        var probeKey: String?
    }

    private struct State {
        var entries: [String: DomainProbeEntry] = [:]
        var fileURL: URL?
        var saveScheduled = false
        var probeKey: String?
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let saveQueue = DispatchQueue(label: "com.yamabiko.domainprobe.save", qos: .utility)
    private let now: @Sendable () -> Date

    public init(now: @escaping @Sendable () -> Date = { Date() }) {
        self.now = now
    }

    /// Points the store at its persistence file and merges any existing file
    /// contents plus an optional `providerConfiguration` seed snapshot.
    /// Newer `probedAt` wins per registrable domain; expired entries drop.
    ///
    /// When `probeKey` is given, verdicts produced by a *different* probe
    /// endpoint are discarded (in-memory, seed, and file): a verdict is
    /// only meaningful for the resolver vantage point that produced it, so
    /// switching DNS preset must not inherit the old preset's sorting.
    /// Snapshots without a key predate DNS settings and count as the
    /// default AliDNS probe.
    public func configure(fileURL: URL?, seedData: Data? = nil, probeKey: String? = nil) {
        func accepts(_ snapshotKey: String?) -> Bool {
            guard let probeKey else { return true }
            return (snapshotKey ?? DNSProbeEndpoint.aliyun.probeKey) == probeKey
        }
        var merged: [String: DomainProbeEntry] = [:]
        if let seedData, seedData.count <= 2 * 1024 * 1024,
           accepts(Self.decodeSnapshot(seedData)?.probeKey) {
            for e in Self.decodeEntries(seedData) { merged[e.registrableDomain] = e }
        }
        if let fileURL,
           let data = Self.readCapped(fileURL, cap: 2 * 1024 * 1024),
           accepts(Self.decodeSnapshot(data)?.probeKey) {
            for e in Self.decodeEntries(data) {
                if let cur = merged[e.registrableDomain], cur.probedAt >= e.probedAt { continue }
                merged[e.registrableDomain] = e
            }
        }
        let cutoff = now().timeIntervalSince1970
        lock.withLock { st in
            if let probeKey, (st.probeKey ?? DNSProbeEndpoint.aliyun.probeKey) != probeKey {
                // In-memory verdicts came from another probe endpoint.
                // (Only clear when there is something to lose track of:
                // a fresh store has no entries and no key yet.)
                if st.probeKey != nil || !st.entries.isEmpty {
                    st.entries.removeAll()
                }
            }
            for (k, e) in merged where e.expiresAt > cutoff {
                if let cur = st.entries[k], cur.probedAt >= e.probedAt { continue }
                st.entries[k] = e
            }
            st.fileURL = fileURL
            if let probeKey { st.probeKey = probeKey }
            Self.pruneLocked(&st, now: cutoff)
        }
    }

    public func reset() {
        lock.withLock { st in
            st.entries.removeAll()
            st.fileURL = nil
            st.saveScheduled = false
            st.probeKey = nil
        }
    }

    /// Drops every verdict (probe endpoint changed) but keeps the
    /// persistence target, and persists the empty snapshot so a restart
    /// cannot resurrect verdicts from the old endpoint.
    public func clearAll() {
        lock.withLock { st in
            st.entries.removeAll()
        }
        // Synchronous: a debounced save would let a quick restart
        // resurrect the old endpoint's verdicts from the file.
        saveQueue.sync { [weak self] in self?.writeSnapshot() }
    }

    /// Fresh (unexpired) entry for `host`, if any: its exact cache key
    /// first, then — for CDN / scheduling hostnames only — the plain
    /// registrable-domain (whole-site) entry as a fallback, so a CDN pool
    /// reuses the site verdict until the pool itself has been probed. The
    /// fallback never runs in reverse: a CDN verdict does not sort plain
    /// subdomains. An exact-key failure entry wins over the fallback
    /// (fail-closed to the proxy for its short negative TTL).
    public func freshEntry(forHost host: String) -> DomainProbeEntry? {
        guard let key = DomainProbeCacheKey.of(host) else { return nil }
        if let entry = freshEntry(forCacheKey: key) { return entry }
        let registrable = DomainProbeCacheKey.registrableDomain(ofKey: key)
        guard registrable != key else { return nil }
        return freshEntry(forCacheKey: registrable)
    }

    /// Fresh entry stored under exactly `key` (a cache key, which for plain
    /// hostnames is the registrable domain), with no site fallback.
    public func freshEntry(forCacheKey key: String) -> DomainProbeEntry? {
        freshEntry(forRegistrableDomain: key)
    }

    public func freshEntry(forRegistrableDomain reg: String) -> DomainProbeEntry? {
        let t = now().timeIntervalSince1970
        return lock.withLock { st in
            guard let e = st.entries[reg] else { return nil }
            if e.expiresAt <= t {
                st.entries.removeValue(forKey: reg)
                return nil
            }
            return e
        }
    }

    public func freshVerdict(forHost host: String) -> DomainProbeVerdict? {
        freshEntry(forHost: host)?.verdict
    }

    /// Records a probe outcome under `reg`, which is a probe cache key
    /// (plain registrable domain, or registrable domain + CDN identifier).
    /// Definitive verdicts live 6h and persist; failures live
    /// `negativeTTL` in memory only, scoped to that exact key.
    @discardableResult
    public func record(
        registrableDomain reg: String,
        probedHost: String,
        verdict: DomainProbeVerdict,
        ipv4s: [UInt32],
        definitive: Bool
    ) -> DomainProbeEntry {
        let t = now().timeIntervalSince1970
        let reg = String(reg.prefix(300))
        let probedHost = String(probedHost.prefix(253))
        let entry = DomainProbeEntry(
            registrableDomain: reg,
            verdict: verdict,
            probedHost: probedHost,
            ipv4s: Array(ipv4s.prefix(8)),
            probedAt: t,
            expiresAt: t + (definitive ? Self.definitiveTTL : Self.negativeTTL)
        )
        lock.withLock { st in
            st.entries[reg] = entry
            Self.pruneLocked(&st, now: t)
        }
        if definitive { scheduleSave() }
        return entry
    }

    public var count: Int {
        lock.withLock { $0.entries.count }
    }

    /// JSON snapshot of currently persisted (definitive, unexpired) entries,
    /// suitable for handing to the app / `providerConfiguration` seed.
    public func snapshotData() -> Data? {
        let t = now().timeIntervalSince1970
        let entries = lock.withLock { st in
            st.entries.values
                .filter { $0.expiresAt > t && $0.expiresAt - $0.probedAt > Self.negativeTTL }
                .sorted { $0.registrableDomain < $1.registrableDomain }
        }
        let probeKey = lock.withLock { $0.probeKey }
        return try? JSONEncoder().encode(Snapshot(version: 1, entries: entries, probeKey: probeKey))
    }

    /// Flushes pending persistence synchronously (tunnel stop / tests).
    public func flush() {
        saveQueue.sync { [weak self] in self?.writeSnapshot() }
    }

    private func scheduleSave() {
        let shouldSchedule = lock.withLock { st -> Bool in
            guard st.fileURL != nil, !st.saveScheduled else { return false }
            st.saveScheduled = true
            return true
        }
        guard shouldSchedule else { return }
        // Coalesce bursts of probe completions into one write.
        saveQueue.asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self else { return }
            self.lock.withLock { $0.saveScheduled = false }
            self.writeSnapshot()
        }
    }

    private func writeSnapshot() {
        let fileURL = lock.withLock { $0.fileURL }
        guard let fileURL, let data = snapshotData() else { return }
        let dir = fileURL.deletingLastPathComponent()
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try? data.write(to: fileURL, options: [.atomic])
    }

    private static func pruneLocked(_ st: inout State, now t: Double) {
        if st.entries.count > maxEntries {
            st.entries = st.entries.filter { $0.value.expiresAt > t }
        }
        while st.entries.count > maxEntries {
            guard let oldest = st.entries.min(by: { $0.value.probedAt < $1.value.probedAt })?.key else { break }
            st.entries.removeValue(forKey: oldest)
        }
    }

    private static func readCapped(_ url: URL, cap: Int) -> Data? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }
        guard let data = try? handle.read(upToCount: cap + 1), data.count <= cap else {
            return nil
        }
        return data
    }

    private static func decodeSnapshot(_ data: Data) -> Snapshot? {
        guard data.count <= 2 * 1024 * 1024 else { return nil }
        return try? JSONDecoder().decode(Snapshot.self, from: data)
    }

    private static func decodeEntries(_ data: Data) -> [DomainProbeEntry] {
        let raw: [DomainProbeEntry]
        if let snap = decodeSnapshot(data) {
            raw = snap.entries
        } else {
            // Tolerate a bare entry array as seed.
            raw = (try? JSONDecoder().decode([DomainProbeEntry].self, from: data)) ?? []
        }
        // Snapshot field validation (D14): a crafted/corrupt seed
        // must not pin verdicts forever or bloat the store.
        let nowT = Date().timeIntervalSince1970
        return raw.prefix(maxEntries * 2).filter { e in
            !e.registrableDomain.isEmpty && e.registrableDomain.count <= 300
                && e.probedHost.count <= 253
                && e.ipv4s.count <= 8
                && e.probedAt.isFinite && e.expiresAt.isFinite
                && e.probedAt <= nowT + 300
                && e.expiresAt > e.probedAt
                && e.expiresAt - e.probedAt <= definitiveTTL + 60
        }
    }
}

/// Asynchronous, deduplicated prober. The actual AliDNS DoH query is injected
/// by `PacketDNSInterceptor` (which owns the fixed bootstrap IPs and the
/// direct, tunnel-bypassing `NWConnection` egress); when no query function
/// is registered — strict-privacy DNS, direct mode, FakeIP off — kicking is
/// a no-op and uncovered domains simply stay on the proxy.
public final class DomainProber: @unchecked Sendable {
    public static let shared = DomainProber()

    public typealias QueryFunction = @Sendable (String) -> DomainProbeAnswer?

    private struct State {
        var query: QueryFunction?
        var queryToken: UInt64 = 0
        var inFlight: Set<String> = []
        /// Bumped when the probe endpoint changes; probes kicked under an
        /// older generation must not record verdicts (or clear the
        /// in-flight marker of a newer probe for the same domain).
        var generation: UInt64 = 0
    }

    private let store: DomainProbeStore
    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let queue = DispatchQueue(label: "com.yamabiko.domainprobe", qos: .utility, attributes: .concurrent)
    private let maxConcurrent = DispatchSemaphore(value: 8)

    public init(store: DomainProbeStore = .shared) {
        self.store = store
    }

    /// Registers the AliDNS DoH query function; returns a token the owner
    /// passes back to `unregister` so a stale interceptor cannot clear a
    /// newer registration during hot-switch.
    @discardableResult
    public func register(query: @escaping QueryFunction) -> UInt64 {
        lock.withLock { st in
            st.queryToken &+= 1
            st.query = query
            // A new registration is a new probe vantage/config:
            // answers from probes kicked under the old one must not
            // record into the new generation's store (D14).
            st.generation &+= 1
            st.inFlight.removeAll()
            return st.queryToken
        }
    }

    public func unregister(token: UInt64) {
        lock.withLock { st in
            if st.queryToken == token {
                st.query = nil
            }
        }
    }

    public var isRegistered: Bool {
        lock.withLock { $0.query != nil }
    }

    /// Invalidates probes already in flight (probe endpoint changed /
    /// tunnel restarted): their answers are dropped instead of recorded
    /// into the freshly cleared verdict store.
    public func invalidateInFlight() {
        lock.withLock { st in
            st.generation &+= 1
            st.inFlight.removeAll()
        }
    }

    /// Kicks an async probe for `host`'s cache key when the domain is
    /// uncovered by rules, that exact key has no fresh verdict (a fresh
    /// whole-site fallback does not suppress probing a CDN pool itself —
    /// the pool may sort differently from the site), and no probe for the
    /// key is in flight. Rotating scheduling labels of one pool share the
    /// key, so they deduplicate to a single probe. A fresh failure entry
    /// suppresses re-probing only until its short negative TTL expires.
    /// Returns true when a probe was started. Never blocks the caller.
    @discardableResult
    public func kickIfNeeded(host rawHost: String) -> Bool {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard host.count <= 253, let key = DomainProbeCacheKey.of(host) else { return false }
        guard CustomRuleEngine.shared.isUncoveredForProbe(domain: host) else { return false }
        if store.freshEntry(forCacheKey: key) != nil { return false }
        let kicked: (query: QueryFunction, generation: UInt64)? = lock.withLock { st in
            // Cap queued probes, not just executing ones: the
            // semaphore alone lets unbounded tasks pile up (D14).
            guard let q = st.query, !st.inFlight.contains(key),
                  st.inFlight.count < 256 else { return nil }
            st.inFlight.insert(key)
            return (q, st.generation)
        }
        guard let (query, generation) = kicked else { return false }
        queue.async { [weak self] in
            guard let self else { return }
            self.maxConcurrent.wait()
            let answer = query(host)
            self.maxConcurrent.signal()
            guard self.lock.withLock({ $0.generation }) == generation else {
                return
            }
            let (verdict, definitive) = DomainProbeClassifier.classify(answer: answer) {
                CustomRuleEngine.shared.isGeoIPCNIPv4($0)
            }
            // Record the decision before publishing the verdict, so any
            // observer that sees the fresh verdict also sees its decision.
            CustomRuleEngine.shared.recordDecision(
                domain: host,
                verdict: verdict.rawValue,
                by: definitive ? "probe" : "probe-failed",
                ipv4s: answer?.ipv4s ?? []
            )
            self.store.record(
                registrableDomain: key,
                probedHost: host,
                verdict: verdict,
                ipv4s: answer?.ipv4s ?? [],
                definitive: definitive
            )
            self.lock.withLock { st in
                if st.generation == generation {
                    st.inFlight.remove(key)
                }
            }
        }
        return true
    }
}
