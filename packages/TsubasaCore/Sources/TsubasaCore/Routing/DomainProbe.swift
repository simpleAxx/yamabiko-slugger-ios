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
/// The verdict is cached per registrable domain (whole site) for 6 hours and
/// persisted, so subsequent connections (and later tunnel sessions) reuse it
/// without re-probing. Definitive answers persist; probe failures only get a
/// short in-memory negative cache so a transient outage cannot pin a site to
/// the proxy for 6 hours or across restarts.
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
/// two-level public suffixes. This is a heuristic, not the full Public Suffix
/// List: unknown two-level suffixes fall back to last-two-labels, which can
/// merge sibling sites under one cache key (verdict still requires an all-CN
/// answer, and any mixed answer sorts the merged key to proxy).
public enum RegistrableDomain {
    private static let twoLevelSuffixes: Set<String> = [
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
    ]

    /// Returns the registrable domain for `host`, or `nil` when the host must
    /// never be probed (IP literal, single label, local suffix, public suffix
    /// itself, malformed labels).
    public static func of(_ rawHost: String) -> String? {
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
        let lastTwo = labels.suffix(2).joined(separator: ".")
        if twoLevelSuffixes.contains(lastTwo) {
            guard labels.count >= 3 else { return nil }
            return labels.suffix(3).joined(separator: ".")
        }
        return lastTwo
    }
}

public struct DomainProbeEntry: Codable, Equatable, Sendable {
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

/// Thread-safe whole-site probe-verdict cache with file persistence.
///
/// Persistence target is chosen by the caller: an App Group container file
/// when available, otherwise the extension's private container file; a seed
/// snapshot handed over via `providerConfiguration` can be merged at startup
/// (the extension cannot write `providerConfiguration` back, so the file is
/// the durable copy and the seed only covers first-run / reinstall gaps).
public final class DomainProbeStore: @unchecked Sendable {
    public static let shared = DomainProbeStore()

    public static let definitiveTTL: TimeInterval = 6 * 3600
    public static let negativeTTL: TimeInterval = 10 * 60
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
        if let seedData, accepts(Self.decodeSnapshot(seedData)?.probeKey) {
            for e in Self.decodeEntries(seedData) { merged[e.registrableDomain] = e }
        }
        if let fileURL, let data = try? Data(contentsOf: fileURL),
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

    /// Fresh (unexpired) entry for the registrable domain of `host`, if any.
    public func freshEntry(forHost host: String) -> DomainProbeEntry? {
        guard let reg = RegistrableDomain.of(host) else { return nil }
        return freshEntry(forRegistrableDomain: reg)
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

    /// Records a probe outcome. Definitive verdicts live 6h and persist;
    /// failures live `negativeTTL` in memory only.
    @discardableResult
    public func record(
        registrableDomain reg: String,
        probedHost: String,
        verdict: DomainProbeVerdict,
        ipv4s: [UInt32],
        definitive: Bool
    ) -> DomainProbeEntry {
        let t = now().timeIntervalSince1970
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

    private static func decodeSnapshot(_ data: Data) -> Snapshot? {
        try? JSONDecoder().decode(Snapshot.self, from: data)
    }

    private static func decodeEntries(_ data: Data) -> [DomainProbeEntry] {
        if let snap = decodeSnapshot(data) {
            return snap.entries
        }
        // Tolerate a bare entry array as seed.
        return (try? JSONDecoder().decode([DomainProbeEntry].self, from: data)) ?? []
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

    /// Kicks an async probe for `host`'s registrable domain when the domain is
    /// uncovered by rules, has no fresh verdict, and none is in flight.
    /// Returns true when a probe was started. Never blocks the caller.
    @discardableResult
    public func kickIfNeeded(host rawHost: String) -> Bool {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard let reg = RegistrableDomain.of(host) else { return false }
        guard CustomRuleEngine.shared.isUncoveredForProbe(domain: host) else { return false }
        if store.freshEntry(forRegistrableDomain: reg) != nil { return false }
        let kicked: (query: QueryFunction, generation: UInt64)? = lock.withLock { st in
            guard let q = st.query, !st.inFlight.contains(reg) else { return nil }
            st.inFlight.insert(reg)
            return (q, st.generation)
        }
        guard let (query, generation) = kicked else { return false }
        queue.async { [weak self] in
            guard let self else { return }
            self.maxConcurrent.wait()
            let answer = query(host)
            self.maxConcurrent.signal()
            guard self.lock.withLock({ $0.generation }) == generation else { return }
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
                registrableDomain: reg,
                probedHost: host,
                verdict: verdict,
                ipv4s: answer?.ipv4s ?? [],
                definitive: definitive
            )
            self.lock.withLock { st in
                if st.generation == generation {
                    st.inFlight.remove(reg)
                }
            }
        }
        return true
    }
}
