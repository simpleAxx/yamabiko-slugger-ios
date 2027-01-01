// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Thread-safe FakeIP allocator (`198.18.0.10` .. `198.18.255.250`) with Clash-style `fake-ip-filter`
/// wildcard matching (`+.domain`, `*.domain`, segment-level globs like `stun.*.*`, `time.*.com`).
public final class FakeIPPool: @unchecked Sendable {
    public static let shared = FakeIPPool()

    private static let poolStart: UInt32 = 0xC612_000A // 198.18.0.10
    private static let poolEnd: UInt32 = 0xC612_FFFA   // 198.18.255.250
    private static let maxEntries = 16_384

    public static let defaultFilterPatterns: [String] = [
        "*.lan",
        "*.local",
        "+.lan",
        "+.local",
        "+.arpa",
        "localhost.ptlogin2.qq.com",
        "+.msftconnecttest.com",
        "+.msftncsi.com",
        "time.*.apple.com",
        "time-ios.apple.com",
        "+.ntp.org",
        "+.pool.ntp.org",
        "stun.*.*",
        "*.stun.*.*",
        "stun.*.*.*",
        "*.stun.*.*.*",
        "connectivitycheck.gstatic.com",
        "connectivitycheck.android.com",
        "clients3.google.com",
        "*.googleapis.cn",
        "mtalk.google.com",
        "*.mtalk.google.com",
    ]

    private struct State {
        var enabled: Bool = false
        var filterPatterns: [String] = FakeIPPool.defaultFilterPatterns
        var domainToIP: [String: UInt32] = [:]
        var ipToDomain: [UInt32: String] = [:]
        var ring: [UInt32] = []
        var ringHead: Int = 0
        var nextIP: UInt32 = FakeIPPool.poolStart
        var persistenceURL: URL? = nil
        var saveScheduled: Bool = false
        var dirtySinceSave: Int = 0
    }
    private let saveQueue = DispatchQueue(label: "fakeip-pool-save", qos: .utility)

    private let lock = OSAllocatedUnfairLock(initialState: State())

    public init() {}

    public static func isFakeIP(_ ip: UInt32) -> Bool {
        (ip & 0xFFFF_0000) == 0xC612_0000
    }

    public var isEnabled: Bool {
        lock.withLock { $0.enabled }
    }

    public func configure(enabled: Bool, filterPatterns: [String] = []) {
        var merged = Self.defaultFilterPatterns
        var seen = Set(merged.map { $0.lowercased() })
        for raw in filterPatterns.prefix(1024) {
            let p = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard !p.isEmpty, p.count <= 253, seen.insert(p).inserted else { continue }
            merged.append(p)
        }
        lock.withLock { st in
            st.enabled = enabled
            st.filterPatterns = merged
        }
    }

    /// Persist mappings so OS-cached FakeIPs survive extension restarts and
    /// subscription-refresh hotSwitches. Without this, every reset orphans
    /// cached 198.18.x.x answers and TCP flows RST as "mapping missing"
    /// while real-IP UDP (e.g. Google QUIC) keeps working (log id78).
    public func configurePersistence(fileURL: URL?) {
        guard let fileURL else { return }
        var loaded: [(UInt32, String)] = []
        if let data = try? Data(contentsOf: fileURL),
           let obj = try? JSONSerialization.jsonObject(with: data) as? [String: String] {
            for (k, v) in obj {
                if let ip = UInt32(k), Self.isFakeIP(ip), !v.isEmpty { loaded.append((ip, v)) }
            }
        }
        loaded.sort { $0.0 < $1.0 }
        lock.withLock { st in
            st.persistenceURL = fileURL
            for (ip, domain) in loaded.suffix(Self.maxEntries) {
                let host = Self.normalizeDomain(domain)
                guard !host.isEmpty, st.ipToDomain[ip] == nil, st.domainToIP[host] == nil else { continue }
                st.ipToDomain[ip] = host
                st.domainToIP[host] = ip
                st.ring.append(ip)
                if ip >= st.nextIP { st.nextIP = ip >= Self.poolEnd ? Self.poolStart : ip + 1 }
            }
        }
    }

    private func scheduleSaveLocked(_ st: inout State) {
        guard st.persistenceURL != nil else { return }
        st.dirtySinceSave += 1
        guard !st.saveScheduled, st.dirtySinceSave >= 16 else { return }
        st.saveScheduled = true
        st.dirtySinceSave = 0
        saveQueue.asyncAfter(deadline: .now() + 2) { [weak self] in
            guard let self else { return }
            let snapshot: (URL, [String: String])? = self.lock.withLock { st in
                st.saveScheduled = false
                guard let url = st.persistenceURL else { return nil }
                return (url, Dictionary(uniqueKeysWithValues: st.ipToDomain.map { (String($0.key), $0.value) }))
            }
            guard let (url, dict) = snapshot,
                  let data = try? JSONSerialization.data(withJSONObject: dict) else { return }
            try? FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? data.write(to: url, options: .atomic)
        }
    }

    public func reset() {
        lock.withLock { st in
            st.domainToIP.removeAll(keepingCapacity: true)
            st.ipToDomain.removeAll(keepingCapacity: true)
            st.ring.removeAll(keepingCapacity: true)
            st.ringHead = 0
            // Do not restart at poolStart: the OS may still cache
            // pre-reset FakeIPs, and immediate reuse would route an
            // old connection to a new domain (audit D9). Advance
            // into a fresh region of the pool instead.
            let advanced = st.nextIP &+ 4096
            st.nextIP = (advanced < Self.poolStart || advanced > Self.poolEnd)
                ? Self.poolStart &+ 4096 : advanced
        }
    }

    public func matchesFilter(_ rawDomain: String) -> Bool {
        let host = Self.normalizeDomain(rawDomain)
        guard !host.isEmpty else { return true }
        let patterns = lock.withLock { $0.filterPatterns }
        for pat in patterns where Self.matchPattern(host: host, pattern: pat) {
            return true
        }
        return false
    }

    public func allocate(domain rawDomain: String) -> UInt32 {
        let host = Self.normalizeDomain(rawDomain)
        guard !host.isEmpty else { return Self.poolStart }
        return lock.withLock { st in
            if let existing = st.domainToIP[host] {
                return existing
            }
            if st.ring.count - st.ringHead >= Self.maxEntries {
                let evictedIP = st.ring[st.ringHead]
                st.ringHead += 1
                if st.ringHead >= 4096 && st.ringHead * 2 >= st.ring.count {
                    st.ring.removeFirst(st.ringHead)
                    st.ringHead = 0
                }
                if let evictedDomain = st.ipToDomain.removeValue(forKey: evictedIP) {
                    st.domainToIP.removeValue(forKey: evictedDomain)
                }
            }
            var candidate = st.nextIP
            var attempts = 0
            while st.ipToDomain[candidate] != nil && attempts < 65_536 {
                candidate = (candidate >= Self.poolEnd) ? Self.poolStart : (candidate + 1)
                attempts += 1
            }
            // Pool exhausted: evict the occupant cleanly rather than
            // overwriting ipToDomain and orphaning its forward entry.
            if let occupant = st.ipToDomain[candidate], occupant != host {
                st.domainToIP.removeValue(forKey: occupant)
            }
            st.nextIP = (candidate >= Self.poolEnd) ? Self.poolStart : (candidate + 1)
            st.domainToIP[host] = candidate
            st.ipToDomain[candidate] = host
            st.ring.append(candidate)
            scheduleSaveLocked(&st)
            return candidate
        }
    }

    public func lookupDomain(forIPv4 ip: UInt32) -> String? {
        guard Self.isFakeIP(ip) else { return nil }
        return lock.withLock { $0.ipToDomain[ip] }
    }

    private static func normalizeDomain(_ raw: String) -> String {
        let host = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard host.count <= 253,
              host.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7F }) else {
            return ""
        }
        return host
    }

    private static func matchPattern(host: String, pattern rawPattern: String) -> Bool {
        let pat = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !pat.isEmpty else { return false }
        if pat == "*" { return true }
        if pat.hasPrefix("+.") {
            let base = String(pat.dropFirst(2))
            return host == base || host.hasSuffix(".\(base)")
        }
        if pat.hasPrefix(".") {
            let base = String(pat.dropFirst())
            return host == base || host.hasSuffix(pat)
        }
        if !pat.contains("*") {
            return host == pat
        }
        // Segment-level wildcard matching supporting `*.foo.com`, `time.*.com`, `stun.*.*`, `*.stun.*.*`
        let hParts = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        let pParts = pat.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        if pParts.first == "*" && pParts.count == 2 {
            return hParts.count >= 2 && hParts.last == pParts[1]
        }
        guard hParts.count == pParts.count else { return false }
        for (hp, pp) in zip(hParts, pParts) {
            if pp == "*" { continue }
            if hp != pp { return false }
        }
        return true
    }
}
