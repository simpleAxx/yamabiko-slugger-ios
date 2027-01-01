// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation
import os

/// Built-in 29-site SNI chooser, blocked-SNI memory, server spare-port cache, and
/// per-`(kind, site, port)` flow-cut tracking (`Far` + `odd` guard band) matching
/// upstream `third_party/tsubasa/relay/sites.go` (`v314.03`, `CapElsewhere`).
public final class SiteChooser: @unchecked Sendable {
    public static let shared = SiteChooser()

    /// Official `AFK-in-RL/tsubasa 313.70` verified Akamai HTTP/3 + PQ site pool (`relay/sites.go:siteNames`).
    public static let siteNames: [String] = [
        "www.balenciaga.com", "www.beneteau.com", "www.bottegaveneta.com", "www.choicehotels.com",
        "www.concur.com", "www.dell.com", "www.etam.com", "www.frenchbee.com",
        "www.fullertonhotels.com", "www.hansgrohe.com", "www.hitachi-hightech.com", "www.intervalworld.com",
        "www.keurigdrpepper.com", "www.lacoste.com", "www.loewe.com", "www.maersk.com",
        "www.maxongroup.com", "www.moet.com", "www.parkhotelgroup.com", "www.repsol.com",
        "www.scalemates.com", "www.sephora.fr", "www.siriusxm.com", "www.statsperform.com",
        "www.swarovski.com", "www.trivago.com", "www.trivago.hk", "www.trivago.jp",
        "www.weatherford.com",
    ]

    public static let siteCutForSeconds: TimeInterval = 24 * 60 * 60
    public static let siteTries: Int = 3
    public static let siteKeptSeconds: TimeInterval = 5 * 60
    /// `relay/flows.go` constants for packet-capped firewall detection (v313.90+).
    public static let flowGoesOn: Int = 800
    public static let flowLeast: Int = 8
    public static let cutsBelieved: Int = 2
    public static let cutsKept: Int = 5

    /// Learned flow-cut rule for one `kind` (`Far`, v313.90): median cut size plus
    /// known-good (`on`) / known-cut (`off`) sites, keyed by `atPort(name, port)`
    /// since v314.03 (a cover SNI may pass on 443 yet be cut on other ports).
    public struct FarRecord: Equatable, Sendable {
        public var cuts: [Int] = []
        public var at: Date = .distantPast
        public var on: [String: Date] = [:]
        public var off: [String: Date] = [:]

        /// Median cut count and whether >= `cutsBelieved` cuts agree within a factor of 2 (`Far.count`).
        public func count() -> (packets: Int, isRule: Bool) {
            guard !cuts.isEmpty else { return (0, false) }
            let sorted = cuts.sorted()
            let n = sorted[(sorted.count - 1) / 2]
            var agree = 0
            for c in cuts where c < 2 * n && n < 2 * c {
                agree += 1
            }
            return (n, agree >= SiteChooser.cutsBelieved)
        }
    }

    /// Upstream `v314.03` (`relay/sites.go:atPort`): keys `Far.on`/`Far.off` by `(name, port)`.
    public static func atPort(_ name: String, port: UInt16) -> String {
        port == 0 ? name : "\(name):\(port)"
    }

    /// Upstream `v314.03` (`link/flow.go:Spends`): datagrams a flow with `credit` spends.
    public static func spends(_ credit: Int) -> Int {
        max((credit - max(credit / 5, 4)) / 2, 1)
    }

    /// Splits a comma- or whitespace-separated `look-name` list (`relay/sites.go:givenNames`).
    public static func givenNames(_ raw: String) -> [String] {
        Array(raw.prefix(4096)).split(whereSeparator: { $0 == "," || $0.isWhitespace })
            .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    /// Redacts user-supplied cover site names in logs (`Config.said`) so shared logs don't leak private SNIs.
    public static func said(site: String, given: String) -> String {
        let own = givenNames(given)
        if let idx = own.firstIndex(of: site) {
            return "site \(idx + 1) of those given"
        }
        return site
    }

    private struct HelloRecord {
        let to: String
        let name: String
        let at: Date
        var answered: Bool
    }

    private struct State {
        var cut: [String: Date] = [:]
        var ports: [String: [UInt16]] = [:]
        var far: [String: FarRecord] = [:]
        /// Upstream `v314.03` (`Sites.odd`): guard band keyed by `kind + atPort(name, port)`
        /// so a single early-cut exhausted port does not blacklist a working site for 24 hours.
        var odd: [String: Date] = [:]
        var doubt: String = ""
        var once: [String: Date] = [:]
        var hellos: [HelloRecord] = []
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())

    public init() {}

    /// Deterministic per-(PSK, server) site ordering matching Go `Sites.names`:
    /// `HMAC-SHA256(key: psk, msg: "site " + server + " " + name)` sorted lexicographically
    /// by raw unsigned bytes, with explicit `given` prepended first if non-empty.
    public func names(
        given: String,
        psk: Data,
        server: String,
        unanswered: Int = 0,
        now: Date = Date()
    ) -> [String] {
        let trimmed = given.trimmingCharacters(in: .whitespacesAndNewlines)
        let (cutSnapshot, doubtSnapshot) = lock.withLock { st -> ([String: Date], String) in
            st.cut = st.cut.filter { now.timeIntervalSince($0.value) <= Self.siteCutForSeconds }
            // Expiry + caps for the learned-state dictionaries (H17).
            st.odd = st.odd.filter { now.timeIntervalSince($0.value) <= Self.siteCutForSeconds }
            st.once = st.once.filter { now.timeIntervalSince($0.value) <= Self.siteCutForSeconds }
            st.hellos.removeAll { now.timeIntervalSince($0.at) > 3600 }
            if st.hellos.count > 256 { st.hellos.removeFirst(st.hellos.count - 256) }
            if st.ports.count > 64 {
                st.ports = Dictionary(uniqueKeysWithValues: Array(st.ports.prefix(64)))
            }
            if st.far.count > 64 {
                st.far = Dictionary(uniqueKeysWithValues: Array(st.far.prefix(64)))
            }
            return (st.cut, st.doubt)
        }
        let isOff: (String) -> Bool = { name in
            cutSnapshot[name] != nil || name == doubtSnapshot
        }
        if !trimmed.isEmpty && !isOff(trimmed) && unanswered < Self.siteTries {
            return [trimmed]
        }

        let key = SymmetricKey(data: psk)
        let ranked: [(name: String, digest: [UInt8])] = Self.siteNames.map { name in
            var mac = HMAC<SHA256>(key: key)
            mac.update(data: Data("site \(server) \(name)".utf8))
            return (name, Array(mac.finalize()))
        }
        var all = ranked.sorted { a, b in
            a.digest.lexicographicallyPrecedes(b.digest)
        }.map(\.name)

        if !trimmed.isEmpty {
            all.removeAll { $0 == trimmed }
            all.insert(trimmed, at: 0)
        }
        let active = all.filter { !isOff($0) }
        return active.isEmpty ? all : active
    }

    /// Selects the primary cover SNI for an initial handshake (honoring `Far`
    /// known-good `(site, port)` when `kind` is given, and `unanswered` retries).
    public func primarySite(
        given: String,
        psk: Data,
        server: String,
        unanswered: Int = 0,
        kind: String? = nil,
        port: UInt16 = 0,
        now: Date = Date()
    ) -> String {
        let list = names(given: given, psk: psk, server: server, unanswered: unanswered, now: now)
        guard !list.isEmpty else { return "www.dell.com" }
        if let kind, !kind.isEmpty {
            let f = far(kind: kind, now: now)
            let (_, isRule) = f.count()
            if isRule {
                if let working = list.first(where: { f.on[Self.atPort($0, port: port)] != nil || (port != 0 && f.on[$0] != nil) }) {
                    return working
                }
                if let fresh = list.first(where: { f.off[Self.atPort($0, port: port)] == nil && (port == 0 || f.off[$0] == nil) }) {
                    return fresh
                }
            }
        }
        if unanswered >= Self.siteTries && list.count > 1 {
            return list[(unanswered - Self.siteTries + 1) % list.count]
        }
        return list.first ?? "www.dell.com"
    }

    /// Selects the cover SNI for a specific path index, distributing across distinct sites
    /// when the peer announced `CapElsewhere` (bit 22), matching Go `Config.siteOf`.
    public func siteForPath(
        given: String,
        psk: Data,
        server: String,
        path: UInt8,
        peerAnnouncedElsewhere: Bool,
        attempt: Int = 0,
        kind: String? = nil,
        port: UInt16 = 0,
        now: Date = Date()
    ) -> String {
        let list = names(given: given, psk: psk, server: server, unanswered: attempt, now: now)
        guard !list.isEmpty else { return "www.dell.com" }
        if let kind, !kind.isEmpty {
            let f = far(kind: kind, now: now)
            let (_, isRule) = f.count()
            if isRule {
                let onList = list.filter { f.on[Self.atPort($0, port: port)] != nil || (port != 0 && f.on[$0] != nil) }
                if !onList.isEmpty {
                    let idx = peerAnnouncedElsewhere ? ((attempt + Int(path)) % onList.count) : 0
                    return onList[idx]
                }
                let freshList = list.filter { f.off[Self.atPort($0, port: port)] == nil && (port == 0 || f.off[$0] == nil) }
                if !freshList.isEmpty {
                    let idx = peerAnnouncedElsewhere ? ((attempt + Int(path)) % freshList.count) : 0
                    return freshList[idx]
                }
            }
        }
        let idx = peerAnnouncedElsewhere ? ((attempt + Int(path)) % list.count) : 0
        return list[idx]
    }

    /// Returns pruned `FarRecord` for `kind` (`Sites.far`).
    public func far(kind: String, now: Date = Date()) -> FarRecord {
        lock.withLock { st in
            var f = st.far[kind] ?? FarRecord()
            if now.timeIntervalSince(f.at) > Self.siteCutForSeconds {
                f.cuts.removeAll()
            }
            f.off = f.off.filter { now.timeIntervalSince($0.value) <= Self.siteCutForSeconds }
            return f
        }
    }

    /// Records that a flow of `kind` asking for `name` on `port` was cut after `packets`
    /// both-way datagrams (`Sites.cut`, v314.03): `atPort` keying plus the `odd` guard
    /// band, so one early-cut exhausted port does not blacklist a working site for 24h.
    public func noteFlowCut(kind: String, name: String, port: UInt16 = 0, packets: Int, begun: Date, fell: Date = Date()) {
        guard !kind.isEmpty, packets >= 0 else { return }
        lock.withLock { st in
            var f = st.far[kind] ?? FarRecord()
            if fell.timeIntervalSince(f.at) > Self.siteCutForSeconds {
                f.cuts.removeAll()
            }
            f.off = f.off.filter { fell.timeIntervalSince($0.value) <= Self.siteCutForSeconds }
            if f.at > begun { return }
            f.at = fell
            let (usual, isRule) = f.count()
            let early = isRule && packets < 2 * Self.spends(usual)
            let past = isRule && packets >= 2 * usual
            if packets > 0 && !past && (!early || name.isEmpty) {
                f.cuts.append(packets)
                if f.cuts.count > Self.cutsKept {
                    f.cuts.removeFirst(f.cuts.count - Self.cutsKept)
                }
            }
            let at = Self.atPort(name, port: port)
            let oddKey = kind + at
            let since = st.odd[oddKey]
            let isOn = f.on[at] != nil
            if name.isEmpty || packets >= Self.flowGoesOn || past {
                // Outside guard band or already carried enough — do not blame site.
            } else if since == nil && (early || isOn) {
                // First anomaly on an early-cut or known-good (site, port): one retry before blacklisting.
                if st.odd.count > 512 { st.odd.removeAll(keepingCapacity: true) }
                st.odd[oddKey] = fell
            } else {
                f.on.removeValue(forKey: at)
                if early, let since {
                    // Cool off only for as long as it has been misbehaving.
                    f.off[at] = fell.addingTimeInterval(fell.timeIntervalSince(since) - Self.siteCutForSeconds)
                } else {
                    f.off[at] = fell
                    st.odd.removeValue(forKey: oddKey)
                }
            }
            if st.far.count > 256 { st.far.removeAll(keepingCapacity: true) }
            st.far[kind] = f
        }
    }

    /// Records that a flow of `kind` asking for `name` on `port` went past where
    /// others were cut (`Sites.goesOn`, v314.03). Returns whether a cut rule is in force.
    @discardableResult
    public func noteFlowWentOn(kind: String, name: String, port: UInt16 = 0, now: Date = Date()) -> Bool {
        guard !kind.isEmpty, !name.isEmpty else { return false }
        return lock.withLock { st in
            var f = st.far[kind] ?? FarRecord()
            let (_, isRule) = f.count()
            if !isRule {
                f.cuts.removeAll()
            }
            let at = Self.atPort(name, port: port)
            f.on[at] = now
            f.off.removeValue(forKey: at)
            st.odd.removeValue(forKey: kind + at)
            if st.far.count > 256 { st.far.removeAll(keepingCapacity: true) }
            st.far[kind] = f
            return isRule
        }
    }

    public func noteHelloWent(to: String, name: String, now: Date = Date()) {
        lock.withLock { st in
            st.hellos.removeAll { now.timeIntervalSince($0.at) > Self.siteKeptSeconds }
            st.hellos.append(HelloRecord(to: to, name: name, at: now, answered: false))
        }
    }

    public func noteHelloAnswered(to: String, name: String) {
        lock.withLock { st in
            for i in stride(from: st.hellos.count - 1, through: 0, by: -1) {
                if st.hellos[i].to == to && st.hellos[i].name == name {
                    st.hellos[i].answered = true
                    return
                }
            }
        }
    }

    public func doubt(_ name: String) {
        lock.withLock { $0.doubt = name }
    }

    public func refuse(_ name: String, now: Date = Date()) {
        guard !name.isEmpty else { return }
        lock.withLock { st in
            st.cut[name] = now
            st.cut = st.cut.filter { now.timeIntervalSince($0.value) <= Self.siteCutForSeconds }
            if st.doubt == name { st.doubt = "" }
        }
    }

    public func cutNames(now: Date = Date()) -> [String: Date] {
        lock.withLock { st in
            st.cut = st.cut.filter { now.timeIntervalSince($0.value) <= Self.siteCutForSeconds }
            return st.cut
        }
    }

    public func keepSparePorts(server: String, ports: [UInt16]) {
        guard !ports.isEmpty else { return }
        lock.withLock { st in
            if st.ports.count > 256 {
                st.ports.removeAll(keepingCapacity: true)
            }
            st.ports[server] = ports
        }
    }

    /// Keeps ports told later behind `FieldPorts` (`CapElsewhere`, Go
    /// `portsOf` + `Client.learnPorts`): the list is the server's own ports,
    /// a `0` separator, then spare ports. Both kinds are dialable places, so
    /// store every non-zero port once, in told order, for handshake retries.
    public func keepFieldPorts(server: String, ports: [UInt16]) {
        var seen = Set<UInt16>()
        let kept = ports.filter { $0 != 0 && seen.insert($0).inserted }
        keepSparePorts(server: server, ports: kept)
    }

    public func sparePorts(server: String) -> [UInt16] {
        lock.withLock { $0.ports[server] ?? [] }
    }

    public func resetForTesting() {
        lock.withLock { $0 = State() }
    }
}
