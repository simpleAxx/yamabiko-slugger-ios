// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation
import os

/// Built-in 16-site SNI chooser, blocked-SNI memory, and server spare-port cache
/// matching upstream `third_party/tsubasa/relay/sites.go` (`v313.33`, `CapElsewhere`).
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

    private struct HelloRecord {
        let to: String
        let name: String
        let at: Date
        var answered: Bool
    }

    private struct State {
        var cut: [String: Date] = [:]
        var ports: [String: [UInt16]] = [:]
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

    /// Selects the primary cover SNI for an initial handshake (respecting `unanswered` retries).
    public func primarySite(
        given: String,
        psk: Data,
        server: String,
        unanswered: Int = 0,
        now: Date = Date()
    ) -> String {
        let list = names(given: given, psk: psk, server: server, unanswered: unanswered, now: now)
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
        now: Date = Date()
    ) -> String {
        let list = names(given: given, psk: psk, server: server, unanswered: attempt, now: now)
        guard !list.isEmpty else { return "www.dell.com" }
        let idx = peerAnnouncedElsewhere ? ((attempt + Int(path)) % list.count) : 0
        return list[idx]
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
