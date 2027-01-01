// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation

// MARK: - Map Digest, Entries, Actions & Snapshots (`mesh/{map,order,invite,guest,inside,ask}.go`)

public struct MeshDigest: Hashable, Sendable, CustomStringConvertible {
    public static let size = 8
    public static let zero = MeshDigest(unchecked: Data(repeating: 0, count: 8))

    public let raw: Data

    public init?(data: Data) {
        guard data.count == Self.size else { return nil }
        self.raw = Data(data)
    }

    fileprivate init(unchecked data: Data) {
        self.raw = data
    }

    public var hexString: String {
        raw.map { String(format: "%02x", $0) }.joined()
    }

    public var description: String { hexString }
}

public enum MeshAccessKind: UInt8, Sendable {
    case itsOwn    = 0 // local port (`:port`)
    case behindIt  = 1 // subnet behind node (`Behind`)
    case outOfIt   = 2 // internet egress (`Exit`)
    case itsKeeper = 3 // remote control (`tsubasa:`)
}

public struct MeshNode: Equatable, Sendable {
    public let id: MeshID
    public let cert: MeshCert
    public let said: MeshRecord
    public let inside: MeshIP?

    public init(id: MeshID, cert: MeshCert, said: MeshRecord, inside: MeshIP?) {
        self.id = id
        self.cert = cert
        self.said = said
        self.inside = inside
    }
}

public struct MeshOutMessage: Equatable, Sendable {
    public let to: MeshID
    public let msgs: Data

    public init(to: MeshID, msgs: Data) {
        self.to = to
        self.msgs = msgs
    }
}

public struct MeshGiven: Codable, Equatable, Hashable, Sendable {
    public var of: String
    public var what: String

    public init(of: String, what: String) {
        self.of = of
        self.what = what
    }
}

public struct MeshMachineRef: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var id: String
    public var name: String

    public init(id: String, name: String) {
        self.id = id
        self.name = name
    }
}

public struct MeshAsk: Codable, Equatable, Sendable {
    public var `do`: String
    public var who: String
    public var name: String
    public var can: String
    public var behind: [String]?
    public var at: [String]?
    public var only: [MeshGiven]?
    public var stay: [String]
    public var key: String

    public init(
        do action: String,
        who: String = "",
        name: String = "",
        can: String = "",
        behind: [String]? = nil,
        at: [String]? = nil,
        only: [MeshGiven]? = nil,
        stay: [String] = [],
        key: String = ""
    ) {
        self.`do` = action
        self.who = who
        self.name = name
        self.can = can
        self.behind = behind
        self.at = at
        self.only = only
        self.stay = stay
        self.key = key
    }
}

public struct MeshAnswer: Codable, Equatable, Sendable {
    public var line: String?
    public var with: [MeshMachineRef]?

    public init(line: String? = nil, with: [MeshMachineRef]? = nil) {
        self.line = line
        self.with = with
    }
}

// MARK: - Pure Deterministic CRDT Mesh Map (`mesh.Map`)

/// Pure state machine (zero sockets, zero internal clocks) matching `third_party/tsubasa/mesh/` bit-for-bit.
/// Not internally locked; callers synchronize access externally.
public final class MeshMap {
    public static let maxPast = 64
    public static let sayWhoSeconds: TimeInterval = 1.0
    public static let sayHowSeconds: TimeInterval = 30.0
    public static let rttUnknownSeconds: TimeInterval = 0.200
    public static let leastWaitSeconds: TimeInterval = 0.050
    public static let mostWaitSeconds: TimeInterval = 60.0
    public static let inviteSecretLen = 16
    public static let inviteCalls = 3
    public static let guestRelays = 2
    public static let outForSeconds: TimeInterval = 60.0 * 24.0 * 3600.0
    public static let outMost = 100
    public static let lineLen = 24 // 8 + 8 + 4 + 4

    struct Said: Equatable {
        var raw: Data?
        var n: UInt32 = 0
        var check: UInt32 = 0

        static let empty = Said(raw: nil, n: 0, check: 0)

        static func hashed(_ raw: Data, n: UInt32) -> Said {
            let h = Array(SHA256.hash(data: raw))
            let chk = (UInt32(h[0]) << 24) | (UInt32(h[1]) << 16) | (UInt32(h[2]) << 8) | UInt32(h[3])
            return Said(raw: Data(raw), n: n, check: chk)
        }

        func after(_ other: Said) -> Bool {
            if n != other.n { return n > other.n }
            return check > other.check
        }

        func isSame(_ other: Said) -> Bool {
            n == other.n && check == other.check
        }
    }

    struct Word {
        var said: Said
        var cert: MeshCert
    }

    struct Entry: Hashable, Comparable {
        let of: MeshID
        let by: MeshID

        static let zero = Entry(of: .zero, by: .zero)
        static let maxRecord = Entry(of: .ofRecord, by: .ofRecord)

        static func < (lhs: Entry, rhs: Entry) -> Bool {
            if lhs.of != rhs.of { return lhs.of < rhs.of }
            return lhs.by < rhs.by
        }
    }

    struct ChangeRecord {
        let was: MeshDigest
        let what: Entry
    }

    final class NodeState {
        let id: MeshID
        var by: [MeshID: Word] = [:]
        var cert: MeshCert
        var isIn: Bool = false
        var hint: Bool = false
        var rec: MeshRecord = MeshRecord()
        var recRaw: Said = .empty
        var shared: Data?

        init(id: MeshID, cert: MeshCert? = nil) {
            self.id = id
            if let cert {
                self.cert = cert
            } else {
                let zeroPub = try! MeshPublic(sign: Data(repeating: 0, count: 32), agree: Data(repeating: 0, count: 32))
                self.cert = MeshCert(key: zeroPub, name: id.hexString)
            }
        }

        func shallowClone() -> NodeState {
            let c = NodeState(id: id, cert: cert)
            c.by = by
            c.isIn = isIn
            c.hint = hint
            c.rec = rec
            c.recRaw = recRaw
            c.shared = shared
            return c
        }

        var isGuest: Bool {
            isIn && cert.can.subtracting(.invited).isEmpty
        }

        func reached() -> MeshAddrPort? {
            if let first = cert.at.first { return first }
            var best: MeshAddrPort?
            for p in rec.at where !p.seen && !p.near {
                if best == nil || p.addr.ip.isIPv4 {
                    best = p.addr
                }
            }
            return best
        }
    }

    final class Neighbour {
        var link: MeshLink
        var have: MeshDigest = .zero
        var told: Bool = false
        var owes: Set<Entry> = []
        var shows: [Entry: Bool] = [:]
        var due: Date?
        var tries: Int = 0

        init(link: MeshLink) {
            self.link = link
        }

        var rttSeconds: TimeInterval {
            link.rttNs > 0 ? TimeInterval(link.rttNs) / 1_000_000_000.0 : MeshMap.rttUnknownSeconds
        }

        func wait(now: Date) {
            let base = max(2.0 * rttSeconds, MeshMap.leastWaitSeconds)
            let shift = min(max(tries - 4, 0), 10)
            let dur = min(base * Double(1 << shift), MeshMap.mostWaitSeconds)
            due = now.addingTimeInterval(dur)
            tries += 1
        }
    }

    struct DoorState {
        let key: MeshKey
        let rank: UInt32
    }

    struct InsideIndex {
        var of: [MeshID: MeshIP] = [:]
        var isBy: [MeshIP: MeshID] = [:]
    }

    public let network: MeshNetwork
    public let key: MeshKey
    public let selfID: MeshID

    var nodes: [MeshID: NodeState] = [:]
    private var sum: MeshDigest = .zero
    private var past: [ChangeRecord] = []
    private var near: [MeshID: Neighbour] = [:]
    private var places: InsideIndex?
    private var takenCallback: ((MeshIP, MeshID) -> Bool)?
    var door: DoorState?
    private var findsEnabled: Bool = false

    private var atPlaces: [MeshPlace] = []
    private var wantsIDs: [MeshID] = []
    private var runsText: String = ""
    private var lastSaid: MeshRecord = MeshRecord()
    private var spoke: Bool = false
    private var over: Bool = false
    private var saidAt: Date = Date(timeIntervalSince1970: 0)
    private var sayAt: Date?
    private var clock: Date = Date(timeIntervalSince1970: 0)
    private var signedCount: Int = 0

    init(network: MeshNetwork, key: MeshKey) {
        self.network = network
        self.key = key
        self.selfID = key.id
    }

    public static func create(network: MeshNetwork, key: MeshKey, certs: [Data], now: Date = Date(timeIntervalSince1970: 0)) throws -> MeshMap {
        let m = MeshMap(network: network, key: key)
        try m.load(messages: certs, now: now)
        guard let me = m.nodes[m.selfID], me.isIn, !me.cert.can.contains(.invited) else {
            throw MeshError.noSelfCert
        }
        return m
    }

    public var digest: MeshDigest { sum }
    public var signed: Int { signedCount }
    public var isIn: Bool { door == nil }
    public var asID: MeshID { door?.key.id ?? selfID }

    public func setFinds(_ enabled: Bool) { findsEnabled = enabled }
    public func setTaken(_ fn: ((MeshIP, MeshID) -> Bool)?) {
        takenCallback = fn
        places = nil
    }

    private func tick(_ now: Date) {
        // The map clock never goes backward: following a wall-clock
        // rollback resurrected expired invitations and un-ended guests
        // in shown/digestFor. Runtime callers pass monotonic-anchored
        // time (MeshClock), so a forward jump here is real elapsed
        // time, not an NTP step.
        if now > clock {
            clock = now
        }
    }

    // MARK: - Loading & Settlement (order.go)

    @discardableResult
    func load(messages: [Data], now: Date) throws -> Bool {
        var anyAdded = false
        var lastErr: Error?
        var i = 0
        var more = true
        while more && i <= messages.count {
            more = false
            lastErr = nil
            for raw in messages {
                do {
                    let isNew = try add(raw, now: now)
                    if isNew {
                        more = true
                        anyAdded = true
                    }
                } catch {
                    lastErr = error
                }
            }
            i += 1
        }
        if let lastErr, !anyAdded && !messages.isEmpty {
            throw lastErr
        }
        return anyAdded
    }

    func settle() {
        var all: [Word] = []
        for n in nodes.values {
            n.isIn = false
            all.append(contentsOf: n.by.values)
        }
        all.sort { a, b in
            if a.cert.rank != b.cert.rank { return a.cert.rank < b.cert.rank }
            let x = a.cert.key.id
            let y = b.cert.key.id
            if x != y { return x < y }
            return a.cert.by < b.cert.by
        }

        struct Signer {
            let rank: UInt32
            let can: MeshRights
        }

        var signers: [MeshID: Signer] = [.zero: Signer(rank: 0, can: .allOwner)]
        var usedNames = Set<String>()
        var invites: [NodeState] = []
        var brought: [MeshID: Word] = [:]

        func ofNode(_ w: Word) -> NodeState? {
            nodes[w.cert.key.id]
        }

        func stand(_ n: NodeState, holds: Word, cert inCert: MeshCert) {
            var c = inCert
            if c.can.intersection([.revoked, .invited]).isEmpty {
                if let own = n.by[n.id], own.said.after(holds.said) {
                    c.name = own.cert.name
                    c.at = own.cert.at
                }
                let baseName = c.name
                var suffixIdx = 2
                while usedNames.contains(c.name) {
                    let end = "-\(suffixIdx)"
                    let maxBase = max(0, 63 - end.utf8.count)
                    c.name = String(baseName.prefix(maxBase)) + end
                    suffixIdx += 1
                }
                usedNames.insert(c.name)
            }
            if !c.can.contains(.revoked) {
                if c.can.contains(.invited) {
                    invites.append(n)
                } else if c.can.contains(.admit) {
                    signers[n.id] = Signer(rank: c.rank, can: c.can)
                }
            }
            n.cert = c
            n.isIn = true
        }

        func counts(_ w: Word, rank: UInt32) -> Bool {
            guard let s = signers[w.cert.by] else { return false }
            return s.rank < min(rank, w.cert.rank)
        }

        var more = true
        while more {
            for w in all {
                guard let n = ofNode(w) else { continue }
                let rank = w.cert.rank
                if n.isIn || !counts(w, rank: rank) { continue }
                var last: Word?
                for cand in n.by.values {
                    if counts(cand, rank: rank) {
                        if let cur = last {
                            if cand.said.after(cur.said) { last = cand }
                        } else if cand.said.after(.empty) {
                            last = cand
                        }
                    }
                }
                guard let chosen = last, let s = signers[chosen.cert.by] else { continue }
                var c = chosen.cert
                c.rank = rank
                let allowedBits = s.can.union([.relay, .exit, .invited, .revoked])
                c.can = c.can.intersection(allowedBits)
                c.only = c.only.filter { g in
                    s.can.contains(.open) && (g.what != meshAnywhere || s.can.contains(.leave))
                }
                stand(n, holds: chosen, cert: c)
            }
            more = false
            for inv in invites {
                if brought[inv.id] != nil { continue }
                var first: Word?
                for w in all {
                    guard w.cert.by == inv.id,
                          w.cert.can.intersection([.revoked, .invited]).isEmpty,
                          inv.cert.rank < w.cert.rank,
                          let target = ofNode(w),
                          (!target.isIn || inv.cert.rank < target.cert.rank) else {
                        continue
                    }
                    if let cur = first {
                        if cur.said.after(w.said) { first = w }
                    } else {
                        first = w
                    }
                }
                if let f = first {
                    brought[inv.id] = f
                    if let target = ofNode(f), !target.isIn {
                        var c = f.cert
                        c.can = c.can.intersection(inv.cert.can.subtracting(.invited))
                        c.only = inv.cert.only
                        stand(target, holds: f, cert: c)
                        more = true
                        break
                    }
                } else {
                    brought[inv.id] = Word(said: .empty, cert: inv.cert)
                }
            }
        }

        for (id, n) in nodes {
            var keptBy: [MeshID: Word] = [:]
            for (by, w) in n.by {
                let invWord = brought[by]
                let invitedMatch = invWord != nil && invWord!.said.raw != nil && invWord!.said.isSame(w.said)
                let isOwn = (by == id) && n.cert.can.intersection([.revoked, .invited]).isEmpty
                let drop = (!n.isIn && id != selfID) || (n.isIn && !counts(w, rank: n.cert.rank) && !invitedMatch && !isOwn)
                if !drop {
                    keptBy[by] = w
                }
            }
            n.by = keptBy
            if n.isIn {
                n.hint = false
            } else if n.hint {
                // keep hint
            } else if id == selfID {
                n.cert.can = []
            } else {
                n.cert.can = .revoked
            }
            if !n.isIn || !n.cert.can.intersection([.revoked, .invited]).isEmpty {
                n.rec = MeshRecord()
                n.recRaw = .empty
            }
        }
        places = nil
    }

    private func cloneForTry() -> MeshMap {
        let c = MeshMap(network: network, key: key)
        for (id, n) in nodes {
            c.nodes[id] = n.shallowClone()
        }
        return c
    }

    private func better(entry e: Entry, _ a: Said, _ b: Said) -> Bool {
        if let signer = nodes[e.by], signer.cert.can.contains(.invited), a.raw != nil, b.n != 0 {
            return b.after(a)
        }
        return a.after(b)
    }

    private func signerKey(for c: MeshCert) -> Data? {
        if c.by == .zero { return network.owner }
        guard let n = nodes[c.by], n.isIn, !n.cert.can.contains(.revoked) else { return nil }
        let isOwn = (c.by == c.key.id) && !n.cert.can.contains(.invited)
        if isOwn || (!n.cert.can.intersection([.admit, .invited]).isEmpty && n.cert.rank < c.rank) {
            return n.cert.key.sign
        }
        return nil
    }

    // MARK: - Certificate Changes, Revocation & Invitations

    public func change(_ certIn: MeshCert, as owner: MeshOwner? = nil, now: Date = Date()) throws {
        var c = certIn
        // Validate grants on every direct change() path, not only when
        // doAsk happens to pass `only`: an illegal-format or
        // guest-target grant written here would otherwise settle.
        // Own-cert changes strip `only` in prepareSign, so skip those.
        if c.key.id != selfID && !c.only.isEmpty {
            try validateGrants(c, as: owner)
        }
        let signKey = try prepareSign(&c, as: owner, now: now)
        let raw = try c.sign(net: network, signingKey: signKey)
        let added = try add(raw, now: now)
        if !added {
            throw MeshError.staleWord(c.name)
        }
    }

    private func prepareSign(_ c: inout MeshCert, as owner: MeshOwner?, now: Date) throws -> Curve25519.Signing.PrivateKey {
        guard let me = nodes[selfID] else { throw MeshError.cannotAdmit }
        let targetID = c.key.id
        var signerRank = me.cert.rank
        var signerCan = me.cert.can
        var signingKey = key.signingKey
        c.by = selfID
        if let owner {
            guard owner.network.owner == network.owner else { throw MeshError.wrongOwnerKey }
            signerRank = 0
            signerCan = .allOwner
            signingKey = owner.signingKey
            c.by = .zero
        }
        let isOwn = (owner == nil && targetID == selfID)
        if isOwn && (c.can != me.cert.can || c.behind != me.cert.behind || c.only != me.cert.only) {
            throw MeshError.selfCannotElevate
        }
        if (owner == nil && !me.isIn) || (!isOwn && !signerCan.contains(.admit)) {
            throw MeshError.cannotAdmit
        }
        // Serial is epoch seconds, floored at the map clock (a rolled-
        // back wall clock must not mint already-expired invitations)
        // and clamped to UInt32 (a far-future clock must not trap).
        c.serial = MeshSerial.clamped(max(now, clock))
        if let existing = nodes[targetID], existing.isIn {
            c.rank = existing.cert.rank
            if c.rank <= signerRank && !isOwn {
                throw MeshError.higherOrEqualRank(existing.cert.name)
            }
            for w in existing.by.values {
                if w.said.n >= UInt32.max - 1 {
                    throw MeshError.staleWord(existing.cert.name)
                }
                c.serial = max(c.serial, w.said.n + 1)
            }
        } else {
            var maxRank: UInt32 = 0
            for n in nodes.values {
                maxRank = max(maxRank, n.cert.rank &+ 1)
            }
            c.rank = max(1, maxRank)
        }
        if isOwn {
            c = MeshCert(rank: 0, serial: c.serial, can: [], key: c.key, by: selfID, name: c.name, behind: [], at: c.at, only: [])
        }
        return signingKey
    }

    private func validateGrants(_ c: MeshCert, as owner: MeshOwner?) throws {
        guard let me = nodes[selfID] else { throw MeshError.cannotGrant }
        for g in c.only {
            try MeshGrant.validateWhat(g.what)
            let reqRight: MeshRights = (g.what == meshAnywhere) ? .leave : .open
            guard let target = nodes[g.of],
                  target.isIn,
                  !target.isGuest,
                  target.cert.can.intersection([.invited, .revoked]).isEmpty else {
                throw MeshError.noMachine(g.of.hexString)
            }
            if g.what == meshAnywhere && !target.cert.can.contains(.exit) {
                throw MeshError.notExit(target.cert.name)
            }
            if owner == nil && !me.cert.can.contains(reqRight) {
                throw MeshError.cannotGrant
            }
            let stripped = g.what.hasPrefix("udp:") ? String(g.what.dropFirst(4)) : g.what
            if let ap = MeshAddrPort.parse(stripped) {
                if !target.cert.behind.contains(where: { $0.contains(ap.ip) }) {
                    throw MeshError.notBehind(ap.ip.description, target.cert.name)
                }
            }
        }
    }

    public func with(_ id: MeshID) -> [MeshNode] {
        along(id).filter { !$0.cert.can.contains(.invited) }
    }

    private func along(_ id: MeshID) -> [MeshNode] {
        let without = cloneForTry()
        for n in without.nodes.values {
            n.by.removeValue(forKey: id)
        }
        without.settle()
        return filterNodes { n in
            n.isIn && n.id != id && !n.cert.can.contains(.revoked) && !(without.nodes[n.id]?.isIn ?? false)
        }
    }

    public func putOut(_ id: MeshID, stay: [MeshID] = [], as owner: MeshOwner? = nil, now: Date = Date()) throws {
        guard let target = nodes[id], target.isIn else {
            throw MeshError.noMachine(id.hexString)
        }
        var outCert = MeshCert(can: .revoked, key: target.cert.key, name: target.cert.name)
        _ = try prepareSign(&outCert, as: owner, now: now)
        let staySet = Set(stay)
        let dependents = along(id).sorted { $0.cert.rank > $1.cert.rank }
        var certs: [MeshCert] = []
        for x in dependents {
            if staySet.contains(x.id) {
                certs.append(x.cert)
            } else {
                certs.append(MeshCert(
                    can: MeshRights.revoked.union(x.cert.can.intersection(.invited)),
                    key: x.cert.key,
                    name: x.cert.name
                ))
            }
        }
        certs.append(outCert)
        // Two-phase: prepare + sign + pre-validate every change before
        // applying any, so a failure midway cannot leave a half-revoked
        // subtree (dependents out, target still in, or vice versa).
        var raws: [Data] = []
        for var c in certs {
            if c.key.id != selfID && !c.only.isEmpty {
                try validateGrants(c, as: owner)
            }
            let signKey = try prepareSign(&c, as: owner, now: now)
            let raw = try c.sign(net: network, signingKey: signKey)
            // Pre-check add() acceptance: signer known and serial newer
            // than the word it replaces.
            guard signerKey(for: c) != nil else {
                throw MeshError.cannotAdmit
            }
            if let cur = nodes[c.key.id]?.by[c.by]?.said,
               !better(entry: Entry(of: c.key.id, by: c.by), .hashed(raw, n: c.serial), cur) {
                throw MeshError.staleWord(c.name)
            }
            raws.append(raw)
        }
        for raw in raws {
            let added = try add(raw, now: now)
            if !added {
                throw MeshError.staleWord(target.cert.name)
            }
        }
    }

    // MARK: - Invitations & Guest Shares (`invite.go`, `guest.go`)

    public static func invitationKey(secret: Data) throws -> MeshKey {
        var msg = Data("tsubasa invitation 1|".utf8)
        msg.append(secret)
        let sum = Data(SHA256.hash(data: msg))
        return try MeshKey(seed: sum)
    }

    public func ended(_ id: MeshID, now: Date) -> Bool {
        guard let inv = nodes[id], inv.cert.can.contains(.invited) else { return false }
        if inv.cert.can.contains(.revoked) { return true }
        for n in nodes.values {
            if n.by[id] != nil && (n.recRaw.raw != nil || n.cert.can.contains(.revoked)) {
                return true
            }
        }
        return now > inv.cert.until
    }

    public func invite(
        can: MeshRights,
        only: [MeshGrant] = [],
        at: [MeshAddrPort] = [],
        as owner: MeshOwner? = nil,
        now: Date = Date()
    ) throws -> String {
        // Bound live invitations: each is a cert in every map/list
        // exchange until it ends and is tidied.
        if goodInvitationsCount(now: now) >= 32 {
            throw MeshError.invalidAsk("too many invitations are outstanding")
        }
        if !at.isEmpty && owner != nil {
            throw MeshError.invalidAsk("a machine is called by the one that signs its invitation, and not by the network's key")
        }
        if can.isEmpty && (only.isEmpty || !at.isEmpty) {
            throw MeshError.invalidAsk("a guest is given something, and calls by itself")
        }
        let dummyPub = try! MeshPublic(sign: Data(repeating: 0, count: 32), agree: Data(repeating: 0, count: 32))
        var invCert = MeshCert(can: can.union(.invited), key: dummyPub, name: "invitation", at: at, only: only)
        try validateGrants(invCert, as: owner)

        var secretBytes = [UInt8](repeating: 0, count: Self.inviteSecretLen)
        let rc = SecRandomCopyBytes(kSecRandomDefault, secretBytes.count, &secretBytes)
        precondition(rc == errSecSuccess, "SecRandomCopyBytes failed")
        let secret = Data(secretBytes)
        let invKey = try Self.invitationKey(secret: secret)

        var calls = Data()
        var count = 0
        func appendCall(_ n: NodeState, _ addr: MeshAddrPort?) {
            calls.append(n.id.raw)
            calls.append(n.cert.key.agree)
            count += 1
            if let addr {
                MeshWireWriter.appendAddr(&calls, addr.ip)
                MeshWireWriter.appendBE16(&calls, addr.port)
            } else {
                calls.append(0)
            }
        }

        if !at.isEmpty, let me = nodes[selfID] {
            appendCall(me, nil)
        }
        let invTempNode = NodeState(id: invKey.id, cert: invCert)
        invTempNode.isIn = true

        for nearFlag in [true, false] {
            for n in sortedNodes() {
                if count >= Self.inviteCalls { break }
                guard let a = n.reached() else { continue }
                let isNear = (n.id == selfID) || (near[n.id] != nil)
                if nearFlag == isNear
                    && n.cert.can.intersection([.revoked, .invited]).isEmpty
                    && deal(invTempNode, n) {
                    appendCall(n, a)
                }
            }
        }
        if count == 0 && findsEnabled {
            for n in sortedNodes() {
                if count >= Self.inviteCalls { break }
                let grantedOnN = only.contains { $0.of == n.id }
                if (!can.isEmpty && n.id == selfID) || (can.isEmpty && grantedOnN) {
                    appendCall(n, nil)
                }
            }
        }
        if count == 0 {
            throw MeshError.nobodyReachable
        }

        invCert.key = invKey.publicKey
        try change(invCert, as: owner, now: now)
        let invRank = nodes[invKey.id]?.cert.rank ?? 1

        var payload = Data()
        payload.append(network.owner)
        payload.append(secret)
        MeshWireWriter.appendBE32(&payload, invRank)
        payload.append(calls)
        let prefix = can.isEmpty ? MeshText.shareLine : MeshText.inviteLine
        return MeshText.encodeLine(prefix: prefix, data: payload)
    }

    public static func invited(line: String, key: MeshKey) throws -> MeshMap {
        let prefix = MeshText.isShare(line) ? MeshText.shareLine : MeshText.inviteLine
        let raw = try MeshText.decodeLine(prefix: prefix, text: line)
        var r = MeshWireReader(raw)
        let ownerPub = r.take(32)
        let secret = r.take(inviteSecretLen)
        let invRank = r.u32()
        guard !r.bad, let net = try? MeshNetwork(owner: ownerPub), let invKey = try? invitationKey(secret: secret) else {
            throw MeshError.invitationInvalid
        }
        let m = MeshMap(network: net, key: key)
        m.door = DoorState(key: invKey, rank: invRank)
        while r.remaining > 0 {
            let idData = r.take(8)
            let agreeData = r.take(32)
            guard !r.bad, let nid = MeshID(data: idData) else { throw MeshError.invitationInvalid }
            let pub = try MeshPublic(sign: Data(repeating: 0, count: 32), agree: agreeData)
            var atList: [MeshAddrPort] = []
            if r.remaining > 0 && r.bytes[r.offset] == 0 {
                _ = r.u8()
            } else {
                guard let ip = r.addr() else { throw MeshError.invitationInvalid }
                let port = r.u16()
                atList = [MeshAddrPort(ip: ip, port: port)]
            }
            if r.bad { throw MeshError.invitationInvalid }
            let n = NodeState(id: nid, cert: MeshCert(key: pub, name: nid.hexString, at: atList))
            n.hint = true
            if let existing = m.nodes[nid], !existing.cert.at.isEmpty {
                // keep existing reachable hint
            } else {
                m.nodes[nid] = n
            }
        }
        return m
    }

    public func cameBy(_ line: String) -> Bool {
        guard let inv = try? Self.invited(line: line, key: key), let invDoor = inv.door else { return false }
        guard let me = nodes[selfID] else { return false }
        if me.by[invDoor.key.id] != nil { return true }
        return door?.key.publicKey == invDoor.key.publicKey
    }

    func arrive(name: String, now: Date) throws {
        guard let d = door else { return }
        let c = MeshCert(
            rank: d.rank == UInt32.max ? UInt32.max : d.rank + 1,
            serial: MeshSerial.clamped(max(now, clock)),
            can: MeshRights.own.union(.serves),
            key: key.publicKey,
            by: d.key.id,
            name: name
        )
        let raw = try c.sign(net: network, signingKey: d.key.signingKey)
        let me = NodeState(id: selfID, cert: c)
        me.by[c.by] = Word(said: .hashed(raw, n: c.serial), cert: c)
        nodes[selfID] = me
        settle()
        sum = computeDigest(shown: { _ in true })
    }

    private func enter(now: Date) {
        guard let d = door, let me = nodes[selfID], me.isIn else { return }
        var known = (me.cert.by != d.key.id)
        for n in near.values {
            if n.told && n.have == digestFor(n.link.to) {
                known = true
                break
            }
        }
        if known {
            door = nil
            for n in nodes.values {
                n.shared = nil
            }
            weigh(now: now)
        }
    }

    private func tidy(now: Date) {
        guard let me = nodes[selfID], me.isIn, me.cert.can.contains(.admit) else { return }
        let isFirstAdmit = !nodes.values.contains { n in
            n.cert.can.intersection([.admit, .invited, .revoked]) == .admit && n.cert.rank < me.cert.rank
        }
        for inv in sortedNodes() {
            guard inv.cert.can.intersection([.invited, .revoked]) == .invited,
                  inv.cert.rank > me.cert.rank,
                  inv.cert.by == selfID || (isFirstAdmit && inv.cert.by == .zero) else {
                continue
            }
            for n in sortedNodes() {
                if n.by[selfID] == nil, let w = n.by[inv.id], n.isIn, n.cert.by == inv.id {
                    var c = n.cert
                    c.can = w.cert.can.intersection(inv.cert.can.subtracting(.invited))
                    if c.at.isEmpty { c.at = inv.cert.at }
                    try? change(c, as: nil, now: now)
                }
            }
            // Guard against settle()/tidy() re-revocation storms: if this node (or any
            // signer already recorded on the invitation) has signed a revocation cert,
            // do not re-sign it on every tick even when an owner-signed cert stays active.
            let alreadyRevoked = (inv.by[selfID]?.cert.can.contains(.revoked) == true)
                || inv.by.values.contains(where: { $0.cert.can.contains(.revoked) })
            if ended(inv.id, now: now), !alreadyRevoked {
                let rev = MeshCert(can: [.invited, .revoked], key: inv.cert.key, name: inv.cert.name)
                try? change(rev, as: nil, now: now)
            }
        }
    }

    public func isLate(now: Date) -> Bool {
        guard let d = door else { return false }
        if let me = nodes[selfID], me.isIn { return false }
        guard let inv = nodes[d.key.id], inv.isIn else { return false }
        return inv.cert.can.contains(.revoked) || now > inv.cert.until
    }

    // MARK: - Guest Scoping (`guest.go`)

    func deal(_ a: NodeState, _ b: NodeState) -> Bool {
        if a.isGuest && b.isGuest { return false }
        if a.isGuest { return calls(guest: a, target: b) }
        if b.isGuest { return calls(guest: b, target: a) }
        return true
    }

    private func calls(guest: NodeState, target: NodeState) -> Bool {
        if guest.cert.only.contains(where: { $0.of == target.id }) { return true }
        func isRelay(_ n: NodeState) -> Bool {
            n.isIn && n.cert.can.intersection([.relay, .invited, .revoked]) == .relay
                && (guest.id == selfID || n.reached() != nil)
        }
        guard isRelay(target) else { return false }
        if guest.id == selfID { return true }
        var rankBefore = 0
        for x in nodes.values where isRelay(x) {
            if x.cert.rank < target.cert.rank || (x.cert.rank == target.cert.rank && x.id < target.id) {
                rankBefore += 1
            }
        }
        return rankBefore < Self.guestRelays
    }

    public func deal(a: MeshID, b: MeshID) -> Bool {
        guard let x = nodes[a], let y = nodes[b] else { return false }
        return deal(x, y)
    }

    private func whole(_ n: NodeState?) -> Bool {
        guard let n else { return false }
        return !n.isGuest && !n.cert.can.contains(.revoked) && !ended(n.id, now: clock)
    }

    private var isMember: Bool {
        door == nil && whole(nodes[selfID])
    }

    func shown(to peerID: MeshID) -> (Entry) -> Bool {
        if let me = nodes[selfID], (!whole(me) || isLate(now: clock)) {
            let nb = near[peerID]
            return { [selfID] e in
                if me.isIn && e.of == selfID && (e.by == .ofRecord || e.by == selfID || e.by == me.cert.by) {
                    return true
                }
                return nb?.shows[e] ?? false
            }
        }
        guard let g = nodes[peerID], !whole(g) else {
            return { _ in true }
        }
        var withSays: [MeshID: Bool] = [:]
        func addNode(_ id: MeshID, says: Bool) {
            guard let n = nodes[id] else { return }
            let existed = withSays[id] != nil
            withSays[id] = (withSays[id] ?? false) || says
            if !existed {
                for by in n.by.keys {
                    addNode(by, says: false)
                }
            }
        }
        addNode(g.id, says: true)
        let over = ended(g.id, now: clock)
        for (id, n) in nodes {
            let broughtByG = (n.by[g.id] != nil)
            let guestReach = g.isGuest && !over && n.isIn
                && n.cert.can.intersection([.invited, .revoked]).isEmpty
                && n !== g && deal(g, n)
            if (broughtByG && (!over || n.cert.can.contains(.revoked))) || guestReach {
                addNode(id, says: true)
            }
        }
        return { e in
            guard let says = withSays[e.of] else { return false }
            return says || e.by != .ofRecord
        }
    }

    public func digestFor(_ peerID: MeshID) -> MeshDigest {
        if whole(nodes[selfID]) && whole(nodes[peerID]) && !isLate(now: clock) {
            return sum
        }
        return computeDigest(shown: shown(to: peerID))
    }

    // MARK: - Digest, Gossip & Sync (`map.go`)

    private func sortedNodes() -> [NodeState] {
        nodes.values.sorted { $0.id < $1.id }
    }

    private func entries(shown: (Entry) -> Bool) -> [Entry] {
        var out: [Entry] = []
        for n in nodes.values {
            for by in n.by.keys {
                let e = Entry(of: n.id, by: by)
                if shown(e) { out.append(e) }
            }
            if n.recRaw.raw != nil {
                let e = Entry(of: n.id, by: .ofRecord)
                if shown(e) { out.append(e) }
            }
        }
        out.sort()
        return out
    }

    private func held(_ e: Entry) -> Said {
        guard let n = nodes[e.of] else { return .empty }
        if e.by == .ofRecord { return n.recRaw }
        return n.by[e.by]?.said ?? .empty
    }

    private func appendLine(_ out: inout Data, entry e: Entry) {
        let s = held(e)
        out.append(e.of.raw)
        out.append(e.by.raw)
        MeshWireWriter.appendBE32(&out, s.n)
        MeshWireWriter.appendBE32(&out, s.check)
    }

    private func computeDigest(shown: (Entry) -> Bool) -> MeshDigest {
        var hasher = SHA256()
        var lineBuf = Data(capacity: Self.lineLen)
        for e in entries(shown: shown) {
            lineBuf.removeAll(keepingCapacity: true)
            appendLine(&lineBuf, entry: e)
            hasher.update(data: lineBuf)
        }
        let d = Data(hasher.finalize().prefix(MeshDigest.size))
        return MeshDigest(unchecked: d)
    }

    private func changed(entry e: Entry, now: Date) {
        past.append(ChangeRecord(was: sum, what: e))
        if past.count > Self.maxPast {
            past.removeFirst(past.count - Self.maxPast)
        }
        sum = computeDigest(shown: { _ in true })
        for n in near.values {
            n.tries = 0
            differs(n, at: now.addingTimeInterval(n.rttSeconds))
        }
        enter(now: now)
    }

    private func differs(_ n: Neighbour, at: Date) {
        if n.told && n.have == digestFor(n.link.to) {
            n.due = nil
            n.tries = 0
        } else if n.told && (n.due == nil || at < n.due!) {
            n.due = at
        }
    }

    public func up(_ id: MeshID, now: Date = Date()) {
        guard id != selfID else { return }
        let nb = Neighbour(link: near[id]?.link ?? MeshLink(to: id))
        near[id] = nb
        weigh(now: now)
    }

    public func down(_ id: MeshID, now: Date = Date()) {
        if near.removeValue(forKey: id) != nil {
            weigh(now: now)
        }
    }

    public func measured(_ link: MeshLink, now: Date = Date()) {
        if let n = near[link.to] {
            n.link = link
            weigh(now: now)
        }
    }

    public func setRuns(_ what: String, now: Date = Date()) {
        runsText = what
        weigh(now: now)
    }

    public func setReached(_ at: [MeshPlace], now: Date = Date()) {
        atPlaces = at
        weigh(now: now)
    }

    public func setWants(_ ids: [MeshID], now: Date = Date()) {
        wantsIDs = ids
        weigh(now: now)
    }

    public func have(from: MeshID, digest d: MeshDigest, now: Date = Date()) {
        tick(now)
        guard let n = near[from] else { return }
        if n.told && n.have == d { return }
        let at = n.told ? now.addingTimeInterval(n.rttSeconds) : now
        n.have = d
        n.told = true
        n.tries = 0
        differs(n, at: at)
        enter(now: now)
    }

    /// Processes an inbound `TypeMap` frame payload (`len u16 | msg ...`).
    @discardableResult
    public func hear(from: MeshID, msgs raw: Data, now: Date = Date()) throws -> Bool {
        tick(now)
        let isOver = ended(from, now: now)
        var changedAny = false
        var firstErr: Error?
        var idx = raw.startIndex
        while raw.endIndex - idx >= 2 {
            let n = (Int(raw[idx]) << 8) | Int(raw[idx + 1])
            if n == 0 { break }
            if n > raw.endIndex - idx - 2 {
                throw firstErr ?? MeshError.cutShort
            }
            let msg = Data(raw[(idx + 2)..<(idx + 2 + n)])
            idx += 2 + n
            guard let kind = msg.first else { continue }
            if kind == MeshCert.kindList {
                do {
                    try hearList(from: from, body: Data(msg.dropFirst()))
                } catch {
                    firstErr = firstErr ?? error
                }
                continue
            }
            if isOver {
                firstErr = firstErr ?? MeshError.invitationExpired
                continue
            }
            if let nb = near[from], !isMember, let aboutEntry = Self.about(msg) {
                nb.shows[aboutEntry] = true
            }
            do {
                if try add(msg, now: now) {
                    changedAny = true
                }
            } catch {
                firstErr = firstErr ?? error
            }
        }
        if let nb = near[from], !isMember {
            differs(nb, at: now.addingTimeInterval(nb.rttSeconds))
            enter(now: now)
        }
        if let firstErr, !changedAny {
            throw firstErr
        }
        return changedAny
    }

    /// Processes an array of raw mesh messages (as decoded from `FrameType.map`).
    @discardableResult
    public func hear(from: MeshID, messages: [Data], now: Date = Date()) throws -> Bool {
        var packed = Data()
        for m in messages where !m.isEmpty && m.count <= 0xFFFF {
            MeshWireWriter.appendBE16(&packed, UInt16(m.count))
            packed.append(m)
        }
        return try hear(from: from, msgs: packed, now: now)
    }

    private static func about(_ msg: Data) -> Entry? {
        if let c = try? MeshCert.parse(msg) {
            return Entry(of: c.key.id, by: c.by)
        }
        if let r = try? MeshRecord.parse(msg) {
            return Entry(of: r.node, by: .ofRecord)
        }
        return nil
    }

    @discardableResult
    public func add(_ msg: Data, now: Date = Date()) throws -> Bool {
        guard let kind = msg.first else { throw MeshError.cutShort }
        switch kind {
        case MeshCert.kindCert:
            return try addCert(msg, now: now)
        case MeshCert.kindRecord:
            return try addRecord(msg, now: now)
        default:
            return false // forward-compatible unknown kind
        }
    }

    private func addCert(_ raw: Data, now: Date) throws -> Bool {
        let c = try MeshCert.parse(raw)
        let id = c.key.id
        // Bound map size: an admit-capable peer minting unbounded certs
        // otherwise grows every node's map/digest/list work forever.
        if nodes[id] == nil && nodes.count >= 512 {
            return false
        }
        let s = Said.hashed(raw, n: c.serial)
        guard let byKey = signerKey(for: c) else { return false }
        if let existing = nodes[id], let cur = existing.by[c.by]?.said {
            if !better(entry: Entry(of: id, by: c.by), s, cur) {
                return false
            }
        }
        guard network.verify(label: MeshCert.certLabel, raw: raw, publicKey: byKey) else {
            throw MeshError.badSignature("cert \(c.name)")
        }
        let trial = cloneForTry()
        let node = trial.nodes[id] ?? {
            let created = NodeState(id: id)
            trial.nodes[id] = created
            return created
        }()
        node.by[c.by] = Word(said: s, cert: c)
        trial.settle()
        guard let settledWord = node.by[c.by], settledWord.said.isSame(s) else {
            return false
        }
        nodes = trial.nodes
        places = nil
        var toDelete: [MeshID] = []
        for (nid, n) in nodes {
            n.shared = nil
            if !n.isIn && !n.hint && nid != selfID && near[nid] == nil {
                toDelete.append(nid)
            }
        }
        for nid in toDelete {
            nodes.removeValue(forKey: nid)
        }
        let e = Entry(of: id, by: c.by)
        for (nid, nb) in near {
            if let target = nodes[nid] {
                let me = nodes[selfID]
                if target.cert.can.contains(.revoked) || (me != nil && !deal(me!, target)) {
                    for se in entries(shown: shown(to: nid)) {
                        nb.owes.insert(se)
                    }
                }
            } else {
                nb.owes.insert(e)
            }
        }
        signedCount += 1
        changed(entry: e, now: now)
        weigh(now: now)
        return true
    }

    private func addRecord(_ raw: Data, now: Date) throws -> Bool {
        let r = try MeshRecord.parse(raw)
        guard let n = nodes[r.node], n.isIn, n.cert.can.intersection([.revoked, .invited]).isEmpty else {
            return false
        }
        let s = Said.hashed(raw, n: r.version)
        if !s.after(n.recRaw) { return false }
        guard network.verify(label: MeshCert.recordLabel, raw: raw, publicKey: n.cert.key.sign) else {
            throw MeshError.badSignature("record \(r.node)")
        }
        n.rec = r
        n.recRaw = s
        changed(entry: Entry(of: r.node, by: .ofRecord), now: now)
        if r.node == selfID {
            over = true
            weigh(now: now)
        }
        return true
    }

    private func hearList(from: MeshID, body b: Data) throws {
        guard let nb = near[from] else { return }
        guard b.count >= 32 && (b.count - 32) % Self.lineLen == 0 else {
            throw MeshError.cutShort
        }
        let base = b.startIndex
        func readEntry(at off: Int) -> Entry {
            let ofID = MeshID(data: Data(b[off..<(off + 8)]))!
            let byID = MeshID(data: Data(b[(off + 8)..<(off + 16)]))!
            return Entry(of: ofID, by: byID)
        }
        let lo = readEntry(at: base)
        let hi = readEntry(at: base + 16)
        var has: [Entry: Said] = [:]
        var pos = base + 32
        while pos < b.endIndex {
            let e = readEntry(at: pos)
            let nVal = (UInt32(b[pos + 16]) << 24) | (UInt32(b[pos + 17]) << 16) | (UInt32(b[pos + 18]) << 8) | UInt32(b[pos + 19])
            let chk = (UInt32(b[pos + 20]) << 24) | (UInt32(b[pos + 21]) << 16) | (UInt32(b[pos + 22]) << 8) | UInt32(b[pos + 23])
            has[e] = Said(raw: nil, n: nVal, check: chk)
            pos += Self.lineLen
        }
        if !isMember {
            nb.shows = nb.shows.filter { !(lo <= $0.key && $0.key <= hi) }
            for e in has.keys { nb.shows[e] = true }
        }
        for e in entries(shown: shown(to: from)) {
            if lo <= e && e <= hi && better(entry: e, held(e), has[e] ?? .empty) {
                nb.owes.insert(e)
            }
        }
    }

    private func ownRecord() -> MeshRecord {
        var links: [MeshLink] = []
        for (id, nb) in near {
            if let x = nodes[id], x.isIn, x.cert.can.intersection([.invited, .revoked]).isEmpty {
                links.append(nb.link)
            }
        }
        links.sort { $0.to < $1.to }
        return MeshRecord(node: selfID, version: 0, at: atPlaces, links: links, wants: wantsIDs, runs: runsText)
    }

    public func currentLinks() -> [MeshLink] { ownRecord().links }

    private func weigh(now: Date) {
        let r = ownRecord()
        guard let me = nodes[selfID], me.isIn, !me.cert.can.contains(.revoked), door == nil else {
            sayAt = nil
            return
        }
        let (whoSame, howSame) = r.same(as: lastSaid)
        if !spoke {
            sayAt = now
        } else if !whoSame || over {
            sayAt = saidAt.addingTimeInterval(Self.sayWhoSeconds)
        } else if !howSame {
            sayAt = saidAt.addingTimeInterval(Self.sayHowSeconds)
        } else {
            sayAt = nil
        }
    }

    private func say(now: Date) {
        guard let me = nodes[selfID] else { return }
        // Version must never wrap to 0: every peer would reject the new
        // record as older forever. At the cap the record simply stops
        // advancing (unreachable in honest use; a node that self-signed
        // max version froze only itself).
        guard me.recRaw.n < UInt32.max else { return }
        var rec = ownRecord()
        rec.version = me.recRaw.n + 1
        guard let raw = try? rec.sign(net: network, key: key),
              let parsed = try? MeshRecord.parse(raw) else { return }
        lastSaid = rec
        spoke = true
        over = false
        saidAt = now
        sayAt = nil
        me.rec = parsed
        me.recRaw = .hashed(raw, n: rec.version)
        let e = Entry(of: selfID, by: .ofRecord)
        changed(entry: e, now: now)
        for nb in near.values where nb.told {
            nb.owes.insert(e)
            nb.wait(now: now)
        }
    }

    public func next(now: Date) -> Date? {
        var earliest = sayAt
        for nb in near.values {
            if !nb.owes.isEmpty { return now }
            if let due = nb.due, earliest == nil || due < earliest! {
                earliest = due
            }
        }
        for (id, inv) in nodes {
            if inv.cert.can.contains(.invited) && !ended(id, now: now) {
                let end = inv.cert.until.addingTimeInterval(1.0)
                if earliest == nil || end < earliest! {
                    earliest = end
                }
            }
        }
        return earliest
    }

    public func goodInvitationsCount(now: Date) -> Int {
        nodes.reduce(0) { acc, kv in
            acc + ((kv.value.cert.can.contains(.invited) && !ended(kv.key, now: now)) ? 1 : 0)
        }
    }

    public func due(now: Date, roomTo: (MeshID) -> Int) -> [MeshOutMessage] {
        tick(now)
        tidy(now: now)
        if let sa = sayAt, now >= sa {
            say(now: now)
        }
        var out: [MeshOutMessage] = []
        for (id, nb) in near {
            let dueReady = nb.due != nil && now >= nb.due!
            if !dueReady && nb.owes.isEmpty { continue }
            var msgs = Data()
            let room = max(64, roomTo(id))
            func put(_ msg: Data) {
                if !msgs.isEmpty && msgs.count + 2 + msg.count > room {
                    out.append(MeshOutMessage(to: id, msgs: msgs))
                    msgs = Data()
                }
                MeshWireWriter.appendBE16(&msgs, UInt16(msg.count))
                msgs.append(msg)
            }
            let shownFn = shown(to: id)
            if dueReady {
                if let idx = past.firstIndex(where: { $0.was == nb.have }) {
                    for ch in past[idx...] {
                        nb.owes.insert(ch.what)
                    }
                } else {
                    for l in buildLists(room: room - 2, shown: shownFn) {
                        put(l)
                    }
                }
                nb.wait(now: now)
            }
            let filteredOwes = nb.owes.filter { shownFn($0) }
            for raw in orderedMessages(for: Array(filteredOwes)) {
                put(raw)
            }
            nb.owes.removeAll()
            if !msgs.isEmpty {
                out.append(MeshOutMessage(to: id, msgs: msgs))
            }
        }
        return out
    }

    /// The runtime could not encode/send what `due` just produced
    /// (e.g. the only session is PQ-pending): schedule a near-term
    /// retry so the list exchange regenerates what was consumed,
    /// instead of waiting out the neighbour wait backoff (up to 60 s)
    /// with revocation/admission propagation stalled.
    public func deferDue(to id: MeshID, now: Date) {
        guard let nb = near[id] else { return }
        let retry = now.addingTimeInterval(1.0)
        if nb.due == nil || retry < nb.due! {
            nb.due = retry
        }
        nb.tries = 0
    }

    private func orderedMessages(for list: [Entry]) -> [Data] {
        let existing = list.filter { held($0).raw != nil }
        let sorted = existing.sorted { a, b in
            let ar = a.by == .ofRecord ? 1 : 0
            let br = b.by == .ofRecord ? 1 : 0
            if ar != br { return ar < br }
            let aRank = nodes[a.of]?.cert.rank ?? 0
            let bRank = nodes[b.of]?.cert.rank ?? 0
            if aRank != bRank { return aRank < bRank }
            return a < b
        }
        return sorted.compactMap { held($0).raw }
    }

    public func allMessages() -> [Data] {
        orderedMessages(for: entries(shown: { _ in true }))
    }

    private func buildLists(room: Int, shown: (Entry) -> Bool) -> [Data] {
        var remaining = entries(shown: shown)
        let most = max((room - 1 - 32) / Self.lineLen, 2)
        var lo = Entry.zero
        var out: [Data] = []
        while true {
            let n = min(remaining.count, most)
            let hi = (n < remaining.count) ? remaining[n - 1] : Entry.maxRecord
            var b = Data(capacity: 1 + 32 + n * Self.lineLen)
            b.append(MeshCert.kindList)
            b.append(lo.of.raw)
            b.append(lo.by.raw)
            b.append(hi.of.raw)
            b.append(hi.by.raw)
            for e in remaining.prefix(n) {
                appendLine(&b, entry: e)
            }
            out.append(b)
            if n == remaining.count {
                return out
            }
            remaining = Array(remaining[(n - 1)...])
            lo = hi
        }
    }

    // MARK: - Queries, Pairwise PSK, Inside IPv4 & Access Control

    public func way(from: MeshID, to: MeshID) -> MeshLink? {
        guard var l = wordLink(from: from, to: to) else { return nil }
        if l.rttNs == 0, let back = wordLink(from: to, to: from) {
            l.rttNs = back.rttNs
        }
        return l
    }

    private func wordLink(from: MeshID, to: MeshID) -> MeshLink? {
        nodes[from]?.rec.links.first { $0.to == to }
    }

    public func name(of id: MeshID) -> String {
        nodes[id]?.cert.name ?? id.hexString
    }

    public func shared(with id: MeshID) -> Data? {
        guard let n = nodes[id], !n.cert.can.contains(.revoked) else { return nil }
        if door == nil, let me = nodes[selfID], !deal(me, n) {
            return nil
        }
        return pairPSK(for: n)
    }

    private func pairPSK(for n: NodeState) -> Data? {
        if let cached = n.shared { return cached }
        let k = door?.key ?? key
        guard let psk = try? k.shared(net: network, peerID: n.id, peerAgree: n.cert.key.agree) else {
            return nil
        }
        n.shared = psk
        return psk
    }

    public func outs(now: Date) -> [MeshID: Data] {
        guard door == nil, let me = nodes[selfID] else { return [:] }
        var candidates: [NodeState] = []
        for (id, n) in nodes where id != selfID {
            let elsewhere = n.isGuest && !n.cert.can.contains(.invited) && !deal(me, n)
            let isOut = n.cert.can.contains(.revoked) || elsewhere || ended(id, now: now)
            let age = now.timeIntervalSince(Date(timeIntervalSince1970: TimeInterval(n.cert.serial)))
            // A future serial made age negative and the out entry
            // immortal; treat far-future serials as already aged out.
            if isOut && age >= -86_400 && age < Self.outForSeconds {
                candidates.append(n)
            }
        }
        candidates.sort { a, b in
            if a.cert.serial != b.cert.serial { return a.cert.serial > b.cert.serial }
            return a.id < b.id
        }
        var out: [MeshID: Data] = [:]
        for n in candidates.prefix(Self.outMost) {
            if let psk = pairPSK(for: n) {
                out[n.id] = psk
            }
        }
        return out
    }

    public func knows(_ id: MeshID) -> Bool {
        guard let n = nodes[id], let me = nodes[selfID], door == nil else { return false }
        let bad = n.cert.can.intersection([.invited, .revoked]).union(me.cert.can.intersection(.revoked))
        return bad.isEmpty && deal(me, n)
    }

    /// Deterministic Inside IPv4 (`10.h[0].h[1].h[2]`, excluding `10.9.0.0/16`, `.0`, `.255`) — `mesh/inside.go`.
    public static func addressOf(key: MeshPublic, tryNum: UInt8) -> (ip: MeshIP, valid: Bool) {
        var msg = Data("tsubasa node address 1|".utf8)
        msg.append(key.sign)
        msg.append(tryNum)
        let h = Array(SHA256.hash(data: msg))
        let ip = MeshIP(v4: 10, h[0], h[1], h[2])
        let valid = h[0] != 9 && h[2] != 0 && h[2] != 255
        return (ip, valid)
    }

    private func computeInside() -> InsideIndex {
        if let places { return places }
        var active = nodes.values.filter { $0.isIn && $0.cert.can.intersection([.revoked, .invited]).isEmpty }
        active.sort { a, b in
            if a.cert.rank != b.cert.rank { return a.cert.rank < b.cert.rank }
            return a.id < b.id
        }
        var idx = InsideIndex()
        for n in active {
            for tryNum in UInt8(0)..<UInt8(255) {
                let (ip, valid) = Self.addressOf(key: n.cert.key, tryNum: tryNum)
                if valid && idx.isBy[ip] == nil && !(takenCallback?(ip, n.id) ?? false) {
                    idx.of[n.id] = ip
                    idx.isBy[ip] = n.id
                    break
                }
            }
        }
        places = idx
        return idx
    }

    public func inside(_ id: MeshID) -> MeshIP? {
        computeInside().of[id]
    }

    public func at(_ ip: MeshIP) -> (ids: [MeshID], behind: Bool) {
        if let direct = computeInside().isBy[ip] {
            return ([direct], false)
        }
        var bestBits = -1
        var ids: [MeshID] = []
        for n in sortedNodes() {
            guard n.isIn, n.cert.can.intersection([.revoked, .invited]).isEmpty else { continue }
            for p in n.cert.behind where p.contains(ip) && Int(p.bits) >= bestBits {
                if Int(p.bits) > bestBits {
                    ids.removeAll()
                    bestBits = Int(p.bits)
                }
                ids.append(n.id)
            }
        }
        return (ids, !ids.isEmpty)
    }

    public func may(from: MeshID, kind: MeshAccessKind, what: String) -> Bool {
        checkMay(asker: nodes[from], target: nodes[selfID], kind: kind, what: what)
    }

    public func has(of: MeshID, kind: MeshAccessKind, what: String) -> Bool {
        checkMay(asker: nodes[selfID], target: nodes[of], kind: kind, what: what)
    }

    private func checkMay(asker n: NodeState?, target of: NodeState?, kind: MeshAccessKind, what: String) -> Bool {
        guard let n, let of, n.isIn, of.isIn, !of.isGuest else { return false }
        if !n.cert.can.union(of.cert.can).intersection([.revoked, .invited]).isEmpty { return false }
        switch kind {
        case .outOfIt:
            return of.cert.can.contains(.exit)
                && (n.cert.can.contains(.leave) || n.cert.only.contains(MeshGrant(of: of.id, what: meshAnywhere)))
        case .itsKeeper:
            return n.cert.can.contains(.manage)
        case .itsOwn, .behindIt:
            return n.cert.can.contains(.open)
                || (what != meshAnywhere && n.cert.only.contains(MeshGrant(of: of.id, what: what)))
        }
    }

    public func node(_ id: MeshID) -> MeshNode? {
        guard let n = nodes[id] else { return nil }
        return MeshNode(id: n.id, cert: n.cert, said: n.rec, inside: inside(n.id))
    }

    public func allNodes() -> [MeshNode] {
        filterNodes { !$0.cert.can.contains(.invited) }
    }

    public func invitations(now: Date = Date()) -> [MeshNode] {
        filterNodes { $0.cert.can.intersection([.invited, .revoked]) == .invited && !ended($0.id, now: now) }
    }

    private func filterNodes(_ pred: (NodeState) -> Bool) -> [MeshNode] {
        nodes.values.filter(pred).map {
            MeshNode(id: $0.id, cert: $0.cert, said: $0.rec, inside: inside($0.id))
        }.sorted { a, b in
            if a.cert.name != b.cert.name { return a.cert.name < b.cert.name }
            return a.id < b.id
        }
    }

    // MARK: - Whereabouts Convenience (`whereabouts.go`)

    public func leaveWhereabouts(to: MeshID, at: [MeshPlace], now: Date = Date()) -> (signingKey: Curve25519.Signing.PrivateKey, word: Data)? {
        guard let psk = shared(with: to) else { return nil }
        return try? MeshWhereaboutsCodec.seal(shared: psk, senderID: asID, places: at, now: now)
    }

    public func spotsWhereabouts(of: MeshID, now: Date = Date()) -> [Data] {
        guard let psk = shared(with: of) else { return [] }
        return MeshWhereaboutsCodec.spots(shared: psk, of: of, now: now)
    }

    public func foundWhereabouts(of: MeshID, word: Data, now: Date = Date()) throws -> MeshWhereabouts {
        guard let psk = shared(with: of) else { throw MeshError.noWord }
        return try MeshWhereaboutsCodec.open(shared: psk, of: of, word: word, now: now)
    }

    // MARK: - High-Level Ask Executor (`ask.go`)

    public func findNode(namedOrID who: String) -> MeshNode? {
        for n in sortedNodes() {
            if n.id.hexString == who || (n.isIn && n.cert.name == who && n.cert.can.intersection([.revoked, .invited]).isEmpty) {
                return MeshNode(id: n.id, cert: n.cert, said: n.rec, inside: inside(n.id))
            }
        }
        return nil
    }

    public func doAsk(_ ask: MeshAsk, now: Date = Date()) throws -> MeshAnswer {
        var asOwner: MeshOwner?
        if !ask.key.isEmpty {
            asOwner = try MeshText.parseOwner(ask.key)
        }
        let can = try MeshRights.parse(ask.can)
        let atList: [MeshAddrPort] = try (ask.at ?? []).map { raw in
            guard let ap = MeshAddrPort.parse(raw) else { throw MeshError.invalidAddress(raw) }
            return ap
        }
        let onlyList: [MeshGrant] = try (ask.only ?? []).map { g in
            guard let target = findNode(namedOrID: g.of) else { throw MeshError.noMachine(g.of) }
            return MeshGrant(of: target.id, what: g.what)
        }

        switch ask.`do` {
        case "invite":
            let effCan = can.isEmpty ? MeshRights.serves : can
            let line = try invite(can: effCan, only: onlyList, at: atList, as: asOwner, now: now)
            return MeshAnswer(line: line)
        case "share":
            let line = try invite(can: [], only: onlyList, at: [], as: asOwner, now: now)
            return MeshAnswer(line: line)
        case "change", "out", "with":
            break
        default:
            throw MeshError.invalidAsk("invite, share, change, out or with")
        }

        guard let target = findNode(namedOrID: ask.who) else {
            throw MeshError.noMachine(ask.who)
        }
        switch ask.`do` {
        case "change":
            var c = target.cert
            if !ask.can.isEmpty { c.can = can }
            if !ask.name.isEmpty && ask.name != c.name {
                if findNode(namedOrID: ask.name) != nil { throw MeshError.duplicateName }
                c.name = ask.name
            }
            if let behindStrs = ask.behind {
                c.behind = try behindStrs.map { raw in
                    guard let p = MeshPrefix.parse(raw) else { throw MeshError.badBehind(raw) }
                    return p
                }
            }
            if ask.at != nil { c.at = atList }
            if ask.only != nil {
                c.only = onlyList
                try validateGrants(c, as: asOwner)
            }
            try change(c, as: asOwner, now: now)
            return MeshAnswer()

        case "out", "with":
            var stayIDs: [MeshID] = []
            var going: [MeshMachineRef] = []
            for x in with(target.id) {
                if ask.stay.contains(x.id.hexString) || ask.stay.contains(x.cert.name) {
                    stayIDs.append(x.id)
                } else {
                    going.append(MeshMachineRef(id: x.id.hexString, name: x.cert.name))
                }
            }
            if ask.`do` == "with" {
                return MeshAnswer(with: going)
            }
            try putOut(target.id, stay: stayIDs, as: asOwner, now: now)
            return MeshAnswer(with: going)

        default:
            throw MeshError.invalidAsk("invite, share, change, out or with")
        }
    }
}
