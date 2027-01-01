// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Decision for one outbound IPv4 UDP flow that reached utun in rule mode.
///
/// Why this exists: `excludedRoutes` can only carry a bounded number of
/// GEOIP-CN CIDRs (iOS route budget; the provider caps it at 2600 and, before
/// the planner below, only took prefixes ≤ /22). Domestic RTC/VoIP media
/// (WeChat/DingTalk/Tencent Meeting calls) is raw-IP UDP, so any CN segment
/// outside that subset entered utun and rode the proxy tunnel — the classic
/// "domestic call lags while VPN is on" report. The full GEOIP-CN table is
/// already in the extension (`CustomRuleEngine`), so flows that do reach
/// utun are classified here against the *complete* table and relayed
/// directly over the physical interface instead of entering the tunnel.
public enum UDPFlowAction: String, Sendable, Equatable {
    /// Relay over the physical interface, bypassing the tunnel.
    case direct
    /// Leave in utun; the tunnel/proxy path handles it.
    case proxy
    /// Drop (explicit block rule).
    case block
    /// Not ours to decide (non-UDP, FakeIP, private/mesh, DNS to virtual
    /// resolver already handled upstream): pass through untouched.
    case pass
}

public struct UDPFlowDecision: Sendable, Equatable {
    public let action: UDPFlowAction
    /// Machine-stable reason tag for logs, e.g. `geoip-cn`,
    /// `unknown-direct-preferred`, `rule:ip-cidr:...`.
    public let reason: String
    public init(action: UDPFlowAction, reason: String) {
        self.action = action
        self.reason = reason
    }
}

/// Pure classifier for outbound UDP destinations. All rule lookups are
/// injected so the decision table is unit-testable without the singleton
/// engine; `live(unknownDirectPreferred:)` wires the real one.
public struct UDPFlowClassifier: Sendable {
    /// "无法判定直连优先": when no explicit rule and no GEOIP-CN hit can
    /// classify the destination, prefer direct (domestic RTC media servers
    /// are frequently in segments the GEOIP table misses or that arrive via
    /// app-private DNS) instead of the proxy tunnel. Default on; the user
    /// can turn it off in Settings, restoring default-proxy for unknowns.
    public var unknownDirectPreferred: Bool
    /// Explicit IP-rule hit (`IP-CIDR`/`GEOIP`/direct CIDRs), if any.
    public var matchIPv4: @Sendable (UInt32) -> (action: String, by: String)?
    public var isGeoIPCN: @Sendable (UInt32) -> Bool
    public var geoipCNCount: @Sendable () -> Int
    /// Domain previously observed resolving to this IP, if any.
    public var lookupDomain: @Sendable (UInt32) -> String?
    /// Ordered domain+IP evaluation; `by == "match"` is the fallback rule.
    public var matchOrdered: @Sendable (String, UInt32) -> (action: String, by: String)?
    /// IP previously judged direct by DNS sorting.
    public var isKnownDirect: @Sendable (UInt32) -> Bool

    public init(
        unknownDirectPreferred: Bool = false,
        matchIPv4: @escaping @Sendable (UInt32) -> (action: String, by: String)?,
        isGeoIPCN: @escaping @Sendable (UInt32) -> Bool,
        geoipCNCount: @escaping @Sendable () -> Int,
        lookupDomain: @escaping @Sendable (UInt32) -> String?,
        matchOrdered: @escaping @Sendable (String, UInt32) -> (action: String, by: String)?,
        isKnownDirect: @escaping @Sendable (UInt32) -> Bool
    ) {
        self.unknownDirectPreferred = unknownDirectPreferred
        self.matchIPv4 = matchIPv4
        self.isGeoIPCN = isGeoIPCN
        self.geoipCNCount = geoipCNCount
        self.lookupDomain = lookupDomain
        self.matchOrdered = matchOrdered
        self.isKnownDirect = isKnownDirect
    }

    public static func live(unknownDirectPreferred: Bool) -> UDPFlowClassifier {
        UDPFlowClassifier(
            unknownDirectPreferred: unknownDirectPreferred,
            matchIPv4: { CustomRuleEngine.shared.matchIPv4($0) },
            isGeoIPCN: { CustomRuleEngine.shared.isGeoIPCNIPv4($0) },
            geoipCNCount: { CustomRuleEngine.shared.geoipCNCount },
            lookupDomain: { CustomRuleEngine.shared.lookupDomain(forIPv4: $0) },
            matchOrdered: { CustomRuleEngine.shared.matchOrdered(domain: $0, realIP: $1) },
            isKnownDirect: { CustomRuleEngine.shared.isKnownDirectIPv4($0) }
        )
    }

    private func mapAction(_ action: String, reason: String) -> UDPFlowDecision {
        switch action {
        case "direct": return UDPFlowDecision(action: .direct, reason: reason)
        case "block": return UDPFlowDecision(action: .block, reason: reason)
        default:
            // proxy and lane:<spec> both stay in the tunnel: the raw-IP
            // tunnel path is the only UDP lane/proxy carrier.
            return UDPFlowDecision(action: .proxy, reason: reason)
        }
    }

    public func decide(dstIP: UInt32, dstPort: UInt16) -> UDPFlowDecision {
        if FakeIPPool.isFakeIP(dstIP) {
            return UDPFlowDecision(action: .pass, reason: "fakeip")
        }
        // 1. Explicit IP rules always win (incl. GEOIP,CN / IP-CIDR,proxy
        //    carve-outs a user wrote to force a CN segment via proxy).
        if let hit = matchIPv4(dstIP) {
            // MATCH,proxy is a fallback, not a classification: keep
            // classifying (GEOIP/unknown) below. MATCH,block/direct
            // and explicit IP rules apply immediately.
            if !(hit.by == "match" && hit.action == "proxy") {
                return mapAction(hit.action, reason: "rule:\(hit.by)")
            }
        }
        if SplitRules.isLocalOrPrivateIPv4(dstIP) {
            return UDPFlowDecision(action: .pass, reason: "private")
        }
        // 2. Known domain for this IP: domain/geosite rules win over the
        //    GEOIP guess. A bare MATCH fallback is not a classification —
        //    it falls through to GEOIP / unknown handling below (MATCH,block
        //    and MATCH,direct still apply: they are unambiguous).
        if let domain = lookupDomain(dstIP), let hit = matchOrdered(domain, dstIP) {
            if hit.by != "match" {
                return mapAction(hit.action, reason: "domain:\(hit.by)")
            }
            if hit.action == "block" || hit.action == "direct" {
                return mapAction(hit.action, reason: "match")
            }
            // MATCH,proxy: keep classifying.
        }
        // 3. Domestic segment (full table, incl. prefixes finer than the
        //    excludedRoutes subset): direct, never into the tunnel.
        if isGeoIPCN(dstIP) {
            return UDPFlowDecision(action: .direct, reason: "geoip-cn")
        }
        if isKnownDirect(dstIP) {
            return UDPFlowDecision(action: .direct, reason: "known-direct")
        }
        // 4. Unknown. Plain DNS must not leak direct to an unclassified
        //    resolver just because the toggle is on.
        if dstPort == 53 || dstPort == 853 {
            return UDPFlowDecision(action: .proxy, reason: "unknown-dns-guard")
        }
        if unknownDirectPreferred {
            // No GEOIP table at all means "unknown" carries no
            // domestic signal; fail closed to the proxy (H4).
            if geoipCNCount() == 0 {
                return UDPFlowDecision(action: .proxy, reason: "unknown-no-geoip-data")
            }
            return UDPFlowDecision(action: .direct, reason: "unknown-direct-preferred")
        }
        return UDPFlowDecision(action: .proxy, reason: "unknown-default-proxy")
    }
}

/// Rate limiter for UDP flow decision logs: at most one line per
/// (dstIP, dstPort, action) per window and a global per-window cap, with a
/// suppressed-count summary emitted when a window rolls over. A call emits
/// ~50 pkt/s; decisions are per-flow, but flow churn (ICE candidates, QUIC
/// retries) must still never flood the log.
public final class UDPDecisionLogLimiter: @unchecked Sendable {
    public struct Key: Hashable, Sendable {
        public let dstIP: UInt32
        public let dstPort: UInt16
        public let action: UDPFlowAction
        public init(dstIP: UInt32, dstPort: UInt16, action: UDPFlowAction) {
            self.dstIP = dstIP
            self.dstPort = dstPort
            self.action = action
        }
    }

    private struct State {
        var windowStart: TimeInterval = -1
        var seen: [Key: TimeInterval] = [:]
        var emittedInWindow = 0
        var suppressed = 0
    }

    public let windowSeconds: TimeInterval
    public let maxPerWindow: Int
    private let state = OSAllocatedUnfairLock(initialState: State())

    public init(windowSeconds: TimeInterval = 60, maxPerWindow: Int = 30) {
        self.windowSeconds = windowSeconds.isFinite ? min(max(windowSeconds, 1), 3600) : 60
        self.maxPerWindow = min(max(maxPerWindow, 0), 1000)
    }

    /// Returns `(emit, suppressedSummary)`: emit this decision line, and/or
    /// a count of lines suppressed in the previous window to log once.
    public func shouldLog(key: Key, now: TimeInterval) -> (emit: Bool, suppressedSummary: Int) {
        state.withLock { st in
            var summary = 0
            if st.windowStart < 0 || now - st.windowStart >= windowSeconds {
                summary = st.suppressed
                st.windowStart = now
                st.emittedInWindow = 0
                st.suppressed = 0
                // Prune per-key stamps older than the window.
                st.seen = st.seen.filter { now - $0.value < windowSeconds }
            }
            if let last = st.seen[key], now - last < windowSeconds {
                st.suppressed += 1
                return (false, summary)
            }
            if st.seen.count > 4096 {
                st.seen = st.seen.filter { now - $0.value < windowSeconds }
            }
            if st.emittedInWindow >= maxPerWindow {
                st.suppressed += 1
                return (false, summary)
            }
            st.seen[key] = now
            st.emittedInWindow += 1
            return (true, summary)
        }
    }
}

/// Selects which GEOIP-CN CIDRs to publish as iOS `excludedRoutes` within a
/// route budget. Exact sibling merging first (two adjacent /23s become one
/// /22, contained blocks drop out) so the budget covers more addresses;
/// remaining selection is largest-block-first to maximise covered address
/// space. Whatever does not fit is still handled: UDP via `DirectUDPRelay`
/// classification, TCP via the bridge's rule evaluation.
public enum GeoIPExcludedRoutePlanner {
    public struct Selection: Sendable, Equatable {
        public let routes: [IPv4CIDR]
        /// Input CIDR count before merging.
        public let inputCount: Int
        /// CIDR count after exact merging.
        public let mergedCount: Int
        /// Addresses covered by `routes`.
        public let coveredAddresses: UInt64
        /// Addresses covered by the full (merged) table.
        public let totalAddresses: UInt64
    }

    /// Exact merge: sort, drop contained/duplicate blocks, repeatedly fuse
    /// adjacent siblings. Never widens coverage beyond the input union.
    public static func mergeExact(_ cidrs: [IPv4CIDR]) -> [IPv4CIDR] {
        let sorted = cidrs
            .filter { $0.prefixLen >= 8 && $0.prefixLen <= 32 }
            .sorted { ($0.network, $0.prefixLen) < ($1.network, $1.prefixLen) }
        var stack: [IPv4CIDR] = []
        stack.reserveCapacity(sorted.count)
        for cidr in sorted {
            if let last = stack.last, last.contains(cidr.network), last.contains(cidr.end) {
                continue // contained in (or duplicate of) the previous block
            }
            stack.append(cidr)
            // Fuse siblings while the top two form one aligned parent.
            while stack.count >= 2 {
                let b = stack[stack.count - 1]
                let a = stack[stack.count - 2]
                guard a.prefixLen == b.prefixLen, a.prefixLen > 0,
                      a.end &+ 1 == b.network else { break }
                let parent = IPv4CIDR(network: a.network, prefixLen: a.prefixLen - 1)
                guard parent.network == a.network, parent.end == b.end else { break }
                stack.removeLast(2)
                stack.append(parent)
            }
        }
        return stack
    }

    public static func select(cidrs: [IPv4CIDR], budget: Int) -> Selection {
        let budget = min(max(budget, 0), 10_000)
        let merged = mergeExact(Array(cidrs.prefix(100_000)))
        let total = merged.reduce(UInt64(0)) { $0 + (UInt64($1.end) - UInt64($1.network) + 1) }
        guard budget > 0 else {
            return Selection(routes: [], inputCount: cidrs.count, mergedCount: merged.count,
                             coveredAddresses: 0, totalAddresses: total)
        }
        // Largest blocks first (smallest prefix), network order as tiebreak
        // for determinism.
        let ranked = merged.sorted { ($0.prefixLen, $0.network) < ($1.prefixLen, $1.network) }
        let chosen = Array(ranked.prefix(budget))
        let covered = chosen.reduce(UInt64(0)) { $0 + (UInt64($1.end) - UInt64($1.network) + 1) }
        return Selection(routes: chosen, inputCount: cidrs.count, mergedCount: merged.count,
                         coveredAddresses: covered, totalAddresses: total)
    }
}

/// Direct UDP relay for flows classified `.direct`: one connected UDP socket
/// per 4-tuple, bound to the physical interface by the provider-supplied
/// callback so packets can never loop back into utun, replies rewritten
/// into IPv4/UDP packets for `NEPacketTunnelFlow`. Bounded flows, idle
/// expiry, decision logging through `UDPDecisionLogLimiter`.
public final class DirectUDPRelay: @unchecked Sendable {
    private final class Flow: @unchecked Sendable {
        let key: MeshUDPBridge.FlowKey
        let fd: Int32
        private let activity = OSAllocatedUnfairLock(initialState: ContinuousClock.Instant.now)
        private let closedFlag = OSAllocatedUnfairLock(initialState: false)
        init(key: MeshUDPBridge.FlowKey, fd: Int32) {
            self.key = key
            self.fd = fd
        }
        func touch() { activity.withLock { $0 = .now } }
        func idleSeconds(now: ContinuousClock.Instant = .now) -> Double {
            let d = now - activity.withLock { $0 }
            return Double(d.components.seconds) + Double(d.components.attoseconds) * 1e-18
        }
        var isClosed: Bool { closedFlag.withLock { $0 } }
        func close() {
            guard closedFlag.withLock({ let old = $0; $0 = true; return !old }) else { return }
            Darwin.shutdown(fd, SHUT_RDWR)
            Darwin.close(fd)
        }
    }

    private struct State {
        var flows: [MeshUDPBridge.FlowKey: Flow] = [:]
        var pendingCreates: Int = 0
        var stopped = false
    }

    public static let maxFlows = 128
    public static let idleExpireSeconds = 120.0

    private let classifier: UDPFlowClassifier
    private let bindSocket: @Sendable (Int32) -> Void
    private let deliverToTUN: @Sendable ([Data]) -> Void
    private let logger: @Sendable (String) -> Void
    private let limiter = UDPDecisionLogLimiter()
    private let state = OSAllocatedUnfairLock(initialState: State())
    /// Serialises flow creation; sends on existing flows are lock-free.
    private let createQueue = DispatchQueue(label: "com.yamabiko.udp-direct.create", qos: .userInitiated)

    public init(
        classifier: UDPFlowClassifier,
        bindSocket: @escaping @Sendable (Int32) -> Void,
        deliverToTUN: @escaping @Sendable ([Data]) -> Void,
        logger: @escaping @Sendable (String) -> Void
    ) {
        self.classifier = classifier
        self.bindSocket = bindSocket
        self.deliverToTUN = deliverToTUN
        self.logger = logger
    }

    public var flowCount: Int { state.withLock { $0.flows.count } }

    /// Consumes direct/block UDP packets; returns everything else for the
    /// tunnel path. Zero-copy fast path when the burst has no UDP.
    public func intercept(_ packets: [Data]) -> [Data] {
        var hasUDP = false
        for pkt in packets where pkt.count >= 28 {
            let base = pkt.startIndex
            if (pkt[base] >> 4) == 4, pkt[base + 9] == 17 { hasUDP = true; break }
        }
        guard hasUDP else { return packets }

        var forward: [Data] = []
        forward.reserveCapacity(packets.count)
        for pkt in packets {
            guard let dg = MeshUDPBridge.parseUDP(pkt) else {
                forward.append(pkt)
                continue
            }
            let decision = classifier.decide(dstIP: dg.key.dstIP, dstPort: dg.key.dstPort)
            switch decision.action {
            case .direct:
                logDecision(dg.key, decision)
                sendDirect(dg)
            case .block:
                logDecision(dg.key, decision)
            case .proxy, .pass:
                if decision.action == .proxy {
                    logDecision(dg.key, decision)
                }
                forward.append(pkt)
            }
        }
        return forward
    }

    public func stop() {
        let old: [Flow] = state.withLock { st in
            st.stopped = true
            let all = Array(st.flows.values)
            st.flows.removeAll()
            return all
        }
        for f in old { f.close() }
    }

    private func logDecision(_ key: MeshUDPBridge.FlowKey, _ decision: UDPFlowDecision) {
        let now = Date().timeIntervalSince1970
        let (emit, summary) = limiter.shouldLog(
            key: .init(dstIP: key.dstIP, dstPort: key.dstPort, action: decision.action),
            now: now
        )
        if summary > 0 {
            logger("udp-flow: suppressed \(summary) decision lines in previous window")
        }
        guard emit else { return }
        logger("udp-flow: \(SplitRules.formatIPv4(key.dstIP)):\(key.dstPort) \(decision.action.rawValue) (\(decision.reason))")
    }

    private func sendDirect(_ dg: MeshUDPBridge.ParsedDatagram) {
        if let flow = state.withLock({ $0.flows[dg.key] }) {
            flow.touch()
            sendPayload(dg.payload, on: flow)
            return
        }
        // Create off the packet-read path; UDP is lossy, the first datagram
        // of a flow is queued with creation so ICE/STUN probes are not lost.
        // Bound the create queue itself (M12): a unique-flow flood must
        // not pile unbounded closures/datagrams behind the serial queue.
        let admitted = state.withLock { st -> Bool in
            guard !st.stopped, st.pendingCreates < 256,
                  st.flows.count + st.pendingCreates < Self.maxFlows + 64 else { return false }
            st.pendingCreates += 1
            return true
        }
        guard admitted else { return }
        createQueue.async { [weak self] in
            guard let self else { return }
            defer { self.state.withLock { $0.pendingCreates = max(0, $0.pendingCreates - 1) } }
            if let flow = self.state.withLock({ $0.flows[dg.key] }) {
                flow.touch()
                self.sendPayload(dg.payload, on: flow)
                return
            }
            guard !self.state.withLock({ $0.stopped }) else { return }
            // Check capacity before opening a socket/thread (M12).
            guard self.state.withLock({ $0.flows.count }) < Self.maxFlows else { return }
            guard let flow = self.openFlow(key: dg.key) else {
                self.logger("udp-flow: direct relay open failed \(SplitRules.formatIPv4(dg.key.dstIP)):\(dg.key.dstPort) (dropped, no proxy fallback mid-flow)")
                return
            }
            let accepted = self.state.withLock { st -> Bool in
                guard !st.stopped, st.flows[dg.key] == nil,
                      st.flows.count < Self.maxFlows else { return false }
                st.flows[dg.key] = flow
                return true
            }
            guard accepted else {
                flow.close()
                return
            }
            self.startReader(flow)
            self.sendPayload(dg.payload, on: flow)
        }
    }

    private func openFlow(key: MeshUDPBridge.FlowKey) -> Flow? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        bindSocket(fd)
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = key.dstPort.bigEndian
        addr.sin_addr = in_addr(s_addr: key.dstIP.bigEndian)
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            Darwin.close(fd)
            return nil
        }
        return Flow(key: key, fd: fd)
    }

    private func sendPayload(_ payload: Data, on flow: Flow) {
        guard !flow.isClosed else { return }
        let sent = payload.withUnsafeBytes { raw -> Int in
            guard let base = raw.baseAddress else { return 0 }
            return Darwin.send(flow.fd, base, payload.count, 0)
        }
        if sent < 0, errno != EAGAIN, errno != EWOULDBLOCK {
            remove(flow)
        }
    }

    private func startReader(_ flow: Flow) {
        let t = Thread { [weak self, weak flow] in
            guard let self, let flow else { return }
            var buf = [UInt8](repeating: 0, count: 32768)
            while !flow.isClosed {
                var pfd = pollfd(fd: flow.fd, events: Int16(POLLIN), revents: 0)
                let rc = Darwin.poll(&pfd, 1, 1000)
                if rc == 0 {
                    if flow.idleSeconds() >= Self.idleExpireSeconds { break }
                    continue
                }
                if rc < 0 {
                    if errno == EINTR { continue }
                    break
                }
                let n = Darwin.recv(flow.fd, &buf, buf.count, 0)
                if n < 0 {
                    // Connected UDP surfaces ICMP port-unreachable as
                    // ECONNREFUSED; a call peer may still come back, so
                    // only drop the flow on hard errors.
                    if errno == ECONNREFUSED || errno == EAGAIN || errno == EINTR { continue }
                    break
                }
                flow.touch()
                let payload = Data(buf[0..<n])
                if let pkt = MeshUDPBridge.buildUDPReply(for: flow.key, payload: payload) {
                    self.deliverToTUN([pkt])
                }
            }
            self.remove(flow)
        }
        t.name = "com.yamabiko.udp-direct.flow"
        t.qualityOfService = .userInitiated
        t.start()
    }

    private func remove(_ flow: Flow) {
        state.withLock { st in
            if st.flows[flow.key] === flow {
                st.flows.removeValue(forKey: flow.key)
            }
        }
        flow.close()
    }
}
