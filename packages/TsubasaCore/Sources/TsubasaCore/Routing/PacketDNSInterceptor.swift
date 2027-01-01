// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import Network
import os

/// Lightweight Layer-3 UDP:53 Smart-DNS interceptor for TUN-based Rule Mode (iOS & macOS Global TUN).
///
/// - Zero impact on non-DNS packets (~5 ns header check).
/// - Curated proxy domains (`SplitRules.matchesProxyDomain`) -> routed straight to in-band encrypted tunnel DNS (`1.1.1.1`)
///   with zero plaintext domestic DNS query and zero dual-race delay.
/// - Known direct domains (`*.cn` + curated direct list) -> direct UDP query to domestic DNS (`223.5.5.5` / `119.29.29.29`).
/// - Unknown `A` domains ->
///   - When `strictPrivacyDNS == true`: routed exclusively through encrypted tunnel DNS (zero plaintext leak).
///   - When `strictPrivacyDNS == false`: concurrent race between domestic DNS and in-band tunnel DNS (`1.1.1.1`):
///     - If domestic DNS replies with strict public CN IPv4s (`SplitRules.isDirectPublicIPv4`), accept immediately (~15 ms) for optimal local CDN.
///     - Otherwise discard domestic reply (preventing DNS poisoning) and deliver clean tunnel DNS response.
/// - `AAAA` (28), and `SVCB` (64) / `HTTPS` (65) when `suppressHTTPSSVCB == true` (default) -> instant empty `NOERROR` reply
///   to avoid dual-stack IPv6 leaks/stalls and keep HTTP traffic on BBR Streams.
///   Exception: with `directIPv6Enabled` (opt-in, default off) a domain judged
///   *direct* gets a real AAAA answer from domestic DNS so it can connect over
///   native IPv6; proxy/block/lane/unknown domains stay suppressed, and
///   SVCB/HTTPS stay suppressed either way (`ipv6hint` would bypass rules).
public final class PacketDNSInterceptor: @unchecked Sendable {
    private struct CacheKey: Hashable {
        let qname: String
        let qtype: UInt16
    }

    private struct CacheEntry {
        let dnsPayload: Data
        let expiresAt: ContinuousClock.Instant
    }

    private struct PendingKey: Hashable {
        let srcIP: UInt32
        let srcPort: UInt16
        let txID: UInt16
        /// Audit P0-11 (D2): the question is part of the identity.
        /// Two concurrent queries from the same socket tuple with
        /// the same TXID but different qnames used to overwrite each
        /// other's pending entry, cross-delivering (and caching)
        /// the wrong answer.
        let qname: String
        let qtype: UInt16
    }

    private final class PendingQuery: @unchecked Sendable {
        let key: PendingKey
        let qname: String
        let qtype: UInt16
        let createdAt: ContinuousClock.Instant = .now
        var resolved: Bool = false
        var domesticFinished: Bool = false
        var bufferedRemoteDNS: Data?

        init(key: PendingKey, qname: String, qtype: UInt16) {
            self.key = key
            self.qname = qname
            self.qtype = qtype
        }
    }

    private struct State {
        var stopped: Bool = false
        var bypassDomains: Set<String> = []
        var cache: [CacheKey: CacheEntry] = [:]
        var pending: [PendingKey: PendingQuery] = [:]
        var domesticIPCache: [String: (ip: UInt32, expiresAt: ContinuousClock.Instant)] = [:]
    }

    private let virtualDNSIP: UInt32
    private let remoteDNSIP: UInt32
    private let domesticDNSIPs: [UInt32]
    public let strictPrivacyDNS: Bool
    public let suppressHTTPSSVCB: Bool
    public let fakeIPEnabled: Bool
    public let selectiveFakeIPForFastPath: Bool
    public let directModeOnly: Bool
    /// Opt-in "启用 IPv6": direct-judged domains resolve real AAAA via
    /// domestic DNS (see `isDirectIPv6Eligible`). Never effective under
    /// strict-privacy DNS (a plaintext domestic query would break it).
    public let directIPv6Enabled: Bool
    private let shouldFakeIPForMitM: (@Sendable (String) -> Bool)?
    /// Domain-probe sorting for rule-uncovered hostnames (see `DomainProbe.swift`).
    /// Effective only with FakeIP on, outside direct mode, and never under
    /// strict-privacy DNS: the probe is encrypted (AliDNS DoH, see
    /// `probeDomesticA`), but it still reveals the hostname to a domestic
    /// resolver, which strict-privacy mode forbids.
    public let domainProbeEnabled: Bool
    /// DoH endpoint the domain probe asks (preset-resolved by the caller;
    /// default is the historical AliDNS endpoint, unchanged).
    public let probeEndpoint: DNSProbeEndpoint
    private let probeQueryOverride: (@Sendable (String) -> DomainProbeAnswer?)?
    private var probeToken: UInt64 = 0
    private let sendToTunnel: @Sendable (Data) -> Void
    private let deliverToTUN: @Sendable ([Data]) -> Void
    private let bindDomesticSocket: (@Sendable (Int32) -> Void)?

    private let stateLock = OSAllocatedUnfairLock(initialState: State())
    private let dnsQueue = DispatchQueue(label: "com.yamabiko.smartdns", qos: .userInitiated, attributes: .concurrent)
    /// Bounds concurrent blocking domestic-DNS sockets/threads (D6).
    private let domesticSlots = DispatchSemaphore(value: 32)

    public init(
        virtualDNS: String,
        remoteDNS: String = "1.1.1.1",
        domesticDNS: [String] = SplitRules.domesticDNSServers,
        probeEndpoint: DNSProbeEndpoint = .aliyun,
        domainProbeEnabled: Bool = true,
        strictPrivacyDNS: Bool = false,
        suppressHTTPSSVCB: Bool = true,
        fakeIPEnabled: Bool = false,
        selectiveFakeIPForFastPath: Bool = false,
        directModeOnly: Bool = false,
        directIPv6Enabled: Bool = false,
        bypassDomains: [String] = [],
        probeQueryOverride: (@Sendable (String) -> DomainProbeAnswer?)? = nil,
        shouldFakeIPForMitM: (@Sendable (String) -> Bool)? = nil,
        bindDomesticSocket: (@Sendable (Int32) -> Void)? = nil,
        sendToTunnel: @escaping @Sendable (Data) -> Void,
        deliverToTUN: @escaping @Sendable ([Data]) -> Void
    ) {
        self.virtualDNSIP = SplitRules.parseIPv4HostOrder(virtualDNS) ?? 0x0A09_00FE
        self.remoteDNSIP = SplitRules.parseIPv4HostOrder(remoteDNS) ?? 0x0101_0101
        let parsedDom = Array(domesticDNS.prefix(4).compactMap { SplitRules.parseIPv4HostOrder($0) })
        self.domesticDNSIPs = parsedDom.isEmpty ? [0xDF05_0505, 0x771D_1D1D] : parsedDom
        self.strictPrivacyDNS = strictPrivacyDNS
        self.suppressHTTPSSVCB = suppressHTTPSSVCB
        self.fakeIPEnabled = fakeIPEnabled
        self.selectiveFakeIPForFastPath = selectiveFakeIPForFastPath
        self.directModeOnly = directModeOnly
        self.directIPv6Enabled = directIPv6Enabled && !strictPrivacyDNS
        self.domainProbeEnabled = domainProbeEnabled && fakeIPEnabled && !directModeOnly && !strictPrivacyDNS
        self.probeEndpoint = probeEndpoint
        self.probeQueryOverride = probeQueryOverride
        self.shouldFakeIPForMitM = shouldFakeIPForMitM
        self.bindDomesticSocket = bindDomesticSocket
        let normalizedBypass = Set(bypassDomains.map(Self.normalizeBypassDomain).filter { !$0.isEmpty })
        if !normalizedBypass.isEmpty {
            stateLock.withLock { $0.bypassDomains = normalizedBypass }
        }
        self.sendToTunnel = sendToTunnel
        self.deliverToTUN = deliverToTUN
        if self.domainProbeEnabled {
            // The prober queries through this interceptor, which owns the
            // DoH probe (preset endpoint, fixed bootstrap IPs, direct
            // `NWConnection` egress bypassing the tunnel — see
            // `probeDomesticA`).
            probeToken = DomainProber.shared.register { [weak self] host in
                guard let self else { return nil }
                if let override = self.probeQueryOverride {
                    return override(host)
                }
                return self.probeDomesticA(host: host)
            }
        }
    }

    public func stop() {
        if probeToken != 0 {
            DomainProber.shared.unregister(token: probeToken)
            probeToken = 0
        }
        stateLock.withLock { st in
            st.stopped = true
            st.pending.removeAll()
            st.cache.removeAll()
            st.domesticIPCache.removeAll()
        }
    }

    /// Updates VPN server / peer domain names that MUST always resolve via direct physical DNS
    /// (bypassing tunnel DNS, strictPrivacyDNS, FakeIP and AAAA suppression) to prevent
    /// domain+port DNS deadlocks (upstream v3.5.8 `bypassDomains`).
    public func setBypassDomains(_ domains: [String]) {
        let normalized = Set(domains.prefix(256).map(Self.normalizeBypassDomain).filter { !$0.isEmpty })
        stateLock.withLock { $0.bypassDomains = normalized }
    }

    public func isBypassDomain(_ raw: String) -> Bool {
        let q = Self.normalizeBypassDomain(raw)
        guard !q.isEmpty else { return false }
        return stateLock.withLock { $0.bypassDomains.contains(q) }
    }

    private static func normalizeBypassDomain(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        while s.hasSuffix(".") { s.removeLast() }
        if s.hasPrefix("[") && s.hasSuffix("]") {
            s = String(s.dropFirst().dropLast())
        }
        // Skip IPv4/IPv6 literals — only domain names need DNS bypass.
        if s.isEmpty || s.count > 253 || s.contains(":") || s.contains(" ")
            || SplitRules.parseIPv4HostOrder(s) != nil {
            return ""
        }
        return s
    }

    /// Domestic-vantage A query for domain probing, over the configured
    /// probe DoH endpoint (`probeEndpoint`, AliDNS by default) only.
    /// `nil` = failure/timeout,
    /// which the classifier sorts `proxy`; there is deliberately no
    /// plaintext-UDP fallback, so a DoH outage can never downgrade the probe
    /// to a cleartext domestic query.
    private func probeDomesticA(host: String) -> DomainProbeAnswer? {
        guard !stateLock.withLock({ $0.stopped }),
              let query = Self.buildAQuery(domain: host),
              let resp = Self.queryProbeDoH(query: query, endpoint: probeEndpoint),
              resp.count >= 12,
              resp[resp.startIndex] == query[query.startIndex],
              resp[resp.startIndex + 1] == query[query.startIndex + 1],
              (resp[resp.startIndex + 2] & 0x80) != 0 else { // QR=1
            return nil
        }
        let (rcode, ips) = Self.extractARecords(from: resp)
        let truncated = (resp[resp.startIndex + 2] & 0x02) != 0
        return DomainProbeAnswer(rcode: rcode, ipv4s: ips, truncated: truncated)
    }

    /// Registrable domain when `qname` is eligible for probe sorting, else nil.
    private func probeRegistrableDomain(for qname: String) -> String? {
        guard domainProbeEnabled,
              shouldFakeIPForMitM?(qname) != true,
              !FakeIPPool.shared.matchesFilter(qname),
              let reg = DomainProbeCacheKey.of(qname),
              CustomRuleEngine.shared.isUncoveredForProbe(domain: qname) else {
            return nil
        }
        return reg
    }

    /// Inspects outbound IPv4 packets read from TUN.
    /// Intercepts UDP packets destined to `virtualDNSIP:53` and returns remaining packets to send into `TsubasaEngine`.
    /// Zero-copy / zero-lock fast path when the burst contains no IPv4 UDP packets (99.9% of bulk TCP traffic).
    public func interceptOutbound(_ packets: [Data]) -> [Data] {
        var hasUDP = false
        for pkt in packets {
            if pkt.count >= 40 && pkt[pkt.startIndex + 9] == 17 {
                hasUDP = true
                break
            }
        }
        guard hasUDP else { return packets }
        if stateLock.withLock({ $0.stopped }) { return packets }

        var passthrough: [Data]? = nil
        for i in 0..<packets.count {
            let pkt = packets[i]
            if isVirtualDNSQuery(pkt) {
                if passthrough == nil {
                    var arr: [Data] = []
                    arr.reserveCapacity(packets.count - 1)
                    if i > 0 { arr.append(contentsOf: packets[0..<i]) }
                    passthrough = arr
                }
                handleOutboundDNS(pkt)
            } else {
                passthrough?.append(pkt)
            }
        }
        return passthrough ?? packets
    }

    /// Inspects inbound IPv4 packets delivered by `TsubasaEngine` before writing to TUN.
    /// Rewrites matching in-band remote DNS replies (`remoteDNSIP:53` -> `virtualDNSIP:53`) and drops duplicates already answered by domestic Smart-DNS.
    /// Zero-copy / zero-lock fast path when the burst contains no IPv4 UDP packets (all `LocalTCPBridge` TCP bursts).
    public func interceptInbound(_ packets: [Data]) -> [Data] {
        var hasUDP = false
        for pkt in packets {
            if pkt.count >= 40 && pkt[pkt.startIndex + 9] == 17 {
                hasUDP = true
                break
            }
        }
        guard hasUDP else { return packets }
        if stateLock.withLock({ $0.stopped }) { return packets }

        var out: [Data]? = nil
        for i in 0..<packets.count {
            let pkt = packets[i]
            if let handled = handleInboundMaybeDNS(pkt) {
                if out == nil {
                    var arr: [Data] = []
                    arr.reserveCapacity(packets.count)
                    if i > 0 { arr.append(contentsOf: packets[0..<i]) }
                    out = arr
                }
                if let rewritten = handled {
                    out?.append(rewritten)
                }
            } else {
                out?.append(pkt)
            }
        }
        return out ?? packets
    }

    // MARK: - Outbound DNS Handling

    private func isVirtualDNSQuery(_ pkt: Data) -> Bool {
        guard pkt.count >= 40 else { return false }
        return pkt.withUnsafeBytes { raw -> Bool in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            if (b[0] >> 4) != 4 { return false }
            if b[9] != 17 { return false } // IPPROTO_UDP
            let ihl = Int(b[0] & 0x0F) * 4
            if ihl < 20 || pkt.count < ihl + 20 { return false }
            let dstIP = (UInt32(b[16]) << 24) | (UInt32(b[17]) << 16) | (UInt32(b[18]) << 8) | UInt32(b[19])
            if dstIP != virtualDNSIP { return false }
            let dstPort = (UInt16(b[ihl + 2]) << 8) | UInt16(b[ihl + 3])
            return dstPort == 53
        }
    }

    private func handleOutboundDNS(_ pkt: Data) {
        guard let parsed = parseIPv4UDP(pkt), parsed.payload.count >= 12 else { return }
        let dns = parsed.payload
        let txID = (UInt16(dns[dns.startIndex]) << 8) | UInt16(dns[dns.startIndex + 1])

        guard let question = Self.parseDNSQuestion(dns) else {
            // Unparseable DNS payload: fall back cleanly to in-band tunnel DNS.
            forwardInBandToRemote(srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID, qname: "", qtype: 0, dnsPayload: dns, waitForDomestic: false)
            return
        }

        // Active VPN server & peer domain bypass (upstream v3.5.8): ALWAYS resolve via
        // direct physical/domestic DNS (even for AAAA or under strictPrivacyDNS, and
        // before cache/block/FakeIP) so server domain+port re-resolution NEVER
        // deadlocks through utun on Wi-Fi <-> 5G transitions.
        if isBypassDomain(question.qname) {
            dnsQueue.async { [weak self] in
                guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
                if let resp = self.queryDomesticDNS(query: dns, timeoutMs: 800) {
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    self.deliverToTUN([ipPkt])
                } else if let servfail = Self.buildServFailResponse(for: dns) {
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: servfail
                    )
                    self.deliverToTUN([ipPkt])
                }
            }
            return
        }

        // Fast synthetic empty NOERROR for AAAA (28), and SVCB (64) / HTTPS (65) when suppressHTTPSSVCB is enabled:
        // - Prevents iOS/macOS Safari & URLSession from following `ipv6hint` records onto blackholed
        //   dual-stack campus/CERNET IPv6 networks (`2001:da8:...`) outside our IPv4 tunnel;
        // - Prevents `alpn=h3` from pushing web traffic onto HTTP/3 UDP/FEC instead of our faster BBR Streams.
        // With direct-IPv6 opted in, a direct-judged domain instead resolves a
        // real AAAA from domestic DNS (the provider stops claiming the IPv6
        // default route, so the connection goes native-direct). Anything not
        // positively judged direct keeps the empty reply — no leak by default.
        if question.qtype == 28 {
            if directIPv6Enabled, isDirectIPv6Eligible(qname: question.qname) {
                answerDirectAAAA(parsed: parsed, dns: dns, qname: question.qname, txID: txID)
            } else {
                deliverEmptyNoError(parsed: parsed, dns: dns)
            }
            return
        }
        if suppressHTTPSSVCB && (question.qtype == 64 || question.qtype == 65) {
            deliverEmptyNoError(parsed: parsed, dns: dns)
            return
        }

        // Audit P0-11 (D1): rules are evaluated BEFORE the cache.
        // A domain cached as a real IP and later changed to
        // block/lane/proxy/MitM/probe kept returning the stale real
        // IP for the cache TTL, bypassing the new rule entirely.
        let customHit = CustomRuleEngine.shared.matchDomain(question.qname)
        let cKey = CacheKey(qname: question.qname, qtype: question.qtype)
        let now: ContinuousClock.Instant = .now
        // Probe-sorted domains always answer FakeIP immediately; a stale cached
        // real-IP answer (e.g. from the pre-probe race) must not short-circuit.
        let probeReg = question.qtype == 1 ? probeRegistrableDomain(for: question.qname) : nil
        let fakeIPWouldApply = question.qtype == 1
            && ((selectiveFakeIPForFastPath
                    && (shouldFakeIPForMitM?(question.qname) == true
                        || customHit.flatMap { CustomRuleEngine.laneSpec(of: $0.action) } != nil))
                || (fakeIPEnabled && !selectiveFakeIPForFastPath
                    && !FakeIPPool.shared.matchesFilter(question.qname)))
        if customHit == nil, probeReg == nil, !fakeIPWouldApply {
            if let cached = stateLock.withLock({ $0.cache[cKey] }), cached.expiresAt > now {
                var resp = cached.dnsPayload
                if resp.count >= 2 {
                    resp[resp.startIndex] = UInt8(txID >> 8)
                    resp[resp.startIndex + 1] = UInt8(txID & 0xFF)
                }
                let ipPkt = Self.buildIPv4UDP(
                    srcIP: virtualDNSIP, srcPort: 53,
                    dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                    payload: resp
                )
                deliverToTUN([ipPkt])
                return
            }
        }

        // Ordered custom rules (block) before FakeIP allocation.
        if customHit?.action == "block" {
            CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: "block", by: customHit?.by ?? "block")
            if let nxResp = Self.buildNXDomainResponse(for: dns) {
                let ipPkt = Self.buildIPv4UDP(
                    srcIP: virtualDNSIP, srcPort: 53,
                    dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                    payload: nxResp
                )
                deliverToTUN([ipPkt])
            }
            return
        }

        // Domain-probe sorting: rule-uncovered A queries answer FakeIP
        // immediately (never wait for the probe) and kick an async AliDNS
        // DoH probe; the cached whole-site verdict decides subsequent connections
        // in `LocalTCPBridge`. No fresh verdict yet = proxy for now.
        if let probeReg, question.qtype == 1 {
            let fakeIP = FakeIPPool.shared.allocate(domain: question.qname)
            if let resp = Self.buildAResponse(for: dns, ipv4HostOrder: fakeIP, ttl: 1) {
                let verdict = DomainProbeStore.shared.freshEntry(forHost: question.qname)?.verdict
                if verdict == nil {
                    DomainProber.shared.kickIfNeeded(host: question.qname)
                }
                CustomRuleEngine.shared.recordDecision(
                    domain: question.qname,
                    verdict: verdict?.rawValue ?? "proxy",
                    by: verdict == nil ? "probe-pending" : "probe-cache",
                    ipv4s: [fakeIP]
                )
                let ipPkt = Self.buildIPv4UDP(
                    srcIP: virtualDNSIP, srcPort: 53,
                    dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                    payload: resp
                )
                deliverToTUN([ipPkt])
                return
            }
        }

        // Tier 3 Hybrid Fast-Path selective FakeIP:
        // Only allocate FakeIP (198.18.0.0/16) for MitM/rewrite/module hostnames so they enter
        // Swift LocalTCPBridge -> MitMStreamEndpoint. Every other domain gets real IPs so:
        // - direct domains bypass utun via iOS excludedRoutes at line rate, and
        // - non-MitM proxy TCP + native UDP/QUIC ride the Go Raw-IP Fast Path directly!
        if selectiveFakeIPForFastPath && question.qtype == 1 {
            let laneHit = customHit.flatMap { CustomRuleEngine.laneSpec(of: $0.action) } != nil
            if laneHit || shouldFakeIPForMitM?(question.qname) == true {
                let fakeIP = FakeIPPool.shared.allocate(domain: question.qname)
                if let resp = Self.buildAResponse(for: dns, ipv4HostOrder: fakeIP, ttl: 1) {
                    let preview = CustomRuleEngine.shared.evaluate(domain: question.qname)
                    CustomRuleEngine.shared.recordDecision(
                        domain: question.qname,
                        verdict: preview.verdict == "auto" ? "proxy" : preview.verdict,
                        by: "fakeip-mitm/\(preview.matchedBy)",
                        ipv4s: [fakeIP]
                    )
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    deliverToTUN([ipPkt])
                    return
                }
            }
        } else if fakeIPEnabled && question.qtype == 1 {
            // Legacy full FakeIP mode (198.18.0.0/16) used by the pure-Swift fallback engine.
            if !FakeIPPool.shared.matchesFilter(question.qname) {
                let fakeIP = FakeIPPool.shared.allocate(domain: question.qname)
                if let resp = Self.buildAResponse(for: dns, ipv4HostOrder: fakeIP, ttl: 1) {
                    let preview = CustomRuleEngine.shared.evaluate(domain: question.qname)
                    CustomRuleEngine.shared.recordDecision(
                        domain: question.qname,
                        verdict: preview.verdict == "auto" ? "proxy" : preview.verdict,
                        by: "fakeip/\(preview.matchedBy)",
                        ipv4s: [fakeIP]
                    )
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    deliverToTUN([ipPkt])
                    return
                }
            } else {
                // Matched `fake-ip-filter`: resolve real IP via domestic DNS directly (fallback to tunnel).
                dnsQueue.async { [weak self] in
                    guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
                    if let resp = self.queryDomesticDNS(query: dns, timeoutMs: 700) {
                        let (_, ips) = Self.extractARecords(from: resp)
                        if !ips.isEmpty {
                            CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: "direct", by: "fake-ip-filter", ipv4s: ips)
                        }
                        self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                        let ipPkt = Self.buildIPv4UDP(
                            srcIP: self.virtualDNSIP, srcPort: 53,
                            dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                            payload: resp
                        )
                        self.deliverToTUN([ipPkt])
                    } else if let servfail = Self.buildServFailResponse(for: dns) {
                        // Direct-judged: fail closed, never fall back
                        // to tunnel DNS and change the exit (D7).
                        self.deliverToTUN([Self.buildIPv4UDP(
                            srcIP: self.virtualDNSIP, srcPort: 53,
                            dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                            payload: servfail
                        )])
                    }
                }
                return
            }
        }

        // In Direct mode, resolve all non-blocked/non-MitM domains directly via domestic DNS.
        if directModeOnly {
            dnsQueue.async { [weak self] in
                guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
                if let resp = self.queryDomesticDNS(query: dns, timeoutMs: 1200) {
                    let (_, ips) = Self.extractARecords(from: resp)
                    if !ips.isEmpty {
                        CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: "direct", by: "direct-mode", ipv4s: ips)
                    }
                    self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    self.deliverToTUN([ipPkt])
                } else if let servfail = Self.buildServFailResponse(for: dns) {
                    self.deliverToTUN([Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: servfail
                    )])
                }
            }
            return
        }

        // Custom rule routing (proxy / direct) using real IP resolution.
        if let customHit {
            if CustomRuleEngine.laneSpec(of: customHit.action) != nil {
                CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: customHit.action, by: customHit.by)
                forwardInBandToRemote(
                    srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                    qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                    waitForDomestic: false
                )
                return
            } else if customHit.action == "proxy" {
                CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: "proxy", by: customHit.by)
                forwardInBandToRemote(
                    srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                    qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                    waitForDomestic: false
                )
                return
            } else if customHit.action == "direct" {
                CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: "direct", by: customHit.by)
                dnsQueue.async { [weak self] in
                    guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
                    if let resp = self.queryDomesticDNS(query: dns, timeoutMs: 700) {
                        let (_, ips) = Self.extractARecords(from: resp)
                        if !ips.isEmpty {
                            CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: "direct", by: customHit.by, ipv4s: ips)
                        }
                        self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                        let ipPkt = Self.buildIPv4UDP(
                            srcIP: self.virtualDNSIP, srcPort: 53,
                            dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                            payload: resp
                        )
                        self.deliverToTUN([ipPkt])
                    } else if let servfail = Self.buildServFailResponse(for: dns) {
                        // Direct-judged: fail closed, never fall back
                        // to tunnel DNS and change the exit (D7).
                        self.deliverToTUN([Self.buildIPv4UDP(
                            srcIP: self.virtualDNSIP, srcPort: 53,
                            dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                            payload: servfail
                        )])
                    }
                }
                return
            }
        }

        let key = PendingKey(srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                             qname: question.qname, qtype: question.qtype)

        // Strict Privacy DNS mode: all unmatched domains go exclusively through encrypted tunnel DNS.
        if strictPrivacyDNS {
            forwardInBandToRemote(
                srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                waitForDomestic: false
            )
            return
        }

        if question.qtype == 1 {
            // Unknown A query: concurrent Smart-DNS race (domestic direct vs in-band tunnel 1.1.1.1),
            // accepting domestic replies strictly against externally imported CN/direct IPv4 CIDRs.
            let pq = forwardInBandToRemote(
                srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
                qname: question.qname, qtype: question.qtype, dnsPayload: dns,
                waitForDomestic: true
            )
            dnsQueue.async { [weak self] in
                guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
                let domResp = self.queryDomesticDNS(query: dns, timeoutMs: 450)
                let acceptDomestic: Bool
                var domARecords: [UInt32] = []
                if let domResp {
                    let (rcode, aRecords) = Self.extractARecords(from: domResp)
                    domARecords = aRecords
                    if rcode == 0 && !aRecords.isEmpty {
                        if self.selectiveFakeIPForFastPath {
                            acceptDomestic = aRecords.allSatisfy { ip in
                                if let dec = CustomRuleEngine.shared.matchOrdered(domain: question.qname, realIP: ip) {
                                    return dec.action == "direct"
                                }
                                return CustomRuleEngine.shared.isImportedDirectIPv4(ip)
                            }
                        } else {
                            acceptDomestic = aRecords.allSatisfy {
                                CustomRuleEngine.shared.isImportedDirectIPv4($0)
                            }
                        }
                    } else {
                        acceptDomestic = false
                    }
                } else {
                    acceptDomestic = false
                }

                enum Action {
                    case deliverDomestic(Data)
                    case deliverBufferedRemote(Data)
                    case none
                }
                let action: Action = self.stateLock.withLock { st in
                    guard !st.stopped, let cur = st.pending[key], cur === pq else { return .none }
                    if cur.resolved {
                        st.pending.removeValue(forKey: key)
                        return .none
                    }
                    cur.domesticFinished = true
                    if acceptDomestic, let domResp {
                        cur.resolved = true
                        st.pending.removeValue(forKey: key)
                        return .deliverDomestic(domResp)
                    }
                    if let remote = cur.bufferedRemoteDNS {
                        cur.resolved = true
                        cur.bufferedRemoteDNS = nil
                        st.pending.removeValue(forKey: key)
                        return .deliverBufferedRemote(remote)
                    }
                    return .none
                }

                switch action {
                case .deliverDomestic(let resp):
                    if !domARecords.isEmpty {
                        CustomRuleEngine.shared.recordDecision(domain: question.qname, verdict: "direct", by: "smart-dns-cn", ipv4s: domARecords)
                    }
                    self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    self.deliverToTUN([ipPkt])
                case .deliverBufferedRemote(let resp):
                    self.cacheResponse(qname: question.qname, qtype: question.qtype, resp: resp)
                    let ipPkt = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                        payload: resp
                    )
                    self.deliverToTUN([ipPkt])
                case .none:
                    break
                }
            }
            return
        }

        // Other query types (TXT, SRV, MX, and HTTPS/SVCB when suppressHTTPSSVCB is false) for non-direct domains -> clean tunnel DNS.
        forwardInBandToRemote(
            srcIP: parsed.srcIP, srcPort: parsed.srcPort, txID: txID,
            qname: question.qname, qtype: question.qtype, dnsPayload: dns,
            waitForDomestic: false
        )
    }

    private func deliverEmptyNoError(parsed: ParsedUDP, dns: Data) {
        if let emptyResp = Self.buildEmptyNoErrorResponse(for: dns) {
            let ipPkt = Self.buildIPv4UDP(
                srcIP: virtualDNSIP, srcPort: 53,
                dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                payload: emptyResp
            )
            deliverToTUN([ipPkt])
        }
    }

    /// Whether `qname` may resolve a real AAAA for native IPv6 direct egress.
    /// Layer-1 leak tightening: only an explicit direct judgement counts —
    /// a direct custom/geosite/MATCH rule (via `evaluate`), or direct mode
    /// itself. Proxy/block/lane verdicts are explicitly rejected and can
    /// never be overridden by a domain-probe direct verdict or a
    /// fake-ip-filter hit (anycast IP-check sites were probe-judged direct
    /// and leaked the domestic IPv6); probe/filter alone no longer suffice
    /// either, since `evaluate` defaults uncovered names to proxy. MitM
    /// hostnames (must stay on FakeIP so rewriting sees the flow) and
    /// strict-privacy DNS (folded into `directIPv6Enabled`) never qualify.
    func isDirectIPv6Eligible(qname: String) -> Bool {
        guard directIPv6Enabled else { return false }
        if shouldFakeIPForMitM?(qname) == true { return false }
        let verdict = CustomRuleEngine.shared.evaluate(domain: qname).verdict
        if verdict == "proxy" || verdict == "block"
            || CustomRuleEngine.laneSpec(of: verdict) != nil {
            // Direct mode has no proxy verdicts to honour; block/lane still bind.
            if !(directModeOnly && verdict == "proxy") { return false }
        }
        if directModeOnly { return true }
        return verdict == "direct"
    }

    /// Major mainland-China IPv6 allocations (operator/cloud supernets).
    /// AAAA answers for direct-judged domains are filtered to these (plus
    /// user-imported IPv6 direct CIDRs): a misjudged foreign site then gets
    /// no usable AAAA instead of a native-direct connection that exposes
    /// the domestic IPv6. Fail-closed: an unlisted domestic address just
    /// falls back to direct IPv4.
    static let chinaIPv6Prefixes: [IPv6CIDR] = [
        "240e::/20",        // China Telecom
        "2409:8000::/20",   // China Mobile
        "2408:8000::/20",   // China Unicom
        "240c:c000::/20",   // CERNET2
        "240d:4000::/21",   // CERNET
        "2001:da8::/32",    // CERNET
        "2001:250::/32",    // CERNET
        "2408:4000::/22",   // Alibaba Cloud CN
        "2400:3200::/32",   // Alibaba
        "2402:4e00::/32",   // Tencent
        "240c:4000::/22",   // Baidu
        "240a:c000::/20",   // Sinopec / CN enterprise
    ].compactMap(IPv6CIDR.parse)

    static func isChinaIPv6(_ addr: [UInt8]) -> Bool {
        guard addr.count == 16 else { return false }
        if chinaIPv6Prefixes.contains(where: { $0.contains(addr) }) { return true }
        // User-imported IPv6 direct networks count as domestic too.
        if let hit = CustomRuleEngine.shared.matchIPv6(addr),
           hit.action == "direct", hit.by.hasPrefix("direct-cidr:") {
            return true
        }
        return false
    }

    /// Filters a domestic AAAA response to China IPv6 addresses only.
    /// Keeps the question and non-AAAA answers (e.g. CNAME) verbatim,
    /// drops authority/additional sections, and returns nil when no
    /// domestic AAAA remains (caller answers empty NOERROR). Returns the
    /// kept/dropped counts for logging.
    static func filterChinaAAAA(
        response: Data
    ) -> (data: Data, kept: Int, dropped: Int)? {
        let b = [UInt8](response)
        guard b.count >= 12 else { return nil }
        let qd = (Int(b[4]) << 8) | Int(b[5])
        let an = (Int(b[6]) << 8) | Int(b[7])
        var off = 12
        for _ in 0..<qd {
            guard let next = skipDNSName(b, from: off), next + 4 <= b.count else { return nil }
            off = next + 4
        }
        let questionEnd = off
        var keptRecords: [[UInt8]] = []
        var kept = 0, dropped = 0
        for _ in 0..<an {
            let start = off
            guard let nameEnd = skipDNSName(b, from: off), nameEnd + 10 <= b.count else { return nil }
            let type = (Int(b[nameEnd]) << 8) | Int(b[nameEnd + 1])
            let rdlen = (Int(b[nameEnd + 8]) << 8) | Int(b[nameEnd + 9])
            let end = nameEnd + 10 + rdlen
            guard end <= b.count else { return nil }
            if type == 28 {
                let addr = Array(b[(nameEnd + 10)..<end])
                if rdlen == 16, isChinaIPv6(addr) {
                    keptRecords.append(Array(b[start..<end])); kept += 1
                } else {
                    dropped += 1
                }
            } else {
                keptRecords.append(Array(b[start..<end]))
            }
            off = end
        }
        guard kept > 0 else { return nil }
        var out = Array(b[0..<questionEnd])
        out[6] = UInt8(keptRecords.count >> 8)
        out[7] = UInt8(keptRecords.count & 0xFF)
        out[8] = 0; out[9] = 0; out[10] = 0; out[11] = 0
        for r in keptRecords { out.append(contentsOf: r) }
        return (Data(out), kept, dropped)
    }

    /// Real AAAA for a direct-judged domain via domestic DNS, cached like any
    /// other answer. Domestic failure falls back to the empty NOERROR reply
    /// (client uses IPv4) rather than tunnel DNS, whose overseas-vantage
    /// AAAA could send a direct domain to a far-away IPv6 endpoint.
    private func answerDirectAAAA(
        parsed: ParsedUDP,
        dns: Data,
        qname: String,
        txID: UInt16
    ) {
        let cKey = CacheKey(qname: qname, qtype: 28)
        if let cached = stateLock.withLock({ $0.cache[cKey] }),
           cached.expiresAt > ContinuousClock.Instant.now {
            var resp = cached.dnsPayload
            if resp.count >= 2 {
                resp[resp.startIndex] = UInt8(txID >> 8)
                resp[resp.startIndex + 1] = UInt8(txID & 0xFF)
            }
            deliverToTUN([Self.buildIPv4UDP(
                srcIP: virtualDNSIP, srcPort: 53,
                dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                payload: resp
            )])
            return
        }
        dnsQueue.async { [weak self] in
            guard let self, !self.stateLock.withLock({ $0.stopped }) else { return }
            if let resp = self.queryDomesticDNS(query: dns, timeoutMs: 700),
               let filtered = Self.filterChinaAAAA(response: resp) {
                self.cacheResponse(qname: qname, qtype: 28, resp: filtered.data)
                self.deliverToTUN([Self.buildIPv4UDP(
                    srcIP: self.virtualDNSIP, srcPort: 53,
                    dstIP: parsed.srcIP, dstPort: parsed.srcPort,
                    payload: filtered.data
                )])
            } else {
                // No domestic AAAA (or domestic DNS failed): empty NOERROR,
                // client falls back to direct IPv4 — never leak foreign AAAA
                // onto the native IPv6 path.
                self.deliverEmptyNoError(parsed: parsed, dns: dns)
            }
        }
    }

    @discardableResult
    private func forwardInBandToRemote(
        srcIP: UInt32,
        srcPort: UInt16,
        txID: UInt16,
        qname: String,
        qtype: UInt16,
        dnsPayload: Data,
        waitForDomestic: Bool
    ) -> PendingQuery {
        let key = PendingKey(srcIP: srcIP, srcPort: srcPort, txID: txID,
                             qname: qname, qtype: qtype)
        let pq: PendingQuery = stateLock.withLock { st in
            // Prune stale pending entries (> 6s) and enforce a hard
            // cap (audit D3): a query flood must not grow this map
            // (each entry can buffer a full response) without limit.
            if st.pending.count > 32 {
                let cutoff: ContinuousClock.Instant = .now - .seconds(6)
                st.pending = st.pending.filter { $0.value.createdAt > cutoff }
            }
            // Identical retransmission reuses the in-flight entry so
            // the domestic race's identity check keeps working and
            // the answer is delivered exactly once.
            if let existing = st.pending[key], !existing.resolved {
                return existing
            }
            if st.pending.count >= 512,
               let oldest = st.pending.min(by: { $0.value.createdAt < $1.value.createdAt })?.key {
                st.pending.removeValue(forKey: oldest)
            }
            let fresh = PendingQuery(key: key, qname: qname, qtype: qtype)
            fresh.domesticFinished = !waitForDomestic
            st.pending[key] = fresh
            return fresh
        }

        let rewritten = Self.buildIPv4UDP(
            srcIP: srcIP, srcPort: srcPort,
            dstIP: remoteDNSIP, dstPort: 53,
            payload: dnsPayload
        )
        sendToTunnel(rewritten)
        return pq
    }

    // MARK: - Inbound Remote DNS Reply Handling

    /// Returns `nil` if packet is NOT a pending remote DNS reply (pass through unchanged).
    /// Returns `.some(nil)` if packet WAS a duplicate remote DNS reply that should be dropped.
    /// Returns `.some(data)` with the rewritten DNS reply (`srcIP = virtualDNSIP`) ready for TUN.
    private func handleInboundMaybeDNS(_ pkt: Data) -> Data?? {
        guard pkt.count >= 40 else { return nil }
        let isRemoteReply = pkt.withUnsafeBytes { raw -> Bool in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            if (b[0] >> 4) != 4 || b[9] != 17 { return false }
            let ihl = Int(b[0] & 0x0F) * 4
            if ihl < 20 || pkt.count < ihl + 20 { return false }
            let srcIP = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16) | (UInt32(b[14]) << 8) | UInt32(b[15])
            if srcIP != remoteDNSIP { return false }
            let srcPort = (UInt16(b[ihl]) << 8) | UInt16(b[ihl + 1])
            return srcPort == 53
        }
        guard isRemoteReply, let parsed = parseIPv4UDP(pkt), parsed.payload.count >= 12 else { return nil }
        let dns = parsed.payload
        let txID = (UInt16(dns[dns.startIndex]) << 8) | UInt16(dns[dns.startIndex + 1])
        // Audit P0-11 (D2): match on the full question, not just the
        // socket tuple + TXID. A reply whose question does not match
        // a pending query is dropped, never delivered or cached
        // under another query's name.
        let replyQuestion = Self.parseDNSQuestion(dns)

        enum Decision {
            case notOurs
            case dropDuplicate
            case deliverNow(key: PendingKey, qname: String, qtype: UInt16)
            case deferBriefly(key: PendingKey, PendingQuery)
        }

        let dec: Decision = stateLock.withLock { st in
            let key: PendingKey?
            if let rq = replyQuestion {
                let exact = PendingKey(srcIP: parsed.dstIP, srcPort: parsed.dstPort,
                                       txID: txID, qname: rq.qname, qtype: rq.qtype)
                key = st.pending[exact] != nil ? exact : nil
            } else {
                // Question-less reply: only usable when exactly one
                // pending query shares the tuple (legacy forward of
                // an unparseable query).
                let candidates = st.pending.keys.filter {
                    $0.srcIP == parsed.dstIP && $0.srcPort == parsed.dstPort && $0.txID == txID
                }
                key = candidates.count == 1 ? candidates[0] : nil
            }
            guard let key, let pq = st.pending[key] else {
                // Tuple matches a pending query but the question
                // does not: forged/mismatched reply — drop it
                // instead of passing it to the app.
                let tupleKnown = st.pending.keys.contains {
                    $0.srcIP == parsed.dstIP && $0.srcPort == parsed.dstPort && $0.txID == txID
                }
                return tupleKnown ? .dropDuplicate : .notOurs
            }
            if pq.resolved {
                st.pending.removeValue(forKey: key)
                return .dropDuplicate
            }
            if pq.domesticFinished {
                pq.resolved = true
                st.pending.removeValue(forKey: key)
                return .deliverNow(key: key, qname: pq.qname, qtype: pq.qtype)
            }
            // Rare case: tunnel answered before domestic DNS -> hold briefly (60ms) so fast domestic CN IP can win.
            pq.bufferedRemoteDNS = dns
            return .deferBriefly(key: key, pq)
        }

        switch dec {
        case .notOurs:
            return nil
        case .dropDuplicate:
            return .some(nil)
        case .deliverNow(_, let qname, let qtype):
            if !qname.isEmpty {
                cacheResponse(qname: qname, qtype: qtype, resp: dns)
            }
            let rewritten = Self.buildIPv4UDP(
                srcIP: virtualDNSIP, srcPort: 53,
                dstIP: parsed.dstIP, dstPort: parsed.dstPort,
                payload: dns
            )
            return .some(rewritten)
        case .deferBriefly(let key, let pq):
            dnsQueue.asyncAfter(deadline: .now() + .milliseconds(60)) { [weak self] in
                guard let self else { return }
                let toSend: (Data, String, UInt16)? = self.stateLock.withLock { st in
                    guard !st.stopped, let cur = st.pending[key], cur === pq, !cur.resolved, let buf = cur.bufferedRemoteDNS else {
                        return nil
                    }
                    cur.resolved = true
                    cur.bufferedRemoteDNS = nil
                    st.pending.removeValue(forKey: key)
                    return (buf, cur.qname, cur.qtype)
                }
                if let (resp, qname, qtype) = toSend {
                    if !qname.isEmpty {
                        self.cacheResponse(qname: qname, qtype: qtype, resp: resp)
                    }
                    let rewritten = Self.buildIPv4UDP(
                        srcIP: self.virtualDNSIP, srcPort: 53,
                        dstIP: parsed.dstIP, dstPort: parsed.dstPort,
                        payload: resp
                    )
                    self.deliverToTUN([rewritten])
                }
            }
            return .some(nil)
        }
    }

    // MARK: - Domain-Probe DoH Query

    /// Default (AliDNS) probe endpoint, kept for callers/tests that do not
    /// pass a preset. Bootstrap IPs are dialed directly (no DNS lookup for
    /// the resolver itself); the TLS SNI / certificate hostname is the
    /// endpoint host regardless of which bootstrap IP answers.
    static let probeDoHHost = DNSProbeEndpoint.aliyun.host
    static let probeDoHBootstrapIPs = DNSProbeEndpoint.aliyun.bootstrapIPs
    /// Overall probe budget across both bootstrap IPs (~2 s). The first
    /// attempt is capped at half the remaining budget so a hung primary
    /// still leaves time for the backup; a fast failure hands the backup
    /// nearly the whole budget. Expiry sorts `proxy` (see classifier).
    static let probeDoHTimeout: TimeInterval = 2.0

    /// Synchronous DoH query for the probe. Extension-originated
    /// `NWConnection` sockets bypass `utun` and egress via the physical
    /// interface (see `DirectTCPEndpoint`), so this is a local direct
    /// connection, never through the tunnel. Returns the raw DNS response
    /// message, or `nil` on any failure — callers must not fall back to
    /// plaintext UDP.
    private static func queryProbeDoH(
        query: Data,
        endpoint: DNSProbeEndpoint,
        timeout: TimeInterval = probeDoHTimeout
    ) -> Data? {
        let deadline = DispatchTime.now() + timeout
        for (index, bootstrapIP) in endpoint.bootstrapIPs.enumerated() {
            let remainingNs = Int64(bitPattern: deadline.uptimeNanoseconds)
                - Int64(bitPattern: DispatchTime.now().uptimeNanoseconds)
            let remaining = Double(remainingNs) / 1_000_000_000
            guard remaining > 0.05 else { break }
            let attemptsLeft = Double(endpoint.bootstrapIPs.count - index)
            let session = DoHSession(query: query, endpoint: endpoint, bootstrapIP: bootstrapIP)
            if let resp = session?.run(timeout: remaining / attemptsLeft) {
                return resp
            }
        }
        return nil
    }

    /// One TLS connection to a bootstrap IP carrying a single HTTP/1.1 DoH
    /// POST. Certificate validation is the system default (chain + hostname
    /// against the SNI name); no verify block is installed, so an invalid
    /// certificate fails the probe instead of being accepted.
    private final class DoHSession: @unchecked Sendable {
        private let conn: NWConnection
        private let request: Data
        private let queue = DispatchQueue(label: "com.yamabiko.domainprobe.doh", qos: .userInitiated)
        private let semaphore = DispatchSemaphore(value: 0)
        private struct State {
            var buffer = Data()
            var finished = false
            var result: Data?
        }
        private let lock = OSAllocatedUnfairLock(initialState: State())

        init?(query: Data, endpoint: DNSProbeEndpoint, bootstrapIP: String) {
            guard let ipv4 = IPv4Address(bootstrapIP),
                  let port = NWEndpoint.Port(rawValue: UInt16(clamping: endpoint.port)) else { return nil }
            let tlsOptions = NWProtocolTLS.Options()
            let secOptions = tlsOptions.securityProtocolOptions
            sec_protocol_options_set_min_tls_protocol_version(secOptions, .TLSv12)
            endpoint.host.withCString { cStr in
                sec_protocol_options_set_tls_server_name(secOptions, cStr)
            }
            "http/1.1".withCString { cStr in
                sec_protocol_options_add_tls_application_protocol(secOptions, cStr)
            }
            let tcpOptions = NWProtocolTCP.Options()
            tcpOptions.noDelay = true
            let params = NWParameters(tls: tlsOptions, tcp: tcpOptions)
            self.conn = NWConnection(to: .hostPort(host: .ipv4(ipv4), port: port), using: params)
            self.request = PacketDNSInterceptor.buildDoHRequest(query: query, endpoint: endpoint)
        }

        /// Blocks the calling (probe) thread until the response body is
        /// complete, the connection fails, or `timeout` expires.
        func run(timeout: TimeInterval) -> Data? {
            conn.stateUpdateHandler = { [weak self] state in
                switch state {
                case .failed, .cancelled:
                    self?.finish(nil)
                case .waiting(let error):
                    // TLS failures (e.g. certificate validation) surface as
                    // `.waiting`; fail fast so the backup IP gets its turn.
                    // Other waiting states (path changes) ride out the
                    // attempt timeout.
                    if case .tls = error { self?.finish(nil) }
                default:
                    break
                }
            }
            conn.start(queue: queue)
            // `NWConnection` queues the send until TLS is ready.
            conn.send(content: request, completion: .contentProcessed { [weak self] error in
                if error != nil { self?.finish(nil) }
            })
            pumpReceive()
            let waited = semaphore.wait(timeout: .now() + timeout)
            conn.cancel()
            guard waited == .success else { return nil }
            return lock.withLock { $0.result }
        }

        private func pumpReceive() {
            conn.receive(minimumIncompleteLength: 1, maximumLength: 16384) { [weak self] data, _, isComplete, error in
                guard let self else { return }
                let ended = isComplete || error != nil
                let parsed: DoHHTTPParseResult = self.lock.withLock { st in
                    if let data, !data.isEmpty { st.buffer.append(data) }
                    if st.buffer.count > 256 * 1024 { return .invalid }
                    return PacketDNSInterceptor.parseDoHHTTPResponse(st.buffer, endOfStream: ended)
                }
                switch parsed {
                case .complete(let body):
                    self.finish(body)
                case .invalid:
                    self.finish(nil)
                case .incomplete:
                    if ended { self.finish(nil) } else { self.pumpReceive() }
                }
            }
        }

        private func finish(_ result: Data?) {
            let first = lock.withLock { st -> Bool in
                if st.finished { return false }
                st.finished = true
                st.result = result
                return true
            }
            if first { semaphore.signal() }
        }
    }

    /// HTTP/1.1 DoH request (RFC 8484 wire format). The body is the plain
    /// DNS message from `buildAQuery`, which carries no EDNS OPT record —
    /// so no ECS (EDNS Client Subnet) is sent; the resolver sees only the
    /// connection's own source address, which is the domestic vantage point
    /// the probe wants.
    static func buildDoHRequest(query: Data) -> Data {
        buildDoHRequest(query: query, endpoint: .aliyun)
    }

    static func buildDoHRequest(query: Data, endpoint: DNSProbeEndpoint) -> Data {
        let hostHeader = endpoint.port == 443 ? endpoint.host : "\(endpoint.host):\(endpoint.port)"
        var req = Data(
            ("POST \(endpoint.path) HTTP/1.1\r\n"
                + "Host: \(hostHeader)\r\n"
                + "Content-Type: application/dns-message\r\n"
                + "Accept: application/dns-message\r\n"
                + "Content-Length: \(query.count)\r\n"
                + "Connection: close\r\n"
                + "\r\n").utf8
        )
        req.append(query)
        return req
    }

    enum DoHHTTPParseResult: Equatable {
        /// More bytes needed (only returned when `endOfStream == false`).
        case incomplete
        /// Malformed response, non-200 status, wrong content type, oversized
        /// header/body, or a body cut short by end-of-stream.
        case invalid
        /// Complete response body (the DNS message).
        case complete(Data)
    }

    /// Pure parser for the DoH HTTP/1.1 response: status line, headers,
    /// and a `Content-Length`, `chunked`, or close-delimited body. Safe to
    /// call incrementally on a growing buffer; `endOfStream` marks that no
    /// more bytes will arrive.
    static func parseDoHHTTPResponse(_ data: Data, endOfStream: Bool = false) -> DoHHTTPParseResult {
        let maxHeaderBytes = 16 * 1024
        let maxBodyBytes = 65_535 // largest possible DNS message
        let bytes = [UInt8](data)

        guard let headerEnd = findDoubleCRLF(bytes, from: 0) else {
            return (endOfStream || bytes.count > maxHeaderBytes) ? .invalid : .incomplete
        }
        guard headerEnd <= maxHeaderBytes,
              let headerText = String(bytes: bytes[0..<headerEnd], encoding: .ascii) else {
            return .invalid
        }
        let lines = headerText.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else { return .invalid }
        let statusParts = statusLine.split(separator: " ", omittingEmptySubsequences: true)
        guard statusParts.count >= 2, statusParts[0].hasPrefix("HTTP/"),
              let status = Int(statusParts[1]), status == 200 else {
            return .invalid
        }
        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return .invalid }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return .invalid }
            headers[name] = value
        }
        if let contentType = headers["content-type"] {
            let mediaType = contentType.split(separator: ";", omittingEmptySubsequences: false).first?
                .trimmingCharacters(in: .whitespaces).lowercased()
            guard mediaType == "application/dns-message" else { return .invalid }
        }

        let body = Array(bytes[(headerEnd + 4)...])
        let transferEncoding = headers["transfer-encoding"]?.lowercased() ?? ""
        if transferEncoding.split(separator: ",").contains(where: {
            $0.trimmingCharacters(in: .whitespaces) == "chunked"
        }) {
            return decodeChunkedBody(body, endOfStream: endOfStream, maxBodyBytes: maxBodyBytes)
        }
        if let lengthValue = headers["content-length"] {
            guard let length = Int(lengthValue), length >= 0, length <= maxBodyBytes else {
                return .invalid
            }
            guard body.count >= length else { return endOfStream ? .invalid : .incomplete }
            return .complete(Data(body.prefix(length)))
        }
        // Close-delimited body (we send `Connection: close`).
        guard body.count <= maxBodyBytes else { return .invalid }
        return endOfStream ? .complete(Data(body)) : .incomplete
    }

    private static func decodeChunkedBody(
        _ body: [UInt8],
        endOfStream: Bool,
        maxBodyBytes: Int
    ) -> DoHHTTPParseResult {
        var offset = 0
        var out: [UInt8] = []
        var chunks = 0
        while true {
            chunks += 1
            guard chunks <= 4096 else { return .invalid }
            // Chunk-size line, optionally with `;extensions`.
            guard let lineEnd = findCRLF(body, from: offset) else {
                let pending = body.count - offset
                return (endOfStream || pending > 64) ? .invalid : .incomplete
            }
            guard let sizeText = String(bytes: body[offset..<lineEnd], encoding: .ascii) else {
                return .invalid
            }
            let sizeField = sizeText.split(separator: ";", omittingEmptySubsequences: false).first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard !sizeField.isEmpty, sizeField.allSatisfy({ $0.isHexDigit }),
                  let size = Int(sizeField, radix: 16) else {
                return .invalid
            }
            offset = lineEnd + 2
            if size == 0 {
                // Trailer section ends with an empty line; tolerate a
                // stream that closes right after the terminal chunk.
                let rest = Array(body[offset...])
                if rest.count >= 2, rest[0] == 0x0D, rest[1] == 0x0A { return .complete(Data(out)) }
                if findDoubleCRLF(rest, from: 0) != nil { return .complete(Data(out)) }
                if endOfStream { return .complete(Data(out)) }
                return rest.count > 16 * 1024 ? .invalid : .incomplete
            }
            guard size <= maxBodyBytes, out.count + size <= maxBodyBytes else { return .invalid }
            guard body.count >= offset + size + 2 else {
                return endOfStream ? .invalid : .incomplete
            }
            out.append(contentsOf: body[offset..<(offset + size)])
            offset += size
            guard body[offset] == 0x0D, body[offset + 1] == 0x0A else { return .invalid }
            offset += 2
        }
    }

    private static func findCRLF(_ bytes: [UInt8], from start: Int) -> Int? {
        guard start >= 0, bytes.count >= 2 else { return nil }
        var i = start
        while i + 1 < bytes.count {
            if bytes[i] == 0x0D, bytes[i + 1] == 0x0A { return i }
            i += 1
        }
        return nil
    }

    private static func findDoubleCRLF(_ bytes: [UInt8], from start: Int) -> Int? {
        guard start >= 0, bytes.count >= 4 else { return nil }
        var i = start
        while i + 3 < bytes.count {
            if bytes[i] == 0x0D, bytes[i + 1] == 0x0A, bytes[i + 2] == 0x0D, bytes[i + 3] == 0x0A {
                return i
            }
            i += 1
        }
        return nil
    }

    // MARK: - Direct Domestic UDP DNS Query (non-probe paths)

    private func queryDomesticDNS(query: Data, timeoutMs: Int32) -> Data? {
        // timeoutMs is the *total* budget across servers (D7): the
        // old loop gave every server a full timeout, stacking delay.
        let totalMs = Int(min(max(timeoutMs, 1), 10_000))
        guard domesticSlots.wait(timeout: .now() + .milliseconds(min(totalMs, 200))) == .success else {
            return nil
        }
        defer { domesticSlots.signal() }
        let deadline: ContinuousClock.Instant = .now + .milliseconds(totalMs)
        for (i, ipHost) in domesticDNSIPs.enumerated() {
            let remaining = deadline - ContinuousClock.Instant.now
            let remainingMs = Int(remaining.components.seconds * 1000
                + remaining.components.attoseconds / 1_000_000_000_000_000)
            guard remainingMs > 0 else { return nil }
            // Split the remaining budget so a hung first server
            // still leaves time for the rest.
            let share = remainingMs / max(1, domesticDNSIPs.count - i)
            if let resp = queryUDPOnce(query: query, serverHostOrder: ipHost,
                                       timeoutMs: Int32(max(1, share))) {
                return resp
            }
        }
        return nil
    }

    /// Validates that `response` actually answers `query`: TXID,
    /// QR=1, same opcode, and an identical question (qname+qtype).
    /// Audit P0-11 (D4): checking only the 16-bit TXID let any LAN
    /// host that guessed/observed it poison Smart-DNS decisions.
    static func isValidDNSResponse(query: Data, response: Data) -> Bool {
        guard query.count >= 12, response.count >= 12 else { return false }
        let q = query.startIndex, r = response.startIndex
        guard response[r] == query[q], response[r + 1] == query[q + 1] else { return false }
        guard (response[r + 2] & 0x80) != 0 else { return false } // QR=1
        guard (response[r + 2] & 0x78) == (query[q + 2] & 0x78) else { return false } // opcode
        guard let qq = parseDNSQuestion(query), let rq = parseDNSQuestion(response) else {
            return false
        }
        return qq.qname == rq.qname && qq.qtype == rq.qtype
    }

    private func queryUDPOnce(query: Data, serverHostOrder: UInt32, timeoutMs: Int32) -> Data? {
        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        bindDomesticSocket?(fd)

        var remote = sockaddr_in()
        remote.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        remote.sin_family = sa_family_t(AF_INET)
        remote.sin_port = UInt16(53).bigEndian
        remote.sin_addr = in_addr(s_addr: serverHostOrder.bigEndian)

        // Audit P0-11 (D4): connect() the UDP socket so the kernel
        // only delivers datagrams from the queried server, and
        // still verify the source address + full question below
        // (defense in depth against spoofed sources).
        let connected = withUnsafePointer(to: &remote) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connected == 0 else { return nil }

        let sent = query.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, raw.count, 0)
        }
        guard sent == query.count else { return nil }

        let deadline: ContinuousClock.Instant = .now + .milliseconds(Int(max(1, timeoutMs)))
        var buf = [UInt8](repeating: 0, count: 8192)
        while true {
            let remaining = deadline - ContinuousClock.Instant.now
            let remainingMs = Int(remaining.components.seconds * 1000
                + remaining.components.attoseconds / 1_000_000_000_000_000)
            guard remainingMs > 0 else { return nil }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            guard Darwin.poll(&pfd, 1, Int32(remainingMs)) > 0 else { return nil }

            var src = sockaddr_in()
            var srcLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = buf.withUnsafeMutableBytes { raw in
                withUnsafeMutablePointer(to: &src) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        Darwin.recvfrom(fd, raw.baseAddress, raw.count, 0, sa, &srcLen)
                    }
                }
            }
            // A forged/mismatched datagram must not end the wait:
            // keep listening for the genuine reply until deadline.
            // n == buf.count may be a silently truncated datagram.
            guard n >= 12, n < buf.count else { continue }
            guard src.sin_addr.s_addr == serverHostOrder.bigEndian,
                  src.sin_port == UInt16(53).bigEndian else { continue }
            let resp = Data(bytes: buf, count: n)
            guard Self.isValidDNSResponse(query: query, response: resp) else { continue }
            return resp
        }
    }

    /// Immediately drops cached DNS replies (called under iOS memory pressure).
    public func clearCache() {
        stateLock.withLock { st in
            st.cache.removeAll(keepingCapacity: false)
            st.domesticIPCache.removeAll(keepingCapacity: false)
        }
        NEMemoryBudget.shared.release(category: .dns, owner: "dns-cache")
    }

    private func cacheResponse(qname: String, qtype: UInt16, resp: Data) {
        // Never cache truncated UDP responses (TC=1, bit 1 of byte 2); clients retry over TCP:53.
        guard resp.count >= 12, resp.count <= 65_536,
              (resp[resp.startIndex + 2] & 0x02) == 0 else { return }
        // The cached answer must answer the question it is filed
        // under (audit D2 cache poisoning), and be a response.
        guard (resp[resp.startIndex + 2] & 0x80) != 0,
              let rq = Self.parseDNSQuestion(resp),
              rq.qname == qname.lowercased(), rq.qtype == qtype else { return }
        let (rcode, ips) = Self.extractARecords(from: resp)
        guard rcode == 0 else { return }
        // NODATA/CNAME-only A answers are not cached (D5): caching
        // them pins a transient empty answer for the TTL.
        if qtype == 1 && ips.isEmpty { return }
        if qtype == 1 && !ips.isEmpty {
            let verdict = CustomRuleEngine.shared.evaluate(domain: qname)
            let isDom = ips.allSatisfy { CustomRuleEngine.shared.isKnownDirectIPv4($0) }
            let effVerdict = (verdict.verdict == "block" || verdict.verdict == "direct"
                              || CustomRuleEngine.laneSpec(of: verdict.verdict) != nil)
                ? verdict.verdict
                : (isDom ? "direct" : "proxy")
            CustomRuleEngine.shared.recordDecision(domain: qname, verdict: effVerdict, by: verdict.matchedBy, ipv4s: ips)
        }
        // TTL=0 means "do not cache" — do not stretch it to 30 s.
        let rawTTL = Self.extractMinTTL(from: resp)
        guard rawTTL > 0 else { return }
        let ttl = min(300, rawTTL)
        let key = CacheKey(qname: qname, qtype: qtype)
        let exp: ContinuousClock.Instant = .now + .seconds(ttl)
        stateLock.withLock { st in
            // Count *and* byte ceilings (audit P0-7): 512 entries of
            // up-to-64 KiB answers would otherwise be ~32 MiB.
            let totalBytes = st.cache.values.reduce(0) { $0 + $1.dnsPayload.count }
            if st.cache.count >= 512 || totalBytes + resp.count > 1_048_576 {
                st.cache.removeAll()
            }
            st.cache[key] = CacheEntry(dnsPayload: resp, expiresAt: exp)
            let bytes = st.cache.values.reduce(0) { $0 + $1.dnsPayload.count }
            NEMemoryBudget.shared.setAccounted(
                category: .dns, owner: "dns-cache", bytes: bytes)
        }
    }

    // MARK: - RFC 1035 DNS Parsing & Synthetic Replies

    public static func parseDNSQuestion(_ dns: Data) -> (qname: String, qtype: UInt16)? {
        let bytes = [UInt8](dns)
        guard bytes.count >= 17 else { return nil }
        let qdCount = (UInt16(bytes[4]) << 8) | UInt16(bytes[5])
        guard qdCount == 1 else { return nil }
        var idx = 12
        var labels: [String] = []
        while idx < bytes.count {
            let len = Int(bytes[idx])
            if len == 0 {
                idx += 1
                break
            }
            if (len & 0xC0) != 0 || len > 63 { return nil } // compression / oversized label
            idx += 1
            guard idx + len <= bytes.count else { return nil }
            // A non-UTF-8 label used to be silently dropped, joining
            // the remaining labels into a *different* qname that
            // rules/cache then matched against. Reject instead.
            guard let s = String(bytes: bytes[idx..<(idx + len)], encoding: .utf8),
                  s.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7F }) else {
                return nil
            }
            labels.append(s.lowercased())
            idx += len
            if labels.count > 64 { return nil }
        }
        guard idx + 4 <= bytes.count, !labels.isEmpty else { return nil }
        let qname = labels.joined(separator: ".")
        guard !qname.isEmpty, qname.count <= 253 else { return nil }
        let qtype = (UInt16(bytes[idx]) << 8) | UInt16(bytes[idx + 1])
        return (qname, qtype)
    }

    public static func extractARecords(from dns: Data) -> (rcode: Int, ips: [UInt32]) {
        let b = [UInt8](dns)
        guard b.count >= 12 else { return (-1, []) }
        let rcode = Int(b[3] & 0x0F)
        let qdCount = Int((UInt16(b[4]) << 8) | UInt16(b[5]))
        let anCount = Int((UInt16(b[6]) << 8) | UInt16(b[7]))
        var off = 12
        for _ in 0..<qdCount {
            guard let next = skipDNSName(b, from: off), next + 4 <= b.count else { return (rcode, []) }
            off = next + 4
        }
        guard qdCount <= 64, anCount <= 256 else { return (rcode, []) }
        var ips: [UInt32] = []
        for _ in 0..<anCount {
            guard let nameEnd = skipDNSName(b, from: off), nameEnd + 10 <= b.count else { break }
            let rtype = (UInt16(b[nameEnd]) << 8) | UInt16(b[nameEnd + 1])
            let rclass = (UInt16(b[nameEnd + 2]) << 8) | UInt16(b[nameEnd + 3])
            let rdLen = Int((UInt16(b[nameEnd + 8]) << 8) | UInt16(b[nameEnd + 9]))
            let rdStart = nameEnd + 10
            guard rdStart + rdLen <= b.count else { break }
            if rtype == 1 && rclass == 1 && rdLen == 4 {
                let ip = (UInt32(b[rdStart]) << 24)
                    | (UInt32(b[rdStart + 1]) << 16)
                    | (UInt32(b[rdStart + 2]) << 8)
                    | UInt32(b[rdStart + 3])
                if ips.count < 64 { ips.append(ip) }
            }
            off = rdStart + rdLen
        }
        return (rcode, ips)
    }

    private static func extractMinTTL(from dns: Data) -> Int {
        let b = [UInt8](dns)
        guard b.count >= 12 else { return 0 }
        let qdCount = Int((UInt16(b[4]) << 8) | UInt16(b[5]))
        let anCount = Int((UInt16(b[6]) << 8) | UInt16(b[7]))
        guard qdCount <= 64, anCount <= 256 else { return 0 }
        var off = 12
        for _ in 0..<qdCount {
            guard let next = skipDNSName(b, from: off), next + 4 <= b.count else { return 0 }
            off = next + 4
        }
        var minTTL = 120
        var found = false
        for _ in 0..<anCount {
            guard let nameEnd = skipDNSName(b, from: off), nameEnd + 10 <= b.count else { break }
            let ttl = Int((UInt32(b[nameEnd + 4]) << 24)
                | (UInt32(b[nameEnd + 5]) << 16)
                | (UInt32(b[nameEnd + 6]) << 8)
                | UInt32(b[nameEnd + 7]))
            let rdLen = Int((UInt16(b[nameEnd + 8]) << 8) | UInt16(b[nameEnd + 9]))
            if !found || ttl < minTTL {
                minTTL = ttl
                found = true
            }
            off = nameEnd + 10 + rdLen
        }
        return found ? minTTL : 0
    }

    private static func skipDNSName(_ b: [UInt8], from start: Int) -> Int? {
        var i = start
        var jumps = 0
        while i < b.count {
            let len = Int(b[i])
            if len == 0 { return i + 1 }
            if (len & 0xC0) == 0xC0 {
                // Compression pointer must target a prior offset
                // inside the message (D8); forward/self pointers
                // are malformed.
                guard i + 2 <= b.count else { return nil }
                let target = ((len & 0x3F) << 8) | Int(b[i + 1])
                guard target < i, target >= 12 || target == 12 else { return nil }
                return i + 2
            }
            guard len <= 63 else { return nil }
            i += 1 + len
            jumps += 1
            if jumps > 128 { return nil }
        }
        return nil
    }

    /// Builds a valid RFC 1035 A record response pointing to `ipv4HostOrder`.
    public static func buildAResponse(for req: Data, ipv4HostOrder: UInt32, ttl: UInt32 = 1) -> Data? {
        let b = [UInt8](req)
        guard b.count >= 17 else { return nil }
        guard let qEnd = skipDNSName(b, from: 12), qEnd + 4 <= b.count else { return nil }
        let questionEnd = qEnd + 4
        var resp = [UInt8](repeating: 0, count: questionEnd + 16)
        resp[0] = b[0]
        resp[1] = b[1]
        resp[2] = 0x81 // QR=1, RD=1
        resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
        resp[4] = 0x00
        resp[5] = 0x01 // QDCOUNT=1
        resp[6] = 0x00
        resp[7] = 0x01 // ANCOUNT=1
        for i in 12..<questionEnd {
            resp[i] = b[i]
        }
        var o = questionEnd
        resp[o] = 0xC0; resp[o + 1] = 0x0C // pointer to QNAME at offset 12
        resp[o + 2] = 0x00; resp[o + 3] = 0x01 // TYPE A
        resp[o + 4] = 0x00; resp[o + 5] = 0x01 // CLASS IN
        resp[o + 6] = UInt8((ttl >> 24) & 0xFF)
        resp[o + 7] = UInt8((ttl >> 16) & 0xFF)
        resp[o + 8] = UInt8((ttl >> 8) & 0xFF)
        resp[o + 9] = UInt8(ttl & 0xFF)
        resp[o + 10] = 0x00; resp[o + 11] = 0x04 // RDLENGTH = 4
        resp[o + 12] = UInt8((ipv4HostOrder >> 24) & 0xFF)
        resp[o + 13] = UInt8((ipv4HostOrder >> 16) & 0xFF)
        resp[o + 14] = UInt8((ipv4HostOrder >> 8) & 0xFF)
        resp[o + 15] = UInt8(ipv4HostOrder & 0xFF)
        return Data(resp)
    }

    /// Resolves a domain's real IPv4 via domestic DNS with a 60s cache (used by FakeIP `GEOIP,CN` / `GEOIP,GOOGLE`).
    public func resolveDomesticIPv4(domain rawDomain: String, timeoutMs: Int32 = 450) -> UInt32? {
        let host = rawDomain.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        guard !host.isEmpty, host.count <= 253 else { return nil }
        let now: ContinuousClock.Instant = .now
        if let hit = stateLock.withLock({ $0.domesticIPCache[host] }), hit.expiresAt > now {
            return hit.ip
        }
        guard let query = Self.buildAQuery(domain: host),
              let resp = queryDomesticDNS(query: query, timeoutMs: timeoutMs) else {
            return nil
        }
        let (rcode, ips) = Self.extractARecords(from: resp)
        guard rcode == 0, let first = ips.first else { return nil }
        stateLock.withLock { st in
            if st.domesticIPCache.count > 1024 { st.domesticIPCache.removeAll() }
            st.domesticIPCache[host] = (first, now + .seconds(60))
        }
        return first
    }

    private static func buildAQuery(domain: String) -> Data? {
        let tx = UInt16.random(in: 1...UInt16.max)
        var q: [UInt8] = [
            UInt8(tx >> 8), UInt8(tx & 0xFF),
            0x01, 0x00, // RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]
        for label in domain.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard !bytes.isEmpty, bytes.count <= 63 else { return nil }
            q.append(UInt8(bytes.count))
            q.append(contentsOf: bytes)
        }
        q.append(0x00)
        q.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // TYPE A, CLASS IN
        return Data(q)
    }

    /// Builds a valid RFC 1035 NXDOMAIN response (RCODE = 3) copying the request's question section.
    public static func buildNXDomainResponse(for req: Data) -> Data? {
        let b = [UInt8](req)
        guard b.count >= 17 else { return nil }
        guard let qEnd = skipDNSName(b, from: 12), qEnd + 4 <= b.count else { return nil }
        let questionEnd = qEnd + 4
        var resp = [UInt8](repeating: 0, count: questionEnd)
        resp[0] = b[0]
        resp[1] = b[1]
        resp[2] = 0x81 // QR=1, RD=1
        resp[3] = 0x83 // RA=1, RCODE=3 (NXDOMAIN)
        resp[4] = 0x00
        resp[5] = 0x01 // QDCOUNT=1
        for i in 12..<questionEnd {
            resp[i] = b[i]
        }
        return Data(resp)
    }

    /// SERVFAIL (RCODE=2): direct-judged queries whose domestic
    /// resolution failed must fail closed, not silently fall back
    /// to tunnel DNS (exit change) or hang with no answer (D7).
    static func buildServFailResponse(for req: Data) -> Data? {
        guard var resp = buildEmptyNoErrorResponse(for: req) else { return nil }
        resp[resp.startIndex + 3] = 0x82 // RA=1, RCODE=2
        return resp
    }

    /// Builds a valid RFC 1035 empty NOERROR response (ANCOUNT = 0) copying the request's question section.
    private static func buildEmptyNoErrorResponse(for req: Data) -> Data? {
        let b = [UInt8](req)
        guard b.count >= 17 else { return nil }
        guard let qEnd = skipDNSName(b, from: 12), qEnd + 4 <= b.count else { return nil }
        let questionEnd = qEnd + 4
        var resp = [UInt8](repeating: 0, count: questionEnd)
        resp[0] = b[0]
        resp[1] = b[1]
        resp[2] = 0x81 // QR=1, RD=1
        resp[3] = 0x80 // RA=1, RCODE=0 (NOERROR)
        resp[4] = 0x00
        resp[5] = 0x01 // QDCOUNT=1
        // ANCOUNT/NSCOUNT/ARCOUNT = 0
        for i in 12..<questionEnd {
            resp[i] = b[i]
        }
        return Data(resp)
    }

    // MARK: - IPv4 + UDP Packet Codec

    private struct ParsedUDP {
        let srcIP: UInt32
        let srcPort: UInt16
        let dstIP: UInt32
        let dstPort: UInt16
        let payload: Data
    }

    private func parseIPv4UDP(_ pkt: Data) -> ParsedUDP? {
        guard pkt.count >= 28 else { return nil }
        return pkt.withUnsafeBytes { raw -> ParsedUDP? in
            guard let b = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            guard (b[0] >> 4) == 4, b[9] == 17 else { return nil }
            let ihl = Int(b[0] & 0x0F) * 4
            guard ihl >= 20, pkt.count >= ihl + 8 else { return nil }
            let totalLen = Int((UInt16(b[2]) << 8) | UInt16(b[3]))
            guard totalLen >= ihl + 8, totalLen <= pkt.count else { return nil }
            // Fragments are not complete DNS messages (D8).
            let fragField = (UInt16(b[6]) << 8) | UInt16(b[7])
            guard fragField & 0x3FFF == 0 else { return nil }
            let udpLen = Int((UInt16(b[ihl + 4]) << 8) | UInt16(b[ihl + 5]))
            guard udpLen >= 8, ihl + udpLen <= totalLen else { return nil }
            let srcIP = (UInt32(b[12]) << 24) | (UInt32(b[13]) << 16) | (UInt32(b[14]) << 8) | UInt32(b[15])
            let dstIP = (UInt32(b[16]) << 24) | (UInt32(b[17]) << 16) | (UInt32(b[18]) << 8) | UInt32(b[19])
            let srcPort = (UInt16(b[ihl]) << 8) | UInt16(b[ihl + 1])
            let dstPort = (UInt16(b[ihl + 2]) << 8) | UInt16(b[ihl + 3])
            let payload = Data(bytes: b.advanced(by: ihl + 8), count: udpLen - 8)
            return ParsedUDP(srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort, payload: payload)
        }
    }

    public static func buildIPv4UDP(
        srcIP: UInt32,
        srcPort: UInt16,
        dstIP: UInt32,
        dstPort: UInt16,
        payload: Data
    ) -> Data {
        let payload = payload.count > 65_507 ? payload.prefix(65_507) : payload
        let udpLen = 8 + payload.count
        let totalLen = 20 + udpLen
        var buf = [UInt8](repeating: 0, count: totalLen)

        // IPv4 Header (20 bytes)
        buf[0] = 0x45
        buf[1] = 0x00
        buf[2] = UInt8((totalLen >> 8) & 0xFF)
        buf[3] = UInt8(totalLen & 0xFF)
        let id = UInt16.random(in: 1...UInt16.max)
        buf[4] = UInt8(id >> 8)
        buf[5] = UInt8(id & 0xFF)
        buf[6] = 0x00
        buf[7] = 0x00
        buf[8] = 64 // TTL
        buf[9] = 17 // UDP
        buf[12] = UInt8((srcIP >> 24) & 0xFF)
        buf[13] = UInt8((srcIP >> 16) & 0xFF)
        buf[14] = UInt8((srcIP >> 8) & 0xFF)
        buf[15] = UInt8(srcIP & 0xFF)
        buf[16] = UInt8((dstIP >> 24) & 0xFF)
        buf[17] = UInt8((dstIP >> 16) & 0xFF)
        buf[18] = UInt8((dstIP >> 8) & 0xFF)
        buf[19] = UInt8(dstIP & 0xFF)

        let ipCsum = onesComplementChecksum(buf, offset: 0, length: 20, initialSum: 0)
        buf[10] = UInt8(ipCsum >> 8)
        buf[11] = UInt8(ipCsum & 0xFF)

        // UDP Header (8 bytes)
        buf[20] = UInt8(srcPort >> 8)
        buf[21] = UInt8(srcPort & 0xFF)
        buf[22] = UInt8(dstPort >> 8)
        buf[23] = UInt8(dstPort & 0xFF)
        buf[24] = UInt8((udpLen >> 8) & 0xFF)
        buf[25] = UInt8(udpLen & 0xFF)
        if !payload.isEmpty {
            payload.copyBytes(to: &buf[28], count: payload.count)
        }

        // UDP Pseudo-header + UDP segment checksum
        var pseudo: UInt32 = 0
        pseudo += (srcIP >> 16) & 0xFFFF
        pseudo += srcIP & 0xFFFF
        pseudo += (dstIP >> 16) & 0xFFFF
        pseudo += dstIP & 0xFFFF
        pseudo += 17 // protocol
        pseudo += UInt32(udpLen)
        let udpCsum = onesComplementChecksum(buf, offset: 20, length: udpLen, initialSum: pseudo)
        let finalUDP = udpCsum == 0 ? 0xFFFF : udpCsum
        buf[26] = UInt8(finalUDP >> 8)
        buf[27] = UInt8(finalUDP & 0xFF)

        return Data(buf)
    }

    private static func onesComplementChecksum(_ buf: [UInt8], offset: Int, length: Int, initialSum: UInt32) -> UInt16 {
        var sum = initialSum
        var i = offset
        let end = offset + length
        while i + 1 < end {
            sum += (UInt32(buf[i]) << 8) | UInt32(buf[i + 1])
            i += 2
        }
        if i < end {
            sum += UInt32(buf[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }
}
