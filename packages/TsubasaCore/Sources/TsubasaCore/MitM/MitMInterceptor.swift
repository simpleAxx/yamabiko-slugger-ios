// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Network
import os
import Security

/// Selective HTTPS MitM + HTTP URL/Header rewrite engine executed entirely inside the
/// extension process using `Network.framework` loopback TLS + `MitMCertAuthority`.
public final class MitMEngine: @unchecked Sendable {
    public let mitmReady: Bool
    public let skipVerify: Bool
    public let ca: MitMCertAuthority?
    public let matcher: HostnameMatcher
    public let rewriter: HTTPRewriteEngine
    public let responseModifier: ResponseModifierEngine
    public let logger: (@Sendable (String) -> Void)?

    public var isActive: Bool {
        mitmReady || !rewriter.isEmpty || responseModifier.hasResponseModifiers || responseModifier.hasRequestScripts
    }

    public init(config: MitMConfig, logger: (@Sendable (String) -> Void)? = nil) throws {
        self.skipVerify = config.skipVerify
        self.matcher = HostnameMatcher(patterns: config.hostnames)
        self.rewriter = HTTPRewriteEngine(rules: config.rewrites)
        self.responseModifier = ResponseModifierEngine(
            bodyRewrites: config.bodyRewrites,
            scripts: config.scripts,
            logger: logger
        )
        self.logger = logger
        if config.enabled && config.hasCA {
            self.ca = try MitMCertAuthority(certPEM: config.caCertPEM, keyPEM: config.caKeyPEM)
            self.mitmReady = !config.hostnames.isEmpty
        } else {
            self.ca = nil
            self.mitmReady = false
        }
    }

    public func wrap(
        stream: any TCPStreamEndpoint,
        dstAddr: String,
        flowID: UInt64,
        openUpstream: @escaping @Sendable (String) throws -> any TCPStreamEndpoint,
        openDirect: DirectTCPDialer? = nil,
        openLane: LaneTCPDialer? = nil,
        upstreamLaneSpec: String? = nil,
        enforceCustomRules: Bool = false,
        defaultDirect: Bool = false,
        knownHost: String? = nil
    ) -> any TCPStreamEndpoint {
        guard isActive || enforceCustomRules else { return stream }
        return MitMStreamEndpoint(
            engine: self,
            upstream: stream,
            dstAddr: dstAddr,
            flowID: flowID,
            openUpstream: openUpstream,
            openDirect: openDirect,
            openLane: openLane,
            upstreamLaneSpec: upstreamLaneSpec,
            enforceCustomRules: enforceCustomRules,
            defaultDirect: defaultDirect,
            knownHost: knownHost,
            logger: logger
        )
    }

    public func shouldMitM(sni: String) -> Bool {
        mitmReady && !sni.isEmpty && matcher.match(sni)
    }

    /// FakeIP eligibility is decoupled from the decryption switch: a host on
    /// the `hostnames` list gets a FakeIP (so routing sees the domain) even
    /// when HTTPS decryption is off or unavailable (`mitmReady == false`,
    /// e.g. CA key missing). Only actual TLS interception (`shouldMitM`)
    /// requires `mitmReady`.
    public func shouldFakeIP(host: String) -> Bool {
        !host.isEmpty && matcher.match(host)
    }
}

/// Bridges `LocalTCPBridge` <-> `TsubasaStream` with lazy first-packet sniffing:
/// - TLS ClientHello matching `HostnameMatcher`: terminates TLS via loopback `NWListener` + leaf `SecIdentity`,
///   applies `HTTPRewriteEngine`, and either returns a synthetic HTTP response or relays over upstream TLS.
/// - Plaintext HTTP when rewrites are configured: applies `HTTPRewriteEngine`.
/// - Everything else: zero-overhead direct passthrough to `upstream`.
final class MitMStreamEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private enum Mode {
        case sniffing
        case passthrough
        case directPassthrough(any TCPStreamEndpoint)
        case plainHTTP
        case mitmTLS(sni: String)
        case synthetic
        case closed
    }

    private let engine: MitMEngine?
    private let upstream: any TCPStreamEndpoint
    private let dstAddr: String
    private let flowID: UInt64
    private let openUpstream: @Sendable (String) throws -> any TCPStreamEndpoint
    private let openDirect: DirectTCPDialer?
    private let openLane: LaneTCPDialer?
    /// Lane spec the pre-opened `upstream` already egresses via, when the bridge
    /// routed by domain before SNI/Host sniffing. Nil = default exit.
    private let upstreamLaneSpec: String?
    private let enforceCustomRules: Bool
    private let defaultDirect: Bool
    /// Domain the bridge already resolved for this flow (FakeIP /
    /// DNS mapping), when known. Used only as a MitM fallback when
    /// the ClientHello carries no extractable SNI (ECH, stripped
    /// or unparsable server_name): without it such flows silently
    /// passthrough even though the host is on the MitM list
    /// (today-ha.xhey.top, Build 115).
    private let knownHost: String?
    private let logger: (@Sendable (String) -> Void)?

    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.yamabiko.mitm.stream", qos: .userInitiated)
    private var mode: Mode = .sniffing
    private var observer: (@Sendable () -> Void)?
    private var sniffBuf = Data()
    /// Audit P0-8 (M5): response bytes toward the client are capped;
    /// producers pause when this fills instead of growing without
    /// limit behind a slow reader.
    private var outBuf = BoundedByteQueue(cap: 512 * 1024)
    private var outDrainWaiters: [@Sendable () -> Void] = []
    /// Partial-write-safe queues per destination endpoint/connection,
    /// keyed by identity. Every snap/handshake/body write that used
    /// to ignore `writeNonBlocking`'s partial result goes through
    /// one of these (audit R8).
    private var endpointQueues: [ObjectIdentifier: EndpointWriteQueue] = [:]
    private var nwQueues: [ObjectIdentifier: NWConnectionWriteQueue] = [:]
    private let budgetOwner = "mitm-\(UUID().uuidString)"
    private var outEOF = false
    private var outErr: StreamError?
    private var writeClosed = false

    // Loopback TLS termination state (used only in `.mitmTLS`)
    private var tlsListener: NWListener?
    private var rawClientConn: NWConnection?
    private var tlsAcceptedConn: NWConnection?
    private var pendingClientTLS = Data()
    private var pendingClientEOF = false
    private var upListener: NWListener?
    private var upClientConn: NWConnection?
    private var upAcceptedConn: NWConnection?
    private var mitmUpstream: (any TCPStreamEndpoint)?
    private var directEndpoint: (any TCPStreamEndpoint)?
    private var httpReqBuf = Data()
    private var clientCloseSent = false
    private var upstreamStarted = false

    init(
        engine: MitMEngine?,
        upstream: any TCPStreamEndpoint,
        dstAddr: String,
        flowID: UInt64,
        openUpstream: @escaping @Sendable (String) throws -> any TCPStreamEndpoint,
        openDirect: DirectTCPDialer? = nil,
        openLane: LaneTCPDialer? = nil,
        upstreamLaneSpec: String? = nil,
        enforceCustomRules: Bool = false,
        defaultDirect: Bool = false,
        knownHost: String? = nil,
        logger: (@Sendable (String) -> Void)? = nil
    ) {
        self.engine = engine
        self.upstream = upstream
        self.dstAddr = dstAddr
        self.flowID = flowID
        self.openUpstream = openUpstream
        self.openDirect = openDirect
        self.openLane = openLane
        self.upstreamLaneSpec = upstreamLaneSpec
        self.enforceCustomRules = enforceCustomRules
        self.defaultDirect = defaultDirect
        let trimmedKnown = knownHost?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        self.knownHost = trimmedKnown.isEmpty ? nil : HostnameMatcher.normalizeHost(trimmedKnown)
        self.logger = logger ?? engine?.logger
    }

    var resetDescription: String? { upstream.resetDescription }

    /// Which host to MitM-intercept, if any. A present SNI always
    /// decides on its own: a mismatched knownHost never forces
    /// interception (shared-IP vhosts must not be mis-intercepted
    /// under the wrong name). Only a missing/unparsable SNI falls
    /// back to the bridge-known host, and only when that host is
    /// itself on the MitM list.
    static func mitmDecision(
        sni: String?,
        knownHost: String?,
        shouldMitM: (String) -> Bool
    ) -> (host: String, knownHostFallback: Bool)? {
        if let sni, !sni.isEmpty {
            return shouldMitM(sni) ? (sni, false) : nil
        }
        guard let knownHost, !knownHost.isEmpty, shouldMitM(knownHost) else { return nil }
        return (knownHost, true)
    }

    var availableWriteCapacity: Int {
        lock.lock()
        let cur = mode
        // Audit P0-8: capacity accounts for *every* resident buffer
        // (sniff, pending TLS, request head, response outBuf), not
        // just two of them.
        let resident = sniffBuf.count + pendingClientTLS.count
            + httpReqBuf.count + outBuf.count
        let started = upstreamStarted
        let target = mitmUpstream
        let rawConn = rawClientConn
        lock.unlock()
        let budgetRoom = max(0, 512 * 1024 - resident)
        switch cur {
        case .passthrough:
            return upstream.availableWriteCapacity
        case .directPassthrough(let ep):
            return ep.availableWriteCapacity
        case .sniffing:
            return max(0, min(32_768 - sniffBufCount(), budgetRoom))
        case .plainHTTP:
            if started, let target {
                return min(endpointQueue(for: target).room, max(0, 768 * 1024 - resident))
            }
            return max(0, min(98_304 - httpReqBufCount(), budgetRoom))
        case .mitmTLS:
            if let rawConn {
                return min(nwQueue(for: rawConn).room, max(0, 768 * 1024 - resident))
            }
            return max(0, min(512 * 1024 - pendingClientTLSCount(), budgetRoom))
        case .synthetic, .closed:
            return 0
        }
    }

    private func sniffBufCount() -> Int {
        lock.lock(); defer { lock.unlock() }; return sniffBuf.count
    }

    private func httpReqBufCount() -> Int {
        lock.lock(); defer { lock.unlock() }; return httpReqBuf.count
    }

    private func pendingClientTLSCount() -> Int {
        lock.lock(); defer { lock.unlock() }; return pendingClientTLS.count
    }

    /// FIFO partial-write queue for an endpoint destination.
    func endpointQueue(for ep: any TCPStreamEndpoint) -> EndpointWriteQueue {
        let key = ObjectIdentifier(ep as AnyObject)
        lock.lock()
        if let q = endpointQueues[key] {
            lock.unlock()
            return q
        }
        let q = EndpointWriteQueue(endpoint: ep, cap: 1024 * 1024)
        endpointQueues[key] = q
        lock.unlock()
        q.setOnError { [weak self] in self?.finishOutError(.closed) }
        return q
    }

    /// Bounded sequential sender for an NWConnection destination.
    func nwQueue(for conn: NWConnection) -> NWConnectionWriteQueue {
        let key = ObjectIdentifier(conn)
        lock.lock()
        if let q = nwQueues[key] {
            lock.unlock()
            return q
        }
        let q = NWConnectionWriteQueue(conn: conn, cap: 512 * 1024)
        nwQueues[key] = q
        lock.unlock()
        q.setOnError { [weak self] in self?.finishOutError(.closed) }
        return q
    }

    /// Writes a buffered snap/head that must arrive whole and in
    /// order; returns false (fail closed) if it cannot be queued.
    @discardableResult
    func writeWhole(_ data: Data, to ep: any TCPStreamEndpoint) -> Bool {
        guard !data.isEmpty else { return true }
        let q = endpointQueue(for: ep)
        let accepted = q.enqueue(data)
        if accepted < 0 { return false }
        if accepted < data.count {
            // Queue full: deliver the tail on drain instead of
            // truncating (audit P0-8). Snap/head payloads are
            // small and the queue is fresh at dispatch, so this
            // is a safety net, not the hot path.
            let rest = Data(data.dropFirst(accepted))
            q.addDrainWaiter { [weak self] in
                _ = self?.writeWhole(rest, to: ep)
            }
        }
        return true
    }

    private func publishBudget() {
        lock.lock()
        let bytes = sniffBuf.count + pendingClientTLS.count
            + httpReqBuf.count + outBuf.count
        lock.unlock()
        NEMemoryBudget.shared.setAccounted(
            category: .mitmDirect, owner: budgetOwner, bytes: bytes)
    }

    func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        observer = handler
        let cur = mode
        let shouldFire = handler != nil && (!outBuf.isEmpty || outEOF || outErr != nil)
        lock.unlock()

        switch cur {
        case .passthrough:
            upstream.setEventObserver(handler)
            return
        case .directPassthrough(let ep):
            ep.setEventObserver(handler)
            return
        default:
            break
        }
        if shouldFire {
            handler?()
        }
    }

    func writeNonBlocking(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        lock.lock()
        switch mode {
        case .passthrough:
            lock.unlock()
            return upstream.writeNonBlocking(data)
        case .directPassthrough(let ep):
            lock.unlock()
            return ep.writeNonBlocking(data)
        case .closed:
            lock.unlock()
            return -1
        case .synthetic:
            // Synthetic response already queued: sink further
            // request bytes so the response can drain (documented
            // exception — nothing is forwarded anywhere).
            lock.unlock()
            return data.count
        case .sniffing:
            // Audit P0-8 (M7): accept only what the sniff decision
            // needs (SNI within 8 KiB, HTTP head start). The caller
            // re-presents the remainder in the decided mode, so a
            // huge first write cannot balloon sniffBuf.
            let sniffRoom = max(0, 32_768 - sniffBuf.count)
            let accepted = min(sniffRoom, data.count)
            if accepted > 0 {
                sniffBuf.append(data.prefix(accepted))
            }
            let snap = sniffBuf
            if snap.count >= 5 {
                if snap[snap.startIndex] == 0x16 {
                    // TLS ClientHello: wait for full header/SNI up to 8192B (handles PQ ClientHello splits)
                    if let sni = TLSSNIExtractor.extract(from: snap) {
                        if let knownHost, knownHost != sni {
                            // Diagnostic only (async: logger must not
                            // run under lock): SNI decides, knownHost
                            // never overrides a present SNI.
                            let log = logger
                            queue.async {
                                log?("mitm sni mismatch sni=\(sni) knownHost=\(knownHost) — following SNI")
                            }
                        }
                        let wantsMitM = engine?.shouldMitM(sni: sni) == true
                        if enforceCustomRules, let hit = CustomRuleEngine.shared.matchDomain(sni) {
                            if hit.action == "block" {
                                mode = .closed
                                sniffBuf.removeAll(keepingCapacity: false)
                                lock.unlock()
                                FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "block", ruleTag: hit.by)
                                logger?("rule block \(sni) (\(hit.by))")
                                finishOutError(.closed)
                                upstream.reset(code: 0)
                                return accepted
                            }
                            if let spec = CustomRuleEngine.laneSpec(of: hit.action), spec != upstreamLaneSpec, !wantsMitM {
                                // Bridge saw only an IP; SNI reveals a lane rule. Swap the
                                // pre-opened default-exit upstream for the lane exit, or
                                // fail closed — never leak via the default exit.
                                let port = Self.splitHostPort(dstAddr).port
                                if let openLane, let lane = try? openLane(spec, "\(sni):\(port)") {
                                    mode = .directPassthrough(lane)
                                    directEndpoint = lane
                                    sniffBuf.removeAll(keepingCapacity: false)
                                    let obs = observer
                                    lock.unlock()
                                    FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "lane:\(spec)", ruleTag: hit.by)
                                    logger?("rule lane:\(spec) \(sni) (\(hit.by))")
                                    lane.setEventObserver(obs)
                                    if !self.writeWhole(snap, to: lane) { self.finishOutError(.closed) }
                                    upstream.close()
                                    return accepted
                                }
                                mode = .closed
                                sniffBuf.removeAll(keepingCapacity: false)
                                lock.unlock()
                                FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "lane:\(spec)", ruleTag: hit.by)
                                logger?("rule lane:\(spec) \(sni) (\(hit.by)) dial failed — failing closed")
                                finishOutError(.closed)
                                upstream.reset(code: 0)
                                return accepted
                            }
                            if hit.action == "direct", !wantsMitM, let openDirect {
                                let direct = openDirect(dstAddr)
                                mode = .directPassthrough(direct)
                                directEndpoint = direct
                                sniffBuf.removeAll(keepingCapacity: false)
                                let obs = observer
                                lock.unlock()
                                FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "direct", ruleTag: hit.by)
                                logger?("rule direct \(sni) (\(hit.by))")
                                direct.setEventObserver(obs)
                                if !self.writeWhole(snap, to: direct) { self.finishOutError(.closed) }
                                upstream.close()
                                return accepted
                            }
                        }
                        if wantsMitM {
                            mode = .mitmTLS(sni: sni)
                            sniffBuf.removeAll(keepingCapacity: false)
                            lock.unlock()
                            FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "mitm")
                            logger?("mitm intercept \(sni)")
                            startMitMTLS(sni: sni, initialClientHello: snap)
                            return accepted
                        } else {
                            mode = .passthrough
                            sniffBuf.removeAll(keepingCapacity: false)
                            let obs = observer
                            lock.unlock()
                            FlowTracker.shared.updateMeta(id: flowID, host: sni)
                            upstream.setEventObserver(obs)
                            if !self.writeWhole(snap, to: upstream) { self.finishOutError(.closed) }
                            return accepted
                        }
                    } else if snap.count < 32_768 && !Self.tlsHelloRecordsComplete(snap) {
                        // Wait for the full ClientHello (possibly
                        // split across records) before deciding;
                        // deciding early lets a fragmented hello
                        // bypass MitM/block/lane (R9/H7).
                        lock.unlock()
                        return accepted
                    } else if let decision = Self.mitmDecision(
                        sni: nil,
                        knownHost: knownHost,
                        shouldMitM: { engine?.shouldMitM(sni: $0) == true }
                    ) {
                        // Complete ClientHello but no extractable
                        // SNI (ECH / stripped / unparsable), while
                        // the bridge already knows this flow's host
                        // and it is on the MitM list: intercept
                        // under the known host instead of silently
                        // passthrough (today-ha.xhey.top).
                        mode = .mitmTLS(sni: decision.host)
                        sniffBuf.removeAll(keepingCapacity: false)
                        lock.unlock()
                        FlowTracker.shared.updateMeta(id: flowID, host: decision.host, action: "mitm")
                        logger?("mitm intercept \(decision.host) (known-host fallback)")
                        startMitMTLS(sni: decision.host, initialClientHello: snap)
                        return accepted
                    }
                } else if ((engine?.rewriter.isEmpty == false) || enforceCustomRules) && HTTPRewriteEngine.looksLikeHTTP(snap) {
                    mode = .plainHTTP
                    sniffBuf.removeAll(keepingCapacity: false)
                    lock.unlock()
                    handlePlainHTTPChunk(snap)
                    return accepted
                }
                // Neither MitM TLS nor HTTP rewrite -> passthrough
                mode = .passthrough
                sniffBuf.removeAll(keepingCapacity: false)
                let obs = observer
                lock.unlock()
                upstream.setEventObserver(obs)
                if !self.writeWhole(snap, to: upstream) { self.finishOutError(.closed) }
                return accepted
            }
            lock.unlock()
            return accepted
        case .plainHTTP:
            lock.unlock()
            return handlePlainHTTPChunk(data)
        case .mitmTLS:
            if let conn = rawClientConn {
                lock.unlock()
                return nwQueue(for: conn).enqueue(data)
            }
            // Buffer split TLS ClientHello / early records while
            // the loopback NWListener is binding — bounded, with
            // honest partial acceptance (audit M7).
            let room = max(0, 512 * 1024 - pendingClientTLS.count)
            let take = min(room, data.count)
            if take > 0 {
                pendingClientTLS.append(data.prefix(take))
            }
            lock.unlock()
            publishBudget()
            return take
        }
    }

    func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
        lock.lock()
        let cur = mode
        switch cur {
        case .passthrough:
            lock.unlock()
            return upstream.readChunkAndState(maxBytes: maxBytes)
        case .directPassthrough(let ep):
            lock.unlock()
            return ep.readChunkAndState(maxBytes: maxBytes)
        default:
            break
        }
        let result: TsubasaStream.NonBlockingReadResult
        if !outBuf.isEmpty {
            result = .data(outBuf.pop(maxBytes: maxBytes))
        } else if outEOF {
            result = .eof
        } else if let err = outErr {
            result = .error(err)
        } else {
            result = .wouldBlock
        }
        let rem = outBuf.count
        var waiters: [@Sendable () -> Void] = []
        if rem <= 256 * 1024, !outDrainWaiters.isEmpty {
            waiters = outDrainWaiters
            outDrainWaiters.removeAll()
        }
        lock.unlock()
        for w in waiters { queue.async(execute: w) }
        publishBudget()
        return TsubasaStream.ReadAndStateResult(
            result: result, remainingReadBytes: rem,
            availableWriteCapacity: availableWriteCapacity)
    }

    func closeWrite() {
        lock.lock()
        writeClosed = true
        let cur = mode
        let rem = sniffBuf
        switch cur {
        case .passthrough:
            lock.unlock()
            upstream.closeWrite()
            return
        case .directPassthrough(let ep):
            lock.unlock()
            ep.closeWrite()
            return
        case .sniffing:
            if !rem.isEmpty {
                mode = .passthrough
                sniffBuf.removeAll(keepingCapacity: false)
                let obs = observer
                lock.unlock()
                upstream.setEventObserver(obs)
                _ = writeWhole(rem, to: upstream)
                endpointQueue(for: upstream).closeWriteWhenDrained()
                return
            }
            mode = .closed
            outEOF = true
            let obs = observer
            lock.unlock()
            obs?()
            return
        case .mitmTLS:
            if let conn = rawClientConn {
                lock.unlock()
                nwQueue(for: conn).closeWhenDrained()
            } else {
                pendingClientEOF = true
                lock.unlock()
            }
            return
        default:
            lock.unlock()
        }
    }

    func close() {
        teardown(reset: false)
    }

    func reset(code: UInt8 = 0) {
        teardown(reset: true, code: code)
    }

    private func teardown(reset: Bool, code: UInt8 = 0) {
        lock.lock()
        mode = .closed
        observer = nil
        pendingClientTLS.removeAll(keepingCapacity: false)
        let tl = tlsListener; tlsListener = nil
        let rc = rawClientConn; rawClientConn = nil
        let tac = tlsAcceptedConn; tlsAcceptedConn = nil
        let ul = upListener; upListener = nil
        let uc = upClientConn; upClientConn = nil
        let uac = upAcceptedConn; upAcceptedConn = nil
        let mu = mitmUpstream; mitmUpstream = nil
        let de = directEndpoint; directEndpoint = nil
        let eqs = Array(endpointQueues.values); endpointQueues.removeAll()
        let nqs = Array(nwQueues.values); nwQueues.removeAll()
        outBuf.clear()
        outDrainWaiters.removeAll()
        sniffBuf.removeAll(keepingCapacity: false)
        httpReqBuf.removeAll(keepingCapacity: false)
        lock.unlock()
        for q in eqs { q.cancel() }
        for q in nqs { q.cancel() }
        NEMemoryBudget.shared.release(category: .mitmDirect, owner: budgetOwner)

        tl?.cancel()
        rc?.cancel()
        tac?.cancel()
        ul?.cancel()
        uc?.cancel()
        uac?.cancel()
        if reset {
            upstream.reset(code: code)
            mu?.reset(code: code)
            de?.reset(code: code)
        } else {
            upstream.close()
            mu?.close()
            de?.close()
        }
    }

    /// Queues response bytes toward the client under the outBuf
    /// cap; returns how many were accepted. Producers that get a
    /// partial count must retain the remainder and resume on
    /// `waitOutDrain` (audit P0-8 M5).
    @discardableResult
    private func enqueueOut(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        lock.lock()
        if case .closed = mode {
            lock.unlock()
            return -1
        }
        let accepted = outBuf.append(data)
        let obs = observer
        lock.unlock()
        publishBudget()
        if accepted > 0 { obs?() }
        return accepted
    }

    private var outRoom: Int {
        lock.lock(); defer { lock.unlock() }; return outBuf.room
    }

    /// Runs `body` once outBuf drains to the low-water mark
    /// (immediately if already there).
    private func waitOutDrain(_ body: @escaping @Sendable () -> Void) {
        lock.lock()
        if outBuf.count <= 256 * 1024 {
            lock.unlock()
            queue.async(execute: body)
            return
        }
        if outDrainWaiters.count < 64 {
            outDrainWaiters.append(body)
        }
        lock.unlock()
    }

    /// Enqueues all of `data` to an NWConnection queue in slices,
    /// waiting for drain between slices (modified/synthetic
    /// responses can exceed the queue cap; dropping the tail would
    /// truncate the response — audit R8).
    private func sendNWFully(_ conn: NWConnection, _ data: Data,
                             then: (@Sendable () -> Void)? = nil) {
        let wq = nwQueue(for: conn)
        let accepted = wq.enqueue(data)
        if accepted < 0 {
            then?()
            return
        }
        if accepted >= data.count {
            then?()
            return
        }
        let rest = Data(data.dropFirst(accepted))
        wq.addDrainWaiter { [weak self] in
            self?.sendNWFully(conn, rest, then: then)
        }
    }

    /// Same for the client-bound outBuf.
    private func enqueueOutFully(_ data: Data, then: (@Sendable () -> Void)? = nil) {
        let accepted = enqueueOut(data)
        if accepted < 0 || accepted >= data.count {
            then?()
            return
        }
        let rest = Data(data.dropFirst(accepted))
        waitOutDrain { [weak self] in
            self?.enqueueOutFully(rest, then: then)
        }
    }

    private func finishOutEOF() {
        lock.lock()
        outEOF = true
        let obs = observer
        lock.unlock()
        obs?()
    }

    private func finishOutError(_ err: StreamError) {
        lock.lock()
        if outErr == nil { outErr = err }
        let obs = observer
        lock.unlock()
        obs?()
    }

    // MARK: - Plain HTTP Rewrite

    /// Returns bytes accepted. Audit P0-8 (M6): after dispatch the
    /// request buffer is never appended to again (it used to retain
    /// every subsequent upload byte forever); body bytes go through
    /// the target's partial-write queue with honest backpressure.
    /// Before dispatch only the header decision window is buffered.
    @discardableResult
    private func handlePlainHTTPChunk(_ data: Data) -> Int {
        lock.lock()
        let alreadyStarted = upstreamStarted
        let startedTarget = mitmUpstream
        if alreadyStarted {
            lock.unlock()
            return endpointQueue(for: startedTarget ?? upstream).enqueue(data)
        }
        let room = max(0, 98_304 - httpReqBuf.count)
        let accepted = min(room, data.count)
        if accepted > 0 {
            httpReqBuf.append(data.prefix(accepted))
        }
        let buf = httpReqBuf
        lock.unlock()
        publishBudget()

        if HTTPRewriteEngine.headerEndIndex(in: buf) == nil && buf.count < 65536 {
            return accepted
        }
        if !Self.httpRequestBodyComplete(buf) && buf.count < 98_304 {
            return accepted
        }

        let fallbackHost = Self.splitHostPort(dstAddr).host
        let httpHost = Self.extractHTTPHost(from: buf) ?? fallbackHost
        if enforceCustomRules, let hit = CustomRuleEngine.shared.matchDomain(httpHost) {
            if hit.action == "block" {
                lock.lock()
                mode = .closed
                httpReqBuf.removeAll(keepingCapacity: false)
                lock.unlock()
                FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "block", ruleTag: hit.by)
                logger?("rule block http \(httpHost) (\(hit.by))")
                finishOutError(.closed)
                upstream.reset(code: 0)
                return accepted
            }
            if let spec = CustomRuleEngine.laneSpec(of: hit.action), spec != upstreamLaneSpec {
                let port = Self.splitHostPort(dstAddr).port
                if let openLane, let lane = try? openLane(spec, "\(httpHost):\(port)") {
                    lock.lock()
                    mode = .directPassthrough(lane)
                    directEndpoint = lane
                    upstreamStarted = true
                    httpReqBuf.removeAll(keepingCapacity: false)
                    let obs = observer
                    lock.unlock()
                    FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "lane:\(spec)", ruleTag: hit.by)
                    logger?("rule lane:\(spec) http \(httpHost) (\(hit.by))")
                    lane.setEventObserver(obs)
                    if !writeWhole(buf, to: lane) { finishOutError(.closed) }
                    upstream.close()
                    return accepted
                }
                lock.lock()
                mode = .closed
                httpReqBuf.removeAll(keepingCapacity: false)
                lock.unlock()
                FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "lane:\(spec)", ruleTag: hit.by)
                logger?("rule lane:\(spec) http \(httpHost) (\(hit.by)) dial failed — failing closed")
                finishOutError(.closed)
                upstream.reset(code: 0)
                return accepted
            }
            if hit.action == "direct", let openDirect {
                let outcome = engine?.rewriter.evaluate(rawRequest: buf, scheme: "http", fallbackHost: httpHost)
                if let synth = outcome?.syntheticResponse {
                    lock.lock()
                    mode = .synthetic
                    httpReqBuf.removeAll(keepingCapacity: false)
                    lock.unlock()
                    FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "rewrite", ruleTag: outcome?.ruleKind)
                    logger?("rewrite http \(outcome?.matchedURL ?? httpHost) -> \(outcome?.ruleKind ?? "")")
                    enqueueOutFully(synth) { [weak self] in self?.finishOutEOF() }
                    upstream.close()
                    return accepted
                }
                let toSend = outcome?.rewrittenRequest ?? buf
                let directPort = Self.splitHostPort(dstAddr).port
                let direct = openDirect("\(httpHost):\(directPort)")
                lock.lock()
                mode = .directPassthrough(direct)
                directEndpoint = direct
                upstreamStarted = true
                httpReqBuf.removeAll(keepingCapacity: false)
                let obs = observer
                lock.unlock()
                FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "direct", ruleTag: hit.by)
                logger?("rule direct http \(httpHost) (\(hit.by))")
                direct.setEventObserver(obs)
                if !writeWhole(toSend, to: direct) { finishOutError(.closed) }
                upstream.close()
                return accepted
            }
        }

        let reqMeta = HTTPRewriteEngine.parseRequestMeta(rawRequest: buf, scheme: "http", fallbackHost: httpHost)
        if let meta = reqMeta,
           let scriptResp = engine?.responseModifier.evaluateRequestScripts(
               method: meta.method, url: meta.fullURL, headers: meta.headers, body: meta.body
           ) {
            lock.lock()
            mode = .synthetic
            httpReqBuf.removeAll(keepingCapacity: false)
            lock.unlock()
            FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "script", ruleTag: "http-request")
            enqueueOutFully(scriptResp) { [weak self] in self?.finishOutEOF() }
            upstream.close()
            return accepted
        }

        let outcome = engine?.rewriter.evaluate(rawRequest: buf, scheme: "http", fallbackHost: httpHost)

        if let synth = outcome?.syntheticResponse {
            lock.lock()
            mode = .synthetic
            httpReqBuf.removeAll(keepingCapacity: false)
            lock.unlock()
            FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "rewrite", ruleTag: outcome?.ruleKind)
            logger?("rewrite http \(outcome?.matchedURL ?? dstAddr) -> \(outcome?.ruleKind ?? "")")
            enqueueOutFully(synth) { [weak self] in self?.finishOutEOF() }
            upstream.close()
            return accepted
        }

        let finalURL = outcome?.matchedURL.isEmpty == false ? (outcome?.matchedURL ?? "") : (reqMeta?.fullURL ?? "http://\(httpHost)/")
        let needsRespMod = (engine?.responseModifier.needsResponseBuffering(url: finalURL) == true)
        var toSend = outcome?.rewrittenRequest ?? buf
        if needsRespMod {
            toSend = HTTPRewriteEngine.stripUnsupportedEncodings(in: toSend)
        }
        if let rk = outcome?.ruleKind {
            FlowTracker.shared.updateMeta(id: flowID, host: outcome?.targetHost ?? httpHost, action: "rewrite", ruleTag: rk)
            logger?("rewrite http \(outcome?.matchedURL ?? dstAddr) (\(rk))")
        }

        let targetStream: any TCPStreamEndpoint
        if let newHost = outcome?.targetHost, !newHost.isEmpty {
            let port = outcome?.targetPort ?? ((outcome?.targetScheme == "https") ? 443 : 80)
            let newAddr = newHost.contains(":") ? "[\(newHost)]:\(port)" : "\(newHost):\(port)"
            if let s = try? openUpstream(newAddr) {
                targetStream = s
                upstream.close()
            } else {
                // Rewritten target unreachable: fail closed instead
                // of sending the rewritten request to the original
                // origin (R7).
                lock.lock()
                mode = .closed
                httpReqBuf.removeAll(keepingCapacity: false)
                lock.unlock()
                logger?("rewrite target dial failed \(newAddr) — failing closed")
                finishOutError(.closed)
                upstream.reset(code: 0)
                return accepted
            }
        } else {
            targetStream = upstream
        }

        lock.lock()
        upstreamStarted = true
        mitmUpstream = targetStream
        httpReqBuf.removeAll(keepingCapacity: false)
        lock.unlock()

        if !writeWhole(toSend, to: targetStream) { finishOutError(.closed) }
        if needsRespMod, let modEngine = engine?.responseModifier {
            pumpModifiedStreamToOut(
                stream: targetStream,
                modifier: modEngine,
                url: finalURL,
                requestHeaders: reqMeta?.headers ?? []
            )
        } else {
            pumpStreamToOut(targetStream)
        }
    
        return accepted
    }

    // MARK: - Loopback TLS MitM

    private func startMitMTLS(sni: String, initialClientHello: Data) {
        guard let ca = engine?.ca else {
            logger?("mitm ca missing for \(sni)")
            fallbackPassthrough(buffered: initialClientHello)
            return
        }
        let leafIdentity: SecIdentity
        do {
            leafIdentity = try ca.identity(forHost: sni)
        } catch {
            logger?("mitm cert failed \(sni): \(error.localizedDescription)")
            fallbackPassthrough(buffered: initialClientHello)
            return
        }
        guard let secIdentity = sec_identity_create(leafIdentity) else {
            logger?("mitm sec_identity_create failed \(sni)")
            fallbackPassthrough(buffered: initialClientHello)
            return
        }

        let tlsOptions = NWProtocolTLS.Options()
        sec_protocol_options_set_min_tls_protocol_version(tlsOptions.securityProtocolOptions, .TLSv12)
        sec_protocol_options_set_max_tls_protocol_version(tlsOptions.securityProtocolOptions, .TLSv13)
        sec_protocol_options_set_local_identity(tlsOptions.securityProtocolOptions, secIdentity)
        sec_protocol_options_add_tls_application_protocol(tlsOptions.securityProtocolOptions, "http/1.1")
        let params = NWParameters(tls: tlsOptions)
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)

        do {
            let listener = try NWListener(using: params)
            lock.lock()
            tlsListener = listener
            lock.unlock()

            listener.newConnectionHandler = { [weak self] accepted in
                guard let self else {
                    accepted.cancel()
                    return
                }
                self.lock.lock()
                // Loopback listener is unauthenticated (H6): only
                // the first (our own rawClientConn) connection is
                // accepted; later ones cannot overwrite state.
                if self.tlsAcceptedConn != nil {
                    self.lock.unlock()
                    accepted.cancel()
                    return
                }
                self.tlsAcceptedConn = accepted
                let lst = self.tlsListener
                self.lock.unlock()
                lst?.cancel()
                accepted.stateUpdateHandler = { [weak self] aState in
                    if case .failed(let err) = aState {
                        self?.logger?("mitm tls failed \(sni): \(err.localizedDescription)")
                    }
                }
                accepted.start(queue: self.queue)
                self.readDecryptedHTTP(from: accepted, sni: sni)
            }

            listener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    guard let port = listener.port else {
                        self.logger?("mitm listener ready without port for \(sni)")
                        self.finishOutError(.closed)
                        return
                    }
                    let rawConn = NWConnection(host: .ipv4(.loopback), port: port, using: .tcp)
                    self.lock.lock()
                    if case .closed = self.mode {
                        self.lock.unlock()
                        rawConn.cancel()
                        return
                    }
                    self.rawClientConn = rawConn
                    var firstFlight = initialClientHello
                    if !self.pendingClientTLS.isEmpty {
                        firstFlight.append(self.pendingClientTLS)
                        self.pendingClientTLS.removeAll(keepingCapacity: false)
                    }
                    let sendEOF = self.pendingClientEOF
                    self.pendingClientEOF = false
                    self.lock.unlock()

                    rawConn.stateUpdateHandler = { [weak self] cState in
                        if case .failed(let err) = cState {
                            self?.logger?("mitm raw loopback failed \(sni): \(err.localizedDescription)")
                            self?.finishOutEOF()
                        }
                    }
                    rawConn.start(queue: self.queue)
                    let wq = self.nwQueue(for: rawConn)
                    _ = wq.enqueue(firstFlight)
                    if sendEOF {
                        wq.closeWhenDrained()
                    }
                    self.pumpRawTLSToOut(rawConn)
                case .failed(let err):
                    self.logger?("mitm listener failed \(sni): \(err.localizedDescription)")
                    self.finishOutError(.closed)
                default:
                    break
                }
            }
            listener.start(queue: queue)
        } catch {
            logger?("mitm listener init failed \(sni): \(error.localizedDescription)")
            fallbackPassthrough(buffered: initialClientHello)
        }
    }

    private func fallbackPassthrough(buffered: Data) {
        lock.lock()
        var full = buffered
        if !pendingClientTLS.isEmpty {
            full.append(pendingClientTLS)
            pendingClientTLS.removeAll(keepingCapacity: false)
        }
        let sendEOF = pendingClientEOF
        pendingClientEOF = false
        mode = .passthrough
        let obs = observer
        lock.unlock()
        upstream.setEventObserver(obs)
        _ = writeWhole(full, to: upstream)
        if sendEOF {
            endpointQueue(for: upstream).closeWriteWhenDrained()
        }
    }

    private func pumpRawTLSToOut(_ conn: NWConnection) {
        // Pause reading when the client-bound buffer is full; the
        // loopback socket's window then backpressures the TLS peer.
        guard outRoom >= 32768 else {
            waitOutDrain { [weak self] in self?.pumpRawTLSToOut(conn) }
            return
        }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                _ = self.enqueueOut(data)
            }
            if isComplete || error != nil {
                self.finishOutEOF()
                return
            }
            self.pumpRawTLSToOut(conn)
        }
    }

    private func readDecryptedHTTP(from clientTLS: NWConnection, sni: String) {
        lock.lock()
        let startedConn = upstreamStarted ? upClientConn : nil
        lock.unlock()
        if let startedConn, nwQueue(for: startedConn).room < 32768 {
            nwQueue(for: startedConn).addDrainWaiter { [weak self] in
                self?.readDecryptedHTTP(from: clientTLS, sni: sni)
            }
            return
        }
        clientTLS.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lock.lock()
                let started = self.upstreamStarted
                if !started {
                    let room = max(0, 131_072 - self.httpReqBuf.count)
                    if room > 0 { self.httpReqBuf.append(data.prefix(room)) }
                }
                let buf = self.httpReqBuf
                self.lock.unlock()

                if started {
                    self.lock.lock()
                    let uc = self.upClientConn
                    self.lock.unlock()
                    if let uc {
                        _ = self.nwQueue(for: uc).enqueue(data)
                    }
                } else if (HTTPRewriteEngine.headerEndIndex(in: buf) != nil
                            && Self.httpRequestBodyComplete(buf))
                            || buf.count >= 98_304 || isComplete {
                    self.dispatchMitMRequest(clientTLS: clientTLS, sni: sni, rawReq: buf)
                }
            }
            if isComplete || error != nil {
                if let error {
                    self.lock.lock()
                    let started = self.upstreamStarted
                    self.lock.unlock()
                    if !started {
                        self.logger?("mitm read error \(sni): \(error.localizedDescription)")
                    }
                }
                return
            }
            self.readDecryptedHTTP(from: clientTLS, sni: sni)
        }
    }

    private func dispatchMitMRequest(clientTLS: NWConnection, sni: String, rawReq: Data) {
        // Host header must agree with the SNI the leaf was minted
        // for; a mismatch is vhost confusion (H7).
        if let hostHeader = Self.extractHTTPHost(from: rawReq),
           HostnameMatcher.normalizeHost(hostHeader) != HostnameMatcher.normalizeHost(sni) {
            let resp = HTTPRewriteEngine.synthResponse(
                code: 421, reason: "Misdirected Request",
                contentType: "text/plain", body: Data())
            let sq = nwQueue(for: clientTLS); _ = sq.enqueue(resp); sq.closeWhenDrained()
            upstream.close()
            return
        }
        let reqMeta = HTTPRewriteEngine.parseRequestMeta(rawRequest: rawReq, scheme: "https", fallbackHost: sni)
        if let meta = reqMeta,
           let scriptResp = engine?.responseModifier.evaluateRequestScripts(
               method: meta.method, url: meta.fullURL, headers: meta.headers, body: meta.body
           ) {
            FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "script", ruleTag: "http-request")
            let sq = nwQueue(for: clientTLS); _ = sq.enqueue(scriptResp); sq.closeWhenDrained()
            upstream.close()
            queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                self?.teardown(reset: false)
            }
            return
        }

        let outcome = engine?.rewriter.evaluate(rawRequest: rawReq, scheme: "https", fallbackHost: sni)
        if let synth = outcome?.syntheticResponse {
            FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "rewrite", ruleTag: outcome?.ruleKind)
            logger?("mitm rewrite \(outcome?.matchedURL ?? sni) -> \(outcome?.ruleKind ?? "")")
            // Let pumpRawTLSToOut drain the full encrypted 302/synthetic TLS record + close_notify
            // naturally before signaling EOF to the client tunnel.
            let sq = nwQueue(for: clientTLS); _ = sq.enqueue(synth); sq.closeWhenDrained()
            upstream.close()
            queue.asyncAfter(deadline: .now() + 3.0) { [weak self] in
                self?.teardown(reset: false)
            }
            return
        }

        let finalURL = (outcome?.matchedURL.isEmpty == false) ? (outcome?.matchedURL ?? "") : (reqMeta?.fullURL ?? "https://\(sni)/")
        let needsRespMod = (engine?.responseModifier.needsResponseBuffering(url: finalURL) == true)
        var toSend = outcome?.rewrittenRequest ?? HTTPRewriteEngine.forceConnectionClose(in: rawReq)
        if needsRespMod {
            toSend = HTTPRewriteEngine.stripUnsupportedEncodings(in: toSend)
        }
        let targetScheme = (outcome?.targetScheme ?? "https").lowercased()
        let targetHost = outcome?.targetHost ?? sni
        let origPort = Self.splitHostPort(dstAddr).port
        let targetPort = outcome?.targetPort ?? origPort
        let targetAddr = targetHost.contains(":") ? "[\(targetHost)]:\(targetPort)" : "\(targetHost):\(targetPort)"

        if let rk = outcome?.ruleKind {
            FlowTracker.shared.updateMeta(id: flowID, host: targetHost, action: "rewrite", ruleTag: rk)
            logger?("mitm rewrite \(outcome?.matchedURL ?? sni) (\(rk))")
        }

        // Lane rule discovered via SNI (bridge saw only an IP): the pre-opened
        // upstream egresses via the default exit, so redial via the lane exit
        // even for the same host — or fail closed instead of leaking.
        let sniLaneSpec = enforceCustomRules
            ? CustomRuleEngine.shared.matchDomain(sni).flatMap { CustomRuleEngine.laneSpec(of: $0.action) }
            : nil
        let targetStream: any TCPStreamEndpoint
        if let sniLaneSpec, sniLaneSpec != upstreamLaneSpec {
            guard let openLane, let lane = try? openLane(sniLaneSpec, targetAddr) else {
                logger?("rule lane:\(sniLaneSpec) mitm \(sni) dial failed — failing closed")
                FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "lane:\(sniLaneSpec)")
                upstream.reset(code: 0)
                clientTLS.cancel()
                return
            }
            targetStream = lane
            upstream.close()
        } else if targetHost != sni || targetPort != origPort {
            guard let fresh = try? openUpstream(targetAddr) else {
                logger?("mitm rewrite target dial failed \(targetAddr) — failing closed")
                upstream.reset(code: 0)
                clientTLS.cancel()
                return
            }
            targetStream = fresh
            upstream.close()
        } else if defaultDirect, let openDirect {
            targetStream = openDirect(targetAddr)
            upstream.close()
        } else {
            targetStream = upstream
        }

        lock.lock()
        upstreamStarted = true
        mitmUpstream = targetStream
        httpReqBuf.removeAll(keepingCapacity: false)
        lock.unlock()

        if targetScheme == "http" {
            if !writeWhole(toSend, to: targetStream) { finishOutError(.closed) }
            if needsRespMod, let modEngine = engine?.responseModifier {
                pumpModifiedStreamToNW(
                    stream: targetStream,
                    dest: clientTLS,
                    modifier: modEngine,
                    url: finalURL,
                    requestHeaders: reqMeta?.headers ?? []
                )
            } else {
                pumpStreamToNW(stream: targetStream, dest: clientTLS)
            }
            return
        }

        // Upstream TLS over loopback NWListener -> TsubasaStream
        startUpstreamTLS(
            clientTLS: clientTLS,
            targetStream: targetStream,
            serverName: targetHost,
            initialRequest: toSend,
            modifyURL: needsRespMod ? finalURL : nil,
            requestHeaders: reqMeta?.headers ?? []
        )
    }

    private func startUpstreamTLS(
        clientTLS: NWConnection,
        targetStream: any TCPStreamEndpoint,
        serverName: String,
        initialRequest: Data,
        modifyURL: String? = nil,
        requestHeaders: [(String, String)] = []
    ) {
        do {
            let lParams = NWParameters.tcp
            lParams.requiredLocalEndpoint = NWEndpoint.hostPort(host: .ipv4(.loopback), port: .any)
            let listener = try NWListener(using: lParams)
            lock.lock()
            upListener = listener
            lock.unlock()

            listener.newConnectionHandler = { [weak self] accepted in
                guard let self else {
                    accepted.cancel()
                    return
                }
                self.lock.lock()
                if self.upAcceptedConn != nil {
                    self.lock.unlock()
                    accepted.cancel()
                    return
                }
                self.upAcceptedConn = accepted
                let lst = self.upListener
                self.lock.unlock()
                lst?.cancel()
                accepted.start(queue: self.queue)
                self.pumpNWToStream(conn: accepted, stream: targetStream)
                self.pumpStreamToNW(stream: targetStream, dest: accepted)
            }

            listener.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    guard let port = listener.port else {
                        clientTLS.cancel()
                        return
                    }
                    let tlsOpts = NWProtocolTLS.Options()
                    sec_protocol_options_set_tls_server_name(tlsOpts.securityProtocolOptions, serverName)
                    sec_protocol_options_add_tls_application_protocol(tlsOpts.securityProtocolOptions, "http/1.1")
                    if self.engine?.skipVerify == true {
                        sec_protocol_options_set_verify_block(tlsOpts.securityProtocolOptions, { _, _, complete in
                            complete(true)
                        }, self.queue)
                    }
                    let cParams = NWParameters(tls: tlsOpts)
                    let upConn = NWConnection(host: .ipv4(.loopback), port: port, using: cParams)
                    self.lock.lock()
                    self.upClientConn = upConn
                    self.lock.unlock()
                    upConn.start(queue: self.queue)
                    _ = self.nwQueue(for: upConn).enqueue(initialRequest)
                    if let modURL = modifyURL, let modEngine = self.engine?.responseModifier {
                        self.pumpModifiedNWToNW(
                            from: upConn,
                            to: clientTLS,
                            modifier: modEngine,
                            url: modURL,
                            requestHeaders: requestHeaders
                        )
                    } else {
                        self.pumpNWToNW(from: upConn, to: clientTLS)
                    }
                case .failed:
                    let resp = HTTPRewriteEngine.synthResponse(
                        code: 502, reason: "Bad Gateway",
                        contentType: "text/plain; charset=utf-8",
                        body: Data("upstream tls failed".utf8)
                    )
                    clientTLS.send(content: resp, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                        clientTLS.cancel()
                    })
                default:
                    break
                }
            }
            listener.start(queue: queue)
        } catch {
            clientTLS.cancel()
            finishOutEOF()
        }
    }

    private func pumpNWToStream(conn: NWConnection, stream: any TCPStreamEndpoint) {
        let wq = endpointQueue(for: stream)
        guard wq.room >= 32768 else {
            wq.addDrainWaiter { [weak self] in self?.pumpNWToStream(conn: conn, stream: stream) }
            return
        }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                _ = wq.enqueue(data)
            }
            if isComplete || error != nil {
                wq.closeWriteWhenDrained()
                return
            }
            self.pumpNWToStream(conn: conn, stream: stream)
        }
    }

    private func pumpStreamToNW(stream: any TCPStreamEndpoint, dest: NWConnection) {
        let wq = nwQueue(for: dest)
        stream.setEventObserver { [weak self, weak stream] in
            guard let self, let stream else { return }
            self.queue.async {
                while true {
                    // Only read what the bounded dest queue can take.
                    guard wq.room >= 32768 else {
                        wq.addDrainWaiter { [weak self, weak stream] in
                            guard let self, let stream else { return }
                            self.pumpStreamToNW(stream: stream, dest: dest)
                        }
                        return
                    }
                    let res = stream.readChunkAndState(maxBytes: 32768).result
                    switch res {
                    case .data(let chunk):
                        if !chunk.isEmpty {
                            _ = wq.enqueue(chunk)
                        }
                    case .eof:
                        wq.closeWhenDrained()
                        return
                    case .error:
                        dest.cancel()
                        return
                    case .wouldBlock:
                        return
                    }
                }
            }
        }
    }

    private func pumpStreamToOut(_ stream: any TCPStreamEndpoint) {
        stream.setEventObserver { [weak self, weak stream] in
            guard let self, let stream else { return }
            self.queue.async {
                while true {
                    guard self.outRoom >= 32768 else {
                        self.waitOutDrain { [weak self, weak stream] in
                            guard let self, let stream else { return }
                            self.pumpStreamToOut(stream)
                        }
                        return
                    }
                    let res = stream.readChunkAndState(maxBytes: 32768).result
                    switch res {
                    case .data(let chunk):
                        if !chunk.isEmpty { _ = self.enqueueOut(chunk) }
                    case .eof:
                        self.finishOutEOF()
                        return
                    case .error(let err):
                        self.finishOutError(err)
                        return
                    case .wouldBlock:
                        return
                    }
                }
            }
        }
    }

    private func pumpNWToNW(from: NWConnection, to: NWConnection) {
        let wq = nwQueue(for: to)
        guard wq.room >= 32768 else {
            wq.addDrainWaiter { [weak self] in self?.pumpNWToNW(from: from, to: to) }
            return
        }
        from.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                _ = wq.enqueue(data)
            }
            if isComplete || error != nil {
                wq.closeWhenDrained()
                self.finishOutEOF()
                return
            }
            self.pumpNWToNW(from: from, to: to)
        }
    }

    private func applyResponseModification(raw: Data, modifier: ResponseModifierEngine, url: String, requestHeaders: [(String, String)]) -> Data {
        guard let parsed = HTTPResponseCodec.parse(raw: raw) else { return raw }
        let unchunked = parsed.isChunked ? HTTPResponseCodec.decodeChunked(parsed.rawBody) : parsed.rawBody
        let decoded = HTTPResponseCodec.decompressBody(unchunked, encoding: parsed.contentEncoding)
        let mod = modifier.modifyResponse(
            url: url,
            requestHeaders: requestHeaders,
            statusCode: parsed.statusCode,
            responseHeaders: parsed.headers,
            body: decoded
        )
        guard mod.modified else { return raw }
        FlowTracker.shared.updateMeta(id: flowID, host: Self.splitHostPort(dstAddr).host, action: "script", ruleTag: "resp-mod")
        logger?("mitm response modified \(url)")
        return HTTPResponseCodec.rebuild(
            statusCode: mod.statusCode,
            statusLine: parsed.statusLine,
            headers: mod.headers,
            body: mod.body
        )
    }

    private func pumpModifiedNWToNW(
        from: NWConnection,
        to: NWConnection,
        modifier: ResponseModifierEngine,
        url: String,
        requestHeaders: [(String, String)]
    ) {
        // Script-configured buffer size is clamped: a rule must not
        // be able to reserve unbounded NE memory (audit P0-7/8).
        let maxBuf = min(max(0, modifier.maxResponseBufferSize(for: url)), 4 * 1024 * 1024)
        var buf = Data()
        var streamingRaw = false
        var done = false

        func readNext() {
            from.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
                guard let self, !done else { return }
                if streamingRaw {
                    if let data, !data.isEmpty {
                        _ = self.nwQueue(for: to).enqueue(data)
                    }
                    if isComplete || error != nil {
                        done = true
                        self.nwQueue(for: to).closeWhenDrained()
                        self.finishOutEOF()
                        return
                    }
                    if self.nwQueue(for: to).room < 32768 {
                        self.nwQueue(for: to).addDrainWaiter { readNext() }
                        return
                    }
                    readNext()
                    return
                }
                if let data, !data.isEmpty {
                    buf.append(data)
                }
                if buf.count > maxBuf {
                    streamingRaw = true
                    let flush = buf
                    buf.removeAll(keepingCapacity: false)
                    let ended = isComplete || error != nil
                    if ended { done = true }
                    self.sendNWFully(to, flush) { [weak self] in
                        guard let self else { return }
                        if ended {
                            self.nwQueue(for: to).closeWhenDrained()
                            self.finishOutEOF()
                        } else {
                            readNext()
                        }
                    }
                    return
                }
                if isComplete || error != nil || HTTPResponseCodec.isComplete(raw: buf) {
                    done = true
                    let out = buf.isEmpty ? Data() : self.applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                    buf.removeAll(keepingCapacity: false)
                    from.cancel()
                    self.sendNWFully(to, out) { [weak self] in
                        guard let self else { return }
                        self.nwQueue(for: to).closeWhenDrained()
                        self.queue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                            self?.teardown(reset: false)
                        }
                    }
                    return
                }
                readNext()
            }
        }
        readNext()
    }

    private func pumpModifiedStreamToNW(
        stream: any TCPStreamEndpoint,
        dest: NWConnection,
        modifier: ResponseModifierEngine,
        url: String,
        requestHeaders: [(String, String)]
    ) {
        // Script-configured buffer size is clamped: a rule must not
        // be able to reserve unbounded NE memory (audit P0-7/8).
        let maxBuf = min(max(0, modifier.maxResponseBufferSize(for: url)), 4 * 1024 * 1024)
        var buf = Data()
        var streamingRaw = false
        var done = false
        var looping = false
        // The read loop is a single closure over the state above:
        // backpressure resumes THIS loop on drain. (Previously the
        // drain handler re-invoked pumpModifiedStreamToNW, which
        // reset buf/streamingRaw/done and lost buffered state.)
        var drainLoop: (() -> Void)!
        drainLoop = { [weak self] in
            guard let self else { return }
            if looping { return }
            looping = true
            defer { looping = false }
            while !done {
                if streamingRaw && nwQueue(for: dest).room < 32768 {
                    nwQueue(for: dest).addDrainWaiter { [weak self] in
                        self?.queue.async { drainLoop() }
                    }
                    return
                }
                let res = stream.readChunkAndState(maxBytes: 32768).result
                switch res {
                case .data(let chunk):
                    if chunk.isEmpty { continue }
                    if streamingRaw {
                        _ = nwQueue(for: dest).enqueue(chunk)
                        continue
                    }
                    buf.append(chunk)
                    if buf.count > maxBuf {
                        streamingRaw = true
                        let flush = buf
                        buf.removeAll(keepingCapacity: false)
                        sendNWFully(dest, flush)
                    } else if HTTPResponseCodec.isComplete(raw: buf) {
                        done = true
                        let out = applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                        buf.removeAll(keepingCapacity: false)
                        sendNWFully(dest, out) { [weak self] in
                            self?.nwQueue(for: dest).closeWhenDrained()
                        }
                        stream.close()
                        return
                    }
                case .eof:
                    done = true
                    if streamingRaw {
                        nwQueue(for: dest).closeWhenDrained()
                    } else {
                        let out = buf.isEmpty ? Data() : applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                        buf.removeAll(keepingCapacity: false)
                        sendNWFully(dest, out) { [weak self] in
                            self?.nwQueue(for: dest).closeWhenDrained()
                        }
                    }
                    return
                case .error:
                    done = true
                    dest.cancel()
                    return
                case .wouldBlock:
                    return
                }
            }
        }
        stream.setEventObserver { [weak self] in
            guard let self else { return }
            self.queue.async { drainLoop() }
        }
    }

    private func pumpModifiedStreamToOut(
        stream: any TCPStreamEndpoint,
        modifier: ResponseModifierEngine,
        url: String,
        requestHeaders: [(String, String)]
    ) {
        let maxBuf = min(max(0, modifier.maxResponseBufferSize(for: url)), 4 * 1024 * 1024)
        var buf = Data()
        var streamingRaw = false
        var done = false
        var looping = false
        var drainLoop: (() -> Void)!
        drainLoop = { [weak self] in
            guard let self else { return }
            if looping { return }
            looping = true
            defer { looping = false }
            while !done {
                if streamingRaw && outRoom < 32768 {
                    waitOutDrain { [weak self] in
                        self?.queue.async { drainLoop() }
                    }
                    return
                }
                let res = stream.readChunkAndState(maxBytes: 32768).result
                switch res {
                case .data(let chunk):
                    if chunk.isEmpty { continue }
                    if streamingRaw {
                        _ = enqueueOut(chunk)
                        continue
                    }
                    buf.append(chunk)
                    if buf.count > maxBuf {
                        streamingRaw = true
                        let flush = buf
                        buf.removeAll(keepingCapacity: false)
                        enqueueOutFully(flush)
                    } else if HTTPResponseCodec.isComplete(raw: buf) {
                        done = true
                        let out = applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                        buf.removeAll(keepingCapacity: false)
                        enqueueOutFully(out) { [weak self] in
                            self?.finishOutEOF()
                        }
                        stream.close()
                        return
                    }
                case .eof:
                    done = true
                    if !streamingRaw && !buf.isEmpty {
                        let out = applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                        buf.removeAll(keepingCapacity: false)
                        enqueueOutFully(out) { [weak self] in
                            self?.finishOutEOF()
                        }
                    } else {
                        finishOutEOF()
                    }
                    return
                case .error(let err):
                    done = true
                    finishOutError(err)
                    return
                case .wouldBlock:
                    return
                }
            }
        }
        stream.setEventObserver { [weak self] in
            guard let self else { return }
            self.queue.async { drainLoop() }
        }
    }

    /// True when `data` holds complete TLS handshake records (or is
    /// not TLS at all / malformed, in which case waiting is pointless).
    static func tlsHelloRecordsComplete(_ data: Data) -> Bool {
        let b = [UInt8](data)
        var off = 0
        var sawRecord = false
        while off + 5 <= b.count {
            guard b[off] == 0x16 else { return true }
            let recLen = (Int(b[off + 3]) << 8) | Int(b[off + 4])
            if recLen > 18_432 { return true }
            if off + 5 + recLen > b.count { return false }
            off += 5 + recLen
            sawRecord = true
            // One complete record with a full handshake message is
            // enough for SNI extraction.
            return sawRecord
        }
        return false
    }

    /// True when the buffered request head's body (Content-Length
    /// or chunked) has fully arrived, or no body is declared.
    /// Dispatching on header-end alone gave scripts/rewrites a
    /// partial body (R7).
    static func httpRequestBodyComplete(_ buf: Data) -> Bool {
        guard let sep = HTTPRewriteEngine.headerEndIndex(in: buf) else { return false }
        let head = String(decoding: buf[..<sep.lowerBound], as: UTF8.self)
        var contentLength: Int?
        var chunked = false
        for line in head.components(separatedBy: "\r\n").dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if k == "content-length" { contentLength = Int(v) }
            if k == "transfer-encoding" && v.lowercased().hasSuffix("chunked") { chunked = true }
        }
        let body = buf[sep.upperBound...]
        if chunked {
            return HTTPResponseCodec.chunkedMessageEnd(Data(body)) != nil
        }
        if let contentLength {
            return body.count >= contentLength
        }
        return true
    }

    private static func extractHTTPHost(from data: Data) -> String? {
        guard let sep = HTTPRewriteEngine.headerEndIndex(in: data),
              let head = String(data: data[..<sep.lowerBound], encoding: .utf8) ?? String(data: data[..<sep.lowerBound], encoding: .isoLatin1) else {
            return nil
        }
        for line in head.components(separatedBy: "\r\n").dropFirst() {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                if k == "host" {
                    let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                    return splitHostPort(v).host
                }
            }
        }
        return nil
    }

    private static func splitHostPort(_ addr: String) -> (host: String, port: UInt16) {
        if addr.hasPrefix("["), let end = addr.firstIndex(of: "]") {
            let h = String(addr[addr.index(after: addr.startIndex)..<end])
            let p = UInt16(addr[addr.index(after: end)...].dropFirst()) ?? 443
            return (h, p)
        }
        if let col = addr.lastIndex(of: ":") {
            return (String(addr[..<col]), UInt16(addr[addr.index(after: col)...]) ?? 443)
        }
        return (addr, 443)
    }
}
