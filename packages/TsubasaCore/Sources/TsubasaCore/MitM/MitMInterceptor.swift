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
        defaultDirect: Bool = false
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
    private let logger: (@Sendable (String) -> Void)?

    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.yamabiko.mitm.stream", qos: .userInitiated)
    private var mode: Mode = .sniffing
    private var observer: (@Sendable () -> Void)?
    private var sniffBuf = Data()
    private var outBuf = Data()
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
        self.logger = logger ?? engine?.logger
    }

    var resetDescription: String? { upstream.resetDescription }

    var availableWriteCapacity: Int {
        lock.lock()
        let cur = mode
        let cap: Int
        switch cur {
        case .passthrough:
            lock.unlock()
            return upstream.availableWriteCapacity
        case .directPassthrough(let ep):
            lock.unlock()
            return ep.availableWriteCapacity
        case .sniffing, .plainHTTP, .mitmTLS:
            cap = max(0, 512 * 1024 - sniffBuf.count - pendingClientTLS.count)
        case .synthetic, .closed:
            cap = 0
        }
        lock.unlock()
        return cap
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
        case .closed, .synthetic:
            lock.unlock()
            return data.count
        case .sniffing:
            sniffBuf.append(data)
            let snap = sniffBuf
            if snap.count >= 5 {
                if snap[snap.startIndex] == 0x16 {
                    // TLS ClientHello: wait for full header/SNI up to 8192B (handles PQ ClientHello splits)
                    if let sni = TLSSNIExtractor.extract(from: snap) {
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
                                return data.count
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
                                    _ = lane.writeNonBlocking(snap)
                                    upstream.close()
                                    return data.count
                                }
                                mode = .closed
                                sniffBuf.removeAll(keepingCapacity: false)
                                lock.unlock()
                                FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "lane:\(spec)", ruleTag: hit.by)
                                logger?("rule lane:\(spec) \(sni) (\(hit.by)) dial failed — failing closed")
                                finishOutError(.closed)
                                upstream.reset(code: 0)
                                return data.count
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
                                _ = direct.writeNonBlocking(snap)
                                upstream.close()
                                return data.count
                            }
                        }
                        if wantsMitM {
                            mode = .mitmTLS(sni: sni)
                            sniffBuf.removeAll(keepingCapacity: false)
                            lock.unlock()
                            FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "mitm")
                            logger?("mitm intercept \(sni)")
                            startMitMTLS(sni: sni, initialClientHello: snap)
                            return data.count
                        } else {
                            mode = .passthrough
                            sniffBuf.removeAll(keepingCapacity: false)
                            let obs = observer
                            lock.unlock()
                            FlowTracker.shared.updateMeta(id: flowID, host: sni)
                            upstream.setEventObserver(obs)
                            _ = upstream.writeNonBlocking(snap)
                            return data.count
                        }
                    } else if snap.count < 8192 {
                        lock.unlock()
                        return data.count
                    }
                } else if ((engine?.rewriter.isEmpty == false) || enforceCustomRules) && HTTPRewriteEngine.looksLikeHTTP(snap) {
                    mode = .plainHTTP
                    sniffBuf.removeAll(keepingCapacity: false)
                    lock.unlock()
                    handlePlainHTTPChunk(snap)
                    return data.count
                }
                // Neither MitM TLS nor HTTP rewrite -> passthrough
                mode = .passthrough
                sniffBuf.removeAll(keepingCapacity: false)
                let obs = observer
                lock.unlock()
                upstream.setEventObserver(obs)
                _ = upstream.writeNonBlocking(snap)
                return data.count
            }
            lock.unlock()
            return data.count
        case .plainHTTP:
            lock.unlock()
            handlePlainHTTPChunk(data)
            return data.count
        case .mitmTLS:
            if let conn = rawClientConn {
                lock.unlock()
                conn.send(content: data, completion: .contentProcessed { _ in })
            } else {
                // Buffer split TLS ClientHello / early records while loopback NWListener is binding.
                pendingClientTLS.append(data)
                lock.unlock()
            }
            return data.count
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
            let take = min(maxBytes, outBuf.count)
            let chunk = Data(outBuf.prefix(take))
            outBuf.removeFirst(take)
            result = .data(chunk)
        } else if outEOF {
            result = .eof
        } else if let err = outErr {
            result = .error(err)
        } else {
            result = .wouldBlock
        }
        let rem = outBuf.count
        let cap: Int
        switch cur {
        case .closed, .synthetic: cap = 0
        default: cap = 256 * 1024
        }
        lock.unlock()
        return TsubasaStream.ReadAndStateResult(result: result, remainingReadBytes: rem, availableWriteCapacity: cap)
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
                _ = upstream.writeNonBlocking(rem)
                upstream.closeWrite()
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
                conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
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
        lock.unlock()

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

    private func enqueueOut(_ data: Data) {
        guard !data.isEmpty else { return }
        lock.lock()
        guard case .closed = mode else {
            outBuf.append(data)
            let obs = observer
            lock.unlock()
            obs?()
            return
        }
        lock.unlock()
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

    private func handlePlainHTTPChunk(_ data: Data) {
        lock.lock()
        httpReqBuf.append(data)
        let buf = httpReqBuf
        let alreadyStarted = upstreamStarted
        lock.unlock()

        if alreadyStarted {
            _ = upstream.writeNonBlocking(data)
            return
        }

        if HTTPRewriteEngine.headerEndIndex(in: buf) == nil && buf.count < 65536 {
            return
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
                return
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
                    _ = lane.writeNonBlocking(buf)
                    upstream.close()
                    return
                }
                lock.lock()
                mode = .closed
                httpReqBuf.removeAll(keepingCapacity: false)
                lock.unlock()
                FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "lane:\(spec)", ruleTag: hit.by)
                logger?("rule lane:\(spec) http \(httpHost) (\(hit.by)) dial failed — failing closed")
                finishOutError(.closed)
                upstream.reset(code: 0)
                return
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
                    enqueueOut(synth)
                    finishOutEOF()
                    upstream.close()
                    return
                }
                let toSend = outcome?.rewrittenRequest ?? buf
                let direct = openDirect(dstAddr)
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
                _ = direct.writeNonBlocking(toSend)
                upstream.close()
                return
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
            enqueueOut(scriptResp)
            finishOutEOF()
            upstream.close()
            return
        }

        let outcome = engine?.rewriter.evaluate(rawRequest: buf, scheme: "http", fallbackHost: httpHost)

        if let synth = outcome?.syntheticResponse {
            lock.lock()
            mode = .synthetic
            httpReqBuf.removeAll(keepingCapacity: false)
            lock.unlock()
            FlowTracker.shared.updateMeta(id: flowID, host: httpHost, action: "rewrite", ruleTag: outcome?.ruleKind)
            logger?("rewrite http \(outcome?.matchedURL ?? dstAddr) -> \(outcome?.ruleKind ?? "")")
            enqueueOut(synth)
            finishOutEOF()
            upstream.close()
            return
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
                targetStream = upstream
            }
        } else {
            targetStream = upstream
        }

        lock.lock()
        upstreamStarted = true
        mitmUpstream = targetStream
        httpReqBuf.removeAll(keepingCapacity: false)
        lock.unlock()

        _ = targetStream.writeNonBlocking(toSend)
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
                self.tlsAcceptedConn = accepted
                self.lock.unlock()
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
                    rawConn.send(content: firstFlight, completion: .contentProcessed { _ in })
                    if sendEOF {
                        rawConn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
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
        _ = upstream.writeNonBlocking(full)
        if sendEOF {
            upstream.closeWrite()
        }
    }

    private func pumpRawTLSToOut(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.enqueueOut(data)
            }
            if isComplete || error != nil {
                self.finishOutEOF()
                return
            }
            self.pumpRawTLSToOut(conn)
        }
    }

    private func readDecryptedHTTP(from clientTLS: NWConnection, sni: String) {
        clientTLS.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lock.lock()
                let started = self.upstreamStarted
                if !started {
                    self.httpReqBuf.append(data)
                }
                let buf = self.httpReqBuf
                self.lock.unlock()

                if started {
                    self.lock.lock()
                    let uc = self.upClientConn
                    self.lock.unlock()
                    uc?.send(content: data, completion: .contentProcessed { _ in })
                } else if HTTPRewriteEngine.headerEndIndex(in: buf) != nil || buf.count >= 65536 || isComplete {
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
        let reqMeta = HTTPRewriteEngine.parseRequestMeta(rawRequest: rawReq, scheme: "https", fallbackHost: sni)
        if let meta = reqMeta,
           let scriptResp = engine?.responseModifier.evaluateRequestScripts(
               method: meta.method, url: meta.fullURL, headers: meta.headers, body: meta.body
           ) {
            FlowTracker.shared.updateMeta(id: flowID, host: sni, action: "script", ruleTag: "http-request")
            clientTLS.send(content: scriptResp, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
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
            clientTLS.send(content: synth, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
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
            if let fresh = try? openUpstream(targetAddr) {
                targetStream = fresh
                upstream.close()
            } else {
                targetStream = upstream
            }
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
            _ = targetStream.writeNonBlocking(toSend)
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
                self.upAcceptedConn = accepted
                self.lock.unlock()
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
                    upConn.send(content: initialRequest, completion: .contentProcessed { _ in })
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
        conn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                _ = stream.writeNonBlocking(data)
            }
            if isComplete || error != nil {
                stream.closeWrite()
                return
            }
            self.pumpNWToStream(conn: conn, stream: stream)
        }
    }

    private func pumpStreamToNW(stream: any TCPStreamEndpoint, dest: NWConnection) {
        stream.setEventObserver { [weak self, weak stream] in
            guard let self, let stream else { return }
            self.queue.async {
                while true {
                    let res = stream.readChunkAndState(maxBytes: 32768).result
                    switch res {
                    case .data(let chunk):
                        if !chunk.isEmpty {
                            dest.send(content: chunk, completion: .contentProcessed { _ in })
                        }
                    case .eof:
                        dest.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                            dest.cancel()
                        })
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
                    let res = stream.readChunkAndState(maxBytes: 32768).result
                    switch res {
                    case .data(let chunk):
                        if !chunk.isEmpty { self.enqueueOut(chunk) }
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
        from.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                to.send(content: data, completion: .contentProcessed { _ in })
            }
            if isComplete || error != nil {
                to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                    to.cancel()
                    self.finishOutEOF()
                })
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
        let maxBuf = modifier.maxResponseBufferSize(for: url)
        var buf = Data()
        var streamingRaw = false
        var done = false

        func readNext() {
            from.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
                guard let self, !done else { return }
                if streamingRaw {
                    if let data, !data.isEmpty {
                        to.send(content: data, completion: .contentProcessed { _ in })
                    }
                    if isComplete || error != nil {
                        done = true
                        to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                            to.cancel()
                            self.finishOutEOF()
                        })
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
                    to.send(content: flush, completion: .contentProcessed { _ in })
                    if isComplete || error != nil {
                        done = true
                        to.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                            to.cancel()
                            self.finishOutEOF()
                        })
                        return
                    }
                    readNext()
                    return
                }
                if isComplete || error != nil || HTTPResponseCodec.isComplete(raw: buf) {
                    done = true
                    let out = buf.isEmpty ? Data() : self.applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                    buf.removeAll(keepingCapacity: false)
                    from.cancel()
                    to.send(content: out, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                        to.cancel()
                        self.queue.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                            self?.teardown(reset: false)
                        }
                    })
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
        let maxBuf = modifier.maxResponseBufferSize(for: url)
        var buf = Data()
        var streamingRaw = false
        var done = false
        stream.setEventObserver { [weak self, weak stream] in
            guard let self, let stream else { return }
            self.queue.async {
                while !done {
                    let res = stream.readChunkAndState(maxBytes: 32768).result
                    switch res {
                    case .data(let chunk):
                        if chunk.isEmpty { continue }
                        if streamingRaw {
                            dest.send(content: chunk, completion: .contentProcessed { _ in })
                            continue
                        }
                        buf.append(chunk)
                        if buf.count > maxBuf {
                            streamingRaw = true
                            let flush = buf
                            buf.removeAll(keepingCapacity: false)
                            dest.send(content: flush, completion: .contentProcessed { _ in })
                        } else if HTTPResponseCodec.isComplete(raw: buf) {
                            done = true
                            let out = self.applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                            buf.removeAll(keepingCapacity: false)
                            dest.send(content: out, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                                dest.cancel()
                            })
                            stream.close()
                            return
                        }
                    case .eof:
                        done = true
                        if streamingRaw {
                            dest.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                                dest.cancel()
                            })
                        } else {
                            let out = buf.isEmpty ? Data() : self.applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                            buf.removeAll(keepingCapacity: false)
                            dest.send(content: out, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in
                                dest.cancel()
                            })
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
        }
    }

    private func pumpModifiedStreamToOut(
        stream: any TCPStreamEndpoint,
        modifier: ResponseModifierEngine,
        url: String,
        requestHeaders: [(String, String)]
    ) {
        let maxBuf = modifier.maxResponseBufferSize(for: url)
        var buf = Data()
        var streamingRaw = false
        var done = false
        stream.setEventObserver { [weak self, weak stream] in
            guard let self, let stream else { return }
            self.queue.async {
                while !done {
                    let res = stream.readChunkAndState(maxBytes: 32768).result
                    switch res {
                    case .data(let chunk):
                        if chunk.isEmpty { continue }
                        if streamingRaw {
                            self.enqueueOut(chunk)
                            continue
                        }
                        buf.append(chunk)
                        if buf.count > maxBuf {
                            streamingRaw = true
                            let flush = buf
                            buf.removeAll(keepingCapacity: false)
                            self.enqueueOut(flush)
                        } else if HTTPResponseCodec.isComplete(raw: buf) {
                            done = true
                            let out = self.applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                            buf.removeAll(keepingCapacity: false)
                            self.enqueueOut(out)
                            self.finishOutEOF()
                            stream.close()
                            return
                        }
                    case .eof:
                        done = true
                        if !streamingRaw && !buf.isEmpty {
                            let out = self.applyResponseModification(raw: buf, modifier: modifier, url: url, requestHeaders: requestHeaders)
                            buf.removeAll(keepingCapacity: false)
                            self.enqueueOut(out)
                        }
                        self.finishOutEOF()
                        return
                    case .error(let err):
                        done = true
                        self.finishOutError(err)
                        return
                    case .wouldBlock:
                        return
                    }
                }
            }
        }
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
