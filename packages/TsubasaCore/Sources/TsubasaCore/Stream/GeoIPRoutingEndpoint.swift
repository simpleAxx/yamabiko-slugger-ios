// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Non-blocking TCP endpoint used in FakeIP mode when an ordered rule set contains IP-based rules
/// (such as `GEOIP,CN`, `GEOIP,GOOGLE`, or `IP-CIDR` without `no-resolve`) before `MATCH`.
/// Resolves the domain's real IPv4 asynchronously on a background queue, runs `matchOrdered`,
/// and seamlessly attaches the chosen `direct` / `proxy` / `block` backend.
final class GeoIPRoutingEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private let domain: String
    private let port: UInt16
    private let fallbackAddr: String
    private let flowID: UInt64
    private let resolveIPv4: (@Sendable (String) -> UInt32?)?
    /// Domain-probe mode: cached whole-site verdict already sorted this domain
    /// direct; resolve the exact hostname domestically, re-verify the real IP
    /// (GEOIP-CN, plus any `no-resolve` IP rule), dial it directly, and fall
    /// back to proxy-by-hostname on any doubt.
    private let probeDirect: Bool
    private let openStream: @Sendable (String) throws -> any TCPStreamEndpoint
    private let openDirect: DirectTCPDialer?
    private let openLane: LaneTCPDialer?
    private let logger: (@Sendable (String) -> Void)?

    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.yamabiko.geoip.route", qos: .userInitiated)
    private var resolved: (any TCPStreamEndpoint)?
    private var resolvedQueue: EndpointWriteQueue?
    private var pendingOut = Data()
    private var pendingCloseWrite = false
    private var closed = false
    private var failed = false
    private var observer: (@Sendable () -> Void)?

    init(
        domain: String,
        port: UInt16,
        fallbackAddr: String,
        flowID: UInt64,
        resolveIPv4: (@Sendable (String) -> UInt32?)?,
        probeDirect: Bool = false,
        openStream: @escaping @Sendable (String) throws -> any TCPStreamEndpoint,
        openDirect: DirectTCPDialer?,
        openLane: LaneTCPDialer? = nil,
        logger: (@Sendable (String) -> Void)?
    ) {
        self.domain = domain
        self.port = port
        self.fallbackAddr = fallbackAddr
        self.flowID = flowID
        self.resolveIPv4 = resolveIPv4
        self.probeDirect = probeDirect
        self.openStream = openStream
        self.openDirect = openDirect
        self.openLane = openLane
        self.logger = logger
        startResolution()
    }

    private func startResolution() {
        queue.async { [weak self] in
            guard let self else { return }
            let realIP = self.resolveIPv4?(self.domain)
            let directAddr = realIP.map { "\(SplitRules.formatIPv4($0)):\(self.port)" } ?? "\(self.domain):\(self.port)"
            let proxyAddr = "\(self.domain):\(self.port)"

            let action: String
            let tag: String
            if self.probeDirect {
                // `no-resolve` IP rules still win over the probe verdict.
                if let realIP, let ipHit = CustomRuleEngine.shared.matchIPv4(realIP),
                   !(ipHit.by == "match" && ipHit.action == "proxy") {
                    action = ipHit.action
                    tag = "probe/\(ipHit.by)"
                } else if let realIP, CustomRuleEngine.shared.isGeoIPCNIPv4(realIP) {
                    action = "direct"
                    tag = "probe"
                } else {
                    action = "proxy"
                    tag = "probe-unverified"
                }
            } else if let decision = CustomRuleEngine.shared.matchOrdered(domain: self.domain, realIP: realIP) {
                action = decision.action
                tag = decision.by
            } else {
                action = "proxy"
                tag = "default-proxy"
            }

            self.lock.lock()
            if self.closed {
                self.lock.unlock()
                return
            }
            self.lock.unlock()

            let endpoint: (any TCPStreamEndpoint)?
            switch action {
            case "block":
                FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: "block", ruleTag: tag)
                self.logger?("rule block \(self.domain) (\(tag))")
                self.fail()
                return
            case "direct":
                if let openDirect = self.openDirect {
                    FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: "direct", ruleTag: tag)
                    endpoint = openDirect(directAddr)
                } else {
                    endpoint = try? self.openStream(proxyAddr)
                }
            case let laneAction where CustomRuleEngine.laneSpec(of: laneAction) != nil:
                let spec = CustomRuleEngine.laneSpec(of: laneAction)!
                FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: laneAction, ruleTag: tag)
                if let openLane = self.openLane {
                    endpoint = try? openLane(spec, proxyAddr)
                    if endpoint == nil {
                        self.logger?("rule lane:\(spec) dial failed \(self.domain) (\(tag)) — failing closed")
                    }
                } else {
                    self.logger?("rule lane:\(spec) \(self.domain) (\(tag)) but no lane opener — failing closed")
                    endpoint = nil
                }
            default:
                // Always dial proxy by hostname so remote DNS resolves cleanly without domestic DNS poisoning.
                FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: "proxy", ruleTag: tag)
                endpoint = try? self.openStream(proxyAddr)
            }

            guard let chosen = endpoint else {
                self.fail()
                return
            }

            self.lock.lock()
            if self.closed {
                self.lock.unlock()
                chosen.close()
                return
            }
            self.resolved = chosen
            // Audit P0-8: pending bytes go through a partial-write
            // queue; later writes use the same queue so they cannot
            // overtake the unflushed head.
            let wq = EndpointWriteQueue(endpoint: chosen, cap: 512 * 1024)
            self.resolvedQueue = wq
            let buf = self.pendingOut
            self.pendingOut.removeAll(keepingCapacity: false)
            let doCloseWrite = self.pendingCloseWrite
            let obs = self.observer
            self.lock.unlock()

            chosen.setEventObserver(obs)
            if !buf.isEmpty {
                _ = wq.enqueue(buf)
            }
            if doCloseWrite {
                wq.closeWriteWhenDrained()
            }
        }
    }

    private func fail() {
        lock.lock()
        failed = true
        let obs = observer
        lock.unlock()
        obs?()
    }

    var resetDescription: String? {
        lock.lock()
        let ep = resolved
        lock.unlock()
        return ep?.resetDescription
    }

    var availableWriteCapacity: Int {
        lock.lock()
        if let wq = resolvedQueue {
            lock.unlock()
            return wq.room
        }
        let cap = (closed || failed) ? 0 : max(0, 512 * 1024 - pendingOut.count)
        lock.unlock()
        return cap
    }

    func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        observer = handler
        let ep = resolved
        let shouldFireFail = failed && handler != nil
        lock.unlock()
        if let ep {
            ep.setEventObserver(handler)
        } else if shouldFireFail {
            handler?()
        }
    }

    func writeNonBlocking(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        lock.lock()
        if let wq = resolvedQueue {
            lock.unlock()
            return wq.enqueue(data)
        }
        if closed || failed {
            lock.unlock()
            return -1
        }
        let room = max(0, 512 * 1024 - pendingOut.count)
        let take = min(room, data.count)
        if take > 0 { pendingOut.append(data.prefix(take)) }
        lock.unlock()
        return take
    }

    func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
        lock.lock()
        if let ep = resolved {
            lock.unlock()
            return ep.readChunkAndState(maxBytes: maxBytes)
        }
        if failed {
            lock.unlock()
            return .init(result: .error(.closed), remainingReadBytes: 0, availableWriteCapacity: 0)
        }
        if closed {
            lock.unlock()
            return .init(result: .eof, remainingReadBytes: 0, availableWriteCapacity: 0)
        }
        let cap = max(0, 512 * 1024 - pendingOut.count)
        lock.unlock()
        return .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: cap)
    }

    func closeWrite() {
        lock.lock()
        if let wq = resolvedQueue {
            lock.unlock()
            wq.closeWriteWhenDrained()
            return
        }
        pendingCloseWrite = true
        lock.unlock()
    }

    func close() {
        lock.lock()
        closed = true
        observer = nil
        pendingOut.removeAll(keepingCapacity: false)
        let ep = resolved
        resolved = nil
        let wq = resolvedQueue
        resolvedQueue = nil
        lock.unlock()
        wq?.cancel()
        ep?.close()
    }

    func reset(code: UInt8 = 0) {
        lock.lock()
        closed = true
        observer = nil
        pendingOut.removeAll(keepingCapacity: false)
        let ep = resolved
        resolved = nil
        let wq = resolvedQueue
        resolvedQueue = nil
        lock.unlock()
        wq?.cancel()
        ep?.reset(code: code)
    }
}
