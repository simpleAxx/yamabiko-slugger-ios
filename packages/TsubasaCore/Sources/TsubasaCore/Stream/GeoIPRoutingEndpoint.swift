// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Non-blocking TCP endpoint used in FakeIP mode when an ordered rule set contains IP-based rules
/// (such as `GEOIP,CN`, `GEOIP,GOOGLE`, or `IP-CIDR` without `no-resolve`) before `MATCH`.
/// Resolves the domain's real IPv4 asynchronously on a background queue, runs `matchOrdered`,
/// and seamlessly attaches the chosen `direct` / `proxy` / `tailscale` / `block` backend.
final class GeoIPRoutingEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private let domain: String
    private let port: UInt16
    private let fallbackAddr: String
    private let flowID: UInt64
    private let resolveIPv4: (@Sendable (String) -> UInt32?)?
    private let openStream: @Sendable (String) throws -> TsubasaStream
    private let openDirect: DirectTCPDialer?
    private let openTailscale: TailscaleTCPDialer?
    private let tailscaleCIDRs: [IPv4CIDR]
    private let logger: (@Sendable (String) -> Void)?

    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.yamabiko.geoip.route", qos: .userInitiated)
    private var resolved: (any TCPStreamEndpoint)?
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
        openStream: @escaping @Sendable (String) throws -> TsubasaStream,
        openDirect: DirectTCPDialer?,
        openTailscale: TailscaleTCPDialer?,
        tailscaleCIDRs: [IPv4CIDR] = [],
        logger: (@Sendable (String) -> Void)?
    ) {
        self.domain = domain
        self.port = port
        self.fallbackAddr = fallbackAddr
        self.flowID = flowID
        self.resolveIPv4 = resolveIPv4
        self.openStream = openStream
        self.openDirect = openDirect
        self.openTailscale = openTailscale
        self.tailscaleCIDRs = tailscaleCIDRs
        self.logger = logger
        startResolution()
    }

    private func startResolution() {
        queue.async { [weak self] in
            guard let self else { return }
            let realIP = self.resolveIPv4?(self.domain)
            if let openTailscale = self.openTailscale,
               let realIP,
               TailscaleRouting.matchesIP(realIP, routes: self.tailscaleCIDRs) {
                let tsAddr = "\(SplitRules.formatIPv4(realIP)):\(self.port)"
                guard let ts = try? openTailscale(tsAddr) else {
                    self.logger?("tailscale auto dial failed \(tsAddr)")
                    self.fail()
                    return
                }
                FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: "tailscale", ruleTag: "tailscale-auto")
                self.logger?("tailscale auto tcp \(tsAddr) (\(self.domain))")
                self.lock.lock()
                if self.closed {
                    self.lock.unlock()
                    ts.close()
                    return
                }
                self.resolved = ts
                let buf = self.pendingOut
                self.pendingOut.removeAll(keepingCapacity: false)
                let doCloseWrite = self.pendingCloseWrite
                let obs = self.observer
                self.lock.unlock()
                ts.setEventObserver(obs)
                if !buf.isEmpty { _ = ts.writeNonBlocking(buf) }
                if doCloseWrite { ts.closeWrite() }
                return
            }
            let targetAddr: String
            if let realIP {
                targetAddr = "\(SplitRules.formatIPv4(realIP)):\(self.port)"
            } else {
                targetAddr = "\(self.domain):\(self.port)"
            }

            let decision = CustomRuleEngine.shared.matchOrdered(domain: self.domain, realIP: realIP)
            let action: String
            let tag: String
            if let decision {
                action = decision.action
                tag = decision.by
            } else if let realIP, SplitRules.shared.isDirectPublicIPv4(realIP) {
                action = "direct"
                tag = "geoip:cn"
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
            case "tailscale":
                if let openTailscale = self.openTailscale,
                   let ts = try? openTailscale("\(self.domain):\(self.port)") {
                    FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: "tailscale", ruleTag: tag)
                    self.logger?("rule tailscale \(self.domain) (\(tag))")
                    endpoint = ts
                } else {
                    self.logger?("rule tailscale dial failed \(self.domain)")
                    self.fail()
                    return
                }
            case "direct":
                if let openDirect = self.openDirect {
                    FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: "direct", ruleTag: tag)
                    endpoint = openDirect(targetAddr)
                } else {
                    endpoint = try? self.openStream(targetAddr)
                }
            default:
                FlowTracker.shared.updateMeta(id: self.flowID, host: self.domain, action: "proxy", ruleTag: tag)
                endpoint = try? self.openStream(targetAddr)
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
            let buf = self.pendingOut
            self.pendingOut.removeAll(keepingCapacity: false)
            let doCloseWrite = self.pendingCloseWrite
            let obs = self.observer
            self.lock.unlock()

            chosen.setEventObserver(obs)
            if !buf.isEmpty {
                _ = chosen.writeNonBlocking(buf)
            }
            if doCloseWrite {
                chosen.closeWrite()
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

    var availableWriteCapacity: Int {
        lock.lock()
        if let ep = resolved {
            lock.unlock()
            return ep.availableWriteCapacity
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
        if let ep = resolved {
            lock.unlock()
            return ep.writeNonBlocking(data)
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
        if let ep = resolved {
            lock.unlock()
            ep.closeWrite()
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
        lock.unlock()
        ep?.close()
    }

    func reset(code: UInt8 = 0) {
        lock.lock()
        closed = true
        observer = nil
        pendingOut.removeAll(keepingCapacity: false)
        let ep = resolved
        resolved = nil
        lock.unlock()
        ep?.reset(code: code)
    }
}
