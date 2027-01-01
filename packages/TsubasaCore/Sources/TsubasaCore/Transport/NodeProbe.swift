// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

public enum NodeProbeStatus: String, Codable, Equatable, Sendable {
    case reachable
    case unreachable
    case unchecked
}

public struct NodeProbeTarget: Codable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var server: String
    public var pskHex: String
    public var transport: String
    public var look: String
    public var lookName: String
    public var obfsEnabled: Bool
    public var obfsPrefix: String
    public var tcpSNI: String
    public var hello: String

    enum CodingKeys: String, CodingKey {
        case id, name, server
        case pskHex = "psk_hex"
        case transport, look
        case lookName = "look_name"
        case obfsEnabled = "obfs_enabled"
        case obfsPrefix = "obfs_prefix"
        case tcpSNI = "tcp_sni"
        case hello
    }

    public init(
        id: String,
        name: String,
        server: String,
        pskHex: String,
        transport: String = "auto",
        look: String = "",
        lookName: String = "",
        obfsEnabled: Bool = true,
        obfsPrefix: String = "",
        tcpSNI: String = "",
        hello: String = ""
    ) {
        self.id = id
        self.name = name
        self.server = server
        self.pskHex = pskHex
        self.transport = transport
        self.look = look
        self.lookName = lookName
        self.obfsEnabled = obfsEnabled
        self.obfsPrefix = obfsPrefix
        self.tcpSNI = tcpSNI
        self.hello = hello
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(String.self, forKey: .id)
        name = try c.decode(String.self, forKey: .name)
        server = try c.decode(String.self, forKey: .server)
        pskHex = try c.decode(String.self, forKey: .pskHex)
        transport = try c.decodeIfPresent(String.self, forKey: .transport) ?? "auto"
        look = try c.decodeIfPresent(String.self, forKey: .look) ?? ""
        lookName = try c.decodeIfPresent(String.self, forKey: .lookName) ?? ""
        obfsEnabled = try c.decodeIfPresent(Bool.self, forKey: .obfsEnabled) ?? true
        obfsPrefix = try c.decodeIfPresent(String.self, forKey: .obfsPrefix) ?? ""
        tcpSNI = try c.decodeIfPresent(String.self, forKey: .tcpSNI) ?? ""
        hello = try c.decodeIfPresent(String.self, forKey: .hello) ?? ""
    }
}

public struct NodeProbeResult: Codable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var server: String
    public var transport: String
    public var status: NodeProbeStatus
    public var rttMs: Int?
    public var note: String?

    enum CodingKeys: String, CodingKey {
        case id, name, server, transport, status
        case rttMs = "rtt_ms"
        case note
    }

    public init(
        id: String,
        name: String,
        server: String,
        transport: String,
        status: NodeProbeStatus,
        rttMs: Int? = nil,
        note: String? = nil
    ) {
        self.id = id
        self.name = name
        self.server = server
        self.transport = transport
        self.status = status
        self.rttMs = rttMs
        self.note = note
    }
}

/// Non-root-safe batch UDP/TCP node reachability & RTT prober matching `AFK-in-RL/yamabiko`
/// `internal/yamabiko/control.go` (`/nodes`). Never arms PF rules or opens Fake-TCP raw sockets;
/// unanswered Fake-TCP nodes are marked `.unchecked` rather than dead.
public enum TsubasaNodeProbe {
    public static func probe(_ target: NodeProbeTarget, timeoutSeconds rawTimeout: Double = 3.0) -> NodeProbeResult {
        let timeoutSeconds = SafeNumeric.clamp(rawTimeout, min: 0.1, max: 30, fallback: 3)
        let tr = target.transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let look = target.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let isFakeTCP = (tr == "faketcp" || tr == "faketcp-auto")

        // Upstream rule: never load/arm raw sockets or PF for probes; skip Fake-TCP nodes with look set.
        if isFakeTCP && !look.isEmpty {
            return NodeProbeResult(
                id: target.id, name: target.name, server: target.server, transport: target.transport,
                status: .unchecked, rttMs: nil, note: "Fake-TCP"
            )
        }
        guard let ep = ServerEndpoint.parse(target.server) else {
            return NodeProbeResult(
                id: target.id, name: target.name, server: target.server, transport: target.transport,
                status: .unreachable, rttMs: nil, note: "地址无效"
            )
        }
        if tr == "tcp" || (look == "tls" && !isFakeTCP) {
            if let rtt = probeTCPConnect(endpoint: ep, timeoutSeconds: timeoutSeconds) {
                return NodeProbeResult(
                    id: target.id, name: target.name, server: target.server, transport: target.transport,
                    status: .reachable, rttMs: max(1, rtt), note: look == "tls" ? "TLS" : "TCP"
                )
            }
            return NodeProbeResult(
                id: target.id, name: target.name, server: target.server, transport: target.transport,
                status: .unreachable, rttMs: nil, note: "超时"
            )
        }

        guard let psk = ConfigParsers.decodeHex(target.pskHex), psk.count == TsubasaCrypto.pskSize else {
            return NodeProbeResult(
                id: target.id, name: target.name, server: target.server, transport: target.transport,
                status: .unchecked, rttMs: nil, note: "缺少密钥"
            )
        }

        if let rtt = probeUDPHandshake(endpoint: ep, psk: psk, target: target, timeoutSeconds: timeoutSeconds) {
            return NodeProbeResult(
                id: target.id, name: target.name, server: target.server, transport: target.transport,
                status: .reachable, rttMs: max(1, rtt), note: nil
            )
        }
        if isFakeTCP {
            return NodeProbeResult(
                id: target.id, name: target.name, server: target.server, transport: target.transport,
                status: .unchecked, rttMs: nil, note: "未测 (Fake-TCP)"
            )
        }
        return NodeProbeResult(
            id: target.id, name: target.name, server: target.server, transport: target.transport,
            status: .unreachable, rttMs: nil, note: "超时"
        )
    }

    public static func probeBatch(
        _ targets: [NodeProbeTarget],
        timeoutSeconds: Double = 3.0,
        maxConcurrency: Int = 8
    ) async -> [NodeProbeResult] {
        guard !targets.isEmpty else { return [] }
        let workers = max(1, min(maxConcurrency, targets.count))
        return await withTaskGroup(of: (Int, NodeProbeResult).self, returning: [NodeProbeResult].self) { group in
            var results = [NodeProbeResult?](repeating: nil, count: targets.count)
            var nextIdx = 0
            for _ in 0..<workers {
                let i = nextIdx
                nextIdx += 1
                let t = targets[i]
                group.addTask {
                    let res = await Task.detached(priority: .utility) {
                        Self.probe(t, timeoutSeconds: timeoutSeconds)
                    }.value
                    return (i, res)
                }
            }
            while let (idx, res) = await group.next() {
                results[idx] = res
                if nextIdx < targets.count {
                    let i = nextIdx
                    nextIdx += 1
                    let t = targets[i]
                    group.addTask {
                        let res = await Task.detached(priority: .utility) {
                            Self.probe(t, timeoutSeconds: timeoutSeconds)
                        }.value
                        return (i, res)
                    }
                }
            }
            return results.enumerated().map { idx, item in
                item ?? NodeProbeResult(
                    id: targets[idx].id, name: targets[idx].name, server: targets[idx].server,
                    transport: targets[idx].transport, status: .unreachable
                )
            }
        }
    }

    /// Synchronous bounded-concurrency batch probe for daemon HTTP handler threads.
    public static func probeBatchSync(
        _ targets: [NodeProbeTarget],
        timeoutSeconds: Double = 3.0,
        maxConcurrency: Int = 8
    ) -> [NodeProbeResult] {
        guard !targets.isEmpty else { return [] }
        let sem = DispatchSemaphore(value: max(1, min(maxConcurrency, targets.count)))
        let group = DispatchGroup()
        let out = OSAllocatedUnfairLock<[NodeProbeResult?]>(initialState: [NodeProbeResult?](repeating: nil, count: targets.count))
        let queue = DispatchQueue.global(qos: .utility)

        for (idx, t) in targets.enumerated() {
            sem.wait()
            group.enter()
            queue.async {
                defer {
                    sem.signal()
                    group.leave()
                }
                let r = Self.probe(t, timeoutSeconds: timeoutSeconds)
                out.withLock { $0[idx] = r }
            }
        }
        group.wait()
        return out.withLock { $0 }.enumerated().map { idx, item in
            item ?? NodeProbeResult(
                id: targets[idx].id, name: targets[idx].name, server: targets[idx].server,
                transport: targets[idx].transport, status: .unreachable
            )
        }
    }

    // MARK: - UDP Handshake Probe

    private static func probeUDPHandshake(
        endpoint: ServerEndpoint,
        psk: Data,
        target: NodeProbeTarget,
        timeoutSeconds: Double
    ) -> Int? {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        let rc = getaddrinfo(endpoint.host, String(endpoint.port), &hints, &res)
        guard rc == 0, let first = res else { return nil }
        defer { freeaddrinfo(res) }

        let chosen = preferredAddrInfo(first)
        let fd = Darwin.socket(chosen.pointee.ai_family, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        guard Darwin.connect(fd, chosen.pointee.ai_addr, chosen.pointee.ai_addrlen) == 0 else {
            return nil
        }

        let look = target.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let cover = target.lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? target.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : target.lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        let deadline = ContinuousClock.now + .milliseconds(Int(max(0.5, timeoutSeconds) * 1000.0))

        if look == "quic" {
            let serverKey = "\(endpoint.host):\(endpoint.port)"
            let effectiveCover = SiteChooser.shared.primarySite(given: cover, psk: psk, server: serverKey)
            let useOneKey = HelloCapabilityCache.shared.useLegacyOneKey(server: serverKey, helloParam: target.hello)
            // Omit CapBack on throwaway latency probes so servers don't retain the probed session at rest.
            guard let (hs, firstFlight) = try? MimicClientHandshake.start(
                psk: psk,
                serverName: effectiveCover,
                caps: TsubasaCrypto.allCapabilities & ~TsubasaCrypto.capBack,
                oneKey: useOneKey
            ) else {
                return nil
            }
            let sentAt = ContinuousClock.now
            for pkt in firstFlight {
                _ = pkt.withUnsafeBytes { raw in
                    Darwin.send(fd, raw.baseAddress, pkt.count, 0)
                }
            }
            var resent = false
            var buf = [UInt8](repeating: 0, count: 2048)
            while ContinuousClock.now < deadline {
                let remMs = max(1, Int(durationSeconds(deadline - .now) * 1000.0))
                let waitMs = (!resent && remMs > 700) ? 700 : remMs
                var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
                let pr = Darwin.poll(&pfd, 1, Int32(waitMs))
                if pr < 0 {
                    if errno == EINTR { continue }
                    return nil
                }
                if pr == 0 {
                    if !resent, let retryFlight = try? hs.resend() {
                        resent = true
                        for pkt in retryFlight {
                            _ = pkt.withUnsafeBytes { raw in
                                Darwin.send(fd, raw.baseAddress, pkt.count, 0)
                            }
                        }
                        continue
                    }
                    return nil
                }
                while true {
                    let n = buf.withUnsafeMutableBytes { raw in
                        Darwin.recv(fd, raw.baseAddress, raw.count, 0)
                    }
                    if n <= 0 { break }
                    let pkt = Data(buf[0..<n])
                    if let _ = try? hs.receive(pkt) {
                        let rtt = durationSeconds(.now - sentAt) * 1000.0
                        return Int(rtt.rounded())
                    }
                }
            }
            return nil
        }

        // Standard Tsubasa UDP handshake (obfs or bare) — v313.05 wire-adaptive prefix ("" -> .plain on UDP).
        let obfs: Obfuscator? = target.obfsEnabled
            ? Obfuscator(psk: psk, mode: ObfsMode.resolve(prefix: target.obfsPrefix, isFakeTCP: false))
            : nil
        guard let initiator = try? TsubasaInitiator(psk: psk, caps: TsubasaCrypto.capStream | TsubasaCrypto.capDatagram),
              let rawHello = try? initiator.makeHello() else {
            return nil
        }
        let wireHello = obfs?.wrap(rawHello) ?? rawHello
        let sentAt = ContinuousClock.now
        _ = wireHello.withUnsafeBytes { raw in
            Darwin.send(fd, raw.baseAddress, wireHello.count, 0)
        }

        var resent = false
        var buf = [UInt8](repeating: 0, count: 2048)
        while ContinuousClock.now < deadline {
            let remMs = max(1, Int(durationSeconds(deadline - .now) * 1000.0))
            let waitMs = (!resent && remMs > 700) ? 700 : remMs
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let pr = Darwin.poll(&pfd, 1, Int32(waitMs))
            if pr < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if pr == 0 {
                if !resent {
                    resent = true
                    _ = wireHello.withUnsafeBytes { raw in
                        Darwin.send(fd, raw.baseAddress, wireHello.count, 0)
                    }
                    continue
                }
                return nil
            }
            let n = buf.withUnsafeMutableBytes { raw in
                Darwin.recv(fd, raw.baseAddress, raw.count, 0)
            }
            guard n > 0 else { continue }
            let rawResp = Data(buf[0..<n])
            let inner: Data
            if let obfs {
                guard let unwrapped = try? obfs.unwrap(rawResp) else { continue }
                inner = unwrapped
            } else {
                inner = rawResp
            }
            if (try? initiator.finish(response: inner)) != nil {
                let rtt = durationSeconds(.now - sentAt) * 1000.0
                return Int(rtt.rounded())
            }
        }
        return nil
    }

    // MARK: - Lightweight TCP Connect Probe (for `transport=tcp` nodes)

    private static func probeTCPConnect(endpoint: ServerEndpoint, timeoutSeconds: Double) -> Int? {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(endpoint.host, String(endpoint.port), &hints, &res) == 0, let first = res else {
            return nil
        }
        defer { freeaddrinfo(res) }

        let chosen = preferredAddrInfo(first)
        let fd = Darwin.socket(chosen.pointee.ai_family, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        let start = ContinuousClock.now
        let crc = Darwin.connect(fd, chosen.pointee.ai_addr, chosen.pointee.ai_addrlen)
        if crc == 0 {
            return Int((durationSeconds(.now - start) * 1000.0).rounded())
        }
        guard errno == EINPROGRESS else { return nil }

        var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
        let pr = Darwin.poll(&pfd, 1, Int32(max(500, Int(timeoutSeconds * 1000.0))))
        guard pr > 0 else { return nil }
        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0, soErr == 0 else {
            return nil
        }
        return Int((durationSeconds(.now - start) * 1000.0).rounded())
    }

    /// Prefers IPv4 (`AF_INET`) over IPv6 when resolving dual-stack hostnames so broken/filtered
    /// client IPv6 networks don't cause false probe timeouts.
    private static func preferredAddrInfo(_ head: UnsafeMutablePointer<addrinfo>) -> UnsafeMutablePointer<addrinfo> {
        var cur: UnsafeMutablePointer<addrinfo>? = head
        while let node = cur {
            if node.pointee.ai_family == AF_INET {
                return node
            }
            cur = node.pointee.ai_next
        }
        return head
    }
}
