// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Upstream SOCKS5 or HTTP CONNECT proxy descriptor used either as a standalone
/// node (`TunnelConfig.standaloneProxy`) or chained behind a Tsubasa node
/// (`TunnelConfig.chainedProxy`).
public struct UpstreamProxyConfig: Codable, Equatable, Sendable {
    public var `protocol`: String // "socks5" | "http"
    public var host: String
    public var port: UInt16
    public var username: String
    public var password: String

    public init(
        protocol proto: String = "socks5",
        host: String,
        port: UInt16,
        username: String = "",
        password: String = ""
    ) {
        self.protocol = proto.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        self.host = host.trimmingCharacters(in: CharacterSet(charactersIn: "[] \t\r\n"))
        self.port = port
        self.username = username
        self.password = password
    }

    public var isHTTP: Bool {
        self.protocol == "http" || self.protocol == "https"
    }

    public var endpointString: String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }
}

/// Non-blocking SOCKS5 (RFC 1928 / RFC 1929) or HTTP CONNECT client adapter wrapping
/// any `TCPStreamEndpoint` (either a physical `DirectTCPEndpoint` or a `TsubasaStream`).
public final class UpstreamProxyTCPEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private enum Phase {
        case socks5GreetingSent
        case socks5AuthSent
        case socks5ConnectSent
        case httpConnectSent
        case established
        case failed(StreamError)
    }

    private let proxy: UpstreamProxyConfig
    private let targetHost: String
    private let targetPort: UInt16
    private let underlying: any TCPStreamEndpoint
    /// Audit P0-8: every byte to the underlying endpoint (handshake,
    /// flushed pending payload, established payload) goes through
    /// this FIFO queue, so partial writes are retried in order and
    /// established writes cannot overtake an unflushed head.
    private let writeQueue: EndpointWriteQueue
    private var handshakeOut = Data()
    private let lock = NSLock()

    private var phase: Phase
    private var rxBuf = Data()
    private var pendingOut = Data()
    private var pendingWriteClose = false
    private var closed = false
    private var observer: (@Sendable () -> Void)?

    public init(
        proxy: UpstreamProxyConfig,
        targetAddr: String,
        underlying: any TCPStreamEndpoint
    ) {
        self.proxy = proxy
        let parsed = Self.splitHostPort(targetAddr)
        self.targetHost = parsed.host
        self.targetPort = parsed.port
        self.underlying = underlying
        self.writeQueue = EndpointWriteQueue(endpoint: underlying, cap: 512 * 1024)
        self.phase = proxy.isHTTP ? .httpConnectSent : .socks5GreetingSent

        underlying.setEventObserver { [weak self] in
            self?.pumpHandshake()
        }
        sendInitialGreeting()
        pumpHandshake()
    }

    private func sendInitialGreeting() {
        let initial: Data
        if proxy.isHTTP {
            initial = Self.buildHTTPConnectRequest(
                host: targetHost,
                port: targetPort,
                username: proxy.username,
                password: proxy.password
            )
        } else {
            initial = Self.buildSOCKS5Greeting(hasAuth: !proxy.username.isEmpty)
        }
        _ = writeQueue.enqueue(initial)
    }

    public static func buildSOCKS5Greeting(hasAuth: Bool) -> Data {
        hasAuth ? Data([0x05, 0x02, 0x00, 0x02]) : Data([0x05, 0x01, 0x00])
    }

    public static func buildSOCKS5Auth(username: String, password: String) -> Data {
        let u = Array(username.utf8.prefix(255))
        let p = Array(password.utf8.prefix(255))
        var out = Data()
        out.reserveCapacity(3 + u.count + p.count)
        out.append(0x01)
        out.append(UInt8(u.count))
        out.append(contentsOf: u)
        out.append(UInt8(p.count))
        out.append(contentsOf: p)
        return out
    }

    public static func buildSOCKS5Connect(host: String, port: UInt16) -> Data {
        var out = Data([0x05, 0x01, 0x00])
        var v4 = in_addr()
        var v6 = in6_addr()
        let clean = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        if clean.withCString({ inet_pton(AF_INET, $0, &v4) == 1 }) {
            out.append(0x01)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
        } else if clean.withCString({ inet_pton(AF_INET6, $0, &v6) == 1 }) {
            out.append(0x04)
            withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
        } else {
            let hb = Array(clean.utf8.prefix(255))
            out.append(0x03)
            out.append(UInt8(hb.count))
            out.append(contentsOf: hb)
        }
        out.append(UInt8((port >> 8) & 0xFF))
        out.append(UInt8(port & 0xFF))
        return out
    }

    public static func buildHTTPConnectRequest(
        host: String,
        port: UInt16,
        username: String,
        password: String
    ) -> Data {
        let clean = host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let authority = clean.contains(":") ? "[\(clean)]:\(port)" : "\(clean):\(port)"
        var req = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
        if !username.isEmpty {
            let token = Data("\(username):\(password)".utf8).base64EncodedString()
            req += "Proxy-Authorization: Basic \(token)\r\n"
        }
        req += "\r\n"
        return Data(req.utf8)
    }

    private func pumpHandshake() {
        var notify = false
        var flushData: Data?
        var shouldCloseWrite = false

        lock.lock()
        guard !closed else {
            lock.unlock()
            return
        }
        if case .established = phase {
            let obs = observer
            lock.unlock()
            obs?()
            return
        }
        if case .failed = phase {
            let obs = observer
            lock.unlock()
            obs?()
            return
        }
        lock.unlock()

        while true {
            let res = underlying.readChunkAndState(maxBytes: 4096).result
            switch res {
            case .data(let chunk):
                lock.lock()
                rxBuf.append(chunk)
                let (nextNotify, toFlush, doCloseWrite, done) = advanceStateLocked()
                if !handshakeOut.isEmpty {
                    flushData = (flushData ?? Data()) + handshakeOut
                    handshakeOut.removeAll(keepingCapacity: false)
                }
                if nextNotify { notify = true }
                if let toFlush { flushData = (flushData ?? Data()) + toFlush }
                if doCloseWrite { shouldCloseWrite = true }
                lock.unlock()
                if done { break }
                continue
            case .wouldBlock:
                break
            case .eof, .error:
                lock.lock()
                if case .established = phase {
                    notify = true
                } else {
                    phase = .failed(.closed)
                    pendingOut.removeAll(keepingCapacity: false)
                    notify = true
                }
                lock.unlock()
            }
            break
        }

        if let flushData, !flushData.isEmpty {
            _ = writeQueue.enqueue(flushData)
        }
        if shouldCloseWrite {
            writeQueue.closeWriteWhenDrained()
        }
        if notify {
            let obs = lock.withLock { observer }
            obs?()
        }
    }

    private func advanceStateLocked() -> (notify: Bool, flush: Data?, closeWrite: Bool, done: Bool) {
        switch phase {
        case .socks5GreetingSent:
            guard rxBuf.count >= 2 else { return (false, nil, false, false) }
            let ver = rxBuf[rxBuf.startIndex]
            let method = rxBuf[rxBuf.startIndex + 1]
            rxBuf.removeFirst(2)
            guard ver == 0x05 else {
                phase = .failed(.closed)
                return (true, nil, false, true)
            }
            if method == 0x02 {
                phase = .socks5AuthSent
                let auth = Self.buildSOCKS5Auth(username: proxy.username, password: proxy.password)
                handshakeOut.append(auth)
                return advanceStateLocked()
            } else if method == 0x00 {
                phase = .socks5ConnectSent
                let req = Self.buildSOCKS5Connect(host: targetHost, port: targetPort)
                handshakeOut.append(req)
                return advanceStateLocked()
            } else {
                phase = .failed(.closed)
                return (true, nil, false, true)
            }

        case .socks5AuthSent:
            guard rxBuf.count >= 2 else { return (false, nil, false, false) }
            let status = rxBuf[rxBuf.startIndex + 1]
            rxBuf.removeFirst(2)
            guard status == 0x00 else {
                phase = .failed(.closed)
                return (true, nil, false, true)
            }
            phase = .socks5ConnectSent
            let req = Self.buildSOCKS5Connect(host: targetHost, port: targetPort)
            handshakeOut.append(req)
            return advanceStateLocked()

        case .socks5ConnectSent:
            guard rxBuf.count >= 4 else { return (false, nil, false, false) }
            let b = rxBuf.startIndex
            guard rxBuf[b] == 0x05, rxBuf[b + 1] == 0x00 else {
                phase = .failed(.closed)
                return (true, nil, false, true)
            }
            let atyp = rxBuf[b + 3]
            let need: Int
            if atyp == 0x01 {
                need = 10
            } else if atyp == 0x04 {
                need = 22
            } else if atyp == 0x03 {
                guard rxBuf.count >= 5 else { return (false, nil, false, false) }
                need = 7 + Int(rxBuf[b + 4])
            } else {
                phase = .failed(.closed)
                return (true, nil, false, true)
            }
            guard rxBuf.count >= need else { return (false, nil, false, false) }
            rxBuf.removeFirst(need)
            return becomeEstablishedLocked()

        case .httpConnectSent:
            let sep = Data("\r\n\r\n".utf8)
            guard let range = rxBuf.range(of: sep) else {
                if rxBuf.count > 16384 {
                    phase = .failed(.closed)
                    return (true, nil, false, true)
                }
                return (false, nil, false, false)
            }
            let head = rxBuf[rxBuf.startIndex..<range.lowerBound]
            let firstLine = String(data: head, encoding: .utf8)?.components(separatedBy: "\r\n").first ?? ""
            guard firstLine.contains(" 200") else {
                phase = .failed(.closed)
                return (true, nil, false, true)
            }
            rxBuf = Data(rxBuf[range.upperBound..<rxBuf.endIndex])
            return becomeEstablishedLocked()

        case .established:
            return (!rxBuf.isEmpty, nil, false, true)

        case .failed:
            return (true, nil, false, true)
        }
    }

    private func becomeEstablishedLocked() -> (notify: Bool, flush: Data?, closeWrite: Bool, done: Bool) {
        phase = .established
        let flush = pendingOut.isEmpty ? nil : pendingOut
        pendingOut.removeAll(keepingCapacity: false)
        let cw = pendingWriteClose
        pendingWriteClose = false
        return (true, flush, cw, true)
    }

    public var availableWriteCapacity: Int {
        lock.lock()
        if closed {
            lock.unlock()
            return 0
        }
        if case .failed = phase {
            lock.unlock()
            return 0
        }
        if case .established = phase {
            lock.unlock()
            return writeQueue.room
        }
        let room = max(0, 262_144 - pendingOut.count)
        lock.unlock()
        return room
    }

    public func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        observer = handler
        let shouldFire: Bool
        switch phase {
        case .established:
            shouldFire = handler != nil && !rxBuf.isEmpty
        case .failed:
            shouldFire = handler != nil
        default:
            shouldFire = false
        }
        lock.unlock()
        if shouldFire {
            handler?()
        }
    }

    public func writeNonBlocking(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        lock.lock()
        if closed {
            lock.unlock()
            return -1
        }
        if case .failed = phase {
            lock.unlock()
            return -1
        }
        if case .established = phase {
            lock.unlock()
            return writeQueue.enqueue(data)
        }
        let room = max(0, 262_144 - pendingOut.count)
        let take = min(room, data.count)
        if take > 0 {
            pendingOut.append(data.prefix(take))
        }
        lock.unlock()
        return take
    }

    public func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
        guard maxBytes > 0 else {
            return .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: availableWriteCapacity)
        }
        lock.lock()
        if !rxBuf.isEmpty {
            let take = min(maxBytes, rxBuf.count)
            let out = Data(rxBuf.prefix(take))
            rxBuf.removeFirst(take)
            let rem = rxBuf.count
            let isEst: Bool
            if case .established = phase { isEst = true } else { isEst = false }
            let pendingRoom = max(0, 262_144 - pendingOut.count)
            lock.unlock()
            let cap = isEst ? writeQueue.room : pendingRoom
            return .init(result: .data(out), remainingReadBytes: rem, availableWriteCapacity: cap)
        }
        switch phase {
        case .failed(let err):
            lock.unlock()
            return .init(result: .error(err), remainingReadBytes: 0, availableWriteCapacity: 0)
        case .established:
            lock.unlock()
            return underlying.readChunkAndState(maxBytes: maxBytes)
        default:
            let pendingRoom = max(0, 262_144 - pendingOut.count)
            lock.unlock()
            return .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: pendingRoom)
        }
    }

    public func closeWrite() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        if case .established = phase {
            lock.unlock()
            writeQueue.closeWriteWhenDrained()
            return
        }
        pendingWriteClose = true
        lock.unlock()
    }

    public func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        pendingOut.removeAll(keepingCapacity: false)
        rxBuf.removeAll(keepingCapacity: false)
        observer = nil
        lock.unlock()
        writeQueue.cancel()
        underlying.setEventObserver(nil)
        underlying.close()
    }

    public func reset(code: UInt8) {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        pendingOut.removeAll(keepingCapacity: false)
        rxBuf.removeAll(keepingCapacity: false)
        observer = nil
        lock.unlock()
        writeQueue.cancel()
        underlying.setEventObserver(nil)
        underlying.reset(code: code)
    }

    private static func splitHostPort(_ addr: String) -> (host: String, port: UInt16) {
        if let ep = ServerEndpoint.parse(addr) {
            return (ep.host, ep.port)
        }
        let trimmed = addr.trimmingCharacters(in: .whitespacesAndNewlines)
        if let colon = trimmed.lastIndex(of: ":"),
           let p = UInt16(trimmed[trimmed.index(after: colon)...]) {
            return (String(trimmed[..<colon]).trimmingCharacters(in: CharacterSet(charactersIn: "[]")), p)
        }
        return (trimmed, 443)
    }
}

private extension NSLock {
    func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock()
        defer { unlock() }
        return try body()
    }
}
