// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Network

/// Factory closure creating a direct physical-interface TCP endpoint (bypassing the VPN tunnel).
public typealias DirectTCPDialer = @Sendable (String) -> any TCPStreamEndpoint

/// Pure-Swift direct TCP endpoint backed by `Network.framework` (`NWConnection`).
/// Inside iOS `NEPacketTunnelProvider`, extension-originated `NWConnection` sockets
/// automatically bypass `utun` and egress via the active physical interface (Wi-Fi / Cellular).
public final class DirectTCPEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private let conn: NWConnection
    private let queue = DispatchQueue(label: "com.yamabiko.direct.tcp", qos: .userInitiated)
    private let lock = NSLock()

    private var started = false
    private var ready = false
    private var closed = false
    private var writeClosed = false
    private var pendingOut = Data()
    private var inBuf = Data()
    private var inEOF = false
    private var inErr: StreamError?
    private var observer: (@Sendable () -> Void)?

    public init(addr: String) {
        let (hostStr, portNum) = Self.splitHostPort(addr)
        let nwPort = NWEndpoint.Port(rawValue: portNum) ?? .https
        let params = NWParameters.tcp
        self.conn = NWConnection(host: NWEndpoint.Host(hostStr), port: nwPort, using: params)
        startConnection()
    }

    private func startConnection() {
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.lock.lock()
                self.ready = true
                let toSend = self.pendingOut
                self.pendingOut.removeAll(keepingCapacity: false)
                let sendEOF = self.writeClosed
                let isClosed = self.closed
                self.lock.unlock()
                if isClosed { return }
                if !toSend.isEmpty {
                    self.conn.send(content: toSend, completion: .contentProcessed { _ in })
                }
                if sendEOF {
                    self.conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
                }
                self.pumpReceive()
            case .failed:
                self.finishWithError(.closed)
            case .cancelled:
                self.finishWithError(.closed)
            default:
                break
            }
        }
        lock.lock()
        started = true
        lock.unlock()
        conn.start(queue: queue)
    }

    private func pumpReceive() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lock.lock()
                if !self.closed {
                    self.inBuf.append(data)
                    let obs = self.observer
                    self.lock.unlock()
                    obs?()
                } else {
                    self.lock.unlock()
                    return
                }
            }
            if isComplete {
                self.finishEOF()
                return
            }
            if error != nil {
                self.finishWithError(.closed)
                return
            }
            self.pumpReceive()
        }
    }

    private func finishEOF() {
        lock.lock()
        inEOF = true
        let obs = observer
        lock.unlock()
        obs?()
    }

    private func finishWithError(_ err: StreamError) {
        lock.lock()
        if inErr == nil { inErr = err }
        let obs = observer
        lock.unlock()
        obs?()
    }

    public var availableWriteCapacity: Int {
        lock.lock()
        defer { lock.unlock() }
        if closed || writeClosed { return 0 }
        return max(0, 512 * 1024 - pendingOut.count)
    }

    public func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        observer = handler
        let shouldFire = handler != nil && (!inBuf.isEmpty || inEOF || inErr != nil)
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
        if writeClosed {
            lock.unlock()
            return data.count
        }
        if !ready {
            let room = max(0, 512 * 1024 - pendingOut.count)
            let take = min(room, data.count)
            if take > 0 {
                pendingOut.append(data.prefix(take))
            }
            lock.unlock()
            return take
        }
        lock.unlock()
        conn.send(content: data, completion: .contentProcessed { _ in })
        return data.count
    }

    public func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
        lock.lock()
        let result: TsubasaStream.NonBlockingReadResult
        if !inBuf.isEmpty {
            let take = min(maxBytes, inBuf.count)
            let chunk = Data(inBuf.prefix(take))
            inBuf.removeFirst(take)
            result = .data(chunk)
        } else if inEOF {
            result = .eof
        } else if let err = inErr {
            result = .error(err)
        } else {
            result = .wouldBlock
        }
        let rem = inBuf.count
        let cap = (closed || writeClosed) ? 0 : max(0, 512 * 1024 - pendingOut.count)
        lock.unlock()
        return TsubasaStream.ReadAndStateResult(result: result, remainingReadBytes: rem, availableWriteCapacity: cap)
    }

    public func closeWrite() {
        lock.lock()
        if writeClosed || closed {
            lock.unlock()
            return
        }
        writeClosed = true
        let isReady = ready
        lock.unlock()
        if isReady {
            conn.send(content: nil, contentContext: .finalMessage, isComplete: true, completion: .contentProcessed { _ in })
        }
    }

    public func close() {
        teardown()
    }

    public func reset(code: UInt8 = 0) {
        teardown()
    }

    private func teardown() {
        lock.lock()
        let wasClosed = closed
        closed = true
        observer = nil
        pendingOut.removeAll(keepingCapacity: false)
        lock.unlock()
        if !wasClosed {
            conn.cancel()
        }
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
