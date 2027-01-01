// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Network

/// Factory closure creating a direct physical-interface TCP endpoint (bypassing the VPN tunnel).
public typealias DirectTCPDialer = @Sendable (String) -> any TCPStreamEndpoint

/// Pure-Swift direct TCP endpoint backed by `Network.framework` (`NWConnection`).
/// Inside iOS `NEPacketTunnelProvider`, extension-originated `NWConnection` sockets
/// automatically bypass `utun` and egress via the active physical interface (Wi-Fi / Cellular).
///
/// Audit P0-8 (M5): both directions are now bounded with real
/// backpressure. Inbound pauses `receive` at a 512 KiB buffer
/// (resuming at the 256 KiB low-water mark) instead of appending
/// without limit behind a slow reader; outbound goes through a
/// bounded sequential write queue whose pending+in-flight bytes are
/// exactly what `availableWriteCapacity` reports, and partial
/// acceptance is returned honestly instead of handing everything to
/// `NWConnection`'s unbounded internal queue and claiming success.
public final class DirectTCPEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    static let bufferCap = 512 * 1024
    static let bufferLowWater = 256 * 1024

    private let conn: NWConnection
    private let writeQueue: NWConnectionWriteQueue
    private let queue = DispatchQueue(label: "com.yamabiko.direct.tcp", qos: .userInitiated)
    private let lock = NSLock()
    private let budgetOwner = "direct-\(UUID().uuidString)"

    private var ready = false
    private var closed = false
    private var writeClosed = false
    private var inBuf = BoundedByteQueue(cap: DirectTCPEndpoint.bufferCap)
    private var receiving = false
    private var inEOF = false
    private var inErr: StreamError?
    private var observer: (@Sendable () -> Void)?

    public init(addr: String) {
        let (hostStr, portNum) = Self.splitHostPort(addr)
        let nwPort = NWEndpoint.Port(rawValue: portNum) ?? .https
        let params = NWParameters.tcp
        let conn = NWConnection(host: NWEndpoint.Host(hostStr), port: nwPort, using: params)
        self.conn = conn
        self.writeQueue = NWConnectionWriteQueue(conn: conn, cap: Self.bufferCap)
        writeQueue.setOnError { [weak self] in
            self?.finishWithError(.closed)
        }
        startConnection()
    }

    deinit {
        NEMemoryBudget.shared.release(category: .mitmDirect, owner: budgetOwner)
    }

    private func publishBudget() {
        lock.lock()
        let bytes = inBuf.count
        lock.unlock()
        NEMemoryBudget.shared.setAccounted(
            category: .mitmDirect, owner: budgetOwner,
            bytes: bytes + writeQueue.pendingCount)
    }

    private func startConnection() {
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.lock.lock()
                self.ready = true
                self.lock.unlock()
                self.pumpReceive()
            case .failed, .cancelled:
                self.finishWithError(.closed)
            default:
                break
            }
        }
        conn.start(queue: queue)
    }

    /// Issues one receive if the inbound buffer has room. The
    /// `receiving` flag guarantees a single outstanding receive;
    /// when the buffer is full we simply stop asking the kernel
    /// for more, which closes the TCP window toward the peer.
    private func pumpReceive() {
        lock.lock()
        guard ready, !closed, !inEOF, inErr == nil, !receiving,
              inBuf.count < Self.bufferCap else {
            lock.unlock()
            return
        }
        receiving = true
        let room = Self.bufferCap - inBuf.count
        lock.unlock()

        conn.receive(minimumIncompleteLength: 1,
                     maximumLength: min(32768, room)) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            var obs: (@Sendable () -> Void)?
            self.lock.lock()
            self.receiving = false
            if let data, !data.isEmpty, !self.closed {
                // Room was reserved by maximumLength; append cannot
                // exceed the cap, but take the accepted count
                // seriously anyway.
                _ = self.inBuf.append(data)
                obs = self.observer
            }
            let isClosed = self.closed
            self.lock.unlock()
            if isClosed { return }
            self.publishBudget()
            obs?()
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
        let dead = closed || writeClosed
        lock.unlock()
        if dead { return 0 }
        return writeQueue.room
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
        let dead = closed || writeClosed
        lock.unlock()
        // Audit P0-8: never pretend bytes were accepted after
        // closeWrite/close — the caller must see the failure.
        if dead { return -1 }
        let accepted = writeQueue.enqueue(data)
        publishBudget()
        return accepted
    }

    public func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
        lock.lock()
        let result: TsubasaStream.NonBlockingReadResult
        if !inBuf.isEmpty {
            result = .data(inBuf.pop(maxBytes: maxBytes))
        } else if inEOF {
            result = .eof
        } else if let err = inErr {
            result = .error(err)
        } else {
            result = .wouldBlock
        }
        let rem = inBuf.count
        let dead = closed || writeClosed
        let resume = rem <= Self.bufferLowWater
        lock.unlock()
        if resume { pumpReceive() }
        publishBudget()
        return TsubasaStream.ReadAndStateResult(
            result: result,
            remainingReadBytes: rem,
            availableWriteCapacity: dead ? 0 : writeQueue.room)
    }

    public func closeWrite() {
        lock.lock()
        if writeClosed || closed {
            lock.unlock()
            return
        }
        writeClosed = true
        lock.unlock()
        // FIN goes out only after queued bytes drain, in order.
        writeQueue.closeWhenDrained()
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
        inBuf.clear()
        lock.unlock()
        writeQueue.cancel()
        NEMemoryBudget.shared.release(category: .mitmDirect, owner: budgetOwner)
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
