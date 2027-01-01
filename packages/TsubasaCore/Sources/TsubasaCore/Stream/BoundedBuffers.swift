// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import Network

/// Bounded FIFO byte queue (audit P0-7/8): `append` accepts only what
/// fits under the cap and reports how much was taken, so callers apply
/// real backpressure instead of buffering without limit. Chunk
/// coalescing in `StreamByteQueue.push` keeps the chunk count
/// proportional to bytes, not to the number of tiny writes.
struct BoundedByteQueue {
    let cap: Int
    private var queue = StreamByteQueue()

    init(cap: Int) {
        self.cap = max(0, cap)
    }

    var count: Int { queue.count }
    var isEmpty: Bool { queue.count == 0 }
    var room: Int { max(0, cap - queue.count) }

    /// Appends up to `room` bytes; returns the accepted count.
    @discardableResult
    mutating func append(_ data: Data) -> Int {
        let take = min(room, data.count)
        guard take > 0 else { return 0 }
        queue.push(take == data.count ? data : Data(data.prefix(take)))
        return take
    }

    mutating func pop(maxBytes: Int) -> Data {
        queue.read(maxBytes: maxBytes)
    }

    mutating func clear() {
        queue.reset()
    }
}

/// Partial-write-safe, bounded write queue in front of a
/// `TCPStreamEndpoint` (audit P0-8).
///
/// Several call sites used to fire `_ = endpoint.writeNonBlocking(x)`
/// and silently lose the unaccepted tail when the endpoint took only
/// part of the buffer (ClientHello, HTTP request head, handshake
/// bytes). This queue owns the tail: `enqueue` accepts up to the cap,
/// flushes immediately, and retries the remainder on a short timer
/// until the endpoint drains — without stealing the endpoint's event
/// observer, which belongs to the bridge/pump that reads from it.
/// A hard write error (`< 0`) fails the queue and reports once.
final class EndpointWriteQueue: @unchecked Sendable {
    private let endpoint: any TCPStreamEndpoint
    private let cap: Int
    private let queue = DispatchQueue(label: "com.yamabiko.endpoint.writequeue", qos: .userInitiated)
    private let lock = NSLock()

    private var pending = StreamByteQueue()
    private var failed = false
    private var cancelled = false
    private var closeWritePending = false
    private var retryScheduled = false
    private var onError: (@Sendable () -> Void)?
    private var onDrain: (@Sendable () -> Void)?
    /// One-shot drain waiters (audit P0-8): several pumps/
    /// continuations may wait on the same queue; a single handler
    /// slot let later registrations steal earlier wakeups.
    private var drainWaiters: [@Sendable () -> Void] = []
    private var flushing = false
    private var flushAgain = false

    init(endpoint: any TCPStreamEndpoint, cap: Int = 512 * 1024) {
        self.endpoint = endpoint
        self.cap = max(0, cap)
    }

    var pendingCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return pending.count
    }

    var room: Int {
        lock.lock()
        defer { lock.unlock() }
        if failed || cancelled { return 0 }
        return max(0, cap - pending.count)
    }

    var isFailed: Bool {
        lock.lock()
        defer { lock.unlock() }
        return failed
    }

    func setOnError(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        onError = handler
        let fireNow = failed && handler != nil
        lock.unlock()
        if fireNow { handler?() }
    }

    func setOnDrain(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        onDrain = handler
        lock.unlock()
    }

    /// One-shot: fires when the queue next fully drains (or
    /// immediately if already empty). Bounded; excess waiters are
    /// dropped rather than accumulating closures without limit.
    func addDrainWaiter(_ waiter: @escaping @Sendable () -> Void) {
        lock.lock()
        if pending.count == 0 && !failed && !cancelled {
            lock.unlock()
            waiter()
            return
        }
        if drainWaiters.count < 64 {
            drainWaiters.append(waiter)
        }
        lock.unlock()
    }

    /// Accepts up to the queue cap; returns accepted bytes, or -1 if
    /// the queue/endpoint has failed.
    @discardableResult
    func enqueue(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        lock.lock()
        if failed || cancelled {
            lock.unlock()
            return -1
        }
        let take = min(max(0, cap - pending.count), data.count)
        if take > 0 {
            pending.push(take == data.count ? data : Data(data.prefix(take)))
        }
        lock.unlock()
        if take > 0 { flush() }
        return take
    }

    func closeWriteWhenDrained() {
        lock.lock()
        closeWritePending = true
        let drained = pending.count == 0 && !failed && !cancelled
        lock.unlock()
        if drained {
            endpoint.closeWrite()
        } else {
            flush()
        }
    }

    func cancel() {
        lock.lock()
        cancelled = true
        pending.reset()
        onError = nil
        onDrain = nil
        drainWaiters.removeAll()
        lock.unlock()
    }

    private func flush() {
        // Single-flusher loop; the endpoint write itself happens
        // WITHOUT the lock so a synchronous observer callback that
        // re-enters this queue cannot deadlock (audit P0-8).
        lock.lock()
        if flushing {
            flushAgain = true
            lock.unlock()
            return
        }
        flushing = true
        lock.unlock()

        while true {
            lock.lock()
            if failed || cancelled || pending.count == 0 {
                let drained = pending.count == 0 && !failed && !cancelled
                var drainHandler: (@Sendable () -> Void)?
                var waiters: [@Sendable () -> Void] = []
                var doCloseWrite = false
                if drained {
                    drainHandler = onDrain
                    waiters = drainWaiters
                    drainWaiters.removeAll()
                    if closeWritePending {
                        closeWritePending = false
                        doCloseWrite = true
                    }
                }
                let again = flushAgain && !failed && !cancelled && pending.count > 0
                flushAgain = false
                if !again {
                    flushing = false
                }
                lock.unlock()
                if doCloseWrite { endpoint.closeWrite() }
                drainHandler?()
                for waiter in waiters { waiter() }
                if again { continue }
                return
            }
            let chunk = pending.read(maxBytes: min(pending.count, 262_144))
            lock.unlock()

            let written = endpoint.writeNonBlocking(chunk)

            lock.lock()
            if written < 0 {
                failed = true
                pending.reset()
                drainWaiters.removeAll()
                let errorHandler = onError
                flushing = false
                flushAgain = false
                lock.unlock()
                errorHandler?()
                return
            }
            if written < chunk.count {
                // Reinsert the unaccepted tail at the head, ahead
                // of anything enqueued while the write ran.
                var rest = StreamByteQueue()
                rest.push(Data(chunk.dropFirst(written)))
                while pending.count > 0 {
                    rest.push(pending.read(maxBytes: 262_144))
                }
                pending = rest
                let needRetry = !cancelled && !retryScheduled
                if needRetry { retryScheduled = true }
                flushing = false
                flushAgain = false
                lock.unlock()
                if needRetry {
                    queue.asyncAfter(deadline: .now() + .milliseconds(5)) { [weak self] in
                        guard let self else { return }
                        self.lock.lock()
                        self.retryScheduled = false
                        self.lock.unlock()
                        self.flush()
                    }
                }
                return
            }
            lock.unlock()
        }
    }
}

/// Bounded, sequential `NWConnection` sender (audit P0-8): handing
/// every chunk straight to `NWConnection.send` lets its internal
/// queue grow without limit behind a slow peer. This sender keeps at
/// most `cap` bytes (queued + in-flight), sends one chunk at a time
/// awaiting `contentProcessed`, and reports accepted counts so
/// callers backpressure instead of discarding.
final class NWConnectionWriteQueue: @unchecked Sendable {
    private let conn: NWConnection
    private let cap: Int
    private let lock = NSLock()

    private var pending = StreamByteQueue()
    private var inFlight = 0
    private var sending = false
    private var failed = false
    private var cancelled = false
    private var closePending = false
    private var onError: (@Sendable () -> Void)?
    private var onDrain: (@Sendable () -> Void)?
    private var drainWaiters: [@Sendable () -> Void] = []

    init(conn: NWConnection, cap: Int = 512 * 1024) {
        self.conn = conn
        self.cap = max(0, cap)
    }

    var pendingCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return pending.count + inFlight
    }

    var room: Int {
        lock.lock()
        defer { lock.unlock() }
        if failed || cancelled { return 0 }
        return max(0, cap - pending.count - inFlight)
    }

    func setOnError(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        onError = handler
        let fireNow = failed && handler != nil
        lock.unlock()
        if fireNow { handler?() }
    }

    func setOnDrain(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        onDrain = handler
        lock.unlock()
    }

    /// One-shot drain waiter; see `EndpointWriteQueue`.
    func addDrainWaiter(_ waiter: @escaping @Sendable () -> Void) {
        lock.lock()
        if pending.count == 0 && inFlight == 0 && !failed && !cancelled {
            lock.unlock()
            waiter()
            return
        }
        if drainWaiters.count < 64 {
            drainWaiters.append(waiter)
        }
        lock.unlock()
    }

    @discardableResult
    func enqueue(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        lock.lock()
        if failed || cancelled {
            lock.unlock()
            return -1
        }
        let take = min(max(0, cap - pending.count - inFlight), data.count)
        if take > 0 {
            pending.push(take == data.count ? data : Data(data.prefix(take)))
        }
        lock.unlock()
        if take > 0 { pump() }
        return take
    }

    func closeWhenDrained() {
        lock.lock()
        closePending = true
        let drained = pending.count == 0 && inFlight == 0 && !failed && !cancelled
        lock.unlock()
        if drained {
            conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                      completion: .contentProcessed { _ in })
        } else {
            pump()
        }
    }

    func cancel() {
        lock.lock()
        cancelled = true
        pending.reset()
        onError = nil
        onDrain = nil
        drainWaiters.removeAll()
        lock.unlock()
    }

    private func pump() {
        lock.lock()
        guard !sending, !failed, !cancelled, pending.count > 0 else {
            lock.unlock()
            return
        }
        sending = true
        let chunk = pending.read(maxBytes: min(pending.count, 65_536))
        inFlight += chunk.count
        lock.unlock()

        conn.send(content: chunk, completion: .contentProcessed { [weak self] error in
            guard let self else { return }
            var errorHandler: (@Sendable () -> Void)?
            var drainHandler: (@Sendable () -> Void)?
            var waiters: [@Sendable () -> Void] = []
            var doClose = false
            self.lock.lock()
            self.sending = false
            self.inFlight = max(0, self.inFlight - chunk.count)
            if error != nil && !self.cancelled {
                self.failed = true
                self.pending.reset()
                self.drainWaiters.removeAll()
                errorHandler = self.onError
            } else if self.pending.count == 0 && self.inFlight == 0 && !self.cancelled {
                drainHandler = self.onDrain
                waiters = self.drainWaiters
                self.drainWaiters.removeAll()
                if self.closePending {
                    self.closePending = false
                    doClose = true
                }
            }
            self.lock.unlock()
            if doClose {
                self.conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                               completion: .contentProcessed { _ in })
            }
            if let errorHandler { errorHandler() }
            if let drainHandler { drainHandler() }
            for waiter in waiters { waiter() }
            self.pump()
        })
    }
}
