// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os
import TsubasaCore

/// Embedded Go `tsnet` Tailscale mesh backend for iOS `NEPacketTunnelProvider`.
final class TsnetBackend: TailscaleBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var active = false
    private var logCallback: (@Sendable (String) -> Void)?
    private var logTimer: DispatchSourceTimer?
    private let logQueue = DispatchQueue(label: "com.yamabiko.tsnet.logs", qos: .utility)

    func start(config: TailscaleConfig, stateDir: String, logger: @escaping @Sendable (String) -> Void) throws {
        stop()
        guard !config.authKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NSError(domain: "TsnetBackend", code: 1, userInfo: [NSLocalizedDescriptionKey: "缺少 Tailscale Auth Key"])
        }
        try? FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)

        struct Payload: Encodable {
            let name: String
            let auth_key: String
            let control_url: String
            let hostname: String
            let tailnet_domain: String
            let routes: [String]
            let exit_node: String
            let ephemeral: Bool
            let accept_routes: Bool
            let state_dir: String
        }
        let payload = Payload(
            name: config.name,
            auth_key: config.authKey,
            control_url: config.controlURL,
            hostname: config.hostname,
            tailnet_domain: config.tailnetDomain,
            routes: config.routes,
            exit_node: config.exitNode,
            ephemeral: config.ephemeral,
            accept_routes: config.acceptRoutes,
            state_dir: stateDir
        )
        let data = try JSONEncoder().encode(payload)
        let jsonStr = String(decoding: data, as: UTF8.self)

        let errStr = jsonStr.withCString { cStr -> String in
            guard let ret = tsnet_start(UnsafeMutablePointer(mutating: cStr)) else { return "" }
            defer { free(ret) }
            return String(cString: ret)
        }
        if !errStr.isEmpty {
            throw NSError(domain: "TsnetBackend", code: 2, userInfo: [NSLocalizedDescriptionKey: errStr])
        }

        lock.lock()
        active = true
        logCallback = logger
        lock.unlock()

        let t = DispatchSource.makeTimerSource(queue: logQueue)
        t.schedule(deadline: .now() + .seconds(1), repeating: .seconds(2))
        t.setEventHandler { [weak self] in
            self?.drainLogs()
        }
        lock.lock()
        logTimer = t
        lock.unlock()
        t.resume()
    }

    func stop() {
        lock.lock()
        let wasActive = active
        active = false
        let t = logTimer
        logTimer = nil
        logCallback = nil
        lock.unlock()
        t?.cancel()
        if wasActive {
            tsnet_stop()
        }
    }

    func dialTCP(addr: String) throws -> any TCPStreamEndpoint {
        lock.lock()
        let isActive = active
        lock.unlock()
        guard isActive else {
            throw StreamError.closed
        }
        return TsnetTCPEndpoint(addr: addr, backend: self)
    }

    func lookupIPv4(host: String) -> UInt32? {
        lock.lock()
        let isActive = active
        lock.unlock()
        guard isActive else { return nil }
        let v = host.withCString { cStr in
            tsnet_lookup_ipv4(UnsafeMutablePointer(mutating: cStr))
        }
        return v == 0 ? nil : UInt32(v)
    }

    func statusSummary() -> String {
        guard let ret = tsnet_status_summary() else { return "" }
        defer { free(ret) }
        return String(cString: ret)
    }

    func setDefaultInterface(name: String, index: UInt32) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || index > 0 else { return }
        trimmed.withCString { cStr in
            tsnet_set_default_interface(UnsafeMutablePointer(mutating: cStr), Int32(index))
        }
    }

    fileprivate func drainLogs() {
        guard let ret = tsnet_pop_logs() else { return }
        defer { free(ret) }
        let text = String(cString: ret)
        guard !text.isEmpty else { return }
        lock.lock()
        let cb = logCallback
        lock.unlock()
        for line in text.components(separatedBy: .newlines) where !line.isEmpty {
            cb?(line)
        }
    }
}

/// Non-blocking `TCPStreamEndpoint` wrapping a Go `tsnet` TCP connection ID.
final class TsnetTCPEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private let addr: String
    private weak var backend: TsnetBackend?
    private let ioQueue = DispatchQueue(label: "com.yamabiko.tsnet.conn", qos: .userInitiated)
    private let lock = NSLock()

    private var connID: Int64 = -1
    private var ready = false
    private var closed = false
    private var writeClosed = false
    private var pendingOut = Data()
    private var inBuf = Data()
    private var inEOF = false
    private var inErr: StreamError?
    private var observer: (@Sendable () -> Void)?

    init(addr: String, backend: TsnetBackend) {
        self.addr = addr
        self.backend = backend
        dialAsync()
    }

    private func dialAsync() {
        ioQueue.async { [weak self] in
            guard let self else { return }
            let id = self.addr.withCString { cStr in
                tsnet_dial_tcp(UnsafeMutablePointer(mutating: cStr), 12000)
            }
            self.backend?.drainLogs()
            guard id > 0 else {
                self.finishError(.closed)
                return
            }
            self.lock.lock()
            if self.closed {
                self.lock.unlock()
                tsnet_conn_close(id)
                return
            }
            self.connID = id
            self.ready = true
            let toWrite = self.pendingOut
            self.pendingOut.removeAll(keepingCapacity: false)
            let sendEOF = self.writeClosed
            self.lock.unlock()

            if !toWrite.isEmpty {
                let ok = toWrite.withUnsafeBytes { raw in
                    tsnet_conn_write(id, UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(raw.count))
                }
                if ok < 0 {
                    self.finishError(.closed)
                    return
                }
            }
            if sendEOF {
                tsnet_conn_close_write(id)
            }
            self.readLoop(id: id)
        }
    }

    private func readLoop(id: Int64) {
        var buf = [UInt8](repeating: 0, count: 16384)
        while true {
            lock.lock()
            let stop = closed
            lock.unlock()
            if stop { return }

            let n = buf.withUnsafeMutableBytes { raw in
                tsnet_conn_read(id, raw.baseAddress, Int32(raw.count))
            }
            if n > 0 {
                let chunk = Data(bytes: buf, count: Int(n))
                lock.lock()
                if !closed {
                    inBuf.append(chunk)
                    let obs = observer
                    lock.unlock()
                    obs?()
                } else {
                    lock.unlock()
                    return
                }
            } else if n == 0 {
                continue
            } else if n == -1 {
                finishEOF()
                return
            } else {
                finishError(.closed)
                return
            }
        }
    }

    private func finishEOF() {
        lock.lock()
        inEOF = true
        let obs = observer
        lock.unlock()
        obs?()
    }

    private func finishError(_ err: StreamError) {
        lock.lock()
        if inErr == nil { inErr = err }
        let obs = observer
        lock.unlock()
        obs?()
    }

    var availableWriteCapacity: Int {
        lock.lock()
        defer { lock.unlock() }
        if closed || writeClosed { return 0 }
        return max(0, 512 * 1024 - pendingOut.count)
    }

    func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        observer = handler
        let shouldFire = handler != nil && (!inBuf.isEmpty || inEOF || inErr != nil)
        lock.unlock()
        if shouldFire { handler?() }
    }

    func writeNonBlocking(_ data: Data) -> Int {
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
        if !ready || connID <= 0 {
            let room = max(0, 512 * 1024 - pendingOut.count)
            let take = min(room, data.count)
            if take > 0 { pendingOut.append(data.prefix(take)) }
            lock.unlock()
            return take
        }
        let id = connID
        lock.unlock()
        let rc = data.withUnsafeBytes { raw in
            tsnet_conn_write(id, UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(raw.count))
        }
        if rc < 0 {
            finishError(.closed)
            return -1
        }
        return Int(rc)
    }

    func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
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
        return .init(result: result, remainingReadBytes: rem, availableWriteCapacity: cap)
    }

    func closeWrite() {
        lock.lock()
        if writeClosed || closed {
            lock.unlock()
            return
        }
        writeClosed = true
        let id = connID
        let isReady = ready
        lock.unlock()
        if isReady && id > 0 {
            tsnet_conn_close_write(id)
        }
    }

    func close() {
        teardown()
    }

    func reset(code: UInt8 = 0) {
        teardown()
    }

    private func teardown() {
        lock.lock()
        let id = connID
        connID = -1
        closed = true
        observer = nil
        pendingOut.removeAll(keepingCapacity: false)
        lock.unlock()
        if id > 0 {
            tsnet_conn_close(id)
        }
    }
}
