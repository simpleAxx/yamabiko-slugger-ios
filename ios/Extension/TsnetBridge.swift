// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os
import TsubasaCore

/// Shared single-thread event loop for `tsnet` TCP endpoints (zero blocked per-connection threads).
private final class TsnetEventLoop: @unchecked Sendable {
    static let shared = TsnetEventLoop()

    private let lock = NSLock()
    private var endpoints: [Int64: TsnetTCPEndpoint] = [:]
    private var running = false
    private var thread: Thread?

    func register(id: Int64, endpoint: TsnetTCPEndpoint) {
        lock.lock()
        endpoints[id] = endpoint
        let needStart = !running
        if needStart { running = true }
        lock.unlock()
        if needStart { startThread() }
    }

    func unregister(id: Int64) {
        lock.lock()
        endpoints.removeValue(forKey: id)
        lock.unlock()
    }

    func ensureStarted() {
        lock.lock()
        let needStart = !running
        if needStart { running = true }
        lock.unlock()
        if needStart { startThread() }
    }

    func stopAll() {
        lock.lock()
        running = false
        let all = Array(endpoints.values)
        endpoints.removeAll(keepingCapacity: false)
        thread = nil
        lock.unlock()
        for ep in all {
            ep.notifyBackendStopped()
        }
    }

    private func startThread() {
        let t = Thread { [weak self] in
            self?.runLoop()
        }
        t.name = "com.yamabiko.tsnet.evloop"
        t.qualityOfService = .userInitiated
        lock.lock()
        thread = t
        lock.unlock()
        t.start()
    }

    private func runLoop() {
        var ids = [Int64](repeating: 0, count: 64)
        while true {
            lock.lock()
            let keepGoing = running
            lock.unlock()
            if !keepGoing { return }

            let n: Int32 = ids.withUnsafeMutableBufferPointer { buf in
                tsnet_wait_events(buf.baseAddress, Int32(buf.count), 250)
            }
            if n < 0 {
                lock.lock()
                running = false
                thread = nil
                lock.unlock()
                return
            }
            if n == 0 { continue }

            var ready: [TsnetTCPEndpoint] = []
            ready.reserveCapacity(Int(n))
            lock.lock()
            for i in 0..<Int(n) {
                if let ep = endpoints[ids[i]] {
                    ready.append(ep)
                }
            }
            lock.unlock()

            for ep in ready {
                ep.notifyReady()
            }
        }
    }
}

/// Embedded Go `tsnet` Tailscale mesh backend for iOS `NEPacketTunnelProvider`
/// with 3-mode activation (`off`, `on_demand`, `always_on`) and 10-minute idle auto-sleep.
final class TsnetBackend: TailscaleBackend, @unchecked Sendable {
    private static let idleSleepSeconds: TimeInterval = 600

    private let lock = NSLock()
    private var configuredConfig: TailscaleConfig?
    private var configuredStateDir: String = ""
    private var active = false
    private var starting = false
    private var openConnCount = 0
    private var lastTrafficAt: Date = Date()
    private var logCallback: (@Sendable (String) -> Void)?
    private var logTimer: DispatchSourceTimer?
    private var lastIfName: String = ""
    private var lastIfIndex: UInt32 = 0
    private let logQueue = DispatchQueue(label: "com.yamabiko.tsnet.logs", qos: .utility)

    func configure(config: TailscaleConfig, stateDir: String, logger: @escaping @Sendable (String) -> Void) throws {
        stopRuntime(clearConfig: true)
        guard !config.authKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw NSError(domain: "TsnetBackend", code: 1, userInfo: [NSLocalizedDescriptionKey: "缺少 Tailscale Auth Key"])
        }
        try? FileManager.default.createDirectory(atPath: stateDir, withIntermediateDirectories: true)

        lock.lock()
        configuredConfig = config
        configuredStateDir = stateDir
        logCallback = logger
        lastTrafficAt = Date()
        lock.unlock()

        let mode = config.mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if mode == "always_on" {
            try startNowLockedCheck()
        } else if mode == "on_demand" {
            logger("tailscale: on-demand standby (0 MiB until first access)")
        }
    }

    func start(config: TailscaleConfig, stateDir: String, logger: @escaping @Sendable (String) -> Void) throws {
        var cfg = config
        cfg.mode = "always_on"
        try configure(config: cfg, stateDir: stateDir, logger: logger)
    }

    func ensureStartedAsync() {
        lock.lock()
        lastTrafficAt = Date()
        let needStart = (configuredConfig != nil && !active && !starting)
        if needStart { starting = true }
        lock.unlock()
        guard needStart else { return }

        logQueue.async { [weak self] in
            guard let self else { return }
            do {
                try self.startNowLockedCheck()
            } catch {
                self.lock.lock()
                self.starting = false
                let cb = self.logCallback
                self.lock.unlock()
                cb?("tailscale: on-demand start error: \(error.localizedDescription)")
            }
        }
    }

    func forceStartNow() -> String {
        lock.lock()
        lastTrafficAt = Date()
        let hasCfg = (configuredConfig != nil)
        lock.unlock()
        guard hasCfg else { return "未配置 Tailscale 节点" }
        do {
            try startNowLockedCheck()
            return statusSummary()
        } catch {
            return "error: \(error.localizedDescription)"
        }
    }

    func forceStopNow() -> String {
        stopRuntime(clearConfig: false)
        return statusSummary()
    }

    private func startNowLockedCheck() throws {
        lock.lock()
        if active {
            starting = false
            lock.unlock()
            return
        }
        guard let config = configuredConfig else {
            starting = false
            lock.unlock()
            throw NSError(domain: "TsnetBackend", code: 1, userInfo: [NSLocalizedDescriptionKey: "未配置 Tailscale"])
        }
        let stateDir = configuredStateDir
        let ifName = lastIfName
        let ifIndex = lastIfIndex
        let logger = logCallback
        starting = true
        lock.unlock()

        if !ifName.isEmpty || ifIndex > 0 {
            ifName.withCString { cStr in
                tsnet_set_default_interface(UnsafeMutablePointer(mutating: cStr), Int32(ifIndex))
            }
        }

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
            lock.lock()
            starting = false
            lock.unlock()
            throw NSError(domain: "TsnetBackend", code: 2, userInfo: [NSLocalizedDescriptionKey: errStr])
        }

        lock.lock()
        active = true
        starting = false
        lastTrafficAt = Date()
        let prevTimer = logTimer
        lock.unlock()
        prevTimer?.cancel()

        TsnetEventLoop.shared.ensureStarted()

        let t = DispatchSource.makeTimerSource(queue: logQueue)
        t.schedule(deadline: .now() + .seconds(1), repeating: .seconds(2))
        t.setEventHandler { [weak self] in
            self?.drainLogs()
            self?.checkIdleSleep()
        }
        lock.lock()
        logTimer = t
        lock.unlock()
        t.resume()
        logger?("tailscale: started (\(config.mode))")
    }

    private func checkIdleSleep() {
        lock.lock()
        guard active,
              let cfg = configuredConfig,
              cfg.mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "on_demand",
              openConnCount == 0,
              Date().timeIntervalSince(lastTrafficAt) >= Self.idleSleepSeconds else {
            lock.unlock()
            return
        }
        let cb = logCallback
        lock.unlock()

        stopRuntime(clearConfig: false)
        cb?("tailscale: idle 10m -> stopped to save memory")
    }

    func stop() {
        stopRuntime(clearConfig: true)
    }

    private func stopRuntime(clearConfig: Bool) {
        lock.lock()
        let wasActive = active
        active = false
        starting = false
        openConnCount = 0
        let t = logTimer
        logTimer = nil
        if clearConfig {
            configuredConfig = nil
            configuredStateDir = ""
            logCallback = nil
        }
        lock.unlock()
        t?.cancel()
        TsnetEventLoop.shared.stopAll()
        if wasActive {
            tsnet_stop()
        }
    }

    fileprivate func noteConnOpened() {
        lock.lock()
        openConnCount += 1
        lastTrafficAt = Date()
        lock.unlock()
    }

    fileprivate func noteConnClosed() {
        lock.lock()
        openConnCount = max(0, openConnCount - 1)
        lastTrafficAt = Date()
        lock.unlock()
    }

    func dialTCP(addr: String) throws -> any TCPStreamEndpoint {
        lock.lock()
        let hasCfg = (configuredConfig != nil)
        let isActive = active
        lastTrafficAt = Date()
        lock.unlock()
        guard hasCfg else {
            throw StreamError.closed
        }
        if !isActive {
            ensureStartedAsync()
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
        lock.lock()
        let isActive = active
        let isStarting = starting
        let mode = configuredConfig?.mode.lowercased() ?? "off"
        let hasCfg = (configuredConfig != nil)
        lock.unlock()

        if !hasCfg { return "" }
        if isStarting && !isActive { return "正在按需唤醒…" }
        if !isActive {
            return mode == "on_demand" ? "待命（按需，0 MB）" : "已休眠"
        }
        guard let ret = tsnet_status_summary() else { return "" }
        defer { free(ret) }
        return String(cString: ret)
    }

    func setDefaultInterface(name: String, index: UInt32) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty || index > 0 else { return }
        lock.lock()
        lastIfName = trimmed
        lastIfIndex = index
        lock.unlock()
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

/// Zero-Swift-buffer `TCPStreamEndpoint` backed by Go's single bounded 64 KiB buffer
/// and the shared `TsnetEventLoop` (waits cleanly for on-demand `tsnet` startup).
final class TsnetTCPEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private static let dialQueue = DispatchQueue(label: "com.yamabiko.tsnet.dial", qos: .userInitiated, attributes: .concurrent)

    private let addr: String
    private weak var backend: TsnetBackend?
    private let lock = NSLock()

    private var connID: Int64 = -1
    private var ready = false
    private var closed = false
    private var writeClosed = false
    private var failed = false
    private var counted = false
    private var pendingOut = Data()
    private var observer: (@Sendable () -> Void)?

    init(addr: String, backend: TsnetBackend) {
        self.addr = addr
        self.backend = backend
        backend.noteConnOpened()
        self.counted = true
        dialAsync()
    }

    private func dialAsync() {
        Self.dialQueue.async { [weak self] in
            guard let self else { return }
            // Wait up to 20s if tsnet is waking up on demand.
            let isUp = tsnet_wait_ready(20000)
            self.backend?.drainLogs()
            guard isUp == 1 else {
                self.finishFailed()
                return
            }
            self.lock.lock()
            let alreadyClosed = self.closed
            self.lock.unlock()
            if alreadyClosed { return }

            let id = self.addr.withCString { cStr in
                tsnet_dial_tcp(UnsafeMutablePointer(mutating: cStr), 12000)
            }
            self.backend?.drainLogs()
            guard id > 0 else {
                self.finishFailed()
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
            let obs = self.observer
            self.lock.unlock()

            TsnetEventLoop.shared.register(id: id, endpoint: self)

            if !toWrite.isEmpty {
                let ok = toWrite.withUnsafeBytes { raw in
                    tsnet_conn_write(id, UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(raw.count))
                }
                if ok < 0 {
                    self.finishFailed()
                    return
                }
            }
            if sendEOF {
                tsnet_conn_close_write(id)
            }
            obs?()
        }
    }

    fileprivate func notifyReady() {
        lock.lock()
        let obs = closed ? nil : observer
        lock.unlock()
        obs?()
    }

    fileprivate func notifyBackendStopped() {
        finishFailed()
    }

    private func finishFailed() {
        lock.lock()
        failed = true
        let id = connID
        connID = -1
        let needDec = counted
        counted = false
        let obs = observer
        lock.unlock()
        if id > 0 {
            TsnetEventLoop.shared.unregister(id: id)
            tsnet_conn_close(id)
        }
        if needDec {
            backend?.noteConnClosed()
        }
        obs?()
    }

    var availableWriteCapacity: Int {
        lock.lock()
        defer { lock.unlock() }
        if closed || writeClosed || failed { return 0 }
        return max(0, 256 * 1024 - pendingOut.count)
    }

    func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        lock.lock()
        observer = handler
        let shouldFire = handler != nil && (ready || failed)
        lock.unlock()
        if shouldFire { handler?() }
    }

    func writeNonBlocking(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        lock.lock()
        if closed || failed {
            lock.unlock()
            return -1
        }
        if writeClosed {
            lock.unlock()
            return data.count
        }
        if !ready || connID <= 0 {
            let room = max(0, 256 * 1024 - pendingOut.count)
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
            finishFailed()
            return -1
        }
        return Int(rc)
    }

    func readChunkAndState(maxBytes: Int = 32768) -> TsubasaStream.ReadAndStateResult {
        lock.lock()
        let id = connID
        let isReady = ready
        let isFailed = failed
        let isClosed = closed
        let cap = (closed || writeClosed || failed) ? 0 : max(0, 256 * 1024 - pendingOut.count)
        lock.unlock()

        if isFailed {
            return .init(result: .error(.closed), remainingReadBytes: 0, availableWriteCapacity: 0)
        }
        if isClosed {
            return .init(result: .eof, remainingReadBytes: 0, availableWriteCapacity: 0)
        }
        if !isReady || id <= 0 {
            return .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: cap)
        }

        let want = max(1, min(maxBytes, 32768))
        var tmp = [UInt8](repeating: 0, count: want)
        var rem: Int32 = 0
        let rc: Int32 = tmp.withUnsafeMutableBytes { raw in
            tsnet_conn_read_nb(id, raw.baseAddress, Int32(want), &rem)
        }
        if rc > 0 {
            let chunk = Data(bytes: tmp, count: Int(rc))
            return .init(result: .data(chunk), remainingReadBytes: Int(rem), availableWriteCapacity: cap)
        }
        if rc == 0 {
            return .init(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: cap)
        }
        if rc == -1 {
            return .init(result: .eof, remainingReadBytes: 0, availableWriteCapacity: 0)
        }
        return .init(result: .error(.closed), remainingReadBytes: 0, availableWriteCapacity: 0)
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
        let needDec = counted
        counted = false
        observer = nil
        pendingOut.removeAll(keepingCapacity: false)
        lock.unlock()
        if id > 0 {
            TsnetEventLoop.shared.unregister(id: id)
            tsnet_conn_close(id)
        }
        if needDec {
            backend?.noteConnClosed()
        }
    }
}
