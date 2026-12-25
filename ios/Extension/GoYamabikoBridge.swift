// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os
import TsubasaCore

/// Shared single-thread event loop for slow-path Go `yamabiko` TCP endpoints (MitM / rewrites / TCP:53).
/// Replaces per-connection blocked OS threads (512 KiB stack each) with one lightweight thread.
private final class GoYamabikoEventLoop: @unchecked Sendable {
    static let shared = GoYamabikoEventLoop()

    private let lock = NSLock()
    private var endpoints: [Int64: GoYamabikoTCPEndpoint] = [:]
    private var running = false
    private var thread: Thread?

    func register(id: Int64, endpoint: GoYamabikoTCPEndpoint) {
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
        t.name = "com.yamabiko.go312.evloop"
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
                yamabiko_wait_events(buf.baseAddress, Int32(buf.count), 250)
            }
            if n < 0 {
                // Backend stopped; pause loop until next start.
                lock.lock()
                running = false
                thread = nil
                lock.unlock()
                return
            }
            if n == 0 { continue }

            var ready: [GoYamabikoTCPEndpoint] = []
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

/// Embedded official Go `yamabiko v1.312.25` Raw-IP tunnel backend (`mobile.StartTunnel`).
/// Runs inside the shared Go runtime (`libtsnet.a`) with dynamic Jetsam-safe `GOMEMLIMIT`.
/// Non-MitM proxy TCP + native proxy UDP/QUIC bypass Swift `LocalTCPBridge` completely.
final class GoYamabikoBackend: ProxyTunnelBackend, @unchecked Sendable {
    var supportsRawIPFastPath: Bool { true }

    private let lock = NSLock()
    private let txLock = NSLock()
    private var txPackBuf = [UInt8](repeating: 0, count: 65536)
    private var active = false
    private var logCallback: (@Sendable (String) -> Void)?
    private var deliverCallback: (@Sendable ([Data]) -> Void)?
    private var logTimer: DispatchSourceTimer?
    private var readThread: Thread?
    private let logQueue = DispatchQueue(label: "com.yamabiko.go312.logs", qos: .utility)

    func start(
        config: TunnelConfig,
        allowHTTP3: Bool,
        deliverPackets: @escaping @Sendable ([Data]) -> Void,
        logger: @escaping @Sendable (String) -> Void
    ) throws {
        stop()

        let leftMB = Int(os_proc_available_memory() >> 20)
        let memLimitMB = leftMB == 0 ? 30 : max(16, leftMB - 5)
        logger("go312: mem_avail=\(leftMB)MiB -> GOMEMLIMIT=\(memLimitMB)MiB (GOGC=100)")

        struct Payload: Encodable {
            let name: String
            let server: String
            let psk_hex: String
            let tun_addr: String
            let tun_mtu: Int
            let paths: Int
            let port_hop: String
            let obfs_enabled: Bool
            let obfs_prefix: String
            let look: String
            let look_name: String
            let fec_enabled: Bool
            let max_wire: Int
            let allow_http3: Bool
            let mem_limit_mb: Int
            let remote_dns: String
        }
        let payload = Payload(
            name: config.name,
            server: config.server,
            psk_hex: config.pskHex,
            tun_addr: config.tunAddr.isEmpty ? "10.9.0.42/24" : config.tunAddr,
            tun_mtu: config.tunMTU,
            paths: config.paths,
            port_hop: config.portHop,
            obfs_enabled: config.obfsEnabled,
            obfs_prefix: config.obfsPrefix,
            look: config.look,
            look_name: config.lookName.isEmpty ? config.tcpSNI : config.lookName,
            fec_enabled: config.fecEnabled,
            max_wire: config.maxWire,
            allow_http3: allowHTTP3,
            mem_limit_mb: memLimitMB,
            remote_dns: config.dns.first ?? "1.1.1.1"
        )
        let data = try JSONEncoder().encode(payload)
        let jsonStr = String(decoding: data, as: UTF8.self)

        let errStr = jsonStr.withCString { cStr -> String in
            guard let ret = yamabiko_start(UnsafeMutablePointer(mutating: cStr)) else { return "" }
            defer { free(ret) }
            return String(cString: ret)
        }
        if !errStr.isEmpty {
            throw NSError(domain: "GoYamabikoBackend", code: 1, userInfo: [NSLocalizedDescriptionKey: errStr])
        }

        lock.lock()
        active = true
        logCallback = logger
        deliverCallback = deliverPackets
        lock.unlock()

        GoYamabikoEventLoop.shared.ensureStarted()
        startReadBatchThread()
        drainLogs()

        let t = DispatchSource.makeTimerSource(queue: logQueue)
        t.schedule(deadline: .now() + .seconds(1), repeating: .seconds(2))
        t.setEventHandler { [weak self] in
            self?.drainLogs()
            self?.checkCoreHealth()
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
        deliverCallback = nil
        readThread = nil
        lock.unlock()
        t?.cancel()
        GoYamabikoEventLoop.shared.stopAll()
        if wasActive {
            yamabiko_stop()
        }
    }

    func pushPackets(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        lock.lock()
        let isActive = active
        lock.unlock()
        guard isActive else { return }

        var totalSize = 0
        for p in packets {
            guard !p.isEmpty, p.count <= 4096 else { continue }
            totalSize += 2 + p.count
        }
        guard totalSize > 0 else { return }

        txLock.lock()
        defer { txLock.unlock() }
        if txPackBuf.count < totalSize {
            txPackBuf = [UInt8](repeating: 0, count: max(totalSize, txPackBuf.count * 2))
        }
        var off = 0
        for p in packets {
            let len = p.count
            guard len > 0, len <= 4096 else { continue }
            txPackBuf[off] = UInt8((len >> 8) & 0xFF)
            txPackBuf[off + 1] = UInt8(len & 0xFF)
            off += 2
            p.copyBytes(to: &txPackBuf[off], count: len)
            off += len
        }
        _ = txPackBuf.withUnsafeBytes { raw in
            yamabiko_tunnel_write_batch(UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(off))
        }
    }

    private func startReadBatchThread() {
        let rt = Thread { [weak self] in
            self?.readBatchLoop()
        }
        rt.name = "com.yamabiko.go312.rx"
        rt.qualityOfService = .userInteractive
        lock.lock()
        readThread = rt
        lock.unlock()
        rt.start()
    }

    private func readBatchLoop() {
        let bufCap = 131072
        var rawBuf = [UInt8](repeating: 0, count: bufCap)
        while true {
            lock.lock()
            let keepGoing = active
            let deliver = deliverCallback
            lock.unlock()
            if !keepGoing { return }

            let totalBytes: Int32 = rawBuf.withUnsafeMutableBytes { raw in
                yamabiko_tunnel_read_batch(raw.baseAddress, Int32(bufCap), 24, 200)
            }
            if totalBytes < 0 { return }
            if totalBytes == 0 { continue }

            guard let deliver else { continue }
            let limit = Int(totalBytes)
            var batch: [Data] = []
            batch.reserveCapacity(24)
            rawBuf.withUnsafeBytes { raw in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                var off = 0
                while off + 2 <= limit {
                    let len = (Int(base[off]) << 8) | Int(base[off + 1])
                    off += 2
                    guard len > 0, off + len <= limit else { break }
                    batch.append(Data(bytes: base.advanced(by: off), count: len))
                    off += len
                }
            }
            if !batch.isEmpty {
                autoreleasepool {
                    deliver(batch)
                }
                if batch.count >= 24 {
                    sched_yield()
                }
            }
        }
    }

    private func checkCoreHealth() {
        lock.lock()
        let isActive = active
        let cb = logCallback
        lock.unlock()
        guard isActive else { return }
        if yamabiko_tunnel_running() == 0 {
            let reason: String
            if let ret = yamabiko_tunnel_last_error() {
                reason = String(cString: ret)
                free(ret)
            } else {
                reason = "unknown"
            }
            cb?("go312: tunnel stopped unexpectedly: \(reason)")
        }
    }

    func dialTCP(addr: String) throws -> any TCPStreamEndpoint {
        lock.lock()
        let isActive = active
        lock.unlock()
        guard isActive else {
            throw StreamError.closed
        }
        return GoYamabikoTCPEndpoint(addr: addr)
    }

    func queryDNS(server: String, query: Data, timeoutMs: Int) -> Data? {
        guard !query.isEmpty else { return nil }
        lock.lock()
        let isActive = active
        lock.unlock()
        guard isActive else { return nil }
        var out = [UInt8](repeating: 0, count: 4096)
        let n: Int32 = server.withCString { sPtr in
            query.withUnsafeBytes { qRaw in
                out.withUnsafeMutableBytes { rRaw in
                    yamabiko_dns_query(
                        UnsafeMutablePointer(mutating: sPtr),
                        UnsafeMutableRawPointer(mutating: qRaw.baseAddress),
                        Int32(qRaw.count),
                        rRaw.baseAddress,
                        Int32(rRaw.count),
                        Int32(timeoutMs)
                    )
                }
            }
        }
        guard n > 0 else { return nil }
        return Data(bytes: out, count: Int(n))
    }

    func telemetry() -> ProxyTunnelTelemetry? {
        lock.lock()
        let isActive = active
        lock.unlock()
        guard isActive else { return nil }
        guard let ret = yamabiko_status_json() else { return nil }
        defer { free(ret) }
        let raw = String(cString: ret)
        guard !raw.isEmpty, let data = raw.data(using: .utf8) else { return nil }

        struct RawPath: Decodable {
            let id: Int?
            let active: Bool?
            let dead: Bool?
            let loss: Double?
            let rtt_ms: Double?
            let sent: UInt64?
            let received: UInt64?
        }
        struct RawStats: Decodable {
            let rtt_ms: Double?
            let min_rtt_ms: Double?
            let btlbw_mbps: Double?
            let loss_pct: Double?
            let max_wire: Int?
            let delivered: UInt64?
            let recovered: UInt64?
            let bytes_up: UInt64?
            let bytes_down: UInt64?
            let secured: Bool?
        }
        struct RawStatus: Decodable {
            let active: String?
            let version: String?
            let stats: RawStats?
            let paths: [RawPath]?
        }

        guard let parsed = try? JSONDecoder().decode(RawStatus.self, from: data) else {
            return nil
        }
        let s = parsed.stats
        let statsSnap = TunnelStatsSnapshot(
            rttMs: s?.rtt_ms ?? 0,
            minRttMs: s?.min_rtt_ms ?? 0,
            btlBwMbps: s?.btlbw_mbps ?? 0,
            lossPct: s?.loss_pct ?? 0,
            maxWire: s?.max_wire ?? 0,
            delivered: s?.delivered ?? 0,
            recovered: s?.recovered ?? 0,
            bytesUp: s?.bytes_up ?? 0,
            bytesDown: s?.bytes_down ?? 0
        )
        let mappedPaths: [PathStat] = (parsed.paths ?? []).map { p in
            PathStat(
                id: UInt8(clamping: p.id ?? 0),
                active: p.active ?? false,
                dead: p.dead ?? false,
                loss: p.loss,
                rttMs: Int((p.rtt_ms ?? 0).rounded()),
                sent: p.sent ?? 0,
                received: p.received ?? 0
            )
        }
        return ProxyTunnelTelemetry(
            active: parsed.active ?? "",
            version: parsed.version ?? engineVersionString(),
            secured: s?.secured ?? false,
            stats: statsSnap,
            paths: mappedPaths
        )
    }

    func engineVersionString() -> String {
        guard let ret = yamabiko_version() else { return "go-312.25" }
        defer { free(ret) }
        let v = String(cString: ret).trimmingCharacters(in: .whitespacesAndNewlines)
        return v.isEmpty ? "go-312.25" : v
    }

    private func drainLogs() {
        guard let ret = yamabiko_pop_logs() else { return }
        defer { free(ret) }
        let text = String(cString: ret)
        guard !text.isEmpty else { return }
        lock.lock()
        let cb = logCallback
        lock.unlock()
        for line in text.components(separatedBy: .newlines) where !line.isEmpty {
            cb?("go312: \(line)")
        }
    }
}

/// Zero-Swift-buffer `TCPStreamEndpoint` backed by Go's single bounded 64 KiB buffer
/// and the shared `GoYamabikoEventLoop` (zero blocked per-connection threads).
final class GoYamabikoTCPEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private static let dialQueue = DispatchQueue(label: "com.yamabiko.go312.dial", qos: .userInitiated, attributes: .concurrent)

    private let addr: String
    private let lock = NSLock()
    private var connID: Int64 = -1
    private var ready = false
    private var closed = false
    private var writeClosed = false
    private var failed = false
    private var pendingOut = Data()
    private var observer: (@Sendable () -> Void)?

    init(addr: String) {
        self.addr = addr
        dialAsync()
    }

    private func dialAsync() {
        Self.dialQueue.async { [weak self] in
            guard let self else { return }
            let id = self.addr.withCString { cStr in
                yamabiko_dial_tcp(UnsafeMutablePointer(mutating: cStr), 12000)
            }
            guard id > 0 else {
                self.finishFailed()
                return
            }
            self.lock.lock()
            if self.closed {
                self.lock.unlock()
                yamabiko_conn_close(id)
                return
            }
            self.connID = id
            self.ready = true
            let toWrite = self.pendingOut
            self.pendingOut.removeAll(keepingCapacity: false)
            let sendEOF = self.writeClosed
            let obs = self.observer
            self.lock.unlock()

            GoYamabikoEventLoop.shared.register(id: id, endpoint: self)

            if !toWrite.isEmpty {
                let ok = toWrite.withUnsafeBytes { raw in
                    yamabiko_conn_write(id, UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(raw.count))
                }
                if ok < 0 {
                    self.finishFailed()
                    return
                }
            }
            if sendEOF {
                yamabiko_conn_close_write(id)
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
        let obs = observer
        lock.unlock()
        if id > 0 {
            GoYamabikoEventLoop.shared.unregister(id: id)
            yamabiko_conn_close(id)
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
            yamabiko_conn_write(id, UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(raw.count))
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
            yamabiko_conn_read_nb(id, raw.baseAddress, Int32(want), &rem)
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
            yamabiko_conn_close_write(id)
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
            GoYamabikoEventLoop.shared.unregister(id: id)
            yamabiko_conn_close(id)
        }
    }
}
