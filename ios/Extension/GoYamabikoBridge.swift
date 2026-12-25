// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os
import TsubasaCore

/// Embedded official Go `yamabiko v1.312.25` tunnel backend for iOS `NEPacketTunnelProvider`.
/// Runs inside the same Go runtime (`libtsnet.a`) as `TsnetBackend` with a shared 24 MiB memory limit.
final class GoYamabikoBackend: ProxyTunnelBackend, @unchecked Sendable {
    private let lock = NSLock()
    private var active = false
    private var logCallback: (@Sendable (String) -> Void)?
    private var logTimer: DispatchSourceTimer?
    private let logQueue = DispatchQueue(label: "com.yamabiko.go312.logs", qos: .utility)

    func start(config: TunnelConfig, logger: @escaping @Sendable (String) -> Void) throws {
        stop()

        struct Payload: Encodable {
            let name: String
            let server: String
            let psk_hex: String
            let paths: Int
            let obfs_enabled: Bool
            let obfs_prefix: String
            let look: String
            let look_name: String
            let fec_enabled: Bool
            let max_wire: Int
        }
        let payload = Payload(
            name: config.name,
            server: config.server,
            psk_hex: config.pskHex,
            paths: config.paths,
            obfs_enabled: config.obfsEnabled,
            obfs_prefix: config.obfsPrefix,
            look: config.look,
            look_name: config.lookName.isEmpty ? config.tcpSNI : config.lookName,
            fec_enabled: config.fecEnabled,
            max_wire: config.maxWire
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
        lock.unlock()

        drainLogs()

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
            yamabiko_stop()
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

/// Non-blocking `TCPStreamEndpoint` wrapping a Go `yamabiko@v1.312.25` SOCKS5 connection ID.
final class GoYamabikoTCPEndpoint: TCPStreamEndpoint, @unchecked Sendable {
    private let addr: String
    private let ioQueue = DispatchQueue(label: "com.yamabiko.go312.conn", qos: .userInitiated)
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

    init(addr: String) {
        self.addr = addr
        dialAsync()
    }

    private func dialAsync() {
        ioQueue.async { [weak self] in
            guard let self else { return }
            let id = self.addr.withCString { cStr in
                yamabiko_dial_tcp(UnsafeMutablePointer(mutating: cStr), 12000)
            }
            guard id > 0 else {
                self.finishError(.closed)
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
            self.lock.unlock()

            if !toWrite.isEmpty {
                let ok = toWrite.withUnsafeBytes { raw in
                    yamabiko_conn_write(id, UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(raw.count))
                }
                if ok < 0 {
                    self.finishError(.closed)
                    return
                }
            }
            if sendEOF {
                yamabiko_conn_close_write(id)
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
                yamabiko_conn_read(id, raw.baseAddress, Int32(raw.count))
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
            yamabiko_conn_write(id, UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(raw.count))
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
            yamabiko_conn_close(id)
        }
    }
}
