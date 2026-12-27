// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os
import TsubasaCore

/// Embedded official Go `yamabiko v313.05` Mesh-only L3 Raw-IP backend for iOS `NEPacketTunnelProvider`.
/// Runs strictly alongside Swift native `TsubasaCore` (zero impact on proxy/direct/MitM routing).
/// Automatically gated by `serve-hub` (`GET /sub/<token>/mesh-invite`):
///   - HTTP 200 -> joins Mesh with 24h invite and persists identity in `Application Support/tsubasa-mesh`
///   - HTTP 403 -> does not start Go Mesh at all (zero memory, zero CPU)
final class GoMeshBackend: @unchecked Sendable {
    private struct MeshState {
        var active: Bool = false
        var stopping: Bool = false
        var peerIPs: Set<UInt32> = []
        var nameToIP: [String: UInt32] = [:]
        var selfIP: UInt32 = 0
        var nodeCount: Int = 0
        var statusText: String = "未启动"
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: MeshState())
    private let txLock = NSLock()
    private var txPackBuf = [UInt8](repeating: 0, count: 65536)
    private let ctrlQueue = DispatchQueue(label: "com.yamabiko.mesh.ctrl", qos: .utility)
    private var pollTimer: DispatchSourceTimer?
    private var rxThread: Thread?
    private var deliverCallback: (@Sendable ([Data]) -> Void)?
    private var logCallback: (@Sendable (String) -> Void)?

    func start(
        inviteURL: String,
        deviceName: String,
        onPackets: @escaping @Sendable ([Data]) -> Void,
        logger: @escaping @Sendable (String) -> Void
    ) {
        stop()
        deliverCallback = onPackets
        logCallback = logger
        stateLock.withLock {
            $0.stopping = false
            $0.statusText = "正在校验权限并连接..."
        }

        ctrlQueue.async { [weak self] in
            self?.bootstrap(inviteURL: inviteURL, deviceName: deviceName)
        }
    }

    func stop() {
        let wasActive = stateLock.withLock { st -> Bool in
            st.stopping = true
            let prev = st.active
            st.active = false
            st.peerIPs.removeAll()
            st.nameToIP.removeAll()
            st.selfIP = 0
            st.nodeCount = 0
            st.statusText = "已关闭"
            return prev
        }
        pollTimer?.cancel()
        pollTimer = nil
        if wasActive {
            yamabiko_stop()
        }
        rxThread = nil
    }

    func telemetryInfo() -> (status: String, peers: [String]) {
        stateLock.withLock { st in
            let list = st.nameToIP
                .sorted { $0.key < $1.key }
                .map { "\($0.key)|\(Self.formatIPv4($0.value))" }
            return (st.statusText, list)
        }
    }

    /// Fast O(1) check whether an outbound IPv4 packet targets a live Mesh peer IP (`10.x.y.z`).
    func isMeshDestination(_ packet: Data) -> Bool {
        guard packet.count >= 20 else { return false }
        let v = packet[packet.startIndex] >> 4
        guard v == 4 else { return false }
        let b0 = UInt32(packet[packet.startIndex + 16])
        let b1 = UInt32(packet[packet.startIndex + 17])
        let b2 = UInt32(packet[packet.startIndex + 18])
        let b3 = UInt32(packet[packet.startIndex + 19])
        let dst = (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
        return stateLock.withLock { st in
            st.active && st.peerIPs.contains(dst)
        }
    }

    /// Writes raw IPv4 packets (TCP/UDP/ICMP) directly into the Go Mesh L3 tunnel.
    func writePackets(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        let isActive = stateLock.withLock { $0.active && !$0.stopping }
        guard isActive else { return }

        txLock.lock()
        defer { txLock.unlock() }

        var offset = 0
        for pkt in packets {
            let n = pkt.count
            guard n > 0 && n <= 0xFFFF else { continue }
            if offset + 2 + n > txPackBuf.count {
                if offset > 0 {
                    txPackBuf.withUnsafeBytes { raw in
                        _ = yamabiko_tunnel_write_batch(UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(offset))
                    }
                    offset = 0
                }
                if 2 + n > txPackBuf.count {
                    txPackBuf = [UInt8](repeating: 0, count: max(65536, 2 + n))
                }
            }
            txPackBuf[offset] = UInt8((n >> 8) & 0xFF)
            txPackBuf[offset + 1] = UInt8(n & 0xFF)
            pkt.copyBytes(to: &txPackBuf[offset + 2], count: n)
            offset += 2 + n
        }
        if offset > 0 {
            txPackBuf.withUnsafeBytes { raw in
                _ = yamabiko_tunnel_write_batch(UnsafeMutableRawPointer(mutating: raw.baseAddress), Int32(offset))
            }
        }
    }

    /// Resolves IPv4 UDP:53 DNS A queries for `NAME.internal` directly from the live Mesh map.
    func resolveInternalDNS(_ packet: Data) -> Data? {
        let isActive = stateLock.withLock { $0.active }
        guard isActive, packet.count >= 40 else { return nil }
        let base = packet.startIndex
        guard (packet[base] >> 4) == 4 else { return nil }
        let ihl = Int(packet[base] & 0x0F) * 4
        guard ihl >= 20, packet.count >= ihl + 20 else { return nil }
        guard packet[base + 9] == 17 else { return nil } // UDP
        let dstPort = (UInt16(packet[base + ihl + 2]) << 8) | UInt16(packet[base + ihl + 3])
        guard dstPort == 53 else { return nil }

        let dnsStart = base + ihl + 8
        let dnsLen = packet.count - (ihl + 8)
        guard dnsLen >= 17 else { return nil }
        let qdCount = (UInt16(packet[dnsStart + 4]) << 8) | UInt16(packet[dnsStart + 5])
        guard qdCount >= 1 else { return nil }

        // Parse QNAME
        var labels: [String] = []
        var pos = dnsStart + 12
        let dnsEnd = dnsStart + dnsLen
        while pos < dnsEnd {
            let l = Int(packet[pos])
            pos += 1
            if l == 0 { break }
            if l > 63 || pos + l > dnsEnd { return nil }
            if let s = String(bytes: packet[pos..<(pos + l)], encoding: .utf8) {
                labels.append(s.lowercased())
            } else {
                return nil
            }
            pos += l
        }
        guard pos + 4 <= dnsEnd, labels.count == 2, labels[1] == "internal" else { return nil }
        let qtype = (UInt16(packet[pos]) << 8) | UInt16(packet[pos + 1])
        let qclass = (UInt16(packet[pos + 2]) << 8) | UInt16(packet[pos + 3])
        guard qclass == 1 else { return nil } // IN
        let questionEnd = pos + 4

        let queryName = labels[0]
        let targetIP: UInt32? = stateLock.withLock { $0.nameToIP[queryName] }
        guard let ip = targetIP else { return nil }

        // Build DNS response (A record if qtype==1, else NODATA for AAAA/HTTPS)
        let questionBytes = packet[(dnsStart + 12)..<questionEnd]
        var dnsResp: [UInt8] = []
        dnsResp.reserveCapacity(12 + questionBytes.count + 16)
        dnsResp.append(packet[dnsStart])
        dnsResp.append(packet[dnsStart + 1])
        dnsResp.append(0x81) // QR=1, RD=1
        dnsResp.append(0x80) // RA=1, RCODE=0
        dnsResp.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
        let anCount: UInt8 = (qtype == 1) ? 1 : 0
        dnsResp.append(contentsOf: [0x00, anCount]) // ANCOUNT
        dnsResp.append(contentsOf: [0x00, 0x00, 0x00, 0x00]) // NSCOUNT, ARCOUNT
        dnsResp.append(contentsOf: questionBytes)
        if qtype == 1 {
            dnsResp.append(contentsOf: [0xC0, 0x0C]) // pointer to QNAME
            dnsResp.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // TYPE A, CLASS IN
            dnsResp.append(contentsOf: [0x00, 0x00, 0x00, 0x3C]) // TTL 60s
            dnsResp.append(contentsOf: [0x00, 0x04]) // RDLENGTH 4
            dnsResp.append(UInt8((ip >> 24) & 0xFF))
            dnsResp.append(UInt8((ip >> 16) & 0xFF))
            dnsResp.append(UInt8((ip >> 8) & 0xFF))
            dnsResp.append(UInt8(ip & 0xFF))
        }

        let udpLen = 8 + dnsResp.count
        let totalLen = 20 + udpLen
        var out = [UInt8](repeating: 0, count: totalLen)
        out[0] = 0x45
        out[2] = UInt8((totalLen >> 8) & 0xFF)
        out[3] = UInt8(totalLen & 0xFF)
        out[6] = 0x40
        out[8] = 64
        out[9] = 17
        // Swap src/dst IP
        for i in 0..<4 {
            out[12 + i] = packet[base + 16 + i]
            out[16 + i] = packet[base + 12 + i]
        }
        // IPv4 header checksum
        var sum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) {
            sum += (UInt32(out[i]) << 8) | UInt32(out[i + 1])
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        let csum = ~UInt16(sum & 0xFFFF)
        out[10] = UInt8((csum >> 8) & 0xFF)
        out[11] = UInt8(csum & 0xFF)
        // Swap UDP ports
        out[20] = packet[base + ihl + 2]
        out[21] = packet[base + ihl + 3]
        out[22] = packet[base + ihl]
        out[23] = packet[base + ihl + 1]
        out[24] = UInt8((udpLen >> 8) & 0xFF)
        out[25] = UInt8(udpLen & 0xFF)
        // UDP checksum = 0 (valid in IPv4)
        for i in 0..<dnsResp.count {
            out[28 + i] = dnsResp[i]
        }
        return Data(out)
    }

    // MARK: - Private Bootstrap & Control

    private func bootstrap(inviteURL: String, deviceName: String) {
        let log = logCallback
        guard let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            log?("mesh: failed to resolve Application Support directory")
            return
        }
        let stateURL = appSupport.appendingPathComponent("tsubasa-mesh", isDirectory: true)
        try? FileManager.default.createDirectory(at: stateURL, withIntermediateDirectories: true)
        let stateDir = stateURL.path
        let hasExistingNet = FileManager.default.fileExists(atPath: stateURL.appendingPathComponent("net").path)

        // Check serve-hub permission gate (allow_mesh=1 -> 200 with invite; allow_mesh=0 -> 403)
        var fetchedInvite: String? = nil
        if let url = URL(string: inviteURL) {
            let (status, invite) = fetchInviteSync(url: url)
            if status == 403 {
                stateLock.withLock { $0.statusText = "未开启组网权限 (403)" }
                log?("mesh: user not authorized by serve-hub (403); Mesh disabled")
                return
            } else if status == 200, let invite, invite.hasPrefix("tsubasa-join:") {
                fetchedInvite = invite
            } else if !hasExistingNet {
                stateLock.withLock { $0.statusText = "拉取邀请码失败 (HTTP \(status))" }
                log?("mesh: invite fetch failed (HTTP \(status)) and no cached Mesh state; skipping")
                return
            }
        } else if !hasExistingNet {
            return
        }

        if stateLock.withLock({ $0.stopping }) { return }

        let payload: [String: Any] = [
            "mesh_only": true,
            "mesh_enabled": true,
            "state_dir": stateDir,
            "tun_addr": "10.9.9.2/24",
            "tun_mtu": 1280,
            "mem_limit_mb": 16,
        ]
        guard let jsonData = try? JSONSerialization.data(withJSONObject: payload),
              let jsonStr = String(data: jsonData, encoding: .utf8) else {
            return
        }
        let errPtr = jsonStr.withCString { yamabiko_start(UnsafeMutablePointer(mutating: $0)) }
        let errStr = Self.takeCString(errPtr)
        if !errStr.isEmpty {
            stateLock.withLock { $0.statusText = "启动失败: \(errStr.prefix(40))" }
            log?("mesh: yamabiko_start(mesh_only) failed: \(errStr)")
            return
        }

        stateLock.withLock {
            $0.active = true
            $0.statusText = "已启动，同步拓扑中..."
        }
        log?("mesh: Go v313.05 mesh-only runtime started (stateDir=\(stateDir))")

        // Join Mesh if state is "off" or "none"
        let statusRaw = control(method: "GET", target: "/mesh", body: "")
        let needsJoin = statusRaw.contains("\"state\":\"off\"")
            || statusRaw.contains("\"state\": \"off\"")
            || statusRaw.contains("\"state\":\"none\"")
            || statusRaw.contains("\"state\": \"none\"")
        if needsJoin {
            if let line = fetchedInvite {
                let cleanName = deviceName.lowercased().filter { $0.isLetter || $0.isNumber || $0 == "-" }
                let joinName = cleanName.isEmpty ? "iphone" : String(cleanName.prefix(24))
                if let joinData = try? JSONSerialization.data(withJSONObject: ["line": line, "name": joinName]),
                   let joinStr = String(data: joinData, encoding: .utf8) {
                    let res = control(method: "POST", target: "/mesh/join", body: joinStr)
                    log?("mesh: joined as \(joinName) (\(res.prefix(120)))")
                }
            } else {
                log?("mesh: state=off/none and no invite line available")
            }
        }

        startRXThread()
        refreshMeshMap()
        startPollTimer()
    }

    private func fetchInviteSync(url: URL) -> (Int, String?) {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 8
        cfg.timeoutIntervalForResource = 10
        cfg.waitsForConnectivity = false
        let session = URLSession(configuration: cfg)
        defer { session.invalidateAndCancel() }

        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 8)
        req.assumesHTTP3Capable = false
        req.httpMethod = "GET"

        let sem = DispatchSemaphore(value: 0)
        var statusCode = 0
        var inviteLine: String? = nil
        session.dataTask(with: req) { data, resp, _ in
            if let http = resp as? HTTPURLResponse {
                statusCode = http.statusCode
            }
            if statusCode == 200,
               let data,
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let inv = obj["invite"] as? String {
                inviteLine = inv.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 9)
        return (statusCode, inviteLine)
    }

    private func control(method: String, target: String, body: String) -> String {
        let ptr = method.withCString { m in
            target.withCString { t in
                body.withCString { b in
                    yamabiko_control(
                        UnsafeMutablePointer(mutating: m),
                        UnsafeMutablePointer(mutating: t),
                        UnsafeMutablePointer(mutating: b)
                    )
                }
            }
        }
        return Self.takeCString(ptr)
    }

    private func startPollTimer() {
        pollTimer?.cancel()
        let t = DispatchSource.makeTimerSource(queue: ctrlQueue)
        t.schedule(deadline: .now() + 3, repeating: 10.0, leeway: .seconds(2))
        t.setEventHandler { [weak self] in
            self?.refreshMeshMap()
        }
        pollTimer = t
        t.resume()
    }

    private func refreshMeshMap() {
        let isActive = stateLock.withLock { $0.active && !$0.stopping }
        guard isActive else { return }
        let raw = control(method: "GET", target: "/mesh", body: "")
        guard let data = raw.data(using: .utf8),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return
        }
        var peers = Set<UInt32>()
        var names: [String: UInt32] = [:]
        var selfIP: UInt32 = 0
        let selfID = (obj["self"] as? String) ?? ""

        if let selfAddr = obj["inside"] as? String, let ip = Self.parseIPv4(selfAddr) {
            selfIP = ip
        }
        let list = (obj["nodes"] as? [[String: Any]]) ?? (obj["machines"] as? [[String: Any]]) ?? []
        for item in list {
            let ipStr = (item["inside"] as? String) ?? (item["ip"] as? String) ?? ""
            guard let ip = Self.parseIPv4(ipStr), ip != 0 else { continue }
            let itemID = (item["id"] as? String) ?? ""
            let isSelf = (!selfID.isEmpty && itemID == selfID) || ((item["self"] as? Bool) == true)
            if isSelf {
                selfIP = ip
            } else {
                peers.insert(ip)
                if let name = item["name"] as? String, !name.isEmpty {
                    names[name.lowercased()] = ip
                }
            }
        }
        let finalPeers = peers
        let finalNames = names
        let finalSelfIP = selfIP
        let prevCount = stateLock.withLock { st -> Int in
            let prev = st.nodeCount
            st.peerIPs = finalPeers
            st.nameToIP = finalNames
            st.selfIP = finalSelfIP
            st.nodeCount = finalPeers.count
            if finalSelfIP != 0 {
                st.statusText = "已入网 · 本机 \(Self.formatIPv4(finalSelfIP)) · \(finalPeers.count) 节点"
            } else if !finalPeers.isEmpty {
                st.statusText = "已入网 · \(finalPeers.count) 节点"
            }
            return prev
        }
        if prevCount != finalPeers.count {
            logCallback?("mesh: map synced (\(finalPeers.count) peer(s), self=\(Self.formatIPv4(finalSelfIP)))")
        }
    }

    private func startRXThread() {
        let t = Thread { [weak self] in
            self?.rxLoop()
        }
        t.name = "com.yamabiko.mesh.rx"
        t.qualityOfService = .userInitiated
        rxThread = t
        t.start()
    }

    private func rxLoop() {
        let bufCap = 65536
        var buf = [UInt8](repeating: 0, count: bufCap)
        while true {
            let keepGoing = stateLock.withLock { $0.active && !$0.stopping }
            guard keepGoing else { return }

            let n: Int32 = buf.withUnsafeMutableBytes { raw in
                yamabiko_tunnel_read_batch(raw.baseAddress, Int32(bufCap), 24, 200)
            }
            if n < 0 { return }
            if n == 0 { continue }

            var out: [Data] = []
            var off = 0
            let total = Int(n)
            while off + 2 <= total {
                let pktLen = (Int(buf[off]) << 8) | Int(buf[off + 1])
                off += 2
                if pktLen <= 0 || off + pktLen > total { break }
                out.append(Data(buf[off..<(off + pktLen)]))
                off += pktLen
            }
            if !out.isEmpty {
                deliverCallback?(out)
            }
        }
    }

    private static func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { free(ptr) }
        return String(cString: ptr)
    }

    private static func parseIPv4(_ str: String) -> UInt32? {
        let parts = str.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var out: UInt32 = 0
        for p in parts {
            guard let v = UInt32(p), v <= 255 else { return nil }
            out = (out << 8) | v
        }
        return out
    }

    private static func formatIPv4(_ ip: UInt32) -> String {
        "\((ip >> 24) & 0xFF).\((ip >> 16) & 0xFF).\((ip >> 8) & 0xFF).\(ip & 0xFF)"
    }
}
