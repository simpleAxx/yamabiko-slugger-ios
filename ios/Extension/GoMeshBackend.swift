// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os
import TsubasaCore

/// Pure-Swift native `tsubasa v313.05` Mesh backend powered by `TsubasaCore.MeshManager`.
/// Zero Go runtime overhead, zero CGO, runs strictly alongside Swift native `TsubasaCore` proxy.
/// Gated by `serve-hub` (`GET /sub/<token>/mesh-invite`):
///   - HTTP 200 -> auto-joins Mesh with 24h invite and persists identity in `Application Support/YamabikoMesh`
///   - HTTP 403 -> Mesh stays completely inactive (zero memory, zero sockets)
final class GoMeshBackend: @unchecked Sendable {
    private struct State {
        var manager: MeshManager?
        var stopping: Bool = false
        var statusText: String = "未启动"
        var logger: (@Sendable (String) -> Void)?
        var onCIDRsChanged: (@Sendable ([String]) -> Void)?
        var lastCIDRs: [String] = []
        var desiredExit: String = ""
        var desiredLanes: [String] = [] // bare rule lane specs ("osaka" / "entry>osaka")
        var entryName: String = ""      // tunnel entry node, spliced into bare lanes
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let ctrlQueue = DispatchQueue(label: "com.yamabiko.mesh.native", qos: .utility)

    func start(
        inviteURL: String,
        deviceName: String,
        tunIP: String,
        mtu: Int,
        bindInterfaceIndex: (@Sendable () -> UInt32?)? = nil,
        onPackets: @escaping @Sendable ([Data]) -> Void,
        onCIDRsChanged: (@Sendable ([String]) -> Void)? = nil,
        logger: @escaping @Sendable (String) -> Void
    ) {
        stop()
        lock.withLock {
            $0.stopping = false
            $0.statusText = "正在校验权限并启动原生 Mesh..."
            $0.logger = logger
            $0.onCIDRsChanged = onCIDRsChanged
            $0.lastCIDRs = []
        }
        ctrlQueue.async { [weak self] in
            self?.bootstrap(
                inviteURL: inviteURL,
                deviceName: deviceName,
                tunIP: tunIP,
                mtu: mtu,
                bindInterfaceIndex: bindInterfaceIndex,
                onPackets: onPackets,
                onCIDRsChanged: onCIDRsChanged ?? { _ in },
                logger: logger
            )
        }
    }

    /// Publishes exact current `10.a.b.c/32` inside routes whenever Mesh membership changes.
    private func publishCIDRs() {
        let snapInfo = lock.withLock { st -> (MeshManager?, (@Sendable ([String]) -> Void)?, String, [String], String) in
            (st.manager, st.onCIDRsChanged, st.desiredExit, st.desiredLanes, st.entryName)
        }
        guard let mgr = snapInfo.0 else { return }
        if !snapInfo.2.isEmpty && mgr.statusSnapshot().activeExit != snapInfo.2 {
            try? mgr.selectExit(snapInfo.2)
        }
        // Re-apply lane exits once the map syncs (registration is idempotent;
        // skip when the manager already holds exactly this set).
        let spliced = Self.spliceLanes(snapInfo.3, entryName: snapInfo.4)
        if mgr.desiredLaneExits != spliced {
            _ = mgr.setLaneExits(spliced)
        }
        let cidrs = mgr.statusSnapshot().insideCIDRs.sorted()
        let changed = lock.withLock { st -> Bool in
            guard st.lastCIDRs != cidrs else { return false }
            st.lastCIDRs = cidrs
            return true
        }
        if changed { snapInfo.1?(cidrs) }
    }

    private static func normalizeExitSpec(_ spec: String) -> String {
        var s = spec.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.lowercased().hasPrefix("mesh:") {
            s = String(s.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !s.isEmpty else { return "" }
        if !s.lowercased().hasSuffix(".internal") {
            s += ".internal"
        }
        return s
    }

    func setExit(_ spec: String) {
        let norm = Self.normalizeExitSpec(spec)
        let (mgr, log) = lock.withLock { st -> (MeshManager?, (@Sendable (String) -> Void)?) in
            st.desiredExit = norm
            return (st.manager, st.logger)
        }
        guard let mgr else { return }
        do {
            try mgr.selectExit(norm)
            log?("mesh: exit set to \(norm.isEmpty ? "direct" : norm)")
        } catch {
            log?("mesh: defer exit '\(norm)' until map syncs (\(error.localizedDescription))")
        }
    }

    /// Splices the tunnel entry into bare lane specs (`osaka` -> `entry>osaka`),
    /// mirroring the default exit's ENTRY>EXIT construction so lane traffic
    /// also enters via the selected node instead of dialing the exit directly.
    /// Explicit `entry>exit` specs and lanes targeting the entry itself pass
    /// through unchanged.
    static func spliceLanes(_ specs: [String], entryName: String) -> [String] {
        let entry = entryName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var out: [String] = []
        for raw in specs {
            guard let canonical = CustomRuleEngine.canonicalLaneSpec(raw) else { continue }
            if canonical.contains(">") || entry.isEmpty || canonical == entry {
                out.append(canonical)
            } else if MeshCert.isGoodName(entry) {
                out.append("\(entry)>\(canonical)")
            } else {
                out.append(canonical)
            }
        }
        return Array(Set(out)).sorted()
    }

    /// Sets the rule-selected lane exits (bare specs from `lane:` actions)
    /// plus the tunnel entry name used to splice them. Safe to call before
    /// the manager starts; applied on bootstrap and on every map publish.
    func setLanes(_ specs: [String], entryName: String) {
        let (mgr, log) = lock.withLock { st -> (MeshManager?, (@Sendable (String) -> Void)?) in
            st.desiredLanes = specs
            st.entryName = entryName
            return (st.manager, st.logger)
        }
        guard let mgr else { return }
        let spliced = Self.spliceLanes(specs, entryName: entryName)
        let rejected = mgr.setLaneExits(spliced)
        if !spliced.isEmpty {
            log?("mesh: lane exits \(spliced.joined(separator: ","))" + (rejected.isEmpty ? "" : " rejected=\(rejected.joined(separator: ",")) (deferred until map syncs)"))
        }
    }

    func openLaneStream(spec: String, addr: String) throws -> TsubasaStream {
        let (mgr, entry) = lock.withLock { ($0.manager, $0.entryName) }
        guard let mgr else { throw StreamError.unavailable }
        let spliced = Self.spliceLanes([spec], entryName: entry)
        guard let target = spliced.first else { throw StreamError.unavailable }
        return try mgr.openLaneStream(spec: target, addr: addr)
    }

    func openExitStream(addr: String) throws -> TsubasaStream {
        let (mgr, desired) = lock.withLock { ($0.manager, $0.desiredExit) }
        guard let mgr else { throw StreamError.unavailable }
        if !desired.isEmpty && mgr.statusSnapshot().activeExit != desired {
            try mgr.selectExit(desired)
        }
        return try mgr.openExitStream(addr: addr)
    }

    var isStarted: Bool {
        lock.withLock { !$0.stopping && $0.manager != nil }
    }

    func stop() {
        let mgr = lock.withLock { st -> MeshManager? in
            st.stopping = true
            let old = st.manager
            st.manager = nil
            st.statusText = "已关闭"
            return old
        }
        mgr?.detachTUN()
        mgr?.stop()
    }

    func handleNetworkPathChange() {
        let mgr = lock.withLock { $0.manager }
        mgr?.handleNetworkPathChange()
    }

    /// Avoid 1 Hz topology work while the device is asleep; resume on NE wake.
    func setDeviceSleeping(_ sleeping: Bool) {
        let mgr = lock.withLock { $0.manager }
        mgr?.setDeviceSleeping(sleeping)
    }

    /// Forces an in-tunnel Mesh reconnect (rebinds UDP door, refreshes sessions & /32 routes)
    /// without tearing down the parent VPN tunnel.
    func reconnectNow() {
        let mgr = lock.withLock { st -> MeshManager? in
            st.lastCIDRs = []
            return st.manager
        }
        guard let mgr else { return }
        mgr.forceReconnectAll()
        publishCIDRs()
    }

    /// Intercepts outbound IPv4 packets targeting Mesh peers (`10.x.y.z`, TCP/UDP/ICMP)
    /// and returns remaining non-Mesh packets for normal proxy/direct routing.
    func interceptOutbound(_ packets: [Data]) -> [Data] {
        guard !packets.isEmpty else { return packets }
        let snapshot = lock.withLock { ($0.manager, $0.logger) }
        guard let mgr = snapshot.0 else { return packets }
        let active = mgr.isActive
        // Trace private Mesh candidates before classification. This separates "the TUN
        // delivered no such flow" from "MeshManager did not recognise the peer address".
        let log = snapshot.1
        for pkt in packets where pkt.count >= 40 && (pkt[pkt.startIndex] >> 4) == 4 {
            let base = pkt.startIndex
            guard pkt[base + 9] == 6 else { continue }
            let tcp = base + Int(pkt[base] & 0x0F) * 4
            guard tcp + 14 <= pkt.endIndex, (pkt[tcp + 13] & 0x02) != 0 else { continue }
            let dst = [pkt[base + 16], pkt[base + 17], pkt[base + 18], pkt[base + 19]]
            guard dst[0] == 10, dst[1] != 9 else { continue }
            let srcPort = (UInt16(pkt[tcp]) << 8) | UInt16(pkt[tcp + 1])
            let dstPort = (UInt16(pkt[tcp + 2]) << 8) | UInt16(pkt[tcp + 3])
            let src = "\(pkt[base + 12]).\(pkt[base + 13]).\(pkt[base + 14]).\(pkt[base + 15]):\(srcPort)"
            let msg = "TUN SYN candidate \(src) -> \(dst[0]).\(dst[1]).\(dst[2]).\(dst[3]):\(dstPort) active=\(active)"
            TunnelTraceLog.shared.record("mesh-backend", msg)
            if !active {
                log?("mesh-route: \(msg)")
            }
        }
        guard active else { return packets }
        return mgr.interceptTUNOutbound(packets)
    }

    /// Resolves IPv4 UDP:53 DNS A queries for `NAME.internal` directly via `MeshManager`.
    func resolveInternalDNS(_ packet: Data) -> Data? {
        guard let mgr = lock.withLock({ $0.manager }), mgr.isActive else { return nil }
        guard packet.count >= 40 else { return nil }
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

        var labels: [String] = []
        var pos = dnsStart + 12
        let dnsEnd = dnsStart + dnsLen
        while pos < dnsEnd {
            let l = Int(packet[pos])
            pos += 1
            if l == 0 { break }
            if l > 63 || pos + l > dnsEnd { return nil }
            guard let s = String(bytes: packet[pos..<(pos + l)], encoding: .utf8) else { return nil }
            labels.append(s.lowercased())
            pos += l
        }
        guard pos + 4 <= dnsEnd, labels.count == 2, labels[1] == "internal" else { return nil }
        let qtype = (UInt16(packet[pos]) << 8) | UInt16(packet[pos + 1])
        let qclass = (UInt16(packet[pos + 2]) << 8) | UInt16(packet[pos + 3])
        guard qclass == 1 else { return nil }
        let questionEnd = pos + 4

        let fqdn = labels.joined(separator: ".")
        guard let ip = mgr.resolveInternalIPv4(fqdn) else { return nil }

        let questionBytes = packet[(dnsStart + 12)..<questionEnd]
        var dnsResp: [UInt8] = []
        dnsResp.reserveCapacity(12 + questionBytes.count + 16)
        dnsResp.append(packet[dnsStart])
        dnsResp.append(packet[dnsStart + 1])
        dnsResp.append(0x81)
        dnsResp.append(0x80)
        dnsResp.append(contentsOf: [0x00, 0x01])
        dnsResp.append(contentsOf: [0x00, (qtype == 1) ? 1 : 0])
        dnsResp.append(contentsOf: [0x00, 0x00, 0x00, 0x00])
        dnsResp.append(contentsOf: questionBytes)
        if qtype == 1 {
            dnsResp.append(contentsOf: [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04])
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
        for i in 0..<4 {
            out[12 + i] = packet[base + 16 + i]
            out[16 + i] = packet[base + 12 + i]
        }
        var sum: UInt32 = 0
        for i in stride(from: 0, to: 20, by: 2) {
            sum += (UInt32(out[i]) << 8) | UInt32(out[i + 1])
        }
        while (sum >> 16) != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let csum = ~UInt16(sum & 0xFFFF)
        out[10] = UInt8((csum >> 8) & 0xFF)
        out[11] = UInt8(csum & 0xFF)
        out[20] = packet[base + ihl + 2]
        out[21] = packet[base + ihl + 3]
        out[22] = packet[base + ihl]
        out[23] = packet[base + ihl + 1]
        out[24] = UInt8((udpLen >> 8) & 0xFF)
        out[25] = UInt8(udpLen & 0xFF)
        for i in 0..<dnsResp.count { out[28 + i] = dnsResp[i] }
        return Data(out)
    }

    func telemetryInfo() -> (status: String, peers: [String]) {
        let (mgr, fallbackStatus) = lock.withLock { ($0.manager, $0.statusText) }
        guard let mgr else { return (fallbackStatus, []) }
        let snap = mgr.statusSnapshot()
        if snap.state == "off" {
            return (fallbackStatus, [])
        }
        var selfIP = snap.selfInside
        var peerEntries: [String] = []
        for p in snap.nodes {
            if p.isSelf {
                selfIP = p.inside
            } else if !p.inside.isEmpty {
                let statusSuffix: String
                if !p.online {
                    statusSuffix = " (离线)"
                } else {
                    let modeLabel = p.direct ? "直连" : "中继"
                    statusSuffix = p.rttMs > 0 ? " (\(modeLabel) \(Int(p.rttMs.rounded()))ms)" : " (\(modeLabel))"
                }
                peerEntries.append("\(p.name)\(statusSuffix)|\(p.inside)\(p.canExit ? "|exit" : "")")
            }
        }
        peerEntries.sort()
        let status: String
        switch snap.state {
        case "coming":
            // Invited but not yet admitted: saying 已入网 here hid the
            // stuck-join failure (0 peers) behind a success label.
            status = "入网中 (Swift原生) · 等待节点确认 · \(peerEntries.count) 节点"
        case "late":
            status = "入网邀请已过期 (Swift原生) · 将重新申请邀请"
        case "out":
            status = "已被移出组网 (Swift原生) · 将重新申请邀请"
        default:
            if !selfIP.isEmpty {
                status = "已入网 (Swift原生) · 本机 \(selfIP) · \(peerEntries.count) 节点"
            } else {
                status = "已入网 (Swift原生) · \(peerEntries.count) 节点"
            }
        }
        return (status, peerEntries)
    }

    // MARK: - Bootstrap

    private func bootstrap(
        inviteURL: String,
        deviceName: String,
        tunIP: String,
        mtu: Int,
        bindInterfaceIndex: (@Sendable () -> UInt32?)?,
        onPackets: @escaping @Sendable ([Data]) -> Void,
        onCIDRsChanged: @escaping @Sendable ([String]) -> Void,
        logger: @escaping @Sendable (String) -> Void
    ) {
        guard let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first else {
            lock.withLock { $0.statusText = "无法获取存储目录" }
            return
        }
        let rootURL = appSupport.appendingPathComponent("YamabikoMesh", isDirectory: true)
        try? FileManager.default.createDirectory(at: rootURL, withIntermediateDirectories: true)

        let mgr = MeshManager(
            rootURL: rootURL,
            runsName: "yamabiko-ios 314.03",
            // iOS is a consumer of this network. Public relays/direct endpoints are enough
            // to join; do not create background BitTorrent-DHT lookups for unknown peers.
            findEnabled: false,
            bindInterfaceIndex: bindInterfaceIndex,
            logger: { msg in logger(msg) },
            onChanged: { [weak self] in self?.publishCIDRs() }
        )
        let hasPersisted = mgr.store.primaryDir.isIn

        if hasPersisted {
            // Fast path: start immediately from persisted identity (no 9s invite stall).
            if lock.withLock({ $0.stopping }) { return }
            mgr.loadAndStart()
            mgr.attachTUN(adapterIP: tunIP, mtu: mtu, deliverToTUN: onPackets)
            let stoppedNow = lock.withLock { st -> Bool in
                if st.stopping { return true }
                st.manager = mgr
                st.onCIDRsChanged = onCIDRsChanged
                st.statusText = "已启动 (Swift原生)，同步拓扑中..."
                return false
            }
            if stoppedNow {
                mgr.detachTUN()
                mgr.stop()
                return
            }
            let pendingExit = lock.withLock { $0.desiredExit }
            if !pendingExit.isEmpty {
                try? mgr.selectExit(pendingExit)
            }
            publishCIDRs()
            logger("mesh: native Swift Mesh fast-started from persisted identity (adapterIP=\(tunIP), mtu=\(mtu))")

            if let url = URL(string: inviteURL) {
                let (status, invite) = fetchInviteSync(url: url)
                if lock.withLock({ $0.stopping }) { return }
                if status == 403 {
                    lock.withLock { st in
                        st.manager = nil
                        st.statusText = "未开启组网权限 (403)"
                    }
                    mgr.detachTUN()
                    mgr.stop()
                    logger("mesh: denied by serve-hub (403); native Mesh disabled")
                    return
                }
                let loadedState = mgr.statusSnapshot().state
                // A "coming" identity whose invitation was lost server-side
                // (never gossiped, so no peer can admit it) stays coming
                // forever; the old code only re-joined on out/late and the
                // fresh invite fetched above was thrown away. Re-join when
                // the join attempt is older than 10 minutes and still not
                // admitted — a healthy join settles in seconds, and the
                // age guard keeps a slow-but-live join from churn-looping
                // on every tunnel restart.
                let networkFile = rootURL.appendingPathComponent("mesh/network")
                let joinAge = (try? FileManager.default.attributesOfItem(atPath: networkFile.path))?[.modificationDate]
                    .flatMap { ($0 as? Date).map { Date().timeIntervalSince($0) } } ?? 0
                let stuckComing = loadedState == "coming" && joinAge > 600
                if (loadedState == "out" || loadedState == "late" || stuckComing),
                   status == 200,
                   let line = invite, line.hasPrefix("tsubasa-join:") {
                    let cleanName = MeshCert.sanitizeName(deviceName.isEmpty ? MeshDir.defaultHostName() : deviceName)
                    do {
                        logger("mesh: persisted identity is \(loadedState); archiving it and re-joining with fresh invitation")
                        try mgr.leave()
                        try mgr.join(line: line, name: cleanName)
                        mgr.attachTUN(adapterIP: tunIP, mtu: mtu, deliverToTUN: onPackets)
                        publishCIDRs()
                        logger("mesh: native Swift Mesh re-joined as \(cleanName)")
                    } catch {
                        lock.withLock { $0.statusText = "入网失败: \(error.localizedDescription.prefix(40))" }
                        logger("mesh: native re-join failed: \(error.localizedDescription)")
                    }
                }
            }
            return
        }

        var fetchedInvite: String? = nil
        if let url = URL(string: inviteURL) {
            let (status, invite) = fetchInviteSync(url: url)
            if status == 403 {
                lock.withLock { $0.statusText = "未开启组网权限 (403)" }
                logger("mesh: denied by serve-hub (403); native Mesh disabled")
                return
            } else if status == 200, let invite, invite.hasPrefix("tsubasa-join:") {
                fetchedInvite = invite
            } else {
                lock.withLock { $0.statusText = "拉取邀请码失败 (HTTP \(status))" }
                logger("mesh: invite fetch failed (HTTP \(status)) and no cached identity")
                return
            }
        } else {
            return
        }

        if lock.withLock({ $0.stopping }) { return }

        guard let line = fetchedInvite else {
            lock.withLock { $0.statusText = "等待入网邀请码" }
            return
        }
        let cleanName = MeshCert.sanitizeName(deviceName.isEmpty ? MeshDir.defaultHostName() : deviceName)
        do {
            try mgr.join(line: line, name: cleanName)
            logger("mesh: native Swift Mesh joined as \(cleanName)")
        } catch {
            lock.withLock { $0.statusText = "入网失败: \(error.localizedDescription.prefix(40))" }
            logger("mesh: native join failed: \(error.localizedDescription)")
            return
        }

        mgr.attachTUN(adapterIP: tunIP, mtu: mtu, deliverToTUN: onPackets)
        let stoppedNow = lock.withLock { st -> Bool in
            if st.stopping { return true }
            st.manager = mgr
            st.onCIDRsChanged = onCIDRsChanged
            st.statusText = "已启动 (Swift原生)，同步拓扑中..."
            return false
        }
        if stoppedNow {
            mgr.detachTUN()
            mgr.stop()
            return
        }
        let pendingExit = lock.withLock { $0.desiredExit }
        if !pendingExit.isEmpty {
            try? mgr.selectExit(pendingExit)
        }
        publishCIDRs()
        logger("mesh: native Swift Mesh attached to TUN (adapterIP=\(tunIP), mtu=\(mtu))")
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
        // Locked box: on wait timeout the completion may still fire afterwards,
        // so bare captured `var`s would race with the reads below.
        let box = OSAllocatedUnfairLock<(status: Int, invite: String?)>(initialState: (0, nil))
        session.dataTask(with: req) { data, resp, _ in
            // Immutable locals: `withLock`'s closure is @Sendable, so capturing
            // `var`s declared in this concurrently-executing handler warns.
            let statusCode = (resp as? HTTPURLResponse)?.statusCode ?? 0
            let inviteLine: String? = {
                guard statusCode == 200,
                      let data,
                      let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
                      let inv = obj["invite"] as? String else { return nil }
                return inv.trimmingCharacters(in: .whitespacesAndNewlines)
            }()
            box.withLock { $0 = (statusCode, inviteLine) }
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 9)
        return box.withLock { $0 }
    }
}
