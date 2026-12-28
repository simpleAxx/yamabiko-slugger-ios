import Darwin
import Foundation
import Network
import NetworkExtension
import os
import TsubasaCore

/// Pure Swift `NEPacketTunnelProvider` powered directly by `TsubasaCore`.
/// Zero Go runtime, zero CGO bridging overhead, ~6-10 MiB steady-state RSS
/// (leaving ~40+ MiB Jetsam headroom under iOS's 50 MiB extension ceiling).
public final class PacketTunnelProvider: NEPacketTunnelProvider {
    private static let maxWriteBatch = 32
    private static let cachedIPv4Protocols: [NSNumber] = Array(repeating: NSNumber(value: AF_INET), count: maxWriteBatch)

    /// Derived dynamically from the extension's signed bundle ID (`<main>.tunnel`) so any
    /// re-signed IPA works across arbitrary Bundle IDs without hardcoded identifiers.
    private static let extensionBundleID = Bundle.main.bundleIdentifier ?? "com.theslugger.yamabiko.tunnel"
    private static let mainBundleID: String = {
        if extensionBundleID.hasSuffix(".tunnel") {
            return String(extensionBundleID.dropLast(".tunnel".count))
        }
        return extensionBundleID
    }()

    private let engine = TsubasaEngine()
    private let goYamabikoBackend = GoYamabikoBackend()
    private let goMeshBackend = GoMeshBackend()
    private let tsBackend = TsnetBackend()
    private let refuser6 = Refuser6()
    private let tunnelQueue = DispatchQueue(label: "\(mainBundleID).packet-tunnel", qos: .userInitiated)
    private let logger = Logger(subsystem: extensionBundleID, category: "PacketTunnel")
    private let decoder = JSONDecoder()
    private var ipcServer: TunnelIPCServer?

    private let stoppingLock = OSAllocatedUnfairLock<Bool>(initialState: false)
    private let dnsInterceptorLock = OSAllocatedUnfairLock<PacketDNSInterceptor?>(initialState: nil)
    private var pathObservation: NSKeyValueObservation?
    private var nwPathMonitor: NWPathMonitor?
    private var lastNWPathSig: String = ""
    private var lastNEPathSig: String = ""
    private var lastTSPhysIfName: String = ""
    private var meshRoutes: [String] = []
    private var activeSettingsConfig: TunnelConfig?
    private var activeSettingsServerHost: String = ""
    private var activeSettingsPeerHosts: [String] = []
    private var activeSettingsIncludeFakeIP = false
    private var activeSettingsTailscaleActive = false
    private var activeSettingsTailscaleRoutes: [IPv4CIDR] = []
    private var activeSettingsIncludeBypass = true
    private var meshSettingsRefreshItem: DispatchWorkItem?

    public override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        guard let proto = protocolConfiguration as? NETunnelProviderProtocol,
              let configJSON = proto.providerConfiguration?["config"] as? String,
              let configData = configJSON.data(using: .utf8),
              let config = try? decoder.decode(TunnelConfig.self, from: configData) else {
            completionHandler(makeError(code: 1001, message: "缺少有效的隧道配置"))
            return
        }

        guard let endpoint = ServerEndpoint.parse(config.server) else {
            completionHandler(makeError(code: 1003, message: "服务器地址格式无效"))
            return
        }

        // Load externally imported rules strictly (no built-in domain or China IP rule lists).
        // Prefer zlib-compressed `custom_rules_z` (stays well below Apple's 512 KiB providerConfiguration limit).
        var customPayload = CustomRulePayload()
        if let customZ = proto.providerConfiguration?["custom_rules_z"] as? String,
           let payload = CustomRulePayload.decodeCompressed(customZ) {
            customPayload = payload
            CustomRuleEngine.shared.apply(payload: payload)
        } else if let customJSON = proto.providerConfiguration?["custom_rules"] as? String,
                  let customData = customJSON.data(using: .utf8),
                  let payload = try? decoder.decode(CustomRulePayload.self, from: customData) {
            customPayload = payload
            CustomRuleEngine.shared.apply(payload: payload)
        } else {
            CustomRuleEngine.shared.reset()
        }
        let useFakeIP = config.isRuleMode && customPayload.fakeIPEnabled
        FakeIPPool.shared.reset()
        FakeIPPool.shared.configure(enabled: useFakeIP, filterPatterns: customPayload.fakeIPFilter)
        engine.logExternal("rules: custom=\(CustomRuleEngine.shared.rulesCount) directCIDRs=\(CustomRuleEngine.shared.directCIDRs.count) geoipCN=\(CustomRuleEngine.shared.geoipCNCount) fakeip=\(useFakeIP)")
        if config.isRuleMode {
            let directDialer: DirectTCPDialer = { (addr: String) -> any TCPStreamEndpoint in
                DirectTCPEndpoint(addr: addr)
            }
            engine.setDirectDialer(directDialer, enforceCustomRules: true)
        } else {
            engine.setDirectDialer(nil, enforceCustomRules: false)
        }

        // Load optional Tailscale mesh node config pushed from panel or imported manually.
        // Defaults to `on_demand` (0 MiB RAM at startup & during speedtests; wakes automatically on first access).
        var tsStarted = false
        var activeTailscaleCIDRs: [IPv4CIDR] = []
        var activeTailscaleSuffixes: [String] = []
        if let tsJSON = proto.providerConfiguration?["tailscale_config"] as? String,
           let tsData = tsJSON.data(using: .utf8),
           let tsCfg = try? decoder.decode(TailscaleConfig.self, from: tsData),
           tsCfg.mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != "off",
           !tsCfg.authKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            let caches = FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask).first
                ?? FileManager.default.temporaryDirectory
            let tsDir = caches.appendingPathComponent("tsnet", isDirectory: true).path
            lastTSPhysIfName = ""
            syncTailscalePhysicalInterface(from: nil)
            do {
                try tsBackend.configure(config: tsCfg, stateDir: tsDir) { [weak self] msg in
                    self?.engine.logExternal(msg)
                }
                tsStarted = true
                activeTailscaleCIDRs = TailscaleRouting.parseCIDRs(tsCfg.routes, alwaysIncludeCGNAT: true)
                let dom = tsCfg.tailnetDomain.trimmingCharacters(in: .whitespacesAndNewlines)
                if !dom.isEmpty {
                    activeTailscaleSuffixes.append(dom)
                }
                engine.setTailscaleBackend(tsBackend, routes: tsCfg.routes, suffixes: activeTailscaleSuffixes)
                engine.logExternal("tailscale: mode=\(tsCfg.mode) auto-routes=\(activeTailscaleCIDRs.map(\.cidrString).joined(separator: ","))")
            } catch {
                tsBackend.stop()
                engine.setTailscaleBackend(nil)
                engine.logExternal("tailscale: configure error: \(error.localizedDescription)")
            }
        } else {
            tsBackend.stop()
            engine.setTailscaleBackend(nil)
        }
        let tsActive = tsStarted
        let tsSuffixesSnapshot = activeTailscaleSuffixes

        // Load selective HTTPS MitM, URL/Body rewrites & JS scripts (prefer zlib-compressed `mitm_config_z`).
        if let mitmZ = proto.providerConfiguration?["mitm_config_z"] as? String,
           let mitmCfg = MitMConfig.decodeCompressed(mitmZ) {
            engine.setMitMConfig(mitmCfg)
            engine.logExternal("mitm: hostnames=\(mitmCfg.hostnames.count) rewrites=\(mitmCfg.rewrites.count) body=\(mitmCfg.bodyRewrites.count) scripts=\(mitmCfg.scripts.count)")
        } else if let mitmJSON = proto.providerConfiguration?["mitm_config"] as? String,
                  let mitmData = mitmJSON.data(using: .utf8),
                  let mitmCfg = try? decoder.decode(MitMConfig.self, from: mitmData) {
            engine.setMitMConfig(mitmCfg)
            engine.logExternal("mitm: hostnames=\(mitmCfg.hostnames.count) rewrites=\(mitmCfg.rewrites.count)")
        } else {
            engine.setMitMConfig(nil)
        }
        FlowTracker.shared.reset()
        stoppingLock.withLock { $0 = false }

        let peerHosts = (proto.providerConfiguration?["peer_hosts"] as? [String]) ?? []
        let meshInviteURL = (proto.providerConfiguration?["mesh_invite_url"] as? String) ?? ""
        let meshDeviceName = (proto.providerConfiguration?["mesh_device_name"] as? String) ?? "iphone"
        let meshEnabledCfg = (proto.providerConfiguration?["mesh_enabled"] as? Bool) ?? true
        let ipcToken = (proto.providerConfiguration?["ipc_token"] as? String) ?? ""
        ipcServer?.stop()
        if !ipcToken.isEmpty {
            let srv = TunnelIPCServer(port: 19876, token: ipcToken, engine: engine)
            srv.start()
            ipcServer = srv
        } else {
            ipcServer = nil
        }

        engine.logExternal("tunnel: startTunnel server=\(config.server) tun=\(config.tunAddr) mode=\(config.routingPolicy)")
        logger.info("startTunnel server=\(config.server, privacy: .private) tun=\(config.tunAddr, privacy: .public) mtu=\(config.tunMTU) policy=\(config.routingPolicy, privacy: .public)")

        tunnelQueue.async { [weak self] in
            guard let self else { return }
            let prevInt = self.dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
                let old = cur
                cur = nil
                return old
            }
            prevInt?.stop()

            let useGo312 = (config.engineMode.lowercased() == "go312")
                && (config.transport.lowercased() != "tcp")
                && (config.look.lowercased() != "tls")
            // Use selective FakeIP (MitM/rewrite/module hostnames only) on both Swift and Go312 engines
            // so all non-MitM domestic domains receive real IPs and bypass utun via excludedRoutes.
            let useSelectiveFastPath = useFakeIP
            self.engine.logExternal("dns: fakeip=\(useFakeIP) selectiveMitMOnly=\(useSelectiveFastPath)")
            if config.isRuleMode {
                let vdns = SplitRules.virtualDNSIP(for: config.tunAddr)
                let remoteDNS = config.dns.first ?? "1.1.1.1"
                let tsLookup: (@Sendable (String) -> UInt32?)?
                let isTSHost: (@Sendable (String) -> Bool)?
                let wakeTS: (@Sendable () -> Void)?
                if tsActive {
                    tsLookup = { [weak self] (host: String) -> UInt32? in
                        self?.tsBackend.lookupIPv4(host: host)
                    }
                    isTSHost = { (host: String) -> Bool in
                        TailscaleRouting.matchesHost(host, suffixes: tsSuffixesSnapshot)
                    }
                    wakeTS = { [weak self] in
                        self?.tsBackend.ensureStartedAsync()
                    }
                } else {
                    tsLookup = nil
                    isTSHost = nil
                    wakeTS = nil
                }
                let interceptor = PacketDNSInterceptor(
                    virtualDNS: vdns,
                    remoteDNS: remoteDNS,
                    strictPrivacyDNS: config.strictPrivacyDNS,
                    suppressHTTPSSVCB: true,
                    fakeIPEnabled: useFakeIP,
                    selectiveFakeIPForFastPath: useSelectiveFastPath,
                    shouldFakeIPForMitM: { [weak self] (host: String) -> Bool in
                        self?.engine.shouldFakeIPForMitM(host: host) ?? false
                    },
                    isTailscaleHost: isTSHost,
                    wakeTailscale: wakeTS,
                    tailscaleLookup: tsLookup,
                    sendToTunnel: { [weak self] (pkt: Data) in
                        self?.engine.pushPackets([pkt])
                    },
                    deliverToTUN: { [weak self] (pkts: [Data]) in
                        self?.writePacketsToFlow(pkts)
                    }
                )
                self.dnsInterceptorLock.withLock { $0 = interceptor }
                self.engine.setDomesticDNSResolver { [weak interceptor] (domain: String) -> UInt32? in
                    interceptor?.resolveDomesticIPv4(domain: domain)
                }
            } else {
                self.engine.setDomesticDNSResolver(nil)
            }

            do {
                self.engine.setProxyBackend(useGo312 ? self.goYamabikoBackend : nil)
                try self.engine.start(config: config) { [weak self] packets in
                    guard let self else { return }
                    let interceptor = self.dnsInterceptorLock.withLock { $0 }
                    let delivered = interceptor?.interceptInbound(packets) ?? packets
                    self.writePacketsToFlow(delivered)
                }
            } catch {
                self.logger.error("engine.start failed: \(error.localizedDescription, privacy: .public)")
                self.engine.logExternal("tunnel: engine.start failed: \(error.localizedDescription)")
                completionHandler(self.makeErrorWithLogs(code: 1002, message: error.localizedDescription))
                return
            }
            let meshActive = !useGo312 && meshEnabledCfg && !meshInviteURL.isEmpty
            self.engine.setMeshStatusProvider { [weak self] in
                guard let self else { return ("", []) }
                let info = self.goMeshBackend.telemetryInfo()
                return (info.status, info.peers)
            }
            if meshActive {
                let tunIP = config.tunAddr.split(separator: "/").first.map(String.init) ?? "10.9.0.42"
                let mtu = (config.tunMTU >= 1200 && config.tunMTU <= 1500) ? config.tunMTU : 1280
                self.goMeshBackend.start(
                    inviteURL: meshInviteURL,
                    deviceName: meshDeviceName,
                    tunIP: tunIP,
                    mtu: mtu,
                    bindInterfaceIndex: { [weak self] in
                        self?.detectPhysicalInterface()?.index
                    },
                    onPackets: { [weak self] pkts in
                        self?.writePacketsToFlow(pkts)
                    },
                    onCIDRsChanged: { [weak self] cidrs in
                        guard let self else { return }
                        self.tunnelQueue.async {
                            guard self.meshRoutes != cidrs else { return }
                            self.meshRoutes = cidrs
                            TunnelTraceLog.shared.record("route-refresh", "meshCIDRs=\(cidrs.joined(separator: ","))")
                            self.scheduleMeshRouteRefresh()
                        }
                    },
                    logger: { [weak self] msg in
                        self?.engine.logExternal(msg)
                    }
                )
            } else {
                self.goMeshBackend.stop()
            }
            self.engine.logExternal("tunnel: engine.start ok, applying network settings")

            self.applyNetworkSettings(
                config: config,
                serverHost: endpoint.host,
                peerHosts: peerHosts,
                includeFakeIPRoute: useFakeIP,
                tailscaleActive: tsActive,
                tailscaleRoutes: activeTailscaleCIDRs,
                meshActive: meshActive,
                meshRoutes: meshRoutes,
                includeBypassCIDRs: config.isRuleMode,
                remoteOverride: nil
            ) { [weak self] error in
                guard let self else { return }
                if let error {
                    self.tunnelQueue.async {
                        self.engine.stop()
                    }
                    self.logger.error("setTunnelNetworkSettings failed: \(error.localizedDescription, privacy: .public)")
                    self.engine.logExternal("tunnel: setTunnelNetworkSettings failed: \(error.localizedDescription)")
                    completionHandler(self.makeErrorWithLogs(code: 1004, message: "setTunnelNetworkSettings: \(error.localizedDescription)"))
                    return
                }
                self.engine.logExternal("tunnel: network settings applied")
                self.startObservingDefaultPath()
                self.startReadingPackets()
                completionHandler(nil)
            }
        }
    }

    /// Upstream v3.5 approach: publish exact active `10.a.b.c/32` inside routes and refresh
    /// NEIPv4 settings when Mesh membership changes. A broad precomputed 10/8 included route
    /// was not reliably delivered to utun by iOS for Safari private-address connections.
    private func scheduleMeshRouteRefresh() {
        meshSettingsRefreshItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self, !self.stoppingLock.withLock({ $0 }),
                  let cfg = self.activeSettingsConfig else { return }
            self.applyNetworkSettings(
                config: cfg,
                serverHost: self.activeSettingsServerHost,
                peerHosts: self.activeSettingsPeerHosts,
                includeFakeIPRoute: self.activeSettingsIncludeFakeIP,
                tailscaleActive: self.activeSettingsTailscaleActive,
                tailscaleRoutes: self.activeSettingsTailscaleRoutes,
                meshActive: !self.meshRoutes.isEmpty,
                meshRoutes: self.meshRoutes,
                includeBypassCIDRs: self.activeSettingsIncludeBypass,
                remoteOverride: nil
            ) { [weak self] error in
                if let error {
                    TunnelTraceLog.shared.record("route-refresh-fail", error.localizedDescription)
                    self?.engine.logExternal("tunnel: Mesh route refresh failed: \(error.localizedDescription)")
                } else {
                    TunnelTraceLog.shared.record("route-refresh-ok", self?.meshRoutes.joined(separator: ",") ?? "")
                }
            }
        }
        meshSettingsRefreshItem = item
        tunnelQueue.asyncAfter(deadline: .now() + .milliseconds(350), execute: item)
    }

    private func applyNetworkSettings(
        config: TunnelConfig,
        serverHost: String,
        peerHosts: [String],
        includeFakeIPRoute: Bool,
        tailscaleActive: Bool,
        tailscaleRoutes: [IPv4CIDR] = [],
        meshActive: Bool = false,
        meshRoutes: [String] = [],
        includeBypassCIDRs: Bool,
        remoteOverride: String?,
        completion: @escaping (Error?) -> Void
    ) {
        activeSettingsConfig = config
        activeSettingsServerHost = serverHost
        activeSettingsPeerHosts = peerHosts
        activeSettingsIncludeFakeIP = includeFakeIPRoute
        activeSettingsTailscaleActive = tailscaleActive
        activeSettingsTailscaleRoutes = tailscaleRoutes
        activeSettingsIncludeBypass = includeBypassCIDRs
        let settings = buildNetworkSettings(
            config: config,
            serverHost: serverHost,
            peerHosts: peerHosts,
            includeFakeIPRoute: includeFakeIPRoute,
            tailscaleActive: tailscaleActive,
            tailscaleRoutes: tailscaleRoutes,
            meshActive: meshActive,
            meshRoutes: meshRoutes,
            includeBypassCIDRs: includeBypassCIDRs,
            remoteOverride: remoteOverride
        )
        setTunnelNetworkSettings(settings) { [weak self] error in
            guard let self else {
                completion(error)
                return
            }
            if let error, includeBypassCIDRs {
                self.logger.error("setTunnelNetworkSettings with bypass CIDRs failed (\(error.localizedDescription, privacy: .public)), retrying with LAN/server routes only")
                self.applyNetworkSettings(
                    config: config,
                    serverHost: serverHost,
                    peerHosts: peerHosts,
                    includeFakeIPRoute: includeFakeIPRoute,
                    tailscaleActive: tailscaleActive,
                    tailscaleRoutes: tailscaleRoutes,
                    meshActive: meshActive,
                    meshRoutes: meshRoutes,
                    includeBypassCIDRs: false,
                    remoteOverride: remoteOverride,
                    completion: completion
                )
                return
            }
            if let error, self.isIPv6Literal(serverHost), remoteOverride == nil {
                self.logger.error("setTunnelNetworkSettings rejected IPv6 tunnelRemoteAddress (\(error.localizedDescription, privacy: .public)), retrying with 10.9.0.1")
                self.applyNetworkSettings(
                    config: config,
                    serverHost: serverHost,
                    peerHosts: peerHosts,
                    includeFakeIPRoute: includeFakeIPRoute,
                    tailscaleActive: tailscaleActive,
                    tailscaleRoutes: tailscaleRoutes,
                    meshActive: meshActive,
                    meshRoutes: meshRoutes,
                    includeBypassCIDRs: includeBypassCIDRs,
                    remoteOverride: "10.9.0.1",
                    completion: completion
                )
                return
            }
            completion(error)
        }
    }

    public override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        logger.info("stopTunnel reason=\(reason.rawValue)")
        engine.logExternal("tunnel: stopTunnel reason=\(reason.rawValue)")
        stoppingLock.withLock { $0 = true }
        meshSettingsRefreshItem?.cancel()
        meshSettingsRefreshItem = nil
        activeSettingsConfig = nil
        meshRoutes = []
        ipcServer?.stop()
        ipcServer = nil
        let oldInt = dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
            let old = cur
            cur = nil
            return old
        }
        oldInt?.stop()
        tsBackend.stop()
        engine.setTailscaleBackend(nil)
        engine.setProxyBackend(nil)
        goYamabikoBackend.stop()
        goMeshBackend.stop()
        engine.setDomesticDNSResolver(nil)
        pathObservation?.invalidate()
        pathObservation = nil
        nwPathMonitor?.cancel()
        nwPathMonitor = nil
        lastNWPathSig = ""
        lastNEPathSig = ""

        tunnelQueue.async { [weak self] in
            self?.engine.stop()
            completionHandler()
        }
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        tunnelQueue.async { [weak self] in
            self?.goMeshBackend.setDeviceSleeping(true)
            self?.engine.handleSleep()
            completionHandler()
        }
    }

    public override func wake() {
        tunnelQueue.async { [weak self] in
            self?.engine.handleWake()
            self?.goMeshBackend.setDeviceSleeping(false)
        }
    }

    /// Split lightweight IPC (never dispatched on `tunnelQueue` so engine work never stalls UI):
    /// - `"ping"`: returns `"pong"`
    /// - `"status"` (or empty): compact `TelemetrySnapshot` JSON (~400 B, no log array)
    /// - `"logs"`: `LogsSnapshot` JSON
    /// - `"flows"`: `FlowsSnapshot` JSON
    /// - `"names"`: `NamesSnapshot` JSON
    /// - `"try:<domain>"`: `NameTryResult` JSON
    public override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let completionHandler else { return }
        let raw = String(data: messageData, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? "status"
        let cmd = raw.lowercased()

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else {
                completionHandler(Data("{\"ipc_encode_error\":\"provider deallocated\"}".utf8))
                return
            }
            let enc = JSONEncoder()
            do {
                if cmd == "ping" {
                    completionHandler(Data("pong".utf8))
                } else if cmd == "ts:start" {
                    _ = self.tsBackend.forceStartNow()
                    completionHandler(try enc.encode(self.engine.telemetrySnapshot()))
                } else if cmd == "ts:stop" {
                    _ = self.tsBackend.forceStopNow()
                    completionHandler(try enc.encode(self.engine.telemetrySnapshot()))
                } else if cmd == "logs" {
                    completionHandler(try enc.encode(self.engine.logsSnapshot()))
                } else if cmd == "flows" {
                    completionHandler(try enc.encode(self.engine.flowsSnapshot()))
                } else if cmd == "route-trace" {
                    completionHandler(try enc.encode(TunnelTraceLog.shared.snapshot()))
                } else if cmd == "names" {
                    completionHandler(try enc.encode(self.engine.namesSnapshot()))
                } else if cmd.hasPrefix("try:") {
                    let domain = String(raw.dropFirst(4))
                    completionHandler(try enc.encode(self.engine.tryDomain(domain)))
                } else {
                    completionHandler(try enc.encode(self.engine.telemetrySnapshot()))
                }
            } catch {
                let escaped = error.localizedDescription.replacingOccurrences(of: "\"", with: "'")
                completionHandler(Data("{\"ipc_encode_error\":\"\(escaped)\"}".utf8))
            }
        }
    }

    // MARK: - Packet I/O (Direct Swift Array — Zero CGO Copy)

    private func startReadingPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            let stopping = self.stoppingLock.withLock { $0 }
            guard !stopping else { return }

            autoreleasepool {
                var ipv4: [Data] = []
                var meshDNSReplies: [Data] = []
                var ipv6Rejects: [Data] = []
                ipv4.reserveCapacity(packets.count)
                for i in 0..<packets.count {
                    let proto = protocols[i].int32Value
                    if proto == AF_INET {
                        let pkt = packets[i]
                        Self.tracePrivateSYN(pkt)
                        if let dnsReply = self.goMeshBackend.resolveInternalDNS(pkt) {
                            meshDNSReplies.append(dnsReply)
                        } else {
                            ipv4.append(pkt)
                        }
                    } else if proto == AF_INET6 {
                        if let reply = self.refuser6.refuse(packets[i]) {
                            ipv6Rejects.append(reply)
                        }
                    }
                }
                if !meshDNSReplies.isEmpty {
                    self.writePacketsToFlow(meshDNSReplies)
                }
                if !ipv6Rejects.isEmpty {
                    let protos = Array(repeating: NSNumber(value: AF_INET6), count: ipv6Rejects.count)
                    self.packetFlow.writePackets(ipv6Rejects, withProtocols: protos)
                }
                if !ipv4.isEmpty {
                    let nonMesh = self.goMeshBackend.interceptOutbound(ipv4)
                    if !nonMesh.isEmpty {
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        let forward = interceptor?.interceptOutbound(nonMesh) ?? nonMesh
                        if !forward.isEmpty {
                            self.engine.pushPackets(forward)
                        }
                    }
                }
            }
            self.startReadingPackets()
        }
    }

    private func writePacketsToFlow(_ packets: [Data]) {
        let count = packets.count
        guard count > 0 else { return }
        let stopping = stoppingLock.withLock { $0 }
        guard !stopping else { return }

        autoreleasepool {
            if count <= Self.maxWriteBatch {
                let protos = count == Self.maxWriteBatch
                    ? Self.cachedIPv4Protocols
                    : Array(Self.cachedIPv4Protocols.prefix(count))
                packetFlow.writePackets(packets, withProtocols: protos)
            } else {
                var offset = 0
                while offset < count {
                    let end = min(offset + Self.maxWriteBatch, count)
                    let chunk = Array(packets[offset..<end])
                    let n = end - offset
                    let protos = n == Self.maxWriteBatch
                        ? Self.cachedIPv4Protocols
                        : Array(Self.cachedIPv4Protocols.prefix(n))
                    packetFlow.writePackets(chunk, withProtocols: protos)
                    offset = end
                }
            }
        }
    }

    // MARK: - Wi-Fi <-> 5G Network Path Transition Observer

    private func startObservingDefaultPath() {
        // 1. Primary: NWPathMonitor detects exact interface transitions (en0 <-> pdp_ip0, Wi-Fi <-> Wi-Fi, 5G IP handoff).
        nwPathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.tunnelQueue.async {
                let stopping = self.stoppingLock.withLock { $0 }
                guard !stopping else { return }
                let ifaces = path.availableInterfaces
                    .filter { $0.type != .other && $0.type != .loopback }
                    .map { "\($0.name):\($0.type)" }
                    .joined(separator: ",")
                if path.status == .satisfied {
                    self.syncTailscalePhysicalInterface(from: path)
                }
                let sig = "\(path.status)|\(path.isExpensive)|\(ifaces)"
                let prev = self.lastNWPathSig
                self.lastNWPathSig = sig
                guard !prev.isEmpty, prev != sig, path.status == .satisfied else { return }
                self.logger.info("NWPath changed (\(prev, privacy: .public) -> \(sig, privacy: .public)) -> make-before-break reconnect")
                self.engine.handleNetworkPathChange()
                self.goMeshBackend.handleNetworkPathChange()
            }
        }
        monitor.start(queue: tunnelQueue)
        nwPathMonitor = monitor

        // 2. Secondary: NEPacketTunnelProvider defaultPath KVO catches edge transitions missed by NWPathMonitor.
        pathObservation?.invalidate()
        if let cur = defaultPath {
            lastNEPathSig = "\(cur.status.rawValue)|\(cur.isExpensive)|\(cur.isConstrained)"
        }
        pathObservation = observe(\.defaultPath, options: [.new]) { [weak self] _, change in
            guard let self, let newPath = change.newValue ?? nil else { return }
            self.tunnelQueue.async {
                let stopping = self.stoppingLock.withLock { $0 }
                guard !stopping else { return }
                let sig = "\(newPath.status.rawValue)|\(newPath.isExpensive)|\(newPath.isConstrained)"
                let prev = self.lastNEPathSig
                self.lastNEPathSig = sig
                guard !prev.isEmpty, prev != sig, newPath.status == .satisfied else { return }
                self.engine.handleNetworkPathChange()
                self.goMeshBackend.handleNetworkPathChange()
            }
        }
    }

    // MARK: - Physical Egress Interface Binding for Embedded Tailscale (`tsnet`)

    private func isPhysicalInterfaceName(_ name: String) -> Bool {
        let n = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !n.isEmpty else { return false }
        for p in ["utun", "lo", "awdl", "llw", "anpi", "ipsec", "bridge", "ap"] {
            if n.hasPrefix(p) { return false }
        }
        return true
    }

    private func detectPhysicalInterface(from path: Network.NWPath? = nil) -> (name: String, index: UInt32)? {
        if let path {
            let candidates = path.availableInterfaces.filter {
                ($0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet)
                    && isPhysicalInterfaceName($0.name)
            }
            let preferred = candidates.first(where: { $0.type == .wiredEthernet })
                ?? candidates.first(where: { $0.type == .wifi })
                ?? candidates.first(where: { $0.type == .cellular })
                ?? candidates.first
            if let iface = preferred {
                let idx = if_nametoindex(iface.name)
                if idx > 0 {
                    return (iface.name, idx)
                }
            }
        }

        // Synchronous POSIX fallback for initial startup before NWPathMonitor fires.
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let first = ifaddrsPtr else { return nil }
        defer { freeifaddrs(first) }

        var ranked: [(rank: Int, name: String, index: UInt32)] = []
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let addr = cur {
            defer { cur = addr.pointee.ifa_next }
            let flags = Int32(addr.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0,
                  (flags & IFF_RUNNING) != 0,
                  (flags & IFF_LOOPBACK) == 0,
                  let namePtr = addr.pointee.ifa_name,
                  let sa = addr.pointee.ifa_addr else {
                continue
            }
            let name = String(cString: namePtr)
            guard isPhysicalInterfaceName(name) else { continue }
            let family = Int32(sa.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            if family == AF_INET {
                let sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = UInt32(bigEndian: sin.sin_addr.s_addr)
                if (ip & 0xFFFF_0000) == 0xA9FE_0000 || ip == 0 { continue }
            } else {
                var sin6 = sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee }
                let b0 = withUnsafeBytes(of: &sin6.sin6_addr) { $0[0] }
                let b1 = withUnsafeBytes(of: &sin6.sin6_addr) { $0[1] }
                if b0 == 0xFE && (b1 & 0xC0) == 0x80 { continue } // skip fe80:: link-local
            }
            let idx = if_nametoindex(name)
            guard idx > 0 else { continue }
            let rank: Int
            if name == "en0" { rank = 0 }
            else if name.hasPrefix("en") { rank = 1 }
            else if name == "pdp_ip0" { rank = 2 }
            else if name.hasPrefix("pdp_ip") { rank = 3 }
            else { rank = 4 }
            ranked.append((rank, name, idx))
        }
        if let best = ranked.sorted(by: { $0.rank < $1.rank }).first {
            return (best.name, best.index)
        }
        return nil
    }

    private func syncTailscalePhysicalInterface(from path: Network.NWPath? = nil) {
        guard let phys = detectPhysicalInterface(from: path) else { return }
        if phys.name != lastTSPhysIfName {
            lastTSPhysIfName = phys.name
            tsBackend.setDefaultInterface(name: phys.name, index: phys.index)
            engine.logExternal("tailscale: physical egress \(phys.name) (idx=\(phys.index))")
        }
    }

    // MARK: - Virtual Interface & Routing Settings

    private func buildNetworkSettings(
        config: TunnelConfig,
        serverHost: String,
        peerHosts: [String] = [],
        includeFakeIPRoute: Bool = false,
        tailscaleActive: Bool = false,
        tailscaleRoutes: [IPv4CIDR] = [],
        meshActive: Bool = false,
        meshRoutes: [String] = [],
        includeBypassCIDRs: Bool = true,
        remoteOverride: String? = nil
    ) -> NEPacketTunnelNetworkSettings {
        let parts = config.tunAddr.split(separator: "/")
        let tunIP = parts.first.map(String.init) ?? "10.9.0.42"
        let prefixLen = parts.count == 2 ? (Int(parts[1]) ?? 24) : 24
        let tunMask = prefixToSubnetMask(prefixLen)
        let tunNet = networkAddress(ip: tunIP, mask: tunMask)
        let mtu = (config.tunMTU >= 1200 && config.tunMTU <= 1500) ? config.tunMTU : 1280
        let dnsServers = config.dns.isEmpty ? ["1.1.1.1", "8.8.8.8"] : config.dns

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteOverride ?? serverHost)
        settings.mtu = NSNumber(value: mtu)

        let effectiveTSRoutes: [IPv4CIDR] = tailscaleActive
            ? (tailscaleRoutes.isEmpty ? [TailscaleRouting.cgnatCIDR] : tailscaleRoutes)
            : []

        let ipv4 = NEIPv4Settings(addresses: [tunIP], subnetMasks: [tunMask])
        var includedV4: [NEIPv4Route] = [
            NEIPv4Route.default(),
            NEIPv4Route(destinationAddress: tunNet, subnetMask: tunMask),
        ]
        if includeFakeIPRoute {
            includedV4.append(NEIPv4Route(destinationAddress: "198.18.0.0", subnetMask: "255.255.0.0"))
        }
        for tsCIDR in effectiveTSRoutes {
            includedV4.append(NEIPv4Route(destinationAddress: tsCIDR.addressString, subnetMask: tsCIDR.maskString))
        }
        // Upstream v3.5: advertise each active Mesh inside address as its own /32.
        for cidr in meshRoutes {
            let cp = cidr.split(separator: "/")
            guard cp.count == 2, let pref = Int(cp[1]), pref > 0, pref <= 32,
                  let net = ipv4HostOrder(String(cp[0])) else { continue }
            includedV4.append(NEIPv4Route(destinationAddress: ipv4String(net), subnetMask: prefixToSubnetMask(pref)))
        }
        ipv4.includedRoutes = includedV4
        TunnelTraceLog.shared.record("route-config", "ipv4 included=" + includedV4.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }.joined(separator: ","))

        // Keep loopback, LAN, link-local, and VPS endpoint outside the tunnel to prevent routing loops.
        // Subtract `tunNet/prefixLen` (e.g. 10.9.0.0/24) and any active Tailscale subnet routes cleanly
        // out of containing private blocks so iOS `NEIPv4Settings` NEVER has overlapping included & excluded routes.
        let tunNetU32 = ipv4HostOrder(tunNet) ?? 0x0A09_0000
        let privateLANs: [(UInt32, Int)] = [
            (0x7F00_0000, 8),  // 127.0.0.0/8
            (0x0A00_0000, 8),  // 10.0.0.0/8
            (0xA9FE_0000, 16), // 169.254.0.0/16
            (0xAC10_0000, 12), // 172.16.0.0/12
            (0xC0A8_0000, 16), // 192.168.0.0/16
            (0xE000_0000, 4),  // 224.0.0.0/4 multicast (linkOnly)
        ]
        var exclusionsToSubtract: [(UInt32, Int)] = [(tunNetU32, prefixLen)]
        // Carve only live Mesh /32 inside addresses out of 10/8 exclusions. The previous
        // broad 10/8 included route made iOS treat private targets inconsistently.
        for cidr in meshRoutes {
            let cp = cidr.split(separator: "/")
            guard cp.count == 2, let pref = Int(cp[1]), pref > 0, pref <= 32,
                  let net = ipv4HostOrder(String(cp[0])) else { continue }
            exclusionsToSubtract.append((net, pref))
        }
        for tsCIDR in effectiveTSRoutes {
            exclusionsToSubtract.append((tsCIDR.network, Int(tsCIDR.prefixLen)))
        }
        var excluded: [NEIPv4Route] = []
        for (lanNet, lanPrefix) in privateLANs {
            var remaining: [(UInt32, Int)] = [(lanNet, lanPrefix)]
            for (exNet, exPrefix) in exclusionsToSubtract {
                var next: [(UInt32, Int)] = []
                for (rNet, rPrefix) in remaining {
                    next.append(contentsOf: subtractCIDR(baseNet: rNet, basePrefix: rPrefix, excludeNet: exNet, excludePrefix: exPrefix))
                }
                remaining = next
                if remaining.isEmpty { break }
            }
            for (subNet, subPrefix) in remaining {
                excluded.append(NEIPv4Route(destinationAddress: ipv4String(subNet), subnetMask: prefixToSubnetMask(subPrefix)))
            }
        }
        var excludedV4Hosts = Set<String>()
        if isIPv4Literal(serverHost), excludedV4Hosts.insert(serverHost).inserted {
            excluded.append(NEIPv4Route(destinationAddress: serverHost, subnetMask: "255.255.255.255"))
        }
        for host in peerHosts {
            let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
            if isIPv4Literal(trimmed), excludedV4Hosts.insert(trimmed).inserted {
                excluded.append(NEIPv4Route(destinationAddress: trimmed, subnetMask: "255.255.255.255"))
            }
        }
        if config.isRuleMode {
            var seenExcl = Set<String>()
            for r in excluded {
                seenExcl.insert("\(r.destinationAddress)/\(r.destinationSubnetMask)")
            }
            func appendExcluded(_ dest: String, _ mask: String) {
                let key = "\(dest)/\(mask)"
                if seenExcl.insert(key).inserted {
                    excluded.append(NEIPv4Route(destinationAddress: dest, subnetMask: mask))
                }
            }
            // Always keep domestic Smart-DNS servers outside utun so DNS queries never loop.
            for dnsIP in SplitRules.domesticDNSServers {
                appendExcluded(dnsIP, "255.255.255.255")
            }
            if includeBypassCIDRs {
                // Add user-explicit direct CIDRs first so they are never dropped by route-budget caps.
                for cidr in CustomRuleEngine.shared.directCIDRs {
                    guard cidr.prefixLen >= 8 else { continue }
                    if !effectiveTSRoutes.isEmpty && effectiveTSRoutes.contains(where: { cidrsOverlap($0, cidr) }) { continue }
                    appendExcluded(cidr.addressString, cidr.maskString)
                }
                for item in CustomRuleEngine.shared.customCIDRRules where item.action == "direct" {
                    guard item.cidr.prefixLen >= 8 else { continue }
                    if !effectiveTSRoutes.isEmpty && effectiveTSRoutes.contains(where: { cidrsOverlap($0, item.cidr) }) { continue }
                    appendExcluded(item.cidr.addressString, item.cidr.maskString)
                }
                // Exclude externally imported CN CIDRs (largest prefixes first, including /19-/22)
                // up to a safe iOS route budget so raw-IP domestic UDP VoIP/RTC media (e.g. DingTalk,
                // WeChat calls, Tencent Meeting) bypass the tunnel natively without hitting OS limits.
                let maxGeoIPExcluded = 1800
                var geoAdded = 0
                let sortedCN = CustomRuleEngine.shared.geoipCNCIDRs
                    .filter { $0.prefixLen >= 8 && $0.prefixLen <= 22 }
                    .sorted { $0.prefixLen < $1.prefixLen }
                for cidr in sortedCN {
                    if geoAdded >= maxGeoIPExcluded { break }
                    if !effectiveTSRoutes.isEmpty && effectiveTSRoutes.contains(where: { cidrsOverlap($0, cidr) }) { continue }
                    let prevCount = excluded.count
                    appendExcluded(cidr.addressString, cidr.maskString)
                    if excluded.count > prevCount {
                        geoAdded += 1
                    }
                }
                engine.logExternal("tunnel: excludedRoutes=\(excluded.count) (geoipCN=\(geoAdded)/\(CustomRuleEngine.shared.geoipCNCIDRs.count), maxPrefix=22)")
            }
        }
        ipv4.excludedRoutes = excluded
        let excludedMeshRange = excluded.filter { $0.destinationAddress.hasPrefix("10.") }.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
        TunnelTraceLog.shared.record("route-config", "ipv4 excludedCount=\(excluded.count) tenDot=\(excludedMeshRange.isEmpty ? "none" : excludedMeshRange.joined(separator: ","))")
        settings.ipv4Settings = ipv4

        // Claim IPv6 default route into utun and answer with instant ICMPv6 Unreachable (<1 ms)
        // so dual-stack Wi-Fi networks with blackholed/filtered IPv6 never leak or stall Happy Eyeballs.
        // CRITICAL: exclude the server's own IPv6 literal /128 so IPv6 nodes never loop back into utun!
        let ipv6 = NEIPv6Settings(addresses: ["fd00:10:9::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        var excludedV6: [NEIPv6Route] = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "64:ff9b::", networkPrefixLength: 96),
            NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
        ]
        var excludedV6Hosts = Set<String>()
        if isIPv6Literal(serverHost), excludedV6Hosts.insert(serverHost).inserted {
            excludedV6.append(NEIPv6Route(destinationAddress: serverHost, networkPrefixLength: 128))
        }
        for host in peerHosts {
            let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
            if isIPv6Literal(trimmed), excludedV6Hosts.insert(trimmed).inserted {
                excludedV6.append(NEIPv6Route(destinationAddress: trimmed, networkPrefixLength: 128))
            }
        }
        ipv6.excludedRoutes = excludedV6
        settings.ipv6Settings = ipv6

        let activeDNS = config.isRuleMode
            ? [SplitRules.virtualDNSIP(for: config.tunAddr)]
            : dnsServers
        let dns = NEDNSSettings(servers: activeDNS)
        dns.matchDomains = [""]
        settings.dnsSettings = dns
        return settings
    }

    private func prefixToSubnetMask(_ prefix: Int) -> String {
        let p = max(0, min(32, prefix))
        let mask: UInt32 = p == 0 ? 0 : (~UInt32(0) << UInt32(32 - p))
        return "\((mask >> 24) & 0xFF).\((mask >> 16) & 0xFF).\((mask >> 8) & 0xFF).\(mask & 0xFF)"
    }

    private func networkAddress(ip: String, mask: String) -> String {
        var ipAddr = in_addr()
        var maskAddr = in_addr()
        guard ip.withCString({ inet_pton(AF_INET, $0, &ipAddr) == 1 }),
              mask.withCString({ inet_pton(AF_INET, $0, &maskAddr) == 1 }) else {
            return "10.9.0.0"
        }
        let net = UInt32(bigEndian: ipAddr.s_addr) & UInt32(bigEndian: maskAddr.s_addr)
        return "\((net >> 24) & 0xFF).\((net >> 16) & 0xFF).\((net >> 8) & 0xFF).\(net & 0xFF)"
    }

    private func isIPv4Literal(_ s: String) -> Bool {
        var addr = in_addr()
        return s.withCString { inet_pton(AF_INET, $0, &addr) == 1 }
    }

    private func isIPv6Literal(_ s: String) -> Bool {
        var addr = in6_addr()
        return s.withCString { inet_pton(AF_INET6, $0, &addr) == 1 }
    }

    private func ipv4HostOrder(_ s: String) -> UInt32? {
        var addr = in_addr()
        guard s.withCString({ inet_pton(AF_INET, $0, &addr) == 1 }) else { return nil }
        return UInt32(bigEndian: addr.s_addr)
    }

    private func ipv4String(_ v: UInt32) -> String {
        "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
    }

    private func cidrsOverlap(_ a: IPv4CIDR, _ b: IPv4CIDR) -> Bool {
        a.network <= b.end && b.network <= a.end
    }

    private func subtractCIDR(
        baseNet: UInt32,
        basePrefix: Int,
        excludeNet: UInt32,
        excludePrefix: Int
    ) -> [(net: UInt32, prefix: Int)] {
        let baseMask: UInt32 = basePrefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - basePrefix))
        let normBase = baseNet & baseMask
        if excludePrefix <= basePrefix {
            let exMask: UInt32 = excludePrefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - excludePrefix))
            if (normBase & exMask) == (excludeNet & exMask) {
                return []
            }
            return [(normBase, basePrefix)]
        }
        guard excludePrefix <= 32, (excludeNet & baseMask) == normBase else {
            return [(normBase, basePrefix)]
        }
        var out: [(UInt32, Int)] = []
        var cur = normBase
        for p in basePrefix..<excludePrefix {
            let bit: UInt32 = 1 << UInt32(31 - p)
            let exclBit = excludeNet & bit
            let sibling = cur | (exclBit == 0 ? bit : 0)
            out.append((sibling, p + 1))
            cur |= exclBit
        }
        return out
    }

    private func makeError(code: Int, message: String) -> NSError {
        NSError(domain: Self.extensionBundleID, code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }

    /// Persistent breadcrumb written at the first point where IPv4 packets leave utun,
    /// independent from the generic ring used by chatty tunnel/Tailscale logs.
    private static func tracePrivateSYN(_ pkt: Data) {
        guard pkt.count >= 40, (pkt[pkt.startIndex] >> 4) == 4 else { return }
        let base = pkt.startIndex
        guard pkt[base + 9] == 6 else { return }
        let dst0 = pkt[base + 16], dst1 = pkt[base + 17]
        guard dst0 == 10, dst1 != 9 else { return }
        let tcp = base + Int(pkt[base] & 0x0F) * 4
        guard tcp + 14 <= pkt.endIndex, (pkt[tcp + 13] & 0x02) != 0 else { return }
        let sport = (UInt16(pkt[tcp]) << 8) | UInt16(pkt[tcp + 1])
        let dport = (UInt16(pkt[tcp + 2]) << 8) | UInt16(pkt[tcp + 3])
        let txt = "SYN \(pkt[base + 12]).\(pkt[base + 13]).\(pkt[base + 14]).\(pkt[base + 15]):\(sport) -> \(dst0).\(dst1).\(pkt[base + 18]).\(pkt[base + 19]):\(dport) bytes=\(pkt.count)"
        TunnelTraceLog.shared.record("tun-rx", txt)
    }

    private func makeErrorWithLogs(code: Int, message: String) -> NSError {
        let tail = engine.logsSnapshot().logs.suffix(10)
        var full = message
        if !tail.isEmpty {
            full += "\n--- core log ---\n" + tail.joined(separator: "\n")
        }
        if full.count > 1000 {
            full = String(full.suffix(1000))
        }
        return makeError(code: code, message: full)
    }
}

/// Authenticated loopback HTTP fallback IPC server inside the Packet Tunnel extension.
/// Ensures the Main App can still read telemetry/logs/flows even when XPC `sendProviderMessage`
/// returns `nil` under certain re-signing environments.
private final class TunnelIPCServer: @unchecked Sendable {
    private let port: UInt16
    private let token: String
    private let engine: TsubasaEngine
    private let queue = DispatchQueue(label: "com.theslugger.yamabiko.ipc-http", qos: .utility)
    private var listener: NWListener?

    init(port: UInt16, token: String, engine: TsubasaEngine) {
        self.port = port
        self.token = token
        self.engine = engine
    }

    func start() {
        stop()
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { return }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: nwPort)
        do {
            let l = try NWListener(using: params)
            l.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    self.engine.logExternal("tunnel: loopback ipc ready on 127.0.0.1:\(self.port)")
                case .failed(let err):
                    self.engine.logExternal("tunnel: loopback ipc failed: \(err.localizedDescription)")
                default:
                    break
                }
            }
            l.newConnectionHandler = { [weak self] conn in
                self?.handle(conn)
            }
            l.start(queue: queue)
            listener = l
        } catch {
            engine.logExternal("tunnel: loopback ipc init error: \(error.localizedDescription)")
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        conn.receive(minimumIncompleteLength: 1, maximumLength: 8192) { [weak self] data, _, _, _ in
            guard let self, let data, let req = String(data: data, encoding: .utf8) else {
                conn.cancel()
                return
            }
            let lines = req.components(separatedBy: "\r\n")
            guard let requestLine = lines.first else {
                conn.cancel()
                return
            }
            var suppliedToken = ""
            for line in lines.dropFirst() {
                if line.isEmpty { break }
                if let colon = line.firstIndex(of: ":") {
                    let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                    if k == "x-ipc-token" {
                        suppliedToken = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        break
                    }
                }
            }
            guard !self.token.isEmpty, suppliedToken == self.token else {
                self.sendResponse(conn: conn, status: "403 Forbidden", contentType: "text/plain", body: Data("forbidden".utf8))
                return
            }
            let parts = requestLine.split(separator: " ")
            let target = parts.count >= 2 ? String(parts[1]) : "/status"
            let enc = JSONEncoder()
            do {
                if target == "/ping" {
                    self.sendResponse(conn: conn, status: "200 OK", contentType: "text/plain", body: Data("pong".utf8))
                } else if target.hasPrefix("/logs") {
                    self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.logsSnapshot()))
                } else if target.hasPrefix("/flows") {
                    self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.flowsSnapshot()))
                } else if target.hasPrefix("/names") {
                    self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.namesSnapshot()))
                } else if target.hasPrefix("/try") {
                    let comps = URLComponents(string: "http://127.0.0.1\(target)")
                    let domain = comps?.queryItems?.first(where: { $0.name == "d" })?.value ?? ""
                    self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.tryDomain(domain)))
                } else {
                    self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.telemetrySnapshot()))
                }
            } catch {
                self.sendResponse(conn: conn, status: "500 Internal Server Error", contentType: "text/plain", body: Data(error.localizedDescription.utf8))
            }
        }
    }

    private func sendResponse(conn: NWConnection, status: String, contentType: String, body: Data) {
        var header = "HTTP/1.1 \(status)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        var payload = Data(header.utf8)
        payload.append(body)
        header = ""
        conn.send(content: payload, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }
}
