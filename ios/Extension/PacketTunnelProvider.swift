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
    /// High-throughput iOS utun MTU (`4064 = 4096 - 32B` Darwin mbuf cluster sweet spot):
    /// `LocalTCPBridge` terminates TCP locally into `TsubasaStream` (which packs wire UDP within `maxWire`),
    /// giving 3.27x fewer `NEPacketTunnelFlow` XPC messages and TCP segments while `TsubasaEngine`
    /// guards non-bridged UDP/ICMP and TCP/TLS fallback at 1280B via RFC 1191 ICMP PTB & SYN MSS clamp.
    /// `GoMeshBackend` remains strictly at MTU 1280.
    private static let iosHighSpeedUtunMTU = 4064

    private static func effectiveIOSUtunMTU(for configMTU: Int) -> Int {
        if configMTU == 1280 || configMTU <= 0 {
            return iosHighSpeedUtunMTU
        }
        return max(1200, min(4096, configMTU))
    }

    /// Pre-allocated protocol arrays for lengths `0...32` -> zero Swift Array allocations on hot packet I/O.
    private static let cachedIPv4ProtocolsByLen: [[NSNumber]] = (0...maxWriteBatch).map {
        Array(repeating: NSNumber(value: AF_INET), count: $0)
    }
    private static let cachedIPv6ProtocolsByLen: [[NSNumber]] = (0...maxWriteBatch).map {
        Array(repeating: NSNumber(value: AF_INET6), count: $0)
    }

    /// Derived dynamically from the extension's signed bundle ID (`<main>.tunnel`) so any
    /// re-signed IPA works across arbitrary Bundle IDs without hardcoded identifiers.
    private static let extensionBundleID = Bundle.main.bundleIdentifier ?? "com.theslugger.yamabiko.tunnel"
    private static let mainBundleID: String = {
        if extensionBundleID.hasSuffix(".tunnel") {
            return String(extensionBundleID.dropLast(".tunnel".count))
        }
        return extensionBundleID
    }()

    /// Persistence file for domain-probe verdicts: App Group container when
    /// entitled, otherwise the extension's private Application Support.
    private static func fakeIPCacheFileURL() -> URL? {
        let fm = FileManager.default
        if let group = fm.containerURL(forSecurityApplicationGroupIdentifier: "group.\(mainBundleID)") {
            return group.appendingPathComponent("fakeip-cache.json")
        }
        return fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("fakeip-cache.json")
    }

    private static func domainProbeCacheFileURL() -> URL? {
        let fm = FileManager.default
        if let group = fm.containerURL(forSecurityApplicationGroupIdentifier: "group.\(mainBundleID)") {
            return group.appendingPathComponent("domain-probe-cache.json")
        }
        return fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("domain-probe-cache.json")
    }

    private let engine = TsubasaEngine()
    private let goMeshBackend = GoMeshBackend()
    private let refuser6 = Refuser6()
    private let tunnelQueue = DispatchQueue(label: "\(mainBundleID).packet-tunnel", qos: .userInitiated, autoreleaseFrequency: .workItem)
    private let logger = Logger(subsystem: extensionBundleID, category: "PacketTunnel")
    private let decoder = JSONDecoder()
    private var ipcServer: TunnelIPCServer?

    private let stoppingLock = OSAllocatedUnfairLock<Bool>(initialState: false)
    /// Monotonic hotSwitch identity: a newer hotSwitch (or stopTunnel)
    /// invalidates any older one still waiting on network-settings
    /// application, so it cannot start its engine over the newer node.
    /// The engine has its own session generation for stale reconnects;
    /// this guards the provider-level async settings hop.
    private let hotSwitchGenerationLock = OSAllocatedUnfairLock<UInt64>(initialState: 0)
    private let latestNWPathLock = OSAllocatedUnfairLock<Network.NWPath?>(initialState: nil)
    private let dnsInterceptorLock = OSAllocatedUnfairLock<PacketDNSInterceptor?>(initialState: nil)
    private let udpRelayLock = OSAllocatedUnfairLock<DirectUDPRelay?>(initialState: nil)
    private var pathObservation: NSKeyValueObservation?
    private var nwPathMonitor: NWPathMonitor?
    private var memoryPressureSource: DispatchSourceMemoryPressure?
    private var pressureResetItem: DispatchWorkItem?
    private var lastNWPathSig: String = ""
    private var lastNEPathSig: String = ""
    /// Coalesced path-change action (PathChangePolicy A debounce): both
    /// NWPathMonitor and NE defaultPath KVO funnel into this one item.
    private var pendingPathChangeItem: DispatchWorkItem?
    private var meshRoutes: [String] = []
    private var activeSettingsConfig: TunnelConfig?
    private var activeSettingsServerHost: String = ""
    private var activeSettingsPeerHosts: [String] = []
    private var activeSettingsIncludeFakeIP = false
    private var activeSettingsIncludeBypass = true
    private var configuredFakeIPEnabled = false
    /// Currently applied rules/MitM payloads, so a hotSwitch that
    /// replaces them can roll back if the engine start fails
    /// (audit P0-12). `activeMitMConfig` is the CA-resolved config
    /// actually handed to the engine.
    private var activeCustomPayload: CustomRulePayload?
    private var activeMitMConfig: MitMConfig?
    /// Shared by XPC and loopback transports: duplicate side-effect
    /// requests (channel fallback) execute once (audit P0-13).
    private let ipcIdempotency = TunnelIPCIdempotencyStore()
    private var lastMeshInviteURL = ""
    private var lastMeshDeviceName = "iphone"
    private var meshSettingsRefreshItem: DispatchWorkItem?

    /// (Re)builds the rule-mode UDP direct relay for `config`. Domestic
    /// (GEOIP-CN) UDP that reaches utun — segments outside the bounded
    /// excludedRoutes subset — is relayed over the physical interface
    /// instead of riding the proxy tunnel; unknown UDP follows the
    /// `udpUnknownDirectPreferred` toggle. Global/direct/standalone/mesh-
    /// exit tunnels keep their existing UDP paths untouched.
    private func rebuildUDPDirectRelay(config: TunnelConfig) {
        let old = udpRelayLock.withLock { cur -> DirectUDPRelay? in
            let prev = cur
            cur = nil
            return prev
        }
        old?.stop()
        guard config.isRuleMode, config.standaloneProxy == nil, config.meshExitSpec.isEmpty else {
            return
        }
        let relay = DirectUDPRelay(
            classifier: .live(unknownDirectPreferred: config.udpUnknownDirectPreferred),
            bindSocket: { [weak self] fd in
                guard let self else { return }
                let livePath = self.latestNWPathLock.withLock { $0 }
                guard let ifIndex = self.detectPhysicalInterface(from: livePath)?.index else { return }
                var idx = ifIndex
                _ = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
            },
            deliverToTUN: { [weak self] pkts in
                self?.writePacketsToFlow(pkts)
            },
            logger: { [weak self] msg in
                self?.engine.logExternal(msg)
            }
        )
        udpRelayLock.withLock { $0 = relay }
        engine.logExternal("udp-flow: direct relay on (unknownDirectPreferred=\(config.udpUnknownDirectPreferred) geoipCN=\(CustomRuleEngine.shared.geoipCNCount))")
    }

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

        let endpoint: ServerEndpoint?
        if config.standaloneProxy != nil || config.isDirectMode {
            endpoint = ServerEndpoint.parse(config.server)
        } else {
            guard let parsed = ServerEndpoint.parse(config.server) else {
                completionHandler(makeError(code: 1003, message: "服务器地址格式无效"))
                return
            }
            endpoint = parsed
        }
        let resolvedServerHost = endpoint?.host ?? config.standaloneProxy?.host ?? "10.9.0.1"

        // Load externally imported rules strictly (no built-in domain lists;
        // the China IP table alone falls back to the built-in table when the
        // imported one is empty — see the WARNING below).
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
        configuredFakeIPEnabled = customPayload.fakeIPEnabled
        activeCustomPayload = customPayload
        // Domain-probe verdicts persist in the App Group container when the
        // entitlement exists, else this extension's private container (the
        // extension cannot write providerConfiguration back; an optional
        // `domain_probe_cache` seed from the app is merged when present).
        let probeSeed = (proto.providerConfiguration?["domain_probe_cache"] as? String)
            .flatMap { $0.data(using: .utf8) }
        // Verdicts are keyed by probe endpoint: switching DNS preset while
        // disconnected must not inherit the old preset's sorting.
        DomainProbeStore.shared.configure(
            fileURL: Self.domainProbeCacheFileURL(),
            seedData: probeSeed,
            probeKey: config.dnsSettings.effectiveResolved.probeKey
        )
        DomainProber.shared.invalidateInFlight()
        let isStandalone = (config.standaloneProxy != nil)
        let needsMeshExit = !config.meshExitSpec.isEmpty || CustomRuleEngine.shared.hasLaneRules
        let useFakeIP = isStandalone || needsMeshExit || ((config.isRuleMode || config.isDirectMode) && configuredFakeIPEnabled)
        FakeIPPool.shared.configurePersistence(fileURL: Self.fakeIPCacheFileURL())
        FakeIPPool.shared.configure(enabled: useFakeIP, filterPatterns: customPayload.fakeIPFilter)
        engine.logExternal("rules: custom=\(CustomRuleEngine.shared.rulesCount) directCIDRs=\(CustomRuleEngine.shared.directCIDRs.count) geoipCN=\(CustomRuleEngine.shared.geoipCNCount) geosite=\(CustomRuleEngine.shared.geositeCategoryCount)cat/\(CustomRuleEngine.shared.geositeEntryCount) fakeip=\(useFakeIP) mode=\(config.routingPolicy)")
        if CustomRuleEngine.shared.geoipCNIsBuiltinFallback {
            engine.logExternal("WARNING rules: imported geoipCN table empty/invalid, using built-in China CIDR fallback geoipCN=\(CustomRuleEngine.shared.geoipCNCount) (domestic direct/probe still active; re-import rules to refresh the table)")
        }
        if config.isRuleMode || config.isDirectMode || isStandalone || needsMeshExit {
            let directDialer: DirectTCPDialer = { (addr: String) -> any TCPStreamEndpoint in
                DirectTCPEndpoint(addr: addr)
            }
            engine.setDirectDialer(directDialer, enforceCustomRules: true, defaultDirect: config.isDirectMode && !isStandalone && !needsMeshExit)
        } else {
            engine.setDirectDialer(nil, enforceCustomRules: false, defaultDirect: false)
        }

        // Load selective HTTPS MitM, URL/Body rewrites & JS scripts (prefer zlib-compressed `mitm_config_z`).
        var decodedMitM: MitMConfig?
        if let mitmZ = proto.providerConfiguration?["mitm_config_z"] as? String,
           let mitmCfg = MitMConfig.decodeCompressed(mitmZ) {
            decodedMitM = mitmCfg
        } else if let mitmJSON = proto.providerConfiguration?["mitm_config"] as? String,
                  let mitmData = mitmJSON.data(using: .utf8),
                  let mitmCfg = try? decoder.decode(MitMConfig.self, from: mitmData) {
            decodedMitM = mitmCfg
        }
        if let decodedMitM {
            // The CA private key normally lives in the shared Keychain group
            // and is not embedded in providerConfiguration; fetch and verify
            // it here. On failure only HTTPS decryption is disabled (rewrites
            // and the tunnel keep working) — never fail tunnel startup.
            let (mitmCfg, keyResolved) = decodedMitM.resolvingCAKey(
                sharedStore: decodedMitM.expectsKeychainCAKey ? MitMCAKeychain.sharedStore() : nil
            )
            if decodedMitM.expectsKeychainCAKey && !keyResolved {
                engine.logExternal("mitm: CA key unavailable from shared keychain, HTTPS decryption disabled")
            }
            activeMitMConfig = mitmCfg
            engine.setMitMConfig(mitmCfg)
            engine.logExternal("mitm: hostnames=\(mitmCfg.hostnames.count) rewrites=\(mitmCfg.rewrites.count) body=\(mitmCfg.bodyRewrites.count) scripts=\(mitmCfg.scripts.count)")
        } else {
            activeMitMConfig = nil
            engine.setMitMConfig(nil)
        }
        FlowTracker.shared.reset()
        stoppingLock.withLock { $0 = false }

        let peerHosts = (proto.providerConfiguration?["peer_hosts"] as? [String]) ?? []
        let meshInviteURL = (proto.providerConfiguration?["mesh_invite_url"] as? String) ?? ""
        let meshDeviceName = (proto.providerConfiguration?["mesh_device_name"] as? String) ?? "iphone"
        let meshEnabledCfg = (proto.providerConfiguration?["mesh_enabled"] as? Bool) ?? true
        lastMeshInviteURL = meshInviteURL
        lastMeshDeviceName = meshDeviceName
        let ipcToken = (proto.providerConfiguration?["ipc_token"] as? String) ?? ""
        ipcServer?.stop()
        if !ipcToken.isEmpty {
            let srv = TunnelIPCServer(
                port: 19876,
                token: ipcToken,
                engine: engine,
                idempotency: ipcIdempotency,
                onMeshReconnect: { [weak self] in
                    self?.goMeshBackend.reconnectNow()
                },
                onHotSwitch: { [weak self] json, done in
                    guard let self else {
                        done(.failure(NSError(domain: "Yamabiko", code: -1, userInfo: [NSLocalizedDescriptionKey: "provider deallocated"])))
                        return
                    }
                    self.hotSwitchTunnel(configJSON: json, completion: done)
                }
            )
            srv.start()
            ipcServer = srv
        } else {
            ipcServer = nil
        }

        let initialPhysIf = probeInitialPhysicalInterfaceName()
        engine.setOutboundInterface(name: initialPhysIf)

        // Pre-resolve NAT64 synthesized IPv6 literals BEFORE utun starts so IPv6-only cellular
        // carrier PREF64 addresses are excluded from ipv6.includedRoutes (::/0).
        var engineConfig = config
        engineConfig.tunMTU = Self.effectiveIOSUtunMTU(for: config.tunMTU)
        var nat64ExcludedV6: [String] = []
        if let ep = endpoint, isIPv4Literal(ep.host) {
            let (v4s, nat64V6s) = resolveEndpointLiterals(ep.host)
            nat64ExcludedV6.append(contentsOf: nat64V6s)
            if v4s.isEmpty, let nat64 = nat64V6s.first {
                engineConfig.server = formatHostPort(nat64, port: ep.port)
            }
        }
        var activePeerHosts = peerHosts
        for host in peerHosts {
            let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
            if isIPv4Literal(trimmed) {
                let (_, nat64V6s) = resolveEndpointLiterals(trimmed)
                nat64ExcludedV6.append(contentsOf: nat64V6s)
            }
        }
        activePeerHosts.append(contentsOf: nat64ExcludedV6)

        engine.logExternal("tunnel: startTunnel server=\(config.server) physIf=\(initialPhysIf ?? "auto") tun=\(config.tunAddr) mtu=\(engineConfig.tunMTU) mode=\(config.routingPolicy)")
        logger.info("startTunnel server=\(config.server, privacy: .private) physIf=\(initialPhysIf ?? "auto", privacy: .public) tun=\(config.tunAddr, privacy: .public) mtu=\(engineConfig.tunMTU) policy=\(config.routingPolicy, privacy: .public)")

        tunnelQueue.async { [weak self] in
            guard let self else { return }
            let prevInt = self.dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
                let old = cur
                cur = nil
                return old
            }
            prevInt?.stop()

            // Use selective FakeIP (MitM/rewrite/module hostnames only) so non-MitM domestic
            // domains receive real IPs and bypass utun via excludedRoutes (or native routes in Direct mode).
            // Standalone SOCKS5/HTTP & Mesh exit modes require full FakeIP so TCP flows carry target hostnames.
            let useSelectiveFastPath = !isStandalone && !needsMeshExit && useFakeIP
            self.engine.logExternal("dns: preset=\(config.dnsSettings.preset.rawValue) probe=\(config.dnsSettings.effectiveResolved.probeEndpoint.urlString) domesticUDP=\(config.dnsSettings.effectiveResolved.domesticUDPServers.joined(separator: ",")) strict=\(config.strictPrivacyDNS) directIPv6=\(config.directIPv6BypassEnabled) fakeip=\(useFakeIP) selectiveMitMOnly=\(useSelectiveFastPath) directMode=\(config.isDirectMode) standalone=\(isStandalone) meshExit=\(config.meshExitSpec)")
            if config.isRuleMode || config.isDirectMode || isStandalone || needsMeshExit {
                let vdns = SplitRules.virtualDNSIP(for: config.tunAddr)
                let remoteDNS = config.dns.first ?? "1.1.1.1"
                let dnsResolved = config.dnsSettings.effectiveResolved
                let interceptor = PacketDNSInterceptor(
                    virtualDNS: vdns,
                    remoteDNS: remoteDNS,
                    domesticDNS: dnsResolved.domesticUDPServers,
                    probeEndpoint: dnsResolved.probeEndpoint,
                    domainProbeEnabled: config.isRuleMode,
                    strictPrivacyDNS: (config.isDirectMode && !isStandalone && !needsMeshExit) ? false : config.strictPrivacyDNS,
                    suppressHTTPSSVCB: true,
                    fakeIPEnabled: useFakeIP,
                    selectiveFakeIPForFastPath: useSelectiveFastPath,
                    directModeOnly: config.isDirectMode && !isStandalone && !needsMeshExit,
                    directIPv6Enabled: config.directIPv6BypassEnabled,
                    bypassDomains: [resolvedServerHost] + activePeerHosts,
                    shouldFakeIPForMitM: { [weak self] (host: String) -> Bool in
                        self?.engine.shouldFakeIPForMitM(host: host) ?? false
                    },
                    bindDomesticSocket: { [weak self] (fd: Int32) in
                        guard let self else { return }
                        let livePath = self.latestNWPathLock.withLock { $0 }
                        guard let ifIndex = self.detectPhysicalInterface(from: livePath)?.index else { return }
                        var idx = ifIndex
                        _ = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                    },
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

            self.rebuildUDPDirectRelay(config: config)
            self.engine.setMeshExitOpener { [weak self] addr in
                guard let self else { throw StreamError.closed }
                return try self.goMeshBackend.openExitStream(addr: addr)
            }
            self.engine.setMeshLaneOpener { [weak self] spec, addr in
                guard let self else { throw StreamError.closed }
                return try self.goMeshBackend.openLaneStream(spec: spec, addr: addr)
            }
            if needsMeshExit && !self.goMeshBackend.isStarted && !self.lastMeshInviteURL.isEmpty {
                let tunIP = config.tunAddr.split(separator: "/").first.map(String.init) ?? "10.9.0.42"
                self.goMeshBackend.start(
                    inviteURL: self.lastMeshInviteURL,
                    deviceName: self.lastMeshDeviceName,
                    tunIP: tunIP,
                    mtu: 1280,
                    bindInterfaceIndex: { [weak self] in
                        guard let self else { return nil }
                        let livePath = self.latestNWPathLock.withLock { $0 }
                        return self.detectPhysicalInterface(from: livePath)?.index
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
            }
            self.goMeshBackend.setExit(engineConfig.meshExitSpec)
            self.goMeshBackend.setLanes(
                CustomRuleEngine.shared.laneExitSpecs,
                entryName: engineConfig.meshEntryName
            )

            do {
                try self.engine.start(config: engineConfig) { [weak self] packets in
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
            let meshActive = (meshEnabledCfg || needsMeshExit) && !meshInviteURL.isEmpty
            self.engine.setMeshStatusProvider { [weak self] in
                guard let self else { return ("", []) }
                let info = self.goMeshBackend.telemetryInfo()
                return (info.status, info.peers)
            }
            if meshActive && !self.goMeshBackend.isStarted {
                let tunIP = config.tunAddr.split(separator: "/").first.map(String.init) ?? "10.9.0.42"
                // Keep GoMeshBackend strictly at MTU 1280 (independent from high-speed 4064B utun).
                self.goMeshBackend.start(
                    inviteURL: meshInviteURL,
                    deviceName: meshDeviceName,
                    tunIP: tunIP,
                    mtu: 1280,
                    bindInterfaceIndex: { [weak self] in
                        guard let self else { return nil }
                        let livePath = self.latestNWPathLock.withLock { $0 }
                        return self.detectPhysicalInterface(from: livePath)?.index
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
                config: engineConfig,
                serverHost: resolvedServerHost,
                peerHosts: activePeerHosts,
                includeFakeIPRoute: useFakeIP,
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
                self.startObservingMemoryPressure()
                self.startObservingDefaultPath()
                self.startReadingPackets()
                completionHandler(nil)
            }
        }
    }

    /// Seamlessly switches the active node / exit / routing policy inside the running
    /// `PacketTunnelProvider` without tearing down `utun` or `GoMeshBackend`.
    private func hotSwitchTunnel(
        configJSON: String,
        completion: @escaping (Result<TelemetrySnapshot, Error>) -> Void
    ) {
        guard let data = configJSON.data(using: .utf8),
              let decoded = HotSwitchEnvelope.decode(from: data) else {
            completion(.failure(makeError(code: 2001, message: "无效的热切换配置")))
            return
        }
        let newConfig = decoded.config
        // Audit P0-12: an envelope is authoritative for rules/MitM
        // (nil = clear). Decode both payloads up front; any failure
        // aborts the switch with the old config still running —
        // never a partial apply reported as success. A legacy plain
        // TunnelConfig keeps the old rules/MitM and cannot claim
        // they were applied.
        var envelopePayload: CustomRulePayload?
        var envelopeMitM: MitMConfig?
        if let envelope = decoded.envelope {
            if let rulesZ = envelope.customRulesZ {
                guard let payload = CustomRulePayload.decodeCompressed(rulesZ) else {
                    completion(.failure(makeError(code: 2006, message: "热切换规则数据无效，未应用")))
                    return
                }
                envelopePayload = payload
            } else {
                envelopePayload = CustomRulePayload()
            }
            if let mitmZ = envelope.mitmConfigZ {
                guard let mitm = MitMConfig.decodeCompressed(mitmZ) else {
                    completion(.failure(makeError(code: 2007, message: "热切换 MitM 数据无效，未应用")))
                    return
                }
                envelopeMitM = mitm
            }
        }
        let envelopeApplied = decoded.envelope != nil
        let endpoint: ServerEndpoint?
        if newConfig.standaloneProxy != nil || newConfig.isDirectMode {
            endpoint = ServerEndpoint.parse(newConfig.server)
        } else {
            guard let parsed = ServerEndpoint.parse(newConfig.server) else {
                completion(.failure(makeError(code: 2002, message: "目标节点地址无效")))
                return
            }
            endpoint = parsed
        }
        let newHost = endpoint?.host ?? newConfig.standaloneProxy?.host ?? "10.9.0.1"
        let hotSwitchGen = hotSwitchGenerationLock.withLock { gen -> UInt64 in
            gen &+= 1
            return gen
        }

        tunnelQueue.async { [weak self] in
            guard let self, !self.stoppingLock.withLock({ $0 }) else {
                completion(.failure(NSError(domain: Self.extensionBundleID, code: 2003, userInfo: [NSLocalizedDescriptionKey: "隧道正在关闭"])))
                return
            }
            guard self.hotSwitchGenerationLock.withLock({ $0 }) == hotSwitchGen else {
                self.engine.logExternal("tunnel: hotSwitch to \(newConfig.name) superseded by a newer hotSwitch, discarded")
                completion(.failure(NSError(domain: Self.extensionBundleID, code: 2004, userInfo: [NSLocalizedDescriptionKey: "热切换已被更新的请求取代"])))
                return
            }

            let prevConfig = self.activeSettingsConfig
            let prevHost = self.activeSettingsServerHost
            var engineConfig = newConfig
            engineConfig.tunMTU = Self.effectiveIOSUtunMTU(for: newConfig.tunMTU)
            var updatedPeers = self.activeSettingsPeerHosts
            var needSettingsUpdate = false
            if prevConfig?.routingPolicy != newConfig.routingPolicy || prevConfig?.tunAddr != newConfig.tunAddr {
                needSettingsUpdate = true
            }
            // DNS preset / strict-privacy changes rebuild the interceptor
            // below; the settings update refreshes excludedRoutes for the
            // new bootstrap + domestic UDP IPs.
            if prevConfig?.dnsSettings != newConfig.dnsSettings
                || prevConfig?.strictPrivacyDNS != newConfig.strictPrivacyDNS
                || prevConfig?.directIPv6Enabled != newConfig.directIPv6Enabled {
                needSettingsUpdate = true
            }
            if prevConfig?.dnsSettings.effectiveResolved.probeKey
                != newConfig.dnsSettings.effectiveResolved.probeKey {
                // New probe vantage point: old verdicts (and probes still
                // in flight against the old endpoint) are invalid.
                DomainProbeStore.shared.clearAll()
                DomainProber.shared.invalidateInFlight()
                self.engine.logExternal("dns: probe endpoint changed -> \(newConfig.dnsSettings.effectiveResolved.probeEndpoint.urlString), verdict cache cleared")
            }
            if updatedPeers.count > 128 { updatedPeers = Array(updatedPeers.suffix(128)) }
            if !newHost.isEmpty && newHost != prevHost && !updatedPeers.contains(newHost) {
                updatedPeers.append(newHost)
                needSettingsUpdate = true
            }
            if let ep = endpoint, self.isIPv4Literal(ep.host) {
                let (v4s, nat64V6s) = self.resolveEndpointLiterals(ep.host)
                for ip6 in nat64V6s where !updatedPeers.contains(ip6) {
                    updatedPeers.append(ip6)
                    needSettingsUpdate = true
                }
                if v4s.isEmpty, let nat64 = nat64V6s.first {
                    engineConfig.server = self.formatHostPort(nat64, port: ep.port)
                }
            }

            // Audit P0-12: apply envelope rules/MitM before any
            // lane/FakeIP/direct-dialer decision reads them. Prev
            // state is kept for rollback if the engine start fails.
            let prevPayload = self.activeCustomPayload
            let prevMitM = self.activeMitMConfig
            let prevFakeIPEnabled = self.configuredFakeIPEnabled
            var appliedMitM: MitMConfig?
            if envelopeApplied, let payload = envelopePayload {
                CustomRuleEngine.shared.apply(payload: payload)
                self.configuredFakeIPEnabled = payload.fakeIPEnabled
                if let decodedMitM = envelopeMitM {
                    let (mitmCfg, keyResolved) = decodedMitM.resolvingCAKey(
                        sharedStore: decodedMitM.expectsKeychainCAKey ? MitMCAKeychain.sharedStore() : nil
                    )
                    if decodedMitM.expectsKeychainCAKey && !keyResolved {
                        self.engine.logExternal("mitm: CA key unavailable from shared keychain, HTTPS decryption disabled")
                    }
                    appliedMitM = mitmCfg
                }
                self.engine.setMitMConfig(appliedMitM)
                self.engine.logExternal("tunnel: hotSwitch rules=\(CustomRuleEngine.shared.rulesCount) geosite=\(CustomRuleEngine.shared.geositeCategoryCount)cat mitm=\(appliedMitM != nil) fakeipConfigured=\(payload.fakeIPEnabled)")
            }
            let rollbackRulesMitM: () -> Void = { [weak self] in
                guard let self, envelopeApplied else { return }
                if let prevPayload {
                    CustomRuleEngine.shared.apply(payload: prevPayload)
                } else {
                    CustomRuleEngine.shared.reset()
                }
                self.configuredFakeIPEnabled = prevFakeIPEnabled
                self.activeCustomPayload = prevPayload
                self.activeMitMConfig = prevMitM
                self.engine.setMitMConfig(prevMitM)
                let prevUseFakeIP = (prevConfig?.standaloneProxy != nil)
                    || !(prevConfig?.meshExitSpec.isEmpty ?? true)
                    || CustomRuleEngine.shared.hasLaneRules
                    || (((prevConfig?.isRuleMode ?? false) || (prevConfig?.isDirectMode ?? false)) && prevFakeIPEnabled)
                FakeIPPool.shared.configure(enabled: prevUseFakeIP,
                                            filterPatterns: prevPayload?.fakeIPFilter ?? [])
                self.engine.logExternal("tunnel: hotSwitch rules/MitM rolled back")
            }

            let isStandalone = (newConfig.standaloneProxy != nil)
            let needsMeshExit = !newConfig.meshExitSpec.isEmpty || CustomRuleEngine.shared.hasLaneRules
            if newConfig.isRuleMode || newConfig.isDirectMode || isStandalone || needsMeshExit {
                let directDialer: DirectTCPDialer = { (addr: String) -> any TCPStreamEndpoint in
                    DirectTCPEndpoint(addr: addr)
                }
                self.engine.setDirectDialer(directDialer, enforceCustomRules: true, defaultDirect: newConfig.isDirectMode && !isStandalone && !needsMeshExit)
            } else {
                self.engine.setDirectDialer(nil, enforceCustomRules: false, defaultDirect: false)
            }

            let useFakeIP = isStandalone || needsMeshExit || ((newConfig.isRuleMode || newConfig.isDirectMode) && self.configuredFakeIPEnabled)
            let useSelectiveFastPath = !isStandalone && !needsMeshExit && useFakeIP
            if envelopeApplied, let payload = envelopePayload {
                FakeIPPool.shared.configure(enabled: useFakeIP, filterPatterns: payload.fakeIPFilter)
            }
            if prevConfig?.standaloneProxy != newConfig.standaloneProxy || prevConfig?.meshExitSpec != newConfig.meshExitSpec || self.activeSettingsIncludeFakeIP != useFakeIP {
                needSettingsUpdate = true
            }
            let prevInt = self.dnsInterceptorLock.withLock { cur -> PacketDNSInterceptor? in
                let old = cur
                cur = nil
                return old
            }
            prevInt?.stop()
            if newConfig.isRuleMode || newConfig.isDirectMode || isStandalone || needsMeshExit {
                let vdns = SplitRules.virtualDNSIP(for: newConfig.tunAddr)
                let remoteDNS = newConfig.dns.first ?? "1.1.1.1"
                let dnsResolved = newConfig.dnsSettings.effectiveResolved
                let interceptor = PacketDNSInterceptor(
                    virtualDNS: vdns,
                    remoteDNS: remoteDNS,
                    domesticDNS: dnsResolved.domesticUDPServers,
                    probeEndpoint: dnsResolved.probeEndpoint,
                    domainProbeEnabled: newConfig.isRuleMode,
                    strictPrivacyDNS: (newConfig.isDirectMode && !isStandalone && !needsMeshExit) ? false : newConfig.strictPrivacyDNS,
                    suppressHTTPSSVCB: true,
                    fakeIPEnabled: useFakeIP,
                    selectiveFakeIPForFastPath: useSelectiveFastPath,
                    directModeOnly: newConfig.isDirectMode && !isStandalone && !needsMeshExit,
                    directIPv6Enabled: newConfig.directIPv6BypassEnabled,
                    bypassDomains: [newHost] + updatedPeers,
                    shouldFakeIPForMitM: { [weak self] (host: String) -> Bool in
                        self?.engine.shouldFakeIPForMitM(host: host) ?? false
                    },
                    bindDomesticSocket: { [weak self] (fd: Int32) in
                        guard let self else { return }
                        let livePath = self.latestNWPathLock.withLock { $0 }
                        guard let ifIndex = self.detectPhysicalInterface(from: livePath)?.index else { return }
                        var idx = ifIndex
                        _ = setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &idx, socklen_t(MemoryLayout<UInt32>.size))
                    },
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

            self.engine.setMeshExitOpener { [weak self] addr in
                guard let self else { throw StreamError.closed }
                return try self.goMeshBackend.openExitStream(addr: addr)
            }
            self.engine.setMeshLaneOpener { [weak self] spec, addr in
                guard let self else { throw StreamError.closed }
                return try self.goMeshBackend.openLaneStream(spec: spec, addr: addr)
            }
            if needsMeshExit && !self.goMeshBackend.isStarted && !self.lastMeshInviteURL.isEmpty {
                let tunIP = newConfig.tunAddr.split(separator: "/").first.map(String.init) ?? "10.9.0.42"
                self.goMeshBackend.start(
                    inviteURL: self.lastMeshInviteURL,
                    deviceName: self.lastMeshDeviceName,
                    tunIP: tunIP,
                    mtu: 1280,
                    bindInterfaceIndex: { [weak self] in
                        guard let self else { return nil }
                        let livePath = self.latestNWPathLock.withLock { $0 }
                        return self.detectPhysicalInterface(from: livePath)?.index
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
            }
            self.goMeshBackend.setExit(engineConfig.meshExitSpec)
            self.goMeshBackend.setLanes(
                CustomRuleEngine.shared.laneExitSpecs,
                entryName: engineConfig.meshEntryName
            )

            let startEngine: () -> Void = { [weak self] in
                guard let self else { return }
                guard self.hotSwitchGenerationLock.withLock({ $0 }) == hotSwitchGen,
                      !self.stoppingLock.withLock({ $0 }) else {
                    self.engine.logExternal("tunnel: hotSwitch to \(newConfig.name) superseded before engine start, discarded")
                    completion(.failure(NSError(domain: Self.extensionBundleID, code: 2004, userInfo: [NSLocalizedDescriptionKey: "热切换已被更新的请求取代"])))
                    return
                }
                self.engine.logExternal("tunnel: hotSwitch -> \(newConfig.name) (\(newConfig.server)) mode=\(newConfig.routingPolicy) exit=\(newConfig.meshExitSpec.isEmpty ? (newConfig.chainedProxy != nil ? "chained" : (newConfig.standaloneProxy != nil ? "proxy" : "direct")) : newConfig.meshExitSpec)")
                do {
                    try self.engine.start(config: engineConfig) { [weak self] packets in
                        guard let self else { return }
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        let delivered = interceptor?.interceptInbound(packets) ?? packets
                        self.writePacketsToFlow(delivered)
                    }
                } catch {
                    self.engine.logExternal("tunnel: hotSwitch failed: \(error.localizedDescription)")
                    // Roll back to previous healthy config instead of
                    // leaving a dead session (engine.start stop()ed it).
                    if let prevConfig, prevConfig.server != engineConfig.server {
                        rollbackRulesMitM()
                        do {
                            try self.engine.start(config: prevConfig) { [weak self] packets in
                                guard let self else { return }
                                let interceptor = self.dnsInterceptorLock.withLock { $0 }
                                let delivered = interceptor?.interceptInbound(packets) ?? packets
                                self.writePacketsToFlow(delivered)
                            }
                            self.activeSettingsConfig = prevConfig
                            self.activeSettingsServerHost = prevHost
                            self.engine.logExternal("tunnel: hotSwitch rolled-back to \(prevConfig.name)")
                            completion(.failure(NSError(domain: Self.extensionBundleID, code: 2005, userInfo: [NSLocalizedDescriptionKey: "hotSwitch rolled-back to \(prevConfig.name): \(error.localizedDescription)"])))
                            return
                        } catch {
                            self.engine.logExternal("tunnel: hotSwitch rollback failed: \(error.localizedDescription)")
                        }
                    }
                    if !(prevConfig != nil && prevConfig!.server != engineConfig.server) {
                        rollbackRulesMitM()
                    }
                    completion(.failure(error))
                    return
                }
                if envelopeApplied {
                    self.activeCustomPayload = envelopePayload
                    self.activeMitMConfig = appliedMitM
                }
                self.activeSettingsConfig = engineConfig
                self.activeSettingsServerHost = newHost
                self.activeSettingsPeerHosts = updatedPeers
                var snap = self.engine.telemetrySnapshot()
                snap.hotSwitchApplied = envelopeApplied
                completion(.success(snap))
            }

            if needSettingsUpdate {
                self.applyNetworkSettings(
                    config: engineConfig,
                    serverHost: newHost,
                    peerHosts: updatedPeers,
                    includeFakeIPRoute: useFakeIP,
                    meshActive: !self.meshRoutes.isEmpty,
                    meshRoutes: self.meshRoutes,
                    includeBypassCIDRs: newConfig.isRuleMode,
                    remoteOverride: nil
                ) { [weak self] err in
                    guard let self else { return }
                    if let err {
                        // Settings failed: old routes still installed;
                        // starting the new engine would mismatch them.
                        self.engine.logExternal("tunnel: hotSwitch route update failed, rolled back: \(err.localizedDescription)")
                        self.tunnelQueue.async {
                            rollbackRulesMitM()
                            completion(.failure(err))
                        }
                        return
                    }
                    self.tunnelQueue.async {
                        startEngine()
                    }
                }
            } else {
                startEngine()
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
        activeSettingsIncludeBypass = includeBypassCIDRs
        let settings = buildNetworkSettings(
            config: config,
            serverHost: serverHost,
            peerHosts: peerHosts,
            includeFakeIPRoute: includeFakeIPRoute,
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
        // Extension does not link YamabikoShared; keep this mapping in
        // sync with DisconnectClassifier.stopReasonName there.
        let reasonName: String
        switch reason {
        case .none: reasonName = "none"
        case .userInitiated: reasonName = "userInitiated"
        case .providerFailed: reasonName = "providerFailed"
        case .noNetworkAvailable: reasonName = "noNetworkAvailable"
        case .unrecoverableNetworkChange: reasonName = "unrecoverableNetworkChange"
        case .providerDisabled: reasonName = "providerDisabled"
        case .authenticationCanceled: reasonName = "authenticationCanceled"
        case .configurationFailed: reasonName = "configurationFailed"
        case .idleTimeout: reasonName = "idleTimeout"
        case .configurationDisabled: reasonName = "configurationDisabled"
        case .configurationRemoved: reasonName = "configurationRemoved"
        case .superceded: reasonName = "superceded"
        case .userLogout: reasonName = "userLogout"
        case .userSwitch: reasonName = "userSwitch"
        case .connectionFailed: reasonName = "connectionFailed"
        case .sleep: reasonName = "sleep"
        // .appUpdate (raw 16) may not exist in older SDKs; @unknown default covers it.
        @unknown default: reasonName = "unknown(\(reason.rawValue))"
        }
        let kind = (reason == .userInitiated || reason == .superceded) ? "manual/planned" : "passive"
        logger.info("stopTunnel reason=\(reason.rawValue) (\(reasonName))")
        engine.logExternal("tunnel: stopTunnel reason=\(reason.rawValue) (\(reasonName)) kind=\(kind)")
        stoppingLock.withLock { $0 = true }
        hotSwitchGenerationLock.withLock { $0 &+= 1 }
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
        udpRelayLock.withLock { cur -> DirectUDPRelay? in let old = cur; cur = nil; return old }?.stop()
        DomainProbeStore.shared.flush()
        goMeshBackend.stop()
        engine.setDomesticDNSResolver(nil)
        pathObservation?.invalidate()
        pathObservation = nil
        nwPathMonitor?.cancel()
        nwPathMonitor = nil
        pendingPathChangeItem?.cancel()
        pendingPathChangeItem = nil
        memoryPressureSource?.cancel()
        memoryPressureSource = nil
        latestNWPathLock.withLock { $0 = nil }
        lastNWPathSig = ""
        lastNEPathSig = ""

        let doneLock = OSAllocatedUnfairLock<Bool>(initialState: false)
        let finish: @Sendable () -> Void = {
            let first = doneLock.withLock { d -> Bool in
                if d { return false }
                d = true
                return true
            }
            if first { completionHandler() }
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5) { finish() }
        tunnelQueue.async { [weak self] in
            self?.engine.setOutboundInterface(name: nil)
            self?.engine.stop()
            finish()
        }
    }

    public override func sleep(completionHandler: @escaping () -> Void) {
        engine.logExternal("tunnel: sleep (device sleeping, session may be interrupted by system)")
        let doneLock = OSAllocatedUnfairLock<Bool>(initialState: false)
        let finish: @Sendable () -> Void = {
            let first = doneLock.withLock { d -> Bool in
                if d { return false }
                d = true
                return true
            }
            if first { completionHandler() }
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 3) { finish() }
        tunnelQueue.async { [weak self] in
            self?.goMeshBackend.setDeviceSleeping(true)
            self?.engine.handleSleep()
            finish()
        }
    }

    public override func wake() {
        engine.logExternal("tunnel: wake (device woke, checking session liveness)")
        tunnelQueue.async { [weak self] in
            guard let self else { return }
            self.engine.handleWake()
            self.goMeshBackend.setDeviceSleeping(false)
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
                } else if cmd == "mesh:reconnect" || cmd.hasPrefix("mesh:reconnect:") {
                    // Audit P0-13: `mesh:reconnect:<request-id>` —
                    // a channel-fallback duplicate replays instead
                    // of reconnecting twice.
                    let requestID = cmd.hasPrefix("mesh:reconnect:")
                        ? String(cmd.dropFirst("mesh:reconnect:".count)) : nil
                    self.ipcIdempotency.run(requestID: requestID, execute: { done in
                        self.goMeshBackend.reconnectNow()
                        done((try? enc.encode(self.engine.telemetrySnapshot()))
                            ?? Data("{\"ipc_encode_error\":\"encode failed\"}".utf8), 200)
                    }, completion: { data, _ in
                        completionHandler(data)
                    })
                } else if cmd.hasPrefix("switch:") {
                    // `switch:<request-id>:<b64>` (new) or legacy
                    // `switch:<b64>` (base64 contains no colon).
                    var rest = String(raw.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
                    var requestID: String?
                    if let colon = rest.firstIndex(of: ":") {
                        let candidate = String(rest[..<colon]).lowercased()
                        if TunnelIPCIdempotencyStore.isValidRequestID(candidate) {
                            requestID = candidate
                            rest = String(rest[rest.index(after: colon)...])
                        }
                    }
                    guard let decoded = Data(base64Encoded: rest),
                          let jsonStr = String(data: decoded, encoding: .utf8) else {
                        completionHandler(Data("{\"ipc_encode_error\":\"invalid switch base64\"}".utf8))
                        return
                    }
                    self.ipcIdempotency.run(requestID: requestID, execute: { done in
                        self.hotSwitchTunnel(configJSON: jsonStr) { result in
                            switch result {
                            case .success(let snap):
                                if let data = try? enc.encode(snap) {
                                    done(data, 200)
                                } else {
                                    done(Data("{\"ipc_encode_error\":\"encode failed\"}".utf8), 500)
                                }
                            case .failure(let err):
                                let escaped = err.localizedDescription.replacingOccurrences(of: "\"", with: "'")
                                done(Data("{\"ipc_encode_error\":\"\(escaped)\"}".utf8), 500)
                            }
                        }
                    }, completion: { data, _ in
                        completionHandler(data)
                    })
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
                for i in 0..<min(packets.count, protocols.count) {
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
                    let count6 = ipv6Rejects.count
                    let protos = count6 <= Self.maxWriteBatch
                        ? Self.cachedIPv6ProtocolsByLen[count6]
                        : Array(repeating: NSNumber(value: AF_INET6), count: count6)
                    self.packetFlow.writePackets(ipv6Rejects, withProtocols: protos)
                }
                if !ipv4.isEmpty {
                    let nonMesh = self.goMeshBackend.interceptOutbound(ipv4)
                    if !nonMesh.isEmpty {
                        let interceptor = self.dnsInterceptorLock.withLock { $0 }
                        var forward = interceptor?.interceptOutbound(nonMesh) ?? nonMesh
                        if !forward.isEmpty, let relay = self.udpRelayLock.withLock({ $0 }) {
                            forward = relay.intercept(forward)
                        }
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
                packetFlow.writePackets(packets, withProtocols: Self.cachedIPv4ProtocolsByLen[count])
            } else {
                var offset = 0
                while offset < count {
                    let end = min(offset + Self.maxWriteBatch, count)
                    let chunk = Array(packets[offset..<end])
                    let n = end - offset
                    packetFlow.writePackets(chunk, withProtocols: Self.cachedIPv4ProtocolsByLen[n])
                    offset = end
                }
            }
        }
    }

    /// Listens to iOS Jetsam memory pressure events (`.warning` / `.critical`) and proactively
    /// sheds idle stream/TCP buffers and DNS caches before the 50 MiB extension ceiling is reached.
    private func startObservingMemoryPressure() {
        memoryPressureSource?.cancel()
        let src = DispatchSource.makeMemoryPressureSource(eventMask: [.warning, .critical], queue: tunnelQueue)
        src.setEventHandler { [weak self] in
            guard let self else { return }
            let stopping = self.stoppingLock.withLock { $0 }
            guard !stopping else { return }
            let isCritical = src.data.contains(.critical)
            self.logger.warning("memory pressure (\(isCritical ? "critical" : "warning", privacy: .public)) -> trimming caches & idle buffers")
            // Audit P0-7: derate the global budget so new buffer
            // admission sheds first; auto-restore after 120 s
            // without a further pressure event (DispatchSource has
            // no "normal" event).
            NEMemoryBudget.shared.setPressureLevel(isCritical ? 2 : 1)
            self.pressureResetItem?.cancel()
            let reset = DispatchWorkItem {
                NEMemoryBudget.shared.setPressureLevel(0)
            }
            self.pressureResetItem = reset
            self.tunnelQueue.asyncAfter(deadline: .now() + 120, execute: reset)
            self.dnsInterceptorLock.withLock { $0 }?.clearCache()
            self.engine.trimMemory(aggressive: isCritical)
        }
        src.resume()
        memoryPressureSource = src
    }

    /// Performs a fast (<150ms) synchronous NWPathMonitor probe to capture the active physical
    /// interface (`en0` / `pdp_ip0`) before `setTunnelNetworkSettings` installs `utun` routes.
    private func probeInitialPhysicalInterfaceName() -> String? {
        let sem = DispatchSemaphore(value: 0)
        let box = OSAllocatedUnfairLock<String?>(initialState: nil)
        let probeQueue = DispatchQueue(label: "\(Self.mainBundleID).path-probe")
        let mon = NWPathMonitor()
        mon.pathUpdateHandler = { path in
            let name = Self.primaryPhysicalInterfaceName(from: path)
            let signaled = box.withLock { cur -> Bool in
                if cur != nil { return false }
                cur = name ?? ""
                return true
            }
            if signaled {
                mon.cancel()
                sem.signal()
            }
        }
        mon.start(queue: probeQueue)
        _ = sem.wait(timeout: .now() + .milliseconds(150))
        mon.cancel()
        let picked = box.withLock { $0 }
        return (picked?.isEmpty == false) ? picked : nil
    }

    private static func primaryPhysicalInterfaceName(from path: Network.NWPath) -> String? {
        let candidates = path.availableInterfaces.filter { $0.type != .other && $0.type != .loopback }
        if let first = candidates.first(where: { $0.type == .wifi || $0.type == .cellular || $0.type == .wiredEthernet }) {
            return first.name
        }
        return candidates.first?.name
    }

    private func resolveEndpointLiterals(_ host: String) -> ([String], [String]) {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_DGRAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let first = res else { return ([], []) }
        defer { freeaddrinfo(res) }
        var v4s: [String] = []
        var v6s: [String] = []
        var cur: UnsafeMutablePointer<addrinfo>? = first
        while let node = cur {
            if node.pointee.ai_family == AF_INET, let sa = node.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sin in
                    var ip = sin.pointee.sin_addr
                    if inet_ntop(AF_INET, &ip, &buf, socklen_t(buf.count)) != nil {
                        v4s.append(String(cString: buf))
                    }
                }
            } else if node.pointee.ai_family == AF_INET6, let sa = node.pointee.ai_addr {
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                sa.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6 in
                    var ip = sin6.pointee.sin6_addr
                    if inet_ntop(AF_INET6, &ip, &buf, socklen_t(buf.count)) != nil {
                        v6s.append(String(cString: buf))
                    }
                }
            }
            cur = node.pointee.ai_next
        }
        return (v4s, v6s)
    }

    private func formatHostPort(_ host: String, port: UInt16) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    // MARK: - Wi-Fi <-> 5G Network Path Transition Observer

    /// IPv4 address of one physical interface, for the narrow path
    /// signature. IPv6 is deliberately excluded: temporary-address
    /// rotation is routine and must not trigger a reconnect.
    private func primaryIPv4Address(interfaceName: String?) -> String? {
        guard let interfaceName else { return nil }
        var ifaddrsPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrsPtr) == 0, let first = ifaddrsPtr else { return nil }
        defer { freeifaddrs(first) }
        var cur: UnsafeMutablePointer<ifaddrs>? = first
        while let addr = cur {
            defer { cur = addr.pointee.ifa_next }
            guard let namePtr = addr.pointee.ifa_name,
                  String(cString: namePtr) == interfaceName,
                  let sa = addr.pointee.ifa_addr,
                  Int32(sa.pointee.sa_family) == AF_INET else { continue }
            var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            if inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(buf.count)) != nil {
                let ip = String(cString: buf)
                if !ip.hasPrefix("169.254.") && ip != "0.0.0.0" { return ip }
            }
        }
        return nil
    }

    /// Debounced, coalesced path-change action (PathChangePolicy A):
    /// NWPathMonitor and NE KVO both land here; only the last trigger
    /// inside the quiet window fires, once. The engine then probes the
    /// existing session before deciding to reconnect (layer B).
    private func schedulePathChangeAction(reason: String) {
        pendingPathChangeItem?.cancel()
        let item = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.pendingPathChangeItem = nil
            let stopping = self.stoppingLock.withLock { $0 }
            guard !stopping else { return }
            self.engine.logExternal("tunnel: path change (\(reason)) -> endpoint refresh + session probe")
            self.refreshEndpointsForPathChange()
            self.engine.handleNetworkPathChange()
            self.goMeshBackend.handleNetworkPathChange()
        }
        pendingPathChangeItem = item
        tunnelQueue.asyncAfter(deadline: .now() + PathChangePolicy.debounceSeconds, execute: item)
    }

    /// Wi-Fi <-> 5G endpoint refresh (upstream v3.5.8): re-resolve the
    /// domain-name server endpoint and peer hosts on the new physical
    /// path, fold new IPs into the TUN excluded routes. IPv4-literal
    /// servers keep the NAT64-synthesized exclusion refresh.
    private func refreshEndpointsForPathChange() {
        guard let cfg = activeSettingsConfig,
              let ep = ServerEndpoint.parse(cfg.server) else { return }
        let originalHost = activeSettingsServerHost
        if isIPv4Literal(originalHost) {
            let (v4s, nat64V6s) = resolveEndpointLiterals(originalHost)
            let desiredServer = (v4s.isEmpty ? nat64V6s.first : nil)
                .map { formatHostPort($0, port: ep.port) }
                ?? formatHostPort(originalHost, port: ep.port)
            if desiredServer != cfg.server {
                engine.updateResolvedEndpoints(server: desiredServer)
                activeSettingsConfig?.server = desiredServer
                engine.logExternal("tunnel: NWPath endpoint refresh -> engine server=\(desiredServer)")
            }
        }
        var added = false
        var hostsToRefresh: [String] = [originalHost.isEmpty ? ep.host : originalHost]
        for host in activeSettingsPeerHosts
        where !isIPv4Literal(host) && !isIPv6Literal(host)
            && !hostsToRefresh.contains(host) {
            hostsToRefresh.append(host)
        }
        for host in hostsToRefresh {
            let (v4s, v6s) = resolveEndpointLiterals(host)
            let fresh = isIPv4Literal(host) ? v6s : (v4s + v6s)
            for ip in fresh where !activeSettingsPeerHosts.contains(ip) {
                activeSettingsPeerHosts.append(ip)
                added = true
            }
        }
        if activeSettingsPeerHosts.count > 128 {
            activeSettingsPeerHosts = Array(activeSettingsPeerHosts.suffix(128))
        }
        if added {
            engine.logExternal("tunnel: NWPath endpoint refresh -> peerHosts=\(activeSettingsPeerHosts.joined(separator: ","))")
            scheduleMeshRouteRefresh()
        }
    }

    private func startObservingDefaultPath() {
        // 1. Primary: NWPathMonitor, narrow signature (primary interface +
        // its IPv4 only; PathChangePolicy A). IPv6 rotation and
        // non-primary interface churn no longer reconnect.
        nwPathMonitor?.cancel()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            self.latestNWPathLock.withLock { $0 = path }
            self.tunnelQueue.async {
                let stopping = self.stoppingLock.withLock { $0 }
                guard !stopping else { return }
                let physIf = Self.primaryPhysicalInterfaceName(from: path)
                let sig = PathChangePolicy.signature(
                    status: "\(path.status)",
                    isExpensive: path.isExpensive,
                    primaryInterface: physIf,
                    primaryIPv4: self.primaryIPv4Address(interfaceName: physIf)
                )
                let prev = self.lastNWPathSig
                self.lastNWPathSig = sig
                if path.status == .satisfied {
                    self.engine.setOutboundInterface(name: physIf)
                }
                guard PathChangePolicy.shouldAct(
                    previous: prev, current: sig, satisfied: path.status == .satisfied
                ) else { return }
                self.logger.info("NWPath changed (\(prev, privacy: .public) -> \(sig, privacy: .public)) -> debounced probe/reconnect")
                self.engine.logExternal("tunnel: NWPath sig \(prev) -> \(sig)")
                self.schedulePathChangeAction(reason: "NWPath \(prev) -> \(sig)")
            }
        }
        monitor.start(queue: tunnelQueue)
        nwPathMonitor = monitor

        // 2. Secondary: NEPacketTunnelProvider defaultPath KVO catches edge
        // transitions missed by NWPathMonitor. Same debounce funnel, so
        // the two observers can no longer double-trigger a reconnect.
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
                guard PathChangePolicy.shouldAct(
                    previous: prev, current: sig, satisfied: newPath.status == .satisfied
                ) else { return }
                self.engine.logExternal("tunnel: NEPath sig \(prev) -> \(sig)")
                self.schedulePathChangeAction(reason: "NEPath \(prev) -> \(sig)")
            }
        }
    }

    // MARK: - Physical Egress Interface Detection for Mesh Socket Binding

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

    // MARK: - Virtual Interface & Routing Settings

    private func buildNetworkSettings(
        config: TunnelConfig,
        serverHost: String,
        peerHosts: [String] = [],
        includeFakeIPRoute: Bool = false,
        meshActive: Bool = false,
        meshRoutes: [String] = [],
        includeBypassCIDRs: Bool = true,
        remoteOverride: String? = nil
    ) -> NEPacketTunnelNetworkSettings {
        // Fallback (IPv6) node hosts must stay outside utun from the
        // start: the engine may switch to one mid-tunnel on a UDP
        // blackhole without a settings rebuild, and its traffic must
        // never loop back into the tunnel it is carrying.
        let peerHosts = Array((peerHosts + config.fallbacks.compactMap {
            ServerEndpoint.parse($0.server)?.host
        }).prefix(128))
        let parts = config.tunAddr.split(separator: "/")
        let rawTunIP = parts.first.map(String.init) ?? "10.9.0.42"
        let tunIP = isIPv4Literal(rawTunIP) ? rawTunIP : "10.9.0.42"
        let rawPrefix = parts.count == 2 ? (Int(parts[1]) ?? 24) : 24
        let prefixLen = (8...30).contains(rawPrefix) ? rawPrefix : 24
        let tunMask = prefixToSubnetMask(prefixLen)
        let tunNet = networkAddress(ip: tunIP, mask: tunMask)
        let mtu = Self.effectiveIOSUtunMTU(for: config.tunMTU)
        let validDNS = config.dns.filter { isIPv4Literal($0) || isIPv6Literal($0) }
        let dnsServers = validDNS.isEmpty ? ["1.1.1.1", "8.8.8.8"] : Array(validDNS.prefix(4))

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: remoteOverride ?? serverHost)
        settings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(addresses: [tunIP], subnetMasks: [tunMask])
        var includedV4: [NEIPv4Route] = []
        if !config.isDirectMode {
            includedV4.append(NEIPv4Route.default())
        }
        includedV4.append(NEIPv4Route(destinationAddress: tunNet, subnetMask: tunMask))
        if includeFakeIPRoute {
            includedV4.append(NEIPv4Route(destinationAddress: "198.18.0.0", subnetMask: "255.255.0.0"))
        }
        // Upstream v3.5: advertise each active Mesh inside address as its own /32.
        for cidr in meshRoutes {
            let cp = cidr.split(separator: "/")
            guard cp.count == 2, let pref = Int(cp[1]), pref > 0, pref <= 32,
                  let net = ipv4HostOrder(String(cp[0])) else { continue }
            includedV4.append(NEIPv4Route(destinationAddress: ipv4String(net), subnetMask: prefixToSubnetMask(pref)))
        }
        ipv4.includedRoutes = includedV4
        TunnelTraceLog.shared.record("route-config", "mode=\(config.routingPolicy) ipv4 included=" + includedV4.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }.joined(separator: ","))

        if config.isDirectMode {
            ipv4.excludedRoutes = []
            settings.ipv4Settings = ipv4
            if !config.directIPv6BypassEnabled {
                // Claim + refuse IPv6 in direct mode too, else AAAA
                // traffic leaks native while rules say block/proxy.
                let ipv6 = NEIPv6Settings(addresses: ["fd00:10:9::2"], networkPrefixLengths: [64])
                ipv6.includedRoutes = [NEIPv6Route.default()]
                var excludedV6: [NEIPv6Route] = [
                    NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
                    NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
                    NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
                ]
                if isIPv6Literal(serverHost) {
                    excludedV6.append(NEIPv6Route(destinationAddress: serverHost, networkPrefixLength: 128))
                }
                for host in peerHosts where isIPv6Literal(host) {
                    excludedV6.append(NEIPv6Route(destinationAddress: host, networkPrefixLength: 128))
                }
                ipv6.excludedRoutes = excludedV6
                settings.ipv6Settings = ipv6
            }
            let dns = NEDNSSettings(servers: [SplitRules.virtualDNSIP(for: config.tunAddr)])
            dns.matchDomains = [""]
            if !meshRoutes.isEmpty {
                dns.searchDomains = ["internal"]
            }
            settings.dnsSettings = dns
            return settings
        }

        // Keep loopback, LAN, link-local, and VPS endpoint outside the tunnel to prevent routing loops.
        // Subtract `tunNet/prefixLen` (e.g. 10.9.0.0/24), active Mesh `/32` routes, and FakeIP cleanly
        // out of ALL excluded blocks (both private LANs AND imported direct rules / GeoIP bypass CIDRs)
        // so iOS `NEIPv4Settings` NEVER re-excludes a Mesh or TUN target.
        let tunNetU32 = ipv4HostOrder(tunNet) ?? 0x0A09_0000
        let privateLANs: [IPv4CIDR] = [
            IPv4CIDR(network: 0x7F00_0000, prefixLen: 8),  // 127.0.0.0/8
            IPv4CIDR(network: 0x0A00_0000, prefixLen: 8),  // 10.0.0.0/8
            IPv4CIDR(network: 0x6440_0000, prefixLen: 10), // 100.64.0.0/10 (RFC 6598 Cellular CGNAT)
            IPv4CIDR(network: 0xA9FE_0000, prefixLen: 16), // 169.254.0.0/16
            IPv4CIDR(network: 0xAC10_0000, prefixLen: 12), // 172.16.0.0/12
            IPv4CIDR(network: 0xC0A8_0000, prefixLen: 16), // 192.168.0.0/16
            IPv4CIDR(network: 0xE000_0000, prefixLen: 4),  // 224.0.0.0/4 multicast (linkOnly)
        ]
        var protectedIncludedCIDRs: [IPv4CIDR] = [IPv4CIDR(network: tunNetU32, prefixLen: UInt8(max(0, min(32, prefixLen))))]
        if includeFakeIPRoute {
            protectedIncludedCIDRs.append(IPv4CIDR(network: 0xC612_0000, prefixLen: 16)) // 198.18.0.0/16
        }
        // Carve only live Mesh /32 inside addresses (and behind subnets) out of exclusions.
        for cidr in meshRoutes {
            let cp = cidr.split(separator: "/")
            guard cp.count == 2, let pref = Int(cp[1]), pref > 0, pref <= 32,
                  let net = ipv4HostOrder(String(cp[0])) else { continue }
            protectedIncludedCIDRs.append(IPv4CIDR(network: net, prefixLen: UInt8(pref)))
        }
        var excluded: [NEIPv4Route] = []
        for lan in privateLANs {
            for piece in IPv4CIDR.subtract(lan, excluding: protectedIncludedCIDRs) {
                excluded.append(NEIPv4Route(destinationAddress: piece.addressString, subnetMask: piece.maskString))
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
            func appendCarvedExcluded(_ cidr: IPv4CIDR) {
                for piece in IPv4CIDR.subtract(cidr, excluding: protectedIncludedCIDRs) {
                    appendExcluded(piece.addressString, piece.maskString)
                }
            }
            // Always keep the preset's probe bootstrap IPs and domestic
            // UDP servers outside utun so DNS queries never loop.
            for dnsIP in config.dnsSettings.effectiveResolved.bypassIPv4s {
                appendExcluded(dnsIP, "255.255.255.255")
            }
            if includeBypassCIDRs {
                // Add user-explicit direct CIDRs first so they are never dropped by route-budget caps,
                // while carving out protected tunNet / Mesh / FakeIP routes.
                // Route budget: user direct CIDRs capped too; the
                // rest still classify in-tunnel (fail-closed).
                for cidr in CustomRuleEngine.shared.directCIDRs {
                    guard cidr.prefixLen >= 8, excluded.count < 4000 else { continue }
                    appendCarvedExcluded(cidr)
                }
                for item in CustomRuleEngine.shared.customCIDRRules where item.action == "direct" {
                    guard item.cidr.prefixLen >= 8, excluded.count < 4000 else { continue }
                    appendCarvedExcluded(item.cidr)
                }
                // Exclude externally imported CN CIDRs up to a safe iOS route
                // budget so raw-IP domestic UDP VoIP/RTC media (e.g. DingTalk,
                // WeChat calls, Tencent Meeting) bypass the tunnel natively.
                // Exact sibling merging + largest-block-first selection
                // maximises covered addresses within the budget; segments
                // that do not fit (incl. fine prefixes) are still kept out
                // of the tunnel by DirectUDPRelay's full-table classifier.
                let maxGeoIPExcluded = 2600
                let selection = GeoIPExcludedRoutePlanner.select(
                    cidrs: CustomRuleEngine.shared.geoipCNCIDRs,
                    budget: maxGeoIPExcluded
                )
                var geoAdded = 0
                for cidr in selection.routes {
                    if geoAdded >= maxGeoIPExcluded { break }
                    let prevCount = excluded.count
                    appendCarvedExcluded(cidr)
                    // Count actual routes added (carving can split a block)
                    // so the budget bounds real excludedRoutes entries.
                    geoAdded += excluded.count - prevCount
                }
                let coverage = selection.totalAddresses > 0
                    ? Double(selection.coveredAddresses) / Double(selection.totalAddresses) * 100
                    : 100
                engine.logExternal("tunnel: excludedRoutes=\(excluded.count) (geoipCN routes=\(geoAdded) selected=\(selection.routes.count)/merged=\(selection.mergedCount)/input=\(selection.inputCount) addrCoverage=\(String(format: "%.1f", coverage))%)")
            }
        }
        ipv4.excludedRoutes = excluded
        let excludedMeshRange = excluded.filter { $0.destinationAddress.hasPrefix("10.") }.map { "\($0.destinationAddress)/\($0.destinationSubnetMask)" }
        TunnelTraceLog.shared.record("route-config", "ipv4 excludedCount=\(excluded.count) tenDot=\(excludedMeshRange.isEmpty ? "none" : excludedMeshRange.joined(separator: ","))")
        settings.ipv4Settings = ipv4

        // Direct-IPv6 opt-in (rule mode): do not claim the IPv6 default
        // route at all — IPv6 stays on the native network (direct), and the
        // DNS interceptor only hands real AAAA answers to direct-judged
        // domains. Trade-off the user opted into: raw IPv6 literals / AAAA
        // learned outside our DNS also go direct. Global mode never reaches
        // this branch with the bypass on (`directIPv6BypassEnabled`).
        if config.directIPv6BypassEnabled {
            engine.logExternal("tunnel: direct IPv6 on -> IPv6 default route not claimed (native direct)")
            let activeDNS = (config.isRuleMode || config.standaloneProxy != nil || !config.meshExitSpec.isEmpty)
                ? [SplitRules.virtualDNSIP(for: config.tunAddr)]
                : dnsServers
            let dns = NEDNSSettings(servers: activeDNS)
            dns.matchDomains = [""]
            if !meshRoutes.isEmpty {
                dns.searchDomains = ["internal"]
            }
            settings.dnsSettings = dns
            return settings
        }

        // Claim IPv6 default route into utun and answer with instant ICMPv6 Unreachable (<1 ms)
        // so dual-stack Wi-Fi networks with blackholed/filtered IPv6 never leak or stall Happy Eyeballs.
        // CRITICAL: exclude the server's own IPv6 literal /128 so IPv6 nodes never loop back into utun!
        let ipv6 = NEIPv6Settings(addresses: ["fd00:10:9::2"], networkPrefixLengths: [64])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        var excludedV6: [NEIPv6Route] = [
            NEIPv6Route(destinationAddress: "::1", networkPrefixLength: 128),
            NEIPv6Route(destinationAddress: "64:ff9b::", networkPrefixLength: 96),
            NEIPv6Route(destinationAddress: "64:ff9b:1::", networkPrefixLength: 48),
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

        let activeDNS = (config.isRuleMode || config.standaloneProxy != nil || !config.meshExitSpec.isEmpty)
            ? [SplitRules.virtualDNSIP(for: config.tunAddr)]
            : dnsServers
        let dns = NEDNSSettings(servers: activeDNS)
        dns.matchDomains = [""]
        if !meshRoutes.isEmpty {
            dns.searchDomains = ["internal"]
        }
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

    private func makeError(code: Int, message: String) -> NSError {
        NSError(domain: Self.extensionBundleID, code: code, userInfo: [NSLocalizedDescriptionKey: message])
    }

    /// Persistent breadcrumb written at the first point where IPv4 packets leave utun,
    /// independent from the generic ring used by chatty tunnel logs.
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
    private let idempotency: TunnelIPCIdempotencyStore
    private let onMeshReconnect: (@Sendable () -> Void)?
    private let onHotSwitch: (@Sendable (String, @escaping (Result<TelemetrySnapshot, Error>) -> Void) -> Void)?
    private let queue = DispatchQueue(label: "com.theslugger.yamabiko.ipc-http", qos: .utility)
    /// `start`/`stop` run on NE lifecycle threads; guard the listener reference.
    private let listenerLock = OSAllocatedUnfairLock<NWListener?>(initialState: nil)
    private let activeLock = OSAllocatedUnfairLock<Set<ObjectIdentifier>>(initialState: [])

    init(
        port: UInt16,
        token: String,
        engine: TsubasaEngine,
        idempotency: TunnelIPCIdempotencyStore = TunnelIPCIdempotencyStore(),
        onMeshReconnect: (@Sendable () -> Void)? = nil,
        onHotSwitch: (@Sendable (String, @escaping (Result<TelemetrySnapshot, Error>) -> Void) -> Void)? = nil
    ) {
        self.port = port
        self.token = token
        self.engine = engine
        self.idempotency = idempotency
        self.onMeshReconnect = onMeshReconnect
        self.onHotSwitch = onHotSwitch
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
            listenerLock.withLock { $0 = l }
        } catch {
            engine.logExternal("tunnel: loopback ipc init error: \(error.localizedDescription)")
        }
    }

    func stop() {
        let old = listenerLock.withLock { cur -> NWListener? in
            let old = cur
            cur = nil
            return old
        }
        old?.cancel()
        activeLock.withLock { $0.removeAll() }
    }

    private func handle(_ conn: NWConnection) {
        let id = ObjectIdentifier(conn)
        let admitted = activeLock.withLock { st -> Bool in
            guard st.count < 8 else { return false }
            st.insert(id)
            return true
        }
        guard admitted else {
            conn.cancel()
            return
        }
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .cancelled, .failed:
                self?.activeLock.withLock { $0.remove(id) }
            default:
                break
            }
        }
        queue.asyncAfter(deadline: .now() + 15) { [weak self] in
            // Slow-loris bound: unfinished requests are dropped.
            if self?.activeLock.withLock({ $0.contains(id) }) == true {
                conn.cancel()
            }
        }
        conn.start(queue: queue)
        readFullRequest(conn: conn, buffer: Data())
    }

    private func readFullRequest(conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 32768) { [weak self] data, _, isComplete, error in
            guard let self else {
                conn.cancel()
                return
            }
            var acc = buffer
            if let data, !data.isEmpty {
                acc.append(data)
            }
            // Hot-switch envelopes carry compressed rules/MitM
            // (audit P0-12): cap raised from 128 KiB, still bounded.
            if acc.count > 2_097_152 {
                conn.cancel()
                return
            }
            let sep = Data("\r\n\r\n".utf8)
            if let headerEnd = acc.range(of: sep) {
                let headerStr = String(data: acc[..<headerEnd.lowerBound], encoding: .utf8) ?? ""
                var contentLength = 0
                var clSeen = false
                var headerOK = headerStr.count <= 16384
                for line in headerStr.components(separatedBy: "\r\n").dropFirst() {
                    if let colon = line.firstIndex(of: ":") {
                        let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        if k == "content-length" {
                            if clSeen { headerOK = false }
                            clSeen = true
                            contentLength = Int(line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)) ?? -1
                        } else if k == "transfer-encoding" {
                            headerOK = false
                        }
                    }
                }
                if !headerOK {
                    conn.cancel()
                    return
                }
                if contentLength < 0 || contentLength > 2_097_152 {
                    conn.cancel()
                    return
                }
                let bodyLen = acc.count - headerEnd.upperBound
                if bodyLen >= contentLength || isComplete || error != nil {
                    let body = Data(acc[headerEnd.upperBound...].prefix(contentLength))
                    self.dispatchHTTP(conn: conn, headerStr: headerStr, body: body)
                    return
                }
            }
            if isComplete || error != nil {
                conn.cancel()
                return
            }
            self.readFullRequest(conn: conn, buffer: acc)
        }
    }

    private func dispatchHTTP(conn: NWConnection, headerStr: String, body: Data) {
        let lines = headerStr.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else {
            conn.cancel()
            return
        }
        var suppliedToken = ""
        var requestID: String?
        for line in lines.dropFirst() {
            if line.isEmpty { break }
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                if k == "x-ipc-token" {
                    suppliedToken = v
                } else if k == "x-ipc-request-id" {
                    requestID = v.lowercased()
                }
            }
        }
        guard !self.token.isEmpty, suppliedToken == self.token else {
            self.sendResponse(conn: conn, status: "403 Forbidden", contentType: "text/plain", body: Data("forbidden".utf8))
            return
        }
        let parts = requestLine.split(separator: " ")
        let method = parts.first.map(String.init) ?? ""
        guard method == "GET" || method == "POST" else {
            self.sendResponse(conn: conn, status: "405 Method Not Allowed", contentType: "text/plain", body: Data("method".utf8))
            return
        }
        let rawTarget = parts.count >= 2 ? String(parts[1]) : "/status"
        let target = String(rawTarget.split(separator: "?", maxSplits: 1).first ?? "/status")
        let enc = JSONEncoder()
        do {
            if target == "/ping" {
                self.sendResponse(conn: conn, status: "200 OK", contentType: "text/plain", body: Data("pong".utf8))
            } else if target == "/mesh-reconnect" {
                self.idempotency.run(requestID: requestID, execute: { done in
                    self.onMeshReconnect?()
                    done((try? enc.encode(self.engine.telemetrySnapshot()))
                        ?? Data("encode error".utf8), 200)
                }, completion: { [weak self] data, status in
                    guard let self else { conn.cancel(); return }
                    self.sendResponse(conn: conn,
                                      status: status == 200 ? "200 OK" : "\(status) Error",
                                      contentType: "application/json", body: data)
                })
            } else if target == "/switch" {
                guard let jsonStr = String(data: body, encoding: .utf8), !jsonStr.isEmpty,
                      let onHotSwitch = self.onHotSwitch else {
                    self.sendResponse(conn: conn, status: "400 Bad Request", contentType: "text/plain", body: Data("missing body".utf8))
                    return
                }
                self.idempotency.run(requestID: requestID, execute: { done in
                    onHotSwitch(jsonStr) { result in
                        switch result {
                        case .success(let snap):
                            if let respData = try? enc.encode(snap) {
                                done(respData, 200)
                            } else {
                                done(Data("encode error".utf8), 500)
                            }
                        case .failure(let err):
                            done(Data(err.localizedDescription.utf8), 500)
                        }
                    }
                }, completion: { [weak self] data, status in
                    guard let self else { conn.cancel(); return }
                    self.sendResponse(conn: conn,
                                      status: status == 200 ? "200 OK" : "\(status) Error",
                                      contentType: status == 200 ? "application/json" : "text/plain",
                                      body: data)
                })
            } else if target == "/logs" {
                self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.logsSnapshot()))
            } else if target == "/flows" {
                self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.flowsSnapshot()))
            } else if target == "/route-trace" {
                self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(TunnelTraceLog.shared.snapshot()))
            } else if target == "/names" {
                self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.namesSnapshot()))
            } else if target == "/try" {
                let comps = URLComponents(string: "http://127.0.0.1\(rawTarget)")
                let domain = comps?.queryItems?.first(where: { $0.name == "d" })?.value ?? ""
                self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.tryDomain(domain)))
            } else {
                self.sendResponse(conn: conn, status: "200 OK", contentType: "application/json", body: try enc.encode(self.engine.telemetrySnapshot()))
            }
        } catch {
            self.sendResponse(conn: conn, status: "500 Internal Server Error", contentType: "text/plain", body: Data(error.localizedDescription.utf8))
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
