import Foundation
import Network
import NetworkExtension
import Observation
import os
import SwiftUI
import TsubasaCore
import UIKit
import YamabikoShared

struct NodeProbeResult: Equatable, Sendable {
    let ok: Bool
    let rttMs: Int
    let message: String
}

/// Keeps a connect/disconnect transaction running briefly after the app
/// moves to the background, so tapping Connect then leaving the app does
/// not freeze before startVPNTunnel() is reached. Released on completion
/// or system expiration; not a general background keep-alive.
@MainActor
final class BackgroundTaskGuard {
    private var taskID: UIBackgroundTaskIdentifier = .invalid
    init(name: String) {
        taskID = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            self?.end()
        }
    }
    func end() {
        guard taskID != .invalid else { return }
        UIApplication.shared.endBackgroundTask(taskID)
        taskID = .invalid
    }
    deinit {
        if taskID != .invalid {
            let id = taskID
            Task { @MainActor in UIApplication.shared.endBackgroundTask(id) }
        }
    }
}

/// Main App state controller & cached `NETunnelProviderManager` coordinator.
///
/// Key Apple NE performance optimizations vs v1.0.x:
/// - Caches `NETunnelProviderManager` once (zero repeated `loadAllFromPreferences` polling)
/// - Subscribes to `.NEVPNStatusDidChange` for 0 ms instant state updates
/// - Suspends 1 Hz telemetry IPC automatically when backgrounded (`scenePhase != .active`)
/// - Splits lightweight `"status"` (~400 B) from `"logs"` IPC snapshots,
///   merged into persisted log history (throttled while connected)
/// - Runs 64 MiB Argon2id PSK derivation asynchronously off-MainActor with in-memory cache
@MainActor
@Observable
final class VPNManager {
    /// Derived dynamically from the running bundle ID so re-signed IPAs with arbitrary
    /// `<your.bundle.id>` + `<your.bundle.id>.tunnel` work without recompiling (config and
    /// telemetry travel via `NETunnelProviderProtocol.providerConfiguration` and
    /// `sendProviderMessage`, requiring no hardcoded App Group container).
    private static let mainBundleID = Bundle.main.bundleIdentifier ?? "com.theslugger.yamabiko"
    private static let tunnelDescription = "Yamabiko"
    private static let desiredConnectedKey = "yamabiko.vpn.desiredConnected"
    private static let lastLaunchedBuildKey = "yamabiko.app.lastLaunchedBuild"
    private static let lastSubCheckAtKey = "yamabiko.subscription.lastCheckAt"
    private static let lastRuleDataCheckAtKey = "yamabiko.ruleData.lastCheckAt"
    private static let appliedFingerprintsKey = "yamabiko.appliedFingerprints"

    /// Resolves the embedded Packet Tunnel extension's actual signed `CFBundleIdentifier`
    /// (supports Enterprise/ad-hoc re-signers that assign arbitrary extension IDs).
    static func resolveProviderBundleIdentifier() -> String {
        if let pluginsURL = Bundle.main.builtInPlugInsURL,
           let items = try? FileManager.default.contentsOfDirectory(at: pluginsURL, includingPropertiesForKeys: nil) {
            for url in items where url.pathExtension == "appex" {
                let plistURL = url.appendingPathComponent("Info.plist")
                guard let data = try? Data(contentsOf: plistURL),
                      let dict = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                      let ext = dict["NSExtension"] as? [String: Any],
                      let point = ext["NSExtensionPointIdentifier"] as? String,
                      point == "com.apple.networkextension.packet-tunnel",
                      let id = dict["CFBundleIdentifier"] as? String,
                      !id.isEmpty else {
                    continue
                }
                return id
            }
        }
        return "\(mainBundleID).tunnel"
    }

    private static var tunnelBundleID: String { resolveProviderBundleIdentifier() }

    // Persisted configuration
    var config: AppConfig = AppConfig()

    // Live VPN connection state (driven by .NEVPNStatusDidChange)
    var vpnStatus: NEVPNStatus = .disconnected
    var connectedDate: Date?
    var isBusy: Bool = false
    private var lastHotSwitchRolledBack = false
    /// Currently floating global toast (top of screen, every tab). Interaction
    /// results go through here instead of a fixed dashboard card or alert.
    var toast: ToastMessage?

    // Live telemetry & derived visualizations
    var telemetry: TelemetrySnapshot?
    var scorecard: ScorecardSummary = ScorecardSummary()
    var throughputHistory: [ThroughputPoint] = []
    var currentDownMbps: Double = 0
    var currentUpMbps: Double = 0

    // Diagnostics logs: core-log snapshots fetched from the extension are
    // merged into a persisted history (Application Support) that survives
    // disconnects and app restarts; only a manual clear removes it. The
    // extension ring itself is in-memory only and there is no App Group,
    // so this app-side history is the durable copy.
    private(set) var logState: PersistedLogState
    var logs: [String] { logState.coreLines }
    var errorLogs: [String] { logState.errorLines }
    /// VPN network-connection log history, recorded separately from the
    /// VPN system (core) log and persisted across disconnects.
    var connectionLogs: [String] { logState.connectionLines }
    /// Latest extension log sequence seen (telemetry or log fetch).
    var logSeq: UInt64 = 0
    var logCap: Int = RingLogger.defaultCapacity
    var isLoadingLogs: Bool = false

    // External imported rule status (no built-in rules)
    var ruleVersion: String = "未导入"
    var ruleCount: Int = 0
    var isUpdatingRules: Bool = false
    var appliedRulesFingerprint: String = ""
    /// Page-scoped snapshots of what the running tunnel was started with,
    /// so the Modules / HTTPS-decryption pages can keep their
    /// 「应用并重连」 button disabled until that page's own content changes.
    var appliedModulesFingerprint: String = ""
    var appliedMitMFingerprint: String = ""

    // Subscription, diagnostics, MitM & rule extensions
    var refreshingSub: Bool = false
    var probingNodes: Bool = false
    var uploadingLogs: Bool = false
    var problem: String?
    var ipcError: String?
    var lastDisconnectError: String?
    var probeResults: [String: NodeProbeResult] = [:]
    var flows: [FlowRecord] = []
    var routeTrace: [String] = []
    var recentNames: [NameDecision] = []
    var namesStats: NamesSnapshot?

    // Internal caches
    @ObservationIgnored private var manager: NETunnelProviderManager?
    /// False until the first loadAllFromPreferences() completes. Before
    /// that the system VPN status is unknown — never treat the initial
    /// .disconnected placeholder as truth or auto-reconnect (Plan A:
    /// reopening the app must not tear down a healthy tunnel).
    @ObservationIgnored private var managerLoaded: Bool = false
    /// PSK cache keyed by password fingerprint (never the plaintext
    /// password), capped and TTL'd; in-flight derivations deduped
    /// so concurrent same-password probes run Argon2 once (I7).
    @ObservationIgnored private var pskCache: [String: (hex: String, at: Date)] = [:]
    @ObservationIgnored private var pskInFlight: [String: Task<String, Never>] = [:]
    @ObservationIgnored private var statusObserver: NSObjectProtocol?
    @ObservationIgnored private var telemetryTask: Task<Void, Never>?
    @ObservationIgnored private var toastTask: Task<Void, Never>?
    @ObservationIgnored private var scorecardSamples: [ScorecardSample] = []
    @ObservationIgnored private var lastBytesDown: UInt64 = 0
    @ObservationIgnored private var lastBytesUp: UInt64 = 0
    @ObservationIgnored private var lastSampleDate: Date?
    @ObservationIgnored private var isSceneActive: Bool = true
    @ObservationIgnored private var expectingTunnelStart: Bool = false
    @ObservationIgnored private var userInitiatedDisconnect: Bool = false
    @ObservationIgnored private var plannedStopInProgress: Bool = false
    /// App-initiated restart (node/policy switch, post-update recycle),
    /// distinct from a manual disconnect for disconnect-reason logging.
    @ObservationIgnored private var plannedRestartInProgress: Bool = false
    @ObservationIgnored private var desiredConnected: Bool = false
    @ObservationIgnored private var reconnectTask: Task<Void, Never>?
    @ObservationIgnored private var autoErrorUploadThrottle = ErrorLogUploadThrottle()
    @ObservationIgnored private var autoErrorUploadTask: Task<Void, Never>?
    @ObservationIgnored private var reconnectAttempt: Int = 0
    @ObservationIgnored private var pendingPostUpdateRecycle: Bool = false
    @ObservationIgnored private var currentIPCToken: String = ""
    @ObservationIgnored private var ipcChannel: String = "none"
    @ObservationIgnored private var ipcTransportNote: String = ""
    /// Loopback-first once XPC has failed (empty response under the
    /// current signing), XPC re-probed at low frequency on `status`.
    @ObservationIgnored private var ipcChannelPolicy = TunnelIPCChannelPolicy()
    /// IPC failures toast only after persisting past the grace
    /// interval; restart-window bursts stay diagnostic-only.
    @ObservationIgnored private var ipcToastPolicy = IPCErrorToastPolicy()
    @ObservationIgnored private let configURL: URL
    @ObservationIgnored private let rulesCacheURL: URL
    @ObservationIgnored private let listCacheURL: URL
    @ObservationIgnored private let listCacheV2URL: URL
    @ObservationIgnored private let geositeCacheURL: URL
    /// Expanded list entries per URL, with fetch timestamps for daily refresh.
    @ObservationIgnored private var cachedListRules: [String: RuleListCacheEntry] = [:]
    /// Packed geosite categories per `GeositeRuleRef.baseKey`.
    @ObservationIgnored private var cachedGeosite: [String: GeositeData.CacheEntry] = [:]
    @ObservationIgnored private var ruleDataRefreshing = false
    @ObservationIgnored private var lastRuleDataAutoCheckAt: Date?
    /// Single in-flight automatic-refresh transaction (subscription then
    /// rule data). Launch and foreground both schedule through here, so
    /// the two triggers coalesce instead of racing each other (and the
    /// `isBusy` hot-switch guard) with duplicate checks.
    @ObservationIgnored private var autoRefreshTask: Task<Void, Never>?
    @ObservationIgnored private let localCertServer = LocalCertServer()
    /// Last MitM CA key storage outcome (shared/private Keychain vs plaintext
    /// fallback), refreshed by `resolveMitMCAKey()`.
    @ObservationIgnored private var mitmKeyOutcome: MitMCAKeyMigration.Outcome?
    @ObservationIgnored private var lastSubCheckAt: Date?
    @ObservationIgnored private let logStore: LogHistoryStore
    /// In-flight core-log fetch, coalesced so a manual disconnect can await
    /// a fresh final fetch instead of racing the telemetry-triggered one.
    @ObservationIgnored private var logsRefreshTask: Task<Void, Never>?
    @ObservationIgnored private var lastLogFetchAt: Date?
    @ObservationIgnored private var lastFlowFetchAt: Date?
    /// Bumped when history is cleared or a session is marked closed, so a
    /// fetch that was in flight across that change merges against the
    /// current state instead of resurrecting cleared lines / reopening a
    /// closed session.
    @ObservationIgnored private var logStateGeneration: Int = 0

    private struct CachedRulePack: Codable {
        let version: String
        let updatedAt: Double
        let packedBase64: String
    }

    init() {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let dir = appSupport.appendingPathComponent("Yamabiko", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        self.configURL = dir.appendingPathComponent("config.json")
        self.rulesCacheURL = dir.appendingPathComponent("rules-cache.json")
        self.listCacheURL = dir.appendingPathComponent("custom-list-cache.json")
        self.listCacheV2URL = dir.appendingPathComponent("custom-list-cache-v2.json")
        self.geositeCacheURL = dir.appendingPathComponent("geosite-cache.json")
        let logStore = LogHistoryStore(fileURL: dir.appendingPathComponent("persisted-logs.json"))
        self.logStore = logStore
        let persistedLogs = logStore.load()
        self.logState = persistedLogs
        self.logSeq = persistedLogs.lastFetchedCoreSeq
        self.desiredConnected = UserDefaults.standard.bool(forKey: Self.desiredConnectedKey)
        // Persisted across launches: without this the 24h check interval
        // was meaningless — every cold start force-fetched the
        // subscription (and, via the UUID fingerprint bug, reconnected).
        let lastSubCheck = UserDefaults.standard.double(forKey: Self.lastSubCheckAtKey)
        self.lastSubCheckAt = lastSubCheck > 0 ? Date(timeIntervalSince1970: lastSubCheck) : nil
        // Same persistence for the rule-data auto-check: it used to live
        // only in memory, so every cold start re-checked immediately and
        // a changed list/geosite payload tore the tunnel down on launch
        // or on the first foregrounding (log id=74).
        let lastRuleDataCheck = UserDefaults.standard.double(forKey: Self.lastRuleDataCheckAtKey)
        self.lastRuleDataAutoCheckAt = lastRuleDataCheck > 0 ? Date(timeIntervalSince1970: lastRuleDataCheck) : nil
        let curBuild = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        let prevBuild = UserDefaults.standard.string(forKey: Self.lastLaunchedBuildKey) ?? ""
        if !curBuild.isEmpty && curBuild != prevBuild {
            self.pendingPostUpdateRecycle = true
        }

        loadConfigWithMigration()
        syncImportedRuleStatus()
        loadCachedListRules()
        loadCachedGeosite()
        // Migration: installs that already downloaded geosite data keep
        // updating it; fresh installs stay opt-in (default off).
        if !config.geositeDownloadEnabled && !cachedGeosite.isEmpty {
            config.geositeDownloadEnabled = true
            saveConfig()
        }
        // Retention pruning at launch (config now loaded).
        let prunedLogs = LogHistory.pruned(logState, settings: config.logSettings)
        if prunedLogs != logState {
            logState = prunedLogs
            persistLogs()
        }
        // Restore what the running tunnel actually applied (I8):
        // assuming current == applied hid pending changes after a
        // relaunch while the old tunnel kept running.
        let savedApplied = UserDefaults.standard.stringArray(forKey: Self.appliedFingerprintsKey) ?? []
        if savedApplied.count == 3 {
            appliedRulesFingerprint = savedApplied[0]
            appliedModulesFingerprint = savedApplied[1]
            appliedMitMFingerprint = savedApplied[2]
        } else {
            appliedRulesFingerprint = currentRulesFingerprint
            appliedModulesFingerprint = modulesFingerprint
            appliedMitMFingerprint = mitmFingerprint
        }
        scheduleAutoRefresh(source: "launch")
    }

    var activeNode: NodeConfig? { config.activeNode }

    var currentLine: ShinkansenLine {
        ShinkansenLine.line(at: config.look.line)
    }

    var preferredColorScheme: ColorScheme? {
        switch config.look.appearance {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    var isConnectedOrConnecting: Bool {
        vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting
    }

    var statusLabel: String {
        switch vpnStatus {
        case .connected: return "已连接"
        case .connecting: return "连接中…"
        case .reasserting: return "重连中…"
        case .disconnecting: return "断开中…"
        case .disconnected: return "未连接"
        case .invalid: return "未配置"
        @unknown default: return "未连接"
        }
    }

    // MARK: - Scene Lifecycle (Battery-Aware Polling)

    func handleScenePhase(_ phase: ScenePhase) {
        isSceneActive = (phase == .active)
        if isSceneActive {
            syncStatusFromCachedManager()
            startTelemetryLoopIfNeeded()
            scheduleAutoRefresh(source: "foreground")
            Task { await resumeDesiredConnectionIfNeeded() }
        } else {
            telemetryTask?.cancel()
            telemetryTask = nil
        }
    }

    /// Coalesced automatic-refresh entry for launch and foregrounding.
    /// A second trigger while one transaction is in flight is dropped:
    /// the in-flight run already covers both checks, and running them
    /// twice raced the hot-switch `isBusy` guard into a full reconnect.
    private func scheduleAutoRefresh(source: String) {
        guard autoRefreshTask == nil else { return }
        autoRefreshTask = Task { [weak self] in
            guard let self else { return }
            await self.runAutoRefresh(source: source)
            self.autoRefreshTask = nil
        }
    }

    private func runAutoRefresh(source: String) async {
        // The real tunnel status must be known before deciding whether
        // a change needs applying to a running tunnel; the placeholder
        // .disconnected would silently defer it.
        if !managerLoaded {
            await loadOrRefreshManager()
        }
        await autoRefreshSubscriptionIfNeeded(source: source)
        await autoRefreshRuleDataIfNeeded(source: source)
    }

    /// Persists one app-side diagnostic line into the system-log history
    /// (uploaded with the report), so an automatic refresh that applies
    /// a change can be attributed after the fact: which task ran, what
    /// changed, and whether it went through hot-switch or a full
    /// reconnect. Previously none of this was recorded (log id=74).
    private func appendAppDiagnosticLine(_ line: String) {
        guard config.logSettings.systemEnabled else { return }
        let ts = ISO8601DateFormatter().string(from: Date())
        logState = LogHistory.appendingCoreLine("[\(ts)] app: \(line)", to: logState)
        persistLogs()
    }

    /// Applies a config/rule-data change to the running tunnel:
    /// hot-switch first (tunnel interface and Mesh stay up), full
    /// reconnect only as fallback. Waits briefly for an in-flight
    /// connect/switch transaction instead of failing the hot-switch on
    /// `isBusy` and then no-op'ing the fallback connect on the same
    /// guard, which left the change silently unapplied.
    private func applyConfigChange(to node: NodeConfig, reason: String,
                                   skipIfRulesAlreadyApplied: Bool = false) async {
        guard isConnectedOrConnecting else {
            appendAppDiagnosticLine("\(reason): change deferred, tunnel not connected")
            return
        }
        var waitedMs = 0
        while isBusy && waitedMs < 10_000 {
            try? await Task.sleep(for: .milliseconds(500))
            waitedMs += 500
        }
        guard isConnectedOrConnecting else {
            appendAppDiagnosticLine("\(reason): change deferred, tunnel disconnected while waiting")
            return
        }
        // A concurrent connect/hot-switch may already have shipped the
        // new rule data; re-applying would reset the engine session
        // for nothing.
        if skipIfRulesAlreadyApplied && !appliedRulesFingerprint.isEmpty && !hasPendingRuleChanges {
            appendAppDiagnosticLine("\(reason): already applied by concurrent connect/switch, skipping")
            return
        }
        if vpnStatus == .connected && !isBusy {
            appendAppDiagnosticLine("\(reason): applying via hotSwitch node=\(node.name)")
            if await tryHotSwitch(to: node) {
                appendAppDiagnosticLine("\(reason): applied via hotSwitch")
                return
            }
            appendAppDiagnosticLine("\(reason): hotSwitch failed (rolledBack=\(lastHotSwitchRolledBack) busy=\(isBusy) pendingRecycle=\(pendingPostUpdateRecycle)), falling back to full reconnect")
        } else {
            appendAppDiagnosticLine("\(reason): hotSwitch unavailable (status=\(Self.statusName(vpnStatus)) busy=\(isBusy)), full reconnect")
        }
        await connect(node: node)
        appendAppDiagnosticLine("\(reason): full reconnect issued status=\(Self.statusName(vpnStatus))")
    }

    // MARK: - VPN Control

    func toggleConnection() async {
        if isConnectedOrConnecting {
            await disconnect()
        } else if let node = activeNode {
            await connect(node: node)
        } else {
            showToast("请先前往「节点」添加服务器", kind: .warning)
        }
    }

    private func resolveProxyAndExit(for node: NodeConfig) -> (standalone: UpstreamProxyConfig?, chained: UpstreamProxyConfig?, meshExitSpec: String, error: String?) {
        if node.nodeType == .socks5 || node.nodeType == .http {
            guard let ep = ServerEndpoint.parse(node.server) else {
                return (nil, nil, "", nil)
            }
            let sp = UpstreamProxyConfig(
                protocol: node.nodeType.rawValue,
                host: ep.host,
                port: ep.port,
                username: node.proxyUsername,
                password: node.password
            )
            return (sp, nil, "", nil)
        }
        let spec = node.exitSpec.trimmingCharacters(in: .whitespacesAndNewlines)
        if spec.lowercased().hasPrefix("mesh:") {
            var meshName = String(spec.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines)
            if !meshName.isEmpty && !meshName.contains(">") {
                // Always route Entry -> Exit. Node names match Mesh names, so build the
                // relay spec directly; telemetry (when present) only canonicalizes the
                // entry name's casing/format. Never fall back to a bare exit name: that
                // silently makes the phone dial the exit directly, bypassing the entry.
                let cleanNodeName = node.name.replacingOccurrences(of: "-v6", with: "", options: .caseInsensitive)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                var entryName = cleanNodeName
                if let peers = telemetry?.meshPeers {
                    for entry in peers {
                        let rawLabel = entry.split(separator: "|", maxSplits: 1).first.map(String.init) ?? ""
                        let peerName: String = {
                            if let r = rawLabel.range(of: " ("), rawLabel.hasSuffix(")") {
                                return String(rawLabel[..<r.lowerBound])
                            }
                            return rawLabel
                        }()
                        if peerName.lowercased() == cleanNodeName.lowercased() {
                            entryName = peerName
                            break
                        }
                    }
                }
                if entryName.isEmpty {
                    return (nil, nil, "", "无法确定入口节点名称，出口 relay 无法建立，已阻止直连出口")
                }
                if entryName.lowercased() != meshName.lowercased() {
                    meshName = "\(entryName)>\(meshName)"
                }
            }
            return (nil, nil, meshName, nil)
        }
        if spec.lowercased().hasPrefix("proxy_uri:") {
            let uriStr = String(spec.dropFirst(10)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let comps = URLComponents(string: uriStr), let host = comps.host, !host.isEmpty {
                let sch = (comps.scheme ?? "socks5").lowercased()
                let isHTTP = sch == "http" || sch == "https"
                let port = UInt16(comps.port ?? (isHTTP ? (sch == "https" ? 443 : 8080) : 1080))
                let cp = UpstreamProxyConfig(
                    protocol: isHTTP ? "http" : "socks5",
                    host: host.trimmingCharacters(in: CharacterSet(charactersIn: "[]")),
                    port: port,
                    username: comps.user ?? "",
                    password: comps.password ?? ""
                )
                return (nil, cp, "", nil)
            }
        }
        if spec.lowercased().hasPrefix("proxy:") {
            let targetID = String(spec.dropFirst(6)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let pNode = config.nodes.first(where: { $0.id == targetID && ($0.nodeType == .socks5 || $0.nodeType == .http) }),
               let ep = ServerEndpoint.parse(pNode.server) {
                let cp = UpstreamProxyConfig(
                    protocol: pNode.nodeType.rawValue,
                    host: ep.host,
                    port: ep.port,
                    username: pNode.proxyUsername,
                    password: pNode.password
                )
                return (nil, cp, "", nil)
            }
        }
        return (nil, nil, "", nil)
    }

    /// Mesh entry name for a node (node names match Mesh names), canonicalized
    /// against live telemetry casing when available. Used to splice bare lane
    /// specs (`lane:osaka`) into `entry>osaka` relay specs.
    func meshEntryName(for node: NodeConfig) -> String {
        let cleanNodeName = node.name.replacingOccurrences(of: "-v6", with: "", options: .caseInsensitive)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        if let peers = telemetry?.meshPeers {
            for entry in peers {
                let rawLabel = entry.split(separator: "|", maxSplits: 1).first.map(String.init) ?? ""
                let peerName: String = {
                    if let r = rawLabel.range(of: " ("), rawLabel.hasSuffix(")") {
                        return String(rawLabel[..<r.lowerBound])
                    }
                    return rawLabel
                }()
                if peerName.lowercased() == cleanNodeName.lowercased() {
                    return peerName
                }
            }
        }
        return cleanNodeName
    }

    /// Enabled rule lane specs (`lane:<spec>` actions in custom/module/list rules).
    var configuredLaneSpecs: [String] {
        var specs = Set<String>()
        for r in config.customRules where r.enabled {
            if let spec = CustomRuleEngine.laneSpec(of: r.action) { specs.insert(spec) }
        }
        for mod in config.modules where mod.enabled {
            for r in mod.rules where r.enabled {
                if let spec = CustomRuleEngine.laneSpec(of: r.action) { specs.insert(spec) }
            }
        }
        return specs.sorted()
    }

    private func isPrivateMeshIP(_ ip: String) -> Bool {
        let s = ip.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.hasPrefix("10.") else { return false }
        let parts = s.split(separator: ".")
        return parts.count == 4 && parts.allSatisfy { Int($0) != nil }
    }

    private func publicHostForMeshTarget(_ target: String) -> String? {
        let want = target.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !want.isEmpty else { return nil }
        for n in config.nodes where n.nodeType == .tsubasa {
            let normName = n.name.lowercased().replacingOccurrences(of: "-v6", with: "").trimmingCharacters(in: .whitespacesAndNewlines)
            if normName == want, let host = ServerEndpoint.parse(n.server)?.host, !host.isEmpty, !isPrivateMeshIP(host) {
                return host
            }
        }
        return nil
    }

    func exitDisplayLabel(for node: NodeConfig) -> String? {
        if node.nodeType == .socks5 || node.nodeType == .http { return nil }
        let spec = node.exitSpec.trimmingCharacters(in: .whitespacesAndNewlines)
        if spec.lowercased().hasPrefix("mesh:") {
            let m = String(spec.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines)
            return m.isEmpty ? nil : "组网:\(m)"
        }
        if spec.lowercased().hasPrefix("proxy_uri:") {
            let u = String(spec.dropFirst(10))
            if let host = URLComponents(string: u)?.host, !host.isEmpty {
                return "代理:\(host)"
            }
        }
        if spec.lowercased().hasPrefix("proxy:") {
            let tid = String(spec.dropFirst(6)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let pNode = config.nodes.first(where: { $0.id == tid }) {
                return "代理:\(pNode.name)"
            }
        }
        if !node.exitLabel.isEmpty {
            return "出口:\(node.exitLabel)"
        }
        if !node.exitIP.isEmpty && !isPrivateMeshIP(node.exitIP) {
            return "出口:\(node.exitIP)"
        }
        return nil
    }

    func exitDisplayIP(for node: NodeConfig) -> String? {
        if node.nodeType == .socks5 || node.nodeType == .http { return nil }
        let spec = node.exitSpec.trimmingCharacters(in: .whitespacesAndNewlines)
        if spec.lowercased().hasPrefix("mesh:") {
            let raw = String(spec.dropFirst(5)).trimmingCharacters(in: .whitespacesAndNewlines)
            let target = (raw.split(separator: ">").last.map(String.init) ?? raw)
                .replacingOccurrences(of: ".internal", with: "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if let pub = publicHostForMeshTarget(target) {
                return pub
            }
            return target.isEmpty ? nil : target
        }
        if spec.lowercased().hasPrefix("proxy:") {
            let tid = String(spec.dropFirst(6)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let pNode = config.nodes.first(where: { $0.id == tid }) {
                return ServerEndpoint.parse(pNode.server)?.host ?? pNode.name
            }
        }
        if spec.lowercased().hasPrefix("proxy_uri:") {
            let u = String(spec.dropFirst(10)).trimmingCharacters(in: .whitespacesAndNewlines)
            if let host = URLComponents(string: u)?.host, !host.isEmpty {
                return host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
            }
            if !node.exitLabel.isEmpty { return node.exitLabel }
            if !node.exitIP.isEmpty && !isPrivateMeshIP(node.exitIP) { return node.exitIP }
        }
        if !node.exitIP.isEmpty && !isPrivateMeshIP(node.exitIP) {
            return node.exitIP
        }
        if !node.exitLabel.isEmpty {
            return node.exitLabel
        }
        return nil
    }

    var currentRulesFingerprint: String {
        // Length-prefixed fields + content hashes (I5): separator
        // characters inside values can no longer collide, and
        // list/geosite/geoip contribute their actual content.
        func field(_ s: String) -> String { "\(s.utf8.count):\(s)" }
        let rulesPart = config.customRules.map {
            [field($0.enabled ? "1" : "0"), field($0.kind.rawValue), field($0.value),
             field($0.action), field($0.noResolve ? "1" : "0")].joined()
        }.joined()
        let cidrsPart = config.directCIDRs.map(field).joined()
        let listPart = cachedListRules.keys.sorted().map { k in
            field(k) + field(ErrorLogUploadThrottle.fingerprint(
                (cachedListRules[k]?.entries ?? []).map { "\($0.kind)|\($0.value)|\($0.noResolve ? 1 : 0)" }
                    .joined(separator: "\n")))
        }.joined()
        let geositePart = cachedGeosite.keys.sorted().map { k in
            field(k) + field(ErrorLogUploadThrottle.fingerprint(
                cachedGeosite[k]?.packedBase64 ?? ""))
        }.joined()
        let parts = [
            field(config.fakeIPEnabled ? "1" : "0"),
            config.fakeIPFilter.map(field).joined(),
            field(ErrorLogUploadThrottle.fingerprint(config.geoipCNPackedBase64)),
            field(rulesPart), field(cidrsPart),
            field(modulesFingerprint), field(mitmFingerprint),
            field(listPart), field(geositePart),
        ]
        return ErrorLogUploadThrottle.fingerprint(parts.joined())
    }

    var hasPendingRuleChanges: Bool {
        !appliedRulesFingerprint.isEmpty && currentRulesFingerprint != appliedRulesFingerprint
    }

    /// Content fingerprint of the installed modules (excluding the
    /// `updatedAt` re-stamp on every download, so re-installing identical
    /// content does not light up 「应用并重连」).
    var modulesFingerprint: String {
        // Identity-free: nested rule/rewrite/script UUIDs are re-minted
        // on every module parse, so raw JSON differed on every sync.
        let modules = config.modules.map(\.normalizedForContentFingerprint)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = (try? encoder.encode(modules)) ?? Data()
        return ErrorLogUploadThrottle.fingerprint(String(decoding: data, as: UTF8.self))
    }

    /// Content fingerprint of the HTTPS-decryption page (switches, CA
    /// identity, hostname whitelist, rewrites). The CA private key itself
    /// never enters the fingerprint; its public fingerprint identifies it.
    var mitmFingerprint: String {
        let mitm = config.mitm.normalizedForContentFingerprint
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = (try? encoder.encode(mitm)) ?? Data()
        return ErrorLogUploadThrottle.fingerprint(String(decoding: data, as: UTF8.self))
    }

    /// Modules page changed since the tunnel was (re)started with it.
    var hasPendingModuleChanges: Bool {
        !appliedModulesFingerprint.isEmpty && modulesFingerprint != appliedModulesFingerprint
    }

    /// HTTPS-decryption page changed since the tunnel was (re)started.
    var hasPendingMitMChanges: Bool {
        !appliedMitMFingerprint.isEmpty && mitmFingerprint != appliedMitMFingerprint
    }

    private func buildTunnelConfig(for node: NodeConfig) async -> (config: TunnelConfig?, error: String?) {
        let server = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
        let password = node.password.trimmingCharacters(in: .whitespacesAndNewlines)
        guard ServerEndpoint.parse(server) != nil else {
            return (nil, "服务器地址无效，请检查 主机:端口")
        }
        let isStandaloneProxy = (node.nodeType == .socks5 || node.nodeType == .http)
        if !isStandaloneProxy {
            guard !password.isEmpty else {
                return (nil, "请先填写连接密钥")
            }
            do {
                _ = try ConfigParsers.parsePortRange(node.portHop)
                _ = try ConfigParsers.parsePorts(node.serverPorts)
                if !node.serverPorts.isEmpty && (node.transport == "tcp" || node.transport == "faketcp") {
                    throw NSError(domain: "Yamabiko", code: 14, userInfo: [NSLocalizedDescriptionKey: "ports= 仅支持 UDP / auto / faketcp-auto 传输"])
                }
            } catch {
                return (nil, error.localizedDescription)
            }
        }

        let pskHex = isStandaloneProxy ? "" : await derivePSKHexCached(password: password)
        let resolved = resolveProxyAndExit(for: node)
        if let err = resolved.error {
            return (nil, err)
        }
        // Direct mode ignores meshExitSpec in the engine; an exit setting must not
        // silently degrade to local direct, so force rule mode for this tunnel.
        // Lane rules likewise only take effect in rule mode (global/direct would
        // bypass rule evaluation entirely), so they force it too.
        let hasExit = !resolved.meshExitSpec.isEmpty || resolved.chained != nil
        let hasLanes = !configuredLaneSpecs.isEmpty && resolved.standalone == nil
        let effectivePolicy: RoutingPolicy = ((config.routingPolicy == .direct && hasExit) || (config.routingPolicy != .rule && hasLanes))
            ? .rule : config.routingPolicy
        var cfg = node.toTunnelConfig(
            pskHex: pskHex,
            deviceTunAddr: config.deviceTunAddr,
            routingPolicy: effectivePolicy,
            strictPrivacyDNS: config.strictPrivacyDNS,
            directIPv6Enabled: config.directIPv6Enabled,
            udpUnknownDirectPreferred: false, // UDP 自动判定：国内直连，国外/未知走代理，无开关
            dnsSettings: config.dnsSettings,
            standaloneProxy: resolved.standalone,
            chainedProxy: resolved.chained,
            meshExitSpec: resolved.meshExitSpec,
            meshEntryName: configuredLaneSpecs.isEmpty ? "" : meshEntryName(for: node)
        )
        // Blackhole fallback nodes: IPv6-literal tsubasa nodes survive
        // the cellular IPv4 UDP filtering that blackholes IPv4 nodes
        // (field logs id=41/47). The engine switches to one only after
        // the dead streak proves TCP/TLS escalation also failed.
        // Skipped when an exit/chain is configured (switching entry
        // would silently change exit semantics) and in direct mode.
        if !isStandaloneProxy, !hasExit, effectivePolicy != .direct {
            var fallbacks: [TunnelConfig] = []
            for cand in config.nodes where cand.id != node.id
                && cand.nodeType == .tsubasa
                && cand.exitSpec.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && !cand.password.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                guard let ep = ServerEndpoint.parse(cand.server.trimmingCharacters(in: .whitespacesAndNewlines)),
                      ep.host.contains(":") else { continue }
                let candPSK = await derivePSKHexCached(
                    password: cand.password.trimmingCharacters(in: .whitespacesAndNewlines))
                fallbacks.append(cand.toTunnelConfig(
                    pskHex: candPSK,
                    deviceTunAddr: config.deviceTunAddr,
                    routingPolicy: effectivePolicy,
                    strictPrivacyDNS: config.strictPrivacyDNS,
                    directIPv6Enabled: config.directIPv6Enabled,
                    udpUnknownDirectPreferred: false,
                    dnsSettings: config.dnsSettings
                ))
                if fallbacks.count >= 2 { break }
            }
            cfg.fallbacks = fallbacks
        }
        return (cfg, nil)
    }

    private func tryHotSwitch(to node: NodeConfig) async -> Bool {
        guard vpnStatus == .connected, !pendingPostUpdateRecycle, !isBusy else { return false }
        isBusy = true
        defer { isBusy = false }

        // Geosite/list data must be in cache before the payload is built;
        // the hourly auto-refresh throttle otherwise leaves a first
        // connect after adding a geosite rule with 0 categories loaded.
        if config.geositeDownloadEnabled && referencedGeositeRefs().contains(where: { cachedGeosite[$0.baseKey] == nil }) {
            _ = await refreshRuleData(force: false)
        }
        let built = await buildTunnelConfig(for: node)
        guard let tunnelCfg = built.config else {
            if let msg = built.error { showToast(msg, kind: .error) }
            return false
        }
        // Audit P0-12: hot switch must carry the same rules/MitM
        // payloads a fresh connect sends; previously only the node
        // config went over and the fingerprints below were marked
        // applied while the extension kept the old rules/MitM.
        // nil in the envelope is authoritative clear/disable. If a
        // payload cannot be encoded, fail the switch (caller falls
        // back to a full connect) instead of faking the apply.
        let mitmCore = buildMergedMitMConfig()
        var mitmZ: String?
        if mitmCore.isActive {
            guard let encoded = mitmCore.encodeCompressed() else { return false }
            mitmZ = encoded
        }
        guard let rulesZ = encodeCustomRulesFittingBudget(baseConfig: [:]) else {
            return false
        }
        let envelope = HotSwitchEnvelope(config: tunnelCfg,
                                         customRulesZ: rulesZ,
                                         mitmConfigZ: mitmZ)
        guard let payloadData = try? JSONEncoder().encode(envelope) else { return false }
        let b64 = payloadData.base64EncodedString()
        let res = await queryTunnelIPC(cmd: "switch:\(b64)", timeoutSeconds: 25.0)
        lastHotSwitchRolledBack = (res.error ?? "").contains("rolled-back") || (res.data.flatMap { String(data: $0, encoding: .utf8) } ?? "").contains("rolled-back")
        guard let data = res.data,
              let snap = try? JSONDecoder().decode(TelemetrySnapshot.self, from: data) else {
            return false
        }
        config.activeID = node.id
        saveConfig()
        // Only mark rules/modules/MitM applied when the extension
        // confirms it applied the envelope payloads (P0-12);
        // otherwise the 「应用并重连」 buttons stay lit, truthfully.
        if snap.hotSwitchApplied == true {
            markAppliedFingerprints()
        }
        resetMetricsBuffers()
        telemetry = snap
        problem = nil
        clearIPCError()
        return true
    }

    func setNodeExit(_ node: NodeConfig, exitSpec: String) async {
        guard let idx = config.nodes.firstIndex(where: { $0.id == node.id }) else { return }
        config.nodes[idx].exitSpec = exitSpec
        config.nodes[idx].localExitOverride = !exitSpec.isEmpty
        // Direct routing mode ignores the exit entirely; switch to rule mode so the
        // exit actually takes effect instead of silently staying local-direct.
        var switchedToRule = false
        if !exitSpec.isEmpty && config.routingPolicy == .direct {
            config.routingPolicy = .rule
            switchedToRule = true
        }
        let updated = config.nodes[idx]
        saveConfig()
        let label = exitDisplayLabel(for: updated) ?? "直连出口"
        showToast("已设置「\(updated.name)」出口：\(label)" + (switchedToRule ? "（已自动切换为规则模式）" : ""))
        if updated.id == config.activeID && vpnStatus == .connected {
            if !(await tryHotSwitch(to: updated)) {
                await connect(node: updated)
            }
        }
    }

    func connect(node: NodeConfig, automatic: Bool = false) async {
        guard !isBusy else { return }
        // Claim busy BEFORE any await: previously isBusy was set only
        // after geosite/build awaits, so two concurrent connect() calls
        // (foreground resume + scheduled reconnect) both passed the guard
        // and each tore the tunnel down (log id=48: two app-restart
        // teardowns 3s apart interrupting a speed test).
        isBusy = true
        defer { isBusy = false }
        // A: background execution for the whole connect transaction
        // (geosite refresh, old-tunnel stop, save/load, startVPNTunnel).
        let bgGuard = BackgroundTaskGuard(name: "yamabiko.connect")
        defer { bgGuard.end() }
        let prevDesired = desiredConnected
        // B: persist intent BEFORE any On-Demand disable window below, so
        // a kill mid-switch is recoverable on next launch/foreground.
        desiredConnected = true
        UserDefaults.standard.set(true, forKey: Self.desiredConnectedKey)
        if !automatic {
            reconnectTask?.cancel()
            reconnectTask = nil
            reconnectAttempt = 0
        }
        // Geosite/list data must be in cache before the payload is built;
        // the hourly auto-refresh throttle otherwise leaves a first
        // connect after adding a geosite rule with 0 categories loaded.
        if config.geositeDownloadEnabled && referencedGeositeRefs().contains(where: { cachedGeosite[$0.baseKey] == nil }) {
            _ = await refreshRuleData(force: false)
        }
        let built = await buildTunnelConfig(for: node)
        guard let tunnelCfg = built.config else {
            // Validation failed before touching the tunnel: restore
            // intent/selection instead of leaving them half-moved.
            if !automatic {
                desiredConnected = prevDesired
                UserDefaults.standard.set(prevDesired, forKey: Self.desiredConnectedKey)
            }
            if let msg = built.error { showToast(msg, kind: .error) }
            return
        }

        guard let payloadData = try? JSONEncoder().encode(tunnelCfg),
              let payloadJSON = String(data: payloadData, encoding: .utf8) else {
            if !automatic {
                desiredConnected = prevDesired
                UserDefaults.standard.set(prevDesired, forKey: Self.desiredConnectedKey)
            }
            showToast("无法序列化隧道配置", kind: .error)
            return
        }

        do {
            let mgr = try await ensureManager()
            // If a tunnel is already running (e.g. seamless node/policy switch or first connect after app update),
            // cleanly stop and await `.disconnected` before starting the new configuration.
            if pendingPostUpdateRecycle || (mgr.connection.status != .disconnected && mgr.connection.status != .invalid) {
                let needsStop = mgr.connection.status != .disconnected && mgr.connection.status != .invalid
                if needsStop {
                    // Capture the old session's log tail before the
                    // extension exits; the new session then appends behind
                    // a separator instead of replacing history.
                    if vpnStatus == .connected {
                        await refreshLogs()
                        await refreshFlows()
                    }
                    markCoreLogSessionClosed()
                    plannedStopInProgress = true
                    plannedRestartInProgress = true
                    userInitiatedDisconnect = true
                    expectingTunnelStart = false
                    // An always-on demand rule would immediately relaunch the old profile.
                    // Disable it persistently before replacing the node configuration.
                    mgr.isOnDemandEnabled = false
                    try? await mgr.saveToPreferences()
                    try? await mgr.loadFromPreferences()
                    mgr.connection.stopVPNTunnel()
                    let deadline = Date().addingTimeInterval(5.0)
                    while Date() < deadline {
                        let st = mgr.connection.status
                        if st == .disconnected || st == .invalid { break }
                        try? await Task.sleep(for: .milliseconds(60))
                    }
                    let oldStatus = mgr.connection.status
                    plannedStopInProgress = false
                    expectingTunnelStart = false
                    guard oldStatus == .disconnected || oldStatus == .invalid else {
                        // B: do not leave On-Demand persistently disabled
                        // with desiredConnected=true; nehelper must be
                        // able to recover the tunnel while suspended.
                        mgr.isOnDemandEnabled = true
                        try? await mgr.saveToPreferences()
                        try? await mgr.loadFromPreferences()
                        showToast("旧 VPN 会话正在断开，请稍后重试", kind: .warning)
                        return
                    }
                    userInitiatedDisconnect = false
                }
                if pendingPostUpdateRecycle {
                    try? await Task.sleep(for: .milliseconds(250))
                }
            }

            let proto = NETunnelProviderProtocol()
            let extID = Self.resolveProviderBundleIdentifier()
            let ipcToken = UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            // currentIPCToken is only adopted after the profile
            // save succeeds, so a failed connect cannot strand IPC
            // on a token the running extension never saw (I4).
            proto.providerBundleIdentifier = extID
            proto.serverAddress = "Yamabiko"
            var provCfg: [String: Any] = [
                "config": payloadJSON,
                "ipc_token": ipcToken,
            ]
            // Exclude all configured node IPs (IPv4 /32 & IPv6 /128) so direct latency probing
            // works for every node even while the tunnel is active.
            var peerHosts: [String] = []
            var seenHosts = Set<String>()
            // Active + fallback hosts first so the cap can never
            // drop the hosts that must stay outside utun (H18).
            var orderedNodes = [node]
            orderedNodes += config.nodes.filter { $0.id != node.id }
            for n in orderedNodes {
                guard let ep = ServerEndpoint.parse(n.server) else { continue }
                let h = ep.host
                if !h.isEmpty, seenHosts.insert(h).inserted {
                    peerHosts.append(h)
                    if peerHosts.count >= 128 { break }
                }
            }
            for fb in tunnelCfg.fallbacks {
                if let h = ServerEndpoint.parse(fb.server)?.host,
                   !h.isEmpty, seenHosts.insert(h).inserted, peerHosts.count < 128 {
                    peerHosts.insert(h, at: min(1, peerHosts.count))
                }
            }
            if !peerHosts.isEmpty {
                provCfg["peer_hosts"] = peerHosts
            }
            let mitmCore = buildMergedMitMConfig()
            if mitmCore.isActive, let mitmZ = mitmCore.encodeCompressed() {
                provCfg["mitm_config_z"] = mitmZ
            }
            guard let compressed = encodeCustomRulesFittingBudget(baseConfig: provCfg) else {
                showToast("规则数据过大，无法下发，请减少规则/模块后重试", kind: .error)
                return
            }
            provCfg["custom_rules_z"] = compressed
            provCfg["mesh_enabled"] = config.meshEnabled || !tunnelCfg.meshExitSpec.isEmpty || !configuredLaneSpecs.isEmpty
            let subTrim = config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
            if !subTrim.isEmpty, let subURL = URL(string: subTrim) {
                var comps = URLComponents(url: subURL, resolvingAgainstBaseURL: false)
                if let p = comps?.path, p.hasSuffix("/nodes.txt") {
                    comps?.path = String(p.dropLast("/nodes.txt".count)) + "/mesh-invite"
                    comps?.query = nil
                    comps?.fragment = nil
                    comps?.user = nil
                    comps?.password = nil
                    if let meshURL = comps?.url?.absoluteString {
                        provCfg["mesh_invite_url"] = meshURL
                        let rawID = DeviceIdentity.deviceID.replacingOccurrences(of: "ios-", with: "")
                        let devShort = String(rawID.prefix(6)).lowercased()
                        provCfg["mesh_device_name"] = "iphone-\(devShort)"
                    }
                }
            }
            proto.providerConfiguration = provCfg
            mgr.protocolConfiguration = proto
            mgr.localizedDescription = Self.tunnelDescription
            mgr.isEnabled = true
            // Keep the packet tunnel alive across app backgrounding and recover from
            // transient NetworkExtension/provider terminations without waiting for the
            // foreground UI. Explicit Disconnect below removes this rule first.
            let connectRule = NEOnDemandRuleConnect()
            connectRule.interfaceTypeMatch = .any
            mgr.onDemandRules = [connectRule]
            mgr.isOnDemandEnabled = true

            try await mgr.saveToPreferences()
            try await mgr.loadFromPreferences()
            self.manager = mgr
            currentIPCToken = ipcToken
            if config.activeID != node.id {
                config.activeID = node.id
                saveConfig()
            }
            observeVPNStatus(for: mgr)

            resetMetricsBuffers()
            problem = nil
            clearIPCError()
            ipcChannel = "none"
            ipcTransportNote = ""
            lastDisconnectError = nil
            userInitiatedDisconnect = false
            plannedStopInProgress = false
            expectingTunnelStart = true
            desiredConnected = true
            UserDefaults.standard.set(true, forKey: Self.desiredConnectedKey)
            try mgr.connection.startVPNTunnel()
            markAppliedFingerprints()
            syncStatusFromCachedManager()
        } catch {
            expectingTunnelStart = false
            plannedStopInProgress = false
            let nsErr = error as NSError
            let msg = Self.formatConnectionError(error.localizedDescription)
            if nsErr.domain == "NEVPNConnectionErrorDomain" && nsErr.code == 12 && reconnectAttempt == 0 && desiredConnected {
                // Silent retry for transient post-update / extension handoff code 12 on first connect.
                scheduleAutomaticReconnect()
            } else if automatic {
                lastDisconnectError = msg
            } else {
                recordError(msg)
                scheduleAutomaticReconnect()
            }
        }
    }

    func disconnect() async {
        guard !isBusy else { return }
        let bgGuard = BackgroundTaskGuard(name: "yamabiko.disconnect")
        defer { bgGuard.end() }
        isBusy = true
        defer { isBusy = false }

        userInitiatedDisconnect = true
        plannedStopInProgress = true
        plannedRestartInProgress = false
        desiredConnected = false
        UserDefaults.standard.set(false, forKey: Self.desiredConnectedKey)
        reconnectTask?.cancel()
        reconnectTask = nil
        reconnectAttempt = 0
        expectingTunnelStart = false
        clearIPCError()
        // Fetch the last batch of core logs before the extension exits;
        // after stopVPNTunnel its in-memory ring is gone.
        if vpnStatus == .connected {
            await refreshLogs()
            await refreshFlows()
        }
        if vpnStatus != .disconnected && vpnStatus != .invalid {
            markCoreLogSessionClosed()
        }
        if let mgr = manager {
            // With on-demand enabled a bare stopVPNTunnel() is immediately undone by
            // nehelper. Persist the user's intent first, then stop the active session.
            mgr.isOnDemandEnabled = false
            do {
                try await mgr.saveToPreferences()
                try await mgr.loadFromPreferences()
            } catch {
                recordError("保存断开设置失败：\(error.localizedDescription)")
            }
            mgr.connection.stopVPNTunnel()
        }
        syncStatusFromCachedManager()
        resetMetricsBuffers()
    }

    func setRoutingPolicy(_ policy: RoutingPolicy) async {
        guard config.routingPolicy != policy else { return }
        config.routingPolicy = policy
        saveConfig()
        if policy != .rule && !configuredLaneSpecs.isEmpty {
            showToast("已切换为\(policy.title)（存在指定出口规则，隧道仍按规则模式运行）", kind: .warning)
        } else {
            showToast("已切换为\(policy.title)")
        }

        if vpnStatus == .connected, let node = activeNode {
            if await tryHotSwitch(to: node) { return }
            await connect(node: node)
        } else if isConnectedOrConnecting, let node = activeNode {
            await connect(node: node)
        }
    }

    /// Applies a DNS preset / strict-privacy change: persisted immediately,
    /// then hot-switched inside the running tunnel when connected (the
    /// extension rebuilds its DNS interceptor, refreshes excludedRoutes,
    /// and clears probe verdicts when the probe endpoint changed), falling
    /// back to a full reconnect when the hot switch fails.
    func setDNSSettings(_ settings: DNSSettings, strictPrivacyDNS: Bool? = nil) async {
        if let error = settings.validationError {
            showToast(error, kind: .error)
            return
        }
        let newStrict = strictPrivacyDNS ?? config.strictPrivacyDNS
        guard settings != config.dnsSettings || newStrict != config.strictPrivacyDNS else { return }
        let presetChanged = settings != config.dnsSettings
        config.dnsSettings = settings
        config.strictPrivacyDNS = newStrict
        saveConfig()
        if presetChanged {
            showToast("DNS 已切换为「\(settings.preset.title)」")
        } else {
            showToast(newStrict ? "严格隐私 DNS 已开启" : "严格隐私 DNS 已关闭")
        }

        if vpnStatus == .connected, let node = activeNode {
            if await tryHotSwitch(to: node) { return }
            await connect(node: node)
        } else if isConnectedOrConnecting, let node = activeNode {
            await connect(node: node)
        }
    }

    /// Applies the "启用 IPv6" toggle: persisted immediately, then
    /// hot-switched inside the running tunnel when connected (the extension
    /// rebuilds its DNS interceptor and re-applies network settings so the
    /// IPv6 default-route claim appears/disappears), falling back to a full
    /// reconnect when the hot switch fails.
    func setDirectIPv6Enabled(_ enabled: Bool) async {
        guard config.directIPv6Enabled != enabled else { return }
        config.directIPv6Enabled = enabled
        saveConfig()
        showToast(enabled ? "IPv6 已启用" : "IPv6 已关闭")

        if vpnStatus == .connected, let node = activeNode {
            if await tryHotSwitch(to: node) { return }
            await connect(node: node)
        } else if isConnectedOrConnecting, let node = activeNode {
            await connect(node: node)
        }
    }

    func setMeshEnabled(_ enabled: Bool) async {
        guard config.meshEnabled != enabled else { return }
        config.meshEnabled = enabled
        saveConfig()
        showToast(enabled ? "Tsubasa Mesh 组网已开启" : "Tsubasa Mesh 组网已关闭")
        if isConnectedOrConnecting, let node = activeNode {
            await connect(node: node)
        }
    }

    /// Triggers an instant in-tunnel Mesh reconnect (rebinds UDP door, resets sessions/talks,
    /// and refreshes /32 routes) without disconnecting the parent VPN tunnel.
    func reconnectMesh() async {
        guard isConnectedOrConnecting else {
            showToast("请先连接 VPN", kind: .warning)
            return
        }
        let res = await queryTunnelIPC(cmd: "mesh:reconnect")
        if let data = res.data, let snap = try? JSONDecoder().decode(TelemetrySnapshot.self, from: data) {
            telemetry = snap
            showToast("已触发组网重连")
        } else {
            showToast("组网重连失败：\(res.error ?? "无响应")", kind: .error)
        }
    }

    /// Selects a node and seamlessly hot-switches inside the running VPN tunnel when connected.
    func switchNode(_ node: NodeConfig) async {
        let prevID = config.activeID
        let wasDifferent = prevID != node.id
        if wasDifferent && vpnStatus == .connected {
            // Pre-probe target BEFORE tearing healthy session: dead node
            // (log id=50 jp-aliyun handshake timeout) must not kill the
            // working tunnel. Probe fail -> stay on prev node.
            await probeSingleNode(node)
            if let r = probeResults[node.id], !r.ok {
                showToast("「\(node.name)」连不上（\(r.message)），已保留当前节点", kind: .error)
                return
            }
            config.activeID = node.id
            saveConfig()
            if await tryHotSwitch(to: node) {
                showToast("已无感切换到「\(node.name)」")
                return
            }
            if lastHotSwitchRolledBack {
                config.activeID = prevID
                saveConfig()
                showToast("切换到「\(node.name)」失败，已恢复原节点", kind: .error)
                return
            }
            showToast("正在切换到「\(node.name)」…")
            await connect(node: node)
            return
        }
        config.activeID = node.id
        saveConfig()
        if wasDifferent && isConnectedOrConnecting {
            showToast("正在切换到「\(node.name)」…")
            await connect(node: node)
        } else {
            showToast("已切换到「\(node.name)」")
        }
    }

    // MARK: - External Rule Pack Status (Zero Built-in Rules)

    private func syncImportedRuleStatus() {
        ruleVersion = config.rulePackName.isEmpty ? "外部规则" : config.rulePackName
        ruleCount = config.customRules.count + config.directCIDRs.count + config.geoipCNCount
    }

    func clearAllImportedRules() {
        config.customRules = []
        config.directCIDRs = []
        config.fakeIPFilter = []
        config.geoipCNPackedBase64 = ""
        config.geoipCNCount = 0
        config.rulePackName = ""
        cachedListRules = [:]
        cachedGeosite = [:]
        try? FileManager.default.removeItem(at: listCacheURL)
        try? FileManager.default.removeItem(at: listCacheV2URL)
        try? FileManager.default.removeItem(at: geositeCacheURL)
        try? FileManager.default.removeItem(at: rulesCacheURL)
        syncImportedRuleStatus()
        saveConfig()
        showToast("已清空所有外部规则")
        if isConnectedOrConnecting {
            Task { await reconnect() }
        }
    }

    // MARK: - Node & Theme Management

    func importNode(input: String, customName: String = "") throws -> NodeConfig {
        // Recognise (and explain) the pastes this single-node path cannot
        // run, instead of a generic format error: import URLs and
        // vmess/vless/ss/trojan-style links go through the unified
        // clipboard importer, which reports unsupported protocols by name.
        let classified = ClipboardImporter.parse(input, context: .nodes)
        if classified.kind == .url {
            throw NSError(domain: "Yamabiko", code: 20, userInfo: [NSLocalizedDescriptionKey: "这是导入 URL，请用「从剪贴板批量导入」或订阅管理导入"])
        }
        if classified.nodes.isEmpty, let link = classified.unsupportedLinks.first {
            throw NSError(domain: "Yamabiko", code: 21, userInfo: [NSLocalizedDescriptionKey: "已识别 \(link.summary)，但当前引擎暂不支持 \(link.scheme) 协议，未导入"])
        }
        let node = try NodeConfig.parseImport(input, customName: customName)
        config.nodes.append(node)
        config.activeID = node.id
        saveConfig()
        showToast("已导入「\(node.name)」")
        return node
    }

    func saveNode(_ rawNode: NodeConfig) throws {
        var node = rawNode
        node.server = node.server.trimmingCharacters(in: .whitespacesAndNewlines)
        node.password = node.password.trimmingCharacters(in: .whitespacesAndNewlines)
        node.proxyUsername = node.proxyUsername.trimmingCharacters(in: .whitespacesAndNewlines)
        node.name = node.name.trimmingCharacters(in: .whitespacesAndNewlines)
        node.tunAddr = node.tunAddr.trimmingCharacters(in: .whitespacesAndNewlines)
        node.tcpSNI = node.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
        node.look = node.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        node.lookName = node.lookName.trimmingCharacters(in: .whitespacesAndNewlines)
        node.hello = node.hello.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        node.portHop = node.portHop.trimmingCharacters(in: .whitespacesAndNewlines)
        node.serverPorts = node.serverPorts.trimmingCharacters(in: .whitespacesAndNewlines)

        guard ServerEndpoint.parse(node.server) != nil else {
            throw NSError(domain: "Yamabiko", code: 10, userInfo: [NSLocalizedDescriptionKey: "服务器地址必须为 主机:端口"])
        }
        let isStandaloneProxy = (node.nodeType == .socks5 || node.nodeType == .http)
        if !isStandaloneProxy {
            guard !node.password.isEmpty else {
                throw NSError(domain: "Yamabiko", code: 11, userInfo: [NSLocalizedDescriptionKey: "请填写连接密钥"])
            }
            if !node.look.isEmpty {
                // Empty cover domain is valid: SiteChooser rotates the
                // built-in Akamai site pool (and learns per-(site, port)).
                // Only sync lookName/tcpSNI when the user pinned a cover.
                let cover = node.lookName.isEmpty ? node.tcpSNI : node.lookName
                if !cover.isEmpty {
                    node.lookName = cover
                    node.tcpSNI = cover
                }
                node.obfsEnabled = false
            }
            guard node.fakeTCPPort >= 0 && node.fakeTCPPort <= 65535 else {
                throw NSError(domain: "Yamabiko", code: 13, userInfo: [NSLocalizedDescriptionKey: "Fake-TCP 端口必须为 0-65535"])
            }
            _ = try ConfigParsers.parsePortRange(node.portHop)
            // Normalize ports= (443,16100); invalid input is rejected
            // here instead of silently dialing the main port.
            node.serverPorts = try ConfigParsers.parsePorts(node.serverPorts)
                .map(String.init).joined(separator: ",")
            if !node.serverPorts.isEmpty && (node.transport == "tcp" || node.transport == "faketcp") {
                throw NSError(domain: "Yamabiko", code: 14, userInfo: [NSLocalizedDescriptionKey: "ports= 仅支持 UDP / auto / faketcp-auto 传输"])
            }
        } else {
            node.pqEnabled = false
            node.obfsEnabled = false
            node.look = ""
            node.hello = ""
            node.exitSpec = ""
        }
        if node.name.isEmpty {
            node.name = ServerEndpoint.parse(node.server)?.host ?? node.server
        }
        node.paths = max(1, min(8, node.paths))

        if let idx = config.nodes.firstIndex(where: { $0.id == node.id }) {
            config.nodes[idx] = node
            showToast("已更新「\(node.name)」")
        } else {
            config.nodes.append(node)
            showToast("已添加「\(node.name)」")
        }
        config.activeID = node.id
        saveConfig()
    }

    func selectNode(_ node: NodeConfig) {
        config.activeID = node.id
        saveConfig()
    }

    func deleteNode(_ node: NodeConfig) {
        config.nodes.removeAll { $0.id == node.id }
        if config.activeID == node.id {
            config.activeID = config.nodes.first?.id ?? ""
        }
        saveConfig()
        showToast("已删除「\(node.name)」")
    }

    func reconnect() async {
        guard let node = activeNode else { return }
        await connect(node: node)
    }

    func saveConfigPublic() {
        if !saveConfig() {
            reportProblem("配置保存失败，修改可能未持久化")
        }
    }

    private func markAppliedFingerprints() {
        appliedRulesFingerprint = currentRulesFingerprint
        appliedModulesFingerprint = modulesFingerprint
        appliedMitMFingerprint = mitmFingerprint
        UserDefaults.standard.set(
            [appliedRulesFingerprint, appliedModulesFingerprint, appliedMitMFingerprint],
            forKey: Self.appliedFingerprintsKey)
    }

    /// https-only remote fetch (loopback http allowed for local
    /// panel dev) with a streaming size cap (I6): oversized bodies
    /// are aborted while downloading, not after full buffering.
    nonisolated static func isSecureRemoteURL(_ url: URL) -> Bool {
        let scheme = url.scheme?.lowercased() ?? ""
        if scheme == "https" { return url.host?.isEmpty == false }
        let host = url.host?.lowercased() ?? ""
        return scheme == "http" && (host == "127.0.0.1" || host == "localhost")
    }

    nonisolated static func cappedDownload(_ req: URLRequest, maxBytes: Int) async throws -> (Data, URLResponse) {
        guard let url = req.url, isSecureRemoteURL(url) else {
            throw NSError(domain: "Yamabiko", code: 20,
                          userInfo: [NSLocalizedDescriptionKey: "仅允许 https:// 地址（本地 127.0.0.1 除外）"])
        }
        let (bytes, resp) = try await URLSession.shared.bytes(for: req)
        if resp.expectedContentLength > Int64(maxBytes) {
            throw NSError(domain: "Yamabiko", code: 22,
                          userInfo: [NSLocalizedDescriptionKey: "内容过大，已取消下载"])
        }
        var data = Data()
        data.reserveCapacity(min(maxBytes, 1 << 20))
        for try await byte in bytes {
            data.append(byte)
            if data.count > maxBytes {
                throw NSError(domain: "Yamabiko", code: 22,
                              userInfo: [NSLocalizedDescriptionKey: "内容过大，已取消下载"])
            }
        }
        return (data, resp)
    }

    /// Records an error (log + `problem` + auto-upload) and surfaces it as a
    /// floating error toast. `toastText` lets callers keep technical suffixes
    /// (error domain/code) in the log while showing a clean message.
    func recordError(_ message: String, toastText: String? = nil) {
        let trimmed = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if config.logSettings.errorEnabled {
            let ts = ISO8601DateFormatter().string(from: Date())
            logState = LogHistory.appendingError("[\(ts)] \(trimmed)", to: logState)
            persistLogs()
        }
        problem = trimmed
        showToast(toastText ?? trimmed, kind: .error)
        scheduleAutoErrorLogUpload()
    }

    /// Effective diagnostic upload target: manual URL wins, otherwise derived
    /// from the current subscription (panel) URL — zero extra configuration.
    var effectiveErrorUploadURL: URL? {
        ErrorLogUploadResolver.resolve(manualURL: config.errorUploadURL,
                                       subscriptionURL: config.subscriptionURL)
    }

    /// Debounced, throttled, silent automatic upload after an error is
    /// recorded. The automatic upload itself surfaces no toast/problem and
    /// never calls recordError, so it cannot retrigger itself.
    private func scheduleAutoErrorLogUpload() {
        guard config.errorUploadAutoEnabled, effectiveErrorUploadURL != nil else { return }
        autoErrorUploadTask?.cancel()
        autoErrorUploadTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(15))
            guard !Task.isCancelled, let self else { return }
            await self.performAutoErrorLogUpload()
        }
    }

    private func performAutoErrorLogUpload() async {
        guard config.errorUploadAutoEnabled,
              let url = effectiveErrorUploadURL, !uploadingLogs else { return }
        // Fingerprint on timestamp-stripped recent errors so the same failure
        // recurring does not re-upload an identical report.
        let normalized = errorLogs.suffix(20).map { line -> String in
            line.hasPrefix("[") ? String(line.drop(while: { $0 != "]" }).dropFirst()) : line
        }.joined(separator: "\n")
        let hash = ErrorLogUploadThrottle.fingerprint(normalized)
        let now = Date()
        guard autoErrorUploadThrottle.shouldUpload(reportHash: hash, now: now) else { return }
        // Record the attempt up front: a failing endpoint must not be retried
        // on every subsequent error inside the throttle window.
        autoErrorUploadThrottle.recordUpload(reportHash: hash, now: now)
        _ = await performErrorLogUpload(url: url, manual: false)
    }

    // MARK: - Subscription Sync (Panel Protocol + Layer 1 Device Binding + Layer 2 Rotation)

    private func autoRefreshSubscriptionIfNeeded(source: String) async {
        let urlStr = config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !urlStr.isEmpty else { return }
        let interval = Double(max(1, min(168, config.checkIntervalHours))) * 3600.0
        guard AutoRefreshPolicy.isDue(lastCheckAt: lastSubCheckAt, now: Date(), interval: interval) else {
            return
        }
        appendAppDiagnosticLine("auto-refresh source=\(source) task=subscription due intervalHours=\(config.checkIntervalHours)")
        await refreshSubscription(silent: true, trigger: "auto-\(source)")
    }

    func refreshSubscription(silent: Bool = false, trigger: String = "manual") async {
        let urlStr = config.subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: urlStr), Self.isSecureRemoteURL(url) else {
            if !silent { reportProblem("订阅地址无效，请输入正确的 https://.../nodes.txt") }
            return
        }
        guard !refreshingSub else { return }
        refreshingSub = true
        defer { refreshingSub = false }

        do {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 15)
            let appVer = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.2.0"
            req.setValue("yamabiko-ios/\(appVer)", forHTTPHeaderField: "User-Agent")
            req.setValue("310.34", forHTTPHeaderField: "X-Yamabiko-Version")
            req.setValue("310", forHTTPHeaderField: "X-Yamabiko-Gen")
            req.setValue("2.3-ios", forHTTPHeaderField: "X-Manager-Version")
            req.setValue(DeviceIdentity.hostName, forHTTPHeaderField: "X-Client-Host")
            req.setValue(DeviceIdentity.deviceID, forHTTPHeaderField: "X-Device-Id")
            req.setValue("no-cache", forHTTPHeaderField: "Cache-Control")

            let (data, response) = try await Self.cappedDownload(req, maxBytes: 4 * 1024 * 1024)
            guard let http = response as? HTTPURLResponse else {
                throw NSError(domain: "YamabikoSub", code: 1, userInfo: [NSLocalizedDescriptionKey: "无效响应"])
            }
            guard (200...299).contains(http.statusCode) else {
                throw NSError(domain: "YamabikoSub", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "订阅请求失败 (HTTP \(http.statusCode))"])
            }
            let body = String(decoding: data, as: UTF8.self)
            let statusHeader = http.value(forHTTPHeaderField: "X-Tsubasa-Status") ?? ""
            let parsed = SubscriptionParser.parse(body: body, statusHeader: statusHeader)
            lastSubCheckAt = Date()
            UserDefaults.standard.set(lastSubCheckAt!.timeIntervalSince1970,
                                      forKey: Self.lastSubCheckAtKey)

            let fmt = DateFormatter()
            fmt.dateFormat = "yyyy-MM-dd HH:mm:ss"
            config.lastSubscriptionUpdate = fmt.string(from: Date())
            config.checkIntervalHours = parsed.checkIntervalHours

            if parsed.isDenied {
                appendAppDiagnosticLine("subscription trigger=\(trigger) denied status=\(parsed.status), disconnecting")
                let reason = parsed.message.isEmpty ? "订阅已被面板拒绝 (\(parsed.status))" : parsed.message
                config.nodes.removeAll { $0.source == .subscription }
                if config.activeNode == nil { config.activeID = config.nodes.first?.id ?? "" }
                saveConfig()
                if isConnectedOrConnecting {
                    await disconnect()
                }
                recordError(reason)
                return
            }

            if !parsed.tunAddr.isEmpty {
                config.deviceTunAddr = parsed.tunAddr
            }

            guard !parsed.nodes.isEmpty else {
                throw NSError(domain: "YamabikoSub", code: 2, userInfo: [NSLocalizedDescriptionKey: "订阅未返回有效节点"])
            }

            var needReconnect = false
            let prevActive = activeNode
            let oldSubNodes = config.nodes.filter { $0.source == .subscription }
            let oldByName = Dictionary(oldSubNodes.map { ($0.name, $0) }, uniquingKeysWith: { a, _ in a })
            let oldByServer = Dictionary(oldSubNodes.map { ($0.server, $0) }, uniquingKeysWith: { a, _ in a })
            var nextSubNodes = parsed.nodes
            for i in nextSubNodes.indices {
                let hasServerExit = !nextSubNodes[i].exitIP.isEmpty || !nextSubNodes[i].exitLabel.isEmpty
                if nextSubNodes[i].exitSpec.isEmpty,
                   let old = oldByName[nextSubNodes[i].name] ?? oldByServer[nextSubNodes[i].server],
                   old.localExitOverride, !old.exitSpec.isEmpty, !hasServerExit {
                    nextSubNodes[i].exitSpec = old.exitSpec
                    nextSubNodes[i].localExitOverride = true
                }
            }
            let manualNodes = config.nodes.filter { $0.source == .manual }
            config.nodes = nextSubNodes + manualNodes

            // Keep previously active node if still present; otherwise pick first (panel preferred_node).
            if let prev = prevActive, prev.source == .subscription {
                if let match = nextSubNodes.first(where: { $0.name == prev.name }) ?? nextSubNodes.first(where: { $0.server == prev.server }) {
                    config.activeID = match.id
                    // Full connection-field comparison (paths/transport/
                    // hello/pq/ports/look/FEC…), not just the old
                    // password/server/portHop/exit subset.
                    if match.connectionFingerprintKey != prev.connectionFingerprintKey {
                        needReconnect = isConnectedOrConnecting
                    }
                } else if let first = nextSubNodes.first {
                    config.activeID = first.id
                    needReconnect = isConnectedOrConnecting
                }
            } else if prevActive == nil, let first = nextSubNodes.first {
                config.activeID = first.id
            }

            saveConfig()
            problem = nil
            // Unified entry: the same subscription refresh also loads the
            // rule pack and remote modules (panel-derived addresses, stale
            // tokens rewritten). Failures stay silent and keep local rules.
            let resourcesChanged = await syncSubscriptionResources(silent: true)
            if !silent {
                showToast("已更新 \(parsed.nodes.count) 个订阅节点")
            }
            if needReconnect || resourcesChanged {
                appendAppDiagnosticLine("subscription trigger=\(trigger) changed nodeConfig=\(needReconnect) resources=\(resourcesChanged) connected=\(isConnectedOrConnecting)")
                if let nextNode = activeNode, isConnectedOrConnecting {
                    showToast("检测到订阅配置变更，正在热切换…")
                    await applyConfigChange(to: nextNode, reason: "subscription trigger=\(trigger)")
                }
            } else {
                appendAppDiagnosticLine("subscription trigger=\(trigger) unchanged")
            }
        } catch {
            appendAppDiagnosticLine("subscription trigger=\(trigger) failed: \(error.localizedDescription)")
            if !silent {
                recordError("更新订阅失败：\(error.localizedDescription)")
            }
        }
    }

    /// Loads rule pack + remote modules together with a subscription
    /// refresh. The rule address is derived from the subscription URL
    /// (`<panel>/sub/<token>/rules.json`) when empty or stale; an external
    /// manual rule URL still wins. Same-panel module source URLs get their
    /// token rewritten to the current subscription token before refresh.
    /// Returns true when rule/module content actually changed, so the
    /// caller reconnects once instead of per resource.
    @discardableResult
    func syncSubscriptionResources(silent: Bool = false) async -> Bool {
        let before = subscriptionResourcesFingerprint
        var loaded: [String] = []

        if let ruleURL = SubscriptionResources.resolveRulePackURL(
            manualURL: config.rulePackURL, subscriptionURL: config.subscriptionURL) {
            if config.rulePackURL != ruleURL.absoluteString {
                config.rulePackURL = ruleURL.absoluteString
                saveConfig()
            }
            if await importRulePackFromURL(ruleURL.absoluteString,
                                           silent: true, deferReconnect: true) {
                loaded.append("规则 \(config.customRules.count) 条")
            }
        }

        var rewroteModuleURL = false
        for i in config.modules.indices {
            let src = config.modules[i].sourceURL
            guard !src.isEmpty, let url = URL(string: src),
                  let rewritten = SubscriptionResources.rewrittenPanelResourceURL(
                    url, subscriptionURL: config.subscriptionURL) else { continue }
            config.modules[i].sourceURL = rewritten.absoluteString
            rewroteModuleURL = true
        }
        if rewroteModuleURL { saveConfig() }
        let refreshedModules = await refreshAllModules(silent: true, deferReconnect: true)
        if refreshedModules > 0 {
            loaded.append("模块 \(refreshedModules) 个")
        }

        // Geosite/list data rides the same sync: rules that just arrived
        // may reference categories with no cached data yet, and stale
        // categories refresh here instead of waiting for the hourly
        // auto-check. `changed` feeds the caller's single reconnect.
        let ruleData = await refreshRuleData(force: false)
        if ruleData.loadedGeosite > 0 {
            loaded.append("Geosite \(ruleData.loadedGeosite)/\(ruleData.totalGeosite) 个分类")
        }
        if !silent {
            if loaded.isEmpty {
                showToast("未同步到规则/模块，请检查订阅地址", kind: .warning)
            } else {
                showToast("订阅已同步载入：" + loaded.joined(separator: " · "))
            }
        }
        return ruleData.changed || subscriptionResourcesFingerprint != before
    }

    /// Content fingerprint of rules + modules, excluding module
    /// `updatedAt` (re-stamped on every download) so an unchanged sync
    /// does not trigger a reconnect.
    private var subscriptionResourcesFingerprint: String {
        // Identity-free content fingerprint: rule/module UUIDs are
        // re-minted on every import, so the raw-JSON fingerprint changed
        // on every sync and forced a tunnel teardown on every launch.
        let modules = config.modules.map(\.normalizedForContentFingerprint)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let rulesData = (try? encoder.encode(config.customRules.map(\.normalizedForContentFingerprint))) ?? Data()
        let modulesData = (try? encoder.encode(modules)) ?? Data()
        return ErrorLogUploadThrottle.fingerprint(
            String(decoding: rulesData, as: UTF8.self) + String(decoding: modulesData, as: UTF8.self)
                + config.directCIDRs.joined(separator: ",")
                + "\(config.fakeIPEnabled)|\(config.geoipCNCount)")
    }

    func importLinks(from text: String) {
        Task { await importFromClipboard(text, context: .nodes) }
    }

    // MARK: - Unified Clipboard Import

    /// Single entry point for every 「从剪贴板导入」 button. Recognises
    /// import URLs (fetched, then classified), raw configuration content
    /// (Clash YAML / sing-box JSON / Surge-Loon-QX config & modules / JSON
    /// rule packs / plain rule & rewrite text / base64 subscription blobs)
    /// and proxy share links (tsubasa/socks5/http imported as nodes;
    /// vmess/vless/ss/trojan/hysteria2/tuic/anytls/… recognised and
    /// reported by protocol, since the engine has no client for them).
    ///
    /// Manual import only saves: rule/module/MitM changes never trigger an
    /// automatic reconnect — the user taps 「应用并重连」 when ready.
    func importFromClipboard(_ text: String, context: ClipboardImportContext = .generic) async {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            showToast("剪贴板为空", kind: .warning)
            return
        }
        var result = ClipboardImporter.parse(trimmed, context: context)
        var sourceURL = ""
        if result.kind == .url, let url = result.url {
            do {
                let fetched = try await fetchImportText(from: url)
                let inner = ClipboardImporter.parse(fetched, context: context)
                guard inner.kind != .url, inner.kind != .unknown else {
                    showToast("该 URL 内容无法识别为订阅、规则、模块或代理配置", kind: .warning)
                    return
                }
                result = inner
                sourceURL = url.absoluteString
            } catch {
                recordError("导入 URL 失败：\(error.localizedDescription)")
                return
            }
        }
        await applyClipboardImport(result, sourceURL: sourceURL, context: context)
    }

    private func fetchImportText(from url: URL) async throws -> String {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 20)
        req.setValue("yamabiko-ios", forHTTPHeaderField: "User-Agent")
        let (data, resp) = try await Self.cappedDownload(req, maxBytes: 5_000_000)
        if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw NSError(domain: "Yamabiko", code: http.statusCode,
                          userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode)"])
        }
        return String(decoding: data, as: UTF8.self)
    }

    private func applyClipboardImport(_ result: ClipboardImportResult, sourceURL: String,
                                      context: ClipboardImportContext) async {
        var parts: [String] = []
        var needsApplyReconnect = false

        if !result.nodes.isEmpty {
            var added = 0
            var skippedDuplicates = 0
            for var node in result.nodes {
                node.source = .manual
                let key = "\(node.nodeType.rawValue)|\(node.server)|\(node.proxyUsername)|\(node.password)"
                let exists = config.nodes.contains {
                    "\($0.nodeType.rawValue)|\($0.server)|\($0.proxyUsername)|\($0.password)" == key
                }
                if exists {
                    skippedDuplicates += 1
                    continue
                }
                config.nodes.append(node)
                if config.activeID.isEmpty { config.activeID = node.id }
                added += 1
            }
            if added > 0 {
                saveConfig()
                parts.append("已导入 \(added) 个节点")
            }
            if skippedDuplicates > 0 {
                parts.append("跳过 \(skippedDuplicates) 个重复节点")
            }
        }

        if let pack = result.rulePack {
            // Only a paste on the rules page adopts the fetched URL as the
            // saved rule source; elsewhere it is a one-off import and must
            // not hijack the configured subscription/rule address.
            applyRulePack(pack, replaceRules: true,
                          sourceURL: context == .rules ? sourceURL : nil,
                          silent: true, deferReconnect: true)
            parts.append("已导入规则 \(config.customRules.count) 条")
            needsApplyReconnect = true
        }

        if let module = result.module {
            let moduleSource = sourceURL
            if await importModule(text: module.rawContent, sourceURL: moduleSource,
                                  silent: true, deferReconnect: true) {
                parts.append("已安装模块「\(module.name)」")
                needsApplyReconnect = true
            }
        }

        if !result.rewrites.isEmpty {
            var added = 0
            for rewrite in result.rewrites
            where !config.mitm.rewrites.contains(where: { $0.pattern == rewrite.pattern && $0.kind == rewrite.kind }) {
                config.mitm.rewrites.append(rewrite)
                added += 1
            }
            if added > 0 {
                saveConfig()
                parts.append("已导入 \(added) 条 URL 重写规则")
                needsApplyReconnect = true
            }
        }

        if !result.mitmHostnames.isEmpty {
            var added = 0
            for host in result.mitmHostnames where !config.mitm.hostnames.contains(host) {
                config.mitm.hostnames.append(host)
                added += 1
            }
            if added > 0 {
                saveConfig()
                parts.append("已添加 \(added) 个解密域名")
                needsApplyReconnect = true
            }
        }

        if !result.unsupportedLinks.isEmpty {
            var counts: [String: Int] = [:]
            for link in result.unsupportedLinks { counts[link.scheme, default: 0] += 1 }
            let schemes = counts.keys.sorted()
                .map { counts[$0]! > 1 ? "\($0)×\(counts[$0]!)" : $0 }
                .joined(separator: "/")
            parts.append("已识别 \(result.unsupportedLinks.count) 个 \(schemes) 节点（当前引擎暂不支持，未导入）")
        }

        if parts.isEmpty {
            showToast("剪贴板内容无法识别：支持订阅/规则/模块 URL、Clash/sing-box/Surge 配置、规则/重写文本及 tsubasa/socks5/http/vmess/vless/ss/trojan 等代理链接",
                      kind: .warning)
            return
        }
        if needsApplyReconnect && isConnectedOrConnecting {
            parts.append("已保存，点「应用并重连」后生效")
        }
        let onlyUnsupported = result.nodes.isEmpty && result.rulePack == nil
            && result.module == nil && result.rewrites.isEmpty && result.mitmHostnames.isEmpty
        showToast(parts.joined(separator: " · "), kind: onlyUnsupported ? .warning : .success)
    }

    // MARK: - Node Latency Probing

    private func derivePSKHexCached(password: String) async -> String {
        let key = ErrorLogUploadThrottle.fingerprint(password)
        if let cached = pskCache[key], Date().timeIntervalSince(cached.at) < 3600 {
            return cached.hex
        }
        if let inFlight = pskInFlight[key] {
            return await inFlight.value
        }
        let task = Task.detached(priority: .userInitiated) {
            Argon2id.derivePSKHex(password: password)
        }
        pskInFlight[key] = task
        let derived = await task.value
        pskInFlight.removeValue(forKey: key)
        if pskCache.count >= 32, let oldest = pskCache.min(by: { $0.value.at < $1.value.at })?.key {
            pskCache.removeValue(forKey: oldest)
        }
        pskCache[key] = (derived, Date())
        return derived
    }

    func probeSingleNode(_ node: NodeConfig) async {
        guard ServerEndpoint.parse(node.server) != nil else {
            probeResults[node.id] = NodeProbeResult(ok: false, rttMs: 0, message: "地址无效")
            return
        }
        let isProxy = (node.nodeType == .socks5 || node.nodeType == .http)
        let password = node.password.trimmingCharacters(in: .whitespacesAndNewlines)
        let mode = node.transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let pskHex = (isProxy || mode == "tcp" || mode == "tls" || password.isEmpty)
            ? ""
            : await derivePSKHexCached(password: password)
        let res = await Self.probeNode(node, pskHex: pskHex)
        probeResults[node.id] = res
    }

    func probeAllNodes() async {
        guard !probingNodes else { return }
        probingNodes = true
        defer { probingNodes = false }
        let nodes = config.nodes

        // Warm Argon2id PSK cache sequentially per unique password to avoid memory spikes.
        var derivedByPassword: [String: String] = [:]
        var uniquePasswords = Set<String>()
        for n in nodes {
            if n.nodeType == .socks5 || n.nodeType == .http { continue }
            let mode = n.transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if mode == "tcp" || mode == "tls" { continue }
            let pw = n.password.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !pw.isEmpty, uniquePasswords.insert(pw).inserted else { continue }
            derivedByPassword[pw] = await derivePSKHexCached(password: pw)
        }

        // Bounded probe concurrency (I7): chunks of 8.
        var index = 0
        while index < nodes.count {
            let chunk = Array(nodes[index..<min(index + 8, nodes.count)])
            index += chunk.count
            await withTaskGroup(of: (String, NodeProbeResult).self) { group in
                for n in chunk {
                    let nid = n.id
                    let pw = n.password.trimmingCharacters(in: .whitespacesAndNewlines)
                    let pskHex = derivedByPassword[pw] ?? ""
                    group.addTask {
                        let res = await Self.probeNode(n, pskHex: pskHex)
                        return (nid, res)
                    }
                }
                for await (nid, res) in group {
                    probeResults[nid] = res
                }
            }
        }
        showToast("已完成 \(nodes.count) 个节点测速")
    }

    private static func probeNode(_ node: NodeConfig, pskHex: String) async -> NodeProbeResult {
        guard let ep = ServerEndpoint.parse(node.server) else {
            return NodeProbeResult(ok: false, rttMs: 0, message: "地址无效")
        }
        if node.nodeType == .socks5 || node.nodeType == .http {
            return await probeTCPEndpoint(host: ep.host, port: ep.port)
        }
        let mode = node.transport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if mode == "tcp" || mode == "tls" {
            return await probeTCPEndpoint(host: ep.host, port: ep.port)
        }
        guard !pskHex.isEmpty else {
            return NodeProbeResult(ok: false, rttMs: 0, message: "缺少密钥")
        }
        let server = node.server
        let obfsEnabled = node.obfsEnabled
        let obfsPrefix = node.obfsPrefix
        let look = node.look
        let lookName = node.lookName
        let hello = node.hello
        let portHop = node.portHop
        return await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                let r = TsubasaEngine.probeServerRTT(
                    server: server,
                    pskHex: pskHex,
                    obfsEnabled: obfsEnabled,
                    obfsPrefix: obfsPrefix,
                    look: look,
                    lookName: lookName,
                    hello: hello,
                    portHop: portHop,
                    timeoutSeconds: 2.5
                )
                continuation.resume(returning: NodeProbeResult(ok: r.ok, rttMs: r.rttMs, message: r.message))
            }
        }
    }

    private static func probeTCPEndpoint(host: String, port: UInt16) async -> NodeProbeResult {
        await withCheckedContinuation { continuation in
            let start = ContinuousClock.now
            guard let nwPort = NWEndpoint.Port(rawValue: port) else {
                continuation.resume(returning: NodeProbeResult(ok: false, rttMs: 0, message: "端口无效"))
                return
            }
            let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
            let q = DispatchQueue(label: "yamabiko.probe.tcp")
            let finished = OSAllocatedUnfairLock(initialState: false)
            let finish: (NodeProbeResult) -> Void = { r in
                let first = finished.withLock { flag -> Bool in
                    if flag { return false }
                    flag = true
                    return true
                }
                guard first else { return }
                conn.cancel()
                continuation.resume(returning: r)
            }
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let dur = start.duration(to: .now)
                    let ms = max(1, Int((Double(dur.components.seconds) * 1000.0 + Double(dur.components.attoseconds) / 1e15).rounded()))
                    finish(NodeProbeResult(ok: true, rttMs: ms, message: "可达"))
                case .failed(let err):
                    finish(NodeProbeResult(ok: false, rttMs: 0, message: err.localizedDescription))
                default:
                    break
                }
            }
            q.asyncAfter(deadline: .now() + 2.5) {
                finish(NodeProbeResult(ok: false, rttMs: 0, message: "超时"))
            }
            conn.start(queue: q)
        }
    }

    // MARK: - Custom Rule Pack & Remote Lists

    func applyRulePack(_ pack: RulePack, replaceRules: Bool = true, sourceURL: String? = nil,
                       silent: Bool = false, deferReconnect: Bool = false) {
        if let sourceURL, !sourceURL.isEmpty {
            config.rulePackURL = sourceURL
        }
        if let name = pack.name, !name.isEmpty {
            config.rulePackName = name
        }
        if let fk = pack.fakeIPEnabled {
            config.fakeIPEnabled = fk
        }
        if let ff = pack.fakeIPFilter {
            config.fakeIPFilter = ff
        }
        if let cidrs = pack.directCIDRs {
            config.directCIDRs = cidrs
        }
        if let cnInline = pack.geoipCNCIDRs, !cnInline.isEmpty {
            if let packed = SplitRules.parseAndPackImportedCIDRs(cnInline.joined(separator: "\n")) {
                config.geoipCNPackedBase64 = packed.packedBase64
                config.geoipCNCount = packed.count
            }
        }
        if let incoming = pack.rules {
            let mapped = incoming.compactMap { item -> RoutingRule? in
                guard let kind = RuleKind(rawValue: item.kind.lowercased()) else { return nil }
                return RoutingRule(
                    enabled: item.enabled ?? true,
                    kind: kind,
                    value: item.value,
                    action: item.action.lowercased(),
                    noResolve: item.noResolve ?? false
                )
            }
            if replaceRules {
                config.customRules = mapped
            } else {
                config.customRules.append(contentsOf: mapped)
            }
        }
        if let hosts = pack.mitmHostnames, !hosts.isEmpty {
            for h in hosts where !config.mitm.hostnames.contains(h) {
                config.mitm.hostnames.append(h)
            }
        }
        if let rws = pack.rewrites, !rws.isEmpty {
            for rw in rws {
                if !config.mitm.rewrites.contains(where: { $0.pattern == rw.pattern && $0.kind == rw.kind }) {
                    config.mitm.rewrites.append(rw)
                }
            }
        }
        syncImportedRuleStatus()
        saveConfig()
        if !silent {
            showToast("已导入「\(pack.name ?? "规则集")」（\(config.customRules.count) 条规则）")
        }

        let cnURLString = pack.geoipCNURL?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        Task {
            // Same multi-source GeoIP fetch as the manual download button:
            // panel china-ip.txt first, then the pack's own URL, then the
            // gaoyifan mirrors. Previously this silently fetched only the
            // pack URL once, with no fallback and no error surfaced.
            _ = await fetchGeoIPCN(extraURL: cnURLString.isEmpty ? nil : URL(string: cnURLString))
            await refreshCustomRuleLists(silent: true)
            if !deferReconnect, isConnectedOrConnecting, let node = activeNode {
                await connect(node: node)
            }
        }
    }

    @discardableResult
    func importRulePackFromURL(_ rawURL: String, silent: Bool = false,
                               deferReconnect: Bool = false) async -> Bool {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed) else {
            if !silent { reportProblem("规则 URL 无效") }
            return false
        }
        isUpdatingRules = true
        defer { isUpdatingRules = false }
        do {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
            let (data, resp) = try await Self.cappedDownload(req, maxBytes: 8 * 1024 * 1024)
            if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                if !silent { recordError("导入规则失败：HTTP \(http.statusCode)") }
                return false
            }
            let text = String(decoding: data, as: UTF8.self)
            guard let pack = RulePresetImporter.parse(text: text) else {
                if !silent { reportProblem("未能识别该 URL 内容为 JSON 规则集或 Clash YAML") }
                return false
            }
            applyRulePack(pack, replaceRules: true, sourceURL: trimmed,
                          silent: silent, deferReconnect: deferReconnect)
            return true
        } catch {
            if !silent { recordError("导入规则失败：\(error.localizedDescription)") }
            return false
        }
    }

    private func loadCachedListRules() {
        if let data = try? Data(contentsOf: listCacheV2URL),
           let map = try? JSONDecoder().decode([String: RuleListCacheEntry].self, from: data) {
            cachedListRules = map
            return
        }
        // Legacy cache (no timestamps): keep the entries usable offline but
        // mark them fetched at epoch so the daily auto-refresh replaces them.
        if let data = try? Data(contentsOf: listCacheURL),
           let legacy = try? JSONDecoder().decode([String: [RulePackRule]].self, from: data) {
            cachedListRules = legacy.mapValues { rules in
                RuleListCacheEntry(fetchedAt: 0, entries: rules.map {
                    RuleListEntry(kind: $0.kind, value: $0.value, noResolve: $0.noResolve ?? false)
                })
            }
        }
    }

    private func loadCachedGeosite() {
        guard let data = try? Data(contentsOf: geositeCacheURL),
              let map = try? JSONDecoder().decode([String: GeositeData.CacheEntry].self, from: data) else {
            return
        }
        cachedGeosite = map
    }

    private func saveRuleDataCaches() {
        if let raw = try? JSONEncoder().encode(cachedListRules) {
            try? raw.write(to: listCacheV2URL, options: [.atomic])
        }
        if let raw = try? JSONEncoder().encode(cachedGeosite) {
            try? raw.write(to: geositeCacheURL, options: [.atomic])
        }
    }

    /// Geosite categories referenced by enabled rules (custom + modules) and
    /// by geosite entries inside cached lists, deduped by data key.
    private func referencedGeositeRefs() -> [GeositeRuleRef] {
        var byKey: [String: GeositeRuleRef] = [:]
        func collect(_ value: String) {
            if let ref = GeositeRuleRef.parse(value) { byKey[ref.baseKey] = ref }
        }
        for r in config.customRules where r.enabled && r.kind == .geosite { collect(r.value) }
        for mod in config.modules where mod.enabled {
            for r in mod.rules where r.enabled && r.kind == .geosite { collect(r.value) }
        }
        for entry in cachedListRules.values {
            for e in entry.entries where e.kind == "geosite" { collect(e.value) }
        }
        return byKey.values.sorted { $0.baseKey < $1.baseKey }
    }

    /// Human-readable geosite cache state for the rules UI footer.
    var geositeStatusSummary: String {
        let refs = referencedGeositeRefs()
        let loaded = refs.filter { cachedGeosite[$0.baseKey] != nil }
        let entries = loaded.reduce(0) { $0 + (cachedGeosite[$1.baseKey]?.entryCount ?? 0) }
        if !config.geositeDownloadEnabled {
            return refs.isEmpty
                ? "Geosite 未启用：不下载分类数据，只用自己的规则不受影响"
                : "Geosite 未启用：已引用 \(refs.count) 个分类但未下载，点「下载」后生效"
        }
        if refs.isEmpty {
            return cachedGeosite.isEmpty
                ? "Geosite 已启用：点「下载」获取常用分类（cn、category-ads-all），或添加 GEOSITE 规则后按需下载"
                : "Geosite 已启用：本地缓存 \(cachedGeosite.count) 个分类（\(cachedGeosite.values.reduce(0) { $0 + $1.entryCount }) 条域名数据）"
        }
        return "Geosite \(loaded.count)/\(refs.count) 个分类已下载（\(entries) 条域名数据，按需更新）"
    }

    /// Whether a category typed in the rule editor is already downloaded.
    func isGeositeCategoryDownloaded(_ value: String) -> Bool {
        guard let ref = GeositeRuleRef.parse(value) else { return false }
        return cachedGeosite[ref.baseKey] != nil
    }

    var hasReferencedGeosite: Bool { !referencedGeositeRefs().isEmpty }

    /// Toggle opt-in. Turning off stops all geosite fetching (cache kept,
    /// so existing rules keep working offline); turning on does not
    /// download by itself — the download button does.
    func setGeositeDownloadEnabled(_ on: Bool) {
        config.geositeDownloadEnabled = on
        saveConfig()
        showToast(on ? "已启用 Geosite，点下载按钮按需获取分类" : "已停用 Geosite 下载（本地缓存保留）")
    }

    /// On-demand download button: enable + fetch the categories referenced
    /// by enabled rules (or one category from the editor). With no
    /// referencing rule the explicit tap downloads the two common
    /// categories (`cn`, `category-ads-all`) instead of doing nothing —
    /// previously the button was disabled in exactly that state, so users
    /// with a rule pack containing no GEOSITE rule could never download.
    func downloadGeositeData(category: String? = nil) async {
        if !config.geositeDownloadEnabled {
            config.geositeDownloadEnabled = true
            saveConfig()
        }
        var extra: [GeositeRuleRef] = []
        if let category, let ref = GeositeRuleRef.parse(category) {
            extra = [ref]
        } else if !hasReferencedGeosite {
            extra = ["cn", "category-ads-all"].compactMap { GeositeRuleRef.parse($0) }
        }
        let result = await refreshRuleData(force: true, includeGeosite: true,
                                           extraGeositeRefs: extra, geositeOnly: true)
        if result.totalGeosite == 0 {
            showToast("没有可下载的 Geosite 分类", kind: .warning)
        } else if result.loadedGeosite == 0 {
            showToast("Geosite 下载失败，请检查网络后重试", kind: .error)
        } else if result.changed && isConnectedOrConnecting, let node = activeNode {
            showToast("已下载 \(result.loadedGeosite)/\(result.totalGeosite) 个 Geosite 分类，正在热切换应用…")
            await applyConfigChange(to: node, reason: "rule-data trigger=manual-geosite-download", skipIfRulesAlreadyApplied: true)
        } else {
            showToast("已下载 \(result.loadedGeosite)/\(result.totalGeosite) 个 Geosite 分类")
        }
    }

    /// Human-readable GeoIP CN state for the rules UI footer.
    var geoipStatusSummary: String {
        config.geoipCNCount > 0
            ? "GeoIP 中国 IP 库：\(config.geoipCNCount) 段"
            : "GeoIP 中国 IP 库：未下载，点「下载」获取"
    }

    private enum GeoIPFetchResult {
        case success(count: Int, source: String)
        case failure(String)
    }

    /// Manual GeoIP download button. Success reports the segment count and
    /// source; failure reports why (previously GeoIP only arrived silently
    /// during rule-pack import, so a failed fetch was invisible).
    func downloadGeoIPData() async {
        switch await fetchGeoIPCN(extraURL: nil) {
        case .success(let count, let source):
            if isConnectedOrConnecting {
                showToast("已下载 GeoIP 中国 IP 库（\(count) 段，来源 \(source)），正在重连应用…")
                await reconnect()
            } else {
                showToast("已下载 GeoIP 中国 IP 库（\(count) 段，来源 \(source)）")
            }
        case .failure(let reason):
            showToast("GeoIP 下载失败：\(reason)", kind: .error)
        }
    }

    /// Multi-source GeoIP CN fetch shared by the download button and
    /// rule-pack import: panel `china-ip.txt` first (same host/token as
    /// the subscription), then an optional pack-provided URL, then the
    /// gaoyifan raw/jsDelivr mirrors. Applies and persists on success.
    private func fetchGeoIPCN(extraURL: URL?) async -> GeoIPFetchResult {
        var sources: [(name: String, url: URL)] = []
        if let panel = SubscriptionResources.chinaIPURL(subscriptionURL: config.subscriptionURL) {
            sources.append(("面板", panel))
        }
        if let extraURL, extraURL.scheme?.lowercased() == "https" {
            sources.append(("规则集", extraURL))
        }
        for (name, raw) in [
            ("gaoyifan raw", "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china.txt"),
            ("jsDelivr", "https://testingcf.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china.txt"),
            ("jsDelivr", "https://cdn.jsdelivr.net/gh/gaoyifan/china-operator-ip@ip-lists/china.txt"),
        ] {
            if let url = URL(string: raw) { sources.append((name, url)) }
        }
        var seen = Set<String>()
        sources = sources.filter { seen.insert($0.url.absoluteString).inserted }
        var lastError = "无可用下载源（请先填写订阅地址）"
        for source in sources {
            var req = URLRequest(url: source.url, cachePolicy: .reloadIgnoringLocalCacheData,
                                 timeoutInterval: 30)
            req.setValue("yamabiko-ios", forHTTPHeaderField: "User-Agent")
            do {
                let (data, resp) = try await Self.cappedDownload(req, maxBytes: 4 * 1024 * 1024)
                guard let http = resp as? HTTPURLResponse else {
                    lastError = "\(source.name)：无 HTTP 响应"
                    continue
                }
                guard (200...299).contains(http.statusCode) else {
                    lastError = "\(source.name)：HTTP \(http.statusCode)"
                    continue
                }
                guard data.count <= 4 * 1024 * 1024,
                      let packed = SplitRules.parseAndPackImportedCIDRs(
                        String(decoding: data, as: UTF8.self)),
                      packed.count >= 100 else {
                    lastError = "\(source.name)：内容不是有效的中国 IP 段列表"
                    continue
                }
                config.geoipCNPackedBase64 = packed.packedBase64
                config.geoipCNCount = packed.count
                syncImportedRuleStatus()
                saveConfig()
                return .success(count: packed.count, source: source.name)
            } catch {
                lastError = "\(source.name)：\(error.localizedDescription)"
            }
        }
        return .failure(lastError)
    }

    /// Whether any geosite category data is cached locally (drives the
    /// delete button: shown whenever data exists, even if the opt-in
    /// toggle was turned off with the cache kept).
    var hasGeositeLocalData: Bool { !cachedGeosite.isEmpty }

    /// Delete downloaded geosite cache and turn opt-in off.
    func clearGeositeData() {
        cachedGeosite = [:]
        try? FileManager.default.removeItem(at: geositeCacheURL)
        config.geositeDownloadEnabled = false
        saveConfig()
        showToast("已删除 Geosite 本地数据")
        if isConnectedOrConnecting { Task { await reconnect() } }
    }

    /// Delete the downloaded GeoIP CN database (packed ranges live in
    /// config). Mirrors clearGeositeData so each geo database has its
    /// own download + delete pair; rules referencing GEOIP,CN fall back
    /// to no-match until the database is downloaded again.
    func clearGeoIPData() {
        config.geoipCNPackedBase64 = ""
        config.geoipCNCount = 0
        syncImportedRuleStatus()
        saveConfig()
        showToast("已删除 GeoIP 中国 IP 库")
        if isConnectedOrConnecting { Task { await reconnect() } }
    }

    /// Manual/import refresh: force-refetch every list URL and geosite
    /// category now. Kept under the old name for the existing UI call site.
    func refreshCustomRuleLists(silent: Bool = false) async {
        let result = await refreshRuleData(force: true, includeGeosite: config.geositeDownloadEnabled)
        if !silent {
            let total = result.totalLists + result.totalGeosite
            let loaded = result.loadedLists + result.loadedGeosite
            if total == 0 {
                showToast("没有需要刷新的远程列表或 Geosite 分类")
            } else if result.changed && isConnectedOrConnecting, let node = activeNode {
                showToast("已刷新 \(loaded)/\(total) 个远程列表/Geosite 分类，正在热切换应用…")
                await applyConfigChange(to: node, reason: "rule-data trigger=manual-refresh", skipIfRulesAlreadyApplied: true)
            } else {
                showToast("已刷新 \(loaded)/\(total) 个远程列表/Geosite 分类")
            }
        }
    }

    /// Daily auto-refresh: only stale (>24 h) or missing list/geosite data,
    /// checked on launch and when the scene becomes active (throttled to
    /// hourly checks, persisted across launches). Silent; a change while
    /// connected is applied via hot-switch first — the payload carries
    /// the expanded lists/geosite — with a full reconnect only as
    /// fallback. This path used to reconnect() unconditionally, which
    /// tore the tunnel down on foregrounding (log id=74).
    private func autoRefreshRuleDataIfNeeded(source: String) async {
        guard AutoRefreshPolicy.isDue(lastCheckAt: lastRuleDataAutoCheckAt, now: Date(), interval: 3600) else {
            return
        }
        // Stamp (and persist) before fetching: a kill mid-fetch then
        // retries at the next hourly check instead of on every launch.
        lastRuleDataAutoCheckAt = Date()
        UserDefaults.standard.set(lastRuleDataAutoCheckAt!.timeIntervalSince1970,
                                  forKey: Self.lastRuleDataCheckAtKey)
        appendAppDiagnosticLine("auto-refresh source=\(source) task=rule-data due")
        let result = await refreshRuleData(force: false)
        appendAppDiagnosticLine("rule-data trigger=auto-\(source) changed=\(result.changed) lists=\(result.loadedLists)/\(result.totalLists) geosite=\(result.loadedGeosite)/\(result.totalGeosite) connected=\(isConnectedOrConnecting)")
        if result.changed, let node = activeNode {
            await applyConfigChange(to: node, reason: "rule-data trigger=auto-\(source)", skipIfRulesAlreadyApplied: true)
        }
    }

    private func refreshRuleData(force: Bool, includeGeosite: Bool? = nil,
                                 extraGeositeRefs: [GeositeRuleRef] = [],
                                 geositeOnly: Bool = false) async
        -> (changed: Bool, loadedLists: Int, totalLists: Int, loadedGeosite: Int, totalGeosite: Int) {
        // Opt-in gate: no geosite fetching at all unless enabled/download.
        let wantGeosite = includeGeosite ?? config.geositeDownloadEnabled
        let listValues = config.customRules.filter { $0.enabled && $0.kind == .list }.map(\.value)
            + config.modules.filter(\.enabled).flatMap { $0.rules.filter { $0.enabled && $0.kind == .list }.map(\.value) }
        let refs = wantGeosite ? referencedGeositeRefs() + extraGeositeRefs.filter { e in !referencedGeositeRefs().contains { $0.baseKey == e.baseKey } } : []
        let totalLists = Set(listValues.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) })
            .filter { !$0.isEmpty }.count
        guard !ruleDataRefreshing else {
            return (false, 0, totalLists, 0, refs.count)
        }
        let listTargets = geositeOnly ? [] : (force
            ? Array(Set(listValues.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }))
            : RuleListData.staleURLs(listRuleValues: listValues, cache: cachedListRules))
        let initialGeositeTargets = refs.filter { ref in
            force || cachedGeosite[ref.baseKey]?.isStale() != false
        }
        guard !listTargets.isEmpty || !initialGeositeTargets.isEmpty else {
            return (false, 0, totalLists, 0, refs.count)
        }
        ruleDataRefreshing = true
        defer { ruleDataRefreshing = false }
        var changed = false
        var loadedLists = 0
        var loadedGeosite = 0

        for urlString in listTargets {
            guard let url = URL(string: urlString),
                  url.scheme?.lowercased() == "https" || url.scheme?.lowercased() == "http" else { continue }
            let old = cachedListRules[urlString]
            let fetched = await Self.fetchText(url: url, etag: old?.etag, maxBytes: 8 * 1024 * 1024)
            switch fetched {
            case .notModified:
                if var entry = old {
                    entry.fetchedAt = Date().timeIntervalSince1970
                    cachedListRules[urlString] = entry
                    loadedLists += 1
                }
            case .ok(let text, let etag):
                let entries = RuleListData.parse(text)
                // An empty parse (HTML error page, moved file) must not wipe
                // a working cache; keep the old entries and retry tomorrow.
                guard !entries.isEmpty else { continue }
                if entries != old?.entries { changed = true }
                cachedListRules[urlString] = RuleListCacheEntry(
                    fetchedAt: Date().timeIntervalSince1970, etag: etag, entries: entries)
                loadedLists += 1
            case .failed:
                continue
            }
        }

        // Recompute after the list pass: a list fetched just now may carry
        // GEOSITE entries whose category data should arrive in the same run.
        let refsAfterLists = wantGeosite ? referencedGeositeRefs() + extraGeositeRefs.filter { e in !referencedGeositeRefs().contains { $0.baseKey == e.baseKey } } : []
        let geositeTargets = refsAfterLists.filter { ref in
            force || cachedGeosite[ref.baseKey]?.isStale() != false
        }
        let subscriptionURL = config.subscriptionURL
        for ref in geositeTargets {
            // Panel-resolved single request first: the panel flattens the
            // include graph server-side. The old per-file walk (363 files
            // for `cn`, each proxied) serially timed out on the client.
            var data = await Self.fetchGeositeResolved(ref: ref, subscriptionURL: subscriptionURL)
            var source = "panel-resolved"
            if data == nil {
                data = await GeositeData.resolve(ref: ref) { name in
                    await Self.fetchGeositeFile(name, subscriptionURL: subscriptionURL)
                }
                source = "v2fly"
            }
            if data == nil,
               let fallback = GeositeData.sourceURLs(category: ref.category).last,
               fallback.source == "loyalsoldier",
               case .ok(let text, _) = await Self.fetchText(url: fallback.url, etag: nil, maxBytes: 8 * 1024 * 1024) {
                data = GeositeData.categoryFromPlainList(ref: ref, text: text)
                source = "loyalsoldier"
            }
            guard let data, let packed = data.packedBase64() else { continue }
            if cachedGeosite[ref.baseKey]?.packedBase64 != packed { changed = true }
            cachedGeosite[ref.baseKey] = GeositeData.CacheEntry(
                packedBase64: packed,
                fetchedAt: Date().timeIntervalSince1970,
                source: source,
                entryCount: data.entryCount)
            loadedGeosite += 1
        }

        saveRuleDataCaches()
        return (changed, loadedLists, totalLists, loadedGeosite, refsAfterLists.count)
    }

    private enum FetchTextResult {
        case ok(String, etag: String?)
        case notModified
        case failed
    }

    private nonisolated static func fetchText(url: URL, etag: String?, maxBytes: Int,
                                              timeout: TimeInterval = 20) async -> FetchTextResult {
        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeout)
        req.setValue("yamabiko-ios", forHTTPHeaderField: "User-Agent")
        if let etag, !etag.isEmpty {
            req.setValue(etag, forHTTPHeaderField: "If-None-Match")
        }
        guard let (data, resp) = try? await cappedDownload(req, maxBytes: maxBytes),
              let http = resp as? HTTPURLResponse else {
            return .failed
        }
        if http.statusCode == 304 { return .notModified }
        guard (200...299).contains(http.statusCode), data.count <= maxBytes else { return .failed }
        return .ok(String(decoding: data, as: UTF8.self),
                   etag: http.value(forHTTPHeaderField: "ETag"))
    }

    /// One v2fly category file. The panel proxy goes first: it caches
    /// server-side and its host is already direct-routed, while
    /// raw.githubusercontent.com (the only source before) is unreliable
    /// from the client network and `cn` needs 363 of these files.
    /// Public jsDelivr mirrors and raw follow as fallbacks.
    private nonisolated static func fetchGeositeFile(_ name: String, subscriptionURL: String) async -> String? {
        var urls: [URL] = []
        if let panel = SubscriptionResources.geositeFileURL(subscriptionURL: subscriptionURL, category: name) {
            urls.append(panel)
        }
        urls.append(contentsOf: GeositeData.includeURLs(category: name))
        for url in urls {
            if case .ok(let text, _) = await fetchText(url: url, etag: nil, maxBytes: 4 * 1024 * 1024) {
                return text
            }
        }
        return nil
    }

    /// One panel-resolved category file. First resolution on the panel can
    /// take a while (it fetches the include graph upstream, then caches
    /// 24h), so this gets a long timeout instead of the 20s per-file one.
    private nonisolated static func fetchGeositeResolved(ref: GeositeRuleRef,
                                                         subscriptionURL: String) async -> GeositeCategoryData? {
        guard let url = SubscriptionResources.geositeResolvedURL(
            subscriptionURL: subscriptionURL, category: ref.category) else { return nil }
        guard case .ok(let text, _) = await fetchText(
            url: url, etag: nil, maxBytes: 16 * 1024 * 1024, timeout: 120) else { return nil }
        return GeositeData.categoryFromResolved(ref: ref, text: text)
    }

    private func buildCustomRulesPayload(maxListEntries: Int? = nil) -> CustomRulePayload {
        var entries: [CustomRuleEntry] = []
        var extraFakeIPFilter: [String] = config.fakeIPFilter
        // Always route error log upload host directly so diagnostics can still be uploaded
        // even when all proxy nodes are unreachable.
        if let uploadHost = effectiveErrorUploadURL?.host?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           !uploadHost.isEmpty {
            entries.append(CustomRuleEntry(kind: "domain", value: uploadHost, action: "direct"))
            if !extraFakeIPFilter.contains(where: { $0.lowercased() == uploadHost }) {
                extraFakeIPFilter.append(uploadHost)
            }
        }
        // `list` rules expand in place from cache (order vs. surrounding
        // rules preserved); every other kind passes through as-is, including
        // `geosite`, whose category data is attached below.
        var listExpandedCount = 0
        func appendRule(_ r: RoutingRule) {
            if r.kind == .list {
                if let maxListEntries, maxListEntries <= 0 { return }
                let key = r.value.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let cached = cachedListRules[key] ?? cachedListRules[r.value] else { return }
                for entry in RuleListData.expand(cached.entries, action: r.action) {
                    if let maxListEntries, listExpandedCount >= maxListEntries { break }
                    entries.append(entry)
                    listExpandedCount += 1
                }
            } else {
                entries.append(CustomRuleEntry(kind: r.kind.rawValue, value: r.value,
                                               action: r.action, noResolve: r.noResolve))
            }
        }
        for mod in config.modules where mod.enabled {
            for r in mod.rules where r.enabled {
                appendRule(r)
            }
        }
        for r in config.customRules where r.enabled {
            appendRule(r)
        }
        // Ship only the geosite categories the final rule list references
        // (including geosite entries expanded out of lists).
        var geositePacked: [String: String] = [:]
        for entry in entries where entry.kind == "geosite" {
            if let ref = GeositeRuleRef.parse(entry.value),
               let cached = cachedGeosite[ref.baseKey] {
                geositePacked[ref.baseKey] = cached.packedBase64
            }
        }
        return CustomRulePayload(
            rules: entries,
            directCIDRs: config.directCIDRs,
            domesticDNS: [],
            remoteDNS: [],
            suppressHTTPS: true,
            fakeIPEnabled: config.fakeIPEnabled,
            fakeIPFilter: extraFakeIPFilter,
            geoipCNPackedBase64: config.geoipCNPackedBase64,
            geositePackedBase64: geositePacked
        )
    }

    /// Encodes `custom_rules_z` with `zlib` compression and guarantees `providerConfiguration` stays
    /// below Apple's 512 KiB (524,288 byte) hard limit even for very large remote rule lists.
    /// Trimming order: expanded list entries first, then whole geosite
    /// categories largest-first (a dropped category's rules fail closed).
    private func encodeCustomRulesFittingBudget(baseConfig: [String: Any]) -> String? {
        let budget = 460_000
        func fits(_ encoded: String) -> Bool {
            var trial = baseConfig
            trial["custom_rules_z"] = encoded
            guard let plist = try? PropertyListSerialization.data(fromPropertyList: trial, format: .binary, options: 0) else {
                return false
            }
            return plist.count <= budget
        }
        let caps: [Int?] = [nil, 8000, 4000, 2000, 500, 0]
        var lastEncoded: String?
        for cap in caps {
            let payload = buildCustomRulesPayload(maxListEntries: cap)
            guard let encoded = payload.encodeCompressed() else { continue }
            lastEncoded = encoded
            if fits(encoded) {
                if let cap {
                    showToast("规则量较大，已自动裁剪远程列表至 \(cap) 条以满足系统限制", kind: .warning)
                }
                return encoded
            }
        }
        var payload = buildCustomRulesPayload(maxListEntries: 0)
        var droppedGeosite: [String] = []
        while !payload.geositePackedBase64.isEmpty {
            let largest = payload.geositePackedBase64.max { $0.value.count < $1.value.count }
            guard let largest else { break }
            payload.geositePackedBase64.removeValue(forKey: largest.key)
            droppedGeosite.append(largest.key)
            guard let encoded = payload.encodeCompressed() else { break }
            lastEncoded = encoded
            if fits(encoded) {
                showToast("规则数据过大，已暂不下发 Geosite 分类：\(droppedGeosite.joined(separator: ", "))", kind: .warning)
                return encoded
            }
        }
        // Still over budget: fail rather than hand the system an
        // oversized providerConfiguration (I5).
        _ = lastEncoded
        return nil
    }

    // MARK: - Modules (.sgmodule / .module / .plugin / QX)

    private func buildMergedMitMConfig() -> MitMConfig {
        var hostnames = config.mitm.hostnames
        var rewrites = config.mitm.rewrites.map {
            RewriteRule(enabled: $0.enabled, pattern: $0.pattern, replacement: $0.replacement, kind: $0.kind.rawValue)
        }
        var bodyRewrites: [BodyRewriteRule] = []
        var scripts: [MitMScriptRule] = []

        for mod in config.modules where mod.enabled {
            for h in mod.mitmHostnames where !hostnames.contains(h) {
                hostnames.append(h)
            }
            for rw in mod.rewrites where rw.enabled {
                rewrites.append(RewriteRule(enabled: true, pattern: rw.pattern, replacement: rw.replacement, kind: rw.kind.rawValue))
            }
            for br in mod.bodyRewrites where br.enabled {
                bodyRewrites.append(br)
            }
            for sc in mod.scripts where sc.enabled && !sc.scriptContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                scripts.append(MitMScriptRule(
                    enabled: true,
                    name: sc.name,
                    type: sc.type,
                    pattern: sc.pattern,
                    requiresBody: sc.requiresBody,
                    maxSize: sc.maxSize,
                    scriptContent: sc.scriptContent,
                    argument: sc.argument,
                    // Same-module entries share $persistentStore (token capture
                    // across request/response scripts); other modules isolated.
                    storeGroup: mod.id
                ))
            }
        }

        // The extension reads the CA key from the shared Keychain group, so
        // providerConfiguration normally carries only cert + fingerprint. The
        // key is embedded solely as a fallback when the shared group is
        // unavailable (e.g. entitlement stripped by a re-signer).
        let keyOutcome = resolveMitMCAKey()
        let fingerprint = mitmCAFingerprint()
        let hasUsableCA = !config.mitm.caCertPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !keyOutcome.keyPEM.isEmpty
        return MitMConfig(
            enabled: config.mitm.enabled && hasUsableCA,
            caCertPEM: config.mitm.caCertPEM,
            caKeyPEM: keyOutcome.storedInSharedKeychain ? "" : keyOutcome.keyPEM,
            caKeyFingerprint: fingerprint,
            hostnames: hostnames,
            skipVerify: config.mitm.skipVerify,
            rewrites: rewrites,
            bodyRewrites: bodyRewrites,
            scripts: scripts
        )
    }

    @discardableResult
    func importModuleFromURL(_ rawURL: String, silent: Bool = false,
                             deferReconnect: Bool = false) async -> Bool {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed) else {
            if !silent { showToast("模块 URL 无效", kind: .error) }
            return false
        }
        do {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
            let (data, resp) = try await Self.cappedDownload(req, maxBytes: 4 * 1024 * 1024)
            if let http = resp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                if !silent { recordError("下载模块失败：HTTP \(http.statusCode)") }
                return false
            }
            let text = String(decoding: data, as: UTF8.self)
            return await importModule(text: text, sourceURL: trimmed,
                                      silent: silent, deferReconnect: deferReconnect)
        } catch {
            if !silent { recordError("下载模块失败：\(error.localizedDescription)") }
            return false
        }
    }

    @discardableResult
    func importModule(text: String, sourceURL: String = "", silent: Bool = false,
                      deferReconnect: Bool = false) async -> Bool {
        guard var mod = ModuleParser.parse(text: text, sourceURL: sourceURL) else {
            if !silent { showToast("未能识别模块内容", kind: .error) }
            return false
        }
        var scriptLoaded = 0
        for i in mod.scripts.indices {
            let sURLStr = mod.scripts[i].scriptURL.trimmingCharacters(in: .whitespacesAndNewlines)
            if mod.scripts[i].scriptContent.isEmpty, !sURLStr.isEmpty, let sURL = URL(string: sURLStr) {
                let sReq = URLRequest(url: sURL, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
                if let (sData, sResp) = try? await Self.cappedDownload(sReq, maxBytes: 1024 * 1024),
                   let http = sResp as? HTTPURLResponse, (200...299).contains(http.statusCode) {
                    let js = String(decoding: sData, as: UTF8.self)
                    if !js.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        mod.scripts[i].scriptContent = js
                        scriptLoaded += 1
                    }
                }
            } else if !mod.scripts[i].scriptContent.isEmpty {
                scriptLoaded += 1
            }
        }
        if !sourceURL.isEmpty, let idx = config.modules.firstIndex(where: { $0.sourceURL == sourceURL }) {
            mod.id = config.modules[idx].id
            mod.enabled = config.modules[idx].enabled
            config.modules[idx] = mod
        } else if let idx = config.modules.firstIndex(where: { $0.name == mod.name }) {
            mod.id = config.modules[idx].id
            mod.enabled = config.modules[idx].enabled
            config.modules[idx] = mod
        } else {
            config.modules.append(mod)
        }
        saveConfig()
        if !silent {
            let scNote = mod.scripts.isEmpty ? "" : " · 脚本 \(scriptLoaded)/\(mod.scripts.count)"
            // Manual install/update only saves; applying is the user's
            // explicit 「应用并重连」 tap, never an automatic reconnect.
            let applyNote = deferReconnect && isConnectedOrConnecting
                ? "，点「应用并重连」后生效" : ""
            showToast("已安装模块「\(mod.name)」\(scNote)\(applyNote)")
        }
        if !deferReconnect, isConnectedOrConnecting {
            await reconnect()
        }
        return true
    }

    @discardableResult
    func refreshAllModules(silent: Bool = false, deferReconnect: Bool = false) async -> Int {
        let remotes = config.modules.filter { !$0.sourceURL.isEmpty }
        var refreshed = 0
        for mod in remotes {
            if await importModuleFromURL(mod.sourceURL, silent: silent,
                                         deferReconnect: deferReconnect) {
                refreshed += 1
            }
        }
        return refreshed
    }

    func toggleModule(id: String, enabled: Bool) {
        guard let idx = config.modules.firstIndex(where: { $0.id == id }) else { return }
        config.modules[idx].enabled = enabled
        saveConfig()
    }

    func deleteModule(id: String) {
        config.modules.removeAll { $0.id == id }
        saveConfig()
    }

    // MARK: - MitM Root CA & Safari One-Tap Install

    func generateMitMCA() async {
        do {
            let generated = try await Task.detached(priority: .userInitiated) {
                try MitMCertAuthority.generateRootCA()
            }.value
            config.mitm.caCertPEM = generated.certPEM
            config.mitm.caKeyPEM = generated.keyPEM
            config.mitm.caFingerprint = generated.fingerprintSHA256
            saveConfig()
            if let outcome = mitmKeyOutcome, !outcome.legacyPlaintextRemovable {
                showToast("已生成新的 MitM 根证书（Keychain 写入失败，私钥暂保留在本地配置中）", kind: .warning)
            } else {
                showToast("已生成新的 MitM 根证书")
            }
        } catch {
            recordError("生成根证书失败：\(error.localizedDescription)")
        }
    }

    func installMitMCAInSafari() async {
        if !config.mitm.hasCA {
            await generateMitMCA()
        }
        guard config.mitm.hasCA else { return }
        let xml = MitMCertAuthority.buildMobileConfigXML(certPEM: config.mitm.caCertPEM)
        do {
            let url = try await localCertServer.start(mobileConfigXML: xml)
            await UIApplication.shared.open(url)
            showToast("请在 Safari 弹窗点击「允许」下载描述文件")
        } catch {
            recordError("启动证书安装服务失败：\(error.localizedDescription)")
        }
    }

    func buildMitMMobileConfigURL() -> URL? {
        guard config.mitm.hasCA else { return nil }
        let xml = MitMCertAuthority.buildMobileConfigXML(certPEM: config.mitm.caCertPEM)
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Yamabiko-MitM-CA.mobileconfig")
        try? Data(xml.utf8).write(to: url, options: [.atomic])
        return url
    }

    func buildMitMCertPEMURL() -> URL? {
        guard config.mitm.hasCA else { return nil }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("Yamabiko-MitM-CA.pem")
        try? Data(config.mitm.caCertPEM.utf8).write(to: url, options: [.atomic])
        return url
    }

    // MARK: - Flows, Domain Decisions & Diagnostics

    func refreshFlows() async {
        guard vpnStatus == .connected else { return }
        lastFlowFetchAt = Date()
        let res = await queryTunnelIPC(cmd: "flows")
        guard let data = res.data else {
            if let err = res.error { recordIPCErrorOnce(err) }
            return
        }
        if let snap = try? JSONDecoder().decode(FlowsSnapshot.self, from: data) {
            flows = snap.flows
            // Record into the separate, persisted connection-log history
            // (updated in place per flow), so it survives disconnects and
            // can be uploaded together with the system log afterwards.
            let entries = snap.flows.map { f -> (key: String, line: String) in
                let key = "flow-\(f.id)@\(Int(f.openedAt))"
                let ts = Self.logSeparatorFormatter.string(from: Date(timeIntervalSince1970: f.openedAt))
                let dur = (f.closedAt ?? Date().timeIntervalSince1970) - f.openedAt
                let line = "[\(key)] [\(ts)] \(f.action) \(f.addr) host=\(f.host) rule=\(f.ruleTag) up=\(f.bytesUp) down=\(f.bytesDown) active=\(f.isActive) dur=\(String(format: "%.1f", dur))s close=\(f.closeReason)"
                return (key: key, line: line)
            }
            guard config.logSettings.connectionEnabled else { return }
            let merged = LogHistory.mergeConnectionSnapshot(state: logState, entries: entries)
            if merged != logState {
                logState = merged
                persistLogs()
            }
        }
    }

    func refreshNames() async {
        guard vpnStatus == .connected else { return }
        let res = await queryTunnelIPC(cmd: "names")
        guard let data = res.data else {
            if let err = res.error { recordIPCErrorOnce(err) }
            return
        }
        if let snap = try? JSONDecoder().decode(NamesSnapshot.self, from: data) {
            namesStats = snap
            recentNames = snap.recent
        }
    }

    func tryName(_ domain: String) async -> NameTryResult {
        let clean = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !clean.isEmpty else {
            return NameTryResult(name: "", verdict: "invalid", matchedBy: "请输入域名")
        }
        if vpnStatus == .connected {
            let res = await queryTunnelIPC(cmd: "try:\(clean)")
            if let data = res.data, let decoded = try? JSONDecoder().decode(NameTryResult.self, from: data) {
                return decoded
            }
        }
        // Offline local rule evaluation fallback: the exact payload that
        // would ship to the extension, so expanded lists and geosite
        // categories diagnose the same way they route.
        let engine = CustomRuleEngine()
        engine.apply(payload: buildCustomRulesPayload())
        return engine.evaluate(domain: clean)
    }

    func buildDiagnosticReportText() -> String {
        var lines: [String] = []
        let ver = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.8.4"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
        let verDisplay = build.isEmpty ? ver : "\(ver) (b\(build))"
        lines.append("Yamabiko iOS Diagnostic Report")
        lines.append("Time: \(ISO8601DateFormatter().string(from: Date()))")
        lines.append("Version: \(verDisplay) (Swift TsubasaCore)")
        lines.append("AppBundleID: \(Self.mainBundleID)")
        lines.append("ResolvedExtBundleID: \(Self.resolveProviderBundleIdentifier())")
        let configuredExt = (manager?.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier ?? "-"
        lines.append("ConfiguredProviderBundleID: \(configuredExt)")
        lines.append("DeviceID: \(DeviceIdentity.deviceID)")
        lines.append("Status: \(statusLabel) (VPNStatusRaw=\(vpnStatus.rawValue))")
        lines.append("IPCChannel: \(ipcChannel)")
        if !ipcTransportNote.isEmpty {
            lines.append("IPCNote: \(ipcTransportNote)")
        }
        if let ipcErr = ipcError, !ipcErr.isEmpty {
            lines.append("IPCError: \(ipcErr)")
        }
        lines.append("RoutingPolicy: \(config.routingPolicy.rawValue)")
        lines.append("ActiveNode: \(activeNode?.name ?? "-") (\(activeNode?.server ?? "-"))")
        lines.append("MitM: enabled=\(config.mitm.enabled) hosts=\(config.mitm.hostnames.count) rewrites=\(config.mitm.rewrites.count)")
        lines.append("CustomRules: \(config.customRules.count)")
        if let t = telemetry {
            lines.append("Telemetry: running=\(t.running) transport=\(t.transport) engine=\(t.engineVersion) uptime=\(t.uptimeSeconds)s payload_up=\(t.stats.bytesUp) payload_down=\(t.stats.bytesDown) headroom_mb=\(String(format: "%.1f", t.memoryHeadroomMB))")
            if !t.meshStatus.isEmpty { lines.append("Mesh: \(t.meshStatus)") }
            if !t.meshPeers.isEmpty { lines.append("MeshPeers: \(t.meshPeers.joined(separator: " ; "))") }
        }
        // Unified upload: system log, connection log and error log are
        // recorded separately but always uploaded together in one report,
        // each under its own section (connection history is the persisted
        // copy, so it is present even when uploading after disconnect).
        lines.append("\n--- VPN 网络连接日志 (Connection Logs) ---")
        lines.append("RecentFlows:")
        if connectionLogs.isEmpty {
            lines.append("  (暂无连接记录)")
        } else {
            lines.append(contentsOf: connectionLogs.suffix(200).map { "  " + $0 })
        }
        if !routeTrace.isEmpty {
            lines.append("RouteTrace:")
            lines.append(contentsOf: routeTrace.map { "  \($0)" })
        }
        if let last = lastDisconnectError {
            lines.append("LastDisconnectError: \(last)")
        }
        lines.append("\n--- 错误日志 (Error Logs) ---")
        lines.append(contentsOf: errorLogs.suffix(120))
        lines.append("\n--- VPN 系统日志 (Core Logs) ---")
        lines.append(contentsOf: logs.suffix(200))
        return sanitizeText(lines.joined(separator: "\n"))
    }

    func buildDiagnosticReportURL() -> URL? {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("yamabiko-diagnostics.txt")
        try? Data(buildDiagnosticReportText().utf8).write(to: url, options: [.atomic])
        return url
    }

    /// Manual upload from Settings; the result floats as a global toast over
    /// the Settings tab (no modal alert, nothing parked on the dashboard).
    /// On HTTP 404 from a manual URL, retries once with the subscription-
    /// derived URL and clears the stale manual value.
    func uploadErrorLogs() async {
        guard let url = effectiveErrorUploadURL else {
            showToast("未配置订阅地址，无法确定面板日志上传地址（也可在设置中手动填写上传 URL）", kind: .error)
            return
        }
        let first = await performErrorLogUpload(url: url, manual: true)
        if first.ok {
            showToast("诊断日志已上传 (HTTP \(first.code))", kind: .success)
            return
        }
        if first.code == 404,
           let derived = ErrorLogUploadResolver.derivedURL(subscriptionURL: config.subscriptionURL),
           derived != url {
            let retry = await performErrorLogUpload(url: derived, manual: true)
            if retry.ok {
                config.errorUploadURL = ""
                saveConfig()
                showToast("旧上传地址已失效，已改用当前订阅地址上传成功 (HTTP \(retry.code))，旧地址已清除", kind: .success)
            } else {
                showToast("日志上传失败：手动地址与当前订阅地址均返回 HTTP \(retry.code)", kind: .error)
            }
            return
        }
        showToast(first.message, kind: .error)
    }

    /// Shared upload path. The manual caller toasts the result; automatic
    /// uploads are silent. Returns true on HTTP 2xx.
    @discardableResult
    private func performErrorLogUpload(url: URL, manual: Bool) async -> (ok: Bool, code: Int, message: String) {
        guard !uploadingLogs else { return (false, 0, "正在上传…") }
        uploadingLogs = true
        defer { uploadingLogs = false }
        do {
            if vpnStatus == .connected {
                await refreshLogs()
                await refreshFlows()
                let trace = await queryTunnelIPC(cmd: "route-trace")
                if let d = trace.data, let decoded = try? JSONDecoder().decode([String].self, from: d) {
                    routeTrace = decoded
                }
            }
            var req = URLRequest(url: url, timeoutInterval: 15)
            req.httpMethod = "POST"
            req.assumesHTTP3Capable = false
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            let uaVer = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "3.8.4"
            let uaBuild = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
            let versionTag = uaBuild.isEmpty ? uaVer : "\(uaVer)-b\(uaBuild)"
            req.setValue("Yamabiko-iOS/\(versionTag)", forHTTPHeaderField: "User-Agent")
            // Panel records these (client_version / device binding); the URL
            // token remains the actual authentication.
            req.setValue(versionTag, forHTTPHeaderField: "X-Yamabiko-Version")
            req.setValue(DeviceIdentity.deviceID, forHTTPHeaderField: "X-Device-Id")
            let auth = config.errorUploadAuth.trimmingCharacters(in: .whitespacesAndNewlines)
            if !auth.isEmpty {
                req.setValue(auth, forHTTPHeaderField: "Authorization")
            }
            let payload: [String: Any] = [
                "device_id": DeviceIdentity.deviceID,
                "host": DeviceIdentity.hostName,
                "report": buildDiagnosticReportText(),
            ]
            req.httpBody = try JSONSerialization.data(withJSONObject: payload)
            let ephemCfg = URLSessionConfiguration.ephemeral
            ephemCfg.timeoutIntervalForRequest = 15
            ephemCfg.timeoutIntervalForResource = 20
            // The upload host resolves through the tunnel; during a UDP
            // blackhole / make-before-break reconnect window DNS fails with
            // "cannot find host" even though the panel is up (2027-01-02
            // log: all UDP tracks dead 08:23:53, reconnected 08:23:55,
            // upload in that window died on hostname lookup). Wait for
            // connectivity and retry transient transport errors a few
            // times instead of failing the manual upload outright.
            ephemCfg.waitsForConnectivity = true
            let uploadSession = URLSession(configuration: ephemCfg)
            let transient: Set<URLError.Code> = [
                .cannotFindHost, .dnsLookupFailed, .cannotConnectToHost,
                .networkConnectionLost, .notConnectedToInternet, .timedOut,
            ]
            var resp: URLResponse?
            var lastError: Error?
            for attempt in 0..<4 {
                do {
                    let (_, r) = try await uploadSession.data(for: req)
                    resp = r
                    lastError = nil
                    break
                } catch let e as URLError where transient.contains(e.code) && attempt < 3 {
                    lastError = e
                    try? await Task.sleep(nanoseconds: UInt64(attempt + 1) * 2_000_000_000)
                }
            }
            if let lastError { throw lastError }
            guard let resp else { throw URLError(.unknown) }
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            if (200...299).contains(code) {
                return (true, code, "诊断日志已上传 (HTTP \(code))")
            }
            return (false, code, "日志上传失败 (HTTP \(code))")
        } catch {
            return (false, 0, "日志上传失败：\(error.localizedDescription)")
        }
    }

    private func sanitizeText(_ text: String) -> String {
        var out = text
        var secrets = Set<String>()
        for n in config.nodes {
            if n.password.count >= 3 { secrets.insert(n.password) }
            if n.proxyUsername.count >= 3 { secrets.insert(n.proxyUsername) }
        }
        for raw in [config.subscriptionURL, config.errorUploadURL, config.rulePackURL]
            + config.modules.map(\.sourceURL) {
            if let comps = URLComponents(string: raw) {
                for seg in comps.path.split(separator: "/") where seg.count >= 8 {
                    secrets.insert(String(seg))
                }
                if let user = comps.user, user.count >= 3 { secrets.insert(user) }
                if let pass = comps.password, pass.count >= 3 { secrets.insert(pass) }
                for item in comps.queryItems ?? [] {
                    if let v = item.value, v.count >= 4 { secrets.insert(v) }
                }
            }
        }
        let auth = config.errorUploadAuth.trimmingCharacters(in: .whitespacesAndNewlines)
        if auth.count >= 3 { secrets.insert(auth) }
        if currentIPCToken.count >= 8 { secrets.insert(currentIPCToken) }
        for secret in secrets.sorted(by: { $0.count > $1.count }) {
            out = out.replacingOccurrences(of: secret, with: "<redacted>")
        }
        if !config.mitm.caKeyPEM.isEmpty {
            out = out.replacingOccurrences(of: config.mitm.caKeyPEM, with: "<redacted-key>")
        }
        // Generic shapes: PEM blocks, Authorization/Bearer values,
        // URL userinfo, token-ish query params, long hex (PSK).
        let patterns: [(String, String)] = [
            ("-----BEGIN [A-Z ]*PRIVATE KEY-----[\\s\\S]*?-----END [A-Z ]*PRIVATE KEY-----", "<redacted-key>"),
            ("(?i)(authorization\\s*[:=]\\s*)\\S+", "$1<redacted>"),
            ("(?i)bearer\\s+[A-Za-z0-9._~+/=-]{8,}", "Bearer <redacted>"),
            ("(?i)([a-z][a-z0-9+.-]*://)[^/@\\s]+@", "$1<redacted>@"),
            ("(?i)([?&](?:token|auth|key|password|secret|access_token)=)[^&\\s]+", "$1<redacted>"),
            ("\\b[0-9a-fA-F]{64}\\b", "<redacted>"),
        ]
        for (pattern, replacement) in patterns {
            if let re = try? NSRegularExpression(pattern: pattern) {
                out = re.stringByReplacingMatches(
                    in: out, range: NSRange(out.startIndex..., in: out),
                    withTemplate: replacement)
            }
        }
        return out
    }

    func setShinkansenLine(_ id: Int) {
        config.look.line = id
        saveConfig()
    }

    func setAppearance(_ pref: AppearancePreference) {
        config.look.appearance = pref
        saveConfig()
    }

    /// Presents a floating toast at the top of the screen, over whichever tab
    /// is showing. A new toast replaces the current one; errors/warnings and
    /// long messages stay up longer so they can actually be read.
    func showToast(_ message: String, kind: ToastKind = .info) {
        let text = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        toastTask?.cancel()
        let toast = ToastMessage(text: text, kind: kind)
        self.toast = toast
        let readingTime = 1.8 + Double(text.count) / 16.0
        let duration = min(9.0, max(kind.minimumDuration, readingTime))
        toastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(duration))
            guard !Task.isCancelled else { return }
            self?.dismissToast(id: toast.id)
        }
    }

    /// Dismisses the toast only if it is still the one on screen (a tap/swipe
    /// on an already-replaced toast must not kill its successor).
    func dismissToast(id: UUID) {
        guard toast?.id == id else { return }
        toastTask?.cancel()
        toastTask = nil
        toast = nil
    }

    /// Records an interaction problem for diagnostics / flow control (e.g. the
    /// subscription sheet stays open while `problem != nil`) and surfaces it
    /// immediately as a floating error toast, wherever the user currently is —
    /// instead of parking it in a fixed card on the dashboard.
    func reportProblem(_ message: String) {
        let text = message.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return }
        problem = text
        showToast(text, kind: .error)
    }

    // MARK: - Split IPC (Status vs On-Demand Logs)

    /// Fetches the extension's core-log ring and merges it into the
    /// persisted history (new lines appended, new sessions behind a
    /// separator; history is never replaced). Concurrent callers coalesce:
    /// a caller that arrives while a fetch is in flight waits for it and
    /// then fetches once more, so the pre-disconnect final fetch is never
    /// satisfied by a slightly stale in-flight snapshot.
    func refreshLogs() async {
        while let inFlight = logsRefreshTask {
            await inFlight.value
            if logsRefreshTask == inFlight {
                logsRefreshTask = nil
            }
        }
        guard vpnStatus == .connected else {
            return
        }
        let task = Task<Void, Never> { [weak self] in
            guard let self else { return }
            await self.performLogsFetch()
        }
        logsRefreshTask = task
        await task.value
        if logsRefreshTask == task {
            logsRefreshTask = nil
        }
    }

    private func performLogsFetch() async {
        guard vpnStatus == .connected else {
            return
        }
        isLoadingLogs = true
        defer { isLoadingLogs = false }
        lastLogFetchAt = Date()
        // Session-closed state as of fetch start: this snapshot belongs to
        // the session that was current when the fetch began, even if a
        // disconnect marks it closed while the IPC is in flight.
        let closedAtFetchStart = logState.coreSessionClosed
        let generationAtFetchStart = logStateGeneration

        let res = await queryTunnelIPC(cmd: "logs")
        guard let data = res.data else {
            recordIPCErrorOnce(res.error ?? "扩展未返回日志（扩展ID: \(Self.resolveProviderBundleIdentifier())）")
            return
        }
        do {
            let snap = try JSONDecoder().decode(LogsSnapshot.self, from: data)
            guard config.logSettings.systemEnabled else {
                // Recording off: advance the sequence so re-enabling does
                // not dump the whole ring buffer as "new" history.
                if logState.lastFetchedCoreSeq != snap.logSeq {
                    logState.lastFetchedCoreSeq = snap.logSeq
                    persistLogs()
                }
                logSeq = snap.logSeq
                logCap = snap.logCap
                clearIPCError()
                return
            }
            var base = logState
            base.coreSessionClosed = closedAtFetchStart
            let separator = "—— 新会话 \(Self.logSeparatorFormatter.string(from: Date())) ——"
            var merged = LogHistory.mergeCoreSnapshot(state: base,
                                                      snapshotLines: snap.logs,
                                                      snapshotSeq: snap.logSeq,
                                                      separator: separator)
            if logStateGeneration != generationAtFetchStart {
                // Cleared or closed mid-fetch: keep the current closed
                // flag (the merge above already ran against current
                // history, so cleared lines stay cleared).
                merged.coreSessionClosed = logState.coreSessionClosed
            }
            logState = merged
            logSeq = snap.logSeq
            logCap = snap.logCap
            persistLogs()
            clearIPCError()
        } catch {
            recordIPCErrorOnce("解析日志失败：\(error.localizedDescription)")
        }
    }

    private static let logSeparatorFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f
    }()

    private func persistLogs() {
        let pruned = LogHistory.pruned(logState, settings: config.logSettings)
        if pruned != logState { logState = pruned }
        logStore.save(logState)
    }

    /// Applies new log settings (switches / retention), saves config and
    /// immediately prunes history to the new retention window.
    func updateLogSettings(_ settings: LogSettings) {
        config.logSettings = settings
        saveConfigPublic()
        persistLogs()
    }

    func clearAllLogs() {
        logState = LogHistory.clearedAll(logState)
        logStateGeneration += 1
        persistLogs()
    }

    func deleteLogLine(_ line: String, category: LogCategory) {
        logState = LogHistory.deleting(line: line, from: logState, category: category)
        logStateGeneration += 1
        persistLogs()
    }

    /// Marks the current core-log session ended so the next session's logs
    /// append behind a separator. History itself is kept.
    private func markCoreLogSessionClosed() {
        guard !logState.coreSessionClosed else { return }
        logState.coreSessionClosed = true
        logStateGeneration += 1
        persistLogs()
    }

    /// Manual clear from the runtime-log page: wipes persisted core
    /// history (the fetched sequence is kept, so already-seen ring lines
    /// do not come back on the next fetch).
    func clearCoreLogs() {
        logState = LogHistory.clearedCore(logState)
        logStateGeneration += 1
        persistLogs()
    }

    /// Manual clear of connection-log history; system/error logs untouched.
    func clearConnectionLogs() {
        logState = LogHistory.clearedConnections(logState)
        logStateGeneration += 1
        persistLogs()
    }

    /// Manual clear from the error-log page: wipes persisted error history.
    func clearErrorLogs() {
        logState = LogHistory.clearedErrors(logState)
        logStateGeneration += 1
        persistLogs()
    }

    private func pollTelemetryOnce() async {
        guard isSceneActive, vpnStatus == .connected else {
            return
        }
        let res = await queryTunnelIPC(cmd: "status")
        guard let data = res.data else {
            recordIPCErrorOnce(res.error ?? "扩展未返回遥测状态（扩展ID: \(Self.resolveProviderBundleIdentifier())）")
            return
        }
        do {
            let snap = try JSONDecoder().decode(TelemetrySnapshot.self, from: data)
            telemetry = snap
            logSeq = snap.logSeq
            logCap = snap.logCap
            clearIPCError()
            // Keep the persisted core-log history fresh while connected:
            // when telemetry shows the extension logged past what we have
            // fetched, grab a snapshot, throttled to about once per 10 s.
            // A sequence that stopped moving is still picked up once the
            // throttle expires, so the tail is not left behind.
            if snap.logSeq != logState.lastFetchedCoreSeq,
               lastLogFetchAt.map({ Date().timeIntervalSince($0) >= 10 }) ?? true {
                Task { [weak self] in await self?.refreshLogs() }
            }
            // Same throttled cadence for the connection log, so flows are
            // recorded even when the connection page is not open.
            if lastFlowFetchAt.map({ Date().timeIntervalSince($0) >= 10 }) ?? true {
                Task { [weak self] in await self?.refreshFlows() }
            }
            if snap.running {
                ingestTelemetrySample(snap)
            }
        } catch {
            recordIPCErrorOnce("解析遥测状态失败：\(error.localizedDescription)")
        }
    }

    /// Clears IPC diagnostic state and retracts its toast if it is still up
    /// (a transient poll failure that already recovered should not linger).
    private func clearIPCError() {
        if let ipcError, toast?.kind == .error, toast?.text == ipcError, let id = toast?.id {
            dismissToast(id: id)
        }
        ipcError = nil
        ipcToastPolicy.recordSuccess()
    }

    private func recordIPCErrorOnce(_ message: String) {
        // The diagnostic error is recorded immediately, but the toast
        // is suppressed for transient failures: an extension restart
        // window (system recycle / planned restart) makes both IPC
        // channels fail for a few seconds while the tunnel itself
        // recovers, and toasting that is a false alarm. Only failures
        // persisting continuously past the grace interval float a
        // toast, once per distinct message until a success.
        ipcError = message
        let suppressed = vpnStatus != .connected || isBusy
            || expectingTunnelStart || plannedStopInProgress || plannedRestartInProgress
        if ipcToastPolicy.shouldToast(message: message, now: Date(), suppressed: suppressed) {
            showToast(message, kind: .error)
        }
    }

    private func ingestTelemetrySample(_ snap: TelemetrySnapshot) {
        let now = Date()
        let st = snap.stats

        // 1. Scorecard 60s sliding window
        if let last = scorecardSamples.last, st.delivered < last.delivered {
            scorecardSamples.removeAll()
        }
        scorecardSamples.append(ScorecardSample(
            timestamp: now,
            rttMs: st.rttMs,
            minRttMs: st.minRttMs,
            lossRatio: max(0.0, st.lossPct / 100.0),
            delivered: st.delivered,
            recovered: st.recovered
        ))
        while scorecardSamples.count > 2, let first = scorecardSamples.first, now.timeIntervalSince(first.timestamp) > 60.0 {
            scorecardSamples.removeFirst()
        }
        scorecard = ScorecardSummary.compute(samples: scorecardSamples)

        // 2. Instantaneous Down/Up Mbps for Swift Charts sparkline
        if let prevDate = lastSampleDate, st.bytesDown >= lastBytesDown, st.bytesUp >= lastBytesUp {
            let dt = now.timeIntervalSince(prevDate)
            if dt >= 0.25 {
                let dDown = Double(st.bytesDown - lastBytesDown) * 8.0 / (dt * 1_000_000.0)
                let dUp = Double(st.bytesUp - lastBytesUp) * 8.0 / (dt * 1_000_000.0)
                currentDownMbps = dDown
                currentUpMbps = dUp
                throughputHistory.append(ThroughputPoint(timestamp: now, downMbps: dDown, upMbps: dUp))
                if throughputHistory.count > 45 {
                    throughputHistory.removeFirst(throughputHistory.count - 45)
                }
            }
        }
        lastBytesDown = st.bytesDown
        lastBytesUp = st.bytesUp
        lastSampleDate = now
    }

    private func resetMetricsBuffers() {
        telemetry = nil
        scorecard = ScorecardSummary()
        scorecardSamples.removeAll()
        throughputHistory.removeAll()
        currentDownMbps = 0
        currentUpMbps = 0
        lastBytesDown = 0
        lastBytesUp = 0
        lastSampleDate = nil
    }

    private func startTelemetryLoopIfNeeded() {
        telemetryTask?.cancel()
        telemetryTask = nil
        guard isSceneActive && vpnStatus == .connected else { return }
        telemetryTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                await self.pollTelemetryOnce()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    // MARK: - NETunnelProviderManager Helpers

    private func observeVPNStatus(for mgr: NETunnelProviderManager) {
        if let old = statusObserver {
            NotificationCenter.default.removeObserver(old)
            statusObserver = nil
        }
        statusObserver = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange,
            object: mgr.connection,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let prevStatus = self.vpnStatus
                self.syncStatusFromCachedManager()
                if self.vpnStatus == .connected {
                    self.expectingTunnelStart = false
                    self.plannedStopInProgress = false
                    self.userInitiatedDisconnect = false
                    self.reconnectAttempt = 0
                    self.pendingPostUpdateRecycle = false
                    self.problem = nil
                    self.lastDisconnectError = nil
                    let curBuild = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? ""
                    if !curBuild.isEmpty {
                        UserDefaults.standard.set(curBuild, forKey: Self.lastLaunchedBuildKey)
                    }
                    try? await Task.sleep(for: .milliseconds(350))
                    guard self.vpnStatus == .connected else { return }
                    self.startTelemetryLoopIfNeeded()
                    Task { await self.refreshLogs() }
                } else {
                    self.telemetryTask?.cancel()
                    self.telemetryTask = nil
                    if self.vpnStatus == .disconnected {
                        self.markCoreLogSessionClosed()
                        self.resetMetricsBuffers()
                        let wasActive = self.expectingTunnelStart || prevStatus == .connecting || prevStatus == .connected || prevStatus == .reasserting
                        let unexpected = wasActive && !self.userInitiatedDisconnect && !self.plannedStopInProgress
                        let wasUserInitiated = self.userInitiatedDisconnect
                        let wasPlannedRestart = self.plannedRestartInProgress
                        self.expectingTunnelStart = false
                        self.userInitiatedDisconnect = false
                        self.plannedStopInProgress = false
                        self.plannedRestartInProgress = false
                        // Record manual / planned / passive + interruption
                        // cause into persisted logs before any reconnect,
                        // so the next diagnostic upload can定位断连原因.
                        await self.recordDisconnectReason(prevStatus: prevStatus,
                                                          wasActiveOrConnecting: wasActive,
                                                          userInitiated: wasUserInitiated,
                                                          plannedRestart: wasPlannedRestart)
                        if unexpected {
                            await self.surfaceLastDisconnectErrorIfAny()
                            self.scheduleAutomaticReconnect()
                        }
                    }
                }
            }
        }
    }

    private func loadOrRefreshManager() async {
        defer { managerLoaded = true }
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
            }) {
                self.manager = existing
                if let tok = (existing.protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration?["ipc_token"] as? String {
                    self.currentIPCToken = tok
                }
                observeVPNStatus(for: existing)
                syncStatusFromCachedManager()
                if vpnStatus == .connected {
                    startTelemetryLoopIfNeeded()
                    Task { await refreshLogs() }
                }
            }
        } catch {
            // No profile installed yet — created on first Connect tap.
        }
    }

    private func ensureManager() async throws -> NETunnelProviderManager {
        defer { managerLoaded = true }
        if let mgr = manager {
            try await mgr.loadFromPreferences()
            return mgr
        }
        let managers = try await NETunnelProviderManager.loadAllFromPreferences()
        // Exact provider bundle ID only: adopting another app's /
        // stale profile would drive the wrong tunnel (I8).
        if let existing = managers.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
        }) {
            self.manager = existing
            return existing
        }
        let fresh = NETunnelProviderManager()
        self.manager = fresh
        return fresh
    }

    private func syncStatusFromCachedManager() {
        guard let conn = manager?.connection else {
            // Status unknown until first preferences load finishes;
            // keep placeholder instead of asserting .disconnected.
            if managerLoaded {
                vpnStatus = .disconnected
                connectedDate = nil
            }
            return
        }
        vpnStatus = conn.status
        connectedDate = conn.connectedDate
    }

    private static func statusName(_ status: NEVPNStatus) -> String {
        switch status {
        case .connected: return "connected"
        case .connecting: return "connecting"
        case .reasserting: return "reasserting"
        case .disconnecting: return "disconnecting"
        case .disconnected: return "disconnected"
        case .invalid: return "invalid"
        @unknown default: return "unknown(\(status.rawValue))"
        }
    }

    /// Persists one disconnect-reason line (manual / planned / passive,
    /// with the interruption cause for passive stops) into the system
    /// log, and additionally into the error log for passive stops.
    /// `fetchLastDisconnectError` is queried for every passive stop so
    /// the cause is recorded even when no toast is shown.
    private func recordDisconnectReason(prevStatus: NEVPNStatus,
                                        wasActiveOrConnecting: Bool,
                                        userInitiated: Bool,
                                        plannedRestart: Bool) async {
        var nsErr: NSError?
        if !userInitiated && !plannedRestart && wasActiveOrConnecting,
           let conn = manager?.connection {
            let err: Error? = await withCheckedContinuation { continuation in
                conn.fetchLastDisconnectError { continuation.resume(returning: $0) }
            }
            nsErr = err as NSError?
        }
        guard let record = DisconnectClassifier.classify(
            userInitiated: userInitiated,
            plannedStop: plannedRestart,
            wasActiveOrConnecting: wasActiveOrConnecting,
            lastErrorDomain: nsErr?.domain,
            lastErrorCode: nsErr?.code,
            lastErrorMessage: nsErr?.localizedDescription) else { return }
        let line = record.logLine(previousStatus: Self.statusName(prevStatus),
                                  desiredConnected: desiredConnected,
                                  activeNode: activeNode?.name ?? "")
        let ts = ISO8601DateFormatter().string(from: Date())
        if config.logSettings.systemEnabled {
            logState = LogHistory.appendingCoreLine("[\(ts)] \(line)", to: logState)
        }
        if record.kind == .passive && config.logSettings.errorEnabled {
            logState = LogHistory.appendingError("[\(ts)] \(line)", to: logState)
        }
        persistLogs()
    }

    private func surfaceLastDisconnectErrorIfAny() async {
        guard let conn = manager?.connection else { return }
        let err: Error? = await withCheckedContinuation { continuation in
            conn.fetchLastDisconnectError { error in
                continuation.resume(returning: error)
            }
        }
        guard let err else { return }
        let nsErr = err as NSError
        let msg = nsErr.localizedDescription
        guard !msg.isEmpty else { return }
        let formatted = Self.formatConnectionError(msg)
        if nsErr.domain == "NEVPNConnectionErrorDomain" && nsErr.code == 12 && desiredConnected {
            if reconnectAttempt == 0 {
                // Suppress transient post-update / extension handoff code 12 on the initial attempt;
                // silently retry via scheduleAutomaticReconnect() and only surface if retries fail.
                return
            }
            lastDisconnectError = formatted
            recordError("\(formatted) [\(nsErr.domain) \(nsErr.code)]")
            showToast("VPN 会话被系统中断，正在自动恢复…", kind: .warning)
        } else {
            lastDisconnectError = formatted
            recordError("\(formatted) [\(nsErr.domain) \(nsErr.code)]", toastText: formatted)
        }
    }

    /// Bounded in-process recovery on top of NetworkExtension On-Demand. On-Demand is owned
    /// by nehelper while the app is suspended; this covers the foreground/active case where
    /// the extension dies (NEVPNConnectionErrorDomain 12) without an automatic restart.
    private func scheduleAutomaticReconnect() {
        guard desiredConnected, !userInitiatedDisconnect, reconnectTask == nil, reconnectAttempt < 3 else { return }
        let delays: [Double] = [0.8, 2.5, 6.0]
        let delay = delays[min(reconnectAttempt, delays.count - 1)]
        reconnectAttempt += 1
        reconnectTask = Task { [weak self] in
            let bgGuard = BackgroundTaskGuard(name: "yamabiko.reconnect")
            defer { bgGuard.end() }
            try? await Task.sleep(for: .seconds(delay))
            guard !Task.isCancelled, let self else { return }
            self.reconnectTask = nil
            await self.reconnectIfStillDesired()
        }
    }

    private func reconnectIfStillDesired() async {
        if !managerLoaded { await loadOrRefreshManager() }
        syncStatusFromCachedManager()
        guard desiredConnected, !userInitiatedDisconnect, !isBusy,
              vpnStatus == .disconnected || vpnStatus == .invalid,
              let node = activeNode else { return }
        await connect(node: node, automatic: true)
    }

    private func resumeDesiredConnectionIfNeeded() async {
        guard desiredConnected else { return }
        // Plan A: read the real system VPN status first. On reopen the
        // tunnel (separate extension process) is usually still connected;
        // sync UI/telemetry and leave it alone instead of reconnecting.
        if !managerLoaded {
            await loadOrRefreshManager()
        }
        syncStatusFromCachedManager()
        if vpnStatus == .connected || vpnStatus == .connecting || vpnStatus == .reasserting {
            startTelemetryLoopIfNeeded()
            return
        }
        guard vpnStatus == .disconnected || vpnStatus == .invalid else { return }
        // A fresh foreground session gets a fresh retry budget.
        reconnectTask?.cancel()
        reconnectTask = nil
        reconnectAttempt = 0
        await reconnectIfStillDesired()
    }

    private static func formatConnectionError(_ raw: String) -> String {
        let lower = raw.lowercased()
        if lower.contains("unsupported protocol version")
            || lower.contains("wire v2")
            || lower.contains("protocol version")
            || raw.contains("版本不匹配")
        {
            return "服务端/客户端协议版本不匹配（需 Wire v2），请同步更新"
        }
        return "连接失败：\(raw)"
    }

    private func queryTunnelIPC(cmd: String, timeoutSeconds: Double = 2.5) async -> (data: Data?, error: String?, via: String) {
        // XPC (`sendProviderMessage`) returns an empty response under
        // the current signing, so once it has failed the loopback
        // channel is preferred and XPC is only re-probed at low
        // frequency on the idempotent `status` poll. Whichever
        // channel is preferred, the other is always tried as
        // immediate fallback on failure.
        let session = manager?.connection as? NETunnelProviderSession
        // Audit P0-13: side-effect commands carry a request ID,
        // identical across the XPC/loopback fallback of this call
        // and fresh per call; the extension dedupes on it, so a
        // lost response no longer re-executes switch/mesh-reconnect
        // on the other channel.
        let requestID: String? = TunnelIPCIdempotencyStore.isSideEffectCommand(cmd)
            ? UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()
            : nil
        let order = ipcChannelPolicy.order(cmd: cmd,
                                           hasSession: session != nil,
                                           hasLoopbackToken: !currentIPCToken.isEmpty,
                                           now: Date())
        var xpcErr = "session unavailable"
        var lbErr = "no token"
        var xpcAttempted = false
        for channel in order {
            switch channel {
            case .xpc:
                guard let session else { continue }
                xpcAttempted = true
                var wireCmd = cmd
                if let requestID {
                    if cmd == "mesh:reconnect" {
                        wireCmd = "mesh:reconnect:\(requestID)"
                    } else if cmd.hasPrefix("switch:") {
                        wireCmd = "switch:\(requestID):\(cmd.dropFirst(7))"
                    }
                }
                let xpc = await sendProviderMessage(session: session, payload: Data(wireCmd.utf8), timeoutSeconds: timeoutSeconds)
                if let data = xpc.data {
                    ipcChannelPolicy.recordXPCSuccess()
                    ipcChannel = "xpc"
                    ipcTransportNote = ""
                    return (data, nil, "xpc")
                }
                xpcErr = xpc.error ?? "nil"
                ipcChannelPolicy.recordXPCFailure(now: Date())
            case .loopback:
                let lb = await fetchLoopbackIPC(cmd: cmd, token: currentIPCToken, requestID: requestID, timeoutSeconds: timeoutSeconds)
                if let data = lb.data {
                    ipcChannel = "loopback"
                    ipcTransportNote = xpcAttempted
                        ? "XPC failed (\(xpcErr)); using loopback IPC"
                        : "XPC known-broken; using loopback IPC (low-frequency XPC probe)"
                    return (data, nil, "loopback")
                }
                lbErr = lb.error ?? "unknown"
            }
        }
        ipcChannel = "none"
        return (nil, "XPC: \(xpcErr) | Loopback: \(lbErr)", "none")
    }

    private func fetchLoopbackIPC(cmd: String, token: String, requestID: String? = nil, timeoutSeconds: Double = 2.0) async -> (data: Data?, error: String?) {
        let url: URL?
        var method = "GET"
        var bodyData: Data?
        if cmd == "logs" {
            url = URL(string: "http://127.0.0.1:19876/logs")
        } else if cmd == "flows" {
            url = URL(string: "http://127.0.0.1:19876/flows")
        } else if cmd == "names" {
            url = URL(string: "http://127.0.0.1:19876/names")
        } else if cmd == "mesh:reconnect" {
            url = URL(string: "http://127.0.0.1:19876/mesh-reconnect")
        } else if cmd.hasPrefix("switch:") {
            url = URL(string: "http://127.0.0.1:19876/switch")
            method = "POST"
            let b64 = String(cmd.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
            bodyData = Data(base64Encoded: b64)
            guard bodyData != nil else { return (nil, "invalid switch payload") }
        } else if cmd.hasPrefix("try:") {
            let domain = String(cmd.dropFirst(4))
            var comps = URLComponents(string: "http://127.0.0.1:19876/try")
            comps?.queryItems = [URLQueryItem(name: "d", value: domain)]
            url = comps?.url
        } else {
            url = URL(string: "http://127.0.0.1:19876/status")
        }
        guard let url else { return (nil, "invalid url") }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        cfg.timeoutIntervalForRequest = timeoutSeconds
        cfg.timeoutIntervalForResource = timeoutSeconds
        let session = URLSession(configuration: cfg)
        defer { session.finishTasksAndInvalidate() }

        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: timeoutSeconds)
        req.httpMethod = method
        req.setValue(token, forHTTPHeaderField: "X-IPC-Token")
        if let requestID {
            req.setValue(requestID, forHTTPHeaderField: "X-IPC-Request-ID")
        }
        if let bodyData {
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = bodyData
        }
        do {
            let (data, resp) = try await session.data(for: req)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            guard code == 200 else {
                return (nil, "HTTP \(code): \(String(data: data, encoding: .utf8) ?? "")")
            }
            return (data, nil)
        } catch {
            return (nil, error.localizedDescription)
        }
    }

    private func sendProviderMessage(session: NETunnelProviderSession, payload: Data, timeoutSeconds: Double = 3.0) async -> (data: Data?, error: String?) {
        let extID = Self.resolveProviderBundleIdentifier()
        return await withCheckedContinuation { continuation in
            let done = OSAllocatedUnfairLock(initialState: false)
            let finish: @Sendable (Data?, String?) -> Void = { data, err in
                let shouldResume = done.withLock { flag -> Bool in
                    if flag { return false }
                    flag = true
                    return true
                }
                if shouldResume {
                    continuation.resume(returning: (data, err))
                }
            }

            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeoutSeconds) {
                finish(nil, "扩展通信超时或无响应（扩展ID: \(extID)）")
            }

            do {
                try session.sendProviderMessage(payload) { response in
                    if let response {
                        finish(response, nil)
                    } else {
                        finish(nil, "扩展返回空响应（扩展ID: \(extID)）")
                    }
                }
            } catch {
                finish(nil, "扩展通信失败：\(error.localizedDescription)（扩展ID: \(extID)）")
            }
        }
    }

    // MARK: - Persistence & Seamless v1.0.x Migration

    private func loadConfigWithMigration() {
        let fm = FileManager.default
        let appSupport = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        let bundleID = Self.mainBundleID

        // Check our v2 path first, then legacy v1.0.x MyGo paths so upgrading never loses user nodes!
        let candidates: [URL] = [
            configURL,
            appSupport?.appendingPathComponent("\(bundleID)/config.json"),
            appSupport?.appendingPathComponent("yamabiko-ios/config.json"),
        ].compactMap { $0 }

        if fm.fileExists(atPath: configURL.path),
           let raw = try? Data(contentsOf: configURL),
           (try? JSONDecoder().decode(AppConfig.self, from: raw)) == nil {
            // Current config exists but is corrupt: preserve it for
            // recovery instead of silently rolling back to a legacy
            // file and overwriting the current one (I10).
            let backup = configURL.appendingPathExtension("corrupt-\(Int(Date().timeIntervalSince1970))")
            try? fm.copyItem(at: configURL, to: backup)
        }
        for url in candidates {
            if let raw = try? Data(contentsOf: url),
               var loaded = try? JSONDecoder().decode(AppConfig.self, from: raw) {
                if loaded.deviceTunAddr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    loaded.deviceTunAddr = AppConfig.generateDeviceTunAddr()
                }
                if loaded.nodes.isEmpty {
                    loaded.activeID = ""
                } else if loaded.activeNode == nil {
                    loaded.activeID = loaded.nodes[0].id
                }
                var healed = false
                for i in loaded.nodes.indices {
                    if let ep = ServerEndpoint.parse(loaded.nodes[i].server) {
                        let cleanHost = ep.host.trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
                        let normalized = cleanHost.contains(":") ? "[\(cleanHost)]:\(ep.port)" : "\(cleanHost):\(ep.port)"
                        if loaded.nodes[i].server != normalized {
                            loaded.nodes[i].server = normalized
                            healed = true
                        }
                    }
                }
                // Migrate a legacy plaintext MitM CA key into the Keychain
                // (shared group, private fallback) before anything else reads
                // the config. On Keychain failure the key stays in the file
                // (see saveConfig) so the trusted CA is never lost.
                let legacyKeyPEM = loaded.mitm.caKeyPEM
                self.config = loaded
                let keyOutcome = resolveMitMCAKey()
                if url != configURL || healed || keyOutcome.needsLegacyRewrite {
                    let saved = saveConfig()
                    // The legacy-path file still holds the plaintext key; once
                    // the current config is safely written (key in Keychain, or
                    // fallback copy in configURL), delete the old copy.
                    if saved && url != configURL
                        && !legacyKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        try? fm.removeItem(at: url)
                    }
                }
                return
            }
        }
        self.config = AppConfig()
        saveConfig()
    }

    /// SHA-256 fingerprint of the current CA cert.
    private func mitmCAFingerprint() -> String {
        // Prefer recomputing from the cert itself so a stale stored value can
        // never mis-bind the Keychain record to the wrong certificate.
        if let computed = MitMCAKeychain.fingerprint(certPEM: config.mitm.caCertPEM) {
            return computed
        }
        return config.mitm.caFingerprint.lowercased()
    }

    /// Resolves the effective MitM CA key, migrating any plaintext copy into
    /// the Keychain. No Keychain access happens when no CA exists, so users
    /// who never enable MitM see no behavior change. Also backfills the
    /// in-memory key from the Keychain after a stripped config was loaded.
    @discardableResult
    private func resolveMitMCAKey() -> MitMCAKeyMigration.Outcome {
        let hasCert = !config.mitm.caCertPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasKey = !config.mitm.caKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard hasCert || hasKey else {
            let empty = MitMCAKeyMigration.Outcome(
                keyPEM: "",
                storedInSharedKeychain: false,
                storedInPrivateKeychain: false,
                legacyPlaintextRemovable: true,
                needsLegacyRewrite: false
            )
            mitmKeyOutcome = empty
            return empty
        }
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: config.mitm.caKeyPEM,
            certFingerprint: mitmCAFingerprint(),
            shared: MitMCAKeychain.sharedStore(),
            privateStore: MitMCAKeychain.privateStore()
        )
        if config.mitm.caKeyPEM.isEmpty && !outcome.keyPEM.isEmpty {
            config.mitm.caKeyPEM = outcome.keyPEM
        }
        if config.mitm.caFingerprint.isEmpty {
            config.mitm.caFingerprint = mitmCAFingerprint()
        }
        mitmKeyOutcome = outcome
        return outcome
    }

    /// Persists the config, stripping the MitM CA private key from disk once
    /// it is verified in the Keychain. If every Keychain write fails the key
    /// is kept in the file (legacy behavior) rather than losing the CA.
    /// Returns whether the file write succeeded.
    @discardableResult
    private func saveConfig() -> Bool {
        let outcome = resolveMitMCAKey()
        var persisted = config
        persisted.mitm.caKeyPEM = outcome.keyPEMToPersistInConfigFile
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let raw = try? enc.encode(persisted) else { return false }
        do {
            try raw.write(to: configURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
            return true
        } catch {
            return false
        }
    }
}
