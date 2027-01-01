// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Pluggable Fake-TCP wire backend implemented by privileged desktop daemons
/// (e.g. macOS root `YamabikoDaemon` using XNU `SOCK_RAW` + `/dev/bpf*` + `pfctl`).
public protocol FakeTCPWireBackend: AnyObject, Sendable {
    var shaperOverhead: Int { get }
    @discardableResult func send(_ sealed: Data) -> Bool
    @discardableResult func sendBatch(_ sealedBatch: [Data]) -> Bool
    func close()
}

/// Factory closure registered by a privileged host daemon to establish a Fake-TCP wire.
public typealias FakeTCPDialer = @Sendable (
    _ endpoint: ServerEndpoint,
    _ psk: Data,
    _ look: String,
    _ lookName: String,
    _ obfsEnabled: Bool,
    _ obfsPrefix: String,
    _ pqEnabled: Bool,
    _ timeoutSeconds: Double,
    _ isCancelled: @escaping @Sendable () -> Bool,
    _ ioQueue: DispatchQueue,
    _ logger: RingLogger,
    _ makeLink: @escaping (TsubasaSession, Int) throws -> TsubasaLink,
    _ onDatagramBatch: @escaping @Sendable ([Data]) -> Void
) throws -> (link: TsubasaLink, wire: any FakeTCPWireBackend, rttMs: Int)

/// Monotonic identity of the engine's current session.
///
/// `hotSwitch` goes through `start()` -> `stop()`, so every stop/start
/// invalidates the previous generation. Async work captured under an old
/// generation (an in-flight reconnect, a TCP/TLS escalation dial, a UDP
/// recovery probe, a stream-disconnect callback) must never install over
/// or tear down the newer session: `running` alone cannot tell them
/// apart, because the new session sets it back to `true` (2026-12-31
/// log: hotSwitch to jp-cloud-v6 canary-verified 15:29:06, then the old
/// escalation's failure callback at 15:29:10 reconnected over it).
struct SessionGeneration: Equatable, Sendable {
    private(set) var value: UInt64 = 0

    mutating func invalidate() {
        value &+= 1
    }

    /// Whether work captured as `captured` may still act on the session.
    func isCurrent(_ captured: UInt64, running: Bool) -> Bool {
        running && captured == value
    }

    /// Whether `captured` still owns session-scoped flags (e.g. the
    /// `reconnecting` flag a stale reconnect's `defer` must not clear
    /// out from under the new session's reconnect).
    func owns(_ captured: UInt64) -> Bool {
        captured == value
    }
}

/// Pure Swift `tsubasa-stealth` VPN Tunnel Engine designed for Apple `NEPacketTunnelProvider` & macOS daemon.
///
/// Features:
/// - Post-Quantum ML-KEM-768 (`CapPQ`) two-step upgrade AND 1-RTT Chrome 158 QUIC/TLS hybrid mimicry (`-look quic` / `-look tls`)
/// - Legacy QUIC / DTLS / TLS / Random AES-256-CTR obfuscation (`CommonCrypto`)
/// - Multi-path UDP (up to 16 tracks) + zero-drop make-before-break port hopping + `PathJoin`
/// - Wire Protocol v2 trailing TLV fields (`FieldAddrs4/6`, `FieldPlace`) + GF(256) Random Linear FEC + HARQ NACK + Reorder buffer
/// - Optional Fake-TCP (`faketcp` / `faketcp-auto` with `AutoWireStateMachine`) via privileged macOS root XNU backend,
///   with graceful TCP/TLS fallback on non-root macOS & sandboxed iOS
/// - Apple NE lifecycle hooks: `handleNetworkPathChange()`, `handleSleep()`, `handleWake()`
/// - Fixed-cap 120-line circular ring logger + `os.Logger`, split telemetry vs logs IPC
public final class TsubasaEngine: @unchecked Sendable {
    public static let engineVersion = "3.8.8-swift"

    /// Official `tsubasa 313.70` QUIC-look browser datagram ceiling (`mimic.DefaultShape.Datagram`).
    public static let lookQUICMaxWire = 1250

    /// Maximum idle lifetime of a 0-stream `StreamConn` before lazily rotating its token on the next `openStream`
    /// (stays safely below Go server's `streamIdle = 120s` while keeping background timers at 0 Hz `.distantFuture`).
    /// With `CapWaits` negotiated the peer keeps the stream connection for a day (`keptFor`), so the
    /// 0-stream connection is likewise kept up to `StreamConfig.idleTimeoutWaitsSeconds` instead.
    private static let streamConnMaxIdleSeconds: Double = 110.0

    /// Routing verdict for an inbound tunnel `.data` payload under `CapDatagramPacket`
    /// (`relay/streams.go:parseDatagramPacket` + `Client.handUp`): a `0x01 | token | stream | payload`
    /// packet for the active stream connection is delivered to that stream, one for any other
    /// token is dropped (never handed to the TUN as an IP packet), and anything else is a
    /// regular tunnel IP packet.
    enum DatagramPacketRoute: Equatable {
        case notDatagramPacket
        case deliver(streamID: UInt64, payload: Data)
        case drop
    }

    static func routeDatagramPacket(_ payload: Data, activeToken: UInt32?) -> DatagramPacketRoute {
        guard let dg = DatagramPacketCodec.decode(payload) else { return .notDatagramPacket }
        guard let activeToken, dg.token == activeToken else { return .drop }
        return .deliver(streamID: dg.streamID, payload: dg.payload)
    }

    /// Random spread (±30%) applied to each NAT keepalive beat to prevent periodic wire timing signatures.
    private static let keepaliveJitterSpread: Double = 0.30

    /// Active-gear fast-timer cap. The timer is a one-shot chain re-armed
    /// after every tick at the link's aggregated `nextDeadline` (plus the
    /// reorder hold), clamped to `[1ms, fastTickMs]` — the restricted
    /// deadline alarm after official Go `link/round.go`. 8ms (was a fixed
    /// 25ms, then a fixed 8ms tick): the FEC deadlines it drives are 2ms
    /// tail flush / 8ms soon horizon / 12ms NACK cadence, so a fixed tick
    /// quantized every HARQ ask and tail repair to the tick grid — at high
    /// RTT that pushed answers past the re-ask line and fed the
    /// over-asking the missingLot row deduction now caps. The cap is
    /// retained (the tick is not fully replaced): periodic work still runs
    /// at least every 8ms while active, deadlines created mid-interval
    /// are still bounded by it, and idle still disarms to 0 Hz.
    private static let fastTickMs: Int = 8

    /// Seconds of data silence before shifting the fast timer to 0 Hz (`.distantFuture`)
    /// and pausing background port-hopping so iOS/macOS CPUs and 5G radios can deep-sleep.
    /// Kept above `PathSet.busyForSeconds` (2s) and `onFailoverTick`'s active TX window (5s).
    private static let idleQuietSeconds: Double = 5.5

    /// Cooldown between active-traffic UDP recovery probes while running on TCP/TLS in `auto` mode.
    private static let udpRecoveryIntervalSeconds: Double = 120.0

    /// Maximum age of real application data required to trigger a TCP/TLS -> UDP recovery probe
    /// (ensures strictly 0 packets / 0 sockets when idle).
    private static let udpRecoveryActiveWindowSeconds: Double = 30.0

    private struct ActiveStreamConn {
        let token: UInt32
        let conn: StreamConn
        let server: String
    }

    private enum ActiveTransport {
        case none
        case udp(UDPMultiPath)
        case faketcp(any FakeTCPWireBackend)
        case stream(TCPTLSStream)

        var name: String {
            switch self {
            case .none: return "none"
            case .udp: return "udp"
            case .faketcp: return "faketcp"
            case .stream: return "tcp/tls"
            }
        }

        var isDatagram: Bool {
            switch self {
            case .udp, .faketcp: return true
            case .none, .stream: return false
            }
        }

        var isUsable: Bool {
            if case .none = self { return false }
            return true
        }
    }

    private struct CoreState {
        var running: Bool = false
        var sleeping: Bool = false
        var sleepStartedAt: ContinuousClock.Instant?
        var config: TunnelConfig?
        var endpoint: ServerEndpoint?
        var psk: Data?
        var shaper: (any WireShaper)?
        var hopRange: (lo: UInt16, hi: UInt16)?
        var hopIntervalSec: Double = 120.0
        var keepaliveSec: Double = 15.0
        var autoWire: AutoWireStateMachine?
        var autoWireProbeUp: Bool = false
        var autoWireProbing: Bool = false

        var transport: ActiveTransport = .none
        var link: TsubasaLink?
        var reorder: ReorderBuffer?
        var calibrator: SizeWindowCalibrator?
        var activeStream: ActiveStreamConn?
        var tcpBridge: LocalTCPBridge?
        var haveCalib: Bool = false
        var calibWin: DropWindow = DropWindow()
        var calibMaxWire: Int = 1360
        var startedAt: Date = Date()
        var lastRX: ContinuousClock.Instant = .now
        var lastProgressRX: ContinuousClock.Instant = .now
        var lastTX: ContinuousClock.Instant?
        var txUnansweredSince: ContinuousClock.Instant?
        var lastHS: ContinuousClock.Instant = .now
        var allDeadSince: ContinuousClock.Instant?
        var consecutiveDeadUDPs: Int = 0
        /// Last automatic fallback-node switch (anti-flap cooldown).
        var lastNodeSwitchAt: Date?
        /// Last failed TCP/TLS escalation dial; suppresses further
        /// escalations for `UDPBlackholePolicy.streamEscalationCooldownSeconds`
        /// so a UDP-only node does not burn ~10 s per retry cycle.
        var lastStreamEscalationFailureAt: ContinuousClock.Instant?
        /// Dynamic path sizing: frequent blackholes step effective paths
        /// down below `cfg.paths`, sustained health steps them back up.
        var adaptivePaths = AdaptivePathPolicy.State(configuredPaths: 4)
        var reconnecting: Bool = false
        var pendingPathChange: Bool = false
        var pathGeneration: UInt64 = 0
        /// Monotonic identity of the in-flight path-change liveness probe;
        /// a newer path change (or stop/hotSwitch) supersedes older probes.
        var pathProbeGeneration: UInt64 = 0
        var lastPathChangeAt: ContinuousClock.Instant?
        var pathChangeStreak: Int = 0
        /// Bumped by every `stop()` (hence every `start()`/hotSwitch);
        /// see `SessionGeneration`.
        var sessionGeneration = SessionGeneration()
        var announcedHARQLinkID: UInt32 = 0

        var bytesUp: UInt64 = 0
        var bytesDown: UInt64 = 0
        var streamRTTMs: Double = 0
        var streamLate: UInt64 = 0
        var streamAnswers: UInt64 = 0
        var udpSessionBytesDown: UInt64 = 0
        var udpCanaryLinkID: UInt32 = 0
        var udpCanaryTargetNum: UInt64 = 0
        var udpCanaryVerified: Bool = false
        var lastUDPProbeAt: ContinuousClock.Instant = .now
        var udpRecoveryProbing: Bool = false
        var lastKeepaliveProbeAt: ContinuousClock.Instant? = nil
        var staleStreamFarewellAt: [UInt32: ContinuousClock.Instant] = [:]

        // Adaptive 2-timer scheduler (all driven on `controlQueue`):
        // - `fastTimer`: one-shot chain, re-armed each tick at the aggregated
        //   next deadline clamped to [1ms, 8ms] while actively carrying
        //   traffic, disarmed (`.distantFuture`, 0 Hz) when idle.
        // - `keepaliveTimer`: coarse NAT-pinhole keepalive (25s on iOS / 20s on macOS) with 2s coalescing leeway.
        var fastTimer: DispatchSourceTimer?
        var fastTimerSuspended: Bool = false
        var keepaliveTimer: DispatchSourceTimer?
        var keepaliveTimerSuspended: Bool = false
        var lastDataActivity: ContinuousClock.Instant = .now
        var lastFecAdaptData: ContinuousClock.Instant?
        // Wall-clock gates for the coarse periodic work that used to be
        // tick-count based (125/250/1250 ticks at a fixed 8ms). The
        // deadline alarm makes the tick interval variable, so these must
        // be time-based or they would run early under pulled-in wakes.
        var lastFailoverTickAt: ContinuousClock.Instant?
        var lastFecAdaptTickAt: ContinuousClock.Instant?
        var lastPathsLogAt: ContinuousClock.Instant?
        var fecAdaptRounds: Int = 0
        var fecLastR: Int = 0
        var fecLogLinkID: UInt32 = 0
        var fecLogGens: UInt64 = 0
        var fecLogSources: UInt64 = 0
        var fecLogRepairs: UInt64 = 0
        var lastPathsDesc: String = ""
    }

    /// Concrete nominal box wrapping the delivery closure.
    /// IMPORTANT: Never store a bare function/closure type directly as the generic `State`
    /// of `OSAllocatedUnfairLock<((...) -> Void)?>`, because Swift's `withLock { $0 }` inout
    /// writeback wraps bare generic closures in nested reabstraction thunks on every read,
    /// causing a SIGBUS stack overflow after ~3,300 deliveries on 512 KiB GCD worker stacks!
    private struct DeliverBox: Sendable {
        var callback: (@Sendable ([Data]) -> Void)?
    }

    private struct FakeTCPDialerBox: Sendable {
        var dialer: FakeTCPDialer?
    }

    private struct MitMBox: Sendable {
        var engine: MitMEngine?
        /// Hostname matcher retained even when `engine` is nil (decryption
        /// inactive or engine init failed): FakeIP eligibility follows the
        /// `hostnames` list alone, independent of the decryption switch.
        var fakeIPMatcher: HostnameMatcher?
    }

    private struct DirectDialerBox: Sendable {
        var dialer: DirectTCPDialer?
        var enforceCustomRules: Bool = false
        var defaultDirect: Bool = false
    }

    private struct DNSResolverBox: Sendable {
        var resolver: (@Sendable (String) -> UInt32?)?
    }

    private let stateLock = OSAllocatedUnfairLock(initialState: CoreState())
    private let reorderLock = OSAllocatedUnfairLock<ReorderBuffer?>(initialState: nil)
    private let ioQueue = DispatchQueue(label: "com.theslugger.yamabiko.io", qos: .userInitiated, autoreleaseFrequency: .workItem)
    private let controlQueue = DispatchQueue(label: "com.theslugger.yamabiko.ctrl", qos: .utility, autoreleaseFrequency: .workItem)
    private let reconnectQueue = DispatchQueue(label: "com.theslugger.yamabiko.reconnect", qos: .utility, autoreleaseFrequency: .workItem)
    private let logger = RingLogger(capacity: RingLogger.defaultCapacity)
    private let deliverLock = OSAllocatedUnfairLock(initialState: DeliverBox())
    private let fakeTCPDialerLock = OSAllocatedUnfairLock(initialState: FakeTCPDialerBox())
    private let mitmLock = OSAllocatedUnfairLock(initialState: MitMBox())
    private let directDialerLock = OSAllocatedUnfairLock(initialState: DirectDialerBox())
    private let dnsResolverLock = OSAllocatedUnfairLock(initialState: DNSResolverBox())
    private let fallbackStreamPath = PathEstimator()

    public init(fakeTCPDialer: FakeTCPDialer? = nil) {
        self.fakeTCPDialerLock.withLock { $0.dialer = fakeTCPDialer }
    }

    public func setFakeTCPDialer(_ dialer: FakeTCPDialer?) {
        fakeTCPDialerLock.withLock { $0.dialer = dialer }
    }

    public func setDirectDialer(_ dialer: DirectTCPDialer?, enforceCustomRules: Bool, defaultDirect: Bool = false) {
        directDialerLock.withLock {
            $0.dialer = dialer
            $0.enforceCustomRules = enforceCustomRules
            $0.defaultDirect = defaultDirect
        }
    }

    public func setDomesticDNSResolver(_ resolver: (@Sendable (String) -> UInt32?)?) {
        dnsResolverLock.withLock { $0.resolver = resolver }
    }

    private let meshExitOpenerLock = OSAllocatedUnfairLock<(@Sendable (String) throws -> any TCPStreamEndpoint)?>(initialState: nil)

    public func setMeshExitOpener(_ opener: (@Sendable (String) throws -> any TCPStreamEndpoint)?) {
        meshExitOpenerLock.withLock { $0 = opener }
    }

    private let meshLaneOpenerLock = OSAllocatedUnfairLock<LaneTCPDialer?>(initialState: nil)

    /// Registers the rule-lane dialer (`lane:<spec>` actions). Lane flows are
    /// opened through it in parallel with the default exit; when unset, lane
    /// flows fail closed instead of using the default exit.
    public func setMeshLaneOpener(_ opener: LaneTCPDialer?) {
        meshLaneOpenerLock.withLock { $0 = opener }
    }

    private func openLaneStream(spec: String, addr: String) throws -> any TCPStreamEndpoint {
        guard let opener = meshLaneOpenerLock.withLock({ $0 }) else {
            throw StreamError.unavailable
        }
        return try opener(spec, addr)
    }

    private func openConfiguredProxyStream(addr: String) throws -> any TCPStreamEndpoint {
        let cfg = stateLock.withLock { $0.config }
        if let cfg, !cfg.meshExitSpec.isEmpty, let opener = meshExitOpenerLock.withLock({ $0 }) {
            return try opener(addr)
        }
        if let cp = cfg?.chainedProxy {
            let tunnelStream = try openStream(addr: cp.endpointString)
            return UpstreamProxyTCPEndpoint(proxy: cp, targetAddr: addr, underlying: tunnelStream)
        }
        if let sp = cfg?.standaloneProxy {
            let direct = DirectTCPEndpoint(addr: sp.endpointString)
            return UpstreamProxyTCPEndpoint(proxy: sp, targetAddr: addr, underlying: direct)
        }
        return try openStream(addr: addr)
    }

    /// FakeIP eligibility for MitM-listed hostnames. Decoupled from the
    /// decryption switch: matches the `hostnames` list only, without
    /// requiring `mitmReady`, and keeps working when the MitM engine itself
    /// is nil (inactive config or failed init) via the retained matcher.
    public func shouldFakeIPForMitM(host: String) -> Bool {
        let box = mitmLock.withLock { $0 }
        if let eng = box.engine {
            return eng.shouldFakeIP(host: host)
        }
        return box.fakeIPMatcher?.match(host) ?? false
    }

    public func setMitMConfig(_ config: MitMConfig?) {
        guard let config else {
            mitmLock.withLock {
                $0.engine = nil
                $0.fakeIPMatcher = nil
            }
            return
        }
        // Retain the hostname matcher regardless of decryption state so
        // FakeIP eligibility survives an inactive config / failed init.
        let matcher = HostnameMatcher(patterns: config.hostnames)
        guard config.isActive else {
            mitmLock.withLock {
                $0.engine = nil
                $0.fakeIPMatcher = matcher
            }
            return
        }
        do {
            let eng = try MitMEngine(config: config) { [weak self] msg in
                self?.logger.log(msg)
            }
            mitmLock.withLock {
                $0.engine = eng
                $0.fakeIPMatcher = matcher
            }
            if eng.mitmReady, let ca = eng.ca {
                do {
                    _ = try ca.identity(forHost: "mitm-selfcheck.local")
                    logger.log("mitm ready (tls=true, cert=ok, rewrites=\(!eng.rewriter.isEmpty))")
                } catch {
                    logger.log("mitm ready (tls=true, cert=FAIL: \(error.localizedDescription), rewrites=\(!eng.rewriter.isEmpty))")
                }
            } else {
                logger.log("mitm ready (tls=false, rewrites=\(!eng.rewriter.isEmpty))")
            }
        } catch {
            mitmLock.withLock {
                $0.engine = nil
                $0.fakeIPMatcher = matcher
            }
            logger.log("mitm init failed: \(error.localizedDescription)")
        }
    }

    // MARK: - Public Lifecycle API

    public func start(
        config rawConfig: TunnelConfig,
        deliverPackets: @escaping @Sendable ([Data]) -> Void
    ) throws {
        stop()
        // `stop()` invalidated every older session; this start (a
        // hotSwitch included) owns the fresh generation. Anything still
        // in flight under an older one is stale and must not install.
        let sessionGen = stateLock.withLock { $0.sessionGeneration.value }

        let cfg = normalized(rawConfig)
        if cfg.standaloneProxy != nil || cfg.isDirectMode {
            deliverLock.withLock { $0.callback = deliverPackets }
            stateLock.withLock { st in
                st.config = cfg
                st.running = true
                st.sleeping = false
                st.bytesUp = 0
                st.bytesDown = 0
                st.startedAt = Date()
            }
            let vdnsIP = SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: cfg.tunAddr)) ?? 0
            let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101
            let directCfg = directDialerLock.withLock { $0 }
            let dnsResolver = dnsResolverLock.withLock { $0.resolver }
            let isDirect = cfg.isDirectMode && cfg.standaloneProxy == nil
            let bridge = LocalTCPBridge(
                tunMTU: cfg.tunMTU,
                virtualDNSIP: vdnsIP,
                remoteDNSIP: remoteDNSIP,
                mitmEngine: mitmLock.withLock { $0.engine },
                openStream: { [weak self] addr in
                    guard let self else { throw StreamError.closed }
                    if isDirect {
                        if let d = directCfg.dialer { return d(addr) }
                        throw StreamError.unavailable
                    }
                    return try self.openConfiguredProxyStream(addr: addr)
                },
                openDirect: directCfg.dialer,
                openLane: { [weak self] spec, addr in
                    guard let self else { throw StreamError.closed }
                    return try self.openLaneStream(spec: spec, addr: addr)
                },
                resolveDomesticIPv4: dnsResolver,
                enforceCustomRules: directCfg.enforceCustomRules,
                defaultDirect: isDirect,
                logger: { [weak self] msg in
                    self?.logger.log(msg)
                },
                deliverToTUN: { [weak self] pkts in
                    self?.deliverFromBridge(pkts)
                },
                onByteCount: { [weak self] up, down in
                    self?.stateLock.withLock { st in
                        st.bytesUp &+= up
                        st.bytesDown &+= down
                    }
                }
            )
            stateLock.withLock { st in
                st.tcpBridge = bridge
            }
            if let sp = cfg.standaloneProxy {
                logger.log("--- started in \(sp.protocol.uppercased()) proxy mode (\(sp.endpointString)) ---")
            } else {
                logger.log("--- started in DIRECT mode (local MitM/ad-block & Mesh active, zero proxy traffic) ---")
            }
            return
        }
        guard let endpoint = ServerEndpoint.parse(cfg.server) else {
            throw TsubasaEngineError.invalidConfig("服务器地址无效: \(cfg.server)")
        }
        guard let psk = ConfigParsers.decodeHex(cfg.pskHex), psk.count == TsubasaCrypto.pskSize else {
            throw TsubasaEngineError.invalidConfig("psk_hex 必须为 32 字节十六进制字符串")
        }
        let hopRange = try ConfigParsers.parsePortRange(cfg.portHop)
        let hopInterval = ConfigParsers.parseDurationSeconds(cfg.portHopInterval, defaultSeconds: 120.0)
        let rawKeepaliveSec = ConfigParsers.parseDurationSeconds(cfg.keepalive, defaultSeconds: 15.0)
        // Floor default keepalive to >=25s on both iOS and macOS so even with -30% jitter
        // (25 * 0.70 = 17.5s), post-burst 8s idle windows stay 100% silent (tx=0, rx=0) while
        // keeping cellular/Wi-Fi NAT pinholes alive well below the server's 120s reaper.
        let keepaliveSec = rawKeepaliveSec.isFinite && rawKeepaliveSec > 0 ? min(max(25.0, rawKeepaliveSec), 3600.0) : 0
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let shaper: (any WireShaper)?
        if lookLower == "quic" {
            shaper = MimicDataShaper(psk: psk, isClient: true)
        } else if lookLower == "tls" {
            shaper = nil
        } else if cfg.obfsEnabled {
            shaper = Obfuscator(psk: psk, mode: ObfsMode(fromWireName: cfg.obfsPrefix))
        } else {
            shaper = nil
        }

        let hasFakeTCPBackend = fakeTCPDialerLock.withLock { $0.dialer != nil }
        let mode = cfg.transport.lowercased()

        deliverLock.withLock { $0.callback = deliverPackets }
        stateLock.withLock { st in
            // Keep learned blackhole history across restarts of the same
            // node (manual reconnect must not reset the reduction), but
            // start fresh for a different node.
            if st.config?.server == cfg.server {
                st.adaptivePaths.updateConfiguredPaths(cfg.paths)
            } else {
                st.adaptivePaths = AdaptivePathPolicy.State(configuredPaths: cfg.paths)
            }
            st.config = cfg
            st.endpoint = endpoint
            st.psk = psk
            st.shaper = shaper
            st.hopRange = hopRange
            st.hopIntervalSec = hopInterval
            st.keepaliveSec = keepaliveSec
            st.autoWire = (mode == "faketcp-auto" && hasFakeTCPBackend) ? AutoWireStateMachine() : nil
            st.autoWireProbeUp = false
            st.autoWireProbing = false
            st.running = true
            st.sleeping = false
            st.bytesUp = 0
            st.bytesDown = 0
            st.streamRTTMs = 0
            st.streamLate = 0
            st.streamAnswers = 0
            st.udpSessionBytesDown = 0
            st.udpCanaryLinkID = 0
            st.udpCanaryTargetNum = 0
            st.udpCanaryVerified = false
            st.lastUDPProbeAt = .now
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            st.startedAt = Date()
            st.lastRX = .now
            st.lastProgressRX = .now
            st.lastDataActivity = .now
            st.lastFecAdaptData = nil
            st.lastTX = nil
            st.txUnansweredSince = nil
            st.lastHS = .now
            st.allDeadSince = nil
            st.consecutiveDeadUDPs = 0
            st.haveCalib = false
            st.calibWin = DropWindow()
            st.calibMaxWire = cfg.maxWire
            st.reconnecting = false
            st.announcedHARQLinkID = 0
            st.fastTimerSuspended = false
            st.keepaliveTimerSuspended = false
            st.lastFailoverTickAt = .now
            st.lastFecAdaptTickAt = .now
            st.lastPathsLogAt = .now
        }

        let obfsDesc = lookLower.isEmpty ? (cfg.obfsEnabled ? cfg.obfsPrefix : "off") : "look=\(lookLower)(\(cfg.lookName.isEmpty ? cfg.tcpSNI : cfg.lookName))"

        // Direct mode: run local TCP bridge (MitM/ad-block/rewrite -> direct dial) without requiring a remote proxy session.
        if cfg.isDirectMode {
            let vdnsIP = SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: cfg.tunAddr)) ?? 0
            let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101
            let directCfg = directDialerLock.withLock { $0 }
            let dnsResolver = dnsResolverLock.withLock { $0.resolver }
            let bridge = LocalTCPBridge(
                tunMTU: cfg.tunMTU,
                virtualDNSIP: vdnsIP,
                remoteDNSIP: remoteDNSIP,
                mitmEngine: mitmLock.withLock { $0.engine },
                openStream: { addr in
                    if let d = directCfg.dialer { return d(addr) }
                    throw StreamError.unavailable
                },
                openDirect: directCfg.dialer,
                openLane: { [weak self] spec, addr in
                    guard let self else { throw StreamError.closed }
                    return try self.openLaneStream(spec: spec, addr: addr)
                },
                resolveDomesticIPv4: dnsResolver,
                enforceCustomRules: directCfg.enforceCustomRules,
                defaultDirect: true,
                logger: { [weak self] msg in
                    self?.logger.log(msg)
                },
                deliverToTUN: { [weak self] pkts in
                    self?.deliverFromBridge(pkts)
                },
                onByteCount: { [weak self] up, down in
                    self?.stateLock.withLock { st in
                        st.bytesUp &+= up
                        st.bytesDown &+= down
                    }
                }
            )
            stateLock.withLock { st in
                st.tcpBridge = bridge
            }
            logger.log("--- started in DIRECT mode (local MitM/ad-block & Mesh active, zero proxy traffic) ---")
            return
        }

        logger.log("--- connecting \(cfg.server) (transport=\(mode) \(obfsDesc) pq=\(cfg.pqEnabled ? "on" : "off") hop=\(cfg.portHop.isEmpty ? "anchored" : cfg.portHop) paths=\(cfg.paths) mtu=\(cfg.tunMTU) engine=swift) ---")

        do {
            switch mode {
            case "tcp":
                try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
            case "udp":
                if lookLower == "tls" {
                    logger.log("look=tls is TCP-only -> connecting via TCP TLS mimicry")
                    try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                } else {
                    try establishUDP(
                        endpoint: endpoint,
                        psk: psk,
                        cfg: cfg,
                        sessionGeneration: sessionGen,
                        shaper: shaper,
                        hopRange: hopRange,
                        hopInterval: hopInterval,
                        timeoutSeconds: 8.0
                    )
                }
            case "faketcp":
                if hasFakeTCPBackend {
                    try establishFakeTCP(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen, timeoutSeconds: 6.0)
                } else {
                    logger.log("Fake-TCP requires macOS root daemon (euid==0); falling back to TCP/TLS")
                    try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                }
            case "faketcp-auto":
                if !hasFakeTCPBackend {
                    logger.log("faketcp-auto: Fake-TCP backend unavailable (non-root or iOS sandbox); falling back to UDP/TCP-TLS auto")
                }
                do {
                    try establishUDP(
                        endpoint: endpoint,
                        psk: psk,
                        cfg: cfg,
                        sessionGeneration: sessionGen,
                        shaper: shaper,
                        hopRange: hopRange,
                        hopInterval: hopInterval,
                        timeoutSeconds: 8.0
                    )
                } catch let cryptoErr as TsubasaCryptoError {
                    if case .unsupportedVersion = cryptoErr { throw cryptoErr }
                    if !isCurrentSession(sessionGen) { throw cryptoErr }
                    if hasFakeTCPBackend {
                        logger.log("faketcp-auto -> UDP failed (\(cryptoErr.localizedDescription)), switching to Fake-TCP")
                        try establishFakeTCP(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen, timeoutSeconds: 6.0)
                    } else {
                        logger.log("faketcp-auto -> UDP failed (\(cryptoErr.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                    }
                } catch {
                    if !isCurrentSession(sessionGen) { throw error }
                    if hasFakeTCPBackend {
                        logger.log("faketcp-auto -> UDP failed (\(error.localizedDescription)), switching to Fake-TCP")
                        try establishFakeTCP(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen, timeoutSeconds: 6.0)
                    } else {
                        logger.log("faketcp-auto -> UDP failed (\(error.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                    }
                }
            default: // "auto": try UDP for 6s (unless look=tls), then transparently fall back to TCP/TLS
                if lookLower == "tls" {
                    try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                } else {
                    do {
                        try establishUDP(
                            endpoint: endpoint,
                            psk: psk,
                            cfg: cfg,
                            sessionGeneration: sessionGen,
                            shaper: shaper,
                            hopRange: hopRange,
                            hopInterval: hopInterval,
                            timeoutSeconds: 8.0
                        )
                    } catch let cryptoErr as TsubasaCryptoError {
                        if case .unsupportedVersion = cryptoErr {
                            throw cryptoErr
                        }
                        if !isCurrentSession(sessionGen) { throw cryptoErr }
                        logger.log("auto -> UDP failed (\(cryptoErr.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                    } catch {
                        if !isCurrentSession(sessionGen) { throw error }
                        logger.log("auto -> UDP failed (\(error.localizedDescription)), falling back to TCP/TLS")
                        try establishStream(endpoint: endpoint, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                    }
                }
            }
            guard isCurrentSession(sessionGen) else {
                throw TsubasaEngineError.cancelled
            }
            installTimers()
        } catch {
            // A superseded start (newer hotSwitch/stop already owns the
            // engine) must not tear the new session down on its way out.
            if stateLock.withLock({ $0.sessionGeneration.owns(sessionGen) }) {
                stop()
            }
            throw error
        }
    }

    private func sendStreamFarewell(token: UInt32, link: TsubasaLink, transport: ActiveTransport, copies: Int = 3) {
        guard copies > 0, transport.isDatagram else { return }
        let pkt = StreamConn.farewell()
        for _ in 0..<copies {
            guard let sealed = try? link.encodeStream(token: token, packet: pkt, filler: true) else {
                continue
            }
            sendWire(sealed, over: transport)
        }
    }

    public func stop() {
        let (oldTransport, oldLink, fastTimer, kaTimer, oldCalib, oldStreamConn, oldStreamToken, oldBridge) = stateLock.withLock { st -> (ActiveTransport, TsubasaLink?, DispatchSourceTimer?, DispatchSourceTimer?, SizeWindowCalibrator?, StreamConn?, UInt32?, LocalTCPBridge?) in
            st.running = false
            st.sleeping = false
            st.reconnecting = false
            st.pendingPathChange = false
            st.sessionGeneration.invalidate()
            st.udpRecoveryProbing = false
            st.fastTimerSuspended = false
            st.keepaliveTimerSuspended = false
            let tr = st.transport
            let lnk = st.link
            let ft = st.fastTimer
            let kt = st.keepaliveTimer
            let cal = st.calibrator
            let sc = st.activeStream?.conn
            let stTok = st.activeStream?.token
            let br = st.tcpBridge
            st.transport = .none
            st.link = nil
            st.calibrator = nil
            st.activeStream = nil
            st.tcpBridge = nil
            st.fastTimer = nil
            st.keepaliveTimer = nil
            st.staleStreamFarewellAt.removeAll()
            return (tr, lnk, ft, kt, cal, sc, stTok, br)
        }
        oldBridge?.stop()
        if oldTransport.isDatagram, let lnk = oldLink, let token = oldStreamToken {
            sendStreamFarewell(token: token, link: lnk, transport: oldTransport, copies: 3)
        }
        oldStreamConn?.close()
        oldCalib?.stop()
        reorderLock.withLock { $0 = nil }
        deliverLock.withLock { $0.callback = nil }
        fastTimer?.cancel()
        kaTimer?.cancel()
        switch oldTransport {
        case .udp(let w): w.close()
        case .faketcp(let w): w.close()
        case .stream(let s): s.close()
        case .none: break
        }
    }

    /// Updates routing policy (`"rule"`, `"global"`, or `"direct"`) live without restarting the tunnel,
    /// keeping `LocalTCPBridge.virtualDNSIP` (for TCP:53 fallback) in sync across live toggles and reconnects.
    public func setRoutingPolicy(_ policy: String) {
        let lower = policy.lowercased()
        let normalized: String
        switch lower {
        case "global": normalized = "global"
        case "direct": normalized = "direct"
        default: normalized = "rule"
        }
        let needsVirtualDNS = (normalized != "global")
        let (bridge, vdnsIP) = stateLock.withLock { st -> (LocalTCPBridge?, UInt32) in
            st.config?.routingPolicy = normalized
            let tunAddr = st.config?.tunAddr ?? "10.9.0.42/24"
            let ip = needsVirtualDNS ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: tunAddr)) ?? 0) : 0
            return (st.tcpBridge, ip)
        }
        bridge?.setVirtualDNSIP(vdnsIP)
    }

    /// Reports whether the active datagram session negotiated `CapStream` (BBR + Tail-FEC reliable streams).
    public var streamsAvailable: Bool {
        stateLock.withLock { st in
            guard st.running, st.transport.isDatagram, let link = st.link else { return false }
            return link.hasCapability(TsubasaCrypto.capStream)
        }
    }

    /// Reports whether the active tunnel session is protected by post-quantum ML-KEM-768 keys (phase 1).
    public var isPQSecured: Bool {
        stateLock.withLock { st in
            guard st.running, let link = st.link else { return false }
            return link.isSecured
        }
    }

    /// Opens a reliable BBR + stripe-FEC stream directly to `addr` (`"host:port"`),
    /// matching upstream `AFK-in-RL/tsubasa` `relay/streams.go` (`Client.OpenStream`):
    /// one `StreamConn` per tunnel session, steered onto `pickSteady()` by `PathSet`.
    public func openStream(addr: String) throws -> TsubasaStream {
        guard let conn = ensureStreamConn() else {
            throw StreamError.unavailable
        }
        do {
            return try conn.open(addr: addr)
        } catch StreamError.closed {
            guard let fresh = ensureStreamConn() else {
                throw StreamError.unavailable
            }
            return try fresh.open(addr: addr)
        }
    }

    public func streamStats() -> StreamStats? {
        let conn = stateLock.withLock { $0.activeStream?.conn }
        guard let conn, !conn.isClosed else { return nil }
        return conn.stats
    }

    private func ensureStreamConn() -> StreamConn? {
        let fast = stateLock.withLock { st -> (running: Bool, link: TsubasaLink?, server: String?, cur: ActiveStreamConn?) in
            guard st.running, st.transport.isDatagram, let link = st.link,
                  link.hasCapability(TsubasaCrypto.capStream),
                  let server = st.config?.server else {
                return (false, nil, nil, nil)
            }
            return (true, link, server, st.activeStream?.server == server ? st.activeStream : nil)
        }
        guard fast.running, let link = fast.link, let server = fast.server else { return nil }
        if let cur = fast.cur, !cur.conn.isClosed {
            // `CapWaits`: both ends keep the stream connection for a day, so do not rotate
            // a 0-stream connection after the plain 110s idle bound.
            let maxIdle = link.hasCapability(TsubasaCrypto.capWaits)
                ? StreamConfig.idleTimeoutWaitsSeconds
                : Self.streamConnMaxIdleSeconds
            if !(cur.conn.openStreamCount == 0 && cur.conn.idleDurationSeconds > maxIdle) {
                return cur.conn
            }
        }

        let rawRTT = link.minRTTSeconds() > 0 ? link.minRTTSeconds() : link.handshakeRTTSeconds()
        let initRTT = rawRTT > 0 ? min(max(rawRTT, 0.020), 0.300) : 0.250
        let initMSS = link.maxStreamPayload()
        var token = UInt32.random(in: 1...UInt32.max)
        if let prev = fast.cur {
            // Audit P0-15: short stream frames carry only the token
            // low byte; a fresh token sharing the previous token's
            // low byte makes peer expansion ambiguous while both
            // tokens sit in its ring. Re-roll away from it.
            var rolls = 0
            while (token == prev.token
                   || UInt8(truncatingIfNeeded: token) == UInt8(truncatingIfNeeded: prev.token))
                    && rolls < 16 {
                token = UInt32.random(in: 1...UInt32.max)
                rolls += 1
            }
            if UInt8(truncatingIfNeeded: token) == UInt8(truncatingIfNeeded: prev.token) {
                token ^= 0x100
                if token == 0 { token = 1 }
            }
        }
        let assignedToken = token
        let candidate = StreamConn(config: StreamConfig(
            send: { [weak self] pkt, filler in
                self?.sendStreamPacket(token: assignedToken, pkt: pkt, filler: filler) ?? false
            },
            sendBatch: { [weak self] pkts, fillers in
                self?.sendStreamBatch(token: assignedToken, pkts: pkts, fillers: fillers) ?? false
            },
            // Cap312 lane wiring: without these, StreamConn's lane scheduler
            // never engages (pickSendPath requires sendOnPath/sendBatchOnPath
            // and cfg.paths), so with paths>1 every stream packet — data,
            // ACKs and reports alike — was sealed onto the single steady
            // path while the other paths carried only tunnel traffic. The
            // download's ACK clock then rode one path's loss/queue alone;
            // 1-path configs were unaffected, matching the field report
            // (1 path fine, multi-path speed tests interrupt). Link already
            // exposes per-path encode + streamPaths/estimator(on:).
            sendOnPath: { [weak self] path, pkt, filler in
                self?.sendStreamPacket(token: assignedToken, on: path, pkt: pkt, filler: filler) ?? false
            },
            sendBatchOnPath: { [weak self] path, pkts, fillers in
                self?.sendStreamBatch(token: assignedToken, on: path, pkts: pkts, fillers: fillers) ?? false
            },
            overhead: link.streamOverhead(),
            path: { [weak self] in
                self?.currentStreamPath() ?? PathEstimator()
            },
            paths: { [weak self] in
                self?.currentStreamPaths() ?? []
            },
            // Build 96: pass the link's spread limit (`most`) through —
            // it was computed by streamPaths() and discarded here.
            spread: { [weak self] in
                self?.currentStreamSpread() ?? 0
            },
            reads310: { [weak self] in
                self?.stateLock.withLock { $0.link?.hasCapability(TsubasaCrypto.cap310) ?? false } ?? false
            },
            reads312: { [weak self] in
                self?.stateLock.withLock { $0.link?.hasCapability(TsubasaCrypto.cap312) ?? false } ?? false
            },
            reporting: { [weak self] path, again in
                self?.reportStreamNow(path: path, again: again)
            },
            owed: { [weak self] in
                self?.stateLock.withLock { $0.link?.owedBytes() ?? 0 } ?? 0
            },
            maxPacket: { [weak self] in
                self?.maxStreamPacket() ?? 0
            },
            initialRTTSeconds: initRTT,
            initialMSS: initMSS > 0 ? initMSS : 1200,
            tailRepair: true,
            idleTimeoutSeconds: 0.0,
            log: { [weak self] msg in
                self?.logger.log(msg)
            }
        ))

        let result: (conn: StreamConn?, toClose: StreamConn?, replacedToken: UInt32?, installedLink: TsubasaLink?, curTransport: ActiveTransport) = stateLock.withLock { st in
            guard st.running, st.transport.isDatagram, let curLink = st.link,
                  curLink.hasCapability(TsubasaCrypto.capStream),
                  st.config?.server == server else {
                return (nil, candidate, nil, nil, .none)
            }
            if let existing = st.activeStream, existing.server == server, existing.conn !== fast.cur?.conn, !existing.conn.isClosed {
                return (existing.conn, candidate, nil, nil, .none)
            }
            let replaced = st.activeStream?.conn
            let replacedToken = st.activeStream?.token
            st.activeStream = ActiveStreamConn(token: assignedToken, conn: candidate, server: server)
            return (candidate, replaced, replacedToken, curLink, st.transport)
        }
        if let installedLink = result.installedLink, let installedConn = result.conn {
            installedLink.onReport { [weak installedConn] in
                installedConn?.wake()
            }
        }
        if let replacedToken = result.replacedToken, let curLink = result.installedLink, result.curTransport.isDatagram {
            sendStreamFarewell(token: replacedToken, link: curLink, transport: result.curTransport, copies: 2)
        }
        result.toClose?.close()
        return result.conn
    }

    private func currentStreamPath() -> PathEstimator {
        let link = stateLock.withLock { st -> TsubasaLink? in
            guard st.running, st.transport.isDatagram else { return nil }
            return st.link
        }
        return link?.steadyEstimator() ?? fallbackStreamPath
    }

    /// Cap312 lane list for StreamConn: active timed paths with their
    /// per-path CC accounts (`Link.StreamPaths` + `Link.Account(path)`).
    /// Single-path / non-Cap312 sessions return just the steady path, so
    /// lane scheduling stays inert exactly as before.
    private func currentStreamPaths() -> [(id: UInt8, account: PathEstimator)] {
        let (link, isUDP) = stateLock.withLock { st -> (TsubasaLink?, Bool) in
            guard st.running, st.transport.isDatagram else { return (nil, false) }
            if case .udp = st.transport { return (st.link, true) }
            return (st.link, false)
        }
        guard let link else { return [] }
        // FakeTCP is a single flow: sealing multiple path ids over it would
        // show the peer one 4-tuple claiming many paths. Steady only.
        guard isUDP else {
            let steady = link.steadyPathID()
            return [(id: steady, account: link.estimator(on: steady))]
        }
        return link.streamPaths().paths.map { (id: $0, account: link.estimator(on: $0)) }
    }

    /// Spread limit paired with `currentStreamPaths()` (official `most`).
    private func currentStreamSpread() -> Int {
        let (link, isUDP) = stateLock.withLock { st -> (TsubasaLink?, Bool) in
            guard st.running, st.transport.isDatagram else { return (nil, false) }
            if case .udp = st.transport { return (st.link, true) }
            return (st.link, false)
        }
        guard let link, isUDP else { return 1 }
        return link.streamPaths().most
    }

    private func reportStreamNow(path: UInt8, again: Bool) {
        let link = stateLock.withLock { st -> TsubasaLink? in
            guard st.running, st.transport.isDatagram else { return nil }
            return st.link
        }
        link?.reportNow(path: path, again: again)
    }

    private func maxStreamPacket() -> Int {
        let link = stateLock.withLock { st -> TsubasaLink? in
            guard st.running, st.transport.isDatagram else { return nil }
            return st.link
        }
        return link?.maxStreamPayload() ?? 0
    }

    private func sendStreamPacket(token: UInt32, on path: UInt8? = nil, pkt: Data, filler: Bool) -> Bool {
        let now: ContinuousClock.Instant = .now
        let (link, transport, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, UDPMultiPath?) in
            // Old StreamConn must not send on the new session (T1).
            guard st.running, st.transport.isDatagram, let l = st.link,
                  st.activeStream?.token == token else { return (nil, .none, nil) }
            if st.txUnansweredSince == nil || (st.lastTX != nil && durationSeconds(now - st.lastTX!) >= 5.0) {
                st.txUnansweredSince = now
            }
            st.lastTX = now
            st.lastDataActivity = now
            st.bytesUp &+= UInt64(pkt.count)
            let wakeWire = Self.wakeFastTimerLocked(&st, resumePortHop: true)
            return (l, st.transport, wakeWire)
        }
        wireToWake?.setIdle(false)
        guard let link else { return false }
        guard let sealed = try? (path.map { try link.encodeStream(on: $0, token: token, packet: pkt, filler: filler) } ?? link.encodeStream(token: token, packet: pkt, filler: filler)) else { return false }
        return sendWireBool(sealed, over: transport)
    }

    private func sendStreamBatch(token: UInt32, on path: UInt8? = nil, pkts: [Data], fillers: [Bool]) -> Bool {
        guard !pkts.isEmpty else { return true }
        var totalPayloadBytes: UInt64 = 0
        for p in pkts {
            totalPayloadBytes &+= UInt64(p.count)
        }
        let payloadBytes = totalPayloadBytes
        let now: ContinuousClock.Instant = .now
        let (link, transport, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, UDPMultiPath?) in
            guard st.running, st.transport.isDatagram, let l = st.link,
                  st.activeStream?.token == token else { return (nil, .none, nil) }
            if st.txUnansweredSince == nil || (st.lastTX != nil && durationSeconds(now - st.lastTX!) >= 5.0) {
                st.txUnansweredSince = now
            }
            st.lastTX = now
            st.lastDataActivity = now
            st.bytesUp &+= payloadBytes
            let wakeWire = Self.wakeFastTimerLocked(&st, resumePortHop: true)
            return (l, st.transport, wakeWire)
        }
        wireToWake?.setIdle(false)
        guard let link else { return false }
        let sealed = path.map { link.encodeStreamBatch(on: $0, token: token, packets: pkts, fillers: fillers) } ?? link.encodeStreamBatch(token: token, packets: pkts, fillers: fillers)
        // Audit P0-14: sealed count must match the batch, and the
        // send result must reach StreamConn. The old async TX
        // offload returned true immediately and discarded the real
        // result, booking locally-dropped packets as in-flight.
        // sendBatch is a bounded sendmsg loop (no sleeps), so it
        // runs synchronously; sealing above remains the parallel
        // part. (maxInFlightTxBatches pipeline removed.)
        guard sealed.count == pkts.count else { return false }
        switch transport {
        case .udp(let wire): return wire.sendBatch(sealed)
        case .faketcp(let wire): return wire.sendBatch(sealed)
        default: return false
        }
    }

    /// Feeds a burst of IPv4 packets read from `NEPacketTunnelFlow.readPackets`.
    public func pushPackets(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        let packets = Array(packets.prefix(1024))
        let (bridge, streamsAvail, isBridgeOnly) = stateLock.withLock { st -> (LocalTCPBridge?, Bool, Bool) in
            guard st.running, !st.sleeping else { return (nil, false, false) }
            if st.config?.isDirectMode == true || st.config?.standaloneProxy != nil {
                return (st.tcpBridge, true, true)
            }
            let avail: Bool
            if st.transport.isDatagram, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
                avail = true
            } else if st.tcpBridge != nil && (st.config?.meshExitSpec.isEmpty == false || st.config?.chainedProxy != nil || CustomRuleEngine.shared.hasLaneRules) {
                avail = true
            } else {
                avail = false
            }
            return (st.tcpBridge, avail, false)
        }

        // In UDP+Streams mode, intercept new & active TCP flows into `LocalTCPBridge` -> `TsubasaStream` (BBR + Tail-FEC),
        // while UDP/DNS/ICMP (and any pre-existing non-bridge TCP flows) continue over the 4-path GF(256) FEC tunnel.
        var forward: [Data]
        if let bridge {
            forward = bridge.interceptOutbound(packets, allowNewStreams: streamsAvail)
            if forward.isEmpty || isBridgeOnly { return }
        } else {
            forward = packets
            if isBridgeOnly { return }
        }

        // Drop unroutable FakeIP (198.18.0.0/16) non-TCP datagrams so they never leak into the remote tunnel.
        forward = forward.filter { pkt in
            guard pkt.count >= 20 else { return true }
            let b0 = pkt[pkt.startIndex]
            guard (b0 >> 4) == 4 else { return true }
            let dstIP = (UInt32(pkt[pkt.startIndex + 16]) << 24)
                | (UInt32(pkt[pkt.startIndex + 17]) << 16)
                | (UInt32(pkt[pkt.startIndex + 18]) << 8)
                | UInt32(pkt[pkt.startIndex + 19])
            if FakeIPPool.isFakeIP(dstIP) { return false }
            return true
        }
        if forward.isEmpty { return }

        // When HTTPS MitM is active, block outbound IPv4 UDP:443 (QUIC / HTTP/3) ONLY for
        // domains that match MitM hostnames so VoIP / RTC TURN & media (e.g. DingTalk,
        // Aliyun ARTC, WeChat, WebRTC) over UDP:443 are never blackholed into a ~10s TCP fallback.
        if let mitmEngine = mitmLock.withLock({ $0.engine }), mitmEngine.mitmReady {
            forward = Self.filterOutboundMitMQUIC(forward, mitmEngine: mitmEngine)
            if forward.isEmpty { return }
        }

        let now: ContinuousClock.Instant = .now
        let (link, transport, isRunning, wireToWake) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, Bool, UDPMultiPath?) in
            guard st.running else { return (nil, .none, false, nil) }
            if st.txUnansweredSince == nil || (st.lastTX != nil && durationSeconds(now - st.lastTX!) >= 5.0) {
                st.txUnansweredSince = now
            }
            st.lastTX = now
            st.lastDataActivity = now
            let wakeWire = Self.wakeFastTimerLocked(&st, resumePortHop: true)
            return (st.link, st.transport, true, wakeWire)
        }
        wireToWake?.setIdle(false)
        guard isRunning, let link else { return }

        var totalBytes: UInt64 = 0
        var ptbReplies: [Data] = []
        let rawMaxIP = 1280
        if case .stream(let s) = transport {
            var batch: [Data] = []
            batch.reserveCapacity(forward.count)
            for rawPkt in forward {
                guard !rawPkt.isEmpty, rawPkt.count <= 4096, (rawPkt[rawPkt.startIndex] >> 4) == 4 else { continue }
                let pkt = Self.clampPassthroughTCPSynMSS(rawPkt, maxMSS: rawMaxIP - 40)
                if pkt.count > rawMaxIP, let ptb = Self.buildICMPv4FragNeeded(for: pkt, nextHopMTU: rawMaxIP) {
                    ptbReplies.append(ptb)
                    continue
                }
                totalBytes &+= UInt64(pkt.count)
                guard let wires = try? link.encode(pkt) else { continue }
                batch.append(contentsOf: wires)
            }
            if !batch.isEmpty {
                s.sendBatch(batch)
            }
        } else {
            for rawPkt in forward {
                guard !rawPkt.isEmpty, rawPkt.count <= 4096, (rawPkt[rawPkt.startIndex] >> 4) == 4 else { continue }
                let pkt = Self.clampPassthroughTCPSynMSS(rawPkt, maxMSS: rawMaxIP - 40)
                if pkt.count > rawMaxIP, let ptb = Self.buildICMPv4FragNeeded(for: pkt, nextHopMTU: rawMaxIP) {
                    ptbReplies.append(ptb)
                    continue
                }
                totalBytes &+= UInt64(pkt.count)
                guard let wires = try? link.encode(pkt) else { continue }
                for w in wires {
                    sendWire(w, over: transport)
                }
            }
        }
        if !ptbReplies.isEmpty {
            deliverFromBridge(ptbReplies)
        }
        if totalBytes > 0 {
            let upDelta = totalBytes
            stateLock.withLock { $0.bytesUp &+= upDelta }
        }
    }

    /// Targeted UDP:443 (QUIC / HTTP/3) filter when HTTPS MitM is ready:
    /// drops FakeIP UDP:443 (defense-in-depth) and UDP:443 whose resolved domain matches `mitmEngine.shouldMitM(sni:)`,
    /// while letting non-MitM UDP:443 (DingTalk/ARTC/WeChat/WebRTC voice & video) pass through untouched.
    static func filterOutboundMitMQUIC(
        _ packets: [Data],
        mitmEngine: MitMEngine,
        domainLookup: (UInt32) -> String? = { CustomRuleEngine.shared.lookupDomain(forIPv4: $0) }
    ) -> [Data] {
        guard mitmEngine.mitmReady else { return packets }
        return packets.filter { pkt in
            guard pkt.count >= 28 else { return true }
            let b0 = pkt[pkt.startIndex]
            guard (b0 >> 4) == 4, pkt[pkt.startIndex + 9] == 17 else { return true }
            let ihl = Int(b0 & 0x0F) * 4
            guard pkt.count >= ihl + 8 else { return true }
            let dstPort = (UInt16(pkt[pkt.startIndex + ihl + 2]) << 8) | UInt16(pkt[pkt.startIndex + ihl + 3])
            guard dstPort == 443 else { return true }
            let dstIP = (UInt32(pkt[pkt.startIndex + 16]) << 24)
                | (UInt32(pkt[pkt.startIndex + 17]) << 16)
                | (UInt32(pkt[pkt.startIndex + 18]) << 8)
                | UInt32(pkt[pkt.startIndex + 19])
            if FakeIPPool.isFakeIP(dstIP) { return false }
            if let host = domainLookup(dstIP), mitmEngine.shouldMitM(sni: host) {
                return false
            }
            return true
        }
    }

    /// Clamps MSS option on non-bridged passthrough TCP SYN packets (e.g. during TCP/TLS fallback when
    /// local utun MTU is 4064) so the remote peer stays <= 1280B and never exceeds server tun0 MTU.
    private static func clampPassthroughTCPSynMSS(_ pkt: Data, maxMSS: Int) -> Data {
        guard pkt.count >= 44 else { return pkt }
        let base = pkt.startIndex
        guard (pkt[base] >> 4) == 4, pkt[base + 9] == 6 else { return pkt }
        let ihl = Int(pkt[base] & 0x0F) * 4
        guard ihl >= 20, pkt.count >= ihl + 24 else { return pkt }
        let flags = pkt[base + ihl + 13]
        guard (flags & 0x02) != 0 else { return pkt } // SYN only
        let tcpHdrLen = Int((pkt[base + ihl + 12] >> 4) & 0x0F) * 4
        guard tcpHdrLen > 20, ihl + tcpHdrLen <= pkt.count else { return pkt }

        var oi = ihl + 20
        let optEnd = ihl + tcpHdrLen
        var mssOff = -1
        var curMSS = 0
        while oi < optEnd {
            let kind = pkt[base + oi]
            if kind == 0 { break }
            if kind == 1 { oi += 1; continue }
            guard oi + 1 < optEnd else { break }
            let len = Int(pkt[base + oi + 1])
            guard len >= 2, oi + len <= optEnd else { break }
            if kind == 2 && len == 4 {
                curMSS = (Int(pkt[base + oi + 2]) << 8) | Int(pkt[base + oi + 3])
                mssOff = oi + 2
                break
            }
            oi += len
        }
        guard mssOff >= 0, curMSS > maxMSS else { return pkt }
        var copy = Data(pkt)
        let oldVal = UInt16(curMSS)
        let newVal = UInt16(maxMSS)
        copy[mssOff] = UInt8(newVal >> 8)
        copy[mssOff + 1] = UInt8(newVal & 0xFF)
        let csOff = ihl + 16
        let oldCS = (UInt16(copy[csOff]) << 8) | UInt16(copy[csOff + 1])
        var sum = UInt32(~oldCS) &+ UInt32(~oldVal) &+ UInt32(newVal)
        sum = (sum & 0xFFFF) &+ (sum >> 16)
        sum = (sum & 0xFFFF) &+ (sum >> 16)
        let newCS = ~UInt16(sum & 0xFFFF)
        copy[csOff] = UInt8(newCS >> 8)
        copy[csOff + 1] = UInt8(newCS & 0xFF)
        return copy
    }

    /// Synthesizes an RFC 1191 ICMPv4 Type 3 Code 4 ("Fragmentation Needed", Next-Hop MTU = `nextHopMTU`)
    /// reply when an oversized (>1280B) DF=1 non-TCP IPv4 packet hits a 4064-MTU local utun interface.
    private static func buildICMPv4FragNeeded(for pkt: Data, nextHopMTU: Int) -> Data? {
        guard pkt.count >= 28 else { return nil }
        let base = pkt.startIndex
        guard (pkt[base] >> 4) == 4 else { return nil }
        let proto = pkt[base + 9]
        guard proto != 1 else { return nil }
        let df = (pkt[base + 6] & 0x40) != 0
        guard df else { return nil }
        let ihl = Int(pkt[base] & 0x0F) * 4
        guard ihl >= 20, pkt.count >= ihl + 8 else { return nil }
        let quoteLen = min(pkt.count, ihl + 8)
        let icmpLen = 8 + quoteLen
        let totalLen = 20 + icmpLen
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { raw in
            guard let dst = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[0] = 0x45
            dst[2] = UInt8((totalLen >> 8) & 0xFF)
            dst[3] = UInt8(totalLen & 0xFF)
            dst[6] = 0x40
            dst[8] = 64
            dst[9] = 1
            for i in 0..<4 {
                dst[12 + i] = pkt[base + 16 + i]
                dst[16 + i] = pkt[base + 12 + i]
            }
            var ipSum: UInt32 = 0
            for i in stride(from: 0, to: 20, by: 2) {
                ipSum &+= (UInt32(dst[i]) << 8) | UInt32(dst[i + 1])
            }
            while (ipSum >> 16) != 0 { ipSum = (ipSum & 0xFFFF) &+ (ipSum >> 16) }
            let ipCS = UInt16(~ipSum & 0xFFFF)
            dst[10] = UInt8(ipCS >> 8)
            dst[11] = UInt8(ipCS & 0xFF)

            dst[20] = 3
            dst[21] = 4
            dst[26] = UInt8((nextHopMTU >> 8) & 0xFF)
            dst[27] = UInt8(nextHopMTU & 0xFF)
            pkt.withUnsafeBytes { pRaw in
                if let src = pRaw.baseAddress {
                    memcpy(dst.advanced(by: 28), src, quoteLen)
                }
            }
            var icmpSum: UInt32 = 0
            var idx = 20
            while idx + 1 < totalLen {
                icmpSum &+= (UInt32(dst[idx]) << 8) | UInt32(dst[idx + 1])
                idx += 2
            }
            if idx < totalLen {
                icmpSum &+= UInt32(dst[idx]) << 8
            }
            while (icmpSum >> 16) != 0 { icmpSum = (icmpSum & 0xFFFF) &+ (icmpSum >> 16) }
            let icmpCS = UInt16(~icmpSum & 0xFFFF)
            dst[22] = UInt8(icmpCS >> 8)
            dst[23] = UInt8(icmpCS & 0xFF)
        }
        return out
    }

    /// Binds POSIX UDP sockets to the active physical interface (e.g. `pdp_ip0` / `en0` on iOS)
    /// via `IP_BOUND_IF` / `IPV6_BOUND_IF` and clears stale DNS/NAT64 cache entries.
    public func setOutboundInterface(name: String?) {
        UDPSocketSlot.setOutboundInterface(name: name)
        ResolvedAddress.clearCache()
    }

    /// Network path transition hook (Wi-Fi <-> 5G / Hotspot / Ethernet):
    /// seamlessly re-handshakes make-before-break without dropping the VPN interface.
    /// If a reconnect is already in flight on the old dead interface, bumps `pathGeneration`
    /// and flags `pendingPathChange` so the new interface is dialed immediately without waiting.
    private static func ipv4HeaderChecksum(_ header: inout [UInt8]) {
        header[10] = 0
        header[11] = 0
        var sum: UInt32 = 0
        var i = 0
        while i + 1 < header.count {
            sum += (UInt32(header[i]) << 8) | UInt32(header[i + 1])
            i += 2
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        let csum = ~UInt16(sum & 0xFFFF)
        header[10] = UInt8(csum >> 8)
        header[11] = UInt8(csum & 0xFF)
    }

    /// Updates the resolved server endpoint in place before a path-change
    /// reconnect (upstream v3.5.8 `updateResolvedEndpoints`; this fork has no
    /// `also=` list). Domain-name servers normally stay as-is and re-resolve
    /// via `handleNetworkPathChange()`'s cache clear; this covers the NAT64
    /// case where `PacketTunnelProvider` rewrote `server` to a synthesized
    /// IPv6 literal that goes stale when the path changes.
    public func updateResolvedEndpoints(server: String) {
        guard let newEP = ServerEndpoint.parse(server) else { return }
        stateLock.withLock { st in
            guard st.running else { return }
            st.endpoint = newEP
            if var cfg = st.config {
                cfg.server = server
                st.config = cfg
            }
        }
        ResolvedAddress.clearCache()
    }

    public func handleNetworkPathChange() {
        ResolvedAddress.clearCache()
        // Probe before reconnect (PathChangePolicy B): a path-change
        // notification does not prove the session died — IPv6 rotation and
        // interface flaps used to tear down healthy downloads every few
        // minutes (Build 90). Snapshot progress, send a keepalive probe,
        // and only reconnect if the old session stays silent.
        enum Action {
            case ignore
            case reconnectNow
            case probe(generation: UInt64, sessionGeneration: UInt64,
                       link: TsubasaLink, transport: ActiveTransport,
                       bytesDown: UInt64, progressAt: ContinuousClock.Instant)
        }
        let action = stateLock.withLock { st -> Action in
            guard st.running && !st.sleeping && st.config?.isDirectMode != true && st.config?.standaloneProxy == nil else { return .ignore }
            // Flapping backoff (T4): rapid successive path
            // changes coalesce; streak resets after 30 s quiet.
            let nowI = ContinuousClock.Instant.now
            if let last = st.lastPathChangeAt, durationSeconds(nowI - last) < 2.0 {
                st.pathChangeStreak += 1
                st.lastPathChangeAt = nowI
                if st.pathChangeStreak > 3 {
                    st.pendingPathChange = true
                    return .ignore
                }
            } else {
                if let last = st.lastPathChangeAt, durationSeconds(nowI - last) > 30 {
                    st.pathChangeStreak = 0
                }
                st.lastPathChangeAt = nowI
            }
            if st.reconnecting {
                // A reconnect is already dialing on the old interface:
                // bump the generation so it re-dials on the new one.
                st.pathGeneration &+= 1
                st.pendingPathChange = true
                return .ignore
            }
            guard let link = st.link, st.transport.isUsable else {
                st.pathGeneration &+= 1
                return .reconnectNow
            }
            st.pathProbeGeneration &+= 1
            if st.udpCanaryVerified {
                st.lastKeepaliveProbeAt = .now
            }
            return .probe(
                generation: st.pathProbeGeneration,
                sessionGeneration: st.sessionGeneration.value,
                link: link, transport: st.transport,
                bytesDown: st.bytesDown, progressAt: st.lastProgressRX
            )
        }
        switch action {
        case .ignore:
            return
        case .reconnectNow:
            logger.log("network path changed -> make-before-break reconnect")
            triggerReconnect(reason: "network path transition", preferStream: false, settleMs: 250)
        case .probe(let generation, let sessionGeneration, let link, let transport, let bytesDown, let progressAt):
            logger.log("network path changed -> probing existing session before reconnect")
            sendWire(link.keepalive(), over: transport)
            controlQueue.asyncAfter(deadline: .now() + PathChangePolicy.probeWaitSeconds) { [weak self] in
                guard let self else { return }
                let verdict = self.stateLock.withLock { st -> Bool? in
                    guard st.running && !st.sleeping,
                          st.pathProbeGeneration == generation,
                          st.sessionGeneration.owns(sessionGeneration),
                          !st.reconnecting else { return nil }
                    let alive = PathChangePolicy.shouldSkipReconnect(
                        bytesDownBefore: bytesDown,
                        bytesDownAfter: st.bytesDown,
                        progressAdvanced: st.lastProgressRX > progressAt
                    )
                    if !alive {
                        st.pathGeneration &+= 1
                    }
                    return alive
                }
                guard let alive = verdict else { return }
                if alive {
                    self.logger.log("network path changed but session still making progress -> keeping session, no reconnect")
                } else {
                    self.logger.log("network path changed and session silent after probe -> make-before-break reconnect")
                    self.triggerReconnect(reason: "network path transition", preferStream: false, settleMs: 250)
                }
            }
        }
    }

    /// Apple NE `sleep(completionHandler:)` hook: pauses periodic timers, port hopping, bridge timer, and calibration to preserve battery.
    public func handleSleep() {
        let (fastTimer, kaTimer, transport, calibrator, activeConn, bridge, sleepLog) = stateLock.withLock { st -> (DispatchSourceTimer?, DispatchSourceTimer?, ActiveTransport, SizeWindowCalibrator?, StreamConn?, LocalTCPBridge?, String?) in
            guard st.running, !st.sleeping else { return (nil, nil, .none, nil, nil, nil, nil) }
            st.sleeping = true
            st.sleepStartedAt = .now
            st.fastTimerSuspended = false
            st.keepaliveTimerSuspended = false
            let ft = st.fastTimer
            let kt = st.keepaliveTimer
            st.fastTimer = nil
            st.keepaliveTimer = nil
            let mode = UDPBlackholePolicy.normalizedMode(st.config?.transport ?? "")
            let sessionAge = durationSeconds(ContinuousClock.Instant.now - st.lastHS)
            let log = String(
                format: "sleep: mode=%@ transport=%@ sessionAge=%.0fs sessionDown=%lluB deadUDP=%d/%d canaryVerified=%@ totalUp=%lluB totalDown=%lluB",
                mode, st.transport.name, sessionAge, st.udpSessionBytesDown,
                st.consecutiveDeadUDPs, UDPBlackholePolicy.escalationThreshold,
                st.udpCanaryVerified ? "yes" : "no", st.bytesUp, st.bytesDown
            )
            return (ft, kt, st.transport, st.calibrator, st.activeStream?.conn, st.tcpBridge, log)
        }
        fastTimer?.cancel()
        kaTimer?.cancel()
        calibrator?.setPaused(true)
        bridge?.setSleeping(true)
        bridge?.trimIdleMemory(aggressive: false)
        activeConn?.trimMemory(aggressive: false)
        if let sc = activeConn, sc.openStreamCount == 0 {
            sc.rest()
        }
        if case .udp(let wire) = transport {
            wire.setSleeping(true)
        }
        if let sleepLog {
            logger.log(sleepLog)
        }
        logger.log("device entering sleep -> paused background timers, bridge, port-hop & trimmed idle memory")
    }

    /// Apple NE `wake()` hook: resumes timers, bridge, port hopping, calls `StreamConn.astray()`, and sends an immediate keepalive probe.
    public func handleWake() {
        let (resumed, link, transport, calibrator, activeStream, bridge, wakeLog) = stateLock.withLock { st -> (Bool, TsubasaLink?, ActiveTransport, SizeWindowCalibrator?, StreamConn?, LocalTCPBridge?, String?) in
            guard st.running, st.sleeping else { return (false, nil, .none, nil, nil, nil, nil) }
            st.sleeping = false
            let now: ContinuousClock.Instant = .now
            let sleptSeconds = st.sleepStartedAt.map { durationSeconds(now - $0) } ?? -1
            st.sleepStartedAt = nil
            let mode = UDPBlackholePolicy.normalizedMode(st.config?.transport ?? "")
            let sessionAge = durationSeconds(now - st.lastHS)
            let log = String(
                format: "wake: slept=%.0fs mode=%@ transport=%@ sessionAge=%.0fs sessionDown=%lluB deadUDP=%d/%d canaryVerified=%@ totalUp=%lluB totalDown=%lluB",
                sleptSeconds, mode, st.transport.name, sessionAge, st.udpSessionBytesDown,
                st.consecutiveDeadUDPs, UDPBlackholePolicy.escalationThreshold,
                st.udpCanaryVerified ? "yes" : "no", st.bytesUp, st.bytesDown
            )
            // Short sleep: grace period. Long sleep: do not mask
            // a session that died while asleep — keep progress
            // timestamps stale so failover detects it (T6).
            if sleptSeconds >= 0 && sleptSeconds < 30 {
                st.lastRX = now
                st.lastProgressRX = now
                st.lastDataActivity = now
            }
            st.txUnansweredSince = nil
            st.allDeadSince = nil
            return (true, st.link, st.transport, st.calibrator, st.activeStream?.conn, st.tcpBridge, log)
        }
        guard resumed else { return }
        calibrator?.setPaused(false)
        bridge?.setSleeping(false)
        if case .udp(let wire) = transport {
            wire.setSleeping(false)
            wire.setIdle(false)
        }
        if let wakeLog {
            logger.log(wakeLog)
        }
        logger.log("device woke -> resuming timers")
        installTimers()
        if let link {
            sendWire(link.keepalive(), over: transport)
        }
        activeStream?.astray()
    }

    /// Reclaims idle/oversized buffers across TCP bridge and StreamConn (called automatically on idle quiet
    /// and by iOS `PacketTunnelProvider` on `DispatchSource.makeMemoryPressureSource` warning/critical events).
    public func trimMemory(aggressive: Bool = false) {
        let (bridge, streamConn) = stateLock.withLock { ($0.tcpBridge, $0.activeStream?.conn) }
        bridge?.trimIdleMemory(aggressive: aggressive)
        streamConn?.trimMemory(aggressive: aggressive)
        if aggressive {
            ResolvedAddress.clearCache()
        }
    }

    private static func finite(_ v: Double) -> Double {
        v.isFinite ? v : 0.0
    }

    static func singleHostCIDR(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let host = trimmed.split(separator: "/", omittingEmptySubsequences: false).first
            .map { String($0).trimmingCharacters(in: .whitespaces) } ?? ""
        guard !host.isEmpty else { return "" }
        return host.contains(":") ? "\(host)/128" : "\(host)/32"
    }

    // MARK: - Split Telemetry & Logs Snapshots

    private let meshStatusLock = OSAllocatedUnfairLock<(@Sendable () -> (String, [String]))?>(initialState: nil)

    public func setMeshStatusProvider(_ provider: (@Sendable () -> (String, [String]))?) {
        meshStatusLock.withLock { $0 = provider }
    }

    public func telemetrySnapshot() -> TelemetrySnapshot {
        let logMeta = logger.meta()
        let headroom = Self.finite(currentProcessMemoryHeadroomMB())
        let meshInfo = meshStatusLock.withLock { $0 }?() ?? ("", [])

        let snap = stateLock.withLock { st -> (Bool, String, String, Int, TsubasaLink?, UInt64, UInt64, StreamConn?, Double, Bool, String?) in
            let up = st.running ? max(0, Int(Date().timeIntervalSince(st.startedAt))) : 0
            let standaloneProto = st.config?.standaloneProxy?.protocol
            let isDirect = st.config?.isDirectMode == true && standaloneProto == nil
            let trName: String
            if isDirect {
                trName = "direct"
            } else if let sp = standaloneProto {
                trName = sp
            } else if case .udp = st.transport, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
                trName = "udp+bbr"
            } else if case .faketcp = st.transport, let l = st.link, l.hasCapability(TsubasaCrypto.capStream) {
                trName = "faketcp+bbr"
            } else {
                trName = st.transport.name
            }
            return (st.running, st.config?.name ?? "", trName, up, st.link, st.bytesUp, st.bytesDown, st.activeStream?.conn, st.streamRTTMs, isDirect, standaloneProto)
        }
        if snap.0 && (snap.9 || snap.10 != nil) {
            return TelemetrySnapshot(
                running: true,
                active: snap.9 ? "直连模式" : snap.1,
                transport: snap.9 ? "direct" : (snap.10 ?? "proxy"),
                uptimeSeconds: snap.3,
                engineVersion: Self.engineVersion,
                memoryHeadroomMB: headroom,
                stats: TunnelStatsSnapshot(bytesUp: snap.5, bytesDown: snap.6),
                paths: [],
                logSeq: logMeta.seq,
                logCount: logMeta.count,
                logCap: logMeta.cap,
                meshStatus: meshInfo.0,
                meshPeers: meshInfo.1
            )
        }
        guard snap.0, let link = snap.4 else {
            return TelemetrySnapshot(
                running: false,
                active: "",
                transport: "",
                uptimeSeconds: 0,
                engineVersion: Self.engineVersion,
                memoryHeadroomMB: headroom,
                stats: TunnelStatsSnapshot(),
                paths: [],
                logSeq: logMeta.seq,
                logCount: logMeta.count,
                logCap: logMeta.cap,
                meshStatus: meshInfo.0,
                meshPeers: meshInfo.1
            )
        }

        let (del, rec) = link.deliveryStats()
        let rep = link.repairStats()
        let sStats: StreamStats? = (snap.7.map { $0.isClosed ? nil : $0.stats }) ?? nil
        let linkRttMs = link.lastRTTSeconds() * 1000.0
        let linkMinRttMs = link.minRTTSeconds() * 1000.0
        let linkBwMbps = link.btlBwBytesPerSec() * 8.0 / 1_000_000.0
        let streamBwMbps = (sStats?.bandwidthBps ?? 0) * 8.0 / 1_000_000.0
        let rttMs = linkRttMs > 0 ? linkRttMs : ((sStats?.srttMs ?? 0) > 0 ? (sStats?.srttMs ?? 0) : snap.8)
        let minRttMs = linkMinRttMs > 0 ? linkMinRttMs : ((sStats?.minRttMs ?? 0) > 0 ? (sStats?.minRttMs ?? 0) : snap.8)
        let btlBwMbps = max(linkBwMbps, streamBwMbps)
        let linkLossPct = link.inboundLoss() * 100.0
        let streamLossPct = (sStats?.lossRate ?? -1) >= 0 ? (sStats!.lossRate * 100.0) : 0.0
        let lossPct = linkLossPct > 0 ? linkLossPct : streamLossPct
        let stats = TunnelStatsSnapshot(
            rttMs: Self.finite(rttMs),
            minRttMs: Self.finite(minRttMs),
            btlBwMbps: Self.finite(btlBwMbps),
            lossPct: Self.finite(lossPct),
            maxWire: link.currentParams().maxWire,
            delivered: del,
            recovered: rec &+ (sStats?.tailRebuilt ?? 0),
            bytesUp: snap.5,
            bytesDown: snap.6,
            harqNacks: link.nackCount(),
            harqAnswered: rep.answered
        )
        return TelemetrySnapshot(
            running: true,
            active: snap.1,
            transport: snap.2,
            uptimeSeconds: snap.3,
            engineVersion: Self.engineVersion,
            memoryHeadroomMB: headroom,
            stats: stats,
            paths: link.pathsSnapshot(),
            logSeq: logMeta.seq,
            logCount: logMeta.count,
            logCap: logMeta.cap,
            pqSecured: link.isSecured,
            meshStatus: meshInfo.0,
            meshPeers: meshInfo.1
        )
    }

    public func logsSnapshot() -> LogsSnapshot {
        logger.snapshot()
    }

    public func logExternal(_ message: String) {
        logger.log(message)
    }

    public func flowsSnapshot() -> FlowsSnapshot {
        FlowTracker.shared.snapshot()
    }

    public func namesSnapshot() -> NamesSnapshot {
        CustomRuleEngine.shared.snapshot()
    }

    public func tryDomain(_ domain: String) -> NameTryResult {
        CustomRuleEngine.shared.evaluate(domain: domain)
    }

    // MARK: - Connection Establishment (UDP, Fake-TCP & Stream)

    private func establishUDP(
        endpoint: ServerEndpoint,
        psk: Data,
        cfg: TunnelConfig,
        sessionGeneration sessionGen: UInt64,
        shaper: (any WireShaper)?,
        hopRange: (lo: UInt16, hi: UInt16)?,
        hopInterval: Double,
        timeoutSeconds: Double,
        cancelCheck: (@Sendable () -> Bool)? = nil
    ) throws {
        guard isCurrentSession(sessionGen) else {
            throw TsubasaEngineError.cancelled
        }
        let effectiveCancel: @Sendable () -> Bool = { [weak self] in
            (cancelCheck?() ?? false) || !(self?.isCurrentSession(sessionGen) ?? false)
        }
        let (savedWin, savedMaxWire) = stateLock.withLock { st -> (DropWindow, Int) in
            st.haveCalib ? (st.calibWin, st.calibMaxWire) : (DropWindow(), cfg.maxWire)
        }
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveMaxWire = (lookLower == "quic") ? min(savedMaxWire, Self.lookQUICMaxWire) : savedMaxWire
        let calibMaxWire = (lookLower == "quic") ? min(cfg.maxWire, Self.lookQUICMaxWire) : cfg.maxWire
        let effectiveLookName = cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? cfg.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        // Adaptive sizing: frequent blackholes may have stepped the
        // effective count below the configured ceiling; the configured
        // value (node editor / panel `paths=`) is never exceeded.
        let effectivePaths = stateLock.withLock { st -> Int in
            st.adaptivePaths.updateConfiguredPaths(cfg.paths)
            return st.adaptivePaths.effectivePaths
        }
        if effectivePaths < cfg.paths {
            logger.log("adaptive paths: opening \(effectivePaths) of \(cfg.paths) configured paths (frequent UDP blackholes; will step back up after a sustained healthy session)")
        }
        let (link, wire, rttMs) = try UDPMultiPath.dialAndHandshake(
            endpoint: endpoint,
            serverPorts: cfg.serverPorts,
            psk: psk,
            paths: effectivePaths,
            shaper: shaper,
            look: lookLower,
            lookName: effectiveLookName,
            hello: cfg.hello,
            fecEnabled: cfg.fecEnabled,
            pqEnabled: cfg.pqEnabled,
            hopRange: hopRange,
            hopIntervalSeconds: hopInterval,
            timeoutSeconds: timeoutSeconds,
            isCancelled: effectiveCancel,
            ioQueue: ioQueue,
            logger: logger,
            makeLink: { session, hsRttMs, activeOverhead in
                let l = try TsubasaLink(session: session, win: savedWin, maxWire: effectiveMaxWire, policy: .auto)
                l.setHandshakeRTT(Double(hsRttMs) / 1000.0)
                if cfg.fecEnabled {
                    l.enableFEC(maxGen: cfg.fecGen, redundancy: cfg.fecMin)
                    if cfg.fecHARQ {
                        l.enableHARQ(HARQConfig())
                    }
                }
                if activeOverhead > 0 {
                    l.enableObfs(overhead: activeOverhead)
                } else if let shp = shaper {
                    l.enableObfs(overhead: shp.overhead)
                }
                return l
            },
            onDatagramBatch: { [weak self] batch in
                self?.handleInboundDatagramBatch(batch, isStream: false, sessionGeneration: sessionGen)
            }
        )

        if wire.pathCount > 1 {
            link.openPaths(wire.pathCount)
        }
        // Always declare Wire v2 FieldEvery(250ms) so unified PathEstimator & PathSet track RTT/loss/delivery.
        link.wantReports(0.250)
        // Build 97: declare carry (official `SayCarry(carryOf)` + local `Carry`).
        // Without it the server spread downloads over every timed path unbounded,
        // while local spread limiting (Build 96) only bound our own sending.
        link.carry(effectivePaths)
        link.sayCarry(effectivePaths)

        let needReorder = cfg.reorder || wire.pathCount > 1
        let rb: ReorderBuffer? = needReorder ? {
            let b = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
            b.acceptLate(.seconds(1))
            return b
        }() : nil

        let calibrator = SizeWindowCalibrator(
            settings: SizeWindowCalibrator.Settings(maxWire: calibMaxWire),
            sendReq: { [weak self] gen, specs in
                self?.sendCalibrationProbeReq(gen: gen, specs: specs) ?? false
            },
            onResult: { [weak self] win, maxWire in
                self?.applyCalibration(win: win, maxWire: maxWire, sessionGeneration: sessionGen)
            },
            shouldRunPeriodic: { [weak self] in
                self?.isActiveForPeriodicWork() ?? false
            },
            // `Cap312`: passive `Lengths` watching replaces periodic calibration sweeps
            // (Go `calib.Settings.Watched`); `look()` is woken on a vanished length or
            // a `PROBE(gen = 0)` from the peer. Strong capture is safe: the link never
            // retains the calibrator, and both are replaced together on reconnect.
            watched: { link.hasCapability(TsubasaCrypto.cap312) },
            log: { [weak self] msg in
                self?.logger.log(msg)
            }
        )

        let hasStreams = link.hasCapability(TsubasaCrypto.capStream)
        let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101

        let installed: (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, ActiveStreamConn?)? = stateLock.withLock { st -> (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, ActiveStreamConn?)? in
            // Stale dial: a hotSwitch/stop superseded this session while
            // handshaking. Install nothing over the new session.
            guard st.sessionGeneration.isCurrent(sessionGen, running: st.running) else { return nil }
            let isRule = st.config?.isRuleMode ?? cfg.isRuleMode
            let tunAddr = st.config?.tunAddr ?? cfg.tunAddr
            let vdnsIP = isRule ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: tunAddr)) ?? 0) : 0
            let old = st.transport
            let prevLink: TsubasaLink? = st.link
            let prevCal = st.calibrator
            let now: ContinuousClock.Instant = .now
            // Canary verification applies to every UDP-first mode (`auto`,
            // `udp`, `faketcp-auto`): a `transport=udp` node whose data plane
            // is blackholed must be detected and escalated, not trusted.
            let runCanary = UDPBlackholePolicy.shouldRunCanary(mode: cfg.transport)
            st.transport = .udp(wire)
            st.link = link
            st.calibrator = calibrator
            st.streamRTTMs = 0
            st.lastHS = now
            st.lastRX = now
            st.lastProgressRX = now
            st.txUnansweredSince = nil
            st.lastDataActivity = now
            st.lastFecAdaptData = nil
            st.allDeadSince = nil
            st.announcedHARQLinkID = 0
            st.lastFailoverTickAt = .now
            st.lastFecAdaptTickAt = .now
            st.lastPathsLogAt = .now
            st.udpSessionBytesDown = 0
            st.udpCanaryLinkID = link.id
            st.udpCanaryTargetNum = runCanary ? 4 : 0
            st.udpCanaryVerified = !runCanary
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)

            if hasStreams {
                if let existingBridge = st.tcpBridge {
                    let directCfg = directDialerLock.withLock { $0 }
                    existingBridge.updatePolicy(
                        virtualDNSIP: vdnsIP,
                        remoteDNSIP: remoteDNSIP,
                        mitmEngine: mitmLock.withLock { $0.engine },
                        openDirect: directCfg.dialer,
                        resolveDomesticIPv4: dnsResolverLock.withLock { $0.resolver },
                        enforceCustomRules: directCfg.enforceCustomRules,
                        defaultDirect: directCfg.defaultDirect
                    )
                } else {
                    let directCfg = directDialerLock.withLock { $0 }
                    let dnsResolver = dnsResolverLock.withLock { $0.resolver }
                    st.tcpBridge = LocalTCPBridge(
                        tunMTU: cfg.tunMTU,
                        virtualDNSIP: vdnsIP,
                        remoteDNSIP: remoteDNSIP,
                        mitmEngine: mitmLock.withLock { $0.engine },
                        openStream: { [weak self] addr in
                            guard let self else { throw StreamError.closed }
                            return try self.openConfiguredProxyStream(addr: addr)
                        },
                        openDirect: directCfg.dialer,
                        openLane: { [weak self] spec, addr in
                            guard let self else { throw StreamError.closed }
                            return try self.openLaneStream(spec: spec, addr: addr)
                        },
                        resolveDomesticIPv4: dnsResolver,
                        enforceCustomRules: directCfg.enforceCustomRules,
                        defaultDirect: directCfg.defaultDirect,
                        logger: { [weak self] msg in
                            self?.logger.log(msg)
                        },
                        deliverToTUN: { [weak self] pkts in
                            self?.deliverFromBridge(pkts)
                        }
                    )
                }
            }

            var keep: ActiveStreamConn? = nil
            var drop: ActiveStreamConn? = nil
            if let existing = st.activeStream {
                if hasStreams && existing.server == cfg.server {
                    keep = existing
                } else {
                    drop = existing
                    st.activeStream = nil
                }
            }
            return (old, prevLink, prevCal, keep, drop)
        }
        guard let (oldTransport, oldPrevLink, oldCalib, survivingStream, streamToClose) = installed else {
            wire.close()
            logger.log("stale session discarded: datagram dial for \(cfg.server) superseded by hotSwitch/stop, new session untouched")
            throw TsubasaEngineError.cancelled
        }
        if let prevLink = oldPrevLink {
            link.inheritRate(from: prevLink)
            _ = link.sayInPlaceOf(prevLink)
        }
        let hostCIDR = Self.singleHostCIDR(cfg.tunAddr)
        if !hostCIDR.isEmpty {
            _ = link.sayAddrs([hostCIDR])
        }
        oldCalib?.stop()
        if let drop = streamToClose {
            if oldTransport.isDatagram, let prevLink = oldPrevLink {
                sendStreamFarewell(token: drop.token, link: prevLink, transport: oldTransport, copies: 2)
            }
            drop.conn.close()
        }
        var liveStream: StreamConn? = nil
        if let surviving = survivingStream {
            if surviving.conn.isClosed {
                stateLock.withLock { st in
                    if st.activeStream?.token == surviving.token {
                        st.activeStream = nil
                    }
                }
            } else {
                liveStream = surviving.conn
                let sc = surviving.conn
                link.onReport { [weak sc] in
                    sc?.wake()
                }
            }
        }
        reorderLock.withLock { $0 = rb }

        // Make-before-break: drain old UDP sockets for 2s before closing.
        retireOldTransport(oldTransport)
        let obfsTag = lookLower.isEmpty ? (cfg.obfsEnabled ? cfg.obfsPrefix : "off") : "look:\(lookLower)"
        let deadStreak = stateLock.withLock { $0.consecutiveDeadUDPs }
        logger.log("UDP connected session=\(link.id) mode=\(UDPBlackholePolicy.normalizedMode(cfg.transport)) rtt=\(rttMs)ms paths=\(wire.pathCount) obfs=\(obfsTag) pq=\(link.isSecured ? "mlkem768" : "off") maxWire=\(effectiveMaxWire) streams=\(hasStreams ? "v2-stripes" : "off") fec=\(link.isAlongFEC ? "along" : (cfg.fecEnabled ? "generation" : "off")) deadUDP=\(deadStreak)/\(UDPBlackholePolicy.escalationThreshold)")
        if !hasStreams {
            logger.log("server does not announce Wire v2 CapStream -> gracefully running in direct multi-path IP-over-UDP packet mode")
        }

        // CRITICAL for 4G/5G cellular MTU: immediately push FieldShape(win, maxWire=1360/1250) + FieldAddrs4 + FieldPlace!
        var path0SentCount = 1 // handshake
        if let shapeWire = link.encodeShapeCfg(win: savedWin, maxWire: effectiveMaxWire) {
            wire.send(shapeWire)
            path0SentCount += 1
        }

        // Immediately announce HARQ capability if enabled (`FecCfgKeep` before inbound symbols arrive).
        if cfg.fecEnabled && cfg.fecHARQ && !link.isAlongFEC {
            if let harqWire = link.encodeFecKeep(least: cfg.fecMin, wide: false) {
                wire.send(harqWire)
                path0SentCount += 1
            }
            stateLock.withLock { $0.announcedHARQLinkID = link.id }
        }
        if let declWire = link.tellOn(path: 0) {
            wire.send(declWire)
            path0SentCount += 1
        }

        // Rebind surviving StreamConn token to the new UDP session immediately!
        liveStream?.ping()

        guard isCurrentSession(sessionGen) else {
            logger.log("stale session discarded: UDP session for \(cfg.server) superseded right after install")
            throw TsubasaEngineError.cancelled
        }
        if UDPBlackholePolicy.shouldRunCanary(mode: cfg.transport) {
            startUDPCanary(link: link, wire: wire, initialPath0Sent: path0SentCount, rttMs: rttMs)
        }

        calibrator.start()
    }

    private func establishFakeTCP(
        endpoint: ServerEndpoint,
        psk: Data,
        cfg: TunnelConfig,
        sessionGeneration sessionGen: UInt64,
        timeoutSeconds: Double,
        cancelCheck: (@Sendable () -> Bool)? = nil
    ) throws {
        guard let dialer = fakeTCPDialerLock.withLock({ $0.dialer }) else {
            throw FakeTCPError.unsupported("Fake-TCP backend not registered")
        }
        guard isCurrentSession(sessionGen) else {
            throw TsubasaEngineError.cancelled
        }
        let effectiveCancel: @Sendable () -> Bool = { [weak self] in
            (cancelCheck?() ?? false) || !(self?.isCurrentSession(sessionGen) ?? false)
        }
        let targetPort: UInt16 = (cfg.fakeTCPPort > 0 && cfg.fakeTCPPort <= 65535)
            ? UInt16(cfg.fakeTCPPort)
            : endpoint.port
        let fakeEndpoint = ServerEndpoint(host: endpoint.host, port: targetPort)
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveLookName = cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? cfg.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        // Fake-TCP adds 40B IP+TCP vs 28B IP+UDP (+12B).
        let baseMaxWire = max(576, cfg.maxWire - 12)
        let (link, wire, rttMs) = try dialer(
            fakeEndpoint,
            psk,
            lookLower,
            effectiveLookName,
            cfg.obfsEnabled,
            cfg.obfsPrefix,
            cfg.pqEnabled,
            timeoutSeconds,
            effectiveCancel,
            ioQueue,
            logger,
            { session, hsRttMs in
                let l = try TsubasaLink(session: session, win: DropWindow(), maxWire: baseMaxWire, policy: .auto)
                l.setHandshakeRTT(Double(hsRttMs) / 1000.0)
                if cfg.fecEnabled {
                    l.enableFEC(maxGen: cfg.fecGen, redundancy: cfg.fecMin)
                    if cfg.fecHARQ {
                        l.enableHARQ(HARQConfig())
                    }
                }
                return l
            },
            { [weak self] batch in
                self?.handleInboundDatagramBatch(batch, isStream: false, sessionGeneration: sessionGen)
            }
        )

        if wire.shaperOverhead > 0 {
            link.enableObfs(overhead: wire.shaperOverhead)
        }
        link.wantReports(0.250)
        link.sayCarry(1) // single-flow transport: official carryOf = 1

        let rb: ReorderBuffer? = cfg.reorder ? {
            let b = ReorderBuffer(start: 0, maxDepth: 256, hold: .milliseconds(40))
            b.acceptLate(.seconds(1))
            return b
        }() : nil

        let hasStreams = link.hasCapability(TsubasaCrypto.capStream)
        let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101

        let installed: (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, ActiveStreamConn?)? = stateLock.withLock { st -> (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, ActiveStreamConn?)? in
            // Stale dial: a hotSwitch/stop superseded this session while
            // handshaking. Install nothing over the new session.
            guard st.sessionGeneration.isCurrent(sessionGen, running: st.running) else { return nil }
            let isRule = st.config?.isRuleMode ?? cfg.isRuleMode
            let tunAddr = st.config?.tunAddr ?? cfg.tunAddr
            let vdnsIP = isRule ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: tunAddr)) ?? 0) : 0
            let old = st.transport
            let prevLink = st.link
            let prevCal = st.calibrator
            let now: ContinuousClock.Instant = .now
            st.transport = .faketcp(wire)
            st.link = link
            st.calibrator = nil
            st.streamRTTMs = 0
            st.lastHS = now
            st.lastRX = now
            st.lastProgressRX = now
            st.txUnansweredSince = nil
            st.lastDataActivity = now
            st.lastFecAdaptData = nil
            st.allDeadSince = nil
            st.announcedHARQLinkID = 0
            st.lastFailoverTickAt = .now
            st.lastFecAdaptTickAt = .now
            st.lastPathsLogAt = .now
            st.udpSessionBytesDown = 0
            st.udpCanaryLinkID = 0
            st.udpCanaryVerified = true
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)

            if hasStreams {
                if let existingBridge = st.tcpBridge {
                    let directCfg = directDialerLock.withLock { $0 }
                    existingBridge.updatePolicy(
                        virtualDNSIP: vdnsIP,
                        remoteDNSIP: remoteDNSIP,
                        mitmEngine: mitmLock.withLock { $0.engine },
                        openDirect: directCfg.dialer,
                        resolveDomesticIPv4: dnsResolverLock.withLock { $0.resolver },
                        enforceCustomRules: directCfg.enforceCustomRules,
                        defaultDirect: directCfg.defaultDirect
                    )
                } else {
                    let directCfg = directDialerLock.withLock { $0 }
                    let dnsResolver = dnsResolverLock.withLock { $0.resolver }
                    st.tcpBridge = LocalTCPBridge(
                        tunMTU: cfg.tunMTU,
                        virtualDNSIP: vdnsIP,
                        remoteDNSIP: remoteDNSIP,
                        mitmEngine: mitmLock.withLock { $0.engine },
                        openStream: { [weak self] addr in
                            guard let self else { throw StreamError.closed }
                            return try self.openConfiguredProxyStream(addr: addr)
                        },
                        openDirect: directCfg.dialer,
                        openLane: { [weak self] spec, addr in
                            guard let self else { throw StreamError.closed }
                            return try self.openLaneStream(spec: spec, addr: addr)
                        },
                        resolveDomesticIPv4: dnsResolver,
                        enforceCustomRules: directCfg.enforceCustomRules,
                        defaultDirect: directCfg.defaultDirect,
                        logger: { [weak self] msg in
                            self?.logger.log(msg)
                        },
                        deliverToTUN: { [weak self] pkts in
                            self?.deliverFromBridge(pkts)
                        }
                    )
                }
            }

            var keep: ActiveStreamConn? = nil
            var drop: ActiveStreamConn? = nil
            if let existing = st.activeStream {
                if hasStreams && existing.server == cfg.server {
                    keep = existing
                } else {
                    drop = existing
                    st.activeStream = nil
                }
            }
            return (old, prevLink, prevCal, keep, drop)
        }
        guard let (oldTransport, oldPrevLink, oldCalib, survivingStream, streamToClose) = installed else {
            wire.close()
            logger.log("stale session discarded: datagram dial for \(cfg.server) superseded by hotSwitch/stop, new session untouched")
            throw TsubasaEngineError.cancelled
        }
        if let prevLink = oldPrevLink {
            link.inheritRate(from: prevLink)
            _ = link.sayInPlaceOf(prevLink)
        }
        let hostCIDR = Self.singleHostCIDR(cfg.tunAddr)
        if !hostCIDR.isEmpty {
            _ = link.sayAddrs([hostCIDR])
        }
        oldCalib?.stop()
        if let drop = streamToClose {
            if oldTransport.isDatagram, let prevLink = oldPrevLink {
                sendStreamFarewell(token: drop.token, link: prevLink, transport: oldTransport, copies: 2)
            }
            drop.conn.close()
        }
        var liveStream: StreamConn? = nil
        if let surviving = survivingStream, !surviving.conn.isClosed {
            liveStream = surviving.conn
            let sc = surviving.conn
            link.onReport { [weak sc] in sc?.wake() }
        }
        reorderLock.withLock { $0 = rb }
        retireOldTransport(oldTransport)

        guard isCurrentSession(sessionGen) else {
            logger.log("stale session discarded: Fake-TCP session for \(cfg.server) superseded right after install")
            throw TsubasaEngineError.cancelled
        }
        logger.log("Fake-TCP connected endpoint=\(fakeEndpoint.host):\(fakeEndpoint.port) session=\(link.id) rtt=\(rttMs)ms pq=\(link.isSecured ? "mlkem768" : "off") maxWire=\(baseMaxWire) streams=\(hasStreams ? "v2-stripes" : "off")")
        if let shapeWire = link.encodeShapeCfg(win: DropWindow(), maxWire: baseMaxWire) {
            wire.send(shapeWire)
        }
        if cfg.fecEnabled && cfg.fecHARQ && !link.isAlongFEC {
            if let harqWire = link.encodeFecKeep(least: cfg.fecMin, wide: false) {
                wire.send(harqWire)
            }
            stateLock.withLock { $0.announcedHARQLinkID = link.id }
        }
        if let declWire = link.tellOn(path: 0) {
            wire.send(declWire)
        }
        liveStream?.ping()
    }

    private func startUDPCanary(link: TsubasaLink, wire: UDPMultiPath, initialPath0Sent: Int, rttMs: Int) {
        let linkID = link.id
        let sessionGen = stateLock.withLock { $0.sessionGeneration.value }
        let neededProbes = max(5, 8 - initialPath0Sent)
        let targetOrdinal = max(1, 6 - initialPath0Sent) // the exact 6th UDP datagram on path 0

        // Handshake = UDP pkt #1, sendNum[0] = 0..3 = pkts #2..#5, sendNum[0] = 4 = pkt #6.
        // Set target synchronously so early path-0 ACKs arriving before +240ms are never missed.
        stateLock.withLock { st in
            if st.udpCanaryLinkID == linkID && st.udpCanaryTargetNum == 0 {
                st.udpCanaryTargetNum = 4
            }
        }

        // Dedicated gen = 0 never collides with SizeWindowCalibrator (which starts at gen = 1).
        let canarySpecs = [ProbeSpec(size: 64, count: 2)]

        for i in 1...neededProbes {
            let delayMs = i * 80
            let sendProbeReq = (i == targetOrdinal)
            controlQueue.asyncAfter(deadline: .now() + .milliseconds(delayMs)) { [weak self] in
                guard let self else { return }
                let stillActive = self.stateLock.withLock { st -> Bool in
                    st.running && !st.sleeping && st.udpCanaryLinkID == linkID && !st.udpCanaryVerified
                }
                guard stillActive else { return }
                if sendProbeReq, let req = try? link.encodeProbeReq(gen: 0, specs: canarySpecs) {
                    // Always send PROBEREQ at packet #6 regardless of singlePath/multiPath:
                    // servers immediately answer PROBEREQ with 2 PROBE frames even before acksOn
                    // activates or when a periodic ACK is lost in downlink burst loss.
                    wire.send(req)
                } else {
                    let (pkt, _) = link.keepaliveOn(path: 0)
                    wire.send(pkt)
                }
            }
        }

        // Two extra PROBEREQ retries at +1000ms and +1700ms so high burst-loss links
        // (e.g. 20-35% downlink burst loss on cellular/international routes) never false-fail.
        for retryDelayMs in [1000, 1700] {
            controlQueue.asyncAfter(deadline: .now() + .milliseconds(retryDelayMs)) { [weak self] in
                guard let self else { return }
                let stillActive = self.stateLock.withLock { st -> Bool in
                    st.running && !st.sleeping && st.udpCanaryLinkID == linkID && !st.udpCanaryVerified
                }
                guard stillActive else { return }
                if let req = try? link.encodeProbeReq(gen: 0, specs: canarySpecs) {
                    wire.send(req)
                } else {
                    let (pkt, _) = link.keepaliveOn(path: 0)
                    wire.send(pkt)
                }
            }
        }

        let deadlineSec = max(3.5, min(5.0, (Double(rttMs) / 1000.0) * 8.0))
        // Build 98 canary grace: at the deadline, recheck once after
        // 1.25 s before recording a dead session. Logs showed the old
        // session verifying in the same second the deadline fired,
        // needlessly counting deadUDP and triggering a reconnect.
        controlQueue.asyncAfter(deadline: .now() + deadlineSec + 1.25) { [weak self] in
            guard let self else { return }
            let action: (escalate: Bool, deadCount: Int, sessionDown: UInt64, mode: String, adaptive: AdaptivePathPolicy.BlackholeDecision, configuredPaths: Int)? = self.stateLock.withLock { st in
                guard st.sessionGeneration.isCurrent(sessionGen, running: st.running),
                      !st.sleeping && !st.reconnecting else { return nil }
                guard st.udpCanaryLinkID == linkID else { return nil }
                guard !st.udpCanaryVerified else { return nil }
                if UDPBlackholePolicy.shouldResetDeadCount(sessionBytesDown: st.udpSessionBytesDown) {
                    st.udpCanaryVerified = true
                    st.consecutiveDeadUDPs = 0
                    return nil
                }
                let mode = UDPBlackholePolicy.normalizedMode(st.config?.transport ?? "")
                st.consecutiveDeadUDPs = UDPBlackholePolicy.recordDeadSession(
                    previousCount: st.consecutiveDeadUDPs,
                    sessionAgeSeconds: durationSeconds(ContinuousClock.Instant.now - st.lastHS),
                    sessionBytesDown: st.udpSessionBytesDown,
                    canaryVerified: false
                )
                let escalate = UDPBlackholePolicy.shouldEscalateToStream(
                    mode: mode, consecutiveDeadUDPs: st.consecutiveDeadUDPs,
                    lastStreamEscalationFailureAgeSeconds: st.lastStreamEscalationFailureAt.map {
                        durationSeconds(ContinuousClock.Instant.now - $0)
                    }
                )
                let adaptive = AdaptivePathPolicy.recordBlackhole(
                    state: &st.adaptivePaths, now: Date().timeIntervalSince1970
                )
                return (escalate, st.consecutiveDeadUDPs, st.udpSessionBytesDown, mode, adaptive, st.adaptivePaths.configuredPaths)
            }
            if let action {
                self.logAdaptiveBlackhole(action.adaptive, configuredPaths: action.configuredPaths)
                if action.escalate {
                    self.logger.log(String(format: "UDP post-handshake blackholed (pkt >= 6 unacked after %.1fs, sessionDown=%lluB, deadUDP=%d/%d, mode=%@) -> temporarily switching to TCP/TLS (UDP recovery probe will switch back)", deadlineSec + 1.25, action.sessionDown, action.deadCount, UDPBlackholePolicy.escalationThreshold, action.mode))
                    self.handleBlackholeReconnect(reason: "UDP blackholed after handshake", preferStream: true, deadCount: action.deadCount, mode: action.mode)
                } else {
                    self.logger.log(String(format: "UDP canary unacked after %.1fs (sessionDown=%lluB, deadUDP=%d/%d, mode=%@) -> retrying UDP on fresh port before TCP/TLS", deadlineSec + 1.25, action.sessionDown, action.deadCount, UDPBlackholePolicy.escalationThreshold, action.mode))
                    self.handleBlackholeReconnect(reason: "UDP canary unacked (retry UDP)", preferStream: false, deadCount: action.deadCount, mode: action.mode)
                }
            }
        }
    }

    private func sendCalibrationProbeReq(gen: UInt32, specs: [ProbeSpec]) -> Bool {
        let (link, transport, running) = stateLock.withLock { ($0.link, $0.transport, $0.running) }
        guard running, let link, case .udp(let wire) = transport else { return false }
        guard let pkt = try? link.encodeProbeReq(gen: gen, specs: specs) else { return false }
        return wire.send(pkt)
    }

    private func applyCalibration(win: DropWindow, maxWire: Int, sessionGeneration sessionGen: UInt64) {
        guard isCurrentSession(sessionGen) else { return }
        let (link, transport, clampedMaxWire) = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, Int) in
            let lookLower = st.config?.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
            let clamped = (lookLower == "quic") ? min(maxWire, Self.lookQUICMaxWire) : maxWire
            st.haveCalib = true
            st.calibWin = win
            st.calibMaxWire = clamped
            return (st.link, st.transport, clamped)
        }
        guard let link else { return }
        try? link.setWindow(win, maxWire: clampedMaxWire)
        if case .udp(let wire) = transport, let w = link.encodeShapeCfg(win: win, maxWire: clampedMaxWire) {
            wire.send(w)
        }
        logger.log("calibrated: shaping wire [\(win.lo),\(win.hi)] maxWire=\(clampedMaxWire)")
    }

    private func establishStream(endpoint: ServerEndpoint, psk: Data, cfg: TunnelConfig, sessionGeneration sessionGen: UInt64) throws {
        guard isCurrentSession(sessionGen) else {
            throw TsubasaEngineError.cancelled
        }
        let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effectiveLookName = cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? cfg.tcpSNI.trimmingCharacters(in: .whitespacesAndNewlines)
            : cfg.lookName.trimmingCharacters(in: .whitespacesAndNewlines)

        let (link, stream, rttMs) = try TCPTLSStream.dialAndHandshake(
            endpoint: endpoint,
            psk: psk,
            sni: cfg.tcpSNI,
            insecure: cfg.tcpInsecure,
            look: lookLower,
            lookName: effectiveLookName,
            hello: cfg.hello,
            pqEnabled: cfg.pqEnabled,
            queue: ioQueue,
            makeLink: { session, hsRttMs in
                // Stream is reliable & ordered: no FEC, no drop-window padding, max wire = 65507.
                let l = try TsubasaLink(session: session, win: DropWindow(), maxWire: SizingParams.maxUDPPayload, policy: .auto)
                l.setHandshakeRTT(Double(hsRttMs) / 1000.0)
                l.setLossless(waitMostSeconds: 5.0)
                return l
            },
            onMessages: { [weak self] msgs in
                self?.handleInboundDatagramBatch(msgs, isStream: true, sessionGeneration: sessionGen)
            },
            onDisconnect: { [weak self] reason in
                self?.handleStreamDisconnect(reason: reason, sessionGeneration: sessionGen)
            }
        )

        link.wantReports(0.250)
        link.sayCarry(1) // single-flow transport: official carryOf = 1

        let installed: (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, LocalTCPBridge?, UInt64, UInt64, Int)? = stateLock.withLock { st -> (ActiveTransport, TsubasaLink?, SizeWindowCalibrator?, ActiveStreamConn?, LocalTCPBridge?, UInt64, UInt64, Int)? in
            // Stale TCP/TLS escalation: the dial has no cancellation, so
            // a hotSwitch during the handshake must discard its result
            // here instead of installing over the new session.
            guard st.sessionGeneration.isCurrent(sessionGen, running: st.running) else { return nil }
            let old = st.transport
            let prevLink = st.link
            if case .stream = old, let prevL = st.link {
                let (l, a) = prevL.lateness()
                st.streamLate = l
                st.streamAnswers = a
            }
            let prevCal = st.calibrator
            let sc = st.activeStream
            let br = st.tcpBridge
            let now: ContinuousClock.Instant = .now
            st.transport = .stream(stream)
            st.link = link
            st.calibrator = nil
            st.activeStream = nil
            // Bridge whenever anything needs per-flow evaluation:
            // mesh/chained/lane, MitM/rewrite/scripts, or custom
            // rules. Plain TCP/TLS mode used to bypass all of
            // these silently (T3).
            let mitmActive = mitmLock.withLock { $0.engine?.isActive ?? false }
            let needsBridge = (!cfg.meshExitSpec.isEmpty || cfg.chainedProxy != nil
                || CustomRuleEngine.shared.hasLaneRules
                || CustomRuleEngine.shared.rulesCount > 0
                || mitmActive)
            if needsBridge {
                let isRule = st.config?.isRuleMode ?? cfg.isRuleMode
                let tunAddr = st.config?.tunAddr ?? cfg.tunAddr
                let vdnsIP = (isRule || !cfg.meshExitSpec.isEmpty || CustomRuleEngine.shared.hasLaneRules) ? (SplitRules.parseIPv4HostOrder(SplitRules.virtualDNSIP(for: tunAddr)) ?? 0) : 0
                let remoteDNSIP = SplitRules.parseIPv4HostOrder(cfg.dns.first ?? "1.1.1.1") ?? 0x0101_0101
                let directCfg = directDialerLock.withLock { $0 }
                let dnsResolver = dnsResolverLock.withLock { $0.resolver }
                st.tcpBridge = LocalTCPBridge(
                    tunMTU: cfg.tunMTU,
                    virtualDNSIP: vdnsIP,
                    remoteDNSIP: remoteDNSIP,
                    mitmEngine: mitmLock.withLock { $0.engine },
                    openStream: { [weak self] addr in
                        guard let self else { throw StreamError.closed }
                        return try self.openConfiguredProxyStream(addr: addr)
                    },
                    openDirect: directCfg.dialer,
                    openLane: { [weak self] spec, addr in
                        guard let self else { throw StreamError.closed }
                        return try self.openLaneStream(spec: spec, addr: addr)
                    },
                    resolveDomesticIPv4: dnsResolver,
                    enforceCustomRules: directCfg.enforceCustomRules,
                    defaultDirect: directCfg.defaultDirect,
                    logger: { [weak self] msg in
                        self?.logger.log(msg)
                    },
                    deliverToTUN: { [weak self] pkts in
                        self?.deliverFromBridge(pkts)
                    }
                )
            } else {
                st.tcpBridge = nil
            }
            st.streamRTTMs = Double(rttMs)
            st.udpCanaryLinkID = 0
            st.udpCanaryVerified = true
            st.lastUDPProbeAt = now
            st.udpRecoveryProbing = false
            st.lastKeepaliveProbeAt = nil
            st.lastHS = now
            st.lastRX = now
            st.lastProgressRX = now
            st.txUnansweredSince = nil
            st.allDeadSince = nil
            let prevDead = st.consecutiveDeadUDPs
            st.consecutiveDeadUDPs = 0
            return (old, prevLink, prevCal, sc, br, st.streamLate, st.streamAnswers, prevDead)
        }
        guard let (oldTransport, oldPrevLink, oldCalib, oldStreamConn, oldBridge, prevLate, prevAnswers, prevDeadUDPs) = installed else {
            stream.close()
            logger.log("stale session discarded: TCP/TLS dial for \(cfg.server) superseded by hotSwitch/stop, new session untouched")
            throw TsubasaEngineError.cancelled
        }
        if let prevLink = oldPrevLink {
            _ = link.sayInPlaceOf(prevLink)
        }
        let hostCIDR = Self.singleHostCIDR(cfg.tunAddr)
        if !hostCIDR.isEmpty {
            _ = link.sayAddrs([hostCIDR])
        }
        link.seedLateness(late: prevLate, answers: prevAnswers)
        oldBridge?.stop()
        if let drop = oldStreamConn {
            if oldTransport.isDatagram, let prevLink = oldPrevLink {
                sendStreamFarewell(token: drop.token, link: prevLink, transport: oldTransport, copies: 2)
            }
            drop.conn.close()
        }
        oldCalib?.stop()
        reorderLock.withLock { $0 = nil }
        retireOldTransport(oldTransport)

        guard isCurrentSession(sessionGen) else {
            logger.log("stale session discarded: TCP/TLS session for \(cfg.server) superseded right after install")
            throw TsubasaEngineError.cancelled
        }
        stream.startPulse(queue: controlQueue, link: link, beatSeconds: 5.0)
        // Stream mode runs its own Wire v2 streamPulse; disarm the UDP fastTimer so it stays at 0 Hz.
        stateLock.withLock { st in
            if case .stream = st.transport, !st.fastTimerSuspended {
                st.fastTimerSuspended = true
                st.fastTimer?.schedule(deadline: .distantFuture)
            }
        }
        let tlsMode = lookLower.isEmpty ? "sni=\(cfg.tcpSNI.isEmpty ? "auto" : cfg.tcpSNI)" : "look=tls(\(effectiveLookName))"
        let mode = UDPBlackholePolicy.normalizedMode(cfg.transport)
        let temporaryNote = (UDPBlackholePolicy.isUDPFirstMode(mode) && lookLower != "tls")
            ? " temporary escalation from UDP (deadUDP=\(prevDeadUDPs)/\(UDPBlackholePolicy.escalationThreshold), UDP recovery probe in \(Int(Self.udpRecoveryIntervalSeconds))s)"
            : ""
        logger.log("TCP/TLS connected session=\(link.id) mode=\(mode) rtt=\(rttMs)ms \(tlsMode) pq=\(link.isSecured ? "mlkem768" : "off")\(temporaryNote)")
    }

    private func handleStreamDisconnect(reason: String, sessionGeneration sessionGen: UInt64) {
        // A disconnect from a stream belonging to a superseded session
        // (hotSwitch already installed a new one) must not reconnect
        // over the new session.
        let sessionAge: Double? = stateLock.withLock { st in
            guard st.sessionGeneration.isCurrent(sessionGen, running: st.running),
                  case .stream(let s) = st.transport else { return nil }
            if let l = st.link {
                let (late, answers) = l.lateness()
                st.streamLate = late
                st.streamAnswers = answers
            }
            return s.sessionAgeSeconds
        }
        guard let sessionAge else {
            logger.log("TCP/TLS disconnected (\(reason)) ignored: stale session superseded by hotSwitch/stop")
            return
        }
        logger.log("TCP/TLS disconnected (\(reason))")
        // Match Go relay/stream.go supervise: reconnect immediately if session lived >= 200ms,
        // else wait 200ms before dialing to avoid hot-looping a rejecting server.
        let waitMs = sessionAge >= 0.200 ? 0 : 200
        triggerReconnect(reason: reason, settleMs: waitMs)
    }

    private func retireOldTransport(_ old: ActiveTransport) {
        switch old {
        case .none:
            break
        case .udp(let oldWire):
            ioQueue.asyncAfter(deadline: .now() + 2.0) {
                oldWire.close()
            }
        case .faketcp(let oldWire):
            ioQueue.asyncAfter(deadline: .now() + 2.0) {
                oldWire.close()
            }
        case .stream(let oldStream):
            oldStream.close()
        }
    }

    // MARK: - Inbound Packet Handling (Batched for High-Throughput & Minimal Lock/Syscall Overhead)

    private func handleInboundDatagramBatch(_ batch: [Data], isStream: Bool, sessionGeneration sessionGen: UInt64) {
        let (link, transport, running, calibrator, activeStream, endpoint) = stateLock.withLock {
            ($0.link, $0.transport, $0.running, $0.calibrator, $0.activeStream, $0.endpoint)
        }
        // Old-session batches must not decode on the new link or
        // pollute its stats (T2).
        guard running, let link, !batch.isEmpty, isCurrentSession(sessionGen) else { return }
        let batch = Array(batch.prefix(1024))

        let now: ContinuousClock.Instant = .now
        var anyDecoded = false
        var sawRealProgress = false
        var sawData = false
        var sawStreamAnswer = false
        var sawUDPKeepalive = false
        var sawStreamFrame = false
        var sawProbe = false
        var sawOtherPathAck = false
        var answerMask: UInt32 = 0
        var maxPath0AckNum: UInt64 = 0
        var streamBytesDown: UInt64 = 0
        var streamPackets: [(path: UInt8, data: Data)] = []
        var staleStreamTokens: [UInt32] = []
        var toDeliver: [Data] = []
        toDeliver.reserveCapacity(batch.count)
        var orderedPayloads: [(seq: UInt32, payload: Data)] = []
        if !isStream {
            orderedPayloads.reserveCapacity(batch.count)
        }

        for wire in batch {
            guard let (inboundPath, events) = try? link.decodeWithPath(wire) else {
                continue
            }
            anyDecoded = true

            for ev in events {
                switch ev {
                case .data(let payload, let seq, let ordered):
                    sawRealProgress = true
                    sawData = true
                    // `CapDatagramPacket`: a stream's datagram may arrive as a tunnel
                    // packet of its own. Demux it to the stream connection here;
                    // without this it fell through to `deliverDown`, whose IPv4
                    // filter silently dropped it (UDP-over-stream black hole).
                    // It bypasses the IP reorder buffer: datagram order relative
                    // to IP packets carries no meaning, and `deliverDatagram`
                    // buffers early datagrams ahead of the stream's OPEN.
                    switch Self.routeDatagramPacket(payload, activeToken: activeStream?.token) {
                    case .deliver(let streamID, let dgPayload):
                        if let activeStream, !activeStream.conn.isClosed {
                            activeStream.conn.deliverDatagram(streamID: streamID, payload: dgPayload)
                            streamBytesDown &+= UInt64(dgPayload.count)
                            sawStreamFrame = true
                        }
                    case .drop:
                        break
                    case .notDatagramPacket:
                        if !isStream && ordered {
                            orderedPayloads.append((seq: seq, payload: payload))
                        } else {
                            toDeliver.append(payload)
                        }
                    }

                case .stream(let token, let data):
                    if let active = activeStream, active.token == token, !active.conn.isClosed {
                        sawRealProgress = true
                        if active.conn.openStreamCount > 0 {
                            sawData = true
                        }
                        sawStreamFrame = true
                        streamBytesDown &+= UInt64(data.count)
                        streamPackets.append((path: inboundPath, data: data))
                    } else if !StreamConn.isFarewell(data) && !staleStreamTokens.contains(token) {
                        staleStreamTokens.append(token)
                    }

                case .fecCfg(let redundancy, let lossPPM):
                    // Note: server emits periodic FECCFG timers even when uplink is dead,
                    // so FECCFG alone does NOT count as bidirectional `sawRealProgress`.
                    link.setRedundancy(redundancy)
                    link.setEgressLoss(ppm: lossPPM)

                case .nack(let entries):
                    sawRealProgress = true
                    for w in link.answerNack(entries) {
                        sendWire(w, over: transport)
                    }

                case .probeReq(let gen, let specs):
                    sawRealProgress = true
                    for sp in specs {
                        for _ in 0..<Int(sp.count) {
                            if let w = link.encodeProbe(gen: gen, targetWire: Int(sp.size)) {
                                sendWire(w, over: transport)
                            }
                        }
                    }

                case .shapeCfg(let win, let maxWire):
                    sawRealProgress = true
                    let lookLower = stateLock.withLock { $0.config?.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? "" }
                    let clamped = (lookLower == "quic") ? min(maxWire, Self.lookQUICMaxWire) : maxWire
                    try? link.setWindow(win, maxWire: clamped)

                case .ack(let path, let num):
                    // Server explicitly acknowledged our uplink packet(s) -> uplink is alive.
                    sawRealProgress = true
                    if path == 0 {
                        if num > maxPath0AckNum {
                            maxPath0AckNum = num
                        }
                    } else {
                        sawOtherPathAck = true
                    }

                case .keepalive:
                    // Unsolicited 1/s server dead-path keepalives do NOT count as uplink progress,
                    // whereas a keepalive reply arriving right after our own keepalive probe
                    // (post-canary verification) confirms bidirectional liveness.
                    if !isStream {
                        sawUDPKeepalive = true
                    }

                case .keepOver(let anew):
                    // v313.05 KeepOver: server closed session gracefully (anew=true means 0.2s hot-reload).
                    // Trigger immediate reconnect while keeping StreamConn alive across session boundary.
                    let reason = anew ? "server hot-reload (KeepOver anew)" : "server graceful close (KeepOver)"
                    triggerReconnect(reason: reason, preferStream: false, settleMs: anew ? 150 : 0)

                case .map, .via, .have, .from:
                    break

                case .answer(let path):
                    if isStream {
                        sawStreamAnswer = true
                    } else if Int(path) < TsubasaCrypto.maxPaths {
                        answerMask |= (UInt32(1) << UInt32(path))
                    }

                case .reply(let replies):
                    for w in replies {
                        sendWire(w, over: transport)
                    }

                case .ports(let ports):
                    // `CapElsewhere`: ports the server listens on / has to spare,
                    // told later behind `FieldPorts`. Keep them for the next
                    // handshake retry, as Go `Client.learnPorts` does.
                    if let endpoint {
                        SiteChooser.shared.keepFieldPorts(
                            server: "\(endpoint.host):\(endpoint.port)",
                            ports: ports
                        )
                    }

                case .carry, .addrs, .place, .hops:
                    break

                case .probe(let gen, let size):
                    sawRealProgress = true
                    sawProbe = true
                    if gen == 0 {
                        // `Cap312`: the peer says some length no longer arrives
                        // here; wake the calibrator for one sweep (Go `cal.Look`).
                        calibrator?.look()
                    } else {
                        calibrator?.onProbe(gen: gen, size: size)
                    }
                }
            }
        }

        guard anyDecoded else { return }
        // `Cap312` passive `Lengths`: a wire length stopped arriving at the peer.
        // Wake the calibrator for one sweep to find the drop window (Go `tend`:
        // `l.Vanished()` -> `cal.Look()`); the PMTU side is handled in the link.
        if link.popVanishedLength() > 0 {
            calibrator?.look()
        }
        let progress = sawRealProgress
        let gotData = sawData
        let gotUDPKeepalive = sawUDPKeepalive
        let gotStreamFrame = sawStreamFrame
        let gotProbe = sawProbe
        let gotOtherPathAck = sawOtherPathAck
        let streamDownDelta = streamBytesDown
        let path0Ack = maxPath0AckNum
        let curLinkID = link.id
        let needsFastFlush = !isStream && (link.isDue || link.isAsking)
        let (wireToWake, canaryLog): (UDPMultiPath?, String?) = stateLock.withLock { st in
            st.lastRX = now
            var log: String? = nil
            if streamDownDelta > 0 {
                st.bytesDown &+= streamDownDelta
                st.udpSessionBytesDown &+= streamDownDelta
                if UDPBlackholePolicy.shouldResetDeadCount(sessionBytesDown: st.udpSessionBytesDown) {
                    st.udpCanaryVerified = true
                    st.consecutiveDeadUDPs = 0
                }
            }
            if st.udpCanaryLinkID == curLinkID && !st.udpCanaryVerified {
                if gotProbe || gotOtherPathAck || gotStreamFrame || (path0Ack > 0 && st.udpCanaryTargetNum > 0 && path0Ack >= st.udpCanaryTargetNum) {
                    st.udpCanaryVerified = true
                    // Deliberately do NOT clear the dead-session streak here:
                    // handshake/canary success with a blackholed data plane
                    // (down=0) is exactly the field failure. Only substantial
                    // downstream bytes clear it (see UDPBlackholePolicy).
                    log = "UDP canary verified session=\(curLinkID) sessionDown=\(st.udpSessionBytesDown)B deadUDP=\(st.consecutiveDeadUDPs)/\(UDPBlackholePolicy.escalationThreshold)"
                }
            }
            var echoProgress = false
            if gotUDPKeepalive,
               st.udpCanaryVerified,
               let probeAt = st.lastKeepaliveProbeAt,
               durationSeconds(now - probeAt) <= 2.5
            {
                st.lastKeepaliveProbeAt = nil
                echoProgress = true
            }
            if progress || echoProgress {
                st.lastProgressRX = now
                st.txUnansweredSince = nil
                st.allDeadSince = nil
            }
            if gotData {
                // A trickle of data does not clear the dead-session streak;
                // substantial downstream bytes do (handled above/deliverDown).
                st.lastDataActivity = now
                return (Self.wakeFastTimerLocked(&st, resumePortHop: true), log)
            }
            if needsFastFlush {
                // Wake fastTimer briefly (without resetting idle timer) so owed reports/answers flush
                // and fastTimer immediately returns to 0 Hz sleep.
                _ = Self.wakeFastTimerLocked(&st, resumePortHop: false)
            }
            return (nil, log)
        }
        if let canaryLog {
            logger.log(canaryLog)
        }
        wireToWake?.setIdle(false)

        if let active = activeStream, !streamPackets.isEmpty {
            active.conn.receiveBatch(streamPackets)
        }

        if !staleStreamTokens.isEmpty && transport.isDatagram {
            let candidates = staleStreamTokens
            let tokensToTell = stateLock.withLock { st -> [UInt32] in
                guard st.running else { return [] }
                var out: [UInt32] = []
                for tok in candidates {
                    if let last = st.staleStreamFarewellAt[tok], durationSeconds(now - last) < 0.25 {
                        continue
                    }
                    if st.staleStreamFarewellAt.count >= 16 && st.staleStreamFarewellAt[tok] == nil {
                        if let oldestKey = st.staleStreamFarewellAt.min(by: { $0.value < $1.value })?.key {
                            st.staleStreamFarewellAt.removeValue(forKey: oldestKey)
                        }
                    }
                    st.staleStreamFarewellAt[tok] = now
                    out.append(tok)
                }
                return out
            }
            for tok in tokensToTell {
                sendStreamFarewell(token: tok, link: link, transport: transport, copies: 1)
            }
        }

        // Answer EventAnswer immediately:
        // - UDP: flush tellOn(path) right after streamPackets (piggybacking already clears owed if a stream packet went out).
        // - TCP/TLS: wake streamPulse asynchronously on controlQueue (NEVER write synchronously inside readLoop!).
        if isStream, case .stream(let s) = transport {
            s.heard(events: sawStreamAnswer ? [.answer(path: 0)] : [])
        } else if !isStream && answerMask != 0 && transport.isDatagram {
            var mask = answerMask
            while mask != 0 {
                let p = UInt8(mask.trailingZeroBitCount)
                mask &= mask &- 1
                if let w = link.tellOn(path: p) {
                    sendWire(w, over: transport)
                }
            }
        }

        if !orderedPayloads.isEmpty {
            let finalOrdered = orderedPayloads
            let ready: [Data] = reorderLock.withLock { rb in
                guard let rb else { return finalOrdered.map(\.payload) }
                var list: [Data] = []
                list.reserveCapacity(finalOrdered.count)
                for item in finalOrdered {
                    list.append(contentsOf: rb.push(seq: item.seq, payload: item.payload, now: now))
                }
                list.append(contentsOf: rb.flush(now: now))
                return list
            }
            toDeliver.append(contentsOf: ready)
        }

        if !toDeliver.isEmpty, isCurrentSession(sessionGen) {
            deliverDown(toDeliver)
        }
    }

    private func deliverDown(_ packets: [Data]) {
        guard stateLock.withLock({ $0.running }) else { return }
        var valid: [Data] = []
        valid.reserveCapacity(packets.count)
        var bytes: UInt64 = 0
        for p in packets {
            guard !p.isEmpty, p.count <= 4096, (p[p.startIndex] >> 4) == 4 else { continue }
            valid.append(p)
            bytes &+= UInt64(p.count)
        }
        guard !valid.isEmpty else { return }
        let downDelta = bytes
        stateLock.withLock { st in
            st.bytesDown &+= downDelta
            st.udpSessionBytesDown &+= downDelta
            if UDPBlackholePolicy.shouldResetDeadCount(sessionBytesDown: st.udpSessionBytesDown) {
                st.udpCanaryVerified = true
                st.consecutiveDeadUDPs = 0
            }
        }
        if let cb = deliverLock.withLock({ $0.callback }) {
            cb(valid)
        }
    }

    /// Delivers synthetic TCP segments from `LocalTCPBridge` to TUN without double-counting `bytesDown`
    /// (stream payload bytes are already tallied on inbound `.stream` frames).
    private func deliverFromBridge(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        if let cb = deliverLock.withLock({ $0.callback }) {
            cb(packets)
        }
    }

    private func sendWire(_ wire: Data, over transport: ActiveTransport) {
        _ = sendWireBool(wire, over: transport)
    }

    @discardableResult
    private func sendWireBool(_ wire: Data, over transport: ActiveTransport) -> Bool {
        switch transport {
        case .udp(let w):
            return w.send(wire)
        case .faketcp(let w):
            return w.send(wire)
        case .stream(let s):
            return s.send(wire, priority: false)
        case .none:
            return false
        }
    }

    // MARK: - Adaptive 2-Gear Protocol Timers (Active 8ms / Idle 0 Hz)

    /// Re-arms `fastTimer` under `stateLock` so disarm (`.distantFuture`) and re-arm are strictly ordered.
    /// Returns the `UDPMultiPath` transport if port-hopping should also be resumed outside the lock.
    private static func wakeFastTimerLocked(_ st: inout CoreState, resumePortHop: Bool) -> UDPMultiPath? {
        guard st.running && !st.sleeping else { return nil }
        guard st.transport.isDatagram else { return nil }
        // Re-arm suspended CapBack mayRest keepalive timer when real traffic resumes.
        if st.keepaliveTimerSuspended, st.keepaliveSec > 0, let kaTimer = st.keepaliveTimer {
            st.keepaliveTimerSuspended = false
            let nextMs = nextJitteredKeepaliveMs(baseSeconds: st.keepaliveSec)
            kaTimer.schedule(deadline: .now() + .milliseconds(nextMs), leeway: .seconds(2))
        }
        guard st.fastTimerSuspended else { return nil }
        st.fastTimerSuspended = false
        st.lastFailoverTickAt = .now
        st.lastFecAdaptTickAt = .now
        st.lastPathsLogAt = .now
        // One-shot: the tick re-arms itself at the aggregated deadline.
        st.fastTimer?.schedule(deadline: .now() + .milliseconds(Self.fastTickMs), leeway: .milliseconds(1))
        if resumePortHop, case .udp(let wire) = st.transport {
            return wire
        }
        return nil
    }

    private func isActiveForPeriodicWork() -> Bool {
        let now: ContinuousClock.Instant = .now
        return stateLock.withLock { st in
            st.running && !st.sleeping && !st.fastTimerSuspended && durationSeconds(now - st.lastDataActivity) < 30.0
        }
    }

    private static func nextJitteredKeepaliveMs(baseSeconds: Double) -> Int {
        let factor = Double.random(in: (1.0 - keepaliveJitterSpread)...(1.0 + keepaliveJitterSpread))
        return SafeNumeric.int(baseSeconds * factor * 1000.0,
                               min: 1000, max: 3_600_000, fallback: 15_000)
    }

    private func installTimers() {
        let (cfg, keepaliveSec) = stateLock.withLock { ($0.config, $0.keepaliveSec) }
        guard cfg != nil else { return }

        // 1. Consolidated adaptive fast timer:
        //    - Active gear: one-shot chain re-armed per tick at the aggregated
        //      next deadline clamped to [1ms, 8ms] (FEC flush, HARQ NACK,
        //      reorder hold, path probes, ACKs, FEC adapt, failover).
        //    - Idle gear: disarmed to `.distantFuture` (0 Hz CPU wakeups) once data is quiet >= 5.5s & queues are drained.
        let fast = DispatchSource.makeTimerSource(queue: controlQueue)
        fast.schedule(deadline: .now() + .milliseconds(Self.fastTickMs), leeway: .milliseconds(1))
        fast.setEventHandler { [weak self] in
            self?.onConsolidatedFastTick()
        }

        // 2. Coarse jittered keepalive timer (±30% random spread per beat, 2s coalescing leeway).
        let ka: DispatchSourceTimer? = keepaliveSec > 0 ? {
            let t = DispatchSource.makeTimerSource(queue: controlQueue)
            let ms = Self.nextJitteredKeepaliveMs(baseSeconds: keepaliveSec)
            t.schedule(deadline: .now() + .milliseconds(ms), leeway: .seconds(2))
            t.setEventHandler { [weak self] in
                self?.onKeepaliveTick()
            }
            return t
        }() : nil

        let (installed, oldFast, oldKA) = stateLock.withLock { st -> (Bool, DispatchSourceTimer?, DispatchSourceTimer?) in
            guard st.running && !st.sleeping else { return (false, nil, nil) }
            let pf = st.fastTimer
            let pk = st.keepaliveTimer
            st.fastTimer = fast
            st.fastTimerSuspended = false
            st.keepaliveTimer = ka
            st.lastFailoverTickAt = .now
            st.lastFecAdaptTickAt = .now
            st.lastPathsLogAt = .now
            return (true, pf, pk)
        }
        oldFast?.cancel()
        oldKA?.cancel()
        if installed {
            fast.resume()
            ka?.resume()
        } else {
            fast.cancel()
            ka?.cancel()
        }
    }

    /// Re-arms the one-shot fast timer after a tick at the aggregated
    /// next deadline (link subsystems + reorder hold), clamped to
    /// `[1ms, fastTickMs]`. No-op once idle-disarmed, stopped, sleeping,
    /// on a stream transport, or when the tick's link was superseded —
    /// those paths own the timer state. The deadline is computed outside
    /// `stateLock` (it takes link locks); only the schedule is inside.
    private func rearmFastTimer(link: TsubasaLink) {
        let now: ContinuousClock.Instant = .now
        let reorderDeadline = reorderLock.withLock { $0?.nextDeadline }
        let deadline = DeadlineAlarm.earliest([link.nextDeadline(now: now), reorderDeadline])
        let delayMs = DeadlineAlarm.wakeDelayMs(now: now, deadline: deadline, capMs: Self.fastTickMs)
        stateLock.withLock { st in
            guard st.running && !st.sleeping && !st.fastTimerSuspended,
                  st.transport.isDatagram, st.link === link else { return }
            // Pulled-in wakes get tight leeway so a 2ms tail deadline is
            // not blurred by the 1ms coalescing the cap tick tolerates.
            let leeway: DispatchTimeInterval = delayMs < Self.fastTickMs ? .microseconds(250) : .milliseconds(1)
            st.fastTimer?.schedule(deadline: .now() + .milliseconds(delayMs), leeway: leeway)
        }
    }

    private func onConsolidatedFastTick() {
        let now: ContinuousClock.Instant = .now
        // Coarse periodic gates are wall-clock (the deadline alarm makes
        // the tick interval variable); stamp them when they fire.
        let snap = stateLock.withLock { st -> (TsubasaLink?, ActiveTransport, TunnelConfig?, UInt32, Bool, Bool, Bool, ContinuousClock.Instant, ContinuousClock.Instant) in
            func due(_ last: inout ContinuousClock.Instant?, _ interval: Double) -> Bool {
                if let prev = last, durationSeconds(now - prev) < interval { return false }
                last = now
                return true
            }
            let failoverDue = due(&st.lastFailoverTickAt, 1.0)
            let fecAdaptDue = due(&st.lastFecAdaptTickAt, 2.0)
            let pathsLogDue = due(&st.lastPathsLogAt, 10.0)
            return (st.link, st.transport, st.config, st.announcedHARQLinkID, failoverDue, fecAdaptDue, pathsLogDue, st.lastDataActivity, st.lastHS)
        }
        let (link, transport, cfg, announcedID, failoverDue, fecAdaptDue, pathsLogDue, lastData, lastHS) = snap
        guard let link, let cfg, transport.isDatagram else {
            stateLock.withLock { st in
                if !st.fastTimerSuspended {
                    st.fastTimerSuspended = true
                    st.fastTimer?.schedule(deadline: .distantFuture)
                }
            }
            return
        }

        // 1. FEC flush + initial HARQ announce + HARQ NACK scan
        if cfg.fecEnabled {
            for w in link.flush() {
                sendWire(w, over: transport)
            }
            if cfg.fecHARQ && !link.isAlongFEC && announcedID != link.id {
                if let w = link.encodeFecKeep(least: cfg.fecMin, wide: false) {
                    sendWire(w, over: transport)
                }
                stateLock.withLock { $0.announcedHARQLinkID = link.id }
            }
            for w in link.nackScan() {
                sendWire(w, over: transport)
            }
        }

        // 2. Reorder buffer hold-window flush (40ms hold)
        let (flushed, reorderPending): ([Data], Int) = reorderLock.withLock { rb in
            guard let rb else { return ([], 0) }
            let out = rb.flush(now: now)
            return (out, rb.pendingCount)
        }
        if !flushed.isEmpty {
            deliverDown(flushed)
        }

        // 3. Multi-path probes (active/initial only; idle & dead probes suppressed when !busy)
        for w in link.pathProbes() {
            sendWire(w, over: transport)
        }

        // 3b. `CapProbed` PMTU probe bursts queued by length signals / re-probe
        // timers. Without draining, `pendingProbes` accumulated forever, the
        // ceiling stayed at half wire size, and `hasPendingFastWork()` pinned
        // this timer at full rate.
        for probe in link.reachProbes() {
            sendWire(probe.wire, over: transport)
        }

        // 4. Wire v2 trailing TLV reports & declaration retries (emits strictly when due)
        let dataAge = durationSeconds(now - lastData)
        let hsAge = durationSeconds(now - lastHS)
        if link.isDue {
            for w in link.tell() {
                sendWire(w, over: transport)
            }
        }

        // 5. Failover watchdog every ~1.0s (wall-clock gate)
        if failoverDue {
            onFailoverTick()
        }

        // 6. Adaptive FEC feedback + faketcp-auto AutoWire step every ~2.0s (wall-clock gate)
        if fecAdaptDue {
            if cfg.fecEnabled {
                onFECAdaptTick(link: link, transport: transport, cfg: cfg, dataAge: dataAge, lastData: lastData)
            }
            onAutoWireTick(link: link)
        }

        // 7. Log path summary every ~10s (wall-clock gate) when changed
        if link.isMultipath && pathsLogDue {
            let paths = link.pathsSnapshot()
            let desc = paths.map { p -> String in
                let star = p.active ? "*" : ""
                if p.dead { return "\(p.id)\(star) dead" }
                if let loss = p.loss {
                    return String(format: "%d%@ %.1f%% %dms", p.id, star, loss * 100.0, p.rttMs)
                }
                return "\(p.id)\(star) measuring"
            }.joined(separator: " | ")
            let changed = stateLock.withLock { st -> Bool in
                if st.lastPathsDesc == desc { return false }
                st.lastPathsDesc = desc
                return true
            }
            if changed {
                logger.log("paths: \(desc)")
            }
            // Dead-path revival + sole-alive hop deferral (2026-12-31
            // speedtest interruption): a path that hopped onto a
            // carrier-filtered port stayed dead for minutes while the
            // routine 120s round-robin then hopped the only alive
            // path mid-burst, collapsing the download.
            if case .udp(let wire) = transport {
                let alive = paths.filter { !$0.dead }
                wire.setHopDeferral(
                    pathIdx: alive.count == 1 ? Int(alive[0].id) : nil,
                    busy: dataAge < 2.0
                )
                for p in paths where p.dead {
                    wire.hopPathNow(Int(p.id))
                }
            }
        }

        // 8. Auto-shift to 0 Hz IDLE gear once traffic has been quiet >= 5.5s and all queues are drained.
        if dataAge >= Self.idleQuietSeconds
            && hsAge >= Self.idleQuietSeconds
            && reorderPending == 0
            && !link.hasPendingFastWork()
            && (!cfg.fecEnabled || !cfg.fecHARQ || announcedID == link.id)
        {
            let (idleWire, idleStream, idleBridge): (UDPMultiPath?, StreamConn?, LocalTCPBridge?) = stateLock.withLock { st in
                guard st.running && !st.sleeping && !st.fastTimerSuspended else { return (nil, nil, nil) }
                let checkNow: ContinuousClock.Instant = .now
                let freshAge = durationSeconds(checkNow - st.lastDataActivity)
                guard freshAge >= Self.idleQuietSeconds else { return (nil, nil, nil) }
                if st.txUnansweredSince != nil, let tx = st.lastTX, durationSeconds(checkNow - tx) < 10.0 {
                    return (nil, nil, nil)
                }
                st.txUnansweredSince = nil
                st.fastTimerSuspended = true
                st.fastTimer?.schedule(deadline: .distantFuture)
                let w: UDPMultiPath?
                if case .udp(let udp) = st.transport {
                    w = udp
                    let openStreams = st.activeStream?.conn.openStreamCount ?? 0
                    if udp.isCapBackActive && link.hasCapability(TsubasaCrypto.capStream) && openStreams == 0 {
                        st.keepaliveTimerSuspended = true
                        st.keepaliveTimer?.schedule(deadline: .distantFuture)
                    }
                } else {
                    w = nil
                }
                return (w, st.activeStream?.conn, st.tcpBridge)
            }
            idleWire?.setIdle(true)
            link.rest(now: now)
            if let sc = idleStream, sc.openStreamCount == 0 {
                sc.rest(now: now)
            }
            idleStream?.trimMemory(aggressive: false)
            idleBridge?.trimIdleMemory(aggressive: false)
        }

        // 9. Deadline alarm: re-arm the one-shot at the next aggregated
        // deadline (clamped to the 8ms cap). No-op if step 8 just
        // idle-disarmed the timer.
        rearmFastTimer(link: link)
    }

    private func onAutoWireTick(link: TsubasaLink) {
        let act: AutoWireStateMachine.Action = stateLock.withLock { st in
            guard st.running, !st.sleeping, !st.reconnecting, let aw = st.autoWire else { return .none }
            let totalBytes = st.bytesUp &+ st.bytesDown
            let rtt = link.minRTTSeconds() > 0 ? link.minRTTSeconds() : link.lastRTTSeconds()
            let lossy = link.inboundLoss() >= 0.02
            let silent = link.isSilent
            let input = AutoWireStateMachine.Input(
                bytes: totalBytes,
                rttSeconds: rtt,
                lossy: lossy,
                silent: silent,
                probeUp: st.autoWireProbeUp
            )
            let a = aw.step(input)
            if a == .startProbe {
                st.autoWireProbeUp = true // root backend available; dial attempt verifies connectivity directly
            } else if a == .stopProbe {
                st.autoWireProbeUp = false
            }
            return a
        }
        switch act {
        case .toFakeTCP:
            logger.log("faketcp-auto: AutoWire switching to Fake-TCP")
            triggerReconnect(reason: "faketcp-auto switch to Fake-TCP", preferStream: false, preferFakeTCP: true)
        case .toUDP:
            logger.log("faketcp-auto: AutoWire returning to UDP")
            triggerReconnect(reason: "faketcp-auto return to UDP", preferStream: false, preferFakeTCP: false)
        case .none, .startProbe, .stopProbe:
            break
        }
    }

    private func onFECAdaptTick(
        link: TsubasaLink,
        transport: ActiveTransport,
        cfg: TunnelConfig,
        dataAge: Double,
        lastData: ContinuousClock.Instant
    ) {
        if link.isAlongFEC {
            // CapAlong streaming FEC sizes repairs from arrival reports
            // (official relay asker returns nil when Along); generation
            // asks (incl. FecCfgRest) must not be sent in this mode.
            let line: String? = stateLock.withLock { st in
                st.fecAdaptRounds += 1
                if st.fecAdaptRounds < 10 { return nil }
                st.fecAdaptRounds = 0
                let rep = link.repairStats()
                let harq = link.harqStats()
                let diag = st.activeStream?.conn.stats.diag ?? ""
                return String(format: "fec: along streaming | egress sources %llu repairs %llu | harq: %llu nacks, %llu ans-in, %llu ans-out | stream: %@", rep.sources, rep.repairs, harq.nacksSent, harq.answersIn, rep.answered, diag)
            }
            if let line { logger.log(line) }
            return
        }
        link.setFECLateGrace(rttSeconds: link.slowestRTT())
        link.setHARQDeadline(rttSeconds: link.slowestRTT())
        let (loss, symbols) = link.inboundLossSample()
        let peerK = Int(link.peerGenerationSize() + 0.5)
        let k = peerK >= 1 ? min(peerK, FECConstants.maxGenK) : cfg.fecGen
        let rawR: Int
        if symbols < 8 {
            rawR = cfg.fecMin
        } else if symbols < 32 {
            rawR = FECMath.repairsFor(p: loss, k: k, target: cfg.fecTarget, minR: cfg.fecMin, maxR: min(2, cfg.fecMaxR))
        } else {
            let p = FECMath.wilsonUpper(p: loss, n: symbols, z: 1.645)
            rawR = FECMath.repairsFor(p: p, k: k, target: cfg.fecTarget, minR: cfg.fecMin, maxR: cfg.fecMaxR)
        }
        let r = FECMath.cappedAsk(r: rawR, k: k, loss: loss, symbols: symbols, floorR: cfg.fecMin)

        let shouldSend: Bool = stateLock.withLock { st in
            if dataAge >= 5.0 && st.fecLastR == r && st.lastFecAdaptData == lastData {
                return false
            }
            st.lastFecAdaptData = lastData
            return true
        }
        guard shouldSend else { return }

        if symbols >= 64 && loss == 0 {
            if let w = link.encodeFecRest(redundancy: 0) {
                sendWire(w, over: transport)
            }
        } else {
            if let w = link.encodeFecCfg(redundancy: r, lossPPM: SafeNumeric.int(SafeNumeric.ratio(loss) * 1_000_000.0, min: 0, max: 1_000_000)) {
                sendWire(w, over: transport)
            }
        }

        // Log when requested redundancy changes or every 10th round (~20s)
        let logLine: String? = stateLock.withLock { st in
            st.fecAdaptRounds += 1
            if r == st.fecLastR && st.fecAdaptRounds < 10 {
                return nil
            }
            st.fecLastR = r
            st.fecAdaptRounds = 0
            if st.fecLogLinkID != link.id {
                st.fecLogLinkID = link.id
                st.fecLogGens = 0
                st.fecLogSources = 0
                st.fecLogRepairs = 0
            }
            let rep = link.repairStats()
            let ds = rep.sources &- st.fecLogSources
            let dr = rep.repairs &- st.fecLogRepairs
            st.fecLogGens = rep.gens
            st.fecLogSources = rep.sources
            st.fecLogRepairs = rep.repairs
            let overhead = ds > 0 ? (100.0 * Double(dr) / Double(ds)) : 0.0
            let harq = link.harqStats()
            let diag = st.activeStream?.conn.stats.diag ?? ""
            return String(
                format: "fec: inbound %.2f%% (%d syms, ~%d/gen) -> ask %d/gen | egress overhead %.1f%% (peer asks %d) | harq: %llu nacks, %llu ans-in, %llu ans-out | stream: %@",
                loss * 100.0, symbols, k, r, overhead, rep.redundancy, harq.nacksSent, harq.answersIn, rep.answered, diag
            )
        }
        if let logLine {
            logger.log(logLine)
        }
    }

    private func onKeepaliveTick() {
        let now: ContinuousClock.Instant = .now
        enum KeepaliveAction {
            case none
            case sendDatagramKeepalive(TsubasaLink, ActiveTransport)
            case probeUDPRecovery(endpoint: ServerEndpoint, serverPorts: [UInt16], psk: Data, shaper: (any WireShaper)?, look: String, lookName: String, hello: String, hopRange: (UInt16, UInt16)?, pathGen: UInt64, sessionGen: UInt64)
        }

        let action: KeepaliveAction = stateLock.withLock { st in
            guard st.running && !st.sleeping else { return .none }
            // Check CapBack 0-stream mayRest BEFORE rescheduling keepaliveTimer so idle timer truly parks at 0 Hz.
            if case .udp(let wire) = st.transport,
               let link = st.link,
               wire.isCapBackActive && link.hasCapability(TsubasaCrypto.capStream) {
                let openStreams = st.activeStream?.conn.openStreamCount ?? 0
                if openStreams == 0 {
                    st.keepaliveTimerSuspended = true
                    st.keepaliveTimer?.schedule(deadline: .distantFuture)
                    return .none
                }
            }
            if st.keepaliveSec > 0, let kaTimer = st.keepaliveTimer {
                let targetSec = st.keepaliveSec * Double.random(
                    in: (1.0 - Self.keepaliveJitterSpread)...(1.0 + Self.keepaliveJitterSpread)
                )
                let quietAge = durationSeconds(now - st.lastDataActivity)
                let minQuiet = st.keepaliveSec * (1.0 - Self.keepaliveJitterSpread)
                if quietAge < minQuiet {
                    let remMs = SafeNumeric.int((targetSec - quietAge) * 1000.0, min: 1000, max: 3_600_000, fallback: 1000)
                    kaTimer.schedule(deadline: .now() + .milliseconds(remMs), leeway: .seconds(2))
                } else {
                    let nextMs = SafeNumeric.int(targetSec * 1000.0, min: 1000, max: 3_600_000, fallback: 1000)
                    kaTimer.schedule(deadline: .now() + .milliseconds(nextMs), leeway: .seconds(2))
                }
            }
            switch st.transport {
            case .udp, .faketcp:
                guard let link = st.link else { return .none }
                if st.keepaliveSec > 0 && durationSeconds(now - st.lastDataActivity) < st.keepaliveSec * (1.0 - Self.keepaliveJitterSpread) {
                    return .none
                }
                st.lastKeepaliveProbeAt = now
                // A NAT keepalive is a single datagram. Do not wake the 25 ms fast timer
                // for it: that turned every 25 s background keepalive into 5.5 s of fast-timer wakeups
                // polling. If the peer owes a report/answer, the receive path wakes the
                // timer briefly to flush it and then parks again.
                return .sendDatagramKeepalive(link, st.transport)

            case .stream:
                // Recovery probing covers every UDP-first mode so a node
                // temporarily escalated from `transport=udp` returns to UDP
                // once the path works again instead of staying on TCP/TLS.
                guard let cfg = st.config, UDPBlackholePolicy.shouldProbeUDPRecovery(mode: cfg.transport),
                      cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != "tls",
                      !st.reconnecting, !st.udpRecoveryProbing,
                      let ep = st.endpoint, let psk = st.psk else {
                    return .none
                }
                guard durationSeconds(now - st.lastDataActivity) < Self.udpRecoveryActiveWindowSeconds else {
                    return .none
                }
                guard durationSeconds(now - st.lastUDPProbeAt) >= Self.udpRecoveryIntervalSeconds else {
                    return .none
                }
                st.udpRecoveryProbing = true
                st.lastUDPProbeAt = now
                let lookName = cfg.lookName.isEmpty ? cfg.tcpSNI : cfg.lookName
                return .probeUDPRecovery(
                    endpoint: ep,
                    serverPorts: cfg.serverPorts,
                    psk: psk,
                    shaper: st.shaper,
                    look: cfg.look,
                    lookName: lookName,
                    hello: cfg.hello,
                    hopRange: st.hopRange,
                    pathGen: st.pathGeneration,
                    sessionGen: st.sessionGeneration.value
                )

            case .none:
                return .none
            }
        }

        switch action {
        case .none:
            break
        case .sendDatagramKeepalive(let link, let transport):
            sendWire(link.keepalive(), over: transport)
        case .probeUDPRecovery(let endpoint, let serverPorts, let psk, let shaper, let look, let lookName, let hello, let hopRange, let pathGen, let sessionGen):
            reconnectQueue.async { [weak self] in
                guard let self else { return }
                let stillEligible: @Sendable () -> Bool = { [weak self] in
                    guard let self else { return false }
                    return self.stateLock.withLock { st in
                        guard st.sessionGeneration.isCurrent(sessionGen, running: st.running),
                              !st.sleeping && !st.reconnecting else { return false }
                        guard case .stream = st.transport else { return false }
                        return st.pathGeneration == pathGen
                    }
                }
                defer {
                    self.stateLock.withLock { st in
                        if st.sessionGeneration.owns(sessionGen) {
                            st.udpRecoveryProbing = false
                        }
                    }
                }
                guard stillEligible() else { return }
                let ok = UDPMultiPath.probeUDPConnectivity(
                    endpoint: endpoint,
                    serverPorts: serverPorts,
                    psk: psk,
                    shaper: shaper,
                    look: look,
                    lookName: lookName,
                    hello: hello,
                    hopRange: hopRange,
                    timeoutSeconds: 3.5,
                    isCancelled: { !stillEligible() }
                )
                if ok && stillEligible() {
                    self.logger.log("UDP recovery probe succeeded (post-handshake probe acked) -> switching back from TCP/TLS to UDP+BBR")
                    self.triggerReconnect(reason: "UDP recovery from TCP/TLS", preferStream: false)
                } else if stillEligible() {
                    self.logger.log("UDP recovery probe failed -> staying on TCP/TLS, will re-probe")
                }
            }
        }
    }

    /// Logs the adaptive-path recommendation/reduction for one blackhole
    /// event. The reduction itself is already recorded in state and takes
    /// effect on the next UDP establishment (fresh-port retry, TCP/TLS
    /// fallback failure, or UDP recovery return).
    private func logAdaptiveBlackhole(
        _ decision: AdaptivePathPolicy.BlackholeDecision,
        configuredPaths: Int
    ) {
        if decision.reduced {
            logger.log("adaptive paths: \(decision.frequentCount) UDP blackholes in \(Int(AdaptivePathPolicy.frequentWindowSeconds))s -> recommending fewer paths, auto-reducing \(decision.previousPaths) -> \(decision.effectivePaths) (configured \(configuredPaths)); will step back up after a sustained healthy session")
        } else if decision.recommendFewerPaths && decision.effectivePaths < configuredPaths {
            logger.log("adaptive paths: \(decision.frequentCount) UDP blackholes in \(Int(AdaptivePathPolicy.frequentWindowSeconds))s -> staying at \(decision.effectivePaths) of \(configuredPaths) configured paths")
        } else if decision.frequentCount == 1 && configuredPaths > 2 {
            logger.log("adaptive paths: first UDP blackhole in window, keeping \(decision.effectivePaths) paths (frequent blackholes will auto-reduce toward 2, then 1)")
        }
    }

    /// Steps paths back up after a sustained healthy reduced session.
    /// Returns true when a make-before-break reconnect was triggered to
    /// apply the higher count, so the failover tick can skip this round.
    private func checkAdaptivePathRecovery() -> Bool {
        let decision: AdaptivePathPolicy.RaiseDecision? = stateLock.withLock { st in
            guard st.running && !st.sleeping && !st.reconnecting else { return nil }
            guard case .udp = st.transport, st.link != nil else { return nil }
            guard st.adaptivePaths.effectivePaths < st.adaptivePaths.configuredPaths else { return nil }
            let raised = AdaptivePathPolicy.recordHealthySession(
                state: &st.adaptivePaths,
                now: Date().timeIntervalSince1970,
                sessionAgeSeconds: durationSeconds(ContinuousClock.Instant.now - st.lastHS),
                sessionBytesDown: st.udpSessionBytesDown,
                canaryVerified: st.udpCanaryVerified
            )
            return raised.raised ? raised : nil
        }
        guard let decision else { return false }
        logger.log("adaptive paths: sustained healthy session -> stepping paths back up \(decision.previousPaths) -> \(decision.effectivePaths), make-before-break reconnect to apply")
        triggerReconnect(reason: "adaptive paths recovery raise", preferStream: false)
        return true
    }

    private func onFailoverTick() {
        if checkAdaptivePathRecovery() { return }
        // FakeTCP failover (T5): same silence evidence as UDP,
        // previously only the UDP branch was checked.
        let fakeTCPDead: Bool = stateLock.withLock { st in
            guard st.running && !st.sleeping && !st.reconnecting,
                  case .faketcp = st.transport,
                  let since = st.txUnansweredSince,
                  let tx = st.lastTX, durationSeconds(ContinuousClock.Instant.now - tx) < 5.0
            else { return false }
            return durationSeconds(ContinuousClock.Instant.now - since) > 8.0
        }
        if fakeTCPDead {
            logger.log("FakeTCP uplink silent >8s -> reconnecting via UDP/TCP")
            triggerReconnect(reason: "FakeTCP blackholed", preferStream: false, settleMs: 250)
            return
        }
        let now: ContinuousClock.Instant = .now
        let (action, halfTimeoutKeepalive): ((reason: String, escalateStream: Bool, deadCount: Int, sessionDown: UInt64, sessionAge: Double, mode: String, adaptive: AdaptivePathPolicy.BlackholeDecision, configuredPaths: Int)?, (TsubasaLink, UDPMultiPath)?) = stateLock.withLock { st in
            guard st.running && !st.sleeping && !st.reconnecting else { return (nil, nil) }
            guard case .udp(let wire) = st.transport, let link = st.link, let cfg = st.config else { return (nil, nil) }
            guard let tx = st.lastTX else { return (nil, nil) }

            let txAge = durationSeconds(now - tx)
            guard txAge < 5.0 else {
                // Sparse traffic does not erase blackhole evidence
                // unless progress was actually recent (T5).
                if durationSeconds(now - st.lastProgressRX) < 10.0 {
                    st.allDeadSince = nil
                    st.txUnansweredSince = nil
                }
                return (nil, nil)
            }

            // Condition 1: no real bidirectional progress (data/ACK/probe/NACK/keepalive-echo) while actively sending.
            // Measure strictly from `txUnansweredSince` (not wall-clock `lastProgressRX`) so waking from
            // idle >5.5s never misclassifies idle silence as a dead uplink before the first RTT returns.
            let hsAge = durationSeconds(now - st.lastHS)
            let isStartupWindow = hsAge < 25.0 && st.udpSessionBytesDown < 16384
            let silentLimit = isStartupWindow ? 6.0 : 8.0
            let deadLimit = isStartupWindow ? 3.5 : 4.0

            var triggerReason: String?
            var probeToSend: (TsubasaLink, UDPMultiPath)? = nil
            if let unansweredSince = st.txUnansweredSince {
                let unansweredSec = durationSeconds(now - unansweredSince)
                if unansweredSec >= silentLimit * 0.45 && st.udpCanaryVerified && st.lastKeepaliveProbeAt == nil {
                    st.lastKeepaliveProbeAt = now
                    probeToSend = (link, wire)
                }
                if unansweredSec > silentLimit {
                    triggerReason = String(format: "UDP uplink silent %.1fs (ignoring keepalives)", unansweredSec)
                }
            }

            // Condition 2: all multi-path tracks reported dead continuously while actively sending.
            if link.isMultipath && link.allPathsDead() {
                if st.allDeadSince == nil {
                    st.allDeadSince = now
                }
                if let since = st.allDeadSince, durationSeconds(now - since) >= deadLimit, triggerReason == nil {
                    triggerReason = String(format: "all UDP tracks dead >= %.1fs", deadLimit)
                }
            } else {
                st.allDeadSince = nil
            }

            guard let reason = triggerReason else { return (nil, probeToSend) }

            // Count this dead session regardless of configured transport.
            // A healthy long-lived/substantial-traffic session dying is a
            // first strike; a fresh zero-progress session extends the streak
            // (previously `hsAge > 30` reset the streak and `auto`-only
            // escalation meant `transport=udp` retried UDP forever).
            let mode = UDPBlackholePolicy.normalizedMode(cfg.transport)
            st.consecutiveDeadUDPs = UDPBlackholePolicy.recordDeadSession(
                previousCount: st.consecutiveDeadUDPs,
                sessionAgeSeconds: hsAge,
                sessionBytesDown: st.udpSessionBytesDown,
                canaryVerified: st.udpCanaryVerified
            )
            st.allDeadSince = nil
            st.txUnansweredSince = nil

            let escalate = UDPBlackholePolicy.shouldEscalateToStream(
                mode: mode, consecutiveDeadUDPs: st.consecutiveDeadUDPs,
                lastStreamEscalationFailureAgeSeconds: st.lastStreamEscalationFailureAt.map {
                    durationSeconds(now - $0)
                }
            )
            // Only zero-progress deaths are blackhole evidence for path
            // reduction; a substantial-traffic session dying (handoff,
            // NAT rebinding) must not shrink paths by itself.
            let adaptive: AdaptivePathPolicy.BlackholeDecision
            if st.udpSessionBytesDown < UDPBlackholePolicy.substantialProgressBytes {
                adaptive = AdaptivePathPolicy.recordBlackhole(
                    state: &st.adaptivePaths, now: Date().timeIntervalSince1970
                )
            } else {
                adaptive = AdaptivePathPolicy.BlackholeDecision(
                    frequentCount: st.adaptivePaths.blackholeEvents.count,
                    previousPaths: st.adaptivePaths.effectivePaths,
                    effectivePaths: st.adaptivePaths.effectivePaths
                )
            }
            return ((reason, escalate, st.consecutiveDeadUDPs, st.udpSessionBytesDown, hsAge, mode, adaptive, st.adaptivePaths.configuredPaths), nil)
        }

        if let (link, wire) = halfTimeoutKeepalive, action == nil {
            wire.send(link.keepalive())
        }
        if let action {
            logAdaptiveBlackhole(action.adaptive, configuredPaths: action.configuredPaths)
            let detail = String(
                format: "sessionAge=%.0fs sessionDown=%lluB deadUDP=%d/%d mode=%@",
                action.sessionAge, action.sessionDown, action.deadCount,
                UDPBlackholePolicy.escalationThreshold, action.mode
            )
            if action.escalateStream {
                logger.log("\(action.reason) (\(detail)) -> temporarily escalating to TCP/TLS (UDP recovery probe will switch back)")
                handleBlackholeReconnect(reason: action.reason, preferStream: true, deadCount: action.deadCount, mode: action.mode)
            } else {
                logger.log("\(action.reason) (\(detail)) -> make-before-break UDP reconnect")
                handleBlackholeReconnect(reason: action.reason, preferStream: false, deadCount: action.deadCount, mode: action.mode)
            }
        }
    }

    /// Blackhole reconnect entry point (canary + failover): once the
    /// dead streak proves the whole IP's UDP path is filtered and the
    /// TCP/TLS escalation has already failed, abandon this node for a
    /// fallback (IPv6) node instead of cycling forever; otherwise
    /// redial with the policy backoff so a persistently filtered path
    /// stops hammering every ~14 s.
    private func handleBlackholeReconnect(reason: String, preferStream: Bool, deadCount: Int, mode: String) {
        let now = Date()
        let plan: (current: TunnelConfig, fallback: TunnelConfig)? = stateLock.withLock { st in
            guard st.running, !st.reconnecting, let cfg = st.config else { return nil }
            let sinceSwitch = st.lastNodeSwitchAt.map { now.timeIntervalSince($0) } ?? .infinity
            guard UDPBlackholePolicy.shouldSwitchNode(
                mode: mode,
                consecutiveDeadUDPs: deadCount,
                hasFallback: cfg.fallbacks.contains { $0.server != cfg.server },
                secondsSinceLastSwitch: sinceSwitch
            ), let fb = cfg.fallbacks.first(where: { $0.server != cfg.server }) else { return nil }
            st.lastNodeSwitchAt = now
            // Block canary/failover re-entry while the switch dials;
            // start()->stop() clears it for the new session.
            st.reconnecting = true
            return (cfg, fb)
        }
        guard let (current, fallback) = plan else {
            let backoff = UDPBlackholePolicy.reconnectBackoffSeconds(consecutiveDeadUDPs: deadCount)
            if backoff > 0 {
                logger.log("reconnect backoff: deadUDP=\(deadCount) -> waiting \(Int(backoff))s before redial (persistent UDP blackhole)")
            }
            triggerReconnect(reason: reason, preferStream: preferStream, settleMs: SafeNumeric.int(backoff * 1000, min: 0, max: 600_000, fallback: 1000))
            return
        }
        // Re-attach the abandoned node (stripped of its own fallbacks)
        // plus the remaining fallbacks, so if the fallback also stays
        // blackholed past the cooldown the engine can switch back.
        var next = fallback
        var previous = current
        previous.fallbacks = []
        next.fallbacks = [previous] + current.fallbacks.filter { $0.server != fallback.server && $0.server != current.server }
        let deliver = deliverLock.withLock { $0.callback }
        guard let deliver else {
            stateLock.withLock { $0.reconnecting = false }
            triggerReconnect(reason: reason, preferStream: preferStream)
            return
        }
        logger.log("UDP blackhole persists (deadUDP=\(deadCount), TCP/TLS escalation already failed) -> switching node \(current.name) (\(current.server)) -> fallback \(next.name) (\(next.server)); exit IP will change")
        reconnectQueue.async { [weak self] in
            guard let self else { return }
            do {
                try self.start(config: next, deliverPackets: deliver)
                self.logger.log("fallback node connected: \(next.name) (\(next.server))")
            } catch {
                self.logger.log("fallback node \(next.name) failed to start (\(error.localizedDescription)); restoring \(current.name)")
                do {
                    try self.start(config: current, deliverPackets: deliver)
                } catch {
                    self.logger.log("restore of \(current.name) also failed (\(error.localizedDescription)); tunnel engine stopped, App reconnect will recover")
                }
            }
        }
    }

    /// Records a failed TCP/TLS escalation dial and starts the cooldown
    /// that suppresses further escalations (see
    /// `UDPBlackholePolicy.streamEscalationCooldownSeconds`).
    private func recordStreamEscalationFailure(_ error: Error) {
        stateLock.withLock { st in
            st.lastStreamEscalationFailureAt = .now
        }
        logger.log("reconnect: TCP/TLS escalation failed (\(error.localizedDescription)), retrying UDP; suppressing TCP/TLS escalation for \(Int(UDPBlackholePolicy.streamEscalationCooldownSeconds))s")
    }

    private func triggerReconnect(
        reason: String,
        preferStream: Bool = false,
        settleMs: Int = 0,
        preferFakeTCP: Bool = false
    ) {
        let snapshot = stateLock.withLock { st -> (TunnelConfig, ServerEndpoint, Data, (any WireShaper)?, (UInt16, UInt16)?, Double, UInt64, UInt64)? in
            guard st.running && !st.sleeping && !st.reconnecting else { return nil }
            guard let cfg = st.config, let ep = st.endpoint, let psk = st.psk else { return nil }
            st.reconnecting = true
            st.pendingPathChange = false
            return (cfg, ep, psk, st.shaper, st.hopRange, st.hopIntervalSec, st.pathGeneration, st.sessionGeneration.value)
        }
        guard let (cfg, ep, psk, shaper, hopRange, hopInterval, initialGen, sessionGen) = snapshot else { return }

        reconnectQueue.async { [weak self] in
            guard let self else { return }
            defer {
                // Only the owning generation clears the flags: a stale
                // reconnect finishing after a hotSwitch must not clear
                // the new session's reconnect state.
                self.stateLock.withLock { st in
                    if st.sessionGeneration.owns(sessionGen) {
                        st.reconnecting = false
                        st.pendingPathChange = false
                    }
                }
            }
            let settleMs = min(max(settleMs, 0), 600_000)
            if settleMs > 0 {
                var remaining = settleMs
                while remaining > 0 && self.isCurrentSession(sessionGen) {
                    let step = min(250, remaining)
                    Thread.sleep(forTimeInterval: Double(step) / 1000.0)
                    remaining -= step
                }
            }
            var curGen = initialGen
            var backoffMs = 200
            let mode = UDPBlackholePolicy.normalizedMode(cfg.transport)
            let lookLower = cfg.look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let hasFakeTCP = self.fakeTCPDialerLock.withLock { $0.dialer != nil }
            // Temporary TCP/TLS escalation applies to every UDP-first mode,
            // not just `auto` (previously `transport=udp` ignored it forever).
            let escalationFailureAge = self.stateLock.withLock { st in
                st.lastStreamEscalationFailureAt.map { durationSeconds(ContinuousClock.Instant.now - $0) }
            }
            var tryStreamFirst = preferStream && UDPBlackholePolicy.isUDPFirstMode(mode)
                && !UDPBlackholePolicy.streamEscalationInCooldown(
                    lastStreamEscalationFailureAgeSeconds: escalationFailureAge
                )
            if preferStream && !tryStreamFirst && UDPBlackholePolicy.isUDPFirstMode(mode) {
                self.logger.log("reconnect: TCP/TLS escalation in cooldown after failed dial, retrying UDP directly")
            }
            var tryFakeTCPFirst = preferFakeTCP && hasFakeTCP
            var udpConsecutiveFails = 0

            // A hotSwitch/stop supersedes this whole reconnect: exit
            // instead of redialing the old node over the new session.
            // (Path changes within the session still adapt via curGen.)
            var attempts = 0
            let reconnectDeadline = ContinuousClock.Instant.now + .seconds(600)
            while self.isCurrentSession(sessionGen) {
                attempts += 1
                if attempts > 60 || ContinuousClock.Instant.now > reconnectDeadline {
                    self.logger.log("reconnect: attempt budget exhausted (\(attempts) attempts); giving up until next trigger")
                    return
                }
                // Do not dial while asleep (T4).
                while self.stateLock.withLock({ $0.sleeping }) && self.isCurrentSession(sessionGen) {
                    Thread.sleep(forTimeInterval: 0.5)
                }
                let latestGen = self.stateLock.withLock { st -> UInt64 in
                    if st.sessionGeneration.owns(sessionGen) {
                        st.pendingPathChange = false
                    }
                    return st.pathGeneration
                }
                if latestGen != curGen {
                    curGen = latestGen
                    backoffMs = 200
                    udpConsecutiveFails = 0
                    tryStreamFirst = false
                    Thread.sleep(forTimeInterval: 0.25)
                }

                let attemptGen = curGen
                let cancelledForAttempt: @Sendable () -> Bool = { [weak self] in
                    guard let self else { return true }
                    return self.stateLock.withLock {
                        !$0.sessionGeneration.isCurrent(sessionGen, running: $0.running)
                            || $0.pathGeneration != attemptGen
                    }
                }

                do {
                    switch mode {
                    case "tcp":
                        try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                    case "udp":
                        if lookLower == "tls" {
                            try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                        } else if tryStreamFirst {
                            do {
                                try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                            } catch {
                                if !self.isCurrentSession(sessionGen) { return }
                                self.recordStreamEscalationFailure(error)
                                tryStreamFirst = false
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            }
                        } else {
                            do {
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            } catch {
                                if !self.isCurrentSession(sessionGen) { return }
                                if cancelledForAttempt() { continue }
                                // Repeated handshake failure is also a
                                // zero-progress streak: temporarily escalate
                                // instead of retrying UDP forever.
                                udpConsecutiveFails += 1
                                if udpConsecutiveFails >= UDPBlackholePolicy.escalationThreshold {
                                    self.logger.log("reconnect: UDP handshake failed \(udpConsecutiveFails)x (\(error.localizedDescription)), temporarily trying TCP/TLS")
                                    tryStreamFirst = true
                                }
                                throw error
                            }
                        }
                    case "faketcp":
                        if hasFakeTCP {
                            try self.establishFakeTCP(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, timeoutSeconds: 3.5, cancelCheck: cancelledForAttempt)
                        } else {
                            try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                        }
                    case "faketcp-auto":
                        if tryStreamFirst && lookLower != "tls" {
                            do {
                                try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                            } catch {
                                if !self.isCurrentSession(sessionGen) { return }
                                self.recordStreamEscalationFailure(error)
                                tryStreamFirst = false
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            }
                        } else if tryFakeTCPFirst {
                            do {
                                try self.establishFakeTCP(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, timeoutSeconds: 3.5, cancelCheck: cancelledForAttempt)
                            } catch {
                                if !self.isCurrentSession(sessionGen) { return }
                                self.stateLock.withLock { st in
                                    if st.sessionGeneration.owns(sessionGen) {
                                        st.autoWire?.switchFailed()
                                    }
                                }
                                tryFakeTCPFirst = false
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            }
                        } else {
                            do {
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            } catch {
                                if !self.isCurrentSession(sessionGen) { return }
                                if cancelledForAttempt() { continue }
                                if hasFakeTCP {
                                    try self.establishFakeTCP(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, timeoutSeconds: 3.5, cancelCheck: cancelledForAttempt)
                                } else {
                                    try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                                }
                            }
                        }
                    default:
                        if lookLower == "tls" {
                            try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                        } else if tryStreamFirst {
                            do {
                                try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                            } catch {
                                if !self.isCurrentSession(sessionGen) { return }
                                self.recordStreamEscalationFailure(error)
                                tryStreamFirst = false
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            }
                        } else {
                            do {
                                try self.establishUDP(
                                    endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen, shaper: shaper,
                                    hopRange: hopRange, hopInterval: hopInterval, timeoutSeconds: 3.5,
                                    cancelCheck: cancelledForAttempt
                                )
                            } catch {
                                if !self.isCurrentSession(sessionGen) { return }
                                if cancelledForAttempt() { continue }
                                udpConsecutiveFails += 1
                                if udpConsecutiveFails >= 2 {
                                    self.logger.log("reconnect: UDP failed (\(error.localizedDescription)), trying TCP/TLS")
                                    try self.establishStream(endpoint: ep, psk: psk, cfg: cfg, sessionGeneration: sessionGen)
                                } else {
                                    throw error
                                }
                            }
                        }
                    }

                    guard self.isCurrentSession(sessionGen) else {
                        self.logger.log("reconnect: session superseded by hotSwitch/stop, discarding stale reconnect (\(reason))")
                        return
                    }
                    let needsAnotherPass = self.stateLock.withLock { $0.pendingPathChange || $0.pathGeneration != attemptGen }
                    if needsAnotherPass {
                        self.logger.log("path changed during handshake -> refreshing on newest interface")
                        Thread.sleep(forTimeInterval: 0.25)
                        continue
                    }
                    self.logger.log("reconnected (\(reason))")
                    return
                } catch let cryptoErr as TsubasaCryptoError {
                    if case .unsupportedVersion = cryptoErr {
                        self.logger.log("reconnect aborted: \(cryptoErr.localizedDescription)")
                        return
                    }
                    if !self.isCurrentSession(sessionGen) { return }
                    if cancelledForAttempt() {
                        backoffMs = 200
                        continue
                    }
                    self.logger.log("reconnect retry failed: \(cryptoErr.localizedDescription)")
                    var remaining = backoffMs
                    while remaining > 0 && !cancelledForAttempt() {
                        let step = min(100, remaining)
                        Thread.sleep(forTimeInterval: Double(step) / 1000.0)
                        remaining -= step
                    }
                    backoffMs = min(backoffMs * 2, UDPBlackholePolicy.handshakeBackoffCapMs)
                } catch {
                    if !self.isCurrentSession(sessionGen) { return }
                    if cancelledForAttempt() {
                        backoffMs = 200
                        continue
                    }
                    self.logger.log("reconnect retry failed: \(error.localizedDescription)")
                    var remaining = backoffMs
                    while remaining > 0 && !cancelledForAttempt() {
                        let step = min(100, remaining)
                        Thread.sleep(forTimeInterval: Double(step) / 1000.0)
                        remaining -= step
                    }
                    backoffMs = min(backoffMs * 2, UDPBlackholePolicy.handshakeBackoffCapMs)
                }
            }
            self.logger.log("reconnect: session superseded by hotSwitch/stop, discarding stale reconnect (\(reason))")
        }
    }

    /// Whether work captured under `sessionGen` may still act: the
    /// engine is running *and* no stop/start (hotSwitch) has superseded
    /// that generation since. `isStopped()` alone is not enough — a
    /// hotSwitch sets `running` back to `true` for the new session.
    private func isCurrentSession(_ sessionGen: UInt64) -> Bool {
        stateLock.withLock { $0.sessionGeneration.isCurrent(sessionGen, running: $0.running) }
    }

    /// Performs a real 1-RTT `tsubasa` UDP handshake latency probe (supports IPv4 & IPv6,
    /// legacy obfuscation, Chrome 158 QUIC mimicry, and port hopping).
    public static func probeServerRTT(
        server: String,
        pskHex: String,
        obfsEnabled: Bool,
        obfsPrefix: String,
        look: String = "",
        lookName: String = "",
        hello: String = "",
        portHop: String = "",
        timeoutSeconds: Double = 2.5
    ) -> ServerProbeResult {
        guard let endpoint = ServerEndpoint.parse(server.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            return ServerProbeResult(ok: false, rttMs: 0, message: "地址无效")
        }
        guard let psk = ConfigParsers.decodeHex(pskHex), psk.count == TsubasaCrypto.pskSize else {
            return ServerProbeResult(ok: false, rttMs: 0, message: "密钥无效")
        }
        let lookLower = look.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let target = NodeProbeTarget(
            id: server,
            name: server,
            server: server,
            pskHex: pskHex,
            transport: "udp",
            look: lookLower,
            lookName: lookName,
            obfsEnabled: obfsEnabled,
            obfsPrefix: obfsPrefix,
            hello: hello.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        )
        let res = TsubasaNodeProbe.probe(target, timeoutSeconds: timeoutSeconds)
        if res.status == .reachable, let rtt = res.rttMs {
            let note = res.note ?? ""
            return ServerProbeResult(ok: true, rttMs: rtt, message: note.isEmpty ? "\(rtt) ms" : note)
        }
        let note = res.note ?? ""
        return ServerProbeResult(ok: false, rttMs: 0, message: note.isEmpty ? "超时" : note)
    }

    private func normalized(_ raw: TunnelConfig) -> TunnelConfig {
        var c = raw
        c.server = c.server.trimmingCharacters(in: .whitespacesAndNewlines)
        c.name = c.name.trimmingCharacters(in: .whitespacesAndNewlines)
        if c.name.isEmpty { c.name = c.server }
        if c.paths < 1 || c.paths > TsubasaCrypto.maxPaths { c.paths = 4 }
        // Audit P0-10: fecGen/target/durations from config files
        // are range-clamped (NaN target slipped past `<= 0`).
        c.fecGen = min(max(c.fecGen, 1), 1024)
        if c.fecMin <= 0 { c.fecMin = 1 }
        c.fecMin = min(c.fecMin, 1024)
        if c.fecMax < 0 || c.fecMax > c.fecGen { c.fecMax = 0 } // 0 = fecGen (official maxR)
        c.fecTarget = SafeNumeric.clamp(c.fecTarget, min: 0.000_001, max: 0.5, fallback: 0.001)
        if c.obfsPrefix.isEmpty { c.obfsPrefix = "quic" }
        if c.transport.isEmpty { c.transport = "auto" }
        c.hello = c.hello.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        c.maxWire = min(max(c.maxWire, 576), 65_535)
        c.tunMTU = min(max(c.tunMTU, 576), 9000)
        c.paths = min(max(c.paths, 1), TsubasaCrypto.maxPaths)
        if c.fallbacks.count > 16 { c.fallbacks = Array(c.fallbacks.prefix(16)) }
        for i in c.fallbacks.indices { c.fallbacks[i].fallbacks = [] }
        return c
    }
}
