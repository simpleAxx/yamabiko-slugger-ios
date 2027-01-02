// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

/// Sliding-window failure counter for circuit breakers: only failures inside the
/// trailing `windowSeconds` count toward the threshold, so sporadic failures over
/// a long-lived connection decay instead of accumulating into a false trip.
struct CircuitBreakerWindow {
    let windowSeconds: Double
    private var events: [ContinuousClock.Instant] = []

    init(windowSeconds: Double) {
        self.windowSeconds = SafeNumeric.seconds(windowSeconds, cap: 3600)
    }

    /// Records a failure at `now`; returns the in-window failure count.
    mutating func record(now: ContinuousClock.Instant) -> Int {
        let cutoff = now - .seconds(windowSeconds)
        events.removeAll { $0 < cutoff }
        events.append(now)
        return events.count
    }

    mutating func reset() {
        events.removeAll(keepingCapacity: true)
    }
}

// MARK: - Public Errors, Config & Stats

public enum StreamError: Error, LocalizedError, Equatable, Sendable {
    case closed
    case reset(code: UInt8)
    case timeout
    case addressTooLong
    case datagramTooLarge
    case unavailable

    public var errorDescription: String? {
        switch self {
        case .closed: return "stream: connection closed"
        case .reset(let c): return "stream: reset (code=\(c))"
        case .timeout: return "stream: read deadline exceeded"
        case .addressTooLong: return "stream: address exceeds 255 bytes"
        case .datagramTooLarge: return "stream: datagram too large for a packet"
        case .unavailable: return "stream: server does not support streams"
        }
    }
}

public struct StreamStats: Sendable, Equatable {
    public var srttMs: Double = 0
    public var minRttMs: Double = 0
    public var bandwidthBps: Double = 0
    public var cwnd: Int = 0
    public var inflight: Int = 0
    public var streams: Int = 0
    public var tailRepairs: UInt64 = 0
    public var tailRebuilt: UInt64 = 0
    public var repairs: UInt64 = 0
    public var repairedStripes: UInt64 = 0
    public var rebuilt: UInt64 = 0
    public var stripes: UInt64 = 0
    public var stripePackets: UInt64 = 0
    public var repairsIn: UInt64 = 0
    public var repairsLate: UInt64 = 0
    public var repairsOver: UInt64 = 0
    public var lost: UInt64 = 0
    public var ptos: UInt64 = 0
    public var sentBytes: UInt64 = 0
    public var sentPackets: UInt64 = 0
    public var deliveredBytes: UInt64 = 0
    public var packetTurns: UInt64 = 0
    public var timerTurns: UInt64 = 0
    public var signalTurns: UInt64 = 0
    public var flushes: UInt64 = 0
    public var mode: String = "startup"
    public var pacingRateBps: Double = 0
    public var lossFactor: Double = 1.0
    public var kneeBps: Double = 0
    public var packetLoss: Double = 0
    public var lossRate: Double = -1
    public var keepMs: Double = 0
    /// Build 96 diagnostics: inbound sources/repairs, held bytes, recv sets,
    /// cap drops and per-path stream tx/rx distribution. `diag` is the
    /// one-line rendering the engine appends to its periodic fec log.
    public var sourcesIn: UInt64 = 0
    public var sourcesInBytes: UInt64 = 0
    public var repairBytesIn: UInt64 = 0
    public var dupIn: UInt64 = 0
    public var heldBytes: Int = 0
    public var recvSets: Int = 0
    public var recvCapDrops: Int = 0
    public var spread: Int = 0
    public var diag: String = ""

    public init() {}
}

public struct StreamConfig: Sendable {
    /// Protocol-assumed initial receive windows (`tsubasa/internal/stream/conn.go`).
    public static let protocolInitialStreamWindow: UInt64 = 8 << 20
    public static let protocolInitialConnWindow: UInt64 = 32 << 20

    /// Platform default receive & send bounds: tuned on iOS for 500–1000+ Mbps bidirectional BDP
    /// (32 MiB connWindow unlocks full 8 MiB single-stream server fairShare = left/4; 16 MiB streamWindow;
    /// 4 MiB sendBuffer; 14 MiB max in-flight upload cap prevents BBR Startup 2.885x overshoot from
    /// retaining >14 MiB of SenderStripe ownBytes), while `iosRecvCapLimit` (32 MiB, Build 97) + MemoryPressure
    /// trimming keep NE peak RSS below Apple's 50 MiB Jetsam ceiling. Build 94: recvCap raised
    /// 16→24 MiB and span/sets doubled toward official Go (68 MiB / 262144 / 4096 at 32 MiB
    /// connWindow) — at jp-cloud-v6 RTT ~270 ms with 8–12% loss, a single hole held >16 MiB
    /// behind it, cap drops widened the hole, and downloads collapsed while official Go
    /// clients on the same path did not. 24 MiB is the iOS-memory-safe step; the wedged
    /// GONE fuse (which Go never had) is removed below, so past the cap packets are simply
    /// dropped unacknowledged until the stripe is whole, exactly like upstream.
    public static let iosDefaultConnWindow: UInt64 = 32 << 20
    public static let iosDefaultStreamWindow: UInt64 = 16 << 20
    public static let iosDefaultSendBuffer: Int = 4 << 20
    public static let iosMaxInFlightBytes: Int = 14 << 20
    public static let iosDefaultMaxRecvSpan: Int = 131072
    public static let iosDefaultMaxRecvSets: Int = 2048
    public static let macDefaultMaxRecvSpan: Int = 1 << 18
    public static let macDefaultMaxRecvSets: Int = 1 << 12
    /// Byte-bounded datagram receive queue ceilings (`CapDatagramPacket`, v313.05).
    /// iOS strictly capped to preserve the 50 MiB NEPacketTunnelProvider Jetsam ceiling!
    public static let iosMaxDatagramsInBytes: Int = 512 << 10   // 512 KiB once readDatagram() called
    public static let iosMaxDatagramsYetBytes: Int = 64 << 10   // 64 KiB before first readDatagram()
    public static let macMaxDatagramsInBytes: Int = 4 << 20     // 4 MiB (Go desktop parity)
    public static let macMaxDatagramsYetBytes: Int = 128 << 10  // 128 KiB before first readDatagram()
    /// Stream idle timeouts (`CapWaits`, bit 18, v313.05).
    public static let idleTimeoutWaitsSeconds: Double = 24.0 * 3600.0
    public static let idleTimeoutDefaultSeconds: Double = 120.0
    public static let restAfterSeconds: Double = 1.0

    public var client: Bool
    /// Transmits one stream packet; `filler` is true for reports/pings/window-updates carrying no user payload.
    public var send: @Sendable (Data, Bool) -> Bool
    /// Optional batch transmitter `(packets, fillers)` matching `Config.SendBatch`.
    public var sendBatch: (@Sendable ([Data], [Bool]) -> Bool)?
    /// Optional path-directed transmitter `(path, packet, filler)` for `Cap312` multi-path stream striping.
    public var sendOnPath: (@Sendable (UInt8, Data, Bool) -> Bool)?
    /// Optional path-directed batch transmitter `(path, packets, fillers)`.
    public var sendBatchOnPath: (@Sendable (UInt8, [Data], [Bool]) -> Bool)?
    /// Wire overhead around each stream packet (`link.streamOverhead()`).
    public var overhead: Int
    /// Unified per-path congestion-control account (`link.steadyEstimator()`).
    public var path: @Sendable () -> PathEstimator
    /// Optional multi-path list returning active `(pathID, PathEstimator)` pairs for `Cap312` lane striping.
    public var paths: (@Sendable () -> [(id: UInt8, account: PathEstimator)])?
    /// Spread limit (`Link.StreamPaths` second value `most`, official
    /// `Config.Paths`): at most this many lanes may carry stream data at
    /// once (main + helps). 0/nil = no limit (legacy callers/tests).
    /// Build 96: the engine used to discard `most`, so every timed path
    /// took data regardless of how many the link said could carry it.
    public var spread: (@Sendable () -> Int)?
    /// Reports whether the peer supports `Cap310` wide tallies.
    public var reads310: (@Sendable () -> Bool)?
    /// Reports whether the peer supports `Cap312` stream frames (`0x10`–`0x1F`), brief stripes, and multi-path lanes.
    public var reads312: (@Sendable () -> Bool)?
    /// Called immediately before `maxPacket()` when a stream report is due, with the lane
    /// at hand (`again` = repeating with no new arrivals). Official Go `Config.Reporting
    /// func(path uint8, again bool)`: the tunnel report rides the same path so the peer's
    /// per-path account is not credited on a path the report never travelled.
    public var reporting: (@Sendable (UInt8, Bool) -> Void)?
    /// Bytes owed for tunnel-layer `FieldReport` TLVs (`link.owedBytes()`, v313.05).
    /// Reserved once per send turn on the first cuttable data packet.
    public var owed: (@Sendable () -> Int)?
    /// Direct tunnel-packet datagram sender (`CapDatagramPacket`, bit 19, v313.05).
    /// When set, `TsubasaStream.sendDatagram` sends `[0x01|token|stream_uvarint|payload]` directly
    /// over tunnel DATA/SOURCE frames instead of `fDatagram (0x0A)` inside `TypeStream`.
    public var sendDatagramPacket: (@Sendable (_ streamID: UInt64, _ payload: Data) -> Bool)?
    /// Optional maximum datagram payload size override when `sendDatagramPacket` is active.
    public var maxDatagramPacket: (@Sendable () -> Int)?
    public var maxPacket: @Sendable () -> Int
    public var resume: CCResume?
    public var streamWindow: UInt64
    public var connWindow: UInt64
    public var sendBuffer: Int
    /// Optional hard cap on in-flight bytes (`0` = uncapped). On iOS (`14 MiB`), prevents BBR
    /// Startup overshoot from holding >14 MiB of `SenderStripe.ownBytes` under the 50 MiB Jetsam ceiling.
    public var maxInFlightBytes: Int
    public var maxRecvSpan: Int
    public var maxRecvSets: Int
    public var maxStreams: Int
    public var maxDatagramsInBytes: Int
    public var maxDatagramsYetBytes: Int
    public var maxAckDelaySeconds: Double
    public var initialRTTSeconds: Double
    public var initialMSS: Int
    public var tailRepair: Bool
    public var idleTimeoutSeconds: Double
    public var keepaliveSeconds: Double
    public var log: (@Sendable (String) -> Void)?

    public init(
        client: Bool = true,
        send: @escaping @Sendable (Data, Bool) -> Bool,
        sendBatch: (@Sendable ([Data], [Bool]) -> Bool)? = nil,
        sendOnPath: (@Sendable (UInt8, Data, Bool) -> Bool)? = nil,
        sendBatchOnPath: (@Sendable (UInt8, [Data], [Bool]) -> Bool)? = nil,
        overhead: Int = 0,
        path: (@Sendable () -> PathEstimator)? = nil,
        paths: (@Sendable () -> [(id: UInt8, account: PathEstimator)])? = nil,
        spread: (@Sendable () -> Int)? = nil,
        reads310: (@Sendable () -> Bool)? = nil,
        reads312: (@Sendable () -> Bool)? = nil,
        reporting: (@Sendable (UInt8, Bool) -> Void)? = nil,
        owed: (@Sendable () -> Int)? = nil,
        sendDatagramPacket: (@Sendable (_ streamID: UInt64, _ payload: Data) -> Bool)? = nil,
        maxDatagramPacket: (@Sendable () -> Int)? = nil,
        maxPacket: @escaping @Sendable () -> Int,
        resume: CCResume? = nil,
        streamWindow: UInt64? = nil,
        connWindow: UInt64? = nil,
        sendBuffer: Int? = nil,
        maxInFlightBytes: Int? = nil,
        maxRecvSpan: Int? = nil,
        maxRecvSets: Int? = nil,
        maxStreams: Int? = nil,
        maxDatagramsInBytes: Int? = nil,
        maxDatagramsYetBytes: Int? = nil,
        initialRTTSeconds: Double = 0.250,
        initialMSS: Int = 1200,
        tailRepair: Bool = true,
        idleTimeoutSeconds: Double = 0.0,
        keepaliveSeconds: Double? = nil,
        log: (@Sendable (String) -> Void)? = nil
    ) {
        self.client = client
        self.send = send
        self.sendBatch = sendBatch
        self.sendOnPath = sendOnPath
        self.sendBatchOnPath = sendBatchOnPath
        self.overhead = min(max(0, overhead), 4096)
        let rttSeed = initialRTTSeconds > 0 ? initialRTTSeconds : 0.300
        if let path {
            self.path = path
        } else {
            let fallback = PathEstimator()
            fallback.sizes(mss: max(1200, initialMSS))
            self.path = { fallback }
        }
        self.paths = paths
        self.spread = spread
        self.reads310 = reads310
        self.reads312 = reads312
        self.reporting = reporting
        self.owed = owed
        self.sendDatagramPacket = sendDatagramPacket
        self.maxDatagramPacket = maxDatagramPacket
        self.maxPacket = maxPacket
        self.resume = resume
        // Keep iOS safely under the 50 MiB NEPacketTunnelProvider Jetsam ceiling:
        // 6 MiB connWindow / 4 MiB streamWindow / 32768 maxRecvSpan / 512 maxRecvSets / 1 MiB sendBuffer / 512 KiB dgram rx.
        // On macOS v313.05: 32 MiB connWindow / 16 MiB streamWindow / 262144 maxRecvSpan / 4096 maxRecvSets / 4 MiB dgram rx.
        #if os(iOS)
        self.connWindow = connWindow ?? Self.iosDefaultConnWindow
        self.streamWindow = streamWindow ?? Self.iosDefaultStreamWindow
        self.maxRecvSpan = maxRecvSpan ?? Self.iosDefaultMaxRecvSpan
        self.maxRecvSets = maxRecvSets ?? Self.iosDefaultMaxRecvSets
        self.sendBuffer = sendBuffer ?? Self.iosDefaultSendBuffer
        self.maxInFlightBytes = maxInFlightBytes ?? Self.iosMaxInFlightBytes
        self.keepaliveSeconds = keepaliveSeconds ?? 25.0
        self.maxStreams = max(1, maxStreams ?? 1024)
        self.maxDatagramsInBytes = maxDatagramsInBytes ?? Self.iosMaxDatagramsInBytes
        self.maxDatagramsYetBytes = maxDatagramsYetBytes ?? Self.iosMaxDatagramsYetBytes
        #else
        let effConnWin = connWindow ?? Self.protocolInitialConnWindow
        self.connWindow = effConnWin
        self.streamWindow = streamWindow ?? max(Self.protocolInitialStreamWindow, effConnWin / 2)
        self.maxRecvSpan = maxRecvSpan ?? Self.macDefaultMaxRecvSpan
        self.maxRecvSets = maxRecvSets ?? Self.macDefaultMaxRecvSets
        self.sendBuffer = sendBuffer ?? (8 << 20)
        self.maxInFlightBytes = maxInFlightBytes ?? 0
        self.keepaliveSeconds = keepaliveSeconds ?? 20.0
        self.maxStreams = max(1, maxStreams ?? 4096)
        self.maxDatagramsInBytes = maxDatagramsInBytes ?? Self.macMaxDatagramsInBytes
        self.maxDatagramsYetBytes = maxDatagramsYetBytes ?? Self.macMaxDatagramsYetBytes
        #endif
        self.maxAckDelaySeconds = 0.005
        // Audit P0-10: every numeric config knob is finite/range
        // clamped — a negative sendBuffer used to park writers
        // forever, NaN durations trapped conversions downstream.
        self.connWindow = min(max(self.connWindow, 64 * 1024), 256 << 20)
        self.streamWindow = min(max(self.streamWindow, 16 * 1024), 256 << 20)
        self.sendBuffer = min(max(self.sendBuffer, 64 * 1024), 64 << 20)
        if self.maxInFlightBytes < 0 { self.maxInFlightBytes = 0 }
        self.maxInFlightBytes = min(self.maxInFlightBytes, 256 << 20)
        self.maxRecvSpan = min(max(self.maxRecvSpan, 1024), 1 << 20)
        self.maxRecvSets = min(max(self.maxRecvSets, 16), 65_536)
        self.maxStreams = min(max(self.maxStreams, 1), 65_536)
        self.maxDatagramsInBytes = min(max(self.maxDatagramsInBytes, 0), 16 << 20)
        self.maxDatagramsYetBytes = min(max(self.maxDatagramsYetBytes, 0), 16 << 20)
        self.keepaliveSeconds = SafeNumeric.seconds(self.keepaliveSeconds, cap: 3600)
        self.initialRTTSeconds = SafeNumeric.clamp(rttSeed, min: 0.001, max: 10, fallback: 0.3)
        self.initialMSS = min(max(256, initialMSS), 65_535)
        self.tailRepair = tailRepair
        self.idleTimeoutSeconds = SafeNumeric.seconds(idleTimeoutSeconds, cap: 7 * 86_400)
        self.log = log
    }
}

// MARK: - TsubasaStream (Reliable Ordered Bidirectional Stream + Unreliable Datagrams)

public final class TsubasaStream: @unchecked Sendable {
    public enum NonBlockingReadResult: Sendable {
        case data(Data)
        case wouldBlock
        case eof
        case error(StreamError)
    }

    public struct ReadAndStateResult: Sendable {
        public let result: NonBlockingReadResult
        public let remainingReadBytes: Int
        public let availableWriteCapacity: Int

        public init(result: NonBlockingReadResult, remainingReadBytes: Int, availableWriteCapacity: Int) {
            self.result = result
            self.remainingReadBytes = remainingReadBytes
            self.availableWriteCapacity = availableWriteCapacity
        }
    }

    /// Build 98: segments store non-overlapping chunks and contiguous
    /// arrivals merge into the previous segment. The old per-frame segment
    /// list hit its 8192-count cap after ~0.23 s of hole at 350 Mbps
    /// (8192 x ~1200 B) and reset a compliant download — a Swift-only
    /// fuse official Go does not have (its keepSegment is unbounded,
    /// bounded naturally by the connection window).
    private struct OutOfOrderSegment {
        let off: UInt64
        var chunks: [Data]
        var bytes: Int
        var end: UInt64 { off &+ UInt64(bytes) }
        /// Pieces of this segment at/after `from` (delivery past a filled hole).
        func pieces(from: UInt64) -> [Data] {
            guard from < end else { return [] }
            var skip = from > off ? Int(from - off) : 0
            var out: [Data] = []
            for c in chunks {
                if skip >= c.count { skip -= c.count; continue }
                out.append(skip == 0 ? c : c[c.startIndex.advanced(by: skip)...])
                skip = 0
            }
            return out
        }
    }

    public let id: UInt64
    let local: Bool

    private weak var conn: StreamConn?
    private let cond = NSCondition()
    private let sendBufferLimit: Int
    private let streamWindowLimit: UInt64
    private let initialMSS: Int
    private let maxDatagramsInBytes: Int
    private let maxDatagramsYetBytes: Int
    /// Caps on buffered out-of-order segments, aligned to the connection
    /// window's natural bound (Build 98): unique OOO bytes are a subset of
    /// [recvNext, recvHigh) and all streams' held bytes sum to at most
    /// connWindow, so a compliant peer can never reach the byte cap; the
    /// count cap only stops sparse 1-byte segment amplification. The old
    /// 8192-segment / 16 MiB caps reset compliant high-rate downloads
    /// whenever a hole (loss awaiting repair, or multi-lane skew) lasted
    /// ~0.23 s at 350 Mbps. Official Go has no such cap.
    private let maxOutOfOrderSegments: Int
    private let maxOutOfOrderBytes: Int

    var remoteAddr: String
    var accepted: Bool = false

    // Sending state (guarded by `cond`)
    private var sendQ = StreamByteQueue()
    var sendNext: UInt64 = 0
    /// Bytes sent lately (halved per round trip) for fair scheduling:
    /// official `ready` order — the stream that has sent least lately
    /// goes next, so a bulk download cannot starve small requests.
    var latelySent: UInt64 = 0
    /// Bytes sent since the far end last said something on this stream,
    /// less a sixteenth of the path's worth per round trip (official
    /// `Stream.answer`, `Conn.waited`): below one round trip's worth,
    /// somebody waits for what goes next and it goes beside a download.
    var answerBytes: UInt64 = 0
    var unackedBytes: UInt64 = 0
    var writeClosed: Bool = false
    var finSent: Bool = false
    var finAcked: Bool = false
    var fed: Bool = false
    var writeBackpressured: Bool = false
    var peerMax: UInt64
    var peerTold: Bool = false
    /// `sendNext` when the peer last spoke of this stream via `fMaxData` (paused-stream fix).
    var heardAt: UInt64 = 0
    var openSent: Bool = false
    var openAcked: Bool = false

    // Receiving state (guarded by `cond`)
    private var readQ = StreamByteQueue()
    var readClosed: Bool = false
    var consumed: UInt64 = 0
    var recvNext: UInt64 = 0
    var recvHigh: UInt64 = 0
    var recvMax: UInt64
    /// What the reader had read when we last emitted `fMaxData` for this stream, and step until next (paused-stream fix).
    var said: UInt64 = 0
    var step: UInt64
    private var pace: UInt64 = 0
    private var took: UInt64 = 0
    private var tookAt: ContinuousClock.Instant? = nil
    private var segs: [OutOfOrderSegment] = []
    private var segBytes: Int = 0
    var finRecv: Bool = false
    var recvFinOff: UInt64 = 0
    private var datagramsIn: [Data] = []
    private var datagramsInBytes: Int = 0
    private var dgRead: Bool = false

    // Terminal state (guarded by `cond`)
    var resetSent: Bool = false
    var resetRecv: Bool = false
    var resetAcked: Bool = false
    var wantReset: Bool = false
    var cutRequested: Bool = false
    var resetCode: UInt8 = 0
    var streamErr: StreamError?
    /// Build 98: why this stream was reset (code + origin/branch), so flow
    /// close logs say `stream-error code=2 origin=local-ooo-count …`
    /// instead of a bare `stream-error` that cannot be attributed.
    var lastResetDescription: String? = nil

    private var observer: (@Sendable () -> Void)?
    private var waiterCount: Int = 0

    public var addr: String {
        cond.lock()
        defer { cond.unlock() }
        return remoteAddr
    }

    public var debugStateSummary: String {
        cond.lock()
        defer { cond.unlock() }
        return "id=\(id) recvNext=\(recvNext) recvHigh=\(recvHigh) finRecv=\(finRecv) finOff=\(recvFinOff) readQ=\(readQ.count) segs=\(segs.count) resetRecv=\(resetRecv) resetSent=\(resetSent) err=\(String(describing: streamErr)) finAcked=\(finAcked) unacked=\(unackedBytes) connClosed=\(conn?.isClosed ?? true)"
    }

    init(conn: StreamConn, id: UInt64, addr: String, local: Bool, initialPeerWindow: UInt64) {
        self.conn = conn
        self.id = id
        self.remoteAddr = addr
        self.local = local
        self.sendBufferLimit = conn.cfg.sendBuffer
        self.streamWindowLimit = conn.cfg.streamWindow
        self.initialMSS = conn.cfg.initialMSS
        self.maxDatagramsInBytes = conn.cfg.maxDatagramsInBytes
        self.maxDatagramsYetBytes = conn.cfg.maxDatagramsYetBytes
        self.maxOutOfOrderSegments = max(1024, min(65536, Int(clamping: conn.cfg.connWindow / 512)))
        self.maxOutOfOrderBytes = Int(clamping: conn.cfg.connWindow)
        self.peerMax = initialPeerWindow
        self.recvMax = conn.cfg.streamWindow
        self.step = max(conn.cfg.connWindow / StreamConn.creditStep, 1)
    }

    @inline(__always)
    private func signalWaitersLocked() {
        if waiterCount > 0 {
            cond.broadcast()
        }
    }

    public func setEventObserver(_ handler: (@Sendable () -> Void)?) {
        cond.lock()
        observer = handler
        let shouldFire = handler != nil && (readQ.count > 0 || (finRecv && recvNext >= recvFinOff) || streamErr != nil)
        cond.unlock()
        if shouldFire {
            handler?()
        }
    }

    // MARK: - Blocking API

    public func write(_ data: Data) throws {
        guard !data.isEmpty else { return }
        var offset = 0
        let total = data.count
        while offset < total {
            var targetConn: StreamConn?
            var shouldSignal = false
            cond.lock()
            while streamErr == nil && !writeClosed && sendQ.count >= sendBufferLimit {
                waiterCount += 1
                cond.wait()
                waiterCount -= 1
            }
            if let err = streamErr {
                cond.unlock()
                throw err
            }
            if writeClosed {
                cond.unlock()
                throw StreamError.closed
            }
            targetConn = conn
            guard targetConn != nil else {
                cond.unlock()
                throw StreamError.closed
            }
            let room = max(0, sendBufferLimit - sendQ.count)
            let take = min(room, total - offset)
            if take > 0 {
                let had = sendQ.count
                let start = data.startIndex.advanced(by: offset)
                sendQ.push(Data(data[start..<start.advanced(by: take)]))
                offset += take
                shouldSignal = (had == 0)
            }
            cond.unlock()
            if shouldSignal {
                targetConn?.signal()
            }
        }
    }

    public func read(maxBytes: Int = 65536, timeoutSeconds: Double? = nil) throws -> Data {
        let maxBytes = min(max(maxBytes, 1), 16 << 20)
        let deadline: Date? = timeoutSeconds.map {
            Date().addingTimeInterval(SafeNumeric.seconds($0, cap: 3600))
        }
        var needSignal = false
        var mayFinish = false
        var outData = Data()
        var targetConn: StreamConn?
        cond.lock()
        while true {
            if readQ.count > 0 {
                outData = readQ.read(maxBytes: maxBytes)
                if !resetRecv && !resetSent {
                    consumed &+= UInt64(outData.count)
                }
                if tellDueLocked(maxPacket: initialMSS) {
                    needSignal = true
                    targetConn = conn
                }
                if readQ.count == 0 && finRecv && recvNext >= recvFinOff {
                    mayFinish = true
                    targetConn = conn
                }
                break
            }
            if finRecv && recvNext >= recvFinOff {
                outData = Data()
                mayFinish = true
                targetConn = conn
                break
            }
            if let err = streamErr {
                cond.unlock()
                throw err
            }
            if readClosed {
                cond.unlock()
                throw StreamError.closed
            }
            if let deadline {
                waiterCount += 1
                let signaled = cond.wait(until: deadline)
                waiterCount -= 1
                if !signaled {
                    if readQ.count == 0 && !(finRecv && recvNext >= recvFinOff) && streamErr == nil && !readClosed {
                        cond.unlock()
                        throw StreamError.timeout
                    }
                }
            } else {
                waiterCount += 1
                cond.wait()
                waiterCount -= 1
            }
        }
        cond.unlock()
        if mayFinish {
            targetConn?.noteStreamMayFinish()
        } else if needSignal {
            targetConn?.signal()
        }
        return outData
    }

    // MARK: - Datagram API

    public func sendDatagram(_ data: Data) throws {
        guard let c = conn else { throw StreamError.closed }
        if data.count > c.maxDatagram {
            throw StreamError.datagramTooLarge
        }
        cond.lock()
        let err = streamErr
        let gone = resetSent || resetRecv || writeClosed
        cond.unlock()
        if let err { throw err }
        if gone { throw StreamError.closed }
        if let direct = c.cfg.sendDatagramPacket {
            if !direct(id, data) {
                throw StreamError.closed
            }
            c.recordDirectDatagramSent()
            return
        }
        try c.enqueueDatagram(stream: self, payload: data)
    }

    public func readDatagram(timeoutSeconds: Double? = nil) throws -> Data {
        let deadline: Date? = timeoutSeconds.map {
            Date().addingTimeInterval(SafeNumeric.seconds($0, cap: 3600))
        }
        cond.lock()
        dgRead = true
        while true {
            if !datagramsIn.isEmpty {
                let d = datagramsIn.removeFirst()
                datagramsInBytes = max(0, datagramsInBytes - d.count)
                cond.unlock()
                return d
            }
            if finRecv {
                cond.unlock()
                return Data()
            }
            if let err = streamErr {
                cond.unlock()
                throw err
            }
            if readClosed {
                cond.unlock()
                throw StreamError.closed
            }
            if let deadline {
                waiterCount += 1
                let signaled = cond.wait(until: deadline)
                waiterCount -= 1
                if !signaled && datagramsIn.isEmpty && !finRecv && streamErr == nil && !readClosed {
                    cond.unlock()
                    throw StreamError.timeout
                }
            } else {
                waiterCount += 1
                cond.wait()
                waiterCount -= 1
            }
        }
    }

    /// Current buffered inbound datagram bytes on this stream (for testing/telemetry).
    public var bufferedDatagramBytes: Int {
        cond.lock()
        defer { cond.unlock() }
        return datagramsInBytes
    }

    // MARK: - Non-Blocking API (LocalTCPBridge)

    public var availableWriteCapacity: Int {
        cond.lock()
        defer { cond.unlock() }
        if streamErr != nil || writeClosed { return 0 }
        let cap = max(0, sendBufferLimit - sendQ.count)
        if cap == 0 {
            writeBackpressured = true
        }
        return cap
    }

    public var bufferedReadBytes: Int {
        cond.lock()
        defer { cond.unlock() }
        return readQ.count
    }

    /// Buffered unsent bytes (internal, for testing/telemetry).
    var bufferedSendBytes: Int {
        cond.lock()
        defer { cond.unlock() }
        return sendQ.count
    }

    /// Buffered out-of-order segment count/bytes (for testing/telemetry).
    public var bufferedOutOfOrder: (segments: Int, bytes: Int) {
        cond.lock()
        defer { cond.unlock() }
        return (segs.count, segBytes)
    }

    /// Reset code + origin for flow-close attribution (Build 98).
    public var resetDescription: String? {
        cond.lock()
        defer { cond.unlock() }
        return lastResetDescription
    }

    public func writeNonBlocking(_ data: Data) -> Int {
        guard !data.isEmpty else { return 0 }
        var shouldSignal = false
        var targetConn: StreamConn?
        cond.lock()
        if streamErr != nil || writeClosed || conn == nil {
            cond.unlock()
            return -1
        }
        let room = max(0, sendBufferLimit - sendQ.count)
        let take = min(room, data.count)
        if take < data.count || sendQ.count + take >= sendBufferLimit {
            writeBackpressured = true
        }
        if take > 0 {
            let had = sendQ.count
            if take == data.count {
                sendQ.push(data)
            } else {
                let s = data.startIndex
                sendQ.push(Data(data[s..<s.advanced(by: take)]))
            }
            if had == 0 {
                shouldSignal = true
                targetConn = conn
            }
        }
        cond.unlock()
        if shouldSignal {
            targetConn?.signal()
        }
        return take
    }

    public func readNonBlocking(maxBytes: Int = 32768) -> NonBlockingReadResult {
        readChunkAndState(maxBytes: maxBytes).result
    }

    public func readChunkAndState(maxBytes: Int = 32768) -> ReadAndStateResult {
        var needSignal = false
        var mayFinish = false
        var targetConn: StreamConn?
        cond.lock()
        let result: NonBlockingReadResult
        if readQ.count > 0 {
            let prev = consumed
            let out = readQ.read(maxBytes: maxBytes)
            if !resetRecv && !resetSent {
                consumed &+= UInt64(out.count)
            }
            if tellDueLocked(maxPacket: initialMSS)
                || (prev >> 18) != (consumed >> 18)
            {
                needSignal = true
                targetConn = conn
            }
            if readQ.count == 0 && finRecv && recvNext >= recvFinOff {
                mayFinish = true
                targetConn = conn
            }
            result = .data(out)
        } else if finRecv && recvNext >= recvFinOff {
            mayFinish = true
            targetConn = conn
            result = .eof
        } else if let err = streamErr {
            result = .error(err)
        } else if readClosed {
            result = .error(.closed)
        } else {
            result = .wouldBlock
        }
        let remRead = readQ.count
        let writeCap = (streamErr != nil || writeClosed) ? 0 : max(0, sendBufferLimit - sendQ.count)
        if writeCap == 0 && streamErr == nil && !writeClosed {
            writeBackpressured = true
        }
        cond.unlock()
        if mayFinish {
            targetConn?.noteStreamMayFinish()
        } else if needSignal {
            targetConn?.signal()
        }
        return ReadAndStateResult(result: result, remainingReadBytes: remRead, availableWriteCapacity: writeCap)
    }

    public func closeWrite() {
        cond.lock()
        writeClosed = true
        signalWaitersLocked()
        let targetConn = conn
        cond.unlock()
        targetConn?.noteStreamMayFinish()
    }

    public func close() {
        cond.lock()
        writeClosed = true
        readClosed = true
        if !resetRecv && !resetSent {
            // Credit everything received (readQ + OOO segments),
            // not just readQ, or conn credit leaks (S3).
            consumed = max(consumed, recvHigh)
        }
        readQ.reset()
        segs.removeAll(keepingCapacity: false)
        segBytes = 0
        resetSendQLocked()
        datagramsIn.removeAll(keepingCapacity: false)
        datagramsInBytes = 0
        let obs = observer
        observer = nil
        signalWaitersLocked()
        let targetConn = conn
        cond.unlock()
        targetConn?.noteStreamMayFinish()
        obs?()
    }

    public func reset(code: UInt8 = 0) {
        cond.lock()
        writeClosed = true
        readClosed = true
        writeOffLocked()
        readQ.reset()
        resetSendQLocked()
        datagramsIn.removeAll(keepingCapacity: false)
        datagramsInBytes = 0
        if !resetSent && !resetRecv {
            wantReset = true
            resetCode = code
        }
        if streamErr == nil {
            streamErr = .reset(code: code)
        }
        let obs = observer
        observer = nil
        let targetConn = conn
        signalWaitersLocked()
        cond.unlock()
        targetConn?.signal()
        obs?()
    }

    /// Ordered reset (`Stream.Cut()` in `third_party/tsubasa/internal/stream/stream.go`, v312.25):
    /// delivers whatever bytes are already queued and fit in the peer's window before sending `RESET`.
    public func cut(code: UInt8 = 3) {
        cond.lock()
        if !resetSent && !resetRecv && !wantReset {
            cutRequested = true
            resetCode = code
        }
        if streamErr == nil {
            streamErr = .reset(code: code)
        }
        let obs = observer
        let targetConn = conn
        signalWaitersLocked()
        cond.unlock()
        targetConn?.signal()
        obs?()
    }

    // MARK: - Internal Helpers (Called by StreamConn on `connQueue`)

    func fail(_ err: StreamError) {
        cond.lock()
        if streamErr == nil {
            streamErr = err
        }
        let obs = observer
        signalWaitersLocked()
        cond.unlock()
        obs?()
    }

    func withLock<T>(_ body: () -> T) -> T {
        cond.lock()
        defer { cond.unlock() }
        return body()
    }

    func announceOpenIfNeeded(addr newAddr: String) -> Bool {
        cond.lock()
        defer { cond.unlock() }
        let announce = !accepted
        remoteAddr = newAddr
        accepted = true
        return announce
    }

    func pushDatagram(_ payload: Data) -> (overrun: Bool, notify: (@Sendable () -> Void)?) {
        cond.lock()
        var overrun = false
        var notify: (@Sendable () -> Void)?
        if !resetRecv && !resetSent && !readClosed {
            let limit = dgRead ? maxDatagramsInBytes : maxDatagramsYetBytes
            while !datagramsIn.isEmpty && datagramsInBytes + payload.count > limit {
                let dropped = datagramsIn.removeFirst()
                datagramsInBytes = max(0, datagramsInBytes - dropped.count)
                overrun = true
            }
            if payload.count <= limit {
                datagramsIn.append(payload)
                datagramsInBytes += payload.count
                signalWaitersLocked()
                notify = observer
            } else {
                overrun = true
            }
        }
        cond.unlock()
        return (overrun, notify)
    }

    func finOffLocked() -> UInt64 {
        sendNext &+ UInt64(sendQ.count)
    }

    /// Sender-side paused-stream bound (`stream.go:271`): limits each stream since the peer
    /// last sent `fMaxData` for it to at most 1/4 of remaining connection credit so paused
    /// downloads can never exhaust `connWindow` and starve new streams.
    func sendLimitLocked(left: UInt64) -> UInt64 {
        let sentSinceHeard = sendNext >= heardAt ? (sendNext - heardAt) : 0
        let fairShare = heardAt &+ (left &+ sentSinceHeard) / 4
        return min(peerMax, sendNext &+ left, fairShare)
    }

    func finQueuedLocked() -> Bool {
        writeClosed && !cutRequested
    }

    func hasSendableLocked(left: UInt64) -> Bool {
        if resetSent || resetRecv || wantReset { return false }
        if local && !openSent { return true }
        let fo = finOffLocked()
        if sendNext < fo && sendNext < sendLimitLocked(left: left) { return true }
        return finQueuedLocked() && !finSent && sendNext == fo
    }

    func takeBytesLocked(into out: inout [UInt8], length: UInt64) -> Bool {
        let n = Int(length)
        if n > 0 {
            sendQ.appendAt(into: &out, offset: 0, length: n)
            sendQ.discard(n)
            sendNext &+= length
            unackedBytes &+= length
        }
        if !fed {
            fed = true
            return true
        }
        return false
    }

    func wakeWriterAfterTurn() -> (@Sendable () -> Void)? {
        cond.lock()
        fed = false
        signalWaitersLocked()
        var obs: (@Sendable () -> Void)? = nil
        if writeBackpressured && sendQ.count < sendBufferLimit {
            writeBackpressured = false
            obs = observer
        }
        cond.unlock()
        return obs
    }

    func consumedTotalLocked() -> UInt64 {
        consumed
    }

    func writeOffLocked() {
        consumed = max(consumed, recvHigh)
        segs.removeAll(keepingCapacity: false)
        segBytes = 0
    }

    func windowLocked(maxPacket: Int) -> UInt64 {
        guard tookAt != nil else {
            return streamWindowLimit
        }
        var w = 4 &* pace
        w &+= w / (StreamConn.windowStep - 1)
        let floor = UInt64(CCRate.initCwndPackets * max(1200, maxPacket))
        return min(max(w, floor), streamWindowLimit)
    }

    /// Hole-aware reader progress (`stream.go:kept()`, v312.25): bytes arrived ahead of a loss hole
    /// are credited when the application has fewer than `step` unread bytes waiting ahead of the hole.
    func keptLocked() -> UInt64 {
        let unread = recvNext >= consumed ? (recvNext - consumed) : 0
        if unread >= max(step, 1) {
            return consumed
        }
        let aheadOfHole = recvHigh > recvNext ? (recvHigh - recvNext) : 0
        return consumed &+ aheadOfHole
    }

    /// Upstream v314.03 (PR #97): a reset stream sends nothing more, so its buffered
    /// send bytes are released at once instead of lingering until reap.
    func resetSendQLocked() {
        sendQ.reset()
    }

    func recvLimitLocked(maxPacket: Int) -> UInt64 {
        keptLocked() &+ windowLocked(maxPacket: maxPacket)
    }

    /// Upstream v314.03 (PR #90): check the cheap `kept >= said + step` leg first and
    /// only compute the reader-paced window when it does not already settle the answer.
    /// `keptLocked`/`windowLocked` are pure, so this is behaviour-identical to the old
    /// order (which also computed `keptLocked` twice via `recvLimitLocked`).
    func tellDueLocked(maxPacket: Int) -> Bool {
        let kept = keptLocked()
        if kept >= said &+ step {
            return true
        }
        let win = windowLocked(maxPacket: maxPacket)
        return kept &+ win >= recvMax &+ win / StreamConn.windowStep
    }

    func readerPaceLocked(now: ContinuousClock.Instant, rttSeconds: Double) {
        guard rttSeconds > 0 else { return }
        let curKept = keptLocked()
        guard let prevAt = tookAt else {
            pace = streamWindowLimit * (StreamConn.windowStep - 1) / (4 * StreamConn.windowStep)
            took = curKept
            tookAt = now
            return
        }
        let elapsed = durationSeconds(now - prevAt)
        guard elapsed >= rttSeconds else { return }
        let trips = UInt64(elapsed / rttSeconds)
        guard trips > 0 else { return }
        let progressed = max(curKept, took)
        let readPerTrip = (progressed - took) / trips
        let decayed = trips >= 63 ? 0 : (pace >> trips)
        pace = max(readPerTrip, decayed)
        took = progressed
        tookAt = now
    }

    func finishedLocked() -> Bool {
        if resetRecv || (resetSent && resetAcked) {
            return true
        }
        let sendDone = writeClosed && finAcked && sendQ.count == 0 && unackedBytes == 0
        let recvDone = finRecv && recvNext >= recvFinOff && (readClosed || readQ.count == 0)
        return sendDone && recvDone
    }

    func trimIdleMemory() {
        cond.lock()
        sendQ.trimIdleCapacity()
        readQ.trimIdleCapacity()
        if segs.isEmpty && segs.capacity > 16 {
            segs.removeAll(keepingCapacity: false)
        }
        if datagramsIn.isEmpty && datagramsIn.capacity > 16 {
            datagramsIn.removeAll(keepingCapacity: false)
        }
        cond.unlock()
    }

    func flushDeferredWake() {
        cond.lock()
        signalWaitersLocked()
        cond.unlock()
    }

    /// Build 98: ingest order aligned to official Go `onStreamData`:
    /// stream-past first (no credit), then credit recvHigh/connRecvd,
    /// then conn-past judged on the credited total (credit is returned
    /// even when resetting, so connection window never leaks). Every
    /// reset carries a branch description for attribution; the wire
    /// code is unchanged (2 = flowControl, as official).
    func ingestData(off: UInt64, data: Data, fin: Bool, connRemaining: UInt64 = .max, deferSignal: Bool = false) -> (deltaHigh: UInt64, resetCode: UInt8?, notify: (@Sendable () -> Void)?, accepted: Bool, needWake: Bool, resetReason: String?) {
        let (end, overflow) = off.addingReportingOverflow(UInt64(data.count))
        if overflow {
            return (0, StreamResetCode.flowControl, nil, false, false, "local-overflow off=\(off) len=\(data.count)")
        }
        cond.lock()
        let grace = max(StreamConfig.protocolInitialStreamWindow, streamWindowLimit) - streamWindowLimit
        let streamPast = end > recvMax &+ grace
        if resetRecv || resetSent || wantReset {
            var deltaHigh: UInt64 = 0
            if !streamPast && end > recvHigh {
                deltaHigh = end - recvHigh
                recvHigh = end
            }
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, nil, nil, true, false, nil)
        }
        if streamPast {
            let reason = "local-stream-past off=\(off) end=\(end) recvNext=\(recvNext) recvHigh=\(recvHigh) recvMax=\(recvMax) grace=\(grace) segBytes=\(segBytes) segs=\(segs.count) consumed=\(consumed)"
            cond.unlock()
            return (0, StreamResetCode.flowControl, nil, false, false, reason)
        }
        var deltaHigh: UInt64 = 0
        if end > recvHigh {
            deltaHigh = end - recvHigh
            recvHigh = end
        }
        if deltaHigh > connRemaining {
            let reason = "local-conn-past off=\(off) end=\(end) deltaHigh=\(deltaHigh) connRemaining=\(connRemaining) recvNext=\(recvNext) recvHigh=\(recvHigh) recvMax=\(recvMax) segBytes=\(segBytes) segs=\(segs.count) consumed=\(consumed)"
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, StreamResetCode.flowControl, nil, false, false, reason)
        }
        if readClosed && end > recvNext && !data.isEmpty {
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, StreamResetCode.stopped, nil, true, false, "local-read-closed off=\(off) end=\(end) recvNext=\(recvNext)")
        }
        // FIN semantics (S4): data past a received FIN, a second
        // FIN at a different offset, or a FIN below already-received
        // data are protocol violations.
        if finRecv && end > recvFinOff {
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, StreamResetCode.flowControl, nil, false, false,
                    "local-data-after-fin end=\(end) finOff=\(recvFinOff)")
        }
        if fin && finRecv && end != recvFinOff {
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, StreamResetCode.flowControl, nil, false, false,
                    "local-duplicate-fin end=\(end) finOff=\(recvFinOff)")
        }
        if fin && end < recvHigh {
            writeOffLocked()
            cond.unlock()
            return (deltaHigh, StreamResetCode.flowControl, nil, false, false,
                    "local-fin-below-high end=\(end) recvHigh=\(recvHigh)")
        }
        var delivered = false
        if end > recvNext && !data.isEmpty {
            if off > recvNext {
                if let fail = keepSegmentLocked(off: off, data: data) {
                    let reason = "local-\(fail) off=\(off) end=\(end) recvNext=\(recvNext) recvHigh=\(recvHigh) recvMax=\(recvMax) segBytes=\(segBytes) segs=\(segs.count) segCapBytes=\(maxOutOfOrderBytes) segCapCount=\(maxOutOfOrderSegments) consumed=\(consumed)"
                    writeOffLocked()
                    cond.unlock()
                    return (deltaHigh, StreamResetCode.flowControl, nil, false, false, reason)
                }
            } else {
                let skip = Int(recvNext - off)
                let slice: Data = skip == 0 ? data : data[data.startIndex.advanced(by: skip)...]
                deliverLocked(slice)
                delivered = true
                var drainedSegs = 0
                while drainedSegs < segs.count, segs[drainedSegs].off <= recvNext {
                    let first = segs[drainedSegs]
                    segBytes -= first.bytes
                    for piece in first.pieces(from: recvNext) {
                        deliverLocked(piece)
                    }
                    drainedSegs += 1
                }
                if drainedSegs > 0 { segs.removeFirst(drainedSegs) }
            }
        }
        if fin {
            finRecv = true
            recvFinOff = end
        }
        let notify: (@Sendable () -> Void)? = (delivered || fin) ? observer : nil
        let needWake = (delivered || fin) && waiterCount > 0
        if needWake && !deferSignal {
            cond.broadcast()
        }
        cond.unlock()
        return (deltaHigh, nil, notify, true, needWake && deferSignal, nil)
    }

    private func deliverLocked(_ chunk: Data) {
        guard !chunk.isEmpty else { return }
        if !readClosed {
            readQ.push(chunk)
        } else {
            consumed &+= UInt64(chunk.count)
        }
        recvNext &+= UInt64(chunk.count)
    }

    /// Buffer ahead-of-hole bytes as non-overlapping segments, merging
    /// contiguous/overlapping arrivals into neighbours so segBytes is
    /// always unique bytes and segment count is the number of holes,
    /// not the number of frames (Build 98; official Go stores unbounded,
    /// bounded by the connection window — caps here match that bound).
    /// Returns a failure branch name, or nil on success.
    private func keepSegmentLocked(off: UInt64, data: Data) -> String? {
        let newEnd = off &+ UInt64(data.count)
        var lo = 0
        var hi = segs.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if segs[mid].off < off { lo = mid + 1 } else { hi = mid }
        }
        // Merge into previous segment when it overlaps or touches.
        if lo > 0, segs[lo - 1].end >= off {
            let prevEnd = segs[lo - 1].end
            if prevEnd >= newEnd { return nil }
            var added = Int(newEnd - prevEnd)
            var mergedEnd = newEnd
            var swallowEnd = lo
            var swallowedBytes = 0
            var tailPieces: [Data] = []
            while swallowEnd < segs.count, segs[swallowEnd].off <= mergedEnd {
                let seg = segs[swallowEnd]
                if seg.end <= mergedEnd {
                    swallowedBytes += seg.bytes
                } else {
                    tailPieces = seg.pieces(from: mergedEnd)
                    added += Int(seg.end - mergedEnd)
                    swallowedBytes += seg.bytes
                    mergedEnd = seg.end
                }
                swallowEnd += 1
            }
            if segBytes + added - swallowedBytes > maxOutOfOrderBytes { return "ooo-bytes" }
            let tail = Data(data[data.startIndex.advanced(by: Int(prevEnd - off))...])
            // Coalesce small tails into the last chunk (M10).
            if tail.count < 4096, let last = segs[lo - 1].chunks.last,
               last.count + tail.count <= 4096 {
                segs[lo - 1].chunks[segs[lo - 1].chunks.count - 1].append(tail)
            } else {
                segs[lo - 1].chunks.append(tail)
            }
            segs[lo - 1].bytes += Int(newEnd - prevEnd)
            for piece in tailPieces {
                segs[lo - 1].chunks.append(piece)
                segs[lo - 1].bytes += piece.count
            }
            if swallowEnd > lo { segs.removeSubrange(lo..<swallowEnd) }
            segBytes += added - swallowedBytes
            return nil
        }
        // New segment; swallow/merge following segments it covers or touches.
        var added = data.count
        var mergedEnd = newEnd
        var swallowEnd = lo
        var swallowedBytes = 0
        var tailPieces: [Data] = []
        while swallowEnd < segs.count, segs[swallowEnd].off <= mergedEnd {
            let seg = segs[swallowEnd]
            if seg.end <= mergedEnd {
                swallowedBytes += seg.bytes
            } else {
                tailPieces = seg.pieces(from: mergedEnd)
                added += Int(seg.end - mergedEnd)
                swallowedBytes += seg.bytes
                mergedEnd = seg.end
            }
            swallowEnd += 1
        }
        if segBytes + added - swallowedBytes > maxOutOfOrderBytes { return "ooo-bytes" }
        if segs.count - (swallowEnd - lo) + 1 > maxOutOfOrderSegments { return "ooo-count" }
        var seg = OutOfOrderSegment(off: off, chunks: [data], bytes: data.count)
        for piece in tailPieces {
            seg.chunks.append(piece)
            seg.bytes += piece.count
        }
        if swallowEnd > lo { segs.removeSubrange(lo..<swallowEnd) }
        segs.insert(seg, at: lo)
        segBytes += added - swallowedBytes
        return nil
    }
}

// MARK: - StreamConn (v310.29 Stripe-Streams + Unified PathEstimator CC + Paused-Stream Fix + 0 Hz Idle)

public final class StreamConn: @unchecked Sendable {
    static let windowStep: UInt64 = 8
    static let creditStep: UInt64 = 32
    private static let ackEvery = 8
    private static let maxPTOProbes = 2
    private static let maxShortBurst = 256 << 10
    private static let maxBatch = 64
    private static let pacingQuantumSec: Double = 0.001
    private static let minPacketBytes = 256
    private static let noPacketPollSec: Double = 0.020

    private struct CtrlFrame {
        let type: StreamFrameType
        var id: UInt64 = 0
        var max: UInt64 = 0
        var off: UInt64 = 0
        var code: UInt8 = 0
    }

    private struct SentFrame {
        let type: StreamFrameType
        var id: UInt64 = 0
        var off: UInt64 = 0
        var len: UInt64 = 0
        var fin: Bool = false
        var max: UInt64 = 0
        var code: UInt8 = 0
    }

    private final class SentPacket {
        let pn: UInt64
        let at: ContinuousClock.Instant
        let size: Int
        let frames: [SentFrame]
        let mark: UInt64
        let path: UInt8

        weak var stripe: SenderStripe? = nil
        var isRepair: Bool = false
        /// The local send path refused this packet (EAGAIN/ENOBUFS/
        /// held-full/closed): it never left the device (audit P0-14).
        var localDropped: Bool = false
        var ownBytes: Data? = nil
        var must: Bool = false
        var isIn: Bool = false

        init(pn: UInt64, at: ContinuousClock.Instant, size: Int, frames: [SentFrame], mark: UInt64, path: UInt8 = 0) {
            self.pn = pn
            self.at = at
            self.size = size
            self.frames = frames
            self.mark = mark
            self.path = path
        }
    }

    private final class SenderStripe {
        let first: UInt64
        var span: UInt64 = 0
        var k: Int = 0
        var path: UInt8 = 0
        var members: [SentPacket] = []
        var size: Int = 0
        var longest: Int = 0
        var reps: [SentPacket] = []
        var heard: Int = 0
        var closed: Bool = false
        var done: Bool = false
        var touched: Bool = false
        var brief: Bool = false
        /// Holds data of a stream let go before one that had sent more
        /// lately (official `stripe.sooner`).
        var sooner: Bool = false
        /// Holds nothing of a download's (official `stripe.beside`): of
        /// the brief kind on the wire, sharing the open brief stripe slot,
        /// but not a datagram stripe — it is made certain, never given up.
        var beside: Bool = false
        var uncut: Bool = false
        var began: ContinuousClock.Instant = .now

        var block: FECBlock? = nil
        var nextR: Int = 0

        var fly: Int = 0
        var must: Int = 0
        var repFly: Int = 0
        var got: Int = 0
        var repGot: Int = 0

        var aim: Double = 0
        var ahead: Bool = false
        var poke: Int = 0
        var queued: Bool = false
        var tail: Bool = false
        var burstRate: Double = 0

        init(first: UInt64, brief: Bool = false, path: UInt8 = 0, now: ContinuousClock.Instant = .now) {
            self.first = first
            self.brief = brief
            self.path = path
            self.began = now
        }

        @inline(__always)
        var cut: Int { uncut ? 1 : 2 }

        @inline(__always)
        func missing() -> Int { max(k - fly - got, 0) }

        @inline(__always)
        func need() -> Int { cut * missing() - repGot }

        @inline(__always)
        func settled() -> Bool {
            if !closed || fly > 0 { return false }
            if missing() == 0 { return true }
            return must == 0 && repFly == 0 && aim == 0 && poke == 0
        }

        /// Official `stripe.sure`: brief, beside, small, and short sooner
        /// stripes are made certain; the rest only sure.
        @inline(__always)
        func sureConfidence() -> Double {
            if brief || beside || size <= StreamStripeConstants.smallBytes
                || (sooner && members.count <= StreamStripeConstants.atOnce) {
                return StreamStripeConstants.certain
            }
            return StreamStripeConstants.sure
        }

        /// Official `stripe.waited`: somebody waits for this stripe by itself.
        @inline(__always)
        func waitedStripe() -> Bool {
            brief || sooner || size <= StreamStripeConstants.smallBytes
        }
    }

    private struct OutDatagram {
        let stream: TsubasaStream
        let payload: Data
        let at: ContinuousClock.Instant
    }

    private struct SharedState {
        var streams: [UInt64: TsubasaStream] = [:]
        var nextID: UInt64
        var peerWindow: UInt64 = StreamConfig.protocolInitialStreamWindow
        var closed: Bool = false
        var endedThere: Bool = false
        var stats = StreamStats()
        var wakePending: Bool = false
        var pingPending: Bool = false
        var reapPending: Bool = false
        var dgOut: [OutDatagram] = []
        var dgSent: UInt64 = 0
        var dgDropped: UInt64 = 0
        var lossPermille: UInt32 = 0
        var timerDisarmed: Bool = true
        var lastActivityAt: ContinuousClock.Instant = .now
    }

    private enum TurnKind {
        case packet
        case timer
        case signal
    }

    let cfg: StreamConfig
    private let sharedLock: OSAllocatedUnfairLock<SharedState>
    private let connQueue = DispatchQueue(label: "com.yamabiko.stream.conn", qos: .userInitiated, autoreleaseFrequency: .workItem)
    private var deadlineTimer: DispatchSourceTimer?

    private let acceptCond = NSCondition()
    private var acceptQueue: [TsubasaStream] = []
    private var acceptClosed: Bool = false

    // Owned strictly by `connQueue`:
    private var pn: UInt64 = 0
    private var unacked: [SentPacket] = []
    private var unackedHead: Int = 0
    private var listed: Int = 0
    private var settledBytes: UInt64 = 0

    // Unified tunnel path account (refreshed in `look()` at each turn start)
    private var path: PathEstimator
    private var pv = CCView()
    private var fated: UInt64 = 0
    private var lostSeen: UInt64 = 0
    private var limited: Bool = false
    private var heldAt: ContinuousClock.Instant? = nil

    private var ptoCount: Int = 0
    private var lastEliciting: ContinuousClock.Instant?
    private var probesDue: Int = 0
    private var nextSend: ContinuousClock.Instant = .now

    private var elicitedNoAck: Int = 0
    private var ackThresh: Int = ackEvery
    private var ackDelay: Double
    private var peerAfSeq: UInt64 = 0
    private var afSeq: UInt64 = 0
    private var afThresh: Int = 0
    private var afDelay: Double = 0
    private var ackDue: ContinuousClock.Instant?
    private var ackNow: Bool = false
    /// Pure-ACK report bytes emitted since the last paced data packet (`internal/stream/conn.go:spoken`, v313.33).
    private var spoken: Int = 0

    private var connPeerMax: UInt64 = StreamConfig.protocolInitialConnWindow
    private var connTold: Bool = false
    private var windowsDue: Bool
    private var connSent: UInt64 = 0
    private var connRecvMax: UInt64
    private var connRecvd: UInt64 = 0
    private var connConsumed: UInt64 = 0
    private var connConsumedBase: UInt64 = 0
    private var ctrl: [CtrlFrame] = []

    private var lastRecv: ContinuousClock.Instant = .now
    private var lastSendAt: ContinuousClock.Instant = .now
    private var pingDue: Bool = false
    private var armedTimerTarget: ContinuousClock.Instant?
    private var armedTimerDisarmed: Bool = true
    private var lastPublishAt: ContinuousClock.Instant?
    private var lastReapAt: ContinuousClock.Instant?
    private var needReap: Bool = false

    private var sentBytes: UInt64 = 0
    private var sentPackets: UInt64 = 0
    private var packetTurns: UInt64 = 0
    private var timerTurns: UInt64 = 0
    private var signalTurns: UInt64 = 0
    private var flushes: UInt64 = 0
    private var fedStreams: [TsubasaStream] = []
    private var outq: [Data] = []
    private var outFiller: [Bool] = []
    private var outPNs: [UInt64] = []
    /// PNs whose batch flush failed before their SentPacket existed.
    private var pendingLocalDrops: Set<UInt64> = []
    private var outPath: UInt8 = 0
    private var headLen: Int = 0
    private var rxFrames: [StreamWireFrame] = []
    private var rebuiltFrames: [StreamWireFrame] = []
    private var txScratch: [UInt8] = []
    private var ackScratch: [UInt8] = []

    // Path, reverse-way loss sizing, haste burst pacer, spells, and Cap312 multi-path lanes
    private var loss = StreamLossShare()
    private var back = StreamLossShare()
    private var spells = StreamSpells()
    private var haste = StreamHaste()
    private var peerLostAgain: Double = 0
    private var wideTallyAt: ContinuousClock.Instant? = nil
    private var lanes: [UInt8: StreamLane] = [:]
    private var mainLane: StreamLane? = nil
    private var activeLanePath: UInt8 = 0
    /// Spread limit from the link (0 = unlimited): main + at most
    /// spread-1 helps (or one trial) carry data; the rest only report.
    /// Which lanes help is persistent per-lane state earned in `widen`
    /// (heard on their own line, or a trial), never re-chosen per turn.
    private var spreadLimit: Int = 0
    /// The lane being tried as a help, and the long-backlog state that
    /// gates widening (official `trial`/`long`/`longFrom`).
    private var trial = StreamTrial()
    private var longBacklog: Bool = false
    private var longFrom: ContinuousClock.Instant? = nil
    /// When the main path was last told to look for more itself before a
    /// trial starts (official `View.Sought` + `Seek`; the Swift account
    /// has neither, so the timing is kept here and no probe is forced).
    private var mainSoughtAt: ContinuousClock.Instant? = nil
    /// Lane an `another` admission forced the next packet onto.
    private var forcedLanePath: UInt8? = nil
    /// Per-path stream counters (diagnostics): prove whether multi-path
    /// actually spreads, and on which path data/repairs/reports ride.
    private struct PathCounters {
        var txDataPkts: UInt64 = 0
        var txDataBytes: UInt64 = 0
        var txRepairPkts: UInt64 = 0
        var txReportPkts: UInt64 = 0
        var rxMemberPkts: UInt64 = 0
        var rxMemberBytes: UInt64 = 0
        var rxRepairPkts: UInt64 = 0
    }
    private var pathCounters: [UInt8: PathCounters] = [:]
    private var sourcesIn: UInt64 = 0
    private var sourcesInBytes: UInt64 = 0
    private var repairBytesIn: UInt64 = 0
    private var dupIn: UInt64 = 0
    private var dgRecv: UInt64 = 0
    private var dgOverrun: UInt64 = 0
    private var newData: Bool = false
    private var backlog: UInt64 = 0
    private var burstLeft: Int = 0
    private var burstRate: Double = 0
    private var lostCount: UInt64 = 0
    private var ptoTotal: UInt64 = 0

    // Sender stripes (main + Cap312 brief datagram stripes)
    private var stripes: [SenderStripe] = []
    private var briefs: [SenderStripe] = []
    private var live: Int = 0
    /// Build 96: open stripe per lane (official `lane.open`). A single
    /// global open stripe mixed members from every path into one stripe,
    /// breaking the receiver's same-path/same-kind stripe attribution
    /// (`setBegun`) and sizing repairs by the wrong path's loss.
    private var openStripes: [UInt8: SenderStripe] = [:]
    /// Open brief-kind stripe per lane: datagrams, or what goes beside a
    /// download. One of each kind may be open on a path (official
    /// `open`/`openBrief`); the far end takes two.
    private var openBriefs: [UInt8: SenderStripe] = [:]
    private var briefDues: [UInt8: ContinuousClock.Instant] = [:]
    /// Most any stream has sent lately, and one round trip's worth of the
    /// widest lane (official `busiest`/`worth`), rebuilt each send turn.
    private var busiestLately: UInt64 = 0
    private var worthBytes: UInt64 = 0
    /// Classification of the packet being built (official `sooner`/`beside`).
    private var packetSooner = false
    private var packetBeside = false
    /// Streams with something to send, least-sent-lately first (official
    /// `ready`); `fill` removes the exhausted and reorders by lately.
    private var readyStreams: [TsubasaStream] = []
    private var briefAt: ContinuousClock.Instant? = nil
    private var briefGapSec: Double = StreamStripeConstants.briefSpanSec
    private var touchedStripes: [SenderStripe] = []
    private var supply: [SenderStripe] = []
    /// Quiet/certify per lane (official `lane.quiet*`/`certify`): one
    /// lane's stop closes and certifies only its own stripes.
    private var laneQuiet: [UInt8: StreamLaneQuiet] = [:]
    private var lastMember: UInt64 = 0
    private var peerMark: UInt64 = 0
    private var markPingedMember: UInt64 = 0
    private var markDue: ContinuousClock.Instant? = nil
    private var repairsSent: UInt64 = 0
    private var repairedStripes: UInt64 = 0
    private var stripesClosed: UInt64 = 0
    private var stripePackets: UInt64 = 0

    // Receiver stripes & report repetition state (`retell` / `news` / `repeating`)
    private var store: StreamRecvStore
    private var sets: [StreamRecvSet] = []
    private var arr = StreamArrivals()
    private var far = StreamFarState()
    private var ways: [UInt8: UInt64] = [:]
    private var tellWhole: Int = 0
    private var news: Bool = false
    private var retell: Int = 0
    private var repeating: Bool = false
    private var rebuiltCount: UInt64 = 0
    private var repairsIn: UInt64 = 0
    private var repairsLate: UInt64 = 0
    private var repairsOver: UInt64 = 0
    // Deadlock & runaway-repair circuit-breaker state (owned strictly by `connQueue`)
    private var recvCapDrops: Int = 0
    /// Coded repair bytes retained across recv sets (audit M9).
    private var repairCodedBytes: Int = 0
    private let budgetOwner = "streamconn-\(UUID().uuidString)"
    private var recvCapDropSince: ContinuousClock.Instant? = nil
    private var recvCapDropBase: UInt64 = 0
    private var recvCapDropLastAt: ContinuousClock.Instant? = nil
    private var idleRepairBytes: UInt64 = 0
    /// Unsolvable-stripe breaker: 16 within 60s trips; older failures decay.
    private var unsolvableStripes = CircuitBreakerWindow(windowSeconds: 60)
    private var lateResetSentAt: [UInt64: ContinuousClock.Instant] = [:]
    /// Build 98 reset attribution log throttle (first + every 16th).
    private var resetLogCount: Int = 0
    private func logResetThrottled(_ message: String) {
        resetLogCount += 1
        if resetLogCount == 1 || resetLogCount % 16 == 0 {
            cfg.log?("stream: reset #\(resetLogCount) \(message)")
        }
    }

    private struct GoneStream {
        let at: ContinuousClock.Instant
        var high: UInt64
    }
    private var forgotten: [UInt64: GoneStream] = [:]
    /// FIFO expiry queue for forgotten closed streams (upstream PR #61, O(1) amortized eviction).
    private var goneOrder: [UInt64] = []
    private var goneHead: Int = 0

    private struct EarlyDatagram {
        let streamID: UInt64
        let payload: Data
        let at: ContinuousClock.Instant
    }
    private var earlyDatagrams: [EarlyDatagram] = []

    public init(config: StreamConfig) {
        self.cfg = config
        self.ackDelay = config.maxAckDelaySeconds
        self.windowsDue = (config.streamWindow != StreamConfig.protocolInitialStreamWindow)
            || (config.connWindow != StreamConfig.protocolInitialConnWindow)
        self.connRecvMax = config.connWindow
        self.store = StreamRecvStore(maxSpan: config.maxRecvSpan)
        let initialPath = config.path()
        self.path = initialPath
        self.sharedLock = OSAllocatedUnfairLock(
            initialState: SharedState(nextID: config.client ? 1 : 2)
        )

        self.pv = initialPath.view()
        self.fated = self.pv.fated
        self.lostSeen = self.pv.lost
        self.limited = self.pv.limitedUntil > 0
        if let r = config.resume {
            initialPath.resume(r)
            self.loss.remember(max(r.seen, r.loss))
        }

        let timer = DispatchSource.makeTimerSource(queue: connQueue)
        timer.schedule(deadline: .distantFuture)
        timer.setEventHandler { [weak self] in
            self?.onDeadlineTimerFired()
        }
        self.deadlineTimer = timer
        timer.resume()
    }

    private func onDeadlineTimerFired() {
        armedTimerDisarmed = true
        armedTimerTarget = nil
        sharedLock.withLock { $0.timerDisarmed = true }
        step(inbound: [], kind: .timer)
    }

    public var isClient: Bool { cfg.client }
    public var isClosed: Bool { sharedLock.withLock { $0.closed } }
    /// Official `Conn.EndedThere`: the far end ended this connection and said so (fGone).
    public var endedThere: Bool { sharedLock.withLock { $0.endedThere } }
    public var openStreamCount: Int { sharedLock.withLock { $0.streams.count } }
    public var stats: StreamStats { sharedLock.withLock { $0.stats } }

    /// Builds an immediate standalone `fGone (0x0F)` farewell packet (`stream.Farewell`, v313.05).
    public static func farewell() -> Data {
        StreamWireCodec.reportPart([StreamFrameType.gone.rawValue])
    }

    /// Reports whether `packet` is a standalone `fGone (0x0F)` farewell report packet (`pn == 0`).
    public static func isFarewell(_ packet: Data) -> Bool {
        guard let parsed = StreamWireCodec.parsePacket(packet), parsed.pn == 0 else {
            return false
        }
        return parsed.frames.contains { $0.type == .gone }
    }

    /// Reports whether `packet` carries an `fOpen (0x05)` frame (opening a new stream on a new/reloaded connection).
    public static func begins(_ packet: Data) -> Bool {
        guard let parsed = StreamWireCodec.parsePacket(packet) else { return false }
        return parsed.frames.contains { $0.type == .open }
    }

    /// Post-sleep / post-roam wake recovery (`stream.Conn.Astray`, v313.05):
    /// resets PTO backoff and immediately schedules a probe ping so dead connections or
    /// restarted servers recover in 1 RTT instead of waiting for exponential PTO.
    public func astray() {
        guard !isClosed else { return }
        connQueue.async { [weak self] in
            guard let self, !self.isClosed else { return }
            self.ptoCount = 0
            self.pingDue = true
            self.heldAt = nil
            self.nextSend = .now
            self.step(inbound: [], kind: .signal)
        }
    }

    /// Idle memory reclamation (`stream.Conn.Rest`, v313.05): frees scratch buffers and
    /// calls `path.rest(now:)` after `restAfterSeconds (1s)` of inactivity.
    public func rest(now: ContinuousClock.Instant = .now) {
        guard !isClosed else { return }
        connQueue.async { [weak self] in
            guard let self, !self.isClosed else { return }
            guard self.listed == 0,
                  self.openStreamCount == 0,
                  durationSeconds(now - self.lastSendAt) >= StreamConfig.restAfterSeconds,
                  durationSeconds(now - self.lastRecv) >= StreamConfig.restAfterSeconds else {
                return
            }
            if self.unackedHead == self.unacked.count {
                self.unacked.removeAll(keepingCapacity: false)
                self.unackedHead = 0
            }
            self.stripes.removeAll(keepingCapacity: false)
            self.briefs.removeAll(keepingCapacity: false)
            self.touchedStripes.removeAll(keepingCapacity: false)
            self.supply.removeAll(keepingCapacity: false)
            self.sets.removeAll(keepingCapacity: false)
            self.outq.removeAll(keepingCapacity: false)
            self.outFiller.removeAll(keepingCapacity: false)
            self.rxFrames.removeAll(keepingCapacity: false)
            self.rebuiltFrames.removeAll(keepingCapacity: false)
            self.earlyDatagrams.removeAll(keepingCapacity: false)
            self.lateResetSentAt.removeAll(keepingCapacity: false)
            // Official #108: don't let the ready list retain reset/reaped streams.
            self.readyStreams.removeAll(keepingCapacity: false)
            self.idleRepairBytes = 0
            let cutoff = now - .seconds(60)
            self.forgotten = self.forgotten.filter { $0.value.at >= cutoff }
            self.path.rest(now: now)
            for lane in self.lanes.values {
                lane.path?.rest(now: now)
            }
        }
    }

    /// Reclaims idle/oversized backing buffers immediately (called on idle transition, device sleep,
    /// and iOS `DispatchSource.makeMemoryPressureSource` warning/critical callbacks).
    public func trimMemory(aggressive: Bool = false) {
        guard !isClosed else { return }
        connQueue.async { [weak self] in
            guard let self, !self.isClosed else { return }
            if self.unackedHead >= self.unacked.count {
                self.unacked.removeAll(keepingCapacity: false)
                self.unackedHead = 0
            } else if self.unackedHead > 0 {
                self.unacked.removeFirst(self.unackedHead)
                self.unackedHead = 0
            }
            if self.outq.isEmpty && self.outq.capacity > 32 {
                self.outq.removeAll(keepingCapacity: false)
            }
            if self.outFiller.isEmpty && self.outFiller.capacity > 32 {
                self.outFiller.removeAll(keepingCapacity: false)
            }
            if self.rxFrames.isEmpty && self.rxFrames.capacity > 32 {
                self.rxFrames.removeAll(keepingCapacity: false)
            }
            if self.rebuiltFrames.isEmpty && self.rebuiltFrames.capacity > 32 {
                self.rebuiltFrames.removeAll(keepingCapacity: false)
            }
            if self.txScratch.capacity > 2048 {
                self.txScratch.removeAll(keepingCapacity: false)
            }
            if self.ackScratch.capacity > 256 {
                self.ackScratch.removeAll(keepingCapacity: false)
            }
            if aggressive {
                // Active-state trim (M2): shed queued datagrams,
                // forgotten-stream bookkeeping and non-reset ctrl
                // frames; live stream data is untouched.
                self.sharedLock.withLock { st in
                    st.dgDropped &+= UInt64(st.dgOut.count)
                    st.dgOut.removeAll(keepingCapacity: false)
                }
                self.forgotten.removeAll(keepingCapacity: false)
                self.goneOrder.removeAll(keepingCapacity: false)
                self.goneHead = 0
                self.ctrl = self.ctrl.filter { $0.type == .reset }
            }
            // Official #108: ready list is rebuilt by fill/sendAll; drop stale refs.
            self.readyStreams.removeAll(keepingCapacity: false)
            if self.earlyDatagrams.isEmpty && self.earlyDatagrams.capacity > 16 {
                self.earlyDatagrams.removeAll(keepingCapacity: false)
            }
            if aggressive {
                let cutoff = ContinuousClock.now - .seconds(15)
                self.forgotten = self.forgotten.filter { $0.value.at >= cutoff }
                if self.openStreamCount == 0 {
                    self.stripes.removeAll(keepingCapacity: false)
                    self.briefs.removeAll(keepingCapacity: false)
                    self.touchedStripes.removeAll(keepingCapacity: false)
                    self.supply.removeAll(keepingCapacity: false)
                    self.sets.removeAll(keepingCapacity: false)
                    self.repairCodedBytes = 0
                    self.lateResetSentAt.removeAll(keepingCapacity: false)
                    self.idleRepairBytes = 0
                }
            }
            let activeStreams = self.sharedLock.withLock { Array($0.streams.values) }
            for s in activeStreams {
                s.trimIdleMemory()
            }
        }
    }

    /// Delivers an inbound `CapDatagramPacket` (`0x01|token|stream_uvarint|payload`) directly
    /// to `streamID`, buffering up to 64 early datagrams if `OPEN` has not yet arrived.
    public func deliverDatagram(streamID: UInt64, payload: Data) {
        guard !isClosed else { return }
        connQueue.async { [weak self] in
            guard let self, !self.isClosed else { return }
            let now: ContinuousClock.Instant = .now
            self.lastRecv = now
            self.sharedLock.withLock { $0.lastActivityAt = now }
            if let s = self.existingStream(for: streamID) {
                let (overrun, notify) = s.pushDatagram(payload)
                if overrun { self.dgOverrun &+= 1 }
                self.dgRecv &+= 1
                notify?()
                return
            }
            // Buffer early datagrams arriving before the stream's OPEN frame.
            let cutoff = now - streamDurationFromSeconds(StreamWireConstants.earlyDatagramMaxAgeSec)
            if !self.earlyDatagrams.isEmpty {
                self.earlyDatagrams.removeAll { $0.at < cutoff }
            }
            if self.earlyDatagrams.count >= StreamWireConstants.maxEarlyDatagrams {
                self.earlyDatagrams.removeFirst()
                self.dgOverrun &+= 1
            }
            self.earlyDatagrams.append(EarlyDatagram(streamID: streamID, payload: payload, at: now))
        }
    }

    func recordDirectDatagramSent() {
        let now: ContinuousClock.Instant = .now
        sharedLock.withLock { st in
            st.dgSent &+= 1
            st.lastActivityAt = now
        }
    }

    public var packetLoss: Double {
        let permille = sharedLock.withLock { $0.lossPermille }
        return Double(permille) / 1000.0
    }

    public var isTimerDisarmed: Bool { sharedLock.withLock { $0.timerDisarmed } }

    public func dumpState() -> String {
        connQueue.sync {
            let streamsDesc = allStreamsSnapshot().map(\.debugStateSummary).joined(separator: "; ")
            return "pn=\(pn) inflight=\(pv.inFlight) window=\(pv.window) listed=\(listed) live=\(live) stripes=\(stripes.count) supply=\(supply.count) ackDue=\(ackDue != nil) settleDue=\(arr.settleDue() != nil) quietDue=\(laneQuiet.values.contains { $0.due != nil }) markDue=\(markDue != nil) keepsAlive=\(keepsAlive()) disarmed=\(armedTimerDisarmed) streams=[\(streamsDesc)]"
        }
    }

    public var idleDurationSeconds: Double {
        let last = sharedLock.withLock { $0.lastActivityAt }
        return max(0.0, durationSeconds(.now - last))
    }

    public var maxDatagram: Int {
        if let override = cfg.maxDatagramPacket {
            return max(0, override())
        }
        return cfg.maxPacket() - StreamWireConstants.datagramOverhead
    }

    /// Wakes the connection loop when the tunnel path receives a `FieldReport` (Contract #3).
    public func wake() {
        signal()
    }

    public func open(addr: String) throws -> TsubasaStream {
        guard addr.utf8.count <= 255 else {
            throw StreamError.addressTooLong
        }
        guard addr.unicodeScalars.allSatisfy({ $0.value > 0x20 && $0.value != 0x7F }) else {
            throw StreamError.addressTooLong
        }
        let s: TsubasaStream = try sharedLock.withLock { st in
            guard !st.closed else { throw StreamError.closed }
            // Local opens obey maxStreams too (S5), not just peer opens.
            guard st.streams.count < cfg.maxStreams else { throw StreamError.closed }
            let id = st.nextID
            st.nextID &+= 2
            st.lastActivityAt = .now
            let stream = TsubasaStream(conn: self, id: id, addr: addr, local: true, initialPeerWindow: st.peerWindow)
            st.streams[id] = stream
            return stream
        }
        signal()
        return s
    }

    public func accept(timeoutSeconds: Double? = nil) throws -> TsubasaStream {
        let deadline: Date? = timeoutSeconds.map { Date().addingTimeInterval($0) }
        acceptCond.lock()
        while true {
            if !acceptQueue.isEmpty {
                let s = acceptQueue.removeFirst()
                acceptCond.unlock()
                return s
            }
            if acceptClosed {
                acceptCond.unlock()
                throw StreamError.closed
            }
            if let deadline {
                let signaled = acceptCond.wait(until: deadline)
                if !signaled && acceptQueue.isEmpty && !acceptClosed {
                    acceptCond.unlock()
                    throw StreamError.timeout
                }
            } else {
                acceptCond.wait()
            }
        }
    }

    func enqueueDatagram(stream: TsubasaStream, payload: Data) throws {
        let now: ContinuousClock.Instant = .now
        try sharedLock.withLock { st in
            guard !st.closed else { throw StreamError.closed }
            // Count *and* byte ceilings on the outbound datagram queue.
            var dgBytes = st.dgOut.reduce(0) { $0 + $1.payload.count }
            while st.dgOut.count >= StreamWireConstants.maxDatagramsOut
                    || dgBytes + payload.count > 1_048_576 {
                guard let dropped = st.dgOut.first else { break }
                dgBytes -= dropped.payload.count
                st.dgOut.removeFirst()
                st.dgDropped &+= 1
            }
            st.dgOut.append(OutDatagram(stream: stream, payload: payload, at: now))
            st.lastActivityAt = now
        }
        signal()
    }

    public func receiveBatch(_ packets: [(path: UInt8, data: Data)]) {
        guard !packets.isEmpty, !isClosed else { return }
        connQueue.async { [weak self] in
            self?.step(inbound: packets, kind: .packet)
        }
    }

    public func receiveBatch(_ packets: [Data], path: UInt8 = 0) {
        guard !packets.isEmpty, !isClosed else { return }
        receiveBatch(packets.map { (path: path, data: $0) })
    }

    public func receive(_ packet: Data, path: UInt8 = 0) {
        receiveBatch([(path: path, data: packet)])
    }

    func arrivalPathTopsForTesting() -> [UInt8: UInt64] {
        connQueue.sync { arr.pathTopsSnapshot() }
    }

    func waysSnapshotForTesting() -> [UInt8: UInt64] {
        connQueue.sync { ways }
    }

    func recvCapForTesting() -> Int {
        recvCap()
    }

    public func ping() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.pingPending = true
            st.lastActivityAt = .now
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [], kind: .signal)
            }
        }
    }

    func signal() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.lastActivityAt = .now
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [], kind: .signal)
            }
        }
    }

    func noteStreamMayFinish() {
        let shouldDispatch = sharedLock.withLock { st -> Bool in
            guard !st.closed else { return false }
            st.reapPending = true
            st.lastActivityAt = .now
            if st.wakePending { return false }
            st.wakePending = true
            return true
        }
        if shouldDispatch {
            connQueue.async { [weak self] in
                self?.step(inbound: [], kind: .signal)
            }
        }
    }

    public func close() {
        NEMemoryBudget.shared.release(category: .streamRecv, owner: budgetOwner)
        NEMemoryBudget.shared.release(category: .streamSend, owner: budgetOwner)
        let streams: [TsubasaStream] = sharedLock.withLock { st in
            guard !st.closed else { return [] }
            st.closed = true
            st.timerDisarmed = true
            st.dgOut.removeAll()
            let list = Array(st.streams.values)
            st.streams.removeAll()
            return list
        }
        acceptCond.lock()
        let wasAcceptOpen = !acceptClosed
        acceptClosed = true
        let pendingAccepted = acceptQueue
        acceptQueue.removeAll()
        if wasAcceptOpen {
            acceptCond.broadcast()
        }
        acceptCond.unlock()

        for s in streams { s.fail(.closed) }
        for s in pendingAccepted { s.fail(.closed) }
        connQueue.async { [weak self] in
            self?.readyStreams.removeAll(keepingCapacity: false)
            self?.deadlineTimer?.cancel()
            self?.deadlineTimer = nil
            self?.armedTimerDisarmed = true
            self?.armedTimerTarget = nil
        }
    }

    private func gone() {
        cfg.log?("stream: peer reported packets this connection never sent; sending GONE and closing")
        let pkt = StreamWireCodec.reportPart([StreamFrameType.gone.rawValue])
        if let sb = cfg.sendBatch {
            _ = sb([pkt], [true])
        } else {
            _ = cfg.send(pkt, true)
        }
        close()
    }

    // MARK: - Event Loop Turn (Runs exclusively on `connQueue`)

    private func reads312() -> Bool {
        cfg.reads312?() ?? false
    }

    private func reads310() -> Bool {
        reads312() || (cfg.reads310?() ?? false)
    }

    private func look() {
        let now: ContinuousClock.Instant = .now
        let p = cfg.path()
        let v = p.view()
        if p !== path {
            path = p
            fated = v.fated
            lostSeen = v.lost
            let (l, ok) = p.loss()
            if ok && loss.seen == 0 {
                loss.remember(l)
            }
        }
        if v.fated > fated {
            let dn = v.fated - fated
            let dl = v.lost >= lostSeen ? (v.lost - lostSeen) : 0
            haste.fates(n: Int(dn), lost: Int(dl), view: v)
            loss.fates(n: Int(dn), lost: Int(dl))
            spells.add(n: Double(dn), lost: Double(dl), now: now)
            lostCount &+= dl
            fated = v.fated
            lostSeen = v.lost
        }
        if v.delivered > pv.delivered {
            ptoCount = 0
        }
        pv = v
        limited = v.limitedUntil > 0

        // Cap312 multi-path lane refresh + shared-bottleneck covariance listener (`lane.go`).
        if reads312(), let pathList = cfg.paths?(), !pathList.isEmpty {
            let wasHere = Set(lanes.values.filter(\.here).map(\.id))
            for lane in lanes.values { lane.here = false }
            for entry in pathList {
                let lane: StreamLane
                if let existing = lanes[entry.id] {
                    lane = existing
                } else {
                    lane = StreamLane(id: entry.id)
                    lanes[entry.id] = lane
                }
                let ch = entry.account.changeCount
                if lane.path !== entry.account || ch != lane.changes {
                    lane.changes = ch
                    let lv = entry.account.view()
                    if lane.path !== entry.account {
                        // Another flow under its number: what was learned
                        // of helping says nothing of this one.
                        lane.path = entry.account
                        lane.fated = lv.fated
                        lane.lostSeen = lv.lost
                        lane.outN = 0
                        lane.seenShared = false
                        lane.alikeShared = false
                        lane.helps = false
                        lane.pinnedAt = nil
                        lane.tryAt = nil
                        lane.tryInSec = 0
                        lane.stoodAt = nil
                        lane.sinceAt = nil
                        lane.heardAt = nil
                        lane.lastDelivered = lv.delivered
                        if trial.of === lane { tried() }
                    } else if lv.fated > lane.fated {
                        let dn = lv.fated - lane.fated
                        let dl = lv.lost >= lane.lostSeen ? (lv.lost - lane.lostSeen) : 0
                        lane.loss.fates(n: Int(dn), lost: Int(dl))
                        lane.spells.add(n: Double(dn), lost: Double(dl), now: now)
                        lane.haste.fates(n: Int(dn), lost: Int(dl), view: lv)
                        lane.fated = lv.fated
                        lane.lostSeen = lv.lost
                    }
                    lane.pv = lv
                }
                lane.here = (pathList.count == 1) || lane.pv.outKnown
                if lane.here { lane.noteAccount(now: now) }
            }
            if !lanes.values.contains(where: \.here), let first = pathList.first {
                lanes[first.id]?.here = true
            }
            // A lane the tunnel no longer has: its open stripes close and
            // are made good on the others, and it helps no more.
            for lane in lanes.values where !lane.here && wasHere.contains(lane.id) && lane.path != nil {
                laneGone(lane, now: now)
            }
            if mainLane == nil || !(mainLane?.here ?? false), let first = pathList.first {
                let newMain = lanes[first.id]
                if let old = mainLane, let newMain, old !== newMain {
                    // The new main was helping or not; the old main takes
                    // that place (official `choose`).
                    old.helps = newMain.helps
                    newMain.helps = false
                    if trial.of === newMain { tried() }
                }
                mainLane = newMain
            }
            if let main = mainLane, lanes.count > 1 {
                let everyNs = max(main.pv.srttNs / 4, StreamLane.outsEveryNs)
                var anyRecorded = false
                for lane in lanes.values where lane.here {
                    if lane.recordOut(everyNs: everyNs) {
                        anyRecorded = true
                    }
                }
                if anyRecorded {
                    for lane in lanes.values where lane !== main && lane.here {
                        let (seen, alike) = lane.beside(main: main)
                        lane.seenShared = seen
                        lane.alikeShared = alike
                    }
                }
            }
            activeLanePath = mainLane?.id ?? pathList[0].id
            // Only the limit is read here; which lanes help is decided
            // in `widen` once the backlog is known, and persists.
            spreadLimit = cfg.spread?() ?? 0
        } else {
            spreadLimit = 0
            // Non-Cap312 (or no lanes): still seal on the steady path the
            // paths closure reports, never a hardcoded 0 — with lane
            // senders wired, emit() would otherwise encode on path 0 even
            // when steady != 0.
            activeLanePath = cfg.paths?().first?.id ?? 0
        }
    }

    /// Lanes allowed to carry stream data now: main, the lanes that help
    /// it, and the one on trial. Empty when lane scheduling is inert
    /// (single path / non-Cap312), in which case callers fall back to the
    /// steady account.
    private func dataLanes() -> [StreamLane] {
        guard reads312(), cfg.sendOnPath != nil || cfg.sendBatchOnPath != nil,
              lanes.count > 1, let main = mainLane, main.here else { return [] }
        var out = [main]
        for lane in lanes.values where lane.here && lane !== main
            && (lane.helps || lane === trial.of) {
            out.append(lane)
        }
        return out
    }

    /// Effective share of a lane's pacing rate: yields for a help, the
    /// quarter-of-main cap for a trial (official `sendPacket` charge).
    private func laneShare(_ lane: StreamLane) -> Double {
        if lane === trial.of, let main = mainLane, main.pv.bandwidth > 0,
           lane.pv.pacing > 0 {
            return min(1, main.pv.bandwidth * StreamLane.tryShare / lane.pv.pacing)
        }
        return lane.yieldsShare(main: mainLane)
    }

    /// Charges a packet that went on `lane` (official `charge`): its own
    /// pacing at its yields share (a trial at a quarter of the main
    /// path's rate), and — for a lane that does not help, once the main
    /// path's rate is found — the main path's pacing too, since for all
    /// that is known it goes over the same line. A trial going on top
    /// instead counts the bytes as `loan`, waited out if it does not help.
    private func chargeLane(_ lane: StreamLane, wire: Int,
                            now: ContinuousClock.Instant, burstRate: Double = 0) {
        var rate = lane.pv.pacing > 0 ? lane.pv.pacing : pv.pacing
        rate *= laneShare(lane)
        if burstRate > 0 { rate = max(rate, burstRate) }
        lane.paced(size: wire, rate: rate, now: now)
        if let main = mainLane, lane !== main, !lane.helps, main.pv.filled {
            if lane === trial.of && trial.top {
                trial.loan += wire
            } else {
                main.paced(size: wire, rate: main.pv.pacing, now: now)
            }
        }
    }

    private func laneGets(_ lane: StreamLane, first: StreamLane?, size: Int,
                          now: ContinuousClock.Instant) -> Bool {
        StreamLaneGate.gets(lane, first: first, main: mainLane, trialOf: trial.of,
                            backlog: backlog, size: size, now: now)
    }

    /// A lane the tunnel no longer has (official `laneGone`): what is on
    /// its way there is made good on the others.
    private func laneGone(_ lane: StreamLane, now: ContinuousClock.Instant) {
        lane.openReset()
        laneQuiet[lane.id] = nil
        if trial.of === lane { tried() }
        if let open = openStripes[lane.id] { openClose(open, now: now) }
        if let open = openBriefs[lane.id] { openClose(open, now: now) }
    }

    /// Ends the trial (official `tried`). The Swift account's `still`
    /// only extends, so a still already asked for runs out on its own
    /// within two round trips instead of being cancelled.
    private func tried() {
        trial = StreamTrial()
    }

    private func verdict(helps: Bool, now: ContinuousClock.Instant) {
        guard let lane = trial.of, let main = mainLane else { tried(); return }
        cfg.log?("stream: path \(lane.id) tried beside the others: helps \(helps) (\(trial.n) pairs, alike \(lane.alikeShared))")
        if helps {
            lane.helps = true
            lane.pinnedAt = nil
            // Official `Reach` (look for more at once) has no Swift
            // account counterpart; the normal probe cycle finds its rate.
        } else {
            // The queue the trial left on a shared line, half a round
            // trip's, the main path waits out.
            main.paced(size: trial.loan, rate: main.pv.pacing, now: now)
            StreamLaneGate.noHelp(lane, now: now)
        }
        tried()
    }

    /// Takes on further paths when there is more to send than those in
    /// use carry (official `widen`): those heard on lines of their own,
    /// and of the rest what a trial shows to help. A help that gives way
    /// all the way for a whole gain cycle helps no more.
    private func widen(now: ContinuousClock.Instant) {
        guard let main = mainLane, lanes.values.filter(\.here).count > 1 else {
            tried()
            return
        }
        let all = Int(min(backlog, UInt64(1 << 30)))
        longBacklog = longBacklog
            || (main.pv.srttSeconds > 0
                && main.done(size: all) > StreamLane.fullRounds * main.pv.srttSeconds)
        if !longBacklog {
            longFrom = nil
            tried()
            return
        }
        if longFrom == nil { longFrom = now }
        if let of = trial.of, !of.here {
            tried()
            return
        }
        let spread = spreadLimit > 0 ? spreadLimit : lanes.values.filter(\.here).count
        var inUse = 0
        var steady = main.word(now: now).late == 0
        for lane in lanes.values where lane.here && (lane === main || lane.helps) {
            inUse += 1
            steady = steady && lane.steady
            if lane.yieldsShare(main: main) > StreamLane.yieldsMost {
                lane.pinnedAt = nil
            } else if lane.pinnedAt == nil {
                lane.pinnedAt = now
            } else if durationSeconds(now - lane.pinnedAt!)
                        > StreamLane.cycleRounds * lane.pv.srttSeconds {
                cfg.log?("stream: path \(lane.id) helps no more: shared queue \(lane.sharedNs(main: main) / 1_000_000)ms")
                main.waits(seconds: Double(lane.sharedNs(main: main)) * 1e-9, now: now)
                StreamLaneGate.noHelp(lane, now: now)
            }
        }
        while inUse < spread,
              let lane = StreamLaneGate.pick(lanes: Array(lanes.values), main: main,
                                             own: true, now: now) {
            cfg.log?("stream: path \(lane.id) is on a line of its own: it helps the others")
            tried()
            lane.helps = true
            lane.pinnedAt = nil
            inUse += 1
            steady = false
        }
        if let lane = trial.of {
            if trial.says() != 0 {
                verdict(helps: trial.says() > 0, now: now)
            } else if trial.n == StreamTrial.tryPairs
                        || (trial.began.map { durationSeconds(now - $0) > StreamTrial.tryForSec } ?? false) {
                verdict(helps: trial.fallbackHelps(), now: now)
            } else if !steady {
                trial.from = nil
                trial.top = false
            } else if trial.from != nil {
                let trips = Int(durationSeconds(now - trial.from!) / max(trial.tripSec, 0.001))
                trial.top = trips % 2 == 1
                trial.weigh(now: now)
            } else if (lane.steady
                        || (!lane.pv.filled
                            && lane.pv.pacing >= main.pv.bandwidth * StreamLane.tryShare)),
                      let began = trial.began,
                      let heard = lane.heardAt, heard >= began,
                      let mainHeard = main.heardAt, mainHeard >= began {
                trial.ask(lanes: Array(lanes.values), main: main, now: now)
            }
        } else if steady && inUse < spread {
            if main.pv.knee == 0,
               mainSoughtAt == nil || (longFrom != nil && mainSoughtAt! <= longFrom!) {
                // What the main path could carry itself is not to be
                // another's to add: it looks for more first (timing only,
                // see `mainSoughtAt`); the trial starts next turn.
                mainSoughtAt = now
            } else if let lane = StreamLaneGate.pick(lanes: Array(lanes.values),
                                                    main: main, own: false, now: now) {
                trial = StreamTrial(of: lane, began: now)
            }
        }
        if trial.of != nil {
            for lane in lanes.values where lane.here
                && (lane === main || lane.helps || lane === trial.of) {
                lane.path?.still(for: 2 * max(lane.pv.srttSeconds, trial.tripSec), now: now)
            }
        }
    }

    /// Selects the lane for the next packet among main, helps and the
    /// trial lane: a lane whose own window is full is not chosen while
    /// another has room, and a help sharing the main queue is priced at
    /// its yields share rather than excluded (official `yields` — it
    /// still carries at 1/16, and gives up helping only if pinned).
    private func pickSendPath(now: ContinuousClock.Instant, packetBytes: Int) -> UInt8 {
        guard reads312(), cfg.sendOnPath != nil || cfg.sendBatchOnPath != nil, lanes.count > 1, let main = mainLane else {
            return activeLanePath
        }
        if let forced = forcedLanePath, let lane = lanes[forced], lane.here {
            return forced
        }
        let mainFull = main.pv.window > 0
            && main.pv.inFlight + packetBytes + cfg.overhead > main.pv.window
        var best = main
        var bestETA = mainFull ? Double.greatestFiniteMagnitude
            : main.etaSeconds(now: now, packetBytes: packetBytes)
        for lane in dataLanes() where lane !== main {
            if lane.pv.window > 0 && lane.pv.inFlight + packetBytes + cfg.overhead > lane.pv.window { continue }
            let eta = lane.etaSeconds(now: now, packetBytes: packetBytes,
                                      share: laneShare(lane))
            if eta + 0.002 < bestETA {
                best = lane
                bestETA = eta
            }
        }
        return best.id
    }

    private func rttSeconds() -> Double {
        pv.srttNs > 0 ? pv.srttSeconds : cfg.initialRTTSeconds
    }

    private func step(inbound: [(path: UInt8, data: Data)], kind: TurnKind) {
        let now: ContinuousClock.Instant = .now
        let (closed, gotPing, gotReap) = sharedLock.withLock { st -> (Bool, Bool, Bool) in
            if kind != .packet {
                st.wakePending = false
            }
            if !inbound.isEmpty {
                st.lastActivityAt = now
            }
            let p = st.pingPending
            st.pingPending = false
            let rp = st.reapPending
            st.reapPending = false
            return (st.closed, p, rp)
        }
        if closed {
            deadlineTimer?.cancel()
            deadlineTimer = nil
            armedTimerDisarmed = true
            armedTimerTarget = nil
            return
        }
        switch kind {
        case .packet: packetTurns &+= 1
        case .timer: timerTurns &+= 1
        case .signal: signalTurns &+= 1
        }
        if gotPing { pingDue = true }
        if gotReap { needReap = true }

        var notifyByStream: [UInt64: @Sendable () -> Void] = [:]
        var wakeStreams: [UInt64: TsubasaStream] = [:]
        let midBatchAckEvery = max(ackThresh * 2, 16)
        for item in inbound {
            onPacket(item.data, inboundPath: item.path, now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
            if isClosed { return }
            if inbound.count > 24 && ackNow && elicitedNoAck >= midBatchAckEvery {
                reporting()
                let mp = cfg.maxPacket()
                if mp >= Self.minPacketBytes {
                    var zeroOwed = 0
                    _ = sendPacket(now: now, maxPacket: mp, withData: false, owedLeft: &zeroOwed)
                }
            }
        }
        for s in wakeStreams.values {
            s.flushDeferredWake()
        }
        for cb in notifyByStream.values {
            cb()
        }

        let turnNow: ContinuousClock.Instant = .now
        look()
        onTimers(now: turnNow)
        if isClosed { return }
        sendAll(now: turnNow)
        let reapedAny = reapIfNeeded(now: turnNow)
        publishIfNeeded(now: turnNow, force: reapedAny || kind == .timer)
        rescheduleTimer(now: .now)
    }

    // MARK: - Inbound Packet, Report & Stripe Rebuild Handling

    /// iOS ceiling on `recvCap()` (official Go: `2*ConnWindow + 4 MiB` = 68 MiB at the
    /// 32 MiB default window, no ceiling). Build 97: 24→32 MiB — field logs show
    /// ~35 MiB headroom under the 50 MiB ceiling during speed tests, so the extra
    /// 8 MiB of hole tolerance is affordable; past the cap packets still drop
    /// unacknowledged (official behaviour), never GONE. 32 MiB balances hole tolerance on high-RTT
    /// lossy paths against the 50 MiB NE Jetsam limit (held stripe bytes + reader
    /// buffers + sender in-flight share that budget; MemoryPressure trimming sheds
    /// caches first). Past the cap, member packets drop unacknowledged — never GONE.
    public static let iosRecvCapLimit: Int = 32 << 20

    public static func computeRecvCap(connWindow: UInt64, isIOS: Bool) -> Int {
        let raw = Int(clamping: (connWindow &* 2) &+ UInt64(4 << 20))
        return isIOS ? min(raw, iosRecvCapLimit) : raw
    }

    private func recvCap() -> Int {
        #if os(iOS)
        let base = Self.computeRecvCap(connWindow: cfg.connWindow, isIOS: true)
        // Audit P0-7 (M1): the global NE budget arbitrates between
        // receive-held and everything else (send in-flight, bridge,
        // MitM, FEC). A lone download still gets the full 32 MiB;
        // when other categories are resident the cap shrinks by
        // exactly their share instead of summing past Jetsam.
        let own = store.held + repairCodedBytes
        let room = NEMemoryBudget.shared.availableBytes(creditingOwn: own)
        return min(base, own + room)
        #else
        return Self.computeRecvCap(connWindow: cfg.connWindow, isIOS: false)
        #endif
    }

    /// Publishes this connection's resident bytes to the global
    /// budget ledger (called on the publish cadence).
    private func publishBudget() {
        NEMemoryBudget.shared.setAccounted(
            category: .streamRecv, owner: budgetOwner,
            bytes: store.held + repairCodedBytes)
        NEMemoryBudget.shared.setAccounted(
            category: .streamSend, owner: budgetOwner,
            bytes: max(0, listed))
    }

    private func recvNext() -> UInt64 {
        if arr.next < store.base { arr.next = store.base }
        if arr.next == 0 { arr.next = 1 }
        while arr.next <= arr.top && store.got(arr.next) {
            arr.next &+= 1
        }
        return arr.next
    }

    private func recvAdvance(_ w: UInt64) {
        guard w > store.base else { return }
        store.advance(w)
        var drop = 0
        while drop < sets.count && sets[drop].first < w {
            drop += 1
        }
        if drop > 0 {
            for i in 0..<drop {
                repairCodedBytes -= sets[i].repairs.reduce(0) { $0 + $1.coded.count }
            }
            if repairCodedBytes < 0 { repairCodedBytes = 0 }
            sets.removeFirst(drop)
        }
    }

    private func setFree(_ set: StreamRecvSet, last: UInt64) {
        let end = min(last, set.first &+ StreamStripeConstants.maxStripeSpan)
        if end >= set.first {
            store.releaseStripeBytes(first: set.first, span: end - set.first)
        }
    }

    private func setsBelow(_ next: UInt64) {
        var afterNormal: UInt32 = 0
        var afterBrief: UInt32 = 0
        var lo = 0
        var hi = sets.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if sets[mid].first > next {
                hi = mid
            } else {
                lo = mid + 1
            }
        }
        let n = lo
        guard n > 0 else { return }
        var w = n
        for i in stride(from: n - 1, through: 0, by: -1) {
            let s = sets[i]
            let mask: UInt32 = s.path < 32 ? (UInt32(1) << UInt32(s.path)) : 0
            let seenAfter = s.brief ? ((afterBrief & mask) != 0) : ((afterNormal & mask) != 0)
            if s.next == 0 || !seenAfter {
                w -= 1
                sets[w] = s
            } else if next > 0 {
                setFree(s, last: next - 1)
            }
            if s.next > 0 {
                if s.brief {
                    afterBrief |= mask
                } else {
                    afterNormal |= mask
                }
            }
        }
        if w > 0 { sets.removeFirst(w) }
    }

    private func findSet(_ first: UInt64) -> (index: Int, found: Bool) {
        var lo = 0
        var hi = sets.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            if sets[mid].first < first {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        return (lo, lo < sets.count && sets[lo].first == first)
    }

    private func setFits(first: UInt64, last: UInt64) -> Bool {
        if last >= store.base &+ store.maxSpan {
            return false
        }
        if findSet(first).found { return true }
        return sets.count < cfg.maxRecvSets || (!sets.isEmpty && first < sets[0].first)
    }

    private func setOf(_ first: UInt64) -> StreamRecvSet {
        let (idx, found) = findSet(first)
        if found { return sets[idx] }
        let created = StreamRecvSet(first: first)
        sets.insert(created, at: idx)
        return created
    }

    /// Upstream v314.03 (`stripe.go:setBegun`, PR #92): a stripe has begun, so the previous
    /// stripe of the same kind (same path, same brief-ness) has all its numbers below this
    /// one's `first`; record that as its `end` and try to bare it. Stripes on other paths
    /// interleave freely and are not touched.
    private func setBegun(_ idx: Int) {
        let set = sets[idx]
        guard idx > 0 else { return }
        for j in stride(from: idx - 1, through: 0, by: -1) {
            let s = sets[j]
            if s.path == set.path && s.brief == set.brief && s.next > 0 {
                s.end = set.first
                setBare(s)
                return
            }
        }
    }

    /// Upstream v314.03 (`stripe.go:setBare`, PR #91): let go of a stripe's kept bytes once
    /// none of it is missing, even though an earlier stripe may still be (which `setsBelow`
    /// waits for): every place up to the last taken is here (`got >= next`), and every number
    /// from there to the next stripe is here and none of them its own -- an own packet in
    /// that range came as a duplicate copy on another path and says nothing about the places
    /// before it, so it must not close the gap early. Without this, everything that arrived
    /// in a round trip behind a lost packet was kept, duplicating unread reader data.
    /// Freed bytes make a later `setTry`/`gather` bail on the nil bytes, which is fine:
    /// nothing of this stripe is missing, so there is nothing left to rebuild.
    private func setBare(_ set: StreamRecvSet) {
        guard set.bareReady(in: store) else { return }
        set.bare = true
        setFree(set, last: set.last)
    }

    private static func memberOf(pn: UInt64, frames: ArraySlice<StreamWireFrame>) -> (first: UInt64, index: Int, brief: Bool) {
        for f in frames where f.type == .member && f.off < pn && f.id < UInt64(StreamStripeConstants.stripeMax) {
            return (pn - f.off, Int(f.id), f.brief)
        }
        return (0, 0, false)
    }

    private func onPacket(
        _ packet: Data,
        inboundPath: UInt8 = 0,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void],
        wakeStreams: inout [UInt64: TsubasaStream]
    ) {
        guard let (rxPN, below) = StreamWireCodec.parsePacketInto(packet, into: &rxFrames), below <= rxPN else {
            rxFrames.removeAll(keepingCapacity: true)
            return
        }
        defer { rxFrames.removeAll(keepingCapacity: true) }
        lastRecv = now

        var nr = 0
        var isCopy = false
        while nr < rxFrames.count && rxFrames[nr].type.isReport {
            if rxFrames[nr].type == .copy {
                isCopy = true
            }
            nr += 1
        }
        if nr > 0 {
            onFrames(rxFrames[0..<nr], now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
            if isClosed { return }
        }
        if rxPN == 0 {
            return
        }

        let body = rxFrames[nr..<rxFrames.count]
        let prevBase = store.base
        recvAdvance(rxPN - below)
        if store.base != prevBase {
            recvCapDrops = 0
            recvCapDropSince = nil
            recvCapDropLastAt = nil
            recvCapDropBase = store.base
        }

        var eliciting = false
        var repairFrame: StreamWireFrame? = nil
        let (of, memberIndex, isBriefMember) = Self.memberOf(pn: rxPN, frames: body)
        for f in body {
            switch f.type {
            case .tally, .member, .briefMember, .again, .ways, .copy:
                break
            case .repair, .briefRepair, .wholeRepair, .lastRepair:
                eliciting = true
                repairFrame = f
            default:
                eliciting = true
            }
        }
        let isMember = (of != 0)
        if openStreamCount > 0 {
            idleRepairBytes = 0
        } else if packet.count > 0 && (isMember || repairFrame != nil) {
            idleRepairBytes &+= UInt64(packet.count)
            if idleRepairBytes >= (2 << 20) {
                cfg.log?("stream: runaway backfill with 0 open streams (\(idleRepairBytes) B) -> sending GONE and closing")
                gone()
                return
            }
        }
        let dup = store.got(rxPN)
        // Build 96 inbound diagnostics: sources vs repairs actually arriving,
        // per inbound path — distinguishes "held up by source packets" from
        // "held up by repairs" and shows which path the download rides.
        if dup {
            dupIn &+= 1
        } else if isMember {
            sourcesIn &+= 1
            sourcesInBytes &+= UInt64(packet.count)
            pathCounters[inboundPath, default: PathCounters()].rxMemberPkts &+= 1
            pathCounters[inboundPath, default: PathCounters()].rxMemberBytes &+= UInt64(packet.count)
        } else if repairFrame != nil {
            repairBytesIn &+= UInt64(packet.count)
            pathCounters[inboundPath, default: PathCounters()].rxRepairPkts &+= 1
        }
        var gap = false

        if !dup {
            if (isMember && (store.held > recvCap() || !setFits(first: of, last: rxPN)))
                || (repairFrame != nil && !isMember && !setFits(first: repairFrame!.off, last: repairFrame!.off &+ repairFrame!.max))
            {
                // Decay: isolated cap drops far apart must not accumulate into a trip.
                if let last = recvCapDropLastAt, durationSeconds(now - last) > 30.0 {
                    recvCapDrops = 0
                    recvCapDropSince = nil
                }
                recvCapDropLastAt = now
                recvCapDrops += 1
                if recvCapDropSince == nil || recvCapDropBase != store.base {
                    recvCapDropSince = now
                    recvCapDropBase = store.base
                }
                // Build 94: no wedged GONE fuse. Official Go has none — past recvCap
                // packets drop unacknowledged, as a path would, until the oldest
                // stripe is whole and the watermark advances. The old fuse
                // (>=128 drops over >=4 s at one watermark -> GONE + close) turned
                // a recoverable hole on high-RTT lossy paths (jp-cloud-v6) into a
                // hard download interruption. Log throttled for diagnosis instead.
                if recvCapDrops == 128 || (recvCapDrops > 128 && recvCapDrops % 4096 == 0) {
                    let sinceSec = recvCapDropSince.map { durationSeconds(now - $0) } ?? 0
                    cfg.log?("stream: recv cap drops (drops=\(recvCapDrops) held=\(store.held) cap=\(recvCap()) sets=\(sets.count) base=\(store.base) wedgedSec=\(String(format: "%.1f", sinceSec))) dropping unacked, waiting for stripe repair")
                }
                return
            }
            var keep: Data? = nil
            if isMember {
                guard let own = StreamWireCodec.ownPart(packet), !own.isEmpty else {
                    return
                }
                keep = own
            }
            if !store.put(pn: rxPN, bytes: keep, first: of, index: memberIndex) && repairFrame == nil {
                return
            }
            if isMember {
                let st = setOf(of)
                st.got += 1
                if isBriefMember { st.brief = true }
            }
        }
        var begun = false
        if isMember && !isCopy {
            let (sIdx, sFound) = findSet(of)
            if sFound {
                let st = sets[sIdx]
                if reads312() {
                    st.path = inboundPath
                }
                gap = memberIndex > st.next
                begun = (st.next == 0)
                // Go `conn.go` frontier rule: `last` moves only when this member extends
                // the stripe's taken frontier (a re-sent member below `next` must not
                // push it); kept monotonic where Go assigns unconditionally.
                if memberIndex >= st.next {
                    st.last = max(st.last, rxPN)
                }
                st.next = max(st.next, memberIndex + 1)
            }
        }

        let prevTop = arr.top
        let prevSettled = arr.settled
        arr.add(pn: rxPN, now: now, fresh: !dup)
        arr.addBy(path: inboundPath, pn: rxPN, now: now, gap: gap)
        if rxPN > prevTop || gap {
            if arr.settle(now: now, tripSeconds: rttSeconds()) {
                ackNow = true
            }
        } else if eliciting && rxPN < prevSettled {
            ackNow = true
        }
        if eliciting {
            news = true
            if repeating && tellWhole == 0 {
                ackDue = nil
                repeating = false
            }
            elicitedNoAck += 1
            if elicitedNoAck >= ackThresh && !reportsQueue() {
                ackNow = true
            } else if ackDue == nil {
                ackDue = now + streamDurationFromSeconds(ackDelay)
            }
        }
        if dup {
            return
        }
        onFrames(body, now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
        if isMember && !sets.isEmpty {
            setsOnData(first: of, begun: begun, now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
        }
    }

    private func onRebuilt(
        _ ownBytes: Data,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void],
        wakeStreams: inout [UInt64: TsubasaStream]
    ) {
        guard let (rPN, _) = StreamWireCodec.parsePacketInto(ownBytes, into: &rebuiltFrames), rPN > 0 else {
            rebuiltFrames.removeAll(keepingCapacity: true)
            return
        }
        defer { rebuiltFrames.removeAll(keepingCapacity: true) }
        if store.got(rPN) || !store.put(pn: rPN, bytes: nil, first: 0, index: 0) {
            return
        }
        rebuiltCount &+= 1
        rebuiltFrames.removeAll { $0.type == .repair }
        onFrames(rebuiltFrames[0..<rebuiltFrames.count], now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
    }

    private func onFrames(
        _ frames: ArraySlice<StreamWireFrame>,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void],
        wakeStreams: inout [UInt64: TsubasaStream]
    ) {
        for idx in frames.indices {
            let f = frames[idx]
            switch f.type {
            case .tally:
                if let t = f.tally {
                    var waysData: Data? = nil
                    var j = frames.index(after: idx)
                    while j < frames.endIndex {
                        if frames[j].type == .ways {
                            waysData = frames[j].data
                        }
                        j = frames.index(after: j)
                    }
                    onTally(t, ways: waysData, now: now)
                }

            case .gone:
                cfg.log?("stream: peer has no matching connection (GONE); closing")
                sharedLock.withLock { $0.endedThere = true }
                close()
                return

            case .repair:
                onRepair(f, now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)

            case .datagram:
                if let s = peerStream(for: f.id, now: now) {
                    let (overrun, notify) = s.pushDatagram(f.data)
                    if overrun { dgOverrun &+= 1 }
                    dgRecv &+= 1
                    if let notify { notifyByStream[f.id] = notify }
                }

            case .ackFreq:
                if f.id > peerAfSeq {
                    peerAfSeq = f.id
                    ackThresh = Int(min(max(f.max, 1), UInt64(Self.ackEvery)))
                    ackDelay = min(Double(f.off) / 1_000_000.0, cfg.maxAckDelaySeconds)
                }

            case .stream:
                if let s = peerStream(for: f.id, now: now) {
                    // The far end asked: what this stream sends next is an
                    // answer somebody waits for (official `onStreamData`).
                    if !f.data.isEmpty { s.withLock { s.answerBytes = 0 } }
                    let connGrace = max(StreamConfig.protocolInitialConnWindow, cfg.connWindow) - cfg.connWindow
                    let connLimit = connRecvMax &+ connGrace
                    let connRemaining = connLimit > connRecvd ? (connLimit - connRecvd) : 0
                    let (deltaHigh, resetCode, notify, _, needWake, resetReason) = s.ingestData(
                        off: f.off,
                        data: f.data,
                        fin: f.fin,
                        connRemaining: connRemaining,
                        deferSignal: true
                    )
                    connRecvd &+= deltaHigh
                    if f.fin { needReap = true }
                    if let code = resetCode {
                        let desc = "code=\(code) origin=\(resetReason ?? "local") id=\(f.id) connRecvd=\(connRecvd) connRecvMax=\(connRecvMax)"
                        s.withLock { s.lastResetDescription = desc }
                        resetStream(s, code: code)
                    }
                    if let notify { notifyByStream[f.id] = notify }
                    if needWake { wakeStreams[f.id] = s }
                } else {
                    lateData(id: f.id, end: f.off &+ UInt64(f.data.count))
                    if !f.data.isEmpty && cfg.client && (f.id & 1) == 1 {
                        let shouldReset: Bool
                        if let prevAt = lateResetSentAt[f.id], durationSeconds(now - prevAt) < 0.25 {
                            shouldReset = false
                        } else {
                            shouldReset = true
                        }
                        if shouldReset {
                            if lateResetSentAt.count >= 256 && lateResetSentAt[f.id] == nil {
                                if let oldest = lateResetSentAt.min(by: { $0.value < $1.value })?.key {
                                    lateResetSentAt.removeValue(forKey: oldest)
                                }
                            }
                            lateResetSentAt[f.id] = now
                            ctrl.append(CtrlFrame(type: .reset, id: f.id, code: StreamResetCode.stopped))
                        }
                    }
                }

            case .open:
                if let s = peerStream(for: f.id, now: now) {
                    if s.announceOpenIfNeeded(addr: f.addr) {
                        drainEarlyDatagrams(for: s, now: now, notifyByStream: &notifyByStream)
                        acceptCond.lock()
                        let canAccept = !acceptClosed && acceptQueue.count < 64
                        if canAccept {
                            acceptQueue.append(s)
                            acceptCond.signal()
                        }
                        acceptCond.unlock()
                        if !canAccept { resetStream(s, code: StreamResetCode.dialFailed) }
                    }
                }

            case .windows:
                if !connTold {
                    connPeerMax = min(f.max, 256 << 20)
                }
                let newPeerWin = min(f.id, 256 << 20)
                let snapshot: [TsubasaStream] = sharedLock.withLock { st in
                    st.peerWindow = newPeerWin
                    return Array(st.streams.values)
                }
                for s in snapshot {
                    s.withLock {
                        if !s.peerTold {
                            s.peerMax = newPeerWin
                        }
                    }
                }

            case .maxData:
                if f.id == 0 {
                    connTold = true
                    if f.max > connPeerMax {
                        connPeerMax = min(f.max, 256 << 20)
                    }
                } else if let s = existingStream(for: f.id) {
                    s.withLock {
                        if f.max >= s.peerMax || !s.peerTold {
                            s.peerMax = min(f.max, 256 << 20)
                            s.heardAt = s.sendNext
                        }
                        s.peerTold = true
                    }
                }

            case .reset:
                if let s = existingStream(for: f.id) {
                    let desc = "code=\(f.code) origin=peer-reset id=\(f.id)"
                    s.withLock {
                        s.resetRecv = true
                        s.lastResetDescription = desc
                        s.writeOffLocked()
                        s.resetSendQLocked()
                    }
                    logResetThrottled(desc)
                    needReap = true
                    s.fail(.reset(code: f.code))
                }

            case .ping, .member, .briefMember, .copy, .last:
                break

            case .again:
                peerLostAgain = min(Double(f.id) / Double(StreamTallyConstants.againUnit), StreamStripeConstants.maxLoss)

            case .ways:
                break // handled with the preceding .tally frame in onTally

            case .briefRepair, .wholeRepair, .lastRepair:
                onRepair(f, now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
            }
        }
    }

    private func existingStream(for id: UInt64) -> TsubasaStream? {
        sharedLock.withLock { $0.streams[id] }
    }

    private func peerStream(for id: UInt64, now: ContinuousClock.Instant) -> TsubasaStream? {
        if forgotten[id] != nil {
            let peerOdd = !cfg.client
            if id != 0 && ((id & 1) == 1) == peerOdd {
                return nil
            }
        }
        let maxStreams = cfg.maxStreams
        let peerOdd = !cfg.client
        return sharedLock.withLock { st -> TsubasaStream? in
            if let existing = st.streams[id] { return existing }
            if id == 0 || ((id & 1) == 1) != peerOdd || st.closed { return nil }
            var peerOpenCount = 0
            for sid in st.streams.keys where ((sid & 1) == 1) == peerOdd {
                peerOpenCount += 1
            }
            if peerOpenCount >= maxStreams { return nil }
            let created = TsubasaStream(conn: self, id: id, addr: "", local: false, initialPeerWindow: st.peerWindow)
            st.streams[id] = created
            return created
        }
    }

    private func drainEarlyDatagrams(
        for s: TsubasaStream,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void]
    ) {
        guard !earlyDatagrams.isEmpty else { return }
        let cutoff = now - streamDurationFromSeconds(StreamWireConstants.earlyDatagramMaxAgeSec)
        var kept: [EarlyDatagram] = []
        kept.reserveCapacity(earlyDatagrams.count)
        for item in earlyDatagrams {
            if item.at < cutoff { continue }
            if item.streamID == s.id {
                let (overrun, notify) = s.pushDatagram(item.payload)
                if overrun { dgOverrun &+= 1 }
                dgRecv &+= 1
                if let notify { notifyByStream[s.id] = notify }
            } else {
                kept.append(item)
            }
        }
        earlyDatagrams = kept
    }

    private func allStreamsSnapshot() -> [TsubasaStream] {
        sharedLock.withLock { Array($0.streams.values) }
    }

    // MARK: - Receiver Stripe Repair & Rebuild

    private func onRepair(
        _ f: StreamWireFrame,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void],
        wakeStreams: inout [UInt64: TsubasaStream]
    ) {
        let first = f.off
        let span = f.max
        // Audit P0-10 (C5): range-check in UInt64 before converting;
        // Int(f.id) trapped for f.id > Int.max.
        guard f.id >= 1, f.id <= UInt64(StreamStripeConstants.stripeMax) else {
            repairsIn &+= 1
            return
        }
        let k = Int(f.id)
        repairsIn &+= 1
        if first != 0 && first < store.base {
            repairsLate &+= 1
        }
        if k < 1
            || k > StreamStripeConstants.stripeMax
            || span >= StreamStripeConstants.maxStripeSpan
            || UInt64(k) > span &+ 1
            || f.data.isEmpty
            || first < store.base
            || first == 0
            || !setFits(first: first, last: first &+ span)
        {
            return
        }
        let (idx, found) = findSet(first)
        if (!found && first < recvNext()) || (found && sets[idx].whole) {
            repairsLate &+= 1
            if f.brief {
                news = true
            } else {
                reportWhole()
            }
            return
        }
        let set = setOf(first)
        if set.uncut && !f.uncut && !f.brief {
            set.k = 0
            repairCodedBytes -= set.repairs.reduce(0) { $0 + $1.coded.count }
            if repairCodedBytes < 0 { repairCodedBytes = 0 }
            set.repairs.removeAll(keepingCapacity: false)
        }
        if set.k == 0 {
            set.span = span
            set.k = k
            set.e = f.data.count
            set.brief = f.brief
            set.uncut = f.uncut
        }
        let maxReps = 2 * k + 8
        if set.span != span || set.k != k || set.uncut != f.uncut || f.data.count != set.e || set.repairs.count >= maxReps {
            if set.repairs.count >= maxReps && !set.whole {
                if unsolvableStripes.record(now: now) >= 16 {
                    cfg.log?("stream: unsolvable repair stripe at first=\(set.first) (repairs=\(set.repairs.count)) -> sending GONE and closing")
                    gone()
                }
            }
            return
        }
        // Audit M9: duplicate seeds carry no new information —
        // dedup instead of appending and re-solving; and coded
        // repair bytes count against the receive budget, so a
        // repair flood cannot grow memory outside recvCap.
        if set.repairs.contains(where: { $0.seed == f.seed }) {
            return
        }
        if store.held + repairCodedBytes + f.data.count > recvCap() + (4 << 20) {
            return
        }
        set.repairs.append(StreamRecvRepair(seed: f.seed, coded: f.data))
        repairCodedBytes += f.data.count
        setTry(set, now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
    }

    private func gather(_ set: StreamRecvSet) -> (have: [Data?]?, missing: Int) {
        var have = [Data?](repeating: nil, count: set.k)
        var missing = set.k
        let endPN = set.first &+ set.span
        var pn = set.first
        while pn <= endPN {
            if let sl = store.slot(pn), sl.got, sl.first == set.first, sl.index >= 0, sl.index < set.k, have[sl.index] == nil {
                guard let b = sl.bytes else { return (nil, -1) }
                have[sl.index] = b
                missing -= 1
            }
            pn &+= 1
        }
        return (have, missing)
    }

    private func setsOnData(
        first: UInt64,
        begun: Bool,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void],
        wakeStreams: inout [UInt64: TsubasaStream]
    ) {
        let (idx, found) = findSet(first)
        if found {
            if begun {
                setBegun(idx)
            }
            setBare(sets[idx])
            setTry(sets[idx], now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
        }
    }

    private func setTry(
        _ set: StreamRecvSet,
        now: ContinuousClock.Instant,
        notifyByStream: inout [UInt64: @Sendable () -> Void],
        wakeStreams: inout [UInt64: TsubasaStream]
    ) {
        guard set.k > 0, !set.whole else { return }
        let (maybeHave, missing) = gather(set)
        guard let have = maybeHave, missing >= 0 else { return }
        if missing == 0 {
            repairsOver &+= UInt64(set.repairs.count)
            setWhole(set)
            return
        }
        let cut = set.uncut ? 1 : 2
        if set.repairs.count < cut * missing { return }
        var reps: [FECRepair] = []
        reps.reserveCapacity(set.repairs.count)
        for r in set.repairs {
            reps.append(FECRepair(seed: r.seed, coded: r.coded))
        }
        var rebuiltPackets: [Data] = []
        rebuiltPackets.reserveCapacity(missing)
        if set.uncut {
            guard let got = FECBlock.rebuild(have: have, repairs: reps, e: set.e) else { return }
            for i in 0..<set.k where have[i] == nil {
                guard let full = got[i] else { return }
                rebuiltPackets.append(full)
            }
        } else {
            var halves = [Data?](repeating: nil, count: 2 * set.k)
            for (i, maybeBytes) in have.enumerated() {
                if let b = maybeBytes {
                    let h = (b.count + 1) / 2
                    let s = b.startIndex
                    halves[2 * i] = Data(b[s..<s.advanced(by: h)])
                    halves[2 * i + 1] = Data(b[s.advanced(by: h)...])
                }
            }
            guard let got = FECBlock.rebuild(have: halves, repairs: reps, e: set.e) else { return }
            for i in 0..<set.k where have[i] == nil {
                guard let h0 = got[2 * i], let h1 = got[2 * i + 1] else { return }
                var full = Data(capacity: h0.count + h1.count)
                full.append(h0)
                full.append(h1)
                rebuiltPackets.append(full)
            }
        }
        repairsOver &+= UInt64(set.repairs.count - cut * missing)
        setWhole(set)
        for pkt in rebuiltPackets {
            onRebuilt(pkt, now: now, notifyByStream: &notifyByStream, wakeStreams: &wakeStreams)
        }
    }

    private func setWhole(_ set: StreamRecvSet) {
        store.releaseStripeBytes(first: set.first, span: set.span)
        let rebuilt = set.got < set.k
        set.whole = true
        repairCodedBytes -= set.repairs.reduce(0) { $0 + $1.coded.count }
        if repairCodedBytes < 0 { repairCodedBytes = 0 }
        set.repairs.removeAll(keepingCapacity: false)
        if !set.brief {
            reportWhole()
        } else if rebuilt {
            ackNow = true
            news = true
        }
    }

    private func reportWhole() {
        tellWhole = StreamStripeConstants.reportRepeat
        ackNow = true
        news = true
    }

    private func reportTimes() -> Int {
        let p = sizing().sized(margin: true)
        var n = 1
        var miss = p
        while miss > 1.0 - StreamStripeConstants.sure && n < StreamStripeConstants.reportMost {
            n += 1
            miss *= p
        }
        return n
    }

    private func reportsSent(now: ContinuousClock.Instant) {
        if news {
            news = false
            retell = max(retell, reportTimes())
        }
        repeating = false
        tellWhole = max(tellWhole - 1, 0)
        retell = max(retell - 1, 0)
        if (tellWhole > 0 || retell > 0) && ackDue == nil {
            ackDue = now + streamDurationFromSeconds(reportGapSeconds())
            repeating = true
        }
    }

    private func reportGapSeconds() -> Double {
        min(max(rttSeconds() / 16.0, 0.002), 0.020)
    }

    private func appendReport(into out: inout [UInt8], now: ContinuousClock.Instant, wideBudget: Int = 0) {
        guard arr.topAt != nil, arr.top > 0 else { return }
        _ = arr.settle(now: now, tripSeconds: rttSeconds())
        let next = recvNext()
        setsBelow(next)

        // v310/v312: allow wide tallies (up to `stripesAll = 400`) every `rtt/8` when peer supports `Cap310`/`Cap312`.
        var maxNamed = StreamTallyConstants.maxStripesNamed
        if reads310() && sets.count > maxNamed {
            let wideEvery = max(rttSeconds() / 8.0, 0.005)
            if wideTallyAt == nil || durationSeconds(now - wideTallyAt!) >= wideEvery {
                let budgetStripes = wideBudget > 84 ? (wideBudget - 84) / 6 : StreamTallyConstants.stripesAll
                maxNamed = min(StreamTallyConstants.stripesAll, max(StreamTallyConstants.maxStripesNamed, budgetStripes))
                wideTallyAt = now
            }
        }

        var named: [StreamHeldStripe] = []
        var more = false
        for set in sets where set.first <= arr.top {
            if named.count >= maxNamed {
                more = true
                break
            }
            named.append(StreamHeldStripe(
                first: set.first,
                whole: set.whole,
                packets: set.got,
                repairs: set.repairs.count
            ))
        }
        let t = StreamTally(
            largest: arr.top,
            settled: arr.settled,
            next: min(next, arr.top &+ 1),
            stripes: named,
            more: more
        )
        StreamTallyCodec.appendTally(&out, t)

        if reads310() {
            let again = arr.lostAgain()
            let thousandths = UInt64(min(max((again * Double(StreamTallyConstants.againUnit) + 0.5), 0.0), Double(StreamTallyConstants.againUnit)))
            StreamWireCodec.appendAgain(&out, thousandths: thousandths)
        }
        if reads312() {
            let ways = arr.waysEntries()
            if !ways.isEmpty {
                StreamWireCodec.appendWays(&out, entries: ways)
            }
        }
    }

    // MARK: - Sender Tally Settlement & Stripe Supply

    private func sent(_ targetPN: UInt64) -> SentPacket? {
        guard unackedHead < unacked.count else { return nil }
        let firstPN = unacked[unackedHead].pn
        guard targetPN >= firstPN else { return nil }
        let off = targetPN - firstPN
        let avail = UInt64(unacked.count - unackedHead)
        guard off < avail else { return nil }
        return unacked[unackedHead + Int(off)]
    }

    private func onTally(_ t: StreamTally, ways waysData: Data?, now: ContinuousClock.Instant) {
        if t.largest > pn {
            gone()
            return
        }
        let was = far
        if t.settled < was.settled || t.next < was.next || t.largest < was.largest {
            return
        }
        // Settled/next cannot run past the largest packet the peer
        // claims to have seen (S6 tally jump).
        if t.settled > t.largest &+ 1 || t.next > t.largest &+ 1 {
            return
        }
        far = StreamFarState(largest: t.largest, settled: t.settled, next: t.next)
        if let waysData, !waysData.isEmpty {
            readWays(waysData, largest: t.largest)
        }
        if let p = sent(t.largest), t.largest > was.largest {
            markHeard(p.mark)
        }
        settle(t)
        stripesHeld(t, now: now)
    }

    private func readWays(_ data: Data, largest: UInt64) {
        for entry in StreamTallyCodec.readWays(data, largest: largest) {
            let prev = ways[entry.path] ?? 0
            if entry.below > prev {
                ways[entry.path] = entry.below
            }
        }
    }

    private func passed(path: UInt8) -> UInt64 {
        if let w = ways[path], w > far.settled {
            return w
        }
        return far.settled
    }

    private func flying(_ ps: [SentPacket]) -> Int {
        var n = 0
        var i = ps.count - 1
        while i >= 0 && ps[i].pn >= far.settled {
            if !ps[i].localDropped && ps[i].pn >= passed(path: ps[i].path) {
                n += 1
            }
            i -= 1
        }
        return n
    }

    private func settle(_ t: StreamTally) {
        var n = 0
        var sentSum = 0
        while unackedHead + n < unacked.count {
            let pkt = unacked[unackedHead + n]
            if pkt.pn >= max(passed(path: pkt.path), t.next) {
                break
            }
            if !pkt.localDropped {
                sentSum += pkt.size
            }
            n += 1
        }
        guard n > 0 else { return }
        unackedHead += n
        listed = max(0, listed - sentSum)
        settledBytes &+= UInt64(sentSum)
        compactUnacked()
    }

    private func compactUnacked() {
        if unackedHead == unacked.count {
            unacked.removeAll(keepingCapacity: true)
            unackedHead = 0
        } else if unackedHead >= 512 && unackedHead >= unacked.count - unackedHead {
            unacked.removeFirst(unackedHead)
            unackedHead = 0
        }
    }

    private func stripesHeld(_ t: StreamTally, now: ContinuousClock.Instant) {
        let named = t.stripes
        var namedIdx = 0
        let lastNamed = named.last?.first ?? 0
        var limit = max(t.settled, t.next)
        for w in ways.values where w > limit {
            limit = w
        }

        for s in stripes {
            if s.first >= limit && s.first > lastNamed { break }
            if s.done { continue }
            while namedIdx < named.count && named[namedIdx].first < s.first {
                namedIdx += 1
            }
            while s.heard < s.members.count && s.members[s.heard].pn < t.next {
                memberIn(s.members[s.heard])
                s.heard += 1
            }
            if s.closed && s.first &+ s.span < t.next {
                stripeWhole(s)
            } else if namedIdx < named.count && named[namedIdx].first == s.first {
                let entry = named[namedIdx]
                if entry.whole {
                    if s.closed { stripeWhole(s) }
                } else {
                    stripeCount(s, packets: entry.packets, repairs: entry.repairs)
                }
            } else if (s.first < passed(path: s.path) || s.members.contains { $0.pn < passed(path: $0.path) })
                && (!t.more || s.first < lastNamed)
            {
                var lo = 0
                var hi = s.members.count
                while lo < hi {
                    let mid = (lo + hi) >> 1
                    if s.members[mid].pn >= t.next {
                        hi = mid
                    } else {
                        lo = mid + 1
                    }
                }
                stripeCount(s, packets: lo, repairs: 0)
            }
        }

        if t.more, let oldestNamed = t.stripes.first {
            stripesReview(now: now)
            if oldestNamed.first < watermark(pn: pn &+ 1) {
                pingDue = true
            }
        }
    }

    private func stripeCount(_ s: SenderStripe, packets: Int, repairs: Int) {
        s.got = min(packets, s.k)
        s.repGot = repairs
        if s.got == s.k {
            stripeWhole(s)
            s.repFly = flying(s.reps)
            return
        }
        s.fly = flying(s.members)
        s.repFly = flying(s.reps)
        touch(s)
    }

    private func stripeWhole(_ s: SenderStripe) {
        for p in s.members { memberIn(p) }
        s.got = s.k
        s.fly = 0
        touch(s)
    }

    private func memberIn(_ p: SentPacket) {
        guard !p.isIn else { return }
        p.isIn = true
        onFramesAcked(p)
    }

    private func onFramesAcked(_ p: SentPacket) {
        for f in p.frames {
            switch f.type {
            case .stream:
                if let s = existingStream(for: f.id) {
                    let doneNow = s.withLock { () -> Bool in
                        s.unackedBytes = s.unackedBytes >= f.len ? (s.unackedBytes - f.len) : 0
                        if f.fin { s.finAcked = true }
                        return s.finAcked && s.unackedBytes == 0 && s.writeClosed
                    }
                    if doneNow { needReap = true }
                }
            case .open:
                if let s = existingStream(for: f.id) {
                    s.withLock { s.openAcked = true }
                }
            case .reset:
                if let s = existingStream(for: f.id) {
                    s.withLock { s.resetAcked = true }
                    needReap = true
                }
            default:
                break
            }
        }
    }

    private func sizing() -> StreamLossShare {
        if loss.seen == 0 && arr.passed > 0 {
            back = StreamLossShare(
                share: Double(arr.gone) / Double(arr.passed),
                seen: Int(min(arr.passed, UInt64(StreamStripeConstants.lossSpan)))
            )
            return back
        }
        return loss
    }

    /// Build 98 per-lane repair sizing: a stripe's repairs are sized by
    /// its own lane's loss/spells (official lane loss sizing), falling
    /// back to the connection estimate until the lane has samples.
    /// Sizing every lane by the steady path over-repairs clean lanes
    /// and under-repairs lossy ones when paths differ.
    private func sizing(forPath path: UInt8) -> StreamLossShare {
        if let lane = lanes[path], lane.loss.seen > 0 {
            return lane.loss
        }
        return sizing()
    }

    private func spellsShare(forPath path: UInt8) -> Double {
        if let lane = lanes[path], lane.loss.seen > 0 {
            return lane.spells.share()
        }
        return spells.share()
    }

    private func watermark(pn nextPN: UInt64) -> UInt64 {
        var drop = 0
        while drop < stripes.count && stripes[drop].done { drop += 1 }
        if drop > 0 { stripes.removeFirst(drop) }
        return stripes.first?.first ?? nextPN
    }

    private func markHeard(_ w: UInt64) {
        if w > peerMark { peerMark = w }
    }

    private func markTimer(now: ContinuousClock.Instant) {
        guard let due = markDue, now >= due else { return }
        markDue = nil
        if live == 0 && peerMark <= lastMember && markPingedMember < lastMember {
            markPingedMember = lastMember
            pingDue = true
        }
    }

    /// Open stripe for the lane the packet will actually ride (Build 96
    /// per-lane stripes, official `lane.open`): members of one stripe all
    /// share a path, so receiver attribution and loss sizing stay per-path.
    /// `brief` here is the brief kind: a datagram packet, or one beside a
    /// download. Both take the lane's open brief stripe.
    private func stripeFor(pn curPN: UInt64, brief: Bool, path: UInt8, now: ContinuousClock.Instant) -> (stripe: SenderStripe?, index: Int) {
        if brief {
            var s = openBriefs[path]
            if let active = s, (curPN - active.first >= StreamStripeConstants.maxStripeSpan || active.members.count >= StreamStripeConstants.stripeMax) {
                openClose(active, now: now)
                s = nil
            }
            guard let active = s else { return (nil, 0) }
            return (active, active.members.count)
        }
        var s = openStripes[path]
        if let active = s, (curPN - active.first >= StreamStripeConstants.maxStripeSpan || active.members.count >= StreamStripeConstants.stripeMax) {
            openClose(active, now: now)
            s = nil
        }
        guard let active = s else { return (nil, 0) }
        return (active, active.members.count)
    }

    /// Closes an open stripe as one of its kind is (official `openClose`):
    /// datagrams by `briefClose`, beside a download made certain at once
    /// (it closes when the sender has no more of it, an eighth of a round
    /// trip at most — see `stripeAdd`), the rest ahead of loss by
    /// `aheadConf`.
    private func openClose(_ s: SenderStripe, now: ContinuousClock.Instant) {
        if s.brief {
            briefClose(path: s.path, now: now)
        } else if s.beside {
            s.tail = true
            stripeClose(s, now: now, conf: s.sureConfidence())
        } else {
            stripeClose(s, now: now, conf: aheadConf(s))
        }
    }

    private func briefEnd(for s: SenderStripe, now: ContinuousClock.Instant) -> ContinuousClock.Instant {
        let gap: Double
        if let prev = briefAt {
            gap = min(durationSeconds(now - prev), StreamStripeConstants.briefSpanSec)
        } else {
            gap = StreamStripeConstants.briefSpanSec
        }
        briefAt = now
        briefGapSec = max(gap, briefGapSec - briefGapSec / 16.0)
        let end = s.began + streamDurationFromSeconds(StreamStripeConstants.briefSpanSec)
        if briefGapSec >= StreamStripeConstants.briefSpanSec || now + streamDurationFromSeconds(briefGapSec) > end {
            return now
        }
        let quiet = now + streamDurationFromSeconds(2.0 * briefGapSec)
        return quiet < end ? quiet : end
    }

    private func briefClose(path: UInt8, now: ContinuousClock.Instant) {
        guard let s = openBriefs[path] else { return }
        openBriefs[path] = nil
        briefDues[path] = nil
        let mp = max(Self.minPacketBytes, cfg.maxPacket())
        // Beside stripes are coded in halves: the far end takes no change
        // of that for them (official `briefClose`/`stripeClose`).
        if !s.beside && reads312() && s.longest + StreamWireConstants.repairHeader <= (mp * 7) / 8 {
            s.uncut = true
        }
        s.tail = true
        stripeClose(s, now: now, conf: StreamStripeConstants.certain)
    }

    private func briefTimer(now: ContinuousClock.Instant) {
        for (path, due) in briefDues where now >= due {
            // A beside stripe's due is here too; close each as its kind.
            if let s = openBriefs[path] {
                openClose(s, now: now)
            } else {
                briefDues[path] = nil
            }
        }
        while let oldest = briefs.first, !openBriefs.values.contains(where: { $0 === oldest }),
              oldest.done || durationSeconds(now - oldest.began) > StreamStripeConstants.datagramLifeSec {
            oldest.must = 0
            oldest.aim = 0
            oldest.poke = 0
            touch(oldest)
            briefs.removeFirst()
        }
    }

    private static func memberInfo(_ frames: [SentFrame]) -> (isMember: Bool, must: Bool, isDatagramOnly: Bool) {
        var isM = false
        var mustArrive = false
        var hasDg = false
        for f in frames where f.type != .ping {
            isM = true
            if f.type == .datagram {
                hasDg = true
            } else {
                mustArrive = true
            }
        }
        return (isM, mustArrive, isM && hasDg && !mustArrive)
    }

    private func stripeAdd(_ existing: SenderStripe?, packet p: SentPacket, ownBytes: Data, must: Bool, brief: Bool, beside: Bool = false, sooner: Bool = false, now: ContinuousClock.Instant) {
        let s: SenderStripe
        if let existing {
            s = existing
        } else {
            let created = SenderStripe(first: p.pn, brief: brief, path: p.path, now: now)
            stripes.append(created)
            if brief || beside {
                openBriefs[p.path] = created
                if brief { briefs.append(created) }
            } else {
                openStripes[p.path] = created
            }
            live += 1
            s = created
        }
        lastMember = p.pn
        s.sooner = s.sooner || sooner
        s.brief = s.brief || brief
        s.beside = s.beside || beside
        p.stripe = s
        p.ownBytes = ownBytes
        p.must = must
        s.members.append(p)
        s.k = s.members.count
        s.span = p.pn - s.first
        s.size += ownBytes.count
        if ownBytes.count > s.longest { s.longest = ownBytes.count }
        s.fly += 1
        if must { s.must += 1 }
        if burstLeft > 0 { s.burstRate = burstRate }
        if brief {
            let due = briefEnd(for: s, now: now)
            if due <= now {
                briefClose(path: p.path, now: now)
            } else {
                briefDues[p.path] = due
            }
            return
        }
        if beside {
            // It closes when the sender has no more of it, and is open for
            // an eighth of a round trip at most: with more to go, what is
            // lost does not wait for the last (official `stripeAdd`).
            let srtt = pv.srttSeconds > 0 ? pv.srttSeconds : cfg.initialRTTSeconds
            var due = s.began + streamDurationFromSeconds(srtt / 8.0)
            let quiet = now + streamDurationFromSeconds(StreamStripeConstants.stripeQuietSec)
            if quiet < due { due = quiet }
            if let cur = briefDues[p.path] {
                if due < cur { briefDues[p.path] = due }
            } else {
                briefDues[p.path] = due
            }
        }
        laneQuiet[p.path, default: StreamLaneQuiet()].memberWent()
    }

    /// Stripe size from the lane's own BDP (official per-lane sizing);
    /// steady account when the lane is unknown/inert.
    private func stripeSize(path: UInt8) -> Int {
        let view = lanes[path]?.pv ?? pv
        let mss = max(1, view.mss)
        return min(max(view.bdp / mss, StreamStripeConstants.stripeMin), StreamStripeConstants.stripeMax)
    }

    private func stripeFull(now: ContinuousClock.Instant) {
        // Both kinds (official `stripeFull`): a brief stripe closes at
        // stripeMax, a beside or download stripe at the lane's stripe
        // size, so its repairs follow its last packet either way.
        var closing: [SenderStripe] = []
        for (path, s) in openStripes
        where s.members.count >= stripeSize(path: path) || (pn &+ 1) - s.first >= StreamStripeConstants.maxStripeSpan {
            closing.append(s)
        }
        for (path, s) in openBriefs {
            let most = s.brief ? StreamStripeConstants.stripeMax : stripeSize(path: path)
            if s.members.count >= most || (pn &+ 1) - s.first >= StreamStripeConstants.maxStripeSpan {
                closing.append(s)
            }
        }
        for s in closing { openClose(s, now: now) }
    }

    /// Chance a closing stripe is supplied ahead of loss (official
    /// `aheadConf`): sure when the sender has less to send than the path
    /// carries, and when it holds what somebody waits for by itself
    /// (sooner) — a download has the next stripe to go on with while what
    /// is lost of this one is asked for, and a page has not.
    private func aheadConf(_ s: SenderStripe? = nil) -> Double {
        (limited || (s?.sooner ?? false)) ? StreamStripeConstants.sure : StreamStripeConstants.bulk
    }

    private func stripeClose(_ s: SenderStripe, now: ContinuousClock.Instant, conf: Double) {
        guard !s.closed else { return }
        s.closed = true
        stripesClosed &+= 1
        stripePackets &+= UInt64(s.members.count)
        if openStripes[s.path] === s { openStripes[s.path] = nil }
        if openBriefs[s.path] === s { openBriefs[s.path] = nil; briefDues[s.path] = nil }
        if conf > 0 { stripeAhead(s, conf: conf) }
        touch(s)
    }

    private func stripeAhead(_ s: SenderStripe, conf: Double) {
        guard cfg.tailRepair, !s.done, s.got < s.k else { return }
        stripeAim(s, conf: conf, ahead: true)
    }

    private func stripeAim(_ s: SenderStripe, conf: Double, ahead: Bool) {
        if conf > s.aim {
            s.aim = conf
            s.ahead = s.ahead || ahead
        } else if !ahead || s.ahead {
            return
        } else {
            s.ahead = true
        }
        stripeQueue(s)
    }

    /// Puts a stripe among those to supply (official `stripeQueue`):
    /// datagrams first, then those that hold what somebody waits for
    /// (beside/sooner/small), and in each kind the oldest — the far end
    /// waits behind that. A beside stripe's repairs no longer queue
    /// behind every older download stripe's.
    private func stripeQueue(_ s: SenderStripe) {
        guard !s.queued, !s.done else { return }
        s.queued = true
        var lo = 0
        var hi = supply.count
        while lo < hi {
            let mid = (lo + hi) >> 1
            let o = supply[mid]
            let oBefore: Bool
            if o.brief != s.brief {
                oBefore = o.brief
            } else if o.waitedStripe() != s.waitedStripe() {
                oBefore = o.waitedStripe()
            } else {
                oBefore = o.first < s.first
            }
            if oBefore { lo = mid + 1 } else { hi = mid }
        }
        supply.insert(s, at: lo)
    }

    private func stripeWants(_ s: SenderStripe) -> Bool {
        if s.done { return false }
        if s.poke > 0 { return true }
        if s.aim > 0 && s.repFly < 4 * s.members.count + 8 {
            let srcs = s.ahead ? s.fly : 0
            var p = sizing(forPath: s.path).sized(margin: s.tail || s.size <= StreamStripeConstants.smallBytes)
            let lanePV = lanes[s.path]?.pv ?? pv
            if s.aim < StreamStripeConstants.sure && lanePV.lossKnown {
                p = min(p, lanePV.lossBelow)
            }
            let cov: Double
            if s.brief {
                let pSpell = max(p, spellsShare(forPath: s.path))
                let q = max(pSpell, peerLostAgain)
                cov = StreamStripeMath.coveredSpells(p: pSpell, q: q, cut: s.cut, need: s.need(), srcs: srcs, reps: s.repFly)
            } else {
                cov = StreamStripeMath.covered(p: p, need: s.need(), srcs: srcs, reps: s.repFly, cut: s.cut)
            }
            if cov < s.aim {
                return true
            }
        }
        s.aim = 0
        s.ahead = false
        return false
    }

    private func touch(_ s: SenderStripe) {
        if !s.touched && !s.done {
            s.touched = true
            touchedStripes.append(s)
        }
    }

    private func stripesReview(now: ContinuousClock.Instant) {
        var i = 0
        while i < touchedStripes.count {
            let s = touchedStripes[i]
            s.touched = false
            stripeReview(s, now: now)
            i += 1
        }
        touchedStripes.removeAll(keepingCapacity: true)
    }

    private func stripeReview(_ s: SenderStripe, now: ContinuousClock.Instant) {
        if s.done { return }
        if s.settled() {
            if s.missing() == 0 {
                for p in s.members { memberIn(p) }
            }
            stripeDone(s)
            if live == 0 && peerMark <= lastMember && markPingedMember < lastMember {
                markDue = now + streamDurationFromSeconds(StreamStripeConstants.markDelaySec)
            }
            return
        }
        if s.must == 0 || s.missing() == 0 { return }
        if !s.closed { stripeClose(s, now: now, conf: 0) }
        let need = s.need()
        if need <= 0 {
            if s.repFly == 0 && s.fly == 0 && s.aim == 0 && s.poke == 0 {
                s.poke = 1
                stripeQueue(s)
            }
            return
        }
        let conf = s.sureConfidence()
        if s.aim < conf
            && StreamStripeMath.covered(p: sizing(forPath: s.path).sized(margin: false), need: need, srcs: 0, reps: s.repFly) < (1.0 - conf)
        {
            stripeAim(s, conf: conf, ahead: false)
        }
    }

    private func stripeDone(_ s: SenderStripe) {
        s.done = true
        live -= 1
        s.aim = 0
        s.poke = 0
        for p in s.members { p.ownBytes = nil }
        s.members.removeAll(keepingCapacity: false)
        s.reps.removeAll(keepingCapacity: false)
        s.block = nil
    }

    private func stripeOwing() -> SenderStripe? {
        while let s = supply.first {
            if stripeWants(s) { return s }
            s.queued = false
            supply.removeFirst()
            touch(s)
        }
        return nil
    }

    private func stripeProbe(now: ContinuousClock.Instant) -> SenderStripe? {
        for s in stripes {
            if s.done || s.must == 0 || s.got == s.k { continue }
            if !s.closed { stripeClose(s, now: now, conf: 0) }
            if s.poke == 0 {
                s.poke = 4
                let p = sizing(forPath: s.path).sized(margin: true)
                let target = s.sureConfidence()
                while s.poke < 16 && StreamStripeMath.covered(p: p, need: 2, srcs: 0, reps: s.poke) < target {
                    s.poke += 1
                }
            }
            stripeQueue(s)
            return s
        }
        return nil
    }

    private func stripeRepair(_ s: SenderStripe) -> (rIndex: Int, seed: UInt32, coded: Data) {
        if s.block == nil {
            var sources: [Data] = []
            if s.uncut {
                sources.reserveCapacity(s.members.count)
                for p in s.members {
                    sources.append(p.ownBytes ?? Data())
                }
            } else {
                sources.reserveCapacity(2 * s.members.count)
                for p in s.members {
                    let b = p.ownBytes ?? Data()
                    let h = (b.count + 1) / 2
                    let start = b.startIndex
                    sources.append(Data(b[start..<start.advanced(by: h)]))
                    sources.append(Data(b[start.advanced(by: h)...]))
                }
            }
            s.block = FECBlock(sources: sources)
            for p in s.members { p.ownBytes = nil }
            repairedStripes &+= 1
        }
        let rIdx = s.nextR
        let result = s.block!.repair(rIdx)
        s.nextR += 1
        return (rIdx, result.seed, result.coded)
    }

    /// Notes the sender stopped on one lane (official `quiet` per lane):
    /// nothing more to send there, or the window holds it back.
    private func quiet(path: UInt8, now: ContinuousClock.Instant, held: Bool) {
        let hasStripes = stripes.contains { $0.path == path && !$0.done }
        laneQuiet[path, default: StreamLaneQuiet()]
            .note(now: now, held: held, hasStripes: hasStripes)
    }

    /// The sender stopped on every lane that has stripes.
    private func quietAll(now: ContinuousClock.Instant, held: Bool) {
        for path in Set(stripes.filter { !$0.done }.map(\.path)) {
            quiet(path: path, now: now, held: held)
        }
    }

    /// Acts on a lane's stop that has lasted (official `quietLane`): its
    /// open stripe closes; held, it gets what a closing stripe gets;
    /// unheld, every closed stripe on that lane is made sure of and the
    /// lane is marked to certify once nothing else goes.
    private func quietTimer(now: ContinuousClock.Instant) {
        for path in Array(laneQuiet.keys) {
            guard laneQuiet[path]?.due != nil,
                  laneQuiet[path, default: StreamLaneQuiet()].fire(now: now)
            else { continue }
            let held = laneQuiet[path]?.held ?? false
            let open = openStripes[path]
            if let open { stripeClose(open, now: now, conf: 0) }
            if held {
                if let open {
                    stripeAhead(open, conf: aheadConf(open))
                    open.tail = true
                }
                continue
            }
            if path == (mainLane?.id ?? activeLanePath) {
                haste.end(view: pv)
            }
            laneQuiet[path, default: StreamLaneQuiet()].certify = true
            for s in stripes where !s.done && s.closed && s.path == path {
                stripeAhead(s, conf: s.sureConfidence())
                s.tail = true
                touch(s)
            }
        }
    }

    /// Makes certain the tail stripes of lanes whose sender stopped,
    /// once all of that has gone and still nothing follows (official
    /// `certainty`, per lane). True when any stripe was raised, so the
    /// send loop goes round again to send those repairs.
    private func certainty() -> Bool {
        var any = false
        for path in Array(laneQuiet.keys) where laneQuiet[path]?.certify == true {
            laneQuiet[path]?.certify = false
            for s in stripes where s.tail && !s.done && s.path == path {
                stripeAhead(s, conf: StreamStripeConstants.certain)
                any = true
            }
        }
        return any
    }

    /// Ends a send turn per lane (official `idle`): a lane that gets
    /// nothing more has stopped, and one whose window is full is held.
    private func idleLanes(first: StreamLane?, size: Int, now: ContinuousClock.Instant) {
        for lane in lanes.values where lane.here && lane !== first && lane.pv.inFlight > 0 {
            if lane.pv.window > 0 && lane.pv.inFlight + size > lane.pv.window {
                quiet(path: lane.id, now: now, held: true)
            } else if !laneGets(lane, first: first, size: size, now: now) {
                lane.path?.dry()
                lane.limited = true
                quiet(path: lane.id, now: now, held: false)
            }
        }
    }

    // MARK: - PTO & Zero-Hz Sleep Scheduling

    private func ptoSeconds() -> Double {
        let s = pv.srttNs > 0 ? pv.srttSeconds : cfg.initialRTTSeconds
        var v = pv.srttNs > 0 ? pv.rttVarSeconds : (cfg.initialRTTSeconds / 2.0)
        if 4.0 * v < 0.001 { v = 0.00025 }
        let scale = Double(1 << min(ptoCount, 10))
        return (s + 4.0 * v + cfg.maxAckDelaySeconds) * scale
    }

    private func keepsAlive() -> Bool {
        cfg.keepaliveSeconds > 0 && listed == 0 && openStreamCount > 0
    }

    private func onTimers(now: ContinuousClock.Instant) {
        if cfg.idleTimeoutSeconds > 0 && durationSeconds(now - lastRecv) > cfg.idleTimeoutSeconds {
            cfg.log?("stream: idle for \(Int(cfg.idleTimeoutSeconds))s -> closing")
            close()
            return
        }
        if keepsAlive() && !pingDue && durationSeconds(now - lastSendAt) >= cfg.keepaliveSeconds {
            pingDue = true
        }
        if listed > 0, let le = lastEliciting, durationSeconds(now - le) >= ptoSeconds() {
            ptoCount = min(ptoCount + 1, 10)
            ptoTotal &+= 1
            probesDue = Self.maxPTOProbes
            lastEliciting = now
        }
        if let ad = ackDue, now >= ad {
            ackNow = true
        }
        if let sd = arr.settleDue(), now >= sd, arr.settle(now: now, tripSeconds: rttSeconds()) {
            ackNow = true
            news = true
        }
        briefTimer(now: now)
        quietTimer(now: now)
        markTimer(now: now)
    }

    private func rescheduleTimer(now: ContinuousClock.Instant) {
        guard let timer = deadlineTimer else { return }
        var next: ContinuousClock.Instant?
        func consider(_ t: ContinuousClock.Instant?) {
            guard let t else { return }
            if next == nil || t < next! { next = t }
        }
        consider(ackDue)
        consider(arr.settleDue())
        consider(briefDues.values.min())
        if cfg.idleTimeoutSeconds > 0 {
            consider(lastRecv + streamDurationFromSeconds(cfg.idleTimeoutSeconds + 0.005))
        }
        if keepsAlive() {
            consider(lastSendAt + streamDurationFromSeconds(cfg.keepaliveSeconds))
        }
        consider(laneQuiet.values.compactMap(\.due).min())
        consider(markDue)
        if listed > 0, let le = lastEliciting {
            consider(le + streamDurationFromSeconds(ptoSeconds()))
        }
        let mp = cfg.maxPacket()
        if wantSend() && windowOpen(size: mp) {
            consider(paceWake())
        }

        guard let target = next else {
            if !armedTimerDisarmed {
                timer.schedule(deadline: .distantFuture)
                armedTimerDisarmed = true
                armedTimerTarget = nil
                sharedLock.withLock { $0.timerDisarmed = true }
            }
            return
        }
        var waitSec = max(0.0, durationSeconds(target - now))
        if mp < Self.minPacketBytes && waitSec < Self.noPacketPollSec {
            waitSec = Self.noPacketPollSec
        }
        let effectiveTarget = now + streamDurationFromSeconds(waitSec)
        if !armedTimerDisarmed, let prev = armedTimerTarget {
            let delta = durationSeconds(effectiveTarget - prev)
            if waitSec > 1.0 {
                if abs(delta) < 0.5 { return }
            } else {
                if delta >= -0.0005 && delta <= 0.001 { return }
            }
        }
        let waitNs = Int(min(waitSec, 3600.0) * 1_000_000_000.0)
        let leeway: DispatchTimeInterval = waitSec > 1.0 ? .milliseconds(250) : .microseconds(250)
        timer.schedule(deadline: .now() + .nanoseconds(waitNs), leeway: leeway)
        if armedTimerDisarmed {
            sharedLock.withLock { $0.timerDisarmed = false }
        }
        armedTimerDisarmed = false
        armedTimerTarget = effectiveTarget
    }

    // MARK: - Sending, Pacing & Paused-Stream Flow Control

    /// Build 96 aggregate pacing: with several data lanes, a packet may go
    /// when ANY lane's pacing clock is due (official per-lane `nextSend`).
    /// The old single global clock was charged at the steady path's pacing
    /// rate, capping aggregate multi-path throughput at one path's rate.
    private func paceMaySend(now: ContinuousClock.Instant) -> Bool {
        let dl = dataLanes()
        if dl.count > 1 {
            return dl.contains { durationSeconds($0.nextSend - now) <= 2.0 * Self.pacingQuantumSec }
        }
        return durationSeconds(nextSend - now) <= 2.0 * Self.pacingQuantumSec
    }

    private func paceWake() -> ContinuousClock.Instant {
        let dl = dataLanes()
        if dl.count > 1, let earliest = dl.map(\.nextSend).min() {
            return earliest - streamDurationFromSeconds(Self.pacingQuantumSec)
        }
        return nextSend - streamDurationFromSeconds(Self.pacingQuantumSec)
    }

    /// Build 96 aggregate window: sum of the data lanes' windows vs sum of
    /// their in-flight (official: each lane held to its own window, helps
    /// add theirs). The old gate used only the steady path's window while
    /// its in-flight was overwritten by the steady estimator each turn —
    /// pacing too tight, window inconsistent. `maxInFlightBytes` remains
    /// the global iOS memory ceiling over the aggregate.
    /// Whether a datagram, or a repair of some, is next to go (official
    /// `briefWaits`): those go before a download and are not held to the
    /// window it has filled, only to their own flight.
    private func briefWaits() -> Bool {
        if let first = supply.first, first.brief { return true }
        return reads312() && datagramHead() > 0
    }

    /// Bytes on their way of brief stripes and their repairs (official
    /// `briefFlight`), counted by the members/repairs still flying.
    private func briefFlight() -> Int {
        var n = 0
        for s in briefs where !s.done {
            for p in s.members.suffix(max(0, min(s.fly, s.members.count))) {
                n += p.size + cfg.overhead
            }
            for p in s.reps.suffix(max(0, min(s.repFly, s.reps.count))) {
                n += p.size + cfg.overhead
            }
        }
        return n
    }

    /// Whether somebody waits for what the streams send next, by itself
    /// (official `waits`): all there, a few packets, of a stream that sent
    /// less than half the busiest lately. Such a packet passes a window a
    /// download has filled, to twice it.
    private func waitsNext(size: Int) -> Bool {
        guard backlog > 0, let s = readyStreams.first else { return false }
        return s.withLock {
            s.finOffLocked() > s.sendNext && StreamSoonerBeside.waits(
                lately: s.latelySent, busiest: busiestLately,
                remaining: s.finOffLocked() &- s.sendNext, maxPacket: size
            )
        }
    }

    private func windowOpen(size: Int) -> Bool {
        let dl = dataLanes()
        var w: Int
        var inFlight: Int
        if dl.count > 1 {
            w = dl.reduce(0) { $0 + $1.pv.window }
            inFlight = dl.reduce(0) { $0 + $1.pv.inFlight }
        } else {
            w = pv.window
            inFlight = pv.inFlight
        }
        if briefWaits() {
            // Datagrams and their repairs: held to their own flight, not
            // to the download's window (official `windowOpen`) — but
            // still under the global in-flight memory ceiling (S7).
            let cap = cfg.maxInFlightBytes > 0 ? min(w, cfg.maxInFlightBytes) : w
            return briefFlight() + size + cfg.overhead <= cap
        }
        if !pv.probeRTT, let first = supply.first, first.tail {
            w *= 2
        } else if !pv.probeRTT && waitsNext(size: size) {
            w *= 2
        }
        if cfg.maxInFlightBytes > 0 && w > cfg.maxInFlightBytes {
            w = cfg.maxInFlightBytes
        }
        return inFlight + size + cfg.overhead <= w
    }

    /// Whether what goes next may go ahead of the pacing (official
    /// `briefBorrows`): a datagram due within a brief span borrows it.
    private func briefBorrows(now: ContinuousClock.Instant) -> Bool {
        guard reads312() && datagramHead() > 0 else { return false }
        let dl = dataLanes()
        let due = dl.count > 1 ? (dl.map(\.nextSend).min() ?? nextSend) : nextSend
        return durationSeconds(due - now) < StreamStripeConstants.briefSpanSec
    }

    /// Aggregate pacing rate of the data lanes at their yields/trial
    /// shares (steady rate when inert).
    private func aggregatePacingRate() -> Double {
        let dl = dataLanes()
        guard dl.count > 1 else { return pv.pacing }
        let sum = dl.reduce(0.0) { $0 + max(0, $1.pv.pacing) * laneShare($1) }
        return sum > 0 ? sum : pv.pacing
    }

    private func hasUnsent(streamsSnapshot: [TsubasaStream]? = nil) -> Bool {
        if !supply.isEmpty { return true }
        if sharedLock.withLock({ !$0.dgOut.isEmpty }) { return true }
        for s in (streamsSnapshot ?? allStreamsSnapshot()) {
            let u = s.withLock { !s.resetSent && !s.resetRecv && s.sendNext < s.finOffLocked() }
            if u { return true }
        }
        return false
    }

    private func reporting() {
        if let repFn = cfg.reporting, (ackNow || ackDue != nil) {
            repFn(activeLanePath, repeating && !news)
        }
    }

    private func free() -> UInt64 {
        let held = connRecvd - min(connConsumed, connRecvd)
        return cfg.connWindow - min(held, cfg.connWindow)
    }

    private func creditLeft() -> UInt64 {
        connPeerMax - min(connSent, connPeerMax)
    }

    private func wantSend(streamsSnapshot: [TsubasaStream]? = nil) -> Bool {
        if !ctrl.isEmpty || probesDue > 0 || pingDue || !supply.isEmpty { return true }
        if sharedLock.withLock({ !$0.dgOut.isEmpty }) { return true }
        let left = creditLeft()
        for s in (streamsSnapshot ?? allStreamsSnapshot()) {
            if s.withLock({ s.hasSendableLocked(left: left) }) { return true }
        }
        return false
    }

    private func queueAckFrequency() {
        let rawMP = cfg.maxPacket()
        guard pv.srttNs > 0, rawMP >= Self.minPacketBytes, (pn > 0 || openStreamCount > 0) else { return }
        let mp = max(Self.minPacketBytes, rawMP)
        let every = min(max(pv.window / (4 * mp), 1), Self.ackEvery)
        let delay = min(max(pv.srttSeconds / 4.0, 0.001), cfg.maxAckDelaySeconds)
        if every == afThresh && delay > afDelay * 0.75 && delay < afDelay * 1.25 {
            return
        }
        afSeq &+= 1
        afThresh = every
        afDelay = delay
        ctrl.append(CtrlFrame(type: .ackFreq, id: afSeq, max: UInt64(every), off: UInt64(delay * 1_000_000.0)))
    }

    private func queueWindowUpdates(now: ContinuousClock.Instant, streamsSnapshot: [TsubasaStream]? = nil) {
        backlog = 0
        let rtt = rttSeconds()
        let renew = max(free() / Self.creditStep, 1)
        let left = creditLeft()
        let mp = max(1200, cfg.maxPacket())
        let ss = streamsSnapshot ?? allStreamsSnapshot()
        var consumedSum: UInt64 = 0
        var resets: [(TsubasaStream, UInt8)] = []

        for s in ss {
            s.withLock {
                if s.wantReset && !s.resetSent {
                    resets.append((s, s.resetCode))
                } else if s.cutRequested && !s.resetSent && !s.resetRecv {
                    let fo = s.finOffLocked()
                    if s.sendNext >= fo || s.sendNext >= s.sendLimitLocked(left: left) {
                        resets.append((s, s.resetCode))
                    }
                }
                consumedSum &+= s.consumedTotalLocked()
                if !s.resetSent && !s.resetRecv {
                    backlog &+= (s.finOffLocked() &- s.sendNext)
                }
                s.readerPaceLocked(now: now, rttSeconds: rtt)
                s.step = renew
                // Build 98: official `!s.stopped` — never tell more window
                // after local read-close, or the peer sends into a stopped reset.
                if !s.finRecv && !s.resetRecv && !s.resetSent && !s.readClosed && s.tellDueLocked(maxPacket: mp) {
                    let limit = s.recvLimitLocked(maxPacket: mp)
                    s.recvMax = max(s.recvMax, limit)
                    s.said = s.keptLocked()
                    ctrl.append(CtrlFrame(type: .maxData, id: s.id, max: s.recvMax))
                }
            }
        }
        for (s, code) in resets {
            resetStream(s, code: code)
        }
        let dgBytes: UInt64 = sharedLock.withLock { st in
            var sum: UInt64 = 0
            for d in st.dgOut { sum &+= UInt64(d.payload.count) }
            return sum
        }
        backlog &+= dgBytes

        connConsumed = connConsumedBase &+ consumedSum
        let nextConnMax = connConsumed &+ cfg.connWindow
        if nextConnMax >= connRecvMax &+ max(free() / Self.creditStep, 1) {
            connRecvMax = nextConnMax
            ctrl.append(CtrlFrame(type: .maxData, id: 0, max: connRecvMax))
        }
    }

    private var latelyHalvedAt: ContinuousClock.Instant? = nil

    private func sendAll(now initialNow: ContinuousClock.Instant) {
        var now = initialNow
        // Fair scheduling (official `ready`/`queueWindowUpdates`):
        // least-sent-lately first. Lately is halved for each round trip
        // gone by, and an answer's count falls by a sixteenth of the
        // path's worth per trip, so a stream that goes on sending stops
        // being waited-for and old bulk does not deprioritise a stream
        // for ever. `busiest`/`worth` feed sooner/beside classification.
        var streamsSnapshot = allStreamsSnapshot()
        worthBytes = UInt64(max(0, max(pv.bdp, lanes.values.map(\.pv.bdp).max() ?? 0)))
        let rtt = max(rttSeconds(), 0.001)
        var trips = 0
        if let halvedAt = latelyHalvedAt {
            trips = min(Int(durationSeconds(now - halvedAt) / rtt), 63)
        } else {
            latelyHalvedAt = now
        }
        if trips > 0 { latelyHalvedAt = now }
        busiestLately = 0
        for s in streamsSnapshot {
            let lately = s.withLock { () -> UInt64 in
                if trips > 0 {
                    s.latelySent >>= UInt64(trips)
                    let decay = UInt64(trips) &* (worthBytes / 16)
                    s.answerBytes -= min(s.answerBytes, decay)
                }
                return s.latelySent
            }
            busiestLately = max(busiestLately, lately)
        }
        if streamsSnapshot.count > 1 {
            streamsSnapshot.sort { a, b in
                a.withLock { a.latelySent } < b.withLock { b.latelySent }
            }
        }
        readyStreams = streamsSnapshot
        queueWindowUpdates(now: now, streamsSnapshot: streamsSnapshot)
        queueAckFrequency()
        defer {
            flushOutq()
            wakeWriters()
        }
        stripesReview(now: now)
        widen(now: now)

        if backlog == 0 && listed > 0 {
            quietAll(now: now, held: false)
            haste.end(view: pv)
        }
        let idleOrLone = listed == 0 || ((unacked.count - unackedHead) == 1 && pv.inFlight < StreamHaste.firstBurst / 2)
        if idleOrLone && backlog > 0 && backlog <= UInt64(Self.maxShortBurst) && burstLeft <= 0 {
            burstLeft = Int(backlog)
            let firstRate = Double(backlog) / max(0.001, rttSeconds() / 4.0)
            if reads312() {
                haste.begin(rate: pv.pacing, first: firstRate, now: now)
                burstRate = haste.pace
            } else {
                burstRate = firstRate
            }
        }
        // Hoist `maxPacket()` once per turn (refreshed only when reporting fires).
        var mp = cfg.maxPacket()
        let maxPkt = max(Self.minPacketBytes, mp)
        let waiting = backlog &+ UInt64(supply.count) &* UInt64(maxPkt)
        limited = path.offer(waiting: Int(min(waiting, 1 << 30)), now: now)
        // Per lane (official `sendAll` offer): a lane that gets something
        // is told the backlog, and one giving way is stilled so sending
        // less than its rate says nothing of that rate; a lane that gets
        // nothing is told so.
        for lane in lanes.values where lane.here && lane !== mainLane {
            if laneGets(lane, first: mainLane, size: maxPkt, now: now) {
                lane.limited = lane.path?.offer(
                    waiting: Int(min(backlog, UInt64(1 << 30))), now: now) ?? lane.limited
                if lane.yieldsShare(main: mainLane) < 1 {
                    lane.path?.still(for: 2 * lane.pv.srttSeconds, now: now)
                }
            } else if lane.pv.inFlight > 0 {
                lane.limited = lane.path?.offer(waiting: 0, now: now) ?? lane.limited
            }
        }
        defer { idleLanes(first: mainLane, size: maxPkt, now: now) }

        var owedLeft = cfg.owed?() ?? 0
        for iter in 0..<1024 {
            if ackNow || ackDue != nil {
                reporting()
                mp = cfg.maxPacket()
            }
            if mp < Self.minPacketBytes { return }
            let probe = probesDue > 0
            let cwndOK = windowOpen(size: mp)
            if !probe && !(cwndOK && (paceMaySend(now: now) || briefBorrows(now: now))) {
                // `first` (the main lane) has no room or is pacing-held:
                // a lane that has room and gets something goes instead;
                // none such, and the turn waits for the main lane.
                let ceilingOK = cfg.maxInFlightBytes <= 0
                    || dataLanes().reduce(0) { $0 + $1.pv.inFlight } + mp + cfg.overhead
                        <= cfg.maxInFlightBytes
                if ceilingOK,
                   let other = StreamLaneGate.another(
                       lanes: Array(lanes.values), first: mainLane, main: mainLane,
                       trialOf: trial.of, backlog: backlog, size: mp, now: now) {
                    forcedLanePath = other.id
                    let (sent, eliciting) = sendPacket(
                        now: now, maxPacket: mp, withData: true,
                        owedLeft: &owedLeft, streamsSnapshot: streamsSnapshot)
                    forcedLanePath = nil
                    if sent && eliciting {
                        if let h = other.heldAt {
                            other.path?.gap(nanos: durationNanos(now - h))
                            other.heldAt = nil
                        }
                        continue
                    }
                }
                if ackNow {
                    var zeroOwed = 0
                    _ = sendPacket(now: now, maxPacket: mp, withData: false, owedLeft: &zeroOwed, streamsSnapshot: streamsSnapshot)
                }
                if !wantSend(streamsSnapshot: streamsSnapshot) {
                    if certainty() { continue }
                    quiet(path: mainLane?.id ?? activeLanePath, now: now, held: false)
                } else if !cwndOK {
                    quiet(path: mainLane?.id ?? activeLanePath, now: now, held: true)
                } else if heldAt == nil {
                    heldAt = now
                }
                return
            }
            let (sent, eliciting) = sendPacket(now: now, maxPacket: mp, withData: true, owedLeft: &owedLeft, streamsSnapshot: streamsSnapshot)
            if !sent {
                if cwndOK && !hasUnsent(streamsSnapshot: streamsSnapshot) {
                    if certainty() { continue }
                    path.dry()
                    limited = true
                    quiet(path: mainLane?.id ?? activeLanePath, now: now, held: false)
                }
                return
            }
            if probe && eliciting { probesDue -= 1 }
            if !eliciting { return }
            if let h = heldAt {
                path.gap(nanos: durationNanos(now - h))
                heldAt = nil
            }
            if (iter & 7) == 7 {
                now = .now
            }
        }
    }

    private func datagramHead() -> Int {
        sharedLock.withLock { st -> Int in
            guard let first = st.dgOut.first else { return 0 }
            return 1 + StreamWireCodec.uvLen(first.stream.id) + StreamWireCodec.uvLen(UInt64(first.payload.count)) + first.payload.count
        }
    }

    private func sendPacket(
        now: ContinuousClock.Instant,
        maxPacket: Int,
        withData initialWithData: Bool,
        owedLeft: inout Int,
        streamsSnapshot: [TsubasaStream]? = nil
    ) -> (sent: Bool, eliciting: Bool) {
        var withData = initialWithData
        stripeFull(now: now)
        pn &+= 1
        let curPN = pn
        newData = false
        packetSooner = false
        packetBeside = false
        let mark = watermark(pn: curPN)
        headLen = StreamWireCodec.uvLen(curPN) + StreamWireCodec.uvLen(curPN - mark)

        var rep: SenderStripe? = nil
        var repRIndex: Int = 0
        var seed: UInt32 = 0
        var sym = Data()
        if withData {
            rep = stripeOwing()
            // A datagram goes before the repairs of a download, if after
            // those of datagrams (official `sendPacket`/`briefWaits`).
            if let r = rep, !r.brief, reads312(), datagramHead() > 0 {
                rep = nil
            }
            if rep == nil && probesDue > 0 {
                rep = stripeProbe(now: now)
            }
            if let r = rep {
                (repRIndex, seed, sym) = stripeRepair(r)
            }
        }

        let needDgRoom = (withData && rep == nil) ? datagramHead() : 0
        func beforeLen(_ reportBytes: Int) -> Int {
            1 + StreamWireCodec.uvLen(UInt64(reportBytes)) + reportBytes + headLen
        }

        let use312 = reads312()
        let repHdrSize: Int = {
            if let r = rep, use312,
               curPN >= r.first, (curPN - r.first) < (1 << 24),
               r.span <= 0xFFFF, r.k >= 1, r.k <= 256, repRIndex <= 0xFFFF
            {
                return StreamWireConstants.lastRepairHeader
            }
            return StreamWireConstants.repairHeader
        }()

        ackScratch.removeAll(keepingCapacity: true)
        var hasAck = false
        let ackRides = !ackNow
        if (ackNow || (ackDue != nil && withData)) && arr.topAt != nil {
            if ackScratch.capacity < 64 { ackScratch.reserveCapacity(64) }
            appendReport(into: &ackScratch, now: now, wideBudget: withData ? 0 : maxPacket)
            let bLen = beforeLen(ackScratch.count)
            let overflowsRepair = (rep != nil && bLen + repHdrSize + sym.count > maxPacket)
            let overflowsDatagram = (needDgRoom > 0 && bLen + needDgRoom > maxPacket - StreamWireConstants.memberRoom)
            if overflowsRepair || overflowsDatagram {
                if ackNow {
                    rep = nil
                    withData = false
                    hasAck = true
                } else {
                    ackScratch.removeAll(keepingCapacity: true)
                }
            } else {
                hasAck = true
            }
        }

        txScratch.removeAll(keepingCapacity: true)
        if txScratch.capacity < maxPacket { txScratch.reserveCapacity(maxPacket) }
        if !ackScratch.isEmpty {
            StreamWireCodec.appendReportPart(&txScratch, reports: ackScratch)
        }
        let ownOffset = txScratch.count
        StreamWireCodec.appendUvarint(&txScratch, curPN)
        StreamWireCodec.appendUvarint(&txScratch, curPN - mark)

        var frames: [SentFrame] = []
        frames.reserveCapacity(4)
        var ofStripe: SenderStripe? = nil
        var isMember = false
        var must = false
        var isBrief = false
        var isBeside = false
        // Build 96: lane chosen before stripe assignment (per-lane open
        // stripe); estimated size is enough for ETA/window choice.
        var chosenPath: UInt8? = nil

        if let r = rep {
            let canLastRepair = use312
                && curPN >= r.first && (curPN - r.first) < (1 << 24)
                && r.span <= 0xFFFF && r.k >= 1 && r.k <= 256 && repRIndex <= 0xFFFF
            if canLastRepair {
                StreamWireCodec.appendLastRepair(
                    &txScratch,
                    back: curPN - r.first,
                    span: r.span,
                    k: r.k,
                    brief: r.brief || r.beside,
                    uncut: r.uncut,
                    r: repRIndex,
                    coded: sym
                )
            } else {
                StreamWireCodec.appendRepair(
                    &txScratch,
                    first: r.first,
                    span: r.span,
                    k: r.k,
                    seed: seed,
                    coded: sym,
                    brief: r.brief || r.beside,
                    uncut: r.uncut
                )
            }
            frames.append(SentFrame(type: .repair))
        } else if withData {
            // v313.05: reserve tunnel FieldReport room (`owedLeft`) ONLY on the first cuttable
            // data packet of a send turn so max-size repairs and datagrams stay unshrunk.
            var cutReserve = 0
            if owedLeft > 0 && needDgRoom == 0 {
                cutReserve = min(owedLeft, max(0, maxPacket - StreamWireConstants.memberRoom - Self.minPacketBytes))
            }
            fill(into: &txScratch, maxPacket: maxPacket - StreamWireConstants.memberRoom - cutReserve, frames: &frames, streamsSnapshot: streamsSnapshot)
            if cutReserve > 0 && !frames.isEmpty {
                owedLeft = 0
            }
            if frames.isEmpty && (pingDue || probesDue > 0) {
                txScratch.append(StreamFrameType.ping.rawValue)
                frames.append(SentFrame(type: .ping))
            }
            let mi = Self.memberInfo(frames)
            isMember = mi.isMember
            must = mi.must
            isBrief = use312 && mi.isDatagramOnly
            // Beside a download: brief kind on the wire (BMEMBER), its own
            // stripe, made certain — a small answer is not dragged by the
            // download stripe it would otherwise share.
            isBeside = use312 && packetBeside && isMember && !isBrief
            if isMember {
                let path = pickSendPath(now: now, packetBytes: txScratch.count + StreamWireConstants.memberRoom + cfg.overhead)
                chosenPath = path
                let (st, idx) = stripeFor(pn: curPN, brief: isBrief || isBeside, path: path, now: now)
                ofStripe = st
                let firstPN = st?.first ?? curPN
                StreamWireCodec.appendMember(&txScratch, index: idx, off: curPN - firstPN, brief: isBrief || isBeside)
            }
        }

        if frames.isEmpty && (!hasAck || ackRides) {
            pn &-= 1
            return (false, false)
        }
        if hasAck {
            ackNow = false
            ackDue = nil
            elicitedNoAck = 0
            reportsSent(now: now)
        }
        let pktLen = txScratch.count
        let targetPath = chosenPath ?? pickSendPath(now: now, packetBytes: pktLen + cfg.overhead)
        if frames.isEmpty {
            pn &-= 1
            spoken &+= ownOffset + cfg.overhead
            // Pure report: charge the lane's pacing clock so consecutive
            // ACKs spread across lanes by ETA instead of all riding the
            // single currently-best path (which may be blackholed).
            if let lane = lanes[targetPath] {
                let laneRate = (lane.pv.pacing > 0 ? lane.pv.pacing : pv.pacing)
                    * laneShare(lane)
                lane.paced(size: ownOffset + cfg.overhead, rate: laneRate, now: now)
            }
            pathCounters[targetPath, default: PathCounters()].txReportPkts &+= 1
            if !emit(Data(txScratch[0..<ownOffset]), filler: true, path: targetPath) {
                // Report never left: re-arm instead of assuming the
                // peer heard it (audit P0-14).
                ackDue = ContinuousClock.Instant.now + .milliseconds(10)
            }
            return (true, false)
        }

        let carries = (rep != nil) || frames.contains { $0.type == .stream || $0.type == .datagram }
        let fullPkt = Data(txScratch)
        if rep != nil {
            pathCounters[targetPath, default: PathCounters()].txRepairPkts &+= 1
        } else {
            pathCounters[targetPath, default: PathCounters()].txDataPkts &+= 1
            pathCounters[targetPath, default: PathCounters()].txDataBytes &+= UInt64(pktLen)
        }
        let emitOK = emit(fullPkt, filler: !carries, path: targetPath, pn: curPN)
        pingDue = false
        lastSendAt = now

        let p = SentPacket(pn: curPN, at: now, size: pktLen, frames: frames, mark: mark, path: targetPath)
        if let r = rep {
            p.stripe = r
            p.isRepair = true
            r.reps.append(p)
            r.poke = max(r.poke - 1, 0)
            r.repFly += 1
            repairsSent &+= 1
        } else if isMember {
            let ownData = ownOffset == 0 ? fullPkt : fullPkt[ownOffset..<pktLen]
            stripeAdd(ofStripe, packet: p, ownBytes: ownData, must: must, brief: isBrief,
                      beside: isBeside, sooner: packetSooner, now: now)
        }
        unacked.append(p)
        listed += pktLen
        let wire = pktLen + cfg.overhead
        pv.inFlight += wire
        if haste.on {
            haste.sent(size: wire, data: carries && rep == nil, now: now)
        }
        if let lane = lanes[targetPath] {
            lane.pv.inFlight += wire
            chargeLane(lane, wire: wire, now: now,
                       burstRate: burstLeft > 0 ? burstRate : 0)
        }
        lastEliciting = now

        if !emitOK || pendingLocalDrops.remove(curPN) != nil {
            // Synchronous local refusal: book the loss now (repair
            // supply re-evaluates this turn) and pace the next
            // attempt instead of spinning into a full socket buffer.
            markLocalDropped(p)
            nextSend = max(nextSend, now + .milliseconds(5))
            return (true, false)
        }
        var rate = aggregatePacingRate()
        if burstLeft > 0 {
            rate = max(rate, burstRate)
            burstLeft -= pktLen
        } else if let r = rep {
            rate = max(rate, r.burstRate)
        }
        if rate > 0 {
            let pacedBytes = wire + min(spoken, wire)
            spoken = 0
            let gap = Double(pacedBytes) / rate
            let floor = now - .milliseconds(2)
            if nextSend < floor { nextSend = floor }
            nextSend = nextSend + streamDurationFromSeconds(gap)
        } else {
            spoken = 0
        }
        return (true, true)
    }

    /// Emits one packet. Returns false when the local send path
    /// refused it synchronously; batched packets return true
    /// provisionally and a later flush failure marks the packet
    /// local-dropped (audit P0-14: send results were ignored, so
    /// locally discarded packets were booked as in-flight and only
    /// recovered at PTO, with BBR/estimator state to match).
    @discardableResult
    private func emit(_ pkt: Data, filler: Bool, path: UInt8, pn: UInt64 = 0) -> Bool {
        if cfg.sendBatchOnPath != nil || cfg.sendBatch != nil {
            if !outq.isEmpty && outPath != path {
                flushOutq()
            }
            outPath = path
            outq.append(pkt)
            outFiller.append(filler)
            outPNs.append(pn)
            if outq.count >= Self.maxBatch {
                flushOutq()
                // If this packet was in the flushed batch and the
                // flush failed, it is already marked local-dropped;
                // report that to the caller.
                if pn > 0, let sp = recentSentPacket(pn: pn), sp.localDropped {
                    return false
                }
            }
            return true
        }
        let ok: Bool
        if let sop = cfg.sendOnPath {
            ok = sop(path, pkt, filler)
        } else {
            ok = cfg.send(pkt, filler)
        }
        if ok {
            sentBytes &+= UInt64(pkt.count)
            sentPackets &+= 1
        } else {
            lostCount &+= 1
        }
        return ok
    }

    private func recentSentPacket(pn: UInt64) -> SentPacket? {
        var i = unacked.count - 1
        while i >= unackedHead {
            if unacked[i].pn == pn { return unacked[i] }
            if unacked[i].pn < pn { return nil }
            i -= 1
        }
        return nil
    }

    /// Books a packet as locally lost: removes it from in-flight
    /// accounting exactly once and lets stripe repair/supply
    /// re-evaluate immediately instead of at PTO.
    private func markLocalDropped(_ sp: SentPacket) {
        guard !sp.localDropped else { return }
        sp.localDropped = true
        lostCount &+= 1
        listed = max(0, listed - sp.size)
        let wire = sp.size + cfg.overhead
        pv.inFlight = max(0, pv.inFlight - wire)
        if let lane = lanes[sp.path] {
            lane.pv.inFlight = max(0, lane.pv.inFlight - wire)
        }
        if let stripe = sp.stripe {
            if sp.isRepair {
                stripe.repFly = max(0, stripe.repFly - 1)
            } else {
                stripe.fly = max(0, stripe.fly - 1)
            }
            touch(stripe)
        }
    }

    private func flushOutq() {
        guard !outq.isEmpty else { return }
        flushes &+= 1
        let pkts = outq
        let fillers = outFiller
        let pns = outPNs
        let path = outPath
        outq.removeAll(keepingCapacity: true)
        outFiller.removeAll(keepingCapacity: true)
        outPNs.removeAll(keepingCapacity: true)

        var results: [Bool]
        if let sbPath = cfg.sendBatchOnPath {
            let ok = sbPath(path, pkts, fillers)
            results = [Bool](repeating: ok, count: pkts.count)
        } else if let sb = cfg.sendBatch {
            let ok = sb(pkts, fillers)
            results = [Bool](repeating: ok, count: pkts.count)
        } else if let sop = cfg.sendOnPath {
            results = pkts.enumerated().map { sop(path, $0.element, fillers[$0.offset]) }
        } else {
            results = pkts.enumerated().map { cfg.send($0.element, fillers[$0.offset]) }
        }
        for (i, ok) in results.enumerated() {
            if ok {
                sentBytes &+= UInt64(pkts[i].count)
                sentPackets &+= 1
            } else if pns[i] > 0 {
                // Batch failure is all-or-nothing at this layer;
                // packets that did leave will be repaired/acked
                // normally, duplicates are harmless.
                if let sp = recentSentPacket(pn: pns[i]) {
                    markLocalDropped(sp)
                } else {
                    pendingLocalDrops.insert(pns[i])
                }
            } else {
                lostCount &+= 1
                // A dropped report must be re-sent promptly, not
                // silently assumed delivered.
                if fillers[i] {
                    ackDue = min(ackDue ?? .now, ContinuousClock.Instant.now + .milliseconds(10))
                }
            }
        }
    }

    private func wakeWriters() {
        guard !fedStreams.isEmpty else { return }
        var observers: [@Sendable () -> Void] = []
        for s in fedStreams {
            if let obs = s.wakeWriterAfterTurn() {
                observers.append(obs)
            }
        }
        fedStreams.removeAll(keepingCapacity: true)
        for obs in observers { obs() }
    }

    private func fill(into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame], streamsSnapshot: [TsubasaStream]? = nil) {
        // Datagrams go in packets of their own where the peer reads 312
        // (official `fill`): mixed with a download's data they would take
        // its stripe, and a lost one would wait for the whole stripe.
        if reads312() {
            let before = frames.count
            fillDatagrams(into: &b, maxPacket: maxPacket, frames: &frames)
            if frames.count > before { return }
        }
        if windowsDue {
            let start = b.count
            StreamWireCodec.appendWindows(&b, stream: cfg.streamWindow, conn: cfg.connWindow)
            if b.count <= maxPacket {
                frames.append(SentFrame(type: .windows))
                windowsDue = false
            } else {
                b.removeSubrange(start..<b.count)
            }
        }

        while let f = ctrl.first {
            let start = b.count
            switch f.type {
            case .maxData:
                StreamWireCodec.appendMaxData(&b, id: f.id, max: f.max)
            case .reset:
                StreamWireCodec.appendReset(&b, id: f.id, code: f.code)
            case .ackFreq:
                StreamWireCodec.appendAckFreq(&b, seq: f.id, every: f.max, delayUs: f.off)
            default:
                ctrl.removeFirst()
                continue
            }
            if b.count > maxPacket {
                b.removeSubrange(start..<b.count)
                break
            }
            frames.append(SentFrame(type: f.type, id: f.id, off: f.off, max: f.max, code: f.code))
            ctrl.removeFirst()
        }

        if !reads312() {
            fillDatagrams(into: &b, maxPacket: maxPacket, frames: &frames)
        }

        // Ready order from sendAll (least-sent-lately first), kept across
        // the packets of a turn as official `ready` is: the exhausted
        // leave it, and a stream that filled moves behind those that have
        // sent less lately. What somebody waits for beside a download
        // (beside) never shares a packet — so never a stripe — with what
        // is not: the packet ends, and it goes in the next, of its own
        // stripe (official `fill`).
        var ss = readyStreams.isEmpty ? (streamsSnapshot ?? allStreamsSnapshot()) : readyStreams
        defer { readyStreams = ss }
        let others = frames.count
        var i = 0
        while i < ss.count {
            let room = maxPacket - b.count - StreamWireConstants.streamFrameOverhead
            if room <= 0 { return }
            let s = ss[i]
            let (lately, answer) = s.withLock { (s.latelySent, s.answerBytes) }
            let (sooner, beside) = StreamSoonerBeside.classify(
                lately: lately, busiest: busiestLately, answer: answer,
                worth: worthBytes, reads312: reads312()
            )
            if frames.count > others && beside != packetBeside {
                return // it goes in another stripe, in the next packet
            }
            let had = frames.count
            fillStream(s, into: &b, maxPacket: maxPacket, frames: &frames)
            if frames.count > had {
                packetSooner = packetSooner || sooner
                packetBeside = beside
            }
            let more = s.withLock { s.hasSendableLocked(left: creditLeft()) }
            if !more {
                ss.remove(at: i)
                continue
            }
            if frames.count == had {
                return // no room for it here: the next packet begins with it
            }
            // Behind those that have sent less lately now.
            var j = i
            let nowLately = s.withLock { s.latelySent }
            while j + 1 < ss.count && ss[j + 1].withLock({ ss[j + 1].latelySent }) < nowLately {
                ss.swapAt(j, j + 1)
                j += 1
            }
            if j == i { i += 1 }
        }
    }

    private func fillDatagrams(into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame]) {
        let curHeadLen = headLen
        let initialCount = b.count
        let taken: [(id: UInt64, payload: Data)] = sharedLock.withLock { st in
            guard !st.dgOut.isEmpty else { return [] }
            let now: ContinuousClock.Instant = .now
            var curLen = initialCount
            var selected: [(id: UInt64, payload: Data)] = []
            while let d = st.dgOut.first {
                if durationSeconds(now - d.at) > StreamWireConstants.datagramMaxAgeSec {
                    st.dgOut.removeFirst()
                    st.dgDropped &+= 1
                    continue
                }
                let frameLen = 1
                    + StreamWireCodec.uvLen(d.stream.id)
                    + StreamWireCodec.uvLen(UInt64(d.payload.count))
                    + d.payload.count
                if curLen + frameLen > maxPacket {
                    if curHeadLen + frameLen > maxPacket {
                        st.dgOut.removeFirst()
                        st.dgDropped &+= 1
                        continue
                    }
                    break
                }
                curLen += frameLen
                selected.append((d.stream.id, d.payload))
                st.dgOut.removeFirst()
                st.dgSent &+= 1
            }
            return selected
        }
        guard !taken.isEmpty else { return }
        for item in taken {
            StreamWireCodec.appendDatagram(&b, id: item.id, payload: item.payload)
            frames.append(SentFrame(type: .datagram, id: item.id))
        }
        newData = true
    }

    private func fillStream(_ s: TsubasaStream, into b: inout [UInt8], maxPacket: Int, frames: inout [SentFrame]) {
        var newlyFed = false
        s.withLock {
            if s.resetSent || s.resetRecv { return }
            if s.local && !s.openSent {
                let start = b.count
                StreamWireCodec.appendOpen(&b, id: s.id, addr: s.remoteAddr)
                if b.count + StreamWireConstants.streamFrameOverhead < maxPacket {
                    frames.append(SentFrame(type: .open, id: s.id))
                    s.openSent = true
                } else {
                    b.removeSubrange(start..<b.count)
                    return
                }
            }
            while true {
                let room = maxPacket - b.count - StreamWireConstants.streamFrameOverhead
                if room <= 0 { return }
                var off: UInt64 = 0
                var takeLen: UInt64 = 0
                var fin = false
                let fo = s.finOffLocked()
                let end = min(fo, s.sendLimitLocked(left: creditLeft()))
                if s.sendNext >= end {
                    if s.finQueuedLocked() && !s.finSent && s.sendNext == fo {
                        off = s.sendNext
                        takeLen = 0
                        fin = true
                    } else {
                        return
                    }
                } else {
                    off = s.sendNext
                    takeLen = min(end - s.sendNext, UInt64(room))
                    connSent &+= takeLen
                    s.latelySent &+= takeLen
                    s.answerBytes &+= takeLen
                    newData = true
                }
                if s.finQueuedLocked() && off &+ takeLen == fo {
                    fin = true
                }
                StreamWireCodec.appendStreamHeader(&b, id: s.id, off: off, length: takeLen, fin: fin)
                if s.takeBytesLocked(into: &b, length: takeLen) {
                    newlyFed = true
                }
                frames.append(SentFrame(type: .stream, id: s.id, off: off, len: takeLen, fin: fin))
                if fin { s.finSent = true }
                if takeLen == 0 { return }
            }
        }
        if newlyFed { fedStreams.append(s) }
    }

    private func resetStream(_ s: TsubasaStream, code: UInt8) {
        let already = s.withLock { () -> Bool in
            let prev = s.resetSent
            s.resetSent = true
            if s.lastResetDescription == nil {
                s.lastResetDescription = "code=\(code) origin=local-reset id=\(s.id)"
            }
            s.writeOffLocked()
            s.resetSendQLocked()
            return prev
        }
        if !already {
            logResetThrottled(s.resetDescription ?? "code=\(code) origin=local-reset id=\(s.id)")
        }
        needReap = true
        if !already {
            ctrl.append(CtrlFrame(type: .reset, id: s.id, code: code))
        }
        s.fail(.reset(code: code))
    }

    private func reapIfNeeded(now: ContinuousClock.Instant) -> Bool {
        if !needReap && listed > 0, let last = lastReapAt, durationSeconds(now - last) < 0.050 {
            return false
        }
        needReap = false
        lastReapAt = now
        let snapshot = allStreamsSnapshot()
        guard !snapshot.isEmpty else { return false }
        var delta: UInt64 = 0
        var toRemove: [(id: UInt64, high: UInt64)] = []
        for s in snapshot {
            let (done, c, h) = s.withLock { (s.finishedLocked(), s.consumedTotalLocked(), s.recvHigh) }
            if done {
                delta &+= c
                toRemove.append((s.id, h))
            }
        }
        guard !toRemove.isEmpty else { return false }
        let removed = toRemove
        sharedLock.withLock { st in
            for item in removed { st.streams.removeValue(forKey: item.id) }
        }
        for item in removed {
            forgetStream(id: item.id, high: item.high, now: now)
        }
        let removedIDs = Set(removed.map(\.id))
        readyStreams.removeAll { removedIDs.contains($0.id) }
        connConsumedBase &+= delta
        return true
    }

    /// Reports whether outbound traffic is queued longer than SRTT/4 (`internal/stream/conn.go:reportsQueue`, v313.33).
    private func reportsQueue() -> Bool {
        pv.outKnown && pv.srttNs > 0 && (pv.outNs - pv.outLeastNs) > (pv.srttNs / 4)
    }

    private func forgetStream(id: UInt64, high: UInt64, now: ContinuousClock.Instant) {
        if forgotten[id] == nil {
            goneOrder.append(id)
        }
        forgotten[id] = GoneStream(at: now, high: high)
        // Hard cap regardless of age (S6): a stream-churn flood
        // inside the 60 s window must not grow this without bound.
        while forgotten.count > 4096, goneHead < goneOrder.count {
            let oldestID = goneOrder[goneHead]
            goneHead += 1
            forgotten.removeValue(forKey: oldestID)
        }
        // Upstream PR #61: FIFO expiry from head in O(1) amortized instead of full map scan.
        if forgotten.count > 1024 {
            let cutoff = now - .seconds(60)
            while goneHead < goneOrder.count {
                let oldestID = goneOrder[goneHead]
                guard let g = forgotten[oldestID] else {
                    goneHead += 1
                    continue
                }
                if g.at >= cutoff {
                    break
                }
                forgotten.removeValue(forKey: oldestID)
                goneHead += 1
            }
            if goneHead > 256 && goneHead * 2 >= goneOrder.count {
                goneOrder.removeFirst(goneHead)
                goneHead = 0
            }
        }
    }

    private func lateData(id: UInt64, end: UInt64) {
        guard var g = forgotten[id], end > g.high else { return }
        // Credit only up to one connection window of late data;
        // an unbounded `end` would mint conn credit (S6).
        let cappedEnd = min(end, g.high &+ cfg.connWindow)
        let delta = cappedEnd - g.high
        guard delta > 0 else { return }
        connConsumedBase &+= delta
        connRecvd &+= delta
        g.high = cappedEnd
        forgotten[id] = g
    }

    private func publishIfNeeded(now: ContinuousClock.Instant, force: Bool) {
        if !force, let last = lastPublishAt, durationSeconds(now - last) < 0.050 { return }
        lastPublishAt = now
        publish()
    }

    private func publish() {
        publishBudget()
        var base = StreamStats()
        base.srttMs = pv.srttSeconds * 1000.0
        base.minRttMs = pv.minRTTSeconds * 1000.0
        base.bandwidthBps = pv.bandwidth
        base.cwnd = pv.window
        base.inflight = pv.inFlight
        base.tailRepairs = repairsSent
        base.tailRebuilt = rebuiltCount
        base.repairs = repairsSent
        base.repairedStripes = repairedStripes
        base.rebuilt = rebuiltCount
        base.stripes = stripesClosed
        base.stripePackets = stripePackets
        base.repairsIn = repairsIn
        base.repairsLate = repairsLate
        base.repairsOver = repairsOver
        base.lost = lostCount
        base.ptos = ptoTotal
        base.sentBytes = sentBytes
        base.sentPackets = sentPackets
        base.deliveredBytes = pv.delivered
        base.packetTurns = packetTurns
        base.timerTurns = timerTurns
        base.signalTurns = signalTurns
        base.flushes = flushes
        base.mode = pv.mode
        base.pacingRateBps = pv.pacing
        base.lossFactor = pv.lossFactor
        base.kneeBps = pv.knee
        base.packetLoss = loss.share
        base.lossRate = pv.lossKnown ? pv.lossBelow : -1
        base.keepMs = pv.keepSeconds * 1000.0
        base.sourcesIn = sourcesIn
        base.sourcesInBytes = sourcesInBytes
        base.repairBytesIn = repairBytesIn
        base.dupIn = dupIn
        base.heldBytes = store.held
        base.recvSets = sets.count
        base.recvCapDrops = recvCapDrops
        base.spread = spreadLimit
        let laneDesc = lanes.values.sorted { $0.id < $1.id }.map { lane -> String in
            let c = pathCounters[lane.id] ?? PathCounters()
            let role = lane === mainLane ? "main"
                : (lane === trial.of ? "trial" : (lane.helps ? "help" : "idle"))
            let share = lane.helps && lane !== mainLane
                ? String(format: " y%.2f", lane.yieldsShare(main: mainLane)) : ""
            return "p\(lane.id)/\(role)\(share) txD\(c.txDataPkts) txR\(c.txRepairPkts) txRep\(c.txReportPkts) rxM\(c.rxMemberPkts) rxR\(c.rxRepairPkts) infl\(lane.pv.inFlight) win\(lane.pv.window) pace\(Int(lane.pv.pacing))"
        }.joined(separator: " ")
        var oooBytes = 0
        var oooSegs = 0
        for s in allStreamsSnapshot() {
            let b = s.bufferedOutOfOrder
            oooSegs += b.segments
            oooBytes += b.bytes
        }
        base.diag = "held \(store.held) sets \(sets.count) capDrops \(recvCapDrops) ooo \(oooBytes)B/\(oooSegs)seg srcIn \(sourcesIn) (\(sourcesInBytes)B) repIn \(repairsIn) (\(repairBytesIn)B) dup \(dupIn) spread \(spreadLimit) lanes[\(laneDesc)]"

        let permille = UInt32(min(max(loss.share * 1000.0, 0.0), 1000.0))
        let snapshot = base
        sharedLock.withLock { s in
            var updated = snapshot
            updated.streams = s.streams.count
            s.lossPermille = permille
            s.stats = updated
        }
    }
}
