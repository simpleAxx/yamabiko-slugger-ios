import Foundation

/// Hot-switch payload (audit P0-12).
///
/// Previously the app sent only the `TunnelConfig` and then marked
/// the rules/modules/MitM fingerprints as applied, while the
/// extension kept running the rules/MitM loaded at `startTunnel` —
/// a fake apply. The envelope carries the same compressed payloads
/// a fresh connect puts in `providerConfiguration`
/// (`custom_rules_z` / `mitm_config_z`); `nil` is authoritative
/// "clear/disable", not "keep the old one". A legacy plain
/// `TunnelConfig` JSON is still accepted for compatibility, but it
/// cannot claim rules/MitM were applied
/// (`TelemetrySnapshot.hotSwitchApplied` stays false).
public struct HotSwitchEnvelope: Codable, Equatable, Sendable {
    public var version: Int
    public var config: TunnelConfig
    public var customRulesZ: String?
    public var mitmConfigZ: String?

    enum CodingKeys: String, CodingKey {
        case version
        case config
        case customRulesZ = "custom_rules_z"
        case mitmConfigZ = "mitm_config_z"
    }

    public init(config: TunnelConfig,
                customRulesZ: String?,
                mitmConfigZ: String?,
                version: Int = 1) {
        self.version = version
        self.config = config
        self.customRulesZ = customRulesZ
        self.mitmConfigZ = mitmConfigZ
    }

    /// Decode an envelope, or fall back to a legacy plain
    /// `TunnelConfig`. Returns nil when neither parses.
    public static func decode(from data: Data) -> (config: TunnelConfig, envelope: HotSwitchEnvelope?)? {
        let decoder = JSONDecoder()
        if let env = try? decoder.decode(HotSwitchEnvelope.self, from: data) {
            return (env.config, env)
        }
        if let cfg = try? decoder.decode(TunnelConfig.self, from: data) {
            return (cfg, nil)
        }
        return nil
    }
}

/// Idempotency for side-effect IPC commands (audit P0-13).
///
/// The app tries XPC and loopback as mutual fallbacks; a command
/// whose first attempt actually executed but whose response was
/// lost (timeout/empty XPC reply) used to execute a second time on
/// the other channel — `switch:` restarted the engine twice,
/// `mesh:reconnect` reconnected twice. The app now stamps every
/// side-effect call with a request ID (same ID across its channel
/// fallback, fresh ID per call) and both extension transports share
/// this store: a duplicate ID waits for the in-flight execution or
/// replays its completed response instead of re-executing.
public final class TunnelIPCIdempotencyStore: @unchecked Sendable {
    public static let maxCompletedEntries = 64
    public static let completedTTL: TimeInterval = 180
    public static let maxWaitersPerRequest = 8

    private enum Entry {
        case inFlight(waiters: [(Data, Int) -> Void])
        case completed(data: Data, status: Int, at: Date, seq: UInt64)
    }

    private let lock = NSLock()
    private var entries: [String: Entry] = [:]
    private var seq: UInt64 = 0
    private let now: () -> Date

    public init(now: @escaping () -> Date = { Date() }) {
        self.now = now
    }

    /// Request IDs are app-generated UUIDs (lowercase hex, no
    /// dashes). Anything else is treated as "no ID" (legacy).
    public static func isValidRequestID(_ id: String?) -> Bool {
        guard let id, id.count >= 16, id.count <= 64 else { return false }
        return id.allSatisfy { $0.isHexDigit && !$0.isUppercase }
    }

    public static func isSideEffectCommand(_ cmd: String) -> Bool {
        cmd == "mesh:reconnect" || cmd.hasPrefix("mesh:reconnect:")
            || cmd.hasPrefix("switch:")
    }

    /// Run `execute` at most once per request ID. `execute` must
    /// call its `done` exactly once with the response payload and
    /// HTTP-style status; duplicates receive the same pair.
    public func run(requestID: String?,
                    execute: @escaping (@escaping (Data, Int) -> Void) -> Void,
                    completion: @escaping (Data, Int) -> Void) {
        guard Self.isValidRequestID(requestID), let id = requestID else {
            execute(completion)
            return
        }
        lock.lock()
        pruneLocked()
        switch entries[id] {
        case .completed(let data, let status, _, _):
            lock.unlock()
            completion(data, status)
            return
        case .inFlight(var waiters):
            if waiters.count >= Self.maxWaitersPerRequest {
                lock.unlock()
                completion(Data("{\"ipc_encode_error\":\"duplicate request in flight\"}".utf8), 409)
                return
            }
            waiters.append(completion)
            entries[id] = .inFlight(waiters: waiters)
            lock.unlock()
            return
        case nil:
            entries[id] = .inFlight(waiters: [])
            lock.unlock()
        }
        var finished = false
        let finishLock = NSLock()
        execute { [weak self] data, status in
            finishLock.lock()
            if finished {
                finishLock.unlock()
                return
            }
            finished = true
            finishLock.unlock()
            guard let self else {
                completion(data, status)
                return
            }
            self.lock.lock()
            var waiters: [(Data, Int) -> Void] = []
            if case .inFlight(let w) = self.entries[id] {
                waiters = w
            }
            self.seq &+= 1
            self.entries[id] = .completed(data: data, status: status,
                                           at: self.now(), seq: self.seq)
            self.pruneLocked()
            self.lock.unlock()
            completion(data, status)
            for waiter in waiters {
                waiter(data, status)
            }
        }
    }

    private func pruneLocked() {
        let cutoff = now().addingTimeInterval(-Self.completedTTL)
        entries = entries.filter { _, entry in
            if case .completed(_, _, let at, _) = entry {
                return at >= cutoff
            }
            return true
        }
        let completed = entries.compactMap { key, entry -> (String, UInt64)? in
            if case .completed(_, _, _, let seq) = entry { return (key, seq) }
            return nil
        }
        if completed.count > Self.maxCompletedEntries {
            let excess = completed.sorted { $0.1 < $1.1 }
                .prefix(completed.count - Self.maxCompletedEntries)
            for (key, _) in excess {
                entries.removeValue(forKey: key)
            }
        }
    }
}
