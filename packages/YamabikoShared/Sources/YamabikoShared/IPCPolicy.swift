import Foundation

/// App↔extension IPC channel selection.
///
/// `sendProviderMessage` (XPC) returns an empty response under the
/// current signing/configuration on the user's device — every
/// diagnostic log since 2026-12-31 shows `IPCChannel: loopback` with
/// the same XPC failure, while the authenticated loopback HTTP server
/// in the extension serves telemetry/logs/flows/hot-switch reliably.
/// Probing XPC first on every 1 Hz telemetry poll is therefore a
/// wasted round-trip, and during an extension restart window the
/// dual failure surfaced as a scary error toast even though the
/// tunnel recovered seconds later.
///
/// Policy: once XPC has failed and loopback has served a request,
/// loopback becomes the preferred channel. XPC is re-probed at most
/// once per `xpcProbeInterval` and only with the idempotent `status`
/// command (never with side-effect commands such as `switch:` or
/// `mesh:reconnect`); a successful probe switches preference back to
/// XPC. If the preferred channel fails, the other channel is always
/// tried immediately as fallback — safe for side-effect commands
/// because each call carries a request ID (same across its fallback)
/// and the extension dedupes/replays on it (audit P0-13).
public enum TunnelIPCChannel: String, Equatable, Sendable {
    case xpc
    case loopback
}

public struct TunnelIPCChannelPolicy: Equatable, Sendable {
    /// Seconds between XPC re-probes while loopback is preferred.
    public static let xpcProbeInterval: TimeInterval = 60

    public private(set) var preferLoopback: Bool = false
    public private(set) var lastXPCProbeAt: Date?

    public init() {}

    /// Channel attempt order for one IPC command.
    public func order(cmd: String,
                      hasSession: Bool,
                      hasLoopbackToken: Bool,
                      now: Date) -> [TunnelIPCChannel] {
        guard hasLoopbackToken else { return hasSession ? [.xpc] : [] }
        guard hasSession else { return [.loopback] }
        guard preferLoopback else { return [.xpc, .loopback] }
        // Loopback preferred: only the idempotent status poll may
        // re-probe XPC, at most once per interval. Side-effect
        // commands go straight to loopback (XPC still runs as
        // fallback if loopback itself fails).
        if cmd == "status",
           lastXPCProbeAt.map({ now.timeIntervalSince($0) >= Self.xpcProbeInterval }) ?? true {
            return [.xpc, .loopback]
        }
        return [.loopback, .xpc]
    }

    /// XPC answered: it becomes the preferred channel again.
    public mutating func recordXPCSuccess() {
        preferLoopback = false
    }

    /// XPC failed (empty response / timeout / throw). Loopback takes
    /// over until the next low-frequency probe.
    public mutating func recordXPCFailure(now: Date) {
        preferLoopback = true
        lastXPCProbeAt = now
    }
}

/// When an IPC failure is worth a user-facing error toast.
///
/// Telemetry polls at 1 Hz, so an extension restart window (system
/// recycle, planned restart, post-update handoff) produces a burst
/// of dual-channel failures that self-heal in seconds. Toasting the
/// first failure is a false alarm: the diagnostic error is still
/// recorded immediately, but the toast only floats once failures
/// have persisted continuously for `graceInterval`, and only once
/// per distinct message until a success resets the policy.
/// Failures observed while connecting/reasserting/disconnecting or
/// during an app-initiated restart never start the clock.
public struct IPCErrorToastPolicy: Equatable, Sendable {
    public static let graceInterval: TimeInterval = 10

    private var failureSince: Date?
    private var toastedMessage: String?

    public init() {}

    /// Returns true exactly when this failure should float a toast.
    public mutating func shouldToast(message: String,
                                     now: Date,
                                     suppressed: Bool) -> Bool {
        if suppressed {
            failureSince = nil
            return false
        }
        guard let since = failureSince else {
            failureSince = now
            return false
        }
        guard now.timeIntervalSince(since) >= Self.graceInterval else {
            return false
        }
        guard toastedMessage != message else { return false }
        toastedMessage = message
        return true
    }

    /// Any successful IPC round-trip clears the failure clock and
    /// re-arms the toast for a future, distinct failure.
    public mutating func recordSuccess() {
        failureSince = nil
        toastedMessage = nil
    }
}
