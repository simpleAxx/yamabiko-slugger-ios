// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Dynamic multi-path sizing against UDP blackholes.
///
/// More paths means more NAT mappings / flow-opens exposed to carrier
/// filtering: when the hop-port range is filtered, every path in that range
/// dies together, and the extra flow-opens only make the flow easier to
/// classify. Fewer paths (with the dispersed base-port anchor) present a
/// smaller target. So frequent blackholes automatically step the effective
/// path count down, and a sustained healthy session steps it back up toward
/// the configured ceiling — never above it, so a panel/user setting of e.g.
/// `paths=2` is always honoured as the maximum.
///
/// This is deliberately separate from `UDPBlackholePolicy`'s consecutive
/// dead-session streak: that streak is cleared by substantial traffic and
/// drives TCP/TLS escalation, while this policy counts blackhole *events*
/// in a rolling window, so a node that blackholes, recovers briefly, and
/// blackholes again still gets fewer paths even though no single streak
/// reached the escalation threshold.
public enum AdaptivePathPolicy {
    /// Rolling window in which blackhole events count as "frequent".
    public static let frequentWindowSeconds: Double = 600.0

    /// Blackhole events inside the window before paths are reduced.
    /// The first event only logs a recommendation to watch; reducing on a
    /// single transient (stale NAT pinhole, network handoff) would throw
    /// away throughput for no evidence.
    public static let reductionThreshold = 2

    /// A session must be canary-verified, at least this old, and have
    /// carried at least `healthyBytesDown` before paths step back up.
    public static let healthySessionSeconds: Double = 180.0
    public static let healthyBytesDown: UInt64 = 1_048_576

    /// Minimum spacing between step-ups, so recovery probing cannot flap
    /// the path count up/down every reconnect cycle.
    public static let raiseCooldownSeconds: Double = 300.0

    public struct State: Equatable, Sendable {
        /// Ceiling from node config / panel `paths=` (1...8).
        public var configuredPaths: Int
        /// Paths the next UDP establishment will actually open.
        public var effectivePaths: Int
        /// Blackhole event timestamps (seconds, caller-supplied clock).
        public var blackholeEvents: [Double]
        public var lastRaiseAt: Double?

        public init(configuredPaths: Int) {
            let ceiling = Self.clamp(configuredPaths)
            self.configuredPaths = ceiling
            self.effectivePaths = ceiling
            self.blackholeEvents = []
            self.lastRaiseAt = nil
        }

        static func clamp(_ paths: Int) -> Int {
            max(1, min(8, paths))
        }

        /// Re-aims the ceiling when the same node is restarted with a new
        /// configured value, keeping the learned blackhole history.
        public mutating func updateConfiguredPaths(_ paths: Int) {
            configuredPaths = Self.clamp(paths)
            effectivePaths = min(effectivePaths, configuredPaths)
        }
    }

    public struct BlackholeDecision: Equatable, Sendable {
        /// Events inside the frequent window, including this one.
        public var frequentCount: Int
        public var previousPaths: Int
        public var effectivePaths: Int
        /// True when this event stepped the path count down.
        public var reduced: Bool { effectivePaths < previousPaths }
        /// True when the user should be told fewer paths are recommended
        /// (first frequent event, or an actual reduction).
        public var recommendFewerPaths: Bool {
            frequentCount >= reductionThreshold
        }
    }

    public struct RaiseDecision: Equatable, Sendable {
        public var previousPaths: Int
        public var effectivePaths: Int
        public var raised: Bool { effectivePaths > previousPaths }
    }

    /// Path cap for a given number of blackhole events in the window:
    /// 0-1 keep configured, 2 halve it, 3 cap at 2, 4+ single path.
    public static func targetPaths(configuredPaths: Int, frequentCount: Int) -> Int {
        let ceiling = State.clamp(configuredPaths)
        switch frequentCount {
        case ..<reductionThreshold:
            return ceiling
        case 2:
            return max(1, ceiling / 2)
        case 3:
            return min(ceiling, 2)
        default:
            return 1
        }
    }

    /// Records one blackhole event (canary unacked / failover-declared dead
    /// with near-zero downstream) and steps effective paths down if the
    /// events are frequent. Never raises paths here.
    public static func recordBlackhole(state: inout State, now: Double) -> BlackholeDecision {
        let previous = state.effectivePaths
        state.blackholeEvents = state.blackholeEvents.filter {
            now - $0 < frequentWindowSeconds
        }
        state.blackholeEvents.append(now)
        let count = state.blackholeEvents.count
        let target = targetPaths(configuredPaths: state.configuredPaths, frequentCount: count)
        state.effectivePaths = min(previous, target)
        return BlackholeDecision(
            frequentCount: count,
            previousPaths: previous,
            effectivePaths: state.effectivePaths
        )
    }

    /// Steps effective paths one rung back toward the configured ceiling
    /// (1 -> 2 -> 4 -> 8, clamped to the ceiling) when the current session
    /// proves the data plane is healthy again. Returns a non-raised
    /// decision when any guard fails; the caller applies a raised decision
    /// on the next UDP establishment (or a make-before-break reconnect).
    public static func recordHealthySession(
        state: inout State,
        now: Double,
        sessionAgeSeconds: Double,
        sessionBytesDown: UInt64,
        canaryVerified: Bool
    ) -> RaiseDecision {
        let previous = state.effectivePaths
        let unchanged = RaiseDecision(previousPaths: previous, effectivePaths: previous)
        guard previous < state.configuredPaths else { return unchanged }
        guard canaryVerified,
              sessionAgeSeconds >= healthySessionSeconds,
              sessionBytesDown >= healthyBytesDown else {
            return unchanged
        }
        if let lastBlackhole = state.blackholeEvents.max(),
           now - lastBlackhole < healthySessionSeconds {
            return unchanged
        }
        if let lastRaise = state.lastRaiseAt,
           now - lastRaise < raiseCooldownSeconds {
            return unchanged
        }
        state.effectivePaths = min(state.configuredPaths, previous * 2)
        state.lastRaiseAt = now
        // A proven-healthy session breaks the frequent pattern; without
        // this, one later blackhole inside the old window would instantly
        // re-reduce below the just-raised count.
        state.blackholeEvents.removeAll()
        return RaiseDecision(previousPaths: previous, effectivePaths: state.effectivePaths)
    }
}
