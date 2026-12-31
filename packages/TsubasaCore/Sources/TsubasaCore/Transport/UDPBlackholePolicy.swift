// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Pure decision policy for UDP data-plane blackholes (Build 82 field failure):
/// after ~43 min in the background every proxy flow had `down=0` while the core
/// re-handshook successfully every 6-7 s — cellular NAT/DPI was blackholing UDP
/// payloads, yet the tunnel never escalated because the canary, the failover
/// escalation and the reconnect stream preference were all gated on
/// `transport == "auto"`, so a `transport=udp` node retried UDP forever.
///
/// The policy is deliberately transport-agnostic for every UDP-first mode
/// (`auto`, `udp`, `faketcp-auto`): run the post-handshake canary, count
/// consecutive dead/zero-progress UDP sessions, temporarily escalate to
/// TCP/TLS at the threshold, and probe for UDP recovery while on TCP/TLS so
/// the tunnel returns to UDP once the path works again. Modes whose primary
/// transport is not UDP (`tcp`, `faketcp`) never enter this machinery.
public enum UDPBlackholePolicy {
    /// Consecutive dead UDP sessions required before temporarily escalating
    /// to TCP/TLS. The first death retries UDP on a fresh port (a stale NAT
    /// pinhole usually heals that way); the second consecutive zero-progress
    /// session proves the path itself is blackholed.
    public static let escalationThreshold = 2

    /// Downstream bytes a single UDP session must carry before it counts as
    /// real data-plane progress that clears the dead-session counter.
    /// Handshake success, canary probe replies, ACKs or a trickle of data
    /// below this bar do NOT clear it: in the field failure every fresh
    /// session handshook fine and still delivered `down=0`.
    public static let substantialProgressBytes: UInt64 = 8192

    /// A verified session that lived at least this long before dying was a
    /// working session (possibly low-traffic/idle), so its death is a first
    /// strike rather than a continuation of a zero-progress streak.
    public static let longLivedSessionSeconds: Double = 120.0

    /// How long a failed TCP/TLS escalation suppresses further escalations.
    /// Build 85 field failure (2026-12-31, jp-aliyun): every UDP session
    /// handshook (rtt 71-175 ms) yet delivered `sessionDown=0B`, and every
    /// escalation dialled TCP/TLS to the same endpoint and timed out after
    /// ~10 s (the node serves UDP only, no TCP listener) — 41 doomed dials
    /// across two reports, each stretching a ~4 s UDP retry cycle to ~14 s
    /// and delaying recovery when the UDP path healed. After one failed
    /// escalation, retry UDP on fresh ports for this long before probing
    /// TCP/TLS again; a node that later gains a TCP listener is retried
    /// once the cooldown lapses.
    public static let streamEscalationCooldownSeconds: Double = 600.0

    /// Normalizes a configured transport mode the same way the engine does.
    public static func normalizedMode(_ raw: String) -> String {
        let mode = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return mode.isEmpty ? "auto" : mode
    }

    /// Modes whose primary transport is UDP and which may therefore
    /// temporarily escalate to TCP/TLS (and later recover back to UDP).
    public static func isUDPFirstMode(_ rawMode: String) -> Bool {
        switch normalizedMode(rawMode) {
        case "auto", "udp", "faketcp-auto":
            return true
        default:
            return false
        }
    }

    /// The post-handshake canary (pkt >= 6 must be acked/probed) runs for
    /// every UDP-first mode, not just `auto`.
    public static func shouldRunCanary(mode rawMode: String) -> Bool {
        isUDPFirstMode(rawMode)
    }

    /// Whether the dead-session streak has reached the escalation threshold.
    /// `lastStreamEscalationFailureAgeSeconds` is the age of the most recent
    /// failed TCP/TLS escalation dial (nil if none): inside the cooldown the
    /// answer is no, so the caller retries UDP immediately instead of
    /// burning another ~10 s handshake timeout on a path just proven dead.
    public static func shouldEscalateToStream(
        mode rawMode: String,
        consecutiveDeadUDPs: Int,
        lastStreamEscalationFailureAgeSeconds: Double? = nil
    ) -> Bool {
        guard isUDPFirstMode(rawMode), consecutiveDeadUDPs >= escalationThreshold else {
            return false
        }
        if let age = lastStreamEscalationFailureAgeSeconds,
           age < streamEscalationCooldownSeconds {
            return false
        }
        return true
    }

    /// Whether a TCP/TLS escalation is currently suppressed by the cooldown
    /// after a failed escalation dial.
    public static func streamEscalationInCooldown(
        lastStreamEscalationFailureAgeSeconds: Double?
    ) -> Bool {
        guard let age = lastStreamEscalationFailureAgeSeconds else { return false }
        return age < streamEscalationCooldownSeconds
    }

    /// While temporarily on TCP/TLS, periodically probe whether UDP works
    /// again — for every UDP-first mode, so an escalated `udp` node returns
    /// to UDP instead of staying on TCP/TLS for the rest of the tunnel.
    public static func shouldProbeUDPRecovery(mode rawMode: String) -> Bool {
        isUDPFirstMode(rawMode)
    }

    /// Records one dead UDP session and returns the new streak length.
    ///
    /// - A session that carried substantial downstream traffic, or a
    ///   canary-verified session that lived a long time, was healthy: its
    ///   death starts a new streak at 1 (retry UDP on a fresh port first).
    /// - Any other death — canary unacked, or verified/handshaking yet
    ///   delivering near-zero downstream bytes — extends the streak.
    public static func recordDeadSession(
        previousCount: Int,
        sessionAgeSeconds: Double,
        sessionBytesDown: UInt64,
        canaryVerified: Bool
    ) -> Int {
        if sessionBytesDown >= substantialProgressBytes {
            return 1
        }
        if canaryVerified && sessionAgeSeconds >= longLivedSessionSeconds {
            return 1
        }
        return max(previousCount, 0) + 1
    }

    /// Consecutive dead UDP sessions required before abandoning this
    /// node for a fallback (IPv6) node: escalation to TCP/TLS happens
    /// at 2, so 4 means the stream fallback also failed (or the node
    /// has no TCP listener) and two more UDP sessions died zero-progress
    /// — the whole IP's UDP path is filtered, not just the hop range.
    public static let nodeSwitchThreshold = 4

    /// Minimum seconds between automatic node switches (anti-flap: a
    /// fallback that also blackholes must not ping-pong every cycle;
    /// exit-IP churn drops logged-in sessions).
    public static let nodeSwitchCooldownSeconds: Double = 600.0

    /// Whether the streak should abandon this node for a fallback.
    public static func shouldSwitchNode(
        mode rawMode: String,
        consecutiveDeadUDPs: Int,
        hasFallback: Bool,
        secondsSinceLastSwitch: Double
    ) -> Bool {
        isUDPFirstMode(rawMode)
            && hasFallback
            && consecutiveDeadUDPs >= nodeSwitchThreshold
            && secondsSinceLastSwitch >= nodeSwitchCooldownSeconds
    }

    /// Extra settle delay before redialing after a blackhole death, so
    /// a persistently filtered path stops cycling every ~14 s
    /// (canary 3.5 s + stream timeout + UDP retry) burning battery and
    /// piling up dead flows. First deaths retry immediately (fresh
    /// port usually heals); the ladder caps at 30 s so recovery after
    /// the filter lifts is still prompt. Path changes cancel the wait.
    public static func reconnectBackoffSeconds(consecutiveDeadUDPs: Int) -> Double {
        switch consecutiveDeadUDPs {
        case ..<3: return 0
        case 3: return 2
        case 4: return 5
        case 5: return 10
        case 6: return 20
        default: return 30
        }
    }

    /// Cap for the in-loop handshake-failure backoff inside one
    /// reconnect (was 2 s: a rejecting/blackholed server got hammered
    /// indefinitely). Path changes interrupt the sleep, so a network
    /// switch still recovers immediately.
    public static let handshakeBackoffCapMs = 10_000

    /// Whether downstream progress in the current session is substantial
    /// enough to clear the dead-session streak entirely.
    public static func shouldResetDeadCount(sessionBytesDown: UInt64) -> Bool {
        sessionBytesDown >= substantialProgressBytes
    }
}
