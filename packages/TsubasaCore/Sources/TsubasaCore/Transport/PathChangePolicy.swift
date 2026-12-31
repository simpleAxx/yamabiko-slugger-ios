// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Pure decision policy for network-path changes (Build 90 field failure,
/// 2027-01-01): on the same network and node, Windows downloaded without
/// interruption while iOS speed tests kept breaking. The log showed five
/// "network path changed -> make-before-break reconnect" cycles in three
/// minutes (two of them one second apart). The old signature covered every
/// available interface plus every physical IPv4/global-IPv6 address, so an
/// IPv6 temporary-address rotation, a non-primary interface appearing, or
/// an `isExpensive` flap all tore the session down; a second trigger path
/// (NE `defaultPath` KVO) could fire the same reconnect again.
///
/// Fix, in two layers:
/// - A. Narrow signature + debounce: only the primary interface (name),
///   its IPv4 address, path status and the expensive flag count. IPv6
///   rotations and non-primary interface churn are ignored. Triggers from
///   both observers coalesce into one pending action after a debounce.
/// - B. Probe before reconnect: when a real change survives the debounce,
///   the engine first probes the existing session (keepalive + downstream
///   progress). A session still making progress is left alone — the
///   "path change" did not actually break it — and only a silent session
///   reconnects. This makes a healthy download immune to path noise.
public enum PathChangePolicy {
    /// Quiet period after the last path trigger before acting. Merges the
    /// NWPathMonitor + NE KVO double trigger and interface flaps; a real
    /// Wi-Fi<->5G switch pays this once, then the probe decides.
    public static let debounceSeconds: Double = 4.0

    /// How long the engine waits for the old session to prove liveness
    /// (keepalive echo / downstream bytes) before reconnecting anyway.
    /// Long enough for a ~300 ms RTT path, short enough that a genuinely
    /// dead session recovers promptly.
    public static let probeWaitSeconds: Double = 1.5

    /// Narrow path signature: primary interface + its IPv4 only.
    /// Deliberately excludes IPv6 addresses (temporary-address rotation is
    /// routine and must not reconnect) and non-primary interfaces.
    public static func signature(
        status: String,
        isExpensive: Bool,
        primaryInterface: String?,
        primaryIPv4: String?
    ) -> String {
        "\(status)|\(isExpensive)|\(primaryInterface ?? "none")|\(primaryIPv4 ?? "none")"
    }

    /// Whether a signature transition is worth acting on at all.
    /// The first observation (empty previous) only seeds the baseline.
    public static func shouldAct(previous: String, current: String, satisfied: Bool) -> Bool {
        satisfied && !previous.isEmpty && previous != current
    }

    /// Probe verdict: skip the reconnect when the old session proved it is
    /// still alive after the path change — downstream bytes arrived, or
    /// real progress (data/ACK/probe/keepalive echo) was recorded after
    /// the probe started.
    public static func shouldSkipReconnect(
        bytesDownBefore: UInt64,
        bytesDownAfter: UInt64,
        progressAdvanced: Bool
    ) -> Bool {
        bytesDownAfter > bytesDownBefore || progressAdvanced
    }
}
