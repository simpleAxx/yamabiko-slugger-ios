import Foundation

/// Due-check policy for the app-side automatic refreshes (subscription
/// and rule data). Extracted from VPNManager so the throttle behaviour
/// is unit-testable: the check timestamps are persisted across launches,
/// and a cold start must not re-run a check that ran recently.
public enum AutoRefreshPolicy {
    /// True when an automatic check should run now.
    ///
    /// - No recorded check (`nil`) is always due.
    /// - A timestamp in the future (clock moved backwards) is due, so
    ///   the caller re-stamps it instead of staying throttled until the
    ///   wall clock catches up.
    /// - Otherwise due once `interval` has elapsed since the last check.
    public static func isDue(lastCheckAt: Date?, now: Date, interval: TimeInterval) -> Bool {
        guard interval > 0 else { return true }
        guard let lastCheckAt else { return true }
        if lastCheckAt > now { return true }
        return now.timeIntervalSince(lastCheckAt) >= interval
    }
}
