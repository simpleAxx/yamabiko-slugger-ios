// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Global dynamic-buffer budget for the packet-tunnel extension.
///
/// Audit P0-7: Stream receive-held, sender in-flight/send queues, the
/// local TCP bridge, MitM/Direct buffers, FEC/repair state and DNS/rule
/// caches each had (or lacked) a local cap, but nothing summed them.
/// On iOS the extension Jetsam ceiling is ~50 MiB and the idle process
/// already occupies several MiB, so the sum of *dynamic* buffers is
/// budgeted at 36 MiB. A single download may still use the full 32 MiB
/// receive cap; when upload/bridge/MitM/FEC buffers are also resident,
/// admission points shrink by exactly what those categories hold
/// instead of every subsystem independently assuming it owns 50 MiB.
///
/// Owners publish their current resident bytes with `setAccounted`
/// (keyed per instance, so replacement/close is a single update) and
/// consult `availableBytes` / `tryReserve` before admitting more.
/// The ledger always records the truth even when over budget — an
/// over-budget publish returns `false` so the caller can shed, but
/// the bytes are still counted until the owner releases them.
public enum NEMemoryCategory: String, CaseIterable, Sendable {
    case streamRecv
    case streamSend
    case bridge
    case mitmDirect
    case fecRepair
    case dns
    case rules
    case other
}

public final class NEMemoryBudget: @unchecked Sendable {
    public static let shared = NEMemoryBudget()

    #if os(iOS)
    public static let defaultLimitBytes = 36 * 1024 * 1024
    #else
    public static let defaultLimitBytes = 256 * 1024 * 1024
    #endif

    public let limitBytes: Int

    private struct State {
        /// category -> owner key -> resident bytes
        var accounts: [NEMemoryCategory: [String: Int]] = [:]
        /// 0 = normal, 1 = warning, 2 = critical (memory pressure).
        var pressureLevel: Int = 0
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    public init(limitBytes: Int = NEMemoryBudget.defaultLimitBytes) {
        self.limitBytes = max(0, limitBytes)
    }

    /// Effective admission limit after memory-pressure derating.
    public var effectiveLimitBytes: Int {
        let level = state.withLock { $0.pressureLevel }
        switch level {
        case 1: return limitBytes * 3 / 4
        case 2...: return limitBytes / 2
        default: return limitBytes
        }
    }

    public var totalReservedBytes: Int {
        state.withLock { st in
            st.accounts.values.reduce(0) { $0 + $1.values.reduce(0, +) }
        }
    }

    public func reservedBytes(category: NEMemoryCategory) -> Int {
        state.withLock { $0.accounts[category]?.values.reduce(0, +) ?? 0 }
    }

    /// Bytes that may still be admitted across all categories.
    public var availableBytes: Int {
        max(0, effectiveLimitBytes - totalReservedBytes)
    }

    /// Headroom for one owner that already holds `ownBytes` inside the
    /// ledger: its own bytes are not charged twice against its cap.
    public func availableBytes(creditingOwn ownBytes: Int) -> Int {
        max(0, effectiveLimitBytes - max(0, totalReservedBytes - max(0, ownBytes)))
    }

    /// Publishes an owner's current resident bytes. Returns whether
    /// the total ledger is within the effective limit afterwards.
    @discardableResult
    public func setAccounted(category: NEMemoryCategory, owner: String, bytes: Int) -> Bool {
        state.withLock { st in
            if bytes <= 0 {
                st.accounts[category]?.removeValue(forKey: owner)
                if st.accounts[category]?.isEmpty == true {
                    st.accounts.removeValue(forKey: category)
                }
            } else {
                st.accounts[category, default: [:]][owner] = bytes
            }
            let total = st.accounts.values.reduce(0) { $0 + $1.values.reduce(0, +) }
            let limit: Int
            switch st.pressureLevel {
            case 1: limit = limitBytes * 3 / 4
            case 2...: limit = limitBytes / 2
            default: limit = limitBytes
            }
            return total <= limit
        }
    }

    public func release(category: NEMemoryCategory, owner: String) {
        setAccounted(category: category, owner: owner, bytes: 0)
    }

    /// Whether `bytes` more may be admitted right now.
    public func canAdmit(_ bytes: Int) -> Bool {
        bytes <= 0 || bytes <= availableBytes
    }

    /// Memory-pressure derating: warning admits against 75% of the
    /// budget, critical against 50%, so new buffers shed first while
    /// existing flows drain instead of the process being Jetsam-killed.
    public func setPressureLevel(_ level: Int) {
        state.withLock { $0.pressureLevel = max(0, min(2, level)) }
    }

    public var pressureLevel: Int {
        state.withLock { $0.pressureLevel }
    }

    /// Snapshot for diagnostics/logging.
    public func snapshot() -> [NEMemoryCategory: Int] {
        state.withLock { st in
            var out: [NEMemoryCategory: Int] = [:]
            for (cat, owners) in st.accounts {
                out[cat] = owners.values.reduce(0, +)
            }
            return out
        }
    }
}

/// Finite/range-safe numeric conversions (audit P0-10).
///
/// `Int(Double.nan)`, `Int(Double.infinity)` and out-of-range
/// conversions trap. Every duration/loss/pace value that can be
/// influenced by a peer, a config file, or a degenerate estimator
/// state goes through these clamps instead of a bare conversion.
public enum SafeNumeric {
    /// Clamps to a finite range; NaN becomes `fallback`.
    public static func clamp(_ v: Double, min lo: Double, max hi: Double, fallback: Double = 0) -> Double {
        // Defensive: swapped or non-finite bounds must not invert the
        // range or leak NaN into a later Int conversion.
        let loB = lo.isFinite ? lo : (lo > 0 ? Double.greatestFiniteMagnitude : -Double.greatestFiniteMagnitude)
        let hiB = hi.isFinite ? hi : (hi > 0 ? Double.greatestFiniteMagnitude : -Double.greatestFiniteMagnitude)
        let loC = min(loB, hiB), hiC = max(loB, hiB)
        if v.isNaN { return min(max(fallback.isFinite ? fallback : 0, loC), hiC) }
        if v == .infinity { return hiC }
        if v == -.infinity { return loC }
        return min(max(v, loC), hiC)
    }

    public static func int(_ v: Double, min lo: Int, max hi: Int, fallback: Int = 0) -> Int {
        // Double(Int.max) rounds up to 2^63; converting that back traps.
        let loC = min(lo, hi), hiC = max(lo, hi)
        if v.isNaN { return min(max(fallback, loC), hiC) }
        if v >= Double(hiC) { return hiC }
        if v <= Double(loC) { return loC }
        let c = clamp(v, min: max(Double(loC), -4.5e15), max: min(Double(hiC), 4.5e15),
                      fallback: Double(min(max(fallback, loC), hiC)))
        return min(max(Int(c), loC), hiC)
    }

    public static func int64(_ v: Double, min lo: Int64, max hi: Int64, fallback: Int64 = 0) -> Int64 {
        let loC = min(lo, hi), hiC = max(lo, hi)
        if v.isNaN { return min(max(fallback, loC), hiC) }
        if v >= Double(hiC) { return hiC }
        if v <= Double(loC) { return loC }
        let c = clamp(v, min: max(Double(loC), -4.5e15), max: min(Double(hiC), 4.5e15),
                      fallback: Double(min(max(fallback, loC), hiC)))
        return min(max(Int64(c), loC), hiC)
    }

    /// Loss/rate ratio clamped to [0, 1]; NaN reads as 0 loss.
    public static func ratio(_ v: Double) -> Double {
        clamp(v, min: 0, max: 1, fallback: 0)
    }

    /// Seconds clamped to [0, cap]; NaN/negative read as 0.
    public static func seconds(_ v: Double, cap: Double = 86_400) -> Double {
        clamp(v, min: 0, max: cap, fallback: 0)
    }
}
