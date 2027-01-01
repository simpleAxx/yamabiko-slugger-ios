// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Active 10-probe binary-search Path MTU discovery (`CapProbed`, bit 21),
/// matching `tsubasa/link/reach.go` (`v313.05`).
public final class PathReach {
    public static let reachRun: UInt32 = 0xFFFF_FFFF
    public static let reachRoom = 48
    public static let reachNear = 8
    public static let reachSure = 1220
    public static let reachMin = 508
    public static let reachAgainSec: Double = 30.0
    public static let reachMostSec: Double = 600.0
    public static let reachRestSec: Double = 1.0

    public struct ProbeSpecOut: Sendable {
        public let size: Int
        public let want: Bool
    }

    private struct SentProbe {
        let number: UInt64
        let size: Int
    }

    private struct PathState {
        var ceiling: Int = 0       // 0 = full baseMaxWire
        var under: Int = 0
        var over: Int = 0
        var probing: Bool = false
        var whole: Bool = false
        var sent: [SentProbe] = []
        var sentAt: ContinuousClock.Instant? = nil
        var nextProbeAt: ContinuousClock.Instant? = nil
        var backoffSec: Double = PathReach.reachAgainSec
    }

    private var paths: [PathState] = [PathState](repeating: PathState(), count: TsubasaCrypto.maxPaths)
    // Internal recursive lock (H15): callers historically held an
    // external reachLock, but not uniformly; make the type safe
    // on its own. Recursive because effectiveMaxWire -> ceiling.
    private let lock = NSRecursiveLock()

    public init() {}

    /// Current discovered wire ceiling for `path` (or `baseMaxWire` if unrestricted).
    public func ceiling(for path: UInt8, baseMaxWire: Int) -> Int {
        lock.lock()
        defer { lock.unlock() }
        let idx = Int(path)
        guard idx < paths.count, paths[idx].ceiling > 0 else { return baseMaxWire }
        return min(paths[idx].ceiling, baseMaxWire)
    }

    /// Minimum ceiling across all active paths that have discovered a restriction.
    public func effectiveMaxWire(activePaths: [UInt8], baseMaxWire: Int) -> Int {
        lock.lock()
        defer { lock.unlock() }
        var best = baseMaxWire
        for p in activePaths {
            let c = ceiling(for: p, baseMaxWire: baseMaxWire)
            if c < best { best = c }
        }
        return best
    }

    /// Triggers PMTU probing (or fallback ceiling drop when `!probed`) on `suspect` or `drops`.
    /// Returns `(newCeiling: Int?, probeSizes: [ProbeSpecOut])`.
    public func onLengthSignal(
        path: UInt8,
        suspect: Int,
        drops: Int,
        probed: Bool,
        baseMaxWire: Int,
        obfsOverhead: Int,
        now: ContinuousClock.Instant = .now
    ) -> (newCeiling: Int?, probes: [ProbeSpecOut]) {
        lock.lock()
        defer { lock.unlock() }
        let idx = Int(path)
        guard idx < paths.count else { return (nil, []) }

        if !probed {
            guard drops > 0 else { return (nil, []) }
            let fallback = max(Self.reachMin, min(Self.reachSure, drops + obfsOverhead - 1))
            if paths[idx].ceiling == 0 || fallback < paths[idx].ceiling {
                paths[idx].ceiling = fallback
                return (fallback, [])
            }
            return (nil, [])
        }

        guard suspect > 0 || drops > 0 else { return (nil, []) }
        if paths[idx].probing, let at = paths[idx].sentAt, durationSeconds(now - at) < 1.0 {
            return (nil, [])
        }
        let under = max(Self.reachMin, baseMaxWire / 2 + Self.reachRoom)
        let over = baseMaxWire
        paths[idx].under = under
        paths[idx].over = over
        paths[idx].ceiling = under
        paths[idx].probing = true
        paths[idx].whole = false
        paths[idx].sent.removeAll(keepingCapacity: true)
        paths[idx].sentAt = now
        return (under, buildTenProbes(under: under, over: over))
    }

    /// Records the exact wire packet numbers assigned when sending the probe burst on `path`.
    public func recordSentProbes(path: UInt8, sent: [(number: UInt64, size: Int)], now: ContinuousClock.Instant = .now) {
        lock.lock()
        defer { lock.unlock() }
        let idx = Int(path)
        guard idx < paths.count else { return }
        paths[idx].sent = sent.prefix(64).map {
            SentProbe(number: $0.number, size: min(max($0.size, 0), 65_535))
        }
        paths[idx].sentAt = now
    }

    /// Evaluates a `FieldReport` with 128-bit `Came` bitmap against pending PMTU probes on `path`.
    /// Returns `(updatedCeiling: Int?, nextProbes: [ProbeSpecOut])`.
    public func onReport(
        path: UInt8,
        highNumber: UInt64,
        came0: UInt64,
        came1: UInt64,
        baseMaxWire: Int,
        now: ContinuousClock.Instant = .now
    ) -> (updatedCeiling: Int?, nextProbes: [ProbeSpecOut]) {
        lock.lock()
        defer { lock.unlock() }
        let idx = Int(path)
        guard idx < paths.count, paths[idx].probing, !paths[idx].sent.isEmpty else {
            return (nil, [])
        }
        guard came0 != 0 || came1 != 0 else { return (nil, []) }

        // Wait until the report covers at least the last probe packet number.
        guard let lastProbe = paths[idx].sent.last, highNumber >= lastProbe.number else {
            return (nil, [])
        }

        var most = 0
        var over = paths[idx].over
        for p in paths[idx].sent {
            if FatesEstimator.cameBit(high: highNumber, target: p.number, came0: came0, came1: came1) {
                if p.size > most { most = p.size }
            }
        }
        for p in paths[idx].sent where p.size > most {
            if !FatesEstimator.cameBit(high: highNumber, target: p.number, came0: came0, came1: came1) {
                if p.size < over { over = p.size }
            }
        }

        paths[idx].sent.removeAll(keepingCapacity: true)

        // If nothing arrived (even `under` dropped) and we can shrink further, halve `under` down to 508.
        if most == 0 {
            if paths[idx].under > Self.reachMin {
                let nextUnder = max(paths[idx].under / 2, Self.reachMin)
                paths[idx].over = paths[idx].under
                paths[idx].under = nextUnder
                paths[idx].ceiling = nextUnder
                paths[idx].sentAt = now
                return (nextUnder, buildTenProbes(under: nextUnder, over: paths[idx].over))
            }
            paths[idx].probing = false
            paths[idx].ceiling = Self.reachMin
            scheduleReprobe(idx: idx, reachedFull: false, now: now)
            return (Self.reachMin, [])
        }

        // Confirmation burst result (`whole == true`)
        if paths[idx].whole {
            paths[idx].probing = false
            paths[idx].whole = false
            let finalCeiling = min(most, baseMaxWire)
            let reachedFull = finalCeiling >= baseMaxWire
            paths[idx].ceiling = reachedFull ? 0 : finalCeiling
            scheduleReprobe(idx: idx, reachedFull: reachedFull, now: now)
            return (finalCeiling, [])
        }

        // Full baseMaxWire passed -> done!
        if most >= baseMaxWire {
            paths[idx].probing = false
            paths[idx].ceiling = 0
            scheduleReprobe(idx: idx, reachedFull: true, now: now)
            return (baseMaxWire, [])
        }

        // Narrowed within `reachNear (8B)`: run one confirmation burst `[most, baseMaxWire]`.
        if over <= most + Self.reachNear {
            paths[idx].under = most
            paths[idx].over = baseMaxWire
            paths[idx].ceiling = most
            paths[idx].whole = true
            paths[idx].sentAt = now
            return (most, [
                ProbeSpecOut(size: most, want: false),
                ProbeSpecOut(size: baseMaxWire, want: true),
            ])
        }

        // Continue narrowing `[most, over]`.
        paths[idx].under = most
        paths[idx].over = over
        paths[idx].ceiling = most
        paths[idx].sentAt = now
        return (most, buildTenProbes(under: most, over: over))
    }

    /// Periodic re-probe check when a path's ceiling was previously reduced.
    public func dueReprobes(baseMaxWire: Int, now: ContinuousClock.Instant = .now) -> [(path: UInt8, probes: [ProbeSpecOut])] {
        lock.lock()
        defer { lock.unlock() }
        var out: [(UInt8, [ProbeSpecOut])] = []
        for idx in 0..<paths.count {
            guard !paths[idx].probing, paths[idx].ceiling > 0, let due = paths[idx].nextProbeAt, now >= due else {
                continue
            }
            let cur = paths[idx].ceiling
            paths[idx].nextProbeAt = nil
            paths[idx].under = cur
            paths[idx].over = baseMaxWire
            paths[idx].probing = true
            paths[idx].whole = false
            paths[idx].sentAt = now
            out.append((UInt8(idx), buildTenProbes(under: cur, over: baseMaxWire)))
        }
        return out
    }

    /// Soonest scheduled periodic re-probe (`dueReprobes`), or `nil`.
    public func nextReprobeDeadline() -> ContinuousClock.Instant? {
        lock.lock()
        defer { lock.unlock() }
        var best: ContinuousClock.Instant?
        for ps in paths where !ps.probing && ps.ceiling > 0 {
            if let at = ps.nextProbeAt, best == nil || at < best! {
                best = at
            }
        }
        return best
    }

    /// Copies discovered MTU ceilings from an earlier link across session hops and schedules immediate re-verification.
    public func inherit(from old: PathReach, now: ContinuousClock.Instant = .now) {
        lock.lock()
        defer { lock.unlock() }
        let oldCeilings: [Int] = {
            old.lock.lock()
            defer { old.lock.unlock() }
            return old.paths.map(\.ceiling)
        }()
        for idx in 0..<min(paths.count, oldCeilings.count) {
            let oldC = oldCeilings[idx]
            if oldC > 0 && !paths[idx].probing {
                paths[idx].ceiling = oldC
                paths[idx].under = oldC
                paths[idx].nextProbeAt = now
                paths[idx].backoffSec = Self.reachAgainSec
            }
        }
    }

    /// Builds the exact 10-probe burst `[under, shuffled(8 steps under..over), under]` with `want: true` on #10.
    public func buildTenProbes(under rawUnder: Int, over rawOver: Int) -> [ProbeSpecOut] {
        lock.lock()
        defer { lock.unlock() }
        let under = max(Self.reachMin, rawUnder)
        let over = max(under, rawOver)
        var mids: [Int] = []
        mids.reserveCapacity(8)
        let span = over - under
        for k in 0..<8 {
            mids.append(under + (span * (k + 1)) / 8)
        }
        mids.shuffle()
        var out: [ProbeSpecOut] = []
        out.reserveCapacity(10)
        out.append(ProbeSpecOut(size: under, want: false))
        for sz in mids {
            out.append(ProbeSpecOut(size: sz, want: false))
        }
        out.append(ProbeSpecOut(size: under, want: true))
        return out
    }

    private func scheduleReprobe(idx: Int, reachedFull: Bool, now: ContinuousClock.Instant) {
        if reachedFull {
            paths[idx].backoffSec = Self.reachAgainSec
            paths[idx].nextProbeAt = nil
            return
        }
        let wait = paths[idx].backoffSec
        paths[idx].nextProbeAt = now + streamDurationFromSeconds(wait)
        paths[idx].backoffSec = min(wait * 2.0, Self.reachMostSec)
    }
}
