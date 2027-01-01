// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Restricted deadline alarm, after official Go `link/round.go`: every
/// subsystem that waits for something that does not happen (a declaration
/// not named, a question not answered, a generation not filling, a tail
/// not flushed) names the time it next has work, and the soonest of those
/// times is when the session next needs a round. Official Go sleeps until
/// that alarm alone; here the alarm only *pulls in* the existing 8ms fast
/// tick — the wake delay is clamped to `[floor, cap]`, so periodic work
/// (failover, FEC adapt, idle disarm) still runs at least every cap and a
/// deadline already past cannot spin faster than the floor (official
/// `Round` likewise floors a past-due alarm at now+1ms).
enum DeadlineAlarm {
    /// Soonest non-nil candidate, or `nil` when nothing is pending.
    static func earliest(_ candidates: [ContinuousClock.Instant?]) -> ContinuousClock.Instant? {
        var best: ContinuousClock.Instant?
        for c in candidates {
            guard let c else { continue }
            if best == nil || c < best! { best = c }
        }
        return best
    }

    /// Milliseconds until the next fast-tick wake: the deadline when it
    /// falls inside the cap, otherwise the cap itself (the retained tick).
    /// A past/absent deadline never wakes sooner than `floorMs` and an
    /// absent deadline is exactly the cap, preserving today's cadence.
    static func wakeDelayMs(
        now: ContinuousClock.Instant,
        deadline: ContinuousClock.Instant?,
        capMs: Int = 8,
        floorMs: Int = 1
    ) -> Int {
        guard let deadline else { return capMs }
        let ms = durationSeconds(deadline - now) * 1000.0
        if !ms.isFinite { return capMs }
        if ms <= Double(floorMs) { return floorMs }
        if ms >= Double(capMs) { return capMs }
        return Int(ms.rounded(.up))
    }
}

extension TsubasaLink {
    /// Soonest time this link next has timed work for the fast tick
    /// (`flush` / `nackScan` / `pathProbes` / `reachProbes` / `tell`), or
    /// `nil` when nothing is pending. Aggregation only: each subsystem
    /// mirrors its own emission gates, so waking at the returned time
    /// always finds work (or work that an arriving packet already did).
    /// While PQ is pending nothing goes yet (official `Round` returns
    /// nil; the keys arriving is the event), so this returns `nil` and
    /// the caller's tick cap governs.
    public func nextDeadline(now: ContinuousClock.Instant = .now) -> ContinuousClock.Instant? {
        guard !isPQPending else { return nil }
        var candidates: [ContinuousClock.Instant?] = []

        // Declarations / owed reports (tell).
        candidates.append(ctl.nextTellDeadline(now: now))

        // Path questions, overdue reports, standby probes (pathProbes).
        candidates.append(pathSet.nextProbeDeadline(
            timed: isTimed,
            retell1Ns: retellNanos(tries: 1),
            estimators: estimators,
            inboundLosses: inboundLossSnapshot(),
            now: now
        ))

        // PMTU probe bursts queued now, plus scheduled re-probes.
        candidates.append(reachLock.withLock { rs -> ContinuousClock.Instant? in
            if !rs.pendingProbes.isEmpty { return now }
            guard session.hasCapability(TsubasaCrypto.capProbed) else { return nil }
            return rs.reach.nextReprobeDeadline()
        })

        if isAlongFEC {
            // CapAlong tail flush / delayed burst / HARQ ask cadence.
            candidates.append(alongLock.withLock { $0?.nextDeadline(now: now, slowestRTTSeconds: slowestRTT()) })
        } else {
            // Generation FEC: an open generation is flushable at once
            // (flush closes it unconditionally), so it is due now; the
            // wake floor keeps this from spinning before the tick runs.
            let fecOn = paramsLock.withLock { $0.fecOn }
            if fecOn {
                candidates.append(sendLock.withLock { st -> ContinuousClock.Instant? in
                    guard let enc = st.enc, enc.pending > 0 else { return nil }
                    return now
                })
            }
            candidates.append(nextNackDeadline(now: now))
        }

        return DeadlineAlarm.earliest(candidates)
    }

    /// Soonest generation-HARQ ask time, mirroring `nackScan`'s gates:
    /// settle ageing for the newest generations, the 20ms copy gap after
    /// a first ask, and the re-ask wait after later asks. Generations
    /// that exhausted their tries contribute nothing.
    private func nextNackDeadline(now: ContinuousClock.Instant) -> ContinuousClock.Instant? {
        let (harqOn, settleSec, tries) = sendLock.withLock {
            ($0.harqOn, durationSeconds($0.harq.settle), $0.harq.tries)
        }
        guard harqOn, counterLock.withLock({ $0.peerHARQ }) else { return nil }
        let waitSec = max(durationSeconds(Self.harqMinWait), 2.0 * slowestRTT())
        return decodeLock.withLock { dst -> ContinuousClock.Instant? in
            guard let dec = dst.dec else { return nil }
            let short = dec.shortfalls(max: Self.nackScanMax)
            let (newest, _) = dec.newestGen()
            var best: ContinuousClock.Instant?
            func consider(_ at: ContinuousClock.Instant) {
                if best == nil || at < best! { best = at }
            }
            for s in short {
                if (newest &- s.gen) < 2 && (s.unseen || s.idle < settleSec) {
                    // Becomes askable once it has been idle for the settle
                    // time; an unseen generation has no clock of its own
                    // (a newer arrival is the event), so only seen ones
                    // name a time.
                    if !s.unseen {
                        consider(now + streamDurationFromSeconds(settleSec - s.idle))
                    }
                    continue
                }
                guard let st = dst.nacks[s.gen] else {
                    consider(now)
                    continue
                }
                if st.tryNum >= tries { continue }
                if st.sent == 1 {
                    consider(st.last + Self.harqCopyGap)
                } else if st.sent >= 2 {
                    consider(st.last + streamDurationFromSeconds(waitSec))
                } else {
                    consider(now)
                }
            }
            return best
        }
    }
}
