// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

/// Bounded, lock-protected diagnostic breadcrumbs for the iOS TUN → Mesh decision path.
///
/// Unlike `RingLogger`, these events are not displaced by chatty tunnel/Tailscale logs.
/// They are fetched on demand by diagnostic upload through the `route-trace` IPC command.
public final class TunnelTraceLog: @unchecked Sendable {
    public static let shared = TunnelTraceLog()
    private static let maxEvents = 64

    private struct State {
        var counters: [String: Int] = [:]
        var events: [String] = []
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())

    private init() {}

    public func record(_ category: String, _ detail: String) {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm:ss.SSS"
        let line = "\(f.string(from: Date())) [\(category)] \(detail)"
        lock.withLock { st in
            st.counters[category, default: 0] += 1
            st.events.append(line)
            if st.events.count > Self.maxEvents {
                st.events.removeFirst(st.events.count - Self.maxEvents)
            }
        }
    }

    public func snapshot() -> [String] {
        lock.withLock { st in
            let counts = st.counters.keys.sorted().map { "\($0)=\(st.counters[$0]!)" }.joined(separator: " ")
            return ["counters: \(counts.isEmpty ? "none" : counts)"] + st.events
        }
    }

    /// Only intended for deterministic tests/rebuilds of an in-process fixture.
    public func resetForTesting() {
        lock.withLock { $0 = State() }
    }
}
