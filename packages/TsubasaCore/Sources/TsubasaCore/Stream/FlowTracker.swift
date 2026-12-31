// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os

public struct FlowRecord: Codable, Equatable, Identifiable, Sendable {
    public let id: UInt64
    public let addr: String
    public var host: String
    public var action: String      // "proxy" | "mitm" | "rewrite" | "direct"
    public var ruleTag: String
    public var bytesUp: UInt64
    public var bytesDown: UInt64
    public let openedAt: Double
    public var closedAt: Double?
    public var closeReason: String = ""

    public var isActive: Bool { closedAt == nil }

    public init(
        id: UInt64,
        addr: String,
        host: String = "",
        action: String = "proxy",
        ruleTag: String = "",
        bytesUp: UInt64 = 0,
        bytesDown: UInt64 = 0,
        openedAt: Double = Date().timeIntervalSince1970,
        closedAt: Double? = nil
    ) {
        self.id = id
        self.addr = addr
        self.host = host
        self.action = action
        self.ruleTag = ruleTag
        self.bytesUp = bytesUp
        self.bytesDown = bytesDown
        self.openedAt = openedAt
        self.closedAt = closedAt
    }
}

public struct FlowsSnapshot: Codable, Equatable, Sendable {
    public let flows: [FlowRecord]
    public let activeCount: Int

    public init(flows: [FlowRecord], activeCount: Int) {
        self.flows = flows
        self.activeCount = activeCount
    }
}

/// Bounded in-memory tracker for active and recently closed TCP flows.
public final class FlowTracker: @unchecked Sendable {
    public static let shared = FlowTracker()

    private struct State {
        var nextID: UInt64 = 1
        var active: [UInt64: FlowRecord] = [:]
        var recentClosed: [FlowRecord] = []
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let maxRecent = 80

    public init() {}

    public func reset() {
        lock.withLock { $0 = State() }
    }

    public func open(addr: String, host: String = "", action: String = "proxy") -> UInt64 {
        lock.withLock { st in
            let id = st.nextID
            st.nextID &+= 1
            st.active[id] = FlowRecord(id: id, addr: addr, host: host, action: action)
            return id
        }
    }

    public func updateMeta(id: UInt64, host: String? = nil, action: String? = nil, ruleTag: String? = nil) {
        lock.withLock { st in
            guard var rec = st.active[id] else { return }
            if let host, !host.isEmpty { rec.host = host }
            if let action, !action.isEmpty { rec.action = action }
            if let ruleTag, !ruleTag.isEmpty { rec.ruleTag = ruleTag }
            st.active[id] = rec
        }
    }

    public func addBytes(id: UInt64, up: UInt64 = 0, down: UInt64 = 0) {
        guard up > 0 || down > 0 else { return }
        lock.withLock { st in
            guard var rec = st.active[id] else { return }
            rec.bytesUp &+= up
            rec.bytesDown &+= down
            st.active[id] = rec
        }
    }

    public func close(id: UInt64, reason: String = "") {
        lock.withLock { st in
            guard var rec = st.active.removeValue(forKey: id) else { return }
            rec.closedAt = Date().timeIntervalSince1970
            rec.closeReason = reason
            st.recentClosed.append(rec)
            if st.recentClosed.count > maxRecent {
                st.recentClosed.removeFirst(st.recentClosed.count - maxRecent)
            }
        }
    }

    public func snapshot() -> FlowsSnapshot {
        lock.withLock { st in
            let activeList = st.active.values.sorted { $0.openedAt > $1.openedAt }
            let closedList = st.recentClosed.reversed()
            var combined: [FlowRecord] = []
            combined.reserveCapacity(activeList.count + min(40, st.recentClosed.count))
            combined.append(contentsOf: activeList)
            combined.append(contentsOf: closedList.prefix(40))
            return FlowsSnapshot(flows: combined, activeCount: activeList.count)
        }
    }
}
