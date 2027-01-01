import Foundation

/// App-side persisted diagnostic logs.
///
/// The tunnel extension keeps core logs only in an in-memory ring buffer
/// (120 lines) and the current signing has no App Group entitlement, so the
/// extension cannot reliably write a shared file. Instead the main app
/// fetches core-log snapshots over IPC while connected, merges them into a
/// history that survives disconnects and app restarts, and persists that
/// history (plus app-side error logs) under Application Support. Only an
/// explicit user clear removes history.
/// Per-category log recording switches + retention. Turning a category
/// off stops recording new lines only; existing history stays until the
/// user clears it or it ages past `retentionDays` (0 = keep forever,
/// still subject to the per-category line caps).
public struct LogSettings: Codable, Equatable, Sendable {
    public var systemEnabled: Bool
    public var connectionEnabled: Bool
    public var errorEnabled: Bool
    public var retentionDays: Int

    public static let retentionOptions = [1, 3, 7, 30, 0]

    public init(systemEnabled: Bool = true,
                connectionEnabled: Bool = true,
                errorEnabled: Bool = true,
                retentionDays: Int = 30) {
        self.systemEnabled = systemEnabled
        self.connectionEnabled = connectionEnabled
        self.errorEnabled = errorEnabled
        self.retentionDays = max(0, retentionDays)
    }

    private enum CodingKeys: String, CodingKey {
        case systemEnabled = "system_enabled"
        case connectionEnabled = "connection_enabled"
        case errorEnabled = "error_enabled"
        case retentionDays = "retention_days"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        systemEnabled = try c.decodeIfPresent(Bool.self, forKey: .systemEnabled) ?? true
        connectionEnabled = try c.decodeIfPresent(Bool.self, forKey: .connectionEnabled) ?? true
        errorEnabled = try c.decodeIfPresent(Bool.self, forKey: .errorEnabled) ?? true
        retentionDays = min(3650, max(0, try c.decodeIfPresent(Int.self, forKey: .retentionDays) ?? 30))
    }
}

public struct PersistedLogState: Codable, Equatable, Sendable {
    /// Merged core-log history across sessions, oldest first.
    public var coreLines: [String]
    /// App-side error-log history, oldest first.
    public var errorLines: [String]
    /// VPN network-connection log history (one line per flow, updated in
    /// place while the flow is active), oldest first. Recorded separately
    /// from the VPN system (core) log above so connection history survives
    /// disconnects instead of living only in the extension's flow tracker.
    public var connectionLines: [String]
    /// Extension log sequence number covered by the last merged snapshot.
    /// The extension increments it once per logged line, so a snapshot with
    /// sequence `S` ends at the `S`-th line of its session and
    /// `S - lastFetchedCoreSeq` lines are new since the previous fetch.
    public var lastFetchedCoreSeq: UInt64
    /// True after the tunnel session that produced `coreLines`' tail ended
    /// (manual or unexpected disconnect). The next snapshot then belongs to
    /// a new session even if its sequence number happens to be higher than
    /// `lastFetchedCoreSeq`, and is appended behind a separator line.
    public var coreSessionClosed: Bool
    /// Fetch time per `coreLines` entry (core lines themselves only carry
    /// HH:mm:ss), aligned by index; used for retention pruning. Archives
    /// written before this field existed decode as empty and are treated
    /// as freshly fetched rather than instantly pruned.
    public var coreLineTimestamps: [TimeInterval]

    public init(coreLines: [String] = [],
                errorLines: [String] = [],
                connectionLines: [String] = [],
                lastFetchedCoreSeq: UInt64 = 0,
                coreSessionClosed: Bool = false,
                coreLineTimestamps: [TimeInterval] = []) {
        self.coreLines = coreLines
        self.errorLines = errorLines
        self.connectionLines = connectionLines
        self.lastFetchedCoreSeq = lastFetchedCoreSeq
        self.coreSessionClosed = coreSessionClosed
        self.coreLineTimestamps = coreLineTimestamps
    }

    private enum CodingKeys: String, CodingKey {
        case coreLines, errorLines, connectionLines, lastFetchedCoreSeq, coreSessionClosed, coreLineTimestamps
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        coreLines = Array((try c.decodeIfPresent([String].self, forKey: .coreLines) ?? [])
            .suffix(2000).map { String($0.prefix(4096)) })
        errorLines = Array((try c.decodeIfPresent([String].self, forKey: .errorLines) ?? [])
            .suffix(1000).map { String($0.prefix(4096)) })
        connectionLines = Array((try c.decodeIfPresent([String].self, forKey: .connectionLines) ?? [])
            .suffix(1000).map { String($0.prefix(4096)) })
        lastFetchedCoreSeq = try c.decodeIfPresent(UInt64.self, forKey: .lastFetchedCoreSeq) ?? 0
        coreSessionClosed = try c.decodeIfPresent(Bool.self, forKey: .coreSessionClosed) ?? false
        coreLineTimestamps = Array((try c.decodeIfPresent([TimeInterval].self, forKey: .coreLineTimestamps) ?? [])
            .suffix(2000).map { $0.isFinite ? $0 : 0 })
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(coreLines, forKey: .coreLines)
        try c.encode(errorLines, forKey: .errorLines)
        try c.encode(connectionLines, forKey: .connectionLines)
        try c.encode(lastFetchedCoreSeq, forKey: .lastFetchedCoreSeq)
        try c.encode(coreSessionClosed, forKey: .coreSessionClosed)
        try c.encode(coreLineTimestamps, forKey: .coreLineTimestamps)
    }
}

/// Pure merge / trim logic for `PersistedLogState` (unit-tested; the app
/// layer only does IPC, timestamps and file IO through `LogHistoryStore`).
public enum LogHistory {
    public static let coreLineLimit = 1000
    public static let errorLineLimit = 250
    public static let connectionLineLimit = 500

    public static func capped<T>(_ lines: [T], limit: Int) -> [T] {
        guard limit > 0 else { return [] }
        guard lines.count > limit else { return lines }
        return Array(lines.suffix(limit))
    }

    /// Caps core lines and their aligned fetch timestamps together.
    /// Missing timestamps (pre-retention archives) are backfilled with
    /// `now` so old history is not pruned the moment retention turns on.
    static func cappedCore(lines: [String], timestamps: [TimeInterval],
                           limit: Int, now: Date) -> ([String], [TimeInterval]) {
        var ts = timestamps
        if ts.count < lines.count {
            ts = Array(repeating: now.timeIntervalSince1970, count: lines.count - ts.count) + ts
        } else if ts.count > lines.count {
            ts = Array(ts.suffix(lines.count))
        }
        return (capped(lines, limit: limit), capped(ts, limit: limit))
    }

    /// Marker inserted when the extension ring overflowed between fetches
    /// and some lines were overwritten before the app could fetch them.
    public static func gapMarker(missingCount: Int) -> String {
        "…（中间 \(missingCount) 行日志已超出扩展缓冲，未能抓取）…"
    }

    /// Merges one extension core-log snapshot into the persisted history.
    ///
    /// - Same session (`snapshotSeq > lastFetchedCoreSeq`, session not
    ///   closed): only the lines logged since the previous fetch are
    ///   appended; if more lines were produced than the ring still holds, a
    ///   gap marker records how many were lost.
    /// - New session (session closed, sequence went backwards, or history
    ///   exists but no sequence was ever recorded): the whole snapshot is
    ///   appended behind `separator` instead of replacing the history. The
    ///   separator is omitted when the history is empty (first run, or the
    ///   user just cleared it).
    /// - No new lines (`snapshotSeq == lastFetchedCoreSeq` in the same
    ///   session): history is returned unchanged, so re-fetching — including
    ///   right after a manual clear, which preserves the sequence — never
    ///   resurrects already-seen lines.
    ///
    /// A same-session candidate whose overlapping lines do not match the
    /// history tail is treated as a new session: that is what an extension
    /// restart while the app was away looks like when the new session has
    /// already logged past the old sequence number.
    public static func mergeCoreSnapshot(state: PersistedLogState,
                                         snapshotLines: [String],
                                         snapshotSeq: UInt64,
                                         separator: String,
                                         limit: Int = coreLineLimit,
                                         now: Date = Date()) -> PersistedLogState {
        let snapshotLines = snapshotLines.suffix(2000).map { String($0.prefix(4096)) }
        var next = state

        // Extension restarted and has not logged anything yet. Forget the
        // old sequence so the first real snapshot is taken as a new
        // session; do not emit a separator for an empty session.
        if snapshotSeq == 0 {
            next.lastFetchedCoreSeq = 0
            next.coreSessionClosed = true
            (next.coreLines, next.coreLineTimestamps) = cappedCore(
                lines: next.coreLines, timestamps: next.coreLineTimestamps, limit: limit, now: now)
            return next
        }

        let history = state.coreLines
        let isNewSession: Bool
        if state.coreSessionClosed || snapshotSeq < state.lastFetchedCoreSeq {
            isNewSession = true
        } else if snapshotSeq == state.lastFetchedCoreSeq {
            // Nothing new in this session.
            (next.coreLines, next.coreLineTimestamps) = cappedCore(
                lines: history, timestamps: state.coreLineTimestamps, limit: limit, now: now)
            return next
        } else if state.lastFetchedCoreSeq == 0 {
            // No sequence baseline: with existing history this snapshot
            // cannot be proven to continue it, so keep both behind a
            // separator; with empty history it is simply the first fetch.
            isNewSession = !history.isEmpty
        } else {
            isNewSession = !overlapMatches(history: history,
                                           snapshotLines: snapshotLines,
                                           newLineCount: snapshotSeq - state.lastFetchedCoreSeq)
        }

        var lines = history
        let beforeCount = lines.count
        if isNewSession {
            if !lines.isEmpty {
                lines.append(separator)
            }
            lines.append(contentsOf: snapshotLines)
        } else {
            let newCount = snapshotSeq - state.lastFetchedCoreSeq
            if newCount > UInt64(snapshotLines.count) {
                let missing = newCount - UInt64(snapshotLines.count)
                lines.append(gapMarker(missingCount: missing > UInt64(Int.max) ? Int.max : Int(missing)))
                lines.append(contentsOf: snapshotLines)
            } else {
                lines.append(contentsOf: snapshotLines.suffix(Int(newCount)))
            }
        }
        let appended = lines.count - beforeCount
        let stamps = state.coreLineTimestamps
            + Array(repeating: now.timeIntervalSince1970, count: appended)
        (next.coreLines, next.coreLineTimestamps) = cappedCore(
            lines: lines, timestamps: stamps, limit: limit, now: now)
        next.lastFetchedCoreSeq = snapshotSeq
        next.coreSessionClosed = false
        return next
    }

    /// Whether the part of the snapshot that should already be in history
    /// (everything except the `newLineCount` newest lines) agrees with the
    /// history tail. Empty history (user cleared mid-session) and a fully
    /// overflowed ring have no overlap to check and pass.
    private static func overlapMatches(history: [String],
                                       snapshotLines: [String],
                                       newLineCount: UInt64) -> Bool {
        guard !history.isEmpty, newLineCount < UInt64(snapshotLines.count) else {
            return true
        }
        let overlap = Array(snapshotLines.dropLast(Int(newLineCount)))
        let comparable = min(overlap.count, history.count)
        guard comparable > 0 else { return true }
        return Array(history.suffix(comparable)) == Array(overlap.suffix(comparable))
    }

    /// Appends one app-side line to the core (system) history, e.g. a
    /// disconnect-reason record written after the extension has exited
    /// and its ring can no longer be fetched. Timestamp is aligned for
    /// retention pruning like fetched core lines.
    public static func appendingCoreLine(_ line: String,
                                         to state: PersistedLogState,
                                         limit: Int = coreLineLimit,
                                         now: Date = Date()) -> PersistedLogState {
        var next = state
        let lines = state.coreLines + [line]
        let stamps = state.coreLineTimestamps + [now.timeIntervalSince1970]
        (next.coreLines, next.coreLineTimestamps) = cappedCore(
            lines: lines, timestamps: stamps, limit: limit, now: now)
        return next
    }

    /// Appends one formatted error line, trimming to the error cap.
    public static func appendingError(_ line: String,
                                      to state: PersistedLogState,
                                      limit: Int = errorLineLimit) -> PersistedLogState {
        var next = state
        next.errorLines = capped(state.errorLines + [line], limit: limit)
        return next
    }

    /// Merges one flow-tracker snapshot into the connection-log history.
    /// Each entry carries a stable `key` (flow id + open time, unique
    /// across extension sessions) embedded in its line as `[key]`; a flow
    /// seen again (bytes grew, then closed) updates its existing line in
    /// place instead of appending duplicates on every poll, and genuinely
    /// new flows append in snapshot order reversed to oldest-first.
    public static func mergeConnectionSnapshot(state: PersistedLogState,
                                               entries: [(key: String, line: String)],
                                               limit: Int = connectionLineLimit) -> PersistedLogState {
        var next = state
        var lines = state.connectionLines
        var indexByKey: [String: Int] = [:]
        for (i, line) in lines.enumerated() {
            if let key = connectionKey(of: line) { indexByKey[key] = i }
        }
        for entry in entries.reversed() {
            if let i = indexByKey[entry.key] {
                lines[i] = entry.line
            } else {
                indexByKey[entry.key] = lines.count
                lines.append(entry.line)
            }
        }
        next.connectionLines = capped(lines, limit: limit)
        return next
    }

    /// Extracts the `[key]` prefix a connection-log line was stored with.
    public static func connectionKey(of line: String) -> String? {
        guard line.hasPrefix("["), let end = line.firstIndex(of: "]") else { return nil }
        let key = String(line[line.index(after: line.startIndex)..<end])
        return key.isEmpty ? nil : key
    }

    /// Manual clear of connection history; system/error history untouched.
    public static func clearedConnections(_ state: PersistedLogState) -> PersistedLogState {
        var next = state
        next.connectionLines = []
        return next
    }

    /// Manual clear of core history. The fetched sequence and session flag
    /// are preserved so the next fetch appends only genuinely new lines
    /// instead of re-adding the whole extension ring.
    public static func clearedCore(_ state: PersistedLogState) -> PersistedLogState {
        var next = state
        next.coreLines = []
        next.coreLineTimestamps = []
        return next
    }

    /// Manual clear of error history; core history is untouched.
    public static func clearedErrors(_ state: PersistedLogState) -> PersistedLogState {
        var next = state
        next.errorLines = []
        return next
    }
}

extension LogHistory {
    /// Clears all three categories; sequence/session state is preserved
    /// so already-seen core lines do not resurrect on the next fetch.
    public static func clearedAll(_ state: PersistedLogState) -> PersistedLogState {
        clearedErrors(clearedConnections(clearedCore(state)))
    }

    /// Deletes one line (by exact content, first match) from a category.
    public static func deleting(line: String, from state: PersistedLogState,
                                category: LogCategory) -> PersistedLogState {
        var next = state
        switch category {
        case .system:
            if let i = next.coreLines.firstIndex(of: line) {
                next.coreLines.remove(at: i)
                if i < next.coreLineTimestamps.count { next.coreLineTimestamps.remove(at: i) }
            }
        case .connection:
            if let i = next.connectionLines.firstIndex(of: line) { next.connectionLines.remove(at: i) }
        case .error:
            if let i = next.errorLines.firstIndex(of: line) { next.errorLines.remove(at: i) }
        }
        return next
    }

    /// Drops lines older than the retention window. Lines whose embedded
    /// timestamp cannot be parsed are kept (never delete on doubt).
    public static func pruned(_ state: PersistedLogState, settings: LogSettings,
                              now: Date = Date()) -> PersistedLogState {
        guard settings.retentionDays > 0 else { return state }
        let cutoff = now.addingTimeInterval(-Double(settings.retentionDays) * 86_400)
        var next = state
        // Core: aligned fetch timestamps; missing ones count as fresh.
        let (lines, stamps) = cappedCore(lines: state.coreLines,
                                         timestamps: state.coreLineTimestamps,
                                         limit: coreLineLimit, now: now)
        var keptLines: [String] = []
        var keptStamps: [TimeInterval] = []
        for (line, ts) in zip(lines, stamps) where ts >= cutoff.timeIntervalSince1970 {
            keptLines.append(line); keptStamps.append(ts)
        }
        next.coreLines = keptLines
        next.coreLineTimestamps = keptStamps
        next.errorLines = state.errorLines.filter {
            (embeddedDate(of: $0) ?? now) >= cutoff
        }
        next.connectionLines = state.connectionLines.filter {
            (embeddedDate(of: $0) ?? now) >= cutoff
        }
        return next
    }

    /// Parses the first `[yyyy-MM-dd HH:mm:ss]` or `[ISO8601]` stamp in a
    /// line (error lines use ISO8601, connection lines the plain format
    /// after their `[key]` prefix).
    static func embeddedDate(of line: String) -> Date? {
        var rest = Substring(line)
        while let open = rest.firstIndex(of: "["),
              let close = rest[open...].firstIndex(of: "]") {
            let inner = String(rest[rest.index(after: open)..<close])
            if let d = plainFormatter.date(from: inner) { return d }
            if let d = ISO8601DateFormatter().date(from: inner) { return d }
            rest = rest[rest.index(after: close)...]
        }
        return nil
    }

    private static let plainFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        f.locale = Locale(identifier: "en_US_POSIX")
        return f
    }()
}

public enum LogCategory: String, CaseIterable, Sendable {
    case system, connection, error
    public var title: String {
        switch self {
        case .system: return "VPN 系统日志"
        case .connection: return "网络连接日志"
        case .error: return "错误日志"
        }
    }
}

/// JSON file persistence for `PersistedLogState` (atomic writes; a missing
/// or corrupt file loads as empty history rather than failing launch).
public final class LogHistoryStore: @unchecked Sendable {
    public let fileURL: URL
    private let lock = NSLock()

    public init(fileURL: URL) {
        self.fileURL = fileURL
    }

    public func load() -> PersistedLogState {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: fileURL),
              let state = try? JSONDecoder().decode(PersistedLogState.self, from: data) else {
            return PersistedLogState()
        }
        var capped = state
        (capped.coreLines, capped.coreLineTimestamps) = LogHistory.cappedCore(
            lines: state.coreLines, timestamps: state.coreLineTimestamps,
            limit: LogHistory.coreLineLimit, now: Date())
        capped.errorLines = LogHistory.capped(state.errorLines, limit: LogHistory.errorLineLimit)
        capped.connectionLines = LogHistory.capped(state.connectionLines, limit: LogHistory.connectionLineLimit)
        return capped
    }

    @discardableResult
    public func save(_ state: PersistedLogState) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? JSONEncoder().encode(state) else { return false }
        do {
            try FileManager.default.createDirectory(
                at: fileURL.deletingLastPathComponent(),
                withIntermediateDirectories: true)
            try data.write(to: fileURL, options: [.atomic])
            return true
        } catch {
            return false
        }
    }
}
