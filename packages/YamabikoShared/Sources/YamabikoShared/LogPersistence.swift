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

    public init(coreLines: [String] = [],
                errorLines: [String] = [],
                connectionLines: [String] = [],
                lastFetchedCoreSeq: UInt64 = 0,
                coreSessionClosed: Bool = false) {
        self.coreLines = coreLines
        self.errorLines = errorLines
        self.connectionLines = connectionLines
        self.lastFetchedCoreSeq = lastFetchedCoreSeq
        self.coreSessionClosed = coreSessionClosed
    }

    private enum CodingKeys: String, CodingKey {
        case coreLines, errorLines, connectionLines, lastFetchedCoreSeq, coreSessionClosed
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        coreLines = try c.decodeIfPresent([String].self, forKey: .coreLines) ?? []
        errorLines = try c.decodeIfPresent([String].self, forKey: .errorLines) ?? []
        connectionLines = try c.decodeIfPresent([String].self, forKey: .connectionLines) ?? []
        lastFetchedCoreSeq = try c.decodeIfPresent(UInt64.self, forKey: .lastFetchedCoreSeq) ?? 0
        coreSessionClosed = try c.decodeIfPresent(Bool.self, forKey: .coreSessionClosed) ?? false
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(coreLines, forKey: .coreLines)
        try c.encode(errorLines, forKey: .errorLines)
        try c.encode(connectionLines, forKey: .connectionLines)
        try c.encode(lastFetchedCoreSeq, forKey: .lastFetchedCoreSeq)
        try c.encode(coreSessionClosed, forKey: .coreSessionClosed)
    }
}

/// Pure merge / trim logic for `PersistedLogState` (unit-tested; the app
/// layer only does IPC, timestamps and file IO through `LogHistoryStore`).
public enum LogHistory {
    public static let coreLineLimit = 1000
    public static let errorLineLimit = 250
    public static let connectionLineLimit = 500

    public static func capped(_ lines: [String], limit: Int) -> [String] {
        guard limit > 0 else { return [] }
        guard lines.count > limit else { return lines }
        return Array(lines.suffix(limit))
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
                                         limit: Int = coreLineLimit) -> PersistedLogState {
        var next = state

        // Extension restarted and has not logged anything yet. Forget the
        // old sequence so the first real snapshot is taken as a new
        // session; do not emit a separator for an empty session.
        if snapshotSeq == 0 {
            next.lastFetchedCoreSeq = 0
            next.coreSessionClosed = true
            next.coreLines = capped(next.coreLines, limit: limit)
            return next
        }

        let history = state.coreLines
        let isNewSession: Bool
        if state.coreSessionClosed || snapshotSeq < state.lastFetchedCoreSeq {
            isNewSession = true
        } else if snapshotSeq == state.lastFetchedCoreSeq {
            // Nothing new in this session.
            next.coreLines = capped(history, limit: limit)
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

        if isNewSession {
            var lines = history
            if !lines.isEmpty {
                lines.append(separator)
            }
            lines.append(contentsOf: snapshotLines)
            next.coreLines = capped(lines, limit: limit)
        } else {
            let newCount = snapshotSeq - state.lastFetchedCoreSeq
            var lines = history
            if newCount > UInt64(snapshotLines.count) {
                lines.append(gapMarker(missingCount: Int(newCount) - snapshotLines.count))
                lines.append(contentsOf: snapshotLines)
            } else {
                lines.append(contentsOf: snapshotLines.suffix(Int(newCount)))
            }
            next.coreLines = capped(lines, limit: limit)
        }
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
        return next
    }

    /// Manual clear of error history; core history is untouched.
    public static func clearedErrors(_ state: PersistedLogState) -> PersistedLogState {
        var next = state
        next.errorLines = []
        return next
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
        capped.coreLines = LogHistory.capped(state.coreLines, limit: LogHistory.coreLineLimit)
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
