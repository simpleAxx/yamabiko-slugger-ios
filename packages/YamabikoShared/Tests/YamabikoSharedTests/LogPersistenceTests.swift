import XCTest
@testable import YamabikoShared

final class LogPersistenceTests: XCTestCase {

    private let separator = "—— 新会话 2026-12-31 12:00:00 ——"

    private func merge(_ state: PersistedLogState,
                       lines: [String],
                       seq: UInt64,
                       limit: Int = LogHistory.coreLineLimit) -> PersistedLogState {
        LogHistory.mergeCoreSnapshot(state: state,
                                     snapshotLines: lines,
                                     snapshotSeq: seq,
                                     separator: separator,
                                     limit: limit)
    }

    // MARK: - First fetch / same session

    func testFirstFetchAppendsWithoutSeparator() {
        let next = merge(PersistedLogState(), lines: ["a", "b"], seq: 2)
        XCTAssertEqual(next.coreLines, ["a", "b"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 2)
        XCTAssertFalse(next.coreSessionClosed)
    }

    func testSameSessionAppendsOnlyNewLines() {
        let state = PersistedLogState(coreLines: ["a", "b"], lastFetchedCoreSeq: 2)
        let next = merge(state, lines: ["a", "b", "c", "d"], seq: 4)
        XCTAssertEqual(next.coreLines, ["a", "b", "c", "d"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 4)
    }

    func testRefetchSameSeqIsNoOp() {
        let state = PersistedLogState(coreLines: ["a", "b"], lastFetchedCoreSeq: 2)
        let next = merge(state, lines: ["a", "b"], seq: 2)
        XCTAssertEqual(next.coreLines, ["a", "b"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 2)
    }

    func testRingOverflowInsertsGapMarker() {
        // 10 lines logged since last fetch, ring only still holds 3.
        let state = PersistedLogState(coreLines: ["a"], lastFetchedCoreSeq: 1)
        let next = merge(state, lines: ["x", "y", "z"], seq: 11)
        XCTAssertEqual(next.coreLines,
                       ["a", LogHistory.gapMarker(missingCount: 7), "x", "y", "z"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 11)
    }

    // MARK: - New session

    func testClosedSessionAppendsBehindSeparator() {
        let state = PersistedLogState(coreLines: ["old1", "old2"],
                                      lastFetchedCoreSeq: 50,
                                      coreSessionClosed: true)
        // Even a higher sequence is a new session once the old one closed.
        let next = merge(state, lines: ["new1"], seq: 80)
        XCTAssertEqual(next.coreLines, ["old1", "old2", separator, "new1"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 80)
        XCTAssertFalse(next.coreSessionClosed)
    }

    func testSequenceGoingBackwardsIsNewSession() {
        let state = PersistedLogState(coreLines: ["old1"], lastFetchedCoreSeq: 50)
        let next = merge(state, lines: ["new1", "new2"], seq: 2)
        XCTAssertEqual(next.coreLines, ["old1", separator, "new1", "new2"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 2)
    }

    func testOverlapMismatchIsNewSession() {
        // Extension restarted while the app was away and already logged
        // past the old sequence; overlapping lines do not match history.
        let state = PersistedLogState(coreLines: ["old1", "old2"], lastFetchedCoreSeq: 2)
        let next = merge(state, lines: ["n1", "n2", "n3"], seq: 3)
        XCTAssertEqual(next.coreLines, ["old1", "old2", separator, "n1", "n2", "n3"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 3)
    }

    func testHistoryWithoutSequenceBaselineGetsSeparator() {
        let state = PersistedLogState(coreLines: ["old1"], lastFetchedCoreSeq: 0)
        let next = merge(state, lines: ["new1"], seq: 1)
        XCTAssertEqual(next.coreLines, ["old1", separator, "new1"])
    }

    func testEmptyNewSessionEmitsNoSeparatorAndResetsSeq() {
        let state = PersistedLogState(coreLines: ["old1"], lastFetchedCoreSeq: 50)
        let next = merge(state, lines: [], seq: 0)
        XCTAssertEqual(next.coreLines, ["old1"])
        XCTAssertEqual(next.lastFetchedCoreSeq, 0)
        XCTAssertTrue(next.coreSessionClosed)
        // First real lines of that session then land behind a separator.
        let after = merge(next, lines: ["new1"], seq: 1)
        XCTAssertEqual(after.coreLines, ["old1", separator, "new1"])
    }

    func testSeparatorOmittedWhenHistoryEmpty() {
        let state = PersistedLogState(coreLines: [],
                                      lastFetchedCoreSeq: 50,
                                      coreSessionClosed: true)
        let next = merge(state, lines: ["new1"], seq: 1)
        XCTAssertEqual(next.coreLines, ["new1"])
    }

    // MARK: - Caps

    func testCoreHistoryCappedAtLimit() {
        let history = (0..<LogHistory.coreLineLimit).map { "line-\($0)" }
        let state = PersistedLogState(coreLines: history,
                                      lastFetchedCoreSeq: UInt64(history.count))
        let snapshot = Array(history.suffix(2)) + ["fresh"]
        let next = merge(state, lines: snapshot, seq: UInt64(history.count) + 1)
        XCTAssertEqual(next.coreLines.count, LogHistory.coreLineLimit)
        XCTAssertEqual(next.coreLines.first, "line-1")
        XCTAssertEqual(next.coreLines.last, "fresh")
    }

    func testErrorAppendCappedAtLimit() {
        var state = PersistedLogState()
        for i in 0..<(LogHistory.errorLineLimit + 5) {
            state = LogHistory.appendingError("err-\(i)", to: state)
        }
        XCTAssertEqual(state.errorLines.count, LogHistory.errorLineLimit)
        XCTAssertEqual(state.errorLines.first, "err-5")
        XCTAssertEqual(state.errorLines.last, "err-\(LogHistory.errorLineLimit + 4)")
    }

    // MARK: - Manual clear

    func testClearCorePreservesSeqSoRefetchDoesNotResurrect() {
        let state = PersistedLogState(coreLines: ["a", "b"],
                                      errorLines: ["e"],
                                      lastFetchedCoreSeq: 2)
        let cleared = LogHistory.clearedCore(state)
        XCTAssertEqual(cleared.coreLines, [])
        XCTAssertEqual(cleared.errorLines, ["e"])
        XCTAssertEqual(cleared.lastFetchedCoreSeq, 2)
        // Re-fetching the same snapshot adds nothing back…
        XCTAssertEqual(merge(cleared, lines: ["a", "b"], seq: 2).coreLines, [])
        // …and only genuinely new lines appear afterwards.
        XCTAssertEqual(merge(cleared, lines: ["a", "b", "c"], seq: 3).coreLines, ["c"])
    }

    func testClearErrorsLeavesCoreUntouched() {
        let state = PersistedLogState(coreLines: ["a"],
                                      errorLines: ["e1", "e2"],
                                      lastFetchedCoreSeq: 1)
        let cleared = LogHistory.clearedErrors(state)
        XCTAssertEqual(cleared.errorLines, [])
        XCTAssertEqual(cleared.coreLines, ["a"])
        XCTAssertEqual(cleared.lastFetchedCoreSeq, 1)
    }

    // MARK: - Store round-trip

    func testStoreRoundTripAndMissingFile() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("log-persistence-tests-\(UUID().uuidString)", isDirectory: true)
        let url = dir.appendingPathComponent("persisted-logs.json")
        let store = LogHistoryStore(fileURL: url)

        XCTAssertEqual(store.load(), PersistedLogState())

        let state = PersistedLogState(coreLines: ["a", separator, "b"],
                                      errorLines: ["e"],
                                      lastFetchedCoreSeq: 42,
                                      coreSessionClosed: true)
        XCTAssertTrue(store.save(state))
        XCTAssertEqual(store.load(), state)

        // Corrupt content loads as empty history instead of failing.
        try Data("not json".utf8).write(to: url)
        XCTAssertEqual(store.load(), PersistedLogState())
        try? FileManager.default.removeItem(at: dir)
    }

    func testStoreLoadCapsOversizedHistory() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("log-persistence-tests-\(UUID().uuidString)", isDirectory: true)
        let url = dir.appendingPathComponent("persisted-logs.json")
        let store = LogHistoryStore(fileURL: url)
        let oversized = PersistedLogState(
            coreLines: (0..<(LogHistory.coreLineLimit + 10)).map { "c-\($0)" },
            errorLines: (0..<(LogHistory.errorLineLimit + 10)).map { "e-\($0)" })
        XCTAssertTrue(store.save(oversized))
        let loaded = store.load()
        XCTAssertEqual(loaded.coreLines.count, LogHistory.coreLineLimit)
        XCTAssertEqual(loaded.coreLines.first, "c-10")
        XCTAssertEqual(loaded.errorLines.count, LogHistory.errorLineLimit)
        XCTAssertEqual(loaded.errorLines.first, "e-10")
        try? FileManager.default.removeItem(at: dir)
    }
}
