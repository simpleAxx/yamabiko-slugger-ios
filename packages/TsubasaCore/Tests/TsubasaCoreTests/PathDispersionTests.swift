import XCTest
@testable import TsubasaCore

final class PathDispersionTests: XCTestCase {
    private let range: (lo: UInt16, hi: UInt16) = (15000, 15999)

    func testTwoPathsAnchorOnBasePort() {
        // 2 paths = one hop path + base-port anchor: independent failure
        // domains if the hop range is filtered (jp-aliyun blackhole).
        let p = UDPMultiPath.dispersedPort(
            pathIndex: 1, pathCount: 2, basePort: 16100,
            hopRange: range, existingPorts: [15234])
        XCTAssertEqual(p, 16100)
    }

    func testAnchorSkippedWhenBaseInsideHopRangeOrTaken() {
        let inside = UDPMultiPath.dispersedPort(
            pathIndex: 1, pathCount: 2, basePort: 15500,
            hopRange: range, existingPorts: [])
        XCTAssertTrue((15000...15999).contains(Int(inside)))
        let taken = UDPMultiPath.dispersedPort(
            pathIndex: 1, pathCount: 2, basePort: 16100,
            hopRange: range, existingPorts: [16100])
        XCTAssertTrue((15000...15999).contains(Int(taken)))
    }

    func testPathsStratifyAcrossDisjointSegments() {
        // 4 paths: anchor + 3 hop segments, each path confined to its own
        // third of the range so a subrange filter cannot kill them all.
        for _ in 0..<50 {
            let p0 = UDPMultiPath.dispersedPort(
                pathIndex: 0, pathCount: 4, basePort: 16100,
                hopRange: range, existingPorts: [])
            let p2 = UDPMultiPath.dispersedPort(
                pathIndex: 2, pathCount: 4, basePort: 16100,
                hopRange: range, existingPorts: [p0])
            let p3 = UDPMultiPath.dispersedPort(
                pathIndex: 3, pathCount: 4, basePort: 16100,
                hopRange: range, existingPorts: [p0, p2])
            XCTAssertTrue((15000...15332).contains(Int(p0)), "\(p0)")
            XCTAssertTrue((15333...15665).contains(Int(p2)), "\(p2)")
            XCTAssertTrue((15666...15999).contains(Int(p3)), "\(p3)")
        }
    }

    func testAvoidsExistingPorts() {
        let existing = Set<UInt16>(15000...15332)
        let p = UDPMultiPath.dispersedPort(
            pathIndex: 0, pathCount: 4, basePort: 16100,
            hopRange: range, existingPorts: existing)
        XCTAssertFalse(existing.contains(p))
    }
}
