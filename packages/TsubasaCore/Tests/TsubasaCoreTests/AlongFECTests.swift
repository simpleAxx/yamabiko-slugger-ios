import Foundation
import XCTest
@testable import TsubasaCore

/// CapAlong streaming FEC round-trip: the mode official Go clients use
/// (announced whenever FEC is enabled). Build 93 regression: the engine
/// never passed fecEnabled into the dial, so CapAlong was never
/// announced and iOS fell back to generation FEC with k~2 on lossy
/// paths, collapsing downloads Windows handled fine.
final class AlongFECTests: XCTestCase {
    func testAlongRecoversDroppedSources() {
        let sent = AlongSent()
        let came = AlongCame()
        var payloads: [Data] = []
        for i in 0..<64 {
            let p = Data((0..<200).map { UInt8(truncatingIfNeeded: i &* 31 &+ $0) })
            payloads.append(p)
            _ = sent.add(p)
        }
        var recovered: [Data] = []
        for (i, p) in payloads.enumerated() where i % 8 != 7 {
            recovered.append(contentsOf: came.source(n: UInt32(i), payload: p).recovered)
        }
        // 8 sources dropped; feed repairs until all are rebuilt.
        for _ in 0..<64 where recovered.count < 8 {
            guard let r = sent.repair(last: 63, k: 64, share: 0.1, reads: 32) else { break }
            recovered.append(contentsOf: came.repair(last: 63, how: r.how, coded: r.coded))
        }
        XCTAssertEqual(Set(recovered), Set(stride(from: 7, to: 64, by: 8).map { payloads[$0] }))
    }
}
