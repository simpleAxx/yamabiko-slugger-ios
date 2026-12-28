// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import XCTest
@testable import TsubasaCore

final class MeshUDPBridgeTests: XCTestCase {
    private func outboundUDP(
        src: [UInt8] = [10, 9, 0, 34], srcPort: UInt16 = 53000,
        dst: [UInt8] = [10, 77, 41, 4], dstPort: UInt16 = 21119,
        payload: [UInt8], protocolNumber: UInt8 = 17, fragmentOffset: UInt16 = 0
    ) -> Data {
        let udpLen = 8 + payload.count
        let total = 20 + udpLen
        var p = [UInt8](repeating: 0, count: total)
        p[0] = 0x45
        p[2] = UInt8(total >> 8); p[3] = UInt8(total & 0xFF)
        // IPv4 flags (3 bits) + fragment offset occupy bytes 6..7.
        p[6] = UInt8(fragmentOffset >> 8); p[7] = UInt8(fragmentOffset & 0xFF)
        p[8] = 64; p[9] = protocolNumber
        p.replaceSubrange(12..<16, with: src)
        p.replaceSubrange(16..<20, with: dst)
        p[20] = UInt8(srcPort >> 8); p[21] = UInt8(srcPort & 0xFF)
        p[22] = UInt8(dstPort >> 8); p[23] = UInt8(dstPort & 0xFF)
        p[24] = UInt8(udpLen >> 8); p[25] = UInt8(udpLen & 0xFF)
        p.replaceSubrange(28..<total, with: payload)
        return Data(p)
    }

    private func checksumValid(_ p: Data) -> Bool {
        var sum: UInt32 = 0
        var i = p.startIndex
        while i < p.startIndex + 20 {
            sum += (UInt32(p[i]) << 8) | UInt32(p[i + 1])
            i += 2
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        return UInt16(sum & 0xFFFF) == 0xFFFF
    }

    func testOutboundUDPParseAndReplyTupleReversal() throws {
        let payload: [UInt8] = Array("rustdesk-direct-udp".utf8)
        let parsed = try XCTUnwrap(MeshUDPBridge.parseUDP(outboundUDP(payload: payload)))
        XCTAssertEqual(parsed.key.srcPort, 53000)
        XCTAssertEqual(parsed.key.dstPort, 21119)
        XCTAssertEqual(Array(parsed.payload), payload)

        let reply = try XCTUnwrap(MeshUDPBridge.buildUDPReply(for: parsed.key, payload: Data("pong".utf8)))
        XCTAssertEqual(reply.count, 20 + 8 + 4)
        XCTAssertEqual(reply[0] >> 4, 4)
        XCTAssertEqual(reply[9], 17)
        XCTAssertEqual(Array(reply[12..<16]), [10, 77, 41, 4], "reply source must be the Windows mesh inside IP")
        XCTAssertEqual(Array(reply[16..<20]), [10, 9, 0, 34], "reply destination must be the phone TUN IP")
        XCTAssertEqual((UInt16(reply[20]) << 8) | UInt16(reply[21]), 21119)
        XCTAssertEqual((UInt16(reply[22]) << 8) | UInt16(reply[23]), 53000)
        XCTAssertEqual(Array(reply[28..<32]), Array("pong".utf8))
        XCTAssertTrue(checksumValid(reply))
    }

    func testNonUDPAndNonInitialFragmentAreNotCaptured() {
        XCTAssertNil(MeshUDPBridge.parseUDP(outboundUDP(payload: [1, 2, 3], protocolNumber: 6)))
        XCTAssertNil(MeshUDPBridge.parseUDP(outboundUDP(payload: [1, 2, 3], fragmentOffset: 1)))
        var truncated = outboundUDP(payload: [1, 2, 3, 4])
        truncated.removeLast()
        XCTAssertNil(MeshUDPBridge.parseUDP(truncated))
    }
}
