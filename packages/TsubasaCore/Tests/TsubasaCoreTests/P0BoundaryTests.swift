import Compression
import Foundation
import XCTest
@testable import TsubasaCore

/// P0 iOS 7-15 boundary-audit regressions (2027-01-01): global NE
/// memory budget, bounded buffers/partial writes, decompression
/// caps, parser crashes, DNS validation, hot-switch envelope, IPC
/// idempotency, send-failure honesty helpers, TokenRing collisions.
final class P0BoundaryTests: XCTestCase {

    // MARK: 7. Global memory budget

    func testBudgetAccountingAndDerating() {
        let budget = NEMemoryBudget(limitBytes: 1000)
        XCTAssertEqual(budget.availableBytes, 1000)
        XCTAssertTrue(budget.setAccounted(category: .streamRecv, owner: "a", bytes: 600))
        XCTAssertTrue(budget.setAccounted(category: .bridge, owner: "b", bytes: 300))
        XCTAssertEqual(budget.availableBytes, 100)
        XCTAssertFalse(budget.canAdmit(101))
        XCTAssertTrue(budget.canAdmit(100))
        // Own bytes are not double-charged.
        XCTAssertEqual(budget.availableBytes(creditingOwn: 600), 700)
        // Over-budget publish is recorded and reported.
        XCTAssertFalse(budget.setAccounted(category: .mitmDirect, owner: "c", bytes: 200))
        XCTAssertEqual(budget.totalReservedBytes, 1100)
        budget.release(category: .mitmDirect, owner: "c")
        XCTAssertEqual(budget.totalReservedBytes, 900)
        // Pressure derating shrinks admission, not the ledger.
        budget.setPressureLevel(1)
        XCTAssertEqual(budget.effectiveLimitBytes, 750)
        XCTAssertEqual(budget.availableBytes, 0)
        budget.setPressureLevel(2)
        XCTAssertEqual(budget.effectiveLimitBytes, 500)
        budget.setPressureLevel(0)
        XCTAssertEqual(budget.availableBytes, 100)
        // Replacement by owner key, not accumulation.
        budget.setAccounted(category: .streamRecv, owner: "a", bytes: 100)
        XCTAssertEqual(budget.reservedBytes(category: .streamRecv), 100)
    }

    func testBoundedByteQueuePartialAppend() {
        var q = BoundedByteQueue(cap: 10)
        XCTAssertEqual(q.append(Data(repeating: 1, count: 7)), 7)
        XCTAssertEqual(q.append(Data(repeating: 2, count: 7)), 3)
        XCTAssertEqual(q.count, 10)
        XCTAssertEqual(q.room, 0)
        XCTAssertEqual(q.append(Data([3])), 0)
        XCTAssertEqual(q.pop(maxBytes: 4).count, 4)
        XCTAssertEqual(q.append(Data(repeating: 4, count: 4)), 4)
    }

    // MARK: 8. Endpoint write queue partial writes

    private final class FakeEndpoint: TCPStreamEndpoint, @unchecked Sendable {
        var acceptPerWrite: Int
        var failWrites = false
        private(set) var received = Data()
        private(set) var closeWriteCount = 0
        private let lock = NSLock()

        init(acceptPerWrite: Int) { self.acceptPerWrite = acceptPerWrite }

        var availableWriteCapacity: Int { 1 << 20 }
        func setEventObserver(_ handler: (@Sendable () -> Void)?) {}
        func writeNonBlocking(_ data: Data) -> Int {
            lock.lock()
            defer { lock.unlock() }
            if failWrites { return -1 }
            let take = min(acceptPerWrite, data.count)
            received.append(Data(data.prefix(take)))
            return take
        }
        func readChunkAndState(maxBytes: Int) -> TsubasaStream.ReadAndStateResult {
            TsubasaStream.ReadAndStateResult(result: .wouldBlock, remainingReadBytes: 0, availableWriteCapacity: 1 << 20)
        }
        func closeWrite() {
            lock.lock()
            closeWriteCount += 1
            lock.unlock()
        }
        func close() {}
        func reset(code: UInt8) {}
    }

    func testEndpointWriteQueueDeliversTailInOrder() {
        let ep = FakeEndpoint(acceptPerWrite: 3)
        let q = EndpointWriteQueue(endpoint: ep, cap: 1024)
        let payload = Data((0..<100).map { UInt8($0) })
        XCTAssertEqual(q.enqueue(payload), 100)
        // Retry timer drains 3 bytes per flush; wait for completion.
        let drained = expectation(description: "drained")
        q.addDrainWaiter { drained.fulfill() }
        wait(for: [drained], timeout: 5)
        XCTAssertEqual(ep.received, payload)
        XCTAssertEqual(q.pendingCount, 0)
    }

    func testEndpointWriteQueueCapAndError() {
        let ep = FakeEndpoint(acceptPerWrite: 0)
        let q = EndpointWriteQueue(endpoint: ep, cap: 10)
        XCTAssertEqual(q.enqueue(Data(repeating: 1, count: 25)), 10)
        XCTAssertEqual(q.room, 0)
        ep.failWrites = true
        ep.acceptPerWrite = 100
        let errored = expectation(description: "error")
        q.setOnError { errored.fulfill() }
        _ = q.enqueue(Data([9])) // room 0; retry timer hits the failure
        wait(for: [errored], timeout: 5)
        XCTAssertTrue(q.isFailed)
        XCTAssertEqual(q.enqueue(Data([1])), -1)
    }

    func testEndpointWriteQueueMultipleDrainWaiters() {
        let ep = FakeEndpoint(acceptPerWrite: 1)
        let q = EndpointWriteQueue(endpoint: ep, cap: 1024)
        _ = q.enqueue(Data(repeating: 7, count: 20))
        let a = expectation(description: "waiter A")
        let b = expectation(description: "waiter B")
        q.addDrainWaiter { a.fulfill() }
        q.addDrainWaiter { b.fulfill() }
        wait(for: [a, b], timeout: 5)
    }

    // MARK: 9. Decompression caps

    private func deflateRaw(_ data: Data) -> Data {
        var dst = Data(count: data.count + 1024)
        let dstCap = dst.count
        let written = dst.withUnsafeMutableBytes { dstRaw -> Int in
            data.withUnsafeBytes { srcRaw -> Int in
                guard let d = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                      let s = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
                else { return 0 }
                return compression_encode_buffer(d, dstCap, s, data.count, nil, COMPRESSION_ZLIB)
            }
        }
        return Data(dst.prefix(written))
    }

    func testBoundedInflateRoundTripAndBomb() {
        let plain = Data(String(repeating: "yamabiko-", count: 1000).utf8)
        let packed = deflateRaw(plain)
        XCTAssertEqual(BoundedDecompression.inflate(packed, maxOutput: 1 << 20), plain)
        // Compression bomb: 4 MiB of zeros must not expand past cap.
        let bomb = deflateRaw(Data(count: 4 << 20))
        XCTAssertNil(BoundedDecompression.inflate(bomb, maxOutput: 64 * 1024))
        XCTAssertNil(BoundedDecompression.inflate(Data([0xFF, 0xFF, 0xFF]), maxOutput: 1024))
        XCTAssertNil(BoundedDecompression.decodeBase64Zlib(
            String(repeating: "A", count: BoundedDecompression.maxConfigBase64Chars + 1)))
    }

    // MARK: 10. Parser crashes / NaN

    func testChunkedRejectsNegativeAndHugeSizes() {
        XCTAssertEqual(HTTPResponseCodec.decodeChunked(Data("-1\r\nhello\r\n0\r\n\r\n".utf8)), Data())
        XCTAssertEqual(HTTPResponseCodec.decodeChunked(Data("fffffffff\r\nhello\r\n0\r\n\r\n".utf8)), Data())
        XCTAssertEqual(HTTPResponseCodec.decodeChunked(Data("5\r\nhelloXX0\r\n\r\n".utf8)), Data())
        XCTAssertEqual(HTTPResponseCodec.decodeChunked(Data("5\r\nhello\r\n".utf8)), Data())
        XCTAssertEqual(HTTPResponseCodec.decodeChunked(Data("5\r\nhello\r\n0\r\n\r\n".utf8)),
                       Data("hello".utf8))
        XCTAssertNil(MeshHTTPClient.decodeChunked(Data("-1\r\nhello\r\n0\r\n\r\n".utf8)))
        XCTAssertEqual(MeshHTTPClient.decodeChunked(Data("5\r\nhello\r\n0\r\n\r\n".utf8)),
                       Data("hello".utf8))
    }

    func testQUICCryptoLengthCoveringVarintThrows() {
        // crypto frame, offset 0, length 1, but no payload bytes:
        // the length exactly covers its own varint byte.
        XCTAssertThrowsError(try QUICFrame.parseAll(Data([0x06, 0x00, 0x01])))
        XCTAssertThrowsError(try QUICFrame.parseAll(Data([0x1C, 0x00, 0x00, 0x01])))
        let ok = try? QUICFrame.parseAll(Data([0x06, 0x00, 0x03, 1, 2, 3]))
        XCTAssertEqual(ok?.first?.data, Data([1, 2, 3]))
    }

    func testSafeNumericAndFECMathNaN() {
        XCTAssertEqual(SafeNumeric.int(.nan, min: 0, max: 10, fallback: 3), 3)
        XCTAssertEqual(SafeNumeric.int(.infinity, min: 0, max: 10), 10)
        XCTAssertEqual(SafeNumeric.int(-.infinity, min: 0, max: 10), 0)
        XCTAssertEqual(SafeNumeric.ratio(.nan), 0)
        XCTAssertEqual(FECMath.cappedAsk(r: 4, k: 16, loss: .nan, symbols: 100, floorR: 1), 0)
        XCTAssertGreaterThanOrEqual(
            FECMath.repairsFor(p: .nan, k: 16, target: .nan, minR: 0, maxR: 16), 0)
        XCTAssertEqual(FECMath.wilsonUpper(p: .nan, n: 0), 0)
        XCTAssertEqual(FECMath.enough(loss: .nan, clump: .nan, k: 16, miss: 0.001), 0)
    }

    // MARK: 11. DNS response validation

    private func dnsQuery(id: UInt16, name: String, qtype: UInt16 = 1) -> Data {
        var d = Data()
        d.append(UInt8(id >> 8)); d.append(UInt8(id & 0xFF))
        d.append(contentsOf: [0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for label in name.split(separator: ".") {
            d.append(UInt8(label.count))
            d.append(Data(label.utf8))
        }
        d.append(0)
        d.append(UInt8(qtype >> 8)); d.append(UInt8(qtype & 0xFF))
        d.append(contentsOf: [0x00, 0x01])
        return d
    }

    func testDNSResponseValidation() {
        let query = dnsQuery(id: 0x1234, name: "example.com")
        var response = query
        response[2] = 0x81
        response[3] = 0x80
        XCTAssertTrue(PacketDNSInterceptor.isValidDNSResponse(query: query, response: response))
        // Wrong TXID.
        var wrongID = response
        wrongID[0] = 0x99
        XCTAssertFalse(PacketDNSInterceptor.isValidDNSResponse(query: query, response: wrongID))
        // QR bit clear (a query, not a response).
        XCTAssertFalse(PacketDNSInterceptor.isValidDNSResponse(query: query, response: query))
        // Different question name.
        var other = dnsQuery(id: 0x1234, name: "evil.example.net")
        other[2] = 0x81; other[3] = 0x80
        XCTAssertFalse(PacketDNSInterceptor.isValidDNSResponse(query: query, response: other))
        // Different qtype.
        var aaaa = dnsQuery(id: 0x1234, name: "example.com", qtype: 28)
        aaaa[2] = 0x81; aaaa[3] = 0x80
        XCTAssertFalse(PacketDNSInterceptor.isValidDNSResponse(query: query, response: aaaa))
    }

    // MARK: 12. Hot-switch envelope

    func testHotSwitchEnvelopeRoundTripAndLegacy() throws {
        let cfg = TunnelConfig(server: "example.com:443", pskHex: "00")
        let env = HotSwitchEnvelope(config: cfg, customRulesZ: "rules-z", mitmConfigZ: nil)
        let data = try JSONEncoder().encode(env)
        let decoded = HotSwitchEnvelope.decode(from: data)
        XCTAssertEqual(decoded?.envelope?.customRulesZ, "rules-z")
        XCTAssertNil(decoded?.envelope?.mitmConfigZ)
        XCTAssertEqual(decoded?.config.server, "example.com:443")
        // Legacy plain TunnelConfig: no envelope, cannot claim apply.
        let legacy = try JSONEncoder().encode(cfg)
        let legacyDecoded = HotSwitchEnvelope.decode(from: legacy)
        XCTAssertNotNil(legacyDecoded)
        XCTAssertNil(legacyDecoded?.envelope)
        XCTAssertNil(HotSwitchEnvelope.decode(from: Data("not json".utf8)))
    }

    // MARK: 13. IPC idempotency

    func testIPCIdempotencyExecutesOncePerID() {
        let store = TunnelIPCIdempotencyStore()
        var executions = 0
        var results: [String] = []
        let id = "0123456789abcdef0123456789abcdef"
        // In-flight duplicate waits, completed duplicate replays.
        var finish: ((Data, Int) -> Void)?
        store.run(requestID: id, execute: { done in
            executions += 1
            finish = done
        }, completion: { data, _ in results.append(String(decoding: data, as: UTF8.self)) })
        store.run(requestID: id, execute: { _ in
            executions += 1
        }, completion: { data, _ in results.append(String(decoding: data, as: UTF8.self)) })
        XCTAssertEqual(executions, 1)
        XCTAssertTrue(results.isEmpty)
        finish?(Data("ok".utf8), 200)
        XCTAssertEqual(results, ["ok", "ok"])
        store.run(requestID: id, execute: { _ in
            executions += 1
        }, completion: { data, _ in results.append(String(decoding: data, as: UTF8.self)) })
        XCTAssertEqual(executions, 1)
        XCTAssertEqual(results, ["ok", "ok", "ok"])
        // Different ID executes again; invalid ID always executes.
        store.run(requestID: "fedcba9876543210fedcba9876543210",
                  execute: { done in executions += 1; done(Data(), 200) },
                  completion: { _, _ in })
        store.run(requestID: "not-an-id",
                  execute: { done in executions += 1; done(Data(), 200) },
                  completion: { _, _ in })
        XCTAssertEqual(executions, 3)
        XCTAssertTrue(TunnelIPCIdempotencyStore.isSideEffectCommand("switch:abc"))
        XCTAssertTrue(TunnelIPCIdempotencyStore.isSideEffectCommand("mesh:reconnect"))
        XCTAssertFalse(TunnelIPCIdempotencyStore.isSideEffectCommand("status"))
    }

    // MARK: 15. TokenRing low-byte collision

    func testTokenRingAmbiguousLowByte() {
        let ring = StreamTokenRing()
        ring.add(0x11223344)
        XCTAssertEqual(ring.ending(0x44), 0x11223344)
        XCTAssertTrue(ring.hasUniqueLowByte(0x11223344))
        ring.add(0x55667744)
        // Two distinct tokens share low byte 0x44: never guess.
        XCTAssertNil(ring.ending(0x44))
        XCTAssertFalse(ring.hasUniqueLowByte(0x11223344))
        XCTAssertFalse(ring.hasUniqueLowByte(0x55667744))
        XCTAssertEqual(Set(ring.matches(0x44)), [0x11223344, 0x55667744])
        XCTAssertNil(ring.ending(0x99))
    }
}
