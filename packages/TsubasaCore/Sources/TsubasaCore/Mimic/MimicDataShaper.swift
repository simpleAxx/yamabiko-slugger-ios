// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation
import os
import Security

/// Asymmetric QUIC short-header data shaper matching `third_party/tsubasa/internal/mimic/shortheader.go` bit-for-bit.
///
/// - Client -> Server (`overhead = 9`): `[0x40|(mask[inner]&0x1F)][ConnID(8B)][pkt[0:inner] XOR mask][pkt[inner:]]`
/// - Server -> Client (`overhead = 1`): `[0x40|(mask[inner]&0x1F)][pkt[0:inner] XOR mask][pkt[inner:]]`
/// - 0-RTT Early (`earlyHeaderLen = 17`, `earlyOverhead = 8`): `[0xD0|(mask[inner]&0x0F)][v1(4)][8][dcid(8)][0][0x4000|len(pkt)][masked][sealed]`
public final class MimicDataShaper: WireShaper, @unchecked Sendable {
    public static let connIDLen = 8
    public static let dataOverheadClient = 1 + connIDLen // 9
    public static let dataOverheadServer = 1
    public static let earlyHeaderLen = 1 + 4 + 1 + connIDLen + 1 + 2 // 17
    public static let earlyOverhead = earlyHeaderLen - dataOverheadClient // 8
    private static let shortSample = 16

    private let hpCipher: AESBlockCipher
    private let cidCipher: AESBlockCipher
    public let isClient: Bool
    private let flow: (UInt8, UInt8, UInt8, UInt8)?
    public let innerLen: Int

    /// Single-entry cache for the most recent `(sid, path)` -> 8-byte QUIC ConnID so steady
    /// client-to-server TX streams skip per-packet AES-ECB `cidCipher` encryption and allocations.
    private struct CIDCache {
        var valid: Bool = false
        var key: UInt64 = 0
        var cid: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (0, 0, 0, 0, 0, 0, 0, 0)
    }
    private let cidCacheLock = OSAllocatedUnfairLock<CIDCache>(initialState: CIDCache())

    public var overhead: Int {
        isClient ? Self.dataOverheadClient : Self.dataOverheadServer
    }

    public init(psk: Data, isClient: Bool = true, flow: Data? = nil, innerLen: Int = TsubasaCrypto.headerSize) {
        let hpKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: Data("tsubasa quic data hp v1".utf8), length: 16)
        let cidKey = TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: Data("tsubasa quic data cid v1".utf8), length: 16)
        self.hpCipher = AESBlockCipher(key: hpKey)
        self.cidCipher = AESBlockCipher(key: cidKey)
        self.isClient = isClient
        if let flow, flow.count >= 4 {
            let b = flow.startIndex
            self.flow = (flow[b], flow[b + 1], flow[b + 2], flow[b + 3])
        } else {
            self.flow = nil
        }
        self.innerLen = innerLen
    }

    private init(hpCipher: AESBlockCipher, cidCipher: AESBlockCipher, isClient: Bool, flow: (UInt8, UInt8, UInt8, UInt8)?, innerLen: Int) {
        self.hpCipher = hpCipher
        self.cidCipher = cidCipher
        self.isClient = isClient
        self.flow = flow
        self.innerLen = innerLen
    }

    /// Returns a copy configured for `Cap312` 8-byte `ShortHeader` packets.
    public func short() -> MimicDataShaper {
        MimicDataShaper(
            hpCipher: hpCipher,
            cidCipher: cidCipher,
            isClient: isClient,
            flow: flow,
            innerLen: TsubasaCrypto.shortHeader
        )
    }

    /// Returns a copy bound to a per-flow 4-byte `flowID` for `CapBack` returning flows.
    public func withFlow(_ flowID: Data) -> MimicDataShaper {
        let fTuple: (UInt8, UInt8, UInt8, UInt8)?
        if flowID.count >= 4 {
            let b = flowID.startIndex
            fTuple = (flowID[b], flowID[b + 1], flowID[b + 2], flowID[b + 3])
        } else {
            fTuple = nil
        }
        return MimicDataShaper(
            hpCipher: hpCipher,
            cidCipher: cidCipher,
            isClient: isClient,
            flow: fTuple,
            innerLen: innerLen
        )
    }

    /// Derives the 4-byte per-flow discriminator for a `CapBack` returning flow from `psk` and `x25519`.
    public static func flowID(psk: Data, x25519: Data) -> Data {
        var info = Data("tsubasa quic flow|".utf8)
        info.append(x25519)
        return TsubasaCrypto.hkdfExpandSHA256(prk: psk, info: info, length: 4)
    }

    public static func connID(psk: Data, sid: UInt32, path: UInt8) -> Data {
        let shaper = MimicDataShaper(psk: psk, isClient: false)
        let hdr: [UInt8] = [
            UInt8(truncatingIfNeeded: sid >> 24),
            UInt8(truncatingIfNeeded: sid >> 16),
            UInt8(truncatingIfNeeded: sid >> 8),
            UInt8(truncatingIfNeeded: sid),
            path,
        ]
        return Data(shaper.computeConnID(hdr, flow: nil))
    }

    public static func pathConnID(psk: Data, x25519: Data, sid: UInt32, path: UInt8) -> Data {
        let shaper = MimicDataShaper(psk: psk, isClient: false)
        let fid = Array(flowID(psk: psk, x25519: x25519))
        let hdr: [UInt8] = [
            UInt8(truncatingIfNeeded: sid >> 24),
            UInt8(truncatingIfNeeded: sid >> 16),
            UInt8(truncatingIfNeeded: sid >> 8),
            UInt8(truncatingIfNeeded: sid),
            path,
        ]
        return Data(shaper.computeConnID(hdr, flow: fid))
    }

    public static func isEarly(_ wire: Data) -> Bool {
        guard wire.count > earlyHeaderLen else { return false }
        let base = wire.startIndex
        guard (wire[base] & 0xF0) == 0xD0 else { return false }
        guard wire[base + 1] == 0 && wire[base + 2] == 0 && wire[base + 3] == 0 && wire[base + 4] == 1 else { return false }
        guard wire[base + 5] == UInt8(connIDLen) && wire[base + 6 + connIDLen] == 0 else { return false }
        let lenField = (Int(wire[base + earlyHeaderLen - 2]) << 8) | Int(wire[base + earlyHeaderLen - 1])
        return lenField == (0x4000 | (wire.count - earlyHeaderLen))
    }

    private func writeConnID(hdrPtr: UnsafePointer<UInt8>, flow f: (UInt8, UInt8, UInt8, UInt8)?, into dst: UnsafeMutablePointer<UInt8>) {
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { block in
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { enc in
                for i in 0..<16 { block[i] = 0 }
                block[0] = hdrPtr[0]
                block[1] = hdrPtr[1]
                block[2] = hdrPtr[2]
                block[3] = hdrPtr[3]
                block[4] = hdrPtr[4] & 0x7F // mask off key-phase bit 63
                if let f {
                    block[5] = 1
                    block[6] = f.0
                    block[7] = f.1
                    block[8] = f.2
                    block[9] = f.3
                    cidCipher.encryptBlock(src: block.baseAddress!, dst: enc.baseAddress!)
                    dst[0] = f.0; dst[1] = f.1; dst[2] = f.2; dst[3] = f.3
                    dst[4] = enc[0]; dst[5] = enc[1]; dst[6] = enc[2]; dst[7] = enc[3]
                } else {
                    cidCipher.encryptBlock(src: block.baseAddress!, dst: enc.baseAddress!)
                    for i in 0..<Self.connIDLen { dst[i] = enc[i] }
                }
            }
        }
    }

    private func writeCachedConnID(hdrPtr: UnsafePointer<UInt8>, into dst: UnsafeMutablePointer<UInt8>) {
        let key = (UInt64(hdrPtr[0]) << 32)
            | (UInt64(hdrPtr[1]) << 24)
            | (UInt64(hdrPtr[2]) << 16)
            | (UInt64(hdrPtr[3]) << 8)
            | UInt64(hdrPtr[4] & 0x7F)
        let cached: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8)? = cidCacheLock.withLock { c in
            (c.valid && c.key == key) ? c.cid : nil
        }
        if let cid = cached {
            dst[0] = cid.0; dst[1] = cid.1; dst[2] = cid.2; dst[3] = cid.3
            dst[4] = cid.4; dst[5] = cid.5; dst[6] = cid.6; dst[7] = cid.7
            return
        }
        writeConnID(hdrPtr: hdrPtr, flow: flow, into: dst)
        let computed = (dst[0], dst[1], dst[2], dst[3], dst[4], dst[5], dst[6], dst[7])
        cidCacheLock.withLock { c in
            c.valid = true
            c.key = key
            c.cid = computed
        }
    }

    private func computeConnID(_ hdr: [UInt8], flow f: [UInt8]?) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: Self.connIDLen)
        let fTuple: (UInt8, UInt8, UInt8, UInt8)? = (f != nil && f!.count == 4) ? (f![0], f![1], f![2], f![3]) : nil
        hdr.withUnsafeBufferPointer { hBuf in
            out.withUnsafeMutableBufferPointer { oBuf in
                writeConnID(hdrPtr: hBuf.baseAddress!, flow: fTuple, into: oBuf.baseAddress!)
            }
        }
        return out
    }

    private func isKnownCID(cidPtr: UnsafePointer<UInt8>, hdrPtr: UnsafePointer<UInt8>) -> Bool {
        withUnsafeTemporaryAllocation(of: UInt8.self, capacity: Self.connIDLen) { staticCID in
            withUnsafeTemporaryAllocation(of: UInt8.self, capacity: Self.connIDLen) { flowCID in
                writeConnID(hdrPtr: hdrPtr, flow: nil, into: staticCID.baseAddress!)
                let fTuple = (cidPtr[0], cidPtr[1], cidPtr[2], cidPtr[3])
                writeConnID(hdrPtr: hdrPtr, flow: fTuple, into: flowCID.baseAddress!)
                var diffA: UInt8 = 0
                var diffB: UInt8 = 0
                for i in 0..<Self.connIDLen {
                    diffA |= staticCID[i] ^ cidPtr[i]
                    diffB |= flowCID[i] ^ cidPtr[i]
                }
                return diffA == 0 || diffB == 0
            }
        }
    }

    public func wrap(_ pkt: Data) -> Data {
        let pktCount = pkt.count
        precondition(pktCount >= innerLen + Self.shortSample, "mimic: data packet shorter than header+tag")
        let at = overhead
        var out = Data(count: at + pktCount)
        let ilen = innerLen
        out.withUnsafeMutableBytes { outRaw in
            guard let dst = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            pkt.withUnsafeBytes { pktRaw in
                guard let src = pktRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                if isClient {
                    writeCachedConnID(hdrPtr: src, into: dst.advanced(by: 1))
                }
                let bodyDst = dst.advanced(by: at)
                memcpy(bodyDst, src, pktCount)
                withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { mask in
                    hpCipher.encryptBlock(src: bodyDst.advanced(by: ilen), dst: mask.baseAddress!)
                    for i in 0..<ilen {
                        bodyDst[i] ^= mask[i]
                    }
                    dst[0] = 0x40 | (mask[ilen] & 0x1F)
                }
            }
        }
        return out
    }

    /// Wraps a sealed packet as a 0-RTT early-data packet (`0xD0`) behind a `CapBack` returning hello.
    public func wrapEarly(dcid: Data, pkt: Data) -> Data {
        let pktCount = pkt.count
        precondition(dcid.count == Self.connIDLen, "mimic: early DCID must be 8 bytes")
        precondition(pktCount >= innerLen + Self.shortSample, "mimic: early packet shorter than header+tag")
        let at = Self.earlyHeaderLen
        var out = Data(count: at + pktCount)
        let ilen = innerLen
        out.withUnsafeMutableBytes { outRaw in
            guard let dst = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            dst[1] = 0; dst[2] = 0; dst[3] = 0; dst[4] = 1
            dst[5] = UInt8(Self.connIDLen)
            dcid.copyBytes(to: dst.advanced(by: 6), count: Self.connIDLen)
            dst[6 + Self.connIDLen] = 0
            let lenVal = UInt16(0x4000 | pktCount)
            dst[at - 2] = UInt8(lenVal >> 8)
            dst[at - 1] = UInt8(lenVal & 0xFF)
            pkt.withUnsafeBytes { pktRaw in
                guard let src = pktRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                let bodyDst = dst.advanced(by: at)
                memcpy(bodyDst, src, pktCount)
                withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { mask in
                    hpCipher.encryptBlock(src: bodyDst.advanced(by: ilen), dst: mask.baseAddress!)
                    for i in 0..<ilen {
                        bodyDst[i] ^= mask[i]
                    }
                    dst[0] = 0xD0 | (mask[ilen] & 0x0F)
                }
            }
        }
        return out
    }

    private func headerOffset(_ wire: Data) -> Int {
        guard !wire.isEmpty else { return 0 }
        let at: Int
        if !isClient && Self.isEarly(wire) {
            at = Self.earlyHeaderLen
        } else if (wire[wire.startIndex] & 0xC0) != 0x40 {
            return 0
        } else {
            at = isClient ? 1 : (1 + Self.connIDLen)
        }
        guard wire.count >= at + innerLen + Self.shortSample else { return 0 }
        return at
    }

    public func unwrap(_ wire: Data) throws -> Data {
        let at = headerOffset(wire)
        guard at > 0 else {
            throw MimicError.notData
        }
        let bodyLen = wire.count - at
        var out = Data(count: bodyLen)
        let ilen = innerLen
        var cidOK = true
        wire.withUnsafeBytes { wireRaw in
            guard let src = wireRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                cidOK = false
                return
            }
            out.withUnsafeMutableBytes { outRaw in
                guard let dst = outRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    cidOK = false
                    return
                }
                memcpy(dst, src.advanced(by: at), bodyLen)
                withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { mask in
                    hpCipher.encryptBlock(src: dst.advanced(by: ilen), dst: mask.baseAddress!)
                    for i in 0..<ilen {
                        dst[i] ^= mask[i]
                    }
                }
                if at == Self.dataOverheadClient {
                    cidOK = isKnownCID(cidPtr: src.advanced(by: 1), hdrPtr: dst)
                }
            }
        }
        guard cidOK else {
            throw MimicError.notData
        }
        return out
    }

    public func peekSID(_ wire: Data) -> UInt32? {
        let at = headerOffset(wire)
        guard at > 0 else { return nil }
        let ilen = innerLen
        return wire.withUnsafeBytes { wireRaw -> UInt32? in
            guard let src = wireRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return nil }
            return withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 16) { mask -> UInt32? in
                hpCipher.encryptBlock(src: src.advanced(by: at + ilen), dst: mask.baseAddress!)
                return withUnsafeTemporaryAllocation(of: UInt8.self, capacity: 5) { hdr -> UInt32? in
                    for i in 0..<5 { hdr[i] = src[at + i] ^ mask[i] }
                    if at == Self.dataOverheadClient {
                        guard isKnownCID(cidPtr: src.advanced(by: 1), hdrPtr: hdr.baseAddress!) else { return nil }
                    }
                    let s0 = UInt32(hdr[0]) << 24
                    let s1 = UInt32(hdr[1]) << 16
                    let s2 = UInt32(hdr[2]) << 8
                    let s3 = UInt32(hdr[3])
                    return s0 | s1 | s2 | s3
                }
            }
        }
    }
}
