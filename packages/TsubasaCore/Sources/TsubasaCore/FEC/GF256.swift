// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CTsubasaGF
import Foundation

/// GF(256) arithmetic with primitive polynomial 0x11D (x^8 + x^4 + x^3 + x^2 + 1),
/// matching `tsubasa/internal/fec/{gf.go,kernel_arm64.s}` bit-for-bit, accelerated on
/// Apple Silicon / ARM64 via C NEON `vqtbl1q_u8` 16-byte low/high nibble table lookups
/// with a 256x256 flat table fallback on non-arm64 targets.
public enum GF256 {
    public static var kernelName: String {
        String(cString: tsubasa_gf256_kernel_name())
    }

    @inline(__always)
    public static func mul(_ a: UInt8, _ b: UInt8) -> UInt8 {
        tsubasa_gf256_mul_byte(a, b)
    }

    @inline(__always)
    public static func inv(_ a: UInt8) -> UInt8 {
        precondition(a != 0)
        return tsubasa_gf256_inv_byte(a)
    }

    /// `dst[i] ^= src[i] * c` over GF(256) via ARM64 NEON (`vqtbl1q_u8`).
    @inline(__always)
    public static func addMul(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        if c == 0 || dst.isEmpty { return }
        let n = min(dst.count, src.count)
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_add(d, s, n, c)
            }
        }
    }

    /// `v[i] *= c` over GF(256), in place, via ARM64 NEON (`vqtbl1q_u8`).
    @inline(__always)
    public static func scale(_ v: inout [UInt8], c: UInt8) {
        if c == 1 || v.isEmpty { return }
        let n = v.count
        v.withUnsafeMutableBufferPointer { vp in
            guard let d = vp.baseAddress else { return }
            tsubasa_gf256_mul_slice(d, d, n, c)
        }
    }

    /// Pure scalar 256x256 table reference `dst[i] ^= src[i] * c` (for exhaustive 256x256 verification).
    public static func addMulTableReference(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        if c == 0 || dst.isEmpty { return }
        let n = min(dst.count, src.count)
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_add_table(d, s, n, c)
            }
        }
    }

    /// Pure scalar 256x256 table reference `dst[i] = src[i] * c` (for exhaustive 256x256 verification).
    public static func mulSliceTableReference(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        let n = min(dst.count, src.count)
        if n == 0 { return }
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_slice_table(d, s, n, c)
            }
        }
    }

    /// Vectorized `dst[i] = src[i] * c` via active kernel (NEON on arm64).
    public static func mulSlice(dst: inout [UInt8], src: [UInt8], c: UInt8) {
        let n = min(dst.count, src.count)
        if n == 0 { return }
        dst.withUnsafeMutableBufferPointer { dp in
            src.withUnsafeBufferPointer { sp in
                guard let d = dp.baseAddress, let s = sp.baseAddress else { return }
                tsubasa_gf256_mul_slice(d, s, n, c)
            }
        }
    }

    /// Multi-source GF(256) linear combination using ARMv8 `PMULL + EOR3` deferred reduction:
    /// `dst[0..<len] ^= sum_{j} coeffs[j] * sources[j][0..<min(sources[j].count, len)]`.
    public static func sumAdd(dst: inout [UInt8], sources: [Data], coeffs: [UInt8]) {
        let k = min(sources.count, coeffs.count)
        let len = dst.count
        guard k > 0, len > 0 else { return }
        dst.withUnsafeMutableBufferPointer { dp in
            coeffs.withUnsafeBufferPointer { cp in
                guard let dPtr = dp.baseAddress, let cPtr = cp.baseAddress else { return }
                sumAddPtr(dst: dPtr, dstLen: len, sources: sources[0..<k], coeffs: cPtr, useTable: false)
            }
        }
    }

    /// Scalar 256x256 table reference multi-source linear combination (for exhaustive verification).
    public static func sumAddTableReference(dst: inout [UInt8], sources: [Data], coeffs: [UInt8]) {
        let k = min(sources.count, coeffs.count)
        let len = dst.count
        guard k > 0, len > 0 else { return }
        dst.withUnsafeMutableBufferPointer { dp in
            coeffs.withUnsafeBufferPointer { cp in
                guard let dPtr = dp.baseAddress, let cPtr = cp.baseAddress else { return }
                sumAddPtr(dst: dPtr, dstLen: len, sources: sources[0..<k], coeffs: cPtr, useTable: true)
            }
        }
    }

    /// Raw pointer multi-source GF(256) linear combination (`PMULL + EOR3` deferred reduction on ARM64).
    static func sumAddPtr(
        dst: UnsafeMutablePointer<UInt8>,
        dstLen: Int,
        sources: ArraySlice<Data>,
        coeffs: UnsafePointer<UInt8>,
        useTable: Bool = false
    ) {
        let k = sources.count
        guard k > 0, dstLen > 0 else { return }
        if !useTable && (k < 5 || dstLen < 16) {
            for i in 0..<k {
                let c = coeffs[i]
                if c == 0 { continue }
                let s = sources[sources.startIndex + i]
                let slen = min(s.count, dstLen)
                if slen > 0 {
                    s.withUnsafeBytes { raw in
                        if let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) {
                            tsubasa_gf256_mul_add(dst, ptr, slen, c)
                        }
                    }
                }
            }
            return
        }
        let batchMax = 32
        var ptrs = [UnsafePointer<UInt8>?](repeating: nil, count: min(k, batchMax))
        var lens = [Int](repeating: 0, count: min(k, batchMax))
        var off = 0
        while off < k {
            let take = min(batchMax, k - off)
            let slice = sources[(sources.startIndex + off)..<(sources.startIndex + off + take)]
            bindAndSumBatch(
                dst: dst,
                dstLen: dstLen,
                sources: slice,
                coeffs: coeffs.advanced(by: off),
                ptrs: &ptrs,
                lens: &lens,
                idx: 0,
                useTable: useTable
            )
            off += take
        }
    }

    private static func bindAndSumBatch(
        dst: UnsafeMutablePointer<UInt8>,
        dstLen: Int,
        sources: ArraySlice<Data>,
        coeffs: UnsafePointer<UInt8>,
        ptrs: inout [UnsafePointer<UInt8>?],
        lens: inout [Int],
        idx: Int,
        useTable: Bool
    ) {
        if idx == sources.count {
            ptrs.withUnsafeBufferPointer { pBuf in
                lens.withUnsafeBufferPointer { lBuf in
                    if useTable {
                        tsubasa_gf256_sum_table(dst, pBuf.baseAddress, lBuf.baseAddress, coeffs, idx, dstLen)
                    } else {
                        tsubasa_gf256_sum_pmull(dst, pBuf.baseAddress, lBuf.baseAddress, coeffs, idx, dstLen)
                    }
                }
            }
            return
        }
        let item = sources[sources.startIndex + idx]
        item.withUnsafeBytes { raw in
            ptrs[idx] = raw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            lens[idx] = raw.count
            bindAndSumBatch(
                dst: dst,
                dstLen: dstLen,
                sources: sources,
                coeffs: coeffs,
                ptrs: &ptrs,
                lens: &lens,
                idx: idx + 1,
                useTable: useTable
            )
        }
    }

    /// Raw strided contiguous-row multi-source GF(256) sum (used by `FECBlock.repair`).
    static func sumAddStrided(
        dst: UnsafeMutablePointer<UInt8>,
        base: UnsafePointer<UInt8>,
        stride: Int,
        count k: Int,
        coeffs: UnsafePointer<UInt8>
    ) {
        guard k > 0, stride > 0 else { return }
        if k < 5 || stride < 16 {
            for i in 0..<k {
                tsubasa_gf256_mul_add(dst, base.advanced(by: i * stride), stride, coeffs[i])
            }
            return
        }
        var ptrs = [UnsafePointer<UInt8>?](repeating: nil, count: k)
        for i in 0..<k {
            ptrs[i] = base.advanced(by: i * stride)
        }
        ptrs.withUnsafeBufferPointer { pBuf in
            tsubasa_gf256_sum_pmull(dst, pBuf.baseAddress, nil, coeffs, k, stride)
        }
    }

    /// Raw pointer `dst[0..<len] ^= src[0..<len] * c`.
    @inline(__always)
    static func addMulPtr(dst: UnsafeMutablePointer<UInt8>, src: UnsafePointer<UInt8>, len: Int, c: UInt8) {
        if c == 0 || len <= 0 { return }
        tsubasa_gf256_mul_add(dst, src, len, c)
    }

    /// Raw pointer in-place `buf[0..<len] *= c`.
    @inline(__always)
    static func scalePtr(buf: UnsafeMutablePointer<UInt8>, len: Int, c: UInt8) {
        if c == 1 || len <= 0 { return }
        tsubasa_gf256_mul_slice(buf, buf, len, c)
    }

    /// Flat-buffer in-place row operation: `buf[dstOff ..< dstOff+len] ^= buf[srcOff ..< srcOff+len] * c`.
    @inline(__always)
    static func addMulFlat(buf: UnsafeMutablePointer<UInt8>, dstOff: Int, srcOff: Int, len: Int, c: UInt8) {
        if c == 0 || len <= 0 { return }
        tsubasa_gf256_mul_add(buf.advanced(by: dstOff), buf.advanced(by: srcOff), len, c)
    }

    /// Flat-buffer in-place row scaling: `buf[off ..< off+len] *= c`.
    @inline(__always)
    static func scaleFlat(buf: UnsafeMutablePointer<UInt8>, off: Int, len: Int, c: UInt8) {
        if c == 1 || len <= 0 { return }
        let p = buf.advanced(by: off)
        tsubasa_gf256_mul_slice(p, p, len, c)
    }

    /// Deterministically derives `n` non-zero GF(256) coefficients from `seed` into `out`,
    /// matching Go's `genCoeffs(seed, n)` bit-for-bit without allocating.
    @inline(__always)
    static func fillCoeffsStandard(into out: UnsafeMutablePointer<UInt8>, seed: UInt32, count n: Int) {
        var s: UInt64 = (UInt64(seed) << 1) | 1
        for i in 0..<n {
            s ^= s << 13
            s ^= s >> 7
            s ^= s << 17
            let c = UInt8(truncatingIfNeeded: s)
            out[i] = c == 0 ? 1 : c
        }
    }

    /// Deterministically derives `n` non-zero GF(256) coefficients via SplitMix64 into `out`,
    /// matching Go's `genCoeffsMixed(seed, n)` bit-for-bit without allocating.
    @inline(__always)
    static func fillCoeffsMixed(into out: UnsafeMutablePointer<UInt8>, seed: UInt32, count n: Int) {
        var x: UInt64 = UInt64(seed) &* 0x9e37_79b9_7f4a_7c15
        var i = 0
        while i < n {
            x &+= 0x9e37_79b9_7f4a_7c15
            var z = x
            z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
            z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
            z ^= z >> 31
            var j = 0
            while j < 8 && i + j < n {
                let c = UInt8(truncatingIfNeeded: z >> UInt64(8 * j))
                out[i + j] = c == 0 ? 1 : c
                j += 1
            }
            i += 8
        }
    }

    @inline(__always)
    public static func fillCoeffs(into out: inout [UInt8], seed: UInt32, count n: Int, mixed: Bool) {
        if out.count < n {
            out = [UInt8](repeating: 0, count: n)
        }
        out.withUnsafeMutableBufferPointer { buf in
            guard let ptr = buf.baseAddress else { return }
            if mixed {
                fillCoeffsMixed(into: ptr, seed: seed, count: n)
            } else {
                fillCoeffsStandard(into: ptr, seed: seed, count: n)
            }
        }
    }

    public static func genCoeffs(seed: UInt32, count n: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: n)
        fillCoeffs(into: &out, seed: seed, count: n, mixed: false)
        return out
    }

    public static func genCoeffsMixed(seed: UInt32, count n: Int) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: n)
        fillCoeffs(into: &out, seed: seed, count: n, mixed: true)
        return out
    }

    @inline(__always)
    public static func coeffsFor(seed: UInt32, count n: Int, mixed: Bool) -> [UInt8] {
        mixed ? genCoeffsMixed(seed: seed, count: n) : genCoeffs(seed: seed, count: n)
    }
}
