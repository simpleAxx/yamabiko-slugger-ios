// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Compression
import Foundation

/// Output-bounded DEFLATE/zlib decompression (audit P0-9).
///
/// `NSData.decompressed(using:)` and `OutputFilter` have no output
/// cap: a few KiB of crafted gzip/zlib (MitM response body, rules /
/// MitM / geosite provider-configuration payload) can expand to
/// hundreds of MiB inside the 50 MiB extension and Jetsam it.
/// Every decompression in the extension goes through here with an
/// explicit input and output ceiling; exceeding either fails closed
/// (`nil`) instead of allocating the expansion.
public enum BoundedDecompression {
    /// MitM response-body ceiling (matches the historical fallback cap).
    public static let maxBodyBytes = 4 * 1024 * 1024
    /// Rules/MitM/geosite config payload ceiling. The compressed form
    /// already fits the ~512 KiB provider-configuration budget, so a
    /// legitimate payload expands well under this.
    public static let maxConfigBytes = 12 * 1024 * 1024
    /// Base64 text ceiling for config payloads (~9 MiB decoded).
    public static let maxConfigBase64Chars = 12 * 1024 * 1024

    /// Decompresses raw DEFLATE (RFC 1951) or zlib-wrapped (RFC 1950)
    /// data, refusing to produce more than `maxOutput` bytes.
    public static func inflate(_ data: Data, maxOutput: Int, maxInput: Int = 16 * 1024 * 1024) -> Data? {
        guard maxOutput >= 0, data.count <= maxInput else { return nil }
        if data.isEmpty { return Data() }
        if let out = inflateRaw(data, maxOutput: maxOutput) {
            return out
        }
        // zlib wrapper: 2-byte header (CM=8, header % 31 == 0) + Adler-32 tail.
        let b = [UInt8](data.prefix(2))
        if data.count > 6, b.count == 2, (b[0] & 0x0F) == 8,
           (Int(b[0]) << 8 | Int(b[1])) % 31 == 0 {
            let inner = data.subdata(in: (data.startIndex + 2)..<(data.endIndex - 4))
            return inflateRaw(inner, maxOutput: maxOutput)
        }
        return nil
    }

    /// Base64 + zlib payload decode with both ceilings enforced
    /// before any large allocation happens.
    public static func decodeBase64Zlib(
        _ b64: String,
        maxOutput: Int = maxConfigBytes,
        maxBase64Chars: Int = maxConfigBase64Chars
    ) -> Data? {
        guard b64.count <= maxBase64Chars,
              let compressed = Data(base64Encoded: b64) else {
            return nil
        }
        return inflate(compressed, maxOutput: maxOutput, maxInput: maxBase64Chars)
    }

    private static func inflateRaw(_ data: Data, maxOutput: Int) -> Data? {
        guard !data.isEmpty else { return Data() }
        var out = Data()
        out.reserveCapacity(min(maxOutput, max(65_536, data.count * 4)))
        let ok = data.withUnsafeBytes { srcRaw -> Bool in
            guard let srcBase = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                return false
            }
            let dummyDst = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
            let dummySrc = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
            defer { dummyDst.deallocate(); dummySrc.deallocate() }
            var stream = compression_stream(
                dst_ptr: dummyDst, dst_size: 0,
                src_ptr: dummySrc, src_size: 0, state: nil
            )
            guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB)
                    == COMPRESSION_STATUS_OK else {
                return false
            }
            defer { compression_stream_destroy(&stream) }
            stream.src_ptr = srcBase
            stream.src_size = data.count
            let bufSize = 65_536
            let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: bufSize)
            defer { buf.deallocate() }
            while true {
                stream.dst_ptr = buf
                stream.dst_size = bufSize
                let srcBefore = stream.src_size
                let status = compression_stream_process(
                    &stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue)
                )
                let produced = bufSize - stream.dst_size
                if produced > 0 {
                    // Hard output ceiling: abort before appending the
                    // chunk that would cross it (compression bomb).
                    if out.count + produced > maxOutput {
                        return false
                    }
                    out.append(buf, count: produced)
                }
                if status == COMPRESSION_STATUS_END {
                    return true
                }
                if status == COMPRESSION_STATUS_ERROR {
                    return false
                }
                if produced == 0 && stream.src_size == srcBefore {
                    // No progress with FINALIZE set: truncated input.
                    return false
                }
            }
        }
        return ok ? out : nil
    }
}
