// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Rebuilds messages split into FRAG frames by the sizing layer.
/// Single-consumer stateful component (guarded by the link's decode lock).
final class Reassembler {
    private final class Partial {
        let seq: UInt32
        var buf: [UInt8]
        var covered: [Bool]
        var got: Int = 0
        let createdAt: ContinuousClock.Instant = .now

        init(seq: UInt32, total: Int) {
            self.seq = seq
            self.buf = [UInt8](repeating: 0, count: total)
            self.covered = [Bool](repeating: false, count: total)
        }
    }

    private var msgs: [UInt16: Partial] = [:]
    private let cap: Int

    init(maxInFlight: Int = 512) {
        self.cap = min(max(maxInFlight, 1), 512)
    }

    func push(_ f: ParsedFrame) -> Data? {
        guard f.type == .frag else { return nil }
        if f.total == 0 {
            msgs.removeValue(forKey: f.msgID)
            return Data()
        }

        let total = Int(f.total)
        guard total <= 1_048_576 else { return nil }
        // TTL: partials older than 30 s are dropped, not held
        // forever by a slow fragment flood (M11).
        let cutoff = ContinuousClock.Instant.now - .seconds(30)
        for (k, v) in msgs where v.createdAt < cutoff {
            msgs.removeValue(forKey: k)
        }
        let p: Partial
        if let existing = msgs[f.msgID], existing.seq == f.seq, existing.buf.count == total {
            p = existing
        } else {
            p = Partial(seq: f.seq, total: total)
            msgs[f.msgID] = p
            evict()
        }

        let start = Int(f.off)
        let fragBytes = f.data
        guard start + fragBytes.count <= p.buf.count else { return nil }

        fragBytes.withUnsafeBytes { raw in
            guard let src = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for i in 0..<fragBytes.count {
                let pos = start + i
                if !p.covered[pos] {
                    p.buf[pos] = src[i]
                    p.covered[pos] = true
                    p.got += 1
                }
            }
        }

        if p.got >= total {
            msgs.removeValue(forKey: f.msgID)
            return Data(p.buf)
        }
        return nil
    }

    private func evict() {
        // Count *and* byte ceilings; evict oldest first.
        while msgs.count > cap
                || msgs.values.reduce(0, { $0 + $1.buf.count }) > 4_194_304 {
            guard let oldest = msgs.min(by: { $0.value.createdAt < $1.value.createdAt }) else {
                break
            }
            msgs.removeValue(forKey: oldest.key)
        }
    }
}
