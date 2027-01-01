// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation

// MARK: - Daily-Rotating Pairwise Encrypted DHT Whereabouts (`mesh/whereabouts.go`)

public struct MeshWhereabouts: Equatable, Sendable {
    public var at: [MeshPlace]
    public var when: Date

    public init(at: [MeshPlace] = [], when: Date = Date(timeIntervalSince1970: 0)) {
        self.at = at
        self.when = when
    }
}

public enum MeshWhereaboutsCodec {
    public static func day(of date: Date) -> Int64 {
        Int64(floor(date.timeIntervalSince1970)) / 86_400
    }

    /// Candidate spot days for lookup/open. Officially today, plus
    /// yesterday within 2 h after UTC midnight. The window is widened to
    /// 6 h on both sides so a peer whose clock is skewed by a few hours
    /// across midnight still rendezvouses (extra DHT gets only near
    /// midnight); sealing still uses the sender's today.
    public static func days(of date: Date) -> [Int64] {
        let today = day(of: date)
        var out = [today]
        if day(of: date.addingTimeInterval(-6 * 3600)) != today {
            out.append(today - 1)
        }
        if day(of: date.addingTimeInterval(6 * 3600)) != today {
            out.append(today + 1)
        }
        return out
    }

    /// Derives the daily Ed25519 signing key (BEP 44 mutable item key) and AES-256-GCM key
    /// for sender `of` on UTC `day` using pairwise `shared` PSK (`spot()` in `mesh/whereabouts.go`).
    public static func spot(shared: Data, of: MeshID, day: Int64) throws -> (signingKey: Curve25519.Signing.PrivateKey, aeadKey: SymmetricKey) {
        let info = Data("tsubasa node whereabouts 1|\(day)".utf8)
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: shared),
            salt: of.raw,
            info: info,
            outputByteCount: 64
        )
        let bytes = derived.withUnsafeBytes { Data($0) }
        let edKey = try Curve25519.Signing.PrivateKey(rawRepresentation: bytes[0..<32])
        let aesKey = SymmetricKey(data: bytes[32..<64])
        return (edKey, aesKey)
    }

    /// Seals `places` at `now` for BEP 44 publication under `(shared, senderID, day(now))`.
    public static func seal(shared: Data, senderID: MeshID, places: [MeshPlace], now: Date) throws -> (signingKey: Curve25519.Signing.PrivateKey, word: Data) {
        let (edKey, aesKey) = try spot(shared: shared, of: senderID, day: day(of: now))
        var plain = Data()
        let millisDouble = (now.timeIntervalSince1970 * 1000.0).rounded(.towardZero)
        let millis = UInt64(clamping: Int64(min(max(millisDouble, 0), Double(Int64.max))))
        MeshWireWriter.appendBE64(&plain, millis)
        MeshWireWriter.appendPlaces(&plain, places)
        let nonce = AES.GCM.Nonce()
        let sealed = try AES.GCM.seal(plain, using: aesKey, nonce: nonce)
        var word = Data(capacity: 12 + sealed.ciphertext.count + 16)
        word.append(contentsOf: nonce)
        word.append(sealed.ciphertext)
        word.append(sealed.tag)
        return (edKey, word)
    }

    /// Returns candidate BEP 44 public keys (32B Ed25519) for peer `of` at `now` (today + yesterday within 2h of UTC midnight).
    public static func spots(shared: Data, of: MeshID, now: Date) -> [Data] {
        days(of: now).compactMap { d in
            guard let (edKey, _) = try? spot(shared: shared, of: of, day: d) else { return nil }
            return Data(edKey.publicKey.rawRepresentation)
        }
    }

    /// Decrypts a BEP 44 value `word` published by peer `of`.
    public static func open(shared: Data, of: MeshID, word: Data, now: Date) throws -> MeshWhereabouts {
        guard word.count >= 12 + 16 else { throw MeshError.noWord }
        for d in days(of: now) {
            guard let (_, aesKey) = try? spot(shared: shared, of: of, day: d) else { continue }
            guard let nonce = try? AES.GCM.Nonce(data: word[word.startIndex..<(word.startIndex + 12)]) else { continue }
            let ctEnd = word.endIndex - 16
            let ct = word[(word.startIndex + 12)..<ctEnd]
            let tag = word[ctEnd..<word.endIndex]
            guard let box = try? AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag),
                  let plain = try? AES.GCM.open(box, using: aesKey) else {
                continue
            }
            var r = MeshWireReader(plain)
            let hi = UInt64(r.u32())
            let lo = UInt64(r.u32())
            let millis = (hi << 32) | lo
            let places = r.places()
            if !r.bad {
                return MeshWhereabouts(at: places, when: Date(timeIntervalSince1970: TimeInterval(millis) / 1000.0))
            }
        }
        throw MeshError.noWord
    }
}
