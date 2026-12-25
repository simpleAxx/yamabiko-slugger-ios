// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

public struct RewriteRule: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var pattern: String
    public var replacement: String
    public var kind: String  // reject | reject-200 | reject-img | reject-dict | reject-array | 302 | 307 | url | header-replace | header-del

    public init(enabled: Bool = true, pattern: String, replacement: String = "", kind: String = "reject") {
        self.enabled = enabled
        self.pattern = pattern
        self.replacement = replacement
        self.kind = kind
    }
}

public struct MitMConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var caCertPEM: String
    public var caKeyPEM: String
    public var hostnames: [String]
    public var skipVerify: Bool
    public var rewrites: [RewriteRule]

    enum CodingKeys: String, CodingKey {
        case enabled
        case caCertPEM = "ca_cert_pem"
        case caKeyPEM = "ca_key_pem"
        case hostnames
        case skipVerify = "skip_verify"
        case rewrites
    }

    public init(
        enabled: Bool = false,
        caCertPEM: String = "",
        caKeyPEM: String = "",
        hostnames: [String] = [],
        skipVerify: Bool = false,
        rewrites: [RewriteRule] = []
    ) {
        self.enabled = enabled
        self.caCertPEM = caCertPEM
        self.caKeyPEM = caKeyPEM
        self.hostnames = hostnames
        self.skipVerify = skipVerify
        self.rewrites = rewrites
    }

    public var hasCA: Bool {
        !caCertPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !caKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var isActive: Bool {
        let hasActiveRewrites = rewrites.contains {
            $0.enabled && !$0.pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return (enabled && hasCA && !hostnames.isEmpty) || hasActiveRewrites
    }
}

/// Wildcard + exclusion hostname matcher (`*.example.com`, `.example.com`, `-sub.example.com`, `*`).
public struct HostnameMatcher: Sendable {
    private let includes: [String]
    private let excludes: [String]

    public init(patterns: [String]) {
        var inc: [String] = []
        var exc: [String] = []
        for raw in patterns {
            let p = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if p.isEmpty || p.hasPrefix("#") { continue }
            if p.hasPrefix("-") {
                let ex = String(p.dropFirst())
                if !ex.isEmpty { exc.append(ex) }
            } else {
                inc.append(p)
            }
        }
        self.includes = inc
        self.excludes = exc
    }

    public func match(_ rawHost: String) -> Bool {
        guard !includes.isEmpty else { return false }
        var h = rawHost.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if h.hasSuffix(".") { h.removeLast() }
        guard !h.isEmpty else { return false }
        for ex in excludes where Self.matchesPattern(h, ex) {
            return false
        }
        for inc in includes where Self.matchesPattern(h, inc) {
            return true
        }
        return false
    }

    private static func matchesPattern(_ host: String, _ pattern: String) -> Bool {
        if pattern == "*" { return true }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst()) // ".example.com"
            return host.hasSuffix(suffix) && host.count > suffix.count
        }
        if pattern.hasPrefix(".") {
            let bare = String(pattern.dropFirst())
            return host == bare || host.hasSuffix(pattern)
        }
        return host == pattern
    }
}

/// Extracts SNI (`server_name` extension) from a raw TLS ClientHello record.
public enum TLSSNIExtractor {
    public static func extract(from data: Data) -> String? {
        let bytes = [UInt8](data)
        // TLS record header: type(1)=0x16, version(2), length(2)
        guard bytes.count >= 5, bytes[0] == 0x16 else { return nil }
        let recLen = (Int(bytes[3]) << 8) | Int(bytes[4])
        let recEnd = min(bytes.count, 5 + recLen)
        guard recEnd > 9 else { return nil }
        // Handshake header: msg_type(1)=0x01 (ClientHello), len(3)
        guard bytes[5] == 0x01 else { return nil }
        var idx = 9
        // legacy_version(2) + random(32)
        idx += 34
        guard idx < recEnd else { return nil }
        // session_id
        let sidLen = Int(bytes[idx])
        idx += 1 + sidLen
        guard idx + 2 <= recEnd else { return nil }
        // cipher_suites
        let csLen = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
        idx += 2 + csLen
        guard idx + 1 <= recEnd else { return nil }
        // compression_methods
        let cmLen = Int(bytes[idx])
        idx += 1 + cmLen
        guard idx + 2 <= recEnd else { return nil }
        // extensions
        let extTotalLen = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
        idx += 2
        let extEnd = min(recEnd, idx + extTotalLen)
        while idx + 4 <= extEnd {
            let extType = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
            let extLen = (Int(bytes[idx + 2]) << 8) | Int(bytes[idx + 3])
            idx += 4
            guard idx + extLen <= extEnd else { return nil }
            if extType == 0x0000 { // server_name
                guard extLen >= 5 else { return nil }
                let listLen = (Int(bytes[idx]) << 8) | Int(bytes[idx + 1])
                var p = idx + 2
                let listEnd = min(idx + extLen, p + listLen)
                while p + 3 <= listEnd {
                    let nameType = bytes[p]
                    let nameLen = (Int(bytes[p + 1]) << 8) | Int(bytes[p + 2])
                    p += 3
                    guard p + nameLen <= listEnd else { return nil }
                    if nameType == 0 {
                        return String(bytes: bytes[p..<(p + nameLen)], encoding: .utf8)
                    }
                    p += nameLen
                }
                return nil
            }
            idx += extLen
        }
        return nil
    }
}
