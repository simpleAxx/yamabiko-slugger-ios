// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

public struct RewriteRule: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var pattern: String
    public var replacement: String
    public var kind: String  // reject | reject-200 | reject-img | reject-dict | reject-array | 302 | 307 | url | header-replace | header-del | map-local

    public init(enabled: Bool = true, pattern: String, replacement: String = "", kind: String = "reject") {
        self.enabled = enabled
        self.pattern = pattern
        self.replacement = replacement
        self.kind = kind
    }
}

public struct BodyRewriteRule: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var urlPattern: String
    public var matchPattern: String
    public var replacement: String
    public var mode: String  // "regex" | "json-del" | "replace"

    enum CodingKeys: String, CodingKey {
        case enabled
        case urlPattern = "url_pattern"
        case matchPattern = "match_pattern"
        case replacement
        case mode
    }

    public init(
        enabled: Bool = true,
        urlPattern: String,
        matchPattern: String = "",
        replacement: String = "",
        mode: String = "regex"
    ) {
        self.enabled = enabled
        self.urlPattern = urlPattern
        self.matchPattern = matchPattern
        self.replacement = replacement
        self.mode = mode
    }
}

public struct MitMScriptRule: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var name: String
    public var type: String  // "http-response" | "http-request"
    public var pattern: String
    public var requiresBody: Bool
    public var maxSize: Int
    public var scriptContent: String
    public var argument: String
    /// Permission group for `$persistentStore`/`$prefs` sharing. Scripts with
    /// the same non-empty group (entries of one imported module) share one
    /// store namespace — e.g. a request script captures a token that a
    /// response/cron script of the same module reads. Different groups are
    /// isolated, and an empty group keeps the script fully isolated
    /// (default-deny sharing). Set by the app from the module identity;
    /// never taken from script/module content itself.
    public var storeGroup: String

    enum CodingKeys: String, CodingKey {
        case enabled, name, type, pattern
        case requiresBody = "requires_body"
        case maxSize = "max_size"
        case scriptContent = "script_content"
        case argument
        case storeGroup = "store_group"
    }

    public init(
        enabled: Bool = true,
        name: String,
        type: String = "http-response",
        pattern: String,
        requiresBody: Bool = true,
        maxSize: Int = 524_288,
        scriptContent: String,
        argument: String = "",
        storeGroup: String = ""
    ) {
        self.enabled = enabled
        self.name = name
        self.type = type
        self.pattern = pattern
        self.requiresBody = requiresBody
        self.maxSize = maxSize > 0 ? maxSize : 524_288
        self.scriptContent = scriptContent
        self.argument = argument
        self.storeGroup = storeGroup
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        type = try c.decodeIfPresent(String.self, forKey: .type) ?? "http-response"
        pattern = try c.decodeIfPresent(String.self, forKey: .pattern) ?? ""
        requiresBody = try c.decodeIfPresent(Bool.self, forKey: .requiresBody) ?? true
        let decodedMaxSize = try c.decodeIfPresent(Int.self, forKey: .maxSize) ?? 524_288
        maxSize = decodedMaxSize > 0 ? decodedMaxSize : 524_288
        scriptContent = try c.decodeIfPresent(String.self, forKey: .scriptContent) ?? ""
        argument = try c.decodeIfPresent(String.self, forKey: .argument) ?? ""
        // Absent in configs written before grouped sharing: isolated.
        storeGroup = try c.decodeIfPresent(String.self, forKey: .storeGroup) ?? ""
    }
}

public struct MitMConfig: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var caCertPEM: String
    /// CA private key. Empty when the key lives in the shared Keychain group
    /// and only `caKeyFingerprint` travels via `providerConfiguration`; only
    /// embedded as a fallback when the shared group is unavailable.
    public var caKeyPEM: String
    /// SHA-256 fingerprint of `caCertPEM`, binding the Keychain key record to
    /// this certificate. Empty in configs written by older versions.
    public var caKeyFingerprint: String
    public var hostnames: [String]
    public var skipVerify: Bool
    public var rewrites: [RewriteRule]
    public var bodyRewrites: [BodyRewriteRule]
    public var scripts: [MitMScriptRule]

    enum CodingKeys: String, CodingKey {
        case enabled
        case caCertPEM = "ca_cert_pem"
        case caKeyPEM = "ca_key_pem"
        case caKeyFingerprint = "ca_key_fingerprint"
        case hostnames
        case skipVerify = "skip_verify"
        case rewrites
        case bodyRewrites = "body_rewrites"
        case scripts
    }

    public init(
        enabled: Bool = false,
        caCertPEM: String = "",
        caKeyPEM: String = "",
        caKeyFingerprint: String = "",
        hostnames: [String] = [],
        skipVerify: Bool = false,
        rewrites: [RewriteRule] = [],
        bodyRewrites: [BodyRewriteRule] = [],
        scripts: [MitMScriptRule] = []
    ) {
        self.enabled = enabled
        self.caCertPEM = caCertPEM
        self.caKeyPEM = caKeyPEM
        self.caKeyFingerprint = caKeyFingerprint
        self.hostnames = hostnames
        self.skipVerify = skipVerify
        self.rewrites = rewrites
        self.bodyRewrites = bodyRewrites
        self.scripts = scripts
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? false
        caCertPEM = try c.decodeIfPresent(String.self, forKey: .caCertPEM) ?? ""
        caKeyPEM = try c.decodeIfPresent(String.self, forKey: .caKeyPEM) ?? ""
        caKeyFingerprint = try c.decodeIfPresent(String.self, forKey: .caKeyFingerprint) ?? ""
        hostnames = try c.decodeIfPresent([String].self, forKey: .hostnames) ?? []
        skipVerify = try c.decodeIfPresent(Bool.self, forKey: .skipVerify) ?? false
        rewrites = try c.decodeIfPresent([RewriteRule].self, forKey: .rewrites) ?? []
        bodyRewrites = try c.decodeIfPresent([BodyRewriteRule].self, forKey: .bodyRewrites) ?? []
        scripts = try c.decodeIfPresent([MitMScriptRule].self, forKey: .scripts) ?? []
    }

    public var hasCA: Bool {
        !caCertPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        !caKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var isActive: Bool {
        let hasActiveRewrites = rewrites.contains {
            $0.enabled && !$0.pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let hasActiveBody = bodyRewrites.contains {
            $0.enabled && !$0.urlPattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        let hasActiveScripts = scripts.contains {
            $0.enabled
                && !$0.pattern.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                && !$0.scriptContent.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
        return (enabled && (hasCA || expectsKeychainCAKey) && !hostnames.isEmpty) || hasActiveRewrites || hasActiveBody || hasActiveScripts
    }

    /// Compresses `MitMConfig` (including scripts & body rewrites) with `zlib` + Base64
    /// to keep `providerConfiguration` strictly under Apple's 512 KiB cap.
    public func encodeCompressed() -> String? {
        guard let raw = try? JSONEncoder().encode(self),
              let compressed = try? (raw as NSData).compressed(using: .zlib) as Data else {
            return nil
        }
        return compressed.base64EncodedString()
    }

    public static func decodeCompressed(_ b64: String) -> MitMConfig? {
        guard let raw = BoundedDecompression.decodeBase64Zlib(b64),
              let cfg = try? JSONDecoder().decode(MitMConfig.self, from: raw) else {
            return nil
        }
        // Entry-count ceilings so a decoded config cannot itself
        // become the memory problem (audit P0-9).
        guard cfg.hostnames.count <= 4096,
              cfg.rewrites.count <= 1024,
              cfg.bodyRewrites.count <= 1024,
              cfg.scripts.count <= 512,
              cfg.scripts.allSatisfy({ $0.scriptContent.count <= 1_048_576 }) else {
            return nil
        }
        return cfg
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
