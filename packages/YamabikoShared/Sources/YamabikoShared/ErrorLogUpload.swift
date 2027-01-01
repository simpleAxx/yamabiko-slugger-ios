import Foundation

/// Resolves where diagnostic error logs are uploaded.
///
/// The panel endpoint is `POST /sub/<subscription-token>/error-logs`;
/// authentication is the token in the URL, no request header is required.
/// The panel also accepts the legacy `POST /<legacy-token>/error-logs`
/// form, but the client always derives the `/sub/...` form: it rides the
/// `/sub/*` wildcard route, whereas the legacy route depends on an explicit
/// path allowlist that once omitted `error-logs` and 404'd uploads.
/// Because the subscription
/// URL the user already configured embeds that same token, the upload URL
/// can be derived from it with zero extra configuration. A manually entered
/// upload URL always wins (compatibility with existing setups).
public enum ErrorLogUploadResolver {

    /// Derives `.../sub/<token>/error-logs` from a subscription URL such as
    /// `https://panel.example/sub/<token>/nodes.txt`. A legacy subscription
    /// URL (`https://panel.example/<token>/nodes.txt`) derives the same
    /// `/sub/<token>/error-logs` form, never the legacy `/<token>/...` form.
    ///
    /// Returns nil when the subscription URL does not look like a panel
    /// subscription URL (non-HTTPS, no host, no token segment), so callers
    /// never upload diagnostics to an arbitrary derived endpoint.
    public static func derivedURL(subscriptionURL: String) -> URL? {
        let trimmed = subscriptionURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              var comps = URLComponents(string: trimmed),
              comps.scheme?.lowercased() == "https",
              let host = comps.host, !host.isEmpty else {
            return nil
        }
        let segments = comps.path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        let baseSegments: [String]
        if let subIdx = segments.firstIndex(of: "sub") {
            // /sub/<token>/... — token is the segment right after "sub".
            guard subIdx + 1 < segments.count else { return nil }
            let token = segments[subIdx + 1]
            guard isPlausibleToken(token) else { return nil }
            baseSegments = Array(segments[...(subIdx + 1)])
        } else if segments.last == "nodes.txt", segments.count >= 2 {
            // Legacy /<token>/nodes.txt — still derive the /sub/ form (see
            // type doc): the panel accepts both, /sub/* routing is sturdier.
            let token = segments[segments.count - 2]
            guard isPlausibleToken(token) else { return nil }
            baseSegments = ["sub", token]
        } else {
            return nil
        }
        comps.path = "/" + (baseSegments + ["error-logs"]).joined(separator: "/")
        comps.query = nil
        comps.fragment = nil
        comps.user = nil
        comps.password = nil
        return comps.url
    }

    /// Manual URL takes precedence, EXCEPT a stale panel-style manual URL:
    /// same host as the subscription, path .../error-logs, but a token that
    /// no longer matches the subscription token (e.g. after token rotation).
    /// That residue 404s forever, so the derived URL wins and callers should
    /// clear the stale manual value.
    public static func resolve(manualURL: String, subscriptionURL: String) -> URL? {
        let manual = manualURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let derived = derivedURL(subscriptionURL: subscriptionURL)
        if !manual.isEmpty, var comps = URLComponents(string: manual),
           let host = comps.host, !host.isEmpty {
            let scheme = comps.scheme?.lowercased() ?? ""
            let loopback = host == "127.0.0.1" || host.lowercased() == "localhost"
            // Diagnostics carry auth material: https only
            // (loopback http allowed for local panel dev).
            guard scheme == "https" || (scheme == "http" && loopback) else {
                return derived
            }
            comps.user = nil
            comps.password = nil
            comps.fragment = nil
            guard let url = comps.url else { return derived }
            if let derived, isStalePanelURL(url, derived: derived) { return derived }
            return url
        }
        return derived
    }

    public static func isStalePanelURL(_ manual: URL, derived: URL) -> Bool {
        guard manual.scheme?.lowercased() == derived.scheme?.lowercased(),
              manual.host?.lowercased() == derived.host?.lowercased(),
              (manual.port ?? 443) == (derived.port ?? 443),
              manual.path.hasSuffix("/error-logs"), manual != derived else { return false }
        return true
    }

    private static func isPlausibleToken(_ s: String) -> Bool {
        // Panel tokens are long opaque strings; reject obvious non-tokens so a
        // random ".../sub/x/..." URL does not become an upload target.
        guard s.count >= 8, s != "error-logs", s != "nodes.txt" else { return false }
        return s.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." || $0 == "~" }
    }
}

/// Throttling / de-duplication policy for *automatic* error-log uploads.
///
/// Manual uploads bypass this entirely. Automatic uploads are deliberately
/// low-disturbance: at most one per `minInterval`, and an identical report
/// is not re-sent within `dedupInterval`.
public struct ErrorLogUploadThrottle: Equatable, Sendable {
    public var minInterval: TimeInterval
    public var dedupInterval: TimeInterval
    public private(set) var lastUploadAt: Date?
    public private(set) var lastReportHash: String?

    public init(minInterval: TimeInterval = 30 * 60,
                dedupInterval: TimeInterval = 6 * 60 * 60,
                lastUploadAt: Date? = nil,
                lastReportHash: String? = nil) {
        self.minInterval = minInterval
        self.dedupInterval = dedupInterval
        self.lastUploadAt = lastUploadAt
        self.lastReportHash = lastReportHash
    }

    public func shouldUpload(reportHash: String, now: Date) -> Bool {
        guard let last = lastUploadAt else { return true }
        let elapsed = now.timeIntervalSince(last)
        if elapsed < minInterval { return false }
        if reportHash == lastReportHash, elapsed < dedupInterval { return false }
        return true
    }

    public mutating func recordUpload(reportHash: String, now: Date) {
        lastUploadAt = now
        lastReportHash = reportHash
    }

    /// Stable, dependency-free fingerprint (FNV-1a 64-bit, hex) used only
    /// for de-duplication, not for security.
    public static func fingerprint(_ text: String) -> String {
        var hash: UInt64 = 0xcbf29ce484222325
        for byte in text.utf8 {
            hash ^= UInt64(byte)
            hash = hash &* 0x100000001b3
        }
        return String(hash, radix: 16)
    }
}
