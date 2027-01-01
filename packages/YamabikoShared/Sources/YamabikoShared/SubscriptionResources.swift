import Foundation

/// Derives the panel-hosted rule/module resource URLs from the subscription
/// URL the user already configured, so one subscription entry loads nodes,
/// the rule pack and remote modules together.
///
/// The panel serves these beside `nodes.txt` under the same token:
/// `GET /sub/<token>/rules.json`, `.../<name>.sgmodule`, `.../<name>.js`
/// and `.../china-ip.txt` (legacy `/<token>/...` form also accepted).
/// Like the error-log endpoint, the client always derives the `/sub/...`
/// form because it rides the wildcard route instead of the legacy path
/// allowlist that has repeatedly 404'd newly added resources.
///
/// A manually entered external rule URL still wins; only an empty value or
/// a stale panel URL (same host, panel resource name, old token after a
/// rotation) is replaced by the subscription-derived address. Module
/// source URLs hosted on the same panel get their token rewritten the
/// same way, so a token rotation no longer strands installed modules.
public enum SubscriptionResources {

    /// File names the panel serves from its rules directory.
    public static func isPanelResourceName(_ name: String) -> Bool {
        name == "rules.json" || name == "china-ip.txt"
            || name.hasSuffix(".sgmodule") || name.hasSuffix(".js")
    }

    /// `https://panel.example/sub/<token>` base derived from a subscription
    /// URL (`.../sub/<token>/nodes.txt` or legacy `.../<token>/nodes.txt`).
    /// Nil when the URL does not look like a panel subscription URL.
    public static func panelBaseURL(subscriptionURL: String) -> URL? {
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
            guard subIdx + 1 < segments.count else { return nil }
            let token = segments[subIdx + 1]
            guard isPlausibleToken(token) else { return nil }
            baseSegments = Array(segments[...(subIdx + 1)])
        } else if segments.last == "nodes.txt", segments.count >= 2 {
            let token = segments[segments.count - 2]
            guard isPlausibleToken(token) else { return nil }
            baseSegments = ["sub", token]
        } else {
            return nil
        }
        comps.path = "/" + baseSegments.joined(separator: "/")
        comps.query = nil
        comps.fragment = nil
        comps.user = nil
        comps.password = nil
        return comps.url
    }

    /// Panel-proxied geosite category file: `<panelBase>/geosite/<name>`.
    /// The panel caches v2fly category files server-side, so the client
    /// does not depend on raw.githubusercontent.com being reachable for
    /// the hundreds of files a category like `cn` resolves through.
    public static func geositeFileURL(subscriptionURL: String, category: String) -> URL? {
        guard let name = validGeositeName(category),
              let base = panelBaseURL(subscriptionURL: subscriptionURL) else {
            return nil
        }
        return base.appendingPathComponent("geosite").appendingPathComponent(name)
    }

    /// Panel-resolved geosite category: `<panelBase>/geosite-resolved/<name>`.
    /// The panel flattens the whole v2fly `include:` graph server-side
    /// (363 files for `cn`) into one file, so the client downloads a
    /// category in a single request instead of hundreds of proxied files
    /// that serially timed out. Attributes are preserved in the flat file;
    /// the client still applies its own `@attr` rule filter locally.
    public static func geositeResolvedURL(subscriptionURL: String, category: String) -> URL? {
        guard let name = validGeositeName(category),
              let base = panelBaseURL(subscriptionURL: subscriptionURL) else {
            return nil
        }
        return base.appendingPathComponent("geosite-resolved").appendingPathComponent(name)
    }

    /// Panel-hosted GeoIP CN CIDR list: `<panelBase>/china-ip.txt`.
    /// First source for the GeoIP download button; public gaoyifan
    /// mirrors are the fallback when the panel is unreachable.
    public static func chinaIPURL(subscriptionURL: String) -> URL? {
        panelBaseURL(subscriptionURL: subscriptionURL)?
            .appendingPathComponent("china-ip.txt")
    }

    private static func validGeositeName(_ category: String) -> String? {
        let name = category.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !name.isEmpty, name.count <= 64,
              name.allSatisfy({ $0.isLowercase || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "!" }) else {
            return nil
        }
        return name
    }

    /// Rule-pack address that rides along with the subscription:
    /// `<panelBase>/rules.json`.
    public static func derivedRulePackURL(subscriptionURL: String) -> URL? {
        panelBaseURL(subscriptionURL: subscriptionURL)?
            .appendingPathComponent("rules.json")
    }

    /// Resolves which rule-pack URL a subscription refresh should load.
    /// Empty manual value → derived. Stale panel URL (same host as the
    /// subscription, panel resource name, different token) → derived, so
    /// token rotation self-heals. Any other manual URL wins unchanged.
    public static func resolveRulePackURL(manualURL: String, subscriptionURL: String) -> URL? {
        let manual = manualURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let derived = derivedRulePackURL(subscriptionURL: subscriptionURL)
        guard !manual.isEmpty, var comps = URLComponents(string: manual),
              let host = comps.host, !host.isEmpty else {
            return derived
        }
        let scheme = comps.scheme?.lowercased() ?? ""
        let loopback = host == "127.0.0.1" || host.lowercased() == "localhost"
        guard scheme == "https" || (scheme == "http" && loopback) else {
            return derived
        }
        comps.user = nil
        comps.password = nil
        comps.fragment = nil
        guard let url = comps.url else { return derived }
        if let derived, url != derived,
           let rewritten = rewrittenPanelResourceURL(url, subscriptionURL: subscriptionURL),
           rewritten == derived {
            return derived
        }
        return url
    }

    /// Rewrites a same-panel resource URL onto the current subscription
    /// token, preserving the file name: `.../sub/<old>/x.sgmodule` and
    /// legacy `.../<old>/x.sgmodule` both become
    /// `.../sub/<current>/x.sgmodule`. Returns nil when the URL is not a
    /// panel resource on the subscription host (external module/rule
    /// hosts are never touched), or when it already carries the current
    /// token in `/sub/` form.
    public static func rewrittenPanelResourceURL(_ url: URL, subscriptionURL: String) -> URL? {
        guard let base = panelBaseURL(subscriptionURL: subscriptionURL),
              url.scheme?.lowercased() == "https",
              (url.port ?? 443) == (base.port ?? 443),
              url.host?.lowercased() == base.host?.lowercased() else {
            return nil
        }
        let segments = url.path.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard let name = segments.last, isPanelResourceName(name) else { return nil }
        // Panel resource shape: [sub, token, name] or legacy [token, name],
        // optionally under files/. Anything deeper is not the rules dir.
        let shape = Array(segments.dropLast())
        let isPanelShape: Bool
        if shape.count == 2, shape[0] == "sub" {
            isPanelShape = isPlausibleToken(shape[1])
        } else if shape.count == 3, shape[0] == "sub", shape[2] == "files" {
            isPanelShape = isPlausibleToken(shape[1])
        } else if shape.count == 1 {
            isPanelShape = isPlausibleToken(shape[0])
        } else {
            isPanelShape = false
        }
        guard isPanelShape else { return nil }
        let rewritten = base.appendingPathComponent(name)
        return rewritten == url ? nil : rewritten
    }

    private static func isPlausibleToken(_ s: String) -> Bool {
        guard s.count >= 8, s != "error-logs", s != "nodes.txt",
              !isPanelResourceName(s) else { return false }
        return s.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "." || $0 == "~" }
    }
}
