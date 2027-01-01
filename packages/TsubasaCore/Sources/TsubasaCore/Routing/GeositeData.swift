// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

/// Parsed reference from a `geosite` rule value, e.g. `netflix`, `cn`,
/// `geolocation-!cn` (negated: everything NOT in `geolocation-cn`),
/// `!cn`, `google@ads` / `google@!ads` (v2fly attribute filter).
public struct GeositeRuleRef: Equatable, Sendable {
    /// Normalized full value as written in the rule (lowercased), e.g. `geolocation-!cn`.
    public let value: String
    /// Key of the packed category data this rule needs, e.g. `geolocation-cn`, `google@ads`.
    /// Negation is a match-time inversion, so it is not part of the data key.
    public let baseKey: String
    /// Category file name without attribute filters, e.g. `geolocation-cn`, `google`.
    public let category: String
    public let negated: Bool
    /// Attributes an entry must carry (`@ads` -> `ads`).
    public let requiredAttributes: [String]
    /// Attributes an entry must not carry (`@!ads` -> `ads`).
    public let excludedAttributes: [String]

    public static func parse(_ raw: String) -> GeositeRuleRef? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !s.isEmpty, s.count <= 256, !s.contains(" "), !s.contains("/") else { return nil }
        var negated = false
        if s.hasPrefix("!") {
            negated = true
            s = String(s.dropFirst())
        } else if let range = s.range(of: "-!") {
            // `geolocation-!cn` is the community spelling of NOT(geolocation-cn).
            negated = true
            s = String(s[..<range.lowerBound]) + "-" + String(s[range.upperBound...])
        }
        let parts = s.split(separator: "@", omittingEmptySubsequences: false).map(String.init)
        guard let category = parts.first, GeositeData.isValidCategoryName(category) else { return nil }
        var required: [String] = []
        var excluded: [String] = []
        for attr in parts.dropFirst() {
            if attr.hasPrefix("!") {
                let name = String(attr.dropFirst())
                guard GeositeData.isValidCategoryName(name) else { return nil }
                excluded.append(name)
            } else {
                guard GeositeData.isValidCategoryName(attr) else { return nil }
                required.append(attr)
            }
        }
        let baseKey = parts.joined(separator: "@")
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return GeositeRuleRef(
            value: value,
            baseKey: baseKey,
            category: category,
            negated: negated,
            requiredAttributes: required,
            excludedAttributes: excluded
        )
    }
}

/// One geosite category after include-resolution and minimization.
/// This is the unit the App downloads/packs and the extension only reads.
public struct GeositeCategoryData: Equatable, Sendable {
    public var name: String            // baseKey, e.g. `netflix`, `google@ads`
    public var suffixes: [String]      // sorted, parent-covered entries removed
    public var fullDomains: [String]   // sorted
    public var keywords: [String]      // sorted
    public var droppedRegexpCount: Int

    public init(name: String, suffixes: [String] = [], fullDomains: [String] = [],
                keywords: [String] = [], droppedRegexpCount: Int = 0) {
        self.name = name
        self.suffixes = suffixes
        self.fullDomains = fullDomains
        self.keywords = keywords
        self.droppedRegexpCount = droppedRegexpCount
    }

    public var entryCount: Int { suffixes.count + fullDomains.count + keywords.count }
    public var isEmpty: Bool { entryCount == 0 }

    /// Sorts, dedupes and drops entries already covered by a broader entry in
    /// the same category (a suffix covers its sub-suffixes and full domains;
    /// a keyword covers keywords containing it). Verdict-preserving; this is
    /// what keeps big categories (`cn`) packable under the NE config cap.
    public func minimized() -> GeositeCategoryData {
        let suffixSet = Set(suffixes.map { GeositeData.normalizeDomain($0) }.filter { !$0.isEmpty })
        var keptSuffixes: [String] = []
        for s in suffixSet.sorted() {
            if !Self.hasParent(in: suffixSet, of: s) { keptSuffixes.append(s) }
        }
        let keptSet = Set(keptSuffixes)
        var keptFull: [String] = []
        for d in Set(fullDomains.map { GeositeData.normalizeDomain($0) }.filter { !$0.isEmpty }).sorted() {
            if keptSet.contains(d) || Self.hasParent(in: keptSet, of: d) { continue }
            keptFull.append(d)
        }
        var kws = Array(Set(keywords.map { $0.lowercased() }.filter { !$0.isEmpty })).sorted()
        if kws.count <= 2000 {
            let allKws = kws
            kws = allKws.filter { kw in !allKws.contains { other in other != kw && kw.contains(other) } }
        }
        return GeositeCategoryData(name: name, suffixes: keptSuffixes, fullDomains: keptFull,
                                   keywords: kws, droppedRegexpCount: droppedRegexpCount)
    }

    private static func hasParent(in set: Set<String>, of domain: String) -> Bool {
        var cur = domain
        while let dot = cur.firstIndex(of: ".") {
            cur = String(cur[cur.index(after: dot)...])
            if set.contains(cur) { return true }
        }
        return false
    }

    // MARK: - Packed format `YGS1`
    //
    // Text framing, then zlib + base64 (same primitives as `YMR1` payload):
    //   YGS1
    //   <name>
    //   s <count>   followed by front-coded suffix lines
    //   d <count>   followed by front-coded full-domain lines
    //   k <count>   followed by front-coded keyword lines
    // Front-coding: each line is `<sharedPrefixChars>:<rest>` against the
    // previous entry in the same section (entries are sorted). Sorted domain
    // lists share long prefixes, so this plus zlib is markedly smaller than
    // one-domain-per-line before compression.

    public func packedBase64() -> String? {
        var lines: [String] = ["YGS1", name]
        for (tag, entries) in [("s", suffixes), ("d", fullDomains), ("k", keywords)] {
            lines.append("\(tag) \(entries.count)")
            var prev = ""
            for entry in entries {
                let shared = zip(prev, entry).prefix { $0 == $1 }.count
                lines.append("\(shared):\(String(entry.dropFirst(shared)))")
                prev = entry
            }
        }
        guard let raw = lines.joined(separator: "\n").data(using: .utf8),
              let compressed = try? (raw as NSData).compressed(using: .zlib) as Data else {
            return nil
        }
        return compressed.base64EncodedString()
    }

    public static func unpack(base64: String) -> GeositeCategoryData? {
        guard let raw = BoundedDecompression.decodeBase64Zlib(base64),
              let text = String(data: raw, encoding: .utf8) else {
            return nil
        }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard lines.count >= 2, lines[0] == "YGS1", !lines[1].isEmpty,
              lines[1].count <= 128 else { return nil }
        var idx = 2
        var sections: [String: [String]] = [:]
        var total = 0
        for tag in ["s", "d", "k"] {
            guard idx < lines.count else { return nil }
            let header = lines[idx].split(separator: " ")
            idx += 1
            guard header.count == 2, String(header[0]) == tag,
                  let count = Int(header[1]), count >= 0, count <= 400_000 else { return nil }
            // Keywords are matched by linear `contains`; cap them far
            // below suffix/full counts (audit D15).
            if tag == "k" && count > 20_000 { return nil }
            total += count
            guard total <= 400_000, idx + count <= lines.count else { return nil }
            var entries: [String] = []
            entries.reserveCapacity(count)
            var prev = ""
            for _ in 0..<count {
                let line = lines[idx]
                idx += 1
                guard let colon = line.firstIndex(of: ":"),
                      let shared = Int(line[..<colon]), shared >= 0, shared <= prev.count else { return nil }
                let entry = String(prev.prefix(shared)) + String(line[line.index(after: colon)...])
                // Entries must be normalized (lowercase, no framing
                // chars) and strictly sorted — front-coding assumes
                // it, and the matcher compares against lowercase hosts.
                guard !entry.isEmpty, entry.count <= 253,
                      entry == entry.lowercased(),
                      !entry.contains(" "), prev.isEmpty || entry > prev else { return nil }
                entries.append(entry)
                prev = entry
            }
            sections[tag] = entries
        }
        return GeositeCategoryData(
            name: lines[1],
            suffixes: sections["s"] ?? [],
            fullDomains: sections["d"] ?? [],
            keywords: sections["k"] ?? []
        )
    }
}

/// Read-only matcher built once per category when the extension applies a payload.
public struct GeositeMatcher: Sendable {
    public let data: GeositeCategoryData
    private let suffixSet: Set<String>
    private let fullSet: Set<String>

    public init(data: GeositeCategoryData) {
        self.data = data
        self.suffixSet = Set(data.suffixes)
        self.fullSet = Set(data.fullDomains)
    }

    /// Returns the matched entry as `suffix:x` / `full:x` / `keyword:x`, or nil.
    public func match(host: String) -> String? {
        guard !host.isEmpty, host.count <= 253 else { return nil }
        if fullSet.contains(host) { return "full:\(host)" }
        var cur = host
        while true {
            if suffixSet.contains(cur) { return "suffix:\(cur)" }
            guard let dot = cur.firstIndex(of: ".") else { break }
            cur = String(cur[cur.index(after: dot)...])
        }
        for kw in data.keywords where host.contains(kw) {
            return "keyword:\(kw)"
        }
        return nil
    }
}

public enum GeositeData {
    /// Daily refresh cadence shared by geosite categories and list URLs.
    public static let refreshInterval: TimeInterval = 24 * 3600
    /// `cn` alone resolves through 363 include files and
    /// `category-ads-all` through 209; the old 128 cap silently truncated
    /// those categories to whichever third of the graph DFS reached first.
    public static let maxIncludeFiles = 512
    /// Concurrent category-file fetches during include resolution. The
    /// sequential walk needed minutes for `cn` on a slow link, so the
    /// pre-connect refresh timed out / was killed and no data landed.
    public static let resolveConcurrency = 16
    public static let maxIncludeDepth = 8
    public static let maxEntries = 400_000

    /// App-side cache record for one packed category.
    public struct CacheEntry: Codable, Equatable, Sendable {
        public var packedBase64: String
        public var fetchedAt: Double
        public var source: String
        public var entryCount: Int

        public init(packedBase64: String, fetchedAt: Double, source: String, entryCount: Int) {
            self.packedBase64 = packedBase64
            self.fetchedAt = fetchedAt
            self.source = source
            self.entryCount = entryCount
        }

        public func isStale(now: Date = Date(), interval: TimeInterval = GeositeData.refreshInterval) -> Bool {
            guard fetchedAt.isFinite, fetchedAt > 0 else { return true }
            let iv = interval.isFinite && interval > 0 ? interval : GeositeData.refreshInterval
            return now.timeIntervalSince1970 - fetchedAt >= iv
        }
    }

    public static func isValidCategoryName(_ s: String) -> Bool {
        guard !s.isEmpty, s.count <= 64 else { return false }
        // `!` is part of real category file names (`category-ai-!cn`,
        // included by `geolocation-!cn`); rejecting it silently dropped
        // those subtrees from the resolved data.
        return s.allSatisfy { $0.isLowercase || $0.isNumber || $0 == "-" || $0 == "_" || $0 == "!" }
    }

    public static func normalizeDomain(_ raw: String) -> String {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if s.hasPrefix("*.") { s = String(s.dropFirst(2)) }
        if s.hasPrefix("+.") { s = String(s.dropFirst(2)) }
        while s.hasPrefix(".") { s = String(s.dropFirst()) }
        while s.hasSuffix(".") { s = String(s.dropLast()) }
        return s
    }

    /// Download sources for a category, best first. v2fly is the canonical
    /// geosite source (one file per category, `include:` graph); the
    /// Loyalsoldier clash-rules mirror is a plain-list fallback that only
    /// carries some categories. Both are public community data; a failed
    /// fetch keeps whatever is cached.
    public static func sourceURLs(category: String) -> [(source: String, url: URL)] {
        guard isValidCategoryName(category) else { return [] }
        var out: [(String, URL)] = []
        if let u = URL(string: "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/\(category)") {
            out.append(("v2fly", u))
        }
        if let u = URL(string: "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/release/\(category).txt") {
            out.append(("loyalsoldier", u))
        }
        return out
    }

    public static func includeURL(category: String) -> URL? {
        includeURLs(category: category).first
    }

    /// Mirrors for one v2fly category file, best first. raw.githubusercontent
    /// is frequently unreachable/slow from the client network; the jsDelivr
    /// mirrors serve the same repo and are what the rule lists already use.
    /// The App additionally tries the panel's geosite proxy before these.
    public static func includeURLs(category: String) -> [URL] {
        guard isValidCategoryName(category) else { return [] }
        let encoded = category.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? category
        return [
            "https://testingcf.jsdelivr.net/gh/v2fly/domain-list-community@master/data/\(encoded)",
            "https://cdn.jsdelivr.net/gh/v2fly/domain-list-community@master/data/\(encoded)",
            "https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/\(encoded)",
        ].compactMap { URL(string: $0) }
    }

    // MARK: - v2fly domain-list-community parsing

    public struct ParsedEntry: Equatable, Sendable {
        public var kind: String   // suffix | full | keyword | regexp
        public var value: String
        public var attributes: Set<String>
    }

    public struct ParsedInclude: Equatable, Sendable {
        public var name: String
        public var requiredAttributes: Set<String>
        public var excludedAttributes: Set<String>
    }

    public struct ParsedFile: Equatable, Sendable {
        public var entries: [ParsedEntry] = []
        public var includes: [ParsedInclude] = []
    }

    /// Parses one v2fly `data/<category>` file: `domain:` (prefix optional),
    /// `full:`, `keyword:`, `regexp:`, `include:<name> [@attr] [@-attr]`,
    /// trailing `@attr` tags, `#` comments anywhere on the line.
    public static func parseV2Fly(_ text: String) -> ParsedFile {
        var out = ParsedFile()
        guard text.utf8.count <= 8 * 1024 * 1024 else { return out }
        for rawLine in text.components(separatedBy: .newlines) {
            if out.entries.count + out.includes.count > maxEntries { break }
            var line = rawLine
            if let hash = line.firstIndex(of: "#") {
                line = String(line[..<hash])
            }
            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard let head = tokens.first else { continue }
            let attrTokens = tokens.dropFirst().filter { $0.hasPrefix("@") }
            if head.hasPrefix("include:") {
                let name = String(head.dropFirst("include:".count)).lowercased()
                guard isValidCategoryName(name) else { continue }
                var required = Set<String>()
                var excluded = Set<String>()
                for t in attrTokens {
                    let attr = String(t.dropFirst()).lowercased()
                    if attr.hasPrefix("-") {
                        excluded.insert(String(attr.dropFirst()))
                    } else if attr.hasPrefix("!") {
                        excluded.insert(String(attr.dropFirst()))
                    } else {
                        required.insert(attr)
                    }
                }
                out.includes.append(ParsedInclude(name: name, requiredAttributes: required,
                                                  excludedAttributes: excluded))
                continue
            }
            let attrs = Set(attrTokens.map { String($0.dropFirst()).lowercased() })
            if head.hasPrefix("full:") {
                let v = normalizeDomain(String(head.dropFirst(5)))
                if !v.isEmpty { out.entries.append(ParsedEntry(kind: "full", value: v, attributes: attrs)) }
            } else if head.hasPrefix("keyword:") {
                let v = String(head.dropFirst(8)).lowercased()
                if !v.isEmpty { out.entries.append(ParsedEntry(kind: "keyword", value: v, attributes: attrs)) }
            } else if head.hasPrefix("regexp:") {
                out.entries.append(ParsedEntry(kind: "regexp", value: String(head.dropFirst(7)), attributes: attrs))
            } else {
                let raw = head.hasPrefix("domain:") ? String(head.dropFirst(7)) : head
                let v = normalizeDomain(raw)
                if !v.isEmpty, !v.contains(":"), !v.contains("/") {
                    out.entries.append(ParsedEntry(kind: "suffix", value: v, attributes: attrs))
                }
            }
        }
        return out
    }

    /// Parses a plain domain list (Loyalsoldier clash-rules / Surge domain-set
    /// style): `+.example.com`, `.example.com`, `*.example.com` and bare
    /// `example.com` are all suffixes; classical `DOMAIN-SUFFIX,x` /
    /// `DOMAIN,x` / `DOMAIN-KEYWORD,x` lines are honoured; IP lines ignored.
    public static func parsePlainDomainList(_ text: String) -> [ParsedEntry] {
        var out: [ParsedEntry] = []
        guard text.utf8.count <= 8 * 1024 * 1024 else { return out }
        for rawLine in text.components(separatedBy: .newlines) {
            if out.count > maxEntries { break }
            var line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") { continue }
            if line.hasPrefix("-") { line = String(line.dropFirst()).trimmingCharacters(in: .whitespaces) }
            line = line.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            if line.contains(",") {
                let parts = line.split(separator: ",", maxSplits: 2).map {
                    $0.trimmingCharacters(in: .whitespaces)
                }
                guard parts.count >= 2 else { continue }
                switch parts[0].uppercased() {
                case "DOMAIN-SUFFIX":
                    let v = normalizeDomain(parts[1])
                    if !v.isEmpty { out.append(ParsedEntry(kind: "suffix", value: v, attributes: [])) }
                case "DOMAIN":
                    let v = normalizeDomain(parts[1])
                    if !v.isEmpty { out.append(ParsedEntry(kind: "full", value: v, attributes: [])) }
                case "DOMAIN-KEYWORD":
                    let v = parts[1].lowercased()
                    if !v.isEmpty { out.append(ParsedEntry(kind: "keyword", value: v, attributes: [])) }
                default:
                    continue
                }
                continue
            }
            let v = normalizeDomain(line)
            guard !v.isEmpty, !v.contains(":"), !v.contains("/"), !v.contains(" ") else { continue }
            out.append(ParsedEntry(kind: "suffix", value: v, attributes: []))
        }
        return out
    }

    // MARK: - Include resolution (App side; extension never fetches)

    /// Resolves a category through its `include:` graph. `fetch` returns the
    /// text of `data/<name>` or nil. Attribute filters from the rule value and
    /// from selective includes propagate down the graph. `regexp:` entries are
    /// counted and dropped (the extension does no regex matching). Returns nil
    /// when the root file cannot be fetched or resolves to zero entries, so
    /// callers keep the previous cache instead of wiping a working category.
    public static func resolve(
        ref: GeositeRuleRef,
        fetch: @escaping @Sendable (String) async -> String?
    ) async -> GeositeCategoryData? {
        var suffixes: [String] = []
        var fulls: [String] = []
        var keywords: [String] = []
        var droppedRegexp = 0
        var fileCache: [String: ParsedFile?] = [:]
        var visited = Set<String>()
        var fetchedFiles = 0

        // Breadth-first by include depth, fetching each level's missing
        // files concurrently: `cn` is 363 files, and the old sequential
        // DFS took minutes on a slow link (and stopped at 128 files).
        typealias Job = (name: String, required: Set<String>, excluded: Set<String>, depth: Int)
        var level: [Job] = [
            (ref.category, Set(ref.requiredAttributes), Set(ref.excludedAttributes), 0)
        ]
        while !level.isEmpty {
            var jobs: [Job] = []
            for job in level {
                let signature = job.name + "|" + job.required.sorted().joined(separator: ",")
                    + "|" + job.excluded.sorted().joined(separator: ",")
                guard visited.insert(signature).inserted, job.depth <= maxIncludeDepth else { continue }
                jobs.append(job)
            }
            if jobs.isEmpty { break }

            // Fetch the files this level needs that are not cached yet.
            var missing: [String] = []
            for job in jobs where fileCache[job.name] == nil && !missing.contains(job.name) {
                guard fetchedFiles + missing.count < maxIncludeFiles else { break }
                missing.append(job.name)
            }
            if !missing.isEmpty {
                fetchedFiles += missing.count
                let fetched = await withTaskGroup(of: (String, ParsedFile?).self) { group in
                    var inFlight = 0
                    var iterator = missing.makeIterator()
                    func enqueueNext() {
                        guard inFlight < resolveConcurrency, let name = iterator.next() else { return }
                        inFlight += 1
                        group.addTask {
                            if let text = await fetch(name) {
                                return (name, parseV2Fly(text))
                            }
                            return (name, nil)
                        }
                    }
                    for _ in 0..<resolveConcurrency { enqueueNext() }
                    var out: [(String, ParsedFile?)] = []
                    while let item = await group.next() {
                        inFlight -= 1
                        out.append(item)
                        enqueueNext()
                    }
                    return out
                }
                for (name, parsed) in fetched {
                    // `.some` so a failed fetch is cached as nil instead of
                    // removing the key and being refetched at every level.
                    fileCache[name] = .some(parsed)
                }
            }

            var next: [Job] = []
            for job in jobs {
                guard let file = fileCache[job.name] ?? nil else {
                    if job.depth == 0 { return nil }
                    continue
                }
                for entry in file.entries {
                    guard job.required.isSubset(of: entry.attributes),
                          job.excluded.isDisjoint(with: entry.attributes) else { continue }
                    switch entry.kind {
                    case "suffix": suffixes.append(entry.value)
                    case "full": fulls.append(entry.value)
                    case "keyword": keywords.append(entry.value)
                    case "regexp": droppedRegexp += 1
                    default: continue
                    }
                    if suffixes.count + fulls.count + keywords.count > maxEntries { break }
                }
                for inc in file.includes where next.count < maxIncludeFiles * 2 {
                    next.append((
                        name: inc.name,
                        required: job.required.union(inc.requiredAttributes),
                        excluded: job.excluded.union(inc.excludedAttributes),
                        depth: job.depth + 1
                    ))
                }
            }
            level = next
        }
        let data = GeositeCategoryData(
            name: ref.baseKey, suffixes: suffixes, fullDomains: fulls,
            keywords: keywords, droppedRegexpCount: droppedRegexp
        ).minimized()
        return data.isEmpty ? nil : data
    }

    /// Fallback path when the v2fly file is unreachable: build the category
    /// from a plain domain list. Attribute-filtered refs cannot be satisfied
    /// by a plain list, so they return nil (caller keeps old cache).
    /// Builds category data from the panel's flattened geosite file
    /// (`/geosite-resolved/<name>`): plain v2fly lines with attributes
    /// preserved and no `include:` left. The rule's own `@attr` filter is
    /// applied here. Returns nil when the text still contains includes
    /// (not actually resolved) or yields no entries, so callers fall back
    /// to client-side include resolution.
    public static func categoryFromResolved(ref: GeositeRuleRef, text: String) -> GeositeCategoryData? {
        let parsed = parseV2Fly(text)
        guard parsed.includes.isEmpty else { return nil }
        let required = Set(ref.requiredAttributes)
        let excluded = Set(ref.excludedAttributes)
        var suffixes: [String] = []
        var fulls: [String] = []
        var keywords: [String] = []
        var droppedRegexp = 0
        for entry in parsed.entries {
            guard required.isSubset(of: entry.attributes),
                  excluded.isDisjoint(with: entry.attributes) else { continue }
            switch entry.kind {
            case "suffix": suffixes.append(entry.value)
            case "full": fulls.append(entry.value)
            case "keyword": keywords.append(entry.value)
            case "regexp": droppedRegexp += 1
            default: continue
            }
            if suffixes.count + fulls.count + keywords.count > maxEntries { break }
        }
        let data = GeositeCategoryData(
            name: ref.baseKey, suffixes: suffixes, fullDomains: fulls,
            keywords: keywords, droppedRegexpCount: droppedRegexp
        ).minimized()
        return data.isEmpty ? nil : data
    }

    public static func categoryFromPlainList(ref: GeositeRuleRef, text: String) -> GeositeCategoryData? {
        guard ref.requiredAttributes.isEmpty, ref.excludedAttributes.isEmpty else { return nil }
        var suffixes: [String] = []
        var fulls: [String] = []
        var keywords: [String] = []
        for entry in parsePlainDomainList(text) {
            switch entry.kind {
            case "suffix": suffixes.append(entry.value)
            case "full": fulls.append(entry.value)
            case "keyword": keywords.append(entry.value)
            default: continue
            }
            if suffixes.count + fulls.count + keywords.count > maxEntries { break }
        }
        let data = GeositeCategoryData(name: ref.baseKey, suffixes: suffixes,
                                       fullDomains: fulls, keywords: keywords).minimized()
        return data.isEmpty ? nil : data
    }
}
