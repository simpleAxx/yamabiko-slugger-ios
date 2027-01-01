import Foundation
import TsubasaCore

/// Parses Surge (`.sgmodule`), Shadowrocket (`.module`), Loon (`.plugin`), and Quantumult X
/// rewrite/script modules into `YamabikoModule` definitions.
public enum ModuleParser {
    public static func parse(text: String, sourceURL: String = "") -> YamabikoModule? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        var name = ""
        var desc = ""
        var author = ""
        var rules: [RoutingRule] = []
        var mitmHostnames: [String] = []
        var rewrites: [RewriteRuleItem] = []
        var bodyRewrites: [BodyRewriteRule] = []
        var scripts: [ModuleScriptItem] = []

        var section = ""
        var collectingHostname = false

        let lines = trimmed.components(separatedBy: .newlines)
        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }

            // Metadata headers (`#!name=...`, `#!desc=...`, `#!author=...`)
            if line.hasPrefix("#!") {
                let meta = String(line.dropFirst(2))
                if let eq = meta.firstIndex(of: "=") {
                    let k = meta[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
                    let v = meta[meta.index(after: eq)...].trimmingCharacters(in: .whitespaces)
                    switch k {
                    case "name": name = v
                    case "desc", "description": desc = v
                    case "author": author = v
                    default: break
                    }
                }
                continue
            }

            if line.hasPrefix("#") || line.hasPrefix("//") || line.hasPrefix(";") {
                continue
            }

            // Section headers (`[Rule]`, `[URL Rewrite]`, `[Body Rewrite]`, `[Map Local]`, `[Script]`, `[MITM]`)
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces).lowercased()
                collectingHostname = false
                continue
            }

            switch section {
            case "mitm":
                let low = line.lowercased()
                if low.hasPrefix("hostname") && line.contains("=") {
                    if let eq = line.firstIndex(of: "=") {
                        let rhs = String(line[line.index(after: eq)...])
                        appendHostnames(rhs, into: &mitmHostnames)
                        collectingHostname = rhs.trimmingCharacters(in: .whitespaces).hasSuffix(",")
                    }
                } else if collectingHostname {
                    appendHostnames(line, into: &mitmHostnames)
                    collectingHostname = line.hasSuffix(",")
                }

            case "rule", "filter_local":
                let parts = line.split(separator: ",", maxSplits: 4, omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 2 else { continue }
                let kindRaw = parts[0].uppercased()
                let val = parts[1]
                let policy = parts.count >= 3 ? parts[2].uppercased() : "BLOCK"
                let action = mapAction(policy)

                if kindRaw == "URL-REGEX" {
                    let rKind = mapRejectKind(policy)
                    rewrites.append(RewriteRuleItem(enabled: true, pattern: val, replacement: "", kind: rKind))
                } else if kindRaw == "DOMAIN" || kindRaw == "HOST" {
                    rules.append(RoutingRule(kind: .domain, value: val, action: action))
                } else if kindRaw == "DOMAIN-SUFFIX" || kindRaw == "HOST-SUFFIX" {
                    rules.append(RoutingRule(kind: .suffix, value: val, action: action))
                } else if kindRaw == "DOMAIN-KEYWORD" || kindRaw == "HOST-KEYWORD" {
                    rules.append(RoutingRule(kind: .keyword, value: val, action: action))
                } else if kindRaw == "IP-CIDR" {
                    let noRes = parts.dropFirst(3).contains { $0.lowercased() == "no-resolve" }
                    rules.append(RoutingRule(kind: .cidr, value: val, action: action, noResolve: noRes))
                } else if kindRaw == "IP-CIDR6" || kindRaw == "IP6-CIDR" {
                    let noRes = parts.dropFirst(3).contains { $0.lowercased() == "no-resolve" }
                    rules.append(RoutingRule(kind: .cidr6, value: val, action: action, noResolve: noRes))
                } else if kindRaw == "GEOSITE" {
                    rules.append(RoutingRule(kind: .geosite, value: val.lowercased(), action: action))
                }

            case "url rewrite", "rewrite", "rewrite_local":
                if parseQXRewriteOrScript(
                    line,
                    rewrites: &rewrites,
                    bodyRewrites: &bodyRewrites,
                    scripts: &scripts
                ) {
                    continue
                }
                let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                guard parts.count >= 2 else { continue }
                if parts.count == 2 {
                    let k = mapRewriteKind(parts[1])
                    rewrites.append(RewriteRuleItem(enabled: true, pattern: parts[0], replacement: "", kind: k))
                } else if parts.count >= 3 {
                    let last = parts.last!.lowercased()
                    if last == "reject" || last == "reject-200" || last == "reject-img" || last == "reject-tinygif"
                        || last == "reject-dict" || last == "reject-array" || last == "reject-drop" || last == "reject-no-drop" {
                        rewrites.append(RewriteRuleItem(enabled: true, pattern: parts[0], replacement: "", kind: mapRewriteKind(last)))
                    } else if last == "302" || last == "307" || last == "header" || last == "url" {
                        let repl = parts[1] == "-" ? "" : parts[1]
                        rewrites.append(RewriteRuleItem(enabled: true, pattern: parts[0], replacement: repl, kind: mapRewriteKind(last)))
                    }
                    // Unknown rewrite action: skip instead of
                    // guessing a 302 redirect (I13).
                }

            case "map local":
                if let item = parseMapLocal(line) {
                    rewrites.append(item)
                }

            case "body rewrite":
                if let br = parseBodyRewrite(line) {
                    bodyRewrites.append(br)
                }

            case "script":
                if let sc = parseScriptLine(line) {
                    scripts.append(sc)
                }

            default:
                continue
            }
        }

        let hasContent = !rules.isEmpty || !rewrites.isEmpty || !bodyRewrites.isEmpty || !scripts.isEmpty || !mitmHostnames.isEmpty
        guard hasContent else { return nil }

        let fallbackName: String
        if !sourceURL.isEmpty, let u = URL(string: sourceURL) {
            fallbackName = u.deletingPathExtension().lastPathComponent
        } else {
            fallbackName = "导入模块"
        }

        return YamabikoModule(
            id: "mod-\(UUID().uuidString.prefix(8).lowercased())",
            enabled: true,
            name: name.isEmpty ? fallbackName : name,
            desc: desc,
            author: author,
            sourceURL: sourceURL,
            rawContent: trimmed,
            updatedAt: ISO8601DateFormatter().string(from: Date()),
            rules: rules,
            mitmHostnames: mitmHostnames,
            rewrites: rewrites,
            bodyRewrites: bodyRewrites,
            scripts: scripts
        )
    }

    private static func appendHostnames(_ rhs: String, into list: inout [String]) {
        var s = rhs
        s = s.replacingOccurrences(of: "%APPEND%", with: "", options: .caseInsensitive)
        s = s.replacingOccurrences(of: "%INSERT%", with: "", options: .caseInsensitive)
        for token in s.components(separatedBy: CharacterSet(charactersIn: ", \t")) {
            let clean = token.trimmingCharacters(in: .whitespacesAndNewlines)
            if !clean.isEmpty && !list.contains(clean) {
                list.append(clean)
            }
        }
    }

    private static func mapAction(_ policy: String) -> String {
        let p = policy.lowercased()
        if p.hasPrefix("lane:") {
            let spec = String(p.dropFirst(5)).trimmingCharacters(in: .whitespaces)
            let valid = !spec.isEmpty && spec.allSatisfy { $0.isLowercase || $0.isNumber || $0 == "-" || $0 == ">" || $0 == "." }
            return valid ? "lane:\(spec)" : "proxy"
        }
        if p.hasPrefix("reject") { return "block" }
        if p == "direct" { return "direct" }
        return "proxy"
    }

    private static func mapRejectKind(_ policy: String) -> RewriteKind {
        let p = policy.lowercased()
        if p.contains("dict") { return .rejectDict }
        if p.contains("array") { return .rejectArray }
        if p.contains("img") || p.contains("tinygif") { return .rejectImg }
        if p.contains("200") { return .reject200 }
        return .reject
    }

    private static func mapRewriteKind(_ raw: String) -> RewriteKind {
        switch raw.lowercased() {
        case "reject-200": return .reject200
        case "reject-img", "reject-tinygif": return .rejectImg
        case "reject-dict": return .rejectDict
        case "reject-array": return .rejectArray
        case "302", "header": return .redirect302
        case "307": return .redirect307
        case "url": return .url
        case "header-replace": return .headerReplace
        case "header-del": return .headerDel
        // Callers only pass known kinds; unknown maps to reject
        // (fail-closed) rather than a guessed redirect.
        default: return .reject
        }
    }

    private static func parseQXRewriteOrScript(
        _ line: String,
        rewrites: inout [RewriteRuleItem],
        bodyRewrites: inout [BodyRewriteRule],
        scripts: inout [ModuleScriptItem]
    ) -> Bool {
        let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard parts.count >= 3, parts[1].lowercased() == "url" else { return false }
        let pat = parts[0]
        let action = parts[2].lowercased()

        if action == "response-body", parts.count >= 5 {
            if let replIdx = parts.dropFirst(4).firstIndex(where: { $0.lowercased() == "response-body" }) {
                let matchPat = parts[3..<replIdx].joined(separator: " ")
                let repl = parts[(replIdx + 1)...].joined(separator: " ")
                bodyRewrites.append(BodyRewriteRule(urlPattern: pat, matchPattern: matchPat, replacement: repl, mode: "regex"))
                return true
            }
        }
        if action.hasPrefix("script-response-body") || action.hasPrefix("script-request-body") || action.hasPrefix("script-request-header") {
            let scriptPath = parts.count >= 4 ? parts[3] : ""
            let type = action.contains("request") ? "http-request" : "http-response"
            scripts.append(ModuleScriptItem(
                name: URL(string: scriptPath)?.deletingPathExtension().lastPathComponent ?? "script",
                type: type,
                pattern: pat,
                requiresBody: action.contains("body"),
                scriptURL: scriptPath.hasPrefix("http") ? scriptPath : "",
                scriptContent: decodeDataURLIfNeeded(scriptPath) ?? ""
            ))
            return true
        }
        if action == "302" || action == "307" {
            let target = parts.count >= 4 ? parts[3] : ""
            rewrites.append(RewriteRuleItem(enabled: true, pattern: pat, replacement: target, kind: action == "307" ? .redirect307 : .redirect302))
            return true
        }
        rewrites.append(RewriteRuleItem(enabled: true, pattern: pat, replacement: "", kind: mapRewriteKind(action)))
        return true
    }

    private static func parseMapLocal(_ line: String) -> RewriteRuleItem? {
        let parts = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard parts.count == 2 else { return nil }
        let pat = parts[0]
        let attrs = parts[1]
        var body = "{}"
        var status = 200
        var ctype = "application/json; charset=utf-8"

        if let val = extractAttr("data", from: attrs) {
            body = val
        }
        if let scStr = extractAttr("status-code", from: attrs), let sc = Int(scStr) {
            status = sc
        }
        if let hdr = extractAttr("header", from: attrs) {
            for seg in hdr.components(separatedBy: "|") {
                if let col = seg.firstIndex(of: ":") {
                    let k = seg[..<col].trimmingCharacters(in: .whitespaces).lowercased()
                    let v = seg[seg.index(after: col)...].trimmingCharacters(in: .whitespaces)
                    if k == "content-type" && !v.isEmpty { ctype = v }
                }
            }
        }
        let payload: [String: Any] = ["status": status, "contentType": ctype, "body": body]
        let jsonStr = (try? JSONSerialization.data(withJSONObject: payload)).flatMap { String(data: $0, encoding: .utf8) } ?? body
        return RewriteRuleItem(enabled: true, pattern: pat, replacement: jsonStr, kind: .mapLocal)
    }

    private static func parseBodyRewrite(_ line: String) -> BodyRewriteRule? {
        let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard parts.count >= 3 else { return nil }
        let kind = parts[0].lowercased()
        let urlPat = parts[1]
        if kind == "http-response-json-del" || kind == "json-del" {
            let paths = parts.dropFirst(2).joined(separator: ",")
            return BodyRewriteRule(urlPattern: urlPat, matchPattern: paths, replacement: "", mode: "json-del")
        }
        if kind == "http-response" || kind == "response-body" {
            let matchPat = parts[2]
            let repl = parts.count >= 4 ? parts.dropFirst(3).joined(separator: " ") : ""
            return BodyRewriteRule(urlPattern: urlPat, matchPattern: matchPat, replacement: repl, mode: "regex")
        }
        return nil
    }

    private static func parseScriptLine(_ line: String) -> ModuleScriptItem? {
        // Surge: `name = type=http-response, pattern=..., requires-body=1, script-path=..., argument=...`
        if let eq = line.firstIndex(of: "="), !line.lowercased().hasPrefix("http-response "), !line.lowercased().hasPrefix("http-request ") {
            let name = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
            let rhs = String(line[line.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
            let kv = parseKVList(rhs)
            guard let pat = kv["pattern"], !pat.isEmpty else { return nil }
            let scriptPath = kv["script-path"] ?? ""
            let inline = kv["script-content"] ?? decodeDataURLIfNeeded(scriptPath) ?? ""
            let type = (kv["type"] ?? "http-response").lowercased()
            let reqBody = (kv["requires-body"] ?? "true").lowercased()
            let maxSize = Int(kv["max-size"] ?? "") ?? 524_288
            return ModuleScriptItem(
                name: name.isEmpty ? "script" : name,
                type: type == "http-request" ? "http-request" : "http-response",
                pattern: pat,
                requiresBody: !(reqBody == "0" || reqBody == "false"),
                maxSize: maxSize,
                scriptURL: scriptPath.hasPrefix("http") ? scriptPath : "",
                scriptContent: inline,
                argument: kv["argument"] ?? ""
            )
        }

        // Loon: `http-response ^https://... script-path=https://...js, requires-body=true, tag=name`
        let parts = line.split(maxSplits: 2, whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard parts.count >= 3 else { return nil }
        let type = parts[0].lowercased()
        guard type == "http-response" || type == "http-request" else { return nil }
        let pat = parts[1]
        let kv = parseKVList(parts[2])
        let scriptPath = kv["script-path"] ?? ""
        let inline = kv["script-content"] ?? decodeDataURLIfNeeded(scriptPath) ?? ""
        let tag = kv["tag"] ?? URL(string: scriptPath)?.deletingPathExtension().lastPathComponent ?? "script"
        let reqBody = (kv["requires-body"] ?? "true").lowercased()
        let maxSize = Int(kv["max-size"] ?? "") ?? 524_288
        return ModuleScriptItem(
            name: tag,
            type: type,
            pattern: pat,
            requiresBody: !(reqBody == "0" || reqBody == "false"),
            maxSize: maxSize,
            scriptURL: scriptPath.hasPrefix("http") ? scriptPath : "",
            scriptContent: inline,
            argument: kv["argument"] ?? ""
        )
    }

    private static func parseKVList(_ text: String) -> [String: String] {
        var out: [String: String] = [:]
        var cur = ""
        var inQuotes = false
        var tokens: [String] = []
        for ch in text {
            if ch == "\"" {
                inQuotes.toggle()
                cur.append(ch)
            } else if ch == "," && !inQuotes {
                tokens.append(cur)
                cur = ""
            } else {
                cur.append(ch)
            }
        }
        if !cur.isEmpty { tokens.append(cur) }
        for tok in tokens {
            guard let eq = tok.firstIndex(of: "=") else { continue }
            let k = tok[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
            var v = tok[tok.index(after: eq)...].trimmingCharacters(in: .whitespaces)
            if v.hasPrefix("\"") && v.hasSuffix("\"") && v.count >= 2 {
                v = String(v.dropFirst().dropLast())
            }
            out[k] = v
        }
        return out
    }

    private static func extractAttr(_ key: String, from text: String) -> String? {
        let pattern = "(?:^|[,\\s])\(NSRegularExpression.escapedPattern(for: key))\\s*=\\s*(?:\"([^\"]*)\"|([^,\\s]+))"
        guard let rx = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
              let m = rx.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)) else {
            return nil
        }
        if m.range(at: 1).location != NSNotFound, let r = Range(m.range(at: 1), in: text) {
            return String(text[r])
        }
        if m.range(at: 2).location != NSNotFound, let r = Range(m.range(at: 2), in: text) {
            return String(text[r])
        }
        return nil
    }

    private static func decodeDataURLIfNeeded(_ raw: String) -> String? {
        let lower = raw.lowercased()
        guard lower.hasPrefix("data:"), let comma = raw.firstIndex(of: ",") else { return nil }
        let meta = String(raw[..<comma]).lowercased()
        let payload = String(raw[raw.index(after: comma)...])
        if meta.contains(";base64"), let data = Data(base64Encoded: payload) {
            return String(data: data, encoding: .utf8)
        }
        return payload.removingPercentEncoding ?? payload
    }
}
