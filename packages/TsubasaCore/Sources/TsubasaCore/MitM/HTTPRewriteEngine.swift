// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

public struct HTTPRewriteOutcome: Sendable {
    public var syntheticResponse: Data?
    public var rewrittenRequest: Data?
    public var targetHost: String?
    public var targetPort: UInt16?
    public var targetScheme: String?
    public var ruleKind: String?
    public var matchedURL: String

    public init(
        syntheticResponse: Data? = nil,
        rewrittenRequest: Data? = nil,
        targetHost: String? = nil,
        targetPort: UInt16? = nil,
        targetScheme: String? = nil,
        ruleKind: String? = nil,
        matchedURL: String = ""
    ) {
        self.syntheticResponse = syntheticResponse
        self.rewrittenRequest = rewrittenRequest
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.targetScheme = targetScheme
        self.ruleKind = ruleKind
        self.matchedURL = matchedURL
    }
}

/// Pure-Swift HTTP/1.1 request parser & URL/header rewrite engine supporting all 10 actions:
/// `reject`, `reject-200`, `reject-img`, `reject-dict`, `reject-array`, `302`, `307`,
/// `url`, `header-replace`, `header-del`.
public final class HTTPRewriteEngine: @unchecked Sendable {
    private static let supportedKinds: Set<String> = [
        "reject", "reject-200", "reject-img", "reject-tinygif", "reject-dict", "reject-array",
        "reject-no-drop", "reject-drop", "302", "307", "header", "url",
        "header-replace", "header-del", "map-local",
    ]

    private static let transparentGIF = Data([
        0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0x21, 0xF9, 0x04, 0x01, 0x00, 0x00, 0x00,
        0x00, 0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02,
        0x44, 0x01, 0x00, 0x3B,
    ])

    private static let httpMethods: [String] = [
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ",
    ]

    private struct CompiledRule {
        let regex: NSRegularExpression
        let replacement: String
        let kind: String
    }

    private let rules: [CompiledRule]

    public var isEmpty: Bool { rules.isEmpty }

    /// Nested-quantifier shape (`(a+)+`, `(a*)*`, `(a+){2,}`) is the
    /// classic catastrophic-backtracking pattern; NSRegularExpression
    /// has no timeout, so such rules are refused at compile time and
    /// pattern/rule counts are capped (audit R1).
    private static let nestedQuantifier = try? NSRegularExpression(
        pattern: #"\([^)]*[+*][^)]*\)[+*{]"#)

    static func isSafePattern(_ pat: String) -> Bool {
        guard !pat.isEmpty, pat.count <= 1024 else { return false }
        if let re = nestedQuantifier,
           re.firstMatch(in: pat, range: NSRange(pat.startIndex..., in: pat)) != nil {
            return false
        }
        return true
    }

    static func sanitizedHeaderValue(_ v: String) -> String {
        String(v.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F }
            .map(Character.init)).prefix(8192).description
    }

    static func isValidHeaderName(_ k: String) -> Bool {
        !k.isEmpty && k.count <= 128 && k.unicodeScalars.allSatisfy {
            ($0.value >= 0x21 && $0.value <= 0x7E) && !":()<>@[\\]".unicodeScalars.contains($0)
        }
    }

    public init(rules: [RewriteRule]) {
        var compiled: [CompiledRule] = []
        for r in rules.prefix(512) {
            guard r.enabled else { continue }
            let pat = r.pattern.trimmingCharacters(in: .whitespacesAndNewlines)
            let kind = r.kind.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard Self.isSafePattern(pat), Self.supportedKinds.contains(kind),
                  r.replacement.count <= 8192 else { continue }
            guard let regex = try? NSRegularExpression(pattern: pat) else { continue }
            compiled.append(CompiledRule(regex: regex, replacement: r.replacement, kind: kind))
        }
        self.rules = compiled
    }

    public static func looksLikeHTTP(_ data: Data) -> Bool {
        guard data.count >= 4 else { return false }
        let prefix = String(decoding: data.prefix(10), as: UTF8.self)
        return httpMethods.contains { prefix.hasPrefix($0) }
    }

    public static func headerEndIndex(in data: Data) -> Range<Data.Index>? {
        let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
        return data.range(of: sep)
    }

    /// Evaluates rewrite rules against a buffered HTTP/1.1 request head + any trailing body bytes.
    public func evaluate(rawRequest: Data, scheme: String, fallbackHost: String) -> HTTPRewriteOutcome? {
        guard !rules.isEmpty else { return nil }
        guard let sepRange = Self.headerEndIndex(in: rawRequest) else { return nil }
        let headData = rawRequest[..<sepRange.lowerBound]
        let tailData = Data(rawRequest[sepRange.upperBound...])
        guard let headText = String(data: headData, encoding: .utf8) ?? String(data: headData, encoding: .isoLatin1) else {
            return nil
        }

        guard headData.count <= 65_536 else { return nil }
        let lines = headText.components(separatedBy: "\r\n")
        guard lines.count <= 200, let requestLine = lines.first else { return nil }
        // Bare LF / obs-fold / duplicate Host or Content-Length is
        // request smuggling shape (R2): reject, never pass through
        // to be reinterpreted differently by the origin.
        func badRequest() -> HTTPRewriteOutcome {
            HTTPRewriteOutcome(
                syntheticResponse: Self.synthResponse(code: 400, reason: "Bad Request",
                                                     contentType: "text/plain", body: Data()),
                ruleKind: "reject", matchedURL: "")
        }
        if lines.contains(where: { $0.contains("\n") || $0.contains("\r")
            || $0.hasPrefix(" ") || $0.hasPrefix("\t") }) {
            return badRequest()
        }
        let reqParts = requestLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard reqParts.count == 3, reqParts[2].hasPrefix("HTTP/") else { return nil }

        let method = reqParts[0]
        var target = reqParts[1]
        let version = reqParts[2]
        guard target.count <= 8192 else { return badRequest() }

        var headers: [(String, String)] = []
        var hostHeader = ""
        var seenHost = false
        var seenCL: String?
        var seenTE = false
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return badRequest() }
            let k = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let v = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            guard Self.isValidHeaderName(k), v.count <= 8192 else { return badRequest() }
            switch k.lowercased() {
            case "host":
                if seenHost { return badRequest() }
                seenHost = true
                hostHeader = v
            case "content-length":
                if let prev = seenCL, prev != v { return badRequest() }
                if seenCL != nil { return badRequest() }
                seenCL = v
                guard Int(v) != nil, (Int(v) ?? -1) >= 0 else { return badRequest() }
            case "transfer-encoding":
                seenTE = true
            default:
                break
            }
            headers.append((k, v))
        }
        if seenTE && seenCL != nil { return badRequest() }

        var effHost = hostHeader.isEmpty ? fallbackHost : hostHeader
        let schemeLower = scheme.lowercased()
        if schemeLower == "https", effHost.hasSuffix(":443") {
            effHost = String(effHost.dropLast(4))
        } else if schemeLower == "http", effHost.hasSuffix(":80") {
            effHost = String(effHost.dropLast(3))
        }
        var fullURL: String
        if target.lowercased().hasPrefix("http://") || target.lowercased().hasPrefix("https://") {
            fullURL = target
        } else {
            let path = target.hasPrefix("/") ? target : "/\(target)"
            fullURL = "\(schemeLower)://\(effHost)\(path)"
        }

        var mutated = false
        var targetScheme: String?
        var targetHost: String?
        var targetPort: UInt16?
        var lastKind: String?
        // Absolute-form: the URL authority, not the (possibly
        // different) Host header / SNI fallback, is the real target.
        if target.lowercased().hasPrefix("http://") || target.lowercased().hasPrefix("https://"),
           let comps = URLComponents(string: target), let h = comps.host, !h.isEmpty {
            targetHost = h
            targetScheme = (comps.scheme ?? schemeLower).lowercased()
            if let p = comps.port, (1...65_535).contains(p) {
                targetPort = UInt16(p)
            }
        }

        for rule in rules {
            let nsRange = NSRange(fullURL.startIndex..., in: fullURL)
            guard rule.regex.firstMatch(in: fullURL, range: nsRange) != nil else { continue }

            switch rule.kind {
            case "reject", "reject-no-drop", "reject-drop":
                return HTTPRewriteOutcome(
                    syntheticResponse: Self.synthResponse(code: 403, reason: "Forbidden", contentType: "text/plain; charset=utf-8", body: Data()),
                    ruleKind: rule.kind,
                    matchedURL: fullURL
                )
            case "reject-200":
                return HTTPRewriteOutcome(
                    syntheticResponse: Self.synthResponse(code: 200, reason: "OK", contentType: "text/plain; charset=utf-8", body: Data()),
                    ruleKind: rule.kind,
                    matchedURL: fullURL
                )
            case "reject-img", "reject-tinygif":
                return HTTPRewriteOutcome(
                    syntheticResponse: Self.synthResponse(code: 200, reason: "OK", contentType: "image/gif", body: Self.transparentGIF),
                    ruleKind: rule.kind,
                    matchedURL: fullURL
                )
            case "reject-dict":
                return HTTPRewriteOutcome(
                    syntheticResponse: Self.synthResponse(code: 200, reason: "OK", contentType: "application/json; charset=utf-8", body: Data("{}".utf8)),
                    ruleKind: rule.kind,
                    matchedURL: fullURL
                )
            case "reject-array":
                return HTTPRewriteOutcome(
                    syntheticResponse: Self.synthResponse(code: 200, reason: "OK", contentType: "application/json; charset=utf-8", body: Data("[]".utf8)),
                    ruleKind: rule.kind,
                    matchedURL: fullURL
                )
            case "map-local":
                var status = 200
                var ctype = "application/json; charset=utf-8"
                var bodyStr = rule.replacement
                if let d = rule.replacement.data(using: .utf8),
                   let obj = (try? JSONSerialization.jsonObject(with: d)) as? [String: Any],
                   (obj["body"] != nil || obj["status"] != nil || obj["contentType"] != nil) {
                    if let s = obj["status"] as? Int, (100...599).contains(s) { status = s }
                    if let ct = obj["contentType"] as? String, !ct.isEmpty { ctype = ct }
                    if let b = obj["body"] as? String { bodyStr = b }
                    else if obj["body"] == nil { bodyStr = "" }
                }
                let reason = HTTPURLResponse.localizedString(forStatusCode: status).capitalized
                return HTTPRewriteOutcome(
                    syntheticResponse: Self.synthResponse(
                        code: status,
                        reason: reason.isEmpty ? "OK" : reason,
                        contentType: ctype,
                        body: Data(bodyStr.utf8)
                    ),
                    ruleKind: rule.kind,
                    matchedURL: fullURL
                )
            case "302", "307", "header":
                let code = rule.kind == "307" ? 307 : 302
                let reason = code == 307 ? "Temporary Redirect" : "Found"
                let loc = Self.applyReplacement(rule.regex, source: fullURL, template: rule.replacement)
                return HTTPRewriteOutcome(
                    syntheticResponse: Self.synthResponse(
                        code: code,
                        reason: reason,
                        contentType: "text/plain; charset=utf-8",
                        body: Data(),
                        extraHeaders: [("Location", loc)]
                    ),
                    ruleKind: rule.kind,
                    matchedURL: fullURL
                )
            case "url":
                let nextURL = Self.applyReplacement(rule.regex, source: fullURL, template: rule.replacement)
                guard let comps = URLComponents(string: nextURL), let newHost = comps.host, !newHost.isEmpty else {
                    continue
                }
                let newScheme = (comps.scheme ?? scheme).lowercased()
                guard newScheme == "http" || newScheme == "https" else { continue }
                if let p = comps.port, !(1...65_535).contains(p) { continue }
                let newPort = comps.port.map { UInt16($0) } ?? (newScheme == "https" ? 443 : 80)
                let defaultPort = newScheme == "https" ? 443 : 80
                let newHostHeader = (Int(newPort) == defaultPort) ? newHost : "\(newHost):\(newPort)"
                var newPath = comps.percentEncodedPath.isEmpty ? "/" : comps.percentEncodedPath
                if let q = comps.percentEncodedQuery, !q.isEmpty {
                    newPath += "?\(q)"
                }
                target = newPath
                effHost = newHostHeader
                Self.setHeader(&headers, name: "Host", value: newHostHeader)
                fullURL = nextURL
                targetScheme = newScheme
                targetHost = newHost
                targetPort = newPort
                mutated = true
                lastKind = rule.kind
            case "header-replace":
                if let sep = rule.replacement.firstIndex(where: { $0 == ":" || $0 == "=" }) {
                    let k = String(rule.replacement[..<sep]).trimmingCharacters(in: .whitespaces)
                    let v = String(rule.replacement[rule.replacement.index(after: sep)...]).trimmingCharacters(in: .whitespaces)
                    if Self.isValidHeaderName(k),
                       !v.contains("\r"), !v.contains("\n") {
                        Self.setHeader(&headers, name: k, value: v)
                        if k.lowercased() == "host" && !v.isEmpty {
                            effHost = v
                        }
                        mutated = true
                        lastKind = rule.kind
                    }
                }
            case "header-del":
                let k = rule.replacement.trimmingCharacters(in: .whitespaces).lowercased()
                if !k.isEmpty {
                    headers.removeAll { $0.0.lowercased() == k }
                    mutated = true
                    lastKind = rule.kind
                }
            default:
                continue
            }
        }

        guard mutated else {
            return HTTPRewriteOutcome(matchedURL: fullURL)
        }

        // Force Connection: close on rewritten requests so subsequent requests on keep-alive
        // sockets are re-evaluated cleanly (matching Go mitm engine semantics).
        Self.setHeader(&headers, name: "Connection", value: "close")
        var outLines = ["\(method) \(target) \(version)"]
        for (k, v) in headers {
            outLines.append("\(k): \(v)")
        }
        var rebuilt = Data((outLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        rebuilt.append(tailData)
        return HTTPRewriteOutcome(
            rewrittenRequest: rebuilt,
            targetHost: targetHost,
            targetPort: targetPort,
            targetScheme: targetScheme,
            ruleKind: lastKind,
            matchedURL: fullURL
        )
    }

    /// Replaces or inserts `Connection: close` in an HTTP/1.1 request head so keep-alive
    /// sockets cannot skip rewrite evaluation on subsequent requests.
    public static func forceConnectionClose(in rawRequest: Data) -> Data {
        guard let sepRange = headerEndIndex(in: rawRequest) else { return rawRequest }
        let headData = rawRequest[..<sepRange.lowerBound]
        let tailData = Data(rawRequest[sepRange.upperBound...])
        guard let headText = String(data: headData, encoding: .utf8) ?? String(data: headData, encoding: .isoLatin1) else {
            return rawRequest
        }
        let lines = headText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return rawRequest }
        var headers: [(String, String)] = []
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let v = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers.append((k, v))
        }
        setHeader(&headers, name: "Connection", value: "close")
        var outLines = [requestLine]
        for (k, v) in headers {
            outLines.append("\(k): \(v)")
        }
        var rebuilt = Data((outLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        rebuilt.append(tailData)
        return rebuilt
    }

    /// Rewrites `Accept-Encoding` to `gzip, deflate` so response-buffered requests never receive `br` or `zstd`.
    public static func stripUnsupportedEncodings(in rawRequest: Data) -> Data {
        guard let sepRange = headerEndIndex(in: rawRequest) else { return rawRequest }
        let headData = rawRequest[..<sepRange.lowerBound]
        let tailData = Data(rawRequest[sepRange.upperBound...])
        guard let headText = String(data: headData, encoding: .utf8) ?? String(data: headData, encoding: .isoLatin1) else {
            return rawRequest
        }
        let lines = headText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return rawRequest }
        var headers: [(String, String)] = []
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let v = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            headers.append((k, v))
        }
        setHeader(&headers, name: "Accept-Encoding", value: "gzip, deflate")
        setHeader(&headers, name: "Connection", value: "close")
        var outLines = [requestLine]
        for (k, v) in headers {
            outLines.append("\(k): \(v)")
        }
        var rebuilt = Data((outLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        rebuilt.append(tailData)
        return rebuilt
    }

    public static func parseRequestMeta(
        rawRequest: Data,
        scheme: String,
        fallbackHost: String
    ) -> (method: String, fullURL: String, headers: [(String, String)], body: Data)? {
        guard let sepRange = headerEndIndex(in: rawRequest) else { return nil }
        let headData = rawRequest[..<sepRange.lowerBound]
        let tailData = Data(rawRequest[sepRange.upperBound...])
        guard let headText = String(data: headData, encoding: .utf8) ?? String(data: headData, encoding: .isoLatin1) else {
            return nil
        }
        let lines = headText.components(separatedBy: "\r\n")
        guard let requestLine = lines.first else { return nil }
        let reqParts = requestLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false).map(String.init)
        guard reqParts.count == 3 else { return nil }
        let method = reqParts[0]
        let target = reqParts[1]

        guard headData.count <= 65_536, lines.count <= 200,
              !lines.contains(where: { $0.contains("\n") || $0.hasPrefix(" ") || $0.hasPrefix("\t") })
        else { return nil }
        var headers: [(String, String)] = []
        var hostHeader = ""
        var seenHost = false
        var seenCL: String?
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let k = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let v = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            guard Self.isValidHeaderName(k) else { return nil }
            if k.lowercased() == "host" {
                if seenHost { return nil }
                seenHost = true
                hostHeader = v
            }
            if k.lowercased() == "content-length" {
                if seenCL != nil { return nil }
                seenCL = v
            }
            headers.append((k, v))
        }
        var effHost = hostHeader.isEmpty ? fallbackHost : hostHeader
        let schemeLower = scheme.lowercased()
        if schemeLower == "https", effHost.hasSuffix(":443") {
            effHost = String(effHost.dropLast(4))
        } else if schemeLower == "http", effHost.hasSuffix(":80") {
            effHost = String(effHost.dropLast(3))
        }
        let fullURL: String
        if target.lowercased().hasPrefix("http://") || target.lowercased().hasPrefix("https://") {
            fullURL = target
        } else {
            let path = target.hasPrefix("/") ? target : "/\(target)"
            fullURL = "\(schemeLower)://\(effHost)\(path)"
        }
        return (method, fullURL, headers, tailData)
    }

    private static func applyReplacement(_ regex: NSRegularExpression, source: String, template: String) -> String {
        guard source.count <= 8192 else { return source }
        let range = NSRange(source.startIndex..., in: source)
        let out = regex.stringByReplacingMatches(in: source, range: range, withTemplate: template)
        return out.count <= 8192 ? out : source
    }

    private static func setHeader(_ headers: inout [(String, String)], name: String, value: String) {
        let low = name.lowercased()
        let clean = sanitizedHeaderValue(value)
        if let idx = headers.firstIndex(where: { $0.0.lowercased() == low }) {
            headers[idx] = (headers[idx].0, clean)
            // Drop duplicates: leaving a second Host/CL behind is
            // exactly the smuggling shape R2 describes.
            var i = headers.count - 1
            while i > idx {
                if headers[i].0.lowercased() == low { headers.remove(at: i) }
                i -= 1
            }
        } else {
            headers.append((name, clean))
        }
    }

    public static func synthResponse(
        code: Int,
        reason: String,
        contentType: String,
        body: Data,
        extraHeaders: [(String, String)] = []
    ) -> Data {
        let safeCode = min(max(code, 100), 599)
        let safeReason = sanitizedHeaderValue(reason)
        var lines = ["HTTP/1.1 \(safeCode) \(safeReason.isEmpty ? "OK" : safeReason)"]
        if !contentType.isEmpty {
            lines.append("Content-Type: \(sanitizedHeaderValue(contentType))")
        }
        for (k, v) in extraHeaders where isValidHeaderName(k) {
            lines.append("\(k): \(sanitizedHeaderValue(v))")
        }
        lines.append("Content-Length: \(body.count)")
        lines.append("Connection: close")
        var out = Data((lines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        out.append(body)
        return out
    }
}
