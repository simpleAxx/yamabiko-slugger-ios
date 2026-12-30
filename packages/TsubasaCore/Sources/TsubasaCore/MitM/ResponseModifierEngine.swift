// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Compression
import Darwin
import Foundation
import JavaScriptCore

public struct ParsedHTTPResponse: Sendable {
    public let statusLine: String
    public let statusCode: Int
    public let headers: [(String, String)]
    public let rawBody: Data
    public let isChunked: Bool
    public let contentEncoding: String
    public let contentLength: Int?
}

public enum HTTPResponseCodec {
    public static func parse(raw: Data) -> ParsedHTTPResponse? {
        guard let sep = HTTPRewriteEngine.headerEndIndex(in: raw) else { return nil }
        let headData = raw[..<sep.lowerBound]
        let bodyData = Data(raw[sep.upperBound...])
        guard let headText = String(data: headData, encoding: .utf8) ?? String(data: headData, encoding: .isoLatin1) else {
            return nil
        }
        let lines = headText.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else { return nil }
        let parts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        guard parts.count >= 2, let code = Int(parts[1]) else { return nil }

        var headers: [(String, String)] = []
        var isChunked = false
        var contentEncoding = ""
        var contentLength: Int?
        for line in lines.dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let k = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let v = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            let low = k.lowercased()
            if low == "transfer-encoding" && v.lowercased().contains("chunked") {
                isChunked = true
            } else if low == "content-encoding" {
                contentEncoding = v.lowercased()
            } else if low == "content-length", let n = Int(v), n >= 0 {
                contentLength = n
            }
            headers.append((k, v))
        }
        return ParsedHTTPResponse(
            statusLine: statusLine,
            statusCode: code,
            headers: headers,
            rawBody: bodyData,
            isChunked: isChunked,
            contentEncoding: contentEncoding,
            contentLength: contentLength
        )
    }

    public static func isComplete(raw: Data) -> Bool {
        guard let parsed = parse(raw: raw) else { return false }
        if parsed.isChunked {
            let endMarker = Data("0\r\n\r\n".utf8)
            if parsed.rawBody.count >= endMarker.count && parsed.rawBody.suffix(endMarker.count) == endMarker {
                return true
            }
            return parsed.rawBody.range(of: Data("\r\n0\r\n\r\n".utf8)) != nil
        }
        if let len = parsed.contentLength {
            return parsed.rawBody.count >= len
        }
        return false
    }

    public static func decodeChunked(_ data: Data) -> Data {
        let bytes = [UInt8](data)
        var out = Data()
        out.reserveCapacity(bytes.count)
        var idx = 0
        while idx < bytes.count {
            var lineEnd = idx
            while lineEnd + 1 < bytes.count && !(bytes[lineEnd] == 0x0D && bytes[lineEnd + 1] == 0x0A) {
                lineEnd += 1
            }
            guard lineEnd + 1 < bytes.count else { break }
            let sizeStr = String(bytes: bytes[idx..<lineEnd], encoding: .ascii)?
                .split(separator: ";").first?
                .trimmingCharacters(in: .whitespaces) ?? ""
            guard let chunkLen = Int(sizeStr, radix: 16) else { break }
            idx = lineEnd + 2
            if chunkLen == 0 { break }
            let chunkEnd = min(bytes.count, idx + chunkLen)
            out.append(contentsOf: bytes[idx..<chunkEnd])
            idx = chunkEnd
            if idx + 1 < bytes.count && bytes[idx] == 0x0D && bytes[idx + 1] == 0x0A {
                idx += 2
            }
        }
        return out
    }

    public static func decompressBody(_ data: Data, encoding: String) -> Data {
        guard !data.isEmpty else { return data }
        let enc = encoding.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if enc == "gzip" || enc == "x-gzip" {
            if let stripped = stripGzipHeader(data), let inflated = inflateRawDeflate(stripped) {
                return inflated
            }
            return data
        }
        if enc == "deflate" {
            if let z = try? (data as NSData).decompressed(using: .zlib) as Data {
                return z
            }
            if let inflated = inflateRawDeflate(data) {
                return inflated
            }
            return data
        }
        return data
    }

    private static func stripGzipHeader(_ data: Data) -> Data? {
        let bytes = [UInt8](data)
        guard bytes.count >= 18, bytes[0] == 0x1F, bytes[1] == 0x8B, bytes[2] == 0x08 else {
            return nil
        }
        let flg = bytes[3]
        var idx = 10
        if (flg & 0x04) != 0 { // FEXTRA
            guard idx + 2 <= bytes.count else { return nil }
            let xlen = Int(bytes[idx]) | (Int(bytes[idx + 1]) << 8)
            idx += 2 + xlen
        }
        if (flg & 0x08) != 0 { // FNAME
            while idx < bytes.count && bytes[idx] != 0 { idx += 1 }
            idx += 1
        }
        if (flg & 0x10) != 0 { // FCOMMENT
            while idx < bytes.count && bytes[idx] != 0 { idx += 1 }
            idx += 1
        }
        if (flg & 0x02) != 0 { // FHCRC
            idx += 2
        }
        guard idx < bytes.count - 8 else { return nil }
        return Data(bytes[idx..<(bytes.count - 8)])
    }

    private static func inflateRawDeflate(_ data: Data) -> Data? {
        if #available(iOS 13.0, macOS 10.15, *) {
            do {
                let pageSize = 32_768
                var decompressed = Data()
                let filter = try OutputFilter(.decompress, using: .zlib) { chunk in
                    if let chunk { decompressed.append(chunk) }
                }
                var offset = 0
                while offset < data.count {
                    let end = min(offset + pageSize, data.count)
                    try filter.write(data[offset..<end])
                    offset = end
                }
                try filter.finalize()
                if !decompressed.isEmpty {
                    return decompressed
                }
            } catch {
                // Fall through to compression_stream below
            }
        }
        let dstCapacity = max(65_536, data.count * 6)
        var out = Data()
        let ok = data.withUnsafeBytes { srcRaw -> Bool in
            guard let srcBase = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return false }
            let dummyDst = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
            let dummySrc = UnsafeMutablePointer<UInt8>.allocate(capacity: 1)
            defer { dummyDst.deallocate(); dummySrc.deallocate() }
            var stream = compression_stream(dst_ptr: dummyDst, dst_size: 0, src_ptr: dummySrc, src_size: 0, state: nil)
            guard compression_stream_init(&stream, COMPRESSION_STREAM_DECODE, COMPRESSION_ZLIB) == COMPRESSION_STATUS_OK else {
                return false
            }
            defer { compression_stream_destroy(&stream) }
            stream.src_ptr = srcBase
            stream.src_size = data.count
            let bufSize = min(65_536, dstCapacity)
            let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: bufSize)
            defer { buf.deallocate() }
            while true {
                stream.dst_ptr = buf
                stream.dst_size = bufSize
                let status = compression_stream_process(&stream, Int32(COMPRESSION_STREAM_FINALIZE.rawValue))
                let produced = bufSize - stream.dst_size
                if produced > 0 {
                    out.append(buf, count: produced)
                }
                if status == COMPRESSION_STATUS_END {
                    return true
                }
                if status == COMPRESSION_STATUS_ERROR || out.count > 4 * 1024 * 1024 {
                    return false
                }
            }
        }
        return ok ? out : nil
    }

    public static func rebuild(statusCode: Int, statusLine: String, headers: [(String, String)], body: Data) -> Data {
        let finalLine: String
        let parts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
        if parts.count >= 2 && Int(parts[1]) == statusCode {
            finalLine = statusLine
        } else {
            let reason = HTTPURLResponse.localizedString(forStatusCode: statusCode).capitalized
            finalLine = "HTTP/1.1 \(statusCode) \(reason.isEmpty ? "OK" : reason)"
        }
        var outLines = [finalLine]
        for (k, v) in headers {
            let low = k.lowercased()
            if low == "transfer-encoding" || low == "content-encoding" || low == "content-length" || low == "connection" {
                continue
            }
            outLines.append("\(k): \(v)")
        }
        outLines.append("Content-Length: \(body.count)")
        outLines.append("Connection: close")
        var out = Data((outLines.joined(separator: "\r\n") + "\r\n\r\n").utf8)
        out.append(body)
        return out
    }
}

/// Executes `[Body Rewrite]` (regex / literal / JSON dot-path pruning) and Surge/Loon/QX-style
/// JavaScript `[Script]` hooks (`http-request` & `http-response`) using Apple's native `JavaScriptCore`.
public final class ResponseModifierEngine: @unchecked Sendable {
    private struct CompiledBodyRule {
        let urlRegex: NSRegularExpression
        let matchRegex: NSRegularExpression?
        let matchLiteral: String
        let replacement: String
        let mode: String // "regex" | "json-del" | "replace"
    }

    private struct CompiledScript {
        let name: String
        let type: String
        let urlRegex: NSRegularExpression
        let requiresBody: Bool
        let maxSize: Int
        let source: String
        let argument: String
        /// Unique per script entry within this engine; identity for timeout
        /// quarantine. Never shared, even between same-group entries, so one
        /// looping script does not quarantine its module siblings.
        let scriptID: String
        /// `$persistentStore`/`$prefs` namespace. Entries of the same module
        /// (same non-empty `storeGroup`, assigned by the app from the module
        /// identity) share one namespace, restoring cross-entry token
        /// capture within a module. Different groups are isolated, and
        /// ungrouped scripts get a private namespace (default-deny sharing),
        /// so one module's script cannot read another's stored values.
        let storeNamespace: String
    }

    // `$persistentStore` quotas (per store namespace: per module group, or
    // per ungrouped script, unless noted). The store lives only in
    // this engine instance (extension process memory), so caps are sized for the
    // NetworkExtension memory budget, not for disk persistence.
    static let maxStoreKeysPerScript = 128
    static let maxStoreKeyBytes = 256
    static let maxStoreValueBytes = 64 * 1024
    static let maxStoreBytesPerScript = 256 * 1024
    static let maxStoreBytesTotal = 4 * 1024 * 1024
    /// Hard cap on simultaneously executing JS contexts. A script that ignores
    /// termination keeps its slot, bounding leaked spinning threads to this count.
    static let maxConcurrentScripts = 4

    private let bodyRules: [CompiledBodyRule]
    private let requestScripts: [CompiledScript]
    private let responseScripts: [CompiledScript]
    private let logger: (@Sendable (String) -> Void)?
    private let scriptTimeout: TimeInterval
    private let storeLock = NSLock()
    /// namespace -> (key -> value); byte totals tracked alongside for quota checks.
    private var persistentStore: [String: [String: String]] = [:]
    private var storeBytesByNamespace: [String: Int] = [:]
    private var storeBytesTotal = 0
    private let quarantineLock = NSLock()
    /// Namespaces of scripts that exceeded the execution timeout. Quarantined
    /// scripts are skipped until the engine is rebuilt (config reload), so a
    /// looping script costs at most one thread and one timeout, not one per request.
    private var quarantinedNamespaces: Set<String> = []
    private let executionSlots = DispatchSemaphore(value: ResponseModifierEngine.maxConcurrentScripts)

    public var hasResponseModifiers: Bool { !bodyRules.isEmpty || !responseScripts.isEmpty }
    public var hasRequestScripts: Bool { !requestScripts.isEmpty }

    public init(
        bodyRewrites: [BodyRewriteRule],
        scripts: [MitMScriptRule],
        logger: (@Sendable (String) -> Void)? = nil,
        scriptTimeout: TimeInterval = 1.5
    ) {
        self.logger = logger
        self.scriptTimeout = min(10, max(0.05, scriptTimeout))
        var br: [CompiledBodyRule] = []
        for r in bodyRewrites where r.enabled {
            guard let urlRx = try? NSRegularExpression(pattern: r.urlPattern) else { continue }
            let mode = r.mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let mRx = (mode == "regex") ? (try? NSRegularExpression(pattern: r.matchPattern)) : nil
            if mode == "regex" && mRx == nil { continue }
            br.append(CompiledBodyRule(
                urlRegex: urlRx,
                matchRegex: mRx,
                matchLiteral: r.matchPattern,
                replacement: r.replacement,
                mode: mode
            ))
        }
        self.bodyRules = br

        var reqS: [CompiledScript] = []
        var respS: [CompiledScript] = []
        var scriptOrdinal = 0
        for s in scripts where s.enabled {
            let src = s.scriptContent.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !src.isEmpty, let urlRx = try? NSRegularExpression(pattern: s.pattern) else { continue }
            let t = s.type.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let group = s.storeGroup.trimmingCharacters(in: .whitespacesAndNewlines)
            let compiled = CompiledScript(
                name: s.name,
                type: t,
                urlRegex: urlRx,
                requiresBody: s.requiresBody,
                maxSize: min(2 * 1024 * 1024, max(64 * 1024, s.maxSize)),
                source: src,
                argument: s.argument,
                scriptID: "\(scriptOrdinal):\(t):\(s.name)",
                storeNamespace: group.isEmpty
                    ? "script:\(scriptOrdinal):\(t):\(s.name)"
                    : "group:\(group)"
            )
            scriptOrdinal += 1
            if t == "http-request" || t == "request" {
                reqS.append(compiled)
            } else {
                respS.append(compiled)
            }
        }
        self.requestScripts = reqS
        self.responseScripts = respS
    }

    public func needsResponseBuffering(url: String) -> Bool {
        let range = NSRange(url.startIndex..., in: url)
        if bodyRules.contains(where: { $0.urlRegex.firstMatch(in: url, range: range) != nil }) {
            return true
        }
        if responseScripts.contains(where: { $0.urlRegex.firstMatch(in: url, range: range) != nil }) {
            return true
        }
        return false
    }

    public func maxResponseBufferSize(for url: String) -> Int {
        let range = NSRange(url.startIndex..., in: url)
        var cap = 1_048_576
        for s in responseScripts where s.urlRegex.firstMatch(in: url, range: range) != nil {
            cap = max(cap, s.maxSize)
        }
        return min(2 * 1024 * 1024, cap)
    }

    public func evaluateRequestScripts(
        method: String,
        url: String,
        headers: [(String, String)],
        body: Data
    ) -> Data? {
        guard !requestScripts.isEmpty else { return nil }
        let range = NSRange(url.startIndex..., in: url)
        var reqHeaderDict: [String: String] = [:]
        for (k, v) in headers { reqHeaderDict[k] = v }
        let bodyStr = String(data: body, encoding: .utf8) ?? ""

        for s in requestScripts where s.urlRegex.firstMatch(in: url, range: range) != nil {
            if let result = runJS(
                script: s,
                request: [
                    "method": method,
                    "url": url,
                    "headers": reqHeaderDict,
                    "body": bodyStr,
                ],
                response: nil
            ), let synth = result["response"] as? [String: Any] {
                let code = (synth["status"] as? Int) ?? (synth["statusCode"] as? Int) ?? 200
                let reason = HTTPURLResponse.localizedString(forStatusCode: code).capitalized
                var ctype = "application/json; charset=utf-8"
                var extra: [(String, String)] = []
                if let hdrs = synth["headers"] as? [String: Any] {
                    for (hk, hv) in hdrs {
                        let vStr = "\(hv)"
                        if hk.lowercased() == "content-type" {
                            ctype = vStr
                        } else if hk.lowercased() != "content-length" && hk.lowercased() != "content-encoding" && hk.lowercased() != "transfer-encoding" {
                            extra.append((hk, vStr))
                        }
                    }
                }
                let outBody = (synth["body"] as? String) ?? ""
                logger?("script request \(s.name) -> \(code)")
                return HTTPRewriteEngine.synthResponse(
                    code: code,
                    reason: reason.isEmpty ? "OK" : reason,
                    contentType: ctype,
                    body: Data(outBody.utf8),
                    extraHeaders: extra
                )
            }
        }
        return nil
    }

    public func modifyResponse(
        url: String,
        requestHeaders: [(String, String)],
        statusCode: Int,
        responseHeaders: [(String, String)],
        body: Data
    ) -> (statusCode: Int, headers: [(String, String)], body: Data, modified: Bool) {
        let range = NSRange(url.startIndex..., in: url)
        var curStatus = statusCode
        var curHeaders = responseHeaders
        var curBody = body
        var modified = false

        // 1. Apply [Body Rewrite] rules (json-del / regex / literal)
        for rule in bodyRules where rule.urlRegex.firstMatch(in: url, range: range) != nil {
            switch rule.mode {
            case "json-del":
                let paths = rule.matchLiteral
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
                if !paths.isEmpty, let pruned = Self.pruneJSONPaths(data: curBody, dotPaths: paths) {
                    curBody = pruned
                    modified = true
                }
            case "regex":
                if let rx = rule.matchRegex, let text = String(data: curBody, encoding: .utf8) {
                    let tRange = NSRange(text.startIndex..., in: text)
                    let next = rx.stringByReplacingMatches(in: text, range: tRange, withTemplate: rule.replacement)
                    if next != text {
                        curBody = Data(next.utf8)
                        modified = true
                    }
                }
            case "replace":
                if !rule.matchLiteral.isEmpty, let text = String(data: curBody, encoding: .utf8) {
                    let next = text.replacingOccurrences(of: rule.matchLiteral, with: rule.replacement)
                    if next != text {
                        curBody = Data(next.utf8)
                        modified = true
                    }
                }
            default:
                continue
            }
        }

        // 2. Apply JavaScript [Script] (`http-response`) rules
        if !responseScripts.isEmpty {
            var reqHdrDict: [String: String] = [:]
            for (k, v) in requestHeaders { reqHdrDict[k] = v }

            for s in responseScripts where s.urlRegex.firstMatch(in: url, range: range) != nil {
                var respHdrDict: [String: String] = [:]
                for (k, v) in curHeaders { respHdrDict[k] = v }
                let bodyStr = String(data: curBody, encoding: .utf8) ?? ""
                guard let result = runJS(
                    script: s,
                    request: [
                        "url": url,
                        "headers": reqHdrDict,
                    ],
                    response: [
                        "status": curStatus,
                        "statusCode": curStatus,
                        "headers": respHdrDict,
                        "body": bodyStr,
                    ]
                ) else { continue }

                if let newBody = result["body"] as? String {
                    let nextData = Data(newBody.utf8)
                    if nextData != curBody {
                        curBody = nextData
                        modified = true
                    }
                }
                if let newStatus = (result["status"] as? Int) ?? (result["statusCode"] as? Int),
                   (100...599).contains(newStatus), newStatus != curStatus {
                    curStatus = newStatus
                    modified = true
                }
                if let newHdrs = result["headers"] as? [String: Any] {
                    curHeaders = newHdrs.map { ($0.key, "\($0.value)") }
                    modified = true
                }
            }
        }

        return (curStatus, curHeaders, curBody, modified)
    }

    /// Per-run state shared between the calling thread and the JS thread.
    /// Once `expired` is set (caller timed out), late `$done` results and
    /// `$persistentStore` writes from a still-running script are dropped.
    private final class ScriptRunState: @unchecked Sendable {
        private let lock = NSLock()
        private var finished = false
        private var expired = false
        private var result: [String: Any]?

        /// Returns true exactly once, for the first `$done` before expiry.
        func complete(with value: [String: Any]?) -> Bool {
            lock.lock(); defer { lock.unlock() }
            guard !finished, !expired else { return false }
            finished = true
            result = value
            return true
        }

        var isFinished: Bool { lock.lock(); defer { lock.unlock() }; return finished }
        var isExpired: Bool { lock.lock(); defer { lock.unlock() }; return expired }

        func expire() { lock.lock(); expired = true; lock.unlock() }

        func takeResult() -> [String: Any]? {
            lock.lock(); defer { lock.unlock() }
            return expired && !finished ? nil : result
        }
    }

    private func isQuarantined(_ namespace: String) -> Bool {
        quarantineLock.lock(); defer { quarantineLock.unlock() }
        return quarantinedNamespaces.contains(namespace)
    }

    private func quarantine(script: CompiledScript, reason: String) {
        quarantineLock.lock()
        let inserted = quarantinedNamespaces.insert(script.scriptID).inserted
        quarantineLock.unlock()
        if inserted {
            logger?("script quarantined [\(script.name)]: \(reason); skipped until config reload")
        }
    }

    private func storeRead(namespace: String, key: String) -> String? {
        guard !key.isEmpty, key.utf8.count <= Self.maxStoreKeyBytes else { return nil }
        storeLock.lock(); defer { storeLock.unlock() }
        return persistentStore[namespace]?[key]
    }

    /// `value == nil` deletes the key (Surge `$persistentStore.write(null, key)`).
    /// Returns false when a quota would be exceeded; the store is left unchanged.
    private func storeWrite(namespace: String, value: String?, key: String) -> Bool {
        guard !key.isEmpty, key.utf8.count <= Self.maxStoreKeyBytes else { return false }
        storeLock.lock(); defer { storeLock.unlock() }
        var kv = persistentStore[namespace] ?? [:]
        let oldBytes = kv[key].map { key.utf8.count + $0.utf8.count } ?? 0
        guard let value else {
            if kv.removeValue(forKey: key) != nil {
                persistentStore[namespace] = kv
                storeBytesByNamespace[namespace, default: 0] -= oldBytes
                storeBytesTotal -= oldBytes
            }
            return true
        }
        guard value.utf8.count <= Self.maxStoreValueBytes else { return false }
        if kv[key] == nil, kv.count >= Self.maxStoreKeysPerScript { return false }
        let newBytes = key.utf8.count + value.utf8.count
        let nsBytes = (storeBytesByNamespace[namespace] ?? 0) - oldBytes + newBytes
        guard nsBytes <= Self.maxStoreBytesPerScript else { return false }
        guard storeBytesTotal - oldBytes + newBytes <= Self.maxStoreBytesTotal else { return false }
        kv[key] = value
        persistentStore[namespace] = kv
        storeBytesByNamespace[namespace] = nsBytes
        storeBytesTotal += newBytes - oldBytes
        return true
    }

    private func runJS(
        script: CompiledScript,
        request: [String: Any],
        response: [String: Any]?
    ) -> [String: Any]? {
        if isQuarantined(script.scriptID) { return nil }
        // Bound concurrent JS contexts; if every slot is held (e.g. by hung
        // scripts), skip this script instead of queueing another thread or
        // stalling traffic behind the full timeout.
        guard executionSlots.wait(timeout: .now() + 0.1) == .success else {
            logger?("script skipped [\(script.name)]: all \(Self.maxConcurrentScripts) JS slots busy")
            return nil
        }

        let state = ScriptRunState()
        let sem = DispatchSemaphore(value: 0)
        let timeout = scriptTimeout

        let q = DispatchQueue(label: "com.yamabiko.jsc.runner", qos: .userInitiated)
        q.async { [weak self] in
            guard let self else {
                sem.signal()
                return
            }
            // Slot is released only when the JS thread actually exits; a script
            // that cannot be terminated therefore permanently consumes one of
            // the bounded slots instead of leaking a thread per request.
            defer { self.executionSlots.signal() }
            guard let ctx = JSContext() else {
                sem.signal()
                return
            }
            defer {
                JSGarbageCollect(ctx.jsGlobalContextRef)
            }
            ctx.exceptionHandler = { [weak self] _, ex in
                if let msg = ex?.toString() {
                    self?.logger?("script err [\(script.name)]: \(msg)")
                }
            }
            ctx.setObject(request, forKeyedSubscript: "$request" as NSString)
            if let response {
                ctx.setObject(response, forKeyedSubscript: "$response" as NSString)
            }
            ctx.setObject(script.argument, forKeyedSubscript: "$argument" as NSString)

            let doneBlock: @convention(block) (JSValue?) -> Void = { val in
                if state.complete(with: val?.toDictionary() as? [String: Any]) {
                    sem.signal()
                }
            }
            ctx.setObject(doneBlock, forKeyedSubscript: "$done" as NSString)

            let namespace = script.storeNamespace
            // Missing key reads as JS `null` (Surge `$persistentStore.read` /
            // Quantumult X `$prefs.valueForKey` semantics), not `undefined`:
            // a nil String? would bridge to `undefined`, so return NSNull,
            // which JavaScriptCore bridges to `null`.
            let readStore: @convention(block) (String) -> Any = { [weak self] key in
                guard let self, !state.isExpired,
                      let value = self.storeRead(namespace: namespace, key: key) else {
                    return NSNull()
                }
                return value
            }
            let writeStore: @convention(block) (JSValue?, String) -> Bool = { [weak self] val, key in
                guard let self, !state.isExpired else { return false }
                if let val, !val.isNull, !val.isUndefined {
                    return self.storeWrite(namespace: namespace, value: val.toString() ?? "", key: key)
                }
                return self.storeWrite(namespace: namespace, value: nil, key: key)
            }
            let noopLog: @convention(block) (String) -> Void = { [weak self] msg in
                self?.logger?("js[\(script.name)]: \(String(msg.prefix(160)))")
            }
            let noopPost: @convention(block) (JSValue?, JSValue?, JSValue?) -> Void = { _, _, _ in }

            ctx.setObject(["read": readStore, "write": writeStore], forKeyedSubscript: "$persistentStore" as NSString)
            ctx.setObject(["valueForKey": readStore, "setValueForKey": writeStore], forKeyedSubscript: "$prefs" as NSString)
            ctx.setObject(["post": noopPost], forKeyedSubscript: "$notification" as NSString)
            ctx.setObject(["log": noopLog, "warn": noopLog, "error": noopLog], forKeyedSubscript: "console" as NSString)

            // JSContext has no public interrupt API. Where the JavaScriptCore
            // execution-time-limit entry point is present it forcibly terminates
            // the script at the deadline (including a loop after `$done`);
            // otherwise the caller-side timeout + quarantine + slot bound above
            // are the containment.
            let group = JSContextGetGroup(ctx.jsGlobalContextRef)
            JSExecutionLimiter.setLimit?(group, timeout, JSExecutionLimiter.shouldTerminate, nil)
            let started = DispatchTime.now()
            ctx.evaluateScript(script.source)
            JSExecutionLimiter.clearLimit?(group)
            let elapsed = Double(DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000_000
            if elapsed > timeout {
                self.quarantine(script: script, reason: "execution exceeded \(timeout)s")
            }

            if !state.isFinished {
                sem.signal()
            }
        }

        if sem.wait(timeout: .now() + timeout) == .timedOut {
            state.expire()
            quarantine(script: script, reason: "no $done within \(timeout)s")
            return nil
        }
        return state.takeResult()
    }

    static func pruneJSONPaths(data: Data, dotPaths: [String]) -> Data? {
        guard let root = try? JSONSerialization.jsonObject(with: data, options: [.mutableContainers]) else {
            return nil
        }
        var changed = false
        var mutableRoot: Any = root
        for path in dotPaths {
            let segments = path.split(separator: ".").map(String.init).filter { !$0.isEmpty }
            guard !segments.isEmpty else { continue }
            if deletePath(&mutableRoot, segments: segments, idx: 0) {
                changed = true
            }
        }
        guard changed, JSONSerialization.isValidJSONObject(mutableRoot),
              let out = try? JSONSerialization.data(withJSONObject: mutableRoot, options: []) else {
            return nil
        }
        return out
    }

    private static func deletePath(_ node: inout Any, segments: [String], idx: Int) -> Bool {
        let key = segments[idx]
        if let arr = node as? NSMutableArray {
            var changed = false
            for i in 0..<arr.count {
                var elem: Any = arr[i]
                if deletePath(&elem, segments: segments, idx: idx) {
                    changed = true
                }
            }
            return changed
        }
        if let dict = node as? NSMutableDictionary {
            if idx == segments.count - 1 {
                if dict.object(forKey: key) != nil {
                    dict.removeObject(forKey: key)
                    return true
                }
                return false
            }
            guard var child = dict.object(forKey: key) else { return false }
            return deletePath(&child, segments: segments, idx: idx + 1)
        }
        return false
    }
}

/// JavaScriptCore execution-time limit (private C API, looked up dynamically so
/// the app still runs where the symbol is absent). `JSContextGroupSetExecutionTimeLimit`
/// arranges for the callback to be consulted once the group's scripts have run
/// for `limit` seconds; returning true terminates execution with an exception.
/// Each `JSContext()` owns its context group, so the limit is per-script-run.
enum JSExecutionLimiter {
    typealias ShouldTerminate = @convention(c) (JSContextRef?, UnsafeMutableRawPointer?) -> Bool
    typealias SetLimit = @convention(c) (JSContextGroupRef?, Double, ShouldTerminate?, UnsafeMutableRawPointer?) -> Void
    typealias ClearLimit = @convention(c) (JSContextGroupRef?) -> Void

    static let shouldTerminate: ShouldTerminate = { _, _ in true }

    static let setLimit: SetLimit? = lookup("JSContextGroupSetExecutionTimeLimit")
    static let clearLimit: ClearLimit? = lookup("JSContextGroupClearExecutionTimeLimit")

    static var isAvailable: Bool { setLimit != nil }

    private static func lookup<T>(_ name: String) -> T? {
        // RTLD_DEFAULT == (void *)-2 on Darwin.
        guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), name) else { return nil }
        return unsafeBitCast(sym, to: T.self)
    }
}
