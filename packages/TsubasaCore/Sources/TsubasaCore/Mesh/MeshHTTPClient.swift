// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Foundation

// MARK: - HTTP/1.1 Remote Management Client over `tsubasa:` Stream (`internal/yamabiko/afar.go`)

public struct MeshHTTPResponse: Equatable, Sendable {
    public let statusCode: Int
    public let reason: String
    public let headers: [String: String]
    public let body: Data

    public init(statusCode: Int, reason: String, headers: [String: String], body: Data) {
        self.statusCode = statusCode
        self.reason = reason
        self.headers = headers
        self.body = body
    }

    public var bodyString: String {
        String(data: body, encoding: .utf8) ?? ""
    }
}

public enum MeshRemoteError: Error, LocalizedError, Sendable {
    case invalidResponse
    case httpStatus(Int, String)
    case trialTimeout
    case streamClosed
    case appleSelfUpdateProhibited

    public var errorDescription: String? {
        switch self {
        case .invalidResponse: return "remote: invalid HTTP/1.1 response"
        case .httpStatus(let code, let msg): return "remote: HTTP \(code) \(msg)"
        case .trialTimeout: return "remote: node did not return on trial within 60s (automatic rollback expected)"
        case .streamClosed: return "remote: tsubasa: stream closed"
        case .appleSelfUpdateProhibited: return "remote: self-replacing signed Apple binaries is prohibited"
        }
    }
}

public struct RemoteAbout: Codable, Equatable, Sendable {
    public var program: String
    public var version: String
    public var system: String
    public var began: String
    public var onTrial: Bool
    public var out: String?
    public var outIsThere: Bool?

    enum CodingKeys: String, CodingKey {
        case program, version, system, began
        case onTrial = "on_trial"
        case out
        case outIsThere = "out_is_there"
    }

    public init(
        program: String = "",
        version: String = "",
        system: String = "",
        began: String = "",
        onTrial: Bool = false,
        out: String? = nil,
        outIsThere: Bool? = nil
    ) {
        self.program = program
        self.version = version
        self.system = system
        self.began = began
        self.onTrial = onTrial
        self.out = out
        self.outIsThere = outIsThere
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        program = try c.decodeIfPresent(String.self, forKey: .program) ?? ""
        version = try c.decodeIfPresent(String.self, forKey: .version) ?? ""
        system = try c.decodeIfPresent(String.self, forKey: .system) ?? ""
        began = try c.decodeIfPresent(String.self, forKey: .began) ?? ""
        onTrial = try c.decodeIfPresent(Bool.self, forKey: .onTrial) ?? false
        out = try c.decodeIfPresent(String.self, forKey: .out)
        outIsThere = try c.decodeIfPresent(Bool.self, forKey: .outIsThere)
    }
}

public struct RemoteSettingItem: Codable, Equatable, Sendable, Identifiable {
    public var name: String
    public var value: String
    public var defaultValue: String
    public var usage: String
    public var isBool: Bool
    public var fixed: String?

    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name, value, usage, fixed
        case defaultValue = "default"
        case isBool = "bool"
    }

    public init(
        name: String,
        value: String,
        defaultValue: String = "",
        usage: String = "",
        isBool: Bool = false,
        fixed: String? = nil
    ) {
        self.name = name
        self.value = value
        self.defaultValue = defaultValue
        self.usage = usage
        self.isBool = isBool
        self.fixed = fixed
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        value = try c.decodeIfPresent(String.self, forKey: .value) ?? ""
        defaultValue = try c.decodeIfPresent(String.self, forKey: .defaultValue) ?? ""
        usage = try c.decodeIfPresent(String.self, forKey: .usage) ?? ""
        isBool = try c.decodeIfPresent(Bool.self, forKey: .isBool) ?? false
        fixed = try c.decodeIfPresent(String.self, forKey: .fixed)
    }
}

public struct RemoteSettingsView: Codable, Equatable, Sendable {
    public var settings: [RemoteSettingItem]
    public var fixed: String?
    public var trialMs: Int64?

    enum CodingKeys: String, CodingKey {
        case settings, fixed
        case trialMs = "trial_ms"
    }

    public init(settings: [RemoteSettingItem] = [], fixed: String? = nil, trialMs: Int64? = nil) {
        self.settings = settings
        self.fixed = fixed
        self.trialMs = trialMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        settings = try c.decodeIfPresent([RemoteSettingItem].self, forKey: .settings) ?? []
        fixed = try c.decodeIfPresent(String.self, forKey: .fixed)
        trialMs = try c.decodeIfPresent(Int64.self, forKey: .trialMs)
    }
}

public struct RemoteFlowItem: Codable, Equatable, Sendable, Identifiable {
    public var user: String
    public var kind: String
    public var to: String
    public var bytesFromClient: UInt64
    public var bytesToClient: UInt64
    public var opened: String

    public var id: String { "\(user)|\(kind)|\(to)|\(opened)" }

    enum CodingKeys: String, CodingKey {
        case user, kind, to, opened
        case bytesFromClient = "bytes_from_client"
        case bytesToClient = "bytes_to_client"
    }

    public init(
        user: String = "",
        kind: String = "",
        to: String = "",
        bytesFromClient: UInt64 = 0,
        bytesToClient: UInt64 = 0,
        opened: String = ""
    ) {
        self.user = user
        self.kind = kind
        self.to = to
        self.bytesFromClient = bytesFromClient
        self.bytesToClient = bytesToClient
        self.opened = opened
    }
}

public struct RemoteUserItem: Codable, Equatable, Sendable, Identifiable {
    public var name: String
    public var sessions: Int
    public var flows: Int
    public var bytesFromClient: UInt64
    public var bytesToClient: UInt64
    public var since: String

    public var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name, sessions, flows, since
        case bytesFromClient = "bytes_from_client"
        case bytesToClient = "bytes_to_client"
    }
}

public struct RemoteUpdateInfo: Codable, Equatable, Sendable {
    public var release: String
    public var newer: Bool

    public init(release: String = "", newer: Bool = false) {
        self.release = release
        self.newer = newer
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        release = try c.decodeIfPresent(String.self, forKey: .release) ?? ""
        newer = try c.decodeIfPresent(Bool.self, forKey: .newer) ?? false
    }
}

public struct RemoteTrialResult: Codable, Equatable, Sendable {
    public var release: String
    public var straight: Bool

    public init(release: String = "", straight: Bool = false) {
        self.release = release
        self.straight = straight
    }
}

public struct RemoteNodeInspectSnapshot: Codable, Equatable, Sendable {
    public var about: RemoteAbout?
    public var update: RemoteUpdateInfo?
    public var settings: RemoteSettingsView?
    public var users: [RemoteUserItem]
    public var flows: [RemoteFlowItem]
    public var logs: [String]
    public var things: [MeshThing]
    public var error: String?

    public init(
        about: RemoteAbout? = nil,
        update: RemoteUpdateInfo? = nil,
        settings: RemoteSettingsView? = nil,
        users: [RemoteUserItem] = [],
        flows: [RemoteFlowItem] = [],
        logs: [String] = [],
        things: [MeshThing] = [],
        error: String? = nil
    ) {
        self.about = about
        self.update = update
        self.settings = settings
        self.users = users
        self.flows = flows
        self.logs = logs
        self.things = things
        self.error = error
    }
}

/// Zero-dependency HTTP/1.1 client over `TsubasaStream("tsubasa:")` (`v313_mesh_spec.md` §1.6.5).
public enum MeshHTTPClient {
    public static let keeperAddr = "tsubasa:"
    public static let thingsAddr = ":"
    private static let maxResponseBytes = 4 * 1024 * 1024

    /// Formats a valid HTTP/1.1 request targeting `path` on `Host: localhost` (`Connection: close`).
    public static func encodeRequest(
        method: String,
        path: String,
        body: Data? = nil,
        contentType: String = "application/json"
    ) -> Data {
        let cleanPath = path.hasPrefix("/") ? path : "/\(path)"
        var hdr = "\(method.uppercased()) \(cleanPath) HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        if let body, !body.isEmpty {
            hdr += "Content-Type: \(contentType)\r\nContent-Length: \(body.count)\r\n"
        }
        hdr += "\r\n"
        var out = Data(hdr.utf8)
        if let body, !body.isEmpty {
            out.append(body)
        }
        return out
    }

    /// Parses a complete raw HTTP/1.1 response (supporting `Content-Length`, `Transfer-Encoding: chunked`, or EOF).
    public static func parseResponse(_ raw: Data) throws -> MeshHTTPResponse {
        let sep = Data("\r\n\r\n".utf8)
        guard let range = raw.range(of: sep),
              let hdrStr = String(data: raw[raw.startIndex..<range.lowerBound], encoding: .utf8) else {
            throw MeshRemoteError.invalidResponse
        }
        let lines = hdrStr.components(separatedBy: "\r\n")
        guard let statusLine = lines.first else { throw MeshRemoteError.invalidResponse }
        let parts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/1."), let code = Int(parts[1]) else {
            throw MeshRemoteError.invalidResponse
        }
        let reason = parts.count >= 3 ? String(parts[2]) : ""
        var headers: [String: String] = [:]
        for line in lines.dropFirst() where !line.isEmpty {
            if let colon = line.firstIndex(of: ":") {
                let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                headers[k] = v
            }
        }
        let rawBody = Data(raw[range.upperBound..<raw.endIndex])
        let body: Data
        if let te = headers["transfer-encoding"], te.lowercased().contains("chunked") {
            body = decodeChunked(rawBody) ?? rawBody
        } else if let clStr = headers["content-length"], let cl = Int(clStr), cl >= 0 {
            body = Data(rawBody.prefix(cl))
        } else {
            body = rawBody
        }
        return MeshHTTPResponse(statusCode: code, reason: reason, headers: headers, body: body)
    }

    public static func decodeChunked(_ data: Data) -> Data? {
        var out = Data()
        let crlf = Data("\r\n".utf8)
        var pos = data.startIndex
        while pos < data.endIndex {
            guard let lineEnd = data.range(of: crlf, in: pos..<data.endIndex),
                  let sizeLine = String(data: data[pos..<lineEnd.lowerBound], encoding: .ascii) else {
                return nil
            }
            let hexPart = sizeLine.split(separator: ";", maxSplits: 1).first.map(String.init)?
                .trimmingCharacters(in: .whitespaces) ?? ""
            // Reject "-1"/"+1"/oversized sizes: Int(_, radix:) accepts
            // a sign, and a negative chunkSize traps the range below.
            guard !hexPart.isEmpty, hexPart.count <= 8,
                  hexPart.allSatisfy({ $0.isHexDigit }),
                  let chunkSize = Int(hexPart, radix: 16), chunkSize >= 0 else { return nil }
            pos = lineEnd.upperBound
            if chunkSize == 0 {
                return out
            }
            guard chunkSize <= data.endIndex - pos,
                  out.count + chunkSize <= 8 * 1024 * 1024 else { return nil }
            out.append(data[pos..<(pos + chunkSize)])
            pos += chunkSize
            guard pos + 2 <= data.endIndex, data[pos] == 0x0D, data[pos + 1] == 0x0A else {
                return nil
            }
            pos += 2
        }
        return out
    }

    /// Executes one HTTP/1.1 request over a freshly opened `tsubasa:` stream.
    public static func request(
        openStream: (String) throws -> TsubasaStream,
        method: String,
        path: String,
        body: Data? = nil,
        timeoutSeconds: Double = 15.0
    ) throws -> MeshHTTPResponse {
        let stream = try openStream(keeperAddr)
        defer { stream.close() }
        let reqData = encodeRequest(method: method, path: path, body: body)
        try stream.write(reqData)
        stream.closeWrite()

        var raw = Data()
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while raw.count < maxResponseBytes {
            let rem = deadline.timeIntervalSinceNow
            if rem <= 0 { break }
            do {
                let chunk = try stream.read(maxBytes: 32768, timeoutSeconds: min(rem, 5.0))
                if chunk.isEmpty { break }
                raw.append(chunk)
            } catch StreamError.timeout {
                if Date() >= deadline { break }
            } catch {
                break
            }
        }
        return try parseResponse(raw)
    }

    /// Executes `tryAfar` 60-second trial flow (`POST /v1/settings` or `POST /v1/update`) against a remote
    /// `tsubasa-tun` server, polling `GET /v1/about` every 300ms until `began` changes with `on_trial == true`,
    /// then confirming with `POST /v1/settings/keep`.
    /// Note: Never replaces signed local Apple binaries; only drives remote server trials over `tsubasa:`.
    public static func tryAfar(
        openStream: (String) throws -> TsubasaStream,
        isStraight: () -> Bool,
        actionPath: String,
        body: Data?,
        requestTimeoutSeconds: Double = 120.0
    ) throws -> RemoteTrialResult {
        // 1. Capture current `began` timestamp before triggering restart.
        let beforeResp = try request(openStream: openStream, method: "GET", path: "/v1/about", timeoutSeconds: 10.0)
        guard beforeResp.statusCode == 200,
              let before = try? JSONDecoder().decode(RemoteAbout.self, from: beforeResp.body) else {
            throw MeshRemoteError.httpStatus(beforeResp.statusCode, beforeResp.bodyString)
        }

        // 2. Trigger remote trial change or update (`POST /v1/settings` or `POST /v1/update`).
        let trigResp = try request(openStream: openStream, method: "POST", path: actionPath, body: body, timeoutSeconds: requestTimeoutSeconds)
        guard trigResp.statusCode >= 200 && trigResp.statusCode < 300 else {
            throw MeshRemoteError.httpStatus(trigResp.statusCode, trigResp.bodyString)
        }
        struct TrialReply: Decodable {
            let release: String?
            let trial_ms: Int64?
            let error: String?
        }
        let parsed = try? JSONDecoder().decode(TrialReply.self, from: trigResp.body)
        if let err = parsed?.error, !err.isEmpty {
            throw MeshRemoteError.httpStatus(trigResp.statusCode, err)
        }
        let trialMs = max(10_000, min(120_000, parsed?.trial_ms ?? 60_000))
        let release = parsed?.release ?? ""

        // 3. Poll `GET /v1/about` every 300ms until remote restarts with a new `began` & `on_trial == true`.
        let deadline = Date().addingTimeInterval(Double(trialMs) / 1000.0)
        var confirmed = false
        while Date() < deadline {
            Thread.sleep(forTimeInterval: 0.300)
            if let pollResp = try? request(openStream: openStream, method: "GET", path: "/v1/about", timeoutSeconds: 4.0),
               pollResp.statusCode == 200,
               let after = try? JSONDecoder().decode(RemoteAbout.self, from: pollResp.body),
               after.began != before.began && after.onTrial {
                let keepResp = try request(openStream: openStream, method: "POST", path: "/v1/settings/keep", body: Data("{}".utf8), timeoutSeconds: 8.0)
                if keepResp.statusCode >= 200 && keepResp.statusCode < 300 {
                    confirmed = true
                    break
                }
            }
        }
        guard confirmed else { throw MeshRemoteError.trialTimeout }

        // 4. Wait up to 3s for direct reachability verification.
        let straightDeadline = Date().addingTimeInterval(3.0)
        var straight = isStraight()
        while !straight && Date() < straightDeadline {
            Thread.sleep(forTimeInterval: 0.250)
            straight = isStraight()
        }
        return RemoteTrialResult(release: release, straight: straight)
    }
}
