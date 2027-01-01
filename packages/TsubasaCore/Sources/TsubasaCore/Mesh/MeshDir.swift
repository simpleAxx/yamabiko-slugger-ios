// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation

// MARK: - Atomic Mesh Directory Persistence (`mesh/dir.go`)

/// Persists a single node's mesh state in a directory:
/// - `key`: 32-byte seed (raw base64url)
/// - `network`: `tsubasa-net:...` (or `<tsubasa-join|share:...> <name>` while joining)
/// - `map`: newline-delimited raw base64url signed certs & records
/// - `table`: newline-delimited IPv4 `ip:port` responsive DHT nodes
public struct MeshDir: Sendable {
    public let url: URL

    public init(url: URL) {
        self.url = url
    }

    public init(path: String) {
        self.url = URL(fileURLWithPath: path, isDirectory: true)
    }

    private func fileURL(_ name: String) -> URL {
        url.appendingPathComponent(name, isDirectory: false)
    }

    public var isIn: Bool {
        FileManager.default.fileExists(atPath: fileURL("network").path)
    }

    public func loadOrCreateKey() throws -> MeshKey {
        let keyURL = fileURL("key")
        if let raw = try? String(contentsOf: keyURL, encoding: .utf8) {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let seed = MeshBase64URL.decode(trimmed) else {
                throw MeshError.invalidBase64
            }
            return try MeshKey(seed: seed)
        }
        let k = MeshKey()
        try atomicWrite(name: "key", text: MeshBase64URL.encode(k.seed) + "\n")
        return k
    }

    /// Creates a new mesh network with this machine as Rank 1 and returns the one-time `MeshOwner` key (never persisted).
    public func found(name: String, can: MeshRights = .own, now: Date = Date()) throws -> MeshOwner {
        guard !isIn else { throw MeshError.alreadyInNetwork }
        let safeName = name.isEmpty ? Self.defaultHostName() : name
        guard MeshCert.isGoodName(safeName) else { throw MeshError.badName(safeName) }
        let k = try loadOrCreateKey()
        let owner = MeshOwner()
        let cert = MeshCert(
            rank: 1,
            serial: MeshSerial.clamped(now),
            can: can,
            key: k.publicKey,
            by: .zero,
            name: safeName
        )
        let raw = try owner.sign(cert: cert)
        try atomicWrite(name: "map", text: MeshBase64URL.encode(raw) + "\n")
        try atomicWrite(name: "network", text: owner.network.lineString + "\n")
        return owner
    }

    /// Prepares joining an existing network via a `tsubasa-join:` or `tsubasa-share:` line.
    public func join(invitation: String, name: String = "") throws {
        guard !isIn else { throw MeshError.alreadyInNetwork }
        let chosen = name.isEmpty ? Self.defaultHostName() : name
        guard MeshCert.isGoodName(chosen) else { throw MeshError.badName(chosen) }
        let k = try loadOrCreateKey()
        _ = try MeshMap.invited(line: invitation, key: k)
        try? FileManager.default.removeItem(at: fileURL("map"))
        let cleaned = invitation.trimmingCharacters(in: .whitespacesAndNewlines)
        try atomicWrite(name: "network", text: "\(cleaned) \(chosen)\n")
    }

    /// Opens the persisted `MeshMap` (or throws `.notInNetwork`).
    public func open(now: Date = Date()) throws -> MeshMap {
        let netURL = fileURL("network")
        guard FileManager.default.fileExists(atPath: netURL.path) else {
            throw MeshError.notInNetwork
        }
        let text = try String(contentsOf: netURL, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        let k = try loadOrCreateKey()

        let parts = text.split(separator: " ", maxSplits: 1, omittingEmptySubsequences: true)
        let of = parts.first.map(String.init) ?? ""
        let name = parts.count > 1 ? String(parts[1]).trimmingCharacters(in: .whitespaces) : Self.defaultHostName()

        let map: MeshMap
        if MeshText.isJoinOrShare(of) {
            map = try MeshMap.invited(line: of, key: k)
        } else {
            let net = try MeshText.parseNetwork(of)
            map = MeshMap(network: net, key: k)
        }

        if let mapText = try? String(contentsOf: fileURL("map"), encoding: .utf8) {
            var kept: [Data] = []
            for line in mapText.components(separatedBy: .newlines) {
                let s = line.trimmingCharacters(in: .whitespacesAndNewlines)
                if s.isEmpty || s.hasPrefix("#") { continue }
                if let raw = MeshBase64URL.decode(s) {
                    kept.append(raw)
                }
            }
            _ = try? map.load(messages: kept, now: now)
        }

        if let me = map.nodes[map.selfID], me.isIn {
            map.door = nil
        } else if map.door != nil {
            try map.arrive(name: name, now: now)
        } else if map.nodes[map.selfID] != nil {
            // We were in this network and have been put out (or our cert
            // no longer stands): return the map so the runtime/UI can
            // show the "out" state instead of silently not starting.
            // The runtime must not dial as a member in this state.
            map.door = nil
        } else {
            throw MeshError.notInNetwork
        }
        return map
    }

    /// Atomically persists the map and (once fully admitted) the permanent `tsubasa-net:` line.
    public func keep(_ map: MeshMap) throws {
        var lines: [String] = []
        for raw in map.allMessages() {
            lines.append(MeshBase64URL.encode(raw))
        }
        let mapStr = lines.isEmpty ? "" : (lines.joined(separator: "\n") + "\n")
        try atomicWrite(name: "map", text: mapStr)
        if map.isIn {
            try atomicWrite(name: "network", text: map.network.lineString + "\n")
        }
    }

    /// Leaves this network by archiving the directory as `<dir>.left-YYYYMMDD-HHMMSS`.
    public func leave() throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: url.path) else { return }
        let df = DateFormatter()
        df.dateFormat = "yyyyMMdd-HHmmss"
        df.locale = Locale(identifier: "en_US_POSIX")
        let backup = url.deletingLastPathComponent()
            .appendingPathComponent("\(url.lastPathComponent).left-\(df.string(from: Date()))")
        try fm.moveItem(at: url, to: backup)
    }

    public func loadTable() -> [MeshAddrPort] {
        guard let raw = try? String(contentsOf: fileURL("table"), encoding: .utf8) else { return [] }
        var out: [MeshAddrPort] = []
        for line in raw.components(separatedBy: .newlines) {
            let s = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if s.isEmpty || s.hasPrefix("#") { continue }
            if let ap = MeshAddrPort.parse(s) {
                out.append(ap)
            }
        }
        return out
    }

    public func keepTable(_ nodes: [MeshAddrPort]) {
        let text = nodes.map(\.description).joined(separator: "\n") + (nodes.isEmpty ? "" : "\n")
        try? atomicWrite(name: "table", text: text)
    }

    private func atomicWrite(name: String, text: String) throws {
        let fm = FileManager.default
        try fm.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        _ = Darwin.chmod(url.path, mode_t(0o700))
        let dst = fileURL(name)
        let tmp = url.appendingPathComponent(".\(name).tmp.\(UUID().uuidString)")
        let data = Data(text.utf8)
        let fd = Darwin.open(tmp.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, mode_t(0o600))
        guard fd >= 0 else {
            throw NSError(domain: "MeshDir", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "open(\(tmp.path)) failed"])
        }
        var ok = false
        defer {
            Darwin.close(fd)
            if !ok { _ = Darwin.unlink(tmp.path) }
        }
        var written = 0
        while written < data.count {
            let n = data.withUnsafeBytes { raw in
                Darwin.write(fd, raw.baseAddress!.advanced(by: written), data.count - written)
            }
            if n < 0 {
                if errno == EINTR { continue }
                throw NSError(domain: "MeshDir", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "write failed"])
            }
            written += n
        }
        _ = Darwin.fsync(fd)
        guard Darwin.rename(tmp.path, dst.path) == 0 else {
            throw NSError(domain: "MeshDir", code: Int(errno), userInfo: [NSLocalizedDescriptionKey: "rename failed"])
        }
        ok = true
    }

    public static func defaultHostName() -> String {
        #if os(iOS)
        let raw = ProcessInfo.processInfo.hostName
        let cleaned = MeshCert.sanitizeName(raw)
        return cleaned == "localhost" ? "iphone" : cleaned
        #else
        var buf = [CChar](repeating: 0, count: 256)
        if gethostname(&buf, buf.count) == 0 {
            return MeshCert.sanitizeName(String(cString: buf))
        }
        return "mac"
        #endif
    }
}

/// Multi-network persistence layout matching upstream `yamabiko`:
/// - `<root>/mesh/` — primary owner network (0 or 1)
/// - `<root>/shared/<id>/` — unlimited isolated guest shares
public struct MeshDirectoryStore: Sendable {
    public let rootURL: URL

    public init(rootURL: URL) {
        self.rootURL = rootURL
    }

    public var primaryDir: MeshDir {
        MeshDir(url: rootURL.appendingPathComponent("mesh", isDirectory: true))
    }

    public var sharedRootURL: URL {
        rootURL.appendingPathComponent("shared", isDirectory: true)
    }

    public func sharedDirs() -> [(id: String, dir: MeshDir)] {
        let fm = FileManager.default
        guard let items = try? fm.contentsOfDirectory(at: sharedRootURL, includingPropertiesForKeys: [.isDirectoryKey]) else {
            return []
        }
        var out: [(String, MeshDir)] = []
        for item in items.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            let d = MeshDir(url: item)
            if d.isIn {
                out.append((item.lastPathComponent, d))
            }
        }
        return out
    }

    public func addShared(line: String, name: String = "") throws -> (id: String, dir: MeshDir) {
        try FileManager.default.createDirectory(at: sharedRootURL, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let ts = MeshSerial.clamped(Date())
        let rnd = UInt16.random(in: 0...UInt16.max)
        let id = String(format: "%08x%04x", ts, rnd)
        let dir = MeshDir(url: sharedRootURL.appendingPathComponent(id, isDirectory: true))
        try dir.join(invitation: line, name: name)
        return (id, dir)
    }

    public func removeShared(id: String) throws {
        // Strict ID shape: "." or ".." previously resolved to the shared
        // root (or its parent) and would delete every guest share.
        guard Self.isValidSharedID(id) else { return }
        let target = sharedRootURL.appendingPathComponent(id, isDirectory: true)
        guard target.deletingLastPathComponent().standardizedFileURL.path
                == sharedRootURL.standardizedFileURL.path else { return }
        if FileManager.default.fileExists(atPath: target.path) {
            try FileManager.default.removeItem(at: target)
        }
    }

    static func isValidSharedID(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 64 && id.allSatisfy {
            $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_")
        }
    }
}
