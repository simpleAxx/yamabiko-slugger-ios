// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import Darwin
import Foundation
import os

// MARK: - Discovered Local Services (`internal/things/things.go`)

public struct MeshThing: Codable, Equatable, Hashable, Sendable, Identifiable {
    public var port: UInt16
    public var program: String?
    public var speaks: String?
    public var title: String?

    public var id: UInt16 { port }

    public init(port: UInt16, program: String? = nil, speaks: String? = nil, title: String? = nil) {
        self.port = port
        self.program = program
        self.speaks = speaks
        self.title = title
    }
}

/// Discovers local non-loopback TCP services on macOS (`things.Finder` parity); returns `[]` on sandboxed iOS.
public final class MeshThingsFinder: @unchecked Sendable {
    #if os(macOS)
    private static let quietPorts: [UInt16: String] = [445: "smb", 3389: "rdp"]
    private static let negativeCacheTTL: TimeInterval = 60.0

    private struct CacheEntry {
        let speaks: String
        let title: String
        let at: Date
    }

    private let cacheLock = OSAllocatedUnfairLock<[UInt16: CacheEntry]>(initialState: [:])
    #endif

    public init() {}

    public func discover(adapterIP: String) -> [MeshThing] {
        #if os(macOS)
        let listeners = enumerateListeningSocketsMacOS(adapterIP: adapterIP)
        let now = Date()
        var out: [MeshThing] = []
        out.reserveCapacity(listeners.count)
        for item in listeners {
            if let cached = cacheLock.withLock({ $0[item.port] }),
               (!cached.speaks.isEmpty || now.timeIntervalSince(cached.at) < Self.negativeCacheTTL) {
                out.append(MeshThing(
                    port: item.port,
                    program: item.program.isEmpty ? nil : item.program,
                    speaks: cached.speaks.isEmpty ? nil : cached.speaks,
                    title: cached.title.isEmpty ? nil : cached.title
                ))
                continue
            }
            let (speaks, title) = probeService(host: item.connectHost, port: item.port)
            cacheLock.withLock { $0[item.port] = CacheEntry(speaks: speaks, title: title, at: now) }
            out.append(MeshThing(
                port: item.port,
                program: item.program.isEmpty ? nil : item.program,
                speaks: speaks.isEmpty ? nil : speaks,
                title: title.isEmpty ? nil : title
            ))
        }
        return out
        #else
        // iOS PacketTunnelProvider is sandboxed and consumer-only (matches upstream `mobile/vpn`).
        return []
        #endif
    }

    #if os(macOS)
    private struct ListenerItem {
        let port: UInt16
        let connectHost: String
        let program: String
    }

    private func enumerateListeningSocketsMacOS(adapterIP: String) -> [ListenerItem] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
        proc.arguments = ["-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = FileHandle.nullDevice
        do {
            try proc.run()
        } catch {
            return []
        }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        guard let output = String(data: data, encoding: .utf8) else { return [] }

        let myPID = getpid()
        var currentPID: Int32 = 0
        var currentCmd = ""
        var byPort: [UInt16: ListenerItem] = [:]

        for line in output.components(separatedBy: .newlines) {
            guard let prefix = line.first else { continue }
            let val = String(line.dropFirst())
            switch prefix {
            case "p":
                currentPID = Int32(val) ?? 0
                currentCmd = ""
            case "c":
                currentCmd = val
            case "n":
                guard currentPID != myPID else { continue }
                // Format: "*:8080", "10.9.0.2:8080", "[::]:8080", "127.0.0.1:8080"
                guard let colon = val.lastIndex(of: ":") else { continue }
                let hostPart = String(val[..<colon])
                guard let port = UInt16(val[val.index(after: colon)...]), port > 0 else { continue }
                if hostPart == "*" || hostPart == "0.0.0.0" || hostPart == "[::]" || hostPart == adapterIP {
                    let connectHost = (hostPart == adapterIP) ? adapterIP : "127.0.0.1"
                    if byPort[port] == nil || connectHost == "127.0.0.1" {
                        byPort[port] = ListenerItem(port: port, connectHost: connectHost, program: currentCmd)
                    }
                }
            default:
                break
            }
        }
        return byPort.values.sorted { $0.port < $1.port }
    }

    private func probeService(host: String, port: UInt16) -> (speaks: String, title: String) {
        if let q = Self.quietPorts[port] { return (q, "") }
        if port >= 9100 && port <= 9107 { return ("", "") } // raw printers

        let fd = Darwin.socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
        guard fd >= 0 else { return ("", "") }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        guard host.withCString({ inet_pton(AF_INET, $0, &addr.sin_addr) == 1 }) else { return ("", "") }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { return ("", "") }

        let req = Data("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".utf8)
        _ = req.withUnsafeBytes { Darwin.send(fd, $0.baseAddress, $0.count, 0) }

        var buf = [UInt8](repeating: 0, count: 4096)
        let n = buf.withUnsafeMutableBytes { Darwin.recv(fd, $0.baseAddress, $0.count, 0) }
        guard n > 0 else { return ("", "") }
        let sample = Data(buf[0..<n])
        if sample.starts(with: Data("SSH-".utf8)) { return ("ssh", "") }
        if sample.starts(with: Data("RFB ".utf8)) { return ("vnc", "") }
        if sample.starts(with: Data("HTTP/1.".utf8)) {
            let headStr = String(data: sample.prefix(16), encoding: .ascii) ?? ""
            if headStr.contains(" 400") {
                return ("https", "")
            }
            let title = extractHTMLTitle(sample)
            return ("http", title)
        }
        return ("", "")
    }

    private func extractHTMLTitle(_ data: Data) -> String {
        guard let text = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .isoLatin1) else {
            return ""
        }
        guard let startRange = text.range(of: "<title", options: .caseInsensitive),
              let gt = text[startRange.upperBound...].firstIndex(of: ">"),
              let endRange = text[text.index(after: gt)...].range(of: "</title>", options: .caseInsensitive) else {
            return ""
        }
        let raw = String(text[text.index(after: gt)..<endRange.lowerBound])
        let unescaped = raw
            .replacingOccurrences(of: "&amp;", with: "&")
            .replacingOccurrences(of: "&lt;", with: "<")
            .replacingOccurrences(of: "&gt;", with: ">")
            .replacingOccurrences(of: "&quot;", with: "\"")
            .replacingOccurrences(of: "&#39;", with: "'")
        let collapsed = unescaped.split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        return String(collapsed.prefix(80))
    }
    #endif
}
