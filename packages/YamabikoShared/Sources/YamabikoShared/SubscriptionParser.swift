import Foundation

public struct SubscriptionResult: Equatable, Sendable {
    public var nodes: [NodeConfig]
    public var tailscaleNodes: [TailscaleNodeConfig]
    public var tunAddr: String
    public var checkIntervalHours: Int
    public var autostart: Bool?
    public var status: String
    public var message: String
    public var manifestURL: String

    public var isDenied: Bool {
        let s = status.lowercased()
        return s == "device_limit_exceeded" || s == "disabled_or_quota_exceeded" || s == "upgrade_required"
    }

    public init(
        nodes: [NodeConfig] = [],
        tailscaleNodes: [TailscaleNodeConfig] = [],
        tunAddr: String = "",
        checkIntervalHours: Int = 24,
        autostart: Bool? = nil,
        status: String = "",
        message: String = "",
        manifestURL: String = ""
    ) {
        self.nodes = nodes
        self.tailscaleNodes = tailscaleNodes
        self.tunAddr = tunAddr
        self.checkIntervalHours = checkIntervalHours
        self.autostart = autostart
        self.status = status
        self.message = message
        self.manifestURL = manifestURL
    }
}

public enum SubscriptionParser {
    public static func parse(body: String, statusHeader: String = "") -> SubscriptionResult {
        var res = SubscriptionResult()
        if !statusHeader.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            res.status = statusHeader.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        }
        var seenNames: [String: Int] = [:]

        for rawLine in body.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty { continue }

            if line.hasPrefix("#") {
                let directive = String(line.dropFirst()).trimmingCharacters(in: .whitespaces)
                if let eq = directive.firstIndex(of: "=") {
                    let key = String(directive[..<eq]).trimmingCharacters(in: .whitespaces).lowercased()
                    let val = String(directive[directive.index(after: eq)...]).trimmingCharacters(in: .whitespaces)
                    switch key {
                    case "tun-addr", "tun_addr":
                        res.tunAddr = val
                    case "check-interval-hours", "check_interval_hours":
                        if let h = Int(val), h >= 1, h <= 168 {
                            res.checkIntervalHours = h
                        }
                    case "autostart":
                        res.autostart = (val.lowercased() == "true" || val == "1" || val.lowercased() == "yes")
                    case "status":
                        res.status = val.lowercased()
                    case "message":
                        res.message = val
                    case "manifest-url", "manifest_url":
                        res.manifestURL = val
                    default:
                        break
                    }
                }
                continue
            }

            if line.lowercased().hasPrefix("tailscale://"),
               let ts = TailscaleNodeConfig.parseURI(line, source: .subscription) {
                res.tailscaleNodes.append(ts)
                continue
            }

            if line.lowercased().hasPrefix("tsubasa://"), var node = try? NodeConfig.parseImport(line) {
                node.source = .subscription
                if !res.tunAddr.isEmpty && node.tunAddr.isEmpty {
                    node.tunAddr = res.tunAddr
                }
                let baseName = node.name.isEmpty ? node.server : node.name
                let count = seenNames[baseName, default: 0] + 1
                seenNames[baseName] = count
                node.name = count > 1 ? "\(baseName)-\(count)" : baseName
                node.id = "sub-\(node.name)-\(node.server.replacingOccurrences(of: ":", with: "_"))"
                res.nodes.append(node)
            }
        }
        return res
    }
}
