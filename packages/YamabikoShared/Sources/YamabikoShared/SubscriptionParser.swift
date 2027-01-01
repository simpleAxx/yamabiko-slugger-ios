import Foundation

public struct SubscriptionResult: Equatable, Sendable {
    public var nodes: [NodeConfig]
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
        tunAddr: String = "",
        checkIntervalHours: Int = 24,
        autostart: Bool? = nil,
        status: String = "",
        message: String = "",
        manifestURL: String = ""
    ) {
        self.nodes = nodes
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
        var usedIDs = Set<String>()
        let headerStatus = res.status

        for rawLine in body.prefix(4_194_304).components(separatedBy: .newlines).prefix(20000) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            if line.isEmpty || line.count > 8192 { continue }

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
                        // Header status is authoritative; a body
                        // directive must not override it (I11).
                        if headerStatus.isEmpty {
                            res.status = String(val.prefix(128)).lowercased()
                        }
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

            let lowLine = line.lowercased()
            if (lowLine.hasPrefix("tsubasa://") || lowLine.hasPrefix("socks5://") || lowLine.hasPrefix("http://")),
               var node = try? NodeConfig.parseImport(line) {
                node.source = .subscription
                if !res.tunAddr.isEmpty && node.tunAddr.isEmpty {
                    node.tunAddr = res.tunAddr
                }
                guard res.nodes.count < 1000 else { continue }
                let baseName = node.name.isEmpty ? node.server : node.name
                var count = seenNames[baseName, default: 0] + 1
                var candidateName = count > 1 ? "\(baseName)-\(count)" : baseName
                var candidateID = "sub-\(candidateName)-\(node.server.replacingOccurrences(of: ":", with: "_"))"
                while usedIDs.contains(candidateID) || seenNames[candidateName] != nil && candidateName != baseName {
                    count += 1
                    candidateName = "\(baseName)-\(count)"
                    candidateID = "sub-\(candidateName)-\(node.server.replacingOccurrences(of: ":", with: "_"))"
                }
                seenNames[baseName] = count
                if candidateName != baseName { seenNames[candidateName] = 1 }
                node.name = candidateName
                node.id = candidateID
                usedIDs.insert(candidateID)
                res.nodes.append(node)
            }
        }
        // tun-addr directive applies to every node regardless of
        // where it appeared in the body (I11).
        if !res.tunAddr.isEmpty {
            for i in res.nodes.indices where res.nodes[i].tunAddr.isEmpty {
                res.nodes[i].tunAddr = res.tunAddr
            }
        }
        res.message = String(res.message.prefix(512))
        res.manifestURL = String(res.manifestURL.prefix(2048))
        return res
    }
}
