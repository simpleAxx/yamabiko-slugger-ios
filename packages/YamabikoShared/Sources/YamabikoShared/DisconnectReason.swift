import Foundation

/// Why a VPN session ended, recorded in the persisted logs so a later
/// diagnostic upload can tell a manual disconnect from a passive one
/// (system kill, network loss, provider failure, …) and, for passive
/// disconnects, what interrupted it.
///
/// The app side only observes `NEVPNStatus` transitions plus
/// `fetchLastDisconnectError`; the extension side observes
/// `NEProviderStopReason` in `stopTunnel`. Both feed this classifier /
/// formatter so the two log streams use the same vocabulary:
/// `disconnect kind=manual|planned|passive cause=…`.
public enum DisconnectKind: String, Sendable {
    /// User tapped disconnect in the app (or system settings stop that
    /// the app itself initiated via `stopVPNTunnel`).
    case manual
    /// App-initiated restart: node/policy switch, post-update recycle.
    case planned
    /// Session ended without the app asking: system termination,
    /// network change/loss, provider failure, sleep, app update, …
    case passive
}

public struct DisconnectRecord: Equatable, Sendable {
    public var kind: DisconnectKind
    /// Machine-readable cause token, e.g. `user`, `node-switch`,
    /// `no-network`, `provider-failed`, `sleep`, `unknown`.
    public var cause: String
    /// Human-readable detail (stop-reason name, last-disconnect error).
    public var detail: String

    public init(kind: DisconnectKind, cause: String, detail: String = "") {
        self.kind = kind
        self.cause = cause
        self.detail = detail
    }

    /// One-line log form, e.g.
    /// `disconnect kind=passive cause=no-network prev=connected desired=true detail=…`
    public func logLine(previousStatus: String,
                        desiredConnected: Bool,
                        activeNode: String = "") -> String {
        var parts = ["disconnect kind=\(kind.rawValue)",
                     "cause=\(cause)",
                     "prev=\(previousStatus)",
                     "desired=\(desiredConnected)"]
        if !activeNode.isEmpty { parts.append("node=\(activeNode)") }
        if !detail.isEmpty { parts.append("detail=\(detail)") }
        return parts.joined(separator: " ")
    }
}

public enum DisconnectClassifier {
    /// App-side classification from the flags the app itself set before
    /// the status transition to `.disconnected`.
    ///
    /// - `userInitiated`: `disconnect()` was called (manual stop).
    /// - `plannedStop`: app is restarting the tunnel on purpose
    ///   (node/policy switch, post-update recycle).
    /// - otherwise, if a session was up or coming up, the disconnect is
    ///   passive and `lastError` (from `fetchLastDisconnectError`)
    ///   describes what interrupted it.
    public static func classify(userInitiated: Bool,
                                plannedStop: Bool,
                                wasActiveOrConnecting: Bool,
                                lastErrorDomain: String? = nil,
                                lastErrorCode: Int? = nil,
                                lastErrorMessage: String? = nil) -> DisconnectRecord? {
        // `plannedStop` means app-initiated restart only (node/policy
        // switch, post-update recycle); a plain manual disconnect must
        // not set it, or it would be misrecorded as planned.
        if plannedStop {
            return DisconnectRecord(kind: .planned, cause: "app-restart",
                                    detail: "节点/策略切换或更新后回收，App 主动重启隧道")
        }
        if userInitiated {
            return DisconnectRecord(kind: .manual, cause: "user",
                                    detail: "用户手动断开")
        }
        guard wasActiveOrConnecting else { return nil }
        return DisconnectRecord(kind: .passive,
                                cause: causeToken(errorDomain: lastErrorDomain,
                                                  errorCode: lastErrorCode,
                                                  message: lastErrorMessage),
                                detail: detailText(errorDomain: lastErrorDomain,
                                                   errorCode: lastErrorCode,
                                                   message: lastErrorMessage))
    }

    /// Maps `NEVPNConnectionErrorDomain` codes / message keywords to a
    /// stable cause token. Unknown interruptions stay `unknown` with the
    /// raw domain/code/message preserved in the detail, never guessed.
    public static func causeToken(errorDomain: String?,
                                  errorCode: Int?,
                                  message: String?) -> String {
        let msg = (message ?? "").lowercased()
        if errorDomain == "NEVPNConnectionErrorDomain" {
            // NEVPNConnectionError raw values in header declaration order.
            switch errorCode {
            case 1: return "overslept"
            case 2: return "no-network"
            case 3: return "unrecoverable-network-change"
            case 4: return "configuration-failed"
            case 5: return "authentication-failed"
            case 6: return "configuration-not-found"
            case 7: return "negotiation-failed"
            case 8: return "server-address-resolution-failed"
            case 9: return "server-not-responding"
            case 10: return "server-dead"
            case 11: return "server-disconnected"
            case 12: return "extension-terminated" // pluginFailed: provider died/interrupted
            case 13: return "provider-disabled"
            case 14, 15, 16: return "client-certificate"
            case 17, 18, 19: return "server-certificate"
            default: break
            }
        }
        if msg.contains("no network") || msg.contains("network is unreachable")
            || msg.contains("无网络") || msg.contains("网络不可用") {
            return "no-network"
        }
        if msg.contains("sleep") || msg.contains("休眠") { return "sleep" }
        if msg.contains("provider") && (msg.contains("fail") || msg.contains("terminat")) {
            return "provider-failed"
        }
        if msg.contains("timed out") || msg.contains("timeout") || msg.contains("超时") {
            return "timeout"
        }
        if (message ?? "").isEmpty && errorDomain == nil { return "unknown-no-error" }
        return "unknown"
    }

    static func detailText(errorDomain: String?,
                           errorCode: Int?,
                           message: String?) -> String {
        var parts: [String] = []
        if let errorDomain, let errorCode {
            parts.append("[\(errorDomain) \(errorCode)]")
        }
        if let message, !message.isEmpty { parts.append(message) }
        if parts.isEmpty {
            return "被动断开，系统未提供中断错误（扩展可能被系统回收/杀死）"
        }
        return "被动断开：" + parts.joined(separator: " ")
    }

    /// Extension-side name for `NEProviderStopReason` raw values, so
    /// `stopTunnel` logs are readable without a lookup table.
    /// Raw values follow Apple's `NEProviderStopReason` ordering.
    public static func stopReasonName(_ rawValue: Int) -> String {
        switch rawValue {
        case 0: return "none"
        case 1: return "userInitiated"
        case 2: return "providerFailed"
        case 3: return "noNetworkAvailable"
        case 4: return "unrecoverableNetworkChange"
        case 5: return "providerDisabled"
        case 6: return "authenticationCanceled"
        case 7: return "configurationFailed"
        case 8: return "idleTimeout"
        case 9: return "configurationDisabled"
        case 10: return "configurationRemoved"
        case 11: return "superceded"
        case 12: return "userLogout"
        case 13: return "userSwitch"
        case 14: return "connectionFailed"
        case 15: return "sleep"
        case 16: return "appUpdate"
        default: return "unknown(\(rawValue))"
        }
    }

    /// Whether a stop reason is a passive interruption (anything the
    /// user/app did not explicitly ask for).
    public static func stopReasonIsPassive(_ rawValue: Int) -> Bool {
        // userInitiated / superceded (replaced by a new session the app
        // started) are the only non-passive stops.
        rawValue != 1 && rawValue != 11
    }
}
