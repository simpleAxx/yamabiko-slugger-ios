import CryptoKit
import Foundation
import os
import Security
import UIKit

/// Persistent Keychain-backed device fingerprint (`X-Device-Id: ios-<32hex>`)
/// compatible with the panel's Layer 1 device-binding enforcement.
///
/// Persistence notes (why a reinstall used to change the fingerprint):
/// - The seed is `identifierForVendor`, which iOS resets once every app from
///   the same vendor is deleted. It is only a first-launch seed; the value
///   must survive in the Keychain, which iOS keeps across app deletion.
/// - The old write path deleted the item first and ignored the `SecItemAdd`
///   status, so a failed write (e.g. `errSecMissingEntitlement` when the
///   re-signed entitlement's keychain groups don't cover the default group)
///   silently left nothing stored, and the next reinstall re-seeded from the
///   fresh IDFV. Writes are now update-then-add, status-checked, verified by
///   read-back, and logged on failure.
/// - The item is stored in BOTH the shared access group
///   (`<team>.com.theslugger.yamabiko.shared`, declared in the entitlements)
///   and the default group, and reads check both, so builds whose default
///   group differs (project entitlement vs re-signer copying the profile's
///   `keychain-access-groups`) still find the same fingerprint.
/// - Changing the signing team still changes the Keychain namespace; no app
///   can read another team's items. Same-team reinstalls keep the value.
enum DeviceIdentity {
    private static let service = "com.yamabiko.device-identity"
    private static let account = "device-id"
    private static let sharedGroupSuffix = "com.theslugger.yamabiko.shared"
    private static let logger = Logger(subsystem: "com.theslugger.yamabiko", category: "DeviceIdentity")

    /// Resolved once per process so every caller sees the same value even if
    /// the Keychain write fails (the random-seed fallback used to mint a new
    /// ID on every access).
    private static let resolvedID: String = resolve()

    static var deviceID: String { resolvedID }

    static var hostName: String {
        // Header-safe: strip control characters (CRLF injection)
        // and cap length.
        let cleaned = UIDevice.current.name.unicodeScalars
            .filter { !CharacterSet.controlCharacters.contains($0) }
        let name = String(String.UnicodeScalarView(cleaned))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? "iPhone" : String(name.prefix(64))
    }

    static func isValidDeviceID(_ s: String) -> Bool {
        guard s.hasPrefix("ios-"), s.count == 36 else { return false }
        return s.dropFirst(4).allSatisfy { $0.isHexDigit && !$0.isUppercase }
    }

    private static func resolve() -> String {
        let groups = candidateAccessGroups()
        for group in groups {
            if let existing = readKeychain(accessGroup: group), isValidDeviceID(existing) {
                // Backfill the other groups so a future build whose default
                // group differs still finds it (migration, best effort).
                for other in groups where other != group {
                    _ = writeKeychain(existing, accessGroup: other)
                }
                return existing
            }
        }
        let seed: String
        if let vendor = UIDevice.current.identifierForVendor?.uuidString {
            seed = "ios-vendor:\(vendor.lowercased())"
        } else {
            seed = "ios-rand:\(UUID().uuidString.lowercased())"
        }
        let digest = SHA256.hash(data: Data(seed.utf8)).map { String(format: "%02x", $0) }.joined()
        let id = "ios-\(digest.prefix(32))"
        var persisted = false
        for group in groups {
            if writeKeychain(id, accessGroup: group),
               readKeychain(accessGroup: group) == id {
                persisted = true
            }
        }
        if !persisted {
            logger.error("device fingerprint could not be persisted to Keychain; it will change on reinstall")
        }
        return id
    }

    /// Shared group first (stable across app/extension and signing styles),
    /// then the default group (`nil`) where older builds stored the item.
    private static func candidateAccessGroups() -> [String?] {
        var groups: [String?] = []
        if let shared = sharedAccessGroup() {
            groups.append(shared)
        }
        groups.append(nil)
        return groups
    }

    private static func sharedAccessGroup() -> String? {
        guard let group = probeDefaultAccessGroup(),
              let dot = group.firstIndex(of: "."),
              dot != group.startIndex else {
            return nil
        }
        return String(group[..<dot]) + "." + sharedGroupSuffix
    }

    /// The team prefix is not knowable at compile time (arbitrary signing
    /// teams / re-signed bundle IDs), so probe the default access group from
    /// a throwaway Keychain item, same as `MitMCAKeychain`.
    private static func probeDefaultAccessGroup() -> String? {
        let probeAccount = "access-group-probe-\(UUID().uuidString)"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: probeAccount,
            kSecValueData as String: Data([0]),
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecAttrSynchronizable as String: false,
            kSecReturnAttributes as String: true,
        ]
        var result: AnyObject?
        var group: String?
        let status = SecItemAdd(query as CFDictionary, &result)
        if status == errSecSuccess, let attrs = result as? [String: Any] {
            group = attrs[kSecAttrAccessGroup as String] as? String
        } else {
            logger.error("keychain access-group probe failed: \(status)")
        }
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: probeAccount,
        ]
        SecItemDelete(deleteQuery as CFDictionary)
        return group
    }

    private static func baseQuery(accessGroup: String?) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private static func readKeychain(accessGroup: String?) -> String? {
        var query = baseQuery(accessGroup: accessGroup)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess,
              let data = result as? Data,
              let str = String(data: data, encoding: .utf8) else {
            if status != errSecItemNotFound {
                logger.error("keychain read failed (group \(accessGroup ?? "default", privacy: .public)): \(status)")
            }
            return nil
        }
        return str
    }

    @discardableResult
    private static func writeKeychain(_ value: String, accessGroup: String?) -> Bool {
        let data = Data(value.utf8)
        let base = baseQuery(accessGroup: accessGroup)
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(base as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return true
        }
        guard updateStatus == errSecItemNotFound else {
            logger.error("keychain update failed (group \(accessGroup ?? "default", privacy: .public)): \(updateStatus)")
            return false
        }
        var addQuery = base
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        addQuery[kSecAttrSynchronizable as String] = false
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            let retryStatus = SecItemUpdate(base as CFDictionary, updateAttrs as CFDictionary)
            if retryStatus != errSecSuccess {
                logger.error("keychain update-after-duplicate failed: \(retryStatus)")
            }
            return retryStatus == errSecSuccess
        }
        if addStatus != errSecSuccess {
            logger.error("keychain add failed (group \(accessGroup ?? "default", privacy: .public)): \(addStatus)")
        }
        return addStatus == errSecSuccess
    }
}
