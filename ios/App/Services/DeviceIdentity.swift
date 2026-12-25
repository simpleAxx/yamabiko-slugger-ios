import CryptoKit
import Foundation
import Security
import UIKit

/// Persistent Keychain-backed device fingerprint (`X-Device-Id: ios-<32hex>`)
/// compatible with the panel's Layer 1 device-binding enforcement.
enum DeviceIdentity {
    private static let service = "com.yamabiko.device-identity"
    private static let account = "device-id"

    static var deviceID: String {
        if let existing = readKeychain(), !existing.isEmpty {
            return existing
        }
        let seed: String
        if let vendor = UIDevice.current.identifierForVendor?.uuidString {
            seed = "ios-vendor:\(vendor.lowercased())"
        } else {
            seed = "ios-rand:\(UUID().uuidString.lowercased())"
        }
        let digest = SHA256.hash(data: Data(seed.utf8)).map { String(format: "%02x", $0) }.joined()
        let id = "ios-\(digest.prefix(32))"
        writeKeychain(id)
        return id
    }

    static var hostName: String {
        let name = UIDevice.current.name.trimmingCharacters(in: .whitespacesAndNewlines)
        return name.isEmpty ? "iPhone" : name
    }

    private static func readKeychain() -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data,
              let str = String(data: data, encoding: .utf8) else {
            return nil
        }
        return str
    }

    private static func writeKeychain(_ value: String) {
        let data = Data(value.utf8)
        let baseQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(baseQuery as CFDictionary)
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        SecItemAdd(addQuery as CFDictionary, nil)
    }
}
