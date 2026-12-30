// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
import CryptoKit
import Foundation
import os
import Security

/// MitM root CA private-key storage governance.
///
/// Historically the CA private key lived as plaintext `caKeyPEM` inside the app's
/// `config.json` (Application Support) and was additionally copied into
/// `NETunnelProviderProtocol.providerConfiguration` (`mitm_config_z`) so the packet
/// tunnel extension could sign leaf certificates. Both copies are now avoided:
///
/// - The key is stored in the Keychain under a *shared* access group
///   (`$(AppIdentifierPrefix)com.theslugger.yamabiko.shared`, declared in both the
///   app and the extension entitlements), so the extension reads it directly and
///   `providerConfiguration` only carries the public cert + its fingerprint.
/// - If the shared group is unavailable (e.g. a re-signer stripped the
///   `keychain-access-groups` entitlement), the app falls back to its private
///   Keychain group and keeps embedding the key in `providerConfiguration`
///   exactly as before, so MitM keeps working.
/// - If every Keychain write fails, the legacy plaintext copy in `config.json`
///   is kept untouched — migration must never lose the CA the user already
///   installed and trusted in system settings.
///
/// The record binds the key to the SHA-256 fingerprint of its certificate so a
/// stale key left behind by an interrupted regeneration is never paired with a
/// newer certificate.
public struct MitMCAKeyRecord: Codable, Equatable, Sendable {
    public var version: Int
    public var keyPEM: String
    /// Lowercase hex SHA-256 of the CA certificate DER; empty when unknown.
    public var certFingerprint: String

    enum CodingKeys: String, CodingKey {
        case version
        case keyPEM = "key_pem"
        case certFingerprint = "cert_fingerprint"
    }

    public init(keyPEM: String, certFingerprint: String, version: Int = 1) {
        self.version = version
        self.keyPEM = keyPEM
        self.certFingerprint = certFingerprint.lowercased()
    }
}

public enum MitMCAKeyStoreError: Error, Equatable, Sendable {
    case osStatus(OSStatus)
    case corruptRecord
}

/// Storage backend for the CA private key. Abstracted so migration logic is
/// unit-testable without touching a real Keychain.
public protocol MitMCAKeyStoring: Sendable {
    /// Returns `nil` when no record exists; throws on Keychain errors.
    func read() throws -> MitMCAKeyRecord?
    func write(_ record: MitMCAKeyRecord) throws
    func delete() throws
}

public enum MitMCAKeychain {
    public static let service = "com.theslugger.yamabiko.mitm-ca"
    public static let account = "root-ca-private-key"
    /// Suffix of the shared access group; the full group is
    /// `<team-id>.com.theslugger.yamabiko.shared` (see both .entitlements files).
    public static let sharedGroupSuffix = "com.theslugger.yamabiko.shared"

    /// Derives the shared access group from the process's default access group
    /// (`<team-id>.<bundle-id>`). The team prefix is not knowable at compile
    /// time (arbitrary signing teams / re-signed bundle IDs), so it is probed
    /// from the Keychain at runtime. Pure function for testability.
    public static func sharedAccessGroup(defaultAccessGroup: String?) -> String? {
        guard let group = defaultAccessGroup,
              let dot = group.firstIndex(of: "."),
              dot != group.startIndex else {
            return nil
        }
        return String(group[..<dot]) + "." + sharedGroupSuffix
    }

    /// SHA-256 fingerprint (lowercase hex, same format as
    /// `MitMCertAuthority.GeneratedCA.fingerprintSHA256`) of a PEM certificate.
    public static func fingerprint(certPEM: String) -> String? {
        let base64 = certPEM
            .components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("-----") }
            .joined()
        guard !base64.isEmpty, let der = Data(base64Encoded: base64) else {
            return nil
        }
        return SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
    }

    /// Store in the shared app/extension access group, or `nil` when the group
    /// cannot be resolved or the entitlement is missing (re-signed builds).
    public static func sharedStore() -> KeychainMitMCAKeyStore? {
        guard let group = sharedAccessGroup(defaultAccessGroup: probeDefaultAccessGroup()) else {
            return nil
        }
        let store = KeychainMitMCAKeyStore(accessGroup: group)
        do {
            _ = try store.read()
        } catch MitMCAKeyStoreError.osStatus(let status) where status == errSecMissingEntitlement {
            return nil
        } catch {
            // Other errors (e.g. locked keychain) are handled by migration
            // fallback logic; the store itself is still the right target.
        }
        return store
    }

    /// Store in the calling process's private (default) access group. Only the
    /// app uses this, as a fallback when the shared group is unavailable; the
    /// extension cannot read it.
    public static func privateStore() -> KeychainMitMCAKeyStore {
        KeychainMitMCAKeyStore(accessGroup: nil)
    }

    // MARK: - Default access group probe

    private static let probeState = OSAllocatedUnfairLock<(didProbe: Bool, group: String?)>(
        initialState: (didProbe: false, group: nil)
    )

    private static func probeDefaultAccessGroup() -> String? {
        // The probe runs at most once per process; holding the lock across
        // the two Keychain calls keeps concurrent callers consistent.
        probeState.withLock { state in
            if state.didProbe {
                return state.group
            }
            state.didProbe = true
            state.group = performProbe()
            return state.group
        }
    }

    private static func performProbe() -> String? {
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
        if SecItemAdd(query as CFDictionary, &result) == errSecSuccess,
           let attrs = result as? [String: Any] {
            group = attrs[kSecAttrAccessGroup as String] as? String
        }
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: probeAccount,
        ]
        SecItemDelete(deleteQuery as CFDictionary)
        return group
    }
}

/// Keychain-backed `MitMCAKeyStoring` (generic password item).
///
/// Accessibility is `AfterFirstUnlockThisDeviceOnly`: the extension may start
/// via on-demand rules while the device is locked after first unlock, and the
/// CA key must never leave the device via backup/restore or iCloud Keychain.
public struct KeychainMitMCAKeyStore: MitMCAKeyStoring {
    public let accessGroup: String?

    public init(accessGroup: String?) {
        self.accessGroup = accessGroup
    }

    private var baseQuery: [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: MitMCAKeychain.service,
            kSecAttrAccount as String: MitMCAKeychain.account,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    public func read() throws -> MitMCAKeyRecord? {
        var query = baseQuery
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = result as? Data else {
            throw MitMCAKeyStoreError.osStatus(status)
        }
        guard let record = try? JSONDecoder().decode(MitMCAKeyRecord.self, from: data),
              !record.keyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MitMCAKeyStoreError.corruptRecord
        }
        return record
    }

    public func write(_ record: MitMCAKeyRecord) throws {
        let data = try JSONEncoder().encode(record)
        let updateAttrs: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let updateStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw MitMCAKeyStoreError.osStatus(updateStatus)
        }
        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        addQuery[kSecAttrSynchronizable as String] = false
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            // Lost a race with a concurrent writer; update instead.
            let retryStatus = SecItemUpdate(baseQuery as CFDictionary, updateAttrs as CFDictionary)
            guard retryStatus == errSecSuccess else {
                throw MitMCAKeyStoreError.osStatus(retryStatus)
            }
            return
        }
        guard addStatus == errSecSuccess else {
            throw MitMCAKeyStoreError.osStatus(addStatus)
        }
    }

    public func delete() throws {
        let status = SecItemDelete(baseQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw MitMCAKeyStoreError.osStatus(status)
        }
    }
}

/// Pure migration/resolution logic: legacy plaintext key (from `config.json`)
/// → Keychain → legacy copy removable. Extracted from the app so every branch
/// is unit-testable with fake stores.
public enum MitMCAKeyMigration {
    public struct Outcome: Equatable, Sendable {
        /// Effective private key to use in memory; empty when no usable CA key.
        public var keyPEM: String
        /// Verified present in the shared group: the extension can read it, so
        /// `providerConfiguration` must not embed the key.
        public var storedInSharedKeychain: Bool
        /// Verified present only in the app-private group: config file may be
        /// stripped, but the key must still be embedded for the extension.
        public var storedInPrivateKeychain: Bool
        /// Safe to remove the plaintext key from `config.json`. False only when
        /// a key exists but no Keychain write could be verified — the legacy
        /// copy is then kept so the CA is never lost.
        public var legacyPlaintextRemovable: Bool
        /// A legacy plaintext key was present and is now removable, so the
        /// config file should be rewritten to actually delete it.
        public var needsLegacyRewrite: Bool

        public init(
            keyPEM: String,
            storedInSharedKeychain: Bool,
            storedInPrivateKeychain: Bool,
            legacyPlaintextRemovable: Bool,
            needsLegacyRewrite: Bool
        ) {
            self.keyPEM = keyPEM
            self.storedInSharedKeychain = storedInSharedKeychain
            self.storedInPrivateKeychain = storedInPrivateKeychain
            self.legacyPlaintextRemovable = legacyPlaintextRemovable
            self.needsLegacyRewrite = needsLegacyRewrite
        }

        /// What may be written back into `config.json` for `caKeyPEM`.
        public var keyPEMToPersistInConfigFile: String {
            legacyPlaintextRemovable ? "" : keyPEM
        }
    }

    /// Resolves the effective CA key, migrating `legacyKeyPEM` into the
    /// Keychain when present.
    ///
    /// - A legacy key wins over a differing Keychain record: cert + key were
    ///   persisted together in one file, while a differing record can only be
    ///   a stale leftover from an interrupted regeneration. The record is
    ///   overwritten with the legacy pair.
    /// - Without a legacy key, a record is used only when its fingerprint
    ///   matches `certFingerprint` (or either side is unknown); a mismatched
    ///   record is left in place but never paired with the wrong certificate.
    /// - A private-group record is promoted to the shared group when possible.
    public static func resolve(
        legacyKeyPEM: String,
        certFingerprint: String,
        shared: (any MitMCAKeyStoring)?,
        privateStore: (any MitMCAKeyStoring)?
    ) -> Outcome {
        let legacy = legacyKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? "" : legacyKeyPEM
        let fingerprint = certFingerprint.lowercased()
        let sharedRecord = readSafely(shared)
        let privateRecord = readSafely(privateStore)

        func matches(_ record: MitMCAKeyRecord?) -> Bool {
            guard let record,
                  !record.keyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                return false
            }
            return fingerprint.isEmpty
                || record.certFingerprint.isEmpty
                || record.certFingerprint.lowercased() == fingerprint
        }

        func storeVerified(_ store: any MitMCAKeyStoring, keyPEM: String) -> Bool {
            do {
                try store.write(MitMCAKeyRecord(keyPEM: keyPEM, certFingerprint: fingerprint))
                return try store.read()?.keyPEM == keyPEM
            } catch {
                return false
            }
        }

        func alreadyStored(_ record: MitMCAKeyRecord?, keyPEM: String) -> Bool {
            guard let record, record.keyPEM == keyPEM else { return false }
            // Require the fingerprint binding to be present when known, so the
            // extension's fingerprint check can succeed.
            return fingerprint.isEmpty || record.certFingerprint.lowercased() == fingerprint
        }

        if !legacy.isEmpty {
            var sharedOK = false
            var privateOK = false
            if let shared {
                sharedOK = alreadyStored(sharedRecord, keyPEM: legacy)
                    || storeVerified(shared, keyPEM: legacy)
            }
            if sharedOK {
                // Shared copy verified: drop the redundant private copy.
                if privateRecord != nil {
                    try? privateStore?.delete()
                }
            } else if let privateStore {
                privateOK = alreadyStored(privateRecord, keyPEM: legacy)
                    || storeVerified(privateStore, keyPEM: legacy)
            }
            let removable = sharedOK || privateOK
            return Outcome(
                keyPEM: legacy,
                storedInSharedKeychain: sharedOK,
                storedInPrivateKeychain: privateOK,
                legacyPlaintextRemovable: removable,
                needsLegacyRewrite: removable
            )
        }

        if matches(sharedRecord), let sharedRecord {
            // Bind the fingerprint if the record predates it; failure to
            // rewrite does not invalidate the readable shared copy.
            if !fingerprint.isEmpty && sharedRecord.certFingerprint.isEmpty, let shared {
                _ = storeVerified(shared, keyPEM: sharedRecord.keyPEM)
            }
            if privateRecord != nil {
                try? privateStore?.delete()
            }
            return Outcome(
                keyPEM: sharedRecord.keyPEM,
                storedInSharedKeychain: true,
                storedInPrivateKeychain: false,
                legacyPlaintextRemovable: true,
                needsLegacyRewrite: false
            )
        }

        if matches(privateRecord), let privateRecord {
            if let shared, storeVerified(shared, keyPEM: privateRecord.keyPEM) {
                try? privateStore?.delete()
                return Outcome(
                    keyPEM: privateRecord.keyPEM,
                    storedInSharedKeychain: true,
                    storedInPrivateKeychain: false,
                    legacyPlaintextRemovable: true,
                    needsLegacyRewrite: false
                )
            }
            return Outcome(
                keyPEM: privateRecord.keyPEM,
                storedInSharedKeychain: false,
                storedInPrivateKeychain: true,
                legacyPlaintextRemovable: true,
                needsLegacyRewrite: false
            )
        }

        return Outcome(
            keyPEM: "",
            storedInSharedKeychain: false,
            storedInPrivateKeychain: false,
            legacyPlaintextRemovable: true,
            needsLegacyRewrite: false
        )
    }

    private static func readSafely(_ store: (any MitMCAKeyStoring)?) -> MitMCAKeyRecord? {
        guard let store else { return nil }
        do {
            return try store.read()
        } catch {
            return nil
        }
    }
}

public extension MitMConfig {
    /// True when the private key is intentionally absent from this config and
    /// must be fetched from the shared Keychain group by the extension.
    var expectsKeychainCAKey: Bool {
        caKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !caCertPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !caKeyFingerprint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Returns a copy with the CA key injected from `sharedStore`, verifying
    /// the fingerprint binding. On any failure MitM decryption is disabled
    /// (`enabled = false`) but URL/body rewrites and scripts keep working;
    /// the tunnel itself must never fail because of the CA key.
    func resolvingCAKey(
        sharedStore: (any MitMCAKeyStoring)?
    ) -> (config: MitMConfig, resolved: Bool) {
        if !caKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return (self, true)
        }
        guard expectsKeychainCAKey, let sharedStore else {
            var disabled = self
            disabled.enabled = false
            return (disabled, false)
        }
        let record: MitMCAKeyRecord?
        do {
            record = try sharedStore.read()
        } catch {
            record = nil
        }
        let expected = caKeyFingerprint.lowercased()
        let certFingerprint = MitMCAKeychain.fingerprint(certPEM: caCertPEM)
        guard let record,
              !record.keyPEM.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              record.certFingerprint.isEmpty || record.certFingerprint.lowercased() == expected,
              certFingerprint == nil || certFingerprint == expected else {
            var disabled = self
            disabled.enabled = false
            return (disabled, false)
        }
        var resolved = self
        resolved.caKeyPEM = record.keyPEM
        return (resolved, true)
    }
}
