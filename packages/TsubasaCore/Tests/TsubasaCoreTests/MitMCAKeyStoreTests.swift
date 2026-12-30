import Foundation
import XCTest
@testable import TsubasaCore

/// In-memory `MitMCAKeyStoring` fake; real Keychain access is not exercised in
/// unit tests (unsigned test hosts have no keychain-access-group entitlement).
private final class FakeMitMCAKeyStore: MitMCAKeyStoring, @unchecked Sendable {
    var record: MitMCAKeyRecord?
    var failReads = false
    var failWrites = false
    private(set) var writeCount = 0
    private(set) var deleteCount = 0

    init(record: MitMCAKeyRecord? = nil) {
        self.record = record
    }

    func read() throws -> MitMCAKeyRecord? {
        if failReads { throw MitMCAKeyStoreError.osStatus(-25308) }
        return record
    }

    func write(_ record: MitMCAKeyRecord) throws {
        if failWrites { throw MitMCAKeyStoreError.osStatus(-34018) }
        writeCount += 1
        self.record = record
    }

    func delete() throws {
        deleteCount += 1
        record = nil
    }
}

final class MitMCAKeyStoreTests: XCTestCase {
    private let key = "-----BEGIN PRIVATE KEY-----\nKEY\n-----END PRIVATE KEY-----\n"
    private let otherKey = "-----BEGIN PRIVATE KEY-----\nOTHER\n-----END PRIVATE KEY-----\n"
    private let fingerprint = "abc123"

    // MARK: - Legacy migration

    func testLegacyKeyMigratesToSharedKeychainAndBecomesRemovable() {
        let shared = FakeMitMCAKeyStore()
        let privateStore = FakeMitMCAKeyStore(
            record: MitMCAKeyRecord(keyPEM: key, certFingerprint: fingerprint)
        )
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: key,
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: privateStore
        )
        XCTAssertEqual(outcome.keyPEM, key)
        XCTAssertTrue(outcome.storedInSharedKeychain)
        XCTAssertFalse(outcome.storedInPrivateKeychain)
        XCTAssertTrue(outcome.legacyPlaintextRemovable)
        XCTAssertTrue(outcome.needsLegacyRewrite)
        XCTAssertEqual(outcome.keyPEMToPersistInConfigFile, "")
        XCTAssertEqual(shared.record, MitMCAKeyRecord(keyPEM: key, certFingerprint: fingerprint))
        // Redundant private copy is dropped once the shared copy is verified.
        XCTAssertNil(privateStore.record)
        XCTAssertEqual(privateStore.deleteCount, 1)
    }

    func testLegacyKeyFallsBackToPrivateKeychainWhenSharedUnavailable() {
        let shared = FakeMitMCAKeyStore()
        shared.failWrites = true
        let privateStore = FakeMitMCAKeyStore()
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: key,
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: privateStore
        )
        XCTAssertEqual(outcome.keyPEM, key)
        XCTAssertFalse(outcome.storedInSharedKeychain)
        XCTAssertTrue(outcome.storedInPrivateKeychain)
        // Config file may be stripped, but the key must still be embedded in
        // providerConfiguration because the extension cannot read the
        // app-private group.
        XCTAssertTrue(outcome.legacyPlaintextRemovable)
        XCTAssertEqual(privateStore.record?.keyPEM, key)
    }

    func testLegacyKeyFallsBackWhenSharedStoreMissingEntirely() {
        let privateStore = FakeMitMCAKeyStore()
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: key,
            certFingerprint: fingerprint,
            shared: nil,
            privateStore: privateStore
        )
        XCTAssertTrue(outcome.storedInPrivateKeychain)
        XCTAssertTrue(outcome.legacyPlaintextRemovable)
    }

    func testLegacyKeyKeptInPlaintextWhenAllKeychainWritesFail() {
        let shared = FakeMitMCAKeyStore()
        shared.failWrites = true
        let privateStore = FakeMitMCAKeyStore()
        privateStore.failWrites = true
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: key,
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: privateStore
        )
        // Never lose the CA: effective key is preserved and the config file
        // must keep its plaintext copy.
        XCTAssertEqual(outcome.keyPEM, key)
        XCTAssertFalse(outcome.storedInSharedKeychain)
        XCTAssertFalse(outcome.storedInPrivateKeychain)
        XCTAssertFalse(outcome.legacyPlaintextRemovable)
        XCTAssertFalse(outcome.needsLegacyRewrite)
        XCTAssertEqual(outcome.keyPEMToPersistInConfigFile, key)
    }

    func testLegacyKeyWinsOverStaleKeychainRecord() {
        // Interrupted regeneration left a newer key in the Keychain while the
        // config file still holds the previous cert+key pair; the file pair
        // is authoritative and overwrites the stale record.
        let shared = FakeMitMCAKeyStore(
            record: MitMCAKeyRecord(keyPEM: otherKey, certFingerprint: "stale999")
        )
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: key,
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: FakeMitMCAKeyStore()
        )
        XCTAssertEqual(outcome.keyPEM, key)
        XCTAssertTrue(outcome.storedInSharedKeychain)
        XCTAssertEqual(shared.record, MitMCAKeyRecord(keyPEM: key, certFingerprint: fingerprint))
    }

    func testAlreadyMigratedLegacyKeyDoesNotRewriteKeychain() {
        let shared = FakeMitMCAKeyStore(
            record: MitMCAKeyRecord(keyPEM: key, certFingerprint: fingerprint)
        )
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: key,
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: FakeMitMCAKeyStore()
        )
        XCTAssertTrue(outcome.storedInSharedKeychain)
        XCTAssertTrue(outcome.needsLegacyRewrite)
        XCTAssertEqual(shared.writeCount, 0)
    }

    // MARK: - Keychain-only resolution (stripped config)

    func testSharedRecordUsedWhenNoLegacyKey() {
        let shared = FakeMitMCAKeyStore(
            record: MitMCAKeyRecord(keyPEM: key, certFingerprint: fingerprint)
        )
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: "",
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: FakeMitMCAKeyStore()
        )
        XCTAssertEqual(outcome.keyPEM, key)
        XCTAssertTrue(outcome.storedInSharedKeychain)
        XCTAssertFalse(outcome.needsLegacyRewrite)
    }

    func testPrivateRecordPromotedToSharedWhenNoLegacyKey() {
        let shared = FakeMitMCAKeyStore()
        let privateStore = FakeMitMCAKeyStore(
            record: MitMCAKeyRecord(keyPEM: key, certFingerprint: fingerprint)
        )
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: "",
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: privateStore
        )
        XCTAssertEqual(outcome.keyPEM, key)
        XCTAssertTrue(outcome.storedInSharedKeychain)
        XCTAssertEqual(shared.record?.keyPEM, key)
        XCTAssertNil(privateStore.record)
    }

    func testPrivateRecordKeptWhenPromotionFails() {
        let shared = FakeMitMCAKeyStore()
        shared.failWrites = true
        let privateStore = FakeMitMCAKeyStore(
            record: MitMCAKeyRecord(keyPEM: key, certFingerprint: fingerprint)
        )
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: "",
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: privateStore
        )
        XCTAssertEqual(outcome.keyPEM, key)
        XCTAssertFalse(outcome.storedInSharedKeychain)
        XCTAssertTrue(outcome.storedInPrivateKeychain)
        XCTAssertEqual(privateStore.record?.keyPEM, key)
    }

    func testFingerprintMismatchedRecordIsNotPairedWithCertificate() {
        let shared = FakeMitMCAKeyStore(
            record: MitMCAKeyRecord(keyPEM: otherKey, certFingerprint: "different")
        )
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: "",
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: FakeMitMCAKeyStore()
        )
        XCTAssertEqual(outcome.keyPEM, "")
        XCTAssertFalse(outcome.storedInSharedKeychain)
        // Record is left in place; it may belong to a restored older config.
        XCTAssertEqual(shared.record?.keyPEM, otherKey)
    }

    func testNoKeyAnywhereResolvesEmpty() {
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: "  \n",
            certFingerprint: fingerprint,
            shared: FakeMitMCAKeyStore(),
            privateStore: FakeMitMCAKeyStore()
        )
        XCTAssertEqual(outcome.keyPEM, "")
        XCTAssertTrue(outcome.legacyPlaintextRemovable)
        XCTAssertFalse(outcome.needsLegacyRewrite)
    }

    func testReadFailuresDoNotBlockLegacyMigration() {
        let shared = FakeMitMCAKeyStore()
        shared.failReads = true
        let privateStore = FakeMitMCAKeyStore()
        let outcome = MitMCAKeyMigration.resolve(
            legacyKeyPEM: key,
            certFingerprint: fingerprint,
            shared: shared,
            privateStore: privateStore
        )
        // Shared write appears to succeed but cannot be verified by readback,
        // so it must not be trusted; private fallback takes over.
        XCTAssertFalse(outcome.storedInSharedKeychain)
        XCTAssertTrue(outcome.storedInPrivateKeychain)
        XCTAssertEqual(outcome.keyPEM, key)
    }

    // MARK: - Access group derivation & fingerprint

    func testSharedAccessGroupDerivation() {
        XCTAssertEqual(
            MitMCAKeychain.sharedAccessGroup(defaultAccessGroup: "ABCDE12345.com.theslugger.yamabiko"),
            "ABCDE12345.com.theslugger.yamabiko.shared"
        )
        XCTAssertEqual(
            MitMCAKeychain.sharedAccessGroup(defaultAccessGroup: "ABCDE12345.com.example.custom.tunnel"),
            "ABCDE12345.com.theslugger.yamabiko.shared"
        )
        XCTAssertNil(MitMCAKeychain.sharedAccessGroup(defaultAccessGroup: nil))
        XCTAssertNil(MitMCAKeychain.sharedAccessGroup(defaultAccessGroup: ""))
        XCTAssertNil(MitMCAKeychain.sharedAccessGroup(defaultAccessGroup: "nodots"))
        XCTAssertNil(MitMCAKeychain.sharedAccessGroup(defaultAccessGroup: ".com.example"))
    }

    func testFingerprintMatchesGeneratedCA() throws {
        let generated = try MitMCertAuthority.generateRootCA()
        XCTAssertEqual(
            MitMCAKeychain.fingerprint(certPEM: generated.certPEM),
            generated.fingerprintSHA256
        )
        XCTAssertNil(MitMCAKeychain.fingerprint(certPEM: "not a pem"))
        XCTAssertNil(MitMCAKeychain.fingerprint(certPEM: ""))
    }

    func testRecordCodableRoundTrip() throws {
        let record = MitMCAKeyRecord(keyPEM: key, certFingerprint: "ABC123")
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(MitMCAKeyRecord.self, from: data)
        XCTAssertEqual(decoded.keyPEM, key)
        XCTAssertEqual(decoded.certFingerprint, "abc123")
        XCTAssertEqual(decoded.version, 1)
    }

    // MARK: - MitMConfig keychain reference

    func testMitMConfigKeychainReferenceCodingAndResolution() throws {
        let generated = try MitMCertAuthority.generateRootCA()
        let config = MitMConfig(
            enabled: true,
            caCertPEM: generated.certPEM,
            caKeyPEM: "",
            caKeyFingerprint: generated.fingerprintSHA256,
            hostnames: ["*.example.test"]
        )
        XCTAssertTrue(config.expectsKeychainCAKey)
        XCTAssertFalse(config.hasCA)
        XCTAssertTrue(config.isActive)

        // Encoded providerConfiguration payload must not contain the key.
        let encoded = try JSONEncoder().encode(config)
        XCTAssertFalse(String(decoding: encoded, as: UTF8.self).contains("PRIVATE KEY"))
        let decoded = try JSONDecoder().decode(MitMConfig.self, from: encoded)
        XCTAssertEqual(decoded, config)

        let shared = FakeMitMCAKeyStore(record: MitMCAKeyRecord(
            keyPEM: generated.keyPEM,
            certFingerprint: generated.fingerprintSHA256
        ))
        let (resolved, ok) = decoded.resolvingCAKey(sharedStore: shared)
        XCTAssertTrue(ok)
        XCTAssertEqual(resolved.caKeyPEM, generated.keyPEM)
        XCTAssertTrue(resolved.enabled)
        XCTAssertTrue(resolved.hasCA)
    }

    func testMitMConfigLegacyJSONWithoutFingerprintStillDecodes() throws {
        let legacyJSON = """
        {"enabled":true,"ca_cert_pem":"CERT","ca_key_pem":"KEY","hostnames":["a.example.test"]}
        """
        let decoded = try JSONDecoder().decode(MitMConfig.self, from: Data(legacyJSON.utf8))
        XCTAssertEqual(decoded.caKeyPEM, "KEY")
        XCTAssertEqual(decoded.caKeyFingerprint, "")
        XCTAssertFalse(decoded.expectsKeychainCAKey)
        // Embedded legacy key passes through untouched.
        let (resolved, ok) = decoded.resolvingCAKey(sharedStore: nil)
        XCTAssertTrue(ok)
        XCTAssertEqual(resolved, decoded)
    }

    func testMitMConfigResolutionFailureDisablesDecryptionButKeepsRewrites() throws {
        let generated = try MitMCertAuthority.generateRootCA()
        let config = MitMConfig(
            enabled: true,
            caCertPEM: generated.certPEM,
            caKeyPEM: "",
            caKeyFingerprint: generated.fingerprintSHA256,
            hostnames: ["*.example.test"],
            rewrites: [RewriteRule(pattern: "^https://ads\\.example\\.test/", kind: "reject")]
        )
        let (resolved, ok) = config.resolvingCAKey(sharedStore: FakeMitMCAKeyStore())
        XCTAssertFalse(ok)
        XCTAssertFalse(resolved.enabled)
        XCTAssertEqual(resolved.caKeyPEM, "")
        // Plain-HTTP rewrites remain active even without the CA key.
        XCTAssertTrue(resolved.isActive)
    }

    func testMitMConfigResolutionRejectsMismatchedFingerprint() throws {
        let generated = try MitMCertAuthority.generateRootCA()
        let config = MitMConfig(
            enabled: true,
            caCertPEM: generated.certPEM,
            caKeyPEM: "",
            caKeyFingerprint: generated.fingerprintSHA256,
            hostnames: ["*.example.test"]
        )
        let shared = FakeMitMCAKeyStore(record: MitMCAKeyRecord(
            keyPEM: otherKey,
            certFingerprint: "0000different"
        ))
        let (resolved, ok) = config.resolvingCAKey(sharedStore: shared)
        XCTAssertFalse(ok)
        XCTAssertFalse(resolved.enabled)
        XCTAssertEqual(resolved.caKeyPEM, "")
    }
}
