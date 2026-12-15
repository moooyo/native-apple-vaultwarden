import CryptoKit
import Foundation
import VaultPrimitives

/// Wire representation of a write-only ECIES P-256 sealed envelope.
public struct AutoFillWriteOnlyEnvelope: Codable, Sendable, Equatable {
    public static let currentVersion = 1

    public let version: Int
    public let keyID: String
    public let ephemeralPublicKey: Data
    public let combinedCiphertext: Data

    public init(version: Int = Self.currentVersion, keyID: String, ephemeralPublicKey: Data, combinedCiphertext: Data) {
        self.version = version
        self.keyID = keyID
        self.ephemeralPublicKey = ephemeralPublicKey
        self.combinedCiphertext = combinedCiphertext
    }
}

/// Short-lived unwrapped P-256 private key scoped to a single inbox scan/drain pass so
/// `AutoFillEventInbox` performs at most one Keychain read and one keyring unwrap per pass.
public struct OpenedWriteOnlyPrivateKey: Sendable {
    public let accountID: String
    public let keyID: String
    fileprivate let privateKey: P256.KeyAgreement.PrivateKey
    fileprivate let staticPublicKey: Data

    fileprivate init(accountID: String, keyID: String, privateKey: P256.KeyAgreement.PrivateKey, staticPublicKey: Data) {
        self.accountID = accountID
        self.keyID = keyID
        self.privateKey = privateKey
        self.staticPublicKey = staticPublicKey
    }
}

/// Manages a single active per-account P-256 keypair in shared Keychain for one-way (write-only)
/// encryption from non-UI AutoFill extension callbacks back to the host app.
public actor AutoFillWriteOnlyBox {
    private struct StoredPublicKeyRecord: Codable, Sendable {
        let version: Int
        let keyID: String
        let x963PublicKey: Data
    }

    private struct StoredPrivateKeyRecord: Codable, Sendable {
        let version: Int
        let keyID: String
        let wrappedPrivateKey: String
        let createdAt: Date
    }

    private static let publicRecordVersion = 1
    private static let privateRecordVersion = 3
    private static let maximumPlaintextBytes = 32_768
    private static let maximumEnvelopeBytes = 49_152

    private let keychain: KeychainBridge

    public init(keychain: KeychainBridge) {
        self.keychain = keychain
    }

    // MARK: - Keypair Lifecycle

    /// Ensures `accountID` has a valid write-only P-256 keypair in shared Keychain.
    /// Idempotent when a matching, decryptable keypair exists; propagates transient Keychain errors.
    @discardableResult
    public func ensureKeyPair(accountID: String, keyring: VaultKeyring) async throws -> String {
        guard !accountID.isEmpty else { throw SecurityBridgeError.invalidHandoffEnvelope }

        let existingPublic = try await loadPublicKeyRecord(accountID: accountID)
        let existingPrivate = try await loadPrivateKeyRecord(accountID: accountID)

        if let existingPublic, let existingPrivate, existingPublic.keyID == existingPrivate.keyID {
            do {
                let opened = try await unwrapPrivateKey(existingPrivate, accountID: accountID, keyring: keyring)
                if opened.staticPublicKey == existingPublic.x963PublicKey {
                    return existingPublic.keyID
                }
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch {
                // Existing private record is undecryptable under current UserKey; regenerate below.
            }
        }

        return try await generateAndStoreKeyPair(accountID: accountID, keyring: keyring)
    }

    /// Removes both Keychain records on explicit account removal.
    public func deleteKeyPair(accountID: String) async {
        guard !accountID.isEmpty else { return }
        try? await keychain.removeSecret(account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID))
        try? await keychain.removeSecret(account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID))
    }

    /// Returns `true` if a public key is currently available for non-UI write-only sealing.
    public func hasPublicKey(accountID: String) async -> Bool {
        guard !accountID.isEmpty else { return false }
        return (try? await loadPublicKeyRecord(accountID: accountID)) != nil
    }

    // MARK: - Seal (Public Key Only, Zero UI / Zero Biometrics)

    /// Seals `plaintext` for `accountID` using only its stored P-256 public key.
    public func seal(_ plaintext: Data, accountID: String, purpose: String, entryID: String) async throws -> Data {
        guard !accountID.isEmpty, !purpose.isEmpty, !entryID.isEmpty,
              plaintext.count <= Self.maximumPlaintextBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard let publicRecord = try await loadPublicKeyRecord(accountID: accountID) else {
            throw SecurityBridgeError.notFound
        }

        let ephemeralPrivate = P256.KeyAgreement.PrivateKey()
        let ephemeralPublicData = ephemeralPrivate.publicKey.x963Representation
        let aad = Self.associatedData(accountID: accountID, purpose: purpose, entryID: entryID, keyID: publicRecord.keyID)

        let combined: Data
        do {
            let staticPublicKey = try P256.KeyAgreement.PublicKey(x963Representation: publicRecord.x963PublicKey)
            let sharedSecret = try ephemeralPrivate.sharedSecretFromKeyAgreement(with: staticPublicKey)
            let symmetricKey = Self.deriveSymmetricKey(
                sharedSecret: sharedSecret, ephemeralPublicKey: ephemeralPublicData,
                staticPublicKey: publicRecord.x963PublicKey, aad: aad
            )
            guard let sealed = try AES.GCM.seal(plaintext, using: symmetricKey, authenticating: aad).combined else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            combined = sealed
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let encoded = try JSONEncoder().encode(AutoFillWriteOnlyEnvelope(
            keyID: publicRecord.keyID, ephemeralPublicKey: ephemeralPublicData, combinedCiphertext: combined
        ))
        guard encoded.count <= Self.maximumEnvelopeBytes else { throw SecurityBridgeError.invalidHandoffEnvelope }
        return encoded
    }

    // MARK: - Open (Single Keychain Unwrap per Pass)

    /// Performs a single Keychain read and `VaultKeyring` unwrap to return `accountID`'s
    /// active write-only private key, or `nil` if no keypair is provisioned.
    public func loadOpenedPrivateKey(accountID: String, keyring: VaultKeyring) async throws -> OpenedWriteOnlyPrivateKey? {
        guard !accountID.isEmpty else { throw SecurityBridgeError.invalidHandoffEnvelope }
        guard let record = try await loadPrivateKeyRecord(accountID: accountID) else { return nil }
        return try await unwrapPrivateKey(record, accountID: accountID, keyring: keyring)
    }

    /// Opens a decoded `AutoFillWriteOnlyEnvelope` using an already-unwrapped private key.
    public nonisolated func open(
        _ envelope: AutoFillWriteOnlyEnvelope, purpose: String, entryID: String, using openedKey: OpenedWriteOnlyPrivateKey
    ) throws -> Data {
        guard !purpose.isEmpty, !entryID.isEmpty,
              envelope.version == AutoFillWriteOnlyEnvelope.currentVersion,
              envelope.keyID == openedKey.keyID,
              !envelope.ephemeralPublicKey.isEmpty, !envelope.combinedCiphertext.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let aad = Self.associatedData(accountID: openedKey.accountID, purpose: purpose, entryID: entryID, keyID: envelope.keyID)
        do {
            let ephemeralPublicKey = try P256.KeyAgreement.PublicKey(x963Representation: envelope.ephemeralPublicKey)
            let sharedSecret = try openedKey.privateKey.sharedSecretFromKeyAgreement(with: ephemeralPublicKey)
            let symmetricKey = Self.deriveSymmetricKey(
                sharedSecret: sharedSecret, ephemeralPublicKey: envelope.ephemeralPublicKey,
                staticPublicKey: openedKey.staticPublicKey, aad: aad
            )
            return try AES.GCM.open(try AES.GCM.SealedBox(combined: envelope.combinedCiphertext), using: symmetricKey, authenticating: aad)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    /// Opens serialized envelope bytes using an already-unwrapped private key.
    public nonisolated func open(
        _ envelopeData: Data, purpose: String, entryID: String, using openedKey: OpenedWriteOnlyPrivateKey
    ) throws -> Data {
        try open(try Self.decodeEnvelope(envelopeData), purpose: purpose, entryID: entryID, using: openedKey)
    }

    /// Opens a write-only `envelopeData` using `accountID`'s unlocked `VaultKeyring`.
    public func open(
        _ envelopeData: Data, accountID: String, purpose: String, entryID: String, keyring: VaultKeyring
    ) async throws -> Data {
        guard !accountID.isEmpty, !purpose.isEmpty, !entryID.isEmpty else { throw SecurityBridgeError.invalidHandoffEnvelope }
        let envelope = try Self.decodeEnvelope(envelopeData)
        guard let openedKey = try await loadOpenedPrivateKey(accountID: accountID, keyring: keyring) else {
            throw SecurityBridgeError.notFound
        }
        return try open(envelope, purpose: purpose, entryID: entryID, using: openedKey)
    }

    // MARK: - Private Helpers

    private func generateAndStoreKeyPair(accountID: String, keyring: VaultKeyring) async throws -> String {
        let privateKey = P256.KeyAgreement.PrivateKey()
        let publicKeyData = privateKey.publicKey.x963Representation
        let keyID = Self.keyID(for: publicKeyData)

        var rawPrivateBytes = Data(privateKey.rawRepresentation)
        defer { rawPrivateBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealedPrivate = try await keyring.sealPasskeyHandoff(rawPrivateBytes, accountID: accountID, purpose: .writeOnlyBoxKey)
        let encoder = JSONEncoder()
        // Persist private record before exposing the public key so extensions never seal against an unpersisted key.
        try await keychain.setSecret(
            try encoder.encode(StoredPrivateKeyRecord(
                version: Self.privateRecordVersion, keyID: keyID,
                wrappedPrivateKey: sealedPrivate.stringValue, createdAt: Date()
            )),
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID),
            biometryGated: false
        )
        try await keychain.setSecret(
            try encoder.encode(StoredPublicKeyRecord(version: Self.publicRecordVersion, keyID: keyID, x963PublicKey: publicKeyData)),
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID),
            biometryGated: false
        )
        return keyID
    }

    private func unwrapPrivateKey(
        _ record: StoredPrivateKeyRecord, accountID: String, keyring: VaultKeyring
    ) async throws -> OpenedWriteOnlyPrivateKey {
        guard let sealedPrivate = try? EncString(parsing: record.wrappedPrivateKey) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        var rawPrivateBytes: Data
        do {
            rawPrivateBytes = try await keyring.openPasskeyHandoff(sealedPrivate, accountID: accountID, purpose: .writeOnlyBoxKey)
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        defer { rawPrivateBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        guard let privateKey = try? P256.KeyAgreement.PrivateKey(rawRepresentation: rawPrivateBytes) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let staticPublicKey = privateKey.publicKey.x963Representation
        guard Self.keyID(for: staticPublicKey) == record.keyID else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return OpenedWriteOnlyPrivateKey(accountID: accountID, keyID: record.keyID, privateKey: privateKey, staticPublicKey: staticPublicKey)
    }

    private func loadRecord<T: Decodable>(account: String) async throws -> T? {
        let data: Data?
        do { data = try await keychain.getSecret(account: account) } catch SecurityBridgeError.notFound { return nil }
        return data.flatMap { try? JSONDecoder().decode(T.self, from: $0) }
    }

    private func loadPublicKeyRecord(accountID: String) async throws -> StoredPublicKeyRecord? {
        let account = OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID)
        guard let r: StoredPublicKeyRecord = try await loadRecord(account: account),
              r.version == Self.publicRecordVersion, !r.keyID.isEmpty, !r.x963PublicKey.isEmpty else { return nil }
        return r
    }

    private func loadPrivateKeyRecord(accountID: String) async throws -> StoredPrivateKeyRecord? {
        let account = OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID)
        guard let r: StoredPrivateKeyRecord = try await loadRecord(account: account),
              r.version == Self.privateRecordVersion, !r.keyID.isEmpty, !r.wrappedPrivateKey.isEmpty else { return nil }
        return r
    }

    private static func decodeEnvelope(_ data: Data) throws -> AutoFillWriteOnlyEnvelope {
        guard data.count <= Self.maximumEnvelopeBytes,
              let envelope = try? JSONDecoder().decode(AutoFillWriteOnlyEnvelope.self, from: data),
              envelope.version == AutoFillWriteOnlyEnvelope.currentVersion,
              !envelope.keyID.isEmpty, !envelope.ephemeralPublicKey.isEmpty, !envelope.combinedCiphertext.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return envelope
    }

    private static func keyID(for x963PublicKey: Data) -> String {
        SHA256.hash(data: x963PublicKey).prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    private static func deriveSymmetricKey(
        sharedSecret: SharedSecret, ephemeralPublicKey: Data, staticPublicKey: Data, aad: Data
    ) -> SymmetricKey {
        var salt = Data(capacity: ephemeralPublicKey.count + staticPublicKey.count)
        salt.append(ephemeralPublicKey)
        salt.append(staticPublicKey)
        return sharedSecret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: aad, outputByteCount: 32)
    }

    package static func associatedData(accountID: String, purpose: String, entryID: String, keyID: String) -> Data {
        let components = ["openvault.autofill.write-only.v1", AutoFillEventInbox.accountTag(for: accountID), purpose, entryID, keyID]
        var framed = Data()
        for component in components {
            let utf8 = Data(component.utf8)
            var length = UInt32(utf8.count).bigEndian
            withUnsafeBytes(of: &length) { framed.append(contentsOf: $0) }
            framed.append(utf8)
        }
        return framed
    }
}
