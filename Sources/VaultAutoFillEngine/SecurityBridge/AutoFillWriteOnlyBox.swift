import CryptoKit
import Foundation
import VaultPrimitives

/// Wire representation of a write-only ECIES P-256 sealed envelope.
///
/// Allows non-UI AutoFill extension callbacks (conditional passkey registration,
/// `ASCredentialUpdater` reports) to seal payloads strictly with the account's public key
/// without prompting biometrics or touching `UserKey`. Only the unlocked main app or an
/// interactively biometric-unlocked extension can open the envelope via `VaultKeyring`.
public struct AutoFillWriteOnlyEnvelope: Codable, Sendable, Equatable {
    public static let currentVersion = 1

    public let version: Int
    public let keyID: String
    public let ephemeralPublicKey: Data
    public let combinedCiphertext: Data

    public init(
        version: Int = Self.currentVersion,
        keyID: String,
        ephemeralPublicKey: Data,
        combinedCiphertext: Data
    ) {
        self.version = version
        self.keyID = keyID
        self.ephemeralPublicKey = ephemeralPublicKey
        self.combinedCiphertext = combinedCiphertext
    }
}

/// Manages a per-account P-256 keypair in shared Keychain for one-way (write-only)
/// encryption from non-UI AutoFill extension callbacks back to the host app.
///
/// Security invariants:
/// - The public key (x963 + SHA-256 `keyID`) is stored in shared Keychain (`biometryGated: false`)
///   so background extension callbacks can seal data without user interaction.
/// - The raw 32-byte private key is encrypted under `VaultKeyring`'s account-scoped passkey
///   handoff subkey (`UserKey`-derived) before touching Keychain.
/// - Every envelope binds `(version, accountTag, purpose, entryID, keyID)` into both the
///   HKDF info string and AES-256-GCM AAD, preventing cross-account, cross-purpose, or
///   cross-entry ciphertext substitution.
public actor AutoFillWriteOnlyBox {
    private struct StoredPublicKeyRecord: Codable, Sendable {
        let version: Int
        let keyID: String
        let x963PublicKey: Data
    }

    private struct StoredPrivateKeyEntry: Codable, Sendable, Equatable {
        let keyID: String
        let sealedPrivateKeyWire: String
    }

    private struct StoredPrivateKeyRing: Codable, Sendable {
        let version: Int
        let activeKeyID: String
        let activePublicRecord: StoredPublicKeyRecord?
        let entries: [StoredPrivateKeyEntry]
    }

    private static let publicRecordVersion = 1
    private static let privateRingVersion = 2
    private static let maximumRetainedPrivateKeys = 4
    private static let maximumPlaintextBytes = 32_768
    private static let maximumEnvelopeBytes = 49_152

    private let keychain: KeychainBridge

    public init(keychain: KeychainBridge) {
        self.keychain = keychain
    }

    // MARK: - Keypair Lifecycle

    /// Ensures `accountID` has a valid write-only P-256 keypair stored in shared Keychain.
    /// Idempotent when a matching, decryptable keypair is already provisioned.
    ///
    /// Transient Keychain errors are always propagated rather than silently overwriting an
    /// existing keypair; a fresh keypair is only provisioned when Keychain reports the item
    /// absent (`errSecItemNotFound`) or when an existing stored record is mismatched/undecryptable
    /// under the current `UserKey`.
    @discardableResult
    public func ensureKeyPair(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> String {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let existingPublic = try await loadPublicKeyRecord(accountID: accountID)
        let existingRing = try await loadPrivateKeyRing(accountID: accountID)

        if let active = existingPublic ?? existingRing?.activePublicRecord,
           let existingRing,
           let activePrivate = existingRing.entries.first(where: { $0.keyID == active.keyID }),
           try await isValidPair(
               publicRecord: active,
               privateEntry: activePrivate,
               accountID: accountID,
               keyring: keyring
           ) {
            if existingPublic == nil {
                // Reopening a retained account must not rotate old inbox entries out
                // of the bounded ring merely because the user signed out repeatedly.
                try await keychain.setSecret(
                    JSONEncoder().encode(active),
                    account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID),
                    biometryGated: false
                )
            }
            return active.keyID
        }

        return try await generateAndStoreKeyPair(
            accountID: accountID,
            keyring: keyring,
            retaining: existingRing?.entries ?? []
        )
    }

    /// Rotates `accountID` to a freshly generated P-256 keypair while retaining up to
    /// 4 generations of sealed private keys so un-drained `.ovevt` files sealed under
    /// prior `keyID`s continue opening cleanly without being quarantined.
    @discardableResult
    public func rotateKeyPair(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> String {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let existingRing = try await loadPrivateKeyRing(accountID: accountID)
        return try await generateAndStoreKeyPair(
            accountID: accountID,
            keyring: keyring,
            retaining: existingRing?.entries ?? []
        )
    }

    /// End write admission without destroying the material for already staged events.
    public func retirePublicKey(accountID: String) async {
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID)
        )
    }

    /// Removes both records on explicit account removal.
    public func deleteKeyPair(accountID: String) async {
        guard !accountID.isEmpty else { return }
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID)
        )
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID)
        )
    }

    /// Returns `true` if a public key is currently available for non-UI write-only sealing.
    public func hasPublicKey(accountID: String) async -> Bool {
        guard !accountID.isEmpty else { return false }
        return (try? await loadPublicKeyRecord(accountID: accountID)) != nil
    }

    /// Returns the retained private `keyID`s (newest/active first) currently stored for `accountID`.
    public func retainedPrivateKeyIDs(accountID: String) async throws -> [String] {
        guard !accountID.isEmpty else { return [] }
        return try await loadPrivateKeyRing(accountID: accountID)?.entries.map(\.keyID) ?? []
    }

    // MARK: - Seal (Public Key Only, Zero UI / Zero Biometrics)

    /// Seals `plaintext` for `accountID` using only its stored P-256 public key.
    public func seal(
        _ plaintext: Data,
        accountID: String,
        purpose: String,
        entryID: String
    ) async throws -> Data {
        guard !accountID.isEmpty,
              !purpose.isEmpty,
              !entryID.isEmpty,
              plaintext.count <= Self.maximumPlaintextBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        guard let publicRecord = try await loadPublicKeyRecord(accountID: accountID) else {
            throw SecurityBridgeError.notFound
        }

        let staticPublicKey: P256.KeyAgreement.PublicKey
        do {
            staticPublicKey = try P256.KeyAgreement.PublicKey(x963Representation: publicRecord.x963PublicKey)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let ephemeralPrivate = P256.KeyAgreement.PrivateKey()
        let ephemeralPublicData = ephemeralPrivate.publicKey.x963Representation

        let symmetricKey: SymmetricKey
        do {
            let sharedSecret = try ephemeralPrivate.sharedSecretFromKeyAgreement(with: staticPublicKey)
            symmetricKey = Self.deriveSymmetricKey(
                sharedSecret: sharedSecret,
                ephemeralPublicKey: ephemeralPublicData,
                staticPublicKey: publicRecord.x963PublicKey,
                accountID: accountID,
                purpose: purpose,
                entryID: entryID,
                keyID: publicRecord.keyID
            )
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let aad = Self.associatedData(
            accountID: accountID,
            purpose: purpose,
            entryID: entryID,
            keyID: publicRecord.keyID
        )

        let sealedBox: AES.GCM.SealedBox
        do {
            sealedBox = try AES.GCM.seal(plaintext, using: symmetricKey, authenticating: aad)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard let combined = sealedBox.combined else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let envelope = AutoFillWriteOnlyEnvelope(
            version: AutoFillWriteOnlyEnvelope.currentVersion,
            keyID: publicRecord.keyID,
            ephemeralPublicKey: ephemeralPublicData,
            combinedCiphertext: combined
        )
        let encoded = try JSONEncoder().encode(envelope)
        guard encoded.count <= Self.maximumEnvelopeBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return encoded
    }

    // MARK: - Open (Requires Unlocked VaultKeyring)

    /// Opens a write-only `envelopeData` using `accountID`'s unlocked `VaultKeyring`.
    public func open(
        _ envelopeData: Data,
        accountID: String,
        purpose: String,
        entryID: String,
        keyring: VaultKeyring
    ) async throws -> Data {
        guard !accountID.isEmpty,
              !purpose.isEmpty,
              !entryID.isEmpty,
              envelopeData.count <= Self.maximumEnvelopeBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        guard let envelope = try? JSONDecoder().decode(AutoFillWriteOnlyEnvelope.self, from: envelopeData),
              envelope.version == AutoFillWriteOnlyEnvelope.currentVersion,
              !envelope.keyID.isEmpty,
              !envelope.ephemeralPublicKey.isEmpty,
              !envelope.combinedCiphertext.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        guard let privateRing = try await loadPrivateKeyRing(accountID: accountID) else {
            throw SecurityBridgeError.notFound
        }
        guard let matchingPrivate = privateRing.entries.first(where: { $0.keyID == envelope.keyID }),
              let sealedPrivateEnc = try? EncString(parsing: matchingPrivate.sealedPrivateKeyWire) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var rawPrivateBytes: Data
        do {
            rawPrivateBytes = try await keyring.openPasskeyHandoff(
                sealedPrivateEnc,
                accountID: accountID,
                purpose: .writeOnlyBoxKey
            )
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        defer { rawPrivateBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        let staticPrivateKey: P256.KeyAgreement.PrivateKey
        let ephemeralPublicKey: P256.KeyAgreement.PublicKey
        do {
            staticPrivateKey = try P256.KeyAgreement.PrivateKey(rawRepresentation: rawPrivateBytes)
            ephemeralPublicKey = try P256.KeyAgreement.PublicKey(x963Representation: envelope.ephemeralPublicKey)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let staticPublicData = staticPrivateKey.publicKey.x963Representation
        guard Self.keyID(for: staticPublicData) == envelope.keyID else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let symmetricKey: SymmetricKey
        do {
            let sharedSecret = try staticPrivateKey.sharedSecretFromKeyAgreement(with: ephemeralPublicKey)
            symmetricKey = Self.deriveSymmetricKey(
                sharedSecret: sharedSecret,
                ephemeralPublicKey: envelope.ephemeralPublicKey,
                staticPublicKey: staticPublicData,
                accountID: accountID,
                purpose: purpose,
                entryID: entryID,
                keyID: envelope.keyID
            )
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let aad = Self.associatedData(
            accountID: accountID,
            purpose: purpose,
            entryID: entryID,
            keyID: envelope.keyID
        )

        do {
            let sealedBox = try AES.GCM.SealedBox(combined: envelope.combinedCiphertext)
            return try AES.GCM.open(sealedBox, using: symmetricKey, authenticating: aad)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    /// Returns `true` when `data` begins with a JSON object byte (`{`) matching an
    /// `AutoFillWriteOnlyEnvelope` rather than a symmetric `EncString` wire string.
    public static func looksLikeWriteOnlyEnvelope(_ data: Data) -> Bool {
        data.first == 0x7B // '{'
    }

    // MARK: - Private Helpers

    private func generateAndStoreKeyPair(
        accountID: String,
        keyring: VaultKeyring,
        retaining priorEntries: [StoredPrivateKeyEntry]
    ) async throws -> String {
        let privateKey = P256.KeyAgreement.PrivateKey()
        let publicKeyData = privateKey.publicKey.x963Representation
        let keyID = Self.keyID(for: publicKeyData)

        var rawPrivateBytes = Data(privateKey.rawRepresentation)
        defer { rawPrivateBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealedPrivate = try await keyring.sealPasskeyHandoff(
            rawPrivateBytes,
            accountID: accountID,
            purpose: .writeOnlyBoxKey
        )
        let newEntry = StoredPrivateKeyEntry(
            keyID: keyID,
            sealedPrivateKeyWire: sealedPrivate.stringValue
        )

        var ringEntries: [StoredPrivateKeyEntry] = [newEntry]
        var seenKeyIDs: Set<String> = [keyID]
        for prior in priorEntries where !prior.keyID.isEmpty && !prior.sealedPrivateKeyWire.isEmpty {
            if ringEntries.count >= Self.maximumRetainedPrivateKeys {
                break
            }
            if seenKeyIDs.insert(prior.keyID).inserted {
                ringEntries.append(prior)
            }
        }

        let publicRecord = StoredPublicKeyRecord(
            version: Self.publicRecordVersion,
            keyID: keyID,
            x963PublicKey: publicKeyData
        )

        let privateRing = StoredPrivateKeyRing(
            version: Self.privateRingVersion,
            activeKeyID: keyID,
            activePublicRecord: publicRecord,
            entries: ringEntries
        )
        let encoder = JSONEncoder()
        let privateData = try encoder.encode(privateRing)
        let publicData = try encoder.encode(publicRecord)

        // Write the sealed private key ring before exposing the new public key so an extension can
        // never seal against a public key whose private half was not yet persisted.
        try await keychain.setSecret(
            privateData,
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID),
            biometryGated: false
        )
        try await keychain.setSecret(
            publicData,
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID),
            biometryGated: false
        )
        return keyID
    }

    private func isValidPair(
        publicRecord: StoredPublicKeyRecord,
        privateEntry: StoredPrivateKeyEntry,
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> Bool {
        guard publicRecord.keyID == privateEntry.keyID,
              let sealedPrivate = try? EncString(parsing: privateEntry.sealedPrivateKeyWire) else {
            return false
        }

        var rawPrivate: Data
        do {
            rawPrivate = try await keyring.openPasskeyHandoff(
                sealedPrivate,
                accountID: accountID,
                purpose: .writeOnlyBoxKey
            )
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch {
            return false
        }
        defer { rawPrivate.withUnsafeMutableBytes(SecureBytes.erase) }

        guard let privateKey = try? P256.KeyAgreement.PrivateKey(rawRepresentation: rawPrivate),
              privateKey.publicKey.x963Representation == publicRecord.x963PublicKey,
              Self.keyID(for: publicRecord.x963PublicKey) == publicRecord.keyID else {
            return false
        }
        return true
    }

    private func loadPublicKeyRecord(accountID: String) async throws -> StoredPublicKeyRecord? {
        let data: Data?
        do {
            data = try await keychain.getSecret(
                account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID)
            )
        } catch SecurityBridgeError.notFound {
            return nil
        }
        guard let data else {
            return nil
        }
        guard let record = try? JSONDecoder().decode(StoredPublicKeyRecord.self, from: data),
              record.version == Self.publicRecordVersion,
              !record.keyID.isEmpty,
              !record.x963PublicKey.isEmpty else {
            return nil
        }
        return record
    }

    private func loadPrivateKeyRing(accountID: String) async throws -> StoredPrivateKeyRing? {
        let data: Data?
        do {
            data = try await keychain.getSecret(
                account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID)
            )
        } catch SecurityBridgeError.notFound {
            return nil
        }
        guard let data else {
            return nil
        }
        guard let ring = try? JSONDecoder().decode(StoredPrivateKeyRing.self, from: data),
              ring.version == Self.privateRingVersion,
              !ring.activeKeyID.isEmpty,
              !ring.entries.isEmpty else {
            return nil
        }
        let validEntries = ring.entries.filter { !$0.keyID.isEmpty && !$0.sealedPrivateKeyWire.isEmpty }
        guard !validEntries.isEmpty else {
            return nil
        }
        return StoredPrivateKeyRing(
            version: ring.version,
            activeKeyID: ring.activeKeyID,
            activePublicRecord: ring.activePublicRecord,
            entries: Array(validEntries.prefix(Self.maximumRetainedPrivateKeys))
        )
    }

    private static func keyID(for x963PublicKey: Data) -> String {
        let digest = SHA256.hash(data: x963PublicKey)
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    private static func deriveSymmetricKey(
        sharedSecret: SharedSecret,
        ephemeralPublicKey: Data,
        staticPublicKey: Data,
        accountID: String,
        purpose: String,
        entryID: String,
        keyID: String
    ) -> SymmetricKey {
        var salt = Data()
        salt.reserveCapacity(ephemeralPublicKey.count + staticPublicKey.count)
        salt.append(ephemeralPublicKey)
        salt.append(staticPublicKey)

        let info = associatedData(
            accountID: accountID,
            purpose: purpose,
            entryID: entryID,
            keyID: keyID
        )
        return sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: info,
            outputByteCount: 32
        )
    }

    package static func associatedData(
        accountID: String,
        purpose: String,
        entryID: String,
        keyID: String
    ) -> Data {
        let accountTag = AutoFillEventInbox.accountTag(for: accountID)
        let components = [
            "openvault.autofill.write-only.v1",
            accountTag,
            purpose,
            entryID,
            keyID,
        ]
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
