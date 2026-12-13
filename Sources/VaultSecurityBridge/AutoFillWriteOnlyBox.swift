import CryptoKit
import Foundation
import VaultCrypto
import VaultKeyring
import VaultProtocol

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

    private struct StoredPrivateKeyRecord: Codable, Sendable {
        let version: Int
        let keyID: String
        let sealedPrivateKeyWire: String
    }

    private static let recordVersion = 1
    private static let maximumPlaintextBytes = 32_768
    private static let maximumEnvelopeBytes = 49_152

    private let keychain: KeychainBridge

    public init(keychain: KeychainBridge) {
        self.keychain = keychain
    }

    // MARK: - Keypair Lifecycle

    /// Ensures `accountID` has a valid write-only P-256 keypair stored in shared Keychain.
    /// Idempotent when a matching, decryptable keypair is already provisioned.
    @discardableResult
    public func ensureKeyPair(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> String {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        if let existingKeyID = try await existingValidKeyID(accountID: accountID, keyring: keyring) {
            return existingKeyID
        }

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
        let privateRecord = StoredPrivateKeyRecord(
            version: Self.recordVersion,
            keyID: keyID,
            sealedPrivateKeyWire: sealedPrivate.stringValue
        )
        let publicRecord = StoredPublicKeyRecord(
            version: Self.recordVersion,
            keyID: keyID,
            x963PublicKey: publicKeyData
        )

        let encoder = JSONEncoder()
        let privateData = try encoder.encode(privateRecord)
        let publicData = try encoder.encode(publicRecord)

        // Write the sealed private key before exposing the public key so an extension can never
        // seal against a public key whose private half was not yet persisted.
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

    /// Removes both the public and sealed private key records for `accountID` (called on sign-out).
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

        guard let privateRecord = try await loadPrivateKeyRecord(accountID: accountID) else {
            throw SecurityBridgeError.notFound
        }
        guard privateRecord.keyID == envelope.keyID,
              let sealedPrivateEnc = try? EncString(parsing: privateRecord.sealedPrivateKeyWire) else {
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

    private func existingValidKeyID(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> String? {
        guard let pubRecord = try await loadPublicKeyRecord(accountID: accountID),
              let privRecord = try await loadPrivateKeyRecord(accountID: accountID),
              pubRecord.keyID == privRecord.keyID,
              let sealedPrivate = try? EncString(parsing: privRecord.sealedPrivateKeyWire) else {
            return nil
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
            return nil
        }
        defer { rawPrivate.withUnsafeMutableBytes(SecureBytes.erase) }

        guard let privateKey = try? P256.KeyAgreement.PrivateKey(rawRepresentation: rawPrivate),
              privateKey.publicKey.x963Representation == pubRecord.x963PublicKey,
              Self.keyID(for: pubRecord.x963PublicKey) == pubRecord.keyID else {
            return nil
        }
        return pubRecord.keyID
    }

    private func loadPublicKeyRecord(accountID: String) async throws -> StoredPublicKeyRecord? {
        guard let data = try await keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPublicKey(accountID: accountID)
        ) else {
            return nil
        }
        guard let record = try? JSONDecoder().decode(StoredPublicKeyRecord.self, from: data),
              record.version == Self.recordVersion,
              !record.keyID.isEmpty,
              !record.x963PublicKey.isEmpty else {
            return nil
        }
        return record
    }

    private func loadPrivateKeyRecord(accountID: String) async throws -> StoredPrivateKeyRecord? {
        guard let data = try await keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID)
        ) else {
            return nil
        }
        guard let record = try? JSONDecoder().decode(StoredPrivateKeyRecord.self, from: data),
              record.version == Self.recordVersion,
              !record.keyID.isEmpty,
              !record.sealedPrivateKeyWire.isEmpty else {
            return nil
        }
        return record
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
        let accountTag = PasskeyRegistrationHandoff.accountTag(for: accountID)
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
