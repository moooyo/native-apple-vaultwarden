import CryptoKit
import Foundation
import VaultBase

// MARK: - Minimal Headless Safari Event Models

/// Passkey staged silently by Safari's `SupportsConditionalPasskeyRegistration` callback
/// when the vault is locked and biometric UI is forbidden.
public struct HeadlessPasskeyUpgrade: Codable, Sendable, Equatable {
    public let cipherID: String
    public let rpID: String
    public let rpName: String?
    public let credentialIDBase64URL: String
    public let userHandleBase64: String
    public let userName: String?
    public let userDisplayName: String?
    public let pkcs8PrivateKeyBase64: String
    public let isDiscoverable: Bool
    public let creationDate: Date

    public init(
        cipherID: String,
        rpID: String,
        rpName: String? = nil,
        credentialIDBase64URL: String,
        userHandleBase64: String,
        userName: String? = nil,
        userDisplayName: String? = nil,
        pkcs8PrivateKeyBase64: String,
        isDiscoverable: Bool = true,
        creationDate: Date = Date()
    ) {
        self.cipherID = cipherID
        self.rpID = rpID
        self.rpName = rpName
        self.credentialIDBase64URL = credentialIDBase64URL
        self.userHandleBase64 = userHandleBase64
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.pkcs8PrivateKeyBase64 = pkcs8PrivateKeyBase64
        self.isDiscoverable = isDiscoverable
        self.creationDate = creationDate
    }
}

/// Relying-party credential lifecycle report delivered silently by Safari's `ASCredentialUpdater`.
public enum HeadlessCredentialUpdate: Codable, Sendable, Equatable {
    case unknownCredential(rpID: String, credentialIDBase64URL: String)
    case allAcceptedCredentials(rpID: String, userHandleBase64: String, acceptedCredentialIDsBase64URL: [String])
    case userDetailsUpdated(rpID: String, userHandleBase64: String, userName: String, displayName: String)
}

/// Sealed event payload for the two headless Safari AutoFill callbacks.
public enum HeadlessAutoFillEvent: Codable, Sendable, Equatable {
    case conditionalPasskeyUpgrade(HeadlessPasskeyUpgrade)
    case credentialUpdate(HeadlessCredentialUpdate)

    var kindTag: String {
        switch self {
        case .conditionalPasskeyUpgrade: return "conditional_passkey"
        case .credentialUpdate: return "credential_update"
        }
    }
}

public struct OpenedHeadlessEvents: Sendable, Equatable {
    public let events: [(id: String, event: HeadlessAutoFillEvent)]
    public let corruptEventIDs: [String]

    public static func == (lhs: OpenedHeadlessEvents, rhs: OpenedHeadlessEvents) -> Bool {
        lhs.corruptEventIDs == rhs.corruptEventIDs
            && lhs.events.count == rhs.events.count
            && zip(lhs.events, rhs.events).allSatisfy { $0.id == $1.id && $0.event == $1.event }
    }
}

// MARK: - Minimal Write-Only X25519 Headless Event Queue

/// Minimal write-only asymmetric queue strictly for Safari's two headless AutoFill callbacks
/// (`SupportsConditionalPasskeyRegistration` and `SupportsCredentialUpdate`).
///
/// - **Publish (when unlocked)**: derives a deterministic X25519 keypair from `UserKey` and
///   stores ONLY the 32-byte public key in shared Data Protection Keychain.
/// - **Enqueue (while locked, zero UI)**: seals the event with an ephemeral X25519 ECDH +
///   HKDF-SHA256 + AES-256-GCM envelope and inserts into SQLite `headless_events`.
/// - **Open (on next unlock)**: derives the X25519 private key from `UserKey`, opens all rows,
///   and returns both valid events and any corrupt/poison row IDs so they can be pruned cleanly.
public struct HeadlessEventQueue: Sendable {
    private static let hkdfSeedInfo = "OpenVault.HeadlessEventBox.v9"
    private static let envelopeMagic = Data("OVHE1".utf8)
    private static let ephemeralPubKeyBytes = 32

    private let keychain: KeychainStore
    private let database: VaultDatabase

    public init(keychain: KeychainStore, database: VaultDatabase) {
        self.keychain = keychain
        self.database = database
    }

    /// Publishes the 32-byte X25519 recipient public key derived from `userKey` to shared Keychain.
    public func publishPublicKey(from userKey: SymmetricCryptoKey) async throws {
        let privKey = try Self.deriveRecipientPrivateKey(from: userKey)
        try await keychain.setSecret(
            privKey.publicKey.rawRepresentation,
            item: OpenVaultConstants.KeychainItem.headlessEventPublicKey
        )
    }

    /// Removes the published public key (called on sign-out).
    public func clearPublicKey() async {
        try? await keychain.removeSecret(item: OpenVaultConstants.KeychainItem.headlessEventPublicKey)
    }

    /// Seals and enqueues a headless Safari event without needing an unlocked `UserKey`.
    @discardableResult
    public func enqueue(_ event: HeadlessAutoFillEvent, id: String = UUID().uuidString.lowercased()) async throws -> String {
        guard let pubBytes = try await keychain.getSecret(item: OpenVaultConstants.KeychainItem.headlessEventPublicKey),
              let recipientPub = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: pubBytes) else {
            throw SecurityBridgeError.notFound
        }

        let aad = Data("OpenVault.HeadlessEvent.v9:\(id)".utf8)
        let ephemeral = Curve25519.KeyAgreement.PrivateKey()
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: recipientPub)
        var salt = Data(capacity: 64)
        salt.append(ephemeral.publicKey.rawRepresentation)
        salt.append(recipientPub.rawRepresentation)
        let symKey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: aad,
            outputByteCount: 32
        )

        var plaintext = try JSONEncoder().encode(event)
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealed = try AES.GCM.seal(plaintext, using: symKey, authenticating: aad)
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.invalidEnvelope
        }

        var blob = Data(capacity: Self.envelopeMagic.count + Self.ephemeralPubKeyBytes + combined.count)
        blob.append(Self.envelopeMagic)
        blob.append(ephemeral.publicKey.rawRepresentation)
        blob.append(combined)

        try await database.enqueueHeadlessEvent(
            HeadlessEventRow(id: id, createdAt: Date(), kind: event.kindTag, sealedBlob: blob)
        )
        return id
    }

    /// Opens all pending headless events using the unlocked `userKey`.
    /// Corrupt or undecryptable rows are surfaced in `corruptEventIDs` so callers can prune them.
    public func openPending(using userKey: SymmetricCryptoKey) async throws -> OpenedHeadlessEvents {
        let rows = try await database.pendingHeadlessEvents()
        guard !rows.isEmpty else {
            return OpenedHeadlessEvents(events: [], corruptEventIDs: [])
        }
        let recipientPriv = try Self.deriveRecipientPrivateKey(from: userKey)
        let recipientPubBytes = recipientPriv.publicKey.rawRepresentation
        let headerLen = Self.envelopeMagic.count + Self.ephemeralPubKeyBytes

        var valid: [(id: String, event: HeadlessAutoFillEvent)] = []
        var corrupt: [String] = []
        let decoder = JSONDecoder()

        for row in rows {
            guard row.sealedBlob.count > headerLen,
                  row.sealedBlob.starts(with: Self.envelopeMagic) else {
                corrupt.append(row.id)
                continue
            }
            let ephStart = Self.envelopeMagic.count
            let ephEnd = ephStart + Self.ephemeralPubKeyBytes
            let ephPubBytes = row.sealedBlob[ephStart..<ephEnd]
            let gcmBytes = row.sealedBlob[ephEnd...]

            do {
                let ephPub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephPubBytes)
                let aad = Data("OpenVault.HeadlessEvent.v9:\(row.id)".utf8)
                let shared = try recipientPriv.sharedSecretFromKeyAgreement(with: ephPub)
                var salt = Data(capacity: 64)
                salt.append(ephPubBytes)
                salt.append(recipientPubBytes)
                let symKey = shared.hkdfDerivedSymmetricKey(
                    using: SHA256.self,
                    salt: salt,
                    sharedInfo: aad,
                    outputByteCount: 32
                )
                let box = try AES.GCM.SealedBox(combined: gcmBytes)
                var plaintext = try AES.GCM.open(box, using: symKey, authenticating: aad)
                defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }
                let event = try decoder.decode(HeadlessAutoFillEvent.self, from: plaintext)
                valid.append((id: row.id, event: event))
            } catch {
                corrupt.append(row.id)
            }
        }
        return OpenedHeadlessEvents(events: valid, corruptEventIDs: corrupt)
    }

    public func pendingCount() async -> Int {
        (try? await database.pendingHeadlessEventCount()) ?? 0
    }

    public func acknowledge(ids: [String]) async throws {
        try await database.deleteHeadlessEvents(ids: ids)
    }

    private static func deriveRecipientPrivateKey(
        from userKey: SymmetricCryptoKey
    ) throws -> Curve25519.KeyAgreement.PrivateKey {
        try userKey.withLiveCombinedBytes { bytes in
            let seed = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: bytes),
                info: Data(hkdfSeedInfo.utf8),
                outputByteCount: 32
            )
            return try seed.withUnsafeBytes { raw in
                try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: raw)
            }
        }
    }
}
