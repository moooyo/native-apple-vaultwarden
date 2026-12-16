import CryptoKit
import Darwin
import Foundation
import notify
import VaultPrimitives
import VaultStorage

// MARK: - Domain Event Payloads

/// Monotonic WebAuthn `signCount` update staged by AutoFill.
public struct StagedPasskeySignCount: Codable, Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let cipherID: String
    public let credentialID: Data
    public let signCount: UInt32
    public let updatedAt: Date

    public init(
        id: String = UUID().uuidString.lowercased(),
        accountID: String,
        cipherID: String,
        credentialID: Data,
        signCount: UInt32,
        updatedAt: Date = Date()
    ) {
        self.id = id
        self.accountID = accountID
        self.cipherID = cipherID
        self.credentialID = credentialID
        self.signCount = signCount
        self.updatedAt = updatedAt
    }

    public var credentialIDBase64URL: String { Base64URL.encode(credentialID) }
    public var isValid: Bool {
        AutoFillOutboxEventStore.isValidID(id)
            && !accountID.isEmpty
            && !cipherID.isEmpty
            && !credentialID.isEmpty
            && signCount > 0
    }
}

/// FIDO2/WebAuthn passkey registration staged by non-UI conditional passkey upgrade (no biometric UserKey).
public struct StagedPasskeyRegistration: Codable, Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let cipherID: String?
    public let rpId: String
    public let rpName: String?
    public let userName: String
    public let userHandle: Data
    public let userDisplayName: String?
    public let credentialID: Data
    public let algorithm: Int
    public let pkcs8PrivateKeyBase64URL: String
    public let creationDate: Date

    public init(
        id: String = UUID().uuidString.lowercased(),
        accountID: String,
        cipherID: String? = nil,
        rpId: String,
        rpName: String? = nil,
        userName: String,
        userHandle: Data,
        userDisplayName: String? = nil,
        credentialID: Data,
        algorithm: Int = -7,
        pkcs8PrivateKeyBase64URL: String,
        creationDate: Date = Date()
    ) {
        self.id = id
        self.accountID = accountID
        self.cipherID = cipherID
        self.rpId = rpId
        self.rpName = rpName
        self.userName = userName
        self.userHandle = userHandle
        self.userDisplayName = userDisplayName
        self.credentialID = credentialID
        self.algorithm = algorithm
        self.pkcs8PrivateKeyBase64URL = pkcs8PrivateKeyBase64URL
        self.creationDate = creationDate
    }

    public var credentialIDBase64URL: String { Base64URL.encode(credentialID) }
    public var userHandleBase64URL: String { Base64URL.encode(userHandle) }
    public var pkcs8PrivateKeyDER: Data? { Base64URL.decode(pkcs8PrivateKeyBase64URL) }
    public var isValid: Bool {
        AutoFillOutboxEventStore.isValidID(id)
            && !accountID.isEmpty
            && !rpId.isEmpty
            && !userName.isEmpty
            && !userHandle.isEmpty
            && !credentialID.isEmpty
            && !pkcs8PrivateKeyBase64URL.isEmpty
            && (Base64URL.decode(pkcs8PrivateKeyBase64URL)?.isEmpty == false)
    }
}

/// Password credential save payload staged by non-UI draft password fills (`ASSavePasswordRequest`).
public struct StagedPasswordSave: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable, Equatable { case draft, confirmed }

    public let id: String
    public let accountID: String
    public let sessionID: String
    public let state: State
    public let targetCipherID: String?
    public let title: String
    public let serviceIdentifier: String
    public let username: String
    public let password: String
    public let createdAt: Date
    public let updatedAt: Date

    public init(
        id: String = UUID().uuidString.lowercased(),
        accountID: String,
        sessionID: String,
        state: State,
        targetCipherID: String? = nil,
        title: String,
        serviceIdentifier: String,
        username: String,
        password: String,
        createdAt: Date = Date(),
        updatedAt: Date = Date()
    ) {
        self.id = id
        self.accountID = accountID
        self.sessionID = sessionID
        self.state = state
        self.targetCipherID = targetCipherID
        self.title = title
        self.serviceIdentifier = serviceIdentifier
        self.username = username
        self.password = password
        self.createdAt = createdAt
        self.updatedAt = updatedAt
    }

    public var isValid: Bool {
        AutoFillOutboxEventStore.isValidID(id)
            && !accountID.isEmpty
            && !sessionID.isEmpty
            && !serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !password.isEmpty
    }
}

/// Relying-party credential update event delivered via `ASCredentialUpdater`.
public enum AutoFillCredentialUpdateEvent: Codable, Sendable, Equatable {
    case passkeyUserNameUpdated(rpID: String, userHandle: Data, newName: String, reportedAt: Date)
    case unknownPasskey(rpID: String, credentialID: Data, reportedAt: Date)
    case allAcceptedPasskeys(rpID: String, userHandle: Data, acceptedCredentialIDs: [Data], reportedAt: Date)
    case unusedPassword(domain: String, userName: String, reportedAt: Date)
}

public struct StagedCredentialUpdate: Codable, Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let event: AutoFillCredentialUpdateEvent
    public let createdAt: Date

    public init(
        id: String = UUID().uuidString.lowercased(),
        accountID: String,
        event: AutoFillCredentialUpdateEvent,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.accountID = accountID
        self.event = event
        self.createdAt = createdAt
    }

    public var isValid: Bool {
        guard AutoFillOutboxEventStore.isValidID(id), !accountID.isEmpty else { return false }
        switch event {
        case .passkeyUserNameUpdated(let rpID, let userHandle, let newName, _):
            return !rpID.isEmpty && !userHandle.isEmpty && !newName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .unknownPasskey(let rpID, let credentialID, _):
            return !rpID.isEmpty && !credentialID.isEmpty
        case .allAcceptedPasskeys(let rpID, let userHandle, _, _):
            return !rpID.isEmpty && !userHandle.isEmpty
        case .unusedPassword(let domain, let userName, _):
            return !domain.isEmpty && !userName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }
}

// MARK: - Unified Outbox AutoFill Event & Snapshot

/// Unified typed non-UI AutoFill event persisted as a write-only X25519+AES-256-GCM sealed row
/// in SQLite `outbox_mutations`.
public enum AutoFillInboxEvent: Codable, Sendable, Equatable {
    case passkeyRegistered(StagedPasskeyRegistration)
    case passkeySignCount(StagedPasskeySignCount)
    case passwordSaved(StagedPasswordSave)
    case credentialUpdated(StagedCredentialUpdate)

    public var id: String {
        switch self {
        case .passkeyRegistered(let v): v.id
        case .passkeySignCount(let v): v.id
        case .passwordSaved(let v): v.id
        case .credentialUpdated(let v): v.id
        }
    }

    public var accountID: String {
        switch self {
        case .passkeyRegistered(let v): v.accountID
        case .passkeySignCount(let v): v.accountID
        case .passwordSaved(let v): v.accountID
        case .credentialUpdated(let v): v.accountID
        }
    }

    public var isValid: Bool {
        switch self {
        case .passkeyRegistered(let v): v.isValid
        case .passkeySignCount(let v): v.isValid
        case .passwordSaved(let v): v.isValid
        case .credentialUpdated(let v): v.isValid
        }
    }
}

/// Coalesced view of pending staged non-UI AutoFill events in SQLite `outbox_mutations`.
public struct AutoFillInboxSnapshot: Sendable, Equatable {
    public var passkeyRegistrations: [StagedPasskeyRegistration]
    public var passkeySignCountUpdates: [StagedPasskeySignCount]
    public var passkeySignCounts: [String: UInt32]
    public var signCountEventIDsByKey: [String: [String]]
    public var draftPasswordSaves: [StagedPasswordSave]
    public var expiredDraftEventIDs: [String]
    public var credentialUpdates: [StagedCredentialUpdate]

    public init(
        passkeyRegistrations: [StagedPasskeyRegistration] = [],
        passkeySignCountUpdates: [StagedPasskeySignCount] = [],
        passkeySignCounts: [String: UInt32] = [:],
        signCountEventIDsByKey: [String: [String]] = [:],
        draftPasswordSaves: [StagedPasswordSave] = [],
        expiredDraftEventIDs: [String] = [],
        credentialUpdates: [StagedCredentialUpdate] = []
    ) {
        self.passkeyRegistrations = passkeyRegistrations
        self.passkeySignCountUpdates = passkeySignCountUpdates
        self.passkeySignCounts = passkeySignCounts
        self.signCountEventIDsByKey = signCountEventIDsByKey
        self.draftPasswordSaves = draftPasswordSaves
        self.expiredDraftEventIDs = expiredDraftEventIDs
        self.credentialUpdates = credentialUpdates
    }

    public var isEmpty: Bool {
        passkeyRegistrations.isEmpty
            && passkeySignCountUpdates.isEmpty
            && draftPasswordSaves.isEmpty
            && credentialUpdates.isEmpty
    }

    public static func signCountKey(cipherID: String, credentialID: Data) -> String {
        "\(cipherID)|\(Base64URL.encode(credentialID))"
    }
}

// MARK: - Write-Only Asymmetric SQLite AutoFill Event Outbox

/// SQLite-backed write-only asymmetric store for non-UI AutoFill handoff events (conditional
/// passkey upgrades, draft password fills, and RP credential updates).
///
/// Security model:
/// - The unlocked host / reader deterministically derives an X25519 keypair from `UserKey`
///   (`HKDF-SHA256(UserKey, "OpenVault.AutoFillEventBox.v1")`) and publishes ONLY the 32-byte
///   public key to the shared Data Protection Keychain (`ov.af.event-pubkey.<accountID>`).
/// - Non-UI AutoFill extensions seal each event with a fresh ephemeral X25519 key + HKDF-SHA256 +
///   AES-256-GCM (`ephemeralPublicKey(32B) || combinedSealedBox`), so locked/headless processes are
///   strictly **write-only** and cannot decrypt staged passkey private keys or draft passwords.
/// - Only a caller holding an unlocked `VaultKeyring` (after biometrics or master password) can
///   derive the X25519 private key and open pending events.
public actor AutoFillOutboxEventStore {
    public static let darwinNotificationName = "com.openvault.outbox.updated"
    public static let draftExpirationInterval: TimeInterval = 24 * 60 * 60

    private static let publicKeyAccountPrefix = "ov.af.event-pubkey."
    private static let legacySymmetricKeyPrefix = "ov.af.event-key."
    private static let boxKeyHKDFInfo = "OpenVault.AutoFillEventBox.v1"
    private static let envelopeVersionTag = "OpenVault.AutoFillEvent.v2"
    private static let ephemeralPublicKeyLength = 32

    private let keychain: KeychainBridge
    private let store: VaultSQLiteStore

    public init(keychain: KeychainBridge, store: VaultSQLiteStore) {
        self.keychain = keychain
        self.store = store
    }

    public static func isValidID(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 128 && id.allSatisfy { ch in
            ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "_")
        }
    }

    /// Publishes the deterministic 32-byte X25519 public key derived from `accountID`'s unlocked
    /// `UserKey` into the shared Data Protection Keychain so headless AutoFill callbacks can
    /// seal events write-only without biometric interaction.
    public func publishRecipientPublicKey(accountID: String, keyring: VaultKeyring) async throws {
        guard !accountID.isEmpty else { throw SecurityBridgeError.storageUnavailable }
        let privateKey = try await deriveRecipientPrivateKey(accountID: accountID, keyring: keyring)
        let publicKeyBytes = privateKey.publicKey.rawRepresentation
        let acct = Self.publicKeyAccountPrefix + accountID
        if let existing = try await keychain.getSecret(account: acct), existing == publicKeyBytes {
            return
        }
        try await keychain.setSecret(publicKeyBytes, account: acct)
        // Clean up any pre-V8 symmetric event key left in Keychain.
        try? await keychain.removeSecret(account: Self.legacySymmetricKeyPrefix + accountID)
    }

    /// Write-only: seals an AutoFill handoff event to the account's published X25519 public key
    /// and atomically enqueues it into SQLite `outbox_mutations`. Never requires biometrics or `UserKey`.
    public func append(_ event: AutoFillInboxEvent) async throws {
        guard event.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let accountID = event.accountID
        let recipientPublicKey = try await loadRecipientPublicKey(accountID: accountID)

        let ephemeralPrivate = Curve25519.KeyAgreement.PrivateKey()
        let ephemeralPublicBytes = ephemeralPrivate.publicKey.rawRepresentation
        let sharedSecret = try ephemeralPrivate.sharedSecretFromKeyAgreement(with: recipientPublicKey)

        var salt = Data(capacity: 64)
        salt.append(ephemeralPublicBytes)
        salt.append(recipientPublicKey.rawRepresentation)

        let aad = Data("\(Self.envelopeVersionTag):\(accountID):\(event.id)".utf8)
        let symKey = sharedSecret.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: salt,
            sharedInfo: aad,
            outputByteCount: 32
        )

        var plaintext = try JSONEncoder().encode(event)
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealed = try AES.GCM.seal(plaintext, using: symKey, authenticating: aad)
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var payload = Data(capacity: Self.ephemeralPublicKeyLength + combined.count)
        payload.append(ephemeralPublicBytes)
        payload.append(combined)

        let mutation = OutboxMutation(
            mutationID: event.id,
            accountID: accountID,
            entityType: .autoFillEvent,
            entityID: event.id,
            operation: .create,
            openedRevision: nil,
            encPayload: payload
        )
        try await store.enqueueOutboxMutation(mutation)
        Self.postOutboxNotification()
    }

    /// Returns a coalesced snapshot of pending non-UI AutoFill events for `accountID`,
    /// decrypting them using the X25519 private key derived from an unlocked `VaultKeyring`.
    public func inspectPendingSnapshot(
        accountID: String,
        keyring: VaultKeyring,
        now: Date = Date()
    ) async throws -> AutoFillInboxSnapshot {
        try await loadCoalescedSnapshot(accountID: accountID, keyring: keyring, now: now)
    }

    /// Returns a coalesced snapshot for host drain. Callers acknowledge processed IDs individually.
    public func drainSnapshot(
        accountID: String,
        keyring: VaultKeyring,
        now: Date = Date()
    ) async throws -> AutoFillInboxSnapshot {
        try await loadCoalescedSnapshot(accountID: accountID, keyring: keyring, now: now)
    }

    public func acknowledge(id: String, accountID _: String) async throws {
        try await store.removeOutboxMutation(mutationID: id)
    }

    public func acknowledge(ids: [String], accountID _: String) async {
        try? await store.removeOutboxMutations(ids: ids)
    }

    /// Removes all queued AutoFill events and the published Keychain public key for `accountID`.
    public func purgeAccount(accountID: String) async {
        if let rows = try? await store.pendingOutboxMutations(accountID: accountID, entityType: .autoFillEvent) {
            try? await store.removeOutboxMutations(ids: rows.map(\.mutationID))
        }
        try? await keychain.removeSecret(account: Self.publicKeyAccountPrefix + accountID)
        try? await keychain.removeSecret(account: Self.legacySymmetricKeyPrefix + accountID)
    }

    /// Posts the cross-process Darwin notification waking the macOS host when AutoFill writes to SQLite.
    public static func postOutboxNotification() {
        _ = notify_post(darwinNotificationName)
    }

    // MARK: - Private Coalescing & Asymmetric Key Derivation

    private func loadCoalescedSnapshot(
        accountID: String,
        keyring: VaultKeyring,
        now: Date
    ) async throws -> AutoFillInboxSnapshot {
        guard !accountID.isEmpty else { return AutoFillInboxSnapshot() }
        let rows = try await store.pendingOutboxMutations(accountID: accountID, entityType: .autoFillEvent)
        guard !rows.isEmpty else { return AutoFillInboxSnapshot() }

        let privateKey: Curve25519.KeyAgreement.PrivateKey
        do {
            privateKey = try await deriveRecipientPrivateKey(accountID: accountID, keyring: keyring)
        } catch {
            return AutoFillInboxSnapshot()
        }
        let recipientPublicBytes = privateKey.publicKey.rawRepresentation

        var snapshot = AutoFillInboxSnapshot()
        let draftCutoff = now.addingTimeInterval(-Self.draftExpirationInterval)

        for row in rows {
            guard row.encPayload.count > Self.ephemeralPublicKeyLength else { continue }
            let ephemeralBytes = Data(row.encPayload.prefix(Self.ephemeralPublicKeyLength))
            let ciphertext = Data(row.encPayload.dropFirst(Self.ephemeralPublicKeyLength))

            guard let ephemeralPublic = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: ephemeralBytes),
                  let sharedSecret = try? privateKey.sharedSecretFromKeyAgreement(with: ephemeralPublic) else {
                continue
            }

            var salt = Data(capacity: 64)
            salt.append(ephemeralBytes)
            salt.append(recipientPublicBytes)

            let aad = Data("\(Self.envelopeVersionTag):\(accountID):\(row.mutationID)".utf8)
            let symKey = sharedSecret.hkdfDerivedSymmetricKey(
                using: SHA256.self,
                salt: salt,
                sharedInfo: aad,
                outputByteCount: 32
            )

            guard let box = try? AES.GCM.SealedBox(combined: ciphertext),
                  var plaintext = try? AES.GCM.open(box, using: symKey, authenticating: aad) else {
                continue
            }
            defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

            guard let event = try? JSONDecoder().decode(AutoFillInboxEvent.self, from: plaintext),
                  event.accountID == accountID,
                  event.isValid else {
                continue
            }

            switch event {
            case .passkeyRegistered(let reg):
                snapshot.passkeyRegistrations.append(reg)
            case .passkeySignCount(let sc):
                snapshot.passkeySignCountUpdates.append(sc)
                let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: sc.cipherID, credentialID: sc.credentialID)
                snapshot.passkeySignCounts[scKey] = max(snapshot.passkeySignCounts[scKey] ?? 0, sc.signCount)
                snapshot.signCountEventIDsByKey[scKey, default: []].append(sc.id)
            case .passwordSaved(let save):
                if save.state == .draft {
                    if save.updatedAt < draftCutoff {
                        snapshot.expiredDraftEventIDs.append(save.id)
                    } else {
                        snapshot.draftPasswordSaves.append(save)
                    }
                }
            case .credentialUpdated(let upd):
                snapshot.credentialUpdates.append(upd)
            }
        }

        return snapshot
    }

    private func deriveRecipientPrivateKey(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> Curve25519.KeyAgreement.PrivateKey {
        let seedBox = try await keyring.derivePurposeKey(accountID: accountID, info: Self.boxKeyHKDFInfo)
        defer { seedBox.erase() }
        return try seedBox.withLiveBytes { raw in
            try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Data(raw))
        }
    }

    private func loadRecipientPublicKey(accountID: String) async throws -> Curve25519.KeyAgreement.PublicKey {
        let acct = Self.publicKeyAccountPrefix + accountID
        guard let raw = try await keychain.getSecret(account: acct),
              raw.count == Self.ephemeralPublicKeyLength else {
            throw SecurityBridgeError.notFound
        }
        return try Curve25519.KeyAgreement.PublicKey(rawRepresentation: raw)
    }
}
