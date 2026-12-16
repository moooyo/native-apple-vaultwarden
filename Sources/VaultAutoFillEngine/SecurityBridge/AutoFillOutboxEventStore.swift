import CryptoKit
import Darwin
import Foundation
import notify
import VaultPrimitives
import VaultStorage

// MARK: - Domain Event Payloads

/// Monotonic WebAuthn `signCount` update staged by AutoFill when direct cipher update falls back.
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

/// Unified typed non-UI AutoFill event persisted as an AES-256-GCM sealed row in SQLite `outbox_mutations`.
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

/// Coalesced view of pending staged AutoFill events in SQLite `outbox_mutations`.
public struct AutoFillInboxSnapshot: Sendable, Equatable {
    public var passkeyRegistrations: [StagedPasskeyRegistration]
    public var passkeySignCountUpdates: [StagedPasskeySignCount]
    public var passkeySignCounts: [String: UInt32]
    public var signCountEventIDsByKey: [String: [String]]
    public var confirmedPasswordSaves: [StagedPasswordSave]
    public var draftPasswordSaves: [StagedPasswordSave]
    public var supersededDraftEventIDs: [String]
    public var credentialUpdates: [StagedCredentialUpdate]

    public init(
        passkeyRegistrations: [StagedPasskeyRegistration] = [],
        passkeySignCountUpdates: [StagedPasskeySignCount] = [],
        passkeySignCounts: [String: UInt32] = [:],
        signCountEventIDsByKey: [String: [String]] = [:],
        confirmedPasswordSaves: [StagedPasswordSave] = [],
        draftPasswordSaves: [StagedPasswordSave] = [],
        supersededDraftEventIDs: [String] = [],
        credentialUpdates: [StagedCredentialUpdate] = []
    ) {
        self.passkeyRegistrations = passkeyRegistrations
        self.passkeySignCountUpdates = passkeySignCountUpdates
        self.passkeySignCounts = passkeySignCounts
        self.signCountEventIDsByKey = signCountEventIDsByKey
        self.confirmedPasswordSaves = confirmedPasswordSaves
        self.draftPasswordSaves = draftPasswordSaves
        self.supersededDraftEventIDs = supersededDraftEventIDs
        self.credentialUpdates = credentialUpdates
    }

    public var isEmpty: Bool {
        passkeyRegistrations.isEmpty
            && passkeySignCountUpdates.isEmpty
            && confirmedPasswordSaves.isEmpty
            && draftPasswordSaves.isEmpty
            && credentialUpdates.isEmpty
    }

    public static func signCountKey(cipherID: String, credentialID: Data) -> String {
        "\(cipherID)|\(Base64URL.encode(credentialID))"
    }
}

// MARK: - SQLite-Backed Encrypted AutoFill Event Outbox

/// Zero-`.ovbox` SQLite-backed store for non-UI AutoFill handoff events (conditional passkey
/// upgrades, draft password fills, and RP credential updates).
///
/// Every event is AES-256-GCM sealed under an account-scoped 256-bit key stored in the shared
/// Data Protection Keychain (`ov.af.event-key.<accountID>`) and persisted directly in SQLite
/// `outbox_mutations` (`entity_type = 'autofill_event'`).
public actor AutoFillOutboxEventStore {
    public static let darwinNotificationName = "com.openvault.outbox.updated"
    private static let keyAccountPrefix = "ov.af.event-key."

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

    /// Seals and atomically enqueues an AutoFill handoff event into SQLite `outbox_mutations`.
    public func append(_ event: AutoFillInboxEvent) async throws {
        guard event.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let accountID = event.accountID
        let key = try await getOrCreateEventKey(accountID: accountID)
        let plaintext = try JSONEncoder().encode(event)
        let aad = Data("OpenVault.AutoFillEvent.v1:\(accountID):\(event.id)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: key, authenticating: aad)
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let mutation = OutboxMutation(
            mutationID: event.id,
            accountID: accountID,
            entityType: .autoFillEvent,
            entityID: event.id,
            operation: .create,
            openedRevision: nil,
            encPayload: combined
        )
        try await store.enqueueOutboxMutation(mutation)
        Self.postOutboxNotification()
    }

    /// Returns a coalesced snapshot of pending non-UI AutoFill events for `accountID`.
    public func inspectPendingSnapshot(accountID: String) async throws -> AutoFillInboxSnapshot {
        try await loadCoalescedSnapshot(accountID: accountID)
    }

    /// Returns a coalesced snapshot for host drain. Callers acknowledge processed IDs individually.
    public func drainSnapshot(accountID: String) async throws -> AutoFillInboxSnapshot {
        try await loadCoalescedSnapshot(accountID: accountID)
    }

    public func acknowledge(id: String, accountID _: String) async throws {
        try await store.removeOutboxMutation(mutationID: id)
    }

    public func acknowledge(ids: [String], accountID _: String) async {
        try? await store.removeOutboxMutations(ids: ids)
    }

    /// Removes all queued AutoFill events and the Keychain sealing key for `accountID` (used on sign-out).
    public func purgeAccount(accountID: String) async {
        if let rows = try? await store.pendingOutboxMutations(accountID: accountID, entityType: .autoFillEvent) {
            try? await store.removeOutboxMutations(ids: rows.map(\.mutationID))
        }
        try? await keychain.removeSecret(account: Self.keyAccountPrefix + accountID)
    }

    /// Posts the cross-process Darwin notification waking the macOS host when AutoFill writes to SQLite.
    public static func postOutboxNotification() {
        _ = notify_post(darwinNotificationName)
    }

    // MARK: - Private Coalescing & Key Management

    private func loadCoalescedSnapshot(accountID: String) async throws -> AutoFillInboxSnapshot {
        guard !accountID.isEmpty else { return AutoFillInboxSnapshot() }
        let rows = try await store.pendingOutboxMutations(accountID: accountID, entityType: .autoFillEvent)
        guard !rows.isEmpty else { return AutoFillInboxSnapshot() }
        guard let key = try await loadEventKeyIfPresent(accountID: accountID) else {
            return AutoFillInboxSnapshot()
        }

        var snapshot = AutoFillInboxSnapshot()
        var confirmedSessionIDs = Set<String>()
        var allPasswordSaves: [StagedPasswordSave] = []

        for row in rows {
            let aad = Data("OpenVault.AutoFillEvent.v1:\(accountID):\(row.mutationID)".utf8)
            guard let box = try? AES.GCM.SealedBox(combined: row.encPayload),
                  let plaintext = try? AES.GCM.open(box, using: key, authenticating: aad),
                  let event = try? JSONDecoder().decode(AutoFillInboxEvent.self, from: plaintext),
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
                allPasswordSaves.append(save)
                if save.state == .confirmed {
                    confirmedSessionIDs.insert(save.sessionID)
                }
            case .credentialUpdated(let upd):
                snapshot.credentialUpdates.append(upd)
            }
        }

        for save in allPasswordSaves {
            if save.state == .confirmed {
                snapshot.confirmedPasswordSaves.append(save)
            } else if confirmedSessionIDs.contains(save.sessionID) {
                snapshot.supersededDraftEventIDs.append(save.id)
            } else {
                snapshot.draftPasswordSaves.append(save)
            }
        }

        return snapshot
    }

    private func loadEventKeyIfPresent(accountID: String) async throws -> SymmetricKey? {
        let acct = Self.keyAccountPrefix + accountID
        guard var raw = try await keychain.getSecret(account: acct) else { return nil }
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }
        guard raw.count == 32 else { return nil }
        return SymmetricKey(data: raw)
    }

    private func getOrCreateEventKey(accountID: String) async throws -> SymmetricKey {
        if let existing = try await loadEventKeyIfPresent(accountID: accountID) {
            return existing
        }
        let acct = Self.keyAccountPrefix + accountID
        var fresh = try SecureRandom.bytes(32)
        defer { fresh.withUnsafeMutableBytes(SecureBytes.erase) }
        do {
            try await keychain.addSecret(fresh, account: acct)
            return SymmetricKey(data: fresh)
        } catch SecurityBridgeError.duplicate {
            if let winner = try await loadEventKeyIfPresent(accountID: accountID) {
                return winner
            }
            throw SecurityBridgeError.storageUnavailable
        }
    }
}
