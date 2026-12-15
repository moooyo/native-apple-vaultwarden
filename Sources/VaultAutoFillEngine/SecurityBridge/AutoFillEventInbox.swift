import Foundation
import VaultPrimitives

// MARK: - Domain Event Payloads

/// Monotonic WebAuthn `signCount` update staged by the read-only AutoFill extension.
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
        AutoFillEventInbox.isValidID(id)
            && !accountID.isEmpty
            && !cipherID.isEmpty
            && !credentialID.isEmpty
            && signCount > 0
    }
}

/// FIDO2/WebAuthn passkey registration staged by the AutoFill extension for host import.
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
        AutoFillEventInbox.isValidID(id)
            && !accountID.isEmpty
            && !rpId.isEmpty
            && !userName.isEmpty
            && !userHandle.isEmpty
            && !credentialID.isEmpty
            && !pkcs8PrivateKeyBase64URL.isEmpty
            && (Base64URL.decode(pkcs8PrivateKeyBase64URL)?.isEmpty == false)
    }
}

/// Password credential save payload staged by the iOS AutoFill extension (`ASSavePasswordRequest`).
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
        AutoFillEventInbox.isValidID(id)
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

/// Queued credential update entry ready for host-app drain.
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
        guard AutoFillEventInbox.isValidID(id), !accountID.isEmpty else { return false }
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

// MARK: - Unified Inbox Event & Snapshot

/// Unified typed event written by the AutoFill extension to `AutoFillEventInbox`.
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

/// Snapshot of all pending events in `AutoFillEventInbox` for a single account.
public struct AutoFillInboxSnapshot: Sendable, Equatable {
    public let passkeyRegistrations: [StagedPasskeyRegistration]
    public let passkeySignCountUpdates: [StagedPasskeySignCount]
    public let passkeySignCounts: [String: UInt32]
    public let signCountEventIDsByKey: [String: [String]]
    public let confirmedPasswordSaves: [StagedPasswordSave]
    public let draftPasswordSaves: [StagedPasswordSave]
    public let supersededDraftEventIDs: [String]
    public let credentialUpdates: [StagedCredentialUpdate]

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

// MARK: - Keychain-Backed Event Queue

/// Shared Data Protection Keychain event queue for AutoFill extension-to-host handoff.
///
/// Each staged event is stored under its own key (`ov.af.evt.<accountTag>.<eventID>`) via
/// `SecItemAdd` and deleted individually on host acknowledgement, eliminating App Group file
/// locks, ECIES keypair ceremonies, and read-modify-write races.
public actor AutoFillEventInbox {
    public static let keyPrefix = "ov.af.evt."
    public static let darwinNotificationName = "dev.moooyo.openvault.autofill.inbox-changed"
    public static let maximumPendingEventsPerAccount = 256

    private let keychain: KeychainBridge
    private let postDarwinNotification: @Sendable () -> Void

    public init(
        keychain: KeychainBridge,
        postDarwinNotification: @escaping @Sendable () -> Void = AutoFillEventInbox.defaultPostDarwinNotification
    ) {
        self.keychain = keychain
        self.postDarwinNotification = postDarwinNotification
    }

    public static func isValidID(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 128 && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
    }

    public static func accountPrefix(for accountID: String) -> String {
        "\(keyPrefix)\(CredentialRecordIdentifier.accountTag(for: accountID))."
    }

    public static func itemKey(accountID: String, eventID: String) -> String {
        "\(accountPrefix(for: accountID))\(eventID)"
    }

    /// Appends a single staged event to the shared Data Protection Keychain without requiring
    /// biometrics, and broadcasts a Darwin notification so the macOS host wakes up promptly.
    public func append(_ event: AutoFillInboxEvent) async throws {
        guard event.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let existing = try await keychain.listAccounts(prefix: Self.accountPrefix(for: event.accountID))
        guard existing.count < Self.maximumPendingEventsPerAccount else {
            throw SecurityBridgeError.storageUnavailable
        }

        let encoded = try JSONEncoder().encode(event)
        let key = Self.itemKey(accountID: event.accountID, eventID: event.id)
        try await keychain.addSecret(encoded, account: key, biometryGated: false)
        postDarwinNotification()
    }

    /// Returns the number of staged pending events for `accountID` without decoding payloads.
    public func pendingCount(accountID: String) async throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        return try await keychain.listAccounts(prefix: Self.accountPrefix(for: accountID)).count
    }

    /// Returns `true` when any account currently has staged pending events in the shared Keychain.
    public func hasAnyPendingEvents() async throws -> Bool {
        let keys = try await keychain.listAccounts(prefix: Self.keyPrefix)
        return !keys.isEmpty
    }

    /// Extension-side read-only snapshot of pending events for `accountID`.
    public func inspectPendingSnapshot(accountID: String) async throws -> AutoFillInboxSnapshot {
        try await readPendingSnapshot(accountID: accountID, allowMutations: false)
    }

    /// Host-side snapshot that also removes corrupt entries and drafts superseded by confirmed saves.
    public func drainSnapshot(accountID: String) async throws -> AutoFillInboxSnapshot {
        try await readPendingSnapshot(accountID: accountID, allowMutations: true)
    }

    /// Removes an imported event from the queue (idempotent if already deleted).
    public func acknowledge(id: String, accountID: String) async throws {
        guard Self.isValidID(id), !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        try await keychain.removeSecret(account: Self.itemKey(accountID: accountID, eventID: id))
    }

    /// Best-effort batch acknowledgement of multiple imported events.
    public func acknowledge(ids: [String], accountID: String) async {
        for id in ids {
            try? await acknowledge(id: id, accountID: accountID)
        }
    }

    /// Deletes all staged events for `accountID` (called on sign-out).
    public func clearAccount(accountID: String) async {
        guard !accountID.isEmpty else { return }
        guard let keys = try? await keychain.listAccounts(prefix: Self.accountPrefix(for: accountID)) else {
            return
        }
        for key in keys {
            try? await keychain.removeSecret(account: key)
        }
    }

    // MARK: - Private

    private func readPendingSnapshot(accountID: String, allowMutations: Bool) async throws -> AutoFillInboxSnapshot {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let prefix = Self.accountPrefix(for: accountID)
        let keys = try await keychain.listAccounts(prefix: prefix)
        guard !keys.isEmpty else { return AutoFillInboxSnapshot() }

        let decoder = JSONDecoder()
        var passkeys: [StagedPasskeyRegistration] = []
        var signCountUpdates: [StagedPasskeySignCount] = []
        var rawPasswordSaves: [StagedPasswordSave] = []
        var credentialUpdates: [StagedCredentialUpdate] = []

        for key in keys {
            let expectedID = String(key.dropFirst(prefix.count))
            let raw: Data?
            do {
                raw = try await keychain.getSecret(account: key)
            } catch SecurityBridgeError.notFound {
                continue
            }
            guard let raw else { continue }

            guard let event = try? decoder.decode(AutoFillInboxEvent.self, from: raw),
                  event.isValid,
                  event.accountID == accountID,
                  event.id == expectedID else {
                if allowMutations {
                    try? await keychain.removeSecret(account: key)
                }
                continue
            }

            switch event {
            case .passkeyRegistered(let reg): passkeys.append(reg)
            case .passkeySignCount(let sc): signCountUpdates.append(sc)
            case .passwordSaved(let save): rawPasswordSaves.append(save)
            case .credentialUpdated(let update): credentialUpdates.append(update)
            }
        }

        passkeys.sort { $0.creationDate < $1.creationDate }
        signCountUpdates.sort { ($0.updatedAt, $0.signCount) < ($1.updatedAt, $1.signCount) }
        credentialUpdates.sort { $0.createdAt < $1.createdAt }

        var maxSignCounts: [String: UInt32] = [:]
        var signCountEventIDsByKey: [String: [String]] = [:]
        for sc in signCountUpdates {
            let key = AutoFillInboxSnapshot.signCountKey(cipherID: sc.cipherID, credentialID: sc.credentialID)
            maxSignCounts[key] = max(maxSignCounts[key] ?? 0, sc.signCount)
            signCountEventIDsByKey[key, default: []].append(sc.id)
        }

        let confirmed = rawPasswordSaves.filter { $0.state == .confirmed }.sorted { $0.updatedAt < $1.updatedAt }
        let confirmedSessionIDs = Set(confirmed.map(\.sessionID))
        var drafts: [StagedPasswordSave] = []
        var supersededDraftIDs: [String] = []
        for entry in rawPasswordSaves where entry.state == .draft {
            if confirmedSessionIDs.contains(entry.sessionID) {
                supersededDraftIDs.append(entry.id)
            } else {
                drafts.append(entry)
            }
        }
        drafts.sort { $0.updatedAt < $1.updatedAt }
        if allowMutations {
            for obsoleteID in supersededDraftIDs {
                try? await acknowledge(id: obsoleteID, accountID: accountID)
            }
        }

        return AutoFillInboxSnapshot(
            passkeyRegistrations: passkeys,
            passkeySignCountUpdates: signCountUpdates,
            passkeySignCounts: maxSignCounts,
            signCountEventIDsByKey: signCountEventIDsByKey,
            confirmedPasswordSaves: confirmed,
            draftPasswordSaves: drafts,
            supersededDraftEventIDs: supersededDraftIDs,
            credentialUpdates: credentialUpdates
        )
    }

    public static func defaultPostDarwinNotification() {
        #if canImport(CoreFoundation)
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        CFNotificationCenterPostNotification(
            center,
            CFNotificationName(darwinNotificationName as CFString),
            nil,
            nil,
            true
        )
        #endif
    }
}
