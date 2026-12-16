import CryptoKit
import Darwin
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

/// Coalesced view of pending staged AutoFill events for a single account.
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

// MARK: - Encrypted App-Group File Event Queue

/// Encrypted single-file-per-account event queue for AutoFill extension-to-host handoff.
///
/// Stores each account's pending events in `<AppGroup>/inbox/<accountTag>.ovbox` sealed with
/// AES-256-GCM under a single 32-byte symmetric key stored in the shared Data Protection Keychain
/// (`ov.af.inbox-key`). Eliminates multi-item `kSecMatchLimitAll` Keychain scans, keeps plaintext
/// passwords and passkey private keys out of Keychain, coalesces repeated `signCount` updates
/// in-place, and automatically expires stale orphaned `.draft` password saves after 24 hours.
public actor AutoFillEventInbox {
    public static let inboxKeyAccount = "ov.af.inbox-key"
    public static let darwinNotificationName = "dev.moooyo.openvault.autofill.inbox-changed"
    public static let maximumPendingEventsPerAccount = 256
    public static let draftExpirationInterval: TimeInterval = 24 * 60 * 60

    private static let fileMagic = Data("OVB1".utf8)
    private static let fileExtension = "ovbox"

    private struct InboxFilePayload: Codable, Sendable {
        var accountID: String
        var events: [AutoFillInboxEvent]
    }

    private let keychain: KeychainBridge
    private let directoryURL: URL
    private let postDarwinNotification: @Sendable () -> Void

    public init(
        keychain: KeychainBridge,
        directoryURL: URL,
        postDarwinNotification: @escaping @Sendable () -> Void = AutoFillEventInbox.defaultPostDarwinNotification
    ) {
        self.keychain = keychain
        self.directoryURL = directoryURL
        self.postDarwinNotification = postDarwinNotification
    }

    public static func isValidID(_ id: String) -> Bool {
        !id.isEmpty && id.count <= 128 && id.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_") }
    }

    public static func inboxFileURL(in directoryURL: URL, accountID: String) -> URL {
        directoryURL.appendingPathComponent(
            "\(CredentialRecordIdentifier.accountTag(for: accountID)).\(fileExtension)",
            isDirectory: false
        )
    }

    /// Appends (or coalesces in-place) a staged event in `accountID`'s encrypted inbox file and
    /// broadcasts a Darwin notification so the macOS host wakes up promptly.
    public func append(_ event: AutoFillInboxEvent) async throws {
        guard event.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let key = try await loadOrCreateInboxKey()
        let now = Date()

        try withAccountLock(accountID: event.accountID) {
            var events = try readEventsLocked(accountID: event.accountID, key: key, quarantineIfCorrupt: true)
            Self.pruneExpiredDrafts(&events, now: now)

            switch event {
            case .passkeySignCount(let incoming):
                let targetKey = AutoFillInboxSnapshot.signCountKey(
                    cipherID: incoming.cipherID,
                    credentialID: incoming.credentialID
                )
                var mergedSignCount = incoming.signCount
                events.removeAll { existing in
                    guard case .passkeySignCount(let sc) = existing,
                          AutoFillInboxSnapshot.signCountKey(cipherID: sc.cipherID, credentialID: sc.credentialID) == targetKey else {
                        return false
                    }
                    mergedSignCount = max(mergedSignCount, sc.signCount)
                    return true
                }
                guard events.count < Self.maximumPendingEventsPerAccount else {
                    throw SecurityBridgeError.storageUnavailable
                }
                let coalesced = StagedPasskeySignCount(
                    id: incoming.id,
                    accountID: incoming.accountID,
                    cipherID: incoming.cipherID,
                    credentialID: incoming.credentialID,
                    signCount: mergedSignCount,
                    updatedAt: incoming.updatedAt
                )
                events.append(.passkeySignCount(coalesced))

            case .passwordSaved(let incoming):
                if incoming.state == .confirmed {
                    // Immediately supersede any draft save for the same AutoFill session.
                    events.removeAll { existing in
                        guard case .passwordSaved(let save) = existing else { return false }
                        return save.state == .draft && save.sessionID == incoming.sessionID
                    }
                }
                guard events.count < Self.maximumPendingEventsPerAccount else {
                    throw SecurityBridgeError.storageUnavailable
                }
                events.append(event)

            case .passkeyRegistered, .credentialUpdated:
                guard events.count < Self.maximumPendingEventsPerAccount else {
                    throw SecurityBridgeError.storageUnavailable
                }
                events.append(event)
            }

            try writeEventsLocked(events, accountID: event.accountID, key: key)
        }

        postDarwinNotification()
    }

    /// Returns the number of staged pending events for `accountID`.
    public func pendingCount(accountID: String) async throws -> Int {
        guard !accountID.isEmpty else { return 0 }
        guard let key = try await loadExistingInboxKey() else { return 0 }
        return try withAccountLock(accountID: accountID) {
            try readEventsLocked(accountID: accountID, key: key, quarantineIfCorrupt: false).count
        }
    }

    /// Returns `true` when any account currently has an encrypted inbox file with pending events.
    public func hasAnyPendingEvents() async throws -> Bool {
        guard FileManager.default.fileExists(atPath: directoryURL.path),
              let entries = try? FileManager.default.contentsOfDirectory(
                at: directoryURL,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
              ) else {
            return false
        }
        return entries.contains { $0.pathExtension == Self.fileExtension }
    }

    /// Extension-side read-only snapshot of pending events for `accountID`.
    public func inspectPendingSnapshot(accountID: String) async throws -> AutoFillInboxSnapshot {
        try await readPendingSnapshot(accountID: accountID, allowMutations: false)
    }

    /// Host-side snapshot that also prunes corrupt files, expired drafts, and superseded drafts.
    public func drainSnapshot(accountID: String) async throws -> AutoFillInboxSnapshot {
        try await readPendingSnapshot(accountID: accountID, allowMutations: true)
    }

    /// Removes an imported event from the queue (idempotent if already deleted).
    public func acknowledge(id: String, accountID: String) async throws {
        guard Self.isValidID(id), !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        await acknowledge(ids: [id], accountID: accountID)
    }

    /// Best-effort batch acknowledgement of multiple imported events in a single atomic rewrite.
    public func acknowledge(ids: [String], accountID: String) async {
        guard !ids.isEmpty, !accountID.isEmpty else { return }
        guard let key = try? await loadExistingInboxKey() else { return }
        let removeSet = Set(ids)
        _ = try? withAccountLock(accountID: accountID) {
            var events = try readEventsLocked(accountID: accountID, key: key, quarantineIfCorrupt: true)
            let before = events.count
            events.removeAll { removeSet.contains($0.id) }
            if events.count != before {
                try writeEventsLocked(events, accountID: accountID, key: key)
            }
        }
    }

    /// Deletes all staged events for `accountID` (called on sign-out).
    public func clearAccount(accountID: String) async {
        guard !accountID.isEmpty else { return }
        _ = try? withAccountLock(accountID: accountID) {
            let fileURL = Self.inboxFileURL(in: directoryURL, accountID: accountID)
            try? FileManager.default.removeItem(at: fileURL)
        }
    }

    // MARK: - Private Storage & Crypto

    private func readPendingSnapshot(accountID: String, allowMutations: Bool) async throws -> AutoFillInboxSnapshot {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard let key = try await loadExistingInboxKey() else {
            return AutoFillInboxSnapshot()
        }

        let now = Date()
        let events: [AutoFillInboxEvent] = try withAccountLock(accountID: accountID) {
            var loaded = try readEventsLocked(accountID: accountID, key: key, quarantineIfCorrupt: allowMutations)
            if allowMutations {
                let before = loaded.count
                Self.pruneExpiredDrafts(&loaded, now: now)
                let confirmedSessionIDs = Set(loaded.compactMap { event -> String? in
                    guard case .passwordSaved(let save) = event, save.state == .confirmed else { return nil }
                    return save.sessionID
                })
                loaded.removeAll { event in
                    guard case .passwordSaved(let save) = event, save.state == .draft else { return false }
                    return confirmedSessionIDs.contains(save.sessionID)
                }
                if loaded.count != before {
                    try? writeEventsLocked(loaded, accountID: accountID, key: key)
                }
            }
            return loaded
        }

        guard !events.isEmpty else { return AutoFillInboxSnapshot() }

        var passkeys: [StagedPasskeyRegistration] = []
        var signCountUpdates: [StagedPasskeySignCount] = []
        var rawPasswordSaves: [StagedPasswordSave] = []
        var credentialUpdates: [StagedCredentialUpdate] = []

        for event in events {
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

    private static func pruneExpiredDrafts(_ events: inout [AutoFillInboxEvent], now: Date) {
        events.removeAll { event in
            guard case .passwordSaved(let save) = event, save.state == .draft else { return false }
            return now.timeIntervalSince(save.updatedAt) > draftExpirationInterval
        }
    }

    private func loadExistingInboxKey() async throws -> SymmetricKey? {
        guard var raw = try await keychain.getSecret(account: Self.inboxKeyAccount) else {
            return nil
        }
        defer { raw.withUnsafeMutableBytes(SecureBytes.erase) }
        guard raw.count == 32 else { return nil }
        return SymmetricKey(data: raw)
    }

    private func loadOrCreateInboxKey() async throws -> SymmetricKey {
        if let existing = try await loadExistingInboxKey() {
            return existing
        }
        var generated = try SecureRandom.bytes(32)
        defer { generated.withUnsafeMutableBytes(SecureBytes.erase) }
        do {
            try await keychain.addSecret(generated, account: Self.inboxKeyAccount)
            return SymmetricKey(data: generated)
        } catch {
            // Concurrent process may have created the key first; re-read before failing.
            if let existing = try await loadExistingInboxKey() {
                return existing
            }
            throw error
        }
    }

    private static func makeAAD(accountID: String) -> Data {
        var aad = Data(capacity: fileMagic.count + accountID.utf8.count)
        aad.append(fileMagic)
        aad.append(contentsOf: accountID.utf8)
        return aad
    }

    private func readEventsLocked(
        accountID: String,
        key: SymmetricKey,
        quarantineIfCorrupt: Bool
    ) throws -> [AutoFillInboxEvent] {
        let fileURL = Self.inboxFileURL(in: directoryURL, accountID: accountID)
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return []
        }
        let raw: Data
        do {
            raw = try Data(contentsOf: fileURL)
        } catch {
            // Never destroy queued passkeys/passwords on transient filesystem or file-protection errors.
            throw SecurityBridgeError.storageUnavailable
        }
        guard raw.count >= Self.fileMagic.count + 28,
              raw.prefix(Self.fileMagic.count) == Self.fileMagic,
              let box = try? AES.GCM.SealedBox(combined: raw.dropFirst(Self.fileMagic.count)),
              let plaintext = try? AES.GCM.open(box, using: key, authenticating: Self.makeAAD(accountID: accountID)),
              let payload = try? JSONDecoder().decode(InboxFilePayload.self, from: plaintext),
              payload.accountID == accountID else {
            if quarantineIfCorrupt {
                let suffix = "\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString.prefix(8))"
                let quarantineURL = fileURL.deletingLastPathComponent()
                    .appendingPathComponent("\(fileURL.lastPathComponent).corrupt-\(suffix)", isDirectory: false)
                try? FileManager.default.moveItem(at: fileURL, to: quarantineURL)
            }
            return []
        }
        return payload.events.filter { $0.isValid && $0.accountID == accountID }
    }

    private func writeEventsLocked(
        _ events: [AutoFillInboxEvent],
        accountID: String,
        key: SymmetricKey
    ) throws {
        var fileURL = Self.inboxFileURL(in: directoryURL, accountID: accountID)
        if events.isEmpty {
            try? FileManager.default.removeItem(at: fileURL)
            return
        }

        try ensureInboxDirectory()
        let payload = InboxFilePayload(accountID: accountID, events: events)
        let plaintext = try JSONEncoder().encode(payload)
        let sealed = try AES.GCM.seal(plaintext, using: key, authenticating: Self.makeAAD(accountID: accountID))
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var fileBytes = Data(capacity: Self.fileMagic.count + combined.count)
        fileBytes.append(Self.fileMagic)
        fileBytes.append(combined)

        var options: Data.WritingOptions = [.atomic]
        #if os(iOS)
        options.insert(.completeFileProtection)
        #endif
        try fileBytes.write(to: fileURL, options: options)
        try? FileManager.default.setAttributes(
            [.posixPermissions: NSNumber(value: 0o600)],
            ofItemAtPath: fileURL.path
        )
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? fileURL.setResourceValues(values)
    }

    private func ensureInboxDirectory() throws {
        try FileManager.default.createDirectory(
            at: directoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
    }

    private func withAccountLock<T>(accountID: String, _ body: () throws -> T) throws -> T {
        try ensureInboxDirectory()
        let lockURL = directoryURL.appendingPathComponent(
            "\(CredentialRecordIdentifier.accountTag(for: accountID)).lock",
            isDirectory: false
        )
        let coordinator = NSFileCoordinator(filePresenter: nil)
        var coordError: NSError?
        var bodyResult: Result<T, Error>?
        coordinator.coordinate(writingItemAt: lockURL, options: [], error: &coordError) { _ in
            bodyResult = Result { try body() }
        }
        if coordError != nil {
            throw SecurityBridgeError.storageUnavailable
        }
        guard let bodyResult else {
            throw SecurityBridgeError.storageUnavailable
        }
        return try bodyResult.get()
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
