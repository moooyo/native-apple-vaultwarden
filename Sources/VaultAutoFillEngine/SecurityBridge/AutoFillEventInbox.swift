import CryptoKit
import Darwin
import Foundation
import VaultPrimitives

// MARK: - Domain Event Payloads

/// Monotonic WebAuthn `signCount` update staged by the read-only AutoFill extension so
/// consecutive assertions never reuse an old counter before the host app drains into SQLCipher.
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

    public var credentialIDBase64URL: String {
        Base64URL.encode(credentialID)
    }

    public var isValid: Bool {
        AutoFillEventInbox.isValidID(id)
            && !accountID.isEmpty
            && !cipherID.isEmpty
            && !credentialID.isEmpty
            && signCount > 0
    }
}

/// Plaintext FIDO2/WebAuthn passkey registration staged by the AutoFill extension for
/// asynchronous durable import by the main app (and immediate merging by `VaultReader`).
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

    public var credentialIDBase64URL: String {
        Base64URL.encode(credentialID)
    }

    public var userHandleBase64URL: String {
        Base64URL.encode(userHandle)
    }

    public var pkcs8PrivateKeyDER: Data? {
        Base64URL.decode(pkcs8PrivateKeyBase64URL)
    }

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

/// Password credential save payload staged by the iOS AutoFill extension
/// (`SupportsSavePasswordCredentials` / `ASSavePasswordRequest`).
public struct StagedPasswordSave: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable, Equatable {
        /// Created without UI on `.generatedPasswordFilled` before form submission.
        case draft
        /// Confirmed by the user on `.userInitiated` or `.formDidDisappear`.
        case confirmed
    }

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

/// Relying-party credential update event delivered via `ASCredentialProviderViewController`
/// (`SupportsCredentialUpdate` / `ASCredentialUpdater`).
public enum AutoFillCredentialUpdateEvent: Codable, Sendable, Equatable {
    case passkeyUserNameUpdated(
        rpID: String,
        userHandle: Data,
        newName: String,
        reportedAt: Date
    )
    case unknownPasskey(
        rpID: String,
        credentialID: Data,
        reportedAt: Date
    )
    case allAcceptedPasskeys(
        rpID: String,
        userHandle: Data,
        acceptedCredentialIDs: [Data],
        reportedAt: Date
    )
    case unusedPassword(
        domain: String,
        userName: String,
        reportedAt: Date
    )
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
        guard AutoFillEventInbox.isValidID(id), !accountID.isEmpty else {
            return false
        }
        switch event {
        case .passkeyUserNameUpdated(let rpID, let userHandle, let newName, _):
            return !rpID.isEmpty && !userHandle.isEmpty
                && !newName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .unknownPasskey(let rpID, let credentialID, _):
            return !rpID.isEmpty && !credentialID.isEmpty
        case .allAcceptedPasskeys(let rpID, let userHandle, _, _):
            return !rpID.isEmpty && !userHandle.isEmpty
        case .unusedPassword(let domain, let userName, _):
            return !domain.isEmpty
                && !userName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        }
    }
}

// MARK: - Unified Inbox Event & Snapshot

/// Unified typed event written by the AutoFill extension to `AutoFillEventInbox` and
/// drained idempotently by the host Core process.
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

    public var kindTag: String {
        switch self {
        case .passkeyRegistered: "passkey-registered"
        case .passkeySignCount: "passkey-sign-count"
        case .passwordSaved: "password-saved"
        case .credentialUpdated: "credential-updated"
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

/// Decrypted snapshot of all pending events in `AutoFillEventInbox` for a single account.
public struct AutoFillInboxSnapshot: Sendable, Equatable {
    public let passkeyRegistrations: [StagedPasskeyRegistration]
    /// Coalesced monotonic `signCount` updates (one entry per `(cipherID, credentialID)` carrying the max count).
    public let passkeySignCountUpdates: [StagedPasskeySignCount]
    /// Fast lookup map keyed by `signCountKey(cipherID:credentialID:)`.
    public let passkeySignCounts: [String: UInt32]
    /// Event IDs corresponding to each `signCountKey` so draining acknowledges all coalesced files.
    public let signCountEventIDsByKey: [String: [String]]
    public let confirmedPasswordSaves: [StagedPasswordSave]
    public let draftPasswordSaves: [StagedPasswordSave]
    public let supersededDraftEventIDs: [String]
    public let credentialUpdates: [StagedCredentialUpdate]
    public let quarantinedCount: Int
    public let unreadableCount: Int

    public init(
        passkeyRegistrations: [StagedPasskeyRegistration] = [],
        passkeySignCountUpdates: [StagedPasskeySignCount] = [],
        passkeySignCounts: [String: UInt32] = [:],
        signCountEventIDsByKey: [String: [String]] = [:],
        confirmedPasswordSaves: [StagedPasswordSave] = [],
        draftPasswordSaves: [StagedPasswordSave] = [],
        supersededDraftEventIDs: [String] = [],
        credentialUpdates: [StagedCredentialUpdate] = [],
        quarantinedCount: Int = 0,
        unreadableCount: Int = 0
    ) {
        self.passkeyRegistrations = passkeyRegistrations
        self.passkeySignCountUpdates = passkeySignCountUpdates
        self.passkeySignCounts = passkeySignCounts
        self.signCountEventIDsByKey = signCountEventIDsByKey
        self.confirmedPasswordSaves = confirmedPasswordSaves
        self.draftPasswordSaves = draftPasswordSaves
        self.supersededDraftEventIDs = supersededDraftEventIDs
        self.credentialUpdates = credentialUpdates
        self.quarantinedCount = quarantinedCount
        self.unreadableCount = unreadableCount
    }

    public static func signCountKey(cipherID: String, credentialID: Data) -> String {
        "\(cipherID):\(Base64URL.encode(credentialID))"
    }
}

// MARK: - Unified Lock-Free ECIES Event Inbox

/// Single lock-free, ECIES-encrypted append-only event inbox unifying all AutoFill -> Core
/// write-back channels (passkey registration, monotonic `signCount`, password save drafts/saves,
/// and relying-party credential update reports).
///
/// Security & reliability invariants:
/// - **Single directory**: `<directoryURL>/<accountTag>/<eventID>.ovevt` with `.quarantine/`.
/// - **Zero `flock` / zero `0xdead10cc`**: atomic `O_CREAT | O_EXCL | O_NOFOLLOW` + `fsync` + `rename`.
/// - **Unified ECIES protocol**: every event (background non-UI and interactive unlocked) is sealed
///   with `AutoFillWriteOnlyBox` (P-256 ECDH + HKDF-SHA256 + AES-256-GCM) with AAD binding
///   `(version, accountTag, eventKind, eventID, keyID)`.
/// - **Self-healing quarantine**: oversized, malformed, tampered, or mismatched files are moved
///   to `.quarantine` so a single corrupt entry never blocks draining valid events.
public actor AutoFillEventInbox {
    private struct WireFile: Codable, Sendable {
        static let currentVersion = 1

        let version: Int
        let eventID: String
        let accountTag: String
        let kind: String
        let sealedEnvelope: Data
    }

    private struct PlaintextEnvelope: Codable, Sendable {
        static let currentVersion = 1

        let version: Int
        let event: AutoFillInboxEvent
    }

    public static let fileExtension = "ovevt"
    private static let maximumPlaintextBytes = 28_672
    private static let maximumWireBytes = 49_152
    private static let maximumQuarantineFiles = 64
    private static let quarantineDirectoryName = ".quarantine"

    public let directoryURL: URL
    private let writeOnlyBox: AutoFillWriteOnlyBox
    private let maximumPendingEntries: Int

    public init(
        directoryURL: URL,
        keychain: KeychainBridge,
        writeOnlyBox: AutoFillWriteOnlyBox? = nil,
        maximumPendingEntries: Int = 512
    ) {
        self.directoryURL = directoryURL
        self.writeOnlyBox = writeOnlyBox ?? AutoFillWriteOnlyBox(keychain: keychain)
        self.maximumPendingEntries = max(1, maximumPendingEntries)
    }

    // MARK: - Validation & Naming Helpers

    public static func isValidID(_ id: String) -> Bool {
        guard !id.isEmpty, id.count <= 64 else { return false }
        guard !id.contains("/"), !id.contains("\\"), !id.contains("..") else { return false }
        return id.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) // 0-9
                || (byte >= 0x41 && byte <= 0x5A) // A-Z
                || (byte >= 0x61 && byte <= 0x7A) // a-z
                || byte == 0x2D // '-'
                || byte == 0x5F // '_'
        }
    }

    public static func accountTag(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("OpenVault.AutoFillInbox.AccountTag.v1:\(accountID)".utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    /// Deterministic coalesced file stem (`sc-<sha256Prefix16(cipherID + "|" + credentialID)>`)
    /// used for `.passkeySignCount` events so repeated WebAuthn assertions overwrite a single
    /// bounded file per credential instead of accumulating toward the 512-file inbox cap.
    public static func signCountFileStem(cipherID: String, credentialID: Data) -> String {
        var input = Data()
        input.reserveCapacity(cipherID.utf8.count + 1 + credentialID.count)
        input.append(contentsOf: cipherID.utf8)
        input.append(0x7C) // '|'
        input.append(credentialID)
        let digest = SHA256.hash(data: input)
        let hex = digest.prefix(16).map { String(format: "%02x", $0) }.joined()
        return "sc-\(hex)"
    }

    // MARK: - Append (Write-Only Public Key or Interactive Unlocked)

    /// Appends `event` to `<directoryURL>/<accountTag>/<storageID>.ovevt` sealed under the
    /// account's `AutoFillWriteOnlyBox` P-256 public key. `.passkeySignCount` events use a
    /// deterministic `sc-<sha256Prefix16>.ovevt` filename so consecutive assertions atomically
    /// replace any prior counter file for the same `(cipherID, credentialID)`.
    ///
    /// - Parameters:
    ///   - event: Typed AutoFill event to stage durably.
    ///   - keyring: Optional unlocked `VaultKeyring`. When supplied, ensures the account's
    ///     write-only keypair is provisioned before sealing. Omit for non-UI background callbacks.
    ///   - lease: Optional `LockFreeAutoFillLease` to enforce cross-process authorization before write.
    ///   - expectedSessionID: Optional ABA session ID paired with `lease`.
    public func append(
        _ event: AutoFillInboxEvent,
        keyring: VaultKeyring? = nil,
        lease: LockFreeAutoFillLease? = nil,
        expectedSessionID: UUID? = nil
    ) async throws {
        guard event.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        if let lease {
            let validation = try await lease.validate(
                expectedAccountID: event.accountID,
                expectedSessionID: expectedSessionID
            )
            guard case .valid = validation else {
                throw SecurityBridgeError.authenticationFailed
            }
        }

        if let keyring {
            _ = try await writeOnlyBox.ensureKeyPair(accountID: event.accountID, keyring: keyring)
        }

        let storageID: String
        if case .passkeySignCount(let sc) = event {
            storageID = Self.signCountFileStem(cipherID: sc.cipherID, credentialID: sc.credentialID)
        } else {
            storageID = event.id
        }

        let tag = Self.accountTag(for: event.accountID)
        let accountDir = try prepareAccountDirectory(accountTag: tag)
        let targetURL = accountDir.appendingPathComponent("\(storageID).\(Self.fileExtension)", isDirectory: false)

        // When overwriting an existing deterministic signCount file with an unlocked keyring,
        // preserve monotonicity so an out-of-order lower counter never regresses a higher one.
        if case .passkeySignCount(let incoming) = event,
           let keyring,
           await keyring.isUnlocked(accountID: event.accountID),
           let existingCount = await existingSignCount(
               at: targetURL,
               expectedID: storageID,
               expectedTag: tag,
               accountID: event.accountID,
               keyring: keyring
           ),
           existingCount >= incoming.signCount {
            return
        }

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var plaintext = try encoder.encode(
            PlaintextEnvelope(version: PlaintextEnvelope.currentVersion, event: event)
        )
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        guard plaintext.count <= Self.maximumPlaintextBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let purpose = "inbox:\(event.kindTag)"
        let sealedEnvelope = try await writeOnlyBox.seal(
            plaintext,
            accountID: event.accountID,
            purpose: purpose,
            entryID: storageID
        )

        let wire = WireFile(
            version: WireFile.currentVersion,
            eventID: storageID,
            accountTag: tag,
            kind: event.kindTag,
            sealedEnvelope: sealedEnvelope
        )
        let wireBytes = try encoder.encode(wire)
        guard wireBytes.count <= Self.maximumWireBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        if !FileManager.default.fileExists(atPath: targetURL.path) {
            let existing = (try? FileManager.default.contentsOfDirectory(
                at: accountDir,
                includingPropertiesForKeys: nil,
                options: [.skipsSubdirectoryDescendants]
            )) ?? []
            let activeCount = existing.filter {
                !$0.lastPathComponent.hasPrefix(".") && $0.pathExtension == Self.fileExtension
            }.count
            guard activeCount < maximumPendingEntries else {
                throw SecurityBridgeError.storageUnavailable
            }
        }
        try writeAtomically(wireBytes, to: targetURL, in: accountDir)
    }

    // MARK: - Read & Merge Snapshot

    /// Decrypts and categorizes all pending events for `accountID`, automatically coalescing
    /// monotonic `signCount` entries and marking drafts superseded by confirmed saves of the
    /// same `sessionID`.
    public func pendingSnapshot(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> AutoFillInboxSnapshot {
        guard !accountID.isEmpty else {
            return AutoFillInboxSnapshot()
        }
        guard await keyring.isUnlocked(accountID: accountID) else {
            throw VaultKeyringError.locked
        }

        let tag = Self.accountTag(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tag, isDirectory: true)
        guard FileManager.default.fileExists(atPath: accountDir.path),
              !Self.isSymlink(accountDir) else {
            return AutoFillInboxSnapshot()
        }

        let fileURLs: [URL]
        do {
            fileURLs = try FileManager.default.contentsOfDirectory(
                at: accountDir,
                includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey],
                options: [.skipsSubdirectoryDescendants]
            )
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }

        var passkeys: [StagedPasskeyRegistration] = []
        var signCountByKey: [String: StagedPasskeySignCount] = [:]
        var signCountEventIDsByKey: [String: [String]] = [:]
        var rawPasswordSaves: [StagedPasswordSave] = []
        var credentialUpdates: [StagedCredentialUpdate] = []
        var quarantinedCount = 0
        var unreadableCount = 0

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        for url in fileURLs.sorted(by: { $0.lastPathComponent < $1.lastPathComponent }) {
            let fileName = url.lastPathComponent
            if fileName.hasPrefix(".") || url.pathExtension != Self.fileExtension {
                continue
            }
            let expectedID = url.deletingPathExtension().lastPathComponent
            guard Self.isValidID(expectedID), !Self.isSymlink(url) else {
                quarantineFile(url, accountDirectory: accountDir)
                quarantinedCount += 1
                continue
            }

            let rawBytes: Data
            do {
                rawBytes = try Self.readRegularFileNoFollow(at: url, maxBytes: Self.maximumWireBytes)
            } catch SecurityBridgeError.invalidHandoffEnvelope {
                quarantineFile(url, accountDirectory: accountDir)
                quarantinedCount += 1
                continue
            } catch {
                unreadableCount += 1
                continue
            }

            guard let wire = try? decoder.decode(WireFile.self, from: rawBytes),
                  wire.version == WireFile.currentVersion,
                  wire.eventID == expectedID,
                  wire.accountTag == tag else {
                quarantineFile(url, accountDirectory: accountDir)
                quarantinedCount += 1
                continue
            }

            var plaintext: Data
            do {
                plaintext = try await writeOnlyBox.open(
                    wire.sealedEnvelope,
                    accountID: accountID,
                    purpose: "inbox:\(wire.kind)",
                    entryID: wire.eventID,
                    keyring: keyring
                )
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch let bridgeError as SecurityBridgeError {
                switch bridgeError {
                case .invalidHandoffEnvelope, .invalidUserKey:
                    quarantineFile(url, accountDirectory: accountDir)
                    quarantinedCount += 1
                default:
                    // Preserve staged events across transient Keychain/storage outages.
                    unreadableCount += 1
                }
                continue
            } catch {
                quarantineFile(url, accountDirectory: accountDir)
                quarantinedCount += 1
                continue
            }
            defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

            guard let envelope = try? decoder.decode(PlaintextEnvelope.self, from: plaintext),
                  envelope.version == PlaintextEnvelope.currentVersion,
                  envelope.event.accountID == accountID,
                  envelope.event.kindTag == wire.kind,
                  envelope.event.isValid else {
                quarantineFile(url, accountDirectory: accountDir)
                quarantinedCount += 1
                continue
            }

            let idMatches: Bool
            if case .passkeySignCount(let sc) = envelope.event {
                idMatches = (sc.id == expectedID)
                    || (Self.signCountFileStem(cipherID: sc.cipherID, credentialID: sc.credentialID) == expectedID)
            } else {
                idMatches = (envelope.event.id == expectedID)
            }
            guard idMatches else {
                quarantineFile(url, accountDirectory: accountDir)
                quarantinedCount += 1
                continue
            }

            switch envelope.event {
            case .passkeyRegistered(let reg):
                passkeys.append(reg)
            case .passkeySignCount(let sc):
                let key = AutoFillInboxSnapshot.signCountKey(
                    cipherID: sc.cipherID,
                    credentialID: sc.credentialID
                )
                signCountEventIDsByKey[key, default: []].append(expectedID)
                if let existing = signCountByKey[key] {
                    if sc.signCount > existing.signCount {
                        signCountByKey[key] = sc
                    }
                } else {
                    signCountByKey[key] = sc
                }
            case .passwordSaved(let save):
                rawPasswordSaves.append(save)
            case .credentialUpdated(let update):
                credentialUpdates.append(update)
            }
        }

        passkeys.sort { $0.creationDate < $1.creationDate }
        credentialUpdates.sort { $0.createdAt < $1.createdAt }

        let confirmed = rawPasswordSaves
            .filter { $0.state == .confirmed }
            .sorted { $0.updatedAt < $1.updatedAt }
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

        // Opportunistically clean up drafts superseded by a confirmed save in the same session.
        for obsoleteID in supersededDraftIDs {
            try? acknowledge(id: obsoleteID, accountID: accountID)
        }

        let signCountUpdates = signCountByKey.values.sorted { $0.updatedAt < $1.updatedAt }
        let signCounts = signCountByKey.mapValues(\.signCount)

        return AutoFillInboxSnapshot(
            passkeyRegistrations: passkeys,
            passkeySignCountUpdates: signCountUpdates,
            passkeySignCounts: signCounts,
            signCountEventIDsByKey: signCountEventIDsByKey,
            confirmedPasswordSaves: confirmed,
            draftPasswordSaves: drafts,
            supersededDraftEventIDs: supersededDraftIDs,
            credentialUpdates: credentialUpdates,
            quarantinedCount: quarantinedCount,
            unreadableCount: unreadableCount
        )
    }

    /// Convenience lookup returning the maximum pending `signCount` staged for
    /// `(accountID, cipherID, credentialID)`, or `nil` when none is queued.
    public func pendingSignCount(
        accountID: String,
        cipherID: String,
        credentialID: Data,
        keyring: VaultKeyring
    ) async -> UInt32? {
        guard let snapshot = try? await pendingSnapshot(accountID: accountID, keyring: keyring) else {
            return nil
        }
        let key = AutoFillInboxSnapshot.signCountKey(cipherID: cipherID, credentialID: credentialID)
        return snapshot.passkeySignCounts[key]
    }

    // MARK: - Acknowledge & Account Cleanup

    /// Idempotently removes a single drained event file for `accountID`.
    public func acknowledge(id: String, accountID: String) throws {
        guard Self.isValidID(id), !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let tag = Self.accountTag(for: accountID)
        let url = directoryURL
            .appendingPathComponent(tag, isDirectory: true)
            .appendingPathComponent("\(id).\(Self.fileExtension)", isDirectory: false)
        if Darwin.unlink(url.path) != 0 && errno != ENOENT {
            throw SecurityBridgeError.storageUnavailable
        }
    }

    /// Idempotently removes multiple drained event files for `accountID`.
    public func acknowledge(ids: [String], accountID: String) {
        for id in ids {
            try? acknowledge(id: id, accountID: accountID)
        }
    }

    /// Deletes all pending and quarantined inbox entries for `accountID` (called on sign-out).
    public func clearAccount(accountID: String) {
        guard !accountID.isEmpty else { return }
        let tag = Self.accountTag(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tag, isDirectory: true)
        guard !Self.isSymlink(accountDir) else { return }
        try? FileManager.default.removeItem(at: accountDir)
    }

    // MARK: - Private Filesystem Helpers

    private func existingSignCount(
        at url: URL,
        expectedID: String,
        expectedTag: String,
        accountID: String,
        keyring: VaultKeyring
    ) async -> UInt32? {
        guard let rawBytes = try? Self.readRegularFileNoFollow(
            at: url,
            maxBytes: Self.maximumWireBytes
        ) else {
            return nil
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let wire = try? decoder.decode(WireFile.self, from: rawBytes),
              wire.version == WireFile.currentVersion,
              wire.eventID == expectedID,
              wire.accountTag == expectedTag,
              wire.kind == "passkey-sign-count" else {
            return nil
        }
        guard var plaintext = try? await writeOnlyBox.open(
            wire.sealedEnvelope,
            accountID: accountID,
            purpose: "inbox:\(wire.kind)",
            entryID: wire.eventID,
            keyring: keyring
        ) else {
            return nil
        }
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }
        guard let envelope = try? decoder.decode(PlaintextEnvelope.self, from: plaintext),
              envelope.version == PlaintextEnvelope.currentVersion,
              case .passkeySignCount(let existing) = envelope.event,
              existing.accountID == accountID else {
            return nil
        }
        return existing.signCount
    }

    private static func readRegularFileNoFollow(at url: URL, maxBytes: Int) throws -> Data {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0,
              st.st_size <= Int64(maxBytes) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let expectedSize = Int(st.st_size)
        var buffer = Data(capacity: expectedSize)
        var chunk = [UInt8](repeating: 0, count: min(65_536, max(1024, expectedSize)))
        while true {
            let count = chunk.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                throw SecurityBridgeError.storageUnavailable
            }
            if count == 0 {
                break
            }
            if buffer.count + count > maxBytes {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            buffer.append(contentsOf: chunk.prefix(count))
        }
        guard !buffer.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return buffer
    }

    private static func applyBackupExclusionAndProtection(to url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
        #if os(iOS)
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: url.path
        )
        #endif
    }

    private func prepareAccountDirectory(accountTag: String) throws -> URL {
        let fm = FileManager.default
        if fm.fileExists(atPath: directoryURL.path), Self.isSymlink(directoryURL) {
            throw SecurityBridgeError.storageUnavailable
        }
        try fm.createDirectory(
            at: directoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        Self.applyBackupExclusionAndProtection(to: directoryURL)
        let accountDir = directoryURL.appendingPathComponent(accountTag, isDirectory: true)
        if fm.fileExists(atPath: accountDir.path), Self.isSymlink(accountDir) {
            throw SecurityBridgeError.storageUnavailable
        }
        try fm.createDirectory(
            at: accountDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        Self.applyBackupExclusionAndProtection(to: accountDir)
        return accountDir
    }

    private func writeAtomically(_ bytes: Data, to targetURL: URL, in directory: URL) throws {
        if Self.isSymlink(targetURL) {
            throw SecurityBridgeError.storageUnavailable
        }
        let tempURL = directory.appendingPathComponent(
            ".\(targetURL.lastPathComponent).\(UUID().uuidString.lowercased()).tmp",
            isDirectory: false
        )
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }
        do {
            try bytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let count = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if count < 0 {
                        if errno == EINTR { continue }
                        throw SecurityBridgeError.storageUnavailable
                    }
                    if count == 0 {
                        throw SecurityBridgeError.storageUnavailable
                    }
                    written += count
                }
            }
            _ = Darwin.fsync(fd)
            _ = Darwin.close(fd)
        } catch {
            _ = Darwin.close(fd)
            _ = Darwin.unlink(tempURL.path)
            throw error
        }

        if Darwin.rename(tempURL.path, targetURL.path) != 0 {
            _ = Darwin.unlink(tempURL.path)
            throw SecurityBridgeError.storageUnavailable
        }
        Self.applyBackupExclusionAndProtection(to: targetURL)
    }

    private func quarantineFile(_ fileURL: URL, accountDirectory: URL) {
        let quarantineDir = accountDirectory.appendingPathComponent(
            Self.quarantineDirectoryName,
            isDirectory: true
        )
        guard !Self.isSymlink(quarantineDir) else {
            _ = Darwin.unlink(fileURL.path)
            return
        }
        try? FileManager.default.createDirectory(
            at: quarantineDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        let dest = quarantineDir.appendingPathComponent(
            "\(UUID().uuidString.lowercased())-\(fileURL.lastPathComponent)",
            isDirectory: false
        )
        if Darwin.rename(fileURL.path, dest.path) != 0 {
            _ = Darwin.unlink(fileURL.path)
        }
        // Bound quarantine directory size.
        if let items = try? FileManager.default.contentsOfDirectory(
            at: quarantineDir,
            includingPropertiesForKeys: [.contentModificationDateKey]
        ), items.count > Self.maximumQuarantineFiles {
            let sorted = items.sorted { lhs, rhs in
                let lDate = (try? lhs.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                let rDate = (try? rhs.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
                return lDate < rDate
            }
            for excess in sorted.prefix(items.count - Self.maximumQuarantineFiles) {
                _ = Darwin.unlink(excess.path)
            }
        }
    }

    private static func isSymlink(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }
}
