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
        accountID: String, cipherID: String, credentialID: Data, signCount: UInt32,
        updatedAt: Date = Date()
    ) {
        self.id = id; self.accountID = accountID; self.cipherID = cipherID
        self.credentialID = credentialID; self.signCount = signCount; self.updatedAt = updatedAt
    }

    public var credentialIDBase64URL: String { Base64URL.encode(credentialID) }
    public var isValid: Bool {
        AutoFillEventInbox.isValidID(id) && !accountID.isEmpty && !cipherID.isEmpty && !credentialID.isEmpty && signCount > 0
    }
}

/// Plaintext FIDO2/WebAuthn passkey registration staged by the AutoFill extension for host import.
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
        accountID: String, cipherID: String? = nil, rpId: String, rpName: String? = nil,
        userName: String, userHandle: Data, userDisplayName: String? = nil,
        credentialID: Data, algorithm: Int = -7, pkcs8PrivateKeyBase64URL: String,
        creationDate: Date = Date()
    ) {
        self.id = id; self.accountID = accountID; self.cipherID = cipherID
        self.rpId = rpId; self.rpName = rpName; self.userName = userName
        self.userHandle = userHandle; self.userDisplayName = userDisplayName
        self.credentialID = credentialID; self.algorithm = algorithm
        self.pkcs8PrivateKeyBase64URL = pkcs8PrivateKeyBase64URL; self.creationDate = creationDate
    }

    public var credentialIDBase64URL: String { Base64URL.encode(credentialID) }
    public var userHandleBase64URL: String { Base64URL.encode(userHandle) }
    public var pkcs8PrivateKeyDER: Data? { Base64URL.decode(pkcs8PrivateKeyBase64URL) }
    public var isValid: Bool {
        AutoFillEventInbox.isValidID(id) && !accountID.isEmpty && !rpId.isEmpty && !userName.isEmpty
            && !userHandle.isEmpty && !credentialID.isEmpty && !pkcs8PrivateKeyBase64URL.isEmpty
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
        accountID: String, sessionID: String, state: State, targetCipherID: String? = nil,
        title: String, serviceIdentifier: String, username: String, password: String,
        createdAt: Date = Date(), updatedAt: Date = Date()
    ) {
        self.id = id; self.accountID = accountID; self.sessionID = sessionID
        self.state = state; self.targetCipherID = targetCipherID; self.title = title
        self.serviceIdentifier = serviceIdentifier; self.username = username
        self.password = password; self.createdAt = createdAt; self.updatedAt = updatedAt
    }

    public var isValid: Bool {
        AutoFillEventInbox.isValidID(id) && !accountID.isEmpty && !sessionID.isEmpty
            && !serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && !password.isEmpty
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
        accountID: String, event: AutoFillCredentialUpdateEvent, createdAt: Date = Date()
    ) {
        self.id = id; self.accountID = accountID; self.event = event; self.createdAt = createdAt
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
    public let passkeySignCountUpdates: [StagedPasskeySignCount]
    public let passkeySignCounts: [String: UInt32]
    public let signCountEventIDsByKey: [String: [String]]
    public let confirmedPasswordSaves: [StagedPasswordSave]
    public let draftPasswordSaves: [StagedPasswordSave]
    public let supersededDraftEventIDs: [String]
    public let credentialUpdates: [StagedCredentialUpdate]
    /// Number of corrupt/tampered/oversized `.ovevt` files discarded (unlinked) during `drainAndCompact`.
    public let quarantinedCount: Int
    public let unreadableCount: Int

    public init(
        passkeyRegistrations: [StagedPasskeyRegistration] = [], passkeySignCountUpdates: [StagedPasskeySignCount] = [],
        passkeySignCounts: [String: UInt32] = [:], signCountEventIDsByKey: [String: [String]] = [:],
        confirmedPasswordSaves: [StagedPasswordSave] = [], draftPasswordSaves: [StagedPasswordSave] = [],
        supersededDraftEventIDs: [String] = [], credentialUpdates: [StagedCredentialUpdate] = [],
        quarantinedCount: Int = 0, unreadableCount: Int = 0
    ) {
        self.passkeyRegistrations = passkeyRegistrations; self.passkeySignCountUpdates = passkeySignCountUpdates
        self.passkeySignCounts = passkeySignCounts; self.signCountEventIDsByKey = signCountEventIDsByKey
        self.confirmedPasswordSaves = confirmedPasswordSaves; self.draftPasswordSaves = draftPasswordSaves
        self.supersededDraftEventIDs = supersededDraftEventIDs; self.credentialUpdates = credentialUpdates
        self.quarantinedCount = quarantinedCount; self.unreadableCount = unreadableCount
    }

    public static func signCountKey(cipherID: String, credentialID: Data) -> String {
        "\(cipherID):\(Base64URL.encode(credentialID))"
    }
}

/// Non-sensitive filesystem-only counts of staged files in `AutoFillEventInbox` for one account.
public struct AutoFillInboxPendingCounts: Sendable, Equatable {
    public let pendingEventCount: Int
    public let quarantinedEventCount: Int
    public var hasPendingEvents: Bool { pendingEventCount > 0 }
    public var hasQuarantinedEvents: Bool { quarantinedEventCount > 0 }

    public init(pendingEventCount: Int = 0, quarantinedEventCount: Int = 0) {
        self.pendingEventCount = max(0, pendingEventCount)
        self.quarantinedEventCount = max(0, quarantinedEventCount)
    }
}

// MARK: - Unified Lock-Free ECIES Event Inbox

/// Lock-free, ECIES-encrypted append-only event inbox unifying all AutoFill -> Core write-back
/// channels (`<directoryURL>/<accountTag>/<eventID>.ovevt`).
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

    private enum PrivateKeyState { case unloaded, loaded(OpenedWriteOnlyPrivateKey), unavailable, invalid }

    public static let fileExtension = "ovevt"
    public static let defaultMaximumPendingFiles = 256
    public static let defaultStaleTempMaxAge: TimeInterval = 60

    private static let maximumPlaintextBytes = 28_672
    private static let maximumWireBytes = 49_152

    public nonisolated let directoryURL: URL
    public nonisolated let maximumPendingFiles: Int
    private let writeOnlyBox: AutoFillWriteOnlyBox

    public init(
        directoryURL: URL,
        keychain: KeychainBridge,
        writeOnlyBox: AutoFillWriteOnlyBox? = nil,
        maximumPendingFiles: Int = AutoFillEventInbox.defaultMaximumPendingFiles
    ) {
        self.directoryURL = directoryURL
        self.writeOnlyBox = writeOnlyBox ?? AutoFillWriteOnlyBox(keychain: keychain)
        self.maximumPendingFiles = max(1, maximumPendingFiles)
    }

    // MARK: - Validation & Naming Helpers

    public static func isValidID(_ id: String) -> Bool {
        guard !id.isEmpty, id.count <= 64,
              !id.contains("/"), !id.contains("\\"), !id.contains("..") else { return false }
        return id.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A)
                || (b >= 0x61 && b <= 0x7A) || b == 0x2D || b == 0x5F
        }
    }

    public static func accountTag(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("OpenVault.AutoFillInbox.AccountTag.v1:\(accountID)".utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    // MARK: - Append

    /// Appends `event` to `<directoryURL>/<accountTag>/<event.id>.ovevt` sealed strictly under
    /// the host-provisioned `AutoFillWriteOnlyBox` P-256 public key.
    public func append(
        _ event: AutoFillInboxEvent,
        lease: LockFreeAutoFillLease? = nil,
        expectedSessionID: UUID? = nil
    ) async throws {
        guard event.isValid else { throw SecurityBridgeError.invalidHandoffEnvelope }

        if let lease {
            let validation = try await lease.validate(expectedAccountID: event.accountID, expectedSessionID: expectedSessionID)
            guard case .valid = validation else { throw SecurityBridgeError.authenticationFailed }
        }

        let storageID = event.id
        let tag = Self.accountTag(for: event.accountID)
        let accountDir = try prepareAccountDirectory(accountTag: tag)
        let targetURL = accountDir.appendingPathComponent("\(storageID).\(Self.fileExtension)", isDirectory: false)

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        var plaintext = try encoder.encode(PlaintextEnvelope(version: PlaintextEnvelope.currentVersion, event: event))
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }
        guard plaintext.count <= Self.maximumPlaintextBytes else { throw SecurityBridgeError.invalidHandoffEnvelope }

        let sealedEnvelope = try await writeOnlyBox.seal(
            plaintext, accountID: event.accountID, purpose: "inbox:\(event.kindTag)", entryID: storageID
        )
        let wireBytes = try encoder.encode(WireFile(
            version: WireFile.currentVersion, eventID: storageID, accountTag: tag,
            kind: event.kindTag, sealedEnvelope: sealedEnvelope
        ))
        guard wireBytes.count <= Self.maximumWireBytes else { throw SecurityBridgeError.invalidHandoffEnvelope }

        guard try listActiveEventFiles(in: accountDir).count < maximumPendingFiles else {
            throw SecurityBridgeError.storageUnavailable
        }
        try DurableAtomicFileIO.writeAtomically(wireBytes, to: targetURL, in: accountDir, exclusive: true)
    }

    // MARK: - Inspect vs Drain

    /// Extension-safe, strictly zero-side-effect inspection of all pending events for `accountID`.
    public func inspectPendingSnapshot(accountID: String, keyring: VaultKeyring) async throws -> AutoFillInboxSnapshot {
        try await readPendingSnapshot(
            accountID: accountID, keyring: keyring, allowMutations: false,
            staleTempMaxAge: Self.defaultStaleTempMaxAge, now: Date()
        )
    }

    /// Host-only drain pass: sweeps stale `.tmp` files, unlinks corrupt/tampered `.ovevt` files,
    /// and removes draft password saves superseded by a confirmed save.
    public func drainAndCompact(
        accountID: String,
        keyring: VaultKeyring,
        staleTempMaxAge: TimeInterval = AutoFillEventInbox.defaultStaleTempMaxAge,
        now: Date = Date()
    ) async throws -> AutoFillInboxSnapshot {
        try await readPendingSnapshot(
            accountID: accountID, keyring: keyring, allowMutations: true,
            staleTempMaxAge: staleTempMaxAge, now: now
        )
    }

    public func pendingSignCount(
        accountID: String, cipherID: String, credentialID: Data, keyring: VaultKeyring
    ) async -> UInt32? {
        guard let snapshot = try? await inspectPendingSnapshot(accountID: accountID, keyring: keyring) else { return nil }
        return snapshot.passkeySignCounts[AutoFillInboxSnapshot.signCountKey(cipherID: cipherID, credentialID: credentialID)]
    }

    // MARK: - Non-Sensitive Pending File Counts (Lock-Safe)

    public func pendingEventFileCount(accountID: String) throws -> Int {
        try pendingFileCounts(accountID: accountID).pendingEventCount
    }

    public func pendingFileCounts(accountID: String) throws -> AutoFillInboxPendingCounts {
        guard !accountID.isEmpty else { return AutoFillInboxPendingCounts() }
        let fm = FileManager.default
        if DurableAtomicFileIO.isSymlink(directoryURL) { throw SecurityBridgeError.storageUnavailable }
        guard fm.fileExists(atPath: directoryURL.path) else { return AutoFillInboxPendingCounts() }

        let accountDir = directoryURL.appendingPathComponent(Self.accountTag(for: accountID), isDirectory: true)
        if DurableAtomicFileIO.isSymlink(accountDir) { throw SecurityBridgeError.storageUnavailable }
        guard fm.fileExists(atPath: accountDir.path) else { return AutoFillInboxPendingCounts() }

        return AutoFillInboxPendingCounts(pendingEventCount: try listActiveEventFiles(in: accountDir).count, quarantinedEventCount: 0)
    }

    // MARK: - Acknowledge & Account Cleanup

    public func acknowledge(id: String, accountID: String) throws {
        guard Self.isValidID(id), !accountID.isEmpty else { throw SecurityBridgeError.invalidHandoffEnvelope }
        let url = directoryURL
            .appendingPathComponent(Self.accountTag(for: accountID), isDirectory: true)
            .appendingPathComponent("\(id).\(Self.fileExtension)", isDirectory: false)
        if Darwin.unlink(url.path) != 0 && errno != ENOENT { throw SecurityBridgeError.storageUnavailable }
    }

    public func acknowledge(ids: [String], accountID: String) {
        for id in ids { try? acknowledge(id: id, accountID: accountID) }
    }

    public func clearAccount(accountID: String) {
        guard !accountID.isEmpty else { return }
        let accountDir = directoryURL.appendingPathComponent(Self.accountTag(for: accountID), isDirectory: true)
        guard !DurableAtomicFileIO.isSymlink(accountDir) else { return }
        try? FileManager.default.removeItem(at: accountDir)
    }

    // MARK: - Private Snapshot Engine & File Helpers

    private func readPendingSnapshot(
        accountID: String, keyring: VaultKeyring, allowMutations: Bool,
        staleTempMaxAge: TimeInterval, now: Date
    ) async throws -> AutoFillInboxSnapshot {
        guard !accountID.isEmpty else { return AutoFillInboxSnapshot() }
        guard await keyring.isUnlocked(accountID: accountID) else { throw VaultKeyringError.locked }

        let tag = Self.accountTag(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tag, isDirectory: true)
        guard FileManager.default.fileExists(atPath: accountDir.path),
              !DurableAtomicFileIO.isSymlink(accountDir) else { return AutoFillInboxSnapshot() }

        if allowMutations {
            DurableAtomicFileIO.sweepStaleTempFiles(in: accountDir, olderThan: staleTempMaxAge, now: now)
        }

        let eventURLs = try listActiveEventFiles(in: accountDir).sorted { $0.lastPathComponent < $1.lastPathComponent }
        guard !eventURLs.isEmpty else { return AutoFillInboxSnapshot() }

        var passkeys: [StagedPasskeyRegistration] = []
        var signCountUpdates: [StagedPasskeySignCount] = []
        var rawPasswordSaves: [StagedPasswordSave] = []
        var credentialUpdates: [StagedCredentialUpdate] = []
        var discardedCount = 0
        var unreadableCount = 0

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        func handleCorrupt(_ url: URL) {
            if allowMutations { _ = Darwin.unlink(url.path); discardedCount += 1 } else { unreadableCount += 1 }
        }

        // B9: Load and unwrap the account's write-only P-256 private key at most ONCE per pass.
        var keyState: PrivateKeyState = .unloaded
        for url in eventURLs {
            let expectedID = url.deletingPathExtension().lastPathComponent
            guard Self.isValidID(expectedID), !DurableAtomicFileIO.isSymlink(url) else {
                handleCorrupt(url); continue
            }

            let rawBytes: Data
            do {
                rawBytes = try Self.readRegularFileNoFollow(at: url, maxBytes: Self.maximumWireBytes)
            } catch SecurityBridgeError.invalidHandoffEnvelope {
                handleCorrupt(url); continue
            } catch {
                unreadableCount += 1; continue
            }

            guard let wire = try? decoder.decode(WireFile.self, from: rawBytes),
                  wire.version == WireFile.currentVersion, wire.eventID == expectedID, wire.accountTag == tag else {
                handleCorrupt(url); continue
            }

            if case .unloaded = keyState {
                keyState = try await loadPrivateKeyState(accountID: accountID, keyring: keyring)
            }
            let openedKey: OpenedWriteOnlyPrivateKey
            switch keyState {
            case .loaded(let key): openedKey = key
            case .unavailable, .unloaded: unreadableCount += 1; continue
            case .invalid: handleCorrupt(url); continue
            }

            var plaintext: Data
            do {
                plaintext = try writeOnlyBox.open(wire.sealedEnvelope, purpose: "inbox:\(wire.kind)", entryID: wire.eventID, using: openedKey)
            } catch {
                handleCorrupt(url); continue
            }
            defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

            guard let envelope = try? decoder.decode(PlaintextEnvelope.self, from: plaintext),
                  envelope.version == PlaintextEnvelope.currentVersion,
                  envelope.event.accountID == accountID, envelope.event.kindTag == wire.kind,
                  envelope.event.isValid, envelope.event.id == expectedID else {
                handleCorrupt(url); continue
            }

            switch envelope.event {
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
            if confirmedSessionIDs.contains(entry.sessionID) { supersededDraftIDs.append(entry.id) } else { drafts.append(entry) }
        }
        drafts.sort { $0.updatedAt < $1.updatedAt }
        if allowMutations {
            for obsoleteID in supersededDraftIDs { try? acknowledge(id: obsoleteID, accountID: accountID) }
        }

        return AutoFillInboxSnapshot(
            passkeyRegistrations: passkeys, passkeySignCountUpdates: signCountUpdates,
            passkeySignCounts: maxSignCounts, signCountEventIDsByKey: signCountEventIDsByKey,
            confirmedPasswordSaves: confirmed,
            draftPasswordSaves: drafts, supersededDraftEventIDs: supersededDraftIDs,
            credentialUpdates: credentialUpdates, quarantinedCount: discardedCount, unreadableCount: unreadableCount
        )
    }

    private func loadPrivateKeyState(accountID: String, keyring: VaultKeyring) async throws -> PrivateKeyState {
        do {
            guard let opened = try await writeOnlyBox.loadOpenedPrivateKey(accountID: accountID, keyring: keyring) else {
                return .unavailable
            }
            return .loaded(opened)
        } catch VaultKeyringError.locked {
            throw VaultKeyringError.locked
        } catch let bridgeError as SecurityBridgeError {
            switch bridgeError {
            case .invalidHandoffEnvelope, .invalidUserKey: return .invalid
            default: return .unavailable
            }
        } catch {
            return .unavailable
        }
    }

    private func listActiveEventFiles(in accountDir: URL) throws -> [URL] {
        let existing: [URL]
        do {
            existing = try FileManager.default.contentsOfDirectory(
                at: accountDir, includingPropertiesForKeys: nil, options: [.skipsSubdirectoryDescendants]
            )
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }
        return existing.filter { !$0.lastPathComponent.hasPrefix(".") && $0.pathExtension == Self.fileExtension }
    }

    private static func readRegularFileNoFollow(at url: URL, maxBytes: Int) throws -> Data {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { throw SecurityBridgeError.storageUnavailable }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0, st.st_size <= Int64(maxBytes) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let expectedSize = Int(st.st_size)
        var buffer = Data(capacity: expectedSize)
        var chunk = [UInt8](repeating: 0, count: min(65_536, max(1024, expectedSize)))
        while true {
            let count = chunk.withUnsafeMutableBytes { Darwin.read(fd, $0.baseAddress, $0.count) }
            if count < 0 {
                if errno == EINTR { continue }
                throw SecurityBridgeError.storageUnavailable
            }
            if count == 0 { break }
            if buffer.count + count > maxBytes { throw SecurityBridgeError.invalidHandoffEnvelope }
            buffer.append(contentsOf: chunk.prefix(count))
        }
        guard !buffer.isEmpty else { throw SecurityBridgeError.invalidHandoffEnvelope }
        return buffer
    }

    private static func ensurePrivateDirectory(_ url: URL) throws {
        if DurableAtomicFileIO.isSymlink(url) { throw SecurityBridgeError.storageUnavailable }
        try FileManager.default.createDirectory(
            at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
        #if os(iOS)
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
        #endif
    }

    func prepareAccountDirectory(accountTag: String) throws -> URL {
        try Self.ensurePrivateDirectory(directoryURL)
        let accountDir = directoryURL.appendingPathComponent(accountTag, isDirectory: true)
        try Self.ensurePrivateDirectory(accountDir)
        return accountDir
    }
}
