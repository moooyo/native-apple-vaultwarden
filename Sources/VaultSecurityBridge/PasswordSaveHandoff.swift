import CryptoKit
import Foundation
import VaultCrypto
import VaultKeyring
import VaultProtocol

/// Password credential save payload staged by the iOS AutoFill extension
/// (`SupportsSavePasswordCredentials` / `ASSavePasswordRequest`).
public struct StagedPasswordSave: Codable, Sendable, Equatable {
    public enum State: String, Codable, Sendable, Equatable {
        /// Created without UI on `.generatedPasswordFilled` before form submission.
        case draft
        /// Confirmed by the user on `.userInitiated` or `.formDidDisappear`.
        case confirmed
    }

    fileprivate static let currentVersion = 1
    fileprivate static let maximumBytes = 24_576

    private var version: Int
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
        self.version = Self.currentVersion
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
        PasskeyRegistrationHandoff.isValidID(id)
            && !accountID.isEmpty
            && !sessionID.isEmpty
            && !serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && !password.isEmpty
    }

    fileprivate func encoded() throws -> Data {
        guard isValid, version == Self.currentVersion else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let bytes = try encoder.encode(self)
        guard bytes.count <= Self.maximumBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return bytes
    }

    fileprivate static func decode(
        _ bytes: Data,
        expectedID: String,
        expectedAccountID: String
    ) throws -> Self {
        guard bytes.count <= maximumBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let value = try? decoder.decode(Self.self, from: bytes),
              value.version == currentVersion,
              value.id == expectedID,
              value.accountID == expectedAccountID,
              value.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return value
    }
}

/// Snapshot of decrypted pending password saves split into user-confirmed saves and unconfirmed drafts.
public struct PendingPasswordSaveSnapshot: Sendable, Equatable {
    public let confirmed: [StagedPasswordSave]
    public let drafts: [StagedPasswordSave]
    public let quarantinedCount: Int
    public let unreadableCount: Int

    public init(
        confirmed: [StagedPasswordSave] = [],
        drafts: [StagedPasswordSave] = [],
        quarantinedCount: Int = 0,
        unreadableCount: Int = 0
    ) {
        self.confirmed = confirmed
        self.drafts = drafts
        self.quarantinedCount = quarantinedCount
        self.unreadableCount = unreadableCount
    }
}

/// Durable, lock-free cross-process queue for passwords saved via iOS AutoFill
/// (`SupportsSavePasswordCredentials`).
///
/// Mirrors `PasskeyRegistrationHandoff`'s crash-safety guarantees:
/// - Zero `flock` / zero `0xdead10cc` risk.
/// - Non-UI `.generatedPasswordFilled` drafts seal strictly with `AutoFillWriteOnlyBox` public key.
/// - Interactive `.userInitiated` / `.formDidDisappear` saves seal with `VaultKeyring` and supersede
///   any earlier draft with the same form `sessionID`.
/// - Self-healing `.quarantine` + multi-account `accountTag` isolation.
public actor PasswordSaveHandoff {
    private struct Marker: Codable {
        let version: Int
        let id: String
        let accountTag: String
        let sessionTag: String
        let isConfirmed: Bool
        let createdAt: Date
    }

    public static let writeOnlyPurpose = "password-save"
    public static let defaultMaximumPendingEntries = 128

    private static let currentVersion = 1
    private static let maximumEnvelopeBytes = 2 * StagedPasswordSave.maximumBytes

    private let files: HandoffQueueFiles
    private let keychain: KeychainBridge
    private let writeOnlyBox: AutoFillWriteOnlyBox
    private let maximumPendingEntries: Int
    private let staleStagingGracePeriod: TimeInterval
    private let now: @Sendable () -> Date

    public init(
        directoryURL: URL,
        keychain: KeychainBridge,
        writeOnlyBox: AutoFillWriteOnlyBox? = nil,
        maximumPendingEntries: Int = PasswordSaveHandoff.defaultMaximumPendingEntries,
        staleStagingGracePeriod: TimeInterval = 30,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.files = HandoffQueueFiles(directoryURL: directoryURL)
        self.keychain = keychain
        self.writeOnlyBox = writeOnlyBox ?? AutoFillWriteOnlyBox(keychain: keychain)
        self.maximumPendingEntries = max(1, maximumPendingEntries)
        self.staleStagingGracePeriod = max(0, staleStagingGracePeriod)
        self.now = now
    }

    // MARK: - Staging

    /// Stages a non-UI `.draft` save (from `.generatedPasswordFilled`) using ONLY the account's
    /// write-only public key (zero biometrics, zero `VaultKeyring`). Coalesces prior drafts for
    /// the same `(accountID, sessionID)`.
    public func stageDraftWriteOnly(
        _ entry: StagedPasswordSave,
        lease: LockFreeAutoFillLease? = nil,
        expectedSessionID: UUID? = nil
    ) async throws {
        guard entry.isValid, entry.state == .draft, entry.targetCipherID == nil else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        try await validateLeaseIfNeeded(
            lease,
            accountID: entry.accountID,
            expectedSessionID: expectedSessionID
        )
        try enforceQueueCapacity()

        var plaintext = try entry.encoded()
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealedBytes = try await writeOnlyBox.seal(
            plaintext,
            accountID: entry.accountID,
            purpose: Self.writeOnlyPurpose,
            entryID: entry.id
        )

        try await commitEntry(
            entry: entry,
            secretBytes: sealedBytes,
            lease: lease,
            expectedSessionID: expectedSessionID
        )

        // Remove any earlier draft for the same form session now that the newer draft is committed.
        await removeSupersededDrafts(
            accountID: entry.accountID,
            sessionID: entry.sessionID,
            excludingID: entry.id
        )
    }

    /// Stages a user-confirmed password save (from `.userInitiated` or `.formDidDisappear`),
    /// encrypted under the account's unlocked `VaultKeyring`, and removes any superseded `.draft`
    /// for the same form `sessionID`.
    public func stageConfirmed(
        _ entry: StagedPasswordSave,
        keyring: VaultKeyring,
        lease: LockFreeAutoFillLease? = nil,
        expectedSessionID: UUID? = nil
    ) async throws {
        guard entry.isValid, entry.state == .confirmed else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        try await validateLeaseIfNeeded(
            lease,
            accountID: entry.accountID,
            expectedSessionID: expectedSessionID
        )
        try enforceQueueCapacity()

        var plaintext = try entry.encoded()
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let envelope = try await keyring.sealPasskeyHandoff(
            plaintext,
            accountID: entry.accountID,
            purpose: .passwordSave
        )
        let wire = Data(envelope.stringValue.utf8)

        try await commitEntry(
            entry: entry,
            secretBytes: wire,
            lease: lease,
            expectedSessionID: expectedSessionID
        )

        await removeSupersededDrafts(
            accountID: entry.accountID,
            sessionID: entry.sessionID,
            excludingID: entry.id
        )
    }

    // MARK: - Reading & Acknowledgement

    /// Decrypts all pending confirmed and draft password saves belonging to `accountID`.
    public func pendingEntries(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> PendingPasswordSaveSnapshot {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let expectedTag = PasskeyRegistrationHandoff.accountTag(for: accountID)
        let allNames = try files.names()

        var confirmed: [StagedPasswordSave] = []
        var drafts: [StagedPasswordSave] = []
        var unreadableCount = 0

        for name in allNames {
            try Task.checkCancellation()

            if name.hasSuffix(".staging") {
                let id = String(name.dropLast(".staging".count))
                guard PasskeyRegistrationHandoff.isValidID(id) else { continue }
                await cleanupStagingIfStale(name: name, id: id)
                continue
            }

            if name.hasSuffix(".acked") {
                let id = String(name.dropLast(".acked".count))
                guard PasskeyRegistrationHandoff.isValidID(id) else { continue }
                if (try? await keychain.removeSecret(account: Self.secretAccount(for: id))) != nil {
                    try? files.remove(name)
                }
                continue
            }

            guard name.hasSuffix(".pending") else { continue }
            let id = String(name.dropLast(".pending".count))
            guard PasskeyRegistrationHandoff.isValidID(id) else { continue }

            let marker: Marker
            do {
                guard let parsed = try readMarker(name, expectedID: id) else { continue }
                marker = parsed
            } catch SecurityBridgeError.storageUnavailable {
                continue
            } catch {
                try? files.quarantine(name, to: "\(id).quarantine")
                continue
            }

            guard marker.accountTag == expectedTag else { continue }

            let secretData: Data?
            do {
                secretData = try await keychain.getSecret(account: Self.secretAccount(for: id))
            } catch {
                unreadableCount += 1
                continue
            }

            guard let secretData else {
                if (try? files.exists(name)) == true {
                    try? files.quarantine(name, to: "\(id).quarantine")
                }
                continue
            }

            let isWriteOnly = AutoFillWriteOnlyBox.looksLikeWriteOnlyEnvelope(secretData)
            var decrypted: Data
            if isWriteOnly {
                do {
                    decrypted = try await writeOnlyBox.open(
                        secretData,
                        accountID: accountID,
                        purpose: Self.writeOnlyPurpose,
                        entryID: id,
                        keyring: keyring
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch SecurityBridgeError.invalidHandoffEnvelope {
                    // Preserve Keychain ciphertext on automatic quarantine until explicit purgeQuarantine().
                    try? files.quarantine(name, to: "\(id).quarantine")
                    continue
                } catch {
                    // Transient Keychain error (e.g. device locked): keep staged password intact for retry.
                    unreadableCount += 1
                    continue
                }
            } else {
                guard let wire = String(data: secretData, encoding: .utf8),
                      let envelope = try? EncString(parsing: wire) else {
                    try? files.quarantine(name, to: "\(id).quarantine")
                    continue
                }
                do {
                    decrypted = try await keyring.openPasskeyHandoff(
                        envelope,
                        accountID: accountID,
                        purpose: .passwordSave
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    try? files.quarantine(name, to: "\(id).quarantine")
                    continue
                }
            }
            defer { decrypted.withUnsafeMutableBytes(SecureBytes.erase) }

            do {
                let decoded = try StagedPasswordSave.decode(
                    decrypted,
                    expectedID: id,
                    expectedAccountID: accountID
                )
                if isWriteOnly {
                    // Write-only public-key envelopes can never forge `.confirmed` or overwrite an existing cipher.
                    guard decoded.state == .draft, decoded.targetCipherID == nil else {
                        try? files.quarantine(name, to: "\(id).quarantine")
                        continue
                    }
                    drafts.append(decoded)
                } else {
                    guard decoded.state == .confirmed, marker.isConfirmed else {
                        try? files.quarantine(name, to: "\(id).quarantine")
                        continue
                    }
                    confirmed.append(decoded)
                }
            } catch {
                try? files.quarantine(name, to: "\(id).quarantine")
            }
        }

        let sortOrder: (StagedPasswordSave, StagedPasswordSave) -> Bool = { lhs, rhs in
            if lhs.updatedAt != rhs.updatedAt {
                return lhs.updatedAt < rhs.updatedAt
            }
            return lhs.id < rhs.id
        }
        confirmed.sort(by: sortOrder)
        drafts.sort(by: sortOrder)

        let quarantined = ((try? files.names()) ?? []).filter {
            $0.hasSuffix(".quarantine") || $0.contains(".quarantine.")
        }.count

        return PendingPasswordSaveSnapshot(
            confirmed: confirmed,
            drafts: drafts,
            quarantinedCount: quarantined,
            unreadableCount: unreadableCount
        )
    }

    /// Atomically transitions `.pending` -> `.acked` before deleting the Keychain ciphertext
    /// so concurrent readers never self-quarantine an in-progress acknowledgement.
    public func acknowledge(id: String) async throws {
        guard PasskeyRegistrationHandoff.isValidID(id) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let pending = "\(id).pending"
        let acked = "\(id).acked"
        if try files.exists(pending) {
            try files.promote(pending, to: acked)
        } else if try !files.exists(acked) {
            return
        }
        try await keychain.removeSecret(account: Self.secretAccount(for: id))
        try files.remove(acked)
    }

    /// Explicitly removes all `.quarantine` markers AND their preserved Keychain ciphertexts.
    @discardableResult
    public func purgeQuarantine() async throws -> Int {
        let quarantined = try files.names().filter {
            $0.hasSuffix(".quarantine") || $0.contains(".quarantine.")
        }
        for name in quarantined {
            if let dotRange = name.range(of: ".quarantine") {
                let id = String(name[..<dotRange.lowerBound])
                if PasskeyRegistrationHandoff.isValidID(id) {
                    try? await keychain.removeSecret(account: Self.secretAccount(for: id))
                }
            }
            try files.remove(name)
        }
        return quarantined.count
    }

    /// Removes all queued password saves belonging to `accountID` (called on sign-out).
    public func clearAccount(accountID: String) async {
        guard !accountID.isEmpty,
              let allNames = try? files.names() else { return }
        let expectedTag = PasskeyRegistrationHandoff.accountTag(for: accountID)
        for name in allNames where name.hasSuffix(".pending") || name.hasSuffix(".staging") {
            let suffix = name.hasSuffix(".pending") ? ".pending" : ".staging"
            let id = String(name.dropLast(suffix.count))
            guard PasskeyRegistrationHandoff.isValidID(id),
                  let marker = try? readMarker(name, expectedID: id),
                  marker.accountTag == expectedTag else {
                continue
            }
            try? await keychain.removeSecret(account: Self.secretAccount(for: id))
            try? files.remove(name)
        }
    }

    // MARK: - Private Helpers

    private func validateLeaseIfNeeded(
        _ lease: LockFreeAutoFillLease?,
        accountID: String,
        expectedSessionID: UUID?
    ) async throws {
        guard let lease else { return }
        let active = try await lease.activeLease(
            expectedAccountID: accountID,
            expectedSessionID: expectedSessionID
        )
        guard active != nil else {
            throw SecurityBridgeError.authenticationFailed
        }
    }

    private func enforceQueueCapacity() throws {
        let existingPending = ((try? files.names()) ?? []).filter { $0.hasSuffix(".pending") }
        guard existingPending.count < maximumPendingEntries else {
            throw SecurityBridgeError.storageUnavailable
        }
    }

    private func commitEntry(
        entry: StagedPasswordSave,
        secretBytes: Data,
        lease: LockFreeAutoFillLease?,
        expectedSessionID: UUID?
    ) async throws {
        guard !secretBytes.isEmpty, secretBytes.count <= Self.maximumEnvelopeBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let staging = "\(entry.id).staging"
        let pending = "\(entry.id).pending"
        let secretAccount = Self.secretAccount(for: entry.id)

        guard try !files.exists(pending), try !files.exists(staging) else {
            throw SecurityBridgeError.duplicate
        }

        let marker = Marker(
            version: Self.currentVersion,
            id: entry.id,
            accountTag: PasskeyRegistrationHandoff.accountTag(for: entry.accountID),
            sessionTag: Self.sessionTag(for: entry.sessionID),
            isConfirmed: entry.state == .confirmed,
            createdAt: now()
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let markerData = try encoder.encode(marker)

        try files.writeMarker(markerData, named: staging)

        do {
            try await keychain.addSecret(secretBytes, account: secretAccount, biometryGated: false)
        } catch SecurityBridgeError.duplicate {
            // Never delete the pre-existing valid Keychain entry on duplicate ID collision.
            try? files.remove(staging)
            throw SecurityBridgeError.duplicate
        } catch {
            if (try? await keychain.removeSecret(account: secretAccount)) != nil {
                try? files.remove(staging)
            }
            throw error
        }

        do {
            try await validateLeaseIfNeeded(
                lease,
                accountID: entry.accountID,
                expectedSessionID: expectedSessionID
            )
            try files.promote(staging, to: pending)
        } catch {
            if (try? await keychain.removeSecret(account: secretAccount)) != nil {
                try? files.remove(staging)
            }
            throw error
        }
    }

    private func removeSupersededDrafts(
        accountID: String,
        sessionID: String,
        excludingID: String
    ) async {
        guard let allNames = try? files.names() else { return }
        let expectedAccountTag = PasskeyRegistrationHandoff.accountTag(for: accountID)
        let expectedSessionTag = Self.sessionTag(for: sessionID)

        for name in allNames where name.hasSuffix(".pending") {
            let id = String(name.dropLast(".pending".count))
            guard id != excludingID,
                  PasskeyRegistrationHandoff.isValidID(id),
                  let marker = try? readMarker(name, expectedID: id),
                  !marker.isConfirmed,
                  marker.accountTag == expectedAccountTag,
                  marker.sessionTag == expectedSessionTag else {
                continue
            }
            try? await keychain.removeSecret(account: Self.secretAccount(for: id))
            try? files.remove(name)
        }
    }

    private func cleanupStagingIfStale(name: String, id: String) async {
        let referenceDate = (try? readMarker(name, expectedID: id))?.createdAt
            ?? (try? files.modificationDate(name))
        let age = referenceDate.map { now().timeIntervalSince($0) } ?? staleStagingGracePeriod
        guard age >= staleStagingGracePeriod else { return }
        if (try? await keychain.removeSecret(account: Self.secretAccount(for: id))) != nil {
            try? files.remove(name)
        }
    }

    private func readMarker(_ name: String, expectedID: String) throws -> Marker? {
        guard let data = try files.read(name) else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let marker = try? decoder.decode(Marker.self, from: data),
              marker.version == Self.currentVersion,
              marker.id == expectedID,
              !marker.accountTag.isEmpty,
              !marker.sessionTag.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return marker
    }

    private static func sessionTag(for sessionID: String) -> String {
        let digest = SHA256.hash(data: Data("openvault.password-save.session.v1:\(sessionID)".utf8))
        return digest.prefix(16).map { String(format: "%02x", $0) }.joined()
    }

    private static func secretAccount(for id: String) -> String {
        OpenVaultConstants.KeychainAccount.passwordSavePrefix + "v1." + id
    }
}
