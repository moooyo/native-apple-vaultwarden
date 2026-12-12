import Foundation
import VaultCrypto
import VaultKeyring
import VaultProtocol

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

/// Decrypted queued credential update entry ready for host-app drain.
public struct StagedCredentialUpdate: Codable, Sendable, Equatable {
    fileprivate static let currentVersion = 1
    fileprivate static let maximumBytes = 24_576

    private var version: Int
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
        self.version = Self.currentVersion
        self.id = id
        self.accountID = accountID
        self.event = event
        self.createdAt = createdAt
    }

    public var isValid: Bool {
        guard PasskeyRegistrationHandoff.isValidID(id), !accountID.isEmpty else {
            return false
        }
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

/// Snapshot of pending credential update events for an account plus quarantine metrics.
public struct PendingCredentialUpdateSnapshot: Sendable, Equatable {
    public let updates: [StagedCredentialUpdate]
    public let quarantinedCount: Int
    public let unreadableCount: Int

    public init(
        updates: [StagedCredentialUpdate] = [],
        quarantinedCount: Int = 0,
        unreadableCount: Int = 0
    ) {
        self.updates = updates
        self.quarantinedCount = quarantinedCount
        self.unreadableCount = unreadableCount
    }
}

/// Durable, lock-free, write-only encrypted queue for relying-party credential update reports
/// (`SupportsCredentialUpdate`).
///
/// The AutoFill extension enqueues reports in background callbacks using ONLY the account's
/// `AutoFillWriteOnlyBox` public key (zero biometrics, zero SQLCipher open, zero `flock`).
/// The main app drains and applies them once unlocked.
public actor AutoFillCredentialUpdateQueue {
    private struct Marker: Codable {
        let version: Int
        let id: String
        let accountTag: String
        let createdAt: Date
    }

    public static let purpose = "credential-update"
    public static let defaultMaximumPendingEntries = 128

    private static let currentVersion = 1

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
        maximumPendingEntries: Int = AutoFillCredentialUpdateQueue.defaultMaximumPendingEntries,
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

    /// Seals and durably enqueues a relying-party credential update event using ONLY the
    /// account's public key (safe to call from non-UI background extension callbacks).
    @discardableResult
    public func enqueue(
        _ event: AutoFillCredentialUpdateEvent,
        accountID: String
    ) async throws -> String {
        let staged = StagedCredentialUpdate(
            accountID: accountID,
            event: event,
            createdAt: now()
        )
        guard staged.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        // Cap pending queue size so a misbehaving website cannot exhaust App Group storage.
        let existingPending = ((try? files.names()) ?? []).filter { $0.hasSuffix(".pending") }
        guard existingPending.count < maximumPendingEntries else {
            throw SecurityBridgeError.storageUnavailable
        }

        var plaintext = try staged.encoded()
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealedEnvelope = try await writeOnlyBox.seal(
            plaintext,
            accountID: accountID,
            purpose: Self.purpose,
            entryID: staged.id
        )

        let staging = "\(staged.id).staging"
        let pending = "\(staged.id).pending"
        let secretAccount = Self.secretAccount(for: staged.id)

        let marker = Marker(
            version: Self.currentVersion,
            id: staged.id,
            accountTag: PasskeyRegistrationHandoff.accountTag(for: accountID),
            createdAt: now()
        )
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let markerData = try encoder.encode(marker)

        try files.writeMarker(markerData, named: staging)

        do {
            try await keychain.addSecret(sealedEnvelope, account: secretAccount, biometryGated: false)
        } catch SecurityBridgeError.duplicate {
            // Never delete a pre-existing Keychain entry on duplicate ID collision.
            try? files.remove(staging)
            throw SecurityBridgeError.duplicate
        } catch {
            if (try? await keychain.removeSecret(account: secretAccount)) != nil {
                try? files.remove(staging)
            }
            throw error
        }

        do {
            try files.promote(staging, to: pending)
        } catch {
            if (try? await keychain.removeSecret(account: secretAccount)) != nil {
                try? files.remove(staging)
            }
            throw error
        }

        return staged.id
    }

    /// Decrypts and returns all pending credential update events for `accountID` in chronological order.
    public func pendingEvents(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> PendingCredentialUpdateSnapshot {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let expectedTag = PasskeyRegistrationHandoff.accountTag(for: accountID)
        let allNames = try files.names()

        var updates: [StagedCredentialUpdate] = []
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

            var decrypted: Data
            do {
                decrypted = try await writeOnlyBox.open(
                    secretData,
                    accountID: accountID,
                    purpose: Self.purpose,
                    entryID: id,
                    keyring: keyring
                )
            } catch VaultKeyringError.locked {
                throw VaultKeyringError.locked
            } catch SecurityBridgeError.invalidHandoffEnvelope {
                try? files.quarantine(name, to: "\(id).quarantine")
                try? await keychain.removeSecret(account: Self.secretAccount(for: id))
                continue
            } catch {
                // Transient Keychain error: preserve pending report for the next drain pass.
                unreadableCount += 1
                continue
            }
            defer { decrypted.withUnsafeMutableBytes(SecureBytes.erase) }

            do {
                let decoded = try StagedCredentialUpdate.decode(
                    decrypted,
                    expectedID: id,
                    expectedAccountID: accountID
                )
                updates.append(decoded)
            } catch {
                try? files.quarantine(name, to: "\(id).quarantine")
                try? await keychain.removeSecret(account: Self.secretAccount(for: id))
            }
        }

        updates.sort { lhs, rhs in
            if lhs.createdAt != rhs.createdAt {
                return lhs.createdAt < rhs.createdAt
            }
            return lhs.id < rhs.id
        }

        let quarantined = ((try? files.names()) ?? []).filter {
            $0.hasSuffix(".quarantine") || $0.contains(".quarantine.")
        }.count

        return PendingCredentialUpdateSnapshot(
            updates: updates,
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

    /// Removes all queued entries belonging to `accountID` (called on sign-out).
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
              !marker.accountTag.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return marker
    }

    private static func secretAccount(for id: String) -> String {
        OpenVaultConstants.KeychainAccount.credentialUpdatePrefix + "v1." + id
    }
}
