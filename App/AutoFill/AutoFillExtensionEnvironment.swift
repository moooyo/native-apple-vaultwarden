import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Composes the least-privilege, zero-SQLite, zero-network AutoFill runtime inside the
/// credential provider extension process.
actor AutoFillExtensionEnvironment {
    private var reader: VaultReader?

    private nonisolated func sharedKeychain() -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(
                accessGroup: OpenVaultConstants.keychainAccessGroup,
                service: OpenVaultConstants.keychainService
            )
        )
    }

    private nonisolated func sharedGroupURL() throws -> URL {
        guard let groupURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: OpenVaultConstants.appGroupID
        ) else {
            throw VaultReaderError.storageError("Shared App Group container unavailable.")
        }
        return groupURL
    }

    func makeAccessState() -> AutoFillAccessStateStore {
        AutoFillAccessStateStore(keychain: sharedKeychain())
    }

    func makeConditionalTicketStore() -> ConditionalPasskeyUpgradeTicketStore {
        ConditionalPasskeyUpgradeTicketStore(keychain: sharedKeychain())
    }

    func makeEventInbox() -> AutoFillEventInbox {
        AutoFillEventInbox(keychain: sharedKeychain())
    }

    func makeReader() async throws -> VaultReader {
        if let reader { return reader }

        let groupURL = try sharedGroupURL()
        let keychain = sharedKeychain()
        let snapshotsDir = groupURL.appendingPathComponent("snapshots", isDirectory: true)
        let snapshotStore = AutoFillSnapshotStore(directoryURL: snapshotsDir)
        let accessState = AutoFillAccessStateStore(keychain: keychain)
        let inbox = AutoFillEventInbox(keychain: keychain)

        let created = VaultReader(
            snapshotStore: snapshotStore,
            keyring: VaultKeyring(maximumArgon2MemoryKiB: KDF.extensionSafeMaximumMemoryKiB),
            keychain: keychain,
            accessState: accessState,
            eventInbox: inbox
        )
        self.reader = created
        return created
    }

    func ensureUnlocked(
        reason: String,
        targetAccountID: String? = nil
    ) async throws -> VaultReader {
        let currentReader = try await makeReader()
        _ = try await currentReader.ensureUnlocked(
            reason: reason,
            targetAccountID: targetAccountID
        )
        guard self.reader === currentReader else {
            await currentReader.lock()
            throw CancellationError()
        }
        return currentReader
    }

    func handleMemoryWarning() async {
        if let reader {
            await reader.handleMemoryWarning()
        }
    }

    func lockAndReset() async {
        let existing = self.reader
        self.reader = nil
        if let existing {
            await existing.lock()
        }
    }
}
