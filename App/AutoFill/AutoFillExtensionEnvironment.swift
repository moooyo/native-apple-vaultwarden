import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultStorage

/// Composes the hybrid SQLite-backed AutoFill runtime inside the credential provider extension.
///
/// - Read path: 100% local SQLite `display_index` + O(1) single-row cipher reads.
/// - Write path: Atomic SQLite optimistic cipher + `outbox_mutations` commit with optional
///   bounded 2.5s direct Vaultwarden upload via short-lived scoped access grants.
/// - Explicit `closeConnection()` on `lockAndReset()` / memory warning to prevent iOS `0xdead10cc`.
actor AutoFillExtensionEnvironment {
    private var reader: VaultReader?
    private var sharedStore: VaultSQLiteStore?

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

    func makeSQLiteStore() throws -> VaultSQLiteStore {
        if let sharedStore { return sharedStore }
        let store = try VaultSQLiteStore(rootDirectory: try sharedGroupURL())
        self.sharedStore = store
        return store
    }

    func activeAccountID() async -> String? {
        guard let store = try? makeSQLiteStore() else { return nil }
        let id = (try? await store.activeAccountID()) ?? nil
        return id
    }

    func makeConditionalTicketStore() -> ConditionalPasskeyUpgradeTicketStore {
        ConditionalPasskeyUpgradeTicketStore(keychain: sharedKeychain())
    }

    func makeEventStore() throws -> AutoFillOutboxEventStore {
        AutoFillOutboxEventStore(keychain: sharedKeychain(), store: try makeSQLiteStore())
    }

    func makeReader() async throws -> VaultReader {
        if let reader { return reader }

        let store = try makeSQLiteStore()
        let keychain = sharedKeychain()
        let eventStore = AutoFillOutboxEventStore(keychain: keychain, store: store)
        let grantStore = AutoFillUploadGrantStore(keychain: keychain)
        let uploader = URLSessionAutoFillDirectUploader(grantStore: grantStore, timeoutSeconds: 2.5)

        let created = VaultReader(
            store: store,
            keyring: VaultKeyring(maximumArgon2MemoryKiB: KDF.extensionSafeMaximumMemoryKiB),
            keychain: keychain,
            eventStore: eventStore,
            directUploader: uploader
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
        if let sharedStore {
            await sharedStore.closeConnection()
        }
    }

    func lockAndReset() async {
        let existing = self.reader
        self.reader = nil
        if let existing {
            await existing.lock()
        }
        if let sharedStore {
            await sharedStore.closeConnection()
        }
    }
}
