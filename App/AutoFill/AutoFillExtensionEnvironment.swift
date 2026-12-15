import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Composes the least-privilege, zero-SQLCipher AutoFill runtime inside the credential provider
/// extension process. Reads immutable `.ovsnap` paged binary snapshots encrypted under a
/// `UserKey`-derived key, appends write-back events into `AutoFillEventInbox`, validates the
/// lock-free Keychain lease, and never imports SQLCipher, VaultStorage, networking, or sync.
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

    /// Lightweight shared lease validator (never opens SQLCipher or prompts biometrics).
    func makeLease() -> LockFreeAutoFillLease {
        LockFreeAutoFillLease(keychain: sharedKeychain())
    }

    /// Lightweight one-time conditional passkey upgrade ticket store (no SQLCipher).
    func makeConditionalTicketStore() -> ConditionalPasskeyUpgradeTicketStore {
        ConditionalPasskeyUpgradeTicketStore(keychain: sharedKeychain())
    }

    /// Unified lock-free ECIES append-only event inbox (no SQLCipher).
    func makeEventInbox() throws -> AutoFillEventInbox {
        let groupURL = try sharedGroupURL()
        let keychain = sharedKeychain()
        let inboxDir = groupURL.appendingPathComponent("inbox", isDirectory: true)
        return AutoFillEventInbox(directoryURL: inboxDir, keychain: keychain)
    }

    func makeReader() async throws -> VaultReader {
        if let reader { return reader }

        let groupURL = try sharedGroupURL()
        let keychain = sharedKeychain()
        let snapshotsDir = groupURL.appendingPathComponent("snapshots", isDirectory: true)
        let inboxDir = groupURL.appendingPathComponent("inbox", isDirectory: true)
        let lease = LockFreeAutoFillLease(keychain: keychain)
        let watermarkStore = SnapshotGenerationWatermarkStore(keychain: keychain)
        let snapshotStore = AutoFillSnapshotStore(
            directoryURL: snapshotsDir,
            watermarkStore: watermarkStore
        )
        let inbox = AutoFillEventInbox(directoryURL: inboxDir, keychain: keychain)

        let created = VaultReader(
            snapshotStore: snapshotStore,
            keyring: VaultKeyring(maximumArgon2MemoryKiB: KDF.extensionSafeMaximumMemoryKiB),
            keychain: keychain,
            lease: lease,
            eventInbox: inbox
        )
        self.reader = created
        return created
    }

    /// Single-flight biometric unlock: coalesces concurrent unlock callers targeting the same
    /// account onto one biometric prompt and cleanly supersedes an in-flight unlock if
    /// `targetAccountID` changes.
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
