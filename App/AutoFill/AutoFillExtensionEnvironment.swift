import Foundation
import VaultCrypto
import VaultFido2
import VaultKeyring
import VaultProtocol
import VaultReader
import VaultSecurityBridge
import VaultStorage

/// Composes the least-privilege, read-only AutoFill runtime inside the credential provider
/// extension process. Opens SQLCipher strictly read-only, validates the lock-free Keychain
/// lease, and never imports networking, sync, or the main app UI.
actor AutoFillExtensionEnvironment {
    private var reader: VaultReader?
    private var inFlightUnlock: Task<VaultReader, Error>?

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
        let accessGroup = OpenVaultConstants.keychainAccessGroup
        let service = OpenVaultConstants.keychainService
        let keychain = sharedKeychain()
        let dbKeyProvider = DatabaseKeyProvider(
            storage: .shared(accessGroup: accessGroup, service: service)
        )
        var passphrase: Data
        do {
            passphrase = try await dbKeyProvider.loadExisting()
        } catch {
            throw VaultReaderError.storageError("Vault database key unavailable.")
        }
        defer { passphrase.withUnsafeMutableBytes(SecureBytes.erase) }

        let databaseURL = groupURL.appendingPathComponent("openvault.sqlite", isDirectory: false)
        let inboxDir = groupURL.appendingPathComponent("inbox", isDirectory: true)
        let lease = LockFreeAutoFillLease(keychain: keychain)
        let inbox = AutoFillEventInbox(directoryURL: inboxDir, keychain: keychain)

        let created = try VaultReader(
            databaseURL: databaseURL,
            passphrase: passphrase,
            keychain: keychain,
            lease: lease,
            eventInbox: inbox
        )
        self.reader = created
        return created
    }

    /// Single-flight biometric unlock: coalesces concurrent unlock callers (e.g. rapid category
    /// or search changes in `AutoFillTextInsertView`) onto one biometric prompt.
    func ensureUnlocked(reason: String) async throws -> VaultReader {
        let currentReader = try await makeReader()
        if await currentReader.isUnlocked {
            return currentReader
        }
        if let existing = inFlightUnlock {
            return try await existing.value
        }
        let task = Task<VaultReader, Error> {
            _ = try await currentReader.unlockWithBiometrics(reason: reason)
            return currentReader
        }
        inFlightUnlock = task
        defer { inFlightUnlock = nil }
        return try await task.value
    }

    func lockAndReset() async {
        inFlightUnlock?.cancel()
        inFlightUnlock = nil
        if let reader {
            await reader.lock()
        }
        reader = nil
    }
}
