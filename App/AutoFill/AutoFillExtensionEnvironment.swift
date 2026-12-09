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

    func makeReader() async throws -> VaultReader {
        if let reader { return reader }

        guard let groupURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: OpenVaultConstants.appGroupID
        ) else {
            throw VaultReaderError.storageError("Shared App Group container unavailable.")
        }

        let accessGroup = OpenVaultConstants.keychainAccessGroup
        let service = OpenVaultConstants.keychainService
        let keychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: accessGroup,
                service: service
            )
        )
        let dbKeyProvider = DatabaseKeyProvider(
            storage: .shared(accessGroup: accessGroup, service: service)
        )
        let passphrase: Data
        do {
            passphrase = try await dbKeyProvider.loadExisting()
        } catch {
            throw VaultReaderError.storageError("Vault database key unavailable.")
        }
        var mutablePassphrase = passphrase
        defer { mutablePassphrase.withUnsafeMutableBytes(SecureBytes.erase) }

        let databaseURL = groupURL.appendingPathComponent("openvault.sqlite", isDirectory: false)
        let handoffDir = groupURL.appendingPathComponent("passkey-handoff", isDirectory: true)
        let lease = LockFreeAutoFillLease(keychain: keychain)
        let handoff = PasskeyRegistrationHandoff(directoryURL: handoffDir, keychain: keychain)

        let created = try VaultReader(
            databaseURL: databaseURL,
            passphrase: mutablePassphrase,
            keychain: keychain,
            lease: lease,
            passkeyHandoff: handoff
        )
        self.reader = created
        return created
    }

    func lockAndReset() async {
        if let reader {
            await reader.lock()
        }
        reader = nil
    }
}
