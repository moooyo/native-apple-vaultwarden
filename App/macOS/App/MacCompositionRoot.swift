import Foundation
import OSLog
import VaultAutoFillEngine
import VaultCore
import VaultCoreAPI
import VaultPrimitives

/// In-process macOS composition root bootstrapping `VaultContainer` directly inside `OpenVault.app`
/// (isomorphic with `IOSCompositionRoot` under Architecture v4 / Plan B).
final class MacCompositionRoot: Sendable {
    private static let logger = Logger(
        subsystem: "dev.moooyo.openvault.macos",
        category: "MacCompositionRoot"
    )
    private static let databaseFileName = "openvault.sqlite"
    private static let deviceIdentifierKey = "dev.moooyo.openvault.macos.device-identifier"

    let container: VaultContainer
    let databaseURL: URL
    let inboxDirectoryURL: URL
    let sshSocketPath: String

    private init(
        container: VaultContainer,
        databaseURL: URL,
        inboxDirectoryURL: URL,
        sshSocketPath: String
    ) {
        self.container = container
        self.databaseURL = databaseURL
        self.inboxDirectoryURL = inboxDirectoryURL
        self.sshSocketPath = sshSocketPath
    }

    /// Bootstraps SQLCipher, Keychain, AutoFill snapshot/inbox stores, OS credential identity
    /// publishing, and the sandbox-native in-process SSH agent configuration.
    static func bootstrap(sshPrompter: MacInProcessSSHPrompter) async throws -> MacCompositionRoot {
        let privateDataDirectory = try resolvePrivateDatabaseDirectory()
        let sharedGroupDirectory = try resolveSharedGroupDirectory(fallbackPrivateDirectory: privateDataDirectory)
        let dbURL = privateDataDirectory.appendingPathComponent(databaseFileName, isDirectory: false)
        let sshSocketURL = resolveSandboxSSHSocketURL()

        let accessGroup = OpenVaultConstants.keychainAccessGroup
        let privateAccessGroup = OpenVaultConstants.privateKeychainAccessGroup
        let service = OpenVaultConstants.keychainService

        let keychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: accessGroup,
                service: service
            )
        )
        let privateKeychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: privateAccessGroup,
                service: service + ".app-session"
            )
        )
        let sessionTokenStore = KeychainSessionTokenStore(keychain: privateKeychain)
        let keyProvider = DatabaseKeyProvider(
            storage: .shared(accessGroup: privateAccessGroup, service: service + ".app-db")
        )

        var passphrase = try await keyProvider.loadOrCreate(for: dbURL)
        defer { passphrase.withUnsafeMutableBytes(SecureBytes.erase) }

        let database = try VaultDatabase(
            databaseURL: dbURL,
            passphrase: passphrase,
            mode: .readWrite
        )

        let keyring = VaultKeyring()
        let autoFillLease = LockFreeAutoFillLease(keychain: keychain)
        let watermarkStore = SnapshotGenerationWatermarkStore(keychain: keychain)
        let snapshotsDirectory = sharedGroupDirectory.appendingPathComponent("snapshots", isDirectory: true)
        let snapshotStore = AutoFillSnapshotStore(
            directoryURL: snapshotsDirectory,
            watermarkStore: watermarkStore
        )
        let inboxDirectory = sharedGroupDirectory.appendingPathComponent("inbox", isDirectory: true)
        let eventInbox = AutoFillEventInbox(
            directoryURL: inboxDirectory,
            keychain: keychain
        )
        let identityPublisher = ASCredentialIdentityPublisher()

        let initialAutoFillMode: AutoFillAccessMode =
            OpenVaultConstants.Preference.isIndependentBiometricAutoFillEnabled()
            ? .independentBiometric
            : .activeAppSession

        let configuration = VaultContainerConfiguration(
            deviceMetadata: persistentDeviceMetadata(),
            sshAgentSocketPath: sshSocketURL.path,
            sshAgentCompatSocketPath: nil,
            autoFillAccessMode: initialAutoFillMode
        )

        let container = VaultContainer(
            database: database,
            keyring: keyring,
            keychain: keychain,
            sessionTokenStore: sessionTokenStore,
            autoFillLease: autoFillLease,
            snapshotStore: snapshotStore,
            eventInbox: eventInbox,
            identityPublisher: identityPublisher,
            sshApprovalPrompter: sshPrompter,
            configuration: configuration
        )
        sshPrompter.attach(container: container)

        // Resume SSH agent socket listening if the user previously enabled it, keeping
        // `VaultKeyring` locked until a signing request or user unlock occurs.
        await container.restoreSSHAgentListenerIfPersisted()

        logger.notice("OpenVault macOS in-process composition root initialized.")
        return MacCompositionRoot(
            container: container,
            databaseURL: dbURL,
            inboxDirectoryURL: inboxDirectory,
            sshSocketPath: sshSocketURL.path
        )
    }

    func shutdownForTermination() async {
        await container.stopSSHAgentForTeardown()
        _ = await container.lockAll()
        try? await container.suspendForBackground()
    }

    // MARK: - Paths & Device Identity

    private static func resolvePrivateDatabaseDirectory() throws -> URL {
        let appSupportURL = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        var directory = appSupportURL.appendingPathComponent("OpenVault", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? directory.setResourceValues(values)
        return directory
    }

    private static func resolveSharedGroupDirectory(fallbackPrivateDirectory: URL) throws -> URL {
        if let appGroupID = OpenVaultConstants.configuredAppGroupID {
            guard let groupURL = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: appGroupID
            ) else {
                throw VaultCoreError.storage(
                    "Unable to resolve macOS App Group container '\(appGroupID)'."
                )
            }
            var directory = groupURL.appendingPathComponent("OpenVault", isDirectory: true)
            try FileManager.default.createDirectory(
                at: directory,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: 0o700)]
            )
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? directory.setResourceValues(values)
            return directory
        }

        // Unsigned/local test fallback when no signed Team ID App Group is configured.
        let directory = fallbackPrivateDirectory.appendingPathComponent("SharedFallback", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        return directory
    }

    /// Sandbox-native Unix domain socket path inside `OpenVault.app`'s own container:
    /// `~/Library/Containers/<bundleID>/Data/ssh/agent.sock`.
    /// Stays well under Darwin's 104-byte `sockaddr_un.sun_path` limit without requiring
    /// any home-directory temporary sandbox exceptions.
    private static func resolveSandboxSSHSocketURL() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("ssh", isDirectory: true)
            .appendingPathComponent("agent.sock", isDirectory: false)
    }

    private static func persistentDeviceMetadata() -> DeviceMetadata {
        let defaults = OpenVaultConstants.Preference.defaults
        let identifier: String
        if let existing = defaults.string(forKey: deviceIdentifierKey), !existing.isEmpty {
            identifier = existing
        } else {
            let fresh = UUID().uuidString.lowercased()
            defaults.set(fresh, forKey: deviceIdentifierKey)
            identifier = fresh
        }
        return DeviceMetadata(
            type: DeviceMetadata.DeviceType.macOSDesktop,
            identifier: identifier,
            name: Host.current().localizedName ?? "OpenVault macOS"
        )
    }
}
