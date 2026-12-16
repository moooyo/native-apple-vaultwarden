import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Shared in-process host composition-root bootstrapper used by both macOS and iOS apps.
///
/// Unifies atomic file-store setup (`Application Support/OpenVault/`), App Group snapshot
/// directory resolution, split process-private vs shared Data Protection Keychain wiring,
/// and `VaultSession` assembly.
public enum HostContainerBootstrap {
    public struct Options: Sendable {
        public let deviceIdentifierDefaultsKey: String
        public let deviceType: Int
        public let deviceName: String
        public let appGroupID: String?
        public let sharedGroupSubdirectory: String?
        public let failWhenConfiguredAppGroupUnavailable: Bool
        public let sshAgentSocketPath: String
        public let sshAgentFactory: (@Sendable (VaultSQLiteStore, VaultKeyring) -> any SSHAgentManaging)?

        public init(
            deviceIdentifierDefaultsKey: String,
            deviceType: Int,
            deviceName: String,
            appGroupID: String?,
            sharedGroupSubdirectory: String? = nil,
            failWhenConfiguredAppGroupUnavailable: Bool = false,
            sshAgentSocketPath: String = VaultSessionConfiguration.defaultSSHAgentSocketPath(),
            sshAgentFactory: (@Sendable (VaultSQLiteStore, VaultKeyring) -> any SSHAgentManaging)? = nil
        ) {
            self.deviceIdentifierDefaultsKey = deviceIdentifierDefaultsKey
            self.deviceType = deviceType
            self.deviceName = deviceName
            self.appGroupID = appGroupID
            self.sharedGroupSubdirectory = sharedGroupSubdirectory
            self.failWhenConfiguredAppGroupUnavailable = failWhenConfiguredAppGroupUnavailable
            self.sshAgentSocketPath = sshAgentSocketPath
            self.sshAgentFactory = sshAgentFactory
        }
    }

    public struct Result: Sendable {
        public let session: VaultSession
        public let storageDirectoryURL: URL
        public let sharedGroupDirectoryURL: URL
    }

    public static func bootstrap(_ options: Options) async throws -> Result {
        let privateDataDirectory = try resolvePrivateStorageDirectory()
        let sharedGroupDirectory = try resolveSharedGroupDirectory(
            appGroupID: options.appGroupID,
            subdirectory: options.sharedGroupSubdirectory,
            failWhenUnavailable: options.failWhenConfiguredAppGroupUnavailable,
            fallbackPrivateDirectory: privateDataDirectory
        )

        let accessGroup = OpenVaultConstants.keychainAccessGroup
        let privateAccessGroup = OpenVaultConstants.privateKeychainAccessGroup
        let service = OpenVaultConstants.keychainService

        let sharedKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: accessGroup, service: service)
        )
        let privateKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: privateAccessGroup, service: service + ".app-session")
        )
        let sessionTokenStore = KeychainSessionTokenStore(keychain: privateKeychain)
        let fileStore = try VaultSQLiteStore(rootDirectory: sharedGroupDirectory)
        let keyring = VaultKeyring()
        let autoFillAccessState = AutoFillAccessStateStore(keychain: sharedKeychain)
        let snapshotsDirectory = sharedGroupDirectory.appendingPathComponent("snapshots", isDirectory: true)
        let snapshotStore = AutoFillSnapshotStore(directoryURL: snapshotsDirectory)
        let inboxDirectory = sharedGroupDirectory.appendingPathComponent("inbox", isDirectory: true)
        let eventInbox = AutoFillEventInbox(keychain: sharedKeychain, directoryURL: inboxDirectory)
        let identityPublisher = SystemCredentialIdentityPublisher()

        let configuration = VaultSessionConfiguration(
            deviceMetadata: persistentDeviceMetadata(
                defaultsKey: options.deviceIdentifierDefaultsKey,
                deviceType: options.deviceType,
                deviceName: options.deviceName
            ),
            sshAgentSocketPath: options.sshAgentSocketPath
        )

        let sshAgentManager: any SSHAgentManaging = options.sshAgentFactory?(fileStore, keyring) ?? NoopSSHAgentManager()

        let session = VaultSession(
            fileStore: fileStore,
            keyring: keyring,
            keychain: sharedKeychain,
            sessionTokenStore: sessionTokenStore,
            autoFillAccessState: autoFillAccessState,
            snapshotStore: snapshotStore,
            eventInbox: eventInbox,
            identityPublisher: identityPublisher,
            sshAgentManager: sshAgentManager,
            configuration: configuration
        )

        return Result(
            session: session,
            storageDirectoryURL: privateDataDirectory,
            sharedGroupDirectoryURL: sharedGroupDirectory
        )
    }

    public static func resolvePrivateStorageDirectory() throws -> URL {
        let appSupportURL = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        var directory = appSupportURL.appendingPathComponent("OpenVault", isDirectory: true)
        var attributes: [FileAttributeKey: Any] = [.posixPermissions: NSNumber(value: 0o700)]
        #if os(iOS)
        attributes[.protectionKey] = FileProtectionType.complete
        #endif
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: attributes
        )
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? directory.setResourceValues(values)
        return directory
    }

    public static func resolveSharedGroupDirectory(
        appGroupID: String?,
        subdirectory: String? = nil,
        failWhenUnavailable: Bool = false,
        fallbackPrivateDirectory: URL
    ) throws -> URL {
        if let appGroupID, !appGroupID.isEmpty {
            if let groupURL = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier: appGroupID
            ) {
                if let subdirectory, !subdirectory.isEmpty {
                    var directory = groupURL.appendingPathComponent(subdirectory, isDirectory: true)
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
                return groupURL
            }
            if failWhenUnavailable {
                throw VaultCoreError.storage("Unable to resolve App Group container '\(appGroupID)'.")
            }
        }

        let directory = subdirectory != nil
            ? fallbackPrivateDirectory.appendingPathComponent("SharedFallback", isDirectory: true)
            : fallbackPrivateDirectory
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        return directory
    }

    /// Removes orphaned temporary staging directories and crash-abandoned temp files from `tmp/`.
    public static func cleanupTemporaryStagingDirectories() {
        let tempDir = FileManager.default.temporaryDirectory
        for directoryName in [
            "openvault-send-staging",
            "openvault-export-staging",
            "openvault-multipart-staging",
        ] {
            let directoryURL = tempDir.appendingPathComponent(directoryName, isDirectory: true)
            try? FileManager.default.removeItem(at: directoryURL)
        }
        if let entries = try? FileManager.default.contentsOfDirectory(
            at: tempDir,
            includingPropertiesForKeys: nil,
            options: [.skipsSubdirectoryDescendants]
        ) {
            let orphanPrefixes = ["openvault-att-up-", "openvault-att-dl-", "openvault-send-up-"]
            for url in entries {
                let name = url.lastPathComponent
                if name.hasSuffix(".tmp") && orphanPrefixes.contains(where: { name.hasPrefix($0) }) {
                    try? FileManager.default.removeItem(at: url)
                }
            }
        }
    }

    public static func persistentDeviceMetadata(
        defaultsKey: String,
        deviceType: Int,
        deviceName: String
    ) -> DeviceMetadata {
        let defaults = UserDefaults.standard
        let identifier: String
        if let existing = defaults.string(forKey: defaultsKey), !existing.isEmpty {
            identifier = existing
        } else {
            let created = UUID().uuidString.lowercased()
            defaults.set(created, forKey: defaultsKey)
            identifier = created
        }
        return DeviceMetadata(type: deviceType, identifier: identifier, name: deviceName)
    }
}
