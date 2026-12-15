#if canImport(Darwin)
import Darwin
#endif
import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

/// Shared in-process host composition-root bootstrapper used by both macOS and iOS apps.
///
/// Unifies private SQLCipher directory creation, App Group snapshot/inbox directory resolution,
/// process-private vs shared Data Protection Keychain wiring, database key loading, and
/// `VaultContainer` assembly so platform shells only supply OS-specific metadata and hooks.
public enum HostContainerBootstrap {
    /// Non-sensitive cold-launch filesystem probe result for staged `.ovevt` AutoFill inbox files.
    public enum SharedInboxPresence: Sendable, Equatable {
        case none
        case present
        case indeterminate
    }

    public struct Options: Sendable {
        public let databaseFileName: String
        public let deviceIdentifierDefaultsKey: String
        public let deviceType: Int
        public let deviceName: String
        public let applyCompleteFileProtection: Bool
        public let appGroupID: String?
        public let sharedGroupSubdirectory: String?
        public let failWhenConfiguredAppGroupUnavailable: Bool
        public let sshAgentSocketPath: String
        public let sshApprovalPrompter: any SSHApprovalPrompter

        public init(
            databaseFileName: String = "openvault.sqlite",
            deviceIdentifierDefaultsKey: String,
            deviceType: Int,
            deviceName: String,
            applyCompleteFileProtection: Bool = false,
            appGroupID: String?,
            sharedGroupSubdirectory: String? = nil,
            failWhenConfiguredAppGroupUnavailable: Bool = false,
            sshAgentSocketPath: String = VaultContainerConfiguration.defaultSSHAgentSocketPath(),
            sshApprovalPrompter: any SSHApprovalPrompter = DenyAllSSHApprovalPrompter()
        ) {
            self.databaseFileName = databaseFileName
            self.deviceIdentifierDefaultsKey = deviceIdentifierDefaultsKey
            self.deviceType = deviceType
            self.deviceName = deviceName
            self.applyCompleteFileProtection = applyCompleteFileProtection
            self.appGroupID = appGroupID
            self.sharedGroupSubdirectory = sharedGroupSubdirectory
            self.failWhenConfiguredAppGroupUnavailable = failWhenConfiguredAppGroupUnavailable
            self.sshAgentSocketPath = sshAgentSocketPath
            self.sshApprovalPrompter = sshApprovalPrompter
        }
    }

    public struct Result: Sendable {
        public let container: VaultContainer
        public let databaseURL: URL
        public let databaseKeyProvider: DatabaseKeyProvider
        public let sharedGroupDirectoryURL: URL
        public let inboxDirectoryURL: URL
    }

    /// Bootstraps SQLCipher, split shared/private Data Protection Keychains, AutoFill snapshot/inbox
    /// stores, OS credential identity publishing, and `VaultContainer`.
    public static func bootstrap(_ options: Options) async throws -> Result {
        let privateDataDirectory = try resolvePrivateDatabaseDirectory(
            applyCompleteFileProtection: options.applyCompleteFileProtection
        )
        let sharedGroupDirectory = try resolveSharedGroupDirectory(
            appGroupID: options.appGroupID,
            subdirectory: options.sharedGroupSubdirectory,
            failWhenUnavailable: options.failWhenConfiguredAppGroupUnavailable,
            fallbackPrivateDirectory: privateDataDirectory
        )
        let dbURL = privateDataDirectory.appendingPathComponent(options.databaseFileName, isDirectory: false)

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

        let configuration = VaultContainerConfiguration(
            deviceMetadata: persistentDeviceMetadata(
                defaultsKey: options.deviceIdentifierDefaultsKey,
                deviceType: options.deviceType,
                deviceName: options.deviceName
            ),
            sshAgentSocketPath: options.sshAgentSocketPath,
            sshAgentCompatSocketPath: nil,
            autoFillAccessMode: .activeAppSession,
            projectionDebounceDelay: .milliseconds(150)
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
            sshApprovalPrompter: options.sshApprovalPrompter,
            configuration: configuration
        )

        return Result(
            container: container,
            databaseURL: dbURL,
            databaseKeyProvider: keyProvider,
            sharedGroupDirectoryURL: sharedGroupDirectory,
            inboxDirectoryURL: inboxDirectory
        )
    }

    // MARK: - Filesystem & Staging Utilities

    public static func resolvePrivateDatabaseDirectory(
        applyCompleteFileProtection: Bool
    ) throws -> URL {
        let appSupportURL = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        var directory = appSupportURL.appendingPathComponent("OpenVault", isDirectory: true)
        var attributes: [FileAttributeKey: Any] = [
            .posixPermissions: NSNumber(value: 0o700),
        ]
        #if os(iOS) || os(macOS)
        if applyCompleteFileProtection {
            attributes[.protectionKey] = FileProtectionType.complete
        }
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

    /// Removes orphaned plaintext Send, multipart, and export staging directories from `tmp/`.
    public static func cleanupTemporaryStagingDirectories() {
        let tempDir = FileManager.default.temporaryDirectory
        for directoryName in [
            "openvault-send-staging",
            "openvault-export-staging",
            "openvault-multipart-staging",
            "openvault-transfer-exports",
        ] {
            let directoryURL = tempDir.appendingPathComponent(directoryName, isDirectory: true)
            try? FileManager.default.removeItem(at: directoryURL)
        }
    }

    /// Non-sensitive cold-launch filesystem probe checking whether any `.ovevt` files are staged
    /// under `sharedGroupDirectory/inbox` without opening SQLCipher or decrypting payloads.
    public static func stagedInboxFilePresence(in sharedGroupDirectory: URL) -> SharedInboxPresence {
        let inboxDir = sharedGroupDirectory.appendingPathComponent("inbox", isDirectory: true)
        if isSymlink(inboxDir) {
            return .indeterminate
        }
        let fm = FileManager.default
        guard fm.fileExists(atPath: inboxDir.path) else {
            return .none
        }
        let accountDirs: [URL]
        do {
            accountDirs = try fm.contentsOfDirectory(
                at: inboxDir,
                includingPropertiesForKeys: [.isDirectoryKey],
                options: [.skipsSubdirectoryDescendants]
            )
        } catch {
            return .indeterminate
        }

        for dir in accountDirs where !dir.lastPathComponent.hasPrefix(".") {
            if isSymlink(dir) {
                return .indeterminate
            }
            guard (try? dir.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == true else {
                continue
            }
            let files: [URL]
            do {
                files = try fm.contentsOfDirectory(
                    at: dir,
                    includingPropertiesForKeys: nil,
                    options: [.skipsSubdirectoryDescendants]
                )
            } catch {
                return .indeterminate
            }
            if files.contains(where: { !$0.lastPathComponent.hasPrefix(".") && $0.pathExtension == AutoFillEventInbox.fileExtension }) {
                return .present
            }
        }
        return .none
    }

    public static func persistentDeviceMetadata(
        defaultsKey: String,
        deviceType: Int,
        deviceName: String
    ) -> DeviceMetadata {
        let defaults = OpenVaultConstants.Preference.defaults
        let identifier: String
        if let existing = defaults.string(forKey: defaultsKey), !existing.isEmpty {
            identifier = existing
        } else {
            let fresh = UUID().uuidString.lowercased()
            defaults.set(fresh, forKey: defaultsKey)
            identifier = fresh
        }
        return DeviceMetadata(
            type: deviceType,
            identifier: identifier,
            name: deviceName
        )
    }

    private static func isSymlink(_ url: URL) -> Bool {
        #if canImport(Darwin)
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
        #else
        return false
        #endif
    }
}
