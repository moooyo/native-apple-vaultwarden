#if canImport(Darwin)
import Darwin
#endif
import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

/// Shared in-process host composition-root bootstrapper used by both macOS and iOS apps.
///
/// Unifies private SQLite directory creation, App Group snapshot/inbox directory resolution,
/// process-private vs shared Data Protection Keychain wiring, and `VaultContainer` assembly
/// so platform shells only supply OS-specific metadata and hooks.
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
        public let sharedGroupDirectoryURL: URL
        public let inboxDirectoryURL: URL
    }

    /// Bootstraps SQLite, split shared/private Data Protection Keychains, AutoFill snapshot/inbox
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
        let database = try VaultDatabase(databaseURL: dbURL)

        let keyring = VaultKeyring()
        let autoFillAccessState = AutoFillAccessStateStore(keychain: keychain)
        let snapshotsDirectory = sharedGroupDirectory.appendingPathComponent("snapshots", isDirectory: true)
        let snapshotStore = AutoFillSnapshotStore(directoryURL: snapshotsDirectory)
        let eventInbox = AutoFillEventInbox(keychain: keychain)
        let inboxDirectory = sharedGroupDirectory.appendingPathComponent("inbox", isDirectory: true)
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
            autoFillAccessState: autoFillAccessState,
            snapshotStore: snapshotStore,
            eventInbox: eventInbox,
            identityPublisher: identityPublisher,
            sshApprovalPrompter: options.sshApprovalPrompter,
            configuration: configuration
        )

        return Result(
            container: container,
            databaseURL: dbURL,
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
        ] {
            let directoryURL = tempDir.appendingPathComponent(directoryName, isDirectory: true)
            try? FileManager.default.removeItem(at: directoryURL)
        }
    }

    /// Non-sensitive cold-launch probe checking whether any staged AutoFill events exist
    /// in the shared Data Protection Keychain without opening SQLite or decoding payloads.
    public static func stagedInboxEventPresence() async -> SharedInboxPresence {
        let keychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: OpenVaultConstants.keychainAccessGroup,
                service: OpenVaultConstants.keychainService
            )
        )
        let inbox = AutoFillEventInbox(keychain: keychain)
        do {
            return (try await inbox.hasAnyPendingEvents()) ? .present : .none
        } catch {
            return .indeterminate
        }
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
