import Foundation
import VaultBase

/// Shared single-account container bootstrap for macOS, iOS, and AutoFill targets.
public enum HostContainerBootstrap {
    public enum BootstrapError: Error, LocalizedError, Sendable {
        case sharedAppGroupUnavailable(String)

        public var errorDescription: String? {
            switch self {
            case .sharedAppGroupUnavailable(let groupID):
                return "Shared App Group container '\(groupID)' is unavailable. Check code signing and provisioning."
            }
        }
    }

    public struct Result: Sendable {
        public let database: VaultDatabase
        public let keychain: KeychainStore
        public let engine: VaultEngine
        public let containerURL: URL
    }

    public static func resolveContainerURL(
        appGroupID: String?,
        failWhenConfiguredAppGroupUnavailable: Bool
    ) throws -> (url: URL, usesSharedAppGroup: Bool) {
        if let appGroupID, !appGroupID.isEmpty {
            if let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
                return (shared, true)
            }
            if failWhenConfiguredAppGroupUnavailable {
                throw BootstrapError.sharedAppGroupUnavailable(appGroupID)
            }
        }
        let appSupport = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        return (appSupport.appendingPathComponent("OpenVault", isDirectory: true), false)
    }

    public static func bootstrap(
        device: DeviceMetadata,
        mode: VaultEngine.Mode = .app,
        appGroupID: String? = OpenVaultConstants.configuredAppGroupID,
        failWhenConfiguredAppGroupUnavailable: Bool = true,
        identityPublisher: (any CredentialIdentityPublishing)? = nil,
        autoFillSessionBridge: (any AutoFillSessionBridging)? = nil
    ) throws -> Result {
        let resolved = try resolveContainerURL(
            appGroupID: appGroupID,
            failWhenConfiguredAppGroupUnavailable: failWhenConfiguredAppGroupUnavailable
        )
        let containerURL = resolved.url
        let database = VaultDatabase(directoryURL: containerURL)

        let hasSignedGroup = resolved.usesSharedAppGroup
        let keychainConfig: KeychainStore.Configuration = hasSignedGroup
            ? .dataProtection(
                accessGroup: OpenVaultConstants.keychainAccessGroup,
                service: OpenVaultConstants.keychainService
            )
            : .unavailable
        let keychain = KeychainStore(configuration: keychainConfig)

        let publisher: any CredentialIdentityPublishing = identityPublisher
            ?? (mode == .app && hasSignedGroup ? SystemCredentialIdentityPublisher() : NoopCredentialIdentityPublisher())

        let sessionBridge: any AutoFillSessionBridging = autoFillSessionBridge ?? {
            guard hasSignedGroup else { return NoopAutoFillSessionBridge() }
            #if os(macOS)
            let socketPath = containerURL
                .appendingPathComponent(OpenVaultConstants.autoFillSessionSocketFilename)
                .path
            return MacAutoFillSessionBridge(socketPath: socketPath)
            #elseif os(iOS)
            return KeychainAutoFillSessionBridge(keychain: keychain)
            #else
            return NoopAutoFillSessionBridge()
            #endif
        }()

        let engine = VaultEngine(
            database: database,
            keychain: keychain,
            identityPublisher: publisher,
            autoFillSessionBridge: sessionBridge,
            configuration: VaultEngine.Configuration(
                mode: mode,
                device: device,
                enableAutomaticBackgroundSync: mode == .app
            )
        )

        return Result(
            database: database,
            keychain: keychain,
            engine: engine,
            containerURL: containerURL
        )
    }
}
