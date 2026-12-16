import Foundation
import VaultBase

/// Shared single-account container bootstrap for macOS and iOS host apps.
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
        public let tokenStore: KeychainSessionTokenStore
        public let engine: VaultEngine
        public let containerURL: URL
    }

    public static func resolveContainerURL(
        appGroupID: String?,
        failWhenConfiguredAppGroupUnavailable: Bool
    ) throws -> URL {
        if let appGroupID, !appGroupID.isEmpty {
            if let shared = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID) {
                return shared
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
        return appSupport.appendingPathComponent("OpenVault", isDirectory: true)
    }

    public static func bootstrap(
        device: DeviceMetadata,
        appGroupID: String? = OpenVaultConstants.configuredAppGroupID,
        failWhenConfiguredAppGroupUnavailable: Bool = false,
        sshAgentManager: (any SSHAgentManaging)? = nil,
        identityPublisher: (any CredentialIdentityPublishing)? = nil
    ) throws -> Result {
        let containerURL = try resolveContainerURL(
            appGroupID: appGroupID,
            failWhenConfiguredAppGroupUnavailable: failWhenConfiguredAppGroupUnavailable
        )
        let database = VaultDatabase(directoryURL: containerURL)

        let hasSignedGroup = (appGroupID != nil)
        let keychainConfig: KeychainStore.Configuration = hasSignedGroup
            ? .dataProtection(
                accessGroup: OpenVaultConstants.keychainAccessGroup,
                service: OpenVaultConstants.keychainService
            )
            : .unavailable
        let keychain = KeychainStore(configuration: keychainConfig)
        let tokenStore = KeychainSessionTokenStore(keychain: keychain)

        let engine = VaultEngine(
            database: database,
            keychain: keychain,
            tokenStore: tokenStore,
            identityPublisher: identityPublisher ?? (hasSignedGroup ? SystemCredentialIdentityPublisher() : NoopCredentialIdentityPublisher()),
            sshAgentManager: sshAgentManager ?? NoopSSHAgentManager(),
            configuration: VaultEngine.Configuration(device: device)
        )

        return Result(
            database: database,
            keychain: keychain,
            tokenStore: tokenStore,
            engine: engine,
            containerURL: containerURL
        )
    }
}
