import Foundation
import OSLog
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
import VaultSSHAgent

/// In-process macOS composition root bootstrapping `VaultSession` directly inside `OpenVault.app`.
final class MacCompositionRoot: Sendable {
    private static let logger = Logger(
        subsystem: "dev.moooyo.openvault.macos",
        category: "MacCompositionRoot"
    )
    private static let deviceIdentifierKey = "dev.moooyo.openvault.macos.device-identifier"

    let session: VaultSession
    let storageDirectoryURL: URL
    let sshSocketPath: String

    private init(
        session: VaultSession,
        storageDirectoryURL: URL,
        sshSocketPath: String
    ) {
        self.session = session
        self.storageDirectoryURL = storageDirectoryURL
        self.sshSocketPath = sshSocketPath
    }

    static func bootstrap(sshPrompter: MacInProcessSSHPrompter) async throws -> MacCompositionRoot {
        HostContainerBootstrap.cleanupTemporaryStagingDirectories()
        let sshSocketPath = VaultSessionConfiguration.defaultSSHAgentSocketPath()
        let result = try await HostContainerBootstrap.bootstrap(
            HostContainerBootstrap.Options(
                deviceIdentifierDefaultsKey: deviceIdentifierKey,
                deviceType: DeviceMetadata.DeviceType.macOSDesktop,
                deviceName: Host.current().localizedName ?? "OpenVault macOS",
                appGroupID: OpenVaultConstants.configuredAppGroupID,
                sharedGroupSubdirectory: nil,
                failWhenConfiguredAppGroupUnavailable: true,
                sshAgentSocketPath: sshSocketPath,
                sshAgentFactory: { fileStore, keyring in
                    SSHAgentController(
                        fileStore: fileStore,
                        keyring: keyring,
                        prompter: sshPrompter,
                        socketPath: sshSocketPath
                    )
                }
            )
        )
        sshPrompter.attach(session: result.session)
        await result.session.restoreSSHAgentIfPersisted()

        logger.notice("OpenVault macOS in-process composition root initialized.")
        return MacCompositionRoot(
            session: result.session,
            storageDirectoryURL: result.storageDirectoryURL,
            sshSocketPath: sshSocketPath
        )
    }

    func shutdownForTermination() async {
        await session.stopSSHAgentForTeardown()
        await session.lockAll()
    }
}
