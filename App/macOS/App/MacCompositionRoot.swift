import Foundation
import OSLog
import VaultAutoFillEngine
import VaultCore
import VaultCoreAPI
import VaultPrimitives

/// In-process macOS composition root bootstrapping `VaultContainer` directly inside `OpenVault.app`.
final class MacCompositionRoot: Sendable {
    private static let logger = Logger(
        subsystem: "dev.moooyo.openvault.macos",
        category: "MacCompositionRoot"
    )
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
        HostContainerBootstrap.cleanupTemporaryStagingDirectories()
        let sshSocketURL = resolveSandboxSSHSocketURL()
        let result = try await HostContainerBootstrap.bootstrap(
            HostContainerBootstrap.Options(
                deviceIdentifierDefaultsKey: deviceIdentifierKey,
                deviceType: DeviceMetadata.DeviceType.macOSDesktop,
                deviceName: Host.current().localizedName ?? "OpenVault macOS",
                applyCompleteFileProtection: false,
                appGroupID: OpenVaultConstants.configuredAppGroupID,
                sharedGroupSubdirectory: "OpenVault",
                failWhenConfiguredAppGroupUnavailable: true,
                sshAgentSocketPath: sshSocketURL.path,
                sshApprovalPrompter: sshPrompter
            )
        )
        sshPrompter.attach(container: result.container)

        // Resume SSH agent socket listening if the user previously enabled it, keeping
        // `VaultKeyring` locked until a signing request or user unlock occurs.
        await result.container.restoreSSHAgentListenerIfPersisted()

        logger.notice("OpenVault macOS in-process composition root initialized.")
        return MacCompositionRoot(
            container: result.container,
            databaseURL: result.databaseURL,
            inboxDirectoryURL: result.inboxDirectoryURL,
            sshSocketPath: sshSocketURL.path
        )
    }

    func shutdownForTermination() async {
        await container.stopSSHAgentForTeardown()
        _ = await container.lockAll()
        try? await container.suspendForBackground()
    }

    /// Sandbox-native Unix domain socket path inside `OpenVault.app`'s own container:
    /// `~/Library/Containers/<bundleID>/Data/ssh/agent.sock`.
    private static func resolveSandboxSSHSocketURL() -> URL {
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("ssh", isDirectory: true)
            .appendingPathComponent("agent.sock", isDirectory: false)
    }
}
