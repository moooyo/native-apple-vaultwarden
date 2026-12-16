import Foundation
import OSLog
import VaultBase
import VaultCore
import VaultSSHAgent

/// In-process macOS composition root bootstrapping `VaultEngine` and `SSHAgentController`.
final class MacCompositionRoot: Sendable {
    private static let logger = Logger(
        subsystem: "dev.moooyo.openvault.macos",
        category: "MacCompositionRoot"
    )
    private static let deviceIdentifierKey = "dev.moooyo.openvault.macos.device-identifier"

    let database: VaultDatabase
    let engine: VaultEngine
    let storageDirectoryURL: URL
    let sshSocketPath: String

    private init(
        database: VaultDatabase,
        engine: VaultEngine,
        storageDirectoryURL: URL,
        sshSocketPath: String
    ) {
        self.database = database
        self.engine = engine
        self.storageDirectoryURL = storageDirectoryURL
        self.sshSocketPath = sshSocketPath
    }

    static func bootstrap(sshPrompter: MacInProcessSSHPrompter) async throws -> MacCompositionRoot {
        let sshSocketPath = OpenVaultConstants.defaultSSHAgentSocketPath()
        let device = DeviceMetadata(
            type: DeviceMetadata.DeviceType.macOSDesktop,
            identifier: OpenVaultConstants.persistentDeviceIdentifier(key: deviceIdentifierKey),
            name: Host.current().localizedName ?? "OpenVault macOS"
        )
        let result = try HostContainerBootstrap.bootstrap(
            device: device,
            appGroupID: OpenVaultConstants.configuredAppGroupID,
            failWhenConfiguredAppGroupUnavailable: true
        )
        let sshController = SSHAgentController(
            database: result.database,
            engine: result.engine,
            prompter: sshPrompter,
            socketPath: sshSocketPath
        )
        sshPrompter.attach(engine: result.engine)
        await result.engine.setSSHAgentManager(sshController)
        await result.engine.restoreSSHAgentIfPersisted()

        logger.notice("OpenVault macOS V9 composition root initialized.")
        return MacCompositionRoot(
            database: result.database,
            engine: result.engine,
            storageDirectoryURL: result.containerURL,
            sshSocketPath: sshSocketPath
        )
    }

    func shutdownForTermination() async {
        await engine.stopSSHAgentForTeardown()
        await engine.lock()
        await database.closeConnection()
    }
}
