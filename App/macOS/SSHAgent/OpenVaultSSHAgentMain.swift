import AppKit
import Darwin
import Foundation
import notify
import OSLog
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
import VaultSSHAgent
import VaultStorage

/// Standalone macOS SSH Agent helper (`OpenVaultSSHAgent.app`) registered via `SMAppService.agent`.
///
/// Auto-starts at login, survives GUI `Cmd+Q`, caches non-secret SSH public keys in memory,
/// and performs JIT single-cipher biometric unlock & signing without waking the GUI app.
@main
final class OpenVaultSSHAgentDaemon {
    private static let logger = Logger(
        subsystem: "dev.moooyo.openvault.ssh-agent",
        category: "Daemon"
    )

    static func main() {
        // Ignore SIGPIPE so disconnected SSH clients never terminate the daemon.
        signal(SIGPIPE, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let app = NSApplication.shared
        app.setActivationPolicy(.accessory)

        let runner = DaemonRunner()
        runner.start()
        withExtendedLifetime(runner) {
            app.run()
        }
    }
}

private final class DaemonRunner: @unchecked Sendable {
    private static let logger = Logger(
        subsystem: "dev.moooyo.openvault.ssh-agent",
        category: "DaemonRunner"
    )

    private var server: SSHAgentServer?
    private var fileStore: VaultSQLiteStore?
    private var sigTermSource: (any DispatchSourceSignal)?
    private var sigIntSource: (any DispatchSourceSignal)?
    private var identitiesToken: Int32 = NOTIFY_TOKEN_INVALID
    private var clearApprovalsToken: Int32 = NOTIFY_TOKEN_INVALID

    func start() {
        installSignalHandlers()
        Task {
            await bootServer()
        }
    }

    private func bootServer() async {
        do {
            let groupURL = try resolveSharedGroupDirectory()
            let store = try VaultSQLiteStore(rootDirectory: groupURL)
            self.fileStore = store

            let keychain = KeychainBridge(
                configuration: .dataProtection(
                    accessGroup: OpenVaultConstants.keychainAccessGroup,
                    service: OpenVaultConstants.keychainService
                )
            )
            let keyring = VaultKeyring()
            let prompter = StandaloneSSHBiometricPrompter(
                fileStore: store,
                keyring: keyring,
                keychain: keychain
            )
            let policy = (try? await store.loadPolicy().sshApprovalPolicy) ?? .cache15Minutes
            let socketPath = VaultSessionConfiguration.defaultSSHAgentSocketPath()

            let agentServer = SSHAgentServer(
                configuration: SSHAgentConfiguration(socketPath: socketPath),
                fileStore: store,
                keyring: keyring,
                prompter: prompter,
                approvalPolicy: policy,
                ephemeralRelockHandler: { accountID in
                    await keyring.lock(accountID: accountID)
                    await store.closeConnection()
                }
            )
            try await agentServer.start()
            self.server = agentServer
            installDarwinObservers(server: agentServer, store: store)
            Self.logger.notice("OpenVault standalone SSH agent listening on \(socketPath, privacy: .public)")
        } catch {
            Self.logger.error("Failed to start standalone SSH agent: \(error.localizedDescription, privacy: .public)")
            exit(EXIT_FAILURE)
        }
    }

    private func resolveSharedGroupDirectory() throws -> URL {
        if let appGroupID = OpenVaultConstants.configuredAppGroupID,
           let groupURL = FileManager.default.containerURL(
               forSecurityApplicationGroupIdentifier: appGroupID
           ) {
            return groupURL
        }
        return try HostContainerBootstrap.resolvePrivateStorageDirectory()
    }

    private func installDarwinObservers(server: SSHAgentServer, store: VaultSQLiteStore) {
        var idToken: Int32 = NOTIFY_TOKEN_INVALID
        if notify_register_dispatch(
            SSHAgentController.identitiesUpdatedNotification,
            &idToken,
            DispatchQueue.global(qos: .utility)
        ) { _ in
            Task {
                await server.invalidateIdentityCache()
                if let policy = try? await store.loadPolicy().sshApprovalPolicy {
                    await server.setApprovalPolicy(policy)
                }
            }
        } == NOTIFY_STATUS_OK {
            identitiesToken = idToken
        }

        var clearToken: Int32 = NOTIFY_TOKEN_INVALID
        if notify_register_dispatch(
            SSHAgentController.clearApprovalsNotification,
            &clearToken,
            DispatchQueue.global(qos: .utility)
        ) { _ in
            Task {
                await server.approvalCache.clearAll()
            }
        } == NOTIFY_STATUS_OK {
            clearApprovalsToken = clearToken
        }
    }

    private func installSignalHandlers() {
        let queue = DispatchQueue.global(qos: .userInitiated)
        let shutdown: @Sendable () -> Void = { [weak self] in
            Task {
                await self?.stopAndExit()
            }
        }

        let term = DispatchSource.makeSignalSource(signal: SIGTERM, queue: queue)
        term.setEventHandler(handler: shutdown)
        term.resume()
        sigTermSource = term

        let intr = DispatchSource.makeSignalSource(signal: SIGINT, queue: queue)
        intr.setEventHandler(handler: shutdown)
        intr.resume()
        sigIntSource = intr
    }

    private func stopAndExit() async {
        if identitiesToken != NOTIFY_TOKEN_INVALID {
            notify_cancel(identitiesToken)
            identitiesToken = NOTIFY_TOKEN_INVALID
        }
        if clearApprovalsToken != NOTIFY_TOKEN_INVALID {
            notify_cancel(clearApprovalsToken)
            clearApprovalsToken = NOTIFY_TOKEN_INVALID
        }
        if let server {
            await server.stop()
        }
        if let fileStore {
            await fileStore.closeConnection()
        }
        exit(EXIT_SUCCESS)
    }
}
