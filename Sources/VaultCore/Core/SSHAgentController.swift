import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Dedicated actor owning the in-process macOS SSH agent server lifecycle,
/// approval policy synchronization, approval cache cleanup, and public identity indexing.
actor SSHAgentController {
    private let fileStore: VaultFileStore
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let socketPath: String

    private var server: SSHAgentServer?
    private var desiredGeneration: UInt64 = 0
    private(set) var isEnabled: Bool = false
    private var lastError: String?

    init(
        fileStore: VaultFileStore,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        socketPath: String
    ) {
        self.fileStore = fileStore
        self.keyring = keyring
        self.prompter = prompter
        self.socketPath = socketPath
    }

    func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
        let running: Bool
        let cachedCount: Int
        let activeConns: Int
        if let server {
            running = await server.isRunning
            cachedCount = await server.approvalCache.activeCount()
            activeConns = await server.activeConnectionCount
        } else {
            running = false
            cachedCount = 0
            activeConns = 0
        }
        let indexedCount: Int
        if let activeID = try? await fileStore.activeAccountID(),
           let state = try? await fileStore.loadLocalState(accountID: activeID) {
            indexedCount = state.sshPublicIdentities.count
        } else {
            indexedCount = 0
        }
        return SSHAgentStatus(
            enabled: isEnabled,
            running: running,
            socketPath: socketPath,
            approvalPolicy: approvalPolicy,
            indexedKeyCount: indexedCount,
            cachedApprovalCount: cachedCount,
            activeConnectionCount: activeConns,
            lastError: lastError
        )
    }

    func applyEnabled(
        _ enabled: Bool,
        approvalPolicy: SSHApprovalPolicyPreference,
        onEphemeralRelock: @escaping @Sendable (_ accountID: String) async -> Void
    ) async throws -> SSHAgentStatus {
        desiredGeneration &+= 1
        let targetGen = desiredGeneration

        if !enabled {
            if let existing = server {
                await existing.stop()
                server = nil
            }
            isEnabled = false
            lastError = nil
            return await status(approvalPolicy: approvalPolicy)
        }

        if let existing = server, await existing.isRunning {
            await existing.setApprovalPolicy(approvalPolicy)
            isEnabled = true
            lastError = nil
            return await status(approvalPolicy: approvalPolicy)
        }

        let agentConfig = SSHAgentConfiguration(socketPath: socketPath)
        let newServer = SSHAgentServer(
            configuration: agentConfig,
            fileStore: fileStore,
            keyring: keyring,
            prompter: prompter,
            approvalPolicy: approvalPolicy,
            ephemeralRelockHandler: onEphemeralRelock
        )

        do {
            try await newServer.start()
        } catch {
            lastError = error.localizedDescription
            throw VaultCoreError.map(error)
        }

        guard targetGen == desiredGeneration else {
            await newServer.stop()
            return await status(approvalPolicy: approvalPolicy)
        }

        server = newServer
        isEnabled = true
        lastError = nil
        return await status(approvalPolicy: approvalPolicy)
    }

    func updateApprovalPolicy(_ policy: SSHApprovalPolicyPreference) async {
        if let server {
            await server.setApprovalPolicy(policy)
        }
    }

    func clearApprovals() async {
        if let server {
            await server.approvalCache.clearAll()
        }
    }

    func stopForTeardown() async {
        desiredGeneration &+= 1
        isEnabled = false
        if let existing = server {
            await existing.stop()
            server = nil
        }
    }

    /// Rebuilds the cached SSH public identities in `local-state.json` via the single shared indexer,
    /// keeping `SSHAgentServer.cachedIdentityRevisions` synchronized when the server is running.
    func refreshPublicIdentities(accountID: String) async {
        if let server {
            await server.refreshUnlockedIdentities(accountID: accountID)
        } else {
            _ = await SSHAgentServer.indexUnlockedIdentities(
                accountID: accountID,
                fileStore: fileStore,
                keyring: keyring
            )
        }
    }
}
