#if os(macOS)
import Foundation
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
import VaultStorage

/// macOS-only in-process `SSHAgentManaging` actor running inside the menu-bar-resident `OpenVault.app`.
///
/// Shares the host app's `VaultKeyring` and `VaultSQLiteStore` directly — eliminating cross-process
/// SQLite contention, socket-stealing split-brain, and broken approval caching while supporting
/// Touch ID, Apple Watch, and clamshell macOS login-password fallback.
public actor SSHAgentController: SSHAgentManaging {
    private let fileStore: VaultSQLiteStore
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let socketPath: String

    private var server: SSHAgentServer?
    private var desiredGeneration: UInt64 = 0
    private var isEnabled: Bool = false
    private var lastError: String?

    public init(
        fileStore: VaultSQLiteStore,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        socketPath: String
    ) {
        self.fileStore = fileStore
        self.keyring = keyring
        self.prompter = prompter
        self.socketPath = socketPath
    }

    public func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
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

    public func applyEnabled(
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

        let newServer = SSHAgentServer(
            configuration: SSHAgentConfiguration(socketPath: socketPath),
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

    public func updateApprovalPolicy(_ policy: SSHApprovalPolicyPreference) async {
        await server?.setApprovalPolicy(policy)
    }

    public func clearApprovals() async {
        await server?.approvalCache.clearAll()
    }

    public func stopForTeardown() async {
        desiredGeneration &+= 1
        isEnabled = false
        if let existing = server {
            await existing.stop()
            server = nil
        }
    }

    public func refreshPublicIdentities(accountID: String) async {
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
#endif
