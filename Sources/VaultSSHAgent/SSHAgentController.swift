#if os(macOS)
import Foundation
import VaultBase
import VaultCore

/// macOS-only in-process `SSHAgentManaging` actor running inside menu-bar-resident `OpenVault.app`.
public actor SSHAgentController: SSHAgentManaging {
    private let database: VaultDatabase
    private let engine: VaultEngine
    private let prompter: any SSHApprovalPrompter
    private let socketPath: String

    private var server: SSHAgentServer?
    private var desiredGeneration: UInt64 = 0
    private var isEnabled: Bool = false
    private var lastError: String?

    public init(
        database: VaultDatabase,
        engine: VaultEngine,
        prompter: any SSHApprovalPrompter,
        socketPath: String
    ) {
        self.database = database
        self.engine = engine
        self.prompter = prompter
        self.socketPath = socketPath
    }

    public func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
        let running = if let server { await server.isRunning } else { false }
        let indexedCount = (try? await database.loadLocalState().sshPublicIdentities.count) ?? 0
        return SSHAgentStatus(
            enabled: isEnabled,
            running: running,
            socketPath: socketPath,
            identityCount: indexedCount,
            approvalPolicy: approvalPolicy,
            errorMessage: lastError
        )
    }

    public func applyEnabled(
        _ enabled: Bool,
        approvalPolicy: SSHApprovalPolicyPreference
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
            database: database,
            engine: engine,
            prompter: prompter,
            approvalPolicy: approvalPolicy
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

    public func refreshPublicIdentities() async {
        if let server {
            await server.refreshUnlockedIdentities()
        } else {
            _ = await SSHAgentServer.indexUnlockedIdentities(database: database, engine: engine)
        }
    }
}
#endif
