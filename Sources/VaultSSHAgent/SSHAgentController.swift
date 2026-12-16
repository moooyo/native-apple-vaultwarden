#if os(macOS)
import Darwin
import Foundation
import notify
import ServiceManagement
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives

/// macOS-only `SSHAgentManaging` actor coordinating the standalone `SMAppService` helper
/// (`OpenVaultSSHAgent.app`, which auto-starts at login and survives GUI `Cmd+Q`), with
/// automatic in-process `SSHAgentServer` fallback for SwiftPM tests and unpackaged CLI runs.
public actor SSHAgentController: SSHAgentManaging {
    public static let agentPlistName = "dev.moooyo.openvault.ssh-agent.plist"
    public static let identitiesUpdatedNotification = "com.openvault.ssh.identities.updated"
    public static let clearApprovalsNotification = "com.openvault.ssh.approvals.clear"

    private let fileStore: VaultSQLiteStore
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let socketPath: String
    private let preferStandaloneHelper: Bool

    private var server: SSHAgentServer?
    private var desiredGeneration: UInt64 = 0
    private var isEnabled: Bool = false
    private var lastError: String?

    public init(
        fileStore: VaultSQLiteStore,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        socketPath: String,
        preferStandaloneHelper: Bool = true
    ) {
        self.fileStore = fileStore
        self.keyring = keyring
        self.prompter = prompter
        self.socketPath = socketPath
        self.preferStandaloneHelper = preferStandaloneHelper
    }

    private var hasEmbeddedAgentPlist: Bool {
        guard preferStandaloneHelper else { return false }
        let plistURL = Bundle.main.bundleURL
            .appendingPathComponent("Contents/Library/LaunchAgents", isDirectory: true)
            .appendingPathComponent(Self.agentPlistName)
        return FileManager.default.fileExists(atPath: plistURL.path)
    }

    public func status(approvalPolicy: SSHApprovalPolicyPreference) async -> SSHAgentStatus {
        let running: Bool
        let cachedCount: Int
        let activeConns: Int

        if let server {
            running = await server.isRunning
            cachedCount = await server.approvalCache.activeCount()
            activeConns = await server.activeConnectionCount
        } else if hasEmbeddedAgentPlist {
            let service = SMAppService.agent(plistName: Self.agentPlistName)
            running = service.status == .enabled || Self.isSocketReachable(at: socketPath)
            cachedCount = 0
            activeConns = 0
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
            enabled: isEnabled || (hasEmbeddedAgentPlist && running),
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

        if hasEmbeddedAgentPlist {
            let service = SMAppService.agent(plistName: Self.agentPlistName)
            if !enabled {
                if let existing = server {
                    await existing.stop()
                    server = nil
                }
                if service.status == .enabled || service.status == .requiresApproval {
                    try? await service.unregister()
                }
                isEnabled = false
                lastError = nil
                return await status(approvalPolicy: approvalPolicy)
            }

            // Stop any fallback in-process server before starting the standalone SMAppService helper.
            if let existing = server {
                await existing.stop()
                server = nil
            }
            do {
                if service.status != .enabled {
                    try service.register()
                }
                isEnabled = true
                lastError = nil
                Self.postIdentitiesUpdatedNotification()
                return await status(approvalPolicy: approvalPolicy)
            } catch {
                // Fall back to in-process server if SMAppService registration fails (e.g. ad-hoc unsigned build).
                lastError = "Standalone helper unavailable (\(error.localizedDescription)); using in-process agent."
            }
        }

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
        Self.postIdentitiesUpdatedNotification()
    }

    public func clearApprovals() async {
        await server?.approvalCache.clearAll()
        _ = notify_post(Self.clearApprovalsNotification)
    }

    public func stopForTeardown() async {
        desiredGeneration &+= 1
        // Standalone SMAppService helper intentionally survives GUI Cmd+Q!
        // Only tear down an in-process fallback server owned by this process.
        if let existing = server {
            isEnabled = false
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
        Self.postIdentitiesUpdatedNotification()
    }

    public static func postIdentitiesUpdatedNotification() {
        _ = notify_post(identitiesUpdatedNotification)
    }

    private static func isSocketReachable(at path: String) -> Bool {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return false }
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (i, b) in bytes.enumerated() { raw[i] = b }
            raw[bytes.count] = 0
        }
        let ok = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        return ok == 0
    }
}
#endif
