import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Thin host delegate consumed by `SSHAgentController` for policy persistence, lease lookup,
/// and ephemeral re-lock callbacks.
protocol SSHAgentHostDelegate: Sendable {
    func applyCorePolicyPatch(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot
    func currentLeaseSync(for accountID: String) -> AccountSessionLease?
    func lock(accountID: String) async -> LockResult
}

/// Dedicated actor owning the in-process macOS SSH agent server lifecycle, configuration,
/// approval cache cleanup, and public identity indexing (`ssh_agent_public_identity`).
///
/// Start/stop transitions are serialized via `lifecycleGate` and fenced by `desiredGeneration`
/// so concurrent `applyEnabled` / `stopForTeardown` calls across `await newServer.start()` can
/// never race or leave a zombie listener running.
actor SSHAgentController {
    private let database: VaultDatabase
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let socketPath: String
    private let compatSocketPath: String?
    private let lifecycleGate = VaultMutationCoordinator()

    private var server: SSHAgentServer?
    private var desiredGeneration: UInt64 = 0
    private(set) var isEnabled: Bool = false
    private(set) var useBitwardenCompatPath: Bool = false

    init(
        database: VaultDatabase,
        keyring: VaultKeyring,
        prompter: any SSHApprovalPrompter,
        socketPath: String,
        compatSocketPath: String?
    ) {
        self.database = database
        self.keyring = keyring
        self.prompter = prompter
        self.socketPath = socketPath
        self.compatSocketPath = compatSocketPath
    }

    func status() async -> SSHAgentStatus {
        let isRunning: Bool
        if let server {
            isRunning = await server.isRunning
        } else {
            isRunning = false
        }

        let indexedCount: Int
        if let activeID = try? await database.activeSession()?.accountID,
           let rows = try? await database.sshPublicIdentities(accountID: activeID) {
            indexedCount = rows.count
        } else {
            indexedCount = 0
        }

        return SSHAgentStatus(
            isEnabled: isEnabled,
            isRunning: isRunning,
            socketPath: socketPath,
            useBitwardenCompatPath: useBitwardenCompatPath,
            indexedKeyCount: indexedCount
        )
    }

    func applyEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool,
        persistPolicy: Bool,
        host: any SSHAgentHostDelegate
    ) async throws -> SSHAgentStatus {
        desiredGeneration &+= 1
        let targetGeneration = desiredGeneration
        return try await lifecycleGate.run { [self] in
            try await self.performApplyEnabled(
                enabled,
                useBitwardenCompatPath: useBitwardenCompatPath,
                persistPolicy: persistPolicy,
                host: host,
                generation: targetGeneration
            )
        }
    }

    private func performApplyEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool,
        persistPolicy: Bool,
        host: any SSHAgentHostDelegate,
        generation: UInt64
    ) async throws -> SSHAgentStatus {
        guard generation == desiredGeneration else {
            return await status()
        }

        if !enabled {
            if let server {
                await server.stop()
                self.server = nil
            }
            self.isEnabled = false
            self.useBitwardenCompatPath = useBitwardenCompatPath
            if persistPolicy {
                _ = try? await host.applyCorePolicyPatch(
                    CorePolicyPatch(sshAgentEnabled: false, sshAgentUseCompatPath: useBitwardenCompatPath)
                )
            }
            return await status()
        }

        if let existing = server {
            let running = await existing.isRunning
            guard generation == desiredGeneration else {
                return await status()
            }
            if running && self.useBitwardenCompatPath == useBitwardenCompatPath {
                self.isEnabled = true
                if let activeID = try? await database.activeSession()?.accountID,
                   await keyring.isUnlocked(accountID: activeID) {
                    await refreshPublicIdentitiesBestEffort(accountID: activeID, host: host)
                }
                return await status()
            }
            await existing.stop()
            self.server = nil
        }

        guard generation == desiredGeneration else {
            return await status()
        }

        if let activeID = try? await database.activeSession()?.accountID,
           await keyring.isUnlocked(accountID: activeID) {
            await refreshPublicIdentitiesBestEffort(accountID: activeID, host: host)
        }

        guard generation == desiredGeneration else {
            return await status()
        }

        let compatPath = useBitwardenCompatPath ? compatSocketPath : nil
        let agentConfig = SSHAgentConfiguration(
            socketPath: socketPath,
            compatibilitySymlinkPath: compatPath
        )
        let newServer = SSHAgentServer(
            configuration: agentConfig,
            database: database,
            keyring: keyring,
            prompter: prompter,
            ephemeralRelockHandler: { accountID in
                _ = await host.lock(accountID: accountID)
            }
        )

        do {
            try await newServer.start()
        } catch {
            throw VaultCoreError.map(error)
        }

        // Re-check generation after awaiting `newServer.start()` so a concurrent disable or
        // teardown request never gets overwritten by a stale start completion.
        guard generation == desiredGeneration else {
            await newServer.stop()
            return await status()
        }

        self.server = newServer
        self.isEnabled = true
        self.useBitwardenCompatPath = useBitwardenCompatPath
        if persistPolicy {
            _ = try? await host.applyCorePolicyPatch(
                CorePolicyPatch(sshAgentEnabled: true, sshAgentUseCompatPath: useBitwardenCompatPath)
            )
        }
        return await status()
    }

    /// Stops the live SSH socket server during teardown without modifying persisted policy.
    func stopForTeardown() async {
        desiredGeneration &+= 1
        try? await lifecycleGate.run { [self] in
            await self.performStopForTeardown()
        }
    }

    private func performStopForTeardown() async {
        if let server {
            await server.stop()
            self.server = nil
        }
        isEnabled = false
    }

    func clearAllApprovals() async {
        if let server {
            await server.approvalCache.clearAll()
        }
    }

    func clearApprovals(accountID: String) async {
        if let server {
            await server.approvalCache.clear(accountID: accountID)
        }
    }

    /// Indexes ONLY public key strings and item names (never private keys) for active eligible
    /// SSH key ciphers into `ssh_agent_public_identity`.
    @discardableResult
    func refreshPublicIdentitiesBestEffort(
        accountID: String,
        host: any SSHAgentHostDelegate
    ) async -> Bool {
        guard let lease = host.currentLeaseSync(for: accountID),
              await keyring.isUnlocked(accountID: accountID) else {
            return false
        }
        let startRevision = await database.searchRequiredRevision(accountID: accountID)
        guard let activeCiphers = try? await database.ciphers(accountID: accountID, scope: .active) else {
            return false
        }

        var entries: [SSHPublicIdentityRow] = []
        for row in activeCiphers where row.type == CipherType.sshKey.rawValue
            && row.deletedDate == nil
            && row.archivedDate == nil
            && row.viewPassword
            && row.reprompt == 0
        {
            guard let rawName = row.encName,
                  let encName = try? EncString(parsing: rawName),
                  let encBlob = row.encBlob,
                  let payload = try? CipherPayload.decode(from: encBlob),
                  let encPublicKey = payload.sshKey?.publicKey else {
                continue
            }

            let itemKey: SymmetricCryptoKey?
            if let rawCipherKey = row.encCipherKey,
               let parsedCipherKey = try? EncString(parsing: rawCipherKey) {
                itemKey = try? await keyring.unwrapCipherKey(
                    parsedCipherKey,
                    accountID: accountID,
                    organizationID: row.organizationID
                )
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            guard let name = try? await keyring.decryptString(
                      encName,
                      accountID: accountID,
                      organizationID: row.organizationID,
                      cipherKey: itemKey
                  ),
                  let publicKey = try? await keyring.decryptString(
                      encPublicKey,
                      accountID: accountID,
                      organizationID: row.organizationID,
                      cipherKey: itemKey
                  ),
                  !publicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  (try? SSHKeyEncoding.parseAuthorizedPublicKey(publicKey)) != nil else {
                continue
            }

            entries.append(
                SSHPublicIdentityRow(
                    accountID: accountID,
                    cipherID: row.id,
                    name: name,
                    publicKey: publicKey
                )
            )
        }

        do {
            guard host.currentLeaseSync(for: accountID)?.matches(lease) == true else { return false }
            return try await database.inTransaction { [entries] db in
                guard host.currentLeaseSync(for: accountID)?.matches(lease) == true,
                      db.searchRequiredRevision(accountID: accountID) == startRevision else {
                    return false
                }
                try db.replaceSSHPublicIdentities(entries, accountID: accountID)
                return true
            }
        } catch {
            return false
        }
    }
}
