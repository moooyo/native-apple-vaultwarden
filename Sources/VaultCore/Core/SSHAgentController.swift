import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Dedicated actor owning the in-process macOS SSH agent server lifecycle, configuration,
/// approval cache cleanup, and public identity indexing (`ssh_agent_public_identity`).
actor SSHAgentController {
    private let database: VaultDatabase
    private let keyring: VaultKeyring
    private let prompter: any SSHApprovalPrompter
    private let socketPath: String
    private let compatSocketPath: String?

    private var server: SSHAgentServer?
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
        persistPolicy: (@Sendable (CorePolicyPatch) async -> Void)?,
        isLeaseActive: @escaping @Sendable (String) async -> AccountSessionLease?,
        onEphemeralRelock: @escaping @Sendable (String) async -> Void
    ) async throws -> SSHAgentStatus {
        if !enabled {
            if let server {
                await server.stop()
                self.server = nil
            }
            self.isEnabled = false
            self.useBitwardenCompatPath = useBitwardenCompatPath
            await persistPolicy?(
                CorePolicyPatch(sshAgentEnabled: false, sshAgentUseCompatPath: useBitwardenCompatPath)
            )
            return await status()
        }

        if let existing = server {
            let running = await existing.isRunning
            if running && self.useBitwardenCompatPath == useBitwardenCompatPath {
                self.isEnabled = true
                if let activeID = try? await database.activeSession()?.accountID,
                   await keyring.isUnlocked(accountID: activeID) {
                    await refreshPublicIdentitiesBestEffort(accountID: activeID, activeLeaseProvider: isLeaseActive)
                }
                return await status()
            }
            await existing.stop()
            self.server = nil
        }

        if let activeID = try? await database.activeSession()?.accountID,
           await keyring.isUnlocked(accountID: activeID) {
            await refreshPublicIdentitiesBestEffort(accountID: activeID, activeLeaseProvider: isLeaseActive)
        }

        let compatPath = useBitwardenCompatPath ? compatSocketPath : nil
        let agentConfig = SSHAgentConfiguration(
            socketPath: socketPath,
            compatibilitySymlinkPath: compatPath,
            knownHosts: SSHKnownHosts.load()
        )
        let newServer = SSHAgentServer(
            configuration: agentConfig,
            database: database,
            keyring: keyring,
            prompter: prompter,
            ephemeralRelockHandler: onEphemeralRelock
        )

        do {
            try await newServer.start()
        } catch {
            throw VaultCoreError.map(error)
        }

        self.server = newServer
        self.isEnabled = true
        self.useBitwardenCompatPath = useBitwardenCompatPath
        await persistPolicy?(
            CorePolicyPatch(sshAgentEnabled: true, sshAgentUseCompatPath: useBitwardenCompatPath)
        )
        return await status()
    }

    /// Stops the live SSH socket server during teardown without modifying persisted policy.
    func stopForTeardown() async {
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
        activeLeaseProvider: @Sendable (String) async -> AccountSessionLease?
    ) async -> Bool {
        guard let lease = await activeLeaseProvider(accountID),
              await keyring.isUnlocked(accountID: accountID),
              let activeCiphers = try? await database.ciphers(accountID: accountID, scope: .active) else {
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
            guard await activeLeaseProvider(accountID)?.matches(lease) == true else { return false }
            return try await database.inTransaction { [entries] db in
                try db.replaceSSHPublicIdentities(entries, accountID: accountID)
                return true
            }
        } catch {
            return false
        }
    }
}
