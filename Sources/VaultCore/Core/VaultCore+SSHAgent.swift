import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    public func sshAgentStatus() async -> SSHAgentStatus {
        let isRunning: Bool
        if let server = sshAgentServer {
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
            isEnabled: sshAgentEnabled,
            isRunning: isRunning,
            socketPath: configuration.sshAgentSocketPath,
            useBitwardenCompatPath: sshAgentUseBitwardenCompatPath,
            indexedKeyCount: indexedCount
        )
    }

    public func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        try await requireAnyUnlockedAccount()
        return try await applySSHAgentEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath,
            persistPolicy: true
        )
    }

    private func applySSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool,
        persistPolicy: Bool
    ) async throws -> SSHAgentStatus {
        if !enabled {
            if let server = sshAgentServer {
                await server.stop()
                sshAgentServer = nil
            }
            sshAgentEnabled = false
            sshAgentUseBitwardenCompatPath = useBitwardenCompatPath
            if persistPolicy {
                _ = try? await applyCorePolicyPatch(
                    CorePolicyPatch(sshAgentEnabled: false, sshAgentUseCompatPath: useBitwardenCompatPath)
                )
            }
            return await sshAgentStatus()
        }

        // Restart if already running with a different compatibility symlink mode.
        if let existing = sshAgentServer {
            let running = await existing.isRunning
            if running && sshAgentUseBitwardenCompatPath == useBitwardenCompatPath {
                sshAgentEnabled = true
                if let activeID = try? await database.activeSession()?.accountID,
                   await keyring.isUnlocked(accountID: activeID) {
                    await refreshSSHPublicIdentitiesBestEffort(accountID: activeID)
                }
                return await sshAgentStatus()
            }
            await existing.stop()
            sshAgentServer = nil
        }

        if let activeID = try? await database.activeSession()?.accountID,
           await keyring.isUnlocked(accountID: activeID) {
            await refreshSSHPublicIdentitiesBestEffort(accountID: activeID)
        }

        let compatPath = useBitwardenCompatPath ? configuration.sshAgentCompatSocketPath : nil
        let agentConfig = SSHAgentConfiguration(
            socketPath: configuration.sshAgentSocketPath,
            compatibilitySymlinkPath: compatPath,
            knownHosts: SSHKnownHosts.load()
        )
        let server = SSHAgentServer(
            configuration: agentConfig,
            database: database,
            keyring: keyring,
            prompter: sshApprovalPrompter,
            ephemeralRelockHandler: { [weak self] accountID in
                guard let self else { return }
                _ = await self.lock(accountID: accountID)
            }
        )

        do {
            try await server.start()
        } catch {
            throw VaultCoreError.map(error)
        }

        sshAgentServer = server
        sshAgentEnabled = true
        sshAgentUseBitwardenCompatPath = useBitwardenCompatPath
        if persistPolicy {
            _ = try? await applyCorePolicyPatch(
                CorePolicyPatch(sshAgentEnabled: true, sshAgentUseCompatPath: useBitwardenCompatPath)
            )
        }
        return await sshAgentStatus()
    }

    /// Stops the live SSH socket server during XPC process teardown WITHOUT clearing the
    /// persisted `app_preference.sshAgentEnabled` flag, so a clean post-lock PID can resume
    /// locked-vault SSH listening with an empty `VaultKeyring`.
    public func stopSSHAgentForTeardown() async {
        if let server = sshAgentServer {
            await server.stop()
            sshAgentServer = nil
        }
        sshAgentEnabled = false
    }

    /// Restores Unix-socket SSH listening on a freshly cold-started process if the user
    /// previously enabled the SSH agent, keeping `VaultKeyring` completely empty/locked.
    public func restoreSSHAgentListenerIfPersisted() async {
        guard let policy = try? await corePolicyPreferences(),
              policy.sshAgentEnabled else {
            return
        }
        _ = try? await applySSHAgentEnabled(
            true,
            useBitwardenCompatPath: policy.sshAgentUseCompatPath,
            persistPolicy: false
        )
    }

    /// Indexes ONLY public key strings and item names (never private keys) for active eligible
    /// SSH key ciphers into `ssh_agent_public_identity`.
    @discardableResult
    func refreshSSHPublicIdentitiesBestEffort(accountID: String) async -> Bool {
        guard let lease = await existingAccountEngine(for: accountID)?.currentSessionLease(),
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
            guard await isLeaseActive(lease) else { return false }
            return try await database.inTransaction { [entries] db in
                try db.replaceSSHPublicIdentities(entries, accountID: accountID)
                return true
            }
        } catch { return false }
    }
}
