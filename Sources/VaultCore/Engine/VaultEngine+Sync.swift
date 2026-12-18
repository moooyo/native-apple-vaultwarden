import Foundation
import VaultBase

extension VaultEngine {
    /// Synchronizes the personal vault against Vaultwarden under the serial write/sync barrier.
    @discardableResult
    public func sync(forceFullSync: Bool = false) async throws -> SyncOutcome {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            isSyncing = true
            lastSyncError = nil
            defer { isSyncing = false }

            do {
                let client = try await apiClient(for: account)
                let revResp = try await client.revisionDate()
                let preSyncRevision: String? = revResp.wireTimestamp?.rawValue
                    ?? revResp.rawMilliseconds.map(String.init)
                    ?? revResp.revisionDate.map(BitwardenJSON.formatISO8601Date)
                try requireEpoch(expectedEpoch)

                if !forceFullSync,
                   let preSyncRevision,
                   let localRevision = account.lastRevisionDate,
                   preSyncRevision == localRevision {
                    let now = Date()
                    if let updated = try? await database.mutateAccount({ $0.lastSyncDate = now }) {
                        unlockedAccount = updated
                    }
                    let outcome = SyncOutcome(
                        skippedUnchanged: true,
                        cipherCount: cachedItemsByID.count,
                        folderCount: cachedFolders.count,
                        syncedAt: now,
                        revisionDate: localRevision
                    )
                    emit(.syncCompleted(outcome))
                    return outcome
                }

                let response = try await client.sync(excludeDomains: false)
                try requireEpoch(expectedEpoch)

                guard response.hasCompleteCiphers else {
                    throw VaultCoreError.conflict("Server returned an incomplete sync inventory; local vault preserved.")
                }

                let personalCiphers = response.ciphers.filter { $0.organizationId == nil }
                let personalFolders = response.folders
                let items = try await VaultCrypto.buildItemIndicesOffloaded(from: personalCiphers, using: userKey)
                try requireEpoch(expectedEpoch)

                let equivalentDomains = Self.extractEquivalentDomains(from: response.domains)
                let now = Date()

                let syncResult = try await database.saveVaultSync(
                    ciphers: personalCiphers,
                    folders: personalFolders,
                    sends: response.sends,
                    equivalentDomains: equivalentDomains,
                    lastSyncDate: now,
                    lastRevisionDate: preSyncRevision,
                    accountName: response.profile.name,
                    securityStamp: response.profile.securityStamp
                )
                try requireEpoch(expectedEpoch)

                applyProjections(
                    items: items,
                    folders: personalFolders,
                    sends: response.sends,
                    serverBaseURL: account.serverURL,
                    userKey: userKey
                )
                lastLoadedDBRevision = syncResult.mutationRevision
                if let updatedAccount = syncResult.account {
                    unlockedAccount = updatedAccount
                }

                let outcome = SyncOutcome(
                    skippedUnchanged: false,
                    cipherCount: items.count,
                    folderCount: cachedFolders.count,
                    syncedAt: now,
                    revisionDate: preSyncRevision
                )
                emit(.vaultChanged)
                emit(.syncCompleted(outcome))

                await publishCredentialIdentities()
                await sshAgentManager.refreshPublicIdentities()
                return outcome
            } catch {
                let mapped = VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
                if mapped != .cancelled { lastSyncError = mapped.localizedDescription }
                throw mapped
            }
        }
    }

    private static func extractEquivalentDomains(from domains: DomainsResponse?) -> [[String]] {
        var groups: [[String]] = domains?.equivalentDomains ?? []
        if let global = domains?.globalEquivalentDomains {
            for entry in global where !entry.excluded && !entry.domains.isEmpty {
                groups.append(entry.domains)
            }
        }
        return groups
    }
}
