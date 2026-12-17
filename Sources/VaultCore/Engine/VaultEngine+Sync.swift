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
                let items = try VaultCrypto.buildItemIndices(from: personalCiphers, using: userKey)
                try requireEpoch(expectedEpoch)

                let equivalentDomains = Self.extractEquivalentDomains(from: response.domains)
                let now = Date()
                let syncState = VaultSyncState(lastSyncDate: now, lastRevisionDate: preSyncRevision)

                try await database.saveVaultSync(
                    ciphers: personalCiphers,
                    folders: personalFolders,
                    equivalentDomains: equivalentDomains,
                    syncState: syncState
                )
                try requireEpoch(expectedEpoch)

                var map: [String: VaultItemIndex] = Dictionary(minimumCapacity: items.count)
                var folderCounts: [String: Int] = [:]
                for item in items {
                    map[item.id] = item
                    if item.isActive, let fid = item.folderID {
                        folderCounts[fid, default: 0] += 1
                    }
                }
                cachedItemsByID = map
                cachedFolders = personalFolders
                    .map { VaultCrypto.decryptFolder($0, itemCount: folderCounts[$0.id] ?? 0, using: userKey) }
                    .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
                projectionRevision &+= 1

                if var acct = unlockedAccount {
                    acct.lastSyncDate = now
                    acct.lastRevisionDate = preSyncRevision
                    if let name = response.profile.name { acct.name = name }
                    if let stamp = response.profile.securityStamp { acct.securityStamp = stamp }
                    try? await database.saveAccount(acct)
                    unlockedAccount = acct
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
                let mapped = VaultCoreError.map(error)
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
