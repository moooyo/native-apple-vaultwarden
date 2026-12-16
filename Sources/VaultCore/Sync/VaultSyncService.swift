import Foundation
import VaultPrimitives

/// Single-active personal vault sync service.
///
/// Checks `/api/accounts/revision-date` before pulling `/api/sync`, skips remote organization
/// ciphers (`organizationId != nil`), detects server `profile.key` rotations, and persists
/// the resulting E2EE mirror atomically into `VaultFileStore`.
public struct VaultSyncService: Sendable {
    private let fileStore: VaultFileStore

    public init(fileStore: VaultFileStore) {
        self.fileStore = fileStore
    }

    public func syncIfNeeded(
        account: StoredAccount,
        generation: UInt64,
        apiClient: BitwardenAPIClient,
        forceFullSync: Bool = false
    ) async throws -> SyncOutcome {
        let existingCache = try await fileStore.loadVaultCache(accountID: account.id)
        let now = Date()

        // 1. Cheap revision-date pre-check when not forcing a full sync.
        var remoteRevisionString: String?
        if !forceFullSync, let localRevision = existingCache.syncState.lastRevisionDate {
            do {
                let revResponse = try await apiClient.revisionDate(
                    accountID: account.id,
                    generation: generation
                )
                if let remoteDate = revResponse.revisionDate {
                    let formatted = BitwardenJSON.formatISO8601Date(remoteDate)
                    remoteRevisionString = formatted
                    if formatted == localRevision {
                        var updatedCache = existingCache
                        updatedCache.syncState.lastSyncDate = now
                        try await fileStore.saveVaultCache(updatedCache, accountID: account.id)
                        return SyncOutcome(
                            accountID: account.id,
                            skippedUnchanged: true,
                            fullSyncPerformed: false,
                            cipherCount: existingCache.ciphers.count,
                            folderCount: existingCache.folders.count,
                            syncedAt: now
                        )
                    }
                }
            } catch let error as NetworkingError {
                // If revision-date is not supported (404), fall through to full sync;
                // propagate auth/offline/cancelled errors immediately.
                if case .httpStatus(404, _, _) = error {
                    // Fall through to full /api/sync.
                } else {
                    throw error
                }
            }
        }

        // 2. Pull full `/api/sync` snapshot.
        let syncResponse = try await apiClient.sync(
            accountID: account.id,
            generation: generation,
            excludeDomains: false
        )

        // 3. Detect server-side protected UserKey rotation.
        var keyChanged = false
        var updatedAccount = account
        if let serverKey = syncResponse.profile.key?.stringValue,
           !serverKey.isEmpty,
           serverKey != account.protectedUserKey {
            updatedAccount.protectedUserKey = serverKey
            keyChanged = true
        }
        if let serverName = syncResponse.profile.name {
            updatedAccount.name = serverName
        }
        if let serverStamp = syncResponse.profile.securityStamp {
            updatedAccount.securityStamp = serverStamp
        }
        if updatedAccount != account {
            try await fileStore.upsertAccount(updatedAccount, setActive: false)
        }

        // 4. Filter strictly to personal ciphers (`organizationId == nil`).
        var personalCiphers: [String: CipherResponse] = [:]
        var skippedOrgCount = 0
        for cipher in syncResponse.ciphers {
            if let orgID = cipher.organizationId, !orgID.isEmpty {
                skippedOrgCount += 1
                continue
            }
            personalCiphers[cipher.id] = cipher
        }

        var foldersByID: [String: FolderResponse] = [:]
        for folder in syncResponse.folders {
            foldersByID[folder.id] = folder
        }

        // 5. Extract equivalent domain groups.
        let equivalentDomains = Self.extractEquivalentDomains(from: syncResponse.domains)

        // 6. Compute latest revision cursor.
        if remoteRevisionString == nil {
            if let rev = try? await apiClient.revisionDate(accountID: account.id, generation: generation),
               let remoteDate = rev.revisionDate {
                remoteRevisionString = BitwardenJSON.formatISO8601Date(remoteDate)
            } else {
                let latestCipherDate = personalCiphers.values.map(\.revisionDate).max()
                let latestFolderDate = foldersByID.values.map(\.revisionDate).max()
                if let maxDate = [latestCipherDate, latestFolderDate].compactMap({ $0 }).max() {
                    remoteRevisionString = BitwardenJSON.formatISO8601Date(maxDate)
                }
            }
        }

        let newCache = VaultCache(
            ciphers: personalCiphers,
            folders: foldersByID,
            syncState: VaultSyncState(
                lastSyncDate: now,
                lastRevisionDate: remoteRevisionString
            ),
            equivalentDomains: equivalentDomains
        )
        try await fileStore.saveVaultCache(newCache, accountID: account.id)

        return SyncOutcome(
            accountID: account.id,
            skippedUnchanged: false,
            fullSyncPerformed: true,
            cipherCount: personalCiphers.count,
            folderCount: foldersByID.count,
            skippedOrganizationCipherCount: skippedOrgCount,
            droppedMalformedCiphers: syncResponse.droppedCipherErrors.count,
            accountKeyChanged: keyChanged,
            syncedAt: now
        )
    }

    private static func extractEquivalentDomains(from domains: DomainsResponse?) -> [[String]] {
        guard let domains else { return [] }
        var groups: [[String]] = []
        if let custom = domains.equivalentDomains {
            for group in custom {
                let normalized = group
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                    .filter { !$0.isEmpty }
                if normalized.count >= 2 {
                    groups.append(normalized)
                }
            }
        }
        if let global = domains.globalEquivalentDomains {
            for entry in global where !entry.excluded {
                let normalized = entry.domains
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() }
                    .filter { !$0.isEmpty }
                if normalized.count >= 2 {
                    groups.append(normalized)
                }
            }
        }
        return groups
    }
}
