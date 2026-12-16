import Foundation
import VaultPrimitives

/// Single-active personal vault sync service with per-account single-flight coalescing.
///
/// Checks `/api/accounts/revision-date` before pulling `/api/sync`, skips remote organization
/// ciphers (`organizationId != nil`), detects server `profile.key` rotations, recovers cleanly
/// from corrupted local cache files, and persists updates atomically into `VaultFileStore`.
public actor VaultSyncService {
    private let fileStore: VaultFileStore
    private var inFlightSyncs: [String: (forceFull: Bool, task: Task<SyncOutcome, Error>)] = [:]

    public init(fileStore: VaultFileStore) {
        self.fileStore = fileStore
    }

    public func syncIfNeeded(
        account: StoredAccount,
        generation: UInt64,
        apiClient: BitwardenAPIClient,
        forceFullSync: Bool = false
    ) async throws -> SyncOutcome {
        // Coalesce concurrent sync calls for the same account unless a caller escalates to forceFullSync.
        if let existing = inFlightSyncs[account.id], (!forceFullSync || existing.forceFull) {
            return try await existing.task.value
        }

        let task = Task<SyncOutcome, Error> {
            try await Self.performSync(
                fileStore: fileStore,
                account: account,
                generation: generation,
                apiClient: apiClient,
                forceFullSync: forceFullSync
            )
        }
        inFlightSyncs[account.id] = (forceFullSync, task)
        defer {
            if inFlightSyncs[account.id]?.task == task {
                inFlightSyncs.removeValue(forKey: account.id)
            }
        }
        return try await task.value
    }

    private static func performSync(
        fileStore: VaultFileStore,
        account: StoredAccount,
        generation: UInt64,
        apiClient: BitwardenAPIClient,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        // `vault-cache.json` is strictly a rebuildable server mirror; recover from corrupt disk JSON
        // by treating it as empty so `/api/sync` rebuilds it cleanly.
        let existingCache = (try? await fileStore.loadVaultCache(accountID: account.id)) ?? VaultCache()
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
                        // Mutate atomically against the latest cache so concurrent local mutations
                        // committed while `revisionDate` was in flight are never overwritten.
                        let counts = try await fileStore.mutateVaultCache(accountID: account.id) { cache in
                            cache.syncState.lastSyncDate = now
                            return (cache.ciphers.count, cache.folders.count)
                        }
                        return SyncOutcome(
                            accountID: account.id,
                            skippedUnchanged: true,
                            fullSyncPerformed: false,
                            cipherCount: counts.0,
                            folderCount: counts.1,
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

        // 3. Detect server-side protected UserKey rotation & update profile metadata atomically
        // without clobbering concurrent biometric or session-status changes.
        let serverKey = syncResponse.profile.key?.stringValue
        let keyChanged = (serverKey?.isEmpty == false) && (serverKey != account.protectedUserKey)
        let serverName = syncResponse.profile.name
        let serverStamp = syncResponse.profile.securityStamp
        _ = try await fileStore.mutateAccount(id: account.id) { stored in
            if let serverKey, !serverKey.isEmpty, serverKey != stored.protectedUserKey {
                stored.protectedUserKey = serverKey
            }
            if let serverName {
                stored.name = serverName
            }
            if let serverStamp {
                stored.securityStamp = serverStamp
            }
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
