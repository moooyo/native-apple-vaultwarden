import Foundation
import VaultPrimitives

/// Single-active personal vault sync service with per-account single-flight coalescing.
///
/// Checks `/api/accounts/revision-date` before pulling `/api/sync`, skips remote organization
/// ciphers (`organizationId != nil`), detects server `profile.key` rotations, recovers cleanly
/// from corrupted local cache files, and persists updates atomically into `VaultFileStore`.
public actor VaultSyncService {
    private struct SyncKey: Hashable {
        let accountID: String
        let generation: UInt64
    }

    private let fileStore: VaultSQLiteStore
    private var inFlightSyncs: [SyncKey: (forceFull: Bool, task: Task<SyncOutcome, Error>)] = [:]

    public init(fileStore: VaultSQLiteStore) {
        self.fileStore = fileStore
    }

    public func syncIfNeeded(
        account: StoredAccount,
        generation: UInt64,
        apiClient: BitwardenAPIClient,
        forceFullSync: Bool = false
    ) async throws -> SyncOutcome {
        let key = SyncKey(accountID: account.id, generation: generation)
        // Coalesce concurrent sync calls for the same (account, generation). When escalating
        // from a lightweight revision check to `forceFullSync`, cancel and await the prior task
        // first so two sync tasks can NEVER race to write SQLite `saveVaultCache`.
        if let existing = inFlightSyncs[key] {
            if !forceFullSync || existing.forceFull {
                return try await existing.task.value
            }
            existing.task.cancel()
            _ = try? await existing.task.value
            try Task.checkCancellation()
            if let raced = inFlightSyncs[key], raced.forceFull {
                return try await raced.task.value
            }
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
        inFlightSyncs[key] = (forceFullSync, task)
        defer {
            if inFlightSyncs[key]?.task == task {
                inFlightSyncs.removeValue(forKey: key)
            }
        }
        return try await task.value
    }

    private static func performSync(
        fileStore: VaultSQLiteStore,
        account: StoredAccount,
        generation: UInt64,
        apiClient: BitwardenAPIClient,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        let syncMeta = (try? await fileStore.loadSyncMetadata(accountID: account.id)) ?? (syncState: VaultSyncState(), equivalentDomains: [])
        let now = Date()

        // 1. Cheap revision-date pre-check when not forcing a full sync.
        var remoteRevisionString: String?
        if !forceFullSync, let localRevision = syncMeta.syncState.lastRevisionDate {
            do {
                let revResponse = try await apiClient.revisionDate(
                    accountID: account.id,
                    generation: generation
                )
                if let remoteDate = revResponse.revisionDate {
                    let formatted = BitwardenJSON.formatISO8601Date(remoteDate)
                    remoteRevisionString = formatted
                    if formatted == localRevision {
                        // Atomically update lastSyncDate in both `accounts` and `local_state.sync_state_json`.
                        try? await fileStore.touchLastSyncDate(now, accountID: account.id)
                        let cipherCount = (try? await fileStore.cipherCount(accountID: account.id)) ?? 0
                        let folderCount = (try? await fileStore.folderCount(accountID: account.id)) ?? 0
                        return SyncOutcome(
                            accountID: account.id,
                            skippedUnchanged: true,
                            fullSyncPerformed: false,
                            cipherCount: cipherCount,
                            folderCount: folderCount,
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

        // 2. Pull full `/api/sync` snapshot and verify inventory completeness before overwriting SQLite.
        let syncResponse = try await apiClient.sync(
            accountID: account.id,
            generation: generation,
            excludeDomains: false
        )
        guard syncResponse.hasCompleteCiphers else {
            throw NetworkingError.decodingFailed("Incomplete /api/sync response: missing ciphers inventory.")
        }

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

        // 4. Filter strictly to personal ciphers (`organizationId == nil`) and preserve any
        // un-drained optimistic `offline-*` ciphers still queued in `outbox_mutations` so a
        // transient drain failure or dead-letter never wipes newly saved AutoFill credentials.
        var personalCiphers: [String: CipherResponse] = [:]
        var skippedOrgCount = 0
        for cipher in syncResponse.ciphers {
            if let orgID = cipher.organizationId, !orgID.isEmpty {
                skippedOrgCount += 1
                continue
            }
            personalCiphers[cipher.id] = cipher
        }

        if let pendingOutbox = try? await fileStore.pendingOutboxMutations(accountID: account.id, entityType: .cipher),
           !pendingOutbox.isEmpty {
            let pendingOfflineIDs = Set(pendingOutbox.map(\.entityID).filter { $0.hasPrefix("offline-") })
            for offlineID in pendingOfflineIDs where personalCiphers[offlineID] == nil {
                if let localCipher = try? await fileStore.cipher(accountID: account.id, id: offlineID) {
                    personalCiphers[offlineID] = localCipher
                }
            }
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
