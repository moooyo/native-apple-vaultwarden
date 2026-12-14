import Foundation
import VaultCoreAPI
import VaultPrimitives

extension AccountEngine {
    func cancelSearchPass() {
        searchPass?.task.cancel()
        searchPass = nil
        searchProgress = nil
        invalidateSearchIndex()
    }

    func indexStatus(for lease: AccountSessionLease) throws -> SearchIndexStatus {
        guard !searchSuspended, sessionLease?.matches(lease) == true else { throw VaultCoreError.locked }
        if let searchProgress { return searchProgress }
        return syncedIndexGeneration == indexGeneration && searchIndexDatabase != nil
            ? .ready : .rebuilding(completed: 0, total: 0)
    }

    func reportSearchProgress(_ completed: Int, total: Int, pass: UUID) {
        guard searchPass?.id == pass else { return }
        searchProgress = .rebuilding(completed: completed, total: total)
    }

    func checkSearchCoverage(_ revision: UInt64, lease: AccountSessionLease) throws {
        let status = try indexStatus(for: lease)
        guard coveredVaultRevision == revision, coveredMaterializationID != nil else {
            if status == .ready {
                invalidateSearchIndex()
            } else if searchPass == nil, metadataCache != nil {
                // Keep `.unavailable` status intact, but drop cached folder/organization/collection
                // metadata when an unobserved source mutation advances the search watermark.
                invalidateMetadata()
            }
            return
        }
    }

    func freshMetadataCache(for searchRevision: UInt64) -> VaultContainer.SnapshotMetadataCache? {
        guard coveredVaultRevision == searchRevision, coveredMaterializationID != nil else { return nil }
        return metadataCache
    }

    func failSearchRead(generation: UInt64, lease: AccountSessionLease) {
        guard !searchSuspended, sessionLease?.matches(lease) == true, generation == indexGeneration, searchPass == nil else { return }
        invalidateSearchIndex()
        searchProgress = .unavailable
    }

    /// One worker for all scenes and synchronous consumers. The token protects
    /// completion against an old task returning after lock, relogin or suspension.
    func startSearchPass(core: VaultContainer, lease: AccountSessionLease, retry: Bool = false,
                         force: Bool = false) throws -> Task<Void, Error>? {
        let status = try indexStatus(for: lease)
        if let searchPass { return searchPass.task }
        if !force && (status == .ready || (status == .unavailable && !retry)) { return nil }
        let reset = status == .unavailable
        let token = UUID()
        searchProgress = .rebuilding(completed: 0, total: 0)
        syncedIndexGeneration = nil
        let task = Task<Void, Error>(priority: .utility) { [self] in
            do {
                try await indexWriteGate.run {
                    try await core.reconcileSearchIndex(engine: self, lease: lease, pass: token, reset: reset)
                }
                guard searchPass?.id == token else { throw CancellationError() }
                searchPass = nil
                searchProgress = nil
            } catch {
                if searchPass?.id == token {
                    searchPass = nil
                    syncedIndexGeneration = nil
                    searchProgress = .unavailable
                }
                throw error
            }
        }
        searchPass = (token, task)
        return task
    }

    func takeIndexForRepair(pass: UUID) throws -> VaultSearchIndexDatabase? {
        guard searchPass?.id == pass else { throw CancellationError() }
        let current = searchIndexDatabase
        searchIndexDatabase = nil
        invalidateSearchIndex()
        return current
    }
}

extension VaultContainer: SearchRecoveryServicing {
    public nonisolated func searchIndexStatus(accountID: String) async throws -> SearchIndexStatus {
        let lease = try await activeLease(for: accountID)
        let engine = accountEngine(for: accountID)
        _ = try await engine.indexStatus(for: lease)
        let revision = try await database.committedSearchRevision(accountID: accountID)
        try await engine.checkSearchCoverage(revision, lease: lease)
        return try await startInteractiveSearch(lease: lease)
    }

    public nonisolated func retrySearchIndex(accountID: String) async throws {
        let lease = try await activeLease(for: accountID)
        _ = try await accountEngine(for: accountID).startSearchPass(core: self, lease: lease, retry: true)
    }

    private nonisolated func startInteractiveSearch(lease: AccountSessionLease) async throws -> SearchIndexStatus {
        try Task.checkCancellation()
        guard let engine = existingAccountEngine(for: lease.accountID) else { throw VaultCoreError.locked }
        _ = try await engine.startSearchPass(core: self, lease: lease)
        return try await engine.indexStatus(for: lease)
    }

    /// A failed derived read can fall back; an invalid request, cancellation,
    /// locked account or failed authoritative read must never masquerade as one.
    private nonisolated func interactiveRead<T: Sendable>(
        lease: AccountSessionLease,
        indexed: (VaultSearchIndexDatabase) async throws -> T,
        direct: (SearchIndexStatus) async throws -> T
    ) async throws -> T {
        let engine = accountEngine(for: lease.accountID)
        let revision = try await database.committedSearchRevision(accountID: lease.accountID)
        try await engine.checkSearchCoverage(revision, lease: lease)
        var status = try await startInteractiveSearch(lease: lease)
        let state = await engine.currentIndexState()
        if status == .ready, state.syncedGeneration == state.generation, let db = state.indexDB {
            do {
                let result = try await indexed(db)
                try Task.checkCancellation()
                let current = try await database.committedSearchRevision(accountID: lease.accountID)
                try await engine.checkSearchCoverage(current, lease: lease)
                if try await engine.indexStatus(for: lease) == .ready,
                   await engine.currentIndexState().generation == state.generation { return result }
            } catch {
                try Task.checkCancellation()
                if let error = error as? VaultCoreError, case .storage = error {
                    await engine.failSearchRead(generation: state.generation, lease: lease)
                } else if error is VaultStorageError {
                    await engine.failSearchRead(generation: state.generation, lease: lease)
                } else { throw error }
            }
            status = try await startInteractiveSearch(lease: lease)
        }
        // Never label a direct page as indexed, even if the worker just finished.
        let result = try await direct(status == .ready ? .rebuilding(completed: 0, total: 0) : status)
        try Task.checkCancellation()
        guard try await database.accepts(lease) else { throw VaultCoreError.locked }
        _ = try await engine.indexStatus(for: lease)
        return result
    }

    public nonisolated func interactiveSummaries(accountID: String, request: SummaryQueryRequest) async throws -> InteractiveSummaryPage {
        if case let .bound(owner, _, _, _) = request.cursor, owner != accountID {
            throw VaultCoreError.invalidInput("Account changed during pagination.")
        }
        let lease = try await activeLease(for: accountID)
        return try await interactiveRead(lease: lease) { db in
            let page = try await indexedSummaries(accountID: accountID, request: request, indexDB: db)
            return InteractiveSummaryPage(page: page, status: .ready)
        } direct: { status in
            if request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false {
                return InteractiveSummaryPage(page: SummaryPageResponse(items: [], didRestartPagination: request.cursor != nil), status: status)
            }
            for _ in 0..<3 {
                let batch = try await database.directBrowse(lease: lease, request: request)
                let items = try await directSummaries(batch.rows, accountID: accountID)
                guard try await database.vaultRevisionState(accountID: accountID).revision == batch.revision else { continue }
                return InteractiveSummaryPage(page: SummaryPageResponse(
                    items: items, nextCursor: batch.cursor, totalMatchedCount: batch.total,
                    didRestartPagination: batch.restarted), status: status)
            }
            throw VaultCoreError.conflict("The vault changed while browsing. Refresh the list.")
        }
    }

    public nonisolated func interactiveVaultOverview(accountID: String) async throws -> VaultOverview {
        let lease = try await activeLease(for: accountID)
        return try await interactiveRead(lease: lease) { db in
            let stats = try await db.overviewStats(accountID: accountID, previewLimit: 20)
            return try await makeOverview(accountID: accountID, stats: stats)
        } direct: { _ in
            for _ in 0..<3 {
                try Task.checkCancellation()
                let revision = try await database.vaultRevisionState(accountID: accountID).revision
                let counts = try await database.directOverviewCounts(accountID: accountID)
                let pinned = try await database.directBrowse(lease: lease, request: .init(favoritesOnly: true, limit: 20))
                let recent = try await database.directBrowse(lease: lease, request: .init(limit: 20))
                let stats = try await SearchIndexOverviewStats(
                    totalActiveCount: counts.active, pinnedCount: counts.pinned, codesCount: counts.codes,
                    unfiledCount: counts.unfiled, archivedCount: counts.archived, trashedCount: counts.trashed,
                    typeCounts: counts.byType, activeCountByFolder: counts.byFolder,
                    pinnedSummaries: directSummaries(pinned.rows, accountID: accountID),
                    recentActiveSummaries: directSummaries(recent.rows, accountID: accountID)
                )
                let overview = try await makeOverview(accountID: accountID, stats: stats)
                if try await database.vaultRevisionState(accountID: accountID).revision == revision { return overview }
            }
            throw VaultCoreError.conflict("The vault changed while loading counts. Refresh the list.")
        }
    }

    private nonisolated func directSummaries(_ rows: [CipherRow], accountID: String) async throws -> [CipherSummary] {
        guard !rows.isEmpty else { return [] }
        try Task.checkCancellation()
        let flags = try await database.directPendingFlags(accountID: accountID, ids: rows.map(\.id))
        let inputs = try rows.compactMap { row in
            do {
                return try Self.makeCipherRecordInput(from: row, hasPendingChanges: flags.ids.contains(row.id),
                                                      pendingIssue: flags.issues[row.id])
            } catch VaultCoreError.crypto { return nil }
        }
        let items = try await keyring.decryptSummaries(accountID: accountID, records: inputs, onMissingKey: .placeholder())
        guard items.count != rows.count else { return items }
        // A malformed encrypted name must not hide the rest of the page or
        // allow an incomplete index to report success. Keep the row in place.
        let readable = Dictionary(uniqueKeysWithValues: items.map { ($0.id, $0) })
        return try rows.map { row in
            if let item = readable[row.id] { return item }
            guard let type = CipherType(rawValue: row.type) else { throw VaultStorageError.notFound }
            return CipherSummary(id: row.id, accountID: accountID, type: type, name: "[Unreadable Item]",
                                 folderID: row.folderID, organizationID: row.organizationID,
                                 favorite: row.favorite, reprompt: row.reprompt,
                                 revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? .distantPast,
                                 deletedDate: row.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                                 archivedDate: row.archivedDate.flatMap(BitwardenJSON.parseISO8601Date),
                                 hasPendingChanges: flags.ids.contains(row.id), pendingIssue: flags.issues[row.id])
        }
    }
}
