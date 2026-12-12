import Foundation
import VaultCrypto
import VaultGenerators
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultSecurityBridge
import VaultStorage
import VaultSync

extension VaultContainer {
    // MARK: - Summary-First Vault & Unified Search

    public func vaultSnapshot(
        accountID: String,
        scope: VaultScope
    ) async throws -> VaultSnapshot {
        try await requireUnlocked(accountID: accountID)

        let all = try await cachedAllSummaries(accountID: accountID)
        let scopedSummaries = Self.filterSummaries(all, by: scope)

        // Compute active item count per folder and hidden-scope counts in one pass.
        var activeCountByFolder: [String: Int] = [:]
        var archivedCount = 0
        var trashedCount = 0
        for summary in all {
            if summary.isActive {
                if let folderID = summary.folderID {
                    activeCountByFolder[folderID, default: 0] += 1
                }
            } else if summary.isArchived {
                archivedCount += 1
            } else if summary.isTrashed {
                trashedCount += 1
            }
        }

        let metadata = try await cachedSnapshotMetadata(accountID: accountID)
        let outboxRows: [OutboxRow]
        do {
            outboxRows = try await database.outbox(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        let folders = metadata.folders.map { folder in
            FolderSummary(
                id: folder.id,
                accountID: folder.accountID,
                name: folder.name,
                itemCount: activeCountByFolder[folder.id] ?? 0,
                revisionDate: folder.revisionDate
            )
        }

        let pendingOutboxCount = outboxRows.count
        let outboxIssuesCount = outboxRows.filter { $0.issue != nil }.count

        return VaultSnapshot(
            accountID: accountID,
            summaries: scopedSummaries,
            folders: folders,
            organizations: metadata.organizations,
            collections: metadata.collections,
            pendingOutboxCount: pendingOutboxCount,
            outboxIssuesCount: outboxIssuesCount,
            archivedCount: archivedCount,
            trashedCount: trashedCount
        )
    }

    private func cachedSnapshotMetadata(accountID: String) async throws -> SnapshotMetadataCache {
        if let cached = metadataCache[accountID] {
            return cached
        }

        let capturedGeneration = summaryCacheGenerations[accountID] ?? 0
        let folderRows: [FolderRow]
        let orgRows: [OrganizationRow]
        let collectionRows: [CollectionRow]
        do {
            folderRows = try await database.folders(accountID: accountID)
            orgRows = try await database.organizations(accountID: accountID)
            collectionRows = try await database.collections(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        let folderInputs: [(id: String, encName: EncString?, revisionDate: Date)] = folderRows.map { row in
            let encName = row.encName.flatMap { try? EncString(parsing: $0) }
            let revision = BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0)
            return (id: row.id, encName: encName, revisionDate: revision)
        }

        let rawFolders: [FolderSummary]
        do {
            rawFolders = try await keyring.decryptFolderNames(accountID: accountID, folders: folderInputs)
        } catch {
            throw VaultCoreError.map(error)
        }

        let folders = rawFolders
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        let organizations = orgRows
            .map { row in
                OrganizationSummary(
                    id: row.id,
                    accountID: row.accountID,
                    name: row.name ?? "",
                    enabled: row.enabled,
                    status: row.status
                )
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        var collections: [CollectionSummary] = []
        collections.reserveCapacity(collectionRows.count)
        for row in collectionRows {
            let name: String
            if let rawEncName = row.encName,
               let encName = try? EncString(parsing: rawEncName),
               let decrypted = try? await keyring.decryptString(
                   encName,
                   accountID: accountID,
                   organizationID: row.organizationID
               ) {
                name = decrypted
            } else {
                name = "[Unreadable Collection]"
            }
            collections.append(
                CollectionSummary(
                    id: row.id,
                    accountID: row.accountID,
                    organizationID: row.organizationID,
                    name: name
                )
            )
        }
        collections.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        let metadata = SnapshotMetadataCache(
            folders: folders,
            organizations: organizations,
            collections: collections
        )
        if (summaryCacheGenerations[accountID] ?? 0) == capturedGeneration,
           await keyring.isUnlocked(accountID: accountID) {
            metadataCache[accountID] = metadata
        }
        return metadata
    }

    public func searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope,
        typeFilter: CipherType?,
        folderID: String?
    ) async throws -> [CipherSummary] {
        try await requireUnlocked(accountID: accountID)

        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let tokens = trimmed
            .split(whereSeparator: \.isWhitespace)
            .map { Self.foldForSearch(String($0)) }
            .filter { !$0.isEmpty }

        guard !tokens.isEmpty else {
            let all = try await cachedAllSummaries(accountID: accountID)
            var filtered = Self.filterSummaries(all, by: scope)
            if let typeFilter {
                filtered = filtered.filter { $0.type == typeFilter }
            }
            if let folderID {
                filtered = filtered.filter { $0.folderID == folderID }
            }
            return filtered.sorted(by: Self.defaultSummaryOrder)
        }

        let indexed = try await cachedSearchIndex(accountID: accountID)
        let foldedFullQuery = Self.foldForSearch(trimmed)

        var scored: [(summary: CipherSummary, rank: Int)] = []
        scored.reserveCapacity(indexed.count)

        for entry in indexed {
            let summary = entry.summary
            guard Self.matchesScope(summary, scope: scope) else { continue }
            if let typeFilter, summary.type != typeFilter { continue }
            if let folderID, summary.folderID != folderID { continue }

            let matchesAllTokens = tokens.allSatisfy { token in
                entry.foldedName.contains(token)
                    || entry.foldedSubtitle.contains(token)
                    || entry.foldedIconDomain.contains(token)
                    || entry.foldedDomains.contains(where: { $0.contains(token) })
            }
            guard matchesAllTokens else { continue }

            var rank = 0
            if entry.foldedName == foldedFullQuery {
                rank += 100
            } else if entry.foldedName.hasPrefix(foldedFullQuery) {
                rank += 60
            } else if entry.foldedName.contains(foldedFullQuery) {
                rank += 40
            }
            if entry.foldedDomains.contains(where: { $0 == foldedFullQuery || $0.hasPrefix(foldedFullQuery) }) {
                rank += 30
            } else if entry.foldedSubtitle.contains(foldedFullQuery) {
                rank += 20
            }
            if summary.favorite {
                rank += 5
            }
            scored.append((summary, rank))
        }

        scored.sort { lhs, rhs in
            if lhs.rank != rhs.rank {
                return lhs.rank > rhs.rank
            }
            return Self.defaultSummaryOrder(lhs.summary, rhs.summary)
        }
        return scored.map(\.summary)
    }

    // MARK: - Internal Helpers

    func cachedAllSummaries(accountID: String) async throws -> [CipherSummary] {
        if let cached = summaryCache[accountID] {
            return cached
        }

        let capturedGeneration = summaryCacheGenerations[accountID] ?? 0
        let rows: [CipherRow]
        let outboxRows: [OutboxRow]
        do {
            rows = try await database.ciphers(accountID: accountID, scope: .all)
            outboxRows = try await database.outbox(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        var pendingIDs = Set<String>()
        var issueByEntityID: [String: OutboxIssue] = [:]
        for op in outboxRows where op.entityType == .cipher {
            pendingIDs.insert(op.entityID)
            if let issue = op.issue {
                issueByEntityID[op.entityID] = issue
            }
        }

        var inputs: [CipherRecordInput] = []
        inputs.reserveCapacity(rows.count)
        for row in rows {
            if let input = try? Self.makeCipherRecordInput(
                from: row,
                hasPendingChanges: pendingIDs.contains(row.id),
                pendingIssue: issueByEntityID[row.id]
            ) {
                inputs.append(input)
            }
        }

        let summaries: [CipherSummary]
        do {
            summaries = try await keyring.decryptSummaries(
                accountID: accountID,
                records: inputs,
                onMissingKey: .placeholder()
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        // Only populate cache if no concurrent lock/mutation invalidated this generation.
        if (summaryCacheGenerations[accountID] ?? 0) == capturedGeneration,
           await keyring.isUnlocked(accountID: accountID) {
            summaryCache[accountID] = summaries
            summaryCacheFullBuildCounts[accountID, default: 0] += 1
            searchIndexCache.removeValue(forKey: accountID)
        }
        return summaries
    }

    func makeFoldedSearchSummary(_ summary: CipherSummary) -> FoldedSearchSummary {
        FoldedSearchSummary(
            summary: summary,
            foldedName: Self.foldForSearch(summary.name),
            foldedSubtitle: summary.subtitle.map(Self.foldForSearch) ?? "",
            foldedDomains: summary.domains.map(Self.foldForSearch),
            foldedIconDomain: summary.iconDomain.map(Self.foldForSearch) ?? ""
        )
    }

    func cachedSearchIndex(accountID: String) async throws -> [FoldedSearchSummary] {
        if let cached = searchIndexCache[accountID] {
            return cached
        }

        let summaries = try await cachedAllSummaries(accountID: accountID)
        let capturedGeneration = summaryCacheGenerations[accountID] ?? 0
        let index = summaries.map { makeFoldedSearchSummary($0) }

        if (summaryCacheGenerations[accountID] ?? 0) == capturedGeneration,
           await keyring.isUnlocked(accountID: accountID) {
            searchIndexCache[accountID] = index
        }
        return index
    }

    /// Incrementally updates `summaryCache` and `searchIndexCache` for a small set of mutated
    /// cipher IDs in O(k) decryptions instead of rebuilding the entire vault summary cache in O(N).
    /// Falls back safely to full invalidation on concurrent generation races or DB errors.
    func patchSummaryCache(
        accountID: String,
        changedCipherIDs: [String]
    ) async {
        let uniqueIDs = Set(changedCipherIDs)
        guard !uniqueIDs.isEmpty else {
            invalidateSummaryCache(accountID: accountID)
            return
        }

        guard summaryCache[accountID] != nil else {
            summaryCacheGenerations[accountID] = (summaryCacheGenerations[accountID] ?? 0) &+ 1
            searchIndexCache.removeValue(forKey: accountID)
            return
        }

        // Bump generation immediately so any in-flight full rebuild won't overwrite this patch.
        let patchGeneration = (summaryCacheGenerations[accountID] ?? 0) &+ 1
        summaryCacheGenerations[accountID] = patchGeneration

        do {
            let outboxRows = try await database.outbox(accountID: accountID)
            var pendingIDs = Set<String>()
            var issueByEntityID: [String: OutboxIssue] = [:]
            for op in outboxRows where op.entityType == .cipher {
                pendingIDs.insert(op.entityID)
                if let issue = op.issue {
                    issueByEntityID[op.entityID] = issue
                }
            }

            var resolvedIDs = Set<String>()
            var inputs: [CipherRecordInput] = []
            inputs.reserveCapacity(uniqueIDs.count)
            for rawID in uniqueIDs {
                let resolvedID = (try? await database.resolveCipherID(rawID, accountID: accountID)) ?? rawID
                resolvedIDs.insert(rawID)
                resolvedIDs.insert(resolvedID)
                if let row = try await database.cipher(id: resolvedID, accountID: accountID),
                   let input = try? Self.makeCipherRecordInput(
                       from: row,
                       hasPendingChanges: pendingIDs.contains(row.id),
                       pendingIssue: issueByEntityID[row.id]
                   ) {
                    inputs.append(input)
                }
            }

            let updatedSummaries: [CipherSummary]
            if inputs.isEmpty {
                updatedSummaries = []
            } else {
                updatedSummaries = try await keyring.decryptSummaries(
                    accountID: accountID,
                    records: inputs,
                    onMissingKey: .placeholder()
                )
            }

            // Re-verify generation and lock state after async suspension points.
            guard (summaryCacheGenerations[accountID] ?? 0) == patchGeneration,
                  await keyring.isUnlocked(accountID: accountID),
                  var currentSummaries = summaryCache[accountID] else {
                invalidateSummaryCache(accountID: accountID)
                return
            }

            // Remove old entries for changed IDs (including local -> server alias replacements)
            // and append freshly decrypted summaries.
            let updatedIDs = Set(updatedSummaries.map(\.id))
            let removeSet = resolvedIDs.union(updatedIDs)
            currentSummaries.removeAll { removeSet.contains($0.id) }
            currentSummaries.append(contentsOf: updatedSummaries)
            summaryCache[accountID] = currentSummaries

            if var currentIndex = searchIndexCache[accountID] {
                currentIndex.removeAll { removeSet.contains($0.summary.id) }
                currentIndex.append(contentsOf: updatedSummaries.map { makeFoldedSearchSummary($0) })
                searchIndexCache[accountID] = currentIndex
            }
        } catch {
            invalidateSummaryCache(accountID: accountID)
        }
    }

    // MARK: - Static Formatting & Filtering Helpers

    static func filterSummaries(_ summaries: [CipherSummary], by scope: VaultScope) -> [CipherSummary] {
        switch scope {
        case .active:
            return summaries.filter(\.isActive)
        case .archived:
            return summaries.filter(\.isArchived)
        case .trashed:
            return summaries.filter(\.isTrashed)
        case .all:
            return summaries
        }
    }

    private static func matchesScope(_ summary: CipherSummary, scope: VaultScope) -> Bool {
        switch scope {
        case .active:
            summary.isActive
        case .archived:
            summary.isArchived
        case .trashed:
            summary.isTrashed
        case .all:
            true
        }
    }

    private static func foldForSearch(_ value: String) -> String {
        value.folding(options: [.caseInsensitive, .diacriticInsensitive], locale: .current)
    }

    private static func defaultSummaryOrder(_ lhs: CipherSummary, _ rhs: CipherSummary) -> Bool {
        if lhs.favorite != rhs.favorite {
            return lhs.favorite && !rhs.favorite
        }
        let cmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
        if cmp != .orderedSame {
            return cmp == .orderedAscending
        }
        return lhs.id < rhs.id
    }
}
