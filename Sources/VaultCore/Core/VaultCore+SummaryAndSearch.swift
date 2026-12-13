import CryptoKit
import Foundation
import VaultPrimitives
import VaultAutoFillEngine

/// Security-enforced allowlist builder for encrypted-at-rest FTS5 full-field search documents.
///
/// Allowlist (indexed):
/// - `name`, username/subtitle, normalized domain & path (query/fragment/userinfo stripped),
///   folder name, card brand / cardholder / last-4 digits only, non-sensitive identity fields,
///   SSH fingerprint & public-key comment (never key body or private key), non-hidden custom
///   field names & values (`type != .hidden` ONLY when `reprompt == 0`), and `notes`
///   (STRICTLY when `reprompt == 0`).
///
/// Denylist (NEVER indexed):
/// - `password`, `totp`, full `card.number`, `card.code` (CVV), `identity.ssn`,
///   `identity.passportNumber`, `identity.licenseNumber`, `sshKey.privateKey`, full SSH public
///   key body, `passkeys[].keyValue`, `type == .hidden` custom fields, `passwordHistory`, and
///   any `notes` or custom fields on `reprompt != 0` items.
public enum SearchIndexDocumentBuilder {
    private static let hashVersionTag = Data("ov-search-index-v2".utf8)

    /// Computes a deterministic SHA-256 content hash over all encrypted columns and metadata
    /// that affect the derived search index document for `row`.
    public static func contentHash(for row: CipherRow, folderName: String?) -> Data {
        var hasher = SHA256()
        hasher.update(data: hashVersionTag)
        var typeLE = Int64(row.type).littleEndian
        withUnsafeBytes(of: &typeLE) { hasher.update(bufferPointer: $0) }
        var favoriteByte: UInt8 = row.favorite ? 1 : 0
        withUnsafeBytes(of: &favoriteByte) { hasher.update(bufferPointer: $0) }
        updateOptionalField(&hasher, row.encName)
        updateOptionalField(&hasher, row.encNotes)
        updateOptionalField(&hasher, row.encBlob)
        updateOptionalField(&hasher, row.encCipherKey)
        updateOptionalField(&hasher, row.folderID)
        updateOptionalField(&hasher, folderName)
        var repromptLE = Int64(row.reprompt).littleEndian
        withUnsafeBytes(of: &repromptLE) { hasher.update(bufferPointer: $0) }
        updateOptionalField(&hasher, row.deletedDate)
        updateOptionalField(&hasher, row.archivedDate)
        return Data(hasher.finalize())
    }

    /// Builds a `CipherSearchIndexEntry` strictly enforcing the search security allowlist.
    public static func build(
        cipherID: String,
        cipher: PlaintextCipher,
        folderName: String?,
        contentHash: Data
    ) -> CipherSearchIndexEntry {
        let name = cipher.name
        let subtitle = buildSubtitle(for: cipher)

        var domainSet = Set<String>()
        var domains: [String] = []
        var uriTokens: [String] = []
        var uriTokenSet = Set<String>()

        if let login = cipher.login {
            for uriEntry in login.uris {
                let normalized = normalizeURIForSearch(uriEntry.uri)
                if let domain = normalized.domain, !domain.isEmpty, domainSet.insert(domain).inserted {
                    domains.append(domain)
                }
                if let domainAndPath = normalized.domainAndPath,
                   !domainAndPath.isEmpty,
                   uriTokenSet.insert(domainAndPath).inserted {
                    uriTokens.append(domainAndPath)
                }
            }
            for passkey in login.passkeys {
                // Never index `passkey.keyValue` (private key material).
                if let rawRPID = passkey.rpID?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !rawRPID.isEmpty {
                    let normalizedRPID = BlindIndex.normalizeDomain(rawRPID)?.host ?? rawRPID.lowercased()
                    if domainSet.insert(normalizedRPID).inserted {
                        domains.append(normalizedRPID)
                    }
                    if uriTokenSet.insert(normalizedRPID).inserted {
                        uriTokens.append(normalizedRPID)
                    }
                }
            }
        }

        var fieldParts: [String] = []

        if let card = cipher.card {
            appendIfNonEmpty(card.brand, to: &fieldParts)
            appendIfNonEmpty(card.cardholderName, to: &fieldParts)
            // Strictly allow ONLY the last 4 digits of a payment card number; never full number or CVV (`code`).
            if let last4 = cardLastFourDigits(card.number) {
                fieldParts.append(last4)
            }
        }

        if let identity = cipher.identity {
            // Strictly allowlist non-sensitive identity attributes; NEVER `ssn`, `passportNumber`, or `licenseNumber`.
            let allowedIdentityValues: [String?] = [
                identity.title,
                identity.firstName,
                identity.middleName,
                identity.lastName,
                identity.username,
                identity.company,
                identity.email,
                identity.phone,
                identity.address1,
                identity.address2,
                identity.address3,
                identity.city,
                identity.state,
                identity.postalCode,
                identity.country,
            ]
            for value in allowedIdentityValues {
                appendIfNonEmpty(value, to: &fieldParts)
            }
        }

        if let sshKey = cipher.sshKey {
            // Index ONLY key fingerprint and public-key trailing comment; NEVER `privateKey` or full public-key body.
            appendIfNonEmpty(sshKey.keyFingerprint, to: &fieldParts)
            if let comment = extractSSHPublicKeyComment(sshKey.publicKey) {
                fieldParts.append(comment)
            }
        }

        // For `reprompt != 0` items, NEVER index notes or custom fields.
        let notesText: String
        if cipher.reprompt == 0 {
            notesText = cipher.notes ?? ""
            for field in cipher.fields where field.type != .hidden {
                appendIfNonEmpty(field.name, to: &fieldParts)
                appendIfNonEmpty(field.value, to: &fieldParts)
            }
        } else {
            notesText = ""
        }

        let urisText = uriTokens.joined(separator: " ")
        let folderText = folderName ?? ""
        let fieldsText = fieldParts.joined(separator: " ")
        let domainsText = domains.joined(separator: " ")

        let resolvedScope: VaultScope
        if cipher.deletedDate != nil {
            resolvedScope = .trashed
        } else if cipher.archivedDate != nil {
            resolvedScope = .archived
        } else {
            resolvedScope = .active
        }

        return CipherSearchIndexEntry(
            cipherID: cipherID,
            contentHash: contentHash,
            scope: resolvedScope,
            cipherType: cipher.type,
            folderID: cipher.folderID,
            favorite: cipher.favorite,
            collectionIDs: cipher.collectionIDs,
            name: name,
            subtitle: subtitle,
            uris: urisText,
            folder: folderText,
            fields: fieldsText,
            notes: notesText,
            nameFolded: SearchTextFolding.fold(name),
            subtitleFolded: SearchTextFolding.fold(subtitle),
            domainsFolded: SearchTextFolding.fold(domainsText)
        )
    }

    // MARK: - Private Normalization Helpers

    private static func buildSubtitle(for cipher: PlaintextCipher) -> String {
        switch cipher.type {
        case .login:
            return cipher.login?.username ?? ""
        case .card:
            guard let card = cipher.card else { return "" }
            let brand = card.brand?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let last4 = cardLastFourDigits(card.number)
            if !brand.isEmpty, let last4 {
                return "\(brand) •••• \(last4)"
            }
            if !brand.isEmpty {
                return brand
            }
            if let last4 {
                return "•••• \(last4)"
            }
            return card.cardholderName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        case .identity:
            guard let identity = cipher.identity else { return "" }
            let nameParts = [identity.firstName, identity.middleName, identity.lastName]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            if !nameParts.isEmpty {
                return nameParts.joined(separator: " ")
            }
            if let email = identity.email?.trimmingCharacters(in: .whitespacesAndNewlines), !email.isEmpty {
                return email
            }
            return identity.username?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        case .secureNote:
            return ""
        case .sshKey:
            return cipher.sshKey?.keyFingerprint ?? ""
        }
    }

    private static func cardLastFourDigits(_ rawNumber: String?) -> String? {
        guard let rawNumber else { return nil }
        let digits = rawNumber.filter(\.isNumber)
        guard digits.count >= 4 else { return nil }
        return String(digits.suffix(4))
    }

    /// Extracts ONLY the trailing comment from an OpenSSH public key (`<algo> <base64-body> [comment]`),
    /// explicitly discarding the base64 key body.
    private static func extractSSHPublicKeyComment(_ rawPublicKey: String?) -> String? {
        guard let rawPublicKey else { return nil }
        let trimmed = rawPublicKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(maxSplits: 2, omittingEmptySubsequences: true, whereSeparator: \.isWhitespace)
        guard parts.count >= 3 else { return nil }
        let comment = String(parts[2]).trimmingCharacters(in: .whitespacesAndNewlines)
        return comment.isEmpty ? nil : comment
    }

    /// Normalizes a URI into `(domain, domainAndPath)` while strictly stripping query strings,
    /// fragments, and embedded userinfo credentials.
    static func normalizeURIForSearch(_ rawURI: String) -> (domain: String?, domainAndPath: String?) {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return (nil, nil) }

        // Strip query string and fragment before parsing so query secrets can never leak.
        let stripped: String
        if let cutIndex = trimmed.firstIndex(where: { $0 == "?" || $0 == "#" }) {
            stripped = String(trimmed[..<cutIndex])
        } else {
            stripped = trimmed
        }
        guard !stripped.isEmpty else { return (nil, nil) }

        let candidate = stripped.contains("://") ? stripped : "https://\(stripped)"
        let normalizedDomain = BlindIndex.normalizeDomain(stripped)?.host

        if let components = URLComponents(string: candidate),
           let rawHost = components.host,
           !rawHost.isEmpty {
            let host = normalizedDomain ?? rawHost.lowercased()
            let path = components.path
            let domainAndPath: String
            if !path.isEmpty && path != "/" {
                domainAndPath = "\(host)\(path)"
            } else {
                domainAndPath = host
            }
            return (host, domainAndPath)
        }

        if let normalizedDomain {
            return (normalizedDomain, normalizedDomain)
        }
        return (nil, nil)
    }

    private static func appendIfNonEmpty(_ value: String?, to parts: inout [String]) {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return
        }
        parts.append(trimmed)
    }

    private static func updateOptionalField(_ hasher: inout SHA256, _ value: String?) {
        if let value {
            var present: UInt8 = 1
            withUnsafeBytes(of: &present) { hasher.update(bufferPointer: $0) }
            let utf8 = Data(value.utf8)
            var lengthLE = UInt64(utf8.count).littleEndian
            withUnsafeBytes(of: &lengthLE) { hasher.update(bufferPointer: $0) }
            hasher.update(data: utf8)
        } else {
            var absent: UInt8 = 0
            withUnsafeBytes(of: &absent) { hasher.update(bufferPointer: $0) }
        }
    }
}

extension VaultContainer {
    private static let searchIndexBackfillBatchSize = 250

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
            // Folder metadata changed or freshly loaded: mark FTS5 index dirty so folder-name changes diff cleanly.
            searchIndexCache.removeValue(forKey: accountID)
        }
        return metadata
    }

    /// Incrementally synchronizes the encrypted SQLCipher FTS5 search index (`cipher_fts` and
    /// `cipher_search_meta`) for `accountID`, decrypting ONLY ciphers whose `contentHash` changed
    /// and committing backfills in 250-item batches so initial unlock is never stalled.
    public func syncSearchIndex(accountID: String) async throws {
        try await requireUnlocked(accountID: accountID)

        let capturedGeneration = summaryCacheGenerations[accountID] ?? 0
        let metadata = try await cachedSnapshotMetadata(accountID: accountID)
        let folderNameByID = Dictionary(
            uniqueKeysWithValues: metadata.folders.map { ($0.id, $0.name) }
        )

        let indexDB = try await searchIndexDatabase(for: accountID)

        let rows: [CipherRow]
        let existingHashes: [String: Data]
        do {
            rows = try await database.ciphers(accountID: accountID, scope: .all)
            existingHashes = try await indexDB.contentHashes()
        } catch {
            throw VaultCoreError.map(error)
        }

        var currentRowIDs = Set<String>()
        currentRowIDs.reserveCapacity(rows.count)
        var changedRows: [(row: CipherRow, folderName: String?, hash: Data)] = []

        for row in rows {
            currentRowIDs.insert(row.id)
            let folderName = row.folderID.flatMap { folderNameByID[$0] }
            let hash = SearchIndexDocumentBuilder.contentHash(for: row, folderName: folderName)
            if existingHashes[row.id] != hash {
                changedRows.append((row, folderName, hash))
            }
        }

        let staleIDs = existingHashes.keys.filter { !currentRowIDs.contains($0) }

        if changedRows.isEmpty {
            if !staleIDs.isEmpty {
                do {
                    try await indexDB.upsertEntries([], removingCipherIDs: staleIDs)
                } catch {
                    throw VaultCoreError.map(error)
                }
            }
            if (summaryCacheGenerations[accountID] ?? 0) == capturedGeneration,
               await keyring.isUnlocked(accountID: accountID) {
                searchIndexCache[accountID] = []
            }
            return
        }

        let batchSize = Self.searchIndexBackfillBatchSize
        var offset = 0
        var pendingRemovals = staleIDs

        while offset < changedRows.count {
            guard await keyring.isUnlocked(accountID: accountID) else {
                throw VaultCoreError.locked
            }

            let end = min(offset + batchSize, changedRows.count)
            let slice = changedRows[offset..<end]

            var batchEntries: [CipherSearchIndexEntry] = []
            batchEntries.reserveCapacity(slice.count)

            for item in slice {
                if let entry = await buildSearchIndexEntryBestEffort(
                    accountID: accountID,
                    row: item.row,
                    folderName: item.folderName,
                    contentHash: item.hash
                ) {
                    batchEntries.append(entry)
                }
            }

            do {
                try await indexDB.upsertEntries(
                    batchEntries,
                    removingCipherIDs: pendingRemovals
                )
            } catch {
                throw VaultCoreError.map(error)
            }
            pendingRemovals = []
            offset = end

            if offset < changedRows.count {
                await Task.yield()
            }
        }

        if (summaryCacheGenerations[accountID] ?? 0) == capturedGeneration,
           await keyring.isUnlocked(accountID: accountID) {
            searchIndexCache[accountID] = []
        }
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

        let summaries = try await cachedAllSummaries(accountID: accountID)
        if searchIndexCache[accountID] == nil || metadataCache[accountID] == nil {
            try await syncSearchIndex(accountID: accountID)
        }

        let indexDB = try await searchIndexDatabase(for: accountID)
        let orderedIDs: [String]
        do {
            orderedIDs = try await indexDB.searchCipherIDs(
                query: trimmed,
                scope: scope,
                typeFilter: typeFilter,
                folderID: folderID
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        guard !orderedIDs.isEmpty else { return [] }

        let summaryByID = Dictionary(
            summaries.map { ($0.id, $0) },
            uniquingKeysWith: { _, latest in latest }
        )

        var results: [CipherSummary] = []
        results.reserveCapacity(orderedIDs.count)
        for id in orderedIDs {
            if let summary = summaryByID[id] {
                results.append(summary)
            }
        }
        return results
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

    /// Incrementally removes deleted cipher IDs from both `summaryCache` and the FTS5 search index.
    func removeSummaryFromCache(
        accountID: String,
        cipherIDs: [String]
    ) async {
        let removeSet = Set(cipherIDs)
        guard !removeSet.isEmpty else { return }

        if var currentSummaries = summaryCache[accountID] {
            currentSummaries.removeAll { removeSet.contains($0.id) }
            summaryCache[accountID] = currentSummaries
        }
        if let indexDB = try? await searchIndexDatabase(for: accountID) {
            try? await indexDB.upsertEntries([], removingCipherIDs: Array(removeSet))
        }
    }

    /// Incrementally updates `summaryCache` and the encrypted FTS5 search index for a small set
    /// of mutated cipher IDs in O(k) decryptions instead of rebuilding the entire vault summary
    /// cache in O(N). Falls back safely to full invalidation on concurrent generation races or DB errors.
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
            var updatedRows: [CipherRow] = []
            var inputs: [CipherRecordInput] = []
            updatedRows.reserveCapacity(uniqueIDs.count)
            inputs.reserveCapacity(uniqueIDs.count)

            for rawID in uniqueIDs {
                let resolvedID = (try? await database.resolveCipherID(rawID, accountID: accountID)) ?? rawID
                resolvedIDs.insert(rawID)
                resolvedIDs.insert(resolvedID)
                if let row = try await database.cipher(id: resolvedID, accountID: accountID) {
                    updatedRows.append(row)
                    if let input = try? Self.makeCipherRecordInput(
                        from: row,
                        hasPendingChanges: pendingIDs.contains(row.id),
                        pendingIssue: issueByEntityID[row.id]
                    ) {
                        inputs.append(input)
                    }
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

            // Incrementally update FTS5 search index for mutated and removed cipher IDs.
            let wasSearchIndexSynced = searchIndexCache[accountID] != nil
            var folderNameByID: [String: String] = [:]
            if updatedRows.contains(where: { $0.folderID != nil }) {
                if let cachedMeta = metadataCache[accountID] {
                    folderNameByID = Dictionary(
                        uniqueKeysWithValues: cachedMeta.folders.map { ($0.id, $0.name) }
                    )
                } else if let loadedMeta = try? await cachedSnapshotMetadata(accountID: accountID) {
                    folderNameByID = Dictionary(
                        uniqueKeysWithValues: loadedMeta.folders.map { ($0.id, $0.name) }
                    )
                }
            }

            var searchEntries: [CipherSearchIndexEntry] = []
            searchEntries.reserveCapacity(updatedRows.count)
            for row in updatedRows {
                let folderName = row.folderID.flatMap { folderNameByID[$0] }
                let hash = SearchIndexDocumentBuilder.contentHash(for: row, folderName: folderName)
                if let entry = await buildSearchIndexEntryBestEffort(
                    accountID: accountID,
                    row: row,
                    folderName: folderName,
                    contentHash: hash
                ) {
                    searchEntries.append(entry)
                }
            }

            let updatedRowIDs = Set(updatedRows.map(\.id))
            let removedIDs = Array(resolvedIDs.subtracting(updatedRowIDs))

            if !searchEntries.isEmpty || !removedIDs.isEmpty {
                let indexDB = try await searchIndexDatabase(for: accountID)
                try await indexDB.upsertEntries(
                    searchEntries,
                    removingCipherIDs: removedIDs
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

            if wasSearchIndexSynced && metadataCache[accountID] != nil {
                searchIndexCache[accountID] = []
            }
        } catch {
            invalidateSummaryCache(accountID: accountID)
        }
    }

    private func buildSearchIndexEntryBestEffort(
        accountID: String,
        row: CipherRow,
        folderName: String?,
        contentHash: Data
    ) async -> CipherSearchIndexEntry? {
        guard let input = try? Self.makeCipherRecordInput(from: row) else {
            return nil
        }
        guard let detail = try? await keyring.decryptDetail(accountID: accountID, record: input) else {
            return nil
        }
        return SearchIndexDocumentBuilder.build(
            cipherID: row.id,
            cipher: detail,
            folderName: folderName,
            contentHash: contentHash
        )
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

    private static func foldForSearch(_ value: String) -> String {
        SearchTextFolding.fold(value)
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
