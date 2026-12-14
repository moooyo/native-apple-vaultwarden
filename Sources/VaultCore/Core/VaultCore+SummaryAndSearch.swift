import CryptoKit
import Foundation
import VaultCoreAPI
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
    private static let hashVersionTag = Data("ov-search-index-v4".utf8)

    static func organizationAccessState(
        for organizationID: String?,
        organizationsByID: [String: OrganizationRow]
    ) -> String? {
        guard let organizationID else { return nil }
        guard let org = organizationsByID[organizationID] else { return "missing" }
        return "\(org.enabled ? 1 : 0):\(org.status):\(org.encOrgKey ?? "")"
    }

    /// Computes a deterministic SHA-256 content hash over all encrypted columns, folder metadata,
    /// organization access state, and outbox state that affect the derived summary + search index
    /// document for `row`.
    public static func contentHash(
        for row: CipherRow,
        folderName: String?,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil,
        organizationAccessState: String? = nil
    ) -> Data {
        var hasher = SHA256()
        hasher.update(data: hashVersionTag)
        var typeLE = Int64(row.type).littleEndian
        withUnsafeBytes(of: &typeLE) { hasher.update(bufferPointer: $0) }
        var favoriteByte: UInt8 = row.favorite ? 1 : 0
        withUnsafeBytes(of: &favoriteByte) { hasher.update(bufferPointer: $0) }
        var pendingByte: UInt8 = hasPendingChanges ? 1 : 0
        withUnsafeBytes(of: &pendingByte) { hasher.update(bufferPointer: $0) }
        updateOptionalField(&hasher, row.accountID)
        updateOptionalField(&hasher, row.id)
        updateOptionalField(&hasher, row.organizationID)
        updateOptionalField(&hasher, organizationAccessState)
        hasher.update(data: Data([row.edit ? 1 : 0, row.viewPassword ? 1 : 0]))
        updateOptionalField(&hasher, pendingIssue?.rawValue)
        updateOptionalField(&hasher, row.encName)
        updateOptionalField(&hasher, row.encNotes)
        updateOptionalField(&hasher, row.encBlob)
        updateOptionalField(&hasher, row.encCipherKey)
        updateOptionalField(&hasher, row.folderID)
        updateOptionalField(&hasher, folderName)
        var repromptLE = Int64(row.reprompt).littleEndian
        withUnsafeBytes(of: &repromptLE) { hasher.update(bufferPointer: $0) }
        updateOptionalField(&hasher, row.revisionDate)
        updateOptionalField(&hasher, row.creationDate)
        updateOptionalField(&hasher, row.deletedDate)
        updateOptionalField(&hasher, row.archivedDate)
        return Data(hasher.finalize())
    }

    /// Builds a `CipherSearchIndexEntry` strictly enforcing the search security allowlist
    /// while populating all non-secret `CipherSummary` columns for SQL pagination.
    public static func build(
        cipherID: String,
        accountID: String = "",
        cipher: PlaintextCipher,
        folderName: String?,
        contentHash: Data,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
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

        let summaryDomains: [String]
        if let login = cipher.login {
            var seen = Set<String>()
            var ordered: [String] = []
            for uriEntry in login.uris {
                if let host = BlindIndex.normalizeDomain(uriEntry.uri)?.host,
                   seen.insert(host).inserted {
                    ordered.append(host)
                }
            }
            summaryDomains = ordered
        } else {
            summaryDomains = []
        }

        let hasTOTP: Bool
        let hasPasskey: Bool
        if let login = cipher.login {
            hasTOTP = !(login.totp?.isEmpty ?? true)
            hasPasskey = !login.passkeys.isEmpty
        } else {
            hasTOTP = false
            hasPasskey = false
        }
        let hasAttachments = !cipher.attachments.isEmpty

        return CipherSearchIndexEntry(
            cipherID: cipherID,
            accountID: accountID,
            contentHash: contentHash,
            scope: resolvedScope,
            cipherType: cipher.type,
            folderID: cipher.folderID,
            organizationID: cipher.organizationID,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            hasTOTP: hasTOTP,
            hasPasskey: hasPasskey,
            hasAttachments: hasAttachments,
            collectionIDs: cipher.collectionIDs,
            domains: summaryDomains,
            iconDomain: summaryDomains.first,
            revisionDate: cipher.revisionDate ?? Date(timeIntervalSince1970: 0),
            creationDate: cipher.creationDate,
            deletedDate: cipher.deletedDate,
            archivedDate: cipher.archivedDate,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue,
            name: name,
            subtitle: subtitle,
            displaySubtitle: subtitle.isEmpty ? nil : subtitle,
            uris: urisText,
            folder: folderText,
            fields: fieldsText,
            notes: notesText,
            nameFolded: SearchTextFolding.fold(name),
            subtitleFolded: SearchTextFolding.fold(subtitle),
            domainsFolded: SearchTextFolding.fold(domainsText)
        )
    }

    /// Builds a `CipherSearchIndexEntry` directly from a zero-secret `SearchDocumentCipher`
    /// produced by `VaultKeyring.decryptSearchDocument` (passwords, TOTP seeds, full card numbers,
    /// CVVs, SSNs, hidden fields, and private keys are never decrypted).
    public static func build(
        cipherID: String,
        accountID: String = "",
        searchDocument doc: SearchDocumentCipher,
        folderName: String?,
        contentHash: Data,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
    ) -> CipherSearchIndexEntry {
        let name = doc.name
        let subtitle = buildSubtitle(for: doc)

        var domainSet = Set<String>()
        var domains: [String] = []
        var uriTokens: [String] = []
        var uriTokenSet = Set<String>()
        var summaryDomainSet = Set<String>()
        var summaryDomains: [String] = []

        for rawURI in doc.loginURIs {
            let normalized = normalizeURIForSearch(rawURI)
            if let domain = normalized.domain, !domain.isEmpty, domainSet.insert(domain).inserted {
                domains.append(domain)
            }
            if let domainAndPath = normalized.domainAndPath,
               !domainAndPath.isEmpty,
               uriTokenSet.insert(domainAndPath).inserted {
                uriTokens.append(domainAndPath)
            }
            if let host = BlindIndex.normalizeDomain(rawURI)?.host,
               summaryDomainSet.insert(host).inserted {
                summaryDomains.append(host)
            }
        }
        for rawRPID in doc.passkeyRPIDs {
            let trimmed = rawRPID.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let normalizedRPID = BlindIndex.normalizeDomain(trimmed)?.host ?? trimmed.lowercased()
            if domainSet.insert(normalizedRPID).inserted {
                domains.append(normalizedRPID)
            }
            if uriTokenSet.insert(normalizedRPID).inserted {
                uriTokens.append(normalizedRPID)
            }
        }

        var fieldParts: [String] = []
        appendIfNonEmpty(doc.cardBrand, to: &fieldParts)
        appendIfNonEmpty(doc.cardholderName, to: &fieldParts)
        appendIfNonEmpty(doc.cardLastFour, to: &fieldParts)
        for value in doc.identitySearchValues {
            appendIfNonEmpty(value, to: &fieldParts)
        }
        appendIfNonEmpty(doc.sshFingerprint, to: &fieldParts)
        appendIfNonEmpty(doc.sshPublicKeyComment, to: &fieldParts)

        let notesText: String
        if doc.reprompt == 0 {
            notesText = doc.notes ?? ""
            for field in doc.customFields {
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
        if doc.deletedDate != nil {
            resolvedScope = .trashed
        } else if doc.archivedDate != nil {
            resolvedScope = .archived
        } else {
            resolvedScope = .active
        }

        return CipherSearchIndexEntry(
            cipherID: cipherID,
            accountID: accountID,
            contentHash: contentHash,
            scope: resolvedScope,
            cipherType: doc.type,
            folderID: doc.folderID,
            organizationID: doc.organizationID,
            favorite: doc.favorite,
            reprompt: doc.reprompt,
            hasTOTP: doc.hasTOTP,
            hasPasskey: doc.hasPasskey,
            hasAttachments: doc.hasAttachments,
            collectionIDs: doc.collectionIDs,
            domains: summaryDomains,
            iconDomain: summaryDomains.first,
            revisionDate: doc.revisionDate,
            creationDate: doc.creationDate,
            deletedDate: doc.deletedDate,
            archivedDate: doc.archivedDate,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue,
            name: name,
            subtitle: subtitle,
            displaySubtitle: subtitle.isEmpty ? nil : subtitle,
            uris: urisText,
            folder: folderText,
            fields: fieldsText,
            notes: notesText,
            nameFolded: SearchTextFolding.fold(name),
            subtitleFolded: SearchTextFolding.fold(subtitle),
            domainsFolded: SearchTextFolding.fold(domainsText)
        )
    }

    /// Fallback summary-only entry when a cipher's organization key is temporarily unavailable.
    public static func buildPlaceholder(
        from summary: CipherSummary,
        contentHash: Data
    ) -> CipherSearchIndexEntry {
        let resolvedScope: VaultScope
        if summary.isTrashed {
            resolvedScope = .trashed
        } else if summary.isArchived {
            resolvedScope = .archived
        } else {
            resolvedScope = .active
        }
        let subtitleText = summary.subtitle ?? ""
        return CipherSearchIndexEntry(
            cipherID: summary.id,
            accountID: summary.accountID,
            contentHash: contentHash,
            scope: resolvedScope,
            cipherType: summary.type,
            folderID: summary.folderID,
            organizationID: summary.organizationID,
            favorite: summary.favorite,
            reprompt: summary.reprompt,
            hasTOTP: summary.hasTOTP,
            hasPasskey: summary.hasPasskey,
            hasAttachments: summary.hasAttachments,
            collectionIDs: summary.collectionIDs,
            domains: summary.domains,
            iconDomain: summary.iconDomain,
            revisionDate: summary.revisionDate,
            creationDate: summary.creationDate,
            deletedDate: summary.deletedDate,
            archivedDate: summary.archivedDate,
            hasPendingChanges: summary.hasPendingChanges,
            pendingIssue: summary.pendingIssue,
            name: summary.name,
            subtitle: subtitleText,
            displaySubtitle: summary.subtitle,
            uris: "",
            folder: "",
            fields: "",
            notes: "",
            nameFolded: SearchTextFolding.fold(summary.name),
            subtitleFolded: SearchTextFolding.fold(subtitleText),
            domainsFolded: SearchTextFolding.fold(summary.domains.joined(separator: " "))
        )
    }

    // MARK: - Private Normalization Helpers

    private static func buildSubtitle(for doc: SearchDocumentCipher) -> String {
        switch doc.type {
        case .login:
            return doc.loginUsername ?? ""
        case .card:
            let brand = doc.cardBrand?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
            let last4 = doc.cardLastFour
            if !brand.isEmpty, let last4 {
                return "\(brand) •••• \(last4)"
            }
            if !brand.isEmpty {
                return brand
            }
            if let last4 {
                return "•••• \(last4)"
            }
            return doc.cardholderName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        case .identity:
            let nameParts = [doc.identityFirstName, doc.identityMiddleName, doc.identityLastName]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            if !nameParts.isEmpty {
                return nameParts.joined(separator: " ")
            }
            if let email = doc.identityEmail?.trimmingCharacters(in: .whitespacesAndNewlines), !email.isEmpty {
                return email
            }
            return doc.identityUsername?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        case .secureNote:
            return ""
        case .sshKey:
            return doc.sshFingerprint ?? ""
        }
    }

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

    // MARK: - SQL-Backed Overview & Cursor-Paginated Queries

    /// Returns a compact (~1–2 KiB) SQL-aggregated overview of sidebar badge counts, decrypted
    /// folders/organizations/collections, outbox status, and top pinned/recent active items.
    /// Executes strictly on `accountID`'s isolated `AccountEngine`.
    public nonisolated func vaultOverview(accountID: String) async throws -> VaultOverview {
        let engine = accountEngine(for: accountID)
        return try await engine.run { _ in
            let lease = try await self.activeLease(for: accountID)
            let indexDB = try await self.ensureSearchIndexSynced(engine: engine, lease: lease)
            let stats = try await indexDB.overviewStats(accountID: accountID, previewLimit: 20)
            let overview = try await self.makeOverview(accountID: accountID, stats: stats)
            _ = try await engine.indexStatus(for: lease)
            return overview
        }
    }

    nonisolated func makeOverview(accountID: String, stats: SearchIndexOverviewStats) async throws -> VaultOverview {
        let metadata = try await cachedSnapshotMetadata(accountID: accountID)
        let counts = try await database.overviewPendingCounts(accountID: accountID)
        let folders = metadata.folders.map { folder in
            FolderSummary(
                id: folder.id,
                accountID: folder.accountID,
                name: folder.name,
                itemCount: stats.activeCountByFolder[folder.id] ?? 0,
                revisionDate: folder.revisionDate
            )
        }

        return VaultOverview(
            accountID: accountID,
            totalActiveCount: stats.totalActiveCount,
            pinnedCount: stats.pinnedCount,
            codesCount: stats.codesCount,
            unfiledCount: stats.unfiledCount,
            archivedCount: stats.archivedCount,
            trashedCount: stats.trashedCount,
            typeCounts: stats.typeCounts,
            folders: folders,
            organizations: metadata.organizations,
            collections: metadata.collections,
            pendingOutboxCount: counts.pending,
            outboxIssuesCount: counts.issues,
            pinnedSummaries: stats.pinnedSummaries,
            recentActiveSummaries: stats.recentActiveSummaries
        )
    }

    /// Executes a bounded filter/sort/search query against the per-account `HKDF(UserKey)`-encrypted
    /// `VaultSearchIndexDatabase` WAL read pool on `accountID`'s isolated `AccountEngine`.
    public nonisolated func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        let engine = accountEngine(for: accountID)
        return try await engine.run { _ in
            let lease = try await self.activeLease(for: accountID)
            let indexDB = try await self.ensureSearchIndexSynced(engine: engine, lease: lease)
            let page = try await self.indexedSummaries(accountID: accountID, request: request, indexDB: indexDB)
            _ = try await engine.indexStatus(for: lease)
            return page
        }
    }

    nonisolated func indexedSummaries(accountID: String, request: SummaryQueryRequest,
                                      indexDB: VaultSearchIndexDatabase) async throws -> SummaryPageResponse {
        do {
            var continuation: BoundSummaryPageCursor?
            if case let .bound(owner, fingerprint, revision, position) = request.cursor {
                guard owner == accountID else { throw VaultCoreError.invalidInput("Account changed during pagination.") }
                continuation = BoundSummaryPageCursor(queryFingerprint: fingerprint, indexRevision: revision, cursor: position)
            }
            let response = try await indexDB.queryBoundSummaries(
                accountID: accountID, request: request, boundCursor: continuation
            )
            let next: SummaryPageCursor? = response.nextBoundCursor.map {
                .bound(accountID: accountID, fingerprint: $0.queryFingerprint, revision: $0.indexRevision, position: $0.cursor)
            }
            return SummaryPageResponse(
                items: response.page.items,
                nextCursor: next, totalMatchedCount: response.page.totalMatchedCount,
                isSearchResult: response.page.isSearchResult, didRestartPagination: response.didRestartPagination
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private nonisolated func ensureSearchIndexSynced(engine: AccountEngine, lease: AccountSessionLease) async throws -> VaultSearchIndexDatabase {
        let accountID = lease.accountID
        for _ in 0..<3 {
            try Task.checkCancellation()
            let revision = try await database.committedSearchRevision(accountID: accountID)
            try await engine.checkSearchCoverage(revision, lease: lease)
            if let task = try await engine.startSearchPass(core: self, lease: lease) { try await task.value }
            let status = try await engine.indexStatus(for: lease)
            if status == .unavailable { throw VaultCoreError.storage("Search is unavailable. Retry the local index rebuild.") }
            if status == .ready, let db = await engine.currentSearchIndexDatabase(), await db.isOpen { return db }
        }
        throw VaultCoreError.conflict("Search is catching up with changes.")
    }

    /// Inspection helper returning how many certified bounded delta passes ran for `accountID`.
    package nonisolated func searchIndexDeltaPatchCount(accountID: String) async -> Int {
        guard let engine = existingAccountEngine(for: accountID) else { return 0 }
        return await engine.currentDeltaPatchCount()
    }

    private nonisolated func cachedSnapshotMetadata(
        accountID: String,
        expectedSearchRevision: UInt64? = nil,
        bypassCache: Bool = false
    ) async throws -> SnapshotMetadataCache {
        let engine = accountEngine(for: accountID)
        let searchRevision: UInt64
        if let expectedSearchRevision {
            searchRevision = expectedSearchRevision
        } else {
            searchRevision = try await database.committedSearchRevision(accountID: accountID)
        }
        if !bypassCache, let cached = await engine.freshMetadataCache(for: searchRevision) {
            return cached
        }

        let capturedGeneration = await engine.currentIndexState().generation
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
        if await keyring.isUnlocked(accountID: accountID) {
            await engine.storeMetadataCacheIfGenerationMatches(metadata, expectedGeneration: capturedGeneration)
        }
        return metadata
    }

    /// Incrementally synchronizes the `HKDF(UserKey)`-encrypted `VaultSearchIndexDatabase`
    /// (`cipher_summary` + `cipher_fts`) for `accountID` on its isolated `AccountEngine`,
    /// decrypting ONLY ciphers whose `contentHash` changed and committing backfills in 250-item batches.
    public nonisolated func syncSearchIndex(accountID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let engine = accountEngine(for: accountID)
        if let task = try await engine.startSearchPass(core: self, lease: lease, force: true) {
            try await task.value
        }
    }

    /// Single-worker certified search reconciliation executing inside `engine.indexWriteGate`.
    /// Obtains an authoritative plan from the host `VaultDatabase` for
    /// `(account, lease, materialization, applied low, required high]`:
    /// - `.upToDate`: verified derived stamp matches host cursor triple and required revision.
    /// - `.delta`: bounded certified fast path (`<= 64` distinct local IDs) committed atomically.
    /// - `.rebuild`: batched backfill verified by exact `cipher_id` membership digest before certification.
    nonisolated func reconcileSearchIndex(
        engine: AccountEngine,
        lease: AccountSessionLease,
        pass: UUID,
        reset: Bool
    ) async throws {
        let id = lease.accountID
        if reset, let stale = try await engine.takeIndexForRepair(pass: pass) {
            try await stale.suspendAndClose()
        }
        try Task.checkCancellation()
        let index = try await searchIndexDatabase(engine: engine, lease: lease)
        if reset { try await index.clear() }

        // A generation or source revision can change during preparation, derived commit,
        // or host cursor advancement. Never advertise partial or uncertified coverage.
        for _ in 0..<5 {
            try Task.checkCancellation()
            guard try await database.accepts(lease) else { throw VaultCoreError.locked }
            let generation = await engine.currentIndexState().generation
            let derivedStamp = try await index.currentStamp()
            let plan = try await database.planSearchCoverage(
                accountID: id,
                lease: lease,
                derivedStamp: derivedStamp
            )

            switch plan {
            case .upToDate(let stamp, let requiredRevision):
                try Task.checkCancellation()
                guard try await database.accepts(lease) else { throw VaultCoreError.locked }
                guard try await database.searchRequiredRevision(accountID: id) == requiredRevision else { continue }
                await engine.markSearchIndexSyncedIfGenerationMatches(
                    expectedGeneration: generation,
                    sourceRevision: requiredRevision,
                    materializationID: stamp.materializationID,
                    didFullRebuild: false,
                    didDeltaPatch: false
                )
                if await engine.currentIndexState().syncedGeneration == generation { return }

            case .delta(let expectedStamp, let low, let high, let changedIDs):
                let updatedRows = try await database.searchDeltaRows(accountID: id, ids: changedIDs)
                let flags = try await database.directPendingFlags(accountID: id, ids: changedIDs)

                var folderNameByID: [String: String] = [:]
                if updatedRows.contains(where: { $0.folderID != nil }) {
                    if let cachedMeta = await engine.currentMetadataCache() {
                        folderNameByID = Dictionary(
                            uniqueKeysWithValues: cachedMeta.folders.map { ($0.id, $0.name) }
                        )
                    } else {
                        let loadedMeta = try await cachedSnapshotMetadata(
                            accountID: id,
                            expectedSearchRevision: high
                        )
                        folderNameByID = Dictionary(
                            uniqueKeysWithValues: loadedMeta.folders.map { ($0.id, $0.name) }
                        )
                    }
                }

                var organizationsByID: [String: OrganizationRow] = [:]
                if updatedRows.contains(where: { $0.organizationID != nil }) {
                    let orgRows = try await database.organizations(accountID: id)
                    organizationsByID = Dictionary(uniqueKeysWithValues: orgRows.map { ($0.id, $0) })
                }

                var entries: [CipherSearchIndexEntry] = []
                entries.reserveCapacity(updatedRows.count)
                for row in updatedRows {
                    try Task.checkCancellation()
                    let folderName = row.folderID.flatMap { folderNameByID[$0] }
                    let hasPending = flags.ids.contains(row.id)
                    let issue = flags.issues[row.id]
                    let orgState = SearchIndexDocumentBuilder.organizationAccessState(
                        for: row.organizationID,
                        organizationsByID: organizationsByID
                    )
                    let hash = SearchIndexDocumentBuilder.contentHash(
                        for: row,
                        folderName: folderName,
                        hasPendingChanges: hasPending,
                        pendingIssue: issue,
                        organizationAccessState: orgState
                    )
                    guard let entry = await buildSearchIndexEntryBestEffort(
                        accountID: id,
                        row: row,
                        folderName: folderName,
                        contentHash: hash,
                        hasPendingChanges: hasPending,
                        pendingIssue: issue
                    ) else { throw VaultCoreError.storage("Unable to build a vault summary.") }
                    entries.append(entry)
                }

                let updatedRowIDs = Set(updatedRows.map(\.id))
                let removedIDs = changedIDs.filter { !updatedRowIDs.contains($0) }

                // Validate revision and context before writing to the derived store;
                // discard an invalidated delta plan without mutating derived state.
                try Task.checkCancellation()
                guard await engine.currentIndexState().generation == generation else { continue }
                guard try await database.accepts(lease) else { throw VaultCoreError.locked }
                guard try await database.searchRequiredRevision(accountID: id) == high else { continue }

                if let barrier = await engine.currentSearchWorkerBarrier() {
                    try await barrier(.beforeDerivedCommit)
                }

                let newStamp: SearchIndexStamp
                do {
                    newStamp = try await index.applyCertifiedDelta(
                        entries: entries,
                        removingCipherIDs: removedIDs,
                        expectedStamp: expectedStamp,
                        targetSourceRevision: high
                    )
                } catch VaultStorageError.constraintViolation {
                    continue
                }

                if let barrier = await engine.currentSearchWorkerBarrier() {
                    try await barrier(.beforeHostCursorAdvance)
                }

                let advance = try await database.advanceSearchAppliedCursor(
                    accountID: id,
                    lease: lease,
                    expectedLow: low,
                    expectedStamp: expectedStamp,
                    newStamp: newStamp
                )
                guard advance.advanced else { continue }

                try Task.checkCancellation()
                guard try await database.accepts(lease) else { throw VaultCoreError.locked }
                guard advance.currentRequired == high,
                      try await database.searchRequiredRevision(accountID: id) == high else { continue }
                await engine.markSearchIndexSyncedIfGenerationMatches(
                    expectedGeneration: generation,
                    sourceRevision: high,
                    materializationID: newStamp.materializationID,
                    didFullRebuild: false,
                    didDeltaPatch: true
                )
                if await engine.currentIndexState().syncedGeneration == generation { return }

            case .rebuild(let revision):
                let metadata = try await cachedSnapshotMetadata(
                    accountID: id,
                    expectedSearchRevision: revision,
                    bypassCache: true
                )
                let folders = Dictionary(uniqueKeysWithValues: metadata.folders.map { ($0.id, $0.name) })
                let orgRows = try await database.organizations(accountID: id)
                let organizationsByID = Dictionary(uniqueKeysWithValues: orgRows.map { ($0.id, $0) })
                let total = try await database.searchRowCount(accountID: id)
                await engine.reportSearchProgress(0, total: total, pass: pass)

                var hashes = try await index.contentHashes()
                var membership = SearchMembershipDigest()
                var completed = 0
                var after: String?
                var invalidated = false

                while true {
                    try Task.checkCancellation()
                    guard await engine.currentIndexState().generation == generation,
                          try await database.searchRequiredRevision(accountID: id) == revision else {
                        invalidated = true
                        break
                    }
                    let rows = try await database.searchBackfillRows(
                        accountID: id,
                        afterID: after,
                        limit: Self.searchIndexBackfillBatchSize
                    )
                    guard let last = rows.last else { break }
                    let flags = try await database.directPendingFlags(accountID: id, ids: rows.map(\.id))
                    var entries: [CipherSearchIndexEntry] = []
                    for row in rows {
                        try Task.checkCancellation()
                        membership.append(cipherID: row.id)
                        let folder = row.folderID.flatMap { folders[$0] }
                        let hasPending = flags.ids.contains(row.id)
                        let issue = flags.issues[row.id]
                        let orgState = SearchIndexDocumentBuilder.organizationAccessState(
                            for: row.organizationID,
                            organizationsByID: organizationsByID
                        )
                        let hash = SearchIndexDocumentBuilder.contentHash(
                            for: row,
                            folderName: folder,
                            hasPendingChanges: hasPending,
                            pendingIssue: issue,
                            organizationAccessState: orgState
                        )
                        guard hashes.removeValue(forKey: row.id) != hash else { continue }
                        guard let entry = await buildSearchIndexEntryBestEffort(
                            accountID: id, row: row, folderName: folder, contentHash: hash,
                            hasPendingChanges: hasPending, pendingIssue: issue
                        ) else { throw VaultCoreError.storage("Unable to build a vault summary.") }
                        entries.append(entry)
                    }
                    try Task.checkCancellation()
                    guard try await database.searchRequiredRevision(accountID: id) == revision else {
                        invalidated = true
                        break
                    }
                    try await index.upsertEntries(entries)
                    after = last.id
                    completed += rows.count
                    await engine.reportSearchProgress(min(completed, total), total: total, pass: pass)
                    await Task.yield()
                }

                guard !invalidated,
                      completed == total,
                      await engine.currentIndexState().generation == generation,
                      try await database.searchRequiredRevision(accountID: id) == revision else {
                    continue
                }

                let stale = Array(hashes.keys)
                for offset in stride(from: 0, to: stale.count, by: Self.searchIndexBackfillBatchSize) {
                    try Task.checkCancellation()
                    guard try await database.searchRequiredRevision(accountID: id) == revision else {
                        invalidated = true
                        break
                    }
                    try await index.upsertEntries(
                        [],
                        removingCipherIDs: Array(stale[offset...].prefix(Self.searchIndexBackfillBatchSize))
                    )
                }
                guard !invalidated,
                      try await database.searchRequiredRevision(accountID: id) == revision else {
                    continue
                }

                if let barrier = await engine.currentSearchWorkerBarrier() {
                    try await barrier(.beforeDerivedCommit)
                }

                let newMaterializationID = VaultSearchIndexDatabase.nextMaterializationID(
                    excluding: derivedStamp.materializationID
                )
                let newStamp = try await index.finishBackfill(
                    sourceRevision: revision,
                    materializationID: newMaterializationID,
                    expectedCount: completed,
                    expectedMembershipDigest: membership.finalize()
                )

                if let barrier = await engine.currentSearchWorkerBarrier() {
                    try await barrier(.beforeHostCursorAdvance)
                }

                let advance = try await database.advanceSearchAppliedCursor(
                    accountID: id,
                    lease: lease,
                    expectedLow: nil,
                    expectedStamp: nil,
                    newStamp: newStamp
                )
                guard advance.advanced else { continue }

                try Task.checkCancellation()
                guard try await database.accepts(lease) else { throw VaultCoreError.locked }
                guard advance.currentRequired == revision,
                      try await database.searchRequiredRevision(accountID: id) == revision else { continue }
                await engine.markSearchIndexSyncedIfGenerationMatches(
                    expectedGeneration: generation,
                    sourceRevision: revision,
                    materializationID: newStamp.materializationID,
                    didFullRebuild: true,
                    didDeltaPatch: false
                )
                if await engine.currentIndexState().syncedGeneration == generation { return }
            }
        }
        throw VaultCoreError.conflict("The vault changed during the index rebuild. Retry when changes settle.")
    }

    // MARK: - Search Notification Wake-Up

    /// Wakes the single per-account search worker after a local mutation.
    /// Caller-supplied `changedCipherIDs` are never trusted as coverage proof: readiness is
    /// invalidated whenever the host search revision moved ahead, and the worker obtains an
    /// authoritative delta or rebuild plan from `VaultDatabase`.
    nonisolated func patchSummaryCache(
        accountID: String,
        changedCipherIDs _: [String]
    ) async {
        guard let engine = existingAccountEngine(for: accountID),
              let lease = await engine.currentSessionLease() else {
            return
        }
        do {
            for _ in 0..<3 {
                try Task.checkCancellation()
                let revision = try await database.committedSearchRevision(accountID: accountID)
                try await engine.checkSearchCoverage(revision, lease: lease)
                let status = try await engine.indexStatus(for: lease)
                if status == .ready || status == .unavailable {
                    return
                }
                if let task = try await engine.startSearchPass(core: self, lease: lease) {
                    try await task.value
                } else {
                    return
                }
            }
        } catch {
            // Never allow a failed or cancelled notification wake-up to leave stale coverage certified.
            if let revision = try? await database.committedSearchRevision(accountID: accountID) {
                try? await engine.checkSearchCoverage(revision, lease: lease)
            } else {
                await engine.invalidateSearchIndex()
            }
        }
    }

    private nonisolated func buildSearchIndexEntryBestEffort(
        accountID: String,
        row: CipherRow,
        folderName: String?,
        contentHash: Data,
        hasPendingChanges: Bool,
        pendingIssue: OutboxIssue?
    ) async -> CipherSearchIndexEntry? {
        guard let input = try? Self.makeCipherRecordInput(
            from: row,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        ) else {
            return nil
        }
        if let searchDoc = try? await keyring.decryptSearchDocument(accountID: accountID, record: input) {
            return SearchIndexDocumentBuilder.build(
                cipherID: row.id,
                accountID: accountID,
                searchDocument: searchDoc,
                folderName: folderName,
                contentHash: contentHash,
                hasPendingChanges: hasPendingChanges,
                pendingIssue: pendingIssue
            )
        }
        // Fallback for items whose organization key is missing so they remain visible as placeholders.
        if let placeholder = try? await keyring.decryptSummaries(
            accountID: accountID,
            records: [input],
            onMissingKey: .placeholder()
        ).first {
            return SearchIndexDocumentBuilder.buildPlaceholder(
                from: placeholder,
                contentHash: contentHash
            )
        }
        return nil
    }
}
