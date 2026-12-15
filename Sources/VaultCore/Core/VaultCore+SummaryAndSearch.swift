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
    /// and organization access state that affect the derived summary + search index document for `row`.
    public static func contentHash(
        for row: CipherRow,
        folderName: String?,
        organizationAccessState: String? = nil
    ) -> Data {
        var hasher = SHA256()
        hasher.update(data: hashVersionTag)
        var typeLE = Int64(row.type).littleEndian
        withUnsafeBytes(of: &typeLE) { hasher.update(bufferPointer: $0) }
        var favoriteByte: UInt8 = row.favorite ? 1 : 0
        withUnsafeBytes(of: &favoriteByte) { hasher.update(bufferPointer: $0) }
        updateOptionalField(&hasher, row.accountID)
        updateOptionalField(&hasher, row.id)
        updateOptionalField(&hasher, row.organizationID)
        updateOptionalField(&hasher, organizationAccessState)
        hasher.update(data: Data([row.edit ? 1 : 0, row.viewPassword ? 1 : 0]))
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
            revisionDate: cipher.revisionDate ?? Date(timeIntervalSince1970: 0),
            creationDate: cipher.creationDate,
            deletedDate: cipher.deletedDate,
            archivedDate: cipher.archivedDate,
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
        contentHash: Data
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
            revisionDate: doc.revisionDate,
            creationDate: doc.creationDate,
            deletedDate: doc.deletedDate,
            archivedDate: doc.archivedDate,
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
            revisionDate: summary.revisionDate,
            creationDate: summary.creationDate,
            deletedDate: summary.deletedDate,
            archivedDate: summary.archivedDate,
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

/// Contiguous SQLCipher search-revision delta produced by a committed local cipher mutation,
/// enabling `AccountRuntime` to update `InMemoryVaultIndexStore` in place with zero full-vault scan.
struct CommittedCipherDelta: Sendable {
    let previousSearchRevision: UInt64
    let committedSearchRevision: UInt64
    let upsertedRows: [CipherRow]
    let deletedCipherIDs: [String]
}

extension VaultContainer {
    // MARK: - In-Memory Overview & Paginated Queries

    /// Returns a compact overview of sidebar badge counts, decrypted folders/organizations/collections,
    /// and top pinned/recent active items from `accountID`'s reference-backed `InMemoryVaultIndexStore`.
    public func vaultOverview(accountID: String) async throws -> VaultOverview {
        try await withPinnedEngineIfPresent(for: accountID) { engine in
            try await engine.run { runtime in
                let lease = try await self.activeLease(for: accountID)
                let (store, metadata) = try await self.ensureInMemoryIndexSynced(engine: runtime, lease: lease)
                guard runtime.sessionActor.matchesActiveLease(lease),
                      runtime.memoryIndexStore === store else {
                    throw VaultCoreError.locked
                }
                let stats = store.overviewStats(previewLimit: 20)
                return try await self.makeOverview(accountID: accountID, stats: stats, metadata: metadata)
            }
        }
    }

    func makeOverview(
        accountID: String,
        stats: SearchIndexOverviewStats,
        metadata: SnapshotMetadataCache
    ) async throws -> VaultOverview {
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
            pinnedSummaries: stats.pinnedSummaries,
            recentActiveSummaries: stats.recentActiveSummaries
        )
    }

    /// Executes a bounded filter/sort/search query against `accountID`'s unlocked `InMemoryVaultIndexStore`.
    public func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        try await withPinnedEngineIfPresent(for: accountID) { engine in
            try await engine.run { runtime in
                let lease = try await self.activeLease(for: accountID)
                let (store, _) = try await self.ensureInMemoryIndexSynced(engine: runtime, lease: lease)
                guard runtime.sessionActor.matchesActiveLease(lease),
                      runtime.memoryIndexStore === store else {
                    throw VaultCoreError.locked
                }
                do {
                    return try store.querySummaries(accountID: accountID, request: request)
                } catch {
                    throw VaultCoreError.map(error)
                }
            }
        }
    }

    /// Synchronizes `accountID`'s in-memory unlocked index to the latest committed host revision,
    /// decrypting ONLY ciphers whose `contentHash` changed.
    public func syncSearchIndex(accountID: String) async throws {
        try await withPinnedEngineIfPresent(for: accountID) { engine in
            let lease = try await self.activeLease(for: accountID)
            _ = try await self.ensureInMemoryIndexSynced(engine: engine, lease: lease)
        }
    }

    /// Applies a committed local cipher delta directly in place onto `accountID`'s
    /// `InMemoryVaultIndexStore` when `coveredVaultRevision` is contiguous (zero `database.allCiphers()`,
    /// zero full-vault SHA-256 scan), falling back to marking the index dirty when not contiguous.
    func patchSummaryCache(
        accountID: String,
        changedCipherIDs _: [String],
        delta: CommittedCipherDelta? = nil,
        lease: AccountSessionLease? = nil
    ) async {
        _ = await sessionRegistry.withEngineIfPresentNonThrowing(for: accountID) { engine in
            await self.performPatchSummaryCache(
                engine: engine,
                accountID: accountID,
                delta: delta,
                lease: lease
            )
        }
    }

    private func performPatchSummaryCache(
        engine: AccountRuntime,
        accountID: String,
        delta: CommittedCipherDelta?,
        lease: AccountSessionLease?
    ) async {
        guard let delta,
              let activeLease = lease ?? engine.currentSessionLease(),
              engine.sessionActor.matchesActiveLease(activeLease) else {
            await engine.invalidateSearchIndex()
            return
        }

        // Fast check: only attempt in-place delta when the index is already warm at the exact prior revision.
        guard let metadata = await engine.freshMetadataCache(for: delta.previousSearchRevision),
              await engine.hasLoadedInMemoryIndex() else {
            await engine.invalidateSearchIndex()
            return
        }

        let folderNameByID = Dictionary(uniqueKeysWithValues: metadata.folders.map { ($0.id, $0.name) })
        // If any upserted row points at a folder missing from the cached metadata, fall back to diff rebuild.
        for row in delta.upsertedRows {
            if let folderID = row.folderID, !folderID.isEmpty, folderNameByID[folderID] == nil {
                await engine.invalidateSearchIndex()
                return
            }
        }

        let organizationsByID: [String: OrganizationRow]
        if delta.upsertedRows.contains(where: { $0.organizationID != nil }) {
            let orgRows = (try? await database.organizations(accountID: accountID)) ?? []
            organizationsByID = Dictionary(uniqueKeysWithValues: orgRows.map { ($0.id, $0) })
        } else {
            organizationsByID = [:]
        }

        var upsertedEntries: [CipherSearchIndexEntry] = []
        upsertedEntries.reserveCapacity(delta.upsertedRows.count)
        for row in delta.upsertedRows {
            let folderName = row.folderID.flatMap { folderNameByID[$0] }
            let orgState = SearchIndexDocumentBuilder.organizationAccessState(
                for: row.organizationID,
                organizationsByID: organizationsByID
            )
            let hash = SearchIndexDocumentBuilder.contentHash(
                for: row,
                folderName: folderName,
                organizationAccessState: orgState
            )
            if let entry = await buildSearchIndexEntryBestEffort(
                accountID: accountID,
                row: row,
                folderName: folderName,
                contentHash: hash
            ) {
                upsertedEntries.append(entry)
            } else if let type = CipherType(rawValue: row.type) {
                let unreadable = CipherSummary(
                    id: row.id,
                    accountID: accountID,
                    type: type,
                    name: "[Unreadable Item]",
                    folderID: row.folderID,
                    organizationID: row.organizationID,
                    favorite: row.favorite,
                    reprompt: row.reprompt,
                    revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? .distantPast,
                    deletedDate: row.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                    archivedDate: row.archivedDate.flatMap(BitwardenJSON.parseISO8601Date)
                )
                upsertedEntries.append(SearchIndexDocumentBuilder.buildPlaceholder(from: unreadable, contentHash: hash))
            }
        }

        let applied = await engine.applyIncrementalIndexDelta(
            upserted: upsertedEntries,
            deletedIDs: delta.deletedCipherIDs,
            expectedPreviousRevision: delta.previousSearchRevision,
            committedRevision: delta.committedSearchRevision,
            lease: activeLease
        )
        if !applied {
            await engine.invalidateSearchIndex()
        }
    }

    private func ensureInMemoryIndexSynced(
        engine: AccountRuntime,
        lease: AccountSessionLease
    ) async throws -> (InMemoryVaultIndexStore, SnapshotMetadataCache) {
        let accountID = lease.accountID

        // Fast path: already synced to the latest committed search revision.
        let fastRevision = try await database.committedSearchRevision(accountID: accountID)
        if let fastHit = await engine.runNonThrowing({ runtime -> (InMemoryVaultIndexStore, SnapshotMetadataCache)? in
            guard let store = runtime.memoryIndexStore,
                  runtime.coveredVaultRevision == fastRevision,
                  let metadata = runtime.metadataCache else {
                return nil
            }
            return (store, metadata)
        }) {
            return fastHit
        }

        // Single-flight incremental diff refresh (or initial load on first unlocked read).
        return try await engine.runSingleFlightIndexBuild { [self] in
            for _ in 0..<5 {
                try Task.checkCancellation()
                try await requireActiveLease(lease)

                let revision = await database.searchRequiredRevision(accountID: accountID)
                if let hit = await engine.runNonThrowing({ runtime -> (InMemoryVaultIndexStore, SnapshotMetadataCache)? in
                    guard let store = runtime.memoryIndexStore,
                          runtime.coveredVaultRevision == revision,
                          let cachedMeta = runtime.metadataCache else {
                        return nil
                    }
                    return (store, cachedMeta)
                }) {
                    return hit
                }

                let snapshot = await engine.snapshotForDiffBuild()
                let isInitialBuild = !snapshot.hasStore

                let metadata = try await loadSnapshotMetadata(accountID: accountID)
                let folderNameByID = Dictionary(uniqueKeysWithValues: metadata.folders.map { ($0.id, $0.name) })
                let orgRows = try await database.organizations(accountID: accountID)
                let organizationsByID = Dictionary(uniqueKeysWithValues: orgRows.map { ($0.id, $0) })
                let rows = try await database.allCiphers(accountID: accountID)

                var seenIDs = Set<String>(minimumCapacity: rows.count)
                var upserts: [CipherSearchIndexEntry] = []

                for row in rows {
                    try Task.checkCancellation()
                    seenIDs.insert(row.id)
                    let folderName = row.folderID.flatMap { folderNameByID[$0] }
                    let orgState = SearchIndexDocumentBuilder.organizationAccessState(
                        for: row.organizationID,
                        organizationsByID: organizationsByID
                    )
                    let hash = SearchIndexDocumentBuilder.contentHash(
                        for: row,
                        folderName: folderName,
                        organizationAccessState: orgState
                    )
                    if snapshot.existingEntries[row.id]?.contentHash == hash {
                        continue
                    }
                    if let entry = await buildSearchIndexEntryBestEffort(
                        accountID: accountID,
                        row: row,
                        folderName: folderName,
                        contentHash: hash
                    ) {
                        upserts.append(entry)
                    } else if let type = CipherType(rawValue: row.type) {
                        let unreadable = CipherSummary(
                            id: row.id,
                            accountID: accountID,
                            type: type,
                            name: "[Unreadable Item]",
                            folderID: row.folderID,
                            organizationID: row.organizationID,
                            favorite: row.favorite,
                            reprompt: row.reprompt,
                            revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? .distantPast,
                            deletedDate: row.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                            archivedDate: row.archivedDate.flatMap(BitwardenJSON.parseISO8601Date)
                        )
                        upserts.append(SearchIndexDocumentBuilder.buildPlaceholder(from: unreadable, contentHash: hash))
                    }
                }

                let removedIDs = snapshot.existingEntries.keys.filter { !seenIDs.contains($0) }

                try Task.checkCancellation()
                try await requireActiveLease(lease)
                guard await database.searchRequiredRevision(accountID: accountID) == revision else {
                    continue
                }

                let finalUpserts = upserts
                // If the live store's generation is unchanged and it already exists, apply the diff
                // directly in place on `AccountRuntime` (zero CoW copy!). Otherwise install a fresh store.
                let installed: InMemoryVaultIndexStore = try await engine.run { runtime in
                    guard runtime.sessionActor.matchesActiveLease(lease) else { throw VaultCoreError.locked }
                    if let existingStore = runtime.memoryIndexStore,
                       runtime.indexGeneration == snapshot.generation {
                        existingStore.applyDelta(upserted: finalUpserts, deletedIDs: removedIDs)
                        runtime.coveredVaultRevision = revision
                        runtime.metadataCache = metadata
                        return existingStore
                    }
                    let freshStore = InMemoryVaultIndexStore(
                        cursorNamespace: snapshot.cursorNamespace ?? UUID().uuidString
                    )
                    var mergedEntries = snapshot.existingEntries
                    for id in removedIDs {
                        mergedEntries.removeValue(forKey: id)
                    }
                    for entry in finalUpserts {
                        mergedEntries[entry.cipherID] = entry
                    }
                    freshStore.applyDelta(upserted: Array(mergedEntries.values))
                    try runtime.installMemoryIndexStore(
                        freshStore,
                        sourceRevision: revision,
                        metadata: metadata,
                        lease: lease,
                        didFullBuild: isInitialBuild
                    )
                    return freshStore
                }
                return (installed, metadata)
            }
            throw VaultCoreError.conflict("The vault changed while refreshing summaries. Retry when changes settle.")
        }
    }

    private func loadSnapshotMetadata(accountID: String) async throws -> SnapshotMetadataCache {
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

        return SnapshotMetadataCache(
            folders: folders,
            organizations: organizations,
            collections: collections
        )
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
        if let searchDoc = try? await keyring.decryptSearchDocument(accountID: accountID, record: input) {
            return SearchIndexDocumentBuilder.build(
                cipherID: row.id,
                accountID: accountID,
                searchDocument: searchDoc,
                folderName: folderName,
                contentHash: contentHash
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
