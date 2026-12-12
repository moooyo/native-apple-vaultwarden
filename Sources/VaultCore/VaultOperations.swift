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

    // MARK: - Redacted JIT Single-Item Inspection & TOTP

    public func cipherDetail(
        accountID: String,
        cipherID: String
    ) async throws -> CipherDetailView {
        try await requireUnlocked(accountID: accountID)

        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let detail = try await decryptSingleRow(accountID: accountID, row: row)
        return CipherDetailView(redacting: detail, id: row.id)
    }

    public func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        try await requireUnlocked(accountID: accountID)

        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let detail = try await decryptSingleRow(accountID: accountID, row: row)
        guard detail.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        if detail.reprompt != 0 {
            guard let repromptPassword, !repromptPassword.isEmpty else {
                throw VaultCoreError.invalidInput("Master password verification is required for this item.")
            }
            try await verifyMasterPassword(accountID: accountID, password: repromptPassword)
        }
        return CipherEditDraft(redacting: detail, id: row.id)
    }

    public func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        try await requireUnlocked(accountID: accountID)

        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let detail = try await decryptSingleRow(accountID: accountID, row: row)
        if detail.reprompt != 0 {
            guard let repromptPassword, !repromptPassword.isEmpty else {
                throw VaultCoreError.invalidInput("Master password verification is required for this item.")
            }
            try await verifyMasterPassword(accountID: accountID, password: repromptPassword)
        }
        if !detail.viewPassword {
            switch field {
            case .password, .totp, .cardCode, .passwordHistory:
                throw VaultCoreError.invalidInput("Password viewing is restricted by organization permissions.")
            case .customField(let index):
                if detail.fields.indices.contains(index), detail.fields[index].type == .hidden {
                    throw VaultCoreError.invalidInput("Hidden field viewing is restricted by organization permissions.")
                }
            case .notes, .cardNumber, .identitySSN, .identityPassportNumber, .identityLicenseNumber, .sshPrivateKey:
                break
            }
        }
        let value: String? = switch field {
        case .password:
            detail.login?.password
        case .totp:
            detail.login?.totp
        case .notes:
            detail.notes
        case .cardNumber:
            detail.card?.number
        case .cardCode:
            detail.card?.code
        case .identitySSN:
            detail.identity?.ssn
        case .identityPassportNumber:
            detail.identity?.passportNumber
        case .identityLicenseNumber:
            detail.identity?.licenseNumber
        case .sshPrivateKey:
            detail.sshKey?.privateKey
        case .customField(let index):
            detail.fields.indices.contains(index) ? detail.fields[index].value : nil
        case .passwordHistory(let index):
            detail.passwordHistory.indices.contains(index) ? detail.passwordHistory[index].password : nil
        }

        guard let value, !value.isEmpty else {
            throw VaultCoreError.invalidInput("Requested secret field is empty or unavailable.")
        }
        return value
    }

    public func totpCode(
        accountID: String,
        cipherID: String,
        at date: Date
    ) async throws -> TOTPCodeSnapshot {
        try await requireUnlocked(accountID: accountID)

        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let input = try Self.makeCipherRecordInput(from: row)
        let rawTOTP: String?
        do {
            rawTOTP = try await keyring.decryptLoginTOTP(accountID: accountID, record: input)
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let rawTOTP,
              !rawTOTP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Cipher does not have a TOTP secret configured.")
        }

        let config: TOTPConfiguration
        do {
            config = try TOTP.parse(rawTOTP)
        } catch {
            throw VaultCoreError.map(error)
        }

        let code = TOTP.code(for: config, at: date)
        let remaining = TOTP.secondsRemaining(for: config, at: date)
        return TOTPCodeSnapshot(
            cipherID: row.id,
            code: code,
            secondsRemaining: remaining,
            period: config.period
        )
    }

    public func activeTOTPCodes(
        accountID: String,
        at date: Date
    ) async throws -> [TOTPCodeSnapshot] {
        try await requireUnlocked(accountID: accountID)

        let all = try await cachedAllSummaries(accountID: accountID)
        let totpIDs = Set(all.lazy.filter { $0.isActive && $0.hasTOTP }.map(\.id))
        guard !totpIDs.isEmpty else { return [] }

        let activeRows: [CipherRow]
        do {
            activeRows = try await database.ciphers(accountID: accountID, scope: .active)
        } catch {
            throw VaultCoreError.map(error)
        }

        var snapshots: [TOTPCodeSnapshot] = []
        snapshots.reserveCapacity(totpIDs.count)

        for row in activeRows where totpIDs.contains(row.id) {
            guard let input = try? Self.makeCipherRecordInput(from: row),
                  let rawTOTP = try? await keyring.decryptLoginTOTP(accountID: accountID, record: input),
                  !rawTOTP.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  let config = try? TOTP.parse(rawTOTP) else {
                continue
            }
            let code = TOTP.code(for: config, at: date)
            let remaining = TOTP.secondsRemaining(for: config, at: date)
            snapshots.append(
                TOTPCodeSnapshot(
                    cipherID: row.id,
                    code: code,
                    secondsRemaining: remaining,
                    period: config.period
                )
            )
        }
        return snapshots
    }

    // MARK: - Cipher Mutations (Online + Offline Outbox Coalescing)

    public func createCipher(
        accountID: String,
        draft: CipherCreateInput
    ) async throws -> CipherSummary {
        try await createPlaintextCipher(accountID: accountID, draft: draft.toPlaintextCipher())
    }

    public func patchCipher(
        accountID: String,
        patch: CipherPatch
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

        guard !patch.cipherID.isEmpty else {
            throw VaultCoreError.invalidInput("Cipher ID is required for update.")
        }
        let existingRow = try await loadResolvedCipherRow(accountID: accountID, cipherID: patch.cipherID)
        var existingDetail = try await decryptSingleRow(accountID: accountID, row: existingRow)
        existingDetail.id = existingRow.id

        let updatedDetail: PlaintextCipher
        do {
            updatedDetail = try existingDetail.applying(patch)
        } catch {
            throw VaultCoreError.map(error)
        }
        return try await updatePlaintextCipher(accountID: accountID, cipher: updatedDetail)
    }

    package func createPlaintextCipher(
        accountID: String,
        draft: PlaintextCipher
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

        let encrypted: EncryptedCipherResult
        let blindEntries: [BlindIndexEntry]
        do {
            encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: draft,
                generatePerItemKey: true
            )
            let rawBlind = try await keyring.computeCipherBlindIndexes(
                accountID: accountID,
                payload: encrypted.payload,
                encCipherKey: encrypted.encCipherKey,
                organizationID: draft.organizationID
            )
            blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
        } catch {
            throw VaultCoreError.map(error)
        }

        let request = CipherRequest(
            type: draft.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: draft.folderID,
            organizationId: draft.organizationID,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload,
            lastKnownRevisionDate: nil,
            encryptedFor: accountID
        )

        let hasUnmappedFolder = await hasPendingFolderCreate(accountID: accountID, folderID: draft.folderID)

        // Attempt online creation outside VaultMutationCoordinator unless referencing an offline-only folder ID.
        if !hasUnmappedFolder,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                let response: CipherResponse
                if !draft.collectionIDs.isEmpty {
                    response = try await client.createCipherWithCollections(
                        CipherCreateWithCollectionsRequest(
                            cipher: request,
                            collectionIds: draft.collectionIDs
                        ),
                        accountID: accountID,
                        lease: lease
                    )
                } else {
                    response = try await client.createCipher(
                        request,
                        accountID: accountID,
                        lease: lease
                    )
                }

                let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
                try await mutationCoordinator.run { [database] in
                    try await database.upsertCiphers([serverRow])
                    try await database.replaceBlindIndexes(
                        accountID: accountID,
                        cipherID: serverRow.id,
                        entries: blindEntries
                    )
                }

                return try await finishCipherMutation(
                    accountID: accountID,
                    cipherRow: serverRow,
                    hasPendingChanges: false,
                    pendingIssue: nil,
                    changedCipherIDs: [serverRow.id]
                )
            } catch let error as NetworkingError {
                if error == .cipherCreateUnconfirmed {
                    return try await enqueueOfflineCipherCreate(
                        accountID: accountID,
                        draft: draft,
                        encrypted: encrypted,
                        blindEntries: blindEntries,
                        issue: .unconfirmedCreate
                    )
                }
                if Self.shouldQueueOffline(error) {
                    return try await enqueueOfflineCipherCreate(
                        accountID: accountID,
                        draft: draft,
                        encrypted: encrypted,
                        blindEntries: blindEntries,
                        issue: nil
                    )
                }
                throw VaultCoreError.mapNetworkingError(error)
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        return try await enqueueOfflineCipherCreate(
            accountID: accountID,
            draft: draft,
            encrypted: encrypted,
            blindEntries: blindEntries,
            issue: nil
        )
    }

    package func updatePlaintextCipher(
        accountID: String,
        cipher: PlaintextCipher
    ) async throws -> CipherSummary {
        try await requireUnlocked(accountID: accountID)

        guard let rawID = cipher.id, !rawID.isEmpty else {
            throw VaultCoreError.invalidInput("Cipher ID is required for update.")
        }

        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: rawID)
        let resolvedID = existing.id
        let existingEncCipherKey = existing.encCipherKey.flatMap { try? EncString(parsing: $0) }
        let existingAttachments = existing.encBlob.flatMap { try? CipherPayload.decode(from: $0).attachments }

        let encrypted: EncryptedCipherResult
        let blindEntries: [BlindIndexEntry]
        do {
            encrypted = try await keyring.encryptCipher(
                accountID: accountID,
                plaintext: cipher,
                generatePerItemKey: true,
                existingEncCipherKey: existingEncCipherKey,
                existingAttachments: existingAttachments
            )
            let rawBlind = try await keyring.computeCipherBlindIndexes(
                accountID: accountID,
                payload: encrypted.payload,
                encCipherKey: encrypted.encCipherKey,
                organizationID: cipher.organizationID
            )
            blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
        } catch {
            throw VaultCoreError.map(error)
        }

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .cipher,
            entityID: resolvedID
        )) ?? false
        let hasUnmappedFolder = await hasPendingFolderCreate(accountID: accountID, folderID: cipher.folderID)

        if !hasPending,
           !hasUnmappedFolder,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            let lastKnownRevision = BitwardenJSON.parseISO8601Date(existing.revisionDate)
            let request = CipherRequest(
                type: cipher.type,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: cipher.folderID,
                organizationId: cipher.organizationID,
                favorite: cipher.favorite,
                reprompt: cipher.reprompt,
                key: encrypted.encCipherKey,
                payload: encrypted.payload,
                lastKnownRevisionDate: lastKnownRevision,
                encryptedFor: accountID
            )

            do {
                let response = try await client.updateCipher(
                    id: resolvedID,
                    request: request,
                    accountID: accountID,
                    lease: lease
                )
                let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
                try await mutationCoordinator.run { [database] in
                    try await database.upsertCiphers([serverRow])
                    try await database.replaceBlindIndexes(
                        accountID: accountID,
                        cipherID: serverRow.id,
                        entries: blindEntries
                    )
                }

                return try await finishCipherMutation(
                    accountID: accountID,
                    cipherRow: serverRow,
                    hasPendingChanges: false,
                    pendingIssue: nil,
                    changedCipherIDs: [serverRow.id]
                )
            } catch let error as NetworkingError {
                if Self.shouldQueueOffline(error) {
                    return try await enqueueOfflineCipherUpdate(
                        accountID: accountID,
                        existing: existing,
                        cipher: cipher,
                        encrypted: encrypted,
                        blindEntries: blindEntries
                    )
                }
                throw VaultCoreError.mapNetworkingError(error)
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        return try await enqueueOfflineCipherUpdate(
            accountID: accountID,
            existing: existing,
            cipher: cipher,
            encrypted: encrypted,
            blindEntries: blindEntries
        )
    }

    public func trashCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        do {
            try await client.softDeleteCipher(id: existing.id, accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }

        let deletedISO = BitwardenJSON.formatISO8601Date(now())
        do {
            try await mutationCoordinator.run { [database] in
                try await database.setCipherVisibility(
                    id: existing.id,
                    accountID: accountID,
                    deletedDate: deletedISO,
                    archivedDate: existing.archivedDate
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [existing.id])
    }

    public func restoreCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let response: CipherResponse
        do {
            response = try await client.restoreCipher(id: existing.id, accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }

        let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
        do {
            try await mutationCoordinator.run { [database] in
                try await database.upsertCiphers([serverRow])
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [serverRow.id])
    }

    public func archiveCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let response: CipherResponse
        do {
            response = try await client.archiveCipher(id: existing.id, accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }

        let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
        do {
            try await mutationCoordinator.run { [database] in
                try await database.upsertCiphers([serverRow])
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [serverRow.id])
    }

    public func unarchiveCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let existing = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let response: CipherResponse
        do {
            response = try await client.unarchiveCipher(id: existing.id, accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }

        let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
        do {
            try await mutationCoordinator.run { [database] in
                try await database.upsertCiphers([serverRow])
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [serverRow.id])
    }

    public func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        try await requireUnlocked(accountID: accountID)

        let resolvedID: String
        do {
            resolvedID = try await database.resolveCipherID(cipherID, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .cipher,
            entityID: resolvedID
        )) ?? false

        if !hasPending,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                try await client.deleteCipher(id: resolvedID, accountID: accountID, lease: lease)
                try await mutationCoordinator.run { [database] in
                    do {
                        try await database.deleteCipher(id: resolvedID, accountID: accountID)
                    } catch VaultStorageError.notFound {
                        // Already deleted locally.
                    }
                }
                await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [resolvedID])
                return
            } catch let error as NetworkingError {
                if case .httpStatus(404, _, _) = error {
                    try? await mutationCoordinator.run { [database] in
                        try? await database.deleteCipher(id: resolvedID, accountID: accountID)
                    }
                    await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [resolvedID])
                    return
                }
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        // Offline or pending outbox path: coalesce delete atomically (create+delete cancels cleanly).
        let outboxOp = OutboxDraft(
            accountID: accountID,
            opType: .delete,
            entityType: .cipher,
            entityID: resolvedID,
            payloadJSON: "{}",
            lastKnownRevisionDate: nil,
            issue: nil
        )
        do {
            try await mutationCoordinator.run { [database] in
                try await database.enqueueAndCoalesceOutbox(outboxOp, folderID: nil, localCipher: nil)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [resolvedID])
    }

    public func emptyTrash(accountID: String) async throws -> Int {
        try await requireUnlocked(accountID: accountID)

        let trashedRows: [CipherRow]
        do {
            trashedRows = try await database.ciphers(accountID: accountID, scope: .trashed)
        } catch {
            throw VaultCoreError.map(error)
        }

        var deletedCount = 0
        for row in trashedRows {
            try await permanentlyDeleteCipher(accountID: accountID, cipherID: row.id)
            deletedCount += 1
        }
        return deletedCount
    }

    public func recordUse(
        accountID: String,
        cipherID: String,
        context: String
    ) async throws {
        do {
            try await database.recordUse(
                of: cipherID,
                accountID: accountID,
                context: context,
                at: now()
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Folders

    public func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        try await requireUnlocked(accountID: accountID)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VaultCoreError.invalidInput("Folder name cannot be empty.")
        }

        let encName: EncString
        do {
            encName = try await keyring.encryptString(trimmed, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        if let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                let response = try await client.createFolder(
                    FolderRequest(name: encName),
                    accountID: accountID,
                    lease: lease
                )
                let row = FolderRow(
                    id: response.id,
                    accountID: accountID,
                    encName: response.name.stringValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
                )
                try await mutationCoordinator.run { [database] in
                    try await database.upsertFolders([row])
                }
                invalidateMetadataCache(accountID: accountID)
                emit(.vaultChanged(accountID: accountID))
                return FolderSummary(
                    id: response.id,
                    accountID: accountID,
                    name: trimmed,
                    itemCount: 0,
                    revisionDate: response.revisionDate
                )
            } catch let error as NetworkingError {
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        // Offline folder creation.
        let localID = UUID().uuidString.lowercased()
        let timestamp = now()
        let row = FolderRow(
            id: localID,
            accountID: accountID,
            encName: encName.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(timestamp)
        )
        let payloadJSON = try Self.encodeOutboxFolderPayload(OutboxFolderPayload(name: encName))
        let op = OutboxDraft(
            accountID: accountID,
            opType: .create,
            entityType: .folder,
            entityID: localID,
            payloadJSON: payloadJSON
        )
        do {
            try await mutationCoordinator.run { [database] in
                try await database.upsertFolders([row])
                try await database.enqueueAndCoalesceOutbox(op)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(
            id: localID,
            accountID: accountID,
            name: trimmed,
            itemCount: 0,
            revisionDate: timestamp
        )
    }

    public func renameFolder(
        accountID: String,
        folderID: String,
        name: String
    ) async throws -> FolderSummary {
        try await requireUnlocked(accountID: accountID)
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VaultCoreError.invalidInput("Folder name cannot be empty.")
        }

        let encName: EncString
        do {
            encName = try await keyring.encryptString(trimmed, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .folder,
            entityID: folderID
        )) ?? false

        if !hasPending,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                let response = try await client.updateFolder(
                    id: folderID,
                    request: FolderRequest(name: encName),
                    accountID: accountID,
                    lease: lease
                )
                let row = FolderRow(
                    id: response.id,
                    accountID: accountID,
                    encName: response.name.stringValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
                )
                try await mutationCoordinator.run { [database] in
                    try await database.upsertFolders([row])
                }
                invalidateMetadataCache(accountID: accountID)
                emit(.vaultChanged(accountID: accountID))
                return FolderSummary(
                    id: response.id,
                    accountID: accountID,
                    name: trimmed,
                    itemCount: 0,
                    revisionDate: response.revisionDate
                )
            } catch let error as NetworkingError {
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let timestamp = now()
        let row = FolderRow(
            id: folderID,
            accountID: accountID,
            encName: encName.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(timestamp)
        )
        let payloadJSON = try Self.encodeOutboxFolderPayload(OutboxFolderPayload(name: encName))
        let op = OutboxDraft(
            accountID: accountID,
            opType: .update,
            entityType: .folder,
            entityID: folderID,
            payloadJSON: payloadJSON
        )
        do {
            try await mutationCoordinator.run { [database] in
                try await database.upsertFolders([row])
                try await database.enqueueAndCoalesceOutbox(op)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        invalidateMetadataCache(accountID: accountID)
        emit(.vaultChanged(accountID: accountID))
        return FolderSummary(
            id: folderID,
            accountID: accountID,
            name: trimmed,
            itemCount: 0,
            revisionDate: timestamp
        )
    }

    public func deleteFolder(accountID: String, folderID: String) async throws {
        try await requireUnlocked(accountID: accountID)

        let hasPending = (try? await database.hasPendingOutbox(
            accountID: accountID,
            entityType: .folder,
            entityID: folderID
        )) ?? false

        if !hasPending,
           let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                try await client.deleteFolder(id: folderID, accountID: accountID, lease: lease)
                try await mutationCoordinator.run { [database] in
                    do {
                        try await database.deleteFolder(id: folderID, accountID: accountID)
                    } catch VaultStorageError.notFound {}
                }
                await postFolderDeleteRefresh(accountID: accountID, deletedFolderID: folderID)
                return
            } catch let error as NetworkingError {
                if case .httpStatus(404, _, _) = error {
                    try? await mutationCoordinator.run { [database] in
                        try? await database.deleteFolder(id: folderID, accountID: accountID)
                    }
                    await postFolderDeleteRefresh(accountID: accountID, deletedFolderID: folderID)
                    return
                }
                if !Self.shouldQueueOffline(error) {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        let op = OutboxDraft(
            accountID: accountID,
            opType: .delete,
            entityType: .folder,
            entityID: folderID,
            payloadJSON: "{}"
        )
        do {
            try await mutationCoordinator.run { [database] in
                do {
                    try await database.deleteFolder(id: folderID, accountID: accountID)
                } catch VaultStorageError.notFound {}
                try await database.enqueueAndCoalesceOutbox(op)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
        await postFolderDeleteRefresh(accountID: accountID, deletedFolderID: folderID)
    }

    // MARK: - Sync, Outbox & Passkey Handoff

    public func sync(
        accountID: String,
        forceFullSync: Bool
    ) async throws -> SyncOutcome {
        let lease = try await activeLease(for: accountID)
        let engine = try await syncEngine(for: accountID)

        let outcome: SyncOutcome
        do {
            outcome = try await engine.syncIfNeeded(
                accountID: accountID,
                lease: lease,
                forceFullSync: forceFullSync
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        if outcome.accountKeyChanged {
            invalidateSummaryCache(accountID: accountID)
            emit(.syncCompleted(accountID: accountID, outcome: outcome))
            throw VaultCoreError.keyChanged
        }

        if !outcome.skippedUnchanged {
            invalidateSummaryCache(accountID: accountID)
            if sshAgentEnabled, await keyring.isUnlocked(accountID: accountID) {
                await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
            }
            emit(.vaultChanged(accountID: accountID))
        }
        emit(.syncCompleted(accountID: accountID, outcome: outcome))
        return outcome
    }

    public func pendingOutbox(accountID: String) async throws -> [OutboxRow] {
        do {
            return try await database.outbox(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        try await requireUnlocked(accountID: accountID)

        let rows = try await pendingOutbox(accountID: accountID)
        guard let target = rows.first(where: { $0.id == outboxID }) else {
            throw VaultCoreError.invalidInput("Outbox entry \(outboxID) was not found.")
        }

        if target.issue == .accountKeyChanged && action == .keepLocalCopy {
            throw VaultCoreError.invalidInput(
                "Offline changes encrypted with a previous account key cannot be uploaded. Choose Use Server to discard them."
            )
        }

        switch target.entityType {
        case .folder:
            do {
                try await mutationCoordinator.run { [database] in
                    switch action {
                    case .useServer:
                        try await database.clearOutbox(id: target.id, accountID: accountID)
                        if target.opType == .create {
                            do {
                                try await database.deleteFolder(id: target.entityID, accountID: accountID)
                            } catch VaultStorageError.notFound {}
                        } else if let existingSync = try await database.syncState(accountID: accountID) {
                            // Clear cached revision watermark so the next sync fetches authoritative server folder state.
                            try await database.setSyncState(
                                SyncStateRow(
                                    accountID: accountID,
                                    lastRevisionDate: nil,
                                    lastSecurityStamp: existingSync.lastSecurityStamp,
                                    lastFullSyncAt: existingSync.lastFullSyncAt
                                )
                            )
                        }
                    case .keepLocalCopy:
                        _ = try await database.setOutboxIssue(expected: target, issue: nil)
                    }
                }
            } catch {
                throw VaultCoreError.map(error)
            }
            invalidateSummaryCache(accountID: accountID)
            emit(.vaultChanged(accountID: accountID))

        case .cipher:
            let resolvedID = try await database.resolveCipherID(target.entityID, accountID: accountID)
            let serverCipherResponse = try await fetchServerCipherForResolution(
                accountID: accountID,
                cipherID: resolvedID,
                opType: target.opType
            )

            let serverRow: CipherRow?
            let serverBlindIndexes: [BlindIndexEntry]?
            if let serverCipherResponse {
                let row = try Self.makeCipherRow(from: serverCipherResponse, accountID: accountID)
                serverRow = row
                let payload = CipherPayload(from: serverCipherResponse)
                if let entries = try? await keyring.computeCipherBlindIndexes(
                    accountID: accountID,
                    payload: payload,
                    encCipherKey: serverCipherResponse.key,
                    organizationID: serverCipherResponse.organizationId
                ) {
                    serverBlindIndexes = entries.map {
                        BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash)
                    }
                } else {
                    serverBlindIndexes = nil
                }
            } else {
                serverRow = nil
                serverBlindIndexes = nil
            }

            var copyRow: CipherRow?
            var copyOperation: OutboxDraft?
            var copyBlindIndexes: [BlindIndexEntry]?
            var changedIDs = [target.entityID]

            if action == .keepLocalCopy {
                var outboxPayload: OutboxCipherPayload
                do {
                    outboxPayload = try OutboxCipherPayload.decode(from: target.payloadJSON)
                } catch {
                    throw VaultCoreError.invalidInput("Outbox payload cannot be decoded for local copy.")
                }

                // Respect `outbox.folder_id` (which `deleteFolder` clears to NULL) so deleted folders are not resurrected.
                let authoritativeFolderID = try? await database.outboxFolderID(id: target.id, accountID: accountID)
                outboxPayload.folderId = authoritativeFolderID
                let sanitizedPayloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)

                let freshID = UUID().uuidString.lowercased()
                let nowISO = BitwardenJSON.formatISO8601Date(now())
                let encBlob = try Self.encodeCipherPayload(outboxPayload.payload)
                let newRow = CipherRow(
                    id: freshID,
                    accountID: accountID,
                    type: outboxPayload.type.rawValue,
                    folderID: authoritativeFolderID,
                    organizationID: outboxPayload.organizationId,
                    favorite: outboxPayload.favorite,
                    reprompt: outboxPayload.reprompt,
                    edit: true,
                    viewPassword: true,
                    revisionDate: nowISO,
                    creationDate: nowISO,
                    deletedDate: nil,
                    archivedDate: nil,
                    encName: outboxPayload.name.stringValue,
                    encNotes: outboxPayload.notes?.stringValue,
                    encBlob: encBlob,
                    encCipherKey: outboxPayload.key?.stringValue
                )
                let newOp = OutboxDraft(
                    accountID: accountID,
                    opType: .create,
                    entityType: .cipher,
                    entityID: freshID,
                    payloadJSON: sanitizedPayloadJSON,
                    lastKnownRevisionDate: nil,
                    issue: nil
                )
                copyRow = newRow
                copyOperation = newOp
                changedIDs.append(freshID)

                if let entries = try? await keyring.computeCipherBlindIndexes(
                    accountID: accountID,
                    payload: outboxPayload.payload,
                    encCipherKey: outboxPayload.key,
                    organizationID: outboxPayload.organizationId
                ) {
                    copyBlindIndexes = entries.map {
                        BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash)
                    }
                }
            }

            do {
                try await mutationCoordinator.run { [database, copyRow, copyOperation, serverRow, serverBlindIndexes, copyBlindIndexes] in
                    try await database.resolveCipherOutbox(
                        expected: target,
                        serverCipher: serverRow,
                        copy: copyRow,
                        copyOperation: copyOperation,
                        copyFolderID: copyRow?.folderID
                    )
                    if let serverRow, let serverBlindIndexes {
                        try await database.replaceBlindIndexes(
                            accountID: accountID,
                            cipherID: serverRow.id,
                            entries: serverBlindIndexes
                        )
                    }
                    if let copyRow, let copyBlindIndexes {
                        try await database.replaceBlindIndexes(
                            accountID: accountID,
                            cipherID: copyRow.id,
                            entries: copyBlindIndexes
                        )
                    }
                }
            } catch {
                throw VaultCoreError.map(error)
            }

            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: changedIDs)
        }
    }

    public func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        try await requireUnlocked(accountID: accountID)

        var drainedCount = 0

        if let handoff = passkeyHandoff {
            let snapshot: PendingPasskeySnapshot
            do {
                snapshot = try await handoff.pendingRegistrations(
                    accountID: accountID,
                    keyring: keyring
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            var changedCipherIDs: [String] = []

            for registration in snapshot.registrations {
                let alreadyCompleted: Bool
                do {
                    alreadyCompleted = try await database.isPasskeyImportCompleted(
                        id: registration.id,
                        accountID: accountID
                    )
                } catch {
                    throw VaultCoreError.map(error)
                }

                if alreadyCompleted {
                    try? await handoff.acknowledge(id: registration.id)
                    continue
                }

                let keyAlgorithm: String
                let keyCurve: String?
                switch registration.algorithm {
                case -7:
                    keyAlgorithm = "ECDSA"
                    keyCurve = "P-256"
                case -8:
                    keyAlgorithm = "EdDSA"
                    keyCurve = "Ed25519"
                case -257:
                    keyAlgorithm = "RS256"
                    keyCurve = nil
                default:
                    keyAlgorithm = String(registration.algorithm)
                    keyCurve = nil
                }

                let passkey = PlaintextPasskey(
                    credentialID: registration.credentialIDBase64URL,
                    keyType: "public-key",
                    keyAlgorithm: keyAlgorithm,
                    keyCurve: keyCurve,
                    keyValue: registration.pkcs8PrivateKeyBase64URL,
                    rpID: registration.rpId,
                    rpName: registration.rpName,
                    userHandle: registration.userHandleBase64URL,
                    userName: registration.userName,
                    userDisplayName: registration.userDisplayName,
                    counter: "0",
                    discoverable: "true",
                    creationDate: registration.creationDate
                )

                let existingRow: CipherRow?
                if let targetCipherID = registration.cipherID, !targetCipherID.isEmpty {
                    let resolved = (try? await database.resolveCipherID(targetCipherID, accountID: accountID)) ?? targetCipherID
                    existingRow = try? await database.cipher(id: resolved, accountID: accountID)
                } else {
                    existingRow = nil
                }

                let targetPlaintext: PlaintextCipher
                let entityID: String
                let opType: OutboxOpType
                let lastKnownRevision: String?
                let creationDateISO: String
                let nowISO = BitwardenJSON.formatISO8601Date(now())

                if let existingRow,
                   existingRow.deletedDate == nil,
                   existingRow.archivedDate == nil,
                   existingRow.type == CipherType.login.rawValue,
                   existingRow.edit,
                   var existingDetail = try? await decryptSingleRow(accountID: accountID, row: existingRow) {
                    var login = existingDetail.login ?? PlaintextLogin(username: registration.userName)
                    if !login.passkeys.contains(where: { $0.credentialID == passkey.credentialID }) {
                        login.passkeys.append(passkey)
                    }
                    existingDetail.login = login
                    targetPlaintext = existingDetail
                    entityID = existingRow.id
                    opType = .update
                    lastKnownRevision = existingRow.revisionDate
                    creationDateISO = existingRow.creationDate
                } else {
                    entityID = UUID().uuidString.lowercased()
                    let loginURI = PlaintextUri(uri: "https://\(registration.rpId)", match: .domain)
                    targetPlaintext = PlaintextCipher(
                        id: entityID,
                        type: .login,
                        name: registration.rpName?.isEmpty == false ? registration.rpName! : registration.rpId,
                        login: PlaintextLogin(
                            username: registration.userName,
                            uris: [loginURI],
                            passkeys: [passkey]
                        )
                    )
                    opType = .create
                    lastKnownRevision = nil
                    creationDateISO = nowISO
                }

                let existingEncCipherKey = opType == .update
                    ? existingRow?.encCipherKey.flatMap { try? EncString(parsing: $0) }
                    : nil
                let existingAttachments = opType == .update
                    ? existingRow?.encBlob.flatMap { try? CipherPayload.decode(from: $0).attachments }
                    : nil

                let encrypted: EncryptedCipherResult
                let blindEntries: [BlindIndexEntry]
                do {
                    encrypted = try await keyring.encryptCipher(
                        accountID: accountID,
                        plaintext: targetPlaintext,
                        generatePerItemKey: true,
                        existingEncCipherKey: existingEncCipherKey,
                        existingAttachments: existingAttachments
                    )
                    let rawBlind = try await keyring.computeCipherBlindIndexes(
                        accountID: accountID,
                        payload: encrypted.payload,
                        encCipherKey: encrypted.encCipherKey,
                        organizationID: targetPlaintext.organizationID
                    )
                    blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
                } catch {
                    throw VaultCoreError.map(error)
                }

                let encBlob = try Self.encodeCipherPayload(encrypted.payload)
                let localRow = CipherRow(
                    id: entityID,
                    accountID: accountID,
                    type: targetPlaintext.type.rawValue,
                    folderID: targetPlaintext.folderID,
                    organizationID: targetPlaintext.organizationID,
                    favorite: targetPlaintext.favorite,
                    reprompt: targetPlaintext.reprompt,
                    edit: targetPlaintext.edit,
                    viewPassword: targetPlaintext.viewPassword,
                    revisionDate: nowISO,
                    creationDate: creationDateISO,
                    deletedDate: nil,
                    archivedDate: nil,
                    encName: encrypted.encName.stringValue,
                    encNotes: encrypted.encNotes?.stringValue,
                    encBlob: encBlob,
                    encCipherKey: encrypted.encCipherKey?.stringValue
                )

                let outboxPayload = OutboxCipherPayload(
                    type: targetPlaintext.type,
                    name: encrypted.encName,
                    notes: encrypted.encNotes,
                    folderId: targetPlaintext.folderID,
                    organizationId: targetPlaintext.organizationID,
                    favorite: targetPlaintext.favorite,
                    reprompt: targetPlaintext.reprompt,
                    key: encrypted.encCipherKey,
                    payload: encrypted.payload
                )
                let payloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)
                let outboxDraft = OutboxDraft(
                    accountID: accountID,
                    opType: opType,
                    entityType: .cipher,
                    entityID: entityID,
                    payloadJSON: payloadJSON,
                    lastKnownRevisionDate: lastKnownRevision,
                    issue: nil
                )

                let committed: Bool
                do {
                    committed = try await mutationCoordinator.run { [database] in
                        let didCommit = try await database.enqueueOutboxForPasskeyImport(
                            receiptID: registration.id,
                            accountID: accountID,
                            operation: outboxDraft,
                            localCipher: localRow,
                            folderID: localRow.folderID
                        )
                        if didCommit {
                            try await database.replaceBlindIndexes(
                                accountID: accountID,
                                cipherID: localRow.id,
                                entries: blindEntries
                            )
                        }
                        return didCommit
                    }
                } catch {
                    throw VaultCoreError.map(error)
                }

                do {
                    try await handoff.acknowledge(id: registration.id)
                } catch {
                    // Receipt is durably committed; a subsequent drain pass will acknowledge cleanup.
                }

                if committed {
                    drainedCount += 1
                    changedCipherIDs.append(entityID)
                }
            }

            if !changedCipherIDs.isEmpty {
                await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: changedCipherIDs)
            }

            // Also drain any monotonic WebAuthn `signCount` updates staged by the read-only AutoFill extension.
            let signCountUpdates = (try? await handoff.pendingSignCounts(accountID: accountID)) ?? []
            for update in signCountUpdates {
                guard let existingRow = try? await loadResolvedCipherRow(accountID: accountID, cipherID: update.cipherID) else {
                    try? await handoff.acknowledgeSignCount(
                        accountID: accountID,
                        credentialID: update.credentialID,
                        drainedSignCount: update.signCount
                    )
                    continue
                }

                guard var detail = try? await decryptSingleRow(accountID: accountID, row: existingRow),
                      var login = detail.login else {
                    continue
                }

                let targetBase64URL = update.credentialIDBase64URL
                guard let passkeyIndex = login.passkeys.firstIndex(where: { passkey in
                    Self.passkeyCredentialIDMatches(passkey.credentialID, target: update.credentialID, targetBase64URL: targetBase64URL)
                }) else {
                    try? await handoff.acknowledgeSignCount(
                        accountID: accountID,
                        credentialID: update.credentialID,
                        drainedSignCount: update.signCount
                    )
                    continue
                }

                let existingCounter = login.passkeys[passkeyIndex].counter
                    .flatMap { UInt32($0.trimmingCharacters(in: .whitespacesAndNewlines)) } ?? 0

                if existingCounter < update.signCount {
                    login.passkeys[passkeyIndex].counter = String(update.signCount)
                    detail.login = login
                    do {
                        _ = try await updatePlaintextCipher(accountID: accountID, cipher: detail)
                        drainedCount += 1
                    } catch {
                        continue
                    }
                }

                try? await handoff.acknowledgeSignCount(
                    accountID: accountID,
                    credentialID: update.credentialID,
                    drainedSignCount: update.signCount
                )
            }
        }

        // Drain relying-party credential update reports (`SupportsCredentialUpdate`).
        drainedCount += await drainCredentialUpdateReports(accountID: accountID)

        // Drain password saves staged by iOS AutoFill (`SupportsSavePasswordCredentials`).
        drainedCount += await drainPasswordSaveHandoffs(accountID: accountID)

        return drainedCount
    }

    private func drainPasswordSaveHandoffs(accountID: String) async -> Int {
        guard let queue = passwordSaveHandoff else { return 0 }
        guard let snapshot = try? await queue.pendingEntries(accountID: accountID, keyring: keyring) else {
            return 0
        }

        // Import all user-confirmed saves immediately, plus unconfirmed generated-password drafts
        // older than 5 minutes so SPA/interrupted submissions never lose a generated password.
        let draftPromotionCutoff = now().addingTimeInterval(-300)
        let eligibleDrafts = snapshot.drafts.filter { $0.updatedAt <= draftPromotionCutoff }
        let entriesToImport = snapshot.confirmed + eligibleDrafts

        var importedCount = 0
        var temporaryIdentitiesToRemove: [PublishedCredentialIdentity] = []
        for entry in entriesToImport {
            let saved = await importStagedPasswordSave(entry, accountID: accountID)
            if saved {
                importedCount += 1
                if entry.state == .confirmed && entry.targetCipherID == nil {
                    let normalizedHost = BlindIndex.normalizeDomain(entry.serviceIdentifier)?.host
                        ?? entry.serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
                    let effectiveTitle = entry.title.trimmingCharacters(in: .whitespacesAndNewlines)
                    let trimmedUser = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)
                    let effectiveUser = trimmedUser.isEmpty
                        ? (effectiveTitle.isEmpty ? normalizedHost : effectiveTitle)
                        : trimmedUser
                    let tempRecordID = CredentialRecordIdentifier.encode(
                        accountID: accountID,
                        cipherID: entry.id,
                        kind: .password,
                        serviceIdentifier: normalizedHost,
                        user: effectiveUser
                    )
                    temporaryIdentitiesToRemove.append(
                        PublishedCredentialIdentity(
                            recordIdentifier: tempRecordID,
                            kind: .password,
                            serviceIdentifier: normalizedHost,
                            user: effectiveUser,
                            rank: 10
                        )
                    )
                }
                try? await queue.acknowledge(id: entry.id)
            }
        }
        if !temporaryIdentitiesToRemove.isEmpty {
            await identityPublisher.applyIncremental(add: [], remove: temporaryIdentitiesToRemove)
        }
        return importedCount
    }

    private func importStagedPasswordSave(
        _ entry: StagedPasswordSave,
        accountID: String
    ) async -> Bool {
        let trimmedService = entry.serviceIdentifier.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedHost = BlindIndex.normalizeDomain(trimmedService)?.host ?? trimmedService
        let trimmedUser = entry.username.trimmingCharacters(in: .whitespacesAndNewlines)

        // 1. Explicit targetCipherID update (preserves history of previous password).
        if let targetID = entry.targetCipherID,
           !targetID.isEmpty,
           let existingRow = try? await loadResolvedCipherRow(accountID: accountID, cipherID: targetID),
           existingRow.deletedDate == nil,
           existingRow.archivedDate == nil,
           existingRow.edit,
           var detail = try? await decryptSingleRow(accountID: accountID, row: existingRow),
           detail.type == .login {
            var login = detail.login ?? PlaintextLogin()
            if let oldPassword = login.password, !oldPassword.isEmpty, oldPassword != entry.password {
                var history = detail.passwordHistory
                history.insert(
                    PlaintextPasswordHistory(password: oldPassword, lastUsedDate: entry.updatedAt),
                    at: 0
                )
                detail.passwordHistory = Array(history.prefix(5))
            }
            if !trimmedUser.isEmpty {
                login.username = trimmedUser
            }
            login.password = entry.password
            login.passwordRevisionDate = entry.updatedAt
            detail.login = login
            if !entry.title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
               detail.name.isEmpty {
                detail.name = entry.title
            }
            return (try? await updatePlaintextCipher(accountID: accountID, cipher: detail)) != nil
        }

        // 2. Create a new login cipher (attaching normalized HTTPS URI).
        let uriString = trimmedService.contains("://") ? trimmedService : "https://\(normalizedHost)"
        let title = entry.title.trimmingCharacters(in: .whitespacesAndNewlines)
        let draft = PlaintextCipher(
            type: .login,
            name: title.isEmpty ? normalizedHost : title,
            login: PlaintextLogin(
                username: trimmedUser.isEmpty ? nil : trimmedUser,
                password: entry.password,
                uris: [PlaintextUri(uri: uriString, match: .domain)],
                passwordRevisionDate: entry.updatedAt
            )
        )
        return (try? await createPlaintextCipher(accountID: accountID, draft: draft)) != nil
    }

    private func drainCredentialUpdateReports(accountID: String) async -> Int {
        guard let queue = credentialUpdateQueue else { return 0 }
        guard let snapshot = try? await queue.pendingEvents(accountID: accountID, keyring: keyring) else {
            return 0
        }

        var appliedCount = 0
        for staged in snapshot.updates {
            let applied = await applyCredentialUpdateEvent(staged.event, accountID: accountID)
            if applied {
                appliedCount += 1
            }
            try? await queue.acknowledge(id: staged.id)
        }
        return appliedCount
    }

    private func applyCredentialUpdateEvent(
        _ event: AutoFillCredentialUpdateEvent,
        accountID: String
    ) async -> Bool {
        switch event {
        case .passkeyUserNameUpdated(let rpID, let userHandle, let newName, _):
            let trimmedNewName = newName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmedNewName.isEmpty,
                  let normalizedRPID = BlindIndex.normalizeRPID(rpID) else {
                return false
            }
            let rows = await activeLoginRowsMatchingRPID(accountID: accountID, normalizedRPID: normalizedRPID)
            var mutated = false
            for row in rows {
                guard var detail = try? await decryptSingleRow(accountID: accountID, row: row),
                      var login = detail.login else {
                    continue
                }
                var rowChanged = false
                for index in login.passkeys.indices {
                    guard let rawRP = login.passkeys[index].rpID,
                          BlindIndex.normalizeRPID(rawRP) == normalizedRPID,
                          Self.binaryFieldMatches(login.passkeys[index].userHandle, target: userHandle) else {
                        continue
                    }
                    let oldName = login.passkeys[index].userName
                    if oldName != trimmedNewName {
                        login.passkeys[index].userName = trimmedNewName
                        if login.passkeys[index].userDisplayName?.isEmpty != false
                            || login.passkeys[index].userDisplayName == oldName {
                            login.passkeys[index].userDisplayName = trimmedNewName
                        }
                        rowChanged = true
                    }
                }
                if rowChanged {
                    detail.login = login
                    if (try? await updatePlaintextCipher(accountID: accountID, cipher: detail)) != nil {
                        mutated = true
                    }
                }
            }
            return mutated

        case .unknownPasskey(let rpID, let credentialID, let reportedAt):
            guard let normalizedRPID = BlindIndex.normalizeRPID(rpID),
                  !credentialID.isEmpty else {
                return false
            }
            let targetBase64URL = Base64URL.encode(credentialID)
            let rows = await activeLoginRowsMatchingRPID(accountID: accountID, normalizedRPID: normalizedRPID)
            var mutated = false
            for row in rows {
                guard var detail = try? await decryptSingleRow(accountID: accountID, row: row),
                      var login = detail.login else {
                    continue
                }
                var rowChanged = false
                for index in login.passkeys.indices {
                    guard let rawRP = login.passkeys[index].rpID,
                          BlindIndex.normalizeRPID(rawRP) == normalizedRPID,
                          Self.passkeyCredentialIDMatches(
                            login.passkeys[index].credentialID,
                            target: credentialID,
                            targetBase64URL: targetBase64URL
                          ) else {
                        continue
                    }
                    if let created = login.passkeys[index].creationDate, created > reportedAt {
                        // Never hide a passkey registered strictly after the RP report timestamp.
                        continue
                    }
                    let currentlyHidden = login.passkeys[index].discoverable?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased() == "false"
                    if !currentlyHidden {
                        login.passkeys[index].discoverable = "false"
                        rowChanged = true
                    }
                }
                if rowChanged {
                    detail.login = login
                    if (try? await updatePlaintextCipher(accountID: accountID, cipher: detail)) != nil {
                        mutated = true
                    }
                }
            }
            return mutated

        case .allAcceptedPasskeys(let rpID, let userHandle, let acceptedCredentialIDs, let reportedAt):
            guard let normalizedRPID = BlindIndex.normalizeRPID(rpID),
                  !userHandle.isEmpty else {
                return false
            }
            let acceptedSet = Set(acceptedCredentialIDs.filter { !$0.isEmpty })
            let rows = await activeLoginRowsMatchingRPID(accountID: accountID, normalizedRPID: normalizedRPID)
            var mutated = false
            for row in rows {
                guard var detail = try? await decryptSingleRow(accountID: accountID, row: row),
                      var login = detail.login else {
                    continue
                }
                var rowChanged = false
                for index in login.passkeys.indices {
                    guard let rawRP = login.passkeys[index].rpID,
                          BlindIndex.normalizeRPID(rawRP) == normalizedRPID,
                          Self.binaryFieldMatches(login.passkeys[index].userHandle, target: userHandle),
                          let credBytes = Self.decodeCredentialIDBytes(login.passkeys[index].credentialID) else {
                        continue
                    }
                    if acceptedSet.contains(credBytes) {
                        continue
                    }
                    if let created = login.passkeys[index].creationDate, created > reportedAt {
                        continue
                    }
                    let currentlyHidden = login.passkeys[index].discoverable?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased() == "false"
                    if !currentlyHidden {
                        login.passkeys[index].discoverable = "false"
                        rowChanged = true
                    }
                }
                if rowChanged {
                    detail.login = login
                    if (try? await updatePlaintextCipher(accountID: accountID, cipher: detail)) != nil {
                        mutated = true
                    }
                }
            }
            return mutated

        case .unusedPassword:
            // Strictly non-destructive: never auto-delete a user's saved password based on an RP report.
            return false
        }
    }

    private func activeLoginRowsMatchingRPID(
        accountID: String,
        normalizedRPID: String
    ) async -> [CipherRow] {
        guard let tokens = try? await keyring.blindTokens(
            accountID: accountID,
            scope: .rpID,
            values: [normalizedRPID]
        ), !tokens.isEmpty else {
            return []
        }
        let rows = (try? await database.ciphersMatchingBlindTokens(
            accountID: accountID,
            scope: .rpID,
            tokenHashes: tokens,
            scopeFilter: .active
        )) ?? []
        return rows.filter { $0.type == CipherType.login.rawValue }
    }

    private static func passkeyCredentialIDMatches(
        _ rawField: String?,
        target: Data,
        targetBase64URL: String
    ) -> Bool {
        guard let raw = rawField?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return false
        }
        if raw == targetBase64URL { return true }
        if let decoded = decodeCredentialIDBytes(raw) {
            return decoded == target
        }
        return false
    }

    private static func decodeCredentialIDBytes(_ rawField: String?) -> Data? {
        guard let raw = rawField?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        if raw.count == 36, raw.contains("-"), let uuid = UUID(uuidString: raw) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return Base64URL.decode(raw) ?? Data(base64Encoded: raw)
    }

    private static func binaryFieldMatches(_ rawField: String?, target: Data) -> Bool {
        guard let raw = rawField?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return false
        }
        if let decoded = Base64URL.decode(raw) ?? Data(base64Encoded: raw) {
            return decoded == target
        }
        return false
    }

    // MARK: - Legacy Cipher Key Upgrade

    public func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        try await requireUnlocked(accountID: accountID)

        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let activeRows: [CipherRow]
        let pendingIDs: Set<String>
        do {
            activeRows = try await database.ciphers(accountID: accountID, scope: .active)
            pendingIDs = try await database.pendingEntityIDs(accountID: accountID, entityType: .cipher)
        } catch {
            throw VaultCoreError.map(error)
        }

        let legacyRows = activeRows.filter { row in
            (row.organizationID == nil || row.organizationID?.isEmpty == true)
                && (row.encCipherKey == nil || row.encCipherKey?.isEmpty == true)
        }

        var upgradedCount = 0
        var skippedCount = 0
        var stoppedEarly = false
        var upgradedIDs: [String] = []

        for row in legacyRows {
            if pendingIDs.contains(row.id) {
                skippedCount += 1
                continue
            }

            // Do not rotate a legacy user-keyed cipher that owns attachments, because server
            // attachments remain encrypted under the user key and `CipherRequest` cannot re-encrypt them.
            if let blob = row.encBlob,
               let payload = try? CipherPayload.decode(from: blob),
               let attachments = payload.attachments,
               !attachments.isEmpty {
                skippedCount += 1
                continue
            }

            guard let detail = try? await decryptSingleRow(accountID: accountID, row: row) else {
                skippedCount += 1
                continue
            }

            let encrypted: EncryptedCipherResult
            let blindEntries: [BlindIndexEntry]
            do {
                encrypted = try await keyring.encryptCipher(
                    accountID: accountID,
                    plaintext: detail,
                    generatePerItemKey: true
                )
                let rawBlind = try await keyring.computeCipherBlindIndexes(
                    accountID: accountID,
                    payload: encrypted.payload,
                    encCipherKey: encrypted.encCipherKey,
                    organizationID: nil
                )
                blindEntries = rawBlind.map { BlindIndexEntry(scope: $0.scope, tokenHash: $0.tokenHash) }
            } catch {
                skippedCount += 1
                continue
            }

            let request = CipherRequest(
                type: detail.type,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: detail.folderID,
                organizationId: nil,
                favorite: detail.favorite,
                reprompt: detail.reprompt,
                key: encrypted.encCipherKey,
                payload: encrypted.payload,
                lastKnownRevisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate),
                encryptedFor: accountID
            )

            do {
                let response = try await client.updateCipher(
                    id: row.id,
                    request: request,
                    accountID: accountID,
                    lease: lease
                )
                let serverRow = try Self.makeCipherRow(from: response, accountID: accountID)
                try await mutationCoordinator.run { [database] in
                    try await database.upsertCiphers([serverRow])
                    try await database.replaceBlindIndexes(
                        accountID: accountID,
                        cipherID: serverRow.id,
                        entries: blindEntries
                    )
                }
                upgradedCount += 1
                upgradedIDs.append(serverRow.id)
            } catch let error as NetworkingError {
                switch error {
                case .offline, .transport, .cancelled, .unauthorized, .accessTokenUnavailable:
                    stoppedEarly = true
                case .httpStatus(let code, _, _) where code == 429 || code >= 500:
                    stoppedEarly = true
                default:
                    skippedCount += 1
                }
                if stoppedEarly {
                    break
                }
            } catch {
                skippedCount += 1
            }
        }

        if !upgradedIDs.isEmpty {
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: upgradedIDs)
        }

        return CipherKeyUpgradeSummary(
            upgradedCount: upgradedCount,
            skippedCount: skippedCount,
            stoppedEarly: stoppedEarly
        )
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

    private func postFolderDeleteRefresh(
        accountID: String,
        deletedFolderID: String
    ) async {
        invalidateMetadataCache(accountID: accountID)
        if let cached = summaryCache[accountID] {
            let affectedCipherIDs = cached
                .filter { $0.folderID == deletedFolderID }
                .map(\.id)
            if !affectedCipherIDs.isEmpty {
                await patchSummaryCache(accountID: accountID, changedCipherIDs: affectedCipherIDs)
            }
        }
        emit(.vaultChanged(accountID: accountID))
    }

    func hasPendingFolderCreate(accountID: String, folderID: String?) async -> Bool {
        guard let folderID, !folderID.isEmpty else { return false }
        guard let rows = try? await database.outbox(accountID: accountID) else { return false }
        return rows.contains {
            $0.entityType == .folder && $0.entityID == folderID && $0.opType == .create
        }
    }

    func loadResolvedCipherRow(accountID: String, cipherID: String) async throws -> CipherRow {
        do {
            let resolvedID = try await database.resolveCipherID(cipherID, accountID: accountID)
            guard let row = try await database.cipher(id: resolvedID, accountID: accountID) else {
                throw VaultCoreError.invalidInput("Cipher not found.")
            }
            return row
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    func decryptSingleRow(accountID: String, row: CipherRow) async throws -> PlaintextCipher {
        let input = try Self.makeCipherRecordInput(from: row)
        do {
            return try await keyring.decryptDetail(accountID: accountID, record: input)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func enqueueOfflineCipherCreate(
        accountID: String,
        draft: PlaintextCipher,
        encrypted: EncryptedCipherResult,
        blindEntries: [BlindIndexEntry],
        issue: OutboxIssue?
    ) async throws -> CipherSummary {
        let localID = UUID().uuidString.lowercased()
        let nowISO = BitwardenJSON.formatISO8601Date(now())
        let encBlob = try Self.encodeCipherPayload(encrypted.payload)

        let localRow = CipherRow(
            id: localID,
            accountID: accountID,
            type: draft.type.rawValue,
            folderID: draft.folderID,
            organizationID: draft.organizationID,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            edit: draft.edit,
            viewPassword: draft.viewPassword,
            revisionDate: nowISO,
            creationDate: nowISO,
            deletedDate: nil,
            archivedDate: nil,
            encName: encrypted.encName.stringValue,
            encNotes: encrypted.encNotes?.stringValue,
            encBlob: encBlob,
            encCipherKey: encrypted.encCipherKey?.stringValue
        )

        let outboxPayload = OutboxCipherPayload(
            type: draft.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: draft.folderID,
            organizationId: draft.organizationID,
            favorite: draft.favorite,
            reprompt: draft.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload
        )
        let payloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)
        let outboxDraft = OutboxDraft(
            accountID: accountID,
            opType: .create,
            entityType: .cipher,
            entityID: localID,
            payloadJSON: payloadJSON,
            lastKnownRevisionDate: nil,
            issue: issue
        )

        do {
            try await mutationCoordinator.run { [database] in
                try await database.enqueueAndCoalesceOutbox(
                    outboxDraft,
                    folderID: draft.folderID,
                    localCipher: localRow
                )
                try await database.replaceBlindIndexes(
                    accountID: accountID,
                    cipherID: localID,
                    entries: blindEntries
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: localRow,
            hasPendingChanges: true,
            pendingIssue: issue,
            changedCipherIDs: [localID]
        )
    }

    private func enqueueOfflineCipherUpdate(
        accountID: String,
        existing: CipherRow,
        cipher: PlaintextCipher,
        encrypted: EncryptedCipherResult,
        blindEntries: [BlindIndexEntry]
    ) async throws -> CipherSummary {
        let nowISO = BitwardenJSON.formatISO8601Date(now())
        let encBlob = try Self.encodeCipherPayload(encrypted.payload)

        let localRow = CipherRow(
            id: existing.id,
            accountID: accountID,
            type: cipher.type.rawValue,
            folderID: cipher.folderID,
            organizationID: cipher.organizationID,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            edit: cipher.edit,
            viewPassword: cipher.viewPassword,
            revisionDate: nowISO,
            creationDate: existing.creationDate,
            deletedDate: existing.deletedDate,
            archivedDate: existing.archivedDate,
            encName: encrypted.encName.stringValue,
            encNotes: encrypted.encNotes?.stringValue,
            encBlob: encBlob,
            encCipherKey: encrypted.encCipherKey?.stringValue
        )

        let outboxPayload = OutboxCipherPayload(
            type: cipher.type,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            folderId: cipher.folderID,
            organizationId: cipher.organizationID,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            key: encrypted.encCipherKey,
            payload: encrypted.payload
        )
        let payloadJSON = try Self.encodeOutboxCipherPayload(outboxPayload)
        let outboxDraft = OutboxDraft(
            accountID: accountID,
            opType: .update,
            entityType: .cipher,
            entityID: existing.id,
            payloadJSON: payloadJSON,
            lastKnownRevisionDate: existing.revisionDate,
            issue: nil
        )

        do {
            try await mutationCoordinator.run { [database] in
                try await database.enqueueAndCoalesceOutbox(
                    outboxDraft,
                    folderID: cipher.folderID,
                    localCipher: localRow
                )
                try await database.replaceBlindIndexes(
                    accountID: accountID,
                    cipherID: existing.id,
                    entries: blindEntries
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await finishCipherMutation(
            accountID: accountID,
            cipherRow: localRow,
            hasPendingChanges: true,
            pendingIssue: nil,
            changedCipherIDs: [existing.id]
        )
    }

    private func finishCipherMutation(
        accountID: String,
        cipherRow: CipherRow,
        hasPendingChanges: Bool,
        pendingIssue: OutboxIssue?,
        changedCipherIDs: [String]
    ) async throws -> CipherSummary {
        await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: changedCipherIDs)

        let input = try Self.makeCipherRecordInput(
            from: cipherRow,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        )
        let decrypted: [CipherSummary]
        do {
            decrypted = try await keyring.decryptSummaries(
                accountID: accountID,
                records: [input],
                onMissingKey: .placeholder()
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let summary = decrypted.first else {
            throw VaultCoreError.crypto("Unable to build summary for mutated cipher.")
        }
        return summary
    }

    private func postVaultMutationRefresh(
        accountID: String,
        changedCipherIDs: [String]
    ) async {
        await patchSummaryCache(accountID: accountID, changedCipherIDs: changedCipherIDs)
        if let engine = try? await syncEngine(for: accountID) {
            await engine.publishIncrementalDiff(
                accountID: accountID,
                changedCipherIDs: changedCipherIDs
            )
        }
        if sshAgentEnabled {
            await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
        }
        emit(.vaultChanged(accountID: accountID))
    }

    private func fetchServerCipherForResolution(
        accountID: String,
        cipherID: String,
        opType: OutboxOpType
    ) async throws -> CipherResponse? {
        if opType == .create {
            // A failed or unconfirmed local create may not exist on the server.
            if let lease = try? await activeLease(for: accountID),
               let client = try? await apiClient(for: accountID),
               let syncResponse = try? await client.sync(
                   accountID: accountID,
                   lease: lease,
                   excludeDomains: true
               ) {
                return syncResponse.ciphers.first(where: { $0.id == cipherID })
            }
            return nil
        }

        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        do {
            let syncResponse = try await client.sync(
                accountID: accountID,
                lease: lease,
                excludeDomains: true
            )
            return syncResponse.ciphers.first(where: { $0.id == cipherID })
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Static Formatting & Filtering Helpers

    static func shouldQueueOffline(_ error: NetworkingError) -> Bool {
        switch error {
        case .offline, .transport:
            return true
        default:
            return false
        }
    }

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

    static func makeCipherRecordInput(
        from row: CipherRow,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
    ) throws -> CipherRecordInput {
        guard let cipherType = CipherType(rawValue: row.type) else {
            throw VaultCoreError.storage("Unknown cipher type \(row.type).")
        }
        guard let rawEncName = row.encName,
              let encName = try? EncString(parsing: rawEncName) else {
            throw VaultCoreError.crypto("Malformed encrypted cipher name.")
        }
        let encNotes = row.encNotes.flatMap { try? EncString(parsing: $0) }
        let encCipherKey = row.encCipherKey.flatMap { try? EncString(parsing: $0) }

        return CipherRecordInput(
            id: row.id,
            accountID: row.accountID,
            type: cipherType,
            folderID: row.folderID,
            organizationID: row.organizationID,
            favorite: row.favorite,
            reprompt: row.reprompt,
            edit: row.edit,
            viewPassword: row.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0),
            creationDate: BitwardenJSON.parseISO8601Date(row.creationDate),
            deletedDate: row.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
            archivedDate: row.archivedDate.flatMap(BitwardenJSON.parseISO8601Date),
            encName: encName,
            encNotes: encNotes,
            encBlob: row.encBlob,
            encCipherKey: encCipherKey,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        )
    }

    static func makeCipherRow(
        from response: CipherResponse,
        accountID: String
    ) throws -> CipherRow {
        let payload = CipherPayload(from: response)
        let encBlob = try encodeCipherPayload(payload)
        return CipherRow(
            id: response.id,
            accountID: accountID,
            type: response.type.rawValue,
            folderID: response.folderId,
            organizationID: response.organizationId,
            favorite: response.favorite,
            reprompt: response.reprompt,
            edit: response.edit ?? true,
            viewPassword: response.viewPassword ?? true,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(response.creationDate ?? response.revisionDate),
            deletedDate: response.deletedDate.map(BitwardenJSON.formatISO8601Date),
            archivedDate: response.archivedDate.map(BitwardenJSON.formatISO8601Date),
            encName: response.name.stringValue,
            encNotes: response.notes?.stringValue,
            encBlob: encBlob,
            encCipherKey: response.key?.stringValue
        )
    }

    static func encodeCipherPayload(_ payload: CipherPayload) throws -> String {
        do {
            return try payload.encodedJSON()
        } catch {
            throw VaultCoreError.invalidInput("Failed to encode cipher payload.")
        }
    }

    static func encodeOutboxCipherPayload(_ payload: OutboxCipherPayload) throws -> String {
        do {
            return try payload.encodedJSON()
        } catch {
            throw VaultCoreError.invalidInput("Failed to encode outbox cipher payload.")
        }
    }

    static func encodeOutboxFolderPayload(_ payload: OutboxFolderPayload) throws -> String {
        do {
            return try payload.encodedJSON()
        } catch {
            throw VaultCoreError.invalidInput("Failed to encode outbox folder payload.")
        }
    }
}
