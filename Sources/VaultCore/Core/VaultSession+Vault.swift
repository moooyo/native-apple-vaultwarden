import Darwin
import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Single-hop snapshot of decrypted non-secret vault projections for reactive UI stores.
public struct VaultProjectionSnapshot: Sendable {
    public let revision: UInt64
    public let summaries: [CipherSummary]
    public let folders: [FolderSummary]
    public let searchDocuments: [String: SearchDocumentCipher]
    public let recentUse: [String: Date]

    public init(
        revision: UInt64,
        summaries: [CipherSummary],
        folders: [FolderSummary],
        searchDocuments: [String: SearchDocumentCipher],
        recentUse: [String: Date]
    ) {
        self.revision = revision
        self.summaries = summaries
        self.folders = folders
        self.searchDocuments = searchDocuments
        self.recentUse = recentUse
    }
}

extension VaultSession {
    // MARK: - In-Memory Query, Filter, Search & Folders

    /// Directly filters and sorts the active unlocked account's in-memory `CipherSummary` list.
    /// Zero SQLite queries, zero keyset pagination.
    public func queryCiphers(
        filter: VaultFilter = VaultFilter(),
        sort: VaultSortOrder = .nameAscending
    ) async throws -> [CipherSummary] {
        _ = try await requireUnlockedAccount()
        return Self.filterAndSort(
            summaries: cachedSummaries,
            searchDocs: cachedSearchDocs,
            recentUse: cachedRecentUse,
            filter: filter,
            sort: sort
        )
    }

    /// Pure in-memory filter, search scoring, and sort shared by `VaultSession` and `VaultStore`.
    public static func filterAndSort(
        summaries: [CipherSummary],
        searchDocs: [String: SearchDocumentCipher] = [:],
        recentUse: [String: Date] = [:],
        filter: VaultFilter = VaultFilter(),
        sort: VaultSortOrder = .nameAscending
    ) -> [CipherSummary] {
        let queryTokens = filter.searchQuery
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .split(whereSeparator: \.isWhitespace)
            .map(String.init)

        var scored: [(summary: CipherSummary, score: Int)] = []
        scored.reserveCapacity(summaries.count)

        for summary in summaries {
            // Scope filter
            switch filter.scope {
            case .active:
                guard summary.isActive else { continue }
            case .archived:
                guard summary.isArchived else { continue }
            case .trashed:
                guard summary.isTrashed else { continue }
            case .all:
                break
            }

            // Facet filters
            if let type = filter.type, summary.type != type { continue }
            if filter.onlyFavorites && !summary.favorite { continue }
            if filter.onlyWithTOTP && !summary.hasTOTP { continue }
            if filter.onlyWithPasskeys && !summary.hasPasskey { continue }
            if filter.unfiledOnly {
                if summary.folderID != nil { continue }
            } else if let folderID = filter.folderID {
                if summary.folderID != folderID { continue }
            }

            // Search scoring across summary + non-secret SearchDocumentCipher
            if queryTokens.isEmpty {
                scored.append((summary, 0))
            } else {
                let doc = searchDocs[summary.id]
                if let score = Self.matchScore(summary: summary, doc: doc, tokens: queryTokens) {
                    scored.append((summary, score))
                }
            }
        }

        scored.sort { lhs, rhs in
            if !queryTokens.isEmpty && lhs.score != rhs.score {
                return lhs.score > rhs.score
            }
            return Self.compareSummaries(lhs.summary, rhs.summary, sort: sort, recentUse: recentUse)
        }

        return scored.map(\.summary)
    }

    /// Returns all non-secret decrypted projections in a single actor hop.
    public func projectionSnapshot() async throws -> VaultProjectionSnapshot {
        _ = try await requireUnlockedAccount()
        return VaultProjectionSnapshot(
            revision: projectionRevision,
            summaries: cachedSummaries,
            folders: cachedFolders,
            searchDocuments: cachedSearchDocs,
            recentUse: cachedRecentUse
        )
    }

    public func allSummaries() async throws -> [CipherSummary] {
        _ = try await requireUnlockedAccount()
        return cachedSummaries
    }

    public func folders() async throws -> [FolderSummary] {
        _ = try await requireUnlockedAccount()
        return cachedFolders
    }

    // MARK: - Live TOTP Codes

    public func totpCodes(at date: Date = Date()) async throws -> [TOTPCodeSnapshot] {
        let (account, _) = try await requireUnlockedAccount()
        let loginCiphers = try await fileStore.ciphers(accountID: account.id, type: .login)
        let loginsByID = Dictionary(uniqueKeysWithValues: loginCiphers.map { ($0.id, $0) })
        let totpSummaries = cachedSummaries.filter { $0.isActive && $0.type == .login && $0.hasTOTP }

        var snapshots: [TOTPCodeSnapshot] = []
        snapshots.reserveCapacity(totpSummaries.count)
        for summary in totpSummaries {
            guard let response = loginsByID[summary.id],
                  let rawSeed = try? await keyring.decryptLoginTOTP(accountID: account.id, cipher: response),
                  let config = try? TOTP.parse(rawSeed) else {
                continue
            }
            let code = TOTP.code(for: config, at: date)
            let remaining = TOTP.secondsRemaining(for: config, at: date)
            snapshots.append(
                TOTPCodeSnapshot(
                    cipherID: summary.id,
                    name: summary.name,
                    username: summary.subtitle,
                    code: code,
                    period: config.period,
                    remainingSeconds: remaining,
                    generatedAt: date
                )
            )
        }
        return snapshots.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    public func totpCode(cipherID: String, at date: Date = Date()) async throws -> TOTPCodeSnapshot? {
        let (account, _) = try await requireUnlockedAccount()
        guard let response = try await fileStore.cipher(accountID: account.id, id: cipherID),
              let rawSeed = try? await keyring.decryptLoginTOTP(accountID: account.id, cipher: response),
              let config = try? TOTP.parse(rawSeed) else {
            return nil
        }
        let code = TOTP.code(for: config, at: date)
        let summary = cachedSummaries.first { $0.id == cipherID }
        return TOTPCodeSnapshot(
            cipherID: cipherID,
            name: summary?.name ?? "",
            username: summary?.subtitle,
            code: code,
            period: config.period,
            remainingSeconds: TOTP.secondsRemaining(for: config, at: date),
            generatedAt: date
        )
    }

    // MARK: - Single-Item Decryption & CRUD

    /// Performs just-in-time decryption of a single personal cipher and returns `PlaintextCipher`.
    public func cipherDetail(
        id: String,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        let (account, _) = try await requireUnlockedAccount()
        guard let response = try await fileStore.cipher(accountID: account.id, id: id) else {
            throw VaultCoreError.itemNotFound
        }
        try await requireRepromptIfNeeded(reprompt: response.reprompt, password: repromptPassword)
        return try await decryptCipherDetailVerified(response: response, accountID: account.id)
    }

    private func decryptCipherDetailVerified(
        id: String,
        accountID: String
    ) async throws -> PlaintextCipher {
        guard let response = try await fileStore.cipher(accountID: accountID, id: id) else {
            throw VaultCoreError.itemNotFound
        }
        return try await decryptCipherDetailVerified(response: response, accountID: accountID)
    }

    private func decryptCipherDetailVerified(
        response: CipherResponse,
        accountID: String
    ) async throws -> PlaintextCipher {
        do {
            return try await keyring.decryptDetail(accountID: accountID, cipher: response)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    @discardableResult
    public func createCipher(_ plaintext: PlaintextCipher) async throws -> CipherSummary {
        try await createCipherInternal(plaintext, refreshDerivedProjection: true)
    }

    @discardableResult
    func createCipherInternal(
        _ plaintext: PlaintextCipher,
        refreshDerivedProjection: Bool
    ) async throws -> CipherSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let trimmedName = plaintext.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw VaultCoreError.invalidInput("Item name is required.")
        }

        var request: CipherRequest
        do {
            request = try await keyring.encryptCipher(
                accountID: account.id,
                plaintext: plaintext,
                generatePerItemKey: true
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        request.encryptedFor = account.id

        let client = try await apiClient(for: account)
        let created: CipherResponse
        do {
            created = try await client.createCipher(request, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await commitMutatedCipher(
            created,
            accountID: account.id,
            expectedGeneration: expectedGen,
            refreshDerivedProjection: refreshDerivedProjection
        )
    }

    @discardableResult
    public func updateCipher(
        _ plaintext: PlaintextCipher,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        try await updateCipherInternal(
            plaintext,
            repromptPassword: repromptPassword,
            refreshDerivedProjection: true
        )
    }

    @discardableResult
    func updateCipherInternal(
        _ plaintext: PlaintextCipher,
        repromptPassword: String? = nil,
        refreshDerivedProjection: Bool
    ) async throws -> CipherSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let id = plaintext.id, !id.isEmpty else {
            throw VaultCoreError.invalidInput("Cipher ID is required for updates.")
        }
        let trimmedName = plaintext.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw VaultCoreError.invalidInput("Item name is required.")
        }

        guard let existing = try await fileStore.cipher(accountID: account.id, id: id) else {
            throw VaultCoreError.itemNotFound
        }
        if let openedRevision = plaintext.revision,
           openedRevision.compare(to: existing.revision) != .orderedSame {
            throw VaultCoreError.conflict("Item was modified on another device. Sync and try again.")
        }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

        // Append previous login password to password history if changed.
        var effectivePlaintext = plaintext
        if plaintext.type == .login,
           let previousDetail = try? await keyring.decryptDetail(accountID: account.id, cipher: existing),
           let oldPassword = previousDetail.login?.password,
           !oldPassword.isEmpty,
           oldPassword != plaintext.login?.password {
            var history = effectivePlaintext.passwordHistory
            history.insert(PlaintextPasswordHistory(password: oldPassword, lastUsedDate: Date()), at: 0)
            if history.count > 5 { history = Array(history.prefix(5)) }
            effectivePlaintext.passwordHistory = history
            effectivePlaintext.login?.passwordRevisionDate = Date()
        }

        var request: CipherRequest
        do {
            request = try await keyring.encryptCipher(
                accountID: account.id,
                plaintext: effectivePlaintext,
                generatePerItemKey: existing.key != nil,
                existingEncCipherKey: existing.key,
                existingAttachments: existing.attachments,
                lastKnownRevision: plaintext.revision ?? existing.revision
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        request.encryptedFor = account.id

        let client = try await apiClient(for: account)
        let updated: CipherResponse
        do {
            updated = try await client.updateCipher(
                id: id,
                request: request,
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await commitMutatedCipher(
            updated,
            accountID: account.id,
            expectedGeneration: expectedGen,
            refreshDerivedProjection: refreshDerivedProjection
        )
    }

    @discardableResult
    public func cloneCipher(
        id: String,
        repromptPassword: String? = nil
    ) async throws -> CipherSummary {
        var detail = try await cipherDetail(id: id, repromptPassword: repromptPassword)
        detail.id = nil
        detail.name = "\(detail.name) - Clone"
        detail.attachments = []
        detail.login?.passkeys = []
        detail.revision = nil
        detail.creationDate = nil
        detail.deletedDate = nil
        detail.archivedDate = nil
        return try await createCipher(detail)
    }

    @discardableResult
    public func toggleFavorite(id: String) async throws -> CipherSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let existing = try await fileStore.cipher(accountID: account.id, id: id) else {
            throw VaultCoreError.itemNotFound
        }
        try requireGeneration(expectedGen, accountID: account.id)
        // Flip plaintext `favorite` directly on the encrypted wire payload with zero re-encryption.
        let request = CipherRequest(
            type: existing.type,
            name: existing.name,
            notes: existing.notes,
            folderId: existing.folderId,
            favorite: !existing.favorite,
            reprompt: existing.reprompt,
            key: existing.key,
            login: existing.login,
            card: existing.card,
            identity: existing.identity,
            secureNote: existing.secureNote,
            sshKey: existing.sshKey,
            fields: existing.fields,
            passwordHistory: existing.passwordHistory,
            lastKnownRevision: existing.revision,
            encryptedFor: account.id
        )
        let client = try await apiClient(for: account)
        let updated: CipherResponse
        do {
            updated = try await client.updateCipher(
                id: existing.id,
                request: request,
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        return try await commitMutatedCipher(updated, accountID: account.id, expectedGeneration: expectedGen)
    }

    private func updateCipherWithoutReprompt(
        _ plaintext: PlaintextCipher,
        existing: CipherResponse,
        account: StoredAccount,
        expectedGeneration expectedGen: UInt64
    ) async throws -> CipherSummary {
        try requireGeneration(expectedGen, accountID: account.id)
        var request = try await keyring.encryptCipher(
            accountID: account.id,
            plaintext: plaintext,
            generatePerItemKey: existing.key != nil,
            existingEncCipherKey: existing.key,
            existingAttachments: existing.attachments,
            lastKnownRevision: existing.revision
        )
        request.encryptedFor = account.id
        let client = try await apiClient(for: account)
        let updated: CipherResponse
        do {
            updated = try await client.updateCipher(
                id: existing.id,
                request: request,
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        return try await commitMutatedCipher(updated, accountID: account.id, expectedGeneration: expectedGen)
    }

    public func softDeleteCipher(id: String, repromptPassword: String? = nil) async throws {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let existing = try await fileStore.cipher(accountID: account.id, id: id) else {
            throw VaultCoreError.itemNotFound
        }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

        let client = try await apiClient(for: account)
        do {
            try await client.softDeleteCipher(id: id, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }

        // Fetch authoritative trashed cipher or mark deletedDate locally if server returns 200.
        if let fetched = try? await client.fetchCipher(id: id, accountID: account.id, generation: expectedGen) {
            _ = try await commitMutatedCipher(fetched, accountID: account.id, expectedGeneration: expectedGen)
        } else {
            let trashed = CipherResponse(
                id: existing.id,
                organizationId: nil,
                folderId: existing.folderId,
                type: existing.type,
                name: existing.name,
                notes: existing.notes,
                favorite: existing.favorite,
                reprompt: existing.reprompt,
                login: existing.login,
                card: existing.card,
                identity: existing.identity,
                secureNote: existing.secureNote,
                sshKey: existing.sshKey,
                fields: existing.fields,
                attachments: existing.attachments,
                passwordHistory: existing.passwordHistory,
                key: existing.key,
                revisionDate: Date(),
                creationDate: existing.creationDate,
                deletedDate: Date(),
                archivedDate: existing.archivedDate
            )
            _ = try await commitMutatedCipher(trashed, accountID: account.id, expectedGeneration: expectedGen)
        }
    }

    @discardableResult
    public func restoreCipher(id: String) async throws -> CipherSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let client = try await apiClient(for: account)
        let restored: CipherResponse
        do {
            restored = try await client.restoreCipher(id: id, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }
        return try await commitMutatedCipher(restored, accountID: account.id, expectedGeneration: expectedGen)
    }

    public func deleteCipherPermanently(id: String, repromptPassword: String? = nil) async throws {
        let (account, expectedGen) = try await requireUnlockedAccount()
        if let existing = try await fileStore.cipher(accountID: account.id, id: id) {
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
        }
        let client = try await apiClient(for: account)
        do {
            try await client.deleteCipher(id: id, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }

        try requireGeneration(expectedGen, accountID: account.id)
        try await fileStore.deleteCipher(id: id, accountID: account.id)
        try requireGeneration(expectedGen, accountID: account.id)
        removeIncrementalCipher(id: id)
        emit(.vaultChanged(accountID: account.id))
        await refreshDerivedProjections(accountID: account.id, expectedGeneration: expectedGen)
    }

    @discardableResult
    public func archiveCipher(id: String) async throws -> CipherSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let client = try await apiClient(for: account)
        let archived: CipherResponse
        do {
            archived = try await client.archiveCipher(id: id, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }
        return try await commitMutatedCipher(archived, accountID: account.id, expectedGeneration: expectedGen)
    }

    @discardableResult
    public func unarchiveCipher(id: String) async throws -> CipherSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let client = try await apiClient(for: account)
        let unarchived: CipherResponse
        do {
            unarchived = try await client.unarchiveCipher(id: id, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }
        return try await commitMutatedCipher(unarchived, accountID: account.id, expectedGeneration: expectedGen)
    }

    @discardableResult
    public func deletePasskey(
        cipherID: String,
        credentialID: String,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let existing = try await fileStore.cipher(accountID: account.id, id: cipherID) else {
            throw VaultCoreError.itemNotFound
        }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
        try requireGeneration(expectedGen, accountID: account.id)

        var detail = try await decryptCipherDetailVerified(response: existing, accountID: account.id)
        guard var login = detail.login else {
            throw VaultCoreError.itemNotFound
        }
        let targetCanonical = VaultKeyring.canonicalCredentialID(credentialID) ?? credentialID
        let originalCount = login.passkeys.count
        login.passkeys.removeAll { pk in
            guard let id = pk.credentialID else { return false }
            return id == credentialID || VaultKeyring.canonicalCredentialID(id) == targetCanonical
        }
        guard login.passkeys.count < originalCount else {
            throw VaultCoreError.itemNotFound
        }
        detail.login = login
        _ = try await updateCipherWithoutReprompt(
            detail,
            existing: existing,
            account: account,
            expectedGeneration: expectedGen
        )
        return try await decryptCipherDetailVerified(id: cipherID, accountID: account.id)
    }

    public func recordItemUse(id: String) async {
        guard let (account, _) = try? await requireUnlockedAccount() else { return }
        let now = Date()
        cachedRecentUse[id] = now
        projectionRevision &+= 1
        _ = try? await fileStore.mutateLocalState(accountID: account.id) { state in
            state.recentUse[id] = now
        }
        emit(.vaultChanged(accountID: account.id))
    }

    // MARK: - Folders

    @discardableResult
    public func createFolder(name: String) async throws -> FolderSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VaultCoreError.invalidInput("Folder name is required.")
        }

        let encName: EncString
        do {
            encName = try await keyring.encryptString(trimmed, accountID: account.id)
        } catch {
            throw VaultCoreError.map(error)
        }

        let client = try await apiClient(for: account)
        let created: FolderResponse
        do {
            created = try await client.createFolder(
                FolderRequest(name: encName),
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        try requireGeneration(expectedGen, accountID: account.id)
        try await fileStore.upsertFolder(created, accountID: account.id)
        try requireGeneration(expectedGen, accountID: account.id)
        let summary = FolderSummary(
            id: created.id,
            accountID: account.id,
            name: trimmed,
            itemCount: 0,
            revisionDate: created.revisionDate
        )
        cachedFolders.removeAll { $0.id == created.id }
        cachedFolders.append(summary)
        recomputeFolderCounts()
        projectionRevision &+= 1
        emit(.vaultChanged(accountID: account.id))
        return cachedFolders.first { $0.id == created.id } ?? summary
    }

    @discardableResult
    public func renameFolder(id: String, name: String) async throws -> FolderSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VaultCoreError.invalidInput("Folder name is required.")
        }

        let encName: EncString
        do {
            encName = try await keyring.encryptString(trimmed, accountID: account.id)
        } catch {
            throw VaultCoreError.map(error)
        }

        let client = try await apiClient(for: account)
        let updated: FolderResponse
        do {
            updated = try await client.updateFolder(
                id: id,
                request: FolderRequest(name: encName),
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        try requireGeneration(expectedGen, accountID: account.id)
        try await fileStore.upsertFolder(updated, accountID: account.id)
        try requireGeneration(expectedGen, accountID: account.id)
        let summary = FolderSummary(
            id: updated.id,
            accountID: account.id,
            name: trimmed,
            itemCount: 0,
            revisionDate: updated.revisionDate
        )
        cachedFolders.removeAll { $0.id == updated.id }
        cachedFolders.append(summary)
        recomputeFolderCounts()
        projectionRevision &+= 1
        emit(.vaultChanged(accountID: account.id))
        return cachedFolders.first { $0.id == updated.id } ?? summary
    }

    public func deleteFolder(id: String) async throws {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let client = try await apiClient(for: account)
        do {
            try await client.deleteFolder(id: id, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }

        try requireGeneration(expectedGen, accountID: account.id)
        try await fileStore.deleteFolder(id: id, accountID: account.id)
        try requireGeneration(expectedGen, accountID: account.id)
        cachedFolders.removeAll { $0.id == id }
        cachedSummaries = cachedSummaries.map { s in
            guard s.folderID == id else { return s }
            return CipherSummary(
                id: s.id, accountID: s.accountID, type: s.type, name: s.name, subtitle: s.subtitle,
                folderID: nil, favorite: s.favorite, reprompt: s.reprompt, hasTOTP: s.hasTOTP,
                hasPasskey: s.hasPasskey, hasAttachments: s.hasAttachments, domains: s.domains,
                revisionDate: s.revisionDate, creationDate: s.creationDate,
                deletedDate: s.deletedDate, archivedDate: s.archivedDate
            )
        }
        recomputeFolderCounts()
        projectionRevision &+= 1
        emit(.vaultChanged(accountID: account.id))
    }

    // MARK: - Attachments

    @discardableResult
    public func uploadAttachment(
        cipherID: String,
        fileURL: URL,
        fileName: String? = nil,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let existing = try await fileStore.cipher(accountID: account.id, id: cipherID) else {
            throw VaultCoreError.itemNotFound
        }
        guard existing.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before adding attachments.")
        }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

        let rawName = (fileName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
            ? fileName!
            : fileURL.lastPathComponent
        let sanitizedName = rawName
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "\\", with: "_")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !sanitizedName.isEmpty else {
            throw VaultCoreError.invalidInput("Attachment filename is required.")
        }

        let prepared = try await keyring.prepareAttachmentUpload(
            accountID: account.id,
            fileName: sanitizedName,
            encCipherKey: existing.key
        )
        defer { prepared.contentKey.erase() }

        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-att-up-\(UUID().uuidString.lowercased()).tmp")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        let didStartScope = fileURL.startAccessingSecurityScopedResource()
        defer { if didStartScope { fileURL.stopAccessingSecurityScopedResource() } }

        let contentKey = prepared.contentKey
        let maxBytes = configuration.maximumAttachmentBytes
        let encryptedByteCount: Int = try await computePool.run { context in
            let input = try FileHandle(forReadingFrom: fileURL)
            defer { try? input.close() }
            FileManager.default.createFile(
                atPath: tempURL.path,
                contents: nil,
                attributes: [.posixPermissions: 0o600]
            )
            let output = try FileHandle(forWritingTo: tempURL)
            defer { try? output.close() }
            return try AttachmentFileCrypto.writeEncryptedFile(
                from: input,
                to: output,
                using: contentKey,
                maximumBytes: maxBytes,
                checkCancellation: { try context.checkCancellation() }
            )
        }

        let client = try await apiClient(for: account)
        let reservation: AttachmentUploadResponse
        do {
            reservation = try await client.createAttachment(
                cipherID: cipherID,
                request: AttachmentUploadRequest(
                    key: prepared.wrappedKey,
                    fileName: prepared.encryptedFileName,
                    fileSize: encryptedByteCount
                ),
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        guard !reservation.attachmentId.isEmpty,
              let uploadType = FileUploadType(rawValue: reservation.fileUploadType) else {
            throw VaultCoreError.conflict("Unexpected attachment reservation response.")
        }

        do {
            try await client.uploadAttachment(
                cipherID: cipherID,
                attachmentID: reservation.attachmentId,
                fileURL: tempURL,
                uploadURL: reservation.url,
                uploadType: uploadType,
                accountID: account.id,
                generation: expectedGen
            )
            let refreshed = try await client.fetchCipher(id: cipherID, accountID: account.id, generation: expectedGen)
            _ = try await commitMutatedCipher(refreshed, accountID: account.id, expectedGeneration: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await decryptCipherDetailVerified(id: cipherID, accountID: account.id)
    }

    public func downloadAttachment(
        cipherID: String,
        attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> DownloadedAttachment {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let existing = try await fileStore.cipher(accountID: account.id, id: cipherID) else {
            throw VaultCoreError.itemNotFound
        }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

        let client = try await apiClient(for: account)
        let info: AttachmentModel
        do {
            info = try await client.attachmentDownloadInfo(
                cipherID: cipherID,
                attachmentID: attachmentID,
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let rawDownloadURL = info.url, let downloadURL = URL(string: rawDownloadURL) else {
            throw VaultCoreError.network("Attachment download response did not include a valid URL.")
        }

        let localAtt = existing.attachments?.first { $0.id == attachmentID }
        let resolved = try await keyring.resolveAttachmentDecryption(
            accountID: account.id,
            encAttachmentKey: info.key ?? localAtt?.key,
            encFileName: info.fileName ?? localAtt?.fileName,
            encCipherKey: existing.key
        )
        defer { resolved.contentKey.erase() }

        let encryptedTempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-att-dl-\(UUID().uuidString.lowercased()).tmp")
        guard FileManager.default.createFile(
            atPath: encryptedTempURL.path,
            contents: nil,
            attributes: [.posixPermissions: NSNumber(value: Int(0o600))]
        ) else {
            throw VaultCoreError.storage("Unable to create temporary download file.")
        }
        defer { try? FileManager.default.removeItem(at: encryptedTempURL) }

        do {
            try await client.downloadAttachment(
                from: downloadURL,
                to: encryptedTempURL,
                maximumBytes: configuration.maximumAttachmentBytes
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let contentKey = resolved.contentKey
        let maxBytes = configuration.maximumAttachmentBytes
        let decryptedData: Data = try await computePool.run { context in
            let input = try FileHandle(forReadingFrom: encryptedTempURL)
            defer { try? input.close() }
            let outURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-att-plain-\(UUID().uuidString.lowercased()).tmp")
            let fd = Darwin.open(outURL.path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
            guard fd >= 0 else {
                throw VaultCoreError.storage("Unable to allocate anonymous temporary file.")
            }
            _ = Darwin.unlink(outURL.path)
            let output = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            _ = try AttachmentFileCrypto.readDecryptedFile(
                from: input,
                to: output,
                using: contentKey,
                maximumBytes: maxBytes,
                checkCancellation: { try context.checkCancellation() }
            )
            try output.seek(toOffset: 0)
            return try output.readToEnd() ?? Data()
        }

        return DownloadedAttachment(
            attachmentID: attachmentID,
            fileName: resolved.fileName ?? "attachment",
            data: decryptedData
        )
    }

    /// Streams an encrypted attachment directly to `destinationURL` with constant 64 KiB memory.
    public func downloadAttachmentToFile(
        cipherID: String,
        attachmentID: String,
        destinationURL: URL,
        repromptPassword: String? = nil
    ) async throws -> String {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let existing = try await fileStore.cipher(accountID: account.id, id: cipherID) else {
            throw VaultCoreError.itemNotFound
        }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

        let client = try await apiClient(for: account)
        let info: AttachmentModel
        do {
            info = try await client.attachmentDownloadInfo(
                cipherID: cipherID,
                attachmentID: attachmentID,
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let rawDownloadURL = info.url, let downloadURL = URL(string: rawDownloadURL) else {
            throw VaultCoreError.network("Attachment download response did not include a valid URL.")
        }

        let localAtt = existing.attachments?.first { $0.id == attachmentID }
        let resolved = try await keyring.resolveAttachmentDecryption(
            accountID: account.id,
            encAttachmentKey: info.key ?? localAtt?.key,
            encFileName: info.fileName ?? localAtt?.fileName,
            encCipherKey: existing.key
        )
        defer { resolved.contentKey.erase() }

        let encryptedTempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-att-dl-\(UUID().uuidString.lowercased()).tmp")
        guard FileManager.default.createFile(
            atPath: encryptedTempURL.path,
            contents: nil,
            attributes: [.posixPermissions: NSNumber(value: Int(0o600))]
        ) else {
            throw VaultCoreError.storage("Unable to create temporary download file.")
        }
        defer { try? FileManager.default.removeItem(at: encryptedTempURL) }

        do {
            try await client.downloadAttachment(
                from: downloadURL,
                to: encryptedTempURL,
                maximumBytes: configuration.maximumAttachmentBytes
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let contentKey = resolved.contentKey
        let maxBytes = configuration.maximumAttachmentBytes
        try await computePool.run { context in
            let input = try FileHandle(forReadingFrom: encryptedTempURL)
            defer { try? input.close() }
            let fd = Darwin.open(destinationURL.path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode_t(0o600))
            guard fd >= 0 else {
                throw VaultCoreError.storage("Unable to open attachment destination file.")
            }
            let output = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            _ = try AttachmentFileCrypto.readDecryptedFile(
                from: input,
                to: output,
                using: contentKey,
                maximumBytes: maxBytes,
                checkCancellation: { try context.checkCancellation() }
            )
        }
        return resolved.fileName ?? "attachment"
    }

    @discardableResult
    public func deleteAttachment(
        cipherID: String,
        attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard let existing = try await fileStore.cipher(accountID: account.id, id: cipherID) else {
            throw VaultCoreError.itemNotFound
        }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

        let client = try await apiClient(for: account)
        do {
            try await client.deleteAttachment(
                cipherID: cipherID,
                attachmentID: attachmentID,
                accountID: account.id,
                generation: expectedGen
            )
            let refreshed = try await client.fetchCipher(id: cipherID, accountID: account.id, generation: expectedGen)
            _ = try await commitMutatedCipher(refreshed, accountID: account.id, expectedGeneration: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await decryptCipherDetailVerified(id: cipherID, accountID: account.id)
    }

    // MARK: - Password Generator History

    public func generatorHistory() async throws -> [GeneratorHistoryItem] {
        let (account, _) = try await requireUnlockedAccount()
        let state = try await fileStore.loadLocalState(accountID: account.id)
        var decrypted: [GeneratorHistoryItem] = []
        decrypted.reserveCapacity(state.generatorHistory.count)
        for entry in state.generatorHistory {
            if let value = try? await keyring.decryptString(entry.encryptedValue, accountID: account.id) {
                decrypted.append(GeneratorHistoryItem(id: entry.id, value: value, createdAt: entry.createdAt))
            }
        }
        return decrypted
    }

    @discardableResult
    public func recordGeneratedPassword(_ value: String) async throws -> [GeneratorHistoryItem] {
        let (account, expectedGen) = try await requireUnlockedAccount()
        guard !value.isEmpty else { return try await generatorHistory() }
        let encryptedValue: EncString
        do {
            encryptedValue = try await keyring.encryptString(value, accountID: account.id)
        } catch {
            throw VaultCoreError.map(error)
        }

        let currentState = try await fileStore.loadLocalState(accountID: account.id)
        var duplicateIDs = Set<String>()
        for entry in currentState.generatorHistory {
            if let existing = try? await keyring.decryptString(entry.encryptedValue, accountID: account.id),
               existing == value {
                duplicateIDs.insert(entry.id)
            }
        }

        try requireGeneration(expectedGen, accountID: account.id)
        let newEntry = EncryptedGeneratorHistoryItem(encryptedValue: encryptedValue)
        try await fileStore.mutateLocalState(accountID: account.id) { state in
            state.generatorHistory.removeAll { duplicateIDs.contains($0.id) }
            state.generatorHistory.insert(newEntry, at: 0)
        }
        return try await generatorHistory()
    }

    public func clearGeneratorHistory() async throws {
        let (account, _) = try await requireUnlockedAccount()
        try await fileStore.mutateLocalState(accountID: account.id) { state in
            state.generatorHistory.removeAll()
        }
    }

    // MARK: - Internal Commit & Search Scoring Helpers

    func commitMutatedCipher(
        _ response: CipherResponse,
        accountID: String,
        expectedGeneration: UInt64,
        refreshDerivedProjection: Bool = true
    ) async throws -> CipherSummary {
        try requireGeneration(expectedGeneration, accountID: accountID)
        try await fileStore.upsertCipher(response, accountID: accountID)
        try requireGeneration(expectedGeneration, accountID: accountID)
        let summary = try await applyIncrementalCipher(
            response,
            accountID: accountID,
            expectedGeneration: expectedGeneration
        )
        emit(.vaultChanged(accountID: accountID))
        if refreshDerivedProjection {
            await refreshSingleCipherDerivedProjection(response, accountID: accountID, expectedGeneration: expectedGeneration)
        }
        return summary
    }

    private static func matchScore(
        summary: CipherSummary,
        doc: SearchDocumentCipher?,
        tokens: [String]
    ) -> Int? {
        let lowerName = summary.name.lowercased()
        let lowerSubtitle = summary.subtitle?.lowercased() ?? ""
        let lowerDomains = summary.domains.map { $0.lowercased() }
        let extraFields = doc?.searchTerms ?? []

        var totalScore = 0
        for token in tokens {
            var tokenBest = 0
            if lowerName == token {
                tokenBest = max(tokenBest, 100)
            } else if lowerName.hasPrefix(token) {
                tokenBest = max(tokenBest, 80)
            } else if lowerName.contains(token) {
                tokenBest = max(tokenBest, 60)
            }

            if lowerDomains.contains(where: { $0 == token || $0.hasPrefix(token) }) {
                tokenBest = max(tokenBest, 70)
            } else if lowerDomains.contains(where: { $0.contains(token) }) {
                tokenBest = max(tokenBest, 50)
            }

            if lowerSubtitle.hasPrefix(token) {
                tokenBest = max(tokenBest, 55)
            } else if lowerSubtitle.contains(token) {
                tokenBest = max(tokenBest, 40)
            }

            if tokenBest == 0 && extraFields.contains(where: { $0.contains(token) }) {
                tokenBest = 25
            }

            guard tokenBest > 0 else { return nil }
            totalScore += tokenBest
        }
        return totalScore + (summary.favorite ? 5 : 0)
    }

    private static func compareSummaries(
        _ lhs: CipherSummary,
        _ rhs: CipherSummary,
        sort: VaultSortOrder,
        recentUse: [String: Date]
    ) -> Bool {
        switch sort {
        case .nameAscending:
            let cmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
            return cmp != .orderedSame ? cmp == .orderedAscending : lhs.id < rhs.id
        case .nameDescending:
            let cmp = lhs.name.localizedCaseInsensitiveCompare(rhs.name)
            return cmp != .orderedSame ? cmp == .orderedDescending : lhs.id < rhs.id
        case .recentlyUsed:
            let lUse = recentUse[lhs.id] ?? .distantPast
            let rUse = recentUse[rhs.id] ?? .distantPast
            if lUse != rUse { return lUse > rUse }
            return lhs.revisionDate > rhs.revisionDate
        case .recentlyModified:
            if lhs.revisionDate != rhs.revisionDate { return lhs.revisionDate > rhs.revisionDate }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        case .recentlyCreated:
            let lDate = lhs.creationDate ?? lhs.revisionDate
            let rDate = rhs.creationDate ?? rhs.revisionDate
            if lDate != rDate { return lDate > rDate }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }
}
