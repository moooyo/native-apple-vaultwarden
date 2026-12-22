import CryptoKit
import Foundation
import VaultBase

extension VaultEngine {
    // MARK: - Single-Item Detail & Reprompt Guard

    public func cipherDetail(id: String, repromptPassword: String? = nil) async throws -> PlaintextCipher {
        let (_, userKey, expectedEpoch) = try requireUnlocked()
        guard let raw = try await database.cipher(id: id) else { throw VaultCoreError.itemNotFound }
        try requireEpoch(expectedEpoch)
        try await requireRepromptIfNeeded(reprompt: raw.reprompt, password: repromptPassword)
        try requireEpoch(expectedEpoch)
        return try VaultCrypto.decryptCipher(raw, using: userKey)
    }

    func requireRepromptIfNeeded(reprompt: Int, password: String?) async throws {
        guard reprompt != 0 else { return }
        guard let password, !password.isEmpty else { throw VaultCoreError.repromptRequired }
        guard try await verifyMasterPassword(password) else { throw VaultCoreError.invalidCredentials }
    }

    private func runSerialized<T: Sendable>(
        _ body: (StoredAccount, SymmetricCryptoKey, UInt64, BitwardenAPIClient) async throws -> T
    ) async throws -> T {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let client = try await apiClient(for: account)
            try requireEpoch(expectedEpoch)
            do {
                return try await body(account, userKey, expectedEpoch, client)
            } catch {
                throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes)
            }
        }
    }

    /// Shared password-history rotation helper used by both `updateCipher` and AutoFill `savePassword`.
    static func rotatePasswordHistoryIfNeeded(
        in draft: inout PlaintextCipher,
        oldPassword: String?,
        oldRevisionDate: Date,
        newPassword: String?
    ) {
        guard case .login(var login) = draft.body,
              let oldPassword, !oldPassword.isEmpty,
              oldPassword != newPassword else {
            return
        }
        draft.passwordHistory.insert(
            PlaintextPasswordHistory(password: oldPassword, lastUsedDate: oldRevisionDate),
            at: 0
        )
        if draft.passwordHistory.count > 5 {
            draft.passwordHistory = Array(draft.passwordHistory.prefix(5))
        }
        login.passwordRevisionDate = Date()
        draft.body = .login(login)
    }

    // MARK: - Cipher CRUD

    @discardableResult
    public func createCipher(_ draft: PlaintextCipher) async throws -> PlaintextCipher {
        try await runSerialized { _, userKey, expectedEpoch, client in
            let request = try VaultCrypto.encryptCipher(draft, using: userKey)
            let created = try await client.createCipher(request)
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(created, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
            return try VaultCrypto.decryptCipher(created, using: userKey)
        }
    }

    @discardableResult
    public func updateCipher(
        id: String,
        draft: PlaintextCipher,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        try await runSerialized { _, userKey, expectedEpoch, client in
            guard let existing = try await database.cipher(id: id) else { throw VaultCoreError.itemNotFound }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            try requireEpoch(expectedEpoch)

            var enriched = draft
            if case .login(let newLogin) = enriched.body,
               let oldDecrypted = try? VaultCrypto.decryptCipher(existing, using: userKey),
               case .login(let oldLogin) = oldDecrypted.body {
                Self.rotatePasswordHistoryIfNeeded(
                    in: &enriched,
                    oldPassword: oldLogin.password,
                    oldRevisionDate: oldLogin.passwordRevisionDate ?? existing.revisionDate,
                    newPassword: newLogin.password
                )
            }

            let request = try VaultCrypto.encryptCipher(
                enriched,
                existingCipherKey: existing.key,
                lastKnownRevision: existing.revision,
                using: userKey
            )
            let updated = try await client.updateCipher(id: id, request: request)
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(updated, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
            return try VaultCrypto.decryptCipher(updated, using: userKey)
        }
    }

    @discardableResult
    public func toggleFavorite(id: String) async throws -> VaultItemIndex {
        try await updateCipherMetadata(
            id: id,
            mutateRequest: { $0.favorite = !$1.favorite },
            mutateIndex: { $0.favorite = $1.favorite },
            recalculateFolders: false,
            publishIdentities: true
        )
    }

    @discardableResult
    public func moveCipher(id: String, toFolderID folderID: String?) async throws -> VaultItemIndex {
        try await updateCipherMetadata(
            id: id,
            mutateRequest: { req, _ in req.folderId = folderID },
            mutateIndex: { $0.folderID = $1.folderId },
            recalculateFolders: true,
            publishIdentities: false
        )
    }

    private func updateCipherMetadata(
        id: String,
        mutateRequest: (inout CipherRequest, CipherResponse) -> Void,
        mutateIndex: (inout VaultItemIndex, CipherResponse) -> Void,
        recalculateFolders: Bool,
        publishIdentities: Bool
    ) async throws -> VaultItemIndex {
        try await runSerialized { _, userKey, expectedEpoch, client in
            guard let existing = try await database.cipher(id: id) else { throw VaultCoreError.itemNotFound }
            var request = CipherRequest(from: existing)
            mutateRequest(&request, existing)
            let updated = try await client.updateCipher(id: id, request: request)
            try requireEpoch(expectedEpoch)

            let nextIndex: VaultItemIndex
            if var cached = cachedItemsByID[id] {
                mutateIndex(&cached, updated)
                cached.revisionDate = updated.revisionDate
                nextIndex = cached
            } else if let built = try VaultCrypto.buildItemIndex(from: updated, using: userKey) {
                nextIndex = built
            } else {
                throw VaultCoreError.itemNotFound
            }
            let dbRev = try await database.upsertCipher(updated)
            try requireEpoch(expectedEpoch)

            let previousIndex = cachedItemsByID[id]
            lastLoadedDBRevision = dbRev
            cachedItemsByID[id] = nextIndex
            if recalculateFolders { recalculateFolderCounts() }
            projectionRevision &+= 1
            emit(.vaultChanged)
            if publishIdentities {
                await publishCredentialIdentityDelta(oldItem: previousIndex, newItem: nextIndex)
            }
            return nextIndex
        }
    }

    public func softDeleteCipher(id: String, repromptPassword: String? = nil) async throws {
        try await runSerialized { _, userKey, expectedEpoch, client in
            guard var existing = try await database.cipher(id: id) else { throw VaultCoreError.itemNotFound }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            try await client.softDeleteCipher(id: id)
            try requireEpoch(expectedEpoch)

            existing.deletedDate = Date()
            try await commitCipherAtomically(existing, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func restoreCipher(id: String) async throws {
        try await runSerialized { _, userKey, expectedEpoch, client in
            let restored = try await client.restoreCipher(id: id)
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(restored, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func archiveCipher(id: String) async throws {
        try await runSerialized { _, userKey, expectedEpoch, client in
            let archived = try await client.archiveCipher(id: id)
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(archived, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func unarchiveCipher(id: String) async throws {
        try await runSerialized { _, userKey, expectedEpoch, client in
            let unarchived = try await client.unarchiveCipher(id: id)
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(unarchived, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func deleteCipherPermanently(id: String, repromptPassword: String? = nil) async throws {
        try await runSerialized { _, _, expectedEpoch, client in
            if let existing = try await database.cipher(id: id) {
                try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            }
            try await client.deleteCipher(id: id)
            try requireEpoch(expectedEpoch)
            let wasSSH = cachedItemsByID[id]?.type == .sshKey
            let dbRev = try await database.deleteCipher(id: id)
            try requireEpoch(expectedEpoch)
            lastLoadedDBRevision = dbRev
            let previousIndex = cachedItemsByID.removeValue(forKey: id)
            recalculateFolderCounts()
            projectionRevision &+= 1
            emit(.vaultChanged)
            await publishCredentialIdentityDelta(oldItem: previousIndex, newItem: nil)
            if wasSSH { await sshAgentManager.refreshPublicIdentities() }
        }
    }

    @discardableResult
    public func cloneCipher(id: String, repromptPassword: String? = nil) async throws -> PlaintextCipher {
        var detail = try await cipherDetail(id: id, repromptPassword: repromptPassword)
        detail.id = nil
        detail.revision = nil
        detail.creationDate = nil
        detail.deletedDate = nil
        detail.archivedDate = nil
        detail.attachments = []
        detail.passwordHistory = []
        detail.name = "\(detail.name) - Clone"
        if case .login(var login) = detail.body {
            login.passkeys = []
            detail.body = .login(login)
        }
        return try await createCipher(detail)
    }

    public func bulkSoftDeleteCiphers(ids: [String], repromptPassword: String? = nil) async throws {
        guard !ids.isEmpty else { return }
        try await runSerialized { _, userKey, expectedEpoch, client in
            var targets: [CipherResponse] = []
            targets.reserveCapacity(ids.count)
            var needsReprompt = false
            for id in ids {
                if let existing = try await database.cipher(id: id) {
                    if existing.reprompt != 0 { needsReprompt = true }
                    targets.append(existing)
                }
            }
            if needsReprompt {
                try await requireRepromptIfNeeded(reprompt: 1, password: repromptPassword)
                try requireEpoch(expectedEpoch)
            }
            for var existing in targets {
                try await client.softDeleteCipher(id: existing.id)
                try requireEpoch(expectedEpoch)
                existing.deletedDate = Date()
                try await commitCipherAtomically(existing, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
            }
        }
    }

    public func bulkDeleteCiphersPermanently(ids: [String], repromptPassword: String? = nil) async throws {
        guard !ids.isEmpty else { return }
        try await runSerialized { _, _, expectedEpoch, client in
            var needsReprompt = false
            for id in ids {
                if let existing = try await database.cipher(id: id), existing.reprompt != 0 {
                    needsReprompt = true
                    break
                }
            }
            if needsReprompt {
                try await requireRepromptIfNeeded(reprompt: 1, password: repromptPassword)
                try requireEpoch(expectedEpoch)
            }
            var hadSSH = false
            for id in ids {
                try await client.deleteCipher(id: id)
                try requireEpoch(expectedEpoch)
                if cachedItemsByID[id]?.type == .sshKey { hadSSH = true }
                let dbRev = try await database.deleteCipher(id: id)
                try requireEpoch(expectedEpoch)
                lastLoadedDBRevision = dbRev
                let previousIndex = cachedItemsByID.removeValue(forKey: id)
                await publishCredentialIdentityDelta(oldItem: previousIndex, newItem: nil)
            }
            recalculateFolderCounts()
            projectionRevision &+= 1
            emit(.vaultChanged)
            if hadSSH { await sshAgentManager.refreshPublicIdentities() }
        }
    }

    @discardableResult
    public func deletePasskey(cipherID: String, credentialID: String, repromptPassword: String? = nil) async throws -> PlaintextCipher {
        try await runSerialized { _, userKey, expectedEpoch, client in
            guard let existing = try await database.cipher(id: cipherID) else { throw VaultCoreError.itemNotFound }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            try requireEpoch(expectedEpoch)

            var detail = try VaultCrypto.decryptCipher(existing, using: userKey)
            guard case .login(var login) = detail.body else { throw VaultCoreError.itemNotFound }
            let targetCanonical = CredentialIDCodec.canonicalize(credentialID)
            login.passkeys.removeAll { pk in
                guard let raw = pk.credentialID else { return false }
                return raw == credentialID || (targetCanonical != nil && CredentialIDCodec.canonicalize(raw) == targetCanonical)
            }
            detail.body = .login(login)

            let request = try VaultCrypto.encryptCipher(
                detail,
                existingCipherKey: existing.key,
                lastKnownRevision: existing.revision,
                using: userKey
            )
            let updated = try await client.updateCipher(id: cipherID, request: request)
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(updated, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
            return try VaultCrypto.decryptCipher(updated, using: userKey)
        }
    }

    // MARK: - Folders

    @discardableResult
    public func createFolder(name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }
        return try await runSerialized { _, userKey, expectedEpoch, client in
            let created = try await client.createFolder(try VaultCrypto.encryptFolderName(trimmed, using: userKey))
            try requireEpoch(expectedEpoch)
            try await database.upsertFolder(created)
            lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
            let summary = VaultCrypto.decryptFolder(created, itemCount: 0, using: userKey)
            cachedFolders.append(summary)
            cachedFolders.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            projectionRevision &+= 1
            emit(.vaultChanged)
            return summary
        }
    }

    @discardableResult
    public func renameFolder(id: String, name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }
        return try await runSerialized { _, userKey, expectedEpoch, client in
            let updated = try await client.updateFolder(id: id, request: try VaultCrypto.encryptFolderName(trimmed, using: userKey))
            try requireEpoch(expectedEpoch)
            try await database.upsertFolder(updated)
            lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
            let existingCount = cachedFolders.first(where: { $0.id == id })?.itemCount ?? 0
            let summary = VaultCrypto.decryptFolder(updated, itemCount: existingCount, using: userKey)
            cachedFolders.removeAll { $0.id == id }
            cachedFolders.append(summary)
            cachedFolders.sort { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
            projectionRevision &+= 1
            emit(.vaultChanged)
            return summary
        }
    }

    public func deleteFolder(id: String) async throws {
        try await runSerialized { _, _, expectedEpoch, client in
            try await client.deleteFolder(id: id)
            try requireEpoch(expectedEpoch)
            try await database.deleteFolder(id: id)
            lastLoadedDBRevision = (try? await database.localMutationRevision()) ?? lastLoadedDBRevision
            cachedFolders.removeAll { $0.id == id }
            for (cipherID, var item) in cachedItemsByID where item.folderID == id {
                item.folderID = nil
                cachedItemsByID[cipherID] = item
            }
            projectionRevision &+= 1
            emit(.vaultChanged)
        }
    }

    // MARK: - Live TOTP Codes (Targeted Batch SQLite Query)

    public func totpCodes(at date: Date = Date()) async throws -> [TOTPCodeSnapshot] {
        let (_, userKey, expectedEpoch) = try requireUnlocked()
        let eligible = cachedItemsByID.values
            .filter { $0.isActive && $0.type == .login && $0.hasValidTOTP }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        guard !eligible.isEmpty else { return [] }

        let nonRepromptIDs = eligible.filter { $0.reprompt == 0 }.map(\.id)
        let loginCiphersByID: [String: CipherResponse]
        if !nonRepromptIDs.isEmpty {
            let fetched = try await database.ciphers(ids: nonRepromptIDs)
            try requireEpoch(expectedEpoch)
            loginCiphersByID = Dictionary(uniqueKeysWithValues: fetched.map { ($0.id, $0) })
        } else {
            loginCiphersByID = [:]
        }

        var results: [TOTPCodeSnapshot] = []
        results.reserveCapacity(eligible.count)
        for item in eligible {
            let primaryHost = item.uris.first?.host ?? item.domains.first
            let primaryURL = item.uris.first?.rawURI
            let lastUsed = recentUseCache[item.id]
            if item.reprompt != 0 {
                let rem = 30 - (Int(floor(date.timeIntervalSince1970)) % 30)
                let exp = Date(timeIntervalSince1970: floor(date.timeIntervalSince1970) + TimeInterval(rem))
                results.append(TOTPCodeSnapshot(
                    cipherID: item.id, name: item.name, subtitle: item.subtitle,
                    primaryWebsiteHost: primaryHost, primaryWebsiteURL: primaryURL,
                    reprompt: item.reprompt, code: nil, nextCode: nil, period: 30,
                    remainingSeconds: rem, expirationDate: exp, lastUsedDate: lastUsed
                ))
                continue
            }
            guard let raw = loginCiphersByID[item.id],
                  let secret = try VaultCrypto.decryptLoginTOTP(raw, using: userKey),
                  var cfg = try? TOTP.parse(secret) else { continue }
            defer { cfg.eraseSecret() }
            let code = TOTP.code(for: cfg, at: date)
            let rem = TOTP.secondsRemaining(for: cfg, at: date)
            let exp = Date(timeIntervalSince1970: floor(date.timeIntervalSince1970) + TimeInterval(rem))
            let nextCode = TOTP.code(for: cfg, at: exp)
            results.append(TOTPCodeSnapshot(
                cipherID: item.id, name: item.name, subtitle: item.subtitle,
                primaryWebsiteHost: primaryHost, primaryWebsiteURL: primaryURL,
                reprompt: 0, code: code, nextCode: nextCode, period: cfg.period,
                remainingSeconds: rem, expirationDate: exp, lastUsedDate: lastUsed
            ))
        }
        return results
    }

    public func totpCode(
        cipherID: String,
        at date: Date = Date(),
        repromptPassword: String? = nil
    ) async throws -> TOTPCodeSnapshot? {
        let (_, userKey, expectedEpoch) = try requireUnlocked()
        guard let raw = try await database.cipher(id: cipherID) else { return nil }
        try requireEpoch(expectedEpoch)
        try await requireRepromptIfNeeded(reprompt: raw.reprompt, password: repromptPassword)
        try requireEpoch(expectedEpoch)
        guard let secret = try VaultCrypto.decryptLoginTOTP(raw, using: userKey),
              var cfg = try? TOTP.parse(secret) else { return nil }
        defer { cfg.eraseSecret() }
        let code = TOTP.code(for: cfg, at: date)
        let rem = TOTP.secondsRemaining(for: cfg, at: date)
        let exp = Date(timeIntervalSince1970: floor(date.timeIntervalSince1970) + TimeInterval(rem))
        let nextCode = TOTP.code(for: cfg, at: exp)
        let item = cachedItemsByID[cipherID]
        return TOTPCodeSnapshot(
            cipherID: cipherID, name: item?.name ?? "Untitled", subtitle: item?.subtitle,
            primaryWebsiteHost: item?.uris.first?.host ?? item?.domains.first,
            primaryWebsiteURL: item?.uris.first?.rawURI,
            reprompt: raw.reprompt, code: code, nextCode: nextCode, period: cfg.period,
            remainingSeconds: rem, expirationDate: exp, lastUsedDate: recentUseCache[cipherID]
        )
    }

    // MARK: - Generator History & Recent Use

    public func generatorHistory() async throws -> [GeneratorHistoryItem] {
        let (_, userKey, expectedEpoch) = try requireUnlocked()
        let state = try await database.loadLocalState()
        try requireEpoch(expectedEpoch)
        return state.generatorHistory.compactMap { entry in
            guard let plaintext = try? SymmetricCrypto.decryptString(entry.encryptedValue, using: userKey),
                  !plaintext.isEmpty else { return nil }
            return GeneratorHistoryItem(id: entry.id, value: plaintext, createdAt: entry.createdAt, mode: entry.mode)
        }
    }

    @discardableResult
    public func recordGeneratedPassword(_ value: String, mode: String? = nil) async throws -> [GeneratorHistoryItem] {
        let (_, userKey, expectedEpoch) = try requireUnlocked()
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return try await generatorHistory() }

        // Decrypt existing history once outside the SQLite write transaction so crypto never holds the DB lock.
        let currentState = try await database.loadLocalState()
        try requireEpoch(expectedEpoch)
        var duplicateIDs: Set<String> = []
        var decryptedExisting: [GeneratorHistoryItem] = []
        decryptedExisting.reserveCapacity(currentState.generatorHistory.count + 1)
        for entry in currentState.generatorHistory {
            guard let plain = try? SymmetricCrypto.decryptString(entry.encryptedValue, using: userKey),
                  !plain.isEmpty else { continue }
            if plain == trimmed {
                duplicateIDs.insert(entry.id)
            } else {
                decryptedExisting.append(GeneratorHistoryItem(id: entry.id, value: plain, createdAt: entry.createdAt, mode: entry.mode))
            }
        }
        let newEntry = EncryptedGeneratorHistoryItem(
            encryptedValue: try SymmetricCrypto.encrypt(trimmed, using: userKey),
            mode: mode
        )

        let idsToRemove = duplicateIDs
        let updatedState = try await database.mutateLocalState { state in
            if !idsToRemove.isEmpty {
                state.generatorHistory.removeAll { idsToRemove.contains($0.id) }
            }
            state.generatorHistory.insert(newEntry, at: 0)
        }
        try requireEpoch(expectedEpoch)
        let allowedIDs = Set(updatedState.generatorHistory.map(\.id))
        var result = [GeneratorHistoryItem(id: newEntry.id, value: trimmed, createdAt: newEntry.createdAt, mode: newEntry.mode)]
        result.append(contentsOf: decryptedExisting.filter { allowedIDs.contains($0.id) })
        return result
    }

    public func clearGeneratorHistory() async throws {
        _ = try requireUnlocked()
        _ = try await database.mutateLocalState { $0.generatorHistory.removeAll() }
    }

    public func recordItemUse(cipherID: String) async {
        guard isUnlocked else { return }
        let now = Date()
        recentUseCache[cipherID] = now
        _ = try? await database.mutateLocalState { $0.recentUse[cipherID] = now }
    }

    // MARK: - Attachments

    @discardableResult
    public func uploadAttachment(
        cipherID: String,
        fileURL: URL,
        fileName: String? = nil,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        let maxBytes = configuration.maximumAttachmentBytes
        do {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            guard let existing = try await database.cipher(id: cipherID) else { throw VaultCoreError.itemNotFound }
            guard existing.deletedDate == nil else {
                throw VaultCoreError.invalidInput("Restore this item from Trash before adding attachments.")
            }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            try requireEpoch(expectedEpoch)

            let trimmedFileName = fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            let rawName = (trimmedFileName?.isEmpty == false) ? trimmedFileName! : fileURL.lastPathComponent
            let sanitizedName = rawName
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "\\", with: "_")
                .trimmingCharacters(in: .whitespacesAndNewlines)
            guard !sanitizedName.isEmpty else { throw VaultCoreError.invalidInput("Attachment filename is required.") }

            let prepared = try VaultCrypto.prepareAttachmentUpload(fileName: sanitizedName, encCipherKey: existing.key, using: userKey)
            defer { prepared.contentKey.erase() }

            // Encrypt directly into a single multipart-framed staging file off the serial write barrier
            // so uploading large attachments halves temp disk I/O and never stalls concurrent edits/syncs.
            let boundary = BitwardenAPIClient.makeMultipartBoundary()
            let multipartURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-att-up-\(UUID().uuidString.lowercased()).multipart")
            defer { try? FileManager.default.removeItem(at: multipartURL) }

            let contentKey = prepared.contentKey
            let encryptedByteCount: Int = try await offloadBlocking {
                let didStartScope = fileURL.startAccessingSecurityScopedResource()
                defer { if didStartScope { fileURL.stopAccessingSecurityScopedResource() } }
                let input = try FileHandle(forReadingFrom: fileURL)
                defer { try? input.close() }
                guard FileManager.default.createFile(atPath: multipartURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                    throw VaultCoreError.storage("Unable to create temporary upload staging file.")
                }
                let output = try FileHandle(forWritingTo: multipartURL)
                defer { try? output.close() }
                try output.write(contentsOf: BitwardenAPIClient.multipartHeader(boundary: boundary))
                let byteCount = try AttachmentFileCrypto.writeEncryptedFile(from: input, to: output, using: contentKey, maximumBytes: maxBytes)
                try output.write(contentsOf: BitwardenAPIClient.multipartTrailer(boundary: boundary))
                return byteCount
            }
            try requireEpoch(expectedEpoch)

            let client = try await apiClient(for: account)
            let reservation = try await client.createAttachment(
                cipherID: cipherID,
                request: AttachmentUploadRequest(key: prepared.wrappedKey, fileName: prepared.encryptedFileName, fileSize: encryptedByteCount)
            )
            try requireEpoch(expectedEpoch)
            guard !reservation.attachmentId.isEmpty else {
                throw VaultCoreError.conflict("Unexpected attachment reservation response.")
            }

            try await client.uploadAttachment(
                cipherID: cipherID,
                attachmentID: reservation.attachmentId,
                fileURL: multipartURL,
                preformattedMultipartBoundary: boundary
            )
            try requireEpoch(expectedEpoch)

            return try await runSerialized { _, commitUserKey, commitEpoch, commitClient in
                guard commitEpoch == expectedEpoch else { throw VaultCoreError.locked }
                let refreshed = try await commitClient.fetchCipher(id: cipherID)
                try requireEpoch(commitEpoch)
                try await commitCipherAtomically(refreshed, userKey: commitUserKey, expectedEpoch: commitEpoch, publishIdentities: false)
                return try VaultCrypto.decryptCipher(refreshed, using: commitUserKey)
            }
        } catch {
            throw VaultCoreError.map(error, maximumAttachmentBytes: maxBytes)
        }
    }

    public func downloadAttachment(
        cipherID: String,
        attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> DownloadedAttachment {
        let staging = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-att-mem-\(UUID().uuidString.lowercased()).tmp")
        defer { try? FileManager.default.removeItem(at: staging) }
        let fileName = try await downloadAttachmentToFile(
            cipherID: cipherID,
            attachmentID: attachmentID,
            destinationURL: staging,
            repromptPassword: repromptPassword
        )
        let data = try await offloadBlocking { try Data(contentsOf: staging) }
        return DownloadedAttachment(fileName: fileName, data: data)
    }

    @discardableResult
    public func downloadAttachmentToFile(
        cipherID: String,
        attachmentID: String,
        destinationURL: URL,
        repromptPassword: String? = nil
    ) async throws -> String {
        let (account, userKey, expectedEpoch) = try requireUnlocked()
        guard let existing = try await database.cipher(id: cipherID) else { throw VaultCoreError.itemNotFound }
        try requireEpoch(expectedEpoch)
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
        try requireEpoch(expectedEpoch)

        let client = try await apiClient(for: account)
        let info: AttachmentModel
        do { info = try await client.attachmentDownloadInfo(cipherID: cipherID, attachmentID: attachmentID) }
        catch { throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes) }
        try requireEpoch(expectedEpoch)
        guard let rawURL = info.url, let downloadURL = URL(string: rawURL) else {
            throw VaultCoreError.network("Attachment download response did not include a valid URL.")
        }

        let localAtt = existing.attachments?.first { $0.id == attachmentID }
        let resolved = try VaultCrypto.resolveAttachmentDecryption(
            encAttachmentKey: info.key ?? localAtt?.key,
            encFileName: info.fileName ?? localAtt?.fileName,
            encCipherKey: existing.key,
            using: userKey
        )
        defer { resolved.contentKey.erase() }

        let encryptedTemp = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-att-enc-\(UUID().uuidString.lowercased()).tmp")
        let decryptedTemp = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-att-dec-\(UUID().uuidString.lowercased()).tmp")
        defer {
            try? FileManager.default.removeItem(at: encryptedTemp)
            try? FileManager.default.removeItem(at: decryptedTemp)
        }

        do { try await client.downloadAttachment(from: downloadURL, to: encryptedTemp, maximumBytes: configuration.maximumAttachmentBytes + 1024) }
        catch { throw VaultCoreError.map(error, maximumAttachmentBytes: configuration.maximumAttachmentBytes) }
        try requireEpoch(expectedEpoch)

        let contentKey = resolved.contentKey
        let maxBytes = configuration.maximumAttachmentBytes
        do {
            try await offloadBlocking {
                let input = try FileHandle(forReadingFrom: encryptedTemp)
                defer { try? input.close() }
                guard FileManager.default.createFile(atPath: decryptedTemp.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                    throw VaultCoreError.storage("Unable to create verified decryption staging file.")
                }
                let output = try FileHandle(forWritingTo: decryptedTemp)
                defer { try? output.close() }
                _ = try AttachmentFileCrypto.readDecryptedFile(from: input, to: output, using: contentKey, maximumBytes: maxBytes)
            }
        } catch {
            throw VaultCoreError.map(error, maximumAttachmentBytes: maxBytes)
        }

        do {
            try await offloadBlocking {
                let didStartScope = destinationURL.startAccessingSecurityScopedResource()
                defer { if didStartScope { destinationURL.stopAccessingSecurityScopedResource() } }
                try FileManager.default.createDirectory(at: destinationURL.deletingLastPathComponent(), withIntermediateDirectories: true)
                if FileManager.default.fileExists(atPath: destinationURL.path) {
                    _ = try FileManager.default.replaceItemAt(destinationURL, withItemAt: decryptedTemp)
                } else {
                    try FileManager.default.moveItem(at: decryptedTemp, to: destinationURL)
                }
            }
        } catch {
            throw VaultCoreError.map(error, maximumAttachmentBytes: maxBytes)
        }
        return resolved.fileName
    }

    public func deleteAttachment(
        cipherID: String,
        attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        try await runSerialized { _, userKey, expectedEpoch, client in
            guard let existing = try await database.cipher(id: cipherID) else { throw VaultCoreError.itemNotFound }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            try await client.deleteAttachment(cipherID: cipherID, attachmentID: attachmentID)
            let refreshed = try await client.fetchCipher(id: cipherID)
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(refreshed, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: false)
            return try VaultCrypto.decryptCipher(refreshed, using: userKey)
        }
    }

    // MARK: - Atomic Single-Cipher Commit Helper

    func commitCipherAtomically(
        _ cipher: CipherResponse,
        userKey: SymmetricCryptoKey,
        expectedEpoch: UInt64,
        publishIdentities: Bool
    ) async throws {
        try requireEpoch(expectedEpoch)
        let index = try VaultCrypto.buildItemIndex(from: cipher, using: userKey)
        let dbRev = try await database.upsertCipher(cipher)
        try requireEpoch(expectedEpoch)

        let previousIndex = cachedItemsByID[cipher.id]
        lastLoadedDBRevision = dbRev
        if let index { cachedItemsByID[cipher.id] = index }
        else { cachedItemsByID.removeValue(forKey: cipher.id) }
        recalculateFolderCounts()
        projectionRevision &+= 1
        emit(.vaultChanged)

        if publishIdentities {
            await publishCredentialIdentityDelta(oldItem: previousIndex, newItem: index)
        }
        if cipher.type == .sshKey { await sshAgentManager.refreshPublicIdentities() }
    }
}
