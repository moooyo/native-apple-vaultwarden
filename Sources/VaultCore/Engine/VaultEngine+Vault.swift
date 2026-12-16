import CryptoKit
import Foundation
import VaultBase

extension VaultEngine {
    // MARK: - Single-Item Detail & Reprompt Guard

    public func cipherDetail(id: String, repromptPassword: String? = nil) async throws -> PlaintextCipher {
        let (_, userKey, _) = try requireUnlocked()
        guard let raw = try await database.cipher(id: id) else {
            throw VaultCoreError.itemNotFound
        }
        try await requireRepromptIfNeeded(reprompt: raw.reprompt, password: repromptPassword)
        return try VaultCrypto.decryptCipher(raw, using: userKey)
    }

    func requireRepromptIfNeeded(reprompt: Int, password: String?) async throws {
        guard reprompt != 0 else { return }
        guard let password, !password.isEmpty else {
            throw VaultCoreError.repromptRequired
        }
        let ok = try await verifyMasterPassword(password)
        guard ok else {
            throw VaultCoreError.invalidCredentials
        }
    }

    // MARK: - Cipher CRUD (Serialized with Sync Barrier, Zero Duplicate Decryption)

    @discardableResult
    public func createCipher(_ draft: PlaintextCipher) async throws -> PlaintextCipher {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let request = try VaultCrypto.encryptCipher(draft, using: userKey)
            let client = try await apiClient(for: account)
            let created: CipherResponse
            do {
                created = try await client.createCipher(request, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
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
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            guard let existing = try await database.cipher(id: id) else {
                throw VaultCoreError.itemNotFound
            }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

            // Preserve password history when a login password changes.
            var enriched = draft
            if case .login(var newLogin) = enriched.body,
               let oldDecrypted = try? VaultCrypto.decryptCipher(existing, using: userKey),
               case .login(let oldLogin) = oldDecrypted.body,
               let oldPassword = oldLogin.password, !oldPassword.isEmpty,
               oldPassword != newLogin.password {
                var history = enriched.passwordHistory
                history.insert(
                    PlaintextPasswordHistory(password: oldPassword, lastUsedDate: oldLogin.passwordRevisionDate ?? existing.revisionDate),
                    at: 0
                )
                if history.count > 5 { history = Array(history.prefix(5)) }
                enriched.passwordHistory = history
                newLogin.passwordRevisionDate = Date()
                enriched.body = .login(newLogin)
            }

            let request = try VaultCrypto.encryptCipher(
                enriched,
                existingCipherKey: existing.key,
                lastKnownRevision: existing.revision,
                using: userKey
            )
            let client = try await apiClient(for: account)
            let updated: CipherResponse
            do {
                updated = try await client.updateCipher(id: id, request: request, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(updated, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
            return try VaultCrypto.decryptCipher(updated, using: userKey)
        }
    }

    /// Toggles `favorite` with ZERO secret decryption and ZERO re-encryption.
    @discardableResult
    public func toggleFavorite(id: String) async throws -> VaultItemIndex {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            guard let existing = try await database.cipher(id: id) else {
                throw VaultCoreError.itemNotFound
            }
            let nextFavorite = !existing.favorite
            let request = VaultCrypto.makeToggleFavoriteRequest(from: existing, favorite: nextFavorite)
            let client = try await apiClient(for: account)
            let updated: CipherResponse
            do {
                updated = try await client.updateCipher(id: id, request: request, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)

            // Reuse existing cached VaultItemIndex instead of decrypting secrets again!
            let nextIndex: VaultItemIndex
            if var cached = cachedItemsByID[id] {
                cached.favorite = updated.favorite
                nextIndex = cached
            } else if let built = try VaultCrypto.buildItemIndex(from: updated, using: userKey) {
                nextIndex = built
            } else {
                throw VaultCoreError.itemNotFound
            }
            let sealKey = try ItemIndexCodec.deriveSealKey(from: userKey)
            let row = try ItemIndexCodec.seal(nextIndex, using: sealKey)
            try await database.upsertCipher(updated, indexRow: row)
            try requireEpoch(expectedEpoch)

            cachedItemsByID[id] = nextIndex
            projectionRevision &+= 1
            emit(.vaultChanged)
            return nextIndex
        }
    }

    @discardableResult
    public func moveCipher(id: String, toFolderID folderID: String?) async throws -> VaultItemIndex {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            guard let existing = try await database.cipher(id: id) else { throw VaultCoreError.itemNotFound }
            let request = VaultCrypto.makeMoveFolderRequest(from: existing, folderId: folderID)
            let client = try await apiClient(for: account)
            let updated: CipherResponse
            do {
                updated = try await client.updateCipher(id: id, request: request, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)

            let nextIndex: VaultItemIndex
            if var cached = cachedItemsByID[id] {
                cached.folderID = updated.folderId
                nextIndex = cached
            } else if let built = try VaultCrypto.buildItemIndex(from: updated, using: userKey) {
                nextIndex = built
            } else {
                throw VaultCoreError.itemNotFound
            }
            let sealKey = try ItemIndexCodec.deriveSealKey(from: userKey)
            let row = try ItemIndexCodec.seal(nextIndex, using: sealKey)
            try await database.upsertCipher(updated, indexRow: row)
            try requireEpoch(expectedEpoch)

            cachedItemsByID[id] = nextIndex
            recalculateFolderCounts()
            projectionRevision &+= 1
            emit(.vaultChanged)
            return nextIndex
        }
    }

    public func softDeleteCipher(id: String, repromptPassword: String? = nil) async throws {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            guard let existing = try await database.cipher(id: id) else { throw VaultCoreError.itemNotFound }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            let client = try await apiClient(for: account)
            do {
                try await client.softDeleteCipher(id: id, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)

            let trashed = CipherResponse(
                id: existing.id,
                organizationId: existing.organizationId,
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
            try await commitCipherAtomically(trashed, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func restoreCipher(id: String) async throws {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let client = try await apiClient(for: account)
            let restored: CipherResponse
            do {
                restored = try await client.restoreCipher(id: id, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(restored, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func archiveCipher(id: String) async throws {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let client = try await apiClient(for: account)
            let archived: CipherResponse
            do {
                archived = try await client.archiveCipher(id: id, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(archived, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func unarchiveCipher(id: String) async throws {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let client = try await apiClient(for: account)
            let unarchived: CipherResponse
            do {
                unarchived = try await client.unarchiveCipher(id: id, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await commitCipherAtomically(unarchived, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: true)
        }
    }

    public func deleteCipherPermanently(id: String, repromptPassword: String? = nil) async throws {
        try await withSerialBarrier {
            let (account, _, expectedEpoch) = try requireUnlocked()
            if let existing = try await database.cipher(id: id) {
                try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            }
            let client = try await apiClient(for: account)
            do {
                try await client.deleteCipher(id: id, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await database.deleteCipher(id: id)
            cachedItemsByID.removeValue(forKey: id)
            recalculateFolderCounts()
            projectionRevision &+= 1
            emit(.vaultChanged)
            await publishCredentialIdentities(userID: account.id)
            await sshAgentManager.refreshPublicIdentities()
        }
    }

    @discardableResult
    public func cloneCipher(id: String, repromptPassword: String? = nil) async throws -> PlaintextCipher {
        let source = try await cipherDetail(id: id, repromptPassword: repromptPassword)
        var copy = source
        copy.id = nil
        copy.name = "\(source.name) - Clone"
        copy.attachments = []
        copy.passwordHistory = []
        copy.revision = nil
        copy.creationDate = nil
        copy.deletedDate = nil
        copy.archivedDate = nil
        if case .login(var login) = copy.body {
            // Passkeys are device/RP-bound credentials and must never be duplicated onto a clone.
            login.passkeys = []
            copy.body = .login(login)
        }
        return try await createCipher(copy)
    }

    @discardableResult
    public func deletePasskey(
        cipherID: String,
        credentialID: String,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        let detail = try await cipherDetail(id: cipherID, repromptPassword: repromptPassword)
        guard case .login(var login) = detail.body else { throw VaultCoreError.itemNotFound }
        let targetCanonical = CredentialIDCodec.canonicalize(credentialID) ?? credentialID
        let beforeCount = login.passkeys.count
        login.passkeys.removeAll { pk in
            guard let cid = pk.credentialID else { return false }
            return (CredentialIDCodec.canonicalize(cid) ?? cid) == targetCanonical
        }
        guard login.passkeys.count < beforeCount else { throw VaultCoreError.itemNotFound }
        var updated = detail
        updated.body = .login(login)
        return try await updateCipher(id: cipherID, draft: updated, repromptPassword: repromptPassword)
    }

    // MARK: - Folders CRUD

    @discardableResult
    public func createFolder(name: String) async throws -> FolderSummary {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw VaultCoreError.invalidInput("Folder name cannot be empty.") }
        return try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let request = try VaultCrypto.encryptFolderName(trimmed, using: userKey)
            let client = try await apiClient(for: account)
            let created: FolderResponse
            do {
                created = try await client.createFolder(request, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await database.upsertFolder(created)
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
        return try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let request = try VaultCrypto.encryptFolderName(trimmed, using: userKey)
            let client = try await apiClient(for: account)
            let updated: FolderResponse
            do {
                updated = try await client.updateFolder(id: id, request: request, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await database.upsertFolder(updated)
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
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            let client = try await apiClient(for: account)
            do {
                try await client.deleteFolder(id: id, epoch: expectedEpoch)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireEpoch(expectedEpoch)
            try await database.deleteFolder(id: id)
            cachedFolders.removeAll { $0.id == id }
            let sealKey = try ItemIndexCodec.deriveSealKey(from: userKey)
            for (cipherID, var item) in cachedItemsByID where item.folderID == id {
                item.folderID = nil
                cachedItemsByID[cipherID] = item
                if let raw = try? await database.cipher(id: cipherID) {
                    let row = try ItemIndexCodec.seal(item, using: sealKey)
                    try? await database.upsertCipher(raw, indexRow: row)
                }
            }
            projectionRevision &+= 1
            emit(.vaultChanged)
        }
    }

    // MARK: - Live TOTP Codes (Enforces Reprompt Metadata!)

    /// Returns live TOTP snapshots for active login items with valid TOTP configurations.
    /// Items with `reprompt != 0` return `code: nil` so UI screens must verify master password
    /// before revealing or copying their code.
    public func totpCodes(at date: Date = Date()) async throws -> [TOTPCodeSnapshot] {
        let (_, userKey, _) = try requireUnlocked()
        let eligible = cachedItemsByID.values
            .filter { $0.isActive && $0.type == .login && $0.hasValidTOTP }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        var results: [TOTPCodeSnapshot] = []
        results.reserveCapacity(eligible.count)
        for item in eligible {
            if item.reprompt != 0 {
                // Never compute or leak plaintext TOTP for reprompt-protected items without verification.
                let epochSeconds = Int(date.timeIntervalSince1970)
                let rem = 30 - (epochSeconds % 30)
                results.append(
                    TOTPCodeSnapshot(
                        cipherID: item.id,
                        name: item.name,
                        subtitle: item.subtitle,
                        reprompt: item.reprompt,
                        code: nil,
                        period: 30,
                        remainingSeconds: rem,
                        expirationDate: date.addingTimeInterval(TimeInterval(rem))
                    )
                )
                continue
            }
            guard let raw = try await database.cipher(id: item.id),
                  let secret = try VaultCrypto.decryptLoginTOTP(raw, using: userKey),
                  let cfg = try? TOTP.parse(secret) else {
                continue
            }
            let code = TOTP.code(for: cfg, at: date)
            let rem = TOTP.secondsRemaining(for: cfg, at: date)
            results.append(
                TOTPCodeSnapshot(
                    cipherID: item.id,
                    name: item.name,
                    subtitle: item.subtitle,
                    reprompt: 0,
                    code: code,
                    period: cfg.period,
                    remainingSeconds: rem,
                    expirationDate: date.addingTimeInterval(TimeInterval(rem))
                )
            )
        }
        return results
    }

    public func totpCode(
        cipherID: String,
        at date: Date = Date(),
        repromptPassword: String? = nil
    ) async throws -> TOTPCodeSnapshot? {
        let (_, userKey, _) = try requireUnlocked()
        guard let raw = try await database.cipher(id: cipherID) else { return nil }
        try await requireRepromptIfNeeded(reprompt: raw.reprompt, password: repromptPassword)
        guard let secret = try VaultCrypto.decryptLoginTOTP(raw, using: userKey),
              let cfg = try? TOTP.parse(secret) else {
            return nil
        }
        let code = TOTP.code(for: cfg, at: date)
        let rem = TOTP.secondsRemaining(for: cfg, at: date)
        let item = cachedItemsByID[cipherID]
        return TOTPCodeSnapshot(
            cipherID: cipherID,
            name: item?.name ?? "Untitled",
            subtitle: item?.subtitle,
            reprompt: raw.reprompt,
            code: code,
            period: cfg.period,
            remainingSeconds: rem,
            expirationDate: date.addingTimeInterval(TimeInterval(rem))
        )
    }

    // MARK: - Generator History & Recent Use (Single Batch, Zero Actor Hops)

    public func generatorHistory() async throws -> [GeneratorHistoryItem] {
        let (_, userKey, _) = try requireUnlocked()
        let state = try await database.loadLocalState()
        return state.generatorHistory.compactMap { entry in
            guard let plaintext = try? SymmetricCrypto.decryptString(entry.encryptedValue, using: userKey),
                  !plaintext.isEmpty else {
                return nil
            }
            return GeneratorHistoryItem(id: entry.id, value: plaintext, createdAt: entry.createdAt)
        }
    }

    @discardableResult
    public func recordGeneratedPassword(_ value: String) async throws -> [GeneratorHistoryItem] {
        let (_, userKey, _) = try requireUnlocked()
        let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return try await generatorHistory() }
        let encrypted = try SymmetricCrypto.encrypt(trimmed, using: userKey)
        let newEntry = EncryptedGeneratorHistoryItem(encryptedValue: encrypted, createdAt: Date())

        let updatedState = try await database.mutateLocalState { state in
            state.generatorHistory.removeAll { existing in
                (try? SymmetricCrypto.decryptString(existing.encryptedValue, using: userKey)) == trimmed
            }
            state.generatorHistory.insert(newEntry, at: 0)
        }
        return updatedState.generatorHistory.compactMap { entry in
            guard let plaintext = try? SymmetricCrypto.decryptString(entry.encryptedValue, using: userKey) else { return nil }
            return GeneratorHistoryItem(id: entry.id, value: plaintext, createdAt: entry.createdAt)
        }
    }

    public func clearGeneratorHistory() async throws {
        _ = try requireUnlocked()
        _ = try await database.mutateLocalState { $0.generatorHistory.removeAll() }
    }

    public func recordItemUse(cipherID: String) async {
        guard isUnlocked else { return }
        _ = try? await database.mutateLocalState { $0.recentUse[cipherID] = Date() }
    }

    // MARK: - Attachments (Streaming + Verified Atomic Replace!)

    @discardableResult
    public func uploadAttachment(
        cipherID: String,
        fileURL: URL,
        fileName: String? = nil,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            guard let existing = try await database.cipher(id: cipherID) else { throw VaultCoreError.itemNotFound }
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

            let prepared = try VaultCrypto.prepareAttachmentUpload(
                fileName: sanitizedName,
                encCipherKey: existing.key,
                using: userKey
            )
            defer { prepared.contentKey.erase() }

            let tempURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-att-up-\(UUID().uuidString.lowercased()).tmp")
            defer { try? FileManager.default.removeItem(at: tempURL) }

            let didStartScope = fileURL.startAccessingSecurityScopedResource()
            defer { if didStartScope { fileURL.stopAccessingSecurityScopedResource() } }

            let contentKey = prepared.contentKey
            let maxBytes = configuration.maximumAttachmentBytes
            let encryptedByteCount: Int = try await ComputePool.shared.run { ctx in
                let input = try FileHandle(forReadingFrom: fileURL)
                defer { try? input.close() }
                guard FileManager.default.createFile(
                    atPath: tempURL.path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                ) else {
                    throw VaultCoreError.storage("Unable to create temporary upload staging file.")
                }
                let output = try FileHandle(forWritingTo: tempURL)
                defer { try? output.close() }
                return try AttachmentFileCrypto.writeEncryptedFile(
                    from: input,
                    to: output,
                    using: contentKey,
                    maximumBytes: maxBytes,
                    checkCancellation: { try ctx.checkCancellation() }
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
                    epoch: expectedEpoch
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
                    epoch: expectedEpoch
                )
                let refreshed = try await client.fetchCipher(id: cipherID, epoch: expectedEpoch)
                try requireEpoch(expectedEpoch)
                try await commitCipherAtomically(refreshed, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: false)
                return try VaultCrypto.decryptCipher(refreshed, using: userKey)
            } catch {
                throw VaultCoreError.map(error)
            }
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
        let data = try Data(contentsOf: staging)
        return DownloadedAttachment(fileName: fileName, data: data)
    }

    /// Streams, authenticates (Pass-1 + Pass-2 HMAC), and atomically moves an attachment to `destinationURL`.
    /// Never truncates an existing destination file before cryptographic verification succeeds.
    @discardableResult
    public func downloadAttachmentToFile(
        cipherID: String,
        attachmentID: String,
        destinationURL: URL,
        repromptPassword: String? = nil
    ) async throws -> String {
        let (account, userKey, expectedEpoch) = try requireUnlocked()
        guard let existing = try await database.cipher(id: cipherID) else { throw VaultCoreError.itemNotFound }
        try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)

        let client = try await apiClient(for: account)
        let info: AttachmentModel
        do {
            info = try await client.attachmentDownloadInfo(cipherID: cipherID, attachmentID: attachmentID, epoch: expectedEpoch)
        } catch {
            throw VaultCoreError.map(error)
        }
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

        let maxEncrypted = configuration.maximumAttachmentBytes + 1024
        do {
            try await client.downloadAttachment(from: downloadURL, to: encryptedTemp, maximumBytes: maxEncrypted)
        } catch {
            throw VaultCoreError.map(error)
        }
        try requireEpoch(expectedEpoch)

        let contentKey = resolved.contentKey
        let maxBytes = configuration.maximumAttachmentBytes
        try await ComputePool.shared.run { ctx in
            let input = try FileHandle(forReadingFrom: encryptedTemp)
            defer { try? input.close() }
            guard FileManager.default.createFile(
                atPath: decryptedTemp.path,
                contents: nil,
                attributes: [.posixPermissions: 0o600]
            ) else {
                throw VaultCoreError.storage("Unable to create verified decryption staging file.")
            }
            let output = try FileHandle(forWritingTo: decryptedTemp)
            defer { try? output.close() }
            _ = try AttachmentFileCrypto.readDecryptedFile(
                from: input,
                to: output,
                using: contentKey,
                maximumBytes: maxBytes,
                checkCancellation: { try ctx.checkCancellation() }
            )
        }

        let didStartScope = destinationURL.startAccessingSecurityScopedResource()
        defer { if didStartScope { destinationURL.stopAccessingSecurityScopedResource() } }

        let parent = destinationURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        if FileManager.default.fileExists(atPath: destinationURL.path) {
            _ = try FileManager.default.replaceItemAt(destinationURL, withItemAt: decryptedTemp)
        } else {
            try FileManager.default.moveItem(at: decryptedTemp, to: destinationURL)
        }
        return resolved.fileName
    }

    public func deleteAttachment(
        cipherID: String,
        attachmentID: String,
        repromptPassword: String? = nil
    ) async throws -> PlaintextCipher {
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            guard let existing = try await database.cipher(id: cipherID) else { throw VaultCoreError.itemNotFound }
            try await requireRepromptIfNeeded(reprompt: existing.reprompt, password: repromptPassword)
            let client = try await apiClient(for: account)
            do {
                try await client.deleteAttachment(cipherID: cipherID, attachmentID: attachmentID, epoch: expectedEpoch)
                let refreshed = try await client.fetchCipher(id: cipherID, epoch: expectedEpoch)
                try requireEpoch(expectedEpoch)
                try await commitCipherAtomically(refreshed, userKey: userKey, expectedEpoch: expectedEpoch, publishIdentities: false)
                return try VaultCrypto.decryptCipher(refreshed, using: userKey)
            } catch {
                throw VaultCoreError.map(error)
            }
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
        let sealKey = try ItemIndexCodec.deriveSealKey(from: userKey)
        let row = try index.map { try ItemIndexCodec.seal($0, using: sealKey) }
        try await database.upsertCipher(cipher, indexRow: row)
        try requireEpoch(expectedEpoch)

        if let index {
            cachedItemsByID[cipher.id] = index
        } else {
            cachedItemsByID.removeValue(forKey: cipher.id)
        }
        recalculateFolderCounts()
        projectionRevision &+= 1
        emit(.vaultChanged)

        if publishIdentities, let account = unlockedAccount {
            await publishCredentialIdentities(userID: account.id)
        }
        if cipher.type == .sshKey {
            await sshAgentManager.refreshPublicIdentities()
        }
    }
}
