import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    // MARK: - Sends

    public func listSends(accountID: String) async throws -> [PlaintextSend] {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))

        let responses: [SendResponse]
        if let lease = try? await activeLease(for: accountID),
           let client = try? await apiClient(for: accountID) {
            do {
                let cacheGeneration = try? await database.sendCacheGeneration(accountID: accountID)
                let remote = try await client.sends(accountID: accountID, lease: lease)
                _ = try? await database.cacheSends(
                    remote,
                    accountID: accountID,
                    update: .completeListing,
                    ifUnchangedSince: cacheGeneration
                )
                responses = remote
            } catch let error as NetworkingError {
                if Self.shouldQueueOffline(error),
                   let cached = try? await database.completeCachedSends(accountID: accountID) {
                    responses = cached
                } else {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        } else if let cached = try? await database.completeCachedSends(accountID: accountID) {
            responses = cached
        } else {
            throw VaultCoreError.notAuthenticated
        }

        var decrypted: [PlaintextSend] = []
        decrypted.reserveCapacity(responses.count)
        for response in responses {
            if let plaintext = try? await keyring.decryptSend(
                accountID: accountID,
                send: response,
                vaultBaseURL: vaultBaseURL
            ) {
                decrypted.append(plaintext)
            }
        }
        decrypted.sort { $0.revisionDate > $1.revisionDate }
        return decrypted
    }

    public func createSend(
        accountID: String,
        draft: SendDraftInput,
        fileURL: URL?
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        switch draft.type {
        case .text:
            let sendDraft = SendDraft(
                type: .text,
                name: draft.name,
                notes: draft.notes,
                text: draft.text,
                textHidden: draft.textHidden,
                fileName: nil,
                fileLength: nil,
                password: draft.password,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )
            let encrypted: EncryptedSendResult
            do {
                encrypted = try await keyring.encryptSend(accountID: accountID, draft: sendDraft)
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { encrypted.contentKey.erase() }

            let response: SendResponse
            do {
                response = try await client.createTextSend(
                    encrypted.request,
                    accountID: accountID,
                    lease: lease
                )
            } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
                let localID = UUID().uuidString.lowercased()
                let optimistic = SendResponse(
                    id: localID,
                    accessId: localID,
                    type: .text,
                    key: encrypted.request.key,
                    name: encrypted.request.name,
                    notes: encrypted.request.notes,
                    text: encrypted.request.text,
                    file: nil,
                    password: encrypted.request.password,
                    maxAccessCount: encrypted.request.maxAccessCount,
                    accessCount: 0,
                    disabled: encrypted.request.disabled,
                    hideEmail: encrypted.request.hideEmail,
                    revisionDate: now(),
                    expirationDate: encrypted.request.expirationDate,
                    deletionDate: encrypted.request.deletionDate
                )
                let outboxDraft = OutboxDraft(
                    accountID: accountID,
                    opType: .create,
                    entityType: .send,
                    entityID: localID,
                    payloadJSON: try OutboxSendPayload(request: encrypted.request).encodedJSON()
                )
                try await database.enqueueAndCoalesceOutbox(outboxDraft)
                _ = try? await database.cacheSends([optimistic], accountID: accountID, update: .mutation)
                response = optimistic
            } catch {
                throw VaultCoreError.map(error)
            }

            _ = try? await database.cacheSends([response], accountID: accountID, update: .mutation)
            do {
                return try await keyring.decryptSend(
                    accountID: accountID,
                    send: response,
                    vaultBaseURL: vaultBaseURL
                )
            } catch {
                throw VaultCoreError.map(error)
            }

        case .file:
            guard let sourceURL = fileURL else {
                throw VaultCoreError.invalidInput("A file URL is required to create a file Send.")
            }
            let effectiveFileName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedFileName = (effectiveFileName?.isEmpty == false)
                ? effectiveFileName!
                : sourceURL.lastPathComponent

            let sendDraft = SendDraft(
                type: .file,
                name: draft.name,
                notes: draft.notes,
                text: nil,
                textHidden: false,
                fileName: resolvedFileName,
                fileLength: nil,
                password: draft.password,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )

            let encrypted: EncryptedSendResult
            do {
                encrypted = try await keyring.encryptSend(accountID: accountID, draft: sendDraft)
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { encrypted.contentKey.erase() }

            let encryptedTempURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-send-\(UUID().uuidString).enc")
            let tempFD = Darwin.open(
                encryptedTempURL.path,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0o600
            )
            guard tempFD >= 0 else {
                throw VaultCoreError.storage("Unable to create temporary file for Send encryption.")
            }
            _ = Darwin.close(tempFD)
            #if os(iOS)
            try? FileManager.default.setAttributes(
                [.protectionKey: FileProtectionType.complete],
                ofItemAtPath: encryptedTempURL.path
            )
            #endif
            defer {
                try? FileManager.default.removeItem(at: encryptedTempURL)
            }

            let encryptedByteCount: Int
            let contentKey = encrypted.contentKey
            let maximumSendFileBytes = configuration.maximumSendFileBytes
            do {
                encryptedByteCount = try await computePool.run {
                    let inputHandle = try FileHandle(forReadingFrom: sourceURL)
                    defer { try? inputHandle.close() }
                    let outputHandle = try FileHandle(forWritingTo: encryptedTempURL)
                    defer { try? outputHandle.close() }

                    return try SendCryptography.writeEncryptedFile(
                        from: inputHandle,
                        to: outputHandle,
                        using: contentKey,
                        maximumBytes: maximumSendFileBytes
                    )
                }
            } catch {
                throw VaultCoreError.map(error)
            }

            var fileRequest = encrypted.request
            fileRequest.fileLength = encryptedByteCount

            let uploadResponse: SendUploadResponse
            do {
                uploadResponse = try await client.createFileSend(
                    fileRequest,
                    accountID: accountID,
                    lease: lease
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            let fileID = uploadResponse.sendResponse.file?.id ?? uploadResponse.sendResponse.id
            let uploadType = FileUploadType(rawValue: uploadResponse.fileUploadType) ?? .direct

            do {
                try await client.uploadSendFile(
                    sendID: uploadResponse.sendResponse.id,
                    fileID: fileID,
                    fileURL: encryptedTempURL,
                    encryptedFileName: uploadResponse.sendResponse.file?.fileName.stringValue
                        ?? encrypted.request.file?.fileName.stringValue,
                    uploadURL: uploadResponse.url,
                    uploadType: uploadType,
                    accountID: accountID,
                    lease: lease
                )
            } catch {
                // Best-effort cleanup of orphaned metadata if file upload failed.
                try? await client.deleteSend(
                    id: uploadResponse.sendResponse.id,
                    accountID: accountID,
                    lease: lease
                )
                throw VaultCoreError.map(error)
            }

            _ = try? await database.cacheSends(
                [uploadResponse.sendResponse],
                accountID: accountID,
                update: .mutation
            )

            do {
                return try await keyring.decryptSend(
                    accountID: accountID,
                    send: uploadResponse.sendResponse,
                    vaultBaseURL: vaultBaseURL
                )
            } catch {
                throw VaultCoreError.map(error)
            }
        }
    }

    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let existing = try await resolveExistingSend(accountID: accountID, sendID: sendID, client: client, lease: lease)

        let resolvedFileName: String?
        if existing.type == .file {
            let trimmedDraftName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let trimmedDraftName, !trimmedDraftName.isEmpty {
                resolvedFileName = trimmedDraftName
            } else {
                resolvedFileName = try? await keyring.decryptSend(
                    accountID: accountID,
                    send: existing,
                    vaultBaseURL: vaultBaseURL
                ).fileName
            }
        } else {
            resolvedFileName = draft.fileName
        }

        let sendDraft = SendDraft(
            type: existing.type,
            name: draft.name,
            notes: draft.notes,
            text: draft.text,
            textHidden: draft.textHidden,
            fileName: resolvedFileName,
            fileLength: nil,
            password: draft.password,
            maxAccessCount: draft.maxAccessCount,
            expirationDate: draft.expirationDate,
            deletionDate: draft.deletionDate,
            hideEmail: draft.hideEmail,
            disabled: draft.disabled
        )

        let encrypted: EncryptedSendResult
        do {
            encrypted = try await keyring.encryptSend(
                accountID: accountID,
                draft: sendDraft,
                existingEncryptedKey: existing.key
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { encrypted.contentKey.erase() }

        let updated: SendResponse
        let hasPendingCreate = ((try? await database.outbox(accountID: accountID)) ?? []).contains {
            $0.entityType == .send && $0.entityID == sendID && $0.opType == .create
        }
        let makeOptimisticSend: () -> SendResponse = {
            SendResponse(
                id: existing.id,
                accessId: existing.accessId,
                type: existing.type,
                key: encrypted.request.key,
                name: encrypted.request.name,
                notes: encrypted.request.notes,
                text: encrypted.request.text,
                file: existing.file,
                password: encrypted.request.password ?? existing.password,
                maxAccessCount: encrypted.request.maxAccessCount,
                accessCount: existing.accessCount,
                disabled: encrypted.request.disabled,
                hideEmail: encrypted.request.hideEmail,
                revisionDate: self.now(),
                expirationDate: encrypted.request.expirationDate,
                deletionDate: encrypted.request.deletionDate
            )
        }
        if hasPendingCreate {
            let outboxDraft = OutboxDraft(
                accountID: accountID,
                opType: .update,
                entityType: .send,
                entityID: sendID,
                payloadJSON: try OutboxSendPayload(request: encrypted.request).encodedJSON()
            )
            try await database.enqueueAndCoalesceOutbox(outboxDraft)
            updated = makeOptimisticSend()
        } else {
            do {
                updated = try await client.updateSend(
                    id: sendID,
                    request: encrypted.request,
                    accountID: accountID,
                    lease: lease
                )
            } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
                let outboxDraft = OutboxDraft(
                    accountID: accountID,
                    opType: .update,
                    entityType: .send,
                    entityID: sendID,
                    payloadJSON: try OutboxSendPayload(request: encrypted.request).encodedJSON()
                )
                try await database.enqueueAndCoalesceOutbox(outboxDraft)
                updated = makeOptimisticSend()
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        _ = try? await database.cacheSends([updated], accountID: accountID, update: .mutation)
        do {
            return try await keyring.decryptSend(
                accountID: accountID,
                send: updated,
                vaultBaseURL: vaultBaseURL
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let updated: SendResponse
        do {
            updated = try await client.removeSendPassword(
                id: sendID,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
            let existing = try await resolveExistingSend(accountID: accountID, sendID: sendID, client: client, lease: lease)
            let outboxDraft = OutboxDraft(
                accountID: accountID,
                opType: .removePassword,
                entityType: .send,
                entityID: sendID,
                payloadJSON: "{}"
            )
            try await database.enqueueAndCoalesceOutbox(outboxDraft)
            updated = SendResponse(
                id: existing.id,
                accessId: existing.accessId,
                type: existing.type,
                key: existing.key,
                name: existing.name,
                notes: existing.notes,
                text: existing.text,
                file: existing.file,
                password: nil,
                maxAccessCount: existing.maxAccessCount,
                accessCount: existing.accessCount,
                disabled: existing.disabled,
                hideEmail: existing.hideEmail,
                revisionDate: now(),
                expirationDate: existing.expirationDate,
                deletionDate: existing.deletionDate
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        _ = try? await database.cacheSends([updated], accountID: accountID, update: .mutation)
        do {
            return try await keyring.decryptSend(
                accountID: accountID,
                send: updated,
                vaultBaseURL: vaultBaseURL
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func deleteSend(accountID: String, sendID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let hasPendingCreate = ((try? await database.outbox(accountID: accountID)) ?? []).contains {
            $0.entityType == .send && $0.entityID == sendID && $0.opType == .create
        }
        if hasPendingCreate {
            let outboxDraft = OutboxDraft(
                accountID: accountID,
                opType: .delete,
                entityType: .send,
                entityID: sendID,
                payloadJSON: "{}"
            )
            try await database.enqueueAndCoalesceOutbox(outboxDraft)
        } else {
            do {
                try await client.deleteSend(id: sendID, accountID: accountID, lease: lease)
            } catch let error as NetworkingError where Self.shouldQueueOffline(error) {
                let outboxDraft = OutboxDraft(
                    accountID: accountID,
                    opType: .delete,
                    entityType: .send,
                    entityID: sendID,
                    payloadJSON: "{}"
                )
                try await database.enqueueAndCoalesceOutbox(outboxDraft)
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        try? await database.evictSend(id: sendID, accountID: accountID)
    }

    private func resolveExistingSend(
        accountID: String,
        sendID: String,
        client: BitwardenAPIClient,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        let rows = (try? await database.sendRows(accountID: accountID)) ?? []
        let decoder = BitwardenJSON.decoder()
        if let match = rows.first(where: { $0.id == sendID }),
           let decoded = try? decoder.decode(SendResponse.self, from: Data(match.encBlob.utf8)) {
            return decoded
        }

        let remote: [SendResponse]
        do {
            remote = try await client.sends(accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }
        _ = try? await database.cacheSends(remote, accountID: accountID, update: .completeListing)
        guard let found = remote.first(where: { $0.id == sendID }) else {
            throw VaultCoreError.invalidInput("Send \(sendID) was not found.")
        }
        return found
    }

    // MARK: - Transfer (Import & Export)

    public nonisolated func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        try await accountEngine(for: accountID).run { _ in
            try await self.performImportVault(
                accountID: accountID,
                data: data,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID
            )
        }
    }

    private nonisolated func performImportVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        try await requireUnlocked(accountID: accountID)

        let accountKey: SymmetricCryptoKey?
        if format == .bitwardenEncryptedJSON {
            accountKey = try? await keyring.exportUserKeyForWrapping(accountID: accountID)
        } else {
            accountKey = nil
        }
        defer { accountKey?.erase() }

        let parsed: TransferImportResult
        do {
            parsed = try await computePool.run {
                try TransferEngine.importData(
                    data,
                    format: format,
                    password: password,
                    accountKey: accountKey,
                    destinationFolderID: destinationFolderID
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        var folderIDMap: [String: String] = [:]
        var importedFolderCount = 0

        for folder in parsed.folders {
            let summary = try await createFolder(accountID: accountID, name: folder.name)
            folderIDMap[folder.id] = summary.id
            importedFolderCount += 1
        }

        var importedCipherCount = 0
        for var cipher in parsed.ciphers {
            cipher.id = nil
            // Strip foreign organization/collection bindings on personal vault import so imports
            // never fail mid-loop with missing organization keys or HTTP 400/403 collection errors.
            cipher.organizationID = nil
            cipher.collectionIDs = []
            if let oldFolderID = cipher.folderID, let mappedFolderID = folderIDMap[oldFolderID] {
                cipher.folderID = mappedFolderID
            } else if let destinationFolderID, !destinationFolderID.isEmpty {
                cipher.folderID = destinationFolderID
            } else {
                cipher.folderID = nil
            }
            _ = try await createPlaintextCipher(accountID: accountID, draft: cipher)
            importedCipherCount += 1
        }

        return TransferImportSummary(
            importedFolderCount: importedFolderCount,
            importedCipherCount: importedCipherCount,
            skippedCount: parsed.skippedCount,
            warnings: parsed.warnings
        )
    }

    public func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        try await requireUnlocked(accountID: accountID)
        try await verifyMasterPassword(accountID: accountID, password: masterPassword)

        let allRows: [CipherRow]
        let folderRows: [FolderRow]
        do {
            allRows = try await database.ciphers(accountID: accountID, scope: .all)
            folderRows = try await database.folders(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        // Personal vault exports exclude organization-owned ciphers and fail loudly on any
        // undecryptable personal cipher instead of silently dropping backup entries.
        let personalRows = allRows.filter { $0.organizationID == nil || $0.organizationID?.isEmpty == true }
        var decryptedCiphers: [PlaintextCipher] = []
        decryptedCiphers.reserveCapacity(personalRows.count)
        for row in personalRows {
            let detail = try await decryptSingleRow(accountID: accountID, row: row)
            decryptedCiphers.append(detail)
        }

        let folderInputs: [(id: String, encName: EncString?, revisionDate: Date)] = folderRows.map { row in
            (
                id: row.id,
                encName: row.encName.flatMap { try? EncString(parsing: $0) },
                revisionDate: BitwardenJSON.parseISO8601Date(row.revisionDate) ?? Date(timeIntervalSince1970: 0)
            )
        }

        let decryptedFolders: [PlaintextFolder]
        do {
            let summaries = try await keyring.decryptFolderNames(
                accountID: accountID,
                folders: folderInputs
            )
            decryptedFolders = summaries.map {
                PlaintextFolder(id: $0.id, name: $0.name, revisionDate: $0.revisionDate)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let exportCiphers = decryptedCiphers
        let exportFolders = decryptedFolders
        do {
            return try await computePool.run {
                try TransferEngine.exportVault(
                    ciphers: exportCiphers,
                    folders: exportFolders,
                    format: format,
                    password: exportPassword
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Audit & Health Report

    public nonisolated func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await accountEngine(for: accountID).run { _ in
            try await self.requireUnlocked(accountID: accountID)
            do {
                return try await VaultHealthAnalyzer.analyze(
                    accountID: accountID,
                    database: self.database,
                    keyring: self.keyring
                )
            } catch {
                throw VaultCoreError.map(error)
            }
        }
    }

    /// Runs an opt-in Have I Been Pwned k-anonymity password breach check across all active,
    /// readable, non-reprompted login ciphers in `accountID`.
    ///
    /// Decrypts only `login.password` into a short-lived wipeable byte buffer, computes its
    /// `(5-char prefix, 35-char suffix)` SHA-1 split, immediately zeroes the plaintext bytes
    /// before moving on, and deduplicates network queries by 5-char prefix.
    public func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport {
        try await requireUnlocked(accountID: accountID)

        let rows: [CipherRow]
        do {
            rows = try await database.ciphers(accountID: accountID, scope: .active)
        } catch {
            throw VaultCoreError.map(error)
        }

        struct CandidateItem: Sendable {
            let cipherID: String
            let cipherName: String
            let username: String?
            let fullSHA1: String
        }

        var scannedLoginCount = 0
        var skippedCount = 0
        var candidates: [CandidateItem] = []
        var suffixesByPrefix: [String: Set<String>] = [:]
        var uniqueFullHashes = Set<String>()

        for row in rows where row.type == CipherType.login.rawValue {
            try Task.checkCancellation()
            try await requireUnlocked(accountID: accountID)

            // Match VaultHealthAnalyzer: never act as an unauthenticated password oracle for
            // viewPassword-restricted or master-password-reprompted items.
            guard row.viewPassword && row.reprompt == 0 else {
                skippedCount += 1
                continue
            }

            guard let rawBlob = row.encBlob,
                  let payload = try? CipherPayload.decode(from: rawBlob),
                  let login = payload.login,
                  let encPassword = login.password else {
                continue
            }

            let organizationID = row.organizationID
            let itemKey: SymmetricCryptoKey?
            if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
                do {
                    let encKey = try EncString(parsing: rawCipherKey)
                    itemKey = try await keyring.unwrapCipherKey(
                        encKey,
                        accountID: accountID,
                        organizationID: organizationID
                    )
                } catch VaultKeyringError.locked {
                    throw VaultCoreError.locked
                } catch {
                    skippedCount += 1
                    continue
                }
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            var passwordBytes: Data
            do {
                passwordBytes = try await keyring.decrypt(
                    encPassword,
                    accountID: accountID,
                    organizationID: organizationID,
                    cipherKey: itemKey
                )
            } catch VaultKeyringError.locked {
                throw VaultCoreError.locked
            } catch {
                skippedCount += 1
                continue
            }

            let prefixAndSuffix: (prefix: String, suffix: String)? = {
                defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }
                guard !passwordBytes.isEmpty else { return nil }
                return HIBPBreachChecker.sha1PrefixAndSuffix(for: passwordBytes)
            }()

            guard let (prefix, suffix) = prefixAndSuffix else {
                continue
            }

            let cipherName: String
            if let rawName = row.encName,
               let encName = try? EncString(parsing: rawName),
               let decryptedName = try? await keyring.decryptString(
                   encName,
                   accountID: accountID,
                   organizationID: organizationID,
                   cipherKey: itemKey
               ) {
                cipherName = decryptedName
            } else {
                cipherName = "Item"
            }

            let username: String?
            if let encUsername = login.username {
                username = try? await keyring.decryptString(
                    encUsername,
                    accountID: accountID,
                    organizationID: organizationID,
                    cipherKey: itemKey
                )
            } else {
                username = nil
            }

            scannedLoginCount += 1
            let fullSHA1 = prefix + suffix
            uniqueFullHashes.insert(fullSHA1)
            suffixesByPrefix[prefix, default: []].insert(suffix)
            candidates.append(
                CandidateItem(
                    cipherID: row.id,
                    cipherName: cipherName,
                    username: username,
                    fullSHA1: fullSHA1
                )
            )
        }

        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)

        let checker = hibpChecker
        let prefixBuckets = Array(suffixesByPrefix)
        let maxConcurrency = 4
        var exposureBySHA1: [String: Int] = [:]
        exposureBySHA1.reserveCapacity(uniqueFullHashes.count)

        do {
            try await withThrowingTaskGroup(of: (String, [String: Int]).self) { group in
                var nextIndex = 0
                let initialBatch = min(maxConcurrency, prefixBuckets.count)
                while nextIndex < initialBatch {
                    let (prefix, suffixes) = prefixBuckets[nextIndex]
                    nextIndex += 1
                    group.addTask {
                        let matches = try await checker.queryPrefix(prefix, matchingSuffixes: suffixes)
                        return (prefix, matches)
                    }
                }

                while let (prefix, matches) = try await group.next() {
                    for (suffix, count) in matches where count > 0 {
                        exposureBySHA1[prefix + suffix] = count
                    }
                    let stillUnlocked = await keyring.isUnlocked(accountID: accountID)
                    if Task.isCancelled || !stillUnlocked {
                        group.cancelAll()
                        try Task.checkCancellation()
                        throw VaultCoreError.locked
                    }
                    if nextIndex < prefixBuckets.count {
                        let (nextPrefix, nextSuffixes) = prefixBuckets[nextIndex]
                        nextIndex += 1
                        group.addTask {
                            let nextMatches = try await checker.queryPrefix(
                                nextPrefix,
                                matchingSuffixes: nextSuffixes
                            )
                            return (nextPrefix, nextMatches)
                        }
                    }
                }
            }
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw Self.mapHIBPError(error)
        }

        try Task.checkCancellation()
        try await requireUnlocked(accountID: accountID)

        let findings: [BreachFinding] = candidates.compactMap { item in
            guard let count = exposureBySHA1[item.fullSHA1], count > 0 else { return nil }
            return BreachFinding(
                cipherID: item.cipherID,
                cipherName: item.cipherName,
                username: item.username,
                exposureCount: count
            )
        }
        .sorted { lhs, rhs in
            if lhs.exposureCount != rhs.exposureCount {
                return lhs.exposureCount > rhs.exposureCount
            }
            return lhs.cipherName.localizedStandardCompare(rhs.cipherName) == .orderedAscending
        }

        return VaultBreachReport(
            scannedLoginCount: scannedLoginCount,
            checkedUniquePasswords: uniqueFullHashes.count,
            findings: findings,
            skippedCount: skippedCount,
            generatedAt: now()
        )
    }

    /// Runs an opt-in single-item HIBP k-anonymity check for `cipherID`'s login password inside Core.
    /// Decrypts only the password field into a wipeable byte buffer and erases it before any network I/O.
    public func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String? = nil
    ) async throws -> PasswordBreachCheckResult {
        try await requireUnlocked(accountID: accountID)
        let initialRow = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard initialRow.type == CipherType.login.rawValue else {
            throw VaultCoreError.invalidInput("Breach check only applies to login items.")
        }
        guard initialRow.viewPassword else {
            throw VaultCoreError.invalidInput("Password cannot be checked due to organization permissions.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: initialRow.reprompt,
            repromptPassword: repromptPassword
        )

        // Re-verify unlocked state and reload latest row after slow KDF await (TOCTOU fence).
        try await requireUnlocked(accountID: accountID)
        let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard row.type == CipherType.login.rawValue else {
            throw VaultCoreError.invalidInput("Breach check only applies to login items.")
        }
        guard row.viewPassword else {
            throw VaultCoreError.invalidInput("Password cannot be checked due to organization permissions.")
        }

        guard let rawBlob = row.encBlob,
              let payload = try? CipherPayload.decode(from: rawBlob),
              let encPassword = payload.login?.password else {
            throw VaultCoreError.invalidInput("This login item has no password to check.")
        }

        let organizationID = row.organizationID
        let itemKey: SymmetricCryptoKey?
        if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
            do {
                let encKey = try EncString(parsing: rawCipherKey)
                itemKey = try await keyring.unwrapCipherKey(
                    encKey,
                    accountID: accountID,
                    organizationID: organizationID
                )
            } catch {
                throw VaultCoreError.map(error)
            }
        } else {
            itemKey = nil
        }
        defer { itemKey?.erase() }

        var passwordBytes: Data
        do {
            passwordBytes = try await keyring.decrypt(
                encPassword,
                accountID: accountID,
                organizationID: organizationID,
                cipherKey: itemKey
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let (prefix, suffix): (String, String) = try {
            defer { passwordBytes.withUnsafeMutableBytes(SecureBytes.erase) }
            guard !passwordBytes.isEmpty else {
                throw VaultCoreError.invalidInput("This login item has no password to check.")
            }
            return HIBPBreachChecker.sha1PrefixAndSuffix(for: passwordBytes)
        }()

        let matches: [String: Int]
        do {
            matches = try await hibpChecker.queryPrefix(prefix, matchingSuffixes: [suffix])
        } catch is CancellationError {
            throw CancellationError()
        } catch {
            throw Self.mapHIBPError(error)
        }
        try await requireUnlocked(accountID: accountID)

        let exposureCount = matches[suffix] ?? 0
        return PasswordBreachCheckResult(
            isBreached: exposureCount > 0,
            exposureCount: exposureCount,
            checkedAt: now()
        )
    }

    private static func mapHIBPError(_ error: Error) -> VaultCoreError {
        if let coreError = error as? VaultCoreError {
            return coreError
        }
        if let netError = error as? NetworkingError {
            return VaultCoreError.mapNetworkingError(netError)
        }
        if let hibpError = error as? HIBPBreachCheckerError {
            switch hibpError {
            case .unexpectedHTTPStatus(let statusCode):
                return .network(
                    statusCode: statusCode,
                    message: "Have I Been Pwned returned HTTP \(statusCode)."
                )
            case .invalidEndpoint:
                return .network(statusCode: nil, message: "Invalid Have I Been Pwned endpoint.")
            case .invalidResponseEncoding:
                return .network(statusCode: nil, message: "Invalid Have I Been Pwned response encoding.")
            }
        }
        if let urlError = error as? URLError,
           urlError.code == .notConnectedToInternet || urlError.code == .networkConnectionLost || urlError.code == .dataNotAllowed {
            return .offline
        }
        return .network(statusCode: nil, message: LogRedaction.redact(error.localizedDescription))
    }

    // MARK: - Generator History

    public func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        try await requireUnlocked(accountID: accountID)

        let encryptedPayloads: [String]
        do {
            encryptedPayloads = try await database.encryptedGenerationHistory(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        let decoder = BitwardenJSON.decoder()
        var items: [GeneratorHistoryItem] = []
        items.reserveCapacity(encryptedPayloads.count)

        for raw in encryptedPayloads {
            guard let encString = try? EncString(parsing: raw),
                  let json = try? await keyring.decryptString(encString, accountID: accountID),
                  let decoded = try? decoder.decode(GeneratorHistoryItem.self, from: Data(json.utf8)) else {
                continue
            }
            items.append(decoded)
        }
        return items
    }

    public func recordGeneratedSecret(accountID: String, value: String) async throws {
        try await requireUnlocked(accountID: accountID)
        guard !value.isEmpty else {
            throw VaultCoreError.invalidInput("Generated secret cannot be empty.")
        }

        let item = GeneratorHistoryItem(id: UUID(), value: value, createdAt: now())
        let encoded: String
        do {
            let data = try BitwardenJSON.encoder(sortedKeys: true).encode(item)
            encoded = String(decoding: data, as: UTF8.self)
        } catch {
            throw VaultCoreError.invalidInput("Unable to encode generator history item.")
        }

        let encrypted: EncString
        do {
            encrypted = try await keyring.encryptString(encoded, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        do {
            try await database.insertGeneration(
                encrypted.stringValue,
                id: item.id,
                accountID: accountID,
                limit: configuration.generatorHistoryLimit
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func clearGeneratorHistory(accountID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        do {
            try await database.clearGenerationHistory(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Core Policy Preferences (`app_preference`)

    private static let corePolicyPreferenceKey = "openvault.core.policy.v1"

    func requireAnyUnlockedAccount() async throws {
        let unlocked = await keyring.unlockedAccountIDs()
        guard !unlocked.isEmpty else {
            throw VaultCoreError.locked
        }
    }

    public func corePolicyPreferences() async throws -> CorePolicySnapshot {
        do {
            if let raw = try await database.preferenceJSON(forKey: Self.corePolicyPreferenceKey),
               let data = raw.data(using: .utf8),
               let decoded = try? JSONDecoder().decode(CorePolicySnapshot.self, from: data) {
                return decoded
            }
            let activeMode: AutoFillAccessMode
            if let activeID = try? await database.activeSession()?.accountID {
                activeMode = await autoFillAccessMode(for: activeID)
            } else {
                activeMode = autoFillAccessMode
            }
            return CorePolicySnapshot(
                autoFillIndependentBiometric: activeMode == .independentBiometric,
                conditionalPasskeyUpgradeEnabled: true,
                copyCodeAfterFill: true,
                sshAgentEnabled: sshAgentEnabled,
                sshAgentUseCompatPath: sshAgentUseBitwardenCompatPath,
                sshApprovalPolicy: .askEveryTime
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        try await requireAnyUnlockedAccount()
        if patch.autoFillIndependentBiometric != nil {
            throw VaultCoreError.invalidInput(
                "Use setAutoFillIndependentBiometric to modify independent biometric AutoFill."
            )
        }
        return try await applyCorePolicyPatch(patch)
    }

    func applyCorePolicyPatch(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        var current = try await corePolicyPreferences()
        if let value = patch.autoFillIndependentBiometric {
            current.autoFillIndependentBiometric = value
        }
        if let value = patch.conditionalPasskeyUpgradeEnabled {
            current.conditionalPasskeyUpgradeEnabled = value
        }
        if let value = patch.copyCodeAfterFill {
            current.copyCodeAfterFill = value
        }
        if let value = patch.sshAgentEnabled {
            current.sshAgentEnabled = value
        }
        if let value = patch.sshAgentUseCompatPath {
            current.sshAgentUseCompatPath = value
        }
        if let value = patch.sshApprovalPolicy {
            current.sshApprovalPolicy = value
        }
        if let value = patch.autoLockPolicyJSON {
            current.autoLockPolicyJSON = value
        }

        try await persistCorePolicySnapshot(current)
        return current
    }

    func persistCorePolicySnapshot(_ snapshot: CorePolicySnapshot) async throws {
        do {
            let encoded = try JSONEncoder().encode(snapshot)
            guard let json = String(data: encoded, encoding: .utf8) else {
                throw VaultCoreError.storage("Failed to encode core policy snapshot.")
            }
            try await database.setPreferenceJSON(json, forKey: Self.corePolicyPreferenceKey, at: now())
        } catch {
            throw VaultCoreError.map(error)
        }

        // Mirror AutoFill-relevant preferences into the shared App Group UserDefaults for
        // `OpenVaultAutoFill.appex`.
        if let groupID = OpenVaultConstants.configuredAppGroupID,
           let sharedDefaults = UserDefaults(suiteName: groupID) {
            sharedDefaults.set(snapshot.copyCodeAfterFill, forKey: OpenVaultConstants.Preference.copyCodeAfterFill)
            sharedDefaults.set(
                snapshot.conditionalPasskeyUpgradeEnabled,
                forKey: OpenVaultConstants.Preference.autoFillConditionalPasskeyUpgrade
            )
            sharedDefaults.set(
                snapshot.autoFillIndependentBiometric,
                forKey: OpenVaultConstants.Preference.autoFillIndependentBiometric
            )
            if let autoLockPolicyJSON = snapshot.autoLockPolicyJSON,
               let data = autoLockPolicyJSON.data(using: .utf8) {
                sharedDefaults.set(data, forKey: OpenVaultConstants.Preference.autoLockPolicy)
            }
        }
    }

    // MARK: - SSH Agent Integration & Public Identity Indexing

    public func sshAgentStatus() async -> SSHAgentStatus {
        let isRunning: Bool
        if let server = sshAgentServer {
            isRunning = await server.isRunning
        } else {
            isRunning = false
        }

        let indexedCount: Int
        if let activeID = try? await database.activeSession()?.accountID,
           let rows = try? await database.sshPublicIdentities(accountID: activeID) {
            indexedCount = rows.count
        } else {
            indexedCount = 0
        }

        return SSHAgentStatus(
            isEnabled: sshAgentEnabled,
            isRunning: isRunning,
            socketPath: configuration.sshAgentSocketPath,
            useBitwardenCompatPath: sshAgentUseBitwardenCompatPath,
            indexedKeyCount: indexedCount
        )
    }

    public func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        try await requireAnyUnlockedAccount()
        return try await applySSHAgentEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath,
            persistPolicy: true
        )
    }

    private func applySSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool,
        persistPolicy: Bool
    ) async throws -> SSHAgentStatus {
        if !enabled {
            if let server = sshAgentServer {
                await server.stop()
                sshAgentServer = nil
            }
            sshAgentEnabled = false
            sshAgentUseBitwardenCompatPath = useBitwardenCompatPath
            if persistPolicy {
                _ = try? await applyCorePolicyPatch(
                    CorePolicyPatch(sshAgentEnabled: false, sshAgentUseCompatPath: useBitwardenCompatPath)
                )
            }
            return await sshAgentStatus()
        }

        // Restart if already running with a different compatibility symlink mode.
        if let existing = sshAgentServer {
            let running = await existing.isRunning
            if running && sshAgentUseBitwardenCompatPath == useBitwardenCompatPath {
                sshAgentEnabled = true
                if let activeID = try? await database.activeSession()?.accountID,
                   await keyring.isUnlocked(accountID: activeID) {
                    await refreshSSHPublicIdentitiesBestEffort(accountID: activeID)
                }
                return await sshAgentStatus()
            }
            await existing.stop()
            sshAgentServer = nil
        }

        if let activeID = try? await database.activeSession()?.accountID,
           await keyring.isUnlocked(accountID: activeID) {
            await refreshSSHPublicIdentitiesBestEffort(accountID: activeID)
        }

        let compatPath = useBitwardenCompatPath ? configuration.sshAgentCompatSocketPath : nil
        let agentConfig = SSHAgentConfiguration(
            socketPath: configuration.sshAgentSocketPath,
            compatibilitySymlinkPath: compatPath,
            knownHosts: SSHKnownHosts.load()
        )
        let server = SSHAgentServer(
            configuration: agentConfig,
            database: database,
            keyring: keyring,
            prompter: sshApprovalPrompter,
            ephemeralRelockHandler: { [weak self] accountID in
                guard let self else { return }
                _ = await self.lock(accountID: accountID)
            }
        )

        do {
            try await server.start()
        } catch {
            throw VaultCoreError.map(error)
        }

        sshAgentServer = server
        sshAgentEnabled = true
        sshAgentUseBitwardenCompatPath = useBitwardenCompatPath
        if persistPolicy {
            _ = try? await applyCorePolicyPatch(
                CorePolicyPatch(sshAgentEnabled: true, sshAgentUseCompatPath: useBitwardenCompatPath)
            )
        }
        return await sshAgentStatus()
    }

    /// Stops the live SSH socket server during XPC process teardown WITHOUT clearing the
    /// persisted `app_preference.sshAgentEnabled` flag, so a clean post-lock PID can resume
    /// locked-vault SSH listening with an empty `VaultKeyring`.
    public func stopSSHAgentForTeardown() async {
        if let server = sshAgentServer {
            await server.stop()
            sshAgentServer = nil
        }
        sshAgentEnabled = false
    }

    /// Restores Unix-socket SSH listening on a freshly cold-started process if the user
    /// previously enabled the SSH agent, keeping `VaultKeyring` completely empty/locked.
    public func restoreSSHAgentListenerIfPersisted() async {
        guard let policy = try? await corePolicyPreferences(),
              policy.sshAgentEnabled else {
            return
        }
        _ = try? await applySSHAgentEnabled(
            true,
            useBitwardenCompatPath: policy.sshAgentUseCompatPath,
            persistPolicy: false
        )
    }

    /// Indexes ONLY public key strings and item names (never private keys) for active eligible
    /// SSH key ciphers into `ssh_agent_public_identity`.
    func refreshSSHPublicIdentitiesBestEffort(accountID: String) async {
        guard await keyring.isUnlocked(accountID: accountID) else { return }
        guard let activeCiphers = try? await database.ciphers(accountID: accountID, scope: .active) else {
            return
        }

        var entries: [SSHPublicIdentityRow] = []
        for row in activeCiphers where row.type == CipherType.sshKey.rawValue
            && row.deletedDate == nil
            && row.archivedDate == nil
            && row.viewPassword
            && row.reprompt == 0
        {
            guard let rawName = row.encName,
                  let encName = try? EncString(parsing: rawName),
                  let encBlob = row.encBlob,
                  let payload = try? CipherPayload.decode(from: encBlob),
                  let encPublicKey = payload.sshKey?.publicKey else {
                continue
            }

            let itemKey: SymmetricCryptoKey?
            if let rawCipherKey = row.encCipherKey,
               let parsedCipherKey = try? EncString(parsing: rawCipherKey) {
                itemKey = try? await keyring.unwrapCipherKey(
                    parsedCipherKey,
                    accountID: accountID,
                    organizationID: row.organizationID
                )
            } else {
                itemKey = nil
            }
            defer { itemKey?.erase() }

            guard let name = try? await keyring.decryptString(
                      encName,
                      accountID: accountID,
                      organizationID: row.organizationID,
                      cipherKey: itemKey
                  ),
                  let publicKey = try? await keyring.decryptString(
                      encPublicKey,
                      accountID: accountID,
                      organizationID: row.organizationID,
                      cipherKey: itemKey
                  ),
                  !publicKey.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  (try? SSHKeyEncoding.parseAuthorizedPublicKey(publicKey)) != nil else {
                continue
            }

            entries.append(
                SSHPublicIdentityRow(
                    accountID: accountID,
                    cipherID: row.id,
                    name: name,
                    publicKey: publicKey
                )
            )
        }

        try? await database.replaceSSHPublicIdentities(entries, accountID: accountID)
    }
}
