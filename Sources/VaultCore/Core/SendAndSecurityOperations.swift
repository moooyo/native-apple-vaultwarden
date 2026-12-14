import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI
#if os(macOS)
import notify
#endif

/// Per-container FIFO serializer for interactive SSH bridge approval prompts so
/// concurrent `signSSHBridgeRequest` calls never overlap UI sheets or race approvals.
private actor SSHBridgePromptSerializer {
    static let shared = SSHBridgePromptSerializer()

    private struct Waiter {
        let id: UUID
        let continuation: CheckedContinuation<Bool, Never>
    }

    private struct QueueState {
        var busy: Bool = false
        var waiters: [Waiter] = []
    }

    private var queues: [ObjectIdentifier: QueueState] = [:]

    /// Acquires the FIFO prompt slot for `key`. Returns `true` when acquired (caller MUST
    /// call `release(for:)`), or `false` if cancelled while waiting in the queue.
    func acquire(for key: ObjectIdentifier) async -> Bool {
        if Task.isCancelled {
            return false
        }
        if queues[key]?.busy != true {
            queues[key] = QueueState(busy: true, waiters: [])
            return true
        }

        let waiterID = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<Bool, Never>) in
                if Task.isCancelled {
                    continuation.resume(returning: false)
                    return
                }
                if queues[key]?.busy != true {
                    queues[key] = QueueState(busy: true, waiters: [])
                    continuation.resume(returning: true)
                    return
                }
                var state = queues[key] ?? QueueState(busy: true, waiters: [])
                state.waiters.append(Waiter(id: waiterID, continuation: continuation))
                queues[key] = state
            }
        } onCancel: {
            Task {
                await self.cancelWaiter(for: key, waiterID: waiterID)
            }
        }
    }

    func release(for key: ObjectIdentifier) {
        guard var state = queues[key] else { return }
        if !state.waiters.isEmpty {
            let next = state.waiters.removeFirst()
            queues[key] = state
            next.continuation.resume(returning: true)
        } else {
            queues.removeValue(forKey: key)
        }
    }

    private func cancelWaiter(for key: ObjectIdentifier, waiterID: UUID) {
        guard var state = queues[key],
              let index = state.waiters.firstIndex(where: { $0.id == waiterID }) else {
            return
        }
        let removed = state.waiters.remove(at: index)
        queues[key] = state
        removed.continuation.resume(returning: false)
    }
}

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
        do {
            updated = try await client.updateSend(
                id: sendID,
                request: encrypted.request,
                accountID: accountID,
                lease: lease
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

        do {
            try await client.deleteSend(id: sendID, accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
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

    public func importVault(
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

    public func healthReport(accountID: String) async throws -> VaultHealthReport {
        try await requireUnlocked(accountID: accountID)
        do {
            return try await VaultHealthAnalyzer.analyze(
                accountID: accountID,
                database: database,
                keyring: keyring
            )
        } catch {
            throw VaultCoreError.map(error)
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

        // Mirror AutoFill-relevant booleans into the shared App Group UserDefaults when running
        // in a process that holds the App Group (OpenVaultCore.xpc signed / OpenVault-iOS).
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
        }
    }

    // MARK: - SSH Agent Integration & Public Identity Indexing

    public func sshAgentStatus() async -> SSHAgentStatus {
        let persisted = try? await corePolicyPreferences()
        let effectiveEnabled = configuration.useExternalSSHBridge
            ? (persisted?.sshAgentEnabled ?? sshAgentEnabled)
            : sshAgentEnabled
        let effectiveCompat = configuration.useExternalSSHBridge
            ? (persisted?.sshAgentUseCompatPath ?? sshAgentUseBitwardenCompatPath)
            : sshAgentUseBitwardenCompatPath

        let isRunning: Bool
        if configuration.useExternalSSHBridge {
            isRunning = effectiveEnabled
        } else if let server = sshAgentServer {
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
            isEnabled: effectiveEnabled,
            isRunning: isRunning,
            socketPath: configuration.sshAgentSocketPath,
            useBitwardenCompatPath: effectiveCompat,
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

    /// Default server-side timeout bounding interactive SSH bridge approval callbacks so a
    /// stalled UI process can never hang `OpenVaultCore` indefinitely.
    public static let defaultSSHBridgeApprovalTimeout: Duration = .seconds(60)

    /// Executes an interactive-approval + single-item JIT SSH signature inside Core on behalf
    /// of the zero-privilege `OpenVaultSSHBridge` LaunchAgent.
    public func signSSHBridgeRequest(
        _ request: SSHBridgeSignRequest
    ) async throws -> SSHBridgeSignResponse {
        try await signSSHBridgeRequest(
            request,
            approvalTimeout: Self.defaultSSHBridgeApprovalTimeout
        )
    }

    /// Internal/package entry point allowing deterministic server-side approval timeout testing.
    package func signSSHBridgeRequest(
        _ request: SSHBridgeSignRequest,
        approvalTimeout: Duration
    ) async throws -> SSHBridgeSignResponse {
        // 0. Ensure `sshBridgeApprovalCache` is subscribed to `VaultKeyring` lock events
        //    and verify SSH Agent is enabled in Core-private persisted policy.
        if !sshBridgeApprovalCacheSubscribed {
            sshBridgeApprovalCacheSubscribed = true
            await sshBridgeApprovalCache.subscribe(to: keyring)
        }
        let persistedPolicy = try? await corePolicyPreferences()
        guard persistedPolicy?.sshAgentEnabled ?? sshAgentEnabled else {
            return .denied("SSH agent is disabled.")
        }

        // 1. Validate public key blob, algorithm, and signature flags (reject RSA SHA-1 downgrade
        //    before prompting or touching any private key material).
        let expectedSignatureAlgorithm: String
        let canonicalFingerprint: String
        do {
            try SSHKeyEncoding.validatePublicKeyBlob(request.publicKeyBlob)
            let algoName = try SSHKeyEncoding.algorithmName(fromPublicKeyBlob: request.publicKeyBlob)
            guard let algorithm = SSHKeyAlgorithm(rawValue: algoName) else {
                return .denied("Unsupported SSH key algorithm.")
            }
            expectedSignatureAlgorithm = try algorithm.resolvedSignatureAlgorithm(flags: request.flags)
            canonicalFingerprint = SSHKeyEncoding.fingerprint(forPublicKeyBlob: request.publicKeyBlob)
        } catch {
            return .denied("Invalid SSH public key or unsupported signature flags.")
        }

        // 2. Resolve authoritative active account, cipherID, and itemName strictly from Core-private
        //    SQLCipher (never trusting user-writable `identities.bin` metadata relayed by the bridge),
        //    and verify cipher eligibility BEFORE showing any interactive approval prompt.
        guard let activeSession = try? await database.activeSession() else {
            return .denied("No active vault account.")
        }
        let authoritativeAccountID = activeSession.accountID

        let authoritativeIdentity: SSHPublicIdentityRow
        if let rows = try? await database.sshPublicIdentities(accountID: authoritativeAccountID),
           let matched = rows.first(where: {
               (try? SSHKeyEncoding.parseAuthorizedPublicKey($0.publicKey))?.blob == request.publicKeyBlob
           }) {
            authoritativeIdentity = matched
        } else {
            return .denied("SSH key is not available in the active account.")
        }

        guard let precheckRow = try? await database.cipher(
                  id: authoritativeIdentity.cipherID,
                  accountID: authoritativeAccountID
              ),
              precheckRow.type == CipherType.sshKey.rawValue,
              precheckRow.deletedDate == nil,
              precheckRow.archivedDate == nil,
              precheckRow.viewPassword,
              precheckRow.reprompt == 0 else {
            return .denied("SSH key is unavailable or restricted.")
        }

        // 3. If session-bound, strictly validate the SSH_MSG_USERAUTH_REQUEST payload against
        //    the verified session-bind host key fingerprint, user public key, and signature algorithm,
        //    and check `SSHKnownHosts` for `@revoked` keys and authoritative hostname display.
        var resolvedVerifiedHostName: String? = request.verifiedHostName
        if let verifiedHostKeyFingerprint = request.verifiedHostKeyFingerprint {
            guard !verifiedHostKeyFingerprint.isEmpty,
                  verifiedHostKeyFingerprint.hasPrefix("SHA256:") else {
                return .denied("Invalid verified host key fingerprint.")
            }
            do {
                let parsed = try SSHUserAuthRequest.parse(from: request.dataToSign)
                guard !parsed.sessionID.isEmpty,
                      parsed.serviceName == SSHAgentProtocol.sshConnectionServiceName,
                      parsed.hasSignature,
                      parsed.publicKeyBlob == request.publicKeyBlob,
                      parsed.algorithmName == expectedSignatureAlgorithm else {
                    return .denied("SSH userauth payload validation failed.")
                }
                if parsed.methodName == SSHAgentProtocol.hostBoundMethodName {
                    guard let hostKeyBlob = parsed.hostKeyBlob, !hostKeyBlob.isEmpty else {
                        return .denied("Missing host key in host-bound SSH userauth payload.")
                    }
                    try SSHKeyEncoding.validatePublicKeyBlob(hostKeyBlob)
                    guard SSHKeyEncoding.fingerprint(forPublicKeyBlob: hostKeyBlob) == verifiedHostKeyFingerprint else {
                        return .denied("SSH userauth host key does not match verified session binding.")
                    }
                    let knownHosts = SSHKnownHosts.load()
                    if knownHosts.isRevoked(publicKeyBlob: hostKeyBlob) {
                        return .denied("Remote host key is marked @revoked in ssh_known_hosts.")
                    }
                    if resolvedVerifiedHostName == nil {
                        resolvedVerifiedHostName = knownHosts.hostNames(forPublicKeyBlob: hostKeyBlob).first
                    }
                }
            } catch {
                return .denied("SSH userauth payload validation failed.")
            }
        }

        let authoritativeRequest = SSHBridgeSignRequest(
            requestID: request.requestID,
            accountID: authoritativeAccountID,
            cipherID: authoritativeIdentity.cipherID,
            itemName: authoritativeIdentity.name,
            publicKeyBlob: request.publicKeyBlob,
            publicKeyFingerprint: canonicalFingerprint,
            dataToSign: request.dataToSign,
            flags: request.flags,
            peerUID: request.peerUID,
            peerPID: request.peerPID,
            peerSigningIdentifier: request.peerSigningIdentifier,
            peerTeamIdentifier: request.peerTeamIdentifier,
            peerExecutablePath: request.peerExecutablePath,
            peerDisplayName: request.peerDisplayName,
            peerIsCodeSigned: request.peerIsCodeSigned,
            verifiedHostKeyFingerprint: request.verifiedHostKeyFingerprint,
            verifiedHostName: resolvedVerifiedHostName
        )

        let peer = SSHPeerIdentity(
            uid: authoritativeRequest.peerUID,
            pid: authoritativeRequest.peerPID,
            signingIdentifier: authoritativeRequest.peerSigningIdentifier,
            teamIdentifier: authoritativeRequest.peerTeamIdentifier,
            executablePath: authoritativeRequest.peerExecutablePath,
            displayName: authoritativeRequest.peerDisplayName,
            isCodeSigned: authoritativeRequest.peerIsCodeSigned
        )

        // 4. Fast path: unlocked vault + code-signed peer + cached approval.
        // Unsigned or ad-hoc peers are never eligible for cached approvals.
        let unlockedBeforePrompt = await keyring.isUnlocked(accountID: authoritativeRequest.accountID)
        let alreadyApproved: Bool
        if unlockedBeforePrompt && peer.isCodeSigned {
            alreadyApproved = await sshBridgeApprovalCache.isApproved(
                accountID: authoritativeRequest.accountID,
                cipherID: authoritativeRequest.cipherID,
                verifiedHostKeyFingerprint: authoritativeRequest.verifiedHostKeyFingerprint,
                peer: peer
            )
        } else {
            alreadyApproved = false
        }

        // 5. Slow path: FIFO-serialized interactive approval with bounded server-side timeout.
        if !alreadyApproved {
            let approvalError = await requestSerializedSSHBridgeApproval(
                request: authoritativeRequest,
                canonicalFingerprint: canonicalFingerprint,
                peer: peer,
                approvalTimeout: approvalTimeout
            )
            if let approvalError {
                return .denied(approvalError)
            }
        }

        // 6. Confirm vault is unlocked, load eligible SSH cipher, and JIT-decrypt ONLY the target
        //    SSH private key directly into Data -> SecretBox (zero immutable Swift String copies).
        guard await keyring.isUnlocked(accountID: authoritativeRequest.accountID) else {
            return .denied("Vault remains locked.")
        }

        guard let row = try? await database.cipher(
                  id: authoritativeRequest.cipherID,
                  accountID: authoritativeRequest.accountID
              ),
              row.type == CipherType.sshKey.rawValue,
              row.deletedDate == nil,
              row.archivedDate == nil,
              row.viewPassword,
              row.reprompt == 0,
              let encBlob = row.encBlob,
              let payload = try? CipherPayload.decode(from: encBlob),
              let encPrivateKey = payload.sshKey?.privateKey else {
            return .denied("SSH key is unavailable or restricted.")
        }

        let itemKey: SymmetricCryptoKey?
        if let rawCipherKey = row.encCipherKey,
           let parsedCipherKey = try? EncString(parsing: rawCipherKey) {
            itemKey = try? await keyring.unwrapCipherKey(
                parsedCipherKey,
                accountID: authoritativeRequest.accountID,
                organizationID: row.organizationID
            )
        } else {
            itemKey = nil
        }
        defer { itemKey?.erase() }

        var rawPEMData: Data
        do {
            rawPEMData = try await keyring.decrypt(
                encPrivateKey,
                accountID: authoritativeRequest.accountID,
                organizationID: row.organizationID,
                cipherKey: itemKey
            )
        } catch {
            return .denied("Unable to decrypt SSH private key.")
        }
        defer { rawPEMData.withUnsafeMutableBytes(SecureBytes.erase) }

        let pemBox = SecretBox(copying: rawPEMData)
        rawPEMData.withUnsafeMutableBytes(SecureBytes.erase)

        do {
            var signingKey = try SSHSigningKey.parse(privateKeyPEMBox: pemBox)
            defer { signingKey.erase() }
            guard signingKey.publicKeyBlob == request.publicKeyBlob else {
                return .denied("Public key mismatch.")
            }
            let signature = try signingKey.sign(data: request.dataToSign, flags: request.flags)
            return .approved(signature)
        } catch {
            return .denied("SSH signing failed.")
        }
    }

    /// Serializes interactive SSH bridge approval prompts FIFO for this container and enforces
    /// a hard server-side timeout around `sshApprovalPrompter.requestApproval(_:)`.
    /// Returns `nil` on approval, or a denial reason string otherwise.
    private func requestSerializedSSHBridgeApproval(
        request: SSHBridgeSignRequest,
        canonicalFingerprint: String,
        peer: SSHPeerIdentity,
        approvalTimeout: Duration
    ) async -> String? {
        let queueKey = ObjectIdentifier(self)
        guard await SSHBridgePromptSerializer.shared.acquire(for: queueKey) else {
            return "SSH signing request cancelled."
        }

        let outcome = await runSerializedSSHBridgePrompt(
            request: request,
            canonicalFingerprint: canonicalFingerprint,
            peer: peer,
            approvalTimeout: approvalTimeout
        )
        await SSHBridgePromptSerializer.shared.release(for: queueKey)
        return outcome
    }

    private func runSerializedSSHBridgePrompt(
        request: SSHBridgeSignRequest,
        canonicalFingerprint: String,
        peer: SSHPeerIdentity,
        approvalTimeout: Duration
    ) async -> String? {
        if Task.isCancelled {
            return "SSH signing request cancelled."
        }

        // Re-check approval cache after waiting in the FIFO queue (an earlier prompt may have
        // unlocked the vault and recorded a matching cached approval).
        var isUnlocked = await keyring.isUnlocked(accountID: request.accountID)
        if isUnlocked,
           peer.isCodeSigned,
           await sshBridgeApprovalCache.isApproved(
               accountID: request.accountID,
               cipherID: request.cipherID,
               verifiedHostKeyFingerprint: request.verifiedHostKeyFingerprint,
               peer: peer
           ) {
            return nil
        }

        let approvalRequest = SSHApprovalRequest(
            requestID: request.requestID,
            accountID: request.accountID,
            cipherID: request.cipherID,
            itemName: request.itemName,
            publicKeyFingerprint: canonicalFingerprint,
            peer: peer,
            verifiedHostKeyFingerprint: request.verifiedHostKeyFingerprint,
            verifiedHostName: request.verifiedHostName,
            isVaultLocked: !isUnlocked,
            deadline: ContinuousClock.now.advanced(by: approvalTimeout)
        )

        let decision = await promptSSHBridgeApprovalWithTimeout(
            request: approvalRequest,
            timeout: approvalTimeout
        )

        switch decision {
        case .denied:
            return "User denied SSH signing request."
        case .approved(let duration):
            isUnlocked = await keyring.isUnlocked(accountID: request.accountID)
            guard isUnlocked else {
                return "Vault remains locked."
            }
            let effectiveDuration: SSHApprovalDuration = peer.isCodeSigned ? duration : .once
            await sshBridgeApprovalCache.recordApproval(
                accountID: request.accountID,
                cipherID: request.cipherID,
                verifiedHostKeyFingerprint: request.verifiedHostKeyFingerprint,
                peer: peer,
                duration: effectiveDuration
            )
            return nil
        }
    }

    private nonisolated func promptSSHBridgeApprovalWithTimeout(
        request: SSHApprovalRequest,
        timeout: Duration
    ) async -> SSHApprovalDecision {
        await withTaskGroup(of: SSHApprovalDecision.self) { group in
            group.addTask { [sshApprovalPrompter] in
                await sshApprovalPrompter.requestApproval(request)
            }
            group.addTask {
                try? await Task.sleep(for: timeout)
                return .denied
            }
            let first = await group.next() ?? .denied
            group.cancelAll()
            return first
        }
    }

    private func applySSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool,
        persistPolicy: Bool
    ) async throws -> SSHAgentStatus {
        if configuration.useExternalSSHBridge {
            sshAgentEnabled = enabled
            sshAgentUseBitwardenCompatPath = useBitwardenCompatPath
            if persistPolicy {
                _ = try? await applyCorePolicyPatch(
                    CorePolicyPatch(sshAgentEnabled: enabled, sshAgentUseCompatPath: useBitwardenCompatPath)
                )
            }
            if let activeID = try? await database.activeSession()?.accountID,
               await keyring.isUnlocked(accountID: activeID) {
                await refreshSSHPublicIdentitiesBestEffort(accountID: activeID)
            } else {
                await publishSSHIdentitySnapshotBestEffort(accountID: nil)
            }
            return await sshAgentStatus()
        }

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
            prompter: sshApprovalPrompter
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
        await publishSSHIdentitySnapshotBestEffort(accountID: accountID)
    }

    /// Publishes `<AppGroup>/ssh/identities.bin` for the independent `OpenVaultSSHBridge`
    /// LaunchAgent containing strictly public key blobs and item names (zero private keys).
    func publishSSHIdentitySnapshotBestEffort(accountID: String?) async {
        guard let store = sshIdentitySnapshotStore else { return }
        let policy = try? await corePolicyPreferences()
        let effectiveEnabled = policy?.sshAgentEnabled ?? sshAgentEnabled
        let effectiveCompat = policy?.sshAgentUseCompatPath ?? sshAgentUseBitwardenCompatPath
        let resolvedAccountID: String?
        if let accountID {
            resolvedAccountID = accountID
        } else {
            resolvedAccountID = try? await database.activeSession()?.accountID
        }

        let isVaultUnlocked: Bool
        if let targetAccountID = resolvedAccountID {
            isVaultUnlocked = await keyring.isUnlocked(accountID: targetAccountID)
        } else {
            isVaultUnlocked = false
        }

        var snapshotEntries: [SSHPublicIdentityEntry] = []
        if effectiveEnabled,
           let targetAccountID = resolvedAccountID,
           let rows = try? await database.sshPublicIdentities(accountID: targetAccountID) {
            for row in rows {
                guard let parsed = try? SSHKeyEncoding.parseAuthorizedPublicKey(row.publicKey) else {
                    continue
                }
                let fp = SSHKeyEncoding.fingerprint(forPublicKeyBlob: parsed.blob)
                // Omit plaintext vault item titles from disk while the vault is locked.
                snapshotEntries.append(SSHPublicIdentityEntry(
                    accountID: row.accountID,
                    cipherID: row.cipherID,
                    itemName: isVaultUnlocked ? row.name : "",
                    publicKey: row.publicKey,
                    publicKeyBlob: parsed.blob,
                    fingerprint: fp
                ))
            }
        }

        _ = try? await store.publish(
            isEnabled: effectiveEnabled,
            useBitwardenCompatPath: effectiveCompat,
            activeAccountID: resolvedAccountID,
            identities: snapshotEntries,
            isVaultUnlocked: isVaultUnlocked
        )
        #if os(macOS)
        let hostBundleID = (Bundle.main.object(forInfoDictionaryKey: "OpenVaultHostBundleID") as? String)
            ?? "dev.moooyo.openvault"
        let notificationName = SSHBridgeRuntimeContract.configChangedNotificationName(bundleID: hostBundleID)
        _ = notificationName.withCString { notify_post($0) }
        #endif
    }
}
