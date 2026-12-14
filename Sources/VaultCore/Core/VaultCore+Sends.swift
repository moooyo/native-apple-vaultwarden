import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    /// Lists Sends for `accountID`. Fetches fresh remote Sends when online and updates
    /// the read-only local cache; falls back to the cached snapshot when offline.
    public func listSends(accountID: String) async throws -> [PlaintextSend] {
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))

        let responses: [SendResponse]

        if let client = try? await apiClient(for: accountID) {
            do {
                let cacheGeneration = try await database.sendCacheGeneration(accountID: accountID)
                let remote = try await client.sends(accountID: accountID, lease: lease)
                let reconciled = try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.withSyncPermit(permit) { db in
                        try db.reconcileRemoteSendsPreservingPending(
                            remoteSends: remote,
                            accountID: accountID,
                            ifUnchangedSince: cacheGeneration
                        )
                    }
                }
                if reconciled.reconciledCount > 0 {
                    emit(.vaultChanged(accountID: accountID))
                }
                responses = reconciled.sends
            } catch let error as NetworkingError {
                if Self.shouldQueueOffline(error),
                   let snapshot = try await loadOfflineSendSnapshot(accountID: accountID) {
                    responses = snapshot
                } else {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        } else if let snapshot = try await loadOfflineSendSnapshot(accountID: accountID) {
            responses = snapshot
        } else {
            throw VaultCoreError.notAuthenticated
        }

        var decrypted: [PlaintextSend] = []
        decrypted.reserveCapacity(responses.count)
        for response in responses {
            if let plaintext = try? await decryptSendWithState(
                accountID: accountID,
                send: response,
                vaultBaseURL: vaultBaseURL
            ) {
                decrypted.append(plaintext)
            }
        }
        decrypted.sort { $0.revisionDate > $1.revisionDate }
        try await database.requireSyncPermit(permit)
        return decrypted
    }

    /// Creates a Send online against Vaultwarden and caches the server-confirmed result.
    /// Text Sends require an active network connection (online-only; never enqueued offline).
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

        switch draft.type {
        case .text:
            let client = try await apiClient(for: accountID)
            let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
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

            let created: SendResponse
            do {
                created = try await client.createTextSend(
                    encrypted.request,
                    accountID: accountID,
                    lease: lease
                )
            } catch let error as NetworkingError {
                throw VaultCoreError.mapNetworkingError(error)
            } catch {
                throw VaultCoreError.map(error)
            }

            try await mutationCoordinator(for: accountID).run { [database] in
                try await database.withSyncPermit(permit) { db in
                    _ = try db.cacheSendsInCurrentTransaction(
                        [created],
                        accountID: accountID,
                        update: .mutation
                    )
                }
            }
            emit(.vaultChanged(accountID: accountID))
            return try await decryptSendWithState(
                accountID: accountID,
                send: created,
                vaultBaseURL: vaultBaseURL
            )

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

            let encryptedTempURL = try Self.createPrivateAttachmentTempFile(prefix: "openvault-send")
            defer { try? FileManager.default.removeItem(at: encryptedTempURL) }
            let scoped = sourceURL.startAccessingSecurityScopedResource()
            defer { if scoped { sourceURL.stopAccessingSecurityScopedResource() } }

            let encryptedByteCount: Int
            let contentKey = encrypted.contentKey
            let maximumSendFileBytes = configuration.maximumSendFileBytes
            do {
                encryptedByteCount = try await computePool.run(budget: .fileIO, accountID: accountID) {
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

            guard let send = try await stageAndDeliverFile(
                .fileSend(fileRequest),
                encryptedURL: encryptedTempURL,
                byteCount: encryptedByteCount,
                lease: lease
            ) else {
                throw VaultCoreError.storage("Missing file Send confirmation.")
            }
            let localID = try await database.localSendID(send.id, accountID: accountID)
            let localized = try await database.cachedSend(id: localID, accountID: accountID) ?? send
            return try await decryptSendWithState(
                accountID: accountID,
                send: localized,
                vaultBaseURL: vaultBaseURL
            )
        }
    }

    /// Updates a Send directly on Vaultwarden (online-only) and refreshes the local cache.
    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let client = try await apiClient(for: accountID)

        let existing = try await resolveExistingSend(accountID: accountID, sendID: sendID, lease: lease)
        if existing.type == .file, try await database.isUnverifiedFileSend(accountID: accountID, key: existing.key) {
            throw VaultCoreError.conflict("Check this file upload in Sync Status before editing the Send.")
        }

        let resolvedFileName: String?
        if existing.type == .file {
            let trimmedDraftName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let trimmedDraftName, !trimmedDraftName.isEmpty {
                resolvedFileName = trimmedDraftName
            } else {
                resolvedFileName = try? await keyring.decryptSend(
                    accountID: accountID,
                    send: existing,
                    vaultBaseURL: nil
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

        let remoteID = (try? await database.wire(
            EntityKey<SendKind, LocalEntityID>(account: LocalAccountID(rawValue: accountID), id: LocalEntityID(rawValue: sendID))
        ).id.rawValue) ?? sendID
        let updated: SendResponse
        do {
            updated = try await client.updateSend(
                id: remoteID,
                request: encrypted.request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db in
                _ = try db.cacheSendsInCurrentTransaction(
                    [updated],
                    accountID: accountID,
                    update: .mutation
                )
            }
        }
        emit(.vaultChanged(accountID: accountID))
        let localID = try await database.localSendID(updated.id, accountID: accountID)
        let localized = try await database.cachedSend(id: localID, accountID: accountID) ?? updated
        return try await decryptSendWithState(
            accountID: accountID,
            send: localized,
            vaultBaseURL: vaultBaseURL
        )
    }

    /// Removes the password from a Send directly on Vaultwarden (online-only).
    public func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let client = try await apiClient(for: accountID)

        let existing = try await resolveExistingSend(accountID: accountID, sendID: sendID, lease: lease)
        if existing.type == .file, try await database.isUnverifiedFileSend(accountID: accountID, key: existing.key) {
            throw VaultCoreError.conflict("Check this file upload in Sync Status before editing the Send.")
        }

        let remoteID = (try? await database.wire(
            EntityKey<SendKind, LocalEntityID>(account: LocalAccountID(rawValue: accountID), id: LocalEntityID(rawValue: sendID))
        ).id.rawValue) ?? sendID
        let updated: SendResponse
        do {
            updated = try await client.removeSendPassword(
                id: remoteID,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db in
                _ = try db.cacheSendsInCurrentTransaction(
                    [updated],
                    accountID: accountID,
                    update: .mutation
                )
            }
        }
        emit(.vaultChanged(accountID: accountID))
        let localID = try await database.localSendID(updated.id, accountID: accountID)
        let localized = try await database.cachedSend(id: localID, accountID: accountID) ?? updated
        return try await decryptSendWithState(
            accountID: accountID,
            send: localized,
            vaultBaseURL: vaultBaseURL
        )
    }

    /// Deletes (revokes) a Send directly on Vaultwarden (online-only) and removes it from the cache.
    public func deleteSend(accountID: String, sendID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let client = try await apiClient(for: accountID)
        let remoteID = (try? await database.wire(
            EntityKey<SendKind, LocalEntityID>(account: LocalAccountID(rawValue: accountID), id: LocalEntityID(rawValue: sendID))
        ).id.rawValue) ?? sendID

        do {
            try await client.deleteSend(id: remoteID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.withSyncPermit(permit) { db in
                try db.evictSend(id: sendID, accountID: accountID)
                if remoteID != sendID {
                    try db.evictSend(id: remoteID, accountID: accountID)
                }
            }
        }
        emit(.vaultChanged(accountID: accountID))
    }

    private func loadOfflineSendSnapshot(accountID: String) async throws -> [SendResponse]? {
        if let complete = try? await database.sendStateSnapshot(accountID: accountID, requireComplete: true) {
            return complete.sends
        }
        return nil
    }

    private func decryptSendWithState(
        accountID: String,
        send: SendResponse,
        vaultBaseURL: URL?
    ) async throws -> PlaintextSend {
        var publicationState: SendPublicationState = .published
        var pendingIssue: OutboxIssue? = nil
        if send.type == .file, try await database.isUnverifiedFileSend(accountID: accountID, key: send.key) {
            publicationState = .publishUncertain
            pendingIssue = .unconfirmedCreate
        }
        let effectiveBaseURL: URL? = (publicationState.allowsSharing
            && !send.accessId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            ? vaultBaseURL
            : nil

        let base: PlaintextSend
        do {
            base = try await keyring.decryptSend(
                accountID: accountID,
                send: send,
                vaultBaseURL: effectiveBaseURL
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        return PlaintextSend(
            id: base.id,
            accessID: base.accessID,
            type: base.type,
            name: base.name,
            notes: base.notes,
            text: base.text,
            textHidden: base.textHidden,
            fileID: base.fileID,
            fileName: base.fileName,
            fileSize: base.fileSize,
            fileSizeName: base.fileSizeName,
            hasPassword: base.hasPassword,
            maxAccessCount: base.maxAccessCount,
            accessCount: base.accessCount,
            disabled: base.disabled,
            hideEmail: base.hideEmail,
            revisionDate: base.revisionDate,
            expirationDate: base.expirationDate,
            deletionDate: base.deletionDate,
            shareURL: publicationState.allowsSharing ? base.shareURL : nil,
            publicationState: publicationState,
            pendingIssue: pendingIssue,
            localCommitReceipt: nil
        )
    }

    private func resolveExistingSend(
        accountID: String,
        sendID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        if let cached = try? await database.cachedSend(id: sendID, accountID: accountID) {
            return cached
        }

        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let client = try await apiClient(for: accountID)
        let generation = try await database.sendCacheGeneration(accountID: accountID)
        let remote: [SendResponse]
        do {
            remote = try await client.sends(accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }
        let found: SendResponse?
        do {
            found = try await mutationCoordinator(for: accountID).run { [database] in
                try await database.withSyncPermit(permit) { db in
                    _ = try db.reconcileRemoteSendsPreservingPending(
                        remoteSends: remote,
                        accountID: accountID,
                        ifUnchangedSince: generation
                    )
                    return try db.cachedSend(id: sendID, accountID: accountID)
                }
            }
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let found else {
            throw VaultCoreError.invalidInput("Send \(sendID) was not found.")
        }
        return found
    }
}
