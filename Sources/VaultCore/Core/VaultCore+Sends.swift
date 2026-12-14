import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    public func listSends(accountID: String) async throws -> [PlaintextSend] {
        let lease = try await activeLease(for: accountID)
        let permit = SyncWritePermit.host(lease, try await database.syncRoute(accountID: accountID))
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))

        let responses: [SendResponse]
        let outboxBySendID: [String: [OutboxRow]]

        if let client = try? await apiClient(for: accountID) {
            do {
                let cacheGeneration = try await database.sendCacheGeneration(accountID: accountID)
                let remote = try await client.sends(accountID: accountID, lease: lease)
                let reconciled = try await mutationCoordinator(for: accountID).run { [database] in
                    try await database.withSyncPermit(permit) { db in
                        return try db.reconcileRemoteSendsPreservingPending(
                            remoteSends: remote, accountID: accountID, ifUnchangedSince: cacheGeneration
                        )
                    }
                }
                if reconciled.reconciledCount > 0 {
                    emit(.vaultChanged(accountID: accountID))
                }
                responses = reconciled.sends
                outboxBySendID = reconciled.outboxBySendID
            } catch let error as NetworkingError {
                if Self.shouldQueueOffline(error),
                   let snapshot = try await loadOfflineSendSnapshot(accountID: accountID) {
                    responses = snapshot.sends
                    outboxBySendID = snapshot.outboxBySendID
                } else {
                    throw VaultCoreError.mapNetworkingError(error)
                }
            } catch {
                throw VaultCoreError.map(error)
            }
        } else if let snapshot = try await loadOfflineSendSnapshot(accountID: accountID) {
            responses = snapshot.sends
            outboxBySendID = snapshot.outboxBySendID
        } else {
            throw VaultCoreError.notAuthenticated
        }

        var decrypted: [PlaintextSend] = []
        decrypted.reserveCapacity(responses.count)
        for response in responses {
            let pendingRows = outboxBySendID[response.id] ?? []
            if let plaintext = try? await decryptSendWithState(
                accountID: accountID,
                send: response,
                outboxRows: pendingRows,
                vaultBaseURL: vaultBaseURL,
                receipt: nil
            ) {
                decrypted.append(plaintext)
            }
        }
        decrypted.sort { $0.revisionDate > $1.revisionDate }
        try await database.requireSyncPermit(permit)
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

            let localID = UUID().uuidString.lowercased()
            // Never fabricate a provisional `accessId`: drafts have no usable share link until confirmed.
            let optimistic = SendResponse(
                id: localID,
                accessId: "",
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
            let payloadJSON = try OutboxSendPayload(request: encrypted.request).encodedJSON()
            let command = OutboxDraft(accountID: accountID, opType: .create, entityType: .send,
                                      entityID: localID, payloadJSON: payloadJSON)
            return try await saveTextSend(command, optimistic: optimistic, expected: nil, lease: lease,
                                          vaultBaseURL: vaultBaseURL)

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

            guard let send = try await stageAndDeliverFile(.fileSend(fileRequest), encryptedURL: encryptedTempURL,
                                                           byteCount: encryptedByteCount, lease: lease) else {
                throw VaultCoreError.storage("Missing file Send confirmation.")
            }
            let localID = try await database.localSendID(send.id, accountID: accountID)
            let localized = try await database.cachedSend(id: localID, accountID: accountID) ?? send
            return try await decryptSendWithState(accountID: accountID, send: localized, outboxRows: [],
                                                  vaultBaseURL: vaultBaseURL, receipt: nil)
        }
    }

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

        let existingOutbox = try await database.outboxRowsForEntity(accountID: accountID, entityType: .send, entityID: sendID)
        if existingOutbox.contains(where: { $0.opType == .delete }) {
            throw VaultCoreError.invalidInput("Cannot edit a Send while revocation is pending.")
        }
        if existingOutbox.contains(where: {
            $0.issue != nil && !($0.opType == .create && $0.issue == .unconfirmedCreate)
        }) {
            throw VaultCoreError.conflict("Resolve the pending Send issue before editing.")
        }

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

        let hasPendingCreate = existingOutbox.contains { $0.opType == .create }
        let confirmedRevisionDate: String? = (!hasPendingCreate && !existing.accessId.isEmpty)
            ? BitwardenJSON.formatISO8601Date(existing.revisionDate)
            : nil
        let makeOptimisticSend: () -> SendResponse = {
            SendResponse(
                id: existing.id,
                accessId: hasPendingCreate ? "" : existing.accessId,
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
                revisionDate: existing.revisionDate,
                expirationDate: encrypted.request.expirationDate,
                deletionDate: encrypted.request.deletionDate
            )
        }
        let payloadJSON = try OutboxSendPayload(request: encrypted.request).encodedJSON()
        let updateOutboxDraft = OutboxDraft(
            accountID: accountID,
            opType: .update,
            entityType: .send,
            entityID: sendID,
            payloadJSON: payloadJSON,
            lastKnownRevisionDate: confirmedRevisionDate
        )

        return try await saveTextSend(updateOutboxDraft, optimistic: makeOptimisticSend(), expected: existing,
                                      lease: lease, vaultBaseURL: vaultBaseURL)
    }

    public func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)

        let existingOutbox = try await database.outboxRowsForEntity(accountID: accountID, entityType: .send, entityID: sendID)
        if existingOutbox.contains(where: { $0.opType == .delete }) {
            throw VaultCoreError.invalidInput("Cannot modify a Send while revocation is pending.")
        }
        if existingOutbox.contains(where: {
            $0.issue != nil && !($0.opType == .create && $0.issue == .unconfirmedCreate)
        }) {
            throw VaultCoreError.conflict("Resolve the pending Send issue before modifying.")
        }

        let hasPendingCreate = existingOutbox.contains { $0.opType == .create }
        let existing = try await resolveExistingSend(accountID: accountID, sendID: sendID, lease: lease)
        if existing.type == .file, try await database.isUnverifiedFileSend(accountID: accountID, key: existing.key) {
            throw VaultCoreError.conflict("Check this file upload in Sync Status before editing the Send.")
        }
        let confirmedRevisionDate: String? = (!hasPendingCreate && !existing.accessId.isEmpty)
            ? BitwardenJSON.formatISO8601Date(existing.revisionDate)
            : nil
        let removePasswordDraft = OutboxDraft(
            accountID: accountID,
            opType: .removePassword,
            entityType: .send,
            entityID: sendID,
            payloadJSON: "{}",
            lastKnownRevisionDate: confirmedRevisionDate
        )

        let makeOptimisticWithoutPassword: (SendResponse) -> SendResponse = { existing in
            SendResponse(
                id: existing.id,
                accessId: hasPendingCreate ? "" : existing.accessId,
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
                revisionDate: existing.revisionDate,
                expirationDate: existing.expirationDate,
                deletionDate: existing.deletionDate
            )
        }
        return try await saveTextSend(removePasswordDraft, optimistic: makeOptimisticWithoutPassword(existing),
                                      expected: existing, lease: lease, vaultBaseURL: vaultBaseURL)
    }

    private func saveTextSend(_ command: OutboxDraft, optimistic: SendResponse, expected: SendResponse?,
                              lease: AccountSessionLease, vaultBaseURL: URL?) async throws -> PlaintextSend {
        let id = lease.accountID
        let local: (SendResponse, [OutboxRow], SendLocalCommitReceipt) = try await mutationCoordinator(for: id).run { [database] in
            try await database.inTransaction { db in
                guard try db.accepts(lease) else { throw VaultCoreError.notAuthenticated }
                let acceptanceReceipt: SendLocalCommitReceipt
                if let expected {
                    let pending = try db.outboxRowsForEntity(accountID: id, entityType: .send, entityID: command.entityID)
                    if pending.contains(where: { $0.opType == .delete }) {
                        throw VaultCoreError.invalidInput("Cannot modify a Send while revocation is pending.")
                    }
                    if pending.contains(where: {
                        $0.issue != nil && !($0.opType == .create && $0.issue == .unconfirmedCreate)
                    }) {
                        throw VaultCoreError.conflict("Resolve the pending Send issue before editing.")
                    }
                    guard try db.cachedSend(id: command.entityID, accountID: id) == expected else {
                        throw VaultCoreError.conflict("Send changed while editing.")
                    }
                    acceptanceReceipt = try db.enqueueSendMutation(accountID: id, draft: command, optimisticSend: optimistic)
                } else {
                    acceptanceReceipt = try db.stageSendCreate(accountID: id, draft: command, optimisticSend: optimistic).receipt
                }
                let committed = try db.committedSendState(id: command.entityID, accountID: id)
                return (committed.0, committed.1, acceptanceReceipt)
            }
        }
        emit(.vaultChanged(accountID: id))
        let finished = await startDelivery(lease: lease, kind: .send, entityID: command.entityID)
        // A pre-POST safety marker is not evidence that a live request has failed.
        // If the bounded wait ended or delivery skipped a multi-command batch, keep the
        // original acceptance receipt so callers observe the accepted successor row ID.
        let result: (SendResponse, [OutboxRow], SendLocalCommitReceipt)
        if finished,
           let latest = try? await database.committedSendState(id: command.entityID, accountID: id),
           latest.0 != local.0 || latest.1 != local.1 {
            result = latest
        } else {
            result = local
        }
        return try await decryptSendWithState(accountID: id, send: result.0, outboxRows: result.1,
                                              vaultBaseURL: vaultBaseURL, receipt: result.2)
    }

    public func deleteSend(accountID: String, sendID: String) async throws {
        let lease = try await activeLease(for: accountID)
        try await mutationCoordinator(for: accountID).run { [database] in
            try await database.inTransaction { db in
                guard try db.accepts(lease) else {
                    throw VaultCoreError.notAuthenticated
                }
                let pending = try db.outboxRowsForEntity(accountID: accountID, entityType: .send, entityID: sendID)
                if pending.contains(where: {
                    $0.issue != nil && !($0.opType == .create && $0.issue == .unconfirmedCreate)
                }) {
                    throw VaultCoreError.conflict("Resolve the pending Send issue before deleting.")
                }
                let confirmedRevisionDate: String?
                if !pending.contains(where: { $0.opType == .create }),
                   let cached = try db.cachedSend(id: sendID, accountID: accountID),
                   !cached.accessId.isEmpty {
                    confirmedRevisionDate = BitwardenJSON.formatISO8601Date(cached.revisionDate)
                } else {
                    confirmedRevisionDate = nil
                }
                let command = OutboxDraft(
                    accountID: accountID,
                    opType: .delete,
                    entityType: .send,
                    entityID: sendID,
                    payloadJSON: "{}",
                    lastKnownRevisionDate: confirmedRevisionDate
                )
                _ = try db.enqueueSendMutation(accountID: accountID, draft: command, optimisticSend: nil)
            }
        }
        await startDelivery(lease: lease, kind: .send, entityID: sendID)
        emit(.vaultChanged(accountID: accountID))
    }

    private func loadOfflineSendSnapshot(
        accountID: String
    ) async throws -> (sends: [SendResponse], outboxBySendID: [String: [OutboxRow]])? {
        if let complete = try? await database.sendStateSnapshot(accountID: accountID, requireComplete: true) {
            return (complete.sends, complete.outboxBySendID)
        }
        if let partial = try? await database.sendStateSnapshot(accountID: accountID, requireComplete: false),
           !partial.outboxBySendID.isEmpty {
            return (partial.sends, partial.outboxBySendID)
        }
        return nil
    }

    private func decryptSendWithState(
        accountID: String,
        send: SendResponse,
        outboxRows: [OutboxRow],
        vaultBaseURL: URL?,
        receipt: SendLocalCommitReceipt?
    ) async throws -> PlaintextSend {
        var derived = VaultDatabase.deriveSendPublicationState(send: send, outboxRows: outboxRows)
        if send.type == .file, try await database.isUnverifiedFileSend(accountID: accountID, key: send.key),
           !outboxRows.contains(where: { $0.opType == .delete }) {
            derived = (.publishUncertain, .unconfirmedCreate)
        }
        let effectiveBaseURL: URL? = (derived.state.allowsSharing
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
            shareURL: derived.state.allowsSharing ? base.shareURL : nil,
            publicationState: derived.state,
            pendingIssue: derived.issue,
            localCommitReceipt: receipt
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
                        accountID: accountID, ifUnchangedSince: generation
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
