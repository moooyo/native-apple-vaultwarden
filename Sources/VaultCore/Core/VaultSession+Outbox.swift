import CryptoKit
import Foundation
import VaultAutoFillEngine
import VaultPrimitives
import VaultStorage

extension VaultSession {
    private static let outboxHKDFInfo = "OpenVault.Outbox.v1"

    // MARK: - Pending Outbox Inspection

    public func pendingOutboxCount() async -> Int {
        guard let accountID = await currentActiveAccountID() else { return 0 }
        return (try? await fileStore.pendingOutboxMutations(accountID: accountID, entityType: .cipher).count) ?? 0
    }

    // MARK: - Offline Optimistic Enqueue

    func enqueueOfflineCipherCreate(
        request: CipherRequest,
        accountID: String,
        expectedGeneration: UInt64
    ) async throws -> CipherSummary {
        try requireGeneration(expectedGeneration, accountID: accountID)
        let tempID = "offline-\(UUID().uuidString.lowercased())"
        let now = Date()
        let optimistic = Self.makeOptimisticCipherResponse(
            id: tempID,
            request: request,
            revision: RevisionTimestamp(date: now),
            creationDate: now
        )
        let sealed = try await sealOutboxRequest(request, accountID: accountID)
        let mutation = OutboxMutation(
            accountID: accountID,
            entityType: .cipher,
            entityID: tempID,
            operation: .create,
            openedRevision: nil,
            encPayload: sealed,
            createdAt: now
        )
        try requireGeneration(expectedGeneration, accountID: accountID)
        try await fileStore.applyOptimisticCipherMutation(
            accountID: accountID,
            upsertedCipher: optimistic,
            mutation: mutation
        )
        try requireGeneration(expectedGeneration, accountID: accountID)
        let summary = try await applyIncrementalCipher(
            optimistic,
            accountID: accountID,
            expectedGeneration: expectedGeneration
        )
        emit(.vaultChanged(accountID: accountID))
        if !suppressDerivedProjectionRefresh {
            await refreshDerivedProjections(accountID: accountID, expectedGeneration: expectedGeneration)
        }
        return summary
    }

    func enqueueOfflineCipherUpdate(
        id: String,
        request: CipherRequest,
        existing: CipherResponse,
        accountID: String,
        expectedGeneration: UInt64
    ) async throws -> CipherSummary {
        try requireGeneration(expectedGeneration, accountID: accountID)
        let optimistic = Self.makeOptimisticCipherResponse(
            id: id,
            request: request,
            revision: existing.revision,
            creationDate: existing.creationDate,
            deletedDate: existing.deletedDate,
            archivedDate: existing.archivedDate,
            attachments: existing.attachments
        )
        let sealed = try await sealOutboxRequest(request, accountID: accountID)
        let mutation = OutboxMutation(
            accountID: accountID,
            entityType: .cipher,
            entityID: id,
            operation: .update,
            openedRevision: (request.lastKnownRevision ?? existing.revision).rawValue,
            encPayload: sealed,
            createdAt: Date()
        )
        try requireGeneration(expectedGeneration, accountID: accountID)
        try await fileStore.applyOptimisticCipherMutation(
            accountID: accountID,
            upsertedCipher: optimistic,
            mutation: mutation
        )
        try requireGeneration(expectedGeneration, accountID: accountID)
        let summary = try await applyIncrementalCipher(
            optimistic,
            accountID: accountID,
            expectedGeneration: expectedGeneration
        )
        emit(.vaultChanged(accountID: accountID))
        if !suppressDerivedProjectionRefresh {
            await refreshDerivedProjections(accountID: accountID, expectedGeneration: expectedGeneration)
        }
        return summary
    }

    // MARK: - Outbox Draining & Conflict-Copy Recovery

    /// Drains queued offline mutations FIFO for the active unlocked account.
    ///
    /// On optimistic-concurrency conflicts (HTTP 400 outdated / 409), pulls the authoritative
    /// remote cipher and preserves the offline edit as a separate `"<Name> (Conflict Copy)"` item
    /// so neither device's changes are silently overwritten or lost.
    @discardableResult
    public func drainOutbox() async throws -> Int {
        try await drainOutboxWithMappings().drained
    }

    /// Drains queued offline cipher mutations FIFO, returning both the count drained and any
    /// temporary `offline-<uuid>` -> authoritative server cipher ID mappings for downstream handoffs.
    func drainOutboxWithMappings() async throws -> (drained: Int, remappedIDs: [String: String]) {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let pending = try await fileStore.pendingOutboxMutations(accountID: account.id, entityType: .cipher)
        guard !pending.isEmpty else { return (0, [:]) }

        let client = try await apiClient(for: account)
        var drained = 0
        var remappedIDs: [String: String] = [:]
        var latestRevisions: [String: RevisionTimestamp] = [:]
        suppressDerivedProjectionRefresh = true
        defer { suppressDerivedProjectionRefresh = false }

        outboxLoop: for mutation in pending {
            try requireGeneration(expectedGen, accountID: account.id)
            guard mutation.entityType == .cipher else { continue }

            var request: CipherRequest
            do {
                request = try await openOutboxRequest(CipherRequest.self, sealed: mutation.encPayload, accountID: account.id)
            } catch {
                try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: error.localizedDescription)
                continue
            }

            switch mutation.operation {
            case .create:
                do {
                    let created = try await client.createCipher(request, accountID: account.id, generation: expectedGen)
                    try requireGeneration(expectedGen, accountID: account.id)
                    try await fileStore.completeOutboxMutation(
                        mutationID: mutation.mutationID,
                        committedCipher: created,
                        replacedTemporaryCipherID: mutation.entityID,
                        accountID: account.id
                    )
                    try requireGeneration(expectedGen, accountID: account.id)
                    remappedIDs[mutation.entityID] = created.id
                    latestRevisions[created.id] = created.revision
                    removeIncrementalCipher(id: mutation.entityID)
                    _ = try await applyIncrementalCipher(created, accountID: account.id, expectedGeneration: expectedGen)
                    drained += 1
                } catch let netError as NetworkingError where netError == .offline || netError == .cancelled {
                    try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: netError.localizedDescription)
                    break outboxLoop
                } catch {
                    try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: error.localizedDescription)
                    break outboxLoop
                }

            case .update:
                let resolvedEntityID = remappedIDs[mutation.entityID] ?? mutation.entityID
                // Chain sequential offline updates to the server revision returned by the preceding
                // drained mutation for this same cipher so self-updates never cause false conflict copies.
                if let chainedRev = latestRevisions[resolvedEntityID] {
                    request.lastKnownRevision = chainedRev
                }
                do {
                    let updated = try await client.updateCipher(
                        id: resolvedEntityID,
                        request: request,
                        accountID: account.id,
                        generation: expectedGen
                    )
                    try requireGeneration(expectedGen, accountID: account.id)
                    try await fileStore.completeOutboxMutation(
                        mutationID: mutation.mutationID,
                        committedCipher: updated,
                        accountID: account.id
                    )
                    try requireGeneration(expectedGen, accountID: account.id)
                    latestRevisions[resolvedEntityID] = updated.revision
                    _ = try await applyIncrementalCipher(updated, accountID: account.id, expectedGeneration: expectedGen)
                    drained += 1
                } catch {
                    let mapped = VaultCoreError.map(error)
                    if case .conflict = mapped {
                        // Preserve both remote truth and user's offline changes as a conflict copy.
                        let resolvedMutation = OutboxMutation(
                            mutationID: mutation.mutationID,
                            accountID: mutation.accountID,
                            entityType: mutation.entityType,
                            entityID: resolvedEntityID,
                            operation: mutation.operation,
                            openedRevision: mutation.openedRevision,
                            encPayload: mutation.encPayload,
                            createdAt: mutation.createdAt,
                            attempts: mutation.attempts,
                            lastError: mutation.lastError
                        )
                        let preserved = try await resolveUpdateConflictWithCopy(
                            mutation: resolvedMutation,
                            offlineRequest: request,
                            accountID: account.id,
                            expectedGeneration: expectedGen,
                            client: client
                        )
                        if preserved {
                            drained += 1
                            continue
                        }
                    }
                    try? await fileStore.recordOutboxAttempt(mutationID: mutation.mutationID, error: mapped.localizedDescription)
                    if case .offline = mapped { break outboxLoop }
                    if case .cancelled = mapped { break outboxLoop }
                }

            case .softDelete, .permanentDelete, .restore:
                continue
            }
        }

        if drained > 0 {
            try requireGeneration(expectedGen, accountID: account.id)
            emit(.vaultChanged(accountID: account.id))
            await refreshDerivedProjections(accountID: account.id, expectedGeneration: expectedGen)
        }
        return (drained, remappedIDs)
    }

    private func resolveUpdateConflictWithCopy(
        mutation: OutboxMutation,
        offlineRequest: CipherRequest,
        accountID: String,
        expectedGeneration: UInt64,
        client: BitwardenAPIClient
    ) async throws -> Bool {
        // 1. Refresh authoritative remote cipher so remote edits remain intact.
        if let remote = try? await client.fetchCipher(
            id: mutation.entityID,
            accountID: accountID,
            generation: expectedGeneration
        ) {
            try requireGeneration(expectedGeneration, accountID: accountID)
            try await fileStore.upsertCipher(remote, accountID: accountID)
            _ = try? await applyIncrementalCipher(remote, accountID: accountID, expectedGeneration: expectedGeneration)
        }

        // 2. Rename the offline request to "<Name> (Conflict Copy)" and POST as a new cipher.
        let itemKey: SymmetricCryptoKey?
        if let wrappedKey = offlineRequest.key {
            itemKey = try? await keyring.unwrapCipherKey(wrappedKey, accountID: accountID)
        } else {
            itemKey = nil
        }
        defer { itemKey?.erase() }

        let baseName = (try? await keyring.decryptString(offlineRequest.name, accountID: accountID, cipherKey: itemKey))
            ?? "Item"
        let conflictName = "\(baseName) (Conflict Copy)"
        let encConflictName = try await keyring.encryptString(conflictName, accountID: accountID, cipherKey: itemKey)

        var copyRequest = offlineRequest
        copyRequest.name = encConflictName
        copyRequest.lastKnownRevision = nil

        let conflictCipher = try await client.createCipher(
            copyRequest,
            accountID: accountID,
            generation: expectedGeneration
        )
        try requireGeneration(expectedGeneration, accountID: accountID)
        try await fileStore.completeOutboxMutation(
            mutationID: mutation.mutationID,
            committedCipher: conflictCipher,
            accountID: accountID
        )
        try requireGeneration(expectedGeneration, accountID: accountID)
        _ = try await applyIncrementalCipher(conflictCipher, accountID: accountID, expectedGeneration: expectedGeneration)
        return true
    }

    // MARK: - Real-Time SignalR Push Dispatch

    func handlePushEvent(
        _ event: VaultPushEvent,
        accountID: String,
        expectedGeneration: UInt64
    ) async {
        guard generation == expectedGeneration, unlockedAccountID == accountID else { return }

        switch event {
        case .logOut:
            await lockAll()

        case .syncCipherUpdate(let cipherID?), .syncCipherCreate(let cipherID?):
            guard let account = try? await fileStore.account(id: accountID),
                  let client = try? await apiClient(for: account),
                  let fetched = try? await client.fetchCipher(id: cipherID, accountID: accountID, generation: expectedGeneration) else {
                _ = try? await sync(forceFullSync: false)
                return
            }
            if let orgID = fetched.organizationId, !orgID.isEmpty { return }
            _ = try? await commitMutatedCipher(fetched, accountID: accountID, expectedGeneration: expectedGeneration)

        case .syncCipherDelete(let cipherID?):
            guard generation == expectedGeneration, unlockedAccountID == accountID else { return }
            try? await fileStore.deleteCipher(id: cipherID, accountID: accountID)
            guard generation == expectedGeneration, unlockedAccountID == accountID else { return }
            removeIncrementalCipher(id: cipherID)
            emit(.vaultChanged(accountID: accountID))
            await refreshDerivedProjections(accountID: accountID, expectedGeneration: expectedGeneration)

        case .syncCipherUpdate(nil), .syncCipherCreate(nil), .syncCipherDelete(nil),
             .syncFolderUpdate, .syncFolderDelete, .syncVault, .syncCiphers:
            _ = try? await sync(forceFullSync: true)

        case .syncSend:
            cachedSends.removeAll(keepingCapacity: false)
            emit(.vaultChanged(accountID: accountID))
        }
    }

    // MARK: - Outbox AES-256-GCM Sealing

    private func sealOutboxRequest<T: Encodable>(_ value: T, accountID: String) async throws -> Data {
        let keyBuf = try await keyring.derivePurposeKey(accountID: accountID, info: Self.outboxHKDFInfo)
        defer { keyBuf.erase() }
        let plaintext = try BitwardenJSON.encoder().encode(value)
        let symKey = try keyBuf.withLiveBytes { SymmetricKey(data: $0) }
        let aad = Data("OpenVault.Outbox.v1:\(accountID)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: symKey, authenticating: aad)
        guard let combined = sealed.combined else {
            throw VaultCoreError.crypto("Unable to seal offline mutation payload.")
        }
        return combined
    }

    private func openOutboxRequest<T: Decodable>(_ type: T.Type, sealed: Data, accountID: String) async throws -> T {
        let keyBuf = try await keyring.derivePurposeKey(accountID: accountID, info: Self.outboxHKDFInfo)
        defer { keyBuf.erase() }
        let symKey = try keyBuf.withLiveBytes { SymmetricKey(data: $0) }
        let aad = Data("OpenVault.Outbox.v1:\(accountID)".utf8)
        let box = try AES.GCM.SealedBox(combined: sealed)
        let plaintext = try AES.GCM.open(box, using: symKey, authenticating: aad)
        return try BitwardenJSON.decoder().decode(type, from: plaintext)
    }

    private static func makeOptimisticCipherResponse(
        id: String,
        request: CipherRequest,
        revision: RevisionTimestamp,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        attachments: [AttachmentModel]? = nil
    ) -> CipherResponse {
        CipherResponse(
            id: id,
            organizationId: nil,
            folderId: request.folderId,
            type: request.type,
            name: request.name,
            notes: request.notes,
            favorite: request.favorite,
            reprompt: request.reprompt,
            edit: true,
            viewPassword: true,
            login: request.login,
            card: request.card,
            identity: request.identity,
            secureNote: request.secureNote,
            sshKey: request.sshKey,
            fields: request.fields,
            attachments: attachments,
            collectionIds: nil,
            passwordHistory: request.passwordHistory,
            key: request.key,
            revisionDate: revision.date,
            creationDate: creationDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate
        )
    }
}
