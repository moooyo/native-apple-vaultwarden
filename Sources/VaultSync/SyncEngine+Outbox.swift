import Foundation
import VaultNetwork
import VaultProtocol
import VaultStorage

extension SyncEngine {
    // MARK: - Lock-Free Outbox Flush

    /// Flushes all unblocked (`issue == nil`) outbox operations for `accountID` in FIFO order.
    ///
    /// Network calls execute strictly outside `VaultMutationCoordinator`; local state transitions
    /// (such as claim-before-POST and atomic finalization) use brief CAS commits.
    @discardableResult
    public func flushOutbox(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Int {
        try validateLease(lease, for: accountID)
        let coordinator = syncCoordinator(for: accountID)
        return try await coordinator.run {
            try await self.flushOutboxInternal(
                accountID: accountID,
                lease: lease,
                publishIdentities: true
            )
        }
    }

    func flushOutboxInternal(
        accountID: String,
        lease: AccountSessionLease,
        publishIdentities: Bool
    ) async throws -> Int {
        let rows = try await database.outbox(accountID: accountID)
        guard !rows.isEmpty else { return 0 }

        // Topological ordering: flush `.folder` `.create` operations strictly before `.cipher`
        // operations so a coalesced `cipher.create` referencing a later-created offline folder
        // never reaches the server with an unmapped local folder UUID.
        let orderedRows = rows.sorted { lhs, rhs in
            let lhsPriority = (lhs.entityType == .folder && lhs.opType == .create) ? 0 : 1
            let rhsPriority = (rhs.entityType == .folder && rhs.opType == .create) ? 0 : 1
            if lhsPriority != rhsPriority {
                return lhsPriority < rhsPriority
            }
            return lhs.id < rhs.id
        }

        var flushedCount = 0
        var changedCipherIDs = Set<String>()
        // Track both previously blocked and newly failed offline folder creates so dependent
        // cipher creates/updates referencing those unmapped local folder UUIDs are skipped
        // instead of failing server validation with spurious `.validationRejected`.
        var failedFolderCreateIDs = Set<String>(
            orderedRows
                .filter { $0.entityType == .folder && $0.opType == .create && $0.issue != nil }
                .map(\.entityID)
        )

        for row in orderedRows {
            try Task.checkCancellation()
            guard row.issue == nil else { continue }

            switch (row.entityType, row.opType) {
            case (.cipher, .create):
                if let affectedIDs = try await flushCipherCreate(
                    row: row,
                    accountID: accountID,
                    lease: lease,
                    failedFolderCreateIDs: failedFolderCreateIDs
                ) {
                    flushedCount += 1
                    changedCipherIDs.formUnion(affectedIDs)
                }

            case (.cipher, .update):
                if let affectedID = try await flushCipherUpdate(
                    row: row,
                    accountID: accountID,
                    lease: lease,
                    failedFolderCreateIDs: failedFolderCreateIDs
                ) {
                    flushedCount += 1
                    changedCipherIDs.insert(affectedID)
                }

            case (.cipher, .delete):
                if let affectedIDs = try await flushCipherDelete(
                    row: row,
                    accountID: accountID,
                    lease: lease
                ) {
                    flushedCount += 1
                    changedCipherIDs.formUnion(affectedIDs)
                }

            case (.folder, .create):
                do {
                    if try await flushFolderCreate(row: row, accountID: accountID, lease: lease) {
                        flushedCount += 1
                    } else {
                        failedFolderCreateIDs.insert(row.entityID)
                    }
                } catch {
                    failedFolderCreateIDs.insert(row.entityID)
                    throw error
                }

            case (.folder, .update):
                if try await flushFolderUpdate(row: row, accountID: accountID, lease: lease) {
                    flushedCount += 1
                }

            case (.folder, .delete):
                if try await flushFolderDelete(row: row, accountID: accountID, lease: lease) {
                    flushedCount += 1
                }
            }
        }

        if publishIdentities, !changedCipherIDs.isEmpty {
            await publishIncrementalDiff(
                accountID: accountID,
                changedCipherIDs: Array(changedCipherIDs)
            )
        }

        return flushedCount
    }

    private func flushCipherCreate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease,
        failedFolderCreateIDs: Set<String>
    ) async throws -> [String]? {
        let authoritativeFolderID: String?
        do {
            authoritativeFolderID = try await database.outboxFolderID(
                id: row.id,
                accountID: accountID
            )
        } catch VaultStorageError.notFound {
            return nil
        }

        if let folderID = authoritativeFolderID, failedFolderCreateIDs.contains(folderID) {
            return nil
        }

        let decodedPayload: OutboxCipherPayload
        do {
            decodedPayload = try OutboxCipherPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(
                    expected: row,
                    expectedFolderID: authoritativeFolderID,
                    issue: .validationRejected
                )
            }
            return nil
        }

        var effectivePayload = decodedPayload
        effectivePayload.folderId = authoritativeFolderID

        let request = effectivePayload.toCipherRequest(
            lastKnownRevisionDate: nil,
            encryptedFor: accountID
        )
        let collectionIDs = effectivePayload.payload.collectionIds ?? []

        // Claim-before-POST: mark `.unconfirmedCreate` atomically before any network I/O.
        let claimed = try await mutationCoordinator.run { [database] in
            try await database.setOutboxIssue(
                expected: row,
                expectedFolderID: authoritativeFolderID,
                issue: .unconfirmedCreate
            )
        }
        guard claimed else {
            return nil
        }

        let claimedRow = OutboxRow(
            id: row.id,
            accountID: row.accountID,
            opType: row.opType,
            entityType: row.entityType,
            entityID: row.entityID,
            payloadJSON: row.payloadJSON,
            lastKnownRevisionDate: row.lastKnownRevisionDate,
            basePayloadJSON: row.basePayloadJSON,
            issue: .unconfirmedCreate,
            createdAt: row.createdAt
        )

        // Perform network POST outside VaultMutationCoordinator.
        let response: CipherResponse
        do {
            if !collectionIDs.isEmpty {
                let body = CipherCreateWithCollectionsRequest(
                    cipher: request,
                    collectionIds: collectionIDs
                )
                response = try await api.createCipherWithCollections(
                    body,
                    accountID: accountID,
                    lease: lease
                )
            } else {
                response = try await api.createCipher(
                    request,
                    accountID: accountID,
                    lease: lease
                )
            }
        } catch let error as NetworkingError {
            if Self.isPreConnectError(error) {
                // Request never reached the server: safely revert `.unconfirmedCreate` -> `nil`.
                _ = try? await mutationCoordinator.run { [database] in
                    try await database.setOutboxIssue(
                        expected: claimedRow,
                        expectedFolderID: authoritativeFolderID,
                        issue: nil
                    )
                }
                throw error
            }
            if case .httpStatus(let code, _, _) = error,
               code == 400 || code == 403 || code == 404 || code == 422 {
                // Server explicitly rejected creation; no remote cipher was created.
                _ = try? await mutationCoordinator.run { [database] in
                    try await database.setOutboxIssue(
                        expected: claimedRow,
                        expectedFolderID: authoritativeFolderID,
                        issue: .validationRejected
                    )
                }
                return nil
            }
            // `.cipherCreateUnconfirmed`, 5xx, transport drop, or decoding error:
            // leave `.unconfirmedCreate` parked for reconciliation on the next clean sync.
            throw error
        }

        let serverPayload = CipherPayload(from: response)
        let serverRow = try Self.makeCipherRow(
            from: response,
            payload: serverPayload,
            accountID: accountID
        )
        let blindIndexes = await computeBlindIndexesIfUnlocked(
            accountID: accountID,
            payload: serverPayload,
            encCipherKey: response.key,
            organizationID: response.organizationId
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        if serverRow.id != row.entityID {
            return [row.entityID, serverRow.id]
        }
        return [serverRow.id]
    }

    private func flushCipherUpdate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease,
        failedFolderCreateIDs: Set<String>
    ) async throws -> String? {
        let authoritativeFolderID: String?
        do {
            authoritativeFolderID = try await database.outboxFolderID(
                id: row.id,
                accountID: accountID
            )
        } catch VaultStorageError.notFound {
            return nil
        }

        if let folderID = authoritativeFolderID, failedFolderCreateIDs.contains(folderID) {
            return nil
        }

        let decodedPayload: OutboxCipherPayload
        do {
            decodedPayload = try OutboxCipherPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(
                    expected: row,
                    expectedFolderID: authoritativeFolderID,
                    issue: .validationRejected
                )
            }
            return nil
        }

        var effectivePayload = decodedPayload
        effectivePayload.folderId = authoritativeFolderID

        let lastKnownRevisionDate = row.lastKnownRevisionDate.flatMap(BitwardenJSON.parseISO8601Date)
        let request = effectivePayload.toCipherRequest(
            lastKnownRevisionDate: lastKnownRevisionDate,
            encryptedFor: accountID
        )
        let resolvedID = try await database.resolveCipherID(row.entityID, accountID: accountID)

        let response: CipherResponse
        do {
            response = try await api.updateCipher(
                id: resolvedID,
                request: request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                switch code {
                case 404, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: .updateConflict
                        )
                    }
                    return nil
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: issue
                        )
                    }
                    return nil
                case 403, 422:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(
                            expected: row,
                            expectedFolderID: authoritativeFolderID,
                            issue: .validationRejected
                        )
                    }
                    return nil
                default:
                    throw error
                }
            }
            throw error
        }

        let serverPayload = CipherPayload(from: response)
        let serverRow = try Self.makeCipherRow(
            from: response,
            payload: serverPayload,
            accountID: accountID
        )
        let blindIndexes = await computeBlindIndexesIfUnlocked(
            accountID: accountID,
            payload: serverPayload,
            encCipherKey: response.key,
            organizationID: response.organizationId
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeOutboxWrite(
                id: row.id,
                accountID: accountID,
                localEntityID: row.entityID,
                serverCipher: serverRow,
                blindIndexes: blindIndexes,
                expectedPayloadJSON: row.payloadJSON
            )
        }

        return serverRow.id
    }

    private func flushCipherDelete(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [String]? {
        let resolvedID = try await database.resolveCipherID(row.entityID, accountID: accountID)

        do {
            try await api.deleteCipher(id: resolvedID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404:
                    // Idempotent delete: server item already gone.
                    break
                case 403, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .deleteConflict)
                    }
                    return nil
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await mutationCoordinator.run { [database] in
            try await database.inTransaction { db in
                do {
                    try db.deleteCipher(id: resolvedID, accountID: accountID)
                } catch VaultStorageError.notFound {
                    // Already removed locally.
                }
                if resolvedID != row.entityID {
                    do {
                        try db.deleteCipher(id: row.entityID, accountID: accountID)
                    } catch VaultStorageError.notFound {}
                }
                do {
                    try db.clearOutbox(id: row.id, accountID: accountID)
                } catch VaultStorageError.notFound {}
            }
        }

        if resolvedID != row.entityID {
            return [row.entityID, resolvedID]
        }
        return [resolvedID]
    }

    private func flushFolderCreate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return false
        }

        let response: FolderResponse
        do {
            response = try await api.createFolder(
                payload.toFolderRequest(),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error,
               code == 400 || code == 403 || code == 422 {
                _ = try await mutationCoordinator.run { [database] in
                    try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                }
                return false
            }
            throw error
        }

        let folderRow = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return true
    }

    private func flushFolderUpdate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        let payload: OutboxFolderPayload
        do {
            payload = try OutboxFolderPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return false
        }

        let response: FolderResponse
        do {
            response = try await api.updateFolder(
                id: row.entityID,
                request: payload.toFolderRequest(),
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, let message, _) = error {
                switch code {
                case 404, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                    return false
                case 400:
                    let issue = Self.classifyUpdateHTTP400(message: message)
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: issue)
                    }
                    return false
                case 403, 422:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return false
                default:
                    throw error
                }
            }
            throw error
        }

        let folderRow = FolderRow(
            id: response.id,
            accountID: accountID,
            encName: response.name.stringValue,
            revisionDate: BitwardenJSON.formatISO8601Date(response.revisionDate)
        )

        try await mutationCoordinator.run { [database] in
            try await database.finalizeFolderOutboxWrite(
                expected: row,
                serverFolder: folderRow
            )
        }
        return true
    }

    private func flushFolderDelete(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        do {
            try await api.deleteFolder(id: row.entityID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404:
                    break
                case 403, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .deleteConflict)
                    }
                    return false
                default:
                    throw error
                }
            } else {
                throw error
            }
        }

        try await mutationCoordinator.run { [database] in
            try await database.inTransaction { db in
                do {
                    try db.deleteFolder(id: row.entityID, accountID: accountID)
                } catch VaultStorageError.notFound {}
                do {
                    try db.clearOutbox(id: row.id, accountID: accountID)
                } catch VaultStorageError.notFound {}
            }
        }
        return true
    }
}
