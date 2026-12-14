import Foundation
import VaultPrimitives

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

        // Topological ordering:
        // 0: `.folder` `.create` (so cipher creates referencing offline folders have real server folder IDs)
        // 1: `.cipher` `.create` / `.send` `.create` (so trailing lifecycle/collection/send commands resolve real IDs)
        // 2: all remaining mutations/commands in FIFO `row.id` order.
        let orderedRows = rows.sorted { lhs, rhs in
            let lhsPriority = Self.outboxFlushPriority(lhs)
            let rhsPriority = Self.outboxFlushPriority(rhs)
            if lhsPriority != rhsPriority {
                return lhsPriority < rhsPriority
            }
            return lhs.id < rhs.id
        }

        var flushedCount = 0
        var changedCipherIDs = Set<String>()
        var remappedEntityIDs: [String: String] = [:]
        // Track both previously blocked and newly failed offline folder creates so dependent
        // cipher creates/updates referencing those unmapped local folder UUIDs are skipped
        // instead of failing server validation with spurious `.validationRejected`.
        var failedFolderCreateIDs = Set<String>(
            orderedRows
                .filter { $0.entityType == .folder && $0.opType == .create && $0.issue != nil }
                .map(\.entityID)
        )
        var failedEntityCreateIDs = Set<String>(
            orderedRows
                .filter { ($0.entityType == .cipher || $0.entityType == .send) && $0.opType == .create && $0.issue != nil }
                .map(\.entityID)
        )

        for rawRow in orderedRows {
            try Task.checkCancellation()
            guard rawRow.issue == nil else { continue }
            if rawRow.opType != .create && failedEntityCreateIDs.contains(rawRow.entityID) {
                continue
            }
            let row: OutboxRow
            if let mapped = remappedEntityIDs[rawRow.entityID], rawRow.opType != .create {
                row = OutboxRow(
                    id: rawRow.id,
                    accountID: rawRow.accountID,
                    opType: rawRow.opType,
                    entityType: rawRow.entityType,
                    entityID: mapped,
                    payloadJSON: rawRow.payloadJSON,
                    lastKnownRevisionDate: rawRow.lastKnownRevisionDate,
                    basePayloadJSON: rawRow.basePayloadJSON,
                    issue: rawRow.issue,
                    createdAt: rawRow.createdAt
                )
            } else {
                row = rawRow
            }

            switch (row.entityType, row.opType) {
            case (.cipher, .create):
                do {
                    if let affectedIDs = try await flushCipherCreate(
                        row: row,
                        accountID: accountID,
                        lease: lease,
                        failedFolderCreateIDs: failedFolderCreateIDs
                    ) {
                        flushedCount += 1
                        changedCipherIDs.formUnion(affectedIDs)
                        if let resolved = try? await database.resolveCipherID(row.entityID, accountID: accountID),
                           resolved != row.entityID {
                            remappedEntityIDs[row.entityID] = resolved
                            try? await database.remapOutboxEntityID(
                                accountID: accountID,
                                entityType: .cipher,
                                from: row.entityID,
                                to: resolved
                            )
                        }
                    } else {
                        failedEntityCreateIDs.insert(row.entityID)
                    }
                } catch {
                    failedEntityCreateIDs.insert(row.entityID)
                    throw error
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

            case (.cipher, .trash), (.cipher, .restore), (.cipher, .archive), (.cipher, .unarchive):
                if let affectedID = try await flushCipherLifecycleCommand(
                    row: row,
                    accountID: accountID,
                    lease: lease
                ) {
                    flushedCount += 1
                    changedCipherIDs.insert(affectedID)
                }

            case (.cipher, .updateCollections):
                if let affectedID = try await flushCipherUpdateCollections(
                    row: row,
                    accountID: accountID,
                    lease: lease
                ) {
                    flushedCount += 1
                    changedCipherIDs.insert(affectedID)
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

            case (.send, .create):
                do {
                    if let serverSendID = try await flushSendCreate(
                        row: row,
                        accountID: accountID,
                        lease: lease
                    ) {
                        flushedCount += 1
                        if serverSendID != row.entityID {
                            remappedEntityIDs[row.entityID] = serverSendID
                            try? await database.remapOutboxEntityID(
                                accountID: accountID,
                                entityType: .send,
                                from: row.entityID,
                                to: serverSendID
                            )
                        }
                    } else {
                        failedEntityCreateIDs.insert(row.entityID)
                    }
                } catch {
                    failedEntityCreateIDs.insert(row.entityID)
                    throw error
                }

            case (.send, .update), (.send, .removePassword), (.send, .delete):
                if try await flushSendCommand(
                    row: row,
                    accountID: accountID,
                    lease: lease
                ) {
                    flushedCount += 1
                }

            default:
                // Unsupported (entityType, opType) combination: park cleanly as validationRejected.
                _ = try await mutationCoordinator.run { [database] in
                    try await database.setOutboxIssue(expected: row, issue: .validationRejected)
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

    // MARK: - Unified Command Outbox Flush Handlers (Lifecycle, Collections & Sends)

    private static func outboxFlushPriority(_ row: OutboxRow) -> Int {
        if row.entityType == .folder && row.opType == .create {
            return 0
        }
        if (row.entityType == .cipher || row.entityType == .send) && row.opType == .create {
            return 1
        }
        return 2
    }

    private func flushCipherLifecycleCommand(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> String? {
        let targetID = (try? await database.resolveCipherID(row.entityID, accountID: accountID)) ?? row.entityID

        do {
            switch row.opType {
            case .trash:
                try await api.softDeleteCipher(id: targetID, accountID: accountID, lease: lease)
                let deletedISO = BitwardenJSON.formatISO8601Date(nowProvider())
                try await mutationCoordinator.run { [database] in
                    try await database.inTransaction { db in
                        if let current = try db.cipher(id: targetID, accountID: accountID) {
                            try db.setCipherVisibility(
                                id: targetID,
                                accountID: accountID,
                                deletedDate: current.deletedDate ?? deletedISO,
                                archivedDate: current.archivedDate
                            )
                        }
                        try? db.clearOutbox(id: row.id, accountID: accountID)
                    }
                }
                return targetID

            case .restore:
                let response = try await api.restoreCipher(id: targetID, accountID: accountID, lease: lease)
                let serverRow = try Self.makeCipherRow(
                    from: response,
                    payload: CipherPayload(from: response),
                    accountID: accountID
                )
                try await mutationCoordinator.run { [database] in
                    try await database.inTransaction { db in
                        try db.upsertCiphers([serverRow])
                        try? db.clearOutbox(id: row.id, accountID: accountID)
                    }
                }
                return serverRow.id

            case .archive:
                let response = try await api.archiveCipher(id: targetID, accountID: accountID, lease: lease)
                let serverRow = try Self.makeCipherRow(
                    from: response,
                    payload: CipherPayload(from: response),
                    accountID: accountID
                )
                try await mutationCoordinator.run { [database] in
                    try await database.inTransaction { db in
                        try db.upsertCiphers([serverRow])
                        try? db.clearOutbox(id: row.id, accountID: accountID)
                    }
                }
                return serverRow.id

            case .unarchive:
                let response = try await api.unarchiveCipher(id: targetID, accountID: accountID, lease: lease)
                let serverRow = try Self.makeCipherRow(
                    from: response,
                    payload: CipherPayload(from: response),
                    accountID: accountID
                )
                try await mutationCoordinator.run { [database] in
                    try await database.inTransaction { db in
                        try db.upsertCiphers([serverRow])
                        try? db.clearOutbox(id: row.id, accountID: accountID)
                    }
                }
                return serverRow.id

            default:
                return nil
            }
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404, 409:
                    let issue: OutboxIssue = row.opType == .trash ? .deleteConflict : .updateConflict
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: issue)
                    }
                    return nil
                case 400, 403, 422:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return nil
                default:
                    throw error
                }
            }
            throw error
        }
    }

    private func flushCipherUpdateCollections(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> String? {
        let payload: OutboxCollectionsPayload
        do {
            payload = try OutboxCollectionsPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return nil
        }

        let targetID = (try? await database.resolveCipherID(row.entityID, accountID: accountID)) ?? row.entityID
        do {
            try await api.updateCipherCollections(
                id: targetID,
                collectionIDs: payload.collectionIDs,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404, 409:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .updateConflict)
                    }
                    return nil
                case 400, 403, 422:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return nil
                default:
                    throw error
                }
            }
            throw error
        }

        try await mutationCoordinator.run { [database] in
            try await database.inTransaction { db in
                try? db.clearOutbox(id: row.id, accountID: accountID)
            }
        }
        return targetID
    }

    private func flushSendCreate(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> String? {
        let payload: OutboxSendPayload
        do {
            payload = try OutboxSendPayload.decode(from: row.payloadJSON)
        } catch {
            _ = try await mutationCoordinator.run { [database] in
                try await database.setOutboxIssue(expected: row, issue: .validationRejected)
            }
            return nil
        }

        let response: SendResponse
        do {
            response = try await api.createTextSend(
                payload.request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 400, 403, 422:
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return nil
                default:
                    throw error
                }
            }
            throw error
        }

        try await mutationCoordinator.run { [database] in
            try await database.inTransaction { db in
                if response.id != row.entityID {
                    try? db.evictSend(id: row.entityID, accountID: accountID)
                }
                _ = try? db.cacheSends([response], accountID: accountID, update: .mutation)
                try? db.clearOutbox(id: row.id, accountID: accountID)
            }
        }
        return response.id
    }

    private func flushSendCommand(
        row: OutboxRow,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> Bool {
        do {
            switch row.opType {
            case .update:
                let payload: OutboxSendPayload
                do {
                    payload = try OutboxSendPayload.decode(from: row.payloadJSON)
                } catch {
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: .validationRejected)
                    }
                    return false
                }
                let updated = try await api.updateSend(
                    id: row.entityID,
                    request: payload.request,
                    accountID: accountID,
                    lease: lease
                )
                try await mutationCoordinator.run { [database] in
                    try await database.inTransaction { db in
                        _ = try? db.cacheSends([updated], accountID: accountID, update: .mutation)
                        try? db.clearOutbox(id: row.id, accountID: accountID)
                    }
                }
                return true

            case .removePassword:
                let updated = try await api.removeSendPassword(
                    id: row.entityID,
                    accountID: accountID,
                    lease: lease
                )
                try await mutationCoordinator.run { [database] in
                    try await database.inTransaction { db in
                        _ = try? db.cacheSends([updated], accountID: accountID, update: .mutation)
                        try? db.clearOutbox(id: row.id, accountID: accountID)
                    }
                }
                return true

            case .delete:
                do {
                    try await api.deleteSend(id: row.entityID, accountID: accountID, lease: lease)
                } catch let error as NetworkingError {
                    if case .httpStatus(404, _, _) = error {
                        // Already deleted remotely — idempotent success.
                    } else {
                        throw error
                    }
                }
                try await mutationCoordinator.run { [database] in
                    try await database.inTransaction { db in
                        try? db.evictSend(id: row.entityID, accountID: accountID)
                        try? db.clearOutbox(id: row.id, accountID: accountID)
                    }
                }
                return true

            default:
                return false
            }
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error {
                switch code {
                case 404, 409:
                    let issue: OutboxIssue = row.opType == .delete ? .deleteConflict : .updateConflict
                    _ = try await mutationCoordinator.run { [database] in
                        try await database.setOutboxIssue(expected: row, issue: issue)
                    }
                    return false
                case 400, 403, 422:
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
    }
}
