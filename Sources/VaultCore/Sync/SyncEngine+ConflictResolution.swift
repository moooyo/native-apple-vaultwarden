import Foundation
import VaultPrimitives
import VaultAutoFillEngine

extension SyncEngine {
    func attemptThreeWayMerge(
        permit: SyncWritePermit, accountID: String,
        row initialRow: OutboxRow,
        authoritativeFolderID initialFolderID: String?,
        localDeletedDate initialDeletedDate: Date?,
        localArchivedDate initialArchivedDate: Date?,
        remoteResponse: CipherResponse,
        remotePayload: CipherPayload,
        remoteRow: CipherRow
    ) async throws -> OutboxRow? {
        struct ReloadedMergeRow: Sendable {
            let row: OutboxRow
            let folderID: String?
            let localDeletedDate: Date?
            let localArchivedDate: Date?
        }

        let maxAttempts = 3
        var currentRow = initialRow
        var currentFolderID = initialFolderID
        var currentLocalDeletedDate = initialDeletedDate
        var currentLocalArchivedDate = initialArchivedDate

        func reloadOrParkAfterCASFailure(attempt: Int) async throws -> ReloadedMergeRow? {
            try await mutationCoordinator.run { [database, keyring] () async throws -> ReloadedMergeRow? in
                let liveRows = try await database.outbox(accountID: accountID)
                guard let liveRow = liveRows.first(where: {
                    $0.entityType == .cipher && $0.entityID == initialRow.entityID
                }) else {
                    return nil
                }
                guard liveRow.opType == .update, liveRow.issue == nil else {
                    return nil
                }
                guard Self.isRemoteAdvanced(
                    lastKnownRevisionDate: liveRow.lastKnownRevisionDate,
                    remoteRevision: remoteResponse.revision
                ) else {
                    return nil
                }

                let localRow = try? await database.cipher(id: liveRow.entityID, accountID: accountID)
                let mustFailClosed = Self.mustFailClosedOnRemoteState(
                    localRow: localRow,
                    expectedBasePayloadJSON: liveRow.basePayloadJSON,
                    remoteResponse: remoteResponse
                )
                let liveFolderID = try? await database.outboxFolderID(
                    id: liveRow.id,
                    accountID: accountID
                )

                let isUnlocked = await keyring.isUnlocked(accountID: accountID)
                let canRetry = attempt + 1 < maxAttempts
                    && !mustFailClosed
                    && liveRow.basePayloadJSON != nil
                    && isUnlocked

                if canRetry {
                    return ReloadedMergeRow(
                        row: liveRow,
                        folderID: liveFolderID,
                        localDeletedDate: localRow?.deletedDate.flatMap(BitwardenJSON.parseISO8601Date),
                        localArchivedDate: localRow?.archivedDate.flatMap(BitwardenJSON.parseISO8601Date)
                    )
                }

                // Fail closed: park the live unblocked update row so `flushOutboxInternal`
                // cannot overwrite newer remote changes with a stale local payload.
                try await database.withSyncPermit(permit) { db in
                    guard try db.setOutboxIssue(expected: liveRow, expectedFolderID: liveFolderID, issue: .updateConflict) else {
                        throw VaultCoreError.conflict("Pending change moved during conflict resolution. Sync again.")
                    }
                }
                return nil
            }
        }

        func parkOrReload(
            expectedRow: OutboxRow,
            expectedFolderID: String?,
            attempt: Int
        ) async throws -> ReloadedMergeRow? {
            let parked = try await mutationCoordinator.run { [database, expectedRow, expectedFolderID] in
                try await database.withSyncPermit(permit) { db in
                    try db.setOutboxIssue(
                        expected: expectedRow,
                        expectedFolderID: expectedFolderID,
                        issue: .updateConflict
                    )
                }
            }
            if parked {
                return nil
            }
            return try await reloadOrParkAfterCASFailure(attempt: attempt)
        }

        for attempt in 0..<maxAttempts {
            try Task.checkCancellation()

            guard let basePayloadJSON = currentRow.basePayloadJSON,
                  let baseOutbox = try? OutboxCipherPayload.decode(from: basePayloadJSON),
                  var localOutbox = try? OutboxCipherPayload.decode(from: currentRow.payloadJSON) else {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return nil
            }
            localOutbox.folderId = currentFolderID

            let baseRecord: CipherRecordInput
            let localRecord: CipherRecordInput
            let remoteRecord: CipherRecordInput
            do {
                let baseRevDate = currentRow.lastKnownRevisionDate.flatMap(BitwardenJSON.parseISO8601Date)
                    ?? remoteResponse.revisionDate
                baseRecord = try Self.makeRecordInput(
                    id: currentRow.entityID,
                    accountID: accountID,
                    outboxPayload: baseOutbox,
                    revisionDate: baseRevDate,
                    creationDate: remoteResponse.creationDate,
                    deletedDate: currentLocalDeletedDate,
                    archivedDate: currentLocalArchivedDate,
                    edit: remoteResponse.edit ?? true,
                    viewPassword: remoteResponse.viewPassword ?? true
                )
                localRecord = try Self.makeRecordInput(
                    id: currentRow.entityID,
                    accountID: accountID,
                    outboxPayload: localOutbox,
                    revisionDate: nowProvider(),
                    creationDate: remoteResponse.creationDate,
                    deletedDate: currentLocalDeletedDate,
                    archivedDate: currentLocalArchivedDate,
                    edit: remoteResponse.edit ?? true,
                    viewPassword: remoteResponse.viewPassword ?? true
                )
                remoteRecord = try CipherRecordInput(accountID: accountID, response: remoteResponse)
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return nil
            }

            let basePlaintext: PlaintextCipher
            let localPlaintext: PlaintextCipher
            let remotePlaintext: PlaintextCipher
            do {
                basePlaintext = try await keyring.decryptDetail(accountID: accountID, record: baseRecord)
                localPlaintext = try await keyring.decryptDetail(accountID: accountID, record: localRecord)
                remotePlaintext = try await keyring.decryptDetail(accountID: accountID, record: remoteRecord)
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return nil
            }

            let mergeResult = CipherThreeWayMerger.merge(
                base: basePlaintext,
                local: localPlaintext,
                remote: remotePlaintext
            )

            guard case .merged(let mergedPlaintext) = mergeResult else {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return nil
            }

            // Re-encrypt using the remote cipher's key envelope and server-authoritative attachments
            // so server-side attachments on `remoteResponse` are never orphaned.
            let encrypted: EncryptedCipherResult
            let mergedBlindIndexes: [BlindIndexEntry]?
            do {
                encrypted = try await keyring.encryptCipher(
                    accountID: accountID,
                    plaintext: mergedPlaintext,
                    generatePerItemKey: true,
                    existingEncCipherKey: remoteResponse.key,
                    existingAttachments: remotePayload.attachments
                )
                mergedBlindIndexes = await computeBlindIndexesIfUnlocked(
                    accountID: accountID,
                    payload: encrypted.payload,
                    encCipherKey: encrypted.encCipherKey,
                    organizationID: mergedPlaintext.organizationID
                )
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return nil
            }

            let mergedOutboxPayload = OutboxCipherPayload(
                type: mergedPlaintext.type,
                name: encrypted.encName,
                notes: encrypted.encNotes,
                folderId: mergedPlaintext.folderID,
                organizationId: mergedPlaintext.organizationID,
                favorite: mergedPlaintext.favorite,
                reprompt: mergedPlaintext.reprompt,
                key: encrypted.encCipherKey,
                payload: encrypted.payload
            )
            let remoteBasePayload = OutboxCipherPayload(
                type: remoteResponse.type,
                name: remoteResponse.name,
                notes: remoteResponse.notes,
                folderId: remoteResponse.folderId,
                organizationId: remoteResponse.organizationId,
                favorite: remoteResponse.favorite,
                reprompt: remoteResponse.reprompt,
                key: remoteResponse.key,
                payload: remotePayload
            )

            let mergedPayloadJSON: String
            let remoteBasePayloadJSON: String
            let mergedBlob: String
            do {
                mergedPayloadJSON = try mergedOutboxPayload.encodedJSON()
                remoteBasePayloadJSON = try remoteBasePayload.encodedJSON()
                mergedBlob = try encrypted.payload.encodedJSON()
            } catch {
                if let reloaded = try await parkOrReload(expectedRow: currentRow, expectedFolderID: currentFolderID, attempt: attempt) {
                    currentRow = reloaded.row
                    currentFolderID = reloaded.folderID
                    currentLocalDeletedDate = reloaded.localDeletedDate
                    currentLocalArchivedDate = reloaded.localArchivedDate
                    continue
                }
                return nil
            }

            let mergedRow = CipherRow(
                id: remoteRow.id,
                accountID: accountID,
                type: mergedPlaintext.type.rawValue,
                folderID: mergedPlaintext.folderID,
                organizationID: mergedPlaintext.organizationID,
                favorite: mergedPlaintext.favorite,
                reprompt: mergedPlaintext.reprompt,
                edit: remoteRow.edit,
                viewPassword: remoteRow.viewPassword,
                revisionDate: remoteRow.revisionDate,
                creationDate: remoteRow.creationDate,
                deletedDate: remoteRow.deletedDate,
                archivedDate: remoteRow.archivedDate,
                encName: encrypted.encName.stringValue,
                encNotes: encrypted.encNotes?.stringValue,
                encBlob: mergedBlob,
                encCipherKey: encrypted.encCipherKey?.stringValue
            )

            if let hook = onBeforeApplyThreeWayMergeForTesting {
                await hook(currentRow)
            }

            let rowSnapshot = currentRow
            let folderSnapshot = currentFolderID
            let applied = try await mutationCoordinator.run { [database, rowSnapshot, folderSnapshot] () async throws -> OutboxRow? in
                try await database.withSyncPermit(permit) { db in
                    guard try db.applyMergedCipherOutbox(
                        expected: rowSnapshot,
                        expectedFolderID: folderSnapshot,
                        mergedPayloadJSON: mergedPayloadJSON,
                        mergedFolderID: mergedPlaintext.folderID,
                        newLastKnownRevisionDate: remoteRow.revisionDate,
                        newBasePayloadJSON: remoteBasePayloadJSON,
                        mergedCipherRow: mergedRow,
                        blindIndexes: mergedBlindIndexes
                    ) else { return nil }
                    return try db.outboxRowsForEntity(accountID: accountID, entityType: .cipher,
                                                       entityID: rowSnapshot.entityID).first
                }
            }
            if let applied { return applied }

            // CAS failed because a concurrent local edit modified the outbox row while merging.
            // Reload and retry if still eligible, or fail-closed by parking `.updateConflict` so
            // `flushOutboxInternal` cannot silently overwrite remote changes.
            if let reloaded = try await reloadOrParkAfterCASFailure(attempt: attempt) {
                currentRow = reloaded.row
                currentFolderID = reloaded.folderID
                currentLocalDeletedDate = reloaded.localDeletedDate
                currentLocalArchivedDate = reloaded.localArchivedDate
                continue
            }
            return nil
        }

        return nil
    }

    private static func makeRecordInput(
        id: String,
        accountID: String,
        outboxPayload: OutboxCipherPayload,
        revisionDate: Date,
        creationDate: Date?,
        deletedDate: Date?,
        archivedDate: Date?,
        edit: Bool,
        viewPassword: Bool
    ) throws -> CipherRecordInput {
        let blob = try outboxPayload.payload.encodedJSON()
        return CipherRecordInput(
            id: id,
            accountID: accountID,
            type: outboxPayload.type,
            folderID: outboxPayload.folderId,
            organizationID: outboxPayload.organizationId,
            favorite: outboxPayload.favorite,
            reprompt: outboxPayload.reprompt,
            edit: edit,
            viewPassword: viewPassword,
            revisionDate: revisionDate,
            creationDate: creationDate,
            deletedDate: deletedDate,
            archivedDate: archivedDate,
            encName: outboxPayload.name,
            encNotes: outboxPayload.notes,
            encBlob: blob,
            encCipherKey: outboxPayload.key
        )
    }
}
