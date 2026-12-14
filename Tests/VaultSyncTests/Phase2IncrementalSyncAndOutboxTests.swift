import Foundation
import os
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

@Suite("Phase 2 Track 2C: Incremental Sync, Dependency-Aware Outbox, Merge Guards & Push Coalescing")
struct Phase2IncrementalSyncAndOutboxTests {

    // MARK: - Helper API with SingleCipherFetchingAPI Support

    private actor SingleCipherCapableAPI: VaultSyncAPI, SingleCipherFetchingAPI {
        let base = FakeVaultSyncAPI()
        private(set) var fetchedCipherIDs: [String] = []
        var fetchCipherHandler: @Sendable (String, String, AccountSessionLease) async throws -> CipherResponse = { id, _, _ in
            throw NetworkingError.httpStatus(404, message: "Not found: \(id)", retryAfter: nil)
        }

        func setFetchCipherHandler(
            _ handler: @escaping @Sendable (String, String, AccountSessionLease) async throws -> CipherResponse
        ) {
            self.fetchCipherHandler = handler
        }

        func fetchCipher(
            id: String,
            accountID: String,
            lease: AccountSessionLease
        ) async throws -> CipherResponse {
            fetchedCipherIDs.append(id)
            return try await fetchCipherHandler(id, accountID, lease)
        }

        func revisionDate(accountID: String, lease: AccountSessionLease) async throws -> RevisionDateResponse {
            try await base.revisionDate(accountID: accountID, lease: lease)
        }

        func sync(accountID: String, lease: AccountSessionLease, excludeDomains: Bool) async throws -> SyncResponse {
            try await base.sync(accountID: accountID, lease: lease, excludeDomains: excludeDomains)
        }

        func createCipher(_ requestBody: CipherRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.createCipher(requestBody, accountID: accountID, lease: lease)
        }

        func createCipherWithCollections(_ requestBody: CipherCreateWithCollectionsRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.createCipherWithCollections(requestBody, accountID: accountID, lease: lease)
        }

        func updateCipher(id: String, request requestBody: CipherRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.updateCipher(id: id, request: requestBody, accountID: accountID, lease: lease)
        }

        func deleteCipher(id: String, accountID: String, lease: AccountSessionLease) async throws {
            try await base.deleteCipher(id: id, accountID: accountID, lease: lease)
        }

        func softDeleteCipher(id: String, accountID: String, lease: AccountSessionLease) async throws {
            try await base.softDeleteCipher(id: id, accountID: accountID, lease: lease)
        }

        func restoreCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.restoreCipher(id: id, accountID: accountID, lease: lease)
        }

        func archiveCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.archiveCipher(id: id, accountID: accountID, lease: lease)
        }

        func unarchiveCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.unarchiveCipher(id: id, accountID: accountID, lease: lease)
        }

        func createFolder(_ requestBody: FolderRequest, accountID: String, lease: AccountSessionLease) async throws -> FolderResponse {
            try await base.createFolder(requestBody, accountID: accountID, lease: lease)
        }

        func updateFolder(id: String, request requestBody: FolderRequest, accountID: String, lease: AccountSessionLease) async throws -> FolderResponse {
            try await base.updateFolder(id: id, request: requestBody, accountID: accountID, lease: lease)
        }

        func deleteFolder(id: String, accountID: String, lease: AccountSessionLease) async throws {
            try await base.deleteFolder(id: id, accountID: accountID, lease: lease)
        }
    }

    // MARK: - 1. Incremental Single-Cipher Sync (`GET /api/ciphers/{id}`)

    @Test("syncSingleCipher fetches single cipher, commits attachments and blind indexes atomically, and publishes incremental AutoFill diff")
    func syncSingleCipherIncrementalCommitAndAutoFillDiff() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let api = SingleCipherCapableAPI()
        let engine = SyncEngine(
            api: api,
            database: harness.database,
            keyring: harness.keyring,
            mutationCoordinator: harness.coordinator,
            identityPublisher: harness.publisher
        )

        try await harness.database.upsertAccount(AccountRow(id: harness.accountID, email: "user@example.com"))

        try await harness.database.bindEntity(accountID: harness.accountID, kind: .cipher, localID: "local-inc", remoteID: "c-inc-1")
        try await harness.database.bindEntity(accountID: harness.accountID, kind: .folder, localID: "local-folder", remoteID: "wire-folder")
        let t1 = Date(timeIntervalSince1970: 1_767_225_700)
        let encFileName = try SymmetricCrypto.encrypt("recovery.txt", using: harness.userKey)
        let baseCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-inc-1",
            name: "GitHub Incremental",
            username: "octocat",
            password: "pw-1",
            uris: ["https://github.com/login"],
            revisionDate: t1
        )
        let cipherWithAttachment = CipherResponse(
            id: baseCipher.id,
            organizationId: baseCipher.organizationId,
            folderId: "wire-folder",
            type: baseCipher.type,
            name: baseCipher.name,
            notes: baseCipher.notes,
            favorite: true,
            reprompt: 0,
            edit: true,
            viewPassword: true,
            login: baseCipher.login,
            attachments: [
                AttachmentModel(
                    id: "att-1",
                    url: "https://vault.example.com/att/1",
                    fileName: encFileName,
                    size: "128",
                    sizeName: "128 B"
                ),
            ],
            revisionDate: t1,
            creationDate: t1
        )

        await api.setFetchCipherHandler { id, _, _ in
            #expect(id == "c-inc-1")
            return cipherWithAttachment
        }

        let applied = try await engine.syncSingleCipher(
            accountID: harness.accountID,
            lease: harness.lease,
            cipherID: "c-inc-1"
        )
        #expect(applied == true)
        #expect(await api.fetchedCipherIDs == ["c-inc-1"])
        #expect(await api.base.syncCallCount() == 0)

        // Cipher row persisted.
        let persisted = try #require(try await harness.database.cipher(id: "local-inc", accountID: harness.accountID))
        #expect(persisted.favorite == true)
        #expect(persisted.folderID == "local-folder")
        #expect(try await harness.database.cipher(id: "c-inc-1", accountID: harness.accountID) == nil)

        // Attachment row persisted atomically.
        let attachments = try await harness.database.attachments(accountID: harness.accountID, cipherID: "local-inc")
        #expect(attachments.count == 1)
        #expect(attachments[0].id == "att-1")

        // Blind index persisted atomically.
        let activeBlind = try await harness.database.allActiveBlindIndexes(accountID: harness.accountID)
        #expect(activeBlind.contains(where: { $0.cipherID == "local-inc" }))

        // Incremental AutoFill identity diff published (no full replaceAll needed).
        let events = await harness.publisher.events
        #expect(events.count == 1)
        if case .applyIncremental(let added, let removed) = events[0] {
            #expect(added.count == 1)
            #expect(added[0].serviceIdentifier == "github.com")
            #expect(added[0].user == "octocat")
            #expect(removed.isEmpty)
        } else {
            Issue.record("Expected .applyIncremental event, got \(events[0])")
        }
    }

    // MARK: - 2. Failed Offline Folder Create Skips Dependent Cipher Flush

    @Test("Failed offline folder create skips dependent cipher create and update without spurious validationRejected")
    func failedOfflineFolderCreateSkipsDependentCiphers() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        try await harness.database.upsertAccount(AccountRow(id: harness.accountID, email: "user@example.com"))

        let localFolderID = "local-folder-fail-1"
        let encFolderName = try SymmetricCrypto.encrypt("Bad Folder", using: harness.userKey)
        try await harness.database.upsertFolders([
            FolderRow(id: localFolderID, accountID: harness.accountID, encName: encFolderName.stringValue, revisionDate: "2026-01-01T00:00:00Z"),
        ])
        let folderPayloadJSON = try OutboxFolderPayload(name: encFolderName).encodedJSON()
        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .folder,
                entityID: localFolderID,
                payloadJSON: folderPayloadJSON
            )
        )

        let depCreateEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: PlaintextCipher(id: "local-c-dep", type: .login, name: "Dependent Create", folderID: localFolderID)
        )
        let depCreateJSON = try OutboxCipherPayload(
            type: .login,
            name: depCreateEnc.encName,
            folderId: localFolderID,
            key: depCreateEnc.encCipherKey,
            payload: depCreateEnc.payload
        ).encodedJSON()
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .cipher,
                entityID: "local-c-dep",
                payloadJSON: depCreateJSON
            ),
            folderID: localFolderID,
            localCipher: CipherRow(
                id: "local-c-dep",
                accountID: harness.accountID,
                type: 1,
                folderID: localFolderID,
                revisionDate: "2026-01-01T00:00:00Z",
                creationDate: "2026-01-01T00:00:00Z",
                encName: depCreateEnc.encName.stringValue,
                encBlob: try depCreateEnc.payload.encodedJSON(),
                encCipherKey: depCreateEnc.encCipherKey?.stringValue
            )
        )

        let depUpdateEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: PlaintextCipher(id: "srv-c-dep", type: .login, name: "Dependent Update", folderID: localFolderID)
        )
        let depUpdateJSON = try OutboxCipherPayload(
            type: .login,
            name: depUpdateEnc.encName,
            folderId: localFolderID,
            key: depUpdateEnc.encCipherKey,
            payload: depUpdateEnc.payload
        ).encodedJSON()
        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "srv-c-dep",
                payloadJSON: depUpdateJSON,
                lastKnownRevisionDate: "2026-01-01T00:00:00Z"
            ),
            folderID: localFolderID
        )

        let indepEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: PlaintextCipher(id: "local-c-indep", type: .login, name: "Independent Item")
        )
        let indepJSON = try OutboxCipherPayload(
            type: .login,
            name: indepEnc.encName,
            folderId: nil,
            key: indepEnc.encCipherKey,
            payload: indepEnc.payload
        ).encodedJSON()
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .cipher,
                entityID: "local-c-indep",
                payloadJSON: indepJSON
            ),
            folderID: nil,
            localCipher: CipherRow(
                id: "local-c-indep",
                accountID: harness.accountID,
                type: 1,
                folderID: nil,
                revisionDate: "2026-01-01T00:00:00Z",
                creationDate: "2026-01-01T00:00:00Z",
                encName: indepEnc.encName.stringValue,
                encBlob: try indepEnc.payload.encodedJSON(),
                encCipherKey: indepEnc.encCipherKey?.stringValue
            )
        )

        // Server rejects folder create with HTTP 400; only independent cipher should be created.
        await harness.api.setCreateFolderHandler { _, _, _ in
            throw NetworkingError.httpStatus(400, message: "Invalid folder name", retryAfter: nil)
        }
        let createdNames = OSAllocatedUnfairLock<[String]>(initialState: [])
        await harness.api.setCreateCipherHandler { req, _, _ in
            createdNames.withLock { $0.append(req.name.stringValue) }
            return CipherResponse(
                id: "srv-c-indep",
                folderId: req.folderId,
                type: req.type,
                name: req.name,
                notes: req.notes,
                favorite: req.favorite,
                reprompt: req.reprompt,
                login: req.login,
                key: req.key,
                revisionDate: Date(timeIntervalSince1970: 1_767_225_800),
                creationDate: Date(timeIntervalSince1970: 1_767_225_800)
            )
        }
        await harness.api.setUpdateCipherHandler { _, _, _, _ in
            Issue.record("Dependent cipher update must not be flushed when its folder create failed")
            throw NetworkingError.httpStatus(400, message: "Unknown folder", retryAfter: nil)
        }

        let flushed = try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
        #expect(flushed == 1)
        #expect(createdNames.withLock { $0 } == [indepEnc.encName.stringValue])

        let remaining = try await harness.database.outbox(accountID: harness.accountID)
        let folderRow = try #require(remaining.first(where: { $0.entityID == localFolderID }))
        #expect(folderRow.issue == .validationRejected)

        let depCreateRow = try #require(remaining.first(where: { $0.entityID == "local-c-dep" }))
        #expect(depCreateRow.issue == nil)

        let depUpdateRow = try #require(remaining.first(where: { $0.entityID == "srv-c-dep" }))
        #expect(depUpdateRow.issue == nil)
    }

    // MARK: - 3. Superseded In-Place Update Preserves base_payload_json & folder_id CAS

    @Test("finalizeOutboxWrite preserves base_payload_json from serverCipher on superseded in-place update and CAS detects concurrent folder deletion")
    func supersededUpdatePreservesBasePayloadAndFolderIDCAS() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        try await harness.database.upsertAccount(AccountRow(id: harness.accountID, email: "user@example.com"))
        let encFolderName = try SymmetricCrypto.encrypt("Work", using: harness.userKey)
        try await harness.database.upsertFolders([
            FolderRow(id: "f-work", accountID: harness.accountID, encName: encFolderName.stringValue, revisionDate: "2026-01-01T00:00:00Z"),
        ])

        let v1Enc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: PlaintextCipher(id: "c-sup", type: .login, name: "V1", notes: "n1", folderID: "f-work")
        )
        let v1PayloadJSON = try OutboxCipherPayload(
            type: .login,
            name: v1Enc.encName,
            notes: v1Enc.encNotes,
            folderId: "f-work",
            key: v1Enc.encCipherKey,
            payload: v1Enc.payload
        ).encodedJSON()
        let v1Row = CipherRow(
            id: "c-sup",
            accountID: harness.accountID,
            type: 1,
            folderID: "f-work",
            revisionDate: "2026-01-01T00:00:00Z",
            creationDate: "2026-01-01T00:00:00Z",
            encName: v1Enc.encName.stringValue,
            encNotes: v1Enc.encNotes?.stringValue,
            encBlob: try v1Enc.payload.encodedJSON(),
            encCipherKey: v1Enc.encCipherKey?.stringValue
        )

        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-sup",
                payloadJSON: v1PayloadJSON,
                lastKnownRevisionDate: "2026-01-01T00:00:00Z"
            ),
            folderID: "f-work",
            localCipher: v1Row
        )
        let initialOutboxRow = try #require(try await harness.database.outbox(accountID: harness.accountID).first)

        // Concurrent local edit V2 coalesces in place while PUT(V1) is in flight.
        let v2Enc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: PlaintextCipher(id: "c-sup", type: .login, name: "V2", notes: "n2", folderID: "f-work")
        )
        let v2PayloadJSON = try OutboxCipherPayload(
            type: .login,
            name: v2Enc.encName,
            notes: v2Enc.encNotes,
            folderId: "f-work",
            key: v2Enc.encCipherKey,
            payload: v2Enc.payload
        ).encodedJSON()
        let v2Row = CipherRow(
            id: "c-sup",
            accountID: harness.accountID,
            type: 1,
            folderID: "f-work",
            revisionDate: "2026-01-01T00:00:05Z",
            creationDate: "2026-01-01T00:00:00Z",
            encName: v2Enc.encName.stringValue,
            encNotes: v2Enc.encNotes?.stringValue,
            encBlob: try v2Enc.payload.encodedJSON(),
            encCipherKey: v2Enc.encCipherKey?.stringValue
        )
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-sup",
                payloadJSON: v2PayloadJSON,
                lastKnownRevisionDate: "2026-01-01T00:00:00Z"
            ),
            folderID: "f-work",
            localCipher: v2Row
        )

        // Finalize PUT(V1) with serverV1 response.
        let serverV1 = CipherRow(
            id: "c-sup",
            accountID: harness.accountID,
            type: 1,
            folderID: "f-work",
            revisionDate: "2026-01-01T00:01:00Z",
            creationDate: "2026-01-01T00:00:00Z",
            encName: v1Enc.encName.stringValue,
            encNotes: v1Enc.encNotes?.stringValue,
            encBlob: try v1Enc.payload.encodedJSON(),
            encCipherKey: v1Enc.encCipherKey?.stringValue
        )
        try await harness.database.finalizeOutboxWrite(
            id: initialOutboxRow.id,
            accountID: harness.accountID,
            localEntityID: "c-sup",
            serverCipher: serverV1,
            blindIndexes: nil,
            expectedPayloadJSON: v1PayloadJSON
        )

        // Remaining outbox row keeps V2 AND persists base_payload_json from serverV1!
        let remaining = try #require(try await harness.database.outbox(accountID: harness.accountID).first)
        #expect(remaining.payloadJSON == v2PayloadJSON)
        #expect(remaining.lastKnownRevisionDate == "2026-01-01T00:01:00Z")
        let persistedBaseJSON = try #require(remaining.basePayloadJSON)
        let decodedBase = try OutboxCipherPayload.decode(from: persistedBaseJSON)
        #expect(decodedBase.name == v1Enc.encName)
        #expect(decodedBase.notes == v1Enc.encNotes)
        #expect(decodedBase.folderId == "f-work")

        // Now delete folder `f-work` concurrently, clearing `outbox.folder_id` to NULL via FK.
        try await harness.database.deleteFolder(id: "f-work", accountID: harness.accountID)
        #expect(try await harness.database.outboxFolderID(id: remaining.id, accountID: harness.accountID) == nil)

        // CAS with stale expectedFolderID ("f-work") MUST fail for both setOutboxIssue and applyMergedCipherOutbox!
        let staleIssueApplied = try await harness.database.setOutboxIssue(
            expected: remaining,
            expectedFolderID: "f-work",
            issue: .updateConflict
        )
        #expect(staleIssueApplied == false)

        let staleMergeApplied = try await harness.database.applyMergedCipherOutbox(
            expected: remaining,
            expectedFolderID: "f-work",
            mergedPayloadJSON: v2PayloadJSON,
            mergedFolderID: "f-work",
            newLastKnownRevisionDate: "2026-01-01T00:02:00Z",
            newBasePayloadJSON: persistedBaseJSON,
            mergedCipherRow: v2Row
        )
        #expect(staleMergeApplied == false)

        // CAS with current expectedFolderID (nil) succeeds!
        let freshIssueApplied = try await harness.database.setOutboxIssue(
            expected: remaining,
            expectedFolderID: nil,
            issue: .updateConflict
        )
        #expect(freshIssueApplied == true)
    }

    // MARK: - 4. Fail-Closed 3-Way Merge (`remote.edit == false` & Reverse Lifecycle Transitions)

    @Test("CipherThreeWayMerger fails closed on remote.edit == false and reverse trash/archive lifecycle transitions")
    func threeWayMergerFailsClosedOnRevokedEditAndReverseLifecycle() {
        let t0 = Date(timeIntervalSince1970: 1_767_225_600)

        // 1. Revoked edit permission (`remote.edit == false`) with disjoint field changes -> .conflict(["edit"])
        let base = PlaintextCipher(
            id: "c-perm",
            type: .login,
            name: "Shared Login",
            notes: "base",
            edit: true,
            login: PlaintextLogin(username: "team", password: "pw0")
        )
        var local = base
        local.notes = "local note edit"
        var remoteRevoked = base
        remoteRevoked.edit = false
        remoteRevoked.login?.password = "pw1"

        #expect(CipherThreeWayMerger.merge(base: base, local: local, remote: remoteRevoked) == .conflict(fields: ["edit"]))

        // 2. Reverse trash transition: item was trashed (`base`/`local` deletedDate != nil) and restored remotely (`remote.deletedDate == nil`)
        let trashedBase = PlaintextCipher(
            id: "c-restore",
            type: .login,
            name: "Trashed Item",
            notes: "base",
            deletedDate: t0
        )
        var trashedLocal = trashedBase
        trashedLocal.notes = "edited while trashed"
        var restoredRemote = trashedBase
        restoredRemote.deletedDate = nil

        #expect(
            CipherThreeWayMerger.merge(base: trashedBase, local: trashedLocal, remote: restoredRemote)
                == .conflict(fields: ["deletedDate"])
        )

        // 3. Reverse archive transition: item was archived (`base`/`local` archivedDate != nil) and unarchived remotely (`remote.archivedDate == nil`)
        let archivedBase = PlaintextCipher(
            id: "c-unarchive",
            type: .login,
            name: "Archived Item",
            notes: "base",
            archivedDate: t0
        )
        var archivedLocal = archivedBase
        archivedLocal.notes = "edited while archived"
        var unarchivedRemote = archivedBase
        unarchivedRemote.archivedDate = nil

        #expect(
            CipherThreeWayMerger.merge(base: archivedBase, local: archivedLocal, remote: unarchivedRemote)
                == .conflict(fields: ["archivedDate"])
        )
    }

    // MARK: - 5. Queued `.delete` Parks `.updateConflict` on Concurrent Remote Edit

    @Test("Queued offline cipher delete parks updateConflict when another device edited the cipher remotely")
    func queuedDeleteParksUpdateConflictOnRemoteEdit() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        let t1 = t0.addingTimeInterval(120)

        let initialCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-del-race",
            name: "Important Entry",
            password: "pw-v0",
            revisionDate: t0
        )
        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t0.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "user@example.com", key: harness.protectedUserKey),
                ciphers: [initialCipher]
            )
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease, forceFullSync: true)

        // User deletes cipher offline (leaving lastKnownRevisionDate nil, as VaultContainer does,
        // so SyncEngine compares against sync_state.lastRevisionDate).
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .delete,
                entityType: .cipher,
                entityID: "c-del-race",
                payloadJSON: "{}"
            )
        )

        // Another device edits the cipher remotely at t1 > t0.
        let editedRemoteCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-del-race",
            name: "Important Entry (Updated Remotely)",
            password: "pw-v1-rotated",
            revisionDate: t1
        )
        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t1.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "user@example.com", key: harness.protectedUserKey),
                ciphers: [editedRemoteCipher]
            )
        }
        let deleteCalled = OSAllocatedUnfairLock<Bool>(initialState: false)
        await harness.api.setDeleteCipherHandler { _, _, _ in
            deleteCalled.withLock { $0 = true }
        }

        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease, forceFullSync: true)

        // Remote edit must NOT be destroyed; queued delete must be parked as `.updateConflict`.
        #expect(deleteCalled.withLock { $0 } == false)
        let outbox = try await harness.database.outbox(accountID: harness.accountID)
        #expect(outbox.count == 1)
        #expect(outbox[0].opType == .delete)
        #expect(outbox[0].issue == .updateConflict)
    }

    // MARK: - 6. SignalR 401 Circuit Breaker & Burst Coalescing

    @Test("PushAuthCircuitBreaker trips cleanly on permanent 401 / revoked refresh errors")
    func signalR401CircuitBreaker() {
        var breaker = PushAuthCircuitBreaker()
        #expect(breaker.isTripped == false)

        // Transient offline error must not trip the circuit breaker.
        #expect(breaker.recordTokenFetchFailure(NetworkingError.offline) == false)
        #expect(breaker.isTripped == false)

        // First SignalR 401 allows one forced refresh retry; healthy activity resets count.
        #expect(breaker.recordSignalRUnauthorized() == false)
        #expect(breaker.isTripped == false)
        breaker.recordHealthyActivity()
        #expect(breaker.consecutiveUnauthorizedDisconnects == 0)

        // Two consecutive SignalR 401 rejections trip the circuit breaker permanently.
        #expect(breaker.recordSignalRUnauthorized() == false)
        #expect(breaker.recordSignalRUnauthorized() == true)
        #expect(breaker.isTripped == true)

        // Permanent token fetch error (.unauthorized / .accessTokenUnavailable) trips immediately.
        var tokenBreaker = PushAuthCircuitBreaker()
        #expect(tokenBreaker.recordTokenFetchFailure(NetworkingError.unauthorized(message: "invalid_grant")) == true)
        #expect(tokenBreaker.isTripped == true)

        var leaseBreaker = PushAuthCircuitBreaker()
        #expect(leaseBreaker.recordTokenFetchFailure(NetworkingError.accessTokenUnavailable) == true)
        #expect(leaseBreaker.isTripped == true)
    }

    @Test("PushNotificationCoalescer collapses 1...8 cipher pushes into incremental sync and >8 or vault pushes into one full sync")
    func signalRBurstCoalescing() async throws {
        // Case 1: 1...8 cipher IDs (with duplicates) -> ONE incremental batch with deduplicated IDs.
        let (smallStream, smallCont) = AsyncStream<CoalescedPushAction>.makeStream()
        let smallActions = OSAllocatedUnfairLock<[CoalescedPushAction]>(initialState: [])
        let smallCoalescer = PushNotificationCoalescer(
            debounceDuration: .milliseconds(40),
            maxIncrementalCipherCount: 8
        ) { action in
            smallActions.withLock { $0.append(action) }
            smallCont.yield(action)
        }

        await smallCoalescer.enqueue(.syncCipherCreate(id: "c-1"))
        await smallCoalescer.enqueue(.syncCipherUpdate(id: "c-2"))
        await smallCoalescer.enqueue(.syncCipherUpdate(id: "c-1"))
        var smallIter = smallStream.makeAsyncIterator()
        _ = await smallIter.next()
        try await Task.sleep(for: .milliseconds(50))

        #expect(smallActions.withLock { $0 } == [.incrementalCiphers(["c-1", "c-2"])])

        // Case 2: > 8 distinct cipher IDs -> ONE collapsed full sync.
        let (largeStream, largeCont) = AsyncStream<CoalescedPushAction>.makeStream()
        let largeActions = OSAllocatedUnfairLock<[CoalescedPushAction]>(initialState: [])
        let largeCoalescer = PushNotificationCoalescer(
            debounceDuration: .milliseconds(40),
            maxIncrementalCipherCount: 8
        ) { action in
            largeActions.withLock { $0.append(action) }
            largeCont.yield(action)
        }

        for idx in 1...12 {
            await largeCoalescer.enqueue(.syncCipherUpdate(id: "c-\(idx)"))
        }
        var largeIter = largeStream.makeAsyncIterator()
        _ = await largeIter.next()
        try await Task.sleep(for: .milliseconds(50))

        #expect(largeActions.withLock { $0 } == [.fullSync])

        // Case 3: Mix of cipher update + folder/vault event -> ONE collapsed full sync.
        let mixedActions = OSAllocatedUnfairLock<[CoalescedPushAction]>(initialState: [])
        let mixedCoalescer = PushNotificationCoalescer(
            debounceDuration: .milliseconds(40),
            maxIncrementalCipherCount: 8
        ) { action in
            mixedActions.withLock { $0.append(action) }
        }

        await mixedCoalescer.enqueue(.syncCipherUpdate(id: "c-1"))
        await mixedCoalescer.enqueue(.syncFolderUpdate(id: "f-1"))
        await mixedCoalescer.enqueue(.syncCipherCreate(id: "c-2"))
        try await Task.sleep(for: .milliseconds(90))

        #expect(mixedActions.withLock { $0 } == [.fullSync])
    }
}
