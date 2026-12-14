import Foundation
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

@Suite("Outbox & Incremental AutoFill Publishing")
struct OutboxAndIdentityTests {
    @Test("Non-idempotent create claims before POST, parks on .cipherCreateUnconfirmed, and reconciles uniquely on next clean sync")
    func unconfirmedCreateClaimAndUniqueReconciliation() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [])
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        // Queue a local offline create with placeholder ID.
        let localID = "local-placeholder-\(UUID().uuidString)"
        let encName = try SymmetricCrypto.encrypt("Offline Bank", using: harness.userKey)
        let encUser = try SymmetricCrypto.encrypt("alice", using: harness.userKey)
        let encPass = try SymmetricCrypto.encrypt("p@ss-123", using: harness.userKey)
        let encURI = try SymmetricCrypto.encrypt("https://bank.example.com", using: harness.userKey)
        let login = LoginModel(
            username: encUser,
            password: encPass,
            uris: [LoginUriModel(uri: encURI, match: .domain)]
        )
        let cipherPayload = CipherPayload(login: login)
        let outboxPayload = OutboxCipherPayload(
            type: .login,
            name: encName,
            payload: cipherPayload
        )
        let now = Date(timeIntervalSince1970: 1_767_225_600)
        let localRow = CipherRow(
            id: localID,
            accountID: harness.accountID,
            type: CipherType.login.rawValue,
            revisionDate: BitwardenJSON.formatISO8601Date(now),
            creationDate: BitwardenJSON.formatISO8601Date(now),
            encName: encName.stringValue,
            encBlob: try cipherPayload.encodedJSON()
        )
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .cipher,
                entityID: localID,
                payloadJSON: try outboxPayload.encodedJSON()
            ),
            localCipher: localRow
        )

        // Verify `.unconfirmedCreate` is persisted in DB BEFORE POST executes,
        // and simulate a post-send drop returning `.cipherCreateUnconfirmed`.
        let db = harness.database
        let acctID = harness.accountID
        await harness.api.setCreateCipherHandler { _, _, _ in
            let midFlightOutbox = try await db.outbox(accountID: acctID)
            #expect(midFlightOutbox.count == 1)
            #expect(midFlightOutbox[0].issue == .unconfirmedCreate)
            throw NetworkingError.cipherCreateUnconfirmed
        }

        await #expect(throws: NetworkingError.cipherCreateUnconfirmed) {
            try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
        }

        // Row remains parked as `.unconfirmedCreate`.
        let parkedOutbox = try await harness.database.outbox(accountID: harness.accountID)
        #expect(parkedOutbox.count == 1)
        #expect(parkedOutbox[0].issue == .unconfirmedCreate)

        // Build server echo carrying the exact same ciphertexts under a server-assigned ID
        // (with empty arrays normalized differently to exercise `normalizedForCreateConfirmation`).
        let serverID = "server-cipher-9001"
        let serverEcho = CipherResponse(
            id: serverID,
            type: .login,
            name: encName,
            notes: nil,
            login: LoginModel(
                username: encUser,
                password: encPass,
                uris: [LoginUriModel(uri: encURI, match: .domain)],
                fido2Credentials: [] // empty vs nil normalized
            ),
            fields: [], // empty vs nil normalized
            attachments: [], // empty vs nil normalized
            collectionIds: [], // empty vs nil normalized
            revisionDate: now.addingTimeInterval(5),
            creationDate: now.addingTimeInterval(5)
        )

        // First verify a NON-UNIQUE duplicate echo does NOT reconcile.
        let duplicateEcho = CipherResponse(
            id: "server-cipher-9002",
            type: .login,
            name: encName,
            notes: nil,
            login: serverEcho.login,
            revisionDate: now.addingTimeInterval(6),
            creationDate: now.addingTimeInterval(6)
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [serverEcho, duplicateEcho])
        }
        let ambiguousOutcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(ambiguousOutcome.reconciledCreates == 0)
        #expect(try await db.ciphers(accountID: acctID).map(\.id) == [localID])
        #expect(try await harness.database.outbox(accountID: harness.accountID).count == 1)

        // Now perform a clean full sync with a UNIQUE single match!
        await harness.api.setCreateCipherHandler { _, _, _ in
            Issue.record("Must NOT re-POST parked .unconfirmedCreate")
            throw NetworkingError.cipherCreateUnconfirmed
        }
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [serverEcho])
        }

        let reconciledOutcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(reconciledOutcome.reconciledCreates == 1)
        #expect(try await harness.database.outbox(accountID: harness.accountID).isEmpty)

        // Acknowledge without swapping the local primary key.
        #expect(try await harness.database.cipher(id: localID, accountID: harness.accountID) != nil)
        #expect(try await harness.database.cipher(id: serverID, accountID: harness.accountID) == nil)
        #expect(try await harness.database.resolveCipherID(localID, accountID: harness.accountID) == serverID)

        // Verify blind index was populated for the retained local cipher ID.
        let tokens = try await harness.keyring.blindTokens(
            accountID: harness.accountID,
            scope: .domain,
            values: ["bank.example.com"]
        )
        let matches = try await harness.database.cipherIDsMatchingBlindTokens(
            accountID: harness.accountID,
            scope: .domain,
            tokenHashes: tokens
        )
        #expect(matches == [localID])
    }

    @Test("A unique folder echo localizes dependent rows in the same pull, even after an ambiguous listing")
    func uncertainFolderAndChild() async throws {
        let h = try await SyncTestHarness()
        defer { Task { await h.cleanup() } }
        let id = h.accountID
        try await h.database.upsertAccount(AccountRow(id: id))
        let name = try SymmetricCrypto.encrypt("Work", using: h.userKey)
        let now = Date()
        let local = FolderRow(id: "local-folder", accountID: id, encName: name.stringValue,
                              revisionDate: BitwardenJSON.formatISO8601Date(now))
        try await h.database.upsertFolders([local])
        try await h.database.enqueueOutbox(OutboxDraft(
            accountID: id, opType: .create, entityType: .folder, entityID: local.id,
            payloadJSON: try OutboxFolderPayload(name: name).encodedJSON(), issue: .unconfirmedCreate
        ))
        let one = FolderResponse(id: "wire-folder", name: name, revisionDate: now)
        let two = FolderResponse(id: "other-folder", name: name, revisionDate: now)
        let child = CipherResponse(id: "child", folderId: one.id, type: .login, name: name, revisionDate: now)
        let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
        await h.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [child], folders: [one, two])
        }
        _ = try await h.engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: true)
        #expect(try await h.database.folders(accountID: id) == [local])
        #expect(try await h.database.ciphers(accountID: id).isEmpty)
        #expect(try await h.database.outbox(accountID: id).count == 1)
        await h.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [child], folders: [one])
        }
        for _ in 0..<2 {
            _ = try await h.engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: true)
            #expect(try await h.database.folders(accountID: id).map(\.id) == [local.id])
            #expect(try await h.database.cipher(id: child.id, accountID: id)?.folderID == local.id)
            #expect(try await h.database.resolveFolderID(local.id, accountID: id) == one.id)
            #expect(try await h.database.outbox(accountID: id).isEmpty)
        }
    }

    @Test("Pre-connect error reverts .unconfirmedCreate to nil; org collection create uses /api/ciphers/create")
    func createPreConnectRevertAndCollectionsEndpoint() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        try await harness.database.upsertAccount(
            AccountRow(id: harness.accountID, email: "alice@example.com", encUserKey: harness.protectedUserKey.stringValue)
        )

        let localID = "local-col-cipher"
        let encName = try SymmetricCrypto.encrypt("Shared Secret", using: harness.userKey)
        let payload = OutboxCipherPayload(
            type: .login,
            name: encName,
            organizationId: "org-1",
            payload: CipherPayload(
                login: LoginModel(username: try SymmetricCrypto.encrypt("team", using: harness.userKey)),
                collectionIds: ["col-a", "col-b"]
            )
        )
        let now = Date(timeIntervalSince1970: 1_767_225_600)
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .cipher,
                entityID: localID,
                payloadJSON: try payload.encodedJSON()
            ),
            localCipher: CipherRow(
                id: localID,
                accountID: harness.accountID,
                type: CipherType.login.rawValue,
                organizationID: "org-1",
                revisionDate: BitwardenJSON.formatISO8601Date(now),
                creationDate: BitwardenJSON.formatISO8601Date(now),
                encName: encName.stringValue,
                encBlob: try payload.payload.encodedJSON()
            )
        )

        // Pre-connect `.offline` reverts `.unconfirmedCreate` back to `nil`.
        await harness.api.setCreateCipherWithCollectionsHandler { _, _, _ in
            throw NetworkingError.offline
        }
        await #expect(throws: NetworkingError.offline) {
            try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
        }
        let afterOffline = try await harness.database.outbox(accountID: harness.accountID)
        #expect(afterOffline.count == 1)
        #expect(afterOffline[0].issue == nil)

        // Retry succeeds via `POST /api/ciphers/create` and finalizes atomically.
        await harness.api.setCreateCipherWithCollectionsHandler { req, _, _ in
            CipherResponse(
                id: "server-shared-1",
                organizationId: req.cipher.organizationId,
                type: req.cipher.type,
                name: req.cipher.name,
                login: req.cipher.login,
                collectionIds: req.collectionIds,
                revisionDate: now.addingTimeInterval(10),
                creationDate: now.addingTimeInterval(10)
            )
        }
        harness.advanceClock(by: 5)
        let flushed = try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
        #expect(flushed == 1)
        #expect(try await harness.database.outbox(accountID: harness.accountID).isEmpty)
        #expect(try await harness.database.resolveCipherID(localID, accountID: harness.accountID) == "server-shared-1")

        let calls = await harness.api.calls
        #expect(calls.contains(.createCipherWithCollections(accountID: harness.accountID, collectionIDs: ["col-a", "col-b"])))
    }

    @Test("Update conflict (409/404) marks .updateConflict, HTTP 400 validation marks .validationRejected, and delete is idempotent on 404")
    func updateConflictsValidationAndIdempotentDelete() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        try await harness.database.upsertAccount(
            AccountRow(id: harness.accountID, email: "alice@example.com", encUserKey: harness.protectedUserKey.stringValue)
        )

        let baseRev = Date(timeIntervalSince1970: 1_767_225_600)
        let baseRevStr = BitwardenJSON.formatISO8601Date(baseRev)
        let payload = OutboxCipherPayload(
            type: .login,
            name: try SymmetricCrypto.encrypt("Item", using: harness.userKey),
            payload: CipherPayload(login: LoginModel())
        )
        let payloadJSON = try payload.encodedJSON()

        // Queue 4 operations: 409 conflict, 404 conflict, 400 validation, and 404 idempotent delete.
        try await harness.database.upsertCiphers([
            CipherRow(id: "c-409", accountID: harness.accountID, type: 1, revisionDate: baseRevStr, creationDate: baseRevStr, encName: payload.name.stringValue, encBlob: "{}"),
            CipherRow(id: "c-404", accountID: harness.accountID, type: 1, revisionDate: baseRevStr, creationDate: baseRevStr, encName: payload.name.stringValue, encBlob: "{}"),
            CipherRow(id: "c-400", accountID: harness.accountID, type: 1, revisionDate: baseRevStr, creationDate: baseRevStr, encName: payload.name.stringValue, encBlob: "{}"),
            CipherRow(id: "c-del", accountID: harness.accountID, type: 1, revisionDate: baseRevStr, creationDate: baseRevStr, encName: payload.name.stringValue, encBlob: "{}"),
        ])

        try await harness.database.enqueueOutbox(OutboxDraft(accountID: harness.accountID, opType: .update, entityType: .cipher, entityID: "c-409", payloadJSON: payloadJSON, lastKnownRevisionDate: baseRevStr))
        try await harness.database.enqueueOutbox(OutboxDraft(accountID: harness.accountID, opType: .update, entityType: .cipher, entityID: "c-404", payloadJSON: payloadJSON, lastKnownRevisionDate: baseRevStr))
        try await harness.database.enqueueOutbox(OutboxDraft(accountID: harness.accountID, opType: .update, entityType: .cipher, entityID: "c-400", payloadJSON: payloadJSON, lastKnownRevisionDate: baseRevStr))
        try await harness.database.enqueueOutbox(OutboxDraft(accountID: harness.accountID, opType: .delete, entityType: .cipher, entityID: "c-del", payloadJSON: "{}"))

        await harness.api.setUpdateCipherHandler { id, req, _, _ in
            #expect(req.lastKnownRevisionDate != nil)
            switch id {
            case "c-409":
                throw NetworkingError.httpStatus(409, message: "Conflict", retryAfter: nil)
            case "c-404":
                throw NetworkingError.httpStatus(404, message: "Not Found", retryAfter: nil)
            case "c-400":
                throw NetworkingError.httpStatus(400, message: "Field name is required and exceeds maximum length", retryAfter: nil)
            default:
                throw NetworkingError.httpStatus(500, message: "Unexpected", retryAfter: nil)
            }
        }
        await harness.api.setDeleteCipherHandler { _, _, _ in
            throw NetworkingError.httpStatus(404, message: "Already deleted", retryAfter: nil)
        }

        let flushed = try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
        #expect(flushed == 1) // Only the idempotent 404 delete completed.

        let remaining = try await harness.database.outbox(accountID: harness.accountID)
        let issuesByEntity = Dictionary(uniqueKeysWithValues: remaining.map { ($0.entityID, $0.issue) })
        #expect(issuesByEntity["c-409"] == .updateConflict)
        #expect(issuesByEntity["c-404"] == .updateConflict)
        #expect(issuesByEntity["c-400"] == .validationRejected)
        #expect(issuesByEntity["c-del"] == nil)
        #expect(try await harness.database.cipher(id: "c-del", accountID: harness.accountID) == nil)
    }

    @Test("Incremental AutoFill identity publishing diffs only changed cipher and excludes trashed/archived/unreadable org items")
    func incrementalAutoFillIdentityDiffing() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let now = Date(timeIntervalSince1970: 1_767_225_600)
        let passkey = try harness.makeValidPasskey(
            rpID: "alpha.example.com",
            userName: "alice@alpha.example.com"
        )
        let activeCipher1 = try await harness.makeEncryptedLoginCipher(
            id: "c-1",
            name: "Alpha",
            username: "alice@alpha.example.com",
            password: "pw-1",
            totp: "JBSWY3DPEHPK3PXP",
            uris: ["https://alpha.example.com/signin"],
            passkeys: [passkey],
            revisionDate: now
        )
        let activeCipher2 = try await harness.makeEncryptedLoginCipher(
            id: "c-2",
            name: "Beta",
            username: "bob@beta.example.com",
            password: "pw-2",
            uris: ["https://beta.example.com"],
            revisionDate: now
        )
        let trashedCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-trashed",
            name: "Trashed",
            uris: ["https://trashed.example.com"],
            revisionDate: now,
            deletedDate: now
        )
        let archivedCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-archived",
            name: "Archived",
            uris: ["https://archived.example.com"],
            revisionDate: now,
            archivedDate: now
        )
        let missingOrgKey = try SymmetricCryptoKey.random()
        defer { missingOrgKey.erase() }
        let missingKeyOrgCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-missing-org",
            name: "Locked Org Item",
            uris: ["https://secret-org.example.com"],
            organizationID: "org-missing-key",
            revisionDate: now,
            usingKey: missingOrgKey
        )

        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(
                profile: profile,
                ciphers: [activeCipher1, activeCipher2, trashedCipher, archivedCipher, missingKeyOrgCipher]
            )
        }

        // Initial sync calls `replaceAll` with ONLY active, decryptable login identities:
        // c-1 -> password + oneTimeCode + passkey (3), c-2 -> password (1) => total 4.
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        let initialEvents = await harness.publisher.events
        #expect(initialEvents.count == 1)
        if case .replaceAll(let initialList) = initialEvents[0] {
            #expect(initialList.count == 4)
            #expect(initialList.filter { $0.kind == .password }.count == 2)
            #expect(initialList.filter { $0.kind == .oneTimeCode }.count == 1)
            #expect(initialList.filter { $0.kind == .passkey }.count == 1)
            #expect(!initialList.contains { $0.serviceIdentifier.contains("trashed") })
            #expect(!initialList.contains { $0.serviceIdentifier.contains("archived") })
            #expect(!initialList.contains { $0.serviceIdentifier.contains("secret-org") })

            // Verify recordIdentifier round-trips through CredentialRecordIdentifier.decode.
            for identity in initialList {
                let decodedCipherID = CredentialRecordIdentifier.decode(
                    identity.recordIdentifier,
                    expectedAccountID: harness.accountID,
                    expectedKind: identity.kind,
                    expectedServiceIdentifier: identity.serviceIdentifier,
                    expectedUser: identity.user
                )
                #expect(decodedCipherID == "c-1" || decodedCipherID == "c-2")
            }
        } else {
            Issue.record("Expected initial sync to call replaceAll")
        }

        await harness.publisher.resetEvents()

        // 1) Local single-cipher edit + `publishIncrementalDiff`:
        // Update ONLY c-2's username -> MUST call `applyIncremental` with ONLY c-2's old/new identity!
        let updatedCipher2 = try await harness.makeEncryptedLoginCipher(
            id: "c-2",
            name: "Beta",
            username: "bob.new@beta.example.com",
            password: "pw-2-updated",
            uris: ["https://beta.example.com"],
            revisionDate: now.addingTimeInterval(30)
        )
        let updatedCipher2Row = CipherRow(
            id: "c-2",
            accountID: harness.accountID,
            type: CipherType.login.rawValue,
            revisionDate: BitwardenJSON.formatISO8601Date(updatedCipher2.revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(now),
            encName: updatedCipher2.name.stringValue,
            encBlob: try CipherPayload(from: updatedCipher2).encodedJSON()
        )
        try await harness.database.upsertCiphers([updatedCipher2Row])

        let genBefore = await harness.engine.identityWriteGeneration(for: harness.accountID)
        await harness.engine.publishIncrementalDiff(
            accountID: harness.accountID,
            changedCipherIDs: ["c-2"]
        )
        let genAfter = await harness.engine.identityWriteGeneration(for: harness.accountID)
        #expect(genAfter > genBefore)

        let editEvents = await harness.publisher.events
        #expect(editEvents.count == 1)
        if case .applyIncremental(let added, let removed) = editEvents[0] {
            #expect(added.count == 1)
            #expect(added[0].user == "bob.new@beta.example.com")
            #expect(added[0].serviceIdentifier == "beta.example.com")
            #expect(removed.count == 1)
            #expect(removed[0].user == "bob@beta.example.com")
            #expect(removed[0].serviceIdentifier == "beta.example.com")
        } else {
            Issue.record("Expected publishIncrementalDiff to call applyIncremental, not replaceAll")
        }

        await harness.publisher.resetEvents()

        // 2) Subsequent full sync adding 1 new cipher (c-3) MUST call `applyIncremental` with ONLY c-3!
        let addedCipher3 = try await harness.makeEncryptedLoginCipher(
            id: "c-3",
            name: "Gamma",
            username: "carol@gamma.example.com",
            password: "pw-3",
            uris: ["https://gamma.example.com"],
            revisionDate: now.addingTimeInterval(60)
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [activeCipher1, updatedCipher2, addedCipher3])
        }
        _ = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )

        let syncDiffEvents = await harness.publisher.events
        #expect(syncDiffEvents.count == 1)
        if case .applyIncremental(let added, let removed) = syncDiffEvents[0] {
            #expect(removed.isEmpty)
            #expect(added.count == 1)
            #expect(added[0].serviceIdentifier == "gamma.example.com")
            #expect(added[0].user == "carol@gamma.example.com")
        } else {
            Issue.record("Expected subsequent sync to call applyIncremental with only the new cipher, not replaceAll")
        }

        // Total tracked store has 5 identities (3 from c-1, 1 from c-2, 1 from c-3).
        #expect(await harness.publisher.currentStore.count == 5)

        // 3) Trashing c-2 locally + `publishIncrementalDiff` removes ONLY c-2's identity!
        await harness.publisher.resetEvents()
        try await harness.database.setCipherVisibility(
            id: "c-2",
            accountID: harness.accountID,
            deletedDate: BitwardenJSON.formatISO8601Date(now.addingTimeInterval(90)),
            archivedDate: nil
        )
        await harness.engine.publishIncrementalDiff(
            accountID: harness.accountID,
            changedCipherIDs: ["c-2"]
        )
        let trashEvents = await harness.publisher.events
        #expect(trashEvents.count == 1)
        if case .applyIncremental(let added, let removed) = trashEvents[0] {
            #expect(added.isEmpty)
            #expect(removed.count == 1)
            #expect(removed[0].serviceIdentifier == "beta.example.com")
        } else {
            Issue.record("Expected trashing a cipher to call applyIncremental with removal only")
        }
        #expect(await harness.publisher.currentStore.count == 4)
    }

    @Test("Dirty sync listing suppresses .unconfirmedCreate reconciliation and HTTP 400 concurrency marks .updateConflict")
    func dirtyListingSkipsReconciliationAndHTTP400ConcurrencyMarksConflict() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let now = Date(timeIntervalSince1970: 1_767_225_600)
        let nowStr = BitwardenJSON.formatISO8601Date(now)
        try await harness.database.upsertAccount(
            AccountRow(id: harness.accountID, email: "alice@example.com", encUserKey: harness.protectedUserKey.stringValue)
        )

        let encName = try SymmetricCrypto.encrypt("Pending Create", using: harness.userKey)
        let outboxPayload = OutboxCipherPayload(
            type: .login,
            name: encName,
            payload: CipherPayload(login: LoginModel())
        )
        let localID = "local-dirty-test"
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .cipher,
                entityID: localID,
                payloadJSON: try outboxPayload.encodedJSON(),
                issue: .unconfirmedCreate
            ),
            localCipher: CipherRow(
                id: localID,
                accountID: harness.accountID,
                type: CipherType.login.rawValue,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: encName.stringValue,
                encBlob: try outboxPayload.payload.encodedJSON()
            )
        )

        let serverEcho = CipherResponse(
            id: "server-echo-1",
            type: .login,
            name: encName,
            login: LoginModel(),
            revisionDate: now
        )
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )

        // Sync listing contains a corrupt item (`droppedCipherErrors` non-empty) -> MUST NOT reconcile!
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(
                profile: profile,
                cipherResults: [
                    Failable(value: serverEcho),
                    Failable(error: "Corrupt item"),
                ],
                folderResults: [],
                collectionResults: [],
                sendResults: []
            )
        }
        let dirtyOutcome = try await harness.engine.syncIfNeeded(
            accountID: harness.accountID,
            lease: harness.lease,
            forceFullSync: true
        )
        #expect(dirtyOutcome.reconciledCreates == 0)
        #expect(try await harness.database.outbox(accountID: harness.accountID).count == 1)

        // Verify HTTP 400 with concurrency message marks `.updateConflict` while skipping parked rows.
        try await harness.database.upsertCiphers([
            CipherRow(id: "c-stale-400", accountID: harness.accountID, type: 1, revisionDate: nowStr, creationDate: nowStr, encName: encName.stringValue, encBlob: "{}"),
        ])
        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-stale-400",
                payloadJSON: try outboxPayload.encodedJSON(),
                lastKnownRevisionDate: nowStr
            )
        )
        await harness.api.setUpdateCipherHandler { _, _, _, _ in
            throw NetworkingError.httpStatus(400, message: "Cipher revision is outdated", retryAfter: nil)
        }

        let flushed = try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
        #expect(flushed == 0)
        // Direct delivery cannot override the dirty listing. Obtain independent
        // evidence for this item before exercising the server's HTTP 400 path.
        #expect(await harness.api.calls.allSatisfy { if case .updateCipher = $0 { false } else { true } })
        let stale = try await harness.makeEncryptedLoginCipher(id: "c-stale-400", name: "server", revisionDate: now)
        await harness.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [stale]) }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease, forceFullSync: true)
        #expect(await harness.api.calls.filter { if case .updateCipher = $0 { true } else { false } }.count == 1)
        let rows = try await harness.database.outbox(accountID: harness.accountID)
        let byID = Dictionary(uniqueKeysWithValues: rows.map { ($0.entityID, $0.issue) })
        #expect(byID[localID] == .unconfirmedCreate)
        #expect(byID["c-stale-400"] == .updateConflict)
    }

    @Test("flushOutbox flushes folder.create before lower-ID cipher.create and reverts pre-connect DNS/TCP errors")
    func outboxFolderBeforeCipherAndPreConnectRevert() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        try await harness.database.upsertAccount(
            AccountRow(
                id: harness.accountID,
                email: "alice@example.com",
                encUserKey: harness.protectedUserKey.stringValue
            )
        )

        let nowStr = BitwardenJSON.formatISO8601Date(Date(timeIntervalSince1970: 1_767_225_600))
        let localCipherID = "local-cipher-first"
        let localFolderID = "local-folder-second"
        let serverFolderID = "srv-folder-mapped"

        // Persist local folder and cipher rows (simulating: cipher created offline first,
        // folder created offline second, cipher moved into folder -> coalesced cipher.create keeps lower outbox id).
        let encCipherName = try SymmetricCrypto.encrypt("Offline Cipher", using: harness.userKey)
        let encFolderName = try SymmetricCrypto.encrypt("Offline Folder", using: harness.userKey)
        try await harness.database.upsertFolders([
            FolderRow(
                id: localFolderID,
                accountID: harness.accountID,
                encName: encFolderName.stringValue,
                revisionDate: nowStr
            ),
        ])
        try await harness.database.upsertCiphers([
            CipherRow(
                id: localCipherID,
                accountID: harness.accountID,
                type: CipherType.login.rawValue,
                folderID: localFolderID,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: encCipherName.stringValue,
                encBlob: "{}"
            ),
        ])

        let cipherDraft = OutboxCipherPayload(
            type: .login,
            name: encCipherName,
            folderId: localFolderID,
            payload: CipherPayload()
        )
        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .cipher,
                entityID: localCipherID,
                payloadJSON: try cipherDraft.encodedJSON()
            ),
            folderID: localFolderID
        )
        let folderDraft = OutboxFolderPayload(name: encFolderName)
        try await harness.database.enqueueOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .create,
                entityType: .folder,
                entityID: localFolderID,
                payloadJSON: try folderDraft.encodedJSON()
            )
        )

        actor OrderTracker {
            var events: [String] = []
            var receivedCipherFolderID: String?
            var failCipherOnce = true
            func record(_ event: String) { events.append(event) }
            func setFolderID(_ id: String?) { receivedCipherFolderID = id }
            func shouldFailCipher() -> Bool {
                if failCipherOnce {
                    failCipherOnce = false
                    return true
                }
                return false
            }
        }
        let tracker = OrderTracker()

        await harness.api.setCreateFolderHandler { request, _, _ in
            await tracker.record("folder.create")
            return FolderResponse(
                id: serverFolderID,
                name: request.name,
                revisionDate: Date(timeIntervalSince1970: 1_767_225_610)
            )
        }
        await harness.api.setCreateCipherHandler { request, _, _ in
            await tracker.record("cipher.create")
            await tracker.setFolderID(request.folderId)
            if await tracker.shouldFailCipher() {
                // Definite pre-connect TCP refusal must revert in_flight -> pending (not .unconfirmedCreate).
                throw NetworkingError.transport(
                    code: URLError.cannotConnectToHost.rawValue,
                    description: "Cannot connect to host"
                )
            }
            return CipherResponse(
                id: "srv-cipher-1",
                folderId: request.folderId,
                type: request.type,
                name: request.name,
                revisionDate: Date(timeIntervalSince1970: 1_767_225_620),
                creationDate: Date(timeIntervalSince1970: 1_767_225_620)
            )
        }

        // First flush: folder.create runs FIRST and succeeds; cipher.create hits pre-connect error and reverts cleanly.
        do {
            _ = try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
            Issue.record("Expected pre-connect transport error to propagate")
        } catch let error as NetworkingError {
            if case .transport(let code, _) = error {
                #expect(code == URLError.cannotConnectToHost.rawValue)
            } else {
                Issue.record("Unexpected NetworkingError: \(error)")
            }
        }

        let remainingAfterFirst = try await harness.database.outbox(accountID: harness.accountID)
        #expect(remainingAfterFirst.count == 1)
        #expect(remainingAfterFirst[0].entityID == localCipherID)
        #expect(remainingAfterFirst[0].issue == nil)
        let storedFolder = try await harness.database.outboxFolderID(
            id: remainingAfterFirst[0].id,
            accountID: harness.accountID
        )
        #expect(storedFolder == localFolderID)
        #expect(try await harness.database.resolveFolderID(localFolderID, accountID: harness.accountID) == serverFolderID)

        // Second flush after R10 retry deadline succeeds with mapped server folder UUID.
        harness.advanceClock(by: 5)
        let flushedSecond = try await harness.engine.flushOutbox(accountID: harness.accountID, lease: harness.lease)
        #expect(flushedSecond == 1)
        #expect(await tracker.events == ["folder.create", "cipher.create", "cipher.create"])
        #expect(await tracker.receivedCipherFolderID == serverFolderID)
        #expect(try await harness.database.outbox(accountID: harness.accountID).isEmpty)
    }

    @Test("Identity publishing preserves full URLs for .exact, .startsWith, and non-default-port .host URIs")
    func identityPublishingPreservesURLsForStrictURIMatchTypes() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let now = Date(timeIntervalSince1970: 1_767_225_600)
        let cipher = try await harness.makeEncryptedLoginCipher(
            id: "c-uri-modes",
            name: "Strict URI Modes",
            username: "alice@example.com",
            password: "pw-strict",
            uriEntries: [
                PlaintextUri(uri: "https://Portal.Example.COM/admin", match: .exact),
                PlaintextUri(uri: "https://apps.example.com/v2/billing", match: .startsWith),
                PlaintextUri(uri: "https://svc.example.com:8443/api", match: .host),
                PlaintextUri(uri: "https://plain.example.com/login", match: .host),
                PlaintextUri(uri: "https://normal.example.com/signin", match: .domain),
                PlaintextUri(uri: "https://never.example.com/secret", match: .never),
            ],
            revisionDate: now
        )
        let profile = ProfileResponse(
            id: harness.accountID,
            email: "alice@example.com",
            key: harness.protectedUserKey
        )
        await harness.api.setSyncHandler { _, _, _ in
            SyncResponse(profile: profile, ciphers: [cipher])
        }

        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)

        let published = await harness.engine.publishedIdentities(for: harness.accountID)
        let identifiers = Set(published.map(\.serviceIdentifier))
        #expect(identifiers == [
            "https://portal.example.com/admin",
            "https://apps.example.com/v2/billing",
            "https://svc.example.com:8443",
            "https://plain.example.com",
            "normal.example.com",
        ])

        for identity in published {
            let decoded = CredentialRecordIdentifier.decode(
                identity.recordIdentifier,
                expectedAccountID: harness.accountID,
                expectedKind: identity.kind,
                expectedServiceIdentifier: identity.serviceIdentifier,
                expectedUser: identity.user
            )
            #expect(decoded == "c-uri-modes")
        }

        // Verify SyncError redacts embedded EncString-shaped secrets in storage/keyring descriptions.
        let leakedEnc = "2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC=="
        let storageErr = SyncError.storage(.stepFailed("bad \(leakedEnc)"))
        #expect(storageErr.errorDescription?.contains(leakedEnc) == false)
        #expect(storageErr.errorDescription?.contains("<redacted>") == true)
    }
}
