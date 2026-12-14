import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Outbox Coalescing, Passkey Receipts, Send CAS & Utility Triggers")
struct OutboxPasskeyAndUtilityTests {
    @Test("Outbox coalesces create+update, create+delete, update+update, and update+delete cleanly")
    func outboxCoalescingRules() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("outbox.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x41)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        // 1. create + update -> single create with latest payload & folderID
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(accountID: "acct-1", opType: .create, entityType: .cipher, entityID: "local-1", payloadJSON: "{\"v\":1}"),
            folderID: "f-1",
            localCipher: TestDBFactory.makeCipher(id: "local-1", folderID: "f-1")
        )
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(accountID: "acct-1", opType: .update, entityType: .cipher, entityID: "local-1", payloadJSON: "{\"v\":2}", lastKnownRevisionDate: "rev-should-drop"),
            folderID: "f-2",
            localCipher: TestDBFactory.makeCipher(id: "local-1", folderID: "f-2")
        )

        let afterCreateUpdate = try await db.outbox(accountID: "acct-1")
        #expect(afterCreateUpdate.count == 1)
        #expect(afterCreateUpdate[0].opType == .create)
        #expect(afterCreateUpdate[0].payloadJSON == "{\"v\":2}")
        #expect(afterCreateUpdate[0].lastKnownRevisionDate == nil)
        #expect(try await db.outboxFolderID(id: afterCreateUpdate[0].id, accountID: "acct-1") == "f-2")

        // 2. create + delete -> cancels both outbox and local cipher
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(accountID: "acct-1", opType: .delete, entityType: .cipher, entityID: "local-1", payloadJSON: "{}")
        )
        #expect(try await db.outbox(accountID: "acct-1").isEmpty)
        #expect(try await db.cipher(id: "local-1", accountID: "acct-1") == nil)

        // 3. update + update -> preserves first lastKnownRevisionDate and first basePayloadJSON
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "srv-1")])
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "srv-1",
                payloadJSON: "{\"u\":1}",
                lastKnownRevisionDate: "2026-01-01T00:00:00Z",
                basePayloadJSON: "{\"base\":0}"
            ),
            folderID: "f-a",
            localCipher: TestDBFactory.makeCipher(id: "srv-1", folderID: "f-a")
        )
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "srv-1",
                payloadJSON: "{\"u\":2}",
                lastKnownRevisionDate: "2026-02-02T00:00:00Z",
                basePayloadJSON: "{\"base\":1}"
            ),
            folderID: "f-b",
            localCipher: TestDBFactory.makeCipher(id: "srv-1", folderID: "f-b")
        )
        let afterUpdateUpdate = try await db.outbox(accountID: "acct-1")
        #expect(afterUpdateUpdate.count == 1)
        #expect(afterUpdateUpdate[0].opType == .update)
        #expect(afterUpdateUpdate[0].payloadJSON == "{\"u\":2}")
        #expect(afterUpdateUpdate[0].lastKnownRevisionDate == "2026-01-01T00:00:00Z")
        #expect(afterUpdateUpdate[0].basePayloadJSON == "{\"base\":0}")
        #expect(try await db.outboxFolderID(id: afterUpdateUpdate[0].id, accountID: "acct-1") == "f-b")

        // 3b. applyMergedCipherOutbox CAS updates payload, basePayloadJSON, revision, and cipher atomically
        let mergedApplied = try await db.applyMergedCipherOutbox(
            expected: afterUpdateUpdate[0],
            mergedPayloadJSON: "{\"u\":3}",
            mergedFolderID: "f-merged",
            newLastKnownRevisionDate: "2026-03-03T00:00:00Z",
            newBasePayloadJSON: "{\"base\":remote}",
            mergedCipherRow: TestDBFactory.makeCipher(id: "srv-1", folderID: "f-merged")
        )
        #expect(mergedApplied == true)
        // Stale snapshot CAS must fail cleanly.
        let staleMerge = try await db.applyMergedCipherOutbox(
            expected: afterUpdateUpdate[0],
            mergedPayloadJSON: "{\"u\":4}",
            mergedFolderID: nil,
            newLastKnownRevisionDate: "2026-04-04T00:00:00Z",
            newBasePayloadJSON: "{\"base\":stale}",
            mergedCipherRow: TestDBFactory.makeCipher(id: "srv-1")
        )
        #expect(staleMerge == false)
        let afterMerge = try await db.outbox(accountID: "acct-1")
        #expect(afterMerge[0].payloadJSON == "{\"u\":3}")
        #expect(afterMerge[0].lastKnownRevisionDate == "2026-03-03T00:00:00Z")
        #expect(afterMerge[0].basePayloadJSON == "{\"base\":remote}")
        #expect(try await db.outboxFolderID(id: afterMerge[0].id, accountID: "acct-1") == "f-merged")
        #expect(try await db.cipher(id: "srv-1", accountID: "acct-1")?.folderID == "f-merged")

        // 4. update + delete -> collapses to single delete and deletes local cipher
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(accountID: "acct-1", opType: .delete, entityType: .cipher, entityID: "srv-1", payloadJSON: "{}")
        )
        let afterUpdateDelete = try await db.outbox(accountID: "acct-1")
        #expect(afterUpdateDelete.count == 1)
        #expect(afterUpdateDelete[0].opType == .delete)
        // A local working timestamp (or missing timestamp) is not a verified
        // base for a destructive write. Retain the prior confirmed ancestor.
        #expect(afterUpdateDelete[0].lastKnownRevisionDate == "2026-03-03T00:00:00Z")
        #expect(try await db.cipher(id: "srv-1", accountID: "acct-1") == nil)
        #expect(try await db.pendingEntityIDs(accountID: "acct-1", entityType: .cipher) == ["srv-1"])

        // 5. setOutboxIssue CAS and parkOutboxForChangedAccountKey
        let row = afterUpdateDelete[0]
        #expect(try await db.setOutboxIssue(expected: row, issue: .deleteConflict) == true)
        // Stale snapshot CAS must fail.
        #expect(try await db.setOutboxIssue(expected: row, issue: .validationRejected) == false)

        try await db.parkOutboxForChangedAccountKey(accountID: "acct-1")
        #expect(try await db.outbox(accountID: "acct-1").first?.issue == .accountKeyChanged)
    }

    @Test("finalizeOutboxWrite preserves the local ID, recent use and blind indexes and completes the passkey receipt")
    func finalizeOutboxWriteAndPasskeyReceiptReplaySafety() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("finalize.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x42)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        let placeholder = TestDBFactory.makeCipher(id: "local-pk-1")
        let draft = OutboxDraft(
            accountID: "acct-1",
            opType: .create,
            entityType: .cipher,
            entityID: "local-pk-1",
            payloadJSON: "{\"passkey\":true}"
        )

        // Stage pending receipt (simulating crash before completion bit is set)
        let staged = try await db.enqueueOutboxForPasskeyImport(
            receiptID: "receipt-1",
            accountID: "acct-1",
            operation: draft
        )
        #expect(staged == true)
        #expect(try await db.isPasskeyImportCompleted(id: "receipt-1", accountID: "acct-1") == false)
        try await db.upsertCiphers([placeholder])

        let token = Data([0xDE, 0xAD, 0xBE, 0xEF])
        try await db.replaceBlindIndexes(
            accountID: "acct-1",
            cipherID: "local-pk-1",
            entries: [BlindIndexEntry(scope: .rpID, tokenHash: token)]
        )
        try await db.recordUse(of: "local-pk-1", accountID: "acct-1", context: "passkey:example.com")

        let outboxID = try #require(try await db.outbox(accountID: "acct-1").first?.id)
        let serverCipher = TestDBFactory.makeCipher(
            id: "server-pk-100",
            revisionDate: "2026-03-01T00:00:00Z"
        )

        try await db.finalizeOutboxWrite(
            id: outboxID,
            accountID: "acct-1",
            localEntityID: "local-pk-1",
            serverCipher: serverCipher
        )

        #expect(try await db.outbox(accountID: "acct-1").isEmpty)
        #expect(try await db.cipher(id: "local-pk-1", accountID: "acct-1")?.revisionDate == serverCipher.revisionDate)
        #expect(try await db.cipher(id: "server-pk-100", accountID: "acct-1") == nil)
        #expect(try await db.resolveCipherID("local-pk-1", accountID: "acct-1") == "server-pk-100")
        #expect(try await db.recentItemIDs(accountID: "acct-1", limit: 10) == ["local-pk-1"])
        #expect(try await db.recentCredentialUses(accountID: "acct-1").first?.cipherID == "local-pk-1")
        #expect(try await db.cipherIDsMatchingBlindTokens(accountID: "acct-1", scope: .rpID, tokenHashes: [token]) == ["local-pk-1"])
        #expect(try await db.isPasskeyImportCompleted(id: "receipt-1", accountID: "acct-1") == true)

        // Replaying the passkey import after finalization must be a safe no-op!
        let replayed = try await db.enqueueOutboxForPasskeyImport(
            receiptID: "receipt-1",
            accountID: "acct-1",
            operation: draft,
            localCipher: placeholder
        )
        #expect(replayed == false)
        #expect(try await db.outbox(accountID: "acct-1").isEmpty)
        #expect(try await db.cipher(id: "local-pk-1", accountID: "acct-1")?.revisionDate == serverCipher.revisionDate)

        // Fresh atomic passkey import succeeds once and ignores immediate replay.
        let placeholder2 = TestDBFactory.makeCipher(id: "local-pk-2")
        let draft2 = OutboxDraft(
            accountID: "acct-1",
            opType: .create,
            entityType: .cipher,
            entityID: "local-pk-2",
            payloadJSON: "{\"passkey\":2}"
        )
        #expect(try await db.enqueueOutboxForPasskeyImport(
            receiptID: "receipt-2",
            accountID: "acct-1",
            operation: draft2,
            localCipher: placeholder2
        ) == true)
        #expect(try await db.isPasskeyImportCompleted(id: "receipt-2", accountID: "acct-1") == true)
        #expect(try await db.outbox(accountID: "acct-1").count == 1)

        #expect(try await db.enqueueOutboxForPasskeyImport(
            receiptID: "receipt-2",
            accountID: "acct-1",
            operation: draft2,
            localCipher: placeholder2
        ) == false)
        #expect(try await db.outbox(accountID: "acct-1").count == 1)
    }

    @Test("resolveCipherOutbox supports both Use Server and Keep Local Copy atomically")
    func resolveCipherOutboxModes() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("resolve.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x43)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-1", encName: "2.local|l|l")])
        _ = try await db.enqueueOutbox(OutboxDraft(
            accountID: "acct-1",
            opType: .update,
            entityType: .cipher,
            entityID: "c-1",
            payloadJSON: "{\"local\":1}",
            lastKnownRevisionDate: "2026-01-01T00:00:00Z",
            issue: .updateConflict
        ))

        let conflicted = try #require(try await db.outbox(accountID: "acct-1").first)
        let serverVersion = TestDBFactory.makeCipher(id: "c-1", revisionDate: "2026-02-01T00:00:00Z", encName: "2.srv|s|s")
        let localCopy = TestDBFactory.makeCipher(id: "c-1-copy", encName: "2.copy|c|c")
        let copyDraft = OutboxDraft(
            accountID: "acct-1",
            opType: .create,
            entityType: .cipher,
            entityID: "c-1-copy",
            payloadJSON: "{\"copy\":1}"
        )

        try await db.resolveCipherOutbox(
            expected: conflicted,
            serverCipher: serverVersion,
            copy: localCopy,
            copyOperation: copyDraft
        )

        #expect(try await db.cipher(id: "c-1", accountID: "acct-1")?.encName == "2.srv|s|s")
        #expect(try await db.cipher(id: "c-1-copy", accountID: "acct-1")?.encName == "2.copy|c|c")
        let remaining = try await db.outbox(accountID: "acct-1")
        #expect(remaining.count == 1)
        #expect(remaining[0].entityID == "c-1-copy")
        #expect(remaining[0].opType == .create)

        // Use Server on the copy outbox removes it cleanly.
        try await db.resolveCipherOutbox(expected: remaining[0], serverCipher: nil)
        #expect(try await db.outbox(accountID: "acct-1").isEmpty)
        #expect(try await db.cipher(id: "c-1-copy", accountID: "acct-1") == nil)
    }

    @Test("SendStore generation CAS and generator history trimming")
    func sendCacheCASAndGeneratorHistory() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("sends.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x44)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        #expect(try await db.sendCacheGeneration(accountID: "acct-1") == 0)
        #expect(try await db.completeCachedSends(accountID: "acct-1") == nil)

        let s1 = TestDBFactory.makeSendResponse(id: "s-1")
        let s2 = TestDBFactory.makeSendResponse(id: "s-2")

        let gen1 = try await db.cacheSends([s1], accountID: "acct-1", update: .completeListing, ifUnchangedSince: 0)
        #expect(gen1 == 1)
        #expect(try await db.completeCachedSends(accountID: "acct-1", ifUnchangedSince: 1)?.map(\.id) == ["s-1"])

        // Stale generation CAS returns nil and leaves cache untouched.
        let stale = try await db.cacheSends([s2], accountID: "acct-1", update: .completeListing, ifUnchangedSince: 0)
        #expect(stale == nil)

        let gen2 = try await db.cacheSends([s2], accountID: "acct-1", update: .mutation, ifUnchangedSince: 1)
        #expect(gen2 == 2)
        #expect(try await db.completeCachedSends(accountID: "acct-1")?.map(\.id) == ["s-1", "s-2"])

        try await db.evictSend(id: "s-1", accountID: "acct-1")
        #expect(try await db.sendCacheGeneration(accountID: "acct-1") == 3)
        #expect(try await db.completeCachedSends(accountID: "acct-1")?.map(\.id) == ["s-2"])

        try await db.clearSendCache(accountID: "acct-1")
        #expect(try await db.sendCacheGeneration(accountID: "acct-1") == 4)
        #expect(try await db.completeCachedSends(accountID: "acct-1") == nil)

        // Generator history keeps newest entries up to limit.
        for i in 1...5 {
            try await db.insertGeneration("enc-gen-\(i)", id: UUID(), accountID: "acct-1", limit: 3)
        }
        #expect(try await db.encryptedGenerationHistory(accountID: "acct-1") == ["enc-gen-5", "enc-gen-4", "enc-gen-3"])
        try await db.clearGenerationHistory(accountID: "acct-1")
        #expect(try await db.encryptedGenerationHistory(accountID: "acct-1").isEmpty)
    }

    @Test("SSH public identity cache is automatically invalidated by cipher and organization triggers")
    func sshPublicIdentityTriggerInvalidation() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("ssh-triggers.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x45)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-1", accountID: "acct-1", name: "Eng", encOrgKey: "4.orgkey-v1", status: 2, enabled: true),
            OrganizationRow(id: "org-2", accountID: "acct-1", name: "Ops", encOrgKey: "4.orgkey-ops", status: 2, enabled: true),
        ])

        let personalSSH = TestDBFactory.makeCipher(
            id: "ssh-personal",
            type: .sshKey,
            encName: "2.p1|p1|p1",
            encBlob: "{\"sshKey\":{}}"
        )
        let org1SSH = TestDBFactory.makeCipher(
            id: "ssh-org-1",
            type: .sshKey,
            organizationID: "org-1",
            encName: "2.o1|o1|o1",
            encBlob: "{\"sshKey\":{}}"
        )
        let org2SSH = TestDBFactory.makeCipher(
            id: "ssh-org-2",
            type: .sshKey,
            organizationID: "org-2",
            encName: "2.o2|o2|o2",
            encBlob: "{\"sshKey\":{}}"
        )
        try await db.upsertCiphers([personalSSH, org1SSH, org2SSH])

        try await db.replaceSSHPublicIdentities([
            SSHPublicIdentityRow(accountID: "acct-1", cipherID: "ssh-personal", name: "Personal", publicKey: "ssh-ed25519 AAAAP"),
            SSHPublicIdentityRow(accountID: "acct-1", cipherID: "ssh-org-1", name: "Eng Key", publicKey: "ssh-ed25519 AAAAE"),
            SSHPublicIdentityRow(accountID: "acct-1", cipherID: "ssh-org-2", name: "Ops Key", publicKey: "ssh-ed25519 AAAAO"),
        ], accountID: "acct-1")
        #expect(try await db.sshPublicIdentities(accountID: "acct-1").count == 3)

        // 1. Updating cipher's enc_blob invalidates ONLY that cipher's cached SSH identity.
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(
                id: "ssh-personal",
                type: .sshKey,
                encName: "2.p1|p1|p1",
                encBlob: "{\"sshKey\":{\"updated\":true}}"
            )
        ])
        #expect(Set(try await db.sshPublicIdentities(accountID: "acct-1").map(\.cipherID)) == ["ssh-org-1", "ssh-org-2"])

        // 2. Rotating org-1's enc_org_key invalidates ONLY org-1's SSH identity via trigger.
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-1", accountID: "acct-1", name: "Eng", encOrgKey: "4.orgkey-v2", status: 2, enabled: true),
        ])
        #expect(try await db.sshPublicIdentities(accountID: "acct-1").map(\.cipherID) == ["ssh-org-2"])

        // 3. Deleting org-2 invalidates org-2's SSH identity via trigger.
        try await db.deleteOrganization(id: "org-2", accountID: "acct-1")
        #expect(try await db.sshPublicIdentities(accountID: "acct-1").isEmpty)
    }

    @Test("finalizeOutboxWrite preserves a concurrently coalesced local edit instead of dropping it")
    func finalizeOutboxWritePreservesConcurrentCoalescedEdit() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("cas.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x49)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        let v1Cipher = TestDBFactory.makeCipher(id: "c-1", revisionDate: "2026-01-01T00:00:00Z", encName: "2.v1|v1|v1")
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "c-1",
                payloadJSON: "{\"version\":1}",
                lastKnownRevisionDate: "2026-01-01T00:00:00Z"
            ),
            localCipher: v1Cipher
        )
        let initialRow = try #require(try await db.outbox(accountID: "acct-1").first)

        // While PUT(V1) is in flight, a newer local edit V2 coalesces in place into the same row ID.
        let v2Cipher = TestDBFactory.makeCipher(id: "c-1", revisionDate: "2026-01-01T00:00:05Z", encName: "2.v2|v2|v2")
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "c-1",
                payloadJSON: "{\"version\":2}",
                lastKnownRevisionDate: "2026-01-01T00:00:00Z"
            ),
            localCipher: v2Cipher
        )

        // PUT(V1) completes and finalizes with expectedPayloadJSON == V1.
        let serverV1 = TestDBFactory.makeCipher(id: "c-1", revisionDate: "2026-01-01T00:01:00Z", encName: "2.v1|v1|v1")
        try await db.finalizeOutboxWrite(
            id: initialRow.id,
            accountID: "acct-1",
            localEntityID: "c-1",
            serverCipher: serverV1,
            blindIndexes: nil,
            expectedPayloadJSON: initialRow.payloadJSON
        )

        // Local cipher must retain V2 (not overwritten with V1) and outbox row must remain queued for V2.
        let persisted = try #require(try await db.cipher(id: "c-1", accountID: "acct-1"))
        #expect(persisted.encName == "2.v2|v2|v2")
        let remaining = try await db.outbox(accountID: "acct-1")
        #expect(remaining.count == 1)
        #expect(remaining[0].payloadJSON == "{\"version\":2}")
        #expect(remaining[0].lastKnownRevisionDate == "2026-01-01T00:01:00Z")
    }

    @Test("Folder acknowledgement preserves local cipher and outbox folder references")
    func finalizeFolderOutboxWritePreservesFolderReferences() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("folder-remap.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x4A)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        try await db.upsertFolders([
            FolderRow(id: "local-folder", accountID: "acct-1", encName: "2.work|iv|mac", revisionDate: "2026-01-01T00:00:00Z"),
        ])
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .create,
                entityType: .folder,
                entityID: "local-folder",
                payloadJSON: "{\"name\":\"2.work|iv|mac\"}"
            )
        )
        let folderOp = try #require(try await db.outbox(accountID: "acct-1").first)

        let cipherInFolder = TestDBFactory.makeCipher(id: "local-cipher", folderID: "local-folder")
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .create,
                entityType: .cipher,
                entityID: "local-cipher",
                payloadJSON: "{}"
            ),
            folderID: "local-folder",
            localCipher: cipherInFolder
        )
        let cipherOp = try #require(try await db.outbox(accountID: "acct-1").first { $0.entityType == OutboxEntityType.cipher })

        try await db.finalizeFolderOutboxWrite(
            expected: folderOp,
            serverFolder: FolderRow(
                id: "server-folder",
                accountID: "acct-1",
                encName: "2.work|iv|mac",
                revisionDate: "2026-01-01T00:02:00Z"
            )
        )

        #expect(try await db.folder(id: "local-folder", accountID: "acct-1") != nil)
        #expect(try await db.folder(id: "server-folder", accountID: "acct-1") == nil)
        #expect(try await db.cipher(id: "local-cipher", accountID: "acct-1")?.folderID == "local-folder")
        #expect(try await db.outboxFolderID(id: cipherOp.id, accountID: "acct-1") == "local-folder")
        #expect(try await db.resolveFolderID("local-folder", accountID: "acct-1") == "server-folder")
        try await db.finalizeFolderOutboxWrite(expected: folderOp, serverFolder: FolderRow(
            id: "server-folder", accountID: "acct-1", encName: "2.work|iv|mac", revisionDate: "2026-01-01T00:02:00Z"
        ))
        #expect(try await db.outbox(accountID: "acct-1") == [cipherOp])
    }

    @Test("finalizeFolderOutboxWrite clears folder_id when folder create was superseded by local delete")
    func finalizeFolderOutboxWriteSupersededByDeleteClearsReferences() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("folder-superseded-del.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x4B)
        )
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))

        try await db.upsertFolders([
            FolderRow(id: "local-folder", accountID: "acct-1", encName: "2.temp|iv|mac", revisionDate: "2026-01-01T00:00:00Z"),
        ])
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .create,
                entityType: .folder,
                entityID: "local-folder",
                payloadJSON: "{\"name\":\"2.temp|iv|mac\"}"
            )
        )
        let originalCreateOp = try #require(try await db.outbox(accountID: "acct-1").first)

        // Cipher references local-folder before the folder is deleted locally while create is in flight.
        let cipherInFolder = TestDBFactory.makeCipher(id: "local-cipher", folderID: "local-folder")
        try await db.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .create,
                entityType: .cipher,
                entityID: "local-cipher",
                payloadJSON: "{}"
            ),
            folderID: "local-folder",
            localCipher: cipherInFolder
        )
        let cipherOp = try #require(try await db.outbox(accountID: "acct-1").first { $0.entityType == OutboxEntityType.cipher })

        // Simulate concurrent local folder delete mutating the outbox row to op_type='delete' while POST was in flight.
        try await db.inTransaction { database in
            try database.deleteFolder(id: "local-folder", accountID: "acct-1")
            // Re-insert folder_id on cipher & outbox row as if queued concurrently before delete finalized.
            try database.upsertCiphers([cipherInFolder])
        }
        // Mark the folder outbox row as a superseded delete op (e.g. outbox row updated in place to delete).
        try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .delete,
                entityType: .folder,
                entityID: "local-folder",
                payloadJSON: "{}"
            )
        )
        let folderRows = try await db.outbox(accountID: "acct-1").filter { $0.entityType == .folder }
        let deleteOp = try #require(folderRows.last)
        let expectedCreateAtDeleteRow = OutboxRow(
            id: deleteOp.id,
            accountID: originalCreateOp.accountID,
            opType: .create,
            entityType: .folder,
            entityID: "local-folder",
            payloadJSON: originalCreateOp.payloadJSON,
            lastKnownRevisionDate: nil,
            issue: nil,
            createdAt: nil
        )

        try await db.finalizeFolderOutboxWrite(
            expected: expectedCreateAtDeleteRow,
            serverFolder: FolderRow(
                id: "server-folder-doomed",
                accountID: "acct-1",
                encName: "2.temp|iv|mac",
                revisionDate: "2026-01-01T00:02:00Z"
            )
        )

        // Ciphers and pending cipher outbox rows must NOT point to the doomed server folder ID!
        #expect(try await db.cipher(id: "local-cipher", accountID: "acct-1")?.folderID == nil)
        #expect(try await db.outboxFolderID(id: cipherOp.id, accountID: "acct-1") == nil)
        let remainingDelete = try #require(try await db.outbox(accountID: "acct-1").first { $0.id == deleteOp.id })
        #expect(remainingDelete.opType == .delete)
        #expect(remainingDelete.entityID == "local-folder")
        #expect(try await db.resolveFolderID(remainingDelete.entityID, accountID: "acct-1") == "server-folder-doomed")
    }
}
