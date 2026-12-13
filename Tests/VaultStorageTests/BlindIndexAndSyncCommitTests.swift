import Foundation
import SQLCipher
import Testing
import VaultCrypto
import VaultProtocol
@testable import VaultStorage

@Suite("BlindIndexStore O(1) Lookup & Atomic SyncCommitStore")
struct BlindIndexAndSyncCommitTests {
    @Test("Indexed blind-token lookup across 2,500 synthetic ciphers uses idx_blind_lookup")
    func blindIndexLookupAtScaleAndQueryPlan() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let dbURL = dir.appendingPathComponent("blind-scale.sqlite")
        let key = TestDBFactory.makePassphrase(0x31)

        let db = try VaultDatabase(databaseURL: dbURL, passphrase: key)
        try await db.upsertAccounts([
            TestDBFactory.makeAccount(id: "acct-1"),
            TestDBFactory.makeAccount(id: "acct-2", email: "other@example.com"),
        ])

        let symKey = try SymmetricCryptoKey.random()
        let blindKey = try BlindIndexKey(derivingFrom: symKey)

        let cipherCount = 2_500
        var batchCiphers: [CipherRow] = []
        batchCiphers.reserveCapacity(cipherCount + 2)
        var blindMap: [String: [BlindIndexEntry]] = [:]
        blindMap.reserveCapacity(cipherCount + 2)

        for index in 0..<cipherCount {
            let cipherID = String(format: "cipher-%04d", index)
            batchCiphers.append(TestDBFactory.makeCipher(
                id: cipherID,
                accountID: "acct-1",
                revisionDate: String(format: "2026-01-01T00:%02d:%02d.000Z", (index / 60) % 60, index % 60)
            ))
            let host = "service-\(index).example.org"
            let etld = "service-\(index).org"
            blindMap[cipherID] = [
                BlindIndexEntry(scope: .domain, tokenHash: try blindKey.token(scope: BlindIndexScope.domain.rawValue, value: host)),
                BlindIndexEntry(scope: .etldPlusOne, tokenHash: try blindKey.token(scope: BlindIndexScope.etldPlusOne.rawValue, value: etld)),
            ]
        }

        // Target cipher with RP ID and credential ID plus a trashed duplicate that should be excluded in .active queries.
        let targetDomain = "login.github.com"
        let targetETLD = "github.com"
        let targetRPID = "github.com"
        let targetCredID = "cred-xyz-999"

        batchCiphers.append(TestDBFactory.makeCipher(id: "target-live", accountID: "acct-1"))
        blindMap["target-live"] = [
            BlindIndexEntry(scope: .domain, tokenHash: try blindKey.token(scope: BlindIndexScope.domain.rawValue, value: targetDomain)),
            BlindIndexEntry(scope: .etldPlusOne, tokenHash: try blindKey.token(scope: BlindIndexScope.etldPlusOne.rawValue, value: targetETLD)),
            BlindIndexEntry(scope: .rpID, tokenHash: try blindKey.token(scope: BlindIndexScope.rpID.rawValue, value: targetRPID)),
            BlindIndexEntry(scope: .credentialID, tokenHash: try blindKey.token(scope: BlindIndexScope.credentialID.rawValue, value: targetCredID)),
        ]

        batchCiphers.append(TestDBFactory.makeCipher(
            id: "target-trashed",
            accountID: "acct-1",
            deletedDate: "2026-01-02T00:00:00.000Z"
        ))
        blindMap["target-trashed"] = [
            BlindIndexEntry(scope: .domain, tokenHash: try blindKey.token(scope: BlindIndexScope.domain.rawValue, value: targetDomain)),
        ]

        try await db.applySyncBatch(SyncBatch(
            accountID: "acct-1",
            upsertCiphers: batchCiphers,
            blindIndexesByCipherID: blindMap
        ))

        // Insert same blind token under acct-2 to verify cross-account isolation.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "other-acct-cipher", accountID: "acct-2")])
        try await db.replaceBlindIndexes(
            accountID: "acct-2",
            cipherID: "other-acct-cipher",
            entries: [
                BlindIndexEntry(scope: .domain, tokenHash: try blindKey.token(scope: BlindIndexScope.domain.rawValue, value: targetDomain)),
            ]
        )

        let domainToken = try blindKey.token(scope: BlindIndexScope.domain.rawValue, value: targetDomain)
        let rpToken = try blindKey.token(scope: BlindIndexScope.rpID.rawValue, value: targetRPID)
        let credToken = try blindKey.token(scope: BlindIndexScope.credentialID.rawValue, value: targetCredID)

        let matchedIDs = try await db.cipherIDsMatchingBlindTokens(
            accountID: "acct-1",
            scope: .domain,
            tokenHashes: [domainToken]
        )
        #expect(matchedIDs == ["target-live", "target-trashed"])

        let activeCiphers = try await db.ciphersMatchingBlindTokens(
            accountID: "acct-1",
            scope: .domain,
            tokenHashes: [domainToken]
        )
        #expect(activeCiphers.map(\.id) == ["target-live"])

        let rpMatches = try await db.ciphersMatchingBlindTokens(
            accountID: "acct-1",
            scope: .rpID,
            tokenHashes: [rpToken]
        )
        #expect(rpMatches.map(\.id) == ["target-live"])

        // Wrong scope must never match a token indexed under another scope.
        let wrongScope = try await db.cipherIDsMatchingBlindTokens(
            accountID: "acct-1",
            scope: .domain,
            tokenHashes: [credToken]
        )
        #expect(wrongScope.isEmpty)

        // Verify SQLite query planner uses `idx_blind_lookup` (no full table scan).
        var rawHandle: OpaquePointer?
        #expect(sqlite3_open_v2(dbURL.path, &rawHandle, SQLITE_OPEN_READONLY, nil) == SQLITE_OK)
        guard let handle = rawHandle else {
            Issue.record("Failed to open raw handle for EXPLAIN QUERY PLAN")
            return
        }
        defer { sqlite3_close_v2(handle) }
        key.withUnsafeBytes { bytes in
            _ = sqlite3_key(handle, bytes.baseAddress, Int32(bytes.count))
        }
        let explainSQL = """
        EXPLAIN QUERY PLAN
        SELECT DISTINCT cipher_id
        FROM cipher_blind_index
        WHERE account_id = 'acct-1' AND scope = 'domain' AND token_hash IN (X'01020304');
        """
        let explainStmt = try SQLiteStatement(db: handle, sql: explainSQL)
        var planDetails: [String] = []
        while try explainStmt.step() == .row {
            if let detail = explainStmt.text(at: 3) {
                planDetails.append(detail)
            }
        }
        #expect(planDetails.contains(where: { $0.contains("idx_blind_lookup") && $0.contains("token_hash=") }))
        #expect(!planDetails.contains(where: { $0.contains("SCAN") }))

        let explainJoinSQL = """
        EXPLAIN QUERY PLAN
        SELECT DISTINCT c.id
        FROM cipher_blind_index AS b
        CROSS JOIN cipher AS c ON c.account_id = b.account_id AND c.id = b.cipher_id
        WHERE b.account_id = 'acct-1' AND b.scope = 'domain' AND b.token_hash IN (X'01020304')
          AND c.deleted_date IS NULL AND c.archived_date IS NULL;
        """
        let explainJoinStmt = try SQLiteStatement(db: handle, sql: explainJoinSQL)
        var joinPlanDetails: [String] = []
        while try explainJoinStmt.step() == .row {
            if let detail = explainJoinStmt.text(at: 3) {
                joinPlanDetails.append(detail)
            }
        }
        #expect(joinPlanDetails.contains(where: { $0.contains("idx_blind_lookup") && $0.contains("token_hash=") }))
        #expect(!joinPlanDetails.contains(where: { $0.contains("SCAN") }))

        // Replacing blind indexes removes old tokens; deleting cipher cascades cleanly.
        try await db.replaceBlindIndexes(accountID: "acct-1", cipherID: "target-live", entries: [])
        #expect(try await db.ciphersMatchingBlindTokens(
            accountID: "acct-1",
            scope: .domain,
            tokenHashes: [domainToken]
        ).isEmpty)
        try await db.deleteCipher(id: "target-trashed", accountID: "acct-1")
        #expect(try await db.cipherIDsMatchingBlindTokens(
            accountID: "acct-1",
            scope: .domain,
            tokenHashes: [domainToken]
        ).isEmpty)
    }

    @Test("applySyncBatch commits all domain tables atomically in one transaction and rolls back cleanly on failure")
    func syncBatchAtomicityAndRollback() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("sync-batch.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x32)
        )

        // Seed initial state including a local unconfirmed create and an old organization/folder.
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-old", accountID: "acct-1", name: "OldOrg"),
        ])
        try await db.upsertFolders([
            FolderRow(id: "folder-old", accountID: "acct-1", encName: "2.o|o|o", revisionDate: "2026-01-01T00:00:00Z"),
        ])
        let localPlaceholder = TestDBFactory.makeCipher(id: "local-placeholder-1", folderID: "folder-old")
        try await db.upsertCiphers([
            localPlaceholder,
            TestDBFactory.makeCipher(id: "c-keep", folderID: "folder-old"),
            TestDBFactory.makeCipher(id: "c-to-delete"),
        ])
        let unconfirmedOutboxID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .create,
                entityType: .cipher,
                entityID: "local-placeholder-1",
                payloadJSON: "{}",
                issue: .unconfirmedCreate
            )
        )

        let blindToken = Data([0xAA, 0xBB, 0xCC, 0xDD])
        let sendResp = TestDBFactory.makeSendResponse(id: "send-1")

        // 1. Failing batch (blind index referencing non-existent cipher triggers FK violation):
        //    EVERY mutation in the batch must roll back completely!
        let failingBatch = SyncBatch(
            accountID: "acct-1",
            account: AccountRow(id: "acct-1", revisionDate: "2026-09-09T00:00:00Z"),
            organizations: [OrganizationRow(id: "org-new", accountID: "acct-1", name: "NewOrg")],
            collections: [CollectionRow(id: "col-new", accountID: "acct-1", organizationID: "org-new", encName: "2.c|c|c")],
            upsertFolders: [FolderRow(id: "folder-new", accountID: "acct-1", encName: "2.n|n|n", revisionDate: "2026-09-09T00:00:00Z")],
            deleteFolderIDs: ["folder-old"],
            unconfirmedCreateReconciliations: [
                SyncUnconfirmedCreateReconciliation(
                    outboxID: unconfirmedOutboxID,
                    localEntityID: "local-placeholder-1",
                    serverCipher: TestDBFactory.makeCipher(id: "server-id-1")
                )
            ],
            upsertCiphers: [TestDBFactory.makeCipher(id: "c-new")],
            deleteCipherIDs: ["c-to-delete"],
            blindIndexesByCipherID: [
                "nonexistent-cipher-id": [BlindIndexEntry(scope: .domain, tokenHash: blindToken)],
            ],
            sends: [sendResp],
            syncState: SyncStateRow(accountID: "acct-1", lastRevisionDate: "2026-09-09T00:00:00Z", lastSecurityStamp: "stamp-2", lastFullSyncAt: "2026-09-09T00:00:01Z")
        )

        do {
            try await db.applySyncBatch(failingBatch)
            Issue.record("Expected failing SyncBatch to throw constraintViolation")
        } catch let error as VaultStorageError {
            if case .constraintViolation = error {
                // expected
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        }

        // Verify zero partial state escaped from the rolled-back transaction!
        #expect(try await db.account(id: "acct-1")?.revisionDate == "2026-01-01T00:00:00.000Z")
        #expect(try await db.organizations(accountID: "acct-1").map(\.id) == ["org-old"])
        #expect(try await db.collections(accountID: "acct-1").isEmpty)
        #expect(try await db.folders(accountID: "acct-1").map(\.id) == ["folder-old"])
        #expect(try await db.cipher(id: "local-placeholder-1", accountID: "acct-1") != nil)
        #expect(try await db.cipher(id: "server-id-1", accountID: "acct-1") == nil)
        #expect(try await db.cipher(id: "c-new", accountID: "acct-1") == nil)
        #expect(try await db.cipher(id: "c-to-delete", accountID: "acct-1") != nil)
        #expect(try await db.outbox(accountID: "acct-1").count == 1)
        #expect(try await db.completeCachedSends(accountID: "acct-1") == nil)
        #expect(try await db.syncState(accountID: "acct-1") == nil)

        // 2. Valid batch commits all aggregates atomically.
        let validBatch = SyncBatch(
            accountID: "acct-1",
            account: AccountRow(id: "acct-1", revisionDate: "2026-09-09T00:00:00Z"),
            organizations: [OrganizationRow(id: "org-new", accountID: "acct-1", name: "NewOrg")],
            collections: [CollectionRow(id: "col-new", accountID: "acct-1", organizationID: "org-new", encName: "2.c|c|c")],
            upsertFolders: [FolderRow(id: "folder-new", accountID: "acct-1", encName: "2.n|n|n", revisionDate: "2026-09-09T00:00:00Z")],
            deleteFolderIDs: ["folder-old"],
            unconfirmedCreateReconciliations: [
                SyncUnconfirmedCreateReconciliation(
                    outboxID: unconfirmedOutboxID,
                    localEntityID: "local-placeholder-1",
                    serverCipher: TestDBFactory.makeCipher(id: "server-id-1")
                )
            ],
            upsertCiphers: [TestDBFactory.makeCipher(id: "c-new")],
            visibilityUpdates: [SyncCipherVisibilityUpdate(id: "c-keep", deletedDate: nil, archivedDate: "2026-09-09T00:00:00Z")],
            classificationUpdates: [SyncCipherClassificationUpdate(id: "c-new", folderID: "folder-new", favorite: true)],
            deleteCipherIDs: ["c-to-delete"],
            attachmentsByCipherID: [
                "c-new": [AttachmentRow(id: "att-new", accountID: "acct-1", cipherID: "c-new", fileSize: 128)],
            ],
            blindIndexesByCipherID: [
                "c-new": [BlindIndexEntry(scope: .domain, tokenHash: blindToken)],
            ],
            sends: [sendResp],
            syncState: SyncStateRow(
                accountID: "acct-1",
                lastRevisionDate: "2026-09-09T00:00:00Z",
                lastSecurityStamp: "stamp-2",
                lastFullSyncAt: "2026-09-09T00:00:01Z"
            )
        )

        try await db.applySyncBatch(validBatch)

        #expect(try await db.account(id: "acct-1")?.revisionDate == "2026-09-09T00:00:00Z")
        #expect(try await db.organizations(accountID: "acct-1").map(\.id) == ["org-new"])
        #expect(try await db.collections(accountID: "acct-1").map(\.id) == ["col-new"])
        #expect(try await db.folders(accountID: "acct-1").map(\.id) == ["folder-new"])
        #expect(try await db.cipher(id: "local-placeholder-1", accountID: "acct-1") == nil)
        #expect(try await db.cipher(id: "server-id-1", accountID: "acct-1") != nil)
        #expect(try await db.resolveCipherID("local-placeholder-1", accountID: "acct-1") == "server-id-1")
        #expect(try await db.cipher(id: "c-keep", accountID: "acct-1")?.archivedDate == "2026-09-09T00:00:00Z")
        #expect(try await db.cipher(id: "c-keep", accountID: "acct-1")?.folderID == nil)
        #expect(try await db.cipher(id: "c-new", accountID: "acct-1")?.folderID == "folder-new")
        #expect(try await db.cipher(id: "c-new", accountID: "acct-1")?.favorite == true)
        #expect(try await db.cipher(id: "c-to-delete", accountID: "acct-1") == nil)
        #expect(try await db.attachments(accountID: "acct-1", cipherID: "c-new").map(\.id) == ["att-new"])
        #expect(try await db.cipherIDsMatchingBlindTokens(accountID: "acct-1", scope: .domain, tokenHashes: [blindToken]) == ["c-new"])
        #expect(try await db.outbox(accountID: "acct-1").isEmpty)
        #expect(try await db.completeCachedSends(accountID: "acct-1")?.map(\.id) == ["send-1"])
        #expect(try await db.syncState(accountID: "acct-1")?.lastSecurityStamp == "stamp-2")
    }
}
