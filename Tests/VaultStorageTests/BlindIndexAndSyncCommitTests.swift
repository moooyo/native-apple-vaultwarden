import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Atomic SyncCommitStore")
struct BlindIndexAndSyncCommitTests {
    @Test("applySyncBatch commits all domain tables atomically in one transaction and rolls back cleanly on failure")
    func syncBatchAtomicityAndRollback() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("sync-batch.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x32)
        )

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-old", accountID: "acct-1", name: "OldOrg"),
        ])
        try await db.upsertFolders([
            FolderRow(id: "folder-old", accountID: "acct-1", encName: "2.o|o|o", revisionDate: "2026-01-01T00:00:00Z"),
        ])
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "c-keep", folderID: "folder-old"),
            TestDBFactory.makeCipher(id: "c-to-delete"),
        ])

        let sendResp = TestDBFactory.makeSendResponse(id: "send-1")

        // 1. Failing batch (attachment referencing non-existent cipher triggers FK violation):
        //    EVERY mutation in the batch must roll back completely!
        let failingBatch = SyncBatch(
            accountID: "acct-1",
            account: AccountRow(id: "acct-1", revisionDate: "2026-09-09T00:00:00Z"),
            organizations: [OrganizationRow(id: "org-new", accountID: "acct-1", name: "NewOrg")],
            collections: [CollectionRow(id: "col-new", accountID: "acct-1", organizationID: "org-new", encName: "2.c|c|c")],
            upsertFolders: [FolderRow(id: "folder-new", accountID: "acct-1", encName: "2.n|n|n", revisionDate: "2026-09-09T00:00:00Z")],
            deleteFolderIDs: ["folder-old"],
            upsertCiphers: [TestDBFactory.makeCipher(id: "c-new")],
            deleteCipherIDs: ["c-to-delete"],
            attachmentsByCipherID: [
                "nonexistent-cipher-id": [AttachmentRow(id: "att-bad", accountID: "acct-1", cipherID: "nonexistent-cipher-id", fileSize: 1)],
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
        #expect(try await db.cipher(id: "c-new", accountID: "acct-1") == nil)
        #expect(try await db.cipher(id: "c-to-delete", accountID: "acct-1") != nil)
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
            upsertCiphers: [TestDBFactory.makeCipher(id: "c-new")],
            visibilityUpdates: [SyncCipherVisibilityUpdate(id: "c-keep", deletedDate: nil, archivedDate: "2026-09-09T00:00:00Z")],
            classificationUpdates: [SyncCipherClassificationUpdate(id: "c-new", folderID: "folder-new", favorite: true)],
            deleteCipherIDs: ["c-to-delete"],
            attachmentsByCipherID: [
                "c-new": [AttachmentRow(id: "att-new", accountID: "acct-1", cipherID: "c-new", fileSize: 128)],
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
        #expect(try await db.cipher(id: "c-keep", accountID: "acct-1")?.archivedDate == "2026-09-09T00:00:00Z")
        #expect(try await db.cipher(id: "c-keep", accountID: "acct-1")?.folderID == nil)
        #expect(try await db.cipher(id: "c-new", accountID: "acct-1")?.folderID == "folder-new")
        #expect(try await db.cipher(id: "c-new", accountID: "acct-1")?.favorite == true)
        #expect(try await db.cipher(id: "c-to-delete", accountID: "acct-1") == nil)
        #expect(try await db.attachments(accountID: "acct-1", cipherID: "c-new").map(\.id) == ["att-new"])
        #expect(try await db.completeCachedSends(accountID: "acct-1")?.map(\.id) == ["send-1"])
        #expect(try await db.syncState(accountID: "acct-1")?.lastSecurityStamp == "stamp-2")
    }
}
