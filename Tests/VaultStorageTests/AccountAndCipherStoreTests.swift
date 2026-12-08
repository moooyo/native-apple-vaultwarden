import Foundation
import Testing
import VaultProtocol
@testable import VaultStorage

@Suite("Multi-Account Isolation, Sessions & Cipher/Folder Store")
struct AccountAndCipherStoreTests {
    @Test("Multi-account sessions switch cleanly without singleton constraints and isolate data")
    func multiAccountIsolationAndSessionSwitching() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("multi.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x12)
        )

        let acctA = TestDBFactory.makeAccount(id: "acct-a", email: "a@example.com")
        let acctB = TestDBFactory.makeAccount(id: "acct-b", email: "b@example.com")
        try await db.upsertAccounts([acctA, acctB])

        #expect(try await db.allAccounts().map(\.id) == ["acct-a", "acct-b"])

        // Partial upsert must preserve existing KDF and URL fields via COALESCE.
        try await db.upsertAccount(AccountRow(id: "acct-a", revisionDate: "2026-02-01T00:00:00.000Z"))
        let updatedA = try await db.account(id: "acct-a")
        #expect(updatedA?.email == "a@example.com")
        #expect(updatedA?.kdfMemory == 64)
        #expect(updatedA?.revisionDate == "2026-02-01T00:00:00.000Z")

        let sessionA = AccountSessionRow(
            accountID: "acct-a",
            sessionID: UUID(),
            refreshToken: "rt-a-1",
            biometricEnvelope: Data([1, 2, 3, 4]),
            isActive: true,
            updatedAt: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let sessionB = AccountSessionRow(
            accountID: "acct-b",
            sessionID: UUID(),
            refreshToken: "rt-b-1",
            biometricEnvelope: Data([5, 6, 7, 8]),
            isActive: false,
            updatedAt: Date(timeIntervalSince1970: 1_700_000_100)
        )
        try await db.upsertSession(sessionA)
        try await db.upsertSession(sessionB)

        #expect(try await db.activeSession()?.accountID == "acct-a")
        #expect(try await db.allSessions().count == 2)

        // Switch active account to B.
        try await db.setActiveAccount(accountID: "acct-b")
        #expect(try await db.activeSession()?.accountID == "acct-b")
        #expect(try await db.session(accountID: "acct-a")?.isActive == false)
        #expect(try await db.session(accountID: "acct-b")?.isActive == true)

        // Refresh token CAS succeeds only when expectedToken and sessionID match.
        let casWrongToken = try await db.updateRefreshToken(
            "rt-b-2",
            accountID: "acct-b",
            sessionID: sessionB.sessionID,
            expectedToken: "wrong-token"
        )
        #expect(casWrongToken == false)

        let casRight = try await db.updateRefreshToken(
            "rt-b-2",
            accountID: "acct-b",
            sessionID: sessionB.sessionID,
            expectedToken: "rt-b-1"
        )
        #expect(casRight == true)
        #expect(try await db.session(accountID: "acct-b")?.refreshToken == "rt-b-2")

        // Biometric envelope is bound to (accountID, sessionID).
        #expect(try await db.biometricEnvelope(accountID: "acct-a", sessionID: sessionA.sessionID) == Data([1, 2, 3, 4]))
        #expect(try await db.biometricEnvelope(accountID: "acct-a", sessionID: UUID()) == nil)
        let bioUpdated = try await db.setBiometricEnvelope(Data([9, 9]), accountID: "acct-a", sessionID: sessionA.sessionID)
        #expect(bioUpdated == true)
        #expect(try await db.biometricEnvelope(accountID: "acct-a", sessionID: sessionA.sessionID) == Data([9, 9]))

        // Remembered devices are isolated per account.
        try await db.setRememberedDevice("dev-a", accountID: "acct-a")
        try await db.setRememberedDevice("dev-b", accountID: "acct-b")
        #expect(try await db.rememberedDevice(accountID: "acct-a") == "dev-a")
        #expect(try await db.rememberedDevice(accountID: "acct-b") == "dev-b")

        // Ciphers with identical IDs in different accounts remain completely isolated.
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "shared-id", accountID: "acct-a", encName: "2.a|a|a"),
            TestDBFactory.makeCipher(id: "shared-id", accountID: "acct-b", encName: "2.b|b|b"),
        ])
        #expect(try await db.cipher(id: "shared-id", accountID: "acct-a")?.encName == "2.a|a|a")
        #expect(try await db.cipher(id: "shared-id", accountID: "acct-b")?.encName == "2.b|b|b")

        // Deleting account A cascades its session, device token, and ciphers without affecting B.
        try await db.deleteAccount(id: "acct-a")
        #expect(try await db.account(id: "acct-a") == nil)
        #expect(try await db.session(accountID: "acct-a") == nil)
        #expect(try await db.rememberedDevice(accountID: "acct-a") == nil)
        #expect(try await db.ciphers(accountID: "acct-a").isEmpty)

        #expect(try await db.account(id: "acct-b")?.id == "acct-b")
        #expect(try await db.activeSession()?.accountID == "acct-b")
        #expect(try await db.ciphers(accountID: "acct-b").count == 1)
    }

    @Test("deleteFolder nullifies cipher.folder_id and outbox.folder_id cleanly without touching JSON")
    func deleteFolderNullifiesRelationalColumns() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("folders.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x23)
        )

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertFolders([
            FolderRow(id: "f-del", accountID: "acct-1", encName: "2.f1|f1|f1", revisionDate: "2026-01-01T00:00:00Z"),
            FolderRow(id: "f-keep", accountID: "acct-1", encName: "2.f2|f2|f2", revisionDate: "2026-01-02T00:00:00Z"),
        ])

        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "c-in-del", folderID: "f-del"),
            TestDBFactory.makeCipher(id: "c-in-keep", folderID: "f-keep"),
        ])

        let unblockedID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "c-in-del",
                payloadJSON: "{\"opaque\":\"not-touched\"}"
            ),
            folderID: "f-del"
        )
        let blockedID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .update,
                entityType: .cipher,
                entityID: "c-blocked",
                payloadJSON: "{\"opaque\":\"blocked\"}",
                issue: .updateConflict
            ),
            folderID: "f-del"
        )
        let keepFolderOutboxID = try await db.enqueueOutbox(
            OutboxDraft(
                accountID: "acct-1",
                opType: .create,
                entityType: .cipher,
                entityID: "c-keep-outbox",
                payloadJSON: "{\"opaque\":\"keep\"}"
            ),
            folderID: "f-keep"
        )

        try await db.deleteFolder(id: "f-del", accountID: "acct-1")

        #expect(try await db.folder(id: "f-del", accountID: "acct-1") == nil)
        #expect(try await db.folders(accountID: "acct-1").map(\.id) == ["f-keep"])
        #expect(try await db.cipher(id: "c-in-del", accountID: "acct-1")?.folderID == nil)
        #expect(try await db.cipher(id: "c-in-keep", accountID: "acct-1")?.folderID == "f-keep")

        // Relational outbox.folder_id is nullified for unblocked rows, payload JSON untouched.
        #expect(try await db.outboxFolderID(id: unblockedID, accountID: "acct-1") == nil)
        #expect(try await db.outboxFolderID(id: blockedID, accountID: "acct-1") == "f-del")
        #expect(try await db.outboxFolderID(id: keepFolderOutboxID, accountID: "acct-1") == "f-keep")
        let outboxRows = try await db.outbox(accountID: "acct-1")
        #expect(outboxRows.first(where: { $0.id == unblockedID })?.payloadJSON == "{\"opaque\":\"not-touched\"}")

        await #expect(throws: VaultStorageError.notFound) {
            try await db.deleteFolder(id: "f-del", accountID: "acct-1")
        }
    }

    @Test("Cipher scopes, organizations, collections, and attachments round-trip cleanly")
    func cipherScopesAndMetadataStores() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(
            databaseURL: dir.appendingPathComponent("metadata.sqlite"),
            passphrase: TestDBFactory.makePassphrase(0x24)
        )

        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-1", accountID: "acct-1", name: "Acme", encOrgKey: "4.abc", status: 2, enabled: true)
        ])
        try await db.upsertCollections([
            CollectionRow(id: "col-1", accountID: "acct-1", organizationID: "org-1", encName: "2.c|c|c")
        ])

        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "c-active", organizationID: "org-1"),
            TestDBFactory.makeCipher(id: "c-archived", archivedDate: "2026-01-05T00:00:00Z"),
            TestDBFactory.makeCipher(id: "c-trashed", deletedDate: "2026-01-06T00:00:00Z"),
        ])
        try await db.upsertAttachments([
            AttachmentRow(
                id: "att-1",
                accountID: "acct-1",
                cipherID: "c-active",
                encKey: "2.k|k|k",
                encFileName: "2.n|n|n",
                fileSize: 4096,
                url: "https://files.example.com/att-1"
            )
        ])

        #expect(try await db.ciphers(accountID: "acct-1", scope: .active).map(\.id) == ["c-active"])
        #expect(try await db.ciphers(accountID: "acct-1", scope: .archived).map(\.id) == ["c-archived"])
        #expect(try await db.ciphers(accountID: "acct-1", scope: .trashed).map(\.id) == ["c-trashed"])
        #expect(try await db.ciphers(accountID: "acct-1", scope: .all).count == 3)
        #expect(try await db.organizations(accountID: "acct-1").count == 1)
        #expect(try await db.collections(accountID: "acct-1").count == 1)
        #expect(try await db.attachments(accountID: "acct-1", cipherID: "c-active").first?.fileSize == 4096)

        // Visibility transition moves active cipher into trash.
        try await db.setCipherVisibility(
            id: "c-active",
            accountID: "acct-1",
            deletedDate: "2026-01-07T00:00:00Z",
            archivedDate: nil
        )
        #expect(try await db.ciphers(accountID: "acct-1", scope: .active).isEmpty)
        #expect(try await db.ciphers(accountID: "acct-1", scope: .trashed).count == 2)
    }
}
