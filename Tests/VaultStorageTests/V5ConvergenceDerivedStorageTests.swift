import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence derived storage invalidation and rollback")
struct V5ConvergenceDerivedStorageTests {
    private func makeFixture() async throws -> (dir: URL, key: Data, db: VaultDatabase) {
        let dir = try TestDBFactory.makeTempDirectory()
        let key = TestDBFactory.makePassphrase(0xF1)
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("derived.sqlite"), passphrase: key)
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-1"))
        return (dir, key, db)
    }

    @Test func pendingFlagsInvalidateSearchButNotCredentialTargets() async throws {
        let (dir, _, db) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let id = "acct-1"
        let command = OutboxDraft(accountID: id, opType: .update, entityType: .cipher, entityID: "item", payloadJSON: "{}")
        let rowID = try await db.enqueueOutbox(command)
        let row = try #require(try await db.outbox(accountID: id).first)
        let before = try await db.committedSearchRevision(accountID: id)
        #expect(try await db.setOutboxIssue(expected: row, issue: .updateConflict))
        #expect(try await db.committedSearchRevision(accountID: id) == before + 1)
        #expect(try await !db.setOutboxIssue(expected: row, issue: .validationRejected))
        #expect(try await db.committedSearchRevision(accountID: id) == before + 1)
        try await db.clearOutbox(id: rowID, accountID: id)
        #expect(try await db.committedSearchRevision(accountID: id) == before + 2)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)
        try await db.suspendAndClose()
    }

    @Test("Producer-to-target invalidation matrix covers folders, collections, attachments, orgs, domains, recents, status, and cipher lifecycle")
    func producerToTargetMatrix() async throws {
        let (dir, _, db) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let id = "acct-1"

        // 1. Folder create and rename advance source & search revisions without dirtying external targets.
        try await db.upsertFolders([
            FolderRow(id: "f-1", accountID: id, encName: "2.a|b|c", revisionDate: "2026-01-01T00:00:00.000Z"),
        ])
        let afterFolderCreate = try await db.vaultRevisionState(accountID: id)
        #expect(afterFolderCreate.revision == 1)
        #expect(try await db.searchRequiredRevision(accountID: id) == 1)
        #expect(try await db.committedSearchRevision(accountID: id) == 1)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        try await db.upsertFolders([
            FolderRow(id: "f-1", accountID: id, encName: "2.d|e|f", revisionDate: "2026-01-01T01:00:00.000Z"),
        ])
        #expect(try await db.vaultRevisionState(accountID: id).revision == 2)
        #expect(try await db.searchRequiredRevision(accountID: id) == 2)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        // 2. Collection upsert advances source & search revisions without dirtying external targets.
        try await db.upsertCollections([
            CollectionRow(id: "col-1", accountID: id, organizationID: "org-1", encName: "2.c|d|e"),
        ])
        #expect(try await db.vaultRevisionState(accountID: id).revision == 3)
        #expect(try await db.searchRequiredRevision(accountID: id) == 3)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        // 3. Cipher insert in folder dirties snapshot + OS store + search (not SSH or recents).
        try await db.upsertCiphers([
            TestDBFactory.makeCipher(id: "c-1", accountID: id, type: .login, folderID: "f-1"),
            TestDBFactory.makeCipher(id: "c-2", accountID: id, type: .login, folderID: "f-1"),
        ])
        let afterCiphers = try await db.vaultRevisionState(accountID: id)
        #expect(afterCiphers.revision == 4)
        #expect(try await db.searchRequiredRevision(accountID: id) == 4)
        #expect(Set(try await db.pendingProjectionTargets(accountID: id).keys) == [.autofillSnapshot, .osCredentialStore])
        try await db.advanceProjectionCursor(accountID: id, target: .autofillSnapshot, appliedRevision: 4)
        try await db.advanceProjectionCursor(accountID: id, target: .osCredentialStore, appliedRevision: 4)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        // 4. Folder deletion detaches ciphers and advances source & search only; no-op delete does not bump.
        try await db.deleteFolder(id: "f-1", accountID: id)
        #expect(try await db.cipher(id: "c-1", accountID: id)?.folderID == nil)
        #expect(try await db.vaultRevisionState(accountID: id).revision == 5)
        #expect(try await db.searchRequiredRevision(accountID: id) == 5)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        try await db.inTransaction { store in
            try store.deleteFolderInCurrentTransaction(id: "missing-folder", accountID: id, requireExisting: false)
        }
        #expect(try await db.vaultRevisionState(accountID: id).revision == 5)

        // 5. Attachment upsert, replace (including empty clear), and delete advance source & search only.
        let att1 = AttachmentRow(id: "att-1", accountID: id, cipherID: "c-1", encKey: nil, encFileName: "2.x|y|z", fileSize: 10, url: nil)
        try await db.upsertAttachments([att1])
        #expect(try await db.searchRequiredRevision(accountID: id) == 6)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        try await db.replaceAttachments(accountID: id, cipherID: "c-1", rows: [])
        #expect(try await db.searchRequiredRevision(accountID: id) == 7)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        try await db.upsertAttachments([att1])
        #expect(try await db.searchRequiredRevision(accountID: id) == 8)
        try await db.deleteAttachment(id: "att-1", cipherID: "c-1", accountID: id)
        #expect(try await db.searchRequiredRevision(accountID: id) == 9)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        // 6. Command status-only invalidation advances source & search without credential rebuilds.
        let statusRev = try await db.bumpSourceRevision(accountID: id)
        #expect(statusRev == 10)
        #expect(try await db.searchRequiredRevision(accountID: id) == 10)
        #expect(try await db.pendingProjectionTargets(accountID: id).isEmpty)

        // 7. Equivalent domains advance ONLY .autofillSnapshot with a structural rebuild marker, not search.
        try await db.setEquivalentDomains(accountID: id, equivalentDomains: [["a.example", "b.example"]])
        #expect(try await db.vaultRevisionState(accountID: id).revision == 11)
        #expect(try await db.searchRequiredRevision(accountID: id) == 10)
        #expect(try await db.committedSearchRevision(accountID: id) == 10)
        #expect(Set(try await db.pendingProjectionTargets(accountID: id).keys) == [.autofillSnapshot])
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
        #expect(try await db.projectionDelta(accountID: id, target: .autofillSnapshot, through: 11) == nil)
        try await db.advanceProjectionCursor(accountID: id, target: .autofillSnapshot, appliedRevision: 11)

        // 8. Recent use only advances ONLY .autofillRecents, not search or credentials.
        try await db.recordUse(of: "c-1", accountID: id, context: "fill")
        #expect(try await db.vaultRevisionState(accountID: id).revision == 12)
        #expect(try await db.searchRequiredRevision(accountID: id) == 10)
        #expect(try await db.committedSearchRevision(accountID: id) == 10)
        #expect(Set(try await db.pendingProjectionTargets(accountID: id).keys) == [.autofillRecents])
        try await db.advanceProjectionCursor(accountID: id, target: .autofillRecents, appliedRevision: 12)

        // 9. Editing an active recently-used cipher does NOT dirty .autofillRecents, but trashing/restoring/deleting it DOES.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-1", accountID: id, favorite: true)])
        #expect(Set(try await db.pendingProjectionTargets(accountID: id).keys) == [.autofillSnapshot, .osCredentialStore])
        try await db.advanceProjectionCursor(accountID: id, target: .autofillSnapshot, appliedRevision: 13)
        try await db.advanceProjectionCursor(accountID: id, target: .osCredentialStore, appliedRevision: 13)

        // Trashing a cipher NOT in recent_use does NOT dirty .autofillRecents.
        try await db.setCipherVisibility(id: "c-2", accountID: id, deletedDate: "2026-01-02T00:00:00.000Z", archivedDate: nil)
        #expect(try await db.pendingProjectionTargets(accountID: id)[.autofillRecents] == nil)
        for t in ProjectionTarget.allCases {
            try await db.advanceProjectionCursor(accountID: id, target: t, appliedRevision: 14)
        }

        // Trashing a cipher IN recent_use via setCipherVisibility DOES dirty .autofillRecents.
        try await db.setCipherVisibility(id: "c-1", accountID: id, deletedDate: "2026-01-02T00:00:00.000Z", archivedDate: nil)
        #expect(try await db.pendingProjectionTargets(accountID: id)[.autofillRecents] == 15)
        for t in ProjectionTarget.allCases {
            try await db.advanceProjectionCursor(accountID: id, target: t, appliedRevision: 15)
        }

        // Restoring a cipher IN recent_use via upsertCiphers DOES dirty .autofillRecents.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-1", accountID: id, deletedDate: nil)])
        #expect(try await db.pendingProjectionTargets(accountID: id)[.autofillRecents] == 16)
        for t in ProjectionTarget.allCases {
            try await db.advanceProjectionCursor(accountID: id, target: t, appliedRevision: 16)
        }

        // Deleting a cipher IN recent_use DOES dirty .autofillRecents.
        try await db.deleteCipher(id: "c-1", accountID: id)
        #expect(try await db.pendingProjectionTargets(accountID: id)[.autofillRecents] == 17)
        for t in ProjectionTarget.allCases {
            try await db.advanceProjectionCursor(accountID: id, target: t, appliedRevision: 17)
        }

        // 10. Changing an SSH key cipher to another type still dirties .sshIdentities.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-ssh", accountID: id, type: .sshKey)])
        #expect(try await db.pendingProjectionTargets(accountID: id)[.sshIdentities] == 18)
        for t in ProjectionTarget.allCases {
            try await db.advanceProjectionCursor(accountID: id, target: t, appliedRevision: 18)
        }
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-ssh", accountID: id, type: .secureNote)])
        #expect(try await db.pendingProjectionTargets(accountID: id)[.sshIdentities] == 19)
        for t in ProjectionTarget.allCases {
            try await db.advanceProjectionCursor(accountID: id, target: t, appliedRevision: 19)
        }

        // 11. Organization upsert and delete record structural rebuild obligations across all cipher projections.
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-1", accountID: id, name: "Org", encOrgKey: "2.k|k|k", status: 2, enabled: true),
        ])
        let afterOrg = try await db.pendingProjectionTargets(accountID: id)
        #expect(Set(afterOrg.keys) == [.autofillSnapshot, .sshIdentities, .osCredentialStore])
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .osCredentialStore))
        #expect(try await db.searchRequiredRevision(accountID: id) == 20)
        for t in ProjectionTarget.allCases {
            try await db.advanceProjectionCursor(accountID: id, target: t, appliedRevision: 20)
        }

        try await db.deleteOrganization(id: "org-1", accountID: id)
        #expect(Set(try await db.pendingProjectionTargets(accountID: id).keys) == [.autofillSnapshot, .sshIdentities, .osCredentialStore])
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .osCredentialStore))
        #expect(try await db.searchRequiredRevision(accountID: id) == 21)

        // 12. One outer SQL transaction combining multiple mutations advances revision exactly once.
        let beforeCombined = try await db.vaultRevisionState(accountID: id).revision
        try await db.inTransaction { store in
            try store.upsertFoldersInCurrentTransaction([
                FolderRow(id: "f-combo", accountID: id, encName: "2.a|b|c", revisionDate: "2026-01-03T00:00:00.000Z"),
            ])
            try store.upsertCiphersInCurrentTransaction([
                TestDBFactory.makeCipher(id: "c-combo", accountID: id, folderID: "f-combo"),
            ])
            try store.upsertCollectionsInCurrentTransaction([
                CollectionRow(id: "col-combo", accountID: id, organizationID: "org-2", encName: "2.a|b|c"),
            ])
            try store.upsertAttachmentsInCurrentTransaction([
                AttachmentRow(id: "att-combo", accountID: id, cipherID: "c-combo", encKey: nil, encFileName: "2.a|b|c", fileSize: 1, url: nil),
            ])
        }
        #expect(try await db.vaultRevisionState(accountID: id).revision == beforeCombined + 1)
        #expect(try await db.searchRequiredRevision(accountID: id) == beforeCombined + 1)
        try await db.suspendAndClose()
    }

    @Test("Outer and nested savepoint rollbacks restore revision, search watermark, and change journal across reopen")
    func savepointAndOuterRollbackAcrossReopen() async throws {
        let (dir, key, db) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        try await db.upsertAccount(TestDBFactory.makeAccount(id: "acct-2", email: "second@example.com"))

        // Establish baseline rev 1 for acct-1.
        try await db.upsertFolders([
            FolderRow(id: "f-base", accountID: "acct-1", encName: "2.a|b|c", revisionDate: "2026-01-01T00:00:00.000Z"),
        ])
        #expect(try await db.committedRevision(accountID: "acct-1") == 1)
        #expect(try await db.committedSearchRevision(accountID: "acct-1") == 1)

        // Case A: Outer transaction rollback leaves zero trace.
        do {
            try await db.inTransaction { store in
                try store.upsertFoldersInCurrentTransaction([
                    FolderRow(id: "f-aborted", accountID: "acct-1", encName: "2.x|y|z", revisionDate: "2026-01-02T00:00:00.000Z"),
                ])
                try store.upsertCiphersInCurrentTransaction([
                    TestDBFactory.makeCipher(id: "c-aborted", accountID: "acct-1"),
                ])
                throw VaultStorageError.suspended
            }
            Issue.record("Expected outer transaction failure")
        } catch VaultStorageError.suspended {}

        #expect(try await db.folder(id: "f-aborted", accountID: "acct-1") == nil)
        #expect(try await db.cipher(id: "c-aborted", accountID: "acct-1") == nil)
        #expect(try await db.vaultRevisionState(accountID: "acct-1").revision == 1)
        #expect(try await db.committedRevision(accountID: "acct-1") == 1)
        #expect(try await db.committedSearchRevision(accountID: "acct-1") == 1)
        #expect(try await db.pendingProjectionTargets(accountID: "acct-1").isEmpty)

        // Case B: Savepoint mutating acct-1 rolls back while outer transaction commits acct-2.
        try await db.inTransaction { store in
            do {
                try store.inTransaction { nested in
                    try nested.upsertCiphersInCurrentTransaction([
                        TestDBFactory.makeCipher(id: "c-sp-fail", accountID: "acct-1"),
                    ])
                    throw VaultStorageError.notFound
                }
            } catch VaultStorageError.notFound {}

            try store.upsertFoldersInCurrentTransaction([
                FolderRow(id: "f-a2", accountID: "acct-2", encName: "2.a|b|c", revisionDate: "2026-01-02T00:00:00.000Z"),
            ])
        }
        #expect(try await db.vaultRevisionState(accountID: "acct-1").revision == 1)
        #expect(try await db.committedRevision(accountID: "acct-1") == 1)
        #expect(try await db.committedSearchRevision(accountID: "acct-1") == 1)
        #expect(try await db.pendingProjectionTargets(accountID: "acct-1").isEmpty)
        #expect(try await db.committedRevision(accountID: "acct-2") == 1)

        // Case C: Outer transaction commits folder for acct-1 (rev 2, source-only), while nested
        // savepoint mutating cipher for acct-1 rolls back its external projection targets & journal rows.
        try await db.inTransaction { store in
            try store.upsertFoldersInCurrentTransaction([
                FolderRow(id: "f-outer", accountID: "acct-1", encName: "2.o|u|t", revisionDate: "2026-01-03T00:00:00.000Z"),
            ])
            do {
                try store.inTransaction { nested in
                    try nested.upsertCiphersInCurrentTransaction([
                        TestDBFactory.makeCipher(id: "c-inner", accountID: "acct-1", folderID: "f-outer"),
                    ])
                    throw VaultStorageError.notFound
                }
            } catch VaultStorageError.notFound {}
        }

        func verifyPostSavepointState() async throws {
            let state = try await db.vaultRevisionState(accountID: "acct-1")
            #expect(state.revision == 2)
            #expect(state.autofillSnapshotRevision == 0)
            #expect(state.osCredentialStoreRevision == 0)
            #expect(try await db.searchRequiredRevision(accountID: "acct-1") == 2)
            #expect(try await db.committedRevision(accountID: "acct-1") == 2)
            #expect(try await db.committedSearchRevision(accountID: "acct-1") == 2)
            #expect(try await db.pendingProjectionTargets(accountID: "acct-1").isEmpty)
            #expect(try await db.folder(id: "f-outer", accountID: "acct-1") != nil)
            #expect(try await db.cipher(id: "c-inner", accountID: "acct-1") == nil)
            #expect(try await db.projectionDelta(accountID: "acct-1", target: .autofillSnapshot, through: 2) == nil)
            let externalJournalCount = try await db.inTransaction { store in
                let stmt = try store.prepare("""
                SELECT count(*) FROM projection_change
                WHERE account_id = 'acct-1' AND target != 'search_index';
                """)
                guard try stmt.step() == .row else { throw VaultStorageError.notFound }
                return stmt.int(at: 0) ?? -1
            }
            #expect(externalJournalCount == 0)
            #expect(try await db.searchJournalHasRebuildMarker(accountID: "acct-1"))
        }

        try await verifyPostSavepointState()
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)
        try await verifyPostSavepointState()
        try await db.suspendAndClose()
    }

    @Test("Rebuild markers survive subsequent edits, old prefix pruning, and reopen; cursors never exceed required")
    func rebuildMarkerPreservationCompactionAndCursorBoundsAcrossReopen() async throws {
        let (dir, key, db) = try await makeFixture()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let id = "acct-1"

        // Trigger a structural rebuild via organization change at rev 1.
        try await db.upsertOrganizations([
            OrganizationRow(id: "org-1", accountID: id, name: "Org", encOrgKey: "2.k|k|k", status: 2, enabled: true),
        ])
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .osCredentialStore))

        // A subsequent single-item edit at rev 2 must preserve and advance the rebuild marker,
        // never downgrading to a 1-item partial delta.
        try await db.upsertCiphers([TestDBFactory.makeCipher(id: "c-after-org", accountID: id)])
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
        #expect(try await db.projectionDelta(accountID: id, target: .autofillSnapshot, through: 2) == nil)

        // Advancing cursor to old prefix rev 1 must NOT erase the rev 2 rebuild marker.
        try await db.advanceProjectionCursor(accountID: id, target: .autofillSnapshot, appliedRevision: 1)
        try await db.suspendAndClose()
        try await db.reopen(passphrase: key)

        #expect(try await db.projectionCursors(accountID: id)[.autofillSnapshot] == 1)
        #expect(try await db.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
        #expect(try await db.pendingProjectionTargets(accountID: id)[.autofillSnapshot] == 2)

        // Passing an out-of-range appliedRevision is clamped to required (2), never exceeding it.
        try await db.advanceProjectionCursor(accountID: id, target: .autofillSnapshot, appliedRevision: 999)
        #expect(try await db.projectionCursors(accountID: id)[.autofillSnapshot] == 2)
        #expect(try await db.pendingProjectionTargets(accountID: id)[.autofillSnapshot] == nil)
        #expect(try await !db.projectionHasRebuildMarker(accountID: id, target: .autofillSnapshot))
        try await db.suspendAndClose()
    }
}
