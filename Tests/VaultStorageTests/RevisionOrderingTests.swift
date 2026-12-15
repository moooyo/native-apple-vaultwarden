import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Revision fidelity: mixed wire precision in host storage")
struct RevisionOrderingTests {
    @Test func mixedPrecisionDirectBrowse() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let key = TestDBFactory.makePassphrase()
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("order.sqlite"), passphrase: key)
        let account = TestDBFactory.makeAccount()
        let lease = AccountSessionLease(accountID: account.id)
        try await db.upsertAccount(account)
        try await db.upsertSession(AccountSessionRow(accountID: account.id, sessionID: lease.sessionID))
        let versions = ["2026-12-15T01:01:01.0050002Z", "2026-12-15T01:01:01.0050001Z",
                        "2026-12-15T02:01:01.005+01:00", "2026-12-15T01:01:01.005000Z",
                        "2026-12-15T01:01:01Z", "2026-12-15T02:01:00.9999999+01:00"]
        let rows = versions.enumerated().map { TestDBFactory.makeCipher(id: "c\($0.offset)", revisionDate: $0.element) }
        try await db.upsertCiphers(Array(rows.reversed()))
        let folderRows = versions.enumerated().map {
            FolderRow(id: "f\($0.offset)", accountID: account.id, encName: "2.f\($0.offset)|x|y", revisionDate: $0.element)
        }
        try await db.upsertFolders(Array(folderRows.reversed()))
        try await db.reopen(passphrase: key)
        #expect(try await db.ciphers(accountID: account.id).map(\.revisionDate) == versions)
        #expect(try await db.ciphers(accountID: account.id).map(\.id) == rows.map(\.id))
        #expect(try await db.folders(accountID: account.id).map(\.revisionDate) == versions)
        #expect(try await db.folders(accountID: account.id).map(\.id) == folderRows.map(\.id))
        try await db.suspendAndClose()
    }

    @Test("ciphers(scope: .active) and folders use indexed revision_order_key with zero temp B-tree sort and no revision_order UDF")
    func explainQueryPlanUsesRevisionOrderKeyIndexWithoutTempBTree() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let key = TestDBFactory.makePassphrase(0x71)
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("plan.sqlite"), passphrase: key)
        let account = TestDBFactory.makeAccount(id: "acct-plan")
        try await db.upsertAccount(account)

        let cipherRows = (0..<20).map { i in
            TestDBFactory.makeCipher(
                id: String(format: "c-%02d", i),
                accountID: account.id,
                revisionDate: String(format: "2026-12-15T01:01:%02d.0050001Z", i)
            )
        }
        try await db.upsertCiphers(cipherRows)
        let folderRows = (0..<10).map { i in
            FolderRow(
                id: String(format: "f-%02d", i),
                accountID: account.id,
                encName: "2.folder\(i)|x|y",
                revisionDate: String(format: "2026-12-15T01:01:%02d.0050001Z", i)
            )
        }
        try await db.upsertFolders(folderRows)

        let activeCiphersPlan: [String] = try await db.debugWithReader { conn in
            let predicate = VaultDatabase.scopePredicate(for: .active)
            let sql = """
            EXPLAIN QUERY PLAN
            \(VaultDatabase.cipherSelectColumns)
            WHERE account_id = ?1 AND \(predicate)
            ORDER BY revision_order_key DESC, id ASC;
            """
            let stmt = try conn.prepare(sql)
            try stmt.bind(account.id, at: 1)
            var details: [String] = []
            while try stmt.step() == .row {
                if let detail = stmt.text(at: 3) {
                    details.append(detail)
                }
            }
            return details
        }

        let joinedCipherPlan = activeCiphersPlan.joined(separator: " | ")
        #expect(
            joinedCipherPlan.contains("idx_cipher_scope"),
            "Expected active ciphers query to use idx_cipher_scope, got: \(joinedCipherPlan)"
        )
        #expect(
            !joinedCipherPlan.uppercased().contains("USE TEMP B-TREE FOR ORDER BY"),
            "Expected zero temp B-tree sort for active ciphers, got: \(joinedCipherPlan)"
        )

        let foldersPlan: [String] = try await db.debugWithReader { conn in
            let sql = """
            EXPLAIN QUERY PLAN
            SELECT id, account_id, enc_name, revision_date
            FROM folder
            WHERE account_id = ?1
            ORDER BY revision_order_key DESC, id ASC;
            """
            let stmt = try conn.prepare(sql)
            try stmt.bind(account.id, at: 1)
            var details: [String] = []
            while try stmt.step() == .row {
                if let detail = stmt.text(at: 3) {
                    details.append(detail)
                }
            }
            return details
        }

        let joinedFoldersPlan = foldersPlan.joined(separator: " | ")
        #expect(
            joinedFoldersPlan.contains("idx_folder_order"),
            "Expected folders query to use idx_folder_order, got: \(joinedFoldersPlan)"
        )
        #expect(
            !joinedFoldersPlan.uppercased().contains("USE TEMP B-TREE FOR ORDER BY"),
            "Expected zero temp B-tree sort for folders, got: \(joinedFoldersPlan)"
        )

        // Confirm legacy `revision_order` SQL UDF is completely removed on both writer and reader connections.
        do {
            _ = try await db.debugWithReader { conn in
                _ = try conn.prepare("SELECT revision_order('2026-12-15T01:01:01Z');")
                return true
            }
            Issue.record("Expected revision_order UDF to be removed on reader connection")
        } catch let error as VaultStorageError {
            if case .prepareFailed = error {
                // expected
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        }

        do {
            _ = try await db.inTransaction { isolatedDB in
                _ = try isolatedDB.prepare("SELECT revision_order('2026-12-15T01:01:01Z');")
                return true
            }
            Issue.record("Expected revision_order UDF to be removed on writer connection")
        } catch let error as VaultStorageError {
            if case .prepareFailed = error {
                // expected
            } else {
                Issue.record("Unexpected error: \(error)")
            }
        }

        try await db.suspendAndClose()
    }
}
