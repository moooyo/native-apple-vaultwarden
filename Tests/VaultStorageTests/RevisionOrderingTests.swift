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
        try await db.reopen(passphrase: key)
        try await db.activateWriter(lease)
        #expect(try await db.ciphers(accountID: account.id).map(\.revisionDate) == versions)
        var cursor: SummaryPageCursor?
        for row in rows {
            let page = try await db.directBrowse(lease: lease, request: SummaryQueryRequest(cursor: cursor, limit: 1))
            #expect(page.rows.map(\.id) == [row.id])
            cursor = page.cursor
        }
        #expect(cursor == nil)
        try await db.suspendAndClose()
    }
}
