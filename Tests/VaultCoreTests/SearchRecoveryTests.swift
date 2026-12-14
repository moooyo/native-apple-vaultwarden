import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Search recovery and direct browsing", .timeLimit(.minutes(1)))
struct SearchRecoveryTests {
    private func fixture(_ body: (VaultCoreTestHarness, String, URL) async throws -> Void) async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        do {
            let user = try h.server.addAccount(email: "browse@example.test", password: "test-only")
            for i in 0..<6 {
                let cipher = try h.server.makeCipherResponse(
                    email: user.email, id: "item-\(i)", name: "风车 \(i)", username: "example", password: "excluded-secret",
                    totp: i == 0 ? "JBSWY3DPEHPK3PXP" : nil, favorite: i == 0, deletedDate: i == 5 ? Date() : nil
                )
                h.server.addCipher(email: user.email, cipher: cipher)
            }
            guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
                serverURL: h.server.baseURLString, email: user.email, password: user.password
            )) else { throw VaultCoreError.notAuthenticated }
            _ = try await h.container.sync(accountID: account.id, forceFullSync: true)
            let dir = try #require(h.database.searchIndexDirectoryURL)
            let url = VaultSearchIndexDatabase.databaseURL(for: account.id, in: dir)
            try await body(h, account.id, url)
            try await h.container.suspendForBackground()
        } catch {
            try? await h.container.suspendForBackground()
            throw error
        }
    }

    private func settled(_ core: VaultContainer, _ id: String) async throws -> SearchIndexStatus {
        let deadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < deadline {
            let status = try await core.searchIndexStatus(accountID: id)
            if case .rebuilding = status { try await Task.sleep(for: .milliseconds(10)) }
            else { return status }
        }
        throw VaultCoreError.storage("Search rebuild timed out")
    }

    @Test("Browsing and exact counts do not wait on the index writer; text queries never return an unfiltered page")
    func browseDuringRepair() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            let engine = core.accountEngine(for: id)
            let cursor = try await engine.indexWriteGate.run {
                let overview = try await core.interactiveVaultOverview(accountID: id)
                #expect(overview.totalActiveCount == 5 && overview.pinnedCount == 1 && overview.trashedCount == 1)
                #expect(overview.codesCount == 1 && overview.unfiledCount == 5)
                #expect(overview.pinnedSummaries.map(\.id) == ["item-0"])
                let page = try await core.interactiveSummaries(accountID: id, request: .init(limit: 2))
                #expect(page.status == .rebuilding(completed: 0, total: 0))
                #expect(page.page.totalMatchedCount == 5 && page.page.items.count == 2)
                let cursor = try #require(page.page.nextCursor)
                let next = try await core.interactiveSummaries(accountID: id, request: .init(cursor: cursor, limit: 2))
                #expect(!next.page.didRestartPagination)
                #expect(Set((page.page.items + next.page.items).map(\.id)).count == 4)
                let filtered = try await core.interactiveSummaries(accountID: id, request: .init(codesOnly: true, cursor: cursor))
                #expect(filtered.page.didRestartPagination && filtered.page.items.map(\.id) == ["item-0"])
                let hidden = try await core.interactiveSummaries(accountID: id, request: .init(scope: .trashed))
                #expect(hidden.page.items.map(\.id) == ["item-5"])
                let query = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车"))
                #expect(query.status != .ready && query.page.items.isEmpty && !query.page.isSearchResult)
                #expect(await core.searchIndexFullSyncCount(accountID: id) == 0)
                return cursor
            }
            #expect(try await settled(core, id) == .ready)
            let restored = try await core.interactiveSummaries(accountID: id, request: .init(cursor: cursor, limit: 2))
            #expect(restored.page.didRestartPagination && restored.status == .ready)
            let hits = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车"))
            #expect(hits.page.items.count == 5 && hits.page.isSearchResult)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == 1)
        }
    }

    @Test("A blocked cache path permits edits and stable-ID browse, then a manual retry rebuilds locally")
    func failedIndex() async throws {
        try await fixture { h, id, url in
            let core = h.container
            try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
            #expect(try await settled(core, id) == .unavailable)
            let first = try await core.interactiveSummaries(accountID: id, request: .init(limit: 2))
            let cursor = try #require(first.page.nextCursor)
            h.server.setOffline(true)
            let folder = try await core.createFolder(accountID: id, name: "Office")
            let item = try await core.createCipher(accountID: id, draft: .init(type: .login, name: "LocalOnly", folderID: folder.id))
            let filtered = try await core.interactiveSummaries(accountID: id, request: .init(folderID: folder.id))
            #expect(filtered.status == .unavailable && filtered.page.items.map(\.id) == [item.id])
            #expect(filtered.page.items.first?.hasPendingChanges == true && filtered.page.items.first?.folderID == folder.id)
            let newPage = try await core.interactiveSummaries(accountID: id, request: .init(cursor: cursor, limit: 2))
            #expect(newPage.page.didRestartPagination && newPage.page.totalMatchedCount == 6)
            let query = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "LocalOnly"))
            #expect(query.status == .unavailable && query.page.items.isEmpty)
            try FileManager.default.removeItem(at: url)
            #expect(try await core.searchIndexStatus(accountID: id) == .unavailable)
            try await core.retrySearchIndex(accountID: id)
            #expect(try await settled(core, id) == .ready)
            let found = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "LocalOnly"))
            #expect(found.page.items.map(\.id) == [item.id])
            #expect(try await core.pendingChanges(accountID: id).count == 2)
        }
    }

    @Test("A cancelled old pass cannot install an index or return data after lock")
    func lockDuringRepair() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            let engine = core.accountEngine(for: id)
            try await engine.indexWriteGate.run {
                _ = try await core.interactiveSummaries(accountID: id, request: .init())
                _ = await core.lock(accountID: id)
                await #expect(throws: VaultCoreError.locked) {
                    _ = try await core.interactiveSummaries(accountID: id, request: .init())
                }
                await #expect(throws: VaultCoreError.locked) { try await core.retrySearchIndex(accountID: id) }
            }
            #expect(await !core.hasOpenSearchIndexDatabase(accountID: id))
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == 1)
        }
    }

    @Test("Corrupt on-disk index is disposable; recovery excludes secrets and preserves source revisions")
    func corruptFile() async throws {
        try await fixture { h, id, url in
            let core = h.container
            try await core.syncSearchIndex(accountID: id)
            let revision = try await h.database.vaultRevisionState(accountID: id).revision
            _ = await core.lock(accountID: id)
            try Data(repeating: 0xA5, count: 8192).write(to: url, options: .atomic)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)
            let found = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车"))
            #expect(found.page.totalMatchedCount == 5)
            let absent = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "excluded-secret"))
            #expect(absent.status == .ready && absent.page.items.isEmpty)
            #expect(try await h.database.vaultRevisionState(accountID: id).revision == revision)
        }
    }

    @Test("A missed cache notification cannot resurrect a deleted item or reuse its previous cursor")
    func missedDeletion() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            try await core.syncSearchIndex(accountID: id)
            let initial = try await core.interactiveSummaries(accountID: id, request: .init(limit: 2))
            let cursor = try #require(initial.page.nextCursor)
            let engine = core.accountEngine(for: id)
            try await engine.indexWriteGate.run {
                try await h.database.deleteCipher(id: "item-0", accountID: id)
                let stale = try await core.interactiveSummaries(accountID: id, request: .init(cursor: cursor))
                #expect(stale.status != .ready && stale.page.didRestartPagination)
                #expect(stale.page.totalMatchedCount == 4 && !stale.page.items.contains { $0.id == "item-0" })
                let search = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车"))
                #expect(search.page.items.isEmpty && search.status != .ready)
                let overview = try await core.interactiveVaultOverview(accountID: id)
                #expect(overview.pinnedCount == 0 && overview.codesCount == 0)
            }
            #expect(try await settled(core, id) == .ready)
            let after = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车"))
            #expect(after.page.totalMatchedCount == 4 && !after.page.items.contains { $0.id == "item-0" })
        }
    }

    @Test("A damaged open derived database fails closed on read and repairs missing FTS coverage on retry")
    func missingFTS() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            try await core.syncSearchIndex(accountID: id)
            let page = try await core.interactiveSummaries(accountID: id, request: .init(limit: 2))
            let cursor = try #require(page.page.nextCursor)
            let index = try #require(await core.accountEngine(for: id).currentSearchIndexDatabase())
            try await index.inTransaction { db in
                let stmt = try db.prepare("DROP TABLE cipher_fts;")
                try stmt.stepDone()
            }
            let deferred = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "example"))
            #expect(deferred.status == .unavailable && deferred.page.items.isEmpty)
            let fallback = try await core.interactiveSummaries(accountID: id, request: .init())
            #expect(fallback.status == .unavailable && fallback.page.items.count == 5)
            try await core.retrySearchIndex(accountID: id)
            #expect(try await settled(core, id) == .ready)
            let restarted = try await core.interactiveSummaries(accountID: id, request: .init(cursor: cursor, limit: 2))
            #expect(restarted.page.didRestartPagination)
            let found = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "example"))
            #expect(found.status == .ready && found.page.items.count == 5)
        }
    }

    @Test("Direct pages bound tied revisions, collection filters and account ownership across a multi-batch rebuild")
    func boundedPages() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            let sample = try #require(try await h.database.cipher(id: "item-0", accountID: id))
            var blob = try CipherPayload.decode(from: #require(sample.encBlob))
            blob.collectionIds = ["collection-a"]
            let json = try blob.encodedJSON()
            let date = "2026-01-01T00:00:00.000Z"
            let rows = (0..<521).map { n in
                CipherRow(id: String(format: "row-%04d", n), accountID: id, type: sample.type,
                          revisionDate: date, creationDate: date, encName: sample.encName,
                          encBlob: json, encCipherKey: sample.encCipherKey)
            }
            try await h.database.upsertCiphers(rows)
            let engine = core.accountEngine(for: id)
            try await engine.indexWriteGate.run {
                let first = try await core.interactiveSummaries(accountID: id, request: .init(collectionID: "collection-a", limit: 999))
                #expect(first.page.items.count == 500 && first.page.totalMatchedCount == 521)
                let cursor = try #require(first.page.nextCursor)
                let second = try await core.interactiveSummaries(accountID: id, request: .init(collectionID: "collection-a", cursor: cursor))
                #expect(second.page.nextCursor == nil && second.page.items.count == 21)
                #expect((first.page.items + second.page.items).map(\.id) == rows.map(\.id))
                let foreign = SummaryPageCursor.bound(accountID: "other", fingerprint: "", revision: 1, position: .searchOffset(1))
                await #expect(throws: VaultCoreError.self) {
                    _ = try await core.interactiveSummaries(accountID: id, request: .init(cursor: foreign))
                }
            }
            #expect(try await settled(core, id) == .ready)
            let after = try await core.interactiveSummaries(accountID: id, request: .init(collectionID: "collection-a", limit: 10))
            #expect(after.status == .ready && after.page.totalMatchedCount == 521)
            let index = try #require(await engine.currentSearchIndexDatabase())
            let revision = try await index.inTransaction { db in
                let stmt = try db.prepare("SELECT source_revision FROM search_index_meta WHERE id = 1;")
                return try stmt.step() == .row ? stmt.int64(at: 0) : nil
            }
            #expect(try await Int64(h.database.vaultRevisionState(accountID: id).revision) == revision)
        }
    }

    @Test("An unreadable name does not disappear or block healthy rows, and the index is not marked ready")
    func unreadableName() async throws {
        try await fixture { h, id, _ in
            let date = "2026-01-01T00:00:00.000Z"
            try await h.database.upsertCiphers([CipherRow(id: "damaged", accountID: id, type: CipherType.login.rawValue,
                                                         revisionDate: date, creationDate: date, encName: "malformed")])
            #expect(try await settled(h.container, id) == .unavailable)
            let page = try await h.container.interactiveSummaries(accountID: id, request: .init())
            #expect(page.page.items.count == 6)
            #expect(page.page.items.first { $0.id == "damaged" }?.name == "[Unreadable Item]")
            #expect(page.page.items.first { $0.id == "item-0" }?.name == "风车 0")
            #expect(try await h.database.cipher(id: "damaged", accountID: id)?.encName == "malformed")
        }
    }

    @Test("Suspension cancels queued passes and rejects reads until the database is resumed")
    func background() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            let engine = core.accountEngine(for: id)
            try await engine.indexWriteGate.run {
                _ = try await core.interactiveSummaries(accountID: id, request: .init())
                try await core.suspendForBackground()
                await #expect(throws: VaultCoreError.locked) { _ = try await core.searchIndexStatus(accountID: id) }
                #expect(await !core.hasOpenSearchIndexDatabase(accountID: id))
            }
            try await core.resumeFromBackground(passphrase: h.databasePassphrase)
            #expect(try await settled(core, id) == .ready)
            let found = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车"))
            #expect(found.status == .ready && found.page.items.count == 5)
        }
    }

    @Test("A failed second index batch cannot certify its partial rows or lose authoritative changes")
    func failedSecondBatch() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            try await core.syncSearchIndex(accountID: id)
            let engine = core.accountEngine(for: id)
            let index = try #require(await engine.currentSearchIndexDatabase())
            try await index.inTransaction { db in
                try db.prepare("""
                    CREATE TEMP TRIGGER stop_backfill BEFORE INSERT ON cipher_summary
                    WHEN NEW.cipher_id = 'row-0260'
                    BEGIN SELECT RAISE(ABORT, 'Injected index write failure'); END;
                    """).stepDone()
            }
            let sample = try #require(try await h.database.cipher(id: "item-0", accountID: id))
            let rows = (0..<300).map { n in
                CipherRow(id: String(format: "row-%04d", n), accountID: id, type: sample.type,
                          revisionDate: sample.revisionDate, creationDate: sample.creationDate,
                          encName: sample.encName, encBlob: sample.encBlob, encCipherKey: sample.encCipherKey)
            }
            try await h.database.upsertCiphers(rows)
            await #expect(throws: (any Error).self) { try await core.syncSearchIndex(accountID: id) }
            let partial = try await index.inTransaction { db in
                let stmt = try db.prepare("SELECT source_revision, (SELECT count(*) FROM cipher_summary) FROM search_index_meta;")
                guard try stmt.step() == .row else { throw VaultStorageError.notFound }
                return (stmt.isNull(at: 0), stmt.int(at: 1))
            }
            #expect(partial.0 && partial.1 == 250)
            let direct = try await core.interactiveSummaries(accountID: id, request: .init(limit: 10))
            #expect(direct.status == .unavailable && direct.page.totalMatchedCount == 305)
            try await h.database.deleteCipher(id: "row-0000", accountID: id)
            try await core.retrySearchIndex(accountID: id)
            #expect(try await settled(core, id) == .ready)
            let recovered = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车", limit: 500))
            #expect(recovered.page.totalMatchedCount == 304 && !recovered.page.items.contains { $0.id == "row-0000" })
        }
    }

    @Test("A truncated CJK posting table is detected on reopen even when every summary hash still matches")
    func missingPostings() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            try await core.syncSearchIndex(accountID: id)
            let index = try #require(await core.accountEngine(for: id).currentSearchIndexDatabase())
            try await index.inTransaction { db in
                try db.prepare("DELETE FROM cipher_cjk_bigram;").stepDone()
            }
            _ = await core.lock(accountID: id)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)
            let found = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "风车"))
            #expect(found.status == .ready && found.page.totalMatchedCount == 5)
        }
    }

    @Test("A blocked rebuild is shared by simultaneous readers and isolated from a second unlocked account")
    func sharedWorker() async throws {
        try await fixture { h, id, _ in
            let core = h.container
            let other = try h.server.addAccount(email: "reader@example.test", password: "test-only")
            h.server.addCipher(email: other.email, cipher: try h.server.makeCipherResponse(
                email: other.email, id: "item-0", name: "Other account"
            ))
            guard case .authenticated(let account) = try await core.signIn(LoginRequest(
                serverURL: h.server.baseURLString, email: other.email, password: other.password
            )) else { throw VaultCoreError.notAuthenticated }
            _ = try await core.sync(accountID: account.id, forceFullSync: true)
            let engine = core.accountEngine(for: id)
            try await engine.indexWriteGate.run {
                try await withThrowingTaskGroup(of: InteractiveSummaryPage.self) { group in
                    for _ in 0..<8 {
                        group.addTask { try await core.interactiveSummaries(accountID: id, request: .init(limit: 2)) }
                    }
                    for try await result in group {
                        #expect(result.status != .ready && result.page.totalMatchedCount == 5)
                        #expect(result.page.items.allSatisfy { $0.accountID == id })
                    }
                }
                try await core.syncSearchIndex(accountID: account.id)
                let independent = try await core.interactiveSummaries(accountID: account.id, request: .init(searchQuery: "Other"))
                #expect(independent.status == .ready && independent.page.items.map(\.name) == ["Other account"])
                #expect(await core.searchIndexFullSyncCount(accountID: id) == 0)
            }
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == 1)
        }
    }
}
