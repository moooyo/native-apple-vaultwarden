import Foundation
import os
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("V5Consistency R13 search coverage and certified bounded fast path", .timeLimit(.minutes(2)))
struct V5ConsistencySearchCoverageTests {
    private func settled(_ core: VaultContainer, _ accountID: String) async throws -> SearchIndexStatus {
        let deadline = ContinuousClock.now + .seconds(10)
        while ContinuousClock.now < deadline {
            let status = try await core.searchIndexStatus(accountID: accountID)
            if case .rebuilding = status {
                try await Task.sleep(for: .milliseconds(10))
            } else {
                return status
            }
        }
        throw VaultCoreError.storage("Search rebuild timed out")
    }

    private func fiveItemFixture(
        _ body: (VaultCoreTestHarness, String, URL) async throws -> Void
    ) async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        do {
            let user = try h.server.addAccount(email: "r13@example.test", password: "test-only")
            for i in 0..<5 {
                let cipher = try h.server.makeCipherResponse(
                    email: user.email,
                    id: "item-\(i)",
                    name: "R13Item \(i)",
                    username: "user\(i)@example.test",
                    password: "excluded-secret-\(i)",
                    favorite: i == 0
                )
                h.server.addCipher(email: user.email, cipher: cipher)
            }
            guard case .authenticated(let account) = try await h.container.signIn(LoginRequest(
                serverURL: h.server.baseURLString,
                email: user.email,
                password: user.password
            )) else {
                throw VaultCoreError.notAuthenticated
            }
            _ = try await h.container.sync(accountID: account.id, forceFullSync: true)
            try await h.container.syncSearchIndex(accountID: account.id)
            let dir = try #require(h.database.searchIndexDirectoryURL)
            let url = VaultSearchIndexDatabase.databaseURL(for: account.id, in: dir)
            try await body(h, account.id, url)
            try await h.container.suspendForBackground()
        } catch {
            try? await h.container.suspendForBackground()
            throw error
        }
    }

    /// Compares overview counts, folder names, pending flags, full ordered IDs, and multi-page
    /// pagination against a completely fresh index build from scratch.
    private func assertMatchesFreshOracle(
        core: VaultContainer,
        accountID: String,
        indexURL: URL,
        searchQuery: String,
        password: String = "test-only"
    ) async throws {
        #expect(try await settled(core, accountID) == .ready)
        let currentOverview = try await core.vaultOverview(accountID: accountID)
        let currentAll = try await collectAllPages(core: core, accountID: accountID, pageSize: 2)
        let currentSearch = try await core.querySummaries(
            accountID: accountID,
            request: .init(searchQuery: searchQuery, limit: 200)
        )

        // Delete derived index file completely and rebuild from scratch as the oracle.
        _ = await core.lock(accountID: accountID)
        VaultSearchIndexDatabase.removeFiles(at: indexURL)
        _ = try await core.unlockWithMasterPassword(accountID: accountID, password: password)
        #expect(try await settled(core, accountID) == .ready)

        let freshOverview = try await core.vaultOverview(accountID: accountID)
        let freshAll = try await collectAllPages(core: core, accountID: accountID, pageSize: 2)
        let freshSearch = try await core.querySummaries(
            accountID: accountID,
            request: .init(searchQuery: searchQuery, limit: 200)
        )

        #expect(currentOverview == freshOverview)
        #expect(currentAll.map(\.id) == freshAll.map(\.id))
        #expect(currentAll == freshAll)
        #expect(currentSearch.totalMatchedCount == freshSearch.totalMatchedCount)
        #expect(currentSearch.items == freshSearch.items)
    }

    private func collectAllPages(
        core: VaultContainer,
        accountID: String,
        pageSize: Int
    ) async throws -> [CipherSummary] {
        var collected: [CipherSummary] = []
        var cursor: SummaryPageCursor?
        for _ in 0..<200 {
            let page = try await core.querySummaries(
                accountID: accountID,
                request: .init(cursor: cursor, limit: pageSize)
            )
            #expect(!page.didRestartPagination)
            collected.append(contentsOf: page.items)
            guard let next = page.nextCursor else { break }
            cursor = next
        }
        return collected
    }

    private actor AsyncBarrier {
        private var entered = false
        private var released = false
        private var enterWaiter: CheckedContinuation<Void, Never>?
        private var releaseWaiter: CheckedContinuation<Void, Never>?

        func arriveAndWait() async {
            entered = true
            enterWaiter?.resume()
            enterWaiter = nil
            guard !released else { return }
            await withCheckedContinuation { releaseWaiter = $0 }
        }

        func waitForArrival() async {
            guard !entered else { return }
            await withCheckedContinuation { enterWaiter = $0 }
        }

        func release() {
            released = true
            releaseWaiter?.resume()
            releaseWaiter = nil
        }
    }

    // MARK: - R13 Core & Controls

    @Test("R13: missed deletion of A followed by delayed patch for B never certifies five and repairs to exact four")
    func r13MissedDeletionPlusDelayedUnrelatedPatch() async throws {
        try await fiveItemFixture { h, id, indexURL in
            let core = h.container
            let engine = core.accountEngine(for: id)
            let initial = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "R13Item", limit: 20))
            #expect(initial.status == .ready)
            #expect(initial.page.totalMatchedCount == 5)
            #expect(Set(initial.page.items.map(\.id)) == ["item-0", "item-1", "item-2", "item-3", "item-4"])

            let fullSyncsBefore = await core.searchIndexFullSyncCount(accountID: id)
            let deltasBefore = await core.searchIndexDeltaPatchCount(accountID: id)

            // Hold the single index writer while delivering the delayed unrelated patch so we also
            // assert mid-flight state: five items must NEVER be certified as current.
            let delayedPatchTask: Task<Void, Never> = try await engine.indexWriteGate.run {
                // Delete A (item-0) directly in SQLCipher without notification.
                try await h.database.deleteCipher(id: "item-0", accountID: id)

                // Deliver an old delayed patch notification for unrelated item B (item-1).
                let task = Task {
                    await core.patchSummaryCache(accountID: id, changedCipherIDs: ["item-1"])
                }
                // Wait until readiness is invalidated before checking interactive reads.
                let deadline = ContinuousClock.now + .seconds(2)
                while ContinuousClock.now < deadline {
                    if try await core.searchIndexStatus(accountID: id) != .ready { break }
                    try await Task.sleep(for: .milliseconds(5))
                }

                let midFlightSearch = try await core.interactiveSummaries(
                    accountID: id,
                    request: .init(searchQuery: "R13Item", limit: 20)
                )
                #expect(midFlightSearch.status != .ready && midFlightSearch.page.items.isEmpty)

                let midFlightBrowse = try await core.interactiveSummaries(accountID: id, request: .init(limit: 20))
                #expect(midFlightBrowse.status != .ready)
                #expect(midFlightBrowse.page.totalMatchedCount == 4)
                #expect(!midFlightBrowse.page.items.contains { $0.id == "item-0" })
                return task
            }

            await delayedPatchTask.value
            #expect(try await settled(core, id) == .ready)

            // Repaired via certified bounded delta fast path (no full O(N) rebuild needed).
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullSyncsBefore)
            #expect(await core.searchIndexDeltaPatchCount(accountID: id) == deltasBefore + 1)

            let repaired = try await core.interactiveSummaries(
                accountID: id,
                request: .init(searchQuery: "R13Item", limit: 20)
            )
            #expect(repaired.status == .ready)
            #expect(repaired.page.totalMatchedCount == 4)
            #expect(repaired.page.items.map(\.id) == ["item-1", "item-2", "item-3", "item-4"])

            let overview = try await core.interactiveVaultOverview(accountID: id)
            #expect(overview.totalActiveCount == 4)
            #expect(overview.pinnedCount == 0)

            try await assertMatchesFreshOracle(core: core, accountID: id, indexURL: indexURL, searchQuery: "R13Item")
        }
    }

    @Test("R13 controls: no delayed patch, same-count delete+insert swap, reversed callbacks, and repeated edits to A")
    func r13ControlsSameCountSwapReversedCallbacksAndRepeatedEdits() async throws {
        try await fiveItemFixture { h, id, indexURL in
            let core = h.container
            let fullBefore = await core.searchIndexFullSyncCount(accountID: id)

            // Control 1: No delayed patch — missed deletion alone repairs to exact 4 via delta.
            try await h.database.deleteCipher(id: "item-0", accountID: id)
            #expect(try await settled(core, id) == .ready)
            let afterControl1 = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "R13Item", limit: 20))
            #expect(afterControl1.status == .ready)
            #expect(afterControl1.page.items.map(\.id) == ["item-1", "item-2", "item-3", "item-4"])
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBefore)

            // Control 2: Missing deletion (item-1) plus same-count insertion (item-5) + delayed patch for item-2.
            let sample = try #require(try await h.database.cipher(id: "item-2", accountID: id))
            let encItem5 = try await h.keyring.encryptString("R13Item 5", accountID: id).stringValue
            try await h.database.deleteCipher(id: "item-1", accountID: id)
            try await h.database.upsertCiphers([
                CipherRow(
                    id: "item-5",
                    accountID: id,
                    type: sample.type,
                    revisionDate: sample.revisionDate,
                    creationDate: sample.creationDate,
                    encName: encItem5,
                    encBlob: "{\"login\":{}}",
                    encCipherKey: nil
                ),
            ])
            await core.patchSummaryCache(accountID: id, changedCipherIDs: ["item-2"])
            #expect(try await settled(core, id) == .ready)
            let afterSwap = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "R13Item", limit: 20))
            #expect(afterSwap.status == .ready)
            #expect(afterSwap.page.totalMatchedCount == 4)
            #expect(Set(afterSwap.page.items.map(\.id)) == ["item-2", "item-3", "item-4", "item-5"])
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBefore)

            // Control 3: Repeated edits to A (item-2) + reversed late callback never regress v2 back to v1.
            let encV1 = try await h.keyring.encryptString("R13Item 2 V1", accountID: id).stringValue
            let encV2 = try await h.keyring.encryptString("R13Item 2 V2", accountID: id).stringValue
            try await h.database.upsertCiphers([
                CipherRow(
                    id: sample.id, accountID: id, type: sample.type,
                    folderID: sample.folderID, organizationID: sample.organizationID,
                    favorite: sample.favorite, reprompt: sample.reprompt,
                    revisionDate: sample.revisionDate, creationDate: sample.creationDate,
                    encName: encV1, encNotes: nil, encBlob: "{\"login\":{}}",
                    encCipherKey: nil
                ),
            ])
            try await h.database.upsertCiphers([
                CipherRow(
                    id: sample.id, accountID: id, type: sample.type,
                    folderID: sample.folderID, organizationID: sample.organizationID,
                    favorite: sample.favorite, reprompt: sample.reprompt,
                    revisionDate: sample.revisionDate, creationDate: sample.creationDate,
                    encName: encV2, encNotes: nil, encBlob: "{\"login\":{}}",
                    encCipherKey: nil
                ),
            ])
            // Newer callback runs first -> certifies V2.
            await core.patchSummaryCache(accountID: id, changedCipherIDs: ["item-2"])
            let deltasAfterV2 = await core.searchIndexDeltaPatchCount(accountID: id)
            // Late / reversed older callback arrives afterwards -> must be a safe no-op.
            await core.patchSummaryCache(accountID: id, changedCipherIDs: ["item-2"])
            #expect(await core.searchIndexDeltaPatchCount(accountID: id) == deltasAfterV2)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBefore)

            let v2Hits = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "V2", limit: 20))
            let v1Hits = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "V1", limit: 20))
            #expect(v2Hits.status == .ready && v2Hits.page.items.map(\.id) == ["item-2"])
            #expect(v1Hits.status == .ready && v1Hits.page.items.isEmpty)

            try await assertMatchesFreshOracle(core: core, accountID: id, indexURL: indexURL, searchQuery: "R13Item")
        }
    }

    @Test("R13 controls: source change before derived commit and before host cursor advance both remain pending and converge")
    func r13ControlsSourceChangesAtCommitBarriers() async throws {
        try await fiveItemFixture { h, id, indexURL in
            let core = h.container
            let engine = core.accountEngine(for: id)
            let sample = try #require(try await h.database.cipher(id: "item-1", accountID: id))

            // Barrier A: mutate source AFTER derived commit and BEFORE host cursor advance.
            // Host must prune ONLY <= H, leaving H+1 pending, and must NOT advertise ready until H+1 is covered.
            let barrier = AsyncBarrier()
            let triggered = OSAllocatedUnfairLock<Bool>(initialState: false)
            await engine.setSearchWorkerBarrier { point in
                guard point == .beforeHostCursorAdvance else { return }
                let shouldPause = triggered.withLock { seen -> Bool in
                    if seen { return false }
                    seen = true
                    return true
                }
                if shouldPause {
                    await barrier.arriveAndWait()
                }
            }

            try await h.database.deleteCipher(id: "item-0", accountID: id)
            let wakeTask = Task {
                await core.patchSummaryCache(accountID: id, changedCipherIDs: ["item-0"])
            }
            await barrier.waitForArrival()

            // While paused between derived commit (H) and host cursor advance, inject a newer write (H+1)
            // deleting item-4 and editing item-1.
            let encUpdated = try await h.keyring.encryptString("R13Item 1 Concurrent", accountID: id).stringValue
            let updatedItem1 = CipherRow(
                id: sample.id, accountID: id, type: sample.type,
                folderID: sample.folderID, organizationID: sample.organizationID,
                favorite: sample.favorite, reprompt: sample.reprompt,
                revisionDate: sample.revisionDate, creationDate: sample.creationDate,
                encName: encUpdated, encNotes: nil, encBlob: "{\"login\":{}}",
                encCipherKey: nil
            )
            try await h.database.upsertCiphers([updatedItem1])
            try await h.database.deleteCipher(id: "item-4", accountID: id)

            // Reader must NOT observe `.ready` while paused before host cursor advance.
            let midStatus = try await core.searchIndexStatus(accountID: id)
            #expect(midStatus != .ready)

            await barrier.release()
            await wakeTask.value
            await engine.setSearchWorkerBarrier(nil)

            #expect(try await settled(core, id) == .ready)
            let hits = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "R13Item", limit: 20))
            #expect(hits.status == .ready)
            #expect(hits.page.items.map(\.id) == ["item-1", "item-2", "item-3"])
            #expect(hits.page.items.first(where: { $0.id == "item-1" })?.name == "R13Item 1 Concurrent")

            // Barrier B: simulate crash/failure right BEFORE host cursor advance (derived committed, host did not).
            await engine.setSearchWorkerBarrier { point in
                if point == .beforeHostCursorAdvance {
                    throw VaultStorageError.suspended
                }
            }
            try await h.database.deleteCipher(id: "item-3", accountID: id)
            await core.patchSummaryCache(accountID: id, changedCipherIDs: ["item-3"])
            #expect(try await core.searchIndexStatus(accountID: id) == .unavailable)
            await engine.setSearchWorkerBarrier(nil)

            // Simulate restart (lock + unlock): derived stamp mismatches host cursor -> forces clean rebuild!
            let fullBeforeRestart = await core.searchIndexFullSyncCount(accountID: id)
            _ = await core.lock(accountID: id)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBeforeRestart + 1)

            let afterCrashHeal = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "R13Item", limit: 20))
            #expect(afterCrashHeal.status == .ready)
            #expect(afterCrashHeal.page.items.map(\.id) == ["item-1", "item-2"])

            try await assertMatchesFreshOracle(core: core, accountID: id, indexURL: indexURL, searchQuery: "R13Item")
        }
    }

    @Test("R13 controls: 64-ID certified fast path vs 65-ID compaction rebuild, cursor reuse, and index replacement")
    func r13ControlsCompaction64Vs65CursorReuseAndIndexReplacement() async throws {
        try await fiveItemFixture { h, id, indexURL in
            let core = h.container
            let sample = try #require(try await h.database.cipher(id: "item-1", accountID: id))

            // Capture an indexed pagination cursor before any delta.
            let initialPage = try await core.interactiveSummaries(accountID: id, request: .init(limit: 2))
            let preDeltaCursor = try #require(initialPage.page.nextCursor)

            // 1. Insert exactly 64 distinct IDs -> MUST heal via certified delta fast path (no full rebuild).
            let fullBefore64 = await core.searchIndexFullSyncCount(accountID: id)
            let deltasBefore64 = await core.searchIndexDeltaPatchCount(accountID: id)
            var batch64: [CipherRow] = []
            batch64.reserveCapacity(64)
            for n in 0..<64 {
                let encName = try await h.keyring.encryptString(String(format: "Batch64 %02d", n), accountID: id).stringValue
                batch64.append(CipherRow(
                    id: String(format: "b64-%02d", n),
                    accountID: id,
                    type: sample.type,
                    revisionDate: sample.revisionDate,
                    creationDate: sample.creationDate,
                    encName: encName,
                    encBlob: "{\"login\":{}}",
                    encCipherKey: nil
                ))
            }
            try await h.database.upsertCiphers(batch64)
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBefore64)
            #expect(await core.searchIndexDeltaPatchCount(accountID: id) == deltasBefore64 + 1)

            // Cursor issued before the certified delta MUST restart pagination cleanly.
            let reusedAfterDelta = try await core.interactiveSummaries(
                accountID: id,
                request: .init(cursor: preDeltaCursor, limit: 2)
            )
            #expect(reusedAfterDelta.status == .ready && reusedAfterDelta.page.didRestartPagination)
            #expect(reusedAfterDelta.page.totalMatchedCount == 69)

            // 2. Insert 65 distinct IDs -> compacts to structural rebuild marker -> MUST run full rebuild.
            let fullBefore65 = await core.searchIndexFullSyncCount(accountID: id)
            var batch65: [CipherRow] = []
            batch65.reserveCapacity(65)
            for n in 0..<65 {
                let encName = try await h.keyring.encryptString(String(format: "Batch65 %02d", n), accountID: id).stringValue
                batch65.append(CipherRow(
                    id: String(format: "b65-%02d", n),
                    accountID: id,
                    type: sample.type,
                    revisionDate: sample.revisionDate,
                    creationDate: sample.creationDate,
                    encName: encName,
                    encBlob: "{\"login\":{}}",
                    encCipherKey: nil
                ))
            }
            try await h.database.upsertCiphers(batch65)
            #expect(try await h.database.searchJournalHasRebuildMarker(accountID: id))
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBefore65 + 1)

            // 3. Clean warm reopen (no changes) stays up-to-date without full rebuild.
            let fullBeforeWarmReopen = await core.searchIndexFullSyncCount(accountID: id)
            _ = await core.lock(accountID: id)
            // Back up the closed, checkpointed derived index file for the replacement test below.
            let backupURL = indexURL.deletingLastPathComponent().appendingPathComponent("stale-backup.sqlite")
            try FileManager.default.copyItem(at: indexURL, to: backupURL)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBeforeWarmReopen)

            // 4. Advance by 1 certified delta (delete item-0), then lock and swap back the stale backup file!
            try await h.database.deleteCipher(id: "item-0", accountID: id)
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBeforeWarmReopen)

            let fullBeforeSwap = await core.searchIndexFullSyncCount(accountID: id)
            _ = await core.lock(accountID: id)
            VaultSearchIndexDatabase.removeFiles(at: indexURL)
            try FileManager.default.copyItem(at: backupURL, to: indexURL)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)
            // Stale index file has mismatched indexRevision/sourceRevision -> MUST force full rebuild.
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBeforeSwap + 1)
            let afterSwap = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "R13Item", limit: 20))
            #expect(afterSwap.status == .ready && afterSwap.page.items.map(\.id) == ["item-1", "item-2", "item-3", "item-4"])

            // 5. High host cursor alone with a missing derived file must NEVER authorize reads.
            let fullBeforeDeleteFile = await core.searchIndexFullSyncCount(accountID: id)
            _ = await core.lock(accountID: id)
            VaultSearchIndexDatabase.removeFiles(at: indexURL)
            _ = try await core.unlockWithMasterPassword(accountID: id, password: "test-only")
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBeforeDeleteFile + 1)

            try? FileManager.default.removeItem(at: backupURL)
            try await assertMatchesFreshOracle(core: core, accountID: id, indexURL: indexURL, searchQuery: "Batch65")
        }
    }

    @Test("R13 controls: absent search journal forces rebuild and one-item edits are measured separately from rebuilds")
    func r13ControlsAbsentJournalAndSeparateOneItemMeasurement() async throws {
        try await fiveItemFixture { h, id, indexURL in
            let core = h.container
            // Keep server offline so background folder delivery does not race with the one-item edit measurement.
            h.server.setOffline(true)

            // Measure one-item edit fast path separately from full rebuild.
            let folder = try await core.createFolder(accountID: id, name: "Work")
            #expect(try await settled(core, id) == .ready)
            let fullAfterFolder = await core.searchIndexFullSyncCount(accountID: id)
            let deltasBeforeEdit = await core.searchIndexDeltaPatchCount(accountID: id)

            let editClock = ContinuousClock()
            let editStart = editClock.now
            _ = try await core.patchCipher(
                accountID: id,
                patch: CipherPatch(cipherID: "item-1", name: "R13Item 1 FastEdit", folderID: .replace(folder.id), favorite: true)
            )
            #expect(try await settled(core, id) == .ready)
            let editElapsed = editClock.now - editStart

            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullAfterFolder)
            #expect(await core.searchIndexDeltaPatchCount(accountID: id) >= deltasBeforeEdit + 1)
            #expect(editElapsed < .seconds(5))

            let editedHit = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "FastEdit", limit: 10))
            #expect(editedHit.status == .ready)
            #expect(editedHit.page.items.map(\.id) == ["item-1"])
            #expect(editedHit.page.items.first?.folderID == folder.id)

            // Delete item-0 AND wipe the search journal rows to simulate absent journal proof.
            let fullBeforeAbsent = await core.searchIndexFullSyncCount(accountID: id)
            try await h.database.deleteCipher(id: "item-0", accountID: id)
            try await h.database.inTransaction { store in
                let del = try store.prepareWrite("DELETE FROM projection_change WHERE account_id = ?1 AND target = 'search_index';")
                try del.bind(id, at: 1)
                try del.stepDone()
            }
            // Deliver a delayed patch for item-1: missing journal MUST NOT be treated as empty delta -> rebuilds!
            await core.patchSummaryCache(accountID: id, changedCipherIDs: ["item-1"])
            #expect(try await settled(core, id) == .ready)
            #expect(await core.searchIndexFullSyncCount(accountID: id) == fullBeforeAbsent + 1)

            let afterAbsentHeal = try await core.interactiveSummaries(accountID: id, request: .init(searchQuery: "R13Item", limit: 20))
            #expect(afterAbsentHeal.status == .ready)
            #expect(afterAbsentHeal.page.items.map(\.id) == ["item-1", "item-2", "item-3", "item-4"])

            try await assertMatchesFreshOracle(core: core, accountID: id, indexURL: indexURL, searchQuery: "Work")
        }
    }
}
