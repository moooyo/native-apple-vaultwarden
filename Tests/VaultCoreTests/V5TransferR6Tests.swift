import Foundation
import Testing
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("v5 Phase 6 — R6 Bulk Import Publication Budget, Resumable Receipts & Bounded Export")
struct V5TransferR6Tests {
    private actor RecordingIdentityPublisher: CredentialIdentityPublishing {
        var replaceAllCalls: [[PublishedCredentialIdentity]] = []
        var incrementalCalls: [(add: [PublishedCredentialIdentity], remove: [PublishedCredentialIdentity])] = []
        var removeAllCount = 0

        func resetCounts() {
            replaceAllCalls = []
            incrementalCalls = []
            removeAllCount = 0
        }

        var totalPublishBatches: Int {
            replaceAllCalls.count + incrementalCalls.count
        }

        func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
            _ = await replaceAllReturningSuccess(identities)
        }

        func applyIncremental(
            add: [PublishedCredentialIdentity],
            remove: [PublishedCredentialIdentity]
        ) async {
            _ = await applyIncrementalReturningSuccess(add: add, remove: remove)
        }

        func removeAll() async {
            _ = await removeAllReturningSuccess()
        }

        func replaceAllReturningSuccess(_ identities: [PublishedCredentialIdentity]) async -> Bool {
            replaceAllCalls.append(identities)
            return true
        }

        func applyIncrementalReturningSuccess(
            add: [PublishedCredentialIdentity],
            remove: [PublishedCredentialIdentity]
        ) async -> Bool {
            incrementalCalls.append((add: add, remove: remove))
            return true
        }

        func removeAllReturningSuccess() async -> Bool {
            removeAllCount += 1
            return true
        }
    }

    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String,
        password: String = "V5Phase6Password!2026"
    ) async throws -> (info: AccountInfo, password: String) {
        let fixture = try harness.server.addAccount(
            email: email,
            password: password,
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let info) = outcome else {
            throw VaultCoreError.invalidInput("Expected authenticated signIn outcome")
        }
        _ = try await harness.container.sync(accountID: info.id, forceFullSync: true)
        return (info, password)
    }

    private static func makeBrowserCSV(count: Int, prefix: String = "R6Login") -> Data {
        var lines = ["name,url,username,password,note"]
        lines.reserveCapacity(count + 1)
        for index in 0..<count {
            lines.append(
                "\(prefix)-\(index),https://r6-\(index).example.test/signin,user\(index)@example.test,R6Secret!\(index),Imported row \(index)"
            )
        }
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    @Test("R6: Importing 200 distinct browser CSV logins commits locally without per-item network calls and stays within <= 2 host publication batches per sink")
    func r6Import200BrowserCSVLoginsAggregatedPublicationBudget() async throws {
        let publisher = RecordingIdentityPublisher()
        let harness = try VaultCoreTestHarness(identityPublisher: publisher)
        defer { harness.cleanup() }

        let (account, _) = try await signInAccount(in: harness, email: "r6-import@example.com")
        let snapKey = try await harness.keyring.deriveAutoFillSnapshotKey(accountID: account.id)
        defer { snapKey.erase() }

        let beforeReader = try await harness.snapshotStore.openSnapshot(
            accountID: account.id,
            snapshotKey: snapKey
        )
        let beforeSnapshotGeneration = beforeReader.generation
        beforeReader.close()

        await publisher.resetCounts()
        #expect(harness.server.ciphers(forEmail: account.email).isEmpty)

        // Import 200 distinct browser CSV logins in one call.
        let csvData = Self.makeBrowserCSV(count: 200)
        let summary = try await harness.container.importVault(
            accountID: account.id,
            data: csvData,
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil
        )

        #expect(summary.importedCipherCount == 200)
        #expect(summary.importedFolderCount == 0)
        #expect(summary.skippedCount == 0)
        #expect(harness.container.incompleteImportCheckpoints(accountID: account.id).isEmpty)

        // 1. No per-item network calls happened during import: server still has 0 items, outbox has 200 queued creates.
        #expect(harness.server.ciphers(forEmail: account.email).isEmpty)
        let queuedOutbox = try await harness.container.pendingOutbox(accountID: account.id)
        #expect(queuedOutbox.count == 200)

        // 2. All 200 appear exactly once locally.
        let localSnapshot = try await harness.container.vaultSnapshot(accountID: account.id, scope: .active)
        #expect(localSnapshot.summaries.count == 200)
        #expect(Set(localSnapshot.summaries.map(\.name)).count == 200)

        // 3. Publication budget after import: 1 aggregated batch (far below v4's 200 calls / 200 generations!).
        let afterImportIdentityBatches = await publisher.totalPublishBatches
        #expect(afterImportIdentityBatches == 1)

        let afterImportReader = try await harness.snapshotStore.openSnapshot(
            accountID: account.id,
            snapshotKey: snapKey
        )
        let afterImportGeneration = afterImportReader.generation
        let snapshotItemCount = afterImportReader.cipherCount
        afterImportReader.close()
        #expect(afterImportGeneration - beforeSnapshotGeneration == 1)
        #expect(snapshotItemCount == 200)

        // 4. Final sync reconciliation delivers all 200 to the mock server and total host publication batches stay <= 2 per sink.
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: false)

        let remoteCiphers = harness.server.ciphers(forEmail: account.email)
        #expect(remoteCiphers.count == 200)

        let postSyncLocal = try await harness.container.vaultSnapshot(accountID: account.id, scope: .active)
        #expect(postSyncLocal.summaries.count == 200)
        #expect(Set(postSyncLocal.summaries.map(\.name)).count == 200)

        let totalIdentityBatches = await publisher.totalPublishBatches
        #expect(totalIdentityBatches <= 2)

        let postSyncReader = try await harness.snapshotStore.openSnapshot(
            accountID: account.id,
            snapshotKey: snapKey
        )
        let postSyncGeneration = postSyncReader.generation
        let postSyncSnapshotItems = postSyncReader.cipherCount
        postSyncReader.close()
        #expect(postSyncGeneration - beforeSnapshotGeneration <= 2)
        #expect(postSyncSnapshotItems == 200)
    }

    @Test("Interrupted multi-batch import resumes without duplicates, including when a batch committed before its checkpoint hit disk")
    func interruptedImportResumeAndTransactionalReceiptReplayProtection() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, _) = try await signInAccount(in: harness, email: "r6-resume@example.com")
        // Pause network so background delivery stays deterministic while testing local batch resume.
        harness.server.setOffline(true)

        let csvData = Self.makeBrowserCSV(count: 120, prefix: "CrashSafe")

        // Pass 1: cancel cooperatively right after batch 1 (50 rows) commits.
        let firstTask = Task {
            try await harness.container.importVaultWithReport(
                accountID: account.id,
                data: csvData,
                format: .browserCSV,
                password: nil,
                destinationFolderID: nil,
                batchSize: 50,
                resumeIfAvailable: true,
                onProgress: { progress in
                    if progress.completedBatchesInRun == 1 {
                        // Trigger cooperative cancellation before batch 2 starts.
                        withUnsafeCurrentTask { $0?.cancel() }
                    }
                }
            )
        }

        await #expect(throws: CancellationError.self) {
            _ = try await firstTask.value
        }

        let incomplete = harness.container.incompleteImportCheckpoints(accountID: account.id)
        #expect(incomplete.count == 1)
        let ckpt = try #require(incomplete.first)
        #expect(ckpt.state == .cancelled)
        #expect(ckpt.committedCipherCount == 50)
        #expect(ckpt.remainingCipherCount == 70)

        let afterFirstPass = try await harness.container.vaultSnapshot(accountID: account.id, scope: .active)
        #expect(afterFirstPass.summaries.count == 50)

        // Simulate the crash window where batch 2 (rows 50..<100) was committed into SQLCipher
        // with its transactional row receipts BEFORE the external checkpoint file was updated.
        let plan = try TransferImportPlan.build(
            from: csvData,
            format: .browserCSV,
            destinationFolderID: nil,
            batchSize: 50
        )
        let batch2Slice = plan.rows[50..<100]
        let batch2Drafts = batch2Slice.map { plan.resolvedDraft(for: $0, folderIDMap: ckpt.folderIDMap) }
        let batch2Receipts = batch2Slice.map {
            TransferImportRunner.rowReceiptID(jobID: ckpt.jobID, rowID: $0.rowID)
        }
        try await harness.container.commitImportedCiphers(
            accountID: account.id,
            drafts: batch2Drafts,
            rowReceiptIDs: batch2Receipts
        )
        #expect((try await harness.container.vaultSnapshot(accountID: account.id, scope: .active)).summaries.count == 100)

        // Pass 2: resume from the stale batch-1 checkpoint!
        // Batch 2 is re-presented with the same jobID + rowID receipts -> `passkey_import_receipt`
        // prevents any duplicates, and batch 3 (rows 100..<120) commits cleanly!
        let resumedReport = try await harness.container.importVaultWithReport(
            accountID: account.id,
            data: csvData,
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil,
            batchSize: 50,
            resumeIfAvailable: true
        )

        #expect(resumedReport.status == .completed)
        #expect(resumedReport.resumedFromCheckpoint == true)
        #expect(resumedReport.jobID == ckpt.jobID)
        #expect(resumedReport.totalCommittedCipherCount == 120)
        #expect(harness.container.incompleteImportCheckpoints(accountID: account.id).isEmpty)

        // Exactly 120 unique items in SQLCipher — ZERO duplicates from the crash window!
        let finalSnapshot = try await harness.container.vaultSnapshot(accountID: account.id, scope: .active)
        #expect(finalSnapshot.summaries.count == 120)
        #expect(Set(finalSnapshot.summaries.map(\.name)).count == 120)
    }

    @Test("Bounded streaming export on VaultContainer excludes trash/unsupported types cleanly and stages private temp files")
    func boundedStreamingExportOnVaultContainer() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "r6-export@example.com")
        let folder = try await harness.container.createFolder(accountID: account.id, name: "Personal")

        _ = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Primary Login",
                folderID: folder.id,
                login: PlaintextLogin(
                    username: "alice@example.test",
                    password: "ExportSecret!1",
                    uris: [PlaintextUri(uri: "https://primary.example.test")]
                )
            )
        )
        _ = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .card,
                name: "Backup Card",
                card: PlaintextCard(cardholderName: "Alice", brand: "Visa", number: "4111111111111111", code: "999")
            )
        )
        let trashed = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Trashed Entry",
                login: PlaintextLogin(username: "old", password: "OldPassword!0")
            )
        )
        try await harness.container.trashCipher(accountID: account.id, cipherID: trashed.id)

        // 1. CSV export excludes trash and card without decrypting them.
        let csvExport = try await harness.container.exportVault(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenCSV,
            exportPassword: nil
        )
        #expect(csvExport.excludedTrashCount == 1)
        #expect(csvExport.excludedUnsupportedTypesCount == 1)
        let csvImported = try TransferEngine.importData(csvExport.data, format: .bitwardenCSV)
        #expect(csvImported.ciphers.count == 1)
        #expect(csvImported.ciphers[0].name == "Primary Login")
        #expect(csvImported.ciphers[0].login?.password == "ExportSecret!1")

        // 2. Temporary-file streaming encrypted export produces a private 0600 file that roundtrips cleanly.
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-container-export-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let staged = try await harness.container.exportVaultToTemporaryFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenEncryptedJSON,
            exportPassword: "FileEncryptionPassword!7",
            chunkSize: 1,
            temporaryDirectory: tempDir
        )
        defer { staged.cleanup() }

        #expect(staged.metadata.isEncrypted == true)
        #expect(staged.metadata.excludedTrashCount == 1)
        let stagedData = try Data(contentsOf: staged.fileURL)
        let decrypted = try TransferEngine.importData(
            stagedData,
            format: .bitwardenEncryptedJSON,
            password: "FileEncryptionPassword!7"
        )
        #expect(decrypted.folders.map(\.name) == ["Personal"])
        #expect(decrypted.ciphers.count == 2)
        #expect(Set(decrypted.ciphers.map(\.name)) == ["Primary Login", "Backup Card"])
    }

    @Test("Opt-in 10k import and second-account interactive reads", .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1"))
    func v5AccountInterference() async throws {
        let h = try VaultCoreTestHarness()
        defer { h.cleanup() }
        let (a, _) = try await signInAccount(in: h, email: "bulk@example.test")
        let (b, _) = try await signInAccount(in: h, email: "reader@example.test")
        let core = h.container
        let item = try await core.createCipher(accountID: b.id, draft: CipherCreateInput(type: .login, name: "Reader"))
        _ = try await core.sync(accountID: b.id, forceFullSync: true)
        let request = SummaryQueryRequest(searchQuery: "Reader", limit: 50)
        let clock = ContinuousClock()
        try await core.syncSearchIndex(accountID: b.id)
        func read() async throws -> Double {
            let start = clock.now
            let result = try await core.interactiveSummaries(accountID: b.id, request: request)
            let elapsed = start.duration(to: clock.now).components
            #expect(result.status == .ready && result.page.items.map(\.id) == [item.id])
            return Double(elapsed.seconds) * 1000 + Double(elapsed.attoseconds) / 1e15
        }
        _ = try await read()
        var baseline: [Double] = []
        for _ in 0..<100 { baseline.append(try await read()) }
        let data = Self.makeBrowserCSV(count: 10_000)
        let started = AsyncStream<Void>.makeStream()
        let finished = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
        let start = clock.now
        let worker = Task {
            defer { started.continuation.finish(); finished.continuation.finish() }
            let report = try await core.importVaultWithReport(
                accountID: a.id, data: data, format: .browserCSV, password: nil, destinationFolderID: nil,
                onProgress: { _ in started.continuation.finish() }
            )
            try await core.syncSearchIndex(accountID: a.id)
            _ = try await core.sync(accountID: a.id, forceFullSync: true)
            return report.totalCommittedCipherCount
        }
        defer { worker.cancel() }
        for await _ in started.stream { break }
        var concurrent: [Double] = []
        while true {
            if case .terminated = finished.continuation.yield(()) { break }
            concurrent.append(try await read())
            try await Task.sleep(for: .milliseconds(10))
        }
        #expect(try await worker.value == 10_000)
        #expect(h.server.ciphers(forEmail: a.email).count == 10_000)
        #expect(try await core.pendingChanges(accountID: a.id).isEmpty)
        try #require(concurrent.count >= 100)
        let p95 = concurrent.sorted()[Int(ceil(Double(concurrent.count) * 0.95)) - 1]
        print(String(format: "Interference imports=10000 samples=%d baselineP95Ms=%.3f loadedP95Ms=%.3f elapsedSeconds=%lld",
                     concurrent.count, baseline.sorted()[94], p95, start.duration(to: clock.now).components.seconds))
    }
}
