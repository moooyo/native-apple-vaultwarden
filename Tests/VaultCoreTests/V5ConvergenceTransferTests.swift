import Darwin
import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence — Package H Bounded Transfer, Source Pinning, Protected File Handoff & Cleanup")
struct V5ConvergenceTransferTests {
    private func signInAccount(
        in harness: VaultCoreTestHarness,
        email: String,
        password: String = "V5ConvHPassword!2026"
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

    private static func makeSyntheticCSV(count: Int, prefix: String = "Item", notePadding: String = "note-payload") -> Data {
        var lines = ["name,url,username,password,note"]
        lines.reserveCapacity(count + 1)
        for index in 0..<count {
            lines.append(
                "\(prefix)-\(String(format: "%05d", index)),https://app\(index).example.test/login,user\(index)@example.test,Pass!\(index),\(notePadding)-\(index)"
            )
        }
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    private static func directoryFileNames(at directory: URL) -> [String] {
        (try? FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: nil,
            options: []
        ).map(\.lastPathComponent)) ?? []
    }

    @Test("V5Convergence H1: Paged export keeps maxBufferedRows and maxBufferedBytes bounded and constant as item count grows")
    func pagedExportBoundedBuffersConstantAcrossVaultSizes() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h1-bounded@example.test")
        let folder = try await harness.container.createFolder(accountID: account.id, name: "Work")
        harness.server.setOffline(true)

        // Seed 80 synthetic items (exceeds 64-row page ceiling).
        _ = try await harness.container.importVault(
            accountID: account.id,
            data: Self.makeSyntheticCSV(count: 80, prefix: "SmallBatch", notePadding: String(repeating: "a", count: 120)),
            format: .browserCSV,
            password: nil,
            destinationFolderID: folder.id
        )

        let export1 = try await harness.container.exportVaultToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenJSON,
            exportPassword: nil
        )
        #expect(export1.metrics.maxBufferedRows <= TransferExportLimits.maxChunkRows)
        #expect(export1.metrics.maxBufferedRows == 64)
        #expect(export1.metrics.pagesRead == 2)
        #expect(export1.metrics.exportedCipherCount == 80)
        #expect(export1.metrics.temporaryBytes == export1.byteCount)

        let attrs1 = try FileManager.default.attributesOfItem(atPath: export1.fileURL.path)
        #expect((attrs1[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        let roundTrip1 = try TransferEngine.importData(try Data(contentsOf: export1.fileURL), format: .bitwardenJSON)
        #expect(roundTrip1.ciphers.count == 80)
        #expect(roundTrip1.folders.map(\.name) == ["Work"])

        await harness.container.releaseExportFile(id: export1.id)
        #expect(!FileManager.default.fileExists(atPath: export1.fileURL.path))

        // Grow the vault 4x to 320 items with the same record-size distribution.
        _ = try await harness.container.importVault(
            accountID: account.id,
            data: Self.makeSyntheticCSV(count: 240, prefix: "GrowBatch", notePadding: String(repeating: "b", count: 120)),
            format: .browserCSV,
            password: nil,
            destinationFolderID: folder.id
        )

        let export2 = try await harness.container.exportVaultToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenJSON,
            exportPassword: nil
        )
        defer { Task { await harness.container.releaseExportFile(id: export2.id) } }

        #expect(export2.metrics.exportedCipherCount == 320)
        #expect(export2.metrics.pagesRead == 5)
        #expect(export2.metrics.maxBufferedRows == 64)
        // With a fixed record-size distribution, maxBufferedBytes must NOT scale linearly with item count.
        // Allow small variance from base64/IV padding while proving it stays far below 2x of the 80-item peak.
        #expect(export2.metrics.maxBufferedBytes <= export1.metrics.maxBufferedBytes + 64 * 1_024)
        #expect(export2.metrics.maxBufferedBytes < export2.byteCount)

        // CSV streaming export also bounds buffers and round-trips cleanly.
        let csvExport = try await harness.container.exportVaultToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenCSV,
            exportPassword: nil
        )
        #expect(csvExport.metrics.maxBufferedRows == 64)
        #expect(csvExport.metrics.exportedCipherCount == 320)
        let csvRoundTrip = try TransferEngine.importData(try Data(contentsOf: csvExport.fileURL), format: .bitwardenCSV)
        #expect(csvRoundTrip.ciphers.count == 320)

        await harness.container.releaseExportFile(id: csvExport.id)
        await harness.container.releaseExportFile(id: export2.id)
        #expect(Self.directoryFileNames(at: harness.container.exportStagingDirectory()).isEmpty)
    }

    @Test("V5Convergence H2: Byte limits split pages/batches below row ceilings and reject oversized records explicitly")
    func byteLimitsAndOversizedRecordRejection() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h2-bytelimits@example.test")
        harness.server.setOffline(true)

        // 1. Oversized import record is rejected explicitly without mutating the vault.
        let oversizedImport = Self.makeSyntheticCSV(
            count: 2,
            prefix: "TooBig",
            notePadding: String(repeating: "X", count: 4_000)
        )
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.importVaultWithReport(
                accountID: account.id,
                data: oversizedImport,
                format: .browserCSV,
                password: nil,
                destinationFolderID: nil,
                batchSize: 250,
                maxBatchBytes: 8_192,
                maxRecordBytes: 1_024
            )
        }
        #expect(try await harness.database.ciphers(accountID: account.id).isEmpty)

        // 2. Byte-bounded import splits 12 items into multiple batches even though 12 << 250.
        let mediumImport = Self.makeSyntheticCSV(
            count: 12,
            prefix: "Sized",
            notePadding: String(repeating: "M", count: 600)
        )
        let importReport = try await harness.container.importVaultWithReport(
            accountID: account.id,
            data: mediumImport,
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil,
            batchSize: 250,
            maxBatchBytes: 2_500,
            maxRecordBytes: 2_000
        )
        #expect(importReport.totalCommittedCipherCount == 12)
        #expect(importReport.metrics.batchesCommitted >= 3)
        #expect(importReport.metrics.maxBufferedBatchRows < 12)
        #expect(importReport.metrics.maxBufferedBatchBytes <= 2_500)

        // 3. Byte-bounded export splits 12 items into multiple pages below the 64-row ceiling.
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-h2-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let byteCappedExport = try await harness.container.exportVaultToTemporaryFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenJSON,
            exportPassword: nil,
            chunkSize: 64,
            maxChunkBytes: 6_000,
            maxRecordBytes: 10_000,
            temporaryDirectory: tempDir
        )
        #expect(byteCappedExport.metrics.exportedCipherCount == 12)
        #expect(byteCappedExport.metrics.pagesRead > 1)
        #expect(byteCappedExport.metrics.maxBufferedRows < 12)
        byteCappedExport.cleanup()

        // 4. Oversized export record fails loudly and leaves zero temporary files behind.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.exportVaultToTemporaryFile(
                accountID: account.id,
                masterPassword: password,
                format: .bitwardenJSON,
                exportPassword: nil,
                chunkSize: 64,
                maxChunkBytes: 4_096,
                maxRecordBytes: 512,
                temporaryDirectory: tempDir
            )
        }
        #expect(Self.directoryFileNames(at: tempDir).isEmpty)
    }

    @Test("V5Convergence H3: Export pins the item and folder source revision, cleanly restarts on change, and fails closed when restarts are exhausted")
    func exportPinnedSourceContextRestartsAndFailsClosed() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h3-pinned@example.test")
        let folder = try await harness.container.createFolder(accountID: account.id, name: "OriginalFolder")
        harness.server.setOffline(true)

        _ = try await harness.container.importVault(
            accountID: account.id,
            data: Self.makeSyntheticCSV(count: 6, prefix: "Snap"),
            format: .browserCSV,
            password: nil,
            destinationFolderID: folder.id
        )

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-h3-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // 1. Mutate a cipher between page 0 and page 1 on attempt 0 -> must restart cleanly and emit consistent post-mutation snapshot.
        actor MutationTrigger {
            var didMutate = false
            func shouldMutate(page: Int, attempt: Int) -> Bool {
                guard page == 1, attempt == 0, !didMutate else { return false }
                didMutate = true
                return true
            }
        }
        let cipherTrigger = MutationTrigger()

        let restartedExport = try await harness.container.runConsistentPagedExportToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenJSON,
            exportPassword: nil,
            chunkSize: 2,
            maxSnapshotRestarts: 2,
            temporaryDirectory: tempDir,
            onBeforePageRead: { page, attempt in
                if await cipherTrigger.shouldMutate(page: page, attempt: attempt) {
                    _ = try await harness.container.createCipher(
                        accountID: account.id,
                        draft: CipherCreateInput(
                            type: .login,
                            name: "MidExportCreated",
                            folderID: folder.id,
                            login: PlaintextLogin(username: "new", password: "NewSecret!1")
                        )
                    )
                }
            }
        )
        defer { restartedExport.cleanup() }

        #expect(restartedExport.metrics.snapshotRestarts == 1)
        let restartedRoundTrip = try TransferEngine.importData(try Data(contentsOf: restartedExport.fileURL), format: .bitwardenJSON)
        #expect(restartedRoundTrip.ciphers.count == 7)
        #expect(restartedRoundTrip.ciphers.contains(where: { $0.name == "MidExportCreated" }))
        restartedExport.cleanup()
        #expect(Self.directoryFileNames(at: tempDir).isEmpty)

        // 2. Rename a folder between page 0 and page 1; the source revision forces a clean restart.
        harness.server.setOffline(false)
        let folderTrigger = MutationTrigger()
        let folderRestartedExport = try await harness.container.runConsistentPagedExportToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenCSV,
            exportPassword: nil,
            chunkSize: 2,
            maxSnapshotRestarts: 2,
            temporaryDirectory: tempDir,
            onBeforePageRead: { page, attempt in
                if await folderTrigger.shouldMutate(page: page, attempt: attempt) {
                    _ = try await harness.container.renameFolder(
                        accountID: account.id,
                        folderID: folder.id,
                        name: "RenamedFolder"
                    )
                }
            }
        )
        #expect(folderRestartedExport.metrics.snapshotRestarts == 1)
        let csvText = try #require(String(data: try Data(contentsOf: folderRestartedExport.fileURL), encoding: .utf8))
        #expect(csvText.contains("RenamedFolder"))
        #expect(!csvText.contains("OriginalFolder"))
        folderRestartedExport.cleanup()

        // 3. With maxSnapshotRestarts == 0, an incompatible mid-export mutation fails loudly and leaves no file.
        let failClosedTrigger = MutationTrigger()
        do {
            _ = try await harness.container.runConsistentPagedExportToFile(
                accountID: account.id,
                masterPassword: password,
                format: .bitwardenJSON,
                exportPassword: nil,
                chunkSize: 2,
                maxSnapshotRestarts: 0,
                temporaryDirectory: tempDir,
                onBeforePageRead: { page, attempt in
                    if await failClosedTrigger.shouldMutate(page: page, attempt: attempt) {
                        _ = try await harness.container.createCipher(
                            accountID: account.id,
                            draft: CipherCreateInput(type: .secureNote, name: "ConflictNote")
                        )
                    }
                }
            )
            Issue.record("Expected VaultCoreError.conflict when snapshot restarts are exhausted")
        } catch let error as VaultCoreError {
            if case .conflict = error {
                // Expected fail-closed behavior.
            } else {
                Issue.record("Expected .conflict, got \(error)")
            }
        }
        #expect(Self.directoryFileNames(at: tempDir).isEmpty)
    }

    @Test("V5Convergence H4: Account lock mid-export fences immediately and cleans up partial staging files")
    func accountLockMidExportFencesAndCleansUp() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h4-lock@example.test")
        harness.server.setOffline(true)
        _ = try await harness.container.importVault(
            accountID: account.id,
            data: Self.makeSyntheticCSV(count: 8, prefix: "LockTest"),
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil
        )

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-h4-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        do {
            _ = try await harness.container.runConsistentPagedExportToFile(
                accountID: account.id,
                masterPassword: password,
                format: .bitwardenJSON,
                exportPassword: nil,
                chunkSize: 2,
                maxSnapshotRestarts: 2,
                temporaryDirectory: tempDir,
                onBeforePageRead: { page, _ in
                    if page == 1 {
                        _ = await harness.container.lock(accountID: account.id)
                    }
                }
            )
            Issue.record("Expected VaultCoreError.locked when account locks mid-export")
        } catch let error as VaultCoreError {
            #expect(error == .locked)
        }
        #expect(Self.directoryFileNames(at: tempDir).isEmpty)
    }

    @Test("V5Convergence H5: Low-disk ENOSPC write failure and interrupted-export sweep leave no orphaned files while preserving live leases")
    func lowDiskWriteFailureAndInterruptedSweep() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h5-disk-sweep@example.test")
        harness.server.setOffline(true)
        _ = try await harness.container.importVault(
            accountID: account.id,
            data: Self.makeSyntheticCSV(count: 10, prefix: "DiskTest", notePadding: String(repeating: "D", count: 200)),
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil
        )

        let stagingDir = harness.container.exportStagingDirectory()

        // 1. Simulate ENOSPC during streaming write -> fails cleanly and zeroes/unlinks partial file.
        final class WriteFailBox: @unchecked Sendable {
            private let lock = NSLock()
            private var writes = 0
            func shouldFail() -> Bool {
                lock.lock()
                defer { lock.unlock() }
                writes += 1
                return writes >= 1
            }
        }
        let failBox = WriteFailBox()

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.runConsistentPagedExportToFile(
                accountID: account.id,
                masterPassword: password,
                format: .bitwardenJSON,
                exportPassword: nil,
                chunkSize: 4,
                temporaryDirectory: stagingDir,
                writeChunkToFile: { handle, chunk in
                    if failBox.shouldFail() {
                        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOSPC))
                    }
                    try handle.write(contentsOf: chunk)
                }
            )
        }
        #expect(Self.directoryFileNames(at: stagingDir).isEmpty)

        // 2. Create one live finalized export lease, plus two synthetic orphaned files from a simulated crash.
        let liveExport = try await harness.container.exportVaultToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenJSON,
            exportPassword: nil
        )
        #expect(FileManager.default.fileExists(atPath: liveExport.fileURL.path))
        #expect(TransferExportStagingRegistry.shared.isActive(id: liveExport.id))

        let staleInProgress = stagingDir.appendingPathComponent(".in-progress-\(UUID().uuidString.lowercased()).json.tmp")
        let staleFinalized = stagingDir.appendingPathComponent("export-\(UUID().uuidString.lowercased()).csv")
        let unrelatedFile = stagingDir.appendingPathComponent("unrelated-note.json")
        let nonUUIDExportName = stagingDir.appendingPathComponent("export-manual.json")
        let symlinkTarget = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-h5-symlink-target-\(UUID().uuidString.lowercased()).json")
        let symlinkInStaging = stagingDir.appendingPathComponent("export-\(UUID().uuidString.lowercased()).json")
        try Data("stale-in-progress-secret".utf8).write(to: staleInProgress)
        try Data("stale-finalized-secret".utf8).write(to: staleFinalized)
        try Data("keep-me".utf8).write(to: unrelatedFile)
        try Data("keep-me-too".utf8).write(to: nonUUIDExportName)
        try Data("symlink-target-intact".utf8).write(to: symlinkTarget)
        try FileManager.default.createSymbolicLink(at: symlinkInStaging, withDestinationURL: symlinkTarget)
        defer {
            try? FileManager.default.removeItem(at: unrelatedFile)
            try? FileManager.default.removeItem(at: nonUUIDExportName)
            try? FileManager.default.removeItem(at: symlinkInStaging)
            try? FileManager.default.removeItem(at: symlinkTarget)
        }

        let swept = await harness.container.sweepInterruptedExportFiles()
        #expect(swept == 2)
        #expect(!FileManager.default.fileExists(atPath: staleInProgress.path))
        #expect(!FileManager.default.fileExists(atPath: staleFinalized.path))
        // Live single-owner export file, unrelated files, and symlinks must remain untouched!
        #expect(FileManager.default.fileExists(atPath: liveExport.fileURL.path))
        #expect(FileManager.default.fileExists(atPath: unrelatedFile.path))
        #expect(FileManager.default.fileExists(atPath: nonUUIDExportName.path))
        #expect(try Data(contentsOf: symlinkTarget) == Data("symlink-target-intact".utf8))

        // Releasing the single owner deletes the live file and clears the registry.
        await harness.container.releaseExportFile(id: liveExport.id)
        #expect(!FileManager.default.fileExists(atPath: liveExport.fileURL.path))
        #expect(!TransferExportStagingRegistry.shared.isActive(id: liveExport.id))
        try? FileManager.default.removeItem(at: unrelatedFile)
        try? FileManager.default.removeItem(at: nonUUIDExportName)
        try? FileManager.default.removeItem(at: symlinkInStaging)
        try? FileManager.default.removeItem(at: symlinkTarget)
        #expect(Self.directoryFileNames(at: stagingDir).isEmpty)
    }

    @Test("V5Convergence H6: Encrypted JSON discloses and enforces its materialization size limit before finalizing")
    func encryptedJSONSizeLimitDisclosureAndEnforcement() async throws {
        #expect(TransferExportFormat.bitwardenEncryptedJSON.requiresFullMaterialization == true)
        #expect(TransferExportFormat.bitwardenEncryptedJSON.materializationLimitBytes == 24 * 1_024 * 1_024)
        #expect(TransferExportFormat.bitwardenJSON.requiresFullMaterialization == false)
        #expect(TransferExportFormat.bitwardenJSON.materializationLimitBytes == nil)
        #expect(TransferExportFormat.bitwardenCSV.requiresFullMaterialization == false)
        #expect(TransferExportFormat.bitwardenCSV.materializationLimitBytes == nil)

        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h6-enc-limit@example.test")
        harness.server.setOffline(true)
        _ = try await harness.container.importVault(
            accountID: account.id,
            data: Self.makeSyntheticCSV(count: 10, prefix: "EncItem"),
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil
        )

        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-h6-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        // Upfront / incremental materialization ceiling rejection leaves zero temp files.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.runConsistentPagedExportToFile(
                accountID: account.id,
                masterPassword: password,
                format: .bitwardenEncryptedJSON,
                exportPassword: "FilePassword!1",
                maxOutputBytes: 256,
                temporaryDirectory: tempDir
            )
        }
        #expect(Self.directoryFileNames(at: tempDir).isEmpty)
    }

    @Test("V5Convergence H7: Preview and import enforce destination folder, checkpoint identity, and durable SQLCipher receipts before resumption")
    func previewAndImportEnforceDestinationIdentityAndReceipts() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (accountA, _) = try await signInAccount(in: harness, email: "h7-a@example.test")
        let (accountB, _) = try await signInAccount(in: harness, email: "h7-b@example.test")
        let folderA = try await harness.container.createFolder(accountID: accountA.id, name: "DestA")
        let folderB = try await harness.container.createFolder(accountID: accountB.id, name: "DestB")
        harness.server.setOffline(true)

        let csv = Self.makeSyntheticCSV(count: 15, prefix: "ReceiptRow")

        // 1. Missing or cross-account destination folder must fail closed in both review and import.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.reviewImport(
                accountID: accountA.id,
                data: csv,
                format: .browserCSV,
                password: nil,
                destination: "non-existent-folder"
            )
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.importVault(
                accountID: accountA.id,
                data: csv,
                format: .browserCSV,
                password: nil,
                destinationFolderID: folderB.id
            )
        }
        #expect(try await harness.database.ciphers(accountID: accountA.id).isEmpty)

        // 2. Cancel after batch 1 (5 rows) into valid folderA; accepted batch is preserved.
        let firstPass = Task {
            try await harness.container.importVaultWithReport(
                accountID: accountA.id,
                data: csv,
                format: .browserCSV,
                password: nil,
                destinationFolderID: folderA.id,
                batchSize: 5,
                resumeIfAvailable: true,
                onProgress: { progress in
                    if progress.completedBatchesInRun == 1 {
                        withUnsafeCurrentTask { $0?.cancel() }
                    }
                }
            )
        }
        await #expect(throws: CancellationError.self) {
            _ = try await firstPass.value
        }

        let ckpt = try #require(harness.container.incompleteImportCheckpoints(accountID: accountA.id).first)
        #expect(ckpt.committedCipherCount == 5)
        #expect(ckpt.destinationFolderID == folderA.id)

        // 3. Simulate crash window where batch 2 (rows 5..<10) wrote SQLCipher receipts before checkpoint updated.
        let plan = try TransferImportPlan.build(
            from: csv,
            format: .browserCSV,
            destinationFolderID: folderA.id,
            batchSize: 5
        )
        let batch2Slice = plan.rows[5..<10]
        try await harness.container.commitImportedCiphers(
            accountID: accountA.id,
            drafts: batch2Slice.map { plan.resolvedDraft(for: $0, folderIDMap: [:]) },
            rowReceiptIDs: batch2Slice.map { TransferImportRunner.rowReceiptID(jobID: ckpt.jobID, rowID: $0.rowID) }
        )

        // 4. reviewImport must reconcile SQLCipher receipts and report 10 previouslyCommitted (not stale 5)!
        let review = try await harness.container.reviewImport(
            accountID: accountA.id,
            data: csv,
            format: .browserCSV,
            password: nil,
            destination: folderA.id
        )
        #expect(review.items == 15)
        #expect(review.previouslyCommitted == 10)
        #expect(review.sourceFingerprint == plan.sourceFingerprint)
        #expect(review.format == .browserCSV)
        #expect(review.destinationFolderID == folderA.id)

        // 5. Resuming commits ONLY the remaining 5 rows (1 batch), never re-committing batch 2!
        let resumed = try await harness.container.importVaultWithReport(
            accountID: accountA.id,
            data: csv,
            format: .browserCSV,
            password: nil,
            destinationFolderID: folderA.id,
            batchSize: 5,
            resumeIfAvailable: true
        )
        #expect(resumed.resumedFromCheckpoint == true)
        #expect(resumed.previouslyCommittedCipherCount == 10)
        #expect(resumed.newlyCommittedCipherCount == 5)
        #expect(resumed.totalCommittedCipherCount == 15)
        #expect(resumed.batchesCommittedInRun == 1)

        let finalItems = try await harness.container.vaultSnapshot(accountID: accountA.id, scope: .active)
        #expect(finalItems.summaries.count == 15)
        #expect(finalItems.summaries.allSatisfy { $0.folderID == folderA.id })
    }

    @Test("V5Convergence H8: Export does not hold the SQLCipher writer across page decryption or handoff")
    func exportDoesNotHoldDatabaseWriterAcrossPages() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (accountA, passwordA) = try await signInAccount(in: harness, email: "h8-export-a@example.test")
        let (accountB, _) = try await signInAccount(in: harness, email: "h8-writer-b@example.test")
        harness.server.setOffline(true)

        _ = try await harness.container.importVault(
            accountID: accountA.id,
            data: Self.makeSyntheticCSV(count: 10, prefix: "AccountA"),
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil
        )

        let paused = AsyncStream<Void>.makeStream()
        let resume = AsyncStream<Void>.makeStream()

        let exportTask = Task {
            try await harness.container.runConsistentPagedExportToFile(
                accountID: accountA.id,
                masterPassword: passwordA,
                format: .bitwardenJSON,
                exportPassword: nil,
                chunkSize: 3,
                onBeforePageRead: { page, _ in
                    if page == 1 {
                        paused.continuation.finish()
                        for await _ in resume.stream { break }
                    }
                }
            )
        }

        for await _ in paused.stream { break }

        // While account A's export is paused mid-flight, account B can write to VaultDatabase immediately.
        let createdOnB = try await harness.container.createCipher(
            accountID: accountB.id,
            draft: CipherCreateInput(type: .login, name: "ConcurrentWriteOnB")
        )
        #expect(createdOnB.name == "ConcurrentWriteOnB")

        resume.continuation.finish()
        let staged = try await exportTask.value
        #expect(staged.metrics.exportedCipherCount == 10)
        staged.cleanup()
    }

    #if os(macOS)
    @Test func interruptedFileHandoff() async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let registry = TransferExportStagingRegistry.shared
        try registry.prepareDirectory(dir)
        defer { try? FileManager.default.removeItem(at: dir) }
        let active = registry.allocateInProgressURL(in: dir, fileExtension: "csv")
        defer { registry.discardInProgressURL(active) }
        try Data("active".utf8).write(to: active)
        _ = try await #require(processExitsWith: .exitCode(79)) { [dir = dir as URL] in
            let child = TransferExportStagingRegistry.shared
            let pending = child.allocateInProgressURL(in: dir, fileExtension: "json")
            try Data("pending".utf8).write(to: pending)
            let complete = child.allocateInProgressURL(in: dir, fileExtension: "csv")
            try Data("complete".utf8).write(to: complete)
            _ = try child.finalize(id: UUID(), accountID: "fixture", inProgressURL: complete, in: dir, fileExtension: "csv")
            Darwin._exit(79)
        }
        #expect(registry.sweepInterrupted(in: dir) == 2)
        #expect(registry.sweepInterrupted(in: dir) == 0)
        #expect(try Data(contentsOf: active) == Data("active".utf8))
    }
    #endif

    @Test(
        "V5Convergence H9: Opt-in 200 / 10k / 20k scale export residency, cancellation latency, and cleanup benchmark",
        .enabled(if: ProcessInfo.processInfo.environment["OPENVAULT_SCALE"] == "1")
    )
    func scaleExportResidencyAndCancellationBenchmark() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h9-scale@example.test")
        harness.server.setOffline(true)
        let tiers = [200, 10_000, 20_000]
        var seeded = 0
        let clock = ContinuousClock()

        for target in tiers {
            let delta = target - seeded
            if delta > 0 {
                let csv = Self.makeSyntheticCSV(count: delta, prefix: "Scale-\(target)")
                _ = try await harness.container.importVault(
                    accountID: account.id,
                    data: csv,
                    format: .browserCSV,
                    password: nil,
                    destinationFolderID: nil
                )
                seeded = target
            }

            let start = clock.now
            let exported = try await harness.container.exportVaultToFile(
                accountID: account.id,
                masterPassword: password,
                format: .bitwardenCSV,
                exportPassword: nil
            )
            let elapsed = start.duration(to: clock.now)
            #expect(exported.metrics.exportedCipherCount == target)
            #expect(exported.metrics.maxBufferedRows <= TransferExportLimits.maxChunkRows)
            #expect(exported.metrics.maxBufferedBytes <= TransferExportLimits.defaultMaxChunkBytes + TransferExportLimits.fileFlushBufferBytes)

            await harness.container.releaseExportFile(id: exported.id)
            #expect(!FileManager.default.fileExists(atPath: exported.fileURL.path))
            var usage = rusage()
            _ = getrusage(RUSAGE_SELF, &usage)
            print("V5ConvergenceH9 processPeakRSS=\(usage.ru_maxrss) items=\(target) pages=\(exported.metrics.pagesRead) maxRows=\(exported.metrics.maxBufferedRows) maxBufBytes=\(exported.metrics.maxBufferedBytes) tempBytes=\(exported.metrics.temporaryBytes) elapsed=\(elapsed)")
        }

        // Measure cancellation latency on the 20k vault and confirm zero leftover files.
        let started = AsyncStream<Void>.makeStream()
        let cancelTask = Task {
            defer { started.continuation.finish() }
            return try await harness.container.runConsistentPagedExportToFile(
                accountID: account.id,
                masterPassword: password,
                format: .bitwardenJSON,
                exportPassword: nil,
                onBeforePageRead: { page, _ in
                    if page == 2 {
                        started.continuation.finish()
                    }
                }
            )
        }
        for await _ in started.stream { break }
        let cancelStart = clock.now
        cancelTask.cancel()
        await #expect(throws: CancellationError.self) {
            _ = try await cancelTask.value
        }
        let cancelLatency = cancelStart.duration(to: clock.now)
        #expect(Self.directoryFileNames(at: harness.container.exportStagingDirectory()).isEmpty)
        print("V5ConvergenceH9 cancel20kLatency=\(cancelLatency)")
    }
}
