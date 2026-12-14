import Darwin
import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence — Package H Personal Transfer Export, Protected File Handoff, Cleanup & Import")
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

    @Test("V5Convergence H1: Single-pass file export covers all formats, excludes organization and trashed items, enforces 0600 permissions, and releases cleanly")
    func singlePassExportAllFormatsExcludesOrgAndTrash() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, password) = try await signInAccount(in: harness, email: "h1-personal@example.test")
        let folder = try await harness.container.createFolder(accountID: account.id, name: "Work")
        harness.server.setOffline(true)

        _ = try await harness.container.importVault(
            accountID: account.id,
            data: Self.makeSyntheticCSV(count: 20, prefix: "Personal", notePadding: String(repeating: "a", count: 80)),
            format: .browserCSV,
            password: nil,
            destinationFolderID: folder.id
        )

        // Add a card (included in JSON/encrypted JSON, excluded from CSV) and a trashed personal item.
        _ = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .card,
                name: "Personal Card",
                card: PlaintextCard(cardholderName: "Alice", brand: "Visa", number: "4111111111111111", code: "123")
            )
        )
        let trashed = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Trashed Login",
                login: PlaintextLogin(username: "old", password: "TrashedPassword!1")
            )
        )
        try await harness.container.trashCipher(accountID: account.id, cipherID: trashed.id)

        // Seed an organization cipher directly in SQLCipher — must be excluded from personal exports.
        let nowISO = BitwardenJSON.formatISO8601Date(Date())
        try await harness.database.upsertCiphers([
            CipherRow(
                id: "org-cipher-1",
                accountID: account.id,
                type: CipherType.login.rawValue,
                folderID: nil,
                organizationID: "org-shared-1",
                revisionDate: nowISO,
                creationDate: nowISO,
                encName: "2.invalid-org-ciphertext|must-not-be-decrypted"
            )
        ])

        // Wrong master password fails closed without staging any file.
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await harness.container.exportVaultToFile(
                accountID: account.id,
                masterPassword: "WrongMasterPassword!",
                format: .bitwardenJSON,
                exportPassword: nil
            )
        }
        #expect(Self.directoryFileNames(at: harness.container.exportStagingDirectory()).isEmpty)

        // 1. Unencrypted Bitwarden JSON
        let jsonExport = try await harness.container.exportVaultToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenJSON,
            exportPassword: nil
        )
        #expect(jsonExport.excludedTrashCount == 1)
        #expect(jsonExport.metrics.exportedCipherCount == 21)
        #expect(jsonExport.metrics.temporaryBytes == jsonExport.byteCount)

        let attrs = try FileManager.default.attributesOfItem(atPath: jsonExport.fileURL.path)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
        #expect(try jsonExport.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)

        let jsonRoundTrip = try TransferEngine.importData(try Data(contentsOf: jsonExport.fileURL), format: .bitwardenJSON)
        #expect(jsonRoundTrip.ciphers.count == 21)
        #expect(jsonRoundTrip.folders.map(\.name) == ["Work"])
        #expect(!jsonRoundTrip.ciphers.contains(where: { $0.id == "org-cipher-1" }))

        await harness.container.releaseExportFile(id: jsonExport.id)
        #expect(!FileManager.default.fileExists(atPath: jsonExport.fileURL.path))

        // 2. Password-protected Encrypted JSON
        let encExport = try await harness.container.exportVaultToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenEncryptedJSON,
            exportPassword: "ExportPassphrase!2026"
        )
        #expect(encExport.isEncrypted == true)
        #expect(encExport.excludedTrashCount == 1)
        #expect(encExport.metrics.exportedCipherCount == 21)
        let encRoundTrip = try TransferEngine.importData(
            try Data(contentsOf: encExport.fileURL),
            format: .bitwardenEncryptedJSON,
            password: "ExportPassphrase!2026"
        )
        #expect(encRoundTrip.ciphers.count == 21)
        await harness.container.releaseExportFile(id: encExport.id)
        #expect(!FileManager.default.fileExists(atPath: encExport.fileURL.path))

        // 3. Bitwarden CSV (excludes trash, org items, and unsupported card type)
        let csvExport = try await harness.container.exportVaultToFile(
            accountID: account.id,
            masterPassword: password,
            format: .bitwardenCSV,
            exportPassword: nil
        )
        #expect(csvExport.excludedTrashCount == 1)
        #expect(csvExport.excludedUnsupportedTypesCount == 1)
        #expect(csvExport.metrics.exportedCipherCount == 20)
        let csvRoundTrip = try TransferEngine.importData(try Data(contentsOf: csvExport.fileURL), format: .bitwardenCSV)
        #expect(csvRoundTrip.ciphers.count == 20)

        await harness.container.releaseExportFile(id: csvExport.id)
        #expect(Self.directoryFileNames(at: harness.container.exportStagingDirectory()).isEmpty)
    }

    @Test("V5Convergence H2: Import byte limits split batches below row ceilings and reject oversized records explicitly")
    func importByteLimitsAndOversizedRecordRejection() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (account, _) = try await signInAccount(in: harness, email: "h2-bytelimits@example.test")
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
    }

    @Test("V5Convergence H4: Lock, sign-out, and account removal reject exports and release staged export files for that account")
    func lockSignOutAndAccountRemovalCleanUpStagedExports() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (accountA, passwordA) = try await signInAccount(in: harness, email: "h4-lock-a@example.test")
        let (accountB, passwordB) = try await signInAccount(in: harness, email: "h4-lock-b@example.test")
        harness.server.setOffline(true)
        _ = try await harness.container.importVault(
            accountID: accountA.id,
            data: Self.makeSyntheticCSV(count: 4, prefix: "LockA"),
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil
        )
        _ = try await harness.container.importVault(
            accountID: accountB.id,
            data: Self.makeSyntheticCSV(count: 4, prefix: "LockB"),
            format: .browserCSV,
            password: nil,
            destinationFolderID: nil
        )

        let exportA = try await harness.container.exportVaultToFile(
            accountID: accountA.id,
            masterPassword: passwordA,
            format: .bitwardenJSON,
            exportPassword: nil
        )
        let exportB = try await harness.container.exportVaultToFile(
            accountID: accountB.id,
            masterPassword: passwordB,
            format: .bitwardenJSON,
            exportPassword: nil
        )
        #expect(FileManager.default.fileExists(atPath: exportA.fileURL.path))
        #expect(FileManager.default.fileExists(atPath: exportB.fileURL.path))

        // Locking account A releases account A's staged export without disturbing account B's lease.
        _ = await harness.container.lock(accountID: accountA.id)
        #expect(!FileManager.default.fileExists(atPath: exportA.fileURL.path))
        #expect(!TransferExportStagingRegistry.shared.isActive(id: exportA.id))
        #expect(FileManager.default.fileExists(atPath: exportB.fileURL.path))
        #expect(TransferExportStagingRegistry.shared.isActive(id: exportB.id))

        // Locked account rejects new exports with `.locked`.
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.exportVaultToFile(
                accountID: accountA.id,
                masterPassword: passwordA,
                format: .bitwardenJSON,
                exportPassword: nil
            )
        }

        // Signing out account B releases account B's staged export file.
        try await harness.container.signOut(accountID: accountB.id)
        #expect(!FileManager.default.fileExists(atPath: exportB.fileURL.path))
        #expect(!TransferExportStagingRegistry.shared.isActive(id: exportB.id))
        #expect(Self.directoryFileNames(at: harness.container.exportStagingDirectory()).isEmpty)
    }

    @Test("V5Convergence H5: Interrupted-export sweep removes orphaned artifacts while preserving live leases, unrelated files, and symlinks")
    func interruptedExportSweepPreservesLiveLeases() async throws {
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

        // Create one live finalized export lease, plus synthetic orphaned files from a simulated crash.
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
        // Live single-owner export file, unrelated files, and symlinks must remain untouched.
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

        // Materialization ceiling rejection leaves zero temp files.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.exportVaultToTemporaryFile(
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

        // 4. reviewImport must reconcile SQLCipher receipts and report 10 previouslyCommitted (not stale 5).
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

        // 5. Resuming commits ONLY the remaining 5 rows (1 batch), never re-committing batch 2.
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
}
