import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@Suite("V5Convergence — Package H TransferViewModel Protected File Handoff & Cleanup")
struct V5ConvergenceTransferViewModelTests {
    private actor FileExportMockCore: VaultTransferServicing, TransferExportServicing, ImportReviewServicing {
        var releasedFileIDs: [UUID] = []
        var sweepCallCount: Int = 0
        var sweepReturnCount: Int = 0
        var exportFileHandler: (@Sendable (String, String, TransferExportFormat, String?) async throws -> TransferExportFile)?
        var reviewHandler: (@Sendable (String, Data, TransferImportFormat, String?, String?) async throws -> ImportReview)?
        var importProgressCalls: [(accountID: String, format: TransferImportFormat, destination: String?)] = []

        func setExportFileHandler(
            _ handler: @escaping @Sendable (String, String, TransferExportFormat, String?) async throws -> TransferExportFile
        ) {
            exportFileHandler = handler
        }

        func setReviewHandler(
            _ handler: @escaping @Sendable (String, Data, TransferImportFormat, String?, String?) async throws -> ImportReview
        ) {
            reviewHandler = handler
        }

        func setSweepReturnCount(_ count: Int) {
            sweepReturnCount = count
        }

        // MARK: TransferExportServicing
        func exportVaultToFile(
            accountID: String,
            masterPassword: String,
            format: TransferExportFormat,
            exportPassword: String?
        ) async throws -> TransferExportFile {
            if let exportFileHandler {
                return try await exportFileHandler(accountID, masterPassword, format, exportPassword)
            }
            throw VaultCoreError.invalidInput("No exportFileHandler configured")
        }

        func releaseExportFile(id: UUID) async {
            releasedFileIDs.append(id)
        }

        @discardableResult
        func sweepInterruptedExportFiles() async -> Int {
            sweepCallCount += 1
            return sweepReturnCount
        }

        // MARK: ImportReviewServicing
        func reviewImport(
            accountID: String,
            data: Data,
            format: TransferImportFormat,
            password: String?,
            destination: String?
        ) async throws -> ImportReview {
            if let reviewHandler {
                return try await reviewHandler(accountID, data, format, password, destination)
            }
            return ImportReview(
                items: 3,
                folders: 1,
                skipped: 0,
                organizationBindingsRemoved: 0,
                previouslyCommitted: 0,
                sourceFingerprint: "fp-demo",
                format: format,
                destinationFolderID: destination
            )
        }

        func unfinishedImports(accountID: String) async throws -> [UnfinishedImport] { [] }
        func forgetImport(accountID: String, jobID: String) async throws {}
        func importWithProgress(
            accountID: String,
            data: Data,
            format: TransferImportFormat,
            password: String?,
            destination: String?,
            progress: @escaping @Sendable (Int, Int) async -> Void
        ) async throws -> TransferImportSummary {
            importProgressCalls.append((accountID, format, destination))
            await progress(3, 3)
            return TransferImportSummary(importedFolderCount: 1, importedCipherCount: 3)
        }

        func importVault(accountID: String, data: Data, format: TransferImportFormat, password: String?,
                         destinationFolderID: String?) async throws -> TransferImportSummary {
            throw VaultCoreError.invalidInput("Expected reviewed import")
        }

        func exportVault(accountID: String, masterPassword: String, format: TransferExportFormat,
                         exportPassword: String?) async throws -> TransferExportPayload {
            throw VaultCoreError.invalidInput("Expected file handoff")
        }
    }

    @Test("V5Convergence H-UI1: exportVaultToFile avoids in-memory payload, enforces single ownership, and releases previous file on replacement or clear")
    @MainActor
    func viewModelFileExportSingleOwnerLifecycle() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-ui-h1-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let mock = FileExportMockCore()
        await mock.setExportFileHandler { _, _, format, _ in
            let id = UUID()
            let ext = (format == .bitwardenCSV) ? "csv" : "json"
            let url = tempDir.appendingPathComponent("export-\(id.uuidString.lowercased()).\(ext)")
            try Data("synthetic-export-payload".utf8).write(to: url)
            return TransferExportFile(
                id: id,
                fileURL: url,
                suggestedFileExtension: ext,
                isEncrypted: format == .bitwardenEncryptedJSON,
                excludedAttachmentsCount: 1,
                excludedTrashCount: 2,
                byteCount: 24
            )
        }

        let vm = TransferViewModel(core: mock)
        vm.selectedExportFormat = .bitwardenJSON
        vm.exportMasterPassword = "MasterPassword!1"

        let first = try await vm.exportVaultToFile(accountID: "acct-ui-1")
        #expect(vm.exportMasterPassword.isEmpty)
        #expect(vm.lastExportPayload == nil)
        #expect(vm.activeExportFile?.id == first.id)
        #expect(FileManager.default.fileExists(atPath: first.fileURL.path))

        // Starting a second export must release and delete the first single-owner file immediately.
        vm.selectedExportFormat = .bitwardenCSV
        vm.exportMasterPassword = "MasterPassword!1"
        let second = try await vm.exportVaultToFile(accountID: "acct-ui-1")
        #expect(!FileManager.default.fileExists(atPath: first.fileURL.path))
        #expect(FileManager.default.fileExists(atPath: second.fileURL.path))
        #expect(vm.activeExportFile?.id == second.id)

        // Scene deactivation releases and deletes the active file immediately.
        vm.handleSceneDeactivation()
        #expect(vm.activeExportFile == nil)
        #expect(!FileManager.default.fileExists(atPath: second.fileURL.path))

        try await Task.sleep(for: .milliseconds(20))
        let released = await mock.releasedFileIDs
        #expect(released.contains(first.id))
        #expect(released.contains(second.id))
    }

    @Test("V5Convergence H-UI2: clear() during in-flight export fences and immediately deletes any late-arriving file")
    @MainActor
    func viewModelClearDeletesLateExportFile() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-ui-h2-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let mock = FileExportMockCore()
        let gate = AsyncGate()
        let lateID = UUID()
        let lateURL = tempDir.appendingPathComponent("export-\(lateID.uuidString.lowercased()).json")

        await mock.setExportFileHandler { _, _, _, _ in
            await gate.enterAndWaitForRelease()
            // Simulate a task that returns a file just after clear() raced with completion.
            try Data("late-secret-export".utf8).write(to: lateURL)
            return TransferExportFile(
                id: lateID,
                fileURL: lateURL,
                suggestedFileExtension: "json",
                isEncrypted: false,
                excludedAttachmentsCount: 0,
                excludedTrashCount: 0,
                byteCount: 18
            )
        }

        let vm = TransferViewModel(core: mock)
        vm.exportMasterPassword = "MasterPassword!2"

        let exportTask = Task {
            try await vm.exportVaultToFile(accountID: "acct-ui-2")
        }
        await gate.waitUntilStarted()
        vm.clear()
        await gate.release()

        do {
            _ = try await exportTask.value
            Issue.record("Expected cancellation or locked error after clear()")
        } catch is CancellationError {
            // Expected
        } catch let error as VaultCoreError {
            #expect(error == .locked)
        }

        #expect(vm.activeExportFile == nil)
        #expect(!FileManager.default.fileExists(atPath: lateURL.path))
    }

    @Test("V5Convergence H-UI3: refreshJobs sweeps interrupted exports and confirmReview enforces source destination and format match")
    @MainActor
    func viewModelSweepsOnRefreshAndEnforcesReviewBinding() async throws {
        let mock = FileExportMockCore()
        await mock.setSweepReturnCount(3)

        let vm = TransferViewModel(core: mock)
        await vm.refreshJobs(accountID: "acct-ui-3")
        #expect(await mock.sweepCallCount == 1)

        // Prepare review for destination folder "f-1" and .browserCSV.
        vm.selectedImportFormat = .browserCSV
        vm.destinationFolderID = "f-1"
        try await vm.prepareReview(accountID: "acct-ui-3", data: Data("name,url,username,password\nA,https://a.test,u,p\n".utf8))
        #expect(vm.review?.destinationFolderID == "f-1")
        #expect(vm.review?.format == .browserCSV)

        // Changing destination before confirm must refuse to import!
        vm.destinationFolderID = "f-other"
        await vm.confirmReview(accountID: "acct-ui-3")
        #expect(await mock.importProgressCalls.isEmpty)

        // Restoring matching destination allows confirmReview to proceed.
        vm.destinationFolderID = "f-1"
        await vm.confirmReview(accountID: "acct-ui-3")
        let calls = await mock.importProgressCalls
        #expect(calls.count == 1)
        #expect(calls.first?.destination == "f-1")
        #expect(calls.first?.format == .browserCSV)
    }

    @Test("V5Convergence H-UI4: TransferFileHandoff streams multi-chunk protected file copy with 0600 permissions and cleans up partial destination on failure")
    func transferFileHandoffBoundedStreamCopyAndPermissions() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-conv-handoff-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let sourceURL = tempDir.appendingPathComponent("staged-source.json")
        let destURL = tempDir.appendingPathComponent("user-chosen-export.json")
        let payload = Data((0..<(200 * 1_024)).map { UInt8($0 & 0xFF) })
        try payload.write(to: sourceURL)

        try TransferFileHandoff.copyToPrivateFile(
            from: sourceURL,
            to: destURL,
            chunkBytes: 16 * 1_024
        )

        #expect(try Data(contentsOf: destURL) == payload)
        let attrs = try FileManager.default.attributesOfItem(atPath: destURL.path)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)

        // A failed replacement preserves the existing user document.
        let missing = tempDir.appendingPathComponent("missing")
        #expect(throws: (any Error).self) { try TransferFileHandoff.copyToPrivateFile(from: missing, to: destURL) }
        #expect(try Data(contentsOf: destURL) == payload)
        let changed = Data("replacement".utf8)
        try changed.write(to: sourceURL)
        try TransferFileHandoff.copyToPrivateFile(from: sourceURL, to: destURL)
        #expect(try Data(contentsOf: destURL) == changed)
        // Releasing a staged file must not erase a user-owned copy.
        TransferFileHandoff.secureDelete(at: sourceURL)
        #expect(!FileManager.default.fileExists(atPath: sourceURL.path))
    }
}
