import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultUI

@Suite("v5 Phase 6 — TransferViewModel Cancellation & Plaintext Residency Hardening")
struct V5TransferViewModelTests {
    @Test("TransferViewModel supports cooperative import cancellation without setting error or false completion")
    @MainActor
    func cancelImportStopsInFlightTaskCleanly() async throws {
        let mock = MockVaultCoreService()
        let started = AsyncGate()

        await mock.setImportHandler { _, _, _, _ in
            await started.enterAndWaitForRelease()
            try Task.checkCancellation()
            return TransferImportSummary(importedFolderCount: 0, importedCipherCount: 200)
        }

        let vm = TransferViewModel(core: mock)
        vm.selectedImportFormat = .browserCSV

        let importTask = Task {
            try await vm.importVault(accountID: "acct-vm-1", data: Data("name,url,username,password\n".utf8))
        }
        await started.waitUntilStarted()
        #expect(vm.isImporting == true)

        vm.cancelImport()
        await started.release()

        await #expect(throws: CancellationError.self) {
            _ = try await importTask.value
        }
        #expect(vm.isImporting == false)
        #expect(vm.lastImportResult == nil)
        #expect(vm.errorMessage == nil)
    }

    @Test("TransferViewModel handleSceneDeactivation scrubs passwords, cancels export, and clears buffered export payload")
    @MainActor
    func sceneDeactivationScrubsAndCancelsExport() async throws {
        let mock = MockVaultCoreService()
        let started = AsyncGate()

        await mock.setExportHandler { _, _, _ in
            await started.enterAndWaitForRelease()
            try Task.checkCancellation()
            return TransferExportPayload(
                data: Data("plaintext-secret".utf8),
                suggestedFileExtension: "json",
                isEncrypted: false,
                excludedAttachmentsCount: 0,
                excludedTrashCount: 0
            )
        }

        let vm = TransferViewModel(core: mock)
        vm.selectedExportFormat = .bitwardenJSON
        vm.importPassword = "import-secret"
        vm.exportMasterPassword = "MasterPassword!1"

        let exportTask = Task {
            try await vm.exportVault(accountID: "acct-vm-1")
        }
        await started.waitUntilStarted()
        #expect(vm.isExporting == true)

        vm.handleSceneDeactivation()
        #expect(vm.importPassword.isEmpty)
        #expect(vm.exportMasterPassword.isEmpty)
        #expect(vm.exportEncryptionPassword.isEmpty)
        #expect(vm.lastExportPayload == nil)

        await started.release()
        await #expect(throws: CancellationError.self) {
            _ = try await exportTask.value
        }
        #expect(vm.isExporting == false)
        #expect(vm.lastExportPayload == nil)
        #expect(vm.errorMessage == nil)
    }
}
