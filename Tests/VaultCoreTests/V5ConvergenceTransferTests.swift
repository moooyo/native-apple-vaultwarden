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

        TransferFileHandoff.secureDelete(at: jsonExport.fileURL)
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
        TransferFileHandoff.secureDelete(at: encExport.fileURL)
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

        TransferFileHandoff.secureDelete(at: csvExport.fileURL)
        #expect(Self.directoryFileNames(at: harness.container.exportStagingDirectory()).isEmpty)
    }

    @Test("V5Convergence H4: Locked and signed-out accounts reject exports")
    func lockedAndSignedOutAccountsRejectExports() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (accountA, passwordA) = try await signInAccount(in: harness, email: "h4-lock-a@example.test")
        let (accountB, passwordB) = try await signInAccount(in: harness, email: "h4-lock-b@example.test")

        _ = await harness.container.lock(accountID: accountA.id)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.exportVaultToFile(
                accountID: accountA.id,
                masterPassword: passwordA,
                format: .bitwardenJSON,
                exportPassword: nil
            )
        }

        try await harness.container.signOut(accountID: accountB.id)
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.container.exportVaultToFile(
                accountID: accountB.id,
                masterPassword: passwordB,
                format: .bitwardenJSON,
                exportPassword: nil
            )
        }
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

    @Test("Preview and single-pass import enforce destination folder ownership")
    func previewAndImportEnforceDestinationFolderOwnership() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let (accountA, _) = try await signInAccount(in: harness, email: "h7-a@example.test")
        let (accountB, _) = try await signInAccount(in: harness, email: "h7-b@example.test")
        let folderA = try await harness.container.createFolder(accountID: accountA.id, name: "DestA")
        let folderB = try await harness.container.createFolder(accountID: accountB.id, name: "DestB")

        let csv = Self.makeSyntheticCSV(count: 15, prefix: "ReceiptRow")

        // Missing or cross-account destination folder must fail closed in both preview and import.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.previewImport(
                accountID: accountA.id,
                data: csv,
                format: .browserCSV,
                password: nil,
                destinationFolderID: "non-existent-folder"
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

        let preview = try await harness.container.previewImport(
            accountID: accountA.id,
            data: csv,
            format: .browserCSV,
            password: nil,
            destinationFolderID: folderA.id
        )
        #expect(preview.itemCount == 15)
        #expect(preview.folderCount == 0)

        let summary = try await harness.container.importVault(
            accountID: accountA.id,
            data: csv,
            format: .browserCSV,
            password: nil,
            destinationFolderID: folderA.id
        )
        #expect(summary.importedCipherCount == 15)
        let finalItems = try await harness.container.vaultSnapshot(accountID: accountA.id, scope: .active)
        #expect(finalItems.summaries.count == 15)
        #expect(finalItems.summaries.allSatisfy { $0.folderID == folderA.id })
    }
}
