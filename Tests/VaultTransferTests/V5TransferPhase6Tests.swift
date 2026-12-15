import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("Single-Pass Transfer Export & Staged File Handoff")
struct V5TransferPhase6Tests {
    @Test("Single-pass exporter excludes trashed and unsupported rows and roundtrips all 3 formats")
    func singlePassExportRoundTripsAllFormats() async throws {
        let folders = [
            PlaintextFolder(id: "f-work", name: "Work"),
            PlaintextFolder(id: "f-home", name: "Home"),
        ]
        var sourceCiphers: [PlaintextCipher] = []
        for idx in 0..<15 {
            sourceCiphers.append(
                PlaintextCipher(
                    id: "login-\(idx)",
                    type: .login,
                    name: "Login \(idx)",
                    notes: "Line 1\nLine 2 \"quoted\"",
                    folderID: idx.isMultiple(of: 2) ? "f-work" : "f-home",
                    favorite: idx == 0,
                    reprompt: idx == 1 ? 1 : 0,
                    login: PlaintextLogin(
                        username: "user\(idx)@example.test",
                        password: "Secret!\(idx)",
                        totp: "JBSWY3DPEHPK3PXP",
                        uris: [PlaintextUri(uri: "https://app\(idx).example.test")]
                    ),
                    fields: [PlaintextField(type: .text, name: "Tier", value: "prod")],
                    attachments: idx < 3 ? [PlaintextAttachment(id: "att-\(idx)", fileName: "f.txt")] : []
                )
            )
        }
        sourceCiphers.append(
            PlaintextCipher(
                id: "note-1",
                type: .secureNote,
                name: "Recovery Note",
                notes: "Keep safe",
                folderID: "f-home",
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )
        sourceCiphers.append(
            PlaintextCipher(
                id: "card-1",
                type: .card,
                name: "Card Secret",
                card: PlaintextCard(cardholderName: "Alice", brand: "Visa", number: "4111111111111111", code: "123"),
                attachments: [PlaintextAttachment(id: "att-card", fileName: "scan.pdf")]
            )
        )
        sourceCiphers.append(
            PlaintextCipher(
                id: "trashed-1",
                type: .login,
                name: "Deleted Secret",
                login: PlaintextLogin(username: "gone", password: "MustNeverBeExported"),
                deletedDate: Date(timeIntervalSince1970: 1_700_000_000)
            )
        )

        let jsonPayload = try TransferEngine.exportVault(
            ciphers: sourceCiphers,
            folders: folders,
            format: .bitwardenJSON
        )
        #expect(jsonPayload.excludedTrashCount == 1)
        #expect(jsonPayload.excludedAttachmentsCount == 4)

        let importedJSON = try TransferEngine.importData(jsonPayload.data, format: .bitwardenJSON)
        #expect(importedJSON.folders == folders)
        #expect(importedJSON.ciphers.count == 17)
        #expect(importedJSON.ciphers.last?.type == .card)

        let encPayload = try TransferEngine.exportVault(
            ciphers: sourceCiphers,
            folders: folders,
            format: .bitwardenEncryptedJSON,
            password: "ExportPassphrase!2026",
            kdf: .pbkdf2(iterations: KDF.minimumPBKDF2Iterations)
        )
        #expect(encPayload.isEncrypted == true)
        #expect(encPayload.excludedTrashCount == 1)
        #expect(encPayload.excludedAttachmentsCount == 4)
        let importedEnc = try TransferEngine.importData(
            encPayload.data,
            format: .bitwardenEncryptedJSON,
            password: "ExportPassphrase!2026"
        )
        #expect(importedEnc.ciphers == importedJSON.ciphers)
        #expect(importedEnc.folders == folders)

        let csvPayload = try TransferEngine.exportVault(
            ciphers: sourceCiphers,
            folders: folders,
            format: .bitwardenCSV
        )
        #expect(csvPayload.excludedTrashCount == 1)
        #expect(csvPayload.excludedUnsupportedTypesCount == 1)
        #expect(csvPayload.excludedAttachmentsCount == 4)

        let importedCSV = try TransferEngine.importData(csvPayload.data, format: .bitwardenCSV)
        #expect(importedCSV.ciphers.count == 16)
    }

    @Test("Staged export file enforces 0600 permissions, backup exclusion, and atomic publish")
    func stagedExportFileAtomicPublishAndLeaseCleanup() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-stage-export-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let ciphers = (0..<10).map { idx in
            PlaintextCipher(
                id: "c-\(idx)",
                type: .login,
                name: "Item \(idx)",
                login: PlaintextLogin(username: "u\(idx)", password: "p\(idx)")
            )
        }
        let payload = try TransferEngine.exportVault(
            ciphers: ciphers,
            folders: [],
            format: .bitwardenJSON
        )

        let (exportID, fileURL) = try TransferExportStagingRegistry.shared.stageAtomically(
            data: payload.data,
            accountID: "acct-stage-test",
            in: tempDir,
            fileExtension: "json",
            sweepInterruptedBeforeStart: false
        )
        let staged = StagedTransferExportFile(
            id: exportID,
            fileURL: fileURL,
            metadata: TransferExportMetadata(
                suggestedFileExtension: "json",
                isEncrypted: false,
                excludedAttachmentsCount: 0,
                excludedTrashCount: 0,
                excludedUnsupportedTypesCount: 0,
                byteCount: payload.data.count
            )
        )

        let attrs = try FileManager.default.attributesOfItem(atPath: staged.fileURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)
        #expect(try staged.fileURL.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup == true)
        #expect(TransferExportStagingRegistry.shared.isActive(id: staged.id))

        let finalURL = tempDir.appendingPathComponent("published-export.json")
        try staged.publish(to: finalURL)
        #expect(!FileManager.default.fileExists(atPath: staged.fileURL.path))
        #expect(!TransferExportStagingRegistry.shared.isActive(id: staged.id))
        #expect(FileManager.default.fileExists(atPath: finalURL.path))

        let roundTripped = try TransferEngine.importData(try Data(contentsOf: finalURL), format: .bitwardenJSON)
        #expect(roundTripped.ciphers.count == 10)
    }
}
