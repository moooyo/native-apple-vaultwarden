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

        let (exportID, fileURL) = try TransferExportStaging.writePrivateFile(
            data: payload.data,
            in: tempDir,
            fileExtension: "json"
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

        let finalURL = tempDir.appendingPathComponent("published-export.json")
        try staged.publish(to: finalURL)
        #expect(!FileManager.default.fileExists(atPath: staged.fileURL.path))
        #expect(FileManager.default.fileExists(atPath: finalURL.path))

        let roundTripped = try TransferEngine.importData(try Data(contentsOf: finalURL), format: .bitwardenJSON)
        #expect(roundTripped.ciphers.count == 10)
    }

    @Test("StreamingCSVExportWriter and StreamingBitwardenJSONExportWriter match in-memory export bit-for-bit")
    func streamingExportWritersBitForBitParity() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-streaming-parity-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let folders = [
            PlaintextFolder(id: "f-work", name: "Work & Ops"),
            PlaintextFolder(id: "f-dup", name: "Personal"),
            PlaintextFolder(id: "f-dup", name: "Duplicate Should Be Ignored"),
        ]

        let fixedDate = Date(timeIntervalSince1970: 1_760_000_000)
        let ciphers: [PlaintextCipher] = [
            PlaintextCipher(
                id: "c-login",
                type: .login,
                name: "GitHub \"Main\"",
                notes: "Line 1\nLine 2 with \"quotes\" and /slashes/",
                folderID: "f-work",
                favorite: true,
                reprompt: 1,
                login: PlaintextLogin(
                    username: "dev@example.com",
                    password: "P@ss,word\"123",
                    totp: "otpauth://totp/GitHub:dev?secret=JBSWY3DPEHPK3PXP",
                    uris: [
                        PlaintextUri(uri: "https://github.com/login", match: .domain),
                        PlaintextUri(uri: "https://api.github.com"),
                    ]
                ),
                fields: [
                    PlaintextField(type: .text, name: "Region", value: "us-east-1"),
                    PlaintextField(type: .hidden, name: "Recovery", value: "abc-def"),
                ],
                attachments: [
                    PlaintextAttachment(id: "att-1", fileName: "key.txt", size: "42"),
                ],
                revisionDate: fixedDate,
                creationDate: fixedDate
            ),
            PlaintextCipher(
                id: "c-note",
                type: .secureNote,
                name: "Recovery Note 笔记",
                notes: "Multiline\nnote body",
                folderID: "f-dup",
                secureNote: PlaintextSecureNote(type: .generic)
            ),
            PlaintextCipher(
                id: "c-card",
                type: .card,
                name: "Corporate Card",
                card: PlaintextCard(
                    cardholderName: "Alice",
                    brand: "Visa",
                    number: "4111111111111111",
                    expMonth: "12",
                    expYear: "2029",
                    code: "123"
                )
            ),
            PlaintextCipher(
                id: "c-trashed",
                type: .login,
                name: "Deleted Item",
                login: PlaintextLogin(username: "old", password: "old"),
                deletedDate: fixedDate
            ),
        ]

        // 1. Streaming CSV bit-for-bit parity with CSVTransfer.exportBitwardenCSV.
        let inMemoryCSV = try CSVTransfer.exportBitwardenCSV(ciphers: ciphers, folders: folders)
        let csvWriter = try StreamingCSVExportWriter(directoryURL: tempDir, folders: folders)
        // Append in multiple incremental pages.
        try csvWriter.append(contentsOf: Array(ciphers.prefix(2)))
        try csvWriter.append(contentsOf: Array(ciphers.dropFirst(2)))
        let stagedCSV = try csvWriter.finish()
        defer { stagedCSV.cleanup() }

        let streamedCSVBytes = try Data(contentsOf: stagedCSV.fileURL)
        #expect(streamedCSVBytes == inMemoryCSV.data)
        #expect(stagedCSV.metadata.byteCount == inMemoryCSV.data.count)
        #expect(stagedCSV.metadata.excludedTrashCount == inMemoryCSV.excludedTrashCount)
        #expect(stagedCSV.metadata.excludedAttachmentsCount == inMemoryCSV.excludedAttachmentsCount)
        #expect(stagedCSV.metadata.excludedUnsupportedTypesCount == inMemoryCSV.excludedUnsupportedTypesCount)

        // 2. Streaming Unencrypted Bitwarden JSON bit-for-bit parity (populated vault).
        let inMemoryJSON = try BitwardenJSONTransfer.exportUnencrypted(ciphers: ciphers, folders: folders)
        let jsonWriter = try StreamingBitwardenJSONExportWriter(
            directoryURL: tempDir,
            folders: folders,
            mode: .unencrypted
        )
        for cipher in ciphers {
            try jsonWriter.append(cipher)
        }
        let stagedJSON = try jsonWriter.finish()
        defer { stagedJSON.cleanup() }

        let streamedJSONBytes = try Data(contentsOf: stagedJSON.fileURL)
        #expect(streamedJSONBytes == inMemoryJSON.data)
        #expect(stagedJSON.metadata.byteCount == inMemoryJSON.data.count)
        #expect(stagedJSON.metadata.excludedTrashCount == inMemoryJSON.excludedTrashCount)
        #expect(stagedJSON.metadata.excludedAttachmentsCount == inMemoryJSON.excludedAttachmentsCount)

        // 3. Streaming Unencrypted Bitwarden JSON bit-for-bit parity (empty vault).
        let inMemoryEmptyJSON = try BitwardenJSONTransfer.exportUnencrypted(ciphers: [], folders: [])
        let emptyJSONWriter = try StreamingBitwardenJSONExportWriter(
            directoryURL: tempDir,
            folders: [],
            mode: .unencrypted
        )
        let stagedEmptyJSON = try emptyJSONWriter.finish()
        defer { stagedEmptyJSON.cleanup() }
        #expect(try Data(contentsOf: stagedEmptyJSON.fileURL) == inMemoryEmptyJSON.data)

        // 4. Streaming Encrypted Bitwarden JSON staging round-trips through BitwardenJSONTransfer.importEncrypted.
        let encWriter = try StreamingBitwardenJSONExportWriter(
            directoryURL: tempDir,
            folders: folders,
            mode: .encrypted(password: "strong-export-pass!", kdf: .pbkdf2(iterations: 100_000))
        )
        try encWriter.append(contentsOf: ciphers)
        let stagedEncrypted = try encWriter.finish()
        defer { stagedEncrypted.cleanup() }

        #expect(stagedEncrypted.metadata.isEncrypted == true)
        let encryptedData = try Data(contentsOf: stagedEncrypted.fileURL)
        let imported = try BitwardenJSONTransfer.importEncrypted(
            encryptedData,
            password: "strong-export-pass!"
        )
        #expect(imported.folders.count == 2)
        #expect(imported.ciphers.count == 3)
        #expect(imported.ciphers.first?.name == "GitHub \"Main\"")
    }

    @Test("StreamingBitwardenJSONExportWriter enforces caller maxBytes against final encrypted output size")
    func streamingEncryptedJSONEnforcesCallerMaxBytesOnFinalCiphertext() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-streaming-enc-cap-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let folders = [PlaintextFolder(id: "f-1", name: "Secret Folder")]
        let cipher = PlaintextCipher(
            id: "c-1",
            type: .secureNote,
            name: "Bounded Note",
            notes: String(repeating: "x", count: 200),
            folderID: "f-1",
            secureNote: PlaintextSecureNote(type: .generic)
        )

        // Plaintext JSON is ~350 bytes, while PasswordProtectedExport encrypted envelope exceeds 600 bytes.
        // Passing maxBytes: 500 lets plaintext stage succeed, then MUST fail with .fileTooLarge on final ciphertext.
        let writer = try StreamingBitwardenJSONExportWriter(
            directoryURL: tempDir,
            folders: folders,
            mode: .encrypted(password: "strong-pass!", kdf: .pbkdf2(iterations: 100_000)),
            maxBytes: 500
        )
        try writer.append(cipher)
        #expect(throws: TransferError.fileTooLarge) {
            _ = try writer.finish()
        }
    }
}
