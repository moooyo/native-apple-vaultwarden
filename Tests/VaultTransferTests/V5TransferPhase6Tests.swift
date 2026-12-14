import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("v5 Phase 6 — Resumable Batch Import & Reduced-Residency Streaming Export")
struct V5TransferPhase6Tests {
    private static func makeBrowserCSV(count: Int, prefix: String = "Site") -> Data {
        var lines = ["name,url,username,password,note"]
        lines.reserveCapacity(count + 1)
        for index in 0..<count {
            lines.append(
                "\(prefix) \(index),https://site\(index).example.test/login,user\(index)@example.test,PassSecret!\(index),Note \(index)"
            )
        }
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }

    @Test("TransferImportPlan builds redacted preview, clamps batchSize to 250, and strips org bindings")
    func importPlanPreviewAndSanitization() throws {
        let json = """
        {
          "encrypted": false,
          "folders": [
            { "id": "f-1", "name": "Engineering" }
          ],
          "items": [
            {
              "id": "orig-1",
              "organizationId": "foreign-org",
              "collectionIds": ["foreign-col-1"],
              "folderId": "f-1",
              "type": 1,
              "name": "Prod Console",
              "login": { "username": "ops", "password": "SuperSecretPassword!99" }
            },
            {
              "id": "orig-2",
              "type": 2,
              "name": "Runbook",
              "notes": "Step 1",
              "secureNote": { "type": 0 }
            }
          ]
        }
        """

        let plan = try TransferImportPlan.build(
            from: Data(json.utf8),
            format: .bitwardenJSON,
            batchSize: 1_000
        )

        #expect(plan.batchSize == TransferImportLimits.maxBatchSize)
        #expect(plan.batchSize == 250)
        #expect(plan.rows.count == 2)
        #expect(plan.rows.map(\.rowID) == ["row-0", "row-1"])
        #expect(plan.rows[0].cipher.id == nil)
        #expect(plan.rows[0].cipher.organizationID == nil)
        #expect(plan.rows[0].cipher.collectionIDs.isEmpty)

        let preview = plan.preview
        #expect(preview.folderCount == 1)
        #expect(preview.cipherCount == 2)
        #expect(preview.cipherCountsByType[.login] == 1)
        #expect(preview.cipherCountsByType[.secureNote] == 1)
        #expect(preview.estimatedBatchCount == 1)
        #expect(preview.strippedOrganizationBindingCount == 1)
    }

    @Test("Resumable batch import persists zero-secret checkpoints, skips committed rows on resume, and starts fresh after completion")
    func resumableBatchImportCancellationResumeAndReimport() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-transfer-ckpt-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = TransferImportCheckpointStore(directoryURL: tempDir)
        let csv = Self.makeBrowserCSV(count: 600, prefix: "ResumeSite")
        let plan = try TransferImportPlan.build(
            from: csv,
            format: .browserCSV,
            batchSize: 250
        )
        #expect(plan.preview.estimatedBatchCount == 3)

        actor Recorder {
            var batches: [([PlaintextCipher], [String])] = []
            var cancelAfterFirstBatch = false

            func setCancelAfterFirstBatch(_ flag: Bool) {
                cancelAfterFirstBatch = flag
            }

            func record(drafts: [PlaintextCipher], receipts: [String]) throws {
                if cancelAfterFirstBatch && !batches.isEmpty {
                    throw CancellationError()
                }
                batches.append((drafts, receipts))
            }

            func allCommittedNames() -> [String] {
                batches.flatMap { $0.0.map(\.name) }
            }

            func allReceipts() -> [String] {
                batches.flatMap(\.1)
            }
        }

        let recorder = Recorder()
        await recorder.setCancelAfterFirstBatch(true)

        // Pass 1: batch 1 (250 items) commits, batch 2 cancels.
        await #expect(throws: CancellationError.self) {
            _ = try await TransferImportRunner.execute(
                accountID: "acct-resume-1",
                plan: plan,
                checkpointStore: store,
                createFolder: { _, _ in UUID().uuidString },
                commitCipherBatch: { drafts, receipts in
                    try await recorder.record(drafts: drafts, receipts: receipts)
                }
            )
        }

        let incomplete = store.listIncomplete(accountID: "acct-resume-1")
        #expect(incomplete.count == 1)
        let ckpt = try #require(incomplete.first)
        #expect(ckpt.state == .cancelled)
        #expect(ckpt.committedCipherCount == 250)
        #expect(ckpt.remainingCipherCount == 350)
        #expect(store.listIncomplete(accountID: "other-account").isEmpty)

        // Verify the on-disk checkpoint contains ZERO plaintext secrets or item names.
        let files = try FileManager.default.contentsOfDirectory(at: tempDir, includingPropertiesForKeys: nil)
        #expect(files.count == 1)
        let rawCheckpointText = try #require(String(data: try Data(contentsOf: files[0]), encoding: .utf8))
        #expect(!rawCheckpointText.contains("PassSecret!"))
        #expect(!rawCheckpointText.contains("ResumeSite"))
        #expect(!rawCheckpointText.contains("site0.example.test"))
        #expect(!rawCheckpointText.contains("user0@example.test"))

        let firstJobID = ckpt.jobID

        // Pass 2: resume from checkpoint -> commits only the remaining 350 items (250 + 100) with the SAME jobID.
        await recorder.setCancelAfterFirstBatch(false)
        let resumeReport = try await TransferImportRunner.execute(
            accountID: "acct-resume-1",
            plan: plan,
            checkpointStore: store,
            createFolder: { _, _ in UUID().uuidString },
            commitCipherBatch: { drafts, receipts in
                try await recorder.record(drafts: drafts, receipts: receipts)
            }
        )

        #expect(resumeReport.status == .completed)
        #expect(resumeReport.resumedFromCheckpoint == true)
        #expect(resumeReport.jobID == firstJobID)
        #expect(resumeReport.previouslyCommittedCipherCount == 250)
        #expect(resumeReport.newlyCommittedCipherCount == 350)
        #expect(resumeReport.totalCommittedCipherCount == 600)
        #expect(resumeReport.remainingCipherCount == 0)
        #expect(resumeReport.batchesCommittedInRun == 2)

        // Exactly 600 distinct committed rows, zero duplicates, all sharing firstJobID receipts.
        let committedNames = await recorder.allCommittedNames()
        #expect(committedNames.count == 600)
        #expect(Set(committedNames).count == 600)
        let firstRunReceipts = await recorder.allReceipts()
        #expect(firstRunReceipts.count == 600)
        #expect(Set(firstRunReceipts).count == 600)
        #expect(firstRunReceipts.allSatisfy { $0.hasPrefix("import:\(firstJobID):row-") })

        // Completed job removes checkpoint so a new explicit re-import uses a new jobID and preserves user semantics.
        #expect(store.listIncomplete(accountID: "acct-resume-1").isEmpty)

        let secondImportReport = try await TransferImportRunner.execute(
            accountID: "acct-resume-1",
            plan: plan,
            checkpointStore: store,
            createFolder: { _, _ in UUID().uuidString },
            commitCipherBatch: { drafts, receipts in
                try await recorder.record(drafts: drafts, receipts: receipts)
            }
        )
        #expect(secondImportReport.resumedFromCheckpoint == false)
        #expect(secondImportReport.jobID != firstJobID)
        #expect(secondImportReport.newlyCommittedCipherCount == 600)
    }

    @Test("Resumable import does not duplicate already-created folders after mid-folder interruption")
    func resumableImportFolderIdempotency() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-transfer-folders-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let store = TransferImportCheckpointStore(directoryURL: tempDir)
        let json = """
        {
          "encrypted": false,
          "folders": [
            { "id": "src-f1", "name": "Alpha" },
            { "id": "src-f2", "name": "Beta" },
            { "id": "src-f3", "name": "Gamma" }
          ],
          "items": [
            { "type": 1, "name": "Item 1", "folderId": "src-f1", "login": { "username": "a", "password": "p1" } },
            { "type": 1, "name": "Item 2", "folderId": "src-f3", "login": { "username": "b", "password": "p2" } }
          ]
        }
        """
        let plan = try TransferImportPlan.build(from: Data(json.utf8), format: .bitwardenJSON)

        actor FolderTracker {
            var created: [(name: String, id: String)] = []
            var failOnThird = true
            var committedDrafts: [PlaintextCipher] = []

            func create(_ folder: PlaintextFolder) throws -> String {
                if failOnThird && created.count == 2 {
                    throw CancellationError()
                }
                let id = "local-folder-\(created.count + 1)"
                created.append((folder.name, id))
                return id
            }

            func allowAll() { failOnThird = false }

            func commit(_ drafts: [PlaintextCipher]) {
                committedDrafts.append(contentsOf: drafts)
            }
        }

        let tracker = FolderTracker()
        await #expect(throws: CancellationError.self) {
            _ = try await TransferImportRunner.execute(
                accountID: "acct-folders",
                plan: plan,
                checkpointStore: store,
                createFolder: { folder, _ in try await tracker.create(folder) },
                commitCipherBatch: { drafts, _ in await tracker.commit(drafts) }
            )
        }

        #expect(await tracker.created.count == 2)
        await tracker.allowAll()

        let report = try await TransferImportRunner.execute(
            accountID: "acct-folders",
            plan: plan,
            checkpointStore: store,
            createFolder: { folder, _ in try await tracker.create(folder) },
            commitCipherBatch: { drafts, _ in await tracker.commit(drafts) }
        )

        #expect(report.resumedFromCheckpoint == true)
        #expect(report.previouslyCommittedFolderCount == 2)
        #expect(report.newlyCommittedFolderCount == 1)
        #expect(report.totalCommittedFolderCount == 3)
        #expect(await tracker.created.map(\.name) == ["Alpha", "Beta", "Gamma"])

        let drafts = await tracker.committedDrafts
        #expect(drafts.count == 2)
        #expect(drafts[0].folderID == "local-folder-1")
        #expect(drafts[1].folderID == "local-folder-3")
    }

    @Test("Streaming exporter bounds decrypted chunk size, skips excluded rows before decryption, and roundtrips all 3 formats")
    func streamingExportBoundedChunksAndRoundTrips() async throws {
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
                login: PlaintextLogin(username: "gone", password: "MustNeverBeDecrypted"),
                deletedDate: Date(timeIntervalSince1970: 1_700_000_000)
            )
        )

        actor DecryptStats {
            var maxChunkSize = 0
            var decryptedIDs: [String] = []
            func record(_ chunk: [PlaintextCipher]) {
                maxChunkSize = max(maxChunkSize, chunk.count)
                decryptedIDs.append(contentsOf: chunk.compactMap(\.id))
            }
        }

        // 1. Unencrypted JSON with chunkSize = 4
        let jsonStats = DecryptStats()
        let jsonPayload = try await TransferStreamingExporter.exportChunked(
            rows: sourceCiphers,
            folders: folders,
            format: .bitwardenJSON,
            chunkSize: 4,
            classifyRow: { $0.deletedDate != nil ? .excludedTrash : .include },
            decryptChunk: { chunk in
                await jsonStats.record(chunk)
                return chunk
            }
        )
        #expect(await jsonStats.maxChunkSize == 4)
        #expect(!(await jsonStats.decryptedIDs.contains("trashed-1")))
        #expect(jsonPayload.excludedTrashCount == 1)
        #expect(jsonPayload.excludedAttachmentsCount == 4)

        let importedJSON = try TransferEngine.importData(jsonPayload.data, format: .bitwardenJSON)
        #expect(importedJSON.folders == folders)
        #expect(importedJSON.ciphers.count == 17)
        #expect(importedJSON.ciphers.last?.type == .card)

        // 2. Encrypted JSON with chunkSize = 4 (PBKDF2 minimum iterations for fast deterministic test)
        let encPayload = try await TransferStreamingExporter.exportChunked(
            rows: sourceCiphers,
            folders: folders,
            format: .bitwardenEncryptedJSON,
            password: "ExportPassphrase!2026",
            kdf: .pbkdf2(iterations: KDF.minimumPBKDF2Iterations),
            chunkSize: 4,
            classifyRow: { $0.deletedDate != nil ? .excludedTrash : .include },
            decryptChunk: { $0 }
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

        // 3. Bitwarden CSV skips BOTH trashed items AND cards before decryption
        let csvStats = DecryptStats()
        let csvPayload = try await TransferStreamingExporter.exportChunked(
            rows: sourceCiphers,
            folders: folders,
            format: .bitwardenCSV,
            chunkSize: 4,
            classifyRow: { cipher in
                if cipher.deletedDate != nil { return .excludedTrash }
                if cipher.type != .login && cipher.type != .secureNote {
                    return .excludedUnsupportedType(attachmentCount: cipher.attachments.count)
                }
                return .include
            },
            decryptChunk: { chunk in
                await csvStats.record(chunk)
                return chunk
            }
        )
        #expect(await csvStats.maxChunkSize == 4)
        let csvDecrypted = await csvStats.decryptedIDs
        #expect(!csvDecrypted.contains("trashed-1"))
        #expect(!csvDecrypted.contains("card-1"))
        #expect(csvPayload.excludedTrashCount == 1)
        #expect(csvPayload.excludedUnsupportedTypesCount == 1)
        #expect(csvPayload.excludedAttachmentsCount == 4)

        let importedCSV = try TransferEngine.importData(csvPayload.data, format: .bitwardenCSV)
        #expect(importedCSV.ciphers.count == 16)
    }

    @Test("Temporary file streaming export publishes atomically on success and cleans up partial file on cancellation")
    func temporaryFileExportAtomicPublishAndCancelCleanup() async throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("v5-stream-export-\(UUID().uuidString.lowercased())", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let ciphers = (0..<10).map { idx in
            PlaintextCipher(
                id: "c-\(idx)",
                type: .login,
                name: "Item \(idx)",
                login: PlaintextLogin(username: "u\(idx)", password: "p\(idx)")
            )
        }

        // 1. Mid-stream cancellation must remove the partial temporary file automatically.
        actor ChunkCounter {
            var count = 0
            func next() -> Int {
                count += 1
                return count
            }
        }
        let counter = ChunkCounter()

        await #expect(throws: CancellationError.self) {
            _ = try await TransferStreamingExporter.exportToTemporaryFile(
                rows: ciphers,
                folders: [],
                format: .bitwardenJSON,
                chunkSize: 3,
                temporaryDirectory: tempDir,
                checkActive: {
                    if await counter.next() >= 3 {
                        throw CancellationError()
                    }
                },
                decryptChunk: { $0 }
            )
        }
        let leftoverAfterCancel = try FileManager.default.contentsOfDirectory(at: tempDir, includingPropertiesForKeys: nil)
        #expect(leftoverAfterCancel.isEmpty)

        // 2. Uninterrupted export stages a 0600 file and publishes atomically to destination.
        let staged = try await TransferStreamingExporter.exportToTemporaryFile(
            rows: ciphers,
            folders: [],
            format: .bitwardenJSON,
            chunkSize: 3,
            temporaryDirectory: tempDir,
            decryptChunk: { $0 }
        )
        let attrs = try FileManager.default.attributesOfItem(atPath: staged.fileURL.path)
        let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue
        #expect(perms == 0o600)

        let finalURL = tempDir.appendingPathComponent("published-export.json")
        try staged.publish(to: finalURL)
        #expect(!FileManager.default.fileExists(atPath: staged.fileURL.path))
        #expect(FileManager.default.fileExists(atPath: finalURL.path))

        let roundTripped = try TransferEngine.importData(try Data(contentsOf: finalURL), format: .bitwardenJSON)
        #expect(roundTripped.ciphers.count == 10)
    }
}
