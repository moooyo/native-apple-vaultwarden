import Foundation
import Testing
@testable import VaultCore
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

@Suite("Step 4: End-to-End Cipher Attachments")
struct AttachmentEndToEndTests {
    @Test("Upload, summary projection update, download with HMAC verification, and delete")
    func fullAttachmentUploadDownloadDeleteFlow() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "attach@example.com",
            password: "AttachmentStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Recovery Bundle",
                notes: "Contains backup codes",
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )
        #expect(created.hasAttachments == false)

        let plaintext = Data("SUPER-SECRET-RECOVERY-CODES-2026-OPENVAULT\nline2\n".utf8)
        let sourceURL = harness.tempDirectory.appendingPathComponent("recovery-codes.txt")
        try plaintext.write(to: sourceURL)

        let afterUpload = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: created.id,
            fileURL: sourceURL,
            fileName: nil,
            repromptPassword: nil
        )
        #expect(afterUpload.attachments.count == 1)
        let attachment = try #require(afterUpload.attachments.first)
        #expect(attachment.fileName == "recovery-codes.txt")
        #expect(attachment.hasEncryptionKey == true)

        // Verify server only received encrypted ciphertext (zero plaintext leakage).
        let remoteID = try await harness.database.resolveCipherID(created.id, accountID: account.id)
        let serverCiphertext = try #require(
            harness.server.uploadedAttachmentBytes(cipherID: remoteID, attachmentID: attachment.id)
        )
        #expect(serverCiphertext.first == 0x02)
        #expect(serverCiphertext.range(of: Data("RECOVERY-CODES".utf8)) == nil)

        // Verify summary index materialized `hasAttachments == true`.
        let pageAfterUpload = try await harness.container.querySummaries(
            accountID: account.id,
            request: SummaryQueryRequest(scope: .active)
        )
        let summaryAfterUpload = try #require(pageAfterUpload.items.first { $0.id == created.id })
        #expect(summaryAfterUpload.hasAttachments == true)

        // Download & decrypt byte-exact plaintext.
        let downloaded = try await harness.container.downloadAttachment(
            accountID: account.id,
            cipherID: created.id,
            attachmentID: attachment.id,
            repromptPassword: nil
        )
        #expect(downloaded.id == attachment.id)
        #expect(downloaded.fileName == "recovery-codes.txt")
        #expect(downloaded.data == plaintext)

        // Delete attachment & verify summary index returns `hasAttachments == false`.
        let afterDelete = try await harness.container.deleteAttachment(
            accountID: account.id,
            cipherID: created.id,
            attachmentID: attachment.id,
            repromptPassword: nil
        )
        #expect(afterDelete.attachments.isEmpty)
        let pageAfterDelete = try await harness.container.querySummaries(
            accountID: account.id,
            request: SummaryQueryRequest(scope: .active)
        )
        let summaryAfterDelete = try #require(pageAfterDelete.items.first { $0.id == created.id })
        #expect(summaryAfterDelete.hasAttachments == false)
    }

    @Test("Tampered server ciphertext fails HMAC verification during download")
    func tamperedCiphertextRejectedOnDownload() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "tamper@example.com",
            password: "TamperStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(type: .secureNote, name: "Tamper Target")
        )
        let sourceURL = harness.tempDirectory.appendingPathComponent("secret.bin")
        try Data(repeating: 0x5A, count: 4096).write(to: sourceURL)

        let detail = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: created.id,
            fileURL: sourceURL,
            fileName: "secret.bin",
            repromptPassword: nil
        )
        let attachmentID = try #require(detail.attachments.first?.id)

        // Flip a byte inside the encrypted ciphertext body on the mock server.
        let remoteID = try await harness.database.resolveCipherID(created.id, accountID: account.id)
        var tampered = try #require(
            harness.server.uploadedAttachmentBytes(cipherID: remoteID, attachmentID: attachmentID)
        )
        tampered[tampered.count - 5] ^= 0xFF
        harness.server.setUploadedAttachmentBytes(tampered, cipherID: remoteID, attachmentID: attachmentID)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: created.id,
                attachmentID: attachmentID,
                repromptPassword: nil
            )
        }

        // Security regression: replacing a modern keyed attachment's binary blob with an
        // unauthenticated type-0 header MUST be rejected (no type-0 MAC downgrade).
        var downgradedType0 = Data([0x00])
        downgradedType0.append(Data(repeating: 0xAA, count: 16))
        downgradedType0.append(Data(repeating: 0xBB, count: 32))
        harness.server.setUploadedAttachmentBytes(downgradedType0, cipherID: remoteID, attachmentID: attachmentID)
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: created.id,
                attachmentID: attachmentID,
                repromptPassword: nil
            )
        }
    }

    @Test("Reprompt, read-only, trashed guards, filename sanitization, and ambiguous upload retention")
    func securityGuardsSanitizationAndUploadRetention() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "guards@example.com",
            password: "GuardsStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        let repromptCipher = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Protected Vault Item",
                reprompt: 1
            )
        )
        let sourceURL = harness.tempDirectory.appendingPathComponent("doc.pdf")
        let payload = Data("%PDF-1.7-test".utf8)
        try payload.write(to: sourceURL)

        // Upload without reprompt password MUST fail.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: repromptCipher.id,
                fileURL: sourceURL,
                fileName: "../../evil/path/doc.pdf",
                repromptPassword: nil
            )
        }

        // Upload with valid reprompt password succeeds and sanitizes filename traversal.
        let uploaded = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: repromptCipher.id,
            fileURL: sourceURL,
            fileName: "../../evil/path/doc.pdf",
            repromptPassword: fixture.password
        )
        let attID = try #require(uploaded.attachments.first?.id)
        #expect(uploaded.attachments.first?.fileName == "doc.pdf")

        // Download without reprompt MUST fail; with reprompt succeeds.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: repromptCipher.id,
                attachmentID: attID,
                repromptPassword: nil
            )
        }
        let downloaded = try await harness.container.downloadAttachment(
            accountID: account.id,
            cipherID: repromptCipher.id,
            attachmentID: attID,
            repromptPassword: fixture.password
        )
        #expect(downloaded.fileName == "doc.pdf")
        #expect(downloaded.data == payload)

        // Delete without reprompt MUST fail; with reprompt succeeds.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deleteAttachment(
                accountID: account.id,
                cipherID: repromptCipher.id,
                attachmentID: attID,
                repromptPassword: nil
            )
        }
        _ = try await harness.container.deleteAttachment(
            accountID: account.id,
            cipherID: repromptCipher.id,
            attachmentID: attID,
            repromptPassword: fixture.password
        )

        // A 5xx can follow a successful upload. Keep both the source and the reservation until verified.
        let normalCipher = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(type: .secureNote, name: "Cleanup Item")
        )
        let deletesBefore = harness.server.deletedAttachmentIDs.count
        harness.server.setFailNextAttachmentUpload(true)
        await #expect(throws: FileUploadPendingError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: normalCipher.id,
                fileURL: sourceURL,
                fileName: "orphan.pdf",
                repromptPassword: nil
            )
        }
        #expect(harness.server.deletedAttachmentIDs.count == deletesBefore)
        let pending = try #require(try await harness.container.pendingFileUploads(accountID: account.id).first)
        #expect(pending.state == .verifying)
        try await harness.container.discardFileUpload(accountID: account.id, jobID: pending.id)
        #expect(harness.server.deletedAttachmentIDs.count == deletesBefore)

        // Trashed cipher rejects upload and delete while permitting download.
        let detailBeforeTrash = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: normalCipher.id,
            fileURL: sourceURL,
            fileName: "kept.pdf",
            repromptPassword: nil
        )
        let keptAttID = try #require(detailBeforeTrash.attachments.first { $0.fileName == "kept.pdf" }?.id)
        try await harness.container.trashCipher(accountID: account.id, cipherID: normalCipher.id)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: normalCipher.id,
                fileURL: sourceURL,
                fileName: "blocked.pdf",
                repromptPassword: nil
            )
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deleteAttachment(
                accountID: account.id,
                cipherID: normalCipher.id,
                attachmentID: keptAttID,
                repromptPassword: nil
            )
        }
        let recoveredFromTrash = try await harness.container.downloadAttachment(
            accountID: account.id,
            cipherID: normalCipher.id,
            attachmentID: keptAttID,
            repromptPassword: nil
        )
        #expect(recoveredFromTrash.data == payload)
    }

    @Test("ServerEnvironment.validateDownloadURL allows same-origin homelab/relative URLs and blocks cross-origin SSRF")
    func downloadURLValidationAndSSRFProtection() throws {
        let homelabEnv = try ServerEnvironment(
            baseURL: URL(string: "https://vault.lan")!
        )
        // Relative URL resolves against baseURL as same-origin.
        let rel = try homelabEnv.validateDownloadURL(URL(string: "/attachments/c1/a1?t=abc")!)
        #expect(rel.isSameOrigin == true)
        #expect(rel.url.absoluteString == "https://vault.lan/attachments/c1/a1?t=abc")

        // Same-origin homelab URL allowed with isSameOrigin = true.
        let same = try homelabEnv.validateDownloadURL(URL(string: "https://vault.lan/attachments/c1/a1")!)
        #expect(same.isSameOrigin == true)

        // Valid external HTTPS cloud URL allowed with isSameOrigin = false.
        let azure = try homelabEnv.validateDownloadURL(URL(string: "https://storage.blob.core.windows.net/att/1?sig=x")!)
        #expect(azure.isSameOrigin == false)

        // Cross-origin IP literal (cloud metadata SSRF) MUST be rejected.
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try homelabEnv.validateDownloadURL(URL(string: "https://169.254.169.254/latest/meta-data")!)
        }

        // Cross-origin .lan host MUST be rejected.
        #expect(throws: NetworkingError.invalidServerURL) {
            _ = try homelabEnv.validateDownloadURL(URL(string: "https://router.lan/admin")!)
        }

        // Plaintext HTTP external URL MUST be rejected.
        #expect(throws: NetworkingError.insecureScheme) {
            _ = try homelabEnv.validateDownloadURL(URL(string: "http://storage.blob.core.windows.net/att/1")!)
        }
    }

    @Test("Offline-created parent retains stable local ID and folder association across attachment operations and rejects wire keys")
    func stableLocalIdentityAcrossOfflineParentAttachmentOperations() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "stable-attach@example.com",
            password: "StableAttachPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        // Create both folder and cipher offline so their local IDs differ from server wire IDs after sync.
        harness.server.setOffline(true)
        let folder = try await harness.container.createFolder(accountID: account.id, name: "Offline Folder")
        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Offline Parent",
                folderID: folder.id,
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )

        let plaintext = Data("STABLE-LOCAL-ATTACHMENT-PAYLOAD-2026".utf8)
        let sourceURL = harness.tempDirectory.appendingPathComponent("stable.txt")
        try plaintext.write(to: sourceURL)

        // Even while online, unsynced offline parents MUST NOT dispatch placeholder IDs to the server.
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: created.id,
                attachmentID: "att-nonexistent",
                repromptPassword: nil
            )
        }
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deleteAttachment(
                accountID: account.id,
                cipherID: created.id,
                attachmentID: "att-nonexistent",
                repromptPassword: nil
            )
        }
        #expect(harness.server.deletedAttachmentIDs.isEmpty)
        await #expect(throws: FileUploadPendingError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: created.id,
                fileURL: sourceURL,
                fileName: nil,
                repromptPassword: nil
            )
        }
        #expect(harness.server.reservationPosts == 0 && harness.server.binaryPosts == 0)
        let stagedJob = try #require(try await harness.database.fileUploads(accountID: account.id).first)
        if case .attachment(let stagedOwner, _, _, _, _) = stagedJob.document.request {
            #expect(stagedOwner == created.id)
        } else {
            Issue.record("Expected staged attachment job")
        }
        try await harness.container.discardFileUpload(accountID: account.id, jobID: stagedJob.id)

        // Sync offline folder + cipher; wire IDs must diverge while local IDs remain canonical forever.
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let wireCipherID = try await harness.database.resolveCipherID(created.id, accountID: account.id)
        let wireFolderID = try #require(try await harness.database.resolveFolderID(folder.id, accountID: account.id))
        #expect(wireCipherID != created.id)
        #expect(wireFolderID != folder.id)
        #expect(try await harness.database.resolvedCipher(created.id, accountID: account.id)?.folderID == folder.id)
        #expect(try await harness.database.resolvedCipher(wireCipherID, accountID: account.id) == nil)

        // Wire keys MUST NOT be accepted as local cipher IDs for upload, download, or delete.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.uploadAttachment(
                accountID: account.id,
                cipherID: wireCipherID,
                fileURL: sourceURL,
                fileName: nil,
                repromptPassword: nil
            )
        }
        #expect(harness.server.reservationPosts == 0 && harness.server.binaryPosts == 0)
        #expect(try await harness.database.uploadCount(accountID: account.id) == 0)

        // Upload using the stable local ID; server stores bytes under wireCipherID, local DB stays on created.id + folder.id.
        let afterUpload = try await harness.container.uploadAttachment(
            accountID: account.id,
            cipherID: created.id,
            fileURL: sourceURL,
            fileName: nil,
            repromptPassword: nil
        )
        #expect(afterUpload.id == created.id)
        #expect(afterUpload.folderID == folder.id)
        let attachment = try #require(afterUpload.attachments.first)
        #expect(harness.server.uploadedAttachmentBytes(cipherID: wireCipherID, attachmentID: attachment.id) != nil)
        #expect(harness.server.uploadedAttachmentBytes(cipherID: created.id, attachmentID: attachment.id) == nil)
        let localRowAfterUpload = try #require(try await harness.database.resolvedCipher(created.id, accountID: account.id))
        #expect(localRowAfterUpload.id == created.id)
        #expect(localRowAfterUpload.folderID == folder.id)
        #expect(try await harness.database.resolvedCipher(wireCipherID, accountID: account.id) == nil)
        let localAttachments = try await harness.database.attachments(accountID: account.id, cipherID: created.id)
        #expect(localAttachments.map(\.id) == [attachment.id])
        #expect(localAttachments.allSatisfy { $0.cipherID == created.id })
        #expect(try await harness.database.attachments(accountID: account.id, cipherID: wireCipherID).isEmpty)

        // Download rejects wire key and succeeds with local ID.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.downloadAttachment(
                accountID: account.id,
                cipherID: wireCipherID,
                attachmentID: attachment.id,
                repromptPassword: nil
            )
        }
        let downloaded = try await harness.container.downloadAttachment(
            accountID: account.id,
            cipherID: created.id,
            attachmentID: attachment.id,
            repromptPassword: nil
        )
        #expect(downloaded.id == attachment.id)
        #expect(downloaded.fileName == "stable.txt")
        #expect(downloaded.data == plaintext)

        // Delete rejects wire key (without touching server) and succeeds with local ID.
        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.deleteAttachment(
                accountID: account.id,
                cipherID: wireCipherID,
                attachmentID: attachment.id,
                repromptPassword: nil
            )
        }
        #expect(harness.server.deletedAttachmentIDs.isEmpty)

        let afterDelete = try await harness.container.deleteAttachment(
            accountID: account.id,
            cipherID: created.id,
            attachmentID: attachment.id,
            repromptPassword: nil
        )
        #expect(afterDelete.id == created.id)
        #expect(afterDelete.folderID == folder.id)
        #expect(afterDelete.attachments.isEmpty)
        #expect(try await harness.database.resolvedCipher(created.id, accountID: account.id)?.folderID == folder.id)
        #expect(try await harness.database.resolvedCipher(wireCipherID, accountID: account.id) == nil)
        #expect(try await harness.database.attachments(accountID: account.id, cipherID: created.id).isEmpty)

        // Full resync preserves the same local cipher ID and local folder association.
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let afterSync = try await harness.container.cipherDetail(accountID: account.id, cipherID: created.id)
        #expect(afterSync.id == created.id)
        #expect(afterSync.folderID == folder.id)
        #expect(afterSync.attachments.isEmpty)
        #expect(try await harness.database.resolvedCipher(wireCipherID, accountID: account.id) == nil)
    }

    @Test("Authoritative attachment persistence validates wire/local identity, folder collisions, pending edits, and current lease")
    func attachmentPersistenceMetadataValidationAndLeaseGuards() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "att-meta@example.com",
            password: "AttachmentMetaPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        ) else {
            Issue.record("Sign-in failed")
            return
        }

        harness.server.setOffline(true)
        let folder = try await harness.container.createFolder(accountID: account.id, name: "Primary Folder")
        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Primary Note",
                folderID: folder.id,
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )
        try await harness.advancePastRetries()
        harness.server.setOffline(false)
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)

        let wireCipherID = try await harness.database.resolveCipherID(created.id, accountID: account.id)
        let wireFolderID = try #require(try await harness.database.resolveFolderID(folder.id, accountID: account.id))
        #expect(wireCipherID != created.id)
        #expect(wireFolderID != folder.id)

        // Create an unrelated offline folder so its local ID is reserved and must reject wire collisions.
        harness.server.setOffline(true)
        let reservedFolder = try await harness.container.createFolder(accountID: account.id, name: "Reserved Offline Folder")
        let expectedRow = try #require(try await harness.database.resolvedCipher(created.id, accountID: account.id))
        let lease = try await harness.container.activeLease(for: account.id)
        let route = try await harness.database.syncRoute(accountID: account.id)
        let encName = try EncString(parsing: try #require(expectedRow.encName))
        let encKey = try expectedRow.encCipherKey.map(EncString.init(parsing:))

        // 1. Server response carrying local placeholder ID instead of wire ID must be rejected.
        let wrongIDResponse = CipherResponse(
            id: created.id,
            organizationId: expectedRow.organizationID,
            folderId: wireFolderID,
            type: .secureNote,
            name: encName,
            notes: nil,
            favorite: false,
            reprompt: 0,
            edit: true,
            viewPassword: true,
            login: nil,
            card: nil,
            identity: nil,
            secureNote: SecureNoteModel(type: .generic),
            sshKey: nil,
            fields: nil,
            attachments: nil,
            collectionIds: nil,
            passwordHistory: nil,
            key: encKey,
            revisionDate: Date(),
            creationDate: Date(),
            deletedDate: nil,
            archivedDate: nil
        )
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.persistAuthoritativeAttachmentCipher(
                wrongIDResponse,
                expected: expectedRow,
                lease: lease, route: route
            )
        }

        // 2. Server response whose folderId collides with an unrelated reserved local folder ID must be rejected.
        let collidingFolderResponse = CipherResponse(
            id: wireCipherID,
            organizationId: expectedRow.organizationID,
            folderId: reservedFolder.id,
            type: .secureNote,
            name: encName,
            notes: nil,
            favorite: false,
            reprompt: 0,
            edit: true,
            viewPassword: true,
            login: nil,
            card: nil,
            identity: nil,
            secureNote: SecureNoteModel(type: .generic),
            sshKey: nil,
            fields: nil,
            attachments: nil,
            collectionIds: nil,
            passwordHistory: nil,
            key: encKey,
            revisionDate: Date(),
            creationDate: Date(),
            deletedDate: nil,
            archivedDate: nil
        )
        await #expect(throws: VaultCoreError.self) {
            try await harness.container.persistAuthoritativeAttachmentCipher(
                collidingFolderResponse,
                expected: expectedRow,
                lease: lease, route: route
            )
        }

        // 3. Pending local edits preserve local ID, folderID, and edited fields while applying server attachments.
        let editedSummary = try await harness.container.patchCipher(
            accountID: account.id,
            patch: CipherPatch(cipherID: created.id, name: "Locally Edited Name")
        )
        #expect(editedSummary.name == "Locally Edited Name")
        let validResponse = CipherResponse(
            id: wireCipherID,
            organizationId: expectedRow.organizationID,
            folderId: wireFolderID,
            type: .secureNote,
            name: encName,
            notes: nil,
            favorite: false,
            reprompt: 0,
            edit: true,
            viewPassword: true,
            login: nil,
            card: nil,
            identity: nil,
            secureNote: SecureNoteModel(type: .generic),
            sshKey: nil,
            fields: nil,
            attachments: [
                AttachmentModel(
                    id: "att-concurrent",
                    url: nil,
                    fileName: encName,
                    key: nil,
                    size: "12",
                    sizeName: "12 B"
                )
            ],
            collectionIds: nil,
            passwordHistory: nil,
            key: encKey,
            revisionDate: Date(),
            creationDate: Date(),
            deletedDate: nil,
            archivedDate: nil
        )
        try await harness.container.persistAuthoritativeAttachmentCipher(
            validResponse,
            expected: expectedRow,
            lease: lease, route: route
        )
        let afterConcurrentPersist = try await harness.container.cipherDetail(accountID: account.id, cipherID: created.id)
        #expect(afterConcurrentPersist.id == created.id)
        #expect(afterConcurrentPersist.folderID == folder.id)
        #expect(afterConcurrentPersist.name == "Locally Edited Name")
        #expect(afterConcurrentPersist.attachments.map(\.id) == ["att-concurrent"])
        #expect(try await harness.database.resolvedCipher(wireCipherID, accountID: account.id) == nil)
        #expect(try await harness.database.attachments(accountID: account.id, cipherID: created.id).map(\.id) == ["att-concurrent"])

        // 4. Stale lease must be rejected with locked error.
        await harness.container.lock(accountID: account.id)
        await #expect(throws: VaultCoreError.locked) {
            try await harness.container.persistAuthoritativeAttachmentCipher(
                validResponse,
                expected: expectedRow,
                lease: lease, route: route
            )
        }
    }
}
