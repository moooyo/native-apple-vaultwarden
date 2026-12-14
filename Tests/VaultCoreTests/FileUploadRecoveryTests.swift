import Foundation
import Testing
import VaultCoreAPI
import VaultPrimitives
@testable import VaultCore

@Suite("Durable encrypted file uploads")
struct FileUploadRecoveryTests {
    private func withUploadHarness(_ run: (VaultCoreTestHarness) async throws -> Void) async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }
        do {
            try await run(harness)
        } catch {
            try? await harness.container.suspendForBackground()
            throw error
        }
        // Close SQLCipher before removing its files, not in a late push teardown
        // task racing the test process's exit.
        try await harness.container.suspendForBackground()
    }

    private func login(_ h: VaultCoreTestHarness, email: String = "upload@example.test") async throws -> String {
        let fixture = try h.server.addAccount(email: email, password: "synthetic-only")
        return try await authenticate(h, email: fixture.email)
    }

    private func authenticate(_ h: VaultCoreTestHarness, email: String) async throws -> String {
        let request = LoginRequest(serverURL: h.server.baseURLString, email: email, password: "synthetic-only")
        guard case .authenticated(let account) = try await h.container.signIn(request) else {
            throw VaultCoreError.notAuthenticated
        }
        return account.id
    }

    private func stageSend(_ h: VaultCoreTestHarness, account: String) async throws -> PendingFileUpload {
        let file = h.tempDirectory.appendingPathComponent("private-name.txt")
        try Data("synthetic content".utf8).write(to: file)
        let draft = SendDraftInput(type: .file, name: "Synthetic file", fileName: file.lastPathComponent,
                                   deletionDate: Date().addingTimeInterval(3600))
        await #expect(throws: FileUploadPendingError.self) {
            _ = try await h.container.createSend(accountID: account, draft: draft, fileURL: file)
        }
        try FileManager.default.removeItem(at: file)
        let jobs = try await h.container.pendingFileUploads(accountID: account)
        #expect(jobs.count == 1)
        return try #require(jobs.first)
    }

    @Test("Offline attachment survives sign-out, database restart and loss of the original file")
    func retainedAttachment() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            let item = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .secureNote, name: "Owner"))
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            let source = h.tempDirectory.appendingPathComponent("private-name.bin")
            let data = Data(repeating: 0x61, count: FileUploadJob.chunkSize * 2 + 5)
            try data.write(to: source)
            h.server.setOffline(true)
            await #expect(throws: FileUploadPendingError.self) {
                _ = try await h.container.uploadAttachment(accountID: id, cipherID: item.id, fileURL: source,
                                                            fileName: nil, repromptPassword: nil)
            }
            try FileManager.default.removeItem(at: source)
            let pending = try #require(try await h.container.pendingFileUploads(accountID: id).first)
            #expect(pending.state == .ready)
            #expect(!pending.isActive)
            #expect(pending.byteCount > data.count)
            let job = try #require(try await h.database.fileUploads(accountID: id).first)
            let bytes = try await h.database.stagedChunk(job, ordinal: 0)
            #expect(bytes.first == 2)
            #expect(bytes.range(of: data.prefix(64)) == nil)
            #expect(try BitwardenJSON.encoder().encode(job.document).range(of: Data(source.lastPathComponent.utf8)) == nil)
            let assessment = try await h.container.assessRemoval(accountID: id)
            #expect(assessment.pendingUploads == 1 && assessment.hasPendingWork)
            await #expect(throws: VaultCoreError.self) { try await h.container.removeFromDevice(assessment) }
            try await h.container.signOut(accountID: id)
            await #expect(throws: VaultCoreError.self) { _ = try await h.container.pendingFileUploads(accountID: id) }
            try await h.database.suspendAndClose()
            try await h.database.reopen(passphrase: h.databasePassphrase)
            try await h.advancePastRetries()
            h.server.setOffline(false)
            #expect(try await authenticate(h, email: "upload@example.test") == id)
            let other = try await login(h, email: "other@example.test")
            #expect(try await h.container.pendingFileUploads(accountID: other).isEmpty)
            await #expect(throws: VaultCoreError.self) {
                try await h.container.discardFileUpload(accountID: other, jobID: pending.id)
            }
            try await h.container.resumeFileUpload(accountID: id, jobID: pending.id, repromptPassword: nil)
            #expect(try await h.container.pendingFileUploads(accountID: id).isEmpty)
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 1)
            let detail = try await h.container.cipherDetail(accountID: id, cipherID: item.id)
            let attachment = try #require(detail.attachments.first)
            let downloaded = try await h.container.downloadAttachment(accountID: id, cipherID: item.id,
                                                                       attachmentID: attachment.id, repromptPassword: nil)
            #expect(downloaded.data == data)
        }
    }

    @Test("A confirmed direct reservation resumes at binary upload, never a second metadata POST")
    func resumeReservedFileSend() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            h.server.injectFileFault(.beforeBinary)
            let job = try await stageSend(h, account: id)
            #expect(job.state == .reserved)
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 0)
            let reserved = try #require(try await h.container.listSends(accountID: id).first)
            #expect(reserved.shareURL == nil)
            #expect(reserved.publicationState == .publishUncertain)
            try await h.container.suspendForBackground()
            try await h.container.resumeFromBackground(passphrase: h.databasePassphrase)
            try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: nil)
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 1)
            #expect(try await h.container.pendingFileUploads(accountID: id).isEmpty)
            let published = try #require(try await h.container.listSends(accountID: id).first)
            #expect(published.hasConfirmedShareLink && published.id == reserved.id)
        }
    }

    @Test("Ambiguous file Send effects never repeat, expose a link or trigger automatic deletion",
          arguments: [MockBitwardenServer.FileFault.loseReservationReply, .loseBinaryReply])
    func ambiguousSend(_ fault: MockBitwardenServer.FileFault) async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            h.server.injectFileFault(fault)
            let job = try await stageSend(h, account: id)
            #expect(job.state == .needsReview)
            await #expect(throws: FileUploadPendingError.self) {
                try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: nil)
            }
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            let response = try #require(try await h.container.listSends(accountID: id).first)
            #expect(!response.hasConfirmedShareLink)
            try await h.container.discardFileUpload(accountID: id, jobID: job.id)
            #expect(try await h.container.pendingFileUploads(accountID: id).isEmpty)
            let retained = try #require(try await h.container.listSends(accountID: id).first)
            #expect(retained.id == response.id && retained.shareURL == nil)
            #expect(h.server.reservationPosts == 1)
            #expect(h.server.binaryPosts == (fault == .loseBinaryReply ? 1 : 0))
        }
    }

    @Test("Lost attachment response requires byte equality and never resends or deletes")
    func verifyAttachment() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            let item = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(type: .secureNote, name: "Verify"))
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            let url = h.tempDirectory.appendingPathComponent("attachment.bin")
            try Data("test-only".utf8).write(to: url)
            h.server.injectFileFault(.loseBinaryReply)
            await #expect(throws: FileUploadPendingError.self) {
                _ = try await h.container.uploadAttachment(accountID: id, cipherID: item.id, fileURL: url,
                                                            fileName: nil, repromptPassword: nil)
            }
            let job = try #require(try await h.database.fileUploads(accountID: id).first)
            let wire = try await h.database.resolveCipherID(item.id, accountID: id)
            let file = try #require(job.document.fileID)
            let original = try #require(h.server.uploadedAttachmentBytes(cipherID: wire, attachmentID: file))
            var changed = original
            try #require(!changed.isEmpty)
            changed[changed.index(before: changed.endIndex)] ^= 1
            h.server.setUploadedAttachmentBytes(changed, cipherID: wire, attachmentID: file)
            await #expect(throws: FileUploadPendingError.self) {
                try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: nil)
            }
            #expect(try await h.database.uploadCount(accountID: id) == 1)
            h.server.setUploadedAttachmentBytes(original, cipherID: wire, attachmentID: file)
            try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: nil)
            #expect(try await h.database.uploadCount(accountID: id) == 0)
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 1)
            #expect(h.server.deletedAttachmentIDs.isEmpty)
        }
    }

    @Test("Protected attachment follows its offline parent and requires a fresh reprompt")
    func pendingParent() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            h.server.setOffline(true)
            let owner = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(
                type: .secureNote, name: "Protected", reprompt: 1))
            let source = h.tempDirectory.appendingPathComponent("pending.bin")
            try Data("fixture".utf8).write(to: source)
            await #expect(throws: FileUploadPendingError.self) {
                _ = try await h.container.uploadAttachment(accountID: id, cipherID: owner.id, fileURL: source,
                                                            fileName: nil, repromptPassword: "synthetic-only")
            }
            let job = try #require(try await h.container.pendingFileUploads(accountID: id).first)
            #expect(job.requiresReprompt)
            try await h.advancePastRetries()
            h.server.setOffline(false)
            await #expect(throws: VaultCoreError.self) {
                try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: "synthetic-only")
            }
            #expect(h.server.reservationPosts == 0)
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            let wireID = try await h.database.resolveCipherID(owner.id, accountID: id)
            #expect(wireID != owner.id)
            #expect(try await h.database.resolvedCipher(owner.id, accountID: id)?.id == owner.id)
            #expect(try await h.database.resolvedCipher(wireID, accountID: id) == nil)
            let persistedJob = try #require(try await h.database.fileUploads(accountID: id, id: job.id).first)
            if case .attachment(let jobOwner, _, _, _, _) = persistedJob.document.request {
                #expect(jobOwner == owner.id)
            } else {
                Issue.record("Expected staged attachment job")
            }
            await #expect(throws: VaultCoreError.self) {
                try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: nil)
            }
            #expect(h.server.reservationPosts == 0)
            try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: "synthetic-only")
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 1)
            let detail = try await h.container.cipherDetail(accountID: id, cipherID: owner.id)
            #expect(detail.id == owner.id)
            #expect(detail.attachments.count == 1)
            let attachment = try #require(detail.attachments.first)
            #expect(try await h.database.resolvedCipher(owner.id, accountID: id)?.id == owner.id)
            #expect(try await h.database.resolvedCipher(wireID, accountID: id) == nil)
            let storedAttachments = try await h.database.attachments(accountID: id, cipherID: owner.id)
            #expect(storedAttachments.map(\.id) == [attachment.id])
            #expect(storedAttachments.allSatisfy { $0.cipherID == owner.id })
            #expect(try await h.database.attachments(accountID: id, cipherID: wireID).isEmpty)
            #expect(h.server.uploadedAttachmentBytes(cipherID: wireID, attachmentID: attachment.id) != nil)
            let downloaded = try await h.container.downloadAttachment(accountID: id, cipherID: owner.id,
                                                                      attachmentID: attachment.id,
                                                                      repromptPassword: "synthetic-only")
            #expect(downloaded.data == Data("fixture".utf8))
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            #expect(try await h.container.cipherDetail(accountID: id, cipherID: owner.id).attachments.map(\.id) == [attachment.id])
            #expect(try await h.database.resolvedCipher(wireID, accountID: id) == nil)
        }
    }

    @Test("Reserved and ambiguous attachment recovery on an offline-created parent uses wire dispatch and keeps local ownership")
    func offlineParentReservedAndAmbiguousRecovery() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            let folder = try await h.container.createFolder(accountID: id, name: "Recovery Folder")
            h.server.setOffline(true)
            let owner = try await h.container.createCipher(accountID: id, draft: CipherCreateInput(
                type: .secureNote, name: "Offline Recovery Owner", folderID: folder.id))
            try await h.advancePastRetries()
            h.server.setOffline(false)
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            let wireID = try await h.database.resolveCipherID(owner.id, accountID: id)
            #expect(wireID != owner.id)

            // 1. Confirmed direct reservation (.beforeBinary) resumes at binary upload without a second reservation POST.
            let firstURL = h.tempDirectory.appendingPathComponent("reserved.bin")
            let firstBytes = Data("reserved-offline-parent".utf8)
            try firstBytes.write(to: firstURL)
            h.server.injectFileFault(.beforeBinary)
            await #expect(throws: FileUploadPendingError.self) {
                _ = try await h.container.uploadAttachment(accountID: id, cipherID: owner.id, fileURL: firstURL,
                                                            fileName: nil, repromptPassword: nil)
            }
            let reservedJob = try #require(try await h.container.pendingFileUploads(accountID: id).first)
            #expect(reservedJob.state == .reserved)
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 0)
            try await h.container.resumeFileUpload(accountID: id, jobID: reservedJob.id, repromptPassword: nil)
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 1)
            #expect(try await h.database.uploadCount(accountID: id) == 0)

            // 2. Ambiguous binary reply (.loseBinaryReply) verifies exact ciphertext via wireID and commits under local ID.
            let secondURL = h.tempDirectory.appendingPathComponent("ambiguous.bin")
            let secondBytes = Data("ambiguous-offline-parent".utf8)
            try secondBytes.write(to: secondURL)
            h.server.injectFileFault(.loseBinaryReply)
            await #expect(throws: FileUploadPendingError.self) {
                _ = try await h.container.uploadAttachment(accountID: id, cipherID: owner.id, fileURL: secondURL,
                                                            fileName: nil, repromptPassword: nil)
            }
            let ambiguousJob = try #require(try await h.database.fileUploads(accountID: id).first)
            let ambiguousFileID = try #require(ambiguousJob.document.fileID)
            let serverBytes = try #require(h.server.uploadedAttachmentBytes(cipherID: wireID, attachmentID: ambiguousFileID))
            var tampered = serverBytes
            tampered[tampered.index(before: tampered.endIndex)] ^= 0x01
            h.server.setUploadedAttachmentBytes(tampered, cipherID: wireID, attachmentID: ambiguousFileID)
            await #expect(throws: FileUploadPendingError.self) {
                try await h.container.resumeFileUpload(accountID: id, jobID: ambiguousJob.id, repromptPassword: nil)
            }
            #expect(try await h.database.uploadCount(accountID: id) == 1)
            h.server.setUploadedAttachmentBytes(serverBytes, cipherID: wireID, attachmentID: ambiguousFileID)
            try await h.container.resumeFileUpload(accountID: id, jobID: ambiguousJob.id, repromptPassword: nil)
            #expect(try await h.database.uploadCount(accountID: id) == 0)
            #expect(h.server.reservationPosts == 2 && h.server.binaryPosts == 2)

            let detail = try await h.container.cipherDetail(accountID: id, cipherID: owner.id)
            #expect(detail.id == owner.id)
            #expect(detail.folderID == folder.id)
            #expect(detail.attachments.count == 2)
            #expect(try await h.database.resolvedCipher(wireID, accountID: id) == nil)
            #expect(try await h.database.attachments(accountID: id, cipherID: owner.id).count == 2)
            #expect(try await h.database.attachments(accountID: id, cipherID: wireID).isEmpty)
            let downloaded = try await h.container.downloadAttachment(accountID: id, cipherID: owner.id,
                                                                      attachmentID: ambiguousFileID, repromptPassword: nil)
            #expect(downloaded.data == secondBytes)
        }
    }

    @Test("Missing staged bytes block delivery and removal; explicit discard leaves no orphaned chunks")
    func missingSource() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            h.server.setOffline(true)
            let job = try await stageSend(h, account: id)
            try await h.database.inTransaction { db in
                let stmt = try db.prepareWrite("DELETE FROM upload_chunk WHERE account_id = ? AND job_id = ?;")
                try stmt.bind(id, at: 1)
                try stmt.bind(job.id.uuidString, at: 2)
                try stmt.stepDone()
            }
            try await h.advancePastRetries()
            h.server.setOffline(false)
            #expect(try await h.container.pendingFileUploads(accountID: id).first?.state == .unavailable)
            await #expect(throws: VaultCoreError.self) {
                try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: nil)
            }
            #expect(h.server.reservationPosts == 0)
            #expect(try await h.container.assessRemoval(accountID: id).hasPendingWork)
            try await h.container.discardFileUpload(accountID: id, jobID: job.id)
            #expect(try await !h.container.assessRemoval(accountID: id).hasPendingWork)
        }
    }

    @Test("Database restart removes only an incomplete staging pass, not the accepted job")
    func interruptedStaging() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            h.server.setOffline(true)
            let job = try await stageSend(h, account: id)
            let lease = try await h.container.activeLease(for: id)
            let saved = try #require(try await h.database.fileUploads(accountID: id).first)
            let partial = FileUploadJob(id: UUID(), accountID: id, createdAt: Date(), byteCount: 128,
                                        phase: .preparing, document: saved.document)
            try await h.database.startStaging(partial, lease: lease)
            try await h.database.stageChunk(Data([2]), ordinal: 0, job: partial, lease: lease)
            await #expect(throws: VaultStorageError.self) {
                _ = try await h.database.moveUpload(partial, to: .ready, lease: lease)
            }
            #expect(try await h.database.uploadCount(accountID: id) == 2)
            try await h.container.suspendForBackground()
            try await h.container.resumeFromBackground(passphrase: h.databasePassphrase)
            #expect(try await h.database.uploadCount(accountID: id) == 1)
            #expect(try await h.container.pendingFileUploads(accountID: id).map(\.id) == [job.id])
            await #expect(throws: VaultStorageError.notFound) { _ = try await h.database.stagedChunk(partial, ordinal: 0) }
            try await h.container.discardFileUpload(accountID: id, jobID: job.id)
            await #expect(throws: VaultStorageError.notFound) { _ = try await h.database.stagedChunk(saved, ordinal: 0) }
        }
    }

    @Test("A revoked Send reservation is not reused or recreated")
    func revokedReservation() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            h.server.injectFileFault(.beforeBinary)
            let job = try await stageSend(h, account: id)
            let reservation = try #require(try await h.container.listSends(accountID: id).first)
            try await h.container.deleteSend(accountID: id, sendID: reservation.id)
            _ = try await h.container.sync(accountID: id, forceFullSync: true)
            #expect(try await h.container.listSends(accountID: id).isEmpty)
            await #expect(throws: FileUploadPendingError.self) {
                try await h.container.resumeFileUpload(accountID: id, jobID: job.id, repromptPassword: nil)
            }
            #expect(h.server.reservationPosts == 1 && h.server.binaryPosts == 0)
            #expect(try await h.database.uploadCount(accountID: id) == 1)
        }
    }

    @Test("A failed staging write is not accepted and never dispatches a remote request")
    func failedWrite() async throws {
        try await withUploadHarness { h in
            let id = try await login(h)
            let file = h.tempDirectory.appendingPathComponent("retained.bin")
            let data = Data(repeating: 7, count: FileUploadJob.chunkSize + 1024)
            try data.write(to: file)
            try await h.database.inTransaction { db in
                let failure = try db.prepareWrite("""
                    CREATE TEMP TRIGGER fail_second_chunk BEFORE INSERT ON upload_chunk
                    WHEN new.ordinal = 1 BEGIN SELECT RAISE(ABORT, 'Injected staging error'); END;
                    """)
                try failure.stepDone()
            }
            let draft = SendDraftInput(type: .file, name: "Fault", fileName: "fixture.bin",
                                       deletionDate: Date().addingTimeInterval(3600))
            await #expect(throws: VaultCoreError.self) {
                _ = try await h.container.createSend(accountID: id, draft: draft, fileURL: file)
            }
            #expect(h.server.reservationPosts == 0)
            #expect(try await h.database.uploadCount(accountID: id) == 0)
            #expect(try Data(contentsOf: file) == data)
            let chunks = try await h.database.inTransaction { db in
                let query = try db.prepare("SELECT count(*) FROM upload_chunk;")
                guard try query.step() == .row else { throw VaultStorageError.notFound }
                return query.int(at: 0)
            }
            #expect(chunks == 0)
        }
    }
}
