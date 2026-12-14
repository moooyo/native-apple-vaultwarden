import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore
#if os(macOS)
import Darwin
#endif

@Suite("File upload journal")
struct FileUploadStoreTests {
    private static func preparing() -> FileUploadJob {
        let key = TestDBFactory.makeEncString("0123456789abcdef")
        let file = SendFileRequest(fileName: key)
        let request = SendRequest(type: .file, key: key, name: key, file: file, fileLength: 3,
                                  deletionDate: Date().addingTimeInterval(3600), hideEmail: false, disabled: false)
        return FileUploadJob(id: UUID(), accountID: "acct-1", createdAt: Date(), byteCount: 3, phase: .preparing,
                             document: .init(request: .fileSend(request), ownerProof: key))
    }

    private static func accept(_ db: VaultDatabase, lease: AccountSessionLease) async throws -> FileUploadJob {
        let job = preparing()
        try await db.startStaging(job, lease: lease)
        try await db.stageChunk(Data([2, 3, 4]), ordinal: 0, job: job, lease: lease)
        return try await db.moveUpload(job, to: .ready, lease: lease)
    }

    @Test("An attempted reservation cannot be claimed again or acknowledged by a stale runtime")
    func compareAndSwap() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let db = try VaultDatabase(databaseURL: dir.appendingPathComponent("db"), passphrase: TestDBFactory.makePassphrase())
        try await db.upsertAccount(TestDBFactory.makeAccount())
        let lease = AccountSessionLease(accountID: "acct-1", generation: 1)
        try await db.upsertSession(AccountSessionRow(accountID: lease.accountID, sessionID: lease.sessionID))
        try await db.activateWriter(lease)
        let ready = try await Self.accept(db, lease: lease)
        let claimed = try await db.moveUpload(ready, to: .reserving, lease: lease)
        await #expect(throws: VaultStorageError.self) { _ = try await db.moveUpload(ready, to: .reserving, lease: lease) }
        await #expect(throws: VaultStorageError.self) { _ = try await db.moveUpload(claimed, to: .uploaded, lease: lease) }
        await #expect(throws: VaultStorageError.self) { try await db.removeUpload(claimed, lease: lease, confirmed: true) }
        let next = AccountSessionLease(accountID: lease.accountID, sessionID: lease.sessionID, generation: 2)
        try await db.activateWriter(next)
        await #expect(throws: VaultCoreError.locked) { _ = try await db.moveUpload(claimed, to: .reserved, lease: lease) }
        await #expect(throws: VaultCoreError.locked) { try await db.removeUpload(claimed, lease: lease) }
        #expect(try await db.uploadCount(accountID: lease.accountID) == 1)
        #expect(try await db.stagedChunk(ready, ordinal: 0) == Data([2, 3, 4]))
        try await db.suspendAndClose()
    }

    #if os(macOS)
    @Test("Process death after binary dispatch preserves a non-replayable job and rolls back finalization")
    func exitDuringCompletion() async throws {
        let dir = try TestDBFactory.makeTempDirectory()
        defer { TestDBFactory.removeTempDirectory(dir) }
        let url = dir.appendingPathComponent("interrupted.sqlite")
        _ = try await #require(processExitsWith: .exitCode(73)) { [url = url as URL] in
            let db = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
            try await db.upsertAccount(TestDBFactory.makeAccount())
            let lease = AccountSessionLease(accountID: "acct-1")
            try await db.upsertSession(AccountSessionRow(accountID: lease.accountID, sessionID: lease.sessionID))
            try await db.activateWriter(lease)
            let ready = try await FileUploadStoreTests.accept(db, lease: lease)
            let claimed = try await db.moveUpload(ready, to: .reserving, lease: lease)
            let reserved = try await db.moveUpload(claimed, to: .reserved, lease: lease)
            let uploading = try await db.moveUpload(reserved, to: .uploading, lease: lease)
            try await db.inTransaction { db -> Void in
                let sent = try db.moveUpload(uploading, to: .uploaded, lease: lease)
                try db.removeUpload(sent, lease: lease, confirmed: true)
                Darwin._exit(73)
            }
        }
        let reopened = try VaultDatabase(databaseURL: url, passphrase: TestDBFactory.makePassphrase())
        let job = try #require(try await reopened.fileUploads(accountID: "acct-1").first)
        #expect(job.phase == .uploading)
        #expect(try await reopened.stagedChunk(job, ordinal: 0) == Data([2, 3, 4]))
        #expect(try await reopened.isUnverifiedFileSend(accountID: "acct-1", key: job.document.ownerProof))
        try await reopened.suspendAndClose()
    }
    #endif
}
