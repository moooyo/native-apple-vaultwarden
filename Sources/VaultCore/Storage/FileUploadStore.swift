import Foundation
import VaultCoreAPI
import VaultPrimitives

struct FileUploadJob: Sendable, Equatable {
    enum Phase: String, Sendable {
        case preparing, ready, reserving, reserved, uploading, uploaded, review

        func permits(_ next: Phase) -> Bool {
            switch (self, next) {
            case (.preparing, .ready), (.ready, .reserving), (.reserving, .reserved),
                 (.reserving, .ready), (.reserving, .review), (.reserved, .uploading),
                 (.uploading, .reserved), (.uploading, .uploaded): true
            default: false
            }
        }
    }

    enum Request: Codable, Sendable, Equatable {
        case attachment(owner: String, itemKey: String?, organization: String?, reprompt: Bool, request: AttachmentUploadRequest)
        case fileSend(SendRequest)
    }

    // Never persist source paths, plaintext filenames, unwrapped keys, reprompt
    // input or signed URLs. An Azure reservation can only use its live URL.
    struct Document: Codable, Sendable, Equatable {
        let request: Request
        let ownerProof: EncString
        var fileID: String?
        var uploadType: Int?
        var send: SendResponse?
    }

    let id: UUID
    let accountID: String
    let createdAt: Date
    let byteCount: Int
    var phase: Phase
    var document: Document
    static let chunkSize = 512 * 1024
}

extension VaultDatabase {
    func uploadCount(accountID: String) throws -> Int {
        let stmt = try prepare("SELECT count(*) FROM file_upload WHERE account_id = ?;")
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row, let count = stmt.int(at: 0) else { throw VaultStorageError.notFound }
        return count
    }

    func fileUploads(accountID: String, id: UUID? = nil) throws -> [FileUploadJob] {
        let stmt = try prepare("""
            SELECT id, phase, created_at, byte_count, document FROM file_upload
            WHERE account_id = ?1 AND (?2 IS NULL OR id = ?2) AND phase <> 'preparing' ORDER BY created_at, id;
            """)
        try stmt.bind(accountID, at: 1)
        try stmt.bind(id?.uuidString, at: 2)
        var jobs: [FileUploadJob] = []
        while try stmt.step() == .row {
            guard let key = stmt.text(at: 0).flatMap(UUID.init(uuidString:)),
                  let phase = stmt.text(at: 1).flatMap(FileUploadJob.Phase.init(rawValue:)),
                  let created = stmt.date(at: 2), let count = stmt.int(at: 3), let data = stmt.data(at: 4) else {
                throw VaultStorageError.stepFailed("Unreadable file upload record")
            }
            jobs.append(try FileUploadJob(id: key, accountID: accountID, createdAt: created, byteCount: count,
                                          phase: phase, document: BitwardenJSON.decoder().decode(FileUploadJob.Document.self, from: data)))
        }
        return jobs
    }

    func startStaging(_ job: FileUploadJob, lease: AccountSessionLease) throws {
        guard job.phase == .preparing, lease.accountID == job.accountID, try accepts(lease) else { throw VaultCoreError.locked }
        let stmt = try prepareWrite("""
            INSERT INTO file_upload(account_id, id, phase, created_at, byte_count, document) VALUES (?, ?, 'preparing', ?, ?, ?);
            """)
        try stmt.bind(job.accountID, at: 1)
        try stmt.bind(job.id.uuidString, at: 2)
        try stmt.bind(job.createdAt, at: 3)
        try stmt.bind(job.byteCount, at: 4)
        try stmt.bind(BitwardenJSON.encoder().encode(job.document), at: 5)
        try stmt.stepDone()
    }

    func stageChunk(_ data: Data, ordinal: Int, job: FileUploadJob, lease: AccountSessionLease) throws {
        guard lease.accountID == job.accountID, try accepts(lease) else { throw VaultCoreError.locked }
        let stmt = try prepareWrite("""
            INSERT INTO upload_chunk(account_id, job_id, ordinal, bytes)
            SELECT account_id, id, ?, ? FROM file_upload WHERE account_id = ? AND id = ? AND phase = 'preparing';
            """)
        try stmt.bind(ordinal, at: 1)
        try stmt.bind(data, at: 2)
        try stmt.bind(job.accountID, at: 3)
        try stmt.bind(job.id.uuidString, at: 4)
        try stmt.stepDone()
        guard try changes() == 1 else { throw VaultStorageError.notFound }
    }

    func stagedChunk(_ job: FileUploadJob, ordinal: Int) throws -> Data {
        let stmt = try prepare("SELECT bytes FROM upload_chunk WHERE account_id = ? AND job_id = ? AND ordinal = ?;")
        try stmt.bind(job.accountID, at: 1)
        try stmt.bind(job.id.uuidString, at: 2)
        try stmt.bind(ordinal, at: 3)
        guard try stmt.step() == .row, let bytes = stmt.data(at: 0) else { throw VaultStorageError.notFound }
        return bytes
    }

    func completeStagingExists(_ job: FileUploadJob) throws -> Bool {
        let stmt = try prepare("""
            SELECT sum(length(bytes)), count(*), max(ordinal) FROM upload_chunk WHERE account_id = ? AND job_id = ?;
            """)
        try stmt.bind(job.accountID, at: 1)
        try stmt.bind(job.id.uuidString, at: 2)
        guard try stmt.step() == .row, let count = stmt.int(at: 1) else { return false }
        return stmt.int(at: 0) == job.byteCount && count > 0 && stmt.int(at: 2) == count - 1
    }

    func moveRemoteUpload(_ job: FileUploadJob, route: SyncRoute, to phase: FileUploadJob.Phase,
                          lease: AccountSessionLease) throws -> FileUploadJob {
        try withSyncPermit(.host(lease, route)) { db in
            try db.moveUpload(job, to: phase, lease: lease)
        }
    }

    func moveUpload(_ job: FileUploadJob, to phase: FileUploadJob.Phase, lease: AccountSessionLease) throws -> FileUploadJob {
        try transaction {
            guard lease.accountID == job.accountID, try accepts(lease) else { throw VaultCoreError.locked }
            guard job.phase.permits(phase) else { throw VaultStorageError.constraintViolation("Invalid upload transition") }
            if job.phase == .preparing {
                guard try completeStagingExists(job) else { throw VaultStorageError.notFound }
                if case .fileSend(let request) = job.document.request {
                    let block = try prepareWrite("INSERT INTO unverified_send_file(account_id, encrypted_key) VALUES (?, ?);")
                    try block.bind(job.accountID, at: 1)
                    try block.bind(request.key.stringValue, at: 2)
                    try block.stepDone()
                }
            }
            let stmt = try prepareWrite("""
                UPDATE file_upload SET phase = ?, document = ? WHERE account_id = ? AND id = ? AND phase = ?;
                """)
            try stmt.bind(phase.rawValue, at: 1)
            try stmt.bind(BitwardenJSON.encoder().encode(job.document), at: 2)
            try stmt.bind(job.accountID, at: 3)
            try stmt.bind(job.id.uuidString, at: 4)
            try stmt.bind(job.phase.rawValue, at: 5)
            try stmt.stepDone()
            guard try changes() == 1 else { throw VaultStorageError.notFound }
            var next = job
            next.phase = phase
            return next
        }
    }

    func removeUpload(_ job: FileUploadJob, lease: AccountSessionLease, confirmed: Bool = false) throws {
        try transaction {
            guard job.accountID == lease.accountID else { throw VaultStorageError.notFound }
            if job.phase != .preparing, try !accepts(lease) { throw VaultCoreError.locked }
            if confirmed, case .fileSend = job.document.request, job.phase != .uploaded {
                throw VaultStorageError.constraintViolation("Missing file Send upload receipt")
            }
            let stmt = try prepareWrite("DELETE FROM file_upload WHERE account_id = ? AND id = ? AND phase = ?;")
            try stmt.bind(job.accountID, at: 1)
            try stmt.bind(job.id.uuidString, at: 2)
            try stmt.bind(job.phase.rawValue, at: 3)
            try stmt.stepDone()
            guard try changes() == 1 else { throw VaultStorageError.notFound }
            // Discarding a possibly dispatched job is not proof of upload. Keep a
            // suppression record so later GET /sends cannot make a reservation shareable.
            if case .fileSend(let request) = job.document.request, confirmed || job.phase == .ready {
                let clear = try prepareWrite("DELETE FROM unverified_send_file WHERE account_id = ? AND encrypted_key = ?;")
                try clear.bind(job.accountID, at: 1)
                try clear.bind(request.key.stringValue, at: 2)
                try clear.stepDone()
            }
        }
    }

    func isUnverifiedFileSend(accountID: String, key: EncString) throws -> Bool {
        let stmt = try prepare("SELECT 1 FROM unverified_send_file WHERE account_id = ? AND encrypted_key = ?;")
        try stmt.bind(accountID, at: 1)
        try stmt.bind(key.stringValue, at: 2)
        return try stmt.step() == .row
    }
}
