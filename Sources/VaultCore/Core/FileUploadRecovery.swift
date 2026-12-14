import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

extension VaultContainer: FileUploadRecoveryServicing {
    public func pendingFileUploads(accountID: String) async throws -> [PendingFileUpload] {
        let lease = try await activeLease(for: accountID)
        let jobs = try await database.fileUploads(accountID: accountID)
        var summaries: [PendingFileUpload] = []
        for job in jobs {
            let kind: PendingFileUpload.Kind
            var needsReprompt = false
            var usable = try await database.completeStagingExists(job)
            switch job.document.request {
            case .attachment(let owner, let key, let org, let protected, _):
                kind = .attachment
                let row = try await database.resolvedCipher(owner, accountID: accountID)
                needsReprompt = protected || (row?.reprompt ?? 0) != 0
                usable = usable && row?.edit == true && row?.deletedDate == nil && row?.encCipherKey == key && row?.organizationID == org
            case .fileSend(let request):
                kind = .fileSend
                usable = usable && request.deletionDate > now()
            }
            let proof = try? await keyring.decryptString(job.document.ownerProof, accountID: accountID)
            let state: PendingFileUpload.State
            if !usable || proof != job.id.uuidString {
                state = .unavailable
            } else {
                state = switch job.phase {
                case .preparing: .unavailable
                case .ready: .ready
                case .reserved: job.document.uploadType == FileUploadType.direct.rawValue ? .reserved : .needsReview
                case .uploaded: .verifying
                case .uploading: kind == .attachment ? .verifying : .needsReview
                case .reserving, .review: .needsReview
                }
            }
            summaries.append(PendingFileUpload(id: job.id, kind: kind, state: state, createdAt: job.createdAt,
                                               byteCount: job.byteCount, isActive: activeFileUploads.contains(job.id),
                                               requiresReprompt: needsReprompt))
        }
        guard try await database.accepts(lease) else { throw VaultCoreError.locked }
        return summaries
    }

    public func resumeFileUpload(accountID: String, jobID: UUID, repromptPassword: String?) async throws {
        let lease = try await activeLease(for: accountID)
        try acquireUpload(jobID)
        defer { releaseUpload(jobID, accountID: accountID) }
        guard let job = try await database.fileUploads(accountID: accountID, id: jobID).first else {
            throw VaultCoreError.invalidInput("The upload is no longer pending.")
        }
        var verifiedReprompt = false
        if case .attachment(let owner, _, _, let protected, _) = job.document.request {
            let row = try await loadResolvedCipherRow(accountID: accountID, cipherID: owner)
            try await requireRepromptVerificationIfNeeded(accountID: accountID, reprompt: protected ? 1 : row.reprompt,
                                                          repromptPassword: repromptPassword)
            verifiedReprompt = protected || row.reprompt != 0
        }
        if case .fileSend = job.document.request, job.phase != .ready,
           job.phase != .reserved || job.document.uploadType != FileUploadType.direct.rawValue {
            // Neither a metadata probe nor an already confirmed upload needs a
            // second full-size copy on disk. Only dispatch requires the payload.
            if job.phase == .uploaded {
                guard try await keyring.decryptString(job.document.ownerProof, accountID: accountID) == jobID.uuidString else {
                    throw VaultCoreError.keyChanged
                }
                let client = try await apiClient(for: accountID)
                let validated = try await validatedReservation(job, client: client, lease: lease, verifiedReprompt: false)
                _ = try await finalizeFileSend(validated, lease: lease)
            } else {
                _ = try await listSends(accountID: accountID)
                throw FileUploadPendingError(jobID: job.id)
            }
            return
        }
        let url = try Self.createPrivateAttachmentTempFile(prefix: "openvault-resume")
        defer { try? FileManager.default.removeItem(at: url) }
        try await restoreStaging(job, to: url, lease: lease)
        _ = try await deliverFile(job, encryptedURL: url, lease: lease, verifiedReprompt: verifiedReprompt, resuming: true)
    }

    public func discardFileUpload(accountID: String, jobID: UUID) async throws {
        let lease = try await activeLease(for: accountID)
        try acquireUpload(jobID)
        defer { releaseUpload(jobID, accountID: accountID) }
        guard let job = try await database.fileUploads(accountID: accountID, id: jobID).first else {
            throw VaultCoreError.invalidInput("The upload is no longer pending.")
        }
        try await database.removeUpload(job, lease: lease)
    }

    private func acquireUpload(_ id: UUID) throws {
        guard activeFileUploads.insert(id).inserted else { throw VaultCoreError.conflict("Upload is already active.") }
    }

    private func releaseUpload(_ id: UUID, accountID: String) {
        activeFileUploads.remove(id)
        emit(.vaultChanged(accountID: accountID))
    }

    /// The caller owns the temporary ciphertext until the final chunk count and
    /// job are committed. A failed or cancelled staging pass accepts no work.
    func stageAndDeliverFile(_ request: FileUploadJob.Request, encryptedURL: URL, byteCount: Int,
                             lease: AccountSessionLease) async throws -> SendResponse? {
        let id = UUID()
        let accountID = lease.accountID
        try acquireUpload(id)
        defer { releaseUpload(id, accountID: accountID) }
        let proof = try await keyring.encryptString(id.uuidString, accountID: accountID)
        let preparing = FileUploadJob(id: id, accountID: accountID, createdAt: now(), byteCount: byteCount,
                                      phase: .preparing, document: .init(request: request, ownerProof: proof))
        let ready: FileUploadJob
        do {
            let input = try FileHandle(forReadingFrom: encryptedURL)
            defer { try? input.close() }
            try await database.startStaging(preparing, lease: lease)
            var ordinal = 0
            while true {
                try Task.checkCancellation()
                let chunk = try await computePool.run(budget: .fileIO, accountID: accountID) {
                    try input.read(upToCount: FileUploadJob.chunkSize)
                }
                guard let bytes = chunk, !bytes.isEmpty else { break }
                try await database.stageChunk(bytes, ordinal: ordinal, job: preparing, lease: lease)
                ordinal += 1
            }
            try Task.checkCancellation()
            ready = try await database.moveUpload(preparing, to: .ready, lease: lease)
        } catch {
            try? await database.removeUpload(preparing, lease: lease)
            throw VaultCoreError.map(error)
        }
        emit(.vaultChanged(accountID: accountID))
        do {
            let verified: Bool
            if case .attachment(_, _, _, let reprompt, _) = request { verified = reprompt } else { verified = false }
            return try await deliverFile(ready, encryptedURL: encryptedURL, lease: lease, verifiedReprompt: verified)
        } catch {
            // The original UI cannot represent a successful local-only file as a
            // confirmed Send or attachment. Report a durable pending outcome.
            throw FileUploadPendingError(jobID: id)
        }
    }

    private func restoreStaging(_ job: FileUploadJob, to url: URL, lease: AccountSessionLease) async throws {
        let file = try FileHandle(forWritingTo: url)
        defer { try? file.close() }
        guard try await database.completeStagingExists(job) else { throw VaultCoreError.storage("Incomplete encrypted upload.") }
        var remaining = job.byteCount
        var ordinal = 0
        while remaining > 0 {
            try Task.checkCancellation()
            guard try await database.accepts(lease) else { throw VaultCoreError.locked }
            let chunk = try await database.stagedChunk(job, ordinal: ordinal)
            guard !chunk.isEmpty, chunk.count <= remaining else { throw VaultCoreError.storage("Invalid encrypted upload.") }
            try await computePool.run(budget: .fileIO, accountID: job.accountID) {
                try file.write(contentsOf: chunk)
            }
            remaining -= chunk.count
            ordinal += 1
        }
        try await computePool.run(budget: .fileIO, accountID: job.accountID) { try file.synchronize() }
    }

    private func attachmentOwner(_ job: FileUploadJob) async throws -> CipherRow? {
        guard case .attachment(let owner, let key, let org, _, _) = job.document.request else { return nil }
        guard let row = try await database.resolvedCipher(owner, accountID: job.accountID),
              row.edit, row.deletedDate == nil, row.encCipherKey == key, row.organizationID == org else {
            throw VaultCoreError.conflict("The attachment owner changed. Review this upload before continuing.")
        }
        return row
    }

    /// Recheck a stale direct reservation on the owning server. Server absence
    /// never authorizes another reservation or the use of a different target.
    private func validatedReservation(_ job: FileUploadJob, client: BitwardenAPIClient, lease: AccountSessionLease,
                                      verifiedReprompt: Bool) async throws -> FileUploadJob {
        guard try await database.accepts(lease) else { throw VaultCoreError.locked }
        switch job.document.request {
        case .attachment(_, let itemKey, let org, _, let request):
            guard let owner = try await attachmentOwner(job) else { throw VaultStorageError.notFound }
            let remote = try await client.fetchCipher(id: owner.id, accountID: lease.accountID, lease: lease)
            guard remote.id == owner.id, remote.key?.stringValue == itemKey, remote.organizationId == org,
                  remote.deletedDate == nil, remote.edit != false, remote.reprompt == 0 || verifiedReprompt else {
                throw VaultCoreError.conflict("The attachment owner changed. Sync before continuing.")
            }
            if job.phase == .reserved {
                let matches = (remote.attachments ?? []).filter {
                    $0.id == job.document.fileID && $0.key == request.key && $0.fileName == request.fileName
                }
                guard matches.count == 1 else { throw FileUploadPendingError(jobID: job.id) }
            }
            return job
        case .fileSend(let request):
            guard let reserved = job.document.send else { throw VaultStorageError.notFound }
            let sends = try await client.sends(accountID: lease.accountID, lease: lease)
            let matches = sends.filter { $0.id == reserved.id && $0.type == .file && $0.key == request.key }
            guard matches.count == 1, let current = matches.first, current.file?.id == reserved.file?.id,
                  current.file?.fileName == request.file?.fileName, current.accessId == reserved.accessId,
                  current.deletionDate > now(),
                  try await !database.hasPendingOutbox(accountID: lease.accountID, entityType: .send, entityID: current.id) else {
                throw FileUploadPendingError(jobID: job.id)
            }
            var validated = job
            validated.document.send = current
            return validated
        }
    }

    private func deliverFile(_ initial: FileUploadJob, encryptedURL: URL, lease: AccountSessionLease,
                             verifiedReprompt: Bool, resuming: Bool = false) async throws -> SendResponse? {
        let accountID = lease.accountID
        guard try await database.accepts(lease), initial.accountID == accountID,
              try await keyring.decryptString(initial.document.ownerProof, accountID: accountID) == initial.id.uuidString else {
            throw VaultCoreError.keyChanged
        }
        if case .fileSend(let request) = initial.document.request, request.deletionDate <= now() {
            throw VaultCoreError.conflict("This Send has expired. Review the pending file.")
        }
        let client = try await apiClient(for: accountID)
        var job = initial
        let owner = try await attachmentOwner(job)
        if let owner {
            guard owner.reprompt == 0 || verifiedReprompt else { throw VaultCoreError.locked }
            let rows = try await database.outboxRowsForEntity(accountID: accountID, entityType: .cipher, entityID: owner.id)
            guard !rows.contains(where: { $0.opType == .create || $0.opType == .delete }) else {
                throw VaultCoreError.conflict("Sync the item before continuing its attachment upload.")
            }
        }
        if resuming && (job.phase == .reserved || (job.phase == .ready && owner != nil)) {
            job = try await validatedReservation(job, client: client, lease: lease, verifiedReprompt: verifiedReprompt)
        }
        var uploadURL: URL?
        if job.phase == .ready {
            try Task.checkCancellation()
            job = try await database.moveUpload(job, to: .reserving, lease: lease)
            do {
                switch job.document.request {
                case .attachment(_, _, _, _, let request):
                    guard let owner else { throw VaultStorageError.notFound }
                    let response = try await client.createAttachment(cipherID: owner.id, request: request, accountID: accountID, lease: lease)
                    job.document.fileID = response.attachmentId
                    job.document.uploadType = response.fileUploadType
                    uploadURL = response.url
                case .fileSend(let request):
                    let response = try await client.createFileSend(request, accountID: accountID, lease: lease)
                    let send = response.sendResponse
                    guard send.type == .file, send.key == request.key, !send.id.isEmpty,
                          send.file?.fileName == request.file?.fileName else { throw VaultCoreError.conflict("Unexpected file reservation.") }
                    job.document.fileID = send.file?.id ?? send.id
                    job.document.uploadType = response.fileUploadType
                    job.document.send = send
                    uploadURL = response.url
                }
            } catch let error as NetworkingError {
                if SyncEngine.isPreConnectError(error) {
                    _ = try await database.moveUpload(job, to: .ready, lease: lease)
                } else if case .httpStatus(let code, _, _) = error, [400, 403, 404, 422].contains(code) {
                    _ = try await database.moveUpload(job, to: .review, lease: lease)
                }
                throw VaultCoreError.map(error)
            }
            job = try await database.moveUpload(job, to: .reserved, lease: lease)
        }

        if job.phase == .reserved {
            guard let fileID = job.document.fileID, !fileID.isEmpty,
                  let type = job.document.uploadType.flatMap(FileUploadType.init(rawValue:)),
                  type == .direct || uploadURL != nil else { throw FileUploadPendingError(jobID: job.id) }
            try Task.checkCancellation()
            if let latest = try await attachmentOwner(job) {
                guard latest.id == owner?.id, latest.reprompt == 0 || verifiedReprompt else { throw VaultCoreError.locked }
            }
            job = try await database.moveUpload(job, to: .uploading, lease: lease)
            do {
                switch job.document.request {
                case .attachment:
                    guard let owner else { throw VaultStorageError.notFound }
                    try await client.uploadAttachment(cipherID: owner.id, attachmentID: fileID, fileURL: encryptedURL,
                                                      uploadURL: uploadURL, uploadType: type, accountID: accountID, lease: lease)
                case .fileSend:
                    guard let send = job.document.send else { throw VaultStorageError.notFound }
                    try await client.uploadSendFile(sendID: send.id, fileID: fileID, fileURL: encryptedURL,
                                                    encryptedFileName: send.file?.fileName.stringValue,
                                                    uploadURL: uploadURL, uploadType: type, accountID: accountID, lease: lease)
                }
            } catch let error as NetworkingError {
                if SyncEngine.isPreConnectError(error) {
                    _ = try await database.moveUpload(job, to: .reserved, lease: lease)
                }
                throw VaultCoreError.map(error)
            }
            job = try await database.moveUpload(job, to: .uploaded, lease: lease)
        }

        switch job.document.request {
        case .attachment(_, _, _, _, let request):
            guard let owner else { throw VaultStorageError.notFound }
            let id = owner.id
            let latest = try await client.fetchCipher(id: id, accountID: accountID, lease: lease)
            let matches = (latest.attachments ?? []).filter { $0.key == request.key && $0.fileName == request.fileName }
            guard matches.count == 1, let fileID = matches.first?.id, !fileID.isEmpty,
                  job.document.fileID == nil || job.document.fileID == fileID else {
                throw FileUploadPendingError(jobID: job.id)
            }
            if job.phase != .uploaded {
                // A reservation may already appear in the cipher listing even if
                // the upload failed. Only an exact ciphertext download proves it.
                let info = try await client.attachmentDownloadInfo(cipherID: id, attachmentID: fileID, accountID: accountID, lease: lease)
                guard info.id == fileID else { throw FileUploadPendingError(jobID: job.id) }
                let check = try Self.createPrivateAttachmentTempFile(prefix: "openvault-verify")
                defer { try? FileManager.default.removeItem(at: check) }
                try await client.downloadAttachment(from: info.url, to: check, maximumBytes: job.byteCount)
                guard try await computePool.run(budget: .fileIO, accountID: accountID, {
                    FileManager.default.contentsEqual(atPath: encryptedURL.path, andPath: check.path)
                }) else { throw FileUploadPendingError(jobID: job.id) }
            }
            try await persistAuthoritativeAttachmentCipher(latest, expected: owner, lease: lease, job: job)
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [id])
            return nil
        case .fileSend:
            return try await finalizeFileSend(job, lease: lease)
        }
    }

    private func finalizeFileSend(_ job: FileUploadJob, lease: AccountSessionLease) async throws -> SendResponse {
        // A server listing may include the reservation before the binary upload.
        // Only the durable upload response can authorize publication.
        guard case .fileSend(let request) = job.document.request, job.phase == .uploaded,
              let send = job.document.send, send.key == request.key,
              send.deletionDate > now(), !send.accessId.isEmpty else { throw FileUploadPendingError(jobID: job.id) }
        try await database.inTransaction { db in
            guard try !db.hasPendingOutbox(accountID: lease.accountID, entityType: .send, entityID: send.id) else {
                throw VaultCoreError.conflict("The Send changed before confirmation.")
            }
            try db.removeUpload(job, lease: lease, confirmed: true)
            _ = try db.commitConfirmedSendUpdate(accountID: lease.accountID, serverSend: send, clearOpTypes: [])
        }
        return send
    }
}
