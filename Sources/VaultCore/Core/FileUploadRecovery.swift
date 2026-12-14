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
                usable = usable && row?.id == owner && row?.edit == true && row?.deletedDate == nil && row?.encCipherKey == key && row?.organizationID == org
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
                let route = try await database.syncRoute(accountID: accountID)
                let client = try await apiClient(for: accountID)
                let validated = try await validatedReservation(job, client: client, lease: lease, verifiedReprompt: false)
                _ = try await finalizeFileSend(validated, lease: lease, route: route)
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

    private struct AttachmentDispatchTarget: Sendable {
        let owner: CipherRow
        let wireCipherID: RemoteItemKey
    }

    private func attachmentDispatchTarget(
        _ job: FileUploadJob,
        lease: AccountSessionLease,
        verifiedReprompt: Bool
    ) async throws -> AttachmentDispatchTarget? {
        guard case .attachment(let ownerID, let key, let org, _, _) = job.document.request else { return nil }
        do {
            return try await database.inTransaction { db in
                guard try db.accepts(lease) else { throw VaultCoreError.locked }
                guard let row = try db.resolvedCipher(ownerID, accountID: job.accountID),
                      row.id == ownerID,
                      row.edit,
                      row.deletedDate == nil,
                      row.encCipherKey == key,
                      row.organizationID == org else {
                    throw VaultCoreError.conflict("The attachment owner changed. Review this upload before continuing.")
                }
                guard row.reprompt == 0 || verifiedReprompt else { throw VaultCoreError.locked }
                let pending = try db.outboxRowsForEntity(
                    accountID: job.accountID,
                    entityType: .cipher,
                    entityID: row.id
                )
                guard !pending.contains(where: { $0.opType == .create || $0.opType == .delete }) else {
                    throw VaultCoreError.conflict("Sync the item before continuing its attachment upload.")
                }
                let wireID = try db.wire(LocalItemKey(row.id, accountID: job.accountID))
                return AttachmentDispatchTarget(owner: row, wireCipherID: wireID)
            }
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func validateRemoteAttachmentCipher(
        _ remote: CipherResponse,
        target: AttachmentDispatchTarget,
        itemKey: String?,
        organizationID: String?,
        verifiedReprompt: Bool,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        do {
            return try await database.inTransaction { db in
                guard try db.accepts(lease) else { throw VaultCoreError.locked }
                let pending = try db.outboxRowsForEntity(
                    accountID: lease.accountID,
                    entityType: .cipher,
                    entityID: target.owner.id
                )
                guard !pending.contains(where: { $0.opType == .create || $0.opType == .delete }) else {
                    throw VaultCoreError.conflict("Sync the item before continuing its attachment upload.")
                }
                let currentWireID = try db.wire(LocalItemKey(target.owner.id, accountID: lease.accountID))
                guard target.wireCipherID == currentWireID, remote.id == currentWireID.id.rawValue else {
                    throw VaultCoreError.conflict("The attachment owner changed. Sync before continuing.")
                }
                let local = try db.localCipherResponse(remote, accountID: lease.accountID)
                guard local.id == target.owner.id,
                      local.key?.stringValue == itemKey,
                      local.organizationId == organizationID,
                      local.deletedDate == nil,
                      local.edit != false,
                      local.reprompt == 0 || verifiedReprompt else {
                    throw VaultCoreError.conflict("The attachment owner changed. Sync before continuing.")
                }
                return local
            }
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    /// Recheck a stale direct reservation on the owning server. Server absence
    /// never authorizes another reservation or the use of a different target.
    private func validatedReservation(_ job: FileUploadJob, client: BitwardenAPIClient, lease: AccountSessionLease,
                                      verifiedReprompt: Bool) async throws -> FileUploadJob {
        guard try await database.accepts(lease) else { throw VaultCoreError.locked }
        switch job.document.request {
        case .attachment(_, let itemKey, let org, _, let request):
            guard let target = try await attachmentDispatchTarget(job, lease: lease, verifiedReprompt: verifiedReprompt) else {
                throw VaultStorageError.notFound
            }
            let remote = try await client.fetchCipher(id: target.wireCipherID.id.rawValue, accountID: lease.accountID, lease: lease)
            let localRemote = try await validateRemoteAttachmentCipher(
                remote,
                target: target,
                itemKey: itemKey,
                organizationID: org,
                verifiedReprompt: verifiedReprompt,
                lease: lease
            )
            if job.phase == .reserved {
                guard let fileID = job.document.fileID, !fileID.isEmpty else {
                    throw FileUploadPendingError(jobID: job.id)
                }
                let matches = (localRemote.attachments ?? []).filter {
                    $0.id == fileID && $0.key == request.key && $0.fileName == request.fileName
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
                  current.deletionDate > now() else {
                throw FileUploadPendingError(jobID: job.id)
            }
            try await database.validateFileSendIdentity(current, accountID: lease.accountID)
            var validated = job
            validated.document.send = current
            return validated
        }
    }

    private func deliverFile(_ initial: FileUploadJob, encryptedURL: URL, lease: AccountSessionLease,
                             verifiedReprompt: Bool, resuming: Bool = false) async throws -> SendResponse? {
        try await deliveryCapacity.run(account: lease.accountID, lane: .file) { [self] in
            try await dispatchFile(initial, encryptedURL: encryptedURL, lease: lease,
                                   verifiedReprompt: verifiedReprompt, resuming: resuming)
        }
    }

    private func dispatchFile(_ initial: FileUploadJob, encryptedURL: URL, lease: AccountSessionLease,
                              verifiedReprompt: Bool, resuming: Bool) async throws -> SendResponse? {
        let accountID = lease.accountID
        guard try await database.accepts(lease) else {
            throw VaultCoreError.locked
        }
        guard initial.accountID == accountID,
              try await keyring.decryptString(initial.document.ownerProof, accountID: accountID) == initial.id.uuidString else {
            throw VaultCoreError.keyChanged
        }
        if case .fileSend(let request) = initial.document.request, request.deletionDate <= now() {
            throw VaultCoreError.conflict("This Send has expired. Review the pending file.")
        }
        let route = try await database.syncRoute(accountID: accountID)
        let client = try await apiClient(for: accountID)
        var job = initial
        let target = try await attachmentDispatchTarget(job, lease: lease, verifiedReprompt: verifiedReprompt)
        if resuming && (job.phase == .reserved || (job.phase == .ready && target != nil)) {
            job = try await validatedReservation(job, client: client, lease: lease, verifiedReprompt: verifiedReprompt)
        }
        var uploadURL: URL?
        if job.phase == .ready {
            try Task.checkCancellation()
            job = try await database.moveRemoteUpload(job, route: route, to: .reserving, lease: lease)
            do {
                switch job.document.request {
                case .attachment(_, _, _, _, let request):
                    guard let target else { throw VaultStorageError.notFound }
                    let response = try await client.createAttachment(
                        cipherID: target.wireCipherID.id.rawValue,
                        request: request,
                        accountID: accountID,
                        lease: lease
                    )
                    guard !response.attachmentId.isEmpty,
                          FileUploadType(rawValue: response.fileUploadType) != nil else {
                        throw VaultCoreError.conflict("Unexpected attachment reservation.")
                    }
                    job.document.fileID = response.attachmentId
                    job.document.uploadType = response.fileUploadType
                    uploadURL = response.url
                case .fileSend(let request):
                    let response = try await client.createFileSend(request, accountID: accountID, lease: lease)
                    let send = response.sendResponse
                    guard send.type == .file, send.key == request.key, !send.id.isEmpty,
                          send.file?.fileName == request.file?.fileName else { throw VaultCoreError.conflict("Unexpected file reservation.") }
                    try await database.validateFileSendIdentity(send, accountID: accountID)
                    job.document.fileID = send.file?.id ?? send.id
                    job.document.uploadType = response.fileUploadType
                    job.document.send = send
                    uploadURL = response.url
                }
            } catch let error as NetworkingError {
                if SyncEngine.isPreConnectError(error) {
                    _ = try await database.moveRemoteUpload(job, route: route, to: .ready, lease: lease)
                } else if case .httpStatus(let code, _, _) = error, [400, 403, 404, 422].contains(code) {
                    _ = try await database.moveRemoteUpload(job, route: route, to: .review, lease: lease)
                }
                throw VaultCoreError.map(error)
            }
            job = try await database.moveRemoteUpload(job, route: route, to: .reserved, lease: lease)
        }

        if job.phase == .reserved {
            guard let fileID = job.document.fileID, !fileID.isEmpty,
                  let type = job.document.uploadType.flatMap(FileUploadType.init(rawValue:)),
                  type == .direct || uploadURL != nil else { throw FileUploadPendingError(jobID: job.id) }
            try Task.checkCancellation()
            if let latestTarget = try await attachmentDispatchTarget(job, lease: lease, verifiedReprompt: verifiedReprompt) {
                guard latestTarget.owner.id == target?.owner.id,
                      latestTarget.wireCipherID == target?.wireCipherID else {
                    throw VaultCoreError.conflict("The attachment owner changed. Review this upload before continuing.")
                }
            }
            job = try await database.moveRemoteUpload(job, route: route, to: .uploading, lease: lease)
            do {
                switch job.document.request {
                case .attachment:
                    guard let target else { throw VaultStorageError.notFound }
                    try await client.uploadAttachment(
                        cipherID: target.wireCipherID.id.rawValue,
                        attachmentID: fileID,
                        fileURL: encryptedURL,
                        uploadURL: uploadURL,
                        uploadType: type,
                        accountID: accountID,
                        lease: lease
                    )
                case .fileSend:
                    guard let send = job.document.send else { throw VaultStorageError.notFound }
                    try await client.uploadSendFile(sendID: send.id, fileID: fileID, fileURL: encryptedURL,
                                                    encryptedFileName: send.file?.fileName.stringValue,
                                                    uploadURL: uploadURL, uploadType: type, accountID: accountID, lease: lease)
                }
            } catch let error as NetworkingError {
                if SyncEngine.isPreConnectError(error) {
                    _ = try await database.moveRemoteUpload(job, route: route, to: .reserved, lease: lease)
                }
                throw VaultCoreError.map(error)
            }
            job = try await database.moveRemoteUpload(job, route: route, to: .uploaded, lease: lease)
        }

        switch job.document.request {
        case .attachment(_, let itemKey, let org, _, let request):
            guard let target else { throw VaultStorageError.notFound }
            let latest = try await client.fetchCipher(id: target.wireCipherID.id.rawValue, accountID: accountID, lease: lease)
            let localLatest = try await validateRemoteAttachmentCipher(
                latest,
                target: target,
                itemKey: itemKey,
                organizationID: org,
                verifiedReprompt: verifiedReprompt,
                lease: lease
            )
            let matches = (localLatest.attachments ?? []).filter { $0.key == request.key && $0.fileName == request.fileName }
            guard matches.count == 1, let fileID = matches.first?.id, !fileID.isEmpty,
                  job.document.fileID == nil || job.document.fileID == fileID else {
                throw FileUploadPendingError(jobID: job.id)
            }
            if job.phase != .uploaded {
                // A reservation may already appear in the cipher listing even if
                // the upload failed. Only an exact ciphertext download proves it.
                let info = try await client.attachmentDownloadInfo(
                    cipherID: target.wireCipherID.id.rawValue,
                    attachmentID: fileID,
                    accountID: accountID,
                    lease: lease
                )
                guard info.id == fileID,
                      info.key == nil || info.key == request.key,
                      info.fileName == nil || info.fileName == request.fileName else {
                    throw FileUploadPendingError(jobID: job.id)
                }
                let check = try Self.createPrivateAttachmentTempFile(prefix: "openvault-verify")
                defer { try? FileManager.default.removeItem(at: check) }
                try await client.downloadAttachment(from: info.url, to: check, maximumBytes: job.byteCount)
                guard try await computePool.run(budget: .fileIO, accountID: accountID, {
                    FileManager.default.contentsEqual(atPath: encryptedURL.path, andPath: check.path)
                }) else { throw FileUploadPendingError(jobID: job.id) }
            }
            try await persistAuthoritativeAttachmentCipher(latest, expected: target.owner, lease: lease, route: route, job: job)
            await postVaultMutationRefresh(accountID: accountID, changedCipherIDs: [target.owner.id])
            return nil
        case .fileSend:
            return try await finalizeFileSend(job, lease: lease, route: route)
        }
    }

    private func finalizeFileSend(_ job: FileUploadJob, lease: AccountSessionLease, route: SyncRoute) async throws -> SendResponse {
        // A server listing may include the reservation before the binary upload.
        // Only the durable upload response can authorize publication.
        guard case .fileSend(let request) = job.document.request, job.phase == .uploaded,
              let send = job.document.send, send.key == request.key,
              send.deletionDate > now(), !send.accessId.isEmpty else { throw FileUploadPendingError(jobID: job.id) }
        try await database.withSyncPermit(.host(lease, route)) { db in
            try db.validateFileSendIdentity(send, accountID: lease.accountID)
            try db.removeUpload(job, lease: lease, confirmed: true)
            _ = try db.commitConfirmedSendUpdate(accountID: lease.accountID, serverSend: send, clearOpTypes: [])
        }
        return send
    }
}
