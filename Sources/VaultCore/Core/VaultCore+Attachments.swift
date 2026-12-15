import Darwin
import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

private struct AttachmentSendableFileHandle: @unchecked Sendable {
    let handle: FileHandle
}

private enum AttachmentAnonymousFileHandle {
    static func make(prefix: String) throws -> FileHandle {
        let dir = FileManager.default.temporaryDirectory
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let candidate = dir.appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased()).tmp")
        let fd = Darwin.open(
            candidate.path,
            O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            mode_t(0o600)
        )
        guard fd >= 0 else {
            throw VaultCoreError.storage("Unable to allocate anonymous temporary file.")
        }
        // Unlink immediately so crash/termination can never leave plaintext bytes on disk.
        _ = Darwin.unlink(candidate.path)
        return FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    }

    static func readAll(from handle: FileHandle, maximumBytes: Int) throws -> Data {
        var result = Data()
        let chunkSize = 64 * 1_024
        while true {
            let chunk = try handle.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            guard result.count + chunk.count <= maximumBytes else {
                throw VaultCoreError.invalidInput("Decrypted attachment exceeds maximum allowed size.")
            }
            result.append(chunk)
        }
        return result
    }
}

extension VaultContainer {
    // MARK: - Cipher Attachments

    /// Encrypts a local file under a fresh 64-byte per-attachment symmetric key wrapped by the
    /// cipher's effective key (per-item -> org -> user), stages it and attempts the two-step
    /// attachment API, refreshes local storage + summary projections, and returns the updated
    /// redacted `CipherDetailView`.
    public func uploadAttachment(
        accountID: String,
        cipherID: String,
        fileURL: URL,
        fileName: String?,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        let lease = try await activeLease(for: accountID)

        let existingRow = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existingRow.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        guard existingRow.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before adding attachments.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: existingRow.reprompt,
            repromptPassword: repromptPassword
        )

        let candidateName = (fileName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
            ? fileName!
            : fileURL.lastPathComponent
        guard let sanitizedName = Self.sanitizeAttachmentFileName(candidateName) else {
            throw VaultCoreError.invalidInput("Attachment filename is required.")
        }

        let encCipherKey: EncString?
        do {
            encCipherKey = try existingRow.encCipherKey.map(EncString.init(parsing:))
        } catch {
            throw VaultCoreError.map(error)
        }

        let prepared: VaultKeyring.PreparedAttachmentUpload
        do {
            prepared = try await keyring.prepareAttachmentUpload(
                accountID: accountID,
                fileName: sanitizedName,
                encCipherKey: encCipherKey,
                organizationID: existingRow.organizationID
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { prepared.contentKey.erase() }

        let encryptedTempURL = try VaultCoreHelpers.createPrivateAttachmentTempFile(prefix: "openvault-att-up")
        defer {
            try? FileManager.default.removeItem(at: encryptedTempURL)
        }

        let didStartScope = fileURL.startAccessingSecurityScopedResource()
        defer {
            if didStartScope {
                fileURL.stopAccessingSecurityScopedResource()
            }
        }

        let contentKey = prepared.contentKey
        let maximumBytes = configuration.maximumSendFileBytes
        let encryptedByteCount: Int
        do {
            encryptedByteCount = try await computePool.run {
                let inputHandle = try FileHandle(forReadingFrom: fileURL)
                defer { try? inputHandle.close() }
                let outputHandle = try FileHandle(forWritingTo: encryptedTempURL)
                defer { try? outputHandle.close() }
                return try SendCryptography.writeEncryptedFile(
                    from: inputHandle,
                    to: outputHandle,
                    using: contentKey,
                    maximumBytes: maximumBytes
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let request = AttachmentUploadRequest(
            key: prepared.wrappedKey,
            fileName: prepared.encryptedFileName,
            fileSize: encryptedByteCount
        )
        let wireCipherID = try await resolveAttachmentWireCipherID(
            expected: existingRow,
            requireEditable: true,
            requireNotDeleted: true,
            lease: lease
        )
        let client = try await apiClient(for: accountID)
        let reservation: AttachmentUploadResponse
        do {
            reservation = try await client.createAttachment(
                cipherID: wireCipherID,
                request: request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }
        guard !reservation.attachmentId.isEmpty,
              let uploadType = FileUploadType(rawValue: reservation.fileUploadType) else {
            throw VaultCoreError.conflict("Unexpected attachment reservation.")
        }
        do {
            try await client.uploadAttachment(
                cipherID: wireCipherID,
                attachmentID: reservation.attachmentId,
                fileURL: encryptedTempURL,
                uploadURL: reservation.url,
                uploadType: uploadType,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }
        let serverCipher: CipherResponse
        do {
            serverCipher = try await client.fetchCipher(id: wireCipherID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }
        let delta = try await persistAuthoritativeAttachmentCipher(serverCipher, expected: existingRow, lease: lease)
        await postVaultMutationRefresh(
            accountID: accountID,
            changedCipherIDs: [existingRow.id],
            mutatedCipherTypes: CipherType(rawValue: existingRow.type).map { [$0] },
            delta: delta,
            lease: lease
        )
        return try await cipherDetail(accountID: accountID, cipherID: existingRow.id)
    }

    /// Fetches a signed download URL, streams encrypted bytes to a `0o600` temp file, verifies
    /// HMAC-SHA256 and decrypts off-actor using the attachment key, and returns the plaintext payload.
    public func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment {
        let lease = try await activeLease(for: accountID)

        let existingRow = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: existingRow.reprompt,
            repromptPassword: repromptPassword
        )

        let wireCipherID = try await resolveAttachmentWireCipherID(
            expected: existingRow,
            requireEditable: false,
            requireNotDeleted: false,
            lease: lease
        )
        let client = try await apiClient(for: accountID)

        let downloadInfo: AttachmentDownloadInfo
        do {
            downloadInfo = try await client.attachmentDownloadInfo(
                cipherID: wireCipherID,
                attachmentID: attachmentID,
                accountID: accountID,
                lease: lease
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        guard downloadInfo.id == attachmentID else {
            throw VaultCoreError.conflict("Unexpected attachment download metadata.")
        }

        let localPayloadAttachments = existingRow.encBlob
            .flatMap { try? CipherPayload.decode(from: $0).attachments } ?? []
        let localModel = localPayloadAttachments.first { $0.id == attachmentID }
        let localRow = (try? await database.attachments(accountID: accountID, cipherID: existingRow.id))?
            .first { $0.id == attachmentID }

        let encCipherKey: EncString?
        let encAttachmentKey: EncString?
        let encFileName: EncString?
        do {
            encCipherKey = try existingRow.encCipherKey.map(EncString.init(parsing:))
            if let serverKey = downloadInfo.key {
                encAttachmentKey = serverKey
            } else if let modelKey = localModel?.key {
                encAttachmentKey = modelKey
            } else if let rawRowKey = localRow?.encKey {
                encAttachmentKey = try EncString(parsing: rawRowKey)
            } else {
                encAttachmentKey = nil
            }

            if let serverName = downloadInfo.fileName {
                encFileName = serverName
            } else if let modelName = localModel?.fileName {
                encFileName = modelName
            } else if let rawRowName = localRow?.encFileName {
                encFileName = try EncString(parsing: rawRowName)
            } else {
                encFileName = nil
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let resolved: VaultKeyring.ResolvedAttachmentDecryption
        do {
            resolved = try await keyring.resolveAttachmentDecryption(
                accountID: accountID,
                encAttachmentKey: encAttachmentKey,
                encFileName: encFileName,
                encCipherKey: encCipherKey,
                organizationID: existingRow.organizationID
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { resolved.contentKey.erase() }

        let encryptedTempURL = try VaultCoreHelpers.createPrivateAttachmentTempFile(prefix: "openvault-att-dl-enc")
        defer {
            try? FileManager.default.removeItem(at: encryptedTempURL)
        }

        // Stream decrypted plaintext strictly into an immediately-unlinked 0o600 anonymous file
        // descriptor so crash/termination can never leave plaintext attachment bytes on disk.
        let decryptedHandle = try AttachmentAnonymousFileHandle.make(
            prefix: "openvault-att-dl-plain"
        )
        defer {
            try? decryptedHandle.close()
        }

        let maxPlaintextBytes = configuration.maximumSendFileBytes
        // Account for type-2 binary header (1 byte type + 16 IV + 32 HMAC) and PKCS7 block padding.
        let maxCiphertextBytes = maxPlaintextBytes + 1_024
        do {
            try await client.downloadAttachment(
                from: downloadInfo.url,
                to: encryptedTempURL,
                maximumBytes: maxCiphertextBytes
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let contentKey = resolved.contentKey
        // Only legacy keyless attachments may use unauthenticated type-0 binary payloads; modern
        // per-attachment-key items MUST enforce type-2 HMAC-SHA256 authentication.
        let allowLegacyType0 = (encAttachmentKey == nil)
        let sendableDecrypted = AttachmentSendableFileHandle(handle: decryptedHandle)
        do {
            _ = try await computePool.run {
                let inputHandle = try FileHandle(forReadingFrom: encryptedTempURL)
                defer { try? inputHandle.close() }
                return try SendCryptography.readDecryptedFile(
                    from: inputHandle,
                    to: sendableDecrypted.handle,
                    using: contentKey,
                    maximumBytes: maxPlaintextBytes,
                    allowLegacyUnauthenticatedType0: allowLegacyType0
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let plaintextData: Data
        do {
            try decryptedHandle.seek(toOffset: 0)
            plaintextData = try AttachmentAnonymousFileHandle.readAll(
                from: decryptedHandle,
                maximumBytes: maxPlaintextBytes
            )
        } catch {
            throw VaultCoreError.storage(
                "Unable to read decrypted attachment file: \(LogRedaction.redact(error.localizedDescription))"
            )
        }

        try await requireActiveLease(lease)

        let safeFileName = resolved.fileName.flatMap(Self.sanitizeAttachmentFileName)
            ?? "attachment-\(attachmentID)"
        return DownloadedAttachment(
            id: attachmentID,
            fileName: safeFileName,
            data: plaintextData
        )
    }

    /// Deletes an attachment from the server, updates local SQLCipher storage and summary
    /// projections, and returns the refreshed redacted `CipherDetailView`.
    public func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        let lease = try await activeLease(for: accountID)

        let existingRow = try await loadResolvedCipherRow(accountID: accountID, cipherID: cipherID)
        guard existingRow.edit else {
            throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
        }
        guard existingRow.deletedDate == nil else {
            throw VaultCoreError.invalidInput("Restore this item from Trash before modifying attachments.")
        }
        try await requireRepromptVerificationIfNeeded(
            accountID: accountID,
            reprompt: existingRow.reprompt,
            repromptPassword: repromptPassword
        )

        let wireCipherID = try await resolveAttachmentWireCipherID(
            expected: existingRow,
            requireEditable: true,
            requireNotDeleted: true,
            lease: lease
        )
        let client = try await apiClient(for: accountID)

        do {
            try await client.deleteAttachment(
                cipherID: wireCipherID,
                attachmentID: attachmentID,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            if case .httpStatus(404, _, _) = error {
                // Already deleted on server; proceed to clean up local state.
            } else {
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        let fetchedCipher: CipherResponse?
        do {
            fetchedCipher = try await client.fetchCipher(
                id: wireCipherID,
                accountID: accountID,
                lease: lease
            )
        } catch let error as VaultCoreError {
            throw error
        } catch {
            fetchedCipher = nil
        }

        let delta: CommittedCipherDelta
        if let serverCipher = fetchedCipher {
            delta = try await persistAuthoritativeAttachmentCipher(serverCipher, expected: existingRow, lease: lease)
        } else {
            delta = try await applyLocalAttachmentDeletion(
                existingRow: existingRow,
                attachmentID: attachmentID,
                lease: lease
            )
        }

        await postVaultMutationRefresh(
            accountID: accountID,
            changedCipherIDs: [existingRow.id],
            mutatedCipherTypes: CipherType(rawValue: existingRow.type).map { [$0] },
            delta: delta,
            lease: lease
        )
        return try await cipherDetail(accountID: accountID, cipherID: existingRow.id)
    }

    // MARK: - Attachment Persistence & Security Helpers

    private func resolveAttachmentWireCipherID(
        expected: CipherRow,
        requireEditable: Bool,
        requireNotDeleted: Bool,
        lease: AccountSessionLease
    ) async throws -> String {
        try await requireActiveLease(lease)
        do {
            return try await database.inTransaction { db in
                guard let latest = try db.cipher(id: expected.id, accountID: lease.accountID),
                      latest.id == expected.id,
                      latest.encCipherKey == expected.encCipherKey,
                      latest.organizationID == expected.organizationID,
                      latest.reprompt == expected.reprompt else {
                    throw VaultCoreError.conflict("Attachment target changed. Sync to refresh the item.")
                }
                if requireEditable, !latest.edit {
                    throw VaultCoreError.invalidInput("This item cannot be edited with your organization permissions.")
                }
                if requireNotDeleted, latest.deletedDate != nil {
                    throw VaultCoreError.invalidInput("Restore this item from Trash before modifying attachments.")
                }
                return latest.id
            }
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    @discardableResult
    func persistAuthoritativeAttachmentCipher(
        _ serverCipher: CipherResponse, expected: CipherRow, lease: AccountSessionLease
    ) async throws -> CommittedCipherDelta {
        let accountID = lease.accountID
        return try await commitAttachment(lease: lease, expected: expected) { db, latest in
            guard serverCipher.id == latest.id,
                  serverCipher.key?.stringValue == expected.encCipherKey,
                  serverCipher.organizationId == expected.organizationID else {
                throw VaultCoreError.conflict("Attachment owner changed.")
            }
            let remote = try Self.makeCipherRow(from: serverCipher, accountID: accountID)
            let attachments = SyncEngine.makeAttachmentRows(from: serverCipher, accountID: accountID)
            let updated: CipherRow
            if latest == expected {
                updated = remote
            } else {
                var payload = try latest.encBlob.map(CipherPayload.decode(from:)) ?? CipherPayload()
                payload.attachments = CipherPayload(from: serverCipher).attachments
                updated = try Self.copyingCipherRow(latest, encBlob: Self.encodeCipherPayload(payload), revisionDate: latest.revisionDate)
            }
            let applied = try db.upsertCiphersInCurrentTransaction([updated])
            if !applied.isEmpty {
                try db.replaceAttachments(accountID: accountID, cipherID: latest.id, rows: attachments)
            }
            return applied.first
        }
    }

    private func commitAttachment(
        lease: AccountSessionLease, expected: CipherRow,
        mutation: @escaping @Sendable (isolated VaultDatabase, CipherRow) throws -> CipherRow?
    ) async throws -> CommittedCipherDelta {
        do {
            return try await withPinnedEngineIfPresent(for: lease.accountID) { runtime in
                try await runtime.mutationCoordinator.run { [database] () async throws -> CommittedCipherDelta in
                    try await self.requireActiveLease(lease)
                    let result = try await database.inTransaction { db -> (UInt64, CipherRow?, UInt64) in
                        let prevRev = db.searchRequiredRevision(accountID: lease.accountID)
                        guard let latest = try db.cipher(id: expected.id, accountID: lease.accountID),
                              latest.id == expected.id,
                              latest.encCipherKey == expected.encCipherKey,
                              latest.organizationID == expected.organizationID else {
                            throw VaultCoreError.conflict("Attachment target changed. Sync to refresh the item.")
                        }
                        let applied = try mutation(db, latest)
                        let nextRev = db.searchRequiredRevision(accountID: lease.accountID)
                        return (prevRev, applied, nextRev)
                    }
                    if let applied = result.1 {
                        runtime.mutationLedger.recordCipherUpsert(
                            id: applied.id,
                            revisionOrderKey: RevisionTimestamp.orderingKey(applied.revisionDate)
                        )
                    }
                    return CommittedCipherDelta(
                        previousSearchRevision: result.0,
                        committedSearchRevision: result.2,
                        upsertedRows: result.1.map { [$0] } ?? [],
                        deletedCipherIDs: []
                    )
                }
            }
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func applyLocalAttachmentDeletion(
        existingRow: CipherRow, attachmentID: String, lease: AccountSessionLease
    ) async throws -> CommittedCipherDelta {
        try await commitAttachment(lease: lease, expected: existingRow) { db, latest in
            var payload = try latest.encBlob.map(CipherPayload.decode(from:)) ?? CipherPayload()
            if var attachments = payload.attachments {
                attachments.removeAll { $0.id == attachmentID }
                payload.attachments = attachments.isEmpty ? nil : attachments
            }
            let updated = try Self.copyingCipherRow(latest, encBlob: Self.encodeCipherPayload(payload), revisionDate: latest.revisionDate)
            let applied = try db.upsertCiphersInCurrentTransaction([updated])
            if !applied.isEmpty {
                try db.deleteAttachment(id: attachmentID, cipherID: latest.id, accountID: lease.accountID)
            }
            return applied.first
        }
    }

    static func copyingCipherRow(
        _ existing: CipherRow,
        encBlob: String?,
        revisionDate: String
    ) -> CipherRow {
        CipherRow(
            id: existing.id,
            accountID: existing.accountID,
            type: existing.type,
            folderID: existing.folderID,
            organizationID: existing.organizationID,
            favorite: existing.favorite,
            reprompt: existing.reprompt,
            edit: existing.edit,
            viewPassword: existing.viewPassword,
            revisionDate: revisionDate,
            creationDate: existing.creationDate,
            deletedDate: existing.deletedDate,
            archivedDate: existing.archivedDate,
            encName: existing.encName,
            encNotes: existing.encNotes,
            encBlob: encBlob,
            encCipherKey: existing.encCipherKey
        )
    }

    static func copyingCipherRow(
        _ existing: CipherRow,
        deletedDate: String?? = nil,
        archivedDate: String?? = nil
    ) -> CipherRow {
        CipherRow(
            id: existing.id,
            accountID: existing.accountID,
            type: existing.type,
            folderID: existing.folderID,
            organizationID: existing.organizationID,
            favorite: existing.favorite,
            reprompt: existing.reprompt,
            edit: existing.edit,
            viewPassword: existing.viewPassword,
            revisionDate: existing.revisionDate,
            creationDate: existing.creationDate,
            deletedDate: deletedDate ?? existing.deletedDate,
            archivedDate: archivedDate ?? existing.archivedDate,
            encName: existing.encName,
            encNotes: existing.encNotes,
            encBlob: existing.encBlob,
            encCipherKey: existing.encCipherKey
        )
    }

    /// Strips directory components, NUL bytes, and control characters from an attachment filename
    /// so server-supplied or user-supplied names can never escape a save panel directory.
    static func sanitizeAttachmentFileName(_ raw: String) -> String? {
        let replaced = raw
            .replacingOccurrences(of: "\\", with: "/")
            .unicodeScalars
            .filter { $0.value >= 0x20 && $0.value != 0x7F }
        let cleaned = String(String.UnicodeScalarView(replaced))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return nil }
        let base = (cleaned as NSString).lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !base.isEmpty, base != ".", base != "..", !base.contains("/") else {
            return nil
        }
        return base
    }
}
