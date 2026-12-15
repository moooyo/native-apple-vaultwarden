import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    /// Lists Sends directly from Vaultwarden (online-only; no local Send SQLite cache).
    public func listSends(accountID: String) async throws -> [PlaintextSend] {
        let lease = try await activeLease(for: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let client = try await apiClient(for: accountID)

        let responses: [SendResponse]
        do {
            responses = try await client.sends(accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        var decrypted: [PlaintextSend] = []
        decrypted.reserveCapacity(responses.count)
        for response in responses {
            if let plaintext = try? await decryptSendWithState(
                accountID: accountID,
                send: response,
                vaultBaseURL: vaultBaseURL
            ) {
                decrypted.append(plaintext)
            }
        }
        decrypted.sort { $0.revisionDate > $1.revisionDate }
        try await requireActiveLease(lease)
        return decrypted
    }

    /// Creates a Send online against Vaultwarden.
    public func createSend(
        accountID: String,
        draft: SendDraftInput,
        fileURL: URL?
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        switch draft.type {
        case .text:
            let sendDraft = SendDraft(
                type: .text,
                name: draft.name,
                notes: draft.notes,
                text: draft.text,
                textHidden: draft.textHidden,
                fileName: nil,
                fileLength: nil,
                password: draft.password,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )
            let encrypted: EncryptedSendResult
            do {
                encrypted = try await keyring.encryptSend(accountID: accountID, draft: sendDraft)
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { encrypted.contentKey.erase() }

            let created: SendResponse
            do {
                created = try await client.createTextSend(
                    encrypted.request,
                    accountID: accountID,
                    lease: lease
                )
            } catch let error as NetworkingError {
                throw VaultCoreError.mapNetworkingError(error)
            } catch {
                throw VaultCoreError.map(error)
            }

            try await requireActiveLease(lease)
            emit(.vaultChanged(accountID: accountID))
            return try await decryptSendWithState(
                accountID: accountID,
                send: created,
                vaultBaseURL: vaultBaseURL
            )

        case .file:
            guard let sourceURL = fileURL else {
                throw VaultCoreError.invalidInput("A file URL is required to create a file Send.")
            }
            let effectiveFileName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            let resolvedFileName = (effectiveFileName?.isEmpty == false)
                ? effectiveFileName!
                : sourceURL.lastPathComponent

            let sendDraft = SendDraft(
                type: .file,
                name: draft.name,
                notes: draft.notes,
                text: nil,
                textHidden: false,
                fileName: resolvedFileName,
                fileLength: nil,
                password: draft.password,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )

            let encrypted: EncryptedSendResult
            do {
                encrypted = try await keyring.encryptSend(accountID: accountID, draft: sendDraft)
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { encrypted.contentKey.erase() }

            let encryptedTempURL = try Self.createPrivateAttachmentTempFile(prefix: "openvault-send")
            defer { try? FileManager.default.removeItem(at: encryptedTempURL) }
            let scoped = sourceURL.startAccessingSecurityScopedResource()
            defer { if scoped { sourceURL.stopAccessingSecurityScopedResource() } }

            let encryptedByteCount: Int
            let contentKey = encrypted.contentKey
            let maximumSendFileBytes = configuration.maximumSendFileBytes
            do {
                encryptedByteCount = try await computePool.run {
                    let inputHandle = try FileHandle(forReadingFrom: sourceURL)
                    defer { try? inputHandle.close() }
                    let outputHandle = try FileHandle(forWritingTo: encryptedTempURL)
                    defer { try? outputHandle.close() }

                    return try SendCryptography.writeEncryptedFile(
                        from: inputHandle,
                        to: outputHandle,
                        using: contentKey,
                        maximumBytes: maximumSendFileBytes
                    )
                }
            } catch {
                throw VaultCoreError.map(error)
            }

            var fileRequest = encrypted.request
            fileRequest.fileLength = encryptedByteCount

            let created: SendUploadResponse
            do {
                created = try await client.createFileSend(fileRequest, accountID: accountID, lease: lease)
            } catch let error as NetworkingError {
                throw VaultCoreError.mapNetworkingError(error)
            } catch {
                throw VaultCoreError.map(error)
            }
            let send = created.sendResponse
            guard send.type == .file, send.key == fileRequest.key, !send.id.isEmpty,
                  let uploadType = FileUploadType(rawValue: created.fileUploadType) else {
                throw VaultCoreError.conflict("Unexpected file Send response.")
            }
            let fileID = send.file?.id ?? send.id
            do {
                try await client.uploadSendFile(
                    sendID: send.id,
                    fileID: fileID,
                    fileURL: encryptedTempURL,
                    encryptedFileName: send.file?.fileName.stringValue,
                    uploadURL: created.url,
                    uploadType: uploadType,
                    accountID: accountID,
                    lease: lease
                )
            } catch let error as NetworkingError {
                throw VaultCoreError.mapNetworkingError(error)
            } catch {
                throw VaultCoreError.map(error)
            }

            try await requireActiveLease(lease)
            emit(.vaultChanged(accountID: accountID))
            return try await decryptSendWithState(
                accountID: accountID,
                send: send,
                vaultBaseURL: vaultBaseURL
            )
        }
    }

    /// Updates a Send directly on Vaultwarden (online-only).
    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let existing = try await fetchRemoteSend(accountID: accountID, sendID: sendID, lease: lease, client: client)

        let resolvedFileName: String?
        if existing.type == .file {
            let trimmedDraftName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let trimmedDraftName, !trimmedDraftName.isEmpty {
                resolvedFileName = trimmedDraftName
            } else {
                resolvedFileName = try? await keyring.decryptSend(
                    accountID: accountID,
                    send: existing,
                    vaultBaseURL: nil
                ).fileName
            }
        } else {
            resolvedFileName = draft.fileName
        }

        let sendDraft = SendDraft(
            type: existing.type,
            name: draft.name,
            notes: draft.notes,
            text: draft.text,
            textHidden: draft.textHidden,
            fileName: resolvedFileName,
            fileLength: nil,
            password: draft.password,
            maxAccessCount: draft.maxAccessCount,
            expirationDate: draft.expirationDate,
            deletionDate: draft.deletionDate,
            hideEmail: draft.hideEmail,
            disabled: draft.disabled
        )

        let encrypted: EncryptedSendResult
        do {
            encrypted = try await keyring.encryptSend(
                accountID: accountID,
                draft: sendDraft,
                existingEncryptedKey: existing.key
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { encrypted.contentKey.erase() }

        let updated: SendResponse
        do {
            updated = try await client.updateSend(
                id: sendID,
                request: encrypted.request,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await requireActiveLease(lease)
        emit(.vaultChanged(accountID: accountID))
        return try await decryptSendWithState(
            accountID: accountID,
            send: updated,
            vaultBaseURL: vaultBaseURL
        )
    }

    /// Removes the password from a Send directly on Vaultwarden (online-only).
    public func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let vaultBaseURL = accountRow.serverURL.flatMap(URL.init(string:))
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let updated: SendResponse
        do {
            updated = try await client.removeSendPassword(
                id: sendID,
                accountID: accountID,
                lease: lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await requireActiveLease(lease)
        emit(.vaultChanged(accountID: accountID))
        return try await decryptSendWithState(
            accountID: accountID,
            send: updated,
            vaultBaseURL: vaultBaseURL
        )
    }

    /// Deletes (revokes) a Send directly on Vaultwarden (online-only).
    public func deleteSend(accountID: String, sendID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        do {
            try await client.deleteSend(id: sendID, accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await requireActiveLease(lease)
        emit(.vaultChanged(accountID: accountID))
    }

    private func decryptSendWithState(
        accountID: String,
        send: SendResponse,
        vaultBaseURL: URL?
    ) async throws -> PlaintextSend {
        let effectiveBaseURL: URL? = !send.accessId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            ? vaultBaseURL
            : nil

        do {
            return try await keyring.decryptSend(
                accountID: accountID,
                send: send,
                vaultBaseURL: effectiveBaseURL
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func fetchRemoteSend(
        accountID: String,
        sendID: String,
        lease: AccountSessionLease,
        client: BitwardenAPIClient
    ) async throws -> SendResponse {
        let remote: [SendResponse]
        do {
            remote = try await client.sends(accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }
        guard let found = remote.first(where: { $0.id == sendID }) else {
            throw VaultCoreError.invalidInput("Send \(sendID) was not found.")
        }
        return found
    }
}
