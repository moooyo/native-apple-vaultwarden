import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultSession {
    // MARK: - Bitwarden Sends (Online-Only)

    public func listSends() async throws -> [SendSummary] {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let client = try await apiClient(for: account)
        let vaultBaseURL = URL(string: account.serverURL)

        let responses: [SendResponse]
        do {
            responses = try await client.sends(accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }

        try requireGeneration(expectedGen, accountID: account.id)
        cachedSends = Dictionary(uniqueKeysWithValues: responses.map { ($0.id, $0) })

        var summaries: [SendSummary] = []
        summaries.reserveCapacity(responses.count)
        for response in responses {
            if let plaintext = try? await keyring.decryptSend(
                accountID: account.id,
                send: response,
                vaultBaseURL: vaultBaseURL
            ) {
                summaries.append(SendSummary(from: plaintext))
            }
        }
        return summaries.sorted { $0.revisionDate > $1.revisionDate }
    }

    /// Returns the full decrypted `PlaintextSend` for inspection or editing.
    public func sendDetail(id: String) async throws -> PlaintextSend {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let vaultBaseURL = URL(string: account.serverURL)

        let response: SendResponse
        if let cached = cachedSends[id] {
            response = cached
        } else {
            let client = try await apiClient(for: account)
            let fetched: [SendResponse]
            do {
                fetched = try await client.sends(accountID: account.id, generation: expectedGen)
            } catch {
                throw VaultCoreError.map(error)
            }
            try requireGeneration(expectedGen, accountID: account.id)
            cachedSends = Dictionary(uniqueKeysWithValues: fetched.map { ($0.id, $0) })
            guard let found = cachedSends[id] else {
                throw VaultCoreError.itemNotFound
            }
            response = found
        }

        do {
            return try await keyring.decryptSend(
                accountID: account.id,
                send: response,
                vaultBaseURL: vaultBaseURL
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    @discardableResult
    public func createSend(
        draft: SendDraftInput,
        fileURL: URL? = nil
    ) async throws -> SendSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let trimmedName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        let client = try await apiClient(for: account)
        let vaultBaseURL = URL(string: account.serverURL)

        switch draft.type {
        case .text:
            let keyringDraft = SendDraft(
                type: .text,
                name: trimmedName,
                notes: draft.notes,
                text: draft.text,
                textHidden: draft.textHidden,
                password: draft.password,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )
            let encrypted = try await keyring.encryptSend(accountID: account.id, draft: keyringDraft)
            defer { encrypted.contentKey.erase() }

            let created: SendResponse
            do {
                created = try await client.createTextSend(
                    encrypted.request,
                    accountID: account.id,
                    generation: expectedGen
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            try requireGeneration(expectedGen, accountID: account.id)
            cachedSends[created.id] = created
            let plaintext = try await keyring.decryptSend(
                accountID: account.id,
                send: created,
                vaultBaseURL: vaultBaseURL
            )
            return SendSummary(from: plaintext)

        case .file:
            guard let sourceURL = fileURL else {
                throw VaultCoreError.invalidInput("A file URL is required to create a file Send.")
            }
            let effectiveName = (draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
                ? draft.fileName!
                : sourceURL.lastPathComponent

            let keyringDraft = SendDraft(
                type: .file,
                name: trimmedName,
                notes: draft.notes,
                fileName: effectiveName,
                fileLength: nil,
                password: draft.password,
                maxAccessCount: draft.maxAccessCount,
                expirationDate: draft.expirationDate,
                deletionDate: draft.deletionDate,
                hideEmail: draft.hideEmail,
                disabled: draft.disabled
            )
            let encrypted = try await keyring.encryptSend(accountID: account.id, draft: keyringDraft)
            defer { encrypted.contentKey.erase() }

            let tempURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-send-up-\(UUID().uuidString.lowercased()).tmp")
            defer { try? FileManager.default.removeItem(at: tempURL) }

            let didStartScope = sourceURL.startAccessingSecurityScopedResource()
            defer { if didStartScope { sourceURL.stopAccessingSecurityScopedResource() } }

            let contentKey = encrypted.contentKey
            let maxBytes = configuration.maximumSendFileBytes
            let encryptedSize: Int = try await computePool.run { context in
                let input = try FileHandle(forReadingFrom: sourceURL)
                defer { try? input.close() }
                FileManager.default.createFile(
                    atPath: tempURL.path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                )
                let output = try FileHandle(forWritingTo: tempURL)
                defer { try? output.close() }
                return try SendFileCrypto.writeEncryptedFile(
                    from: input,
                    to: output,
                    using: contentKey,
                    maximumBytes: maxBytes,
                    checkCancellation: { try context.checkCancellation() }
                )
            }

            var fileRequest = encrypted.request
            fileRequest.fileLength = encryptedSize

            let uploadResp: SendUploadResponse
            do {
                uploadResp = try await client.createFileSend(
                    fileRequest,
                    accountID: account.id,
                    generation: expectedGen
                )
                let uploadType = FileUploadType(rawValue: uploadResp.fileUploadType) ?? .direct
                guard let fileID = uploadResp.sendResponse.file?.id, !fileID.isEmpty else {
                    throw VaultCoreError.conflict("Server did not return a Send file ID.")
                }
                try await client.uploadSendFile(
                    sendID: uploadResp.sendResponse.id,
                    fileID: fileID,
                    fileURL: tempURL,
                    encryptedFileName: uploadResp.sendResponse.file?.fileName.stringValue,
                    uploadURL: uploadResp.url,
                    uploadType: uploadType,
                    accountID: account.id,
                    generation: expectedGen
                )
            } catch {
                throw VaultCoreError.map(error)
            }

            try requireGeneration(expectedGen, accountID: account.id)
            cachedSends[uploadResp.sendResponse.id] = uploadResp.sendResponse
            let plaintext = try await keyring.decryptSend(
                accountID: account.id,
                send: uploadResp.sendResponse,
                vaultBaseURL: vaultBaseURL
            )
            return SendSummary(from: plaintext)
        }
    }

    @discardableResult
    public func updateSend(
        id: String,
        draft: SendDraftInput
    ) async throws -> SendSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let trimmedName = draft.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        // Populate `cachedSends` on cold cache so `existingEncryptedKey` is never silently rotated
        // (which would invalidate existing share URLs and render uploaded file Sends undecryptable).
        if cachedSends[id] == nil {
            _ = try await listSends()
            try requireGeneration(expectedGen, accountID: account.id)
        }
        guard let existing = cachedSends[id] else {
            throw VaultCoreError.itemNotFound
        }
        let keyringDraft = SendDraft(
            type: existing.type,
            name: trimmedName,
            notes: draft.notes,
            text: draft.text,
            textHidden: draft.textHidden,
            fileName: draft.fileName,
            password: draft.password,
            maxAccessCount: draft.maxAccessCount,
            expirationDate: draft.expirationDate,
            deletionDate: draft.deletionDate,
            hideEmail: draft.hideEmail,
            disabled: draft.disabled
        )
        let encrypted = try await keyring.encryptSend(
            accountID: account.id,
            draft: keyringDraft,
            existingEncryptedKey: existing.key
        )
        defer { encrypted.contentKey.erase() }

        let client = try await apiClient(for: account)
        let updated: SendResponse
        do {
            updated = try await client.updateSend(
                id: id,
                request: encrypted.request,
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        try requireGeneration(expectedGen, accountID: account.id)
        cachedSends[updated.id] = updated
        let plaintext = try await keyring.decryptSend(
            accountID: account.id,
            send: updated,
            vaultBaseURL: URL(string: account.serverURL)
        )
        return SendSummary(from: plaintext)
    }

    @discardableResult
    public func removeSendPassword(id: String) async throws -> SendSummary {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let client = try await apiClient(for: account)
        let updated: SendResponse
        do {
            updated = try await client.removeSendPassword(
                id: id,
                accountID: account.id,
                generation: expectedGen
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        try requireGeneration(expectedGen, accountID: account.id)
        cachedSends[updated.id] = updated
        let plaintext = try await keyring.decryptSend(
            accountID: account.id,
            send: updated,
            vaultBaseURL: URL(string: account.serverURL)
        )
        return SendSummary(from: plaintext)
    }

    public func deleteSend(id: String) async throws {
        let (account, expectedGen) = try await requireUnlockedAccount()
        let client = try await apiClient(for: account)
        do {
            try await client.deleteSend(id: id, accountID: account.id, generation: expectedGen)
        } catch {
            throw VaultCoreError.map(error)
        }
        try requireGeneration(expectedGen, accountID: account.id)
        cachedSends.removeValue(forKey: id)
    }
}
