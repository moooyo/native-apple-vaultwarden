import Foundation
import VaultPrimitives

extension BitwardenAPIClient {
    // MARK: - Sync & Revision

    /// Fetches the account's latest revision timestamp (`GET /api/accounts/revision-date`).
    public func revisionDate(
        accountID: String,
        generation: UInt64
    ) async throws -> RevisionDateResponse {
        let url = try environment.apiURL(pathComponents: ["accounts", "revision-date"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            generation: generation,
            allowRetryOn429: true
        )
    }

    /// Performs a full vault sync (`GET /api/sync`).
    public func sync(
        accountID: String,
        generation: UInt64,
        excludeDomains: Bool = true
    ) async throws -> SyncResponse {
        let url = try environment.apiURL(
            pathComponents: ["sync"],
            queryItems: [URLQueryItem(name: "excludeDomains", value: excludeDomains ? "true" : "false")]
        )
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            generation: generation,
            allowRetryOn429: true
        )
    }

    // MARK: - Ciphers

    /// Fetches a single cipher by ID (`GET /api/ciphers/{id}`).
    public func fetchCipher(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            generation: generation,
            allowRetryOn429: true
        )
    }

    /// Creates a personal cipher (`POST /api/ciphers`).
    public func createCipher(
        _ requestBody: CipherRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            generation: generation,
            isCipherCreate: true,
            allowRetryOn401: false
        )
    }

    /// Updates an existing cipher (`PUT /api/ciphers/{id}`).
    public func updateCipher(
        id: String,
        request requestBody: CipherRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            generation: generation
        )
    }

    /// Permanently deletes a cipher (`DELETE /api/ciphers/{id}`).
    public func deleteCipher(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            generation: generation
        )
    }

    /// Moves a cipher to trash (`PUT /api/ciphers/{id}/delete`).
    public func softDeleteCipher(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "delete"])
        try await performAuthenticatedVoid(
            url: url,
            method: "PUT",
            accountID: accountID,
            generation: generation
        )
    }

    /// Restores a trashed cipher (`PUT /api/ciphers/{id}/restore`).
    public func restoreCipher(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "restore"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            generation: generation
        )
    }

    /// Archives a cipher (`PUT /api/ciphers/{id}/archive`).
    public func archiveCipher(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "archive"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            generation: generation
        )
    }

    /// Unarchives a cipher (`PUT /api/ciphers/{id}/unarchive`).
    public func unarchiveCipher(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "unarchive"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            generation: generation
        )
    }

    // MARK: - Folders

    /// Lists all folders (`GET /api/folders`).
    public func folders(
        accountID: String,
        generation: UInt64
    ) async throws -> [FolderResponse] {
        let url = try environment.apiURL(pathComponents: ["folders"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            generation: generation,
            allowRetryOn429: true
        )
    }

    /// Creates a folder (`POST /api/folders`).
    public func createFolder(
        _ requestBody: FolderRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> FolderResponse {
        let url = try environment.apiURL(pathComponents: ["folders"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            generation: generation,
            allowRetryOn401: false
        )
    }

    /// Updates a folder (`PUT /api/folders/{id}`).
    public func updateFolder(
        id: String,
        request requestBody: FolderRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> FolderResponse {
        let url = try environment.apiURL(pathComponents: ["folders", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            generation: generation
        )
    }

    /// Deletes a folder (`DELETE /api/folders/{id}`).
    public func deleteFolder(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["folders", id])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            generation: generation
        )
    }

    // MARK: - Sends

    /// Lists all Sends (`GET /api/sends`).
    public func sends(
        accountID: String,
        generation: UInt64
    ) async throws -> [SendResponse] {
        let url = try environment.apiURL(pathComponents: ["sends"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            generation: generation,
            allowRetryOn429: true
        )
    }

    /// Creates a text Send (`POST /api/sends`).
    public func createTextSend(
        _ requestBody: SendRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> SendResponse {
        let url = try environment.apiURL(pathComponents: ["sends"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            generation: generation,
            allowRetryOn401: false
        )
    }

    /// Creates file Send metadata (`POST /api/sends/file/v2`).
    public func createFileSend(
        _ requestBody: SendRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> SendUploadResponse {
        let url = try environment.apiURL(pathComponents: ["sends", "file", "v2"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            generation: generation,
            allowRetryOn401: false
        )
    }

    /// Uploads an encrypted Send file (`POST /api/sends/{id}/file/{fileID}` or Azure Blob PUT).
    public func uploadSendFile(
        sendID: String,
        fileID: String,
        fileURL: URL,
        encryptedFileName: String? = nil,
        uploadURL: URL? = nil,
        uploadType: FileUploadType = .direct,
        accountID: String,
        generation: UInt64
    ) async throws {
        switch uploadType {
        case .direct:
            let url = try environment.apiURL(pathComponents: ["sends", sendID, "file", fileID])
            try await performAuthenticatedMultipartUpload(
                url: url,
                fileURL: fileURL,
                fileName: encryptedFileName ?? "data",
                accountID: accountID,
                generation: generation,
                allowRetryOn401: false
            )
        case .azure:
            guard let uploadURL else {
                throw NetworkingError.invalidServerURL
            }
            let (validated, isSameOrigin) = try environment.validateDownloadURL(uploadURL)
            var request = makeRequest(
                url: validated,
                method: "PUT",
                contentType: "application/octet-stream"
            )
            request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
            let (data, response) = try await transport.uploadFile(
                request,
                fileURL: fileURL,
                applyCustomHeaders: isSameOrigin
            )
            try validateHTTPStatus(response, data: data)
        }
    }

    /// Updates a Send (`PUT /api/sends/{id}`).
    public func updateSend(
        id: String,
        request requestBody: SendRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> SendResponse {
        let url = try environment.apiURL(pathComponents: ["sends", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            generation: generation
        )
    }

    /// Removes the password from a Send (`PUT /api/sends/{id}/remove-password`).
    public func removeSendPassword(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws -> SendResponse {
        let url = try environment.apiURL(pathComponents: ["sends", id, "remove-password"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            generation: generation
        )
    }

    /// Deletes a Send (`DELETE /api/sends/{id}`).
    public func deleteSend(
        id: String,
        accountID: String,
        generation: UInt64
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["sends", id])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            generation: generation
        )
    }

    // MARK: - Attachments

    /// Initiates attachment upload (`POST /api/ciphers/{id}/attachment/v2`).
    public func createAttachment(
        cipherID: String,
        request requestBody: AttachmentUploadRequest,
        accountID: String,
        generation: UInt64
    ) async throws -> AttachmentUploadResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", "v2"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            generation: generation,
            allowRetryOn401: false
        )
    }

    /// Uploads an encrypted cipher attachment.
    public func uploadAttachment(
        cipherID: String,
        attachmentID: String,
        fileURL: URL,
        uploadURL: URL? = nil,
        uploadType: FileUploadType = .direct,
        accountID: String,
        generation: UInt64
    ) async throws {
        switch uploadType {
        case .direct:
            let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
            try await performAuthenticatedMultipartUpload(
                url: url,
                fileURL: fileURL,
                accountID: accountID,
                generation: generation,
                allowRetryOn401: false
            )
        case .azure:
            guard let uploadURL else {
                throw NetworkingError.invalidServerURL
            }
            let (validated, isSameOrigin) = try environment.validateDownloadURL(uploadURL)
            var request = makeRequest(
                url: validated,
                method: "PUT",
                contentType: "application/octet-stream"
            )
            request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
            let (data, response) = try await transport.uploadFile(
                request,
                fileURL: fileURL,
                applyCustomHeaders: isSameOrigin
            )
            try validateHTTPStatus(response, data: data)
        }
    }

    /// Fetches download metadata for an attachment (`GET /api/ciphers/{cipherID}/attachment/{attachmentID}`).
    public func attachmentDownloadInfo(
        cipherID: String,
        attachmentID: String,
        accountID: String,
        generation: UInt64
    ) async throws -> AttachmentDownloadInfo {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            generation: generation,
            allowRetryOn429: true
        )
    }

    /// Streams encrypted attachment bytes from a server-issued download URL to `destinationURL`.
    public func downloadAttachment(
        from rawURL: URL,
        to destinationURL: URL,
        maximumBytes: Int
    ) async throws {
        let (validatedURL, isSameOrigin) = try environment.validateDownloadURL(rawURL)
        let request = makeRequest(url: validatedURL, method: "GET")
        let response = try await transport.downloadToFile(
            request,
            destinationURL: destinationURL,
            applyCustomHeaders: isSameOrigin,
            maximumResponseBytes: maximumBytes
        )
        try validateHTTPStatus(response, data: Data())
    }

    /// Deletes an attachment (`DELETE /api/ciphers/{cipherID}/attachment/{attachmentID}`).
    public func deleteAttachment(
        cipherID: String,
        attachmentID: String,
        accountID: String,
        generation: UInt64
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            generation: generation
        )
    }
}
