import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Minimal lease-fenced request context for online-only `SendService` calls.
struct SendRequestContext: Sendable {
    let accountID: String
    let lease: AccountSessionLease
    let runtime: AccountRuntime
    let resolveVaultBaseURL: @Sendable () async throws -> URL?
    let resolveAPIClient: @Sendable () async throws -> BitwardenAPIClient

    func requireActiveLease() throws {
        guard runtime.matchesActiveLease(lease) else { throw VaultCoreError.locked }
    }

    func vaultBaseURL() async throws -> URL? {
        try await resolveVaultBaseURL()
    }

    func apiClient() async throws -> BitwardenAPIClient {
        try await resolveAPIClient()
    }
}

/// Online-only Bitwarden Send service (zero SQLite dependency) with a short-lived,
/// lease-fenced ciphertext cache that is purged on lock and sign-out.
///
/// Only encrypted `SendResponse` payloads are retained in memory between list and JIT
/// detail/reveal/edit requests; decrypted `PlaintextSend` values exist ephemerally on the
/// stack for the duration of a single projection or reveal call.
actor SendService {
    private struct AccountSendCache {
        var lease: AccountSessionLease
        var vaultBaseURL: URL?
        var responses: [String: SendResponse]
    }

    private struct CacheVersion: Equatable {
        let accountVersion: UInt64
        let globalClearVersion: UInt64
    }

    private let keyring: VaultKeyring
    private let computePool: NonCooperativeWorkerPool
    private let maximumSendFileBytes: Int
    private var ciphertextCache: [String: AccountSendCache] = [:]
    private var cacheMutationVersions: [String: UInt64] = [:]
    private var globalClearVersion: UInt64 = 0

    init(
        keyring: VaultKeyring,
        computePool: NonCooperativeWorkerPool,
        maximumSendFileBytes: Int
    ) {
        self.keyring = keyring
        self.computePool = computePool
        self.maximumSendFileBytes = maximumSendFileBytes
    }

    private func currentCacheVersion(for accountID: String) -> CacheVersion {
        CacheVersion(
            accountVersion: cacheMutationVersions[accountID] ?? 0,
            globalClearVersion: globalClearVersion
        )
    }

    private func bumpCacheMutationVersion(for accountID: String) {
        cacheMutationVersions[accountID] = (cacheMutationVersions[accountID] ?? 0) &+ 1
    }

    func clearCache(accountID: String) {
        bumpCacheMutationVersion(for: accountID)
        ciphertextCache.removeValue(forKey: accountID)
    }

    func clearAllCaches() {
        globalClearVersion &+= 1
        ciphertextCache.removeAll(keepingCapacity: false)
    }

    func listSendSummaries(context: SendRequestContext) async throws -> [SendSummary] {
        let vaultBaseURL = try await context.vaultBaseURL()
        let client = try await context.apiClient()

        let versionBeforeFetch = currentCacheVersion(for: context.accountID)
        let responses = try await fetchAllRemoteSends(
            accountID: context.accountID,
            lease: context.lease,
            client: client
        )
        try context.requireActiveLease()
        replaceCache(
            accountID: context.accountID,
            lease: context.lease,
            vaultBaseURL: vaultBaseURL,
            responses: responses,
            expectedVersion: versionBeforeFetch
        )

        var summaries: [SendSummary] = []
        summaries.reserveCapacity(responses.count)
        for response in responses {
            if let plaintext = try? await decryptSend(
                accountID: context.accountID,
                send: response,
                vaultBaseURL: vaultBaseURL
            ) {
                summaries.append(SendSummary(redacting: plaintext))
            }
        }
        summaries.sort { $0.revisionDate > $1.revisionDate }
        try context.requireActiveLease()
        return summaries
    }

    func sendDetail(
        context: SendRequestContext,
        sendID: String
    ) async throws -> SendDetailView {
        let (response, vaultBaseURL) = try await resolveCachedOrFetchedSend(
            context: context,
            sendID: sendID
        )
        let plaintext = try await decryptSend(
            accountID: context.accountID,
            send: response,
            vaultBaseURL: vaultBaseURL
        )
        try context.requireActiveLease()
        return SendDetailView(redacting: plaintext)
    }

    func revealSendSecret(
        context: SendRequestContext,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        let (response, vaultBaseURL) = try await resolveCachedOrFetchedSend(
            context: context,
            sendID: sendID
        )
        let plaintext = try await decryptSend(
            accountID: context.accountID,
            send: response,
            vaultBaseURL: vaultBaseURL
        )
        try context.requireActiveLease()

        switch field {
        case .shareURL:
            guard plaintext.hasConfirmedShareLink,
                  let shareURL = plaintext.shareURL?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !shareURL.isEmpty else {
                throw VaultCoreError.invalidInput("Share link is unavailable for this Send.")
            }
            return shareURL
        case .text:
            guard let text = plaintext.text, !text.isEmpty else {
                throw VaultCoreError.invalidInput("This Send has no text content.")
            }
            return text
        case .notes:
            guard let notes = plaintext.notes, !notes.isEmpty else {
                throw VaultCoreError.invalidInput("This Send has no private notes.")
            }
            return notes
        }
    }

    func sendEditDraft(
        context: SendRequestContext,
        sendID: String
    ) async throws -> SendEditDraft {
        let (response, vaultBaseURL) = try await resolveCachedOrFetchedSend(
            context: context,
            sendID: sendID
        )
        let plaintext = try await decryptSend(
            accountID: context.accountID,
            send: response,
            vaultBaseURL: vaultBaseURL
        )
        try context.requireActiveLease()
        return SendEditDraft(from: plaintext)
    }

    func createSend(
        context: SendRequestContext,
        draft: SendDraftInput,
        fileURL: URL?
    ) async throws -> SendSummary {
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        let vaultBaseURL = try await context.vaultBaseURL()
        let client = try await context.apiClient()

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
                encrypted = try await keyring.encryptSend(accountID: context.accountID, draft: sendDraft)
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { encrypted.contentKey.erase() }

            let created: SendResponse
            do {
                created = try await client.createTextSend(
                    encrypted.request,
                    accountID: context.accountID,
                    lease: context.lease
                )
            } catch let error as NetworkingError {
                throw VaultCoreError.mapNetworkingError(error)
            } catch {
                throw VaultCoreError.map(error)
            }

            try context.requireActiveLease()
            upsertCache(
                response: created,
                accountID: context.accountID,
                lease: context.lease,
                vaultBaseURL: vaultBaseURL
            )
            let plaintext = try await decryptSend(
                accountID: context.accountID,
                send: created,
                vaultBaseURL: vaultBaseURL
            )
            try context.requireActiveLease()
            return SendSummary(redacting: plaintext)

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
                encrypted = try await keyring.encryptSend(accountID: context.accountID, draft: sendDraft)
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { encrypted.contentKey.erase() }

            let encryptedTempURL = try VaultCoreHelpers.createPrivateAttachmentTempFile(prefix: "openvault-send")
            defer { try? FileManager.default.removeItem(at: encryptedTempURL) }
            let scoped = sourceURL.startAccessingSecurityScopedResource()
            defer { if scoped { sourceURL.stopAccessingSecurityScopedResource() } }

            let encryptedByteCount: Int
            let contentKey = encrypted.contentKey
            let maxBytes = maximumSendFileBytes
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
                        maximumBytes: maxBytes
                    )
                }
            } catch {
                throw VaultCoreError.map(error)
            }

            var fileRequest = encrypted.request
            fileRequest.fileLength = encryptedByteCount

            let created: SendUploadResponse
            do {
                created = try await client.createFileSend(
                    fileRequest,
                    accountID: context.accountID,
                    lease: context.lease
                )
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
                    accountID: context.accountID,
                    lease: context.lease
                )
            } catch let error as NetworkingError {
                throw VaultCoreError.mapNetworkingError(error)
            } catch {
                throw VaultCoreError.map(error)
            }

            try context.requireActiveLease()
            upsertCache(
                response: send,
                accountID: context.accountID,
                lease: context.lease,
                vaultBaseURL: vaultBaseURL
            )
            let plaintext = try await decryptSend(
                accountID: context.accountID,
                send: send,
                vaultBaseURL: vaultBaseURL
            )
            try context.requireActiveLease()
            return SendSummary(redacting: plaintext)
        }
    }

    func updateSend(
        context: SendRequestContext,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> SendSummary {
        guard !draft.name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw VaultCoreError.invalidInput("Send name is required.")
        }

        let vaultBaseURL = try await context.vaultBaseURL()
        let client = try await context.apiClient()

        let existing = try await fetchRemoteSend(
            accountID: context.accountID,
            sendID: sendID,
            lease: context.lease,
            vaultBaseURL: vaultBaseURL,
            client: client,
            context: context
        )

        let resolvedFileName: String?
        if existing.type == .file {
            let trimmedDraftName = draft.fileName?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let trimmedDraftName, !trimmedDraftName.isEmpty {
                resolvedFileName = trimmedDraftName
            } else {
                resolvedFileName = try? await keyring.decryptSend(
                    accountID: context.accountID,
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
                accountID: context.accountID,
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
                accountID: context.accountID,
                lease: context.lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try context.requireActiveLease()
        upsertCache(
            response: updated,
            accountID: context.accountID,
            lease: context.lease,
            vaultBaseURL: vaultBaseURL
        )
        let plaintext = try await decryptSend(
            accountID: context.accountID,
            send: updated,
            vaultBaseURL: vaultBaseURL
        )
        try context.requireActiveLease()
        return SendSummary(redacting: plaintext)
    }

    func removeSendPassword(
        context: SendRequestContext,
        sendID: String
    ) async throws -> SendSummary {
        let vaultBaseURL = try await context.vaultBaseURL()
        let client = try await context.apiClient()

        let updated: SendResponse
        do {
            updated = try await client.removeSendPassword(
                id: sendID,
                accountID: context.accountID,
                lease: context.lease
            )
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }

        try context.requireActiveLease()
        upsertCache(
            response: updated,
            accountID: context.accountID,
            lease: context.lease,
            vaultBaseURL: vaultBaseURL
        )
        let plaintext = try await decryptSend(
            accountID: context.accountID,
            send: updated,
            vaultBaseURL: vaultBaseURL
        )
        try context.requireActiveLease()
        return SendSummary(redacting: plaintext)
    }

    func deleteSend(
        context: SendRequestContext,
        sendID: String
    ) async throws {
        let client = try await context.apiClient()
        do {
            try await client.deleteSend(id: sendID, accountID: context.accountID, lease: context.lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }
        try context.requireActiveLease()
        bumpCacheMutationVersion(for: context.accountID)
        if var cached = ciphertextCache[context.accountID], cached.lease == context.lease {
            cached.responses.removeValue(forKey: sendID)
            ciphertextCache[context.accountID] = cached
        }
    }

    // MARK: - Private Cache & Decryption Helpers

    private func resolveCachedOrFetchedSend(
        context: SendRequestContext,
        sendID: String
    ) async throws -> (SendResponse, URL?) {
        if let cached = ciphertextCache[context.accountID],
           cached.lease == context.lease,
           let response = cached.responses[sendID] {
            try context.requireActiveLease()
            return (response, cached.vaultBaseURL)
        }

        let vaultBaseURL = try await context.vaultBaseURL()
        let client = try await context.apiClient()
        let response = try await fetchRemoteSend(
            accountID: context.accountID,
            sendID: sendID,
            lease: context.lease,
            vaultBaseURL: vaultBaseURL,
            client: client,
            context: context
        )
        return (response, vaultBaseURL)
    }

    private func replaceCache(
        accountID: String,
        lease: AccountSessionLease,
        vaultBaseURL: URL?,
        responses: [SendResponse],
        expectedVersion: CacheVersion
    ) {
        guard currentCacheVersion(for: accountID) == expectedVersion else {
            return
        }
        let map = Dictionary(responses.map { ($0.id, $0) }, uniquingKeysWith: { _, latest in latest })
        ciphertextCache[accountID] = AccountSendCache(
            lease: lease,
            vaultBaseURL: vaultBaseURL,
            responses: map
        )
    }

    private func upsertCache(
        response: SendResponse,
        accountID: String,
        lease: AccountSessionLease,
        vaultBaseURL: URL?
    ) {
        bumpCacheMutationVersion(for: accountID)
        if var existing = ciphertextCache[accountID], existing.lease == lease {
            existing.vaultBaseURL = vaultBaseURL
            existing.responses[response.id] = response
            ciphertextCache[accountID] = existing
        } else {
            ciphertextCache[accountID] = AccountSendCache(
                lease: lease,
                vaultBaseURL: vaultBaseURL,
                responses: [response.id: response]
            )
        }
    }

    private func decryptSend(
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

    private func fetchAllRemoteSends(
        accountID: String,
        lease: AccountSessionLease,
        client: BitwardenAPIClient
    ) async throws -> [SendResponse] {
        do {
            return try await client.sends(accountID: accountID, lease: lease)
        } catch let error as NetworkingError {
            throw VaultCoreError.mapNetworkingError(error)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    private func fetchRemoteSend(
        accountID: String,
        sendID: String,
        lease: AccountSessionLease,
        vaultBaseURL: URL?,
        client: BitwardenAPIClient,
        context: SendRequestContext
    ) async throws -> SendResponse {
        let versionBeforeFetch = currentCacheVersion(for: accountID)
        let remote = try await fetchAllRemoteSends(
            accountID: accountID,
            lease: lease,
            client: client
        )
        try context.requireActiveLease()
        replaceCache(
            accountID: accountID,
            lease: lease,
            vaultBaseURL: vaultBaseURL,
            responses: remote,
            expectedVersion: versionBeforeFetch
        )
        guard let found = remote.first(where: { $0.id == sendID }) else {
            throw VaultCoreError.invalidInput("Send \(sendID) was not found.")
        }
        return found
    }
}
