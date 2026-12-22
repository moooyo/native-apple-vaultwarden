import Foundation
import VaultBase

/// Short-lived OAuth bearer access token held strictly in memory.
public struct AccessGrant: Sendable, Equatable {
    public let token: String
    public let expiresAt: Date

    public init(token: String, expiresAt: Date) {
        self.token = token
        self.expiresAt = expiresAt
    }

    public init(token: String, expiresIn: TimeInterval, now: Date = Date()) {
        self.token = token
        self.expiresAt = now.addingTimeInterval(max(0, expiresIn))
    }

    public func isValid(at now: Date = Date(), leeway: TimeInterval = 60) -> Bool {
        !token.isEmpty && expiresAt.timeIntervalSince(now) > leeway
    }
}

public typealias TokenRefreshHandler = @Sendable () async throws -> AccessGrant

/// Consolidated single-account Vaultwarden REST API client with built-in single-flight token refresh.
public final class BitwardenAPIClient: Sendable {
    public static let clientName = "OpenVault"
    public static let clientVersion = "2026.12.0"
    static let unauthenticatedMaximumResponseBytes = 2 * 1024 * 1024

    private actor TokenCache {
        private struct Waiter {
            let id: UUID
            let generation: UInt64
            let continuation: CheckedContinuation<String, Error>
        }

        private var grant: AccessGrant?
        private var inFlightRefresh: Task<Void, Never>?
        private var inFlightGeneration: UInt64?
        private var waiters: [Waiter] = []
        private var generation: UInt64 = 0

        init(grant: AccessGrant? = nil) {
            self.grant = grant
        }

        func install(_ grant: AccessGrant) {
            generation &+= 1
            inFlightRefresh?.cancel()
            inFlightRefresh = nil
            inFlightGeneration = nil
            failAllWaiters(with: NetworkingError.cancelled)
            self.grant = grant
        }

        func clear() {
            generation &+= 1
            grant = nil
            inFlightRefresh?.cancel()
            inFlightRefresh = nil
            inFlightGeneration = nil
            failAllWaiters(with: NetworkingError.cancelled)
        }

        private func failAllWaiters(with error: Error) {
            let pending = waiters
            waiters.removeAll()
            for waiter in pending {
                waiter.continuation.resume(throwing: error)
            }
        }

        private func cancelWaiter(id: UUID) {
            if let idx = waiters.firstIndex(where: { $0.id == id }) {
                let waiter = waiters.remove(at: idx)
                waiter.continuation.resume(throwing: NetworkingError.cancelled)
            }
        }

        private func completeRefresh(result: Result<AccessGrant, Error>, startGeneration: UInt64) {
            guard generation == startGeneration else {
                // Generation changed due to `clear()` or `install(_:)` — never return a stale token.
                let stale = waiters.filter { $0.generation == startGeneration }
                waiters.removeAll { $0.generation == startGeneration }
                for waiter in stale {
                    waiter.continuation.resume(throwing: NetworkingError.cancelled)
                }
                return
            }

            inFlightRefresh = nil
            inFlightGeneration = nil
            let batch = waiters.filter { $0.generation == startGeneration }
            waiters.removeAll { $0.generation == startGeneration }

            switch result {
            case .success(let fresh):
                grant = fresh
                for waiter in batch {
                    waiter.continuation.resume(returning: fresh.token)
                }
            case .failure(let error):
                for waiter in batch {
                    waiter.continuation.resume(throwing: error)
                }
            }
        }

        func validToken(
            failedToken: String? = nil,
            refreshHandler: TokenRefreshHandler?
        ) async throws -> String {
            if let grant, grant.isValid(), failedToken == nil || grant.token != failedToken {
                return grant.token
            }
            guard let refreshHandler else {
                throw NetworkingError.accessTokenUnavailable
            }
            if Task.isCancelled {
                throw NetworkingError.cancelled
            }

            let targetGeneration: UInt64
            if let existingGen = inFlightGeneration, inFlightRefresh != nil, existingGen == generation {
                targetGeneration = existingGen
            } else {
                let startGeneration = generation
                targetGeneration = startGeneration
                inFlightGeneration = startGeneration
                inFlightRefresh = Task { [weak self] in
                    let result: Result<AccessGrant, Error>
                    do {
                        result = .success(try await refreshHandler())
                    } catch {
                        result = .failure(error)
                    }
                    await self?.completeRefresh(result: result, startGeneration: startGeneration)
                }
            }

            let waiterID = UUID()
            return try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    if Task.isCancelled || generation != targetGeneration {
                        continuation.resume(throwing: NetworkingError.cancelled)
                    } else if inFlightRefresh == nil {
                        if let grant, grant.isValid(), failedToken == nil || grant.token != failedToken {
                            continuation.resume(returning: grant.token)
                        } else {
                            continuation.resume(throwing: NetworkingError.cancelled)
                        }
                    } else {
                        waiters.append(Waiter(id: waiterID, generation: targetGeneration, continuation: continuation))
                    }
                }
            } onCancel: {
                Task { await self.cancelWaiter(id: waiterID) }
            }
        }
    }

    public let environment: ServerEnvironment
    public let transport: HTTPTransport
    private let tokenCache: TokenCache
    private let refreshHandler: TokenRefreshHandler?
    private let accountID: String?

    public init(
        environment: ServerEnvironment,
        transport: HTTPTransport? = nil,
        accountID: String? = nil,
        initialGrant: AccessGrant? = nil,
        refreshHandler: TokenRefreshHandler? = nil
    ) {
        self.environment = environment
        self.transport = transport ?? HTTPTransport(environment: environment)
        self.tokenCache = TokenCache(grant: initialGrant)
        self.accountID = accountID
        self.refreshHandler = refreshHandler
    }

    public func installGrant(_ grant: AccessGrant) async {
        await tokenCache.install(grant)
    }

    public func invalidateAndCancel() {
        let cache = tokenCache
        Task { await cache.clear() }
        transport.invalidateAndCancel()
    }

    /// Creates a `BitwardenAPIClient` wired to `database` + `keychain` for `VaultEngine`.
    public static func makeAuthenticated(
        account: StoredAccount,
        database: VaultDatabase,
        keychain: KeychainStore,
        device: DeviceMetadata,
        allowLoopbackHTTPPort: Int? = nil,
        urlSessionConfiguration: URLSessionConfiguration? = nil,
        initialGrant: AccessGrant? = nil,
        onReauthRequired: (@Sendable () async -> Void)? = nil
    ) async throws -> BitwardenAPIClient {
        guard let baseURL = URL(string: account.serverURL) else {
            throw VaultCoreError.invalidInput("Stored server URL is invalid.")
        }
        // Propagate Keychain read failures so a transiently locked keychain never poisons
        // the cached API client with empty Homelab / Cloudflare headers.
        let customHeaders = try await keychain.customHeaders()
        let environment = try ServerEnvironment(
            baseURL: baseURL,
            allowLoopbackHTTPPort: allowLoopbackHTTPPort,
            customHeaders: customHeaders
        )
        let transport = HTTPTransport(environment: environment, baseConfiguration: urlSessionConfiguration)

        return BitwardenAPIClient(
            environment: environment,
            transport: transport,
            accountID: account.id,
            initialGrant: initialGrant,
            refreshHandler: {
                guard let storedRefresh = try await keychain.refreshToken(), !storedRefresh.isEmpty else {
                    _ = try? await database.mutateAccount { $0.sessionStatus = .reauthenticationRequired }
                    await onReauthRequired?()
                    throw NetworkingError.makeUnauthorized(message: "Refresh token is unavailable.")
                }
                let response: TokenResponse
                do {
                    response = try await Self.refreshToken(
                        storedRefresh,
                        device: device,
                        environment: environment,
                        transport: transport
                    )
                } catch NetworkingError.unauthorized {
                    _ = try? await database.mutateAccount { $0.sessionStatus = .reauthenticationRequired }
                    await onReauthRequired?()
                    throw NetworkingError.makeUnauthorized(message: "Session expired.")
                }
                if let newRefresh = response.refreshToken, !newRefresh.isEmpty, newRefresh != storedRefresh {
                    try await keychain.setRefreshToken(newRefresh)
                }
                return AccessGrant(token: response.accessToken, expiresIn: TimeInterval(response.expiresIn))
            }
        )
    }

    // MARK: - Unauthenticated Auth Endpoints

    public func prelogin(email: String) async throws -> PreloginResponse {
        let url = try environment.identityURL(pathComponents: ["accounts", "prelogin"])
        let data = try await performUnauthenticatedPOST(
            url: url,
            contentType: "application/json",
            body: try Self.encodeJSON(PreloginRequest(email: email))
        )
        return try Self.decodeJSON(PreloginResponse.self, from: data)
    }

    public func passwordToken(
        email: String,
        masterPasswordHash: String,
        device: DeviceMetadata,
        twoFactor: TwoFactorLoginRequest? = nil
    ) async throws -> TokenResponse {
        let url = try environment.identityURL(pathComponents: ["connect", "token"])
        var fields: [(String, String)] = [
            ("grant_type", "password"),
            ("username", email),
            ("password", masterPasswordHash),
            ("scope", "api offline_access"),
            ("client_id", Self.clientID(for: device)),
            ("deviceType", String(device.type)),
            ("deviceIdentifier", device.identifier),
            ("deviceName", device.name),
        ]
        if let twoFactor {
            fields.append(("twoFactorProvider", String(twoFactor.provider.rawValue)))
            fields.append(("twoFactorToken", twoFactor.token))
            fields.append(("twoFactorRemember", twoFactor.remember ? "1" : "0"))
        }

        let data = try await performUnauthenticatedPOST(
            url: url,
            contentType: "application/x-www-form-urlencoded; charset=utf-8",
            body: Self.formURLEncoded(fields),
            additionalHeaders: ["Auth-Email": Base64URL.encode(Data(email.lowercased().utf8))],
            parseTwoFactorChallenge: true
        )
        return try Self.decodeJSON(TokenResponse.self, from: data)
    }

    public func refreshToken(_ refreshToken: String, device: DeviceMetadata) async throws -> TokenResponse {
        try await Self.refreshToken(refreshToken, device: device, environment: environment, transport: transport)
    }

    static func refreshToken(
        _ refreshToken: String,
        device: DeviceMetadata,
        environment: ServerEnvironment,
        transport: HTTPTransport
    ) async throws -> TokenResponse {
        let url = try environment.identityURL(pathComponents: ["connect", "token"])
        let body = Self.formURLEncoded([
            ("grant_type", "refresh_token"),
            ("client_id", Self.clientID(for: device)),
            ("refresh_token", refreshToken),
        ])
        let request = makeRequest(
            url: url,
            method: "POST",
            contentType: "application/x-www-form-urlencoded; charset=utf-8",
            body: body
        )
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try checkHTTPStatus(
            response,
            data: data,
            serverURL: environment.baseURL.absoluteString,
            treatInvalidGrantAsUnauthorized: true
        )
        return try decodeJSON(TokenResponse.self, from: data)
    }

    public func sendTwoFactorEmailLogin(email: String, masterPasswordHash: String) async throws {
        let url = try environment.apiURL(pathComponents: ["two-factor", "send-email-login"])
        _ = try await performUnauthenticatedPOST(
            url: url,
            contentType: "application/json",
            body: try Self.encodeJSON(TwoFactorEmailLoginRequest(email: email, masterPasswordHash: masterPasswordHash))
        )
    }

    public func passwordHint(email: String) async throws {
        struct PasswordHintRequest: Encodable { let email: String }
        let url = try environment.apiURL(pathComponents: ["accounts", "password-hint"])
        _ = try await performUnauthenticatedPOST(
            url: url,
            contentType: "application/json",
            body: try Self.encodeJSON(PasswordHintRequest(email: email))
        )
    }

    // MARK: - Authenticated Endpoints

    public func profile() async throws -> ProfileResponse {
        try await performAuthenticatedJSON(url: try environment.apiURL(pathComponents: ["accounts", "profile"]), method: "GET")
    }

    public func revisionDate() async throws -> RevisionDateResponse {
        try await performAuthenticatedJSON(url: try environment.apiURL(pathComponents: ["accounts", "revision-date"]), method: "GET")
    }

    public func sync(excludeDomains: Bool = true) async throws -> SyncResponse {
        let url = try environment.apiURL(
            pathComponents: ["sync"],
            queryItems: [URLQueryItem(name: "excludeDomains", value: excludeDomains ? "true" : "false")]
        )
        return try await performAuthenticatedJSON(url: url, method: "GET")
    }

    public func fetchCipher(id: String) async throws -> CipherResponse {
        try await performAuthenticatedJSON(url: try environment.apiURL(pathComponents: ["ciphers", id]), method: "GET")
    }

    public func createCipher(_ requestBody: CipherRequest) async throws -> CipherResponse {
        var payload = requestBody
        if payload.encryptedFor == nil { payload.encryptedFor = accountID }
        return try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["ciphers"]),
            method: "POST",
            body: try Self.encodeJSON(payload)
        )
    }

    public func updateCipher(id: String, request requestBody: CipherRequest) async throws -> CipherResponse {
        var payload = requestBody
        if payload.encryptedFor == nil { payload.encryptedFor = accountID }
        return try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["ciphers", id]),
            method: "PUT",
            body: try Self.encodeJSON(payload)
        )
    }

    public func deleteCipher(id: String) async throws {
        try await performAuthenticatedVoid(url: try environment.apiURL(pathComponents: ["ciphers", id]), method: "DELETE")
    }

    public func softDeleteCipher(id: String) async throws {
        try await performAuthenticatedVoid(url: try environment.apiURL(pathComponents: ["ciphers", id, "delete"]), method: "PUT")
    }

    public func restoreCipher(id: String) async throws -> CipherResponse {
        try await performAuthenticatedJSON(url: try environment.apiURL(pathComponents: ["ciphers", id, "restore"]), method: "PUT")
    }

    public func archiveCipher(id: String) async throws -> CipherResponse {
        try await performAuthenticatedJSON(url: try environment.apiURL(pathComponents: ["ciphers", id, "archive"]), method: "PUT")
    }

    public func unarchiveCipher(id: String) async throws -> CipherResponse {
        try await performAuthenticatedJSON(url: try environment.apiURL(pathComponents: ["ciphers", id, "unarchive"]), method: "PUT")
    }

    public func createFolder(_ requestBody: FolderRequest) async throws -> FolderResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["folders"]),
            method: "POST",
            body: try Self.encodeJSON(requestBody)
        )
    }

    public func updateFolder(id: String, request requestBody: FolderRequest) async throws -> FolderResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["folders", id]),
            method: "PUT",
            body: try Self.encodeJSON(requestBody)
        )
    }

    public func deleteFolder(id: String) async throws {
        try await performAuthenticatedVoid(url: try environment.apiURL(pathComponents: ["folders", id]), method: "DELETE")
    }

    // MARK: - Attachments (Direct Vaultwarden Upload)

    public func createAttachment(cipherID: String, request requestBody: AttachmentUploadRequest) async throws -> AttachmentUploadResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", "v2"]),
            method: "POST",
            body: try Self.encodeJSON(requestBody)
        )
    }

    public func uploadAttachment(
        cipherID: String,
        attachmentID: String,
        fileURL: URL,
        preformattedMultipartBoundary: String? = nil
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        try await uploadMultipartFile(to: url, fileURL: fileURL, preformattedMultipartBoundary: preformattedMultipartBoundary)
    }

    public func attachmentDownloadInfo(cipherID: String, attachmentID: String) async throws -> AttachmentModel {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID]),
            method: "GET"
        )
    }

    public func downloadAttachment(from rawURL: URL, to destinationURL: URL, maximumBytes: Int) async throws {
        let (validatedURL, isSameOrigin) = try environment.validateDownloadURL(rawURL)
        var request = URLRequest(url: validatedURL)
        request.httpMethod = "GET"
        let (response, errorBody) = try await transport.downloadToFileWithErrorBody(
            request,
            destinationURL: destinationURL,
            applyCustomHeaders: isSameOrigin,
            maximumResponseBytes: maximumBytes
        )
        try Self.checkHTTPStatus(response, data: errorBody, serverURL: environment.baseURL.absoluteString)
    }

    public func deleteAttachment(cipherID: String, attachmentID: String) async throws {
        try await performAuthenticatedVoid(
            url: try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID]),
            method: "DELETE"
        )
    }

    // MARK: - Sends

    public func createSend(_ requestBody: SendRequest) async throws -> SendResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["sends"]),
            method: "POST",
            body: try Self.encodeJSON(requestBody)
        )
    }

    public func createFileSend(_ requestBody: SendRequest) async throws -> SendFileUploadResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["sends", "file", "v2"]),
            method: "POST",
            body: try Self.encodeJSON(requestBody)
        )
    }

    public func uploadSendFile(
        sendID: String,
        fileID: String,
        fileURL: URL,
        preformattedMultipartBoundary: String? = nil
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["sends", sendID, "file", fileID])
        try await uploadMultipartFile(to: url, fileURL: fileURL, preformattedMultipartBoundary: preformattedMultipartBoundary)
    }

    private func uploadMultipartFile(
        to url: URL,
        fileURL: URL,
        preformattedMultipartBoundary: String?
    ) async throws {
        let boundary: String
        let uploadURL: URL
        let ownedStagedURL: URL?
        if let preformattedMultipartBoundary {
            guard Self.isValidMultipartBoundary(preformattedMultipartBoundary) else {
                throw NetworkingError.makeEncodingFailed("Invalid multipart boundary.")
            }
            boundary = preformattedMultipartBoundary
            uploadURL = fileURL
            ownedStagedURL = nil
        } else {
            boundary = Self.makeMultipartBoundary()
            let staged = try await Self.writeMultipartTempFile(from: fileURL, boundary: boundary)
            uploadURL = staged
            ownedStagedURL = staged
        }
        defer {
            if let ownedStagedURL {
                try? FileManager.default.removeItem(at: ownedStagedURL)
            }
        }

        try await executeAuthenticated { [self] bearer in
            var request = Self.makeRequest(
                url: url,
                method: "POST",
                contentType: "multipart/form-data; boundary=\(boundary)"
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await self.transport.uploadFile(request, fileURL: uploadURL)
            try Self.checkHTTPStatus(response, data: data, serverURL: self.environment.baseURL.absoluteString)
        }
    }

    public func updateSend(id: String, request requestBody: SendRequest) async throws -> SendResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["sends", id]),
            method: "PUT",
            body: try Self.encodeJSON(requestBody)
        )
    }

    public func removeSendPassword(id: String) async throws -> SendResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["sends", id, "remove-password"]),
            method: "PUT"
        )
    }

    public func deleteSend(id: String) async throws {
        try await performAuthenticatedVoid(
            url: try environment.apiURL(pathComponents: ["sends", id]),
            method: "DELETE"
        )
    }

    // MARK: - Batch Import

    public func importCiphers(_ requestBody: ImportCiphersRequest) async throws {
        try await performAuthenticatedVoid(
            url: try environment.apiURL(pathComponents: ["ciphers", "import"]),
            method: "POST",
            body: try Self.encodeJSON(requestBody)
        )
    }

    // MARK: - Internal Helpers

    private func performUnauthenticatedPOST(
        url: URL,
        contentType: String,
        body: Data,
        additionalHeaders: [String: String] = [:],
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) async throws -> Data {
        var request = Self.makeRequest(url: url, method: "POST", contentType: contentType, body: body)
        for (name, value) in additionalHeaders {
            request.setValue(value, forHTTPHeaderField: name)
        }
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try Self.checkHTTPStatus(
            response,
            data: data,
            serverURL: environment.baseURL.absoluteString,
            parseTwoFactorChallenge: parseTwoFactorChallenge,
            treatInvalidGrantAsUnauthorized: treatInvalidGrantAsUnauthorized
        )
        return data
    }

    private func executeAuthenticated<T: Sendable>(
        _ operation: @Sendable (String) async throws -> T
    ) async throws -> T {
        let token = try await tokenCache.validToken(failedToken: nil, refreshHandler: refreshHandler)
        do {
            return try await operation(token)
        } catch NetworkingError.unauthorized(let message) {
            guard refreshHandler != nil else { throw NetworkingError.unauthorized(message: message) }
            let refreshed = try await tokenCache.validToken(failedToken: token, refreshHandler: refreshHandler)
            return try await operation(refreshed)
        }
    }

    private func performAuthenticatedData(
        url: URL,
        method: String,
        body: Data? = nil
    ) async throws -> Data {
        try await executeAuthenticated { [self] bearer in
            var request = Self.makeRequest(
                url: url,
                method: method,
                contentType: body != nil ? "application/json" : nil,
                body: body
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (respData, response) = try await self.transport.perform(request)
            try Self.checkHTTPStatus(response, data: respData, serverURL: self.environment.baseURL.absoluteString)
            return respData
        }
    }

    private func performAuthenticatedJSON<T: Decodable & Sendable>(
        url: URL,
        method: String,
        body: Data? = nil
    ) async throws -> T {
        let data = try await performAuthenticatedData(url: url, method: method, body: body)
        return try Self.decodeJSON(T.self, from: data)
    }

    private func performAuthenticatedVoid(url: URL, method: String, body: Data? = nil) async throws {
        _ = try await performAuthenticatedData(url: url, method: method, body: body)
    }

    private static func makeRequest(
        url: URL,
        method: String,
        contentType: String? = nil,
        body: Data? = nil
    ) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.setValue(Self.clientName, forHTTPHeaderField: "Bitwarden-Client-Name")
        request.setValue(Self.clientVersion, forHTTPHeaderField: "Bitwarden-Client-Version")
        if let contentType { request.setValue(contentType, forHTTPHeaderField: "Content-Type") }
        request.httpBody = body
        return request
    }

    private static func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
        do { return try BitwardenJSON.encoder().encode(value) }
        catch { throw NetworkingError.makeEncodingFailed(String(describing: error)) }
    }

    private static func decodeJSON<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do { return try BitwardenJSON.decoder().decode(T.self, from: data) }
        catch { throw NetworkingError.makeDecodingFailed(String(describing: error)) }
    }

    static func checkHTTPStatus(
        _ response: HTTPURLResponse,
        data: Data,
        serverURL: String = "",
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        let status = response.statusCode
        if (200...299).contains(status) { return }

        // Parse error payload once into a case-folded dictionary instead of up to 3 separate JSON passes.
        let folded = parseFoldedJSON(from: data)

        if parseTwoFactorChallenge, status == 400, let folded,
           let twoFactorError = parseTwoFactorError(from: folded, serverURL: serverURL) {
            throw twoFactorError
        }
        let extractedMessage = folded.flatMap(extractErrorMessage(from:))
        if status == 401 {
            throw NetworkingError.makeUnauthorized(message: extractedMessage)
        }
        if treatInvalidGrantAsUnauthorized, status == 400, let folded, isInvalidGrantError(from: folded) {
            throw NetworkingError.makeUnauthorized(message: extractedMessage)
        }
        throw NetworkingError.makeHTTPStatus(status, message: extractedMessage)
    }

    private static func parseFoldedJSON(from data: Data) -> [String: Any]? {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        return Dictionary(json.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
    }

    private static func parseTwoFactorError(from folded: [String: Any], serverURL: String) -> NetworkingError? {
        guard let rawProviders = folded["twofactorproviders"] as? [Any], !rawProviders.isEmpty else {
            return nil
        }

        let providers: [TwoFactorProvider] = rawProviders.compactMap { entry in
            if let intVal = entry as? Int { return TwoFactorProvider(rawValue: intVal) }
            if let strVal = entry as? String, let intVal = Int(strVal) { return TwoFactorProvider(rawValue: intVal) }
            return nil
        }
        guard !providers.isEmpty else { return nil }

        var webAuthn: WebAuthnTwoFactorChallenge?
        if let providers2 = folded["twofactorproviders2"] as? [String: Any],
           let rawValue = providers2[String(TwoFactorProvider.webAuthn.rawValue)],
           JSONSerialization.isValidJSONObject(rawValue),
           let rawData = try? JSONSerialization.data(withJSONObject: rawValue) {
            webAuthn = WebAuthnTwoFactorChallenge.parse(jsonData: rawData, fallbackServerURL: serverURL)
        }
        return .twoFactorRequired(providers: providers, webAuthn: webAuthn)
    }

    private static func isInvalidGrantError(from folded: [String: Any]) -> Bool {
        (folded["error"] as? String)?.lowercased() == "invalid_grant"
    }

    private static func extractErrorMessage(from folded: [String: Any]) -> String? {
        if let errorModel = folded["errormodel"] as? [String: Any],
           let msg = errorModel.first(where: { $0.key.lowercased() == "message" })?.value as? String, !msg.isEmpty {
            return msg
        }
        for key in ["message", "error_description", "exceptionmessage", "error"] {
            if let msg = folded[key] as? String, !msg.isEmpty { return msg }
        }
        return nil
    }

    static func clientID(for device: DeviceMetadata) -> String {
        device.type == DeviceMetadata.DeviceType.iOS ? "mobile" : "desktop"
    }

    private static let formURLEncodeAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    static func formURLEncoded(_ fields: [(String, String)]) -> Data {
        fields.map { key, value in
            let k = key.addingPercentEncoding(withAllowedCharacters: formURLEncodeAllowed) ?? key
            let v = value.addingPercentEncoding(withAllowedCharacters: formURLEncodeAllowed) ?? value
            return "\(k)=\(v)"
        }.joined(separator: "&").data(using: .utf8) ?? Data()
    }

    public static func makeMultipartBoundary() -> String {
        "OpenVault-\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
    }

    static func isValidMultipartBoundary(_ boundary: String) -> Bool {
        guard !boundary.isEmpty, boundary.utf8.count <= 70 else { return false }
        return boundary.unicodeScalars.allSatisfy { s in
            let v = s.value
            return (v >= 0x30 && v <= 0x39)
                || (v >= 0x41 && v <= 0x5A)
                || (v >= 0x61 && v <= 0x7A)
                || v == 0x2D || v == 0x5F || v == 0x2E // - _ .
        }
    }

    private static func sanitizeMultipartBoundary(_ boundary: String) -> String {
        let filtered = String(boundary.unicodeScalars.filter { s in
            let v = s.value
            return (v >= 0x30 && v <= 0x39)
                || (v >= 0x41 && v <= 0x5A)
                || (v >= 0x61 && v <= 0x7A)
                || v == 0x2D || v == 0x5F || v == 0x2E
        }.prefix(70))
        return filtered.isEmpty ? makeMultipartBoundary() : filtered
    }

    private static func sanitizeMultipartFileName(_ raw: String) -> String {
        let cleaned = String(raw.unicodeScalars.filter { s in
            let v = s.value
            return v >= 0x20 && v != 0x7F && s != "\"" && s != "\\" && s != "/"
        }).trimmingCharacters(in: .whitespacesAndNewlines)
        return cleaned.isEmpty ? "data" : cleaned
    }

    public static func multipartHeader(boundary: String, fileName: String = "data") -> Data {
        let safeBoundary = sanitizeMultipartBoundary(boundary)
        let safeFileName = sanitizeMultipartFileName(fileName)
        return Data("--\(safeBoundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(safeFileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n".utf8)
    }

    public static func multipartTrailer(boundary: String) -> Data {
        let safeBoundary = sanitizeMultipartBoundary(boundary)
        return Data("\r\n--\(safeBoundary)--\r\n".utf8)
    }

    static func writeMultipartTempFile(from fileURL: URL, boundary: String, fileName: String = "data") async throws -> URL {
        guard isValidMultipartBoundary(boundary) else {
            throw NetworkingError.makeEncodingFailed("Invalid multipart boundary.")
        }
        return try await offloadBlocking {
            let stagingDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-multipart-staging", isDirectory: true)
            try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let stagedURL = stagingDir.appendingPathComponent("openvault-upload-\(UUID().uuidString.lowercased()).multipart")
            guard FileManager.default.createFile(atPath: stagedURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw NetworkingError.makeEncodingFailed("Unable to create multipart staging file.")
            }
            do {
                let output = try FileHandle(forWritingTo: stagedURL)
                defer { try? output.close() }
                let input = try FileHandle(forReadingFrom: fileURL)
                defer { try? input.close() }
                try output.write(contentsOf: multipartHeader(boundary: boundary, fileName: fileName))
                while let chunk = try input.read(upToCount: 64 * 1024), !chunk.isEmpty {
                    try output.write(contentsOf: chunk)
                }
                try output.write(contentsOf: multipartTrailer(boundary: boundary))
                return stagedURL
            } catch {
                try? FileManager.default.removeItem(at: stagedURL)
                throw error
            }
        }
    }
}
