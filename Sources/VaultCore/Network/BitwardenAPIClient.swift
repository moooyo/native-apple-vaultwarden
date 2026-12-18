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
        private var grant: AccessGrant?
        private var inFlightRefresh: Task<AccessGrant, Error>?

        init(grant: AccessGrant? = nil) {
            self.grant = grant
        }

        func install(_ grant: AccessGrant) {
            self.grant = grant
        }

        func clear() {
            grant = nil
            inFlightRefresh?.cancel()
            inFlightRefresh = nil
        }

        func validToken(
            forceRefresh: Bool,
            refreshHandler: TokenRefreshHandler?
        ) async throws -> String {
            if !forceRefresh, let grant, grant.isValid() {
                return grant.token
            }
            guard let refreshHandler else {
                throw NetworkingError.accessTokenUnavailable
            }
            if let existing = inFlightRefresh {
                return try await existing.value.token
            }
            let task = Task { try await refreshHandler() }
            inFlightRefresh = task
            do {
                let fresh = try await task.value
                grant = fresh
                inFlightRefresh = nil
                return fresh.token
            } catch {
                inFlightRefresh = nil
                throw error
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
        let customHeaders = (try? await keychain.customHeaders()) ?? [:]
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
                    throw NetworkingError.unauthorized(message: "Refresh token is unavailable.")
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
                    throw NetworkingError.unauthorized(message: "Session expired.")
                }
                if let newRefresh = response.refreshToken, !newRefresh.isEmpty, newRefresh != storedRefresh {
                    try? await keychain.setRefreshToken(newRefresh)
                }
                return AccessGrant(token: response.accessToken, expiresIn: TimeInterval(response.expiresIn))
            }
        )
    }

    // MARK: - Unauthenticated Auth Endpoints

    public func prelogin(email: String) async throws -> PreloginResponse {
        let url = try environment.identityURL(pathComponents: ["accounts", "prelogin"])
        let body = try encodeJSON(PreloginRequest(email: email))
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "POST", contentType: "application/json", body: body),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try checkHTTPStatus(response, data: data)
        return try decodeJSON(PreloginResponse.self, from: data)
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

        var request = makeRequest(
            url: url,
            method: "POST",
            contentType: "application/x-www-form-urlencoded; charset=utf-8",
            body: Self.formURLEncoded(fields)
        )
        request.setValue(Base64URL.encode(Data(email.lowercased().utf8)), forHTTPHeaderField: "Auth-Email")

        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try checkHTTPStatus(response, data: data, parseTwoFactorChallenge: true)
        return try decodeJSON(TokenResponse.self, from: data)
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
        let request = makeStaticRequest(
            url: url,
            method: "POST",
            contentType: "application/x-www-form-urlencoded; charset=utf-8",
            body: body
        )
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try checkHTTPStatusStatic(response, data: data, treatInvalidGrantAsUnauthorized: true)
        return try decodeJSONStatic(TokenResponse.self, from: data)
    }

    public func sendTwoFactorEmailLogin(email: String, masterPasswordHash: String) async throws {
        let url = try environment.apiURL(pathComponents: ["two-factor", "send-email-login"])
        let body = try encodeJSON(TwoFactorEmailLoginRequest(email: email, masterPasswordHash: masterPasswordHash))
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "POST", contentType: "application/json", body: body),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try checkHTTPStatus(response, data: data)
    }

    public func passwordHint(email: String) async throws {
        struct PasswordHintRequest: Encodable { let email: String }
        let url = try environment.apiURL(pathComponents: ["accounts", "password-hint"])
        let body = try encodeJSON(PasswordHintRequest(email: email))
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "POST", contentType: "application/json", body: body),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try checkHTTPStatus(response, data: data)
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
            body: try encodeJSON(payload)
        )
    }

    public func updateCipher(id: String, request requestBody: CipherRequest) async throws -> CipherResponse {
        var payload = requestBody
        if payload.encryptedFor == nil { payload.encryptedFor = accountID }
        return try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["ciphers", id]),
            method: "PUT",
            body: try encodeJSON(payload)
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
            body: try encodeJSON(requestBody)
        )
    }

    public func updateFolder(id: String, request requestBody: FolderRequest) async throws -> FolderResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["folders", id]),
            method: "PUT",
            body: try encodeJSON(requestBody)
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
            body: try encodeJSON(requestBody)
        )
    }

    public func uploadAttachment(
        cipherID: String,
        attachmentID: String,
        fileURL: URL,
        preformattedMultipartBoundary: String? = nil
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        let boundary: String
        let uploadURL: URL
        let ownedStagedURL: URL?
        if let preformattedMultipartBoundary {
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
            var request = self.makeRequest(
                url: url,
                method: "POST",
                contentType: "multipart/form-data; boundary=\(boundary)"
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await self.transport.uploadFile(request, fileURL: uploadURL)
            try self.checkHTTPStatus(response, data: data)
        }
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
        let response = try await transport.downloadToFile(
            request,
            destinationURL: destinationURL,
            applyCustomHeaders: isSameOrigin,
            maximumResponseBytes: maximumBytes
        )
        try checkHTTPStatus(response, data: Data())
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
            body: try encodeJSON(requestBody)
        )
    }

    public func createFileSend(_ requestBody: SendRequest) async throws -> SendFileUploadResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["sends", "file", "v2"]),
            method: "POST",
            body: try encodeJSON(requestBody)
        )
    }

    public func uploadSendFile(
        sendID: String,
        fileID: String,
        fileURL: URL,
        preformattedMultipartBoundary: String? = nil
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["sends", sendID, "file", fileID])
        let boundary: String
        let uploadURL: URL
        let ownedStagedURL: URL?
        if let preformattedMultipartBoundary {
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
            var request = self.makeRequest(
                url: url,
                method: "POST",
                contentType: "multipart/form-data; boundary=\(boundary)"
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await self.transport.uploadFile(request, fileURL: uploadURL)
            try self.checkHTTPStatus(response, data: data)
        }
    }

    public func updateSend(id: String, request requestBody: SendRequest) async throws -> SendResponse {
        try await performAuthenticatedJSON(
            url: try environment.apiURL(pathComponents: ["sends", id]),
            method: "PUT",
            body: try encodeJSON(requestBody)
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
            body: try encodeJSON(requestBody)
        )
    }

    // MARK: - Internal Helpers

    private func executeAuthenticated<T: Sendable>(
        _ operation: @Sendable (String) async throws -> T
    ) async throws -> T {
        let token = try await tokenCache.validToken(forceRefresh: false, refreshHandler: refreshHandler)
        do {
            return try await operation(token)
        } catch NetworkingError.unauthorized {
            guard refreshHandler != nil else { throw NetworkingError.unauthorized(message: nil) }
            let refreshed = try await tokenCache.validToken(forceRefresh: true, refreshHandler: refreshHandler)
            return try await operation(refreshed)
        }
    }

    private func performAuthenticatedJSON<T: Decodable & Sendable>(
        url: URL,
        method: String,
        body: Data? = nil
    ) async throws -> T {
        let data: Data = try await executeAuthenticated { [self] bearer in
            var request = self.makeRequest(
                url: url,
                method: method,
                contentType: body != nil ? "application/json" : nil,
                body: body
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (respData, response) = try await self.transport.perform(request)
            try self.checkHTTPStatus(response, data: respData)
            return respData
        }
        return try decodeJSON(T.self, from: data)
    }

    private func performAuthenticatedVoid(url: URL, method: String, body: Data? = nil) async throws {
        try await executeAuthenticated { [self] bearer in
            var request = self.makeRequest(
                url: url,
                method: method,
                contentType: body != nil ? "application/json" : nil,
                body: body
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await self.transport.perform(request)
            try self.checkHTTPStatus(response, data: data)
        }
    }

    private func makeRequest(
        url: URL,
        method: String,
        contentType: String? = nil,
        body: Data? = nil
    ) -> URLRequest {
        Self.makeStaticRequest(url: url, method: method, contentType: contentType, body: body)
    }

    private static func makeStaticRequest(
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

    private func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
        do { return try BitwardenJSON.encoder().encode(value) }
        catch { throw NetworkingError.encodingFailed(String(describing: error)) }
    }

    private func decodeJSON<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        try Self.decodeJSONStatic(type, from: data)
    }

    private static func decodeJSONStatic<T: Decodable>(_ type: T.Type, from data: Data) throws -> T {
        do { return try BitwardenJSON.decoder().decode(T.self, from: data) }
        catch { throw NetworkingError.decodingFailed(String(describing: error)) }
    }

    func checkHTTPStatus(
        _ response: HTTPURLResponse,
        data: Data,
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        try Self.checkHTTPStatusStatic(
            response,
            data: data,
            serverURL: environment.baseURL.absoluteString,
            parseTwoFactorChallenge: parseTwoFactorChallenge,
            treatInvalidGrantAsUnauthorized: treatInvalidGrantAsUnauthorized
        )
    }

    private static func checkHTTPStatusStatic(
        _ response: HTTPURLResponse,
        data: Data,
        serverURL: String = "",
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        let status = response.statusCode
        if (200...299).contains(status) { return }
        if parseTwoFactorChallenge, status == 400,
           let twoFactorError = Self.parseTwoFactorError(from: data, serverURL: serverURL) {
            throw twoFactorError
        }
        let extractedMessage = Self.extractErrorMessage(from: data)
        if status == 401 { throw NetworkingError.unauthorized(message: extractedMessage) }
        if treatInvalidGrantAsUnauthorized, status == 400, Self.isInvalidGrantError(from: data) {
            throw NetworkingError.unauthorized(message: extractedMessage)
        }
        throw NetworkingError.httpStatus(status, message: extractedMessage, retryAfter: Self.parseRetryAfter(from: response))
    }

    private static func parseTwoFactorError(from data: Data, serverURL: String) -> NetworkingError? {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(json.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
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

    private static func isInvalidGrantError(from data: Data) -> Bool {
        guard !data.isEmpty, let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return false }
        return json.first { $0.key.lowercased() == "error" }
            .flatMap { ($0.value as? String)?.lowercased() == "invalid_grant" } ?? false
    }

    private static func extractErrorMessage(from data: Data) -> String? {
        guard !data.isEmpty, let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        let folded = Dictionary(json.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
        if let errorModel = folded["errormodel"] as? [String: Any],
           let msg = errorModel.first(where: { $0.key.lowercased() == "message" })?.value as? String, !msg.isEmpty {
            return msg
        }
        for key in ["message", "error_description", "exceptionmessage", "error"] {
            if let msg = folded[key] as? String, !msg.isEmpty { return msg }
        }
        return nil
    }

    static func parseRetryAfter(from response: HTTPURLResponse) -> TimeInterval? {
        guard let raw = response.value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespacesAndNewlines),
              let seconds = TimeInterval(raw), seconds.isFinite, seconds >= 0 else { return nil }
        return seconds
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

    public static func multipartHeader(boundary: String, fileName: String = "data") -> Data {
        Data("--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(fileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n".utf8)
    }

    public static func multipartTrailer(boundary: String) -> Data {
        Data("\r\n--\(boundary)--\r\n".utf8)
    }

    static func writeMultipartTempFile(from fileURL: URL, boundary: String, fileName: String = "data") async throws -> URL {
        try await offloadBlocking {
            let stagingDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("openvault-multipart-staging", isDirectory: true)
            try FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            let stagedURL = stagingDir.appendingPathComponent("openvault-upload-\(UUID().uuidString.lowercased()).multipart")
            guard FileManager.default.createFile(atPath: stagedURL.path, contents: nil, attributes: [.posixPermissions: 0o600]) else {
                throw NetworkingError.encodingFailed("Unable to create multipart staging file.")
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
