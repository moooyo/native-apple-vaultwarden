import Foundation
import VaultBase

/// Consolidated single-account Bitwarden / Vaultwarden REST API client.
public final class BitwardenAPIClient: Sendable {
    public static let clientName = "OpenVault"
    public static let clientVersion = "2026.12.0"
    static let unauthenticatedMaximumResponseBytes = 2 * 1024 * 1024
    static let decodingOffloadThresholdBytes = 64 * 1024

    public let environment: ServerEnvironment
    public let transport: HTTPTransport
    public let authMiddleware: AuthMiddleware
    private let refreshHandler: TokenRefreshHandler?

    public init(
        environment: ServerEnvironment,
        transport: HTTPTransport? = nil,
        authMiddleware: AuthMiddleware = AuthMiddleware(),
        refreshHandler: TokenRefreshHandler? = nil
    ) {
        self.environment = environment
        self.transport = transport ?? HTTPTransport(environment: environment)
        self.authMiddleware = authMiddleware
        self.refreshHandler = refreshHandler
    }

    public func invalidateAndCancel() {
        transport.invalidateAndCancel()
    }

    // MARK: - Unauthenticated Auth & Discovery Endpoints

    public func alive() async throws {
        let url = try environment.apiURL(pathComponents: ["alive"])
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "GET"),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try Self.checkHTTPStatus(response, data: data)
    }

    public func config() async throws -> ServerConfigResponse {
        let url = try environment.apiURL(pathComponents: ["config"])
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "GET"),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try Self.checkHTTPStatus(response, data: data)
        return try await decodeJSON(ServerConfigResponse.self, from: data)
    }

    public func prelogin(email: String) async throws -> PreloginResponse {
        let url = try environment.identityURL(pathComponents: ["accounts", "prelogin"])
        let body = try encodeJSON(PreloginRequest(email: email))
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "POST", contentType: "application/json", body: body),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try Self.checkHTTPStatus(response, data: data)
        return try await decodeJSON(PreloginResponse.self, from: data)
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
        try Self.checkHTTPStatus(response, data: data, parseTwoFactorChallenge: true)
        return try await decodeJSON(TokenResponse.self, from: data)
    }

    public func refreshToken(_ refreshToken: String, device: DeviceMetadata) async throws -> TokenResponse {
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
        try Self.checkHTTPStatus(response, data: data, treatInvalidGrantAsUnauthorized: true)
        return try await decodeJSON(TokenResponse.self, from: data)
    }

    public func sendTwoFactorEmailLogin(email: String, masterPasswordHash: String) async throws {
        let url = try environment.apiURL(pathComponents: ["two-factor", "send-email-login"])
        let body = try encodeJSON(TwoFactorEmailLoginRequest(email: email, masterPasswordHash: masterPasswordHash))
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "POST", contentType: "application/json", body: body),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try Self.checkHTTPStatus(response, data: data)
    }

    public func passwordHint(email: String) async throws {
        struct PasswordHintRequest: Encodable { let email: String }
        let url = try environment.apiURL(pathComponents: ["accounts", "password-hint"])
        let body = try encodeJSON(PasswordHintRequest(email: email))
        let (data, response) = try await transport.perform(
            makeRequest(url: url, method: "POST", contentType: "application/json", body: body),
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try Self.checkHTTPStatus(response, data: data)
    }

    // MARK: - Authenticated Account, Sync & Vault Endpoints

    public func profile(epoch: UInt64) async throws -> ProfileResponse {
        let url = try environment.apiURL(pathComponents: ["accounts", "profile"])
        return try await performAuthenticatedJSON(url: url, method: "GET", epoch: epoch)
    }

    public func revisionDate(epoch: UInt64) async throws -> RevisionDateResponse {
        let url = try environment.apiURL(pathComponents: ["accounts", "revision-date"])
        return try await performAuthenticatedJSON(url: url, method: "GET", epoch: epoch)
    }

    public func sync(epoch: UInt64, excludeDomains: Bool = true) async throws -> SyncResponse {
        let url = try environment.apiURL(
            pathComponents: ["sync"],
            queryItems: [URLQueryItem(name: "excludeDomains", value: excludeDomains ? "true" : "false")]
        )
        return try await performAuthenticatedJSON(url: url, method: "GET", epoch: epoch)
    }

    public func fetchCipher(id: String, epoch: UInt64) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        return try await performAuthenticatedJSON(url: url, method: "GET", epoch: epoch)
    }

    public func createCipher(_ requestBody: CipherRequest, epoch: UInt64) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            epoch: epoch,
            isCipherCreate: true
        )
    }

    public func updateCipher(id: String, request requestBody: CipherRequest, epoch: UInt64) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(url: url, method: "PUT", body: body, epoch: epoch)
    }

    public func deleteCipher(id: String, epoch: UInt64) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        try await performAuthenticatedVoid(url: url, method: "DELETE", epoch: epoch)
    }

    public func softDeleteCipher(id: String, epoch: UInt64) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "delete"])
        try await performAuthenticatedVoid(url: url, method: "PUT", epoch: epoch)
    }

    public func restoreCipher(id: String, epoch: UInt64) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "restore"])
        return try await performAuthenticatedJSON(url: url, method: "PUT", epoch: epoch)
    }

    public func archiveCipher(id: String, epoch: UInt64) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "archive"])
        return try await performAuthenticatedJSON(url: url, method: "PUT", epoch: epoch)
    }

    public func unarchiveCipher(id: String, epoch: UInt64) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "unarchive"])
        return try await performAuthenticatedJSON(url: url, method: "PUT", epoch: epoch)
    }

    public func createFolder(_ requestBody: FolderRequest, epoch: UInt64) async throws -> FolderResponse {
        let url = try environment.apiURL(pathComponents: ["folders"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(url: url, method: "POST", body: body, epoch: epoch)
    }

    public func updateFolder(id: String, request requestBody: FolderRequest, epoch: UInt64) async throws -> FolderResponse {
        let url = try environment.apiURL(pathComponents: ["folders", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(url: url, method: "PUT", body: body, epoch: epoch)
    }

    public func deleteFolder(id: String, epoch: UInt64) async throws {
        let url = try environment.apiURL(pathComponents: ["folders", id])
        try await performAuthenticatedVoid(url: url, method: "DELETE", epoch: epoch)
    }

    // MARK: - Attachments

    public func createAttachment(
        cipherID: String,
        request requestBody: AttachmentUploadRequest,
        epoch: UInt64
    ) async throws -> AttachmentUploadResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", "v2"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(url: url, method: "POST", body: body, epoch: epoch)
    }

    public func uploadAttachment(
        cipherID: String,
        attachmentID: String,
        fileURL: URL,
        uploadURL: URL? = nil,
        uploadType: FileUploadType = .direct,
        epoch: UInt64
    ) async throws {
        switch uploadType {
        case .direct:
            let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
            let boundary = "OpenVault-\(UUID().uuidString.replacingOccurrences(of: "-", with: ""))"
            let stagedURL = try await Self.writeMultipartTempFile(from: fileURL, boundary: boundary)
            defer { try? FileManager.default.removeItem(at: stagedURL) }

            try await authMiddleware.executeAuthenticated(
                epoch: epoch,
                refreshHandler: refreshHandler,
                allowRetryOn401: true
            ) { [self] bearer in
                var request = self.makeRequest(
                    url: url,
                    method: "POST",
                    contentType: "multipart/form-data; boundary=\(boundary)"
                )
                request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
                let (data, response) = try await self.transport.uploadFile(request, fileURL: stagedURL)
                try Self.checkHTTPStatus(response, data: data)
            }

        case .azure:
            guard let uploadURL else { throw NetworkingError.invalidServerURL }
            let (validated, isSameOrigin) = try environment.validateDownloadURL(uploadURL)
            // Never inject Bitwarden client headers or Accept: application/json onto external presigned storage URLs.
            var request = URLRequest(url: validated)
            request.httpMethod = "PUT"
            request.setValue("application/octet-stream", forHTTPHeaderField: "Content-Type")
            request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
            let (data, response) = try await transport.uploadFile(
                request,
                fileURL: fileURL,
                applyCustomHeaders: isSameOrigin
            )
            try Self.checkHTTPStatus(response, data: data)
        }
    }

    public func attachmentDownloadInfo(cipherID: String, attachmentID: String, epoch: UInt64) async throws -> AttachmentModel {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        return try await performAuthenticatedJSON(url: url, method: "GET", epoch: epoch)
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
        try Self.checkHTTPStatus(response, data: Data())
    }

    public func deleteAttachment(cipherID: String, attachmentID: String, epoch: UInt64) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        try await performAuthenticatedVoid(url: url, method: "DELETE", epoch: epoch)
    }

    // MARK: - Internal Transport & Parsing Helpers

    private func performAuthenticatedJSON<T: Decodable & Sendable>(
        url: URL,
        method: String,
        body: Data? = nil,
        epoch: UInt64,
        isCipherCreate: Bool = false
    ) async throws -> T {
        let data: Data = try await authMiddleware.executeAuthenticated(
            epoch: epoch,
            refreshHandler: refreshHandler,
            allowRetryOn401: true
        ) { [self] bearer in
            var request = self.makeRequest(
                url: url,
                method: method,
                contentType: body != nil ? "application/json" : nil,
                body: body
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (respData, response) = try await self.transport.perform(request, isCipherCreate: isCipherCreate)
            try Self.checkHTTPStatus(response, data: respData)
            return respData
        }
        return try await decodeJSON(T.self, from: data)
    }

    private func performAuthenticatedVoid(url: URL, method: String, epoch: UInt64) async throws {
        try await authMiddleware.executeAuthenticated(
            epoch: epoch,
            refreshHandler: refreshHandler,
            allowRetryOn401: true
        ) { [self] bearer in
            var request = self.makeRequest(url: url, method: method)
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await self.transport.perform(request)
            try Self.checkHTTPStatus(response, data: data)
        }
    }

    private func makeRequest(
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
        if let contentType {
            request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        request.httpBody = body
        return request
    }

    private func encodeJSON<T: Encodable>(_ value: T) throws -> Data {
        do {
            return try BitwardenJSON.encoder().encode(value)
        } catch {
            throw NetworkingError.encodingFailed(String(describing: error))
        }
    }

    private func decodeJSON<T: Decodable & Sendable>(_ type: T.Type, from data: Data) async throws -> T {
        let preserveSyncScopes = (T.self == SyncResponse.self)
        if preserveSyncScopes || data.count > Self.decodingOffloadThresholdBytes {
            do {
                return try await ComputePool.shared.run {
                    do {
                        return try BitwardenJSON
                            .decoder(preservingSyncScopes: preserveSyncScopes)
                            .decode(T.self, from: data)
                    } catch {
                        throw NetworkingError.decodingFailed(String(describing: error))
                    }
                }
            } catch is CancellationError {
                throw NetworkingError.cancelled
            }
        }
        do {
            return try BitwardenJSON.decoder(preservingSyncScopes: false).decode(T.self, from: data)
        } catch {
            throw NetworkingError.decodingFailed(String(describing: error))
        }
    }

    static func checkHTTPStatus(
        _ response: HTTPURLResponse,
        data: Data,
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        let status = response.statusCode
        if (200...299).contains(status) { return }

        if parseTwoFactorChallenge, status == 400, let twoFactorError = parseTwoFactorError(from: data) {
            throw twoFactorError
        }

        let extractedMessage = extractErrorMessage(from: data)
        if status == 401 {
            throw NetworkingError.unauthorized(message: extractedMessage)
        }
        if treatInvalidGrantAsUnauthorized, status == 400, isInvalidGrantError(from: data) {
            throw NetworkingError.unauthorized(message: extractedMessage)
        }

        throw NetworkingError.httpStatus(status, message: extractedMessage, retryAfter: parseRetryAfter(from: response))
    }

    private static func parseTwoFactorError(from data: Data) -> NetworkingError? {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(json.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
        guard let rawProviders = folded["twofactorproviders"] as? [Any], !rawProviders.isEmpty else {
            return nil
        }

        var providers: [TwoFactorProvider] = []
        for entry in rawProviders {
            if let intVal = entry as? Int, let p = TwoFactorProvider(rawValue: intVal) {
                providers.append(p)
            } else if let strVal = entry as? String, let intVal = Int(strVal), let p = TwoFactorProvider(rawValue: intVal) {
                providers.append(p)
            }
        }
        guard !providers.isEmpty else { return nil }

        var details: [String: String] = [:]
        if let providers2 = folded["twofactorproviders2"] as? [String: Any] {
            for providerKey in providers2.keys.sorted() {
                guard let rawValue = providers2[providerKey] else { continue }
                if providerKey == String(TwoFactorProvider.webAuthn.rawValue),
                   let jsonPayload = stringifyJSONValue(rawValue) {
                    details[WebAuthnTwoFactorChallenge.rawPayloadDetailKey] = jsonPayload
                }
                if let dict = rawValue as? [String: Any] {
                    for k in dict.keys.sorted() {
                        if let v = dict[k], let str = stringifyJSONValue(v) {
                            // Store both provider-scoped and bare key (only if unset) so providers never clobber.
                            details["\(providerKey).\(k)"] = str
                            if details[k] == nil {
                                details[k] = str
                            }
                        }
                    }
                } else if let str = stringifyJSONValue(rawValue) {
                    details[providerKey] = str
                }
            }
        }
        return .twoFactorRequired(providers: providers, details: details)
    }

    private static func stringifyJSONValue(_ value: Any) -> String? {
        if value is NSNull { return nil }
        if let str = value as? String { return str }
        if let num = value as? NSNumber { return num.stringValue }
        if JSONSerialization.isValidJSONObject(value),
           let data = try? JSONSerialization.data(withJSONObject: value, options: [.sortedKeys]),
           let encoded = String(data: data, encoding: .utf8) {
            return encoded
        }
        return nil
    }

    private static func isInvalidGrantError(from data: Data) -> Bool {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return false
        }
        let folded = Dictionary(json.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
        return (folded["error"] as? String)?.lowercased() == "invalid_grant"
    }

    private static func extractErrorMessage(from data: Data) -> String? {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(json.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
        if let errorModel = folded["errormodel"] as? [String: Any] {
            let modelFolded = Dictionary(errorModel.map { ($0.key.lowercased(), $0.value) }, uniquingKeysWith: { first, _ in first })
            if let msg = modelFolded["message"] as? String, !msg.isEmpty { return msg }
        }
        for key in ["message", "error_description", "exceptionmessage", "error"] {
            if let msg = folded[key] as? String, !msg.isEmpty { return msg }
        }
        return nil
    }

    static func parseRetryAfter(from response: HTTPURLResponse) -> TimeInterval? {
        guard let raw = response.value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let seconds = TimeInterval(raw),
              seconds.isFinite,
              seconds >= 0 else {
            return nil
        }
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

    static func writeMultipartTempFile(
        from fileURL: URL,
        boundary: String,
        fileName: String = "data"
    ) async throws -> URL {
        do {
            return try await ComputePool.shared.run { ctx in
                try ctx.checkCancellation()
                let stagingDir = FileManager.default.temporaryDirectory
                    .appendingPathComponent("openvault-multipart-staging", isDirectory: true)
                try FileManager.default.createDirectory(
                    at: stagingDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
                let stagedURL = stagingDir.appendingPathComponent("openvault-upload-\(UUID().uuidString.lowercased()).multipart")
                let created = FileManager.default.createFile(
                    atPath: stagedURL.path,
                    contents: nil,
                    attributes: [.posixPermissions: 0o600]
                )
                guard created else {
                    throw NetworkingError.encodingFailed("Unable to create multipart staging file.")
                }
                do {
                    let output = try FileHandle(forWritingTo: stagedURL)
                    defer { try? output.close() }
                    let input = try FileHandle(forReadingFrom: fileURL)
                    defer { try? input.close() }

                    let header = "--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(fileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                    try output.write(contentsOf: Data(header.utf8))
                    while true {
                        try ctx.checkCancellation()
                        guard let chunk = try input.read(upToCount: 64 * 1024), !chunk.isEmpty else { break }
                        try output.write(contentsOf: chunk)
                    }
                    try output.write(contentsOf: Data("\r\n--\(boundary)--\r\n".utf8))
                    return stagedURL
                } catch {
                    try? FileManager.default.removeItem(at: stagedURL)
                    throw error
                }
            }
        } catch is CancellationError {
            throw NetworkingError.cancelled
        } catch let netError as NetworkingError {
            throw netError
        } catch {
            throw NetworkingError.encodingFailed(error.localizedDescription)
        }
    }
}
