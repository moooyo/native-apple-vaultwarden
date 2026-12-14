import Foundation
import VaultPrimitives

// MARK: - Additional API Response DTOs

/// Generic Bitwarden list envelope `{ "data": [...], "continuationToken": ... }`.
public struct ListResponse<Element: Decodable & Sendable>: Decodable, Sendable {
    public let data: [Element]
    public let continuationToken: String?

    public init(data: [Element], continuationToken: String? = nil) {
        self.data = data
        self.continuationToken = continuationToken
    }
}

/// Enabled status for an account two-factor provider (`GET /api/two-factor`).
public struct TwoFactorProviderResponse: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let type: TwoFactorProvider

    public init(enabled: Bool, type: TwoFactorProvider) {
        self.enabled = enabled
        self.type = type
    }

    private enum CodingKeys: String, CodingKey {
        case enabled, Enabled
        case type, TypeKey = "Type"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled)
            ?? container.decode(Bool.self, forKey: .Enabled)
        self.type = try container.decodeIfPresent(TwoFactorProvider.self, forKey: .type)
            ?? container.decode(TwoFactorProvider.self, forKey: .TypeKey)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(enabled, forKey: .enabled)
        try container.encode(type, forKey: .type)
    }
}

/// Response from two-factor provider setup / verification endpoints
/// (e.g. `POST /api/two-factor/get-authenticator`, `PUT /api/two-factor/authenticator`).
public struct TwoFactorProviderSetupResponse: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let key: String?
    public let email: String?
    public let userVerificationToken: String?

    public init(
        enabled: Bool,
        key: String? = nil,
        email: String? = nil,
        userVerificationToken: String? = nil
    ) {
        self.enabled = enabled
        self.key = key
        self.email = email
        self.userVerificationToken = userVerificationToken
    }

    private struct NestedAuthenticator: Decodable {
        let enabled: Bool?
        let key: String?
    }

    private enum CodingKeys: String, CodingKey {
        case enabled, Enabled
        case key, Key
        case email, Email
        case userVerificationToken, UserVerificationToken
        case authenticator, Authenticator
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let nestedLower = try container.decodeIfPresent(NestedAuthenticator.self, forKey: .authenticator)
        let nestedUpper = try container.decodeIfPresent(NestedAuthenticator.self, forKey: .Authenticator)
        let nested = nestedLower ?? nestedUpper
        let enabledLower = try container.decodeIfPresent(Bool.self, forKey: .enabled)
        let enabledUpper = try container.decodeIfPresent(Bool.self, forKey: .Enabled)
        self.enabled = enabledLower ?? enabledUpper ?? nested?.enabled ?? false
        let keyLower = try container.decodeIfPresent(String.self, forKey: .key)
        let keyUpper = try container.decodeIfPresent(String.self, forKey: .Key)
        self.key = keyLower ?? keyUpper ?? nested?.key
        let emailLower = try container.decodeIfPresent(String.self, forKey: .email)
        let emailUpper = try container.decodeIfPresent(String.self, forKey: .Email)
        self.email = emailLower ?? emailUpper
        let uvtLower = try container.decodeIfPresent(String.self, forKey: .userVerificationToken)
        let uvtUpper = try container.decodeIfPresent(String.self, forKey: .UserVerificationToken)
        self.userVerificationToken = uvtLower ?? uvtUpper
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(enabled, forKey: .enabled)
        try container.encodeIfPresent(key, forKey: .key)
        try container.encodeIfPresent(email, forKey: .email)
        try container.encodeIfPresent(userVerificationToken, forKey: .userVerificationToken)
    }
}

/// Response from `POST /api/two-factor/get-recover`.
public struct TwoFactorRecoveryCodeResponse: Codable, Sendable, Equatable {
    public let code: String?

    public init(code: String?) {
        self.code = code
    }

    private enum CodingKeys: String, CodingKey {
        case code, Code
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.code = try container.decodeIfPresent(String.self, forKey: .code)
            ?? container.decodeIfPresent(String.self, forKey: .Code)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(code, forKey: .code)
    }
}

/// Login-with-device request returned by `GET /api/auth-requests/pending` or `PUT /api/auth-requests/{id}`.
public struct DeviceApprovalResponse: Codable, Sendable, Equatable {
    public let id: String
    public let publicKey: String
    public let requestDeviceType: String?
    public let requestDeviceIdentifier: String?
    public let requestIpAddress: String?
    public let key: String?
    public let masterPasswordHash: String?
    public let creationDate: Date?
    public let responseDate: Date?
    public let requestApproved: Bool?
    public let origin: String?

    public init(
        id: String,
        publicKey: String,
        requestDeviceType: String? = nil,
        requestDeviceIdentifier: String? = nil,
        requestIpAddress: String? = nil,
        key: String? = nil,
        masterPasswordHash: String? = nil,
        creationDate: Date? = nil,
        responseDate: Date? = nil,
        requestApproved: Bool? = nil,
        origin: String? = nil
    ) {
        self.id = id
        self.publicKey = publicKey
        self.requestDeviceType = requestDeviceType
        self.requestDeviceIdentifier = requestDeviceIdentifier
        self.requestIpAddress = requestIpAddress
        self.key = key
        self.masterPasswordHash = masterPasswordHash
        self.creationDate = creationDate
        self.responseDate = responseDate
        self.requestApproved = requestApproved
        self.origin = origin
    }

    enum CodingKeys: String, CodingKey {
        case id
        case publicKey
        case requestDeviceType
        case requestDeviceIdentifier
        case requestIpAddress
        case key
        case masterPasswordHash
        case creationDate
        case responseDate
        case requestApproved
        case origin
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.publicKey = try container.decode(String.self, forKey: .publicKey)
        if let str = try? container.decodeIfPresent(String.self, forKey: .requestDeviceType) {
            self.requestDeviceType = str
        } else if let intVal = try? container.decodeIfPresent(Int.self, forKey: .requestDeviceType) {
            self.requestDeviceType = String(intVal)
        } else {
            self.requestDeviceType = nil
        }
        self.requestDeviceIdentifier = try container.decodeIfPresent(String.self, forKey: .requestDeviceIdentifier)
        self.requestIpAddress = try container.decodeIfPresent(String.self, forKey: .requestIpAddress)
        self.key = try container.decodeIfPresent(String.self, forKey: .key)
        self.masterPasswordHash = try container.decodeIfPresent(String.self, forKey: .masterPasswordHash)
        self.creationDate = try container.decodeIfPresent(Date.self, forKey: .creationDate)
        self.responseDate = try container.decodeIfPresent(Date.self, forKey: .responseDate)
        self.requestApproved = try container.decodeIfPresent(Bool.self, forKey: .requestApproved)
        self.origin = try container.decodeIfPresent(String.self, forKey: .origin)
    }
}

/// Trusted emergency contact returned by `GET /api/emergency-access/trusted`.
public struct EmergencyAccessGranteeResponse: Codable, Sendable, Equatable {
    public let id: String
    public let granteeId: String?
    public let name: String?
    public let email: String?
    public let type: EmergencyAccessType
    public let status: EmergencyAccessStatus
    public let waitTimeDays: Int
    public let creationDate: Date?

    public init(
        id: String,
        granteeId: String? = nil,
        name: String? = nil,
        email: String? = nil,
        type: EmergencyAccessType,
        status: EmergencyAccessStatus,
        waitTimeDays: Int,
        creationDate: Date? = nil
    ) {
        self.id = id
        self.granteeId = granteeId
        self.name = name
        self.email = email
        self.type = type
        self.status = status
        self.waitTimeDays = waitTimeDays
        self.creationDate = creationDate
    }
}

/// Granted emergency access record returned by `GET /api/emergency-access/granted`.
public struct EmergencyAccessGrantorResponse: Codable, Sendable, Equatable {
    public let id: String
    public let grantorId: String?
    public let name: String?
    public let email: String?
    public let type: EmergencyAccessType
    public let status: EmergencyAccessStatus
    public let waitTimeDays: Int
    public let creationDate: Date?

    public init(
        id: String,
        grantorId: String? = nil,
        name: String? = nil,
        email: String? = nil,
        type: EmergencyAccessType,
        status: EmergencyAccessStatus,
        waitTimeDays: Int,
        creationDate: Date? = nil
    ) {
        self.id = id
        self.grantorId = grantorId
        self.name = name
        self.email = email
        self.type = type
        self.status = status
        self.waitTimeDays = waitTimeDays
        self.creationDate = creationDate
    }
}

/// Emergency access vault view payload returned by `POST /api/emergency-access/{id}/view`.
public struct EmergencyAccessViewResponse: Decodable, Sendable, Equatable {
    public let keyEncrypted: EncString?
    public let ciphers: [CipherResponse]

    public init(keyEncrypted: EncString? = nil, ciphers: [CipherResponse] = []) {
        self.keyEncrypted = keyEncrypted
        self.ciphers = ciphers
    }

    enum CodingKeys: String, CodingKey {
        case keyEncrypted
        case ciphers
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.keyEncrypted = try container.decodeIfPresent(EncString.self, forKey: .keyEncrypted)
        self.ciphers = try container.decodeIfPresent([CipherResponse].self, forKey: .ciphers) ?? []
    }
}

/// Attachment download metadata returned by `GET /api/ciphers/{cipherID}/attachment/{attachmentID}`.
public struct AttachmentDownloadInfo: Codable, Sendable, Equatable {
    public let id: String
    public let url: URL
    public let fileName: EncString?
    public let key: EncString?
    public let size: String?
    public let sizeName: String?

    public init(
        id: String,
        url: URL,
        fileName: EncString? = nil,
        key: EncString? = nil,
        size: String? = nil,
        sizeName: String? = nil
    ) {
        self.id = id
        self.url = url
        self.fileName = fileName
        self.key = key
        self.size = size
        self.sizeName = sizeName
    }

    enum CodingKeys: String, CodingKey {
        case id
        case url
        case fileName
        case key
        case size
        case sizeName
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.url = try container.decode(URL.self, forKey: .url)
        self.fileName = try container.decodeIfPresent(EncString.self, forKey: .fileName)
        self.key = try container.decodeIfPresent(EncString.self, forKey: .key)
        if let str = try? container.decodeIfPresent(String.self, forKey: .size) {
            self.size = str
        } else if let intVal = try? container.decodeIfPresent(Int64.self, forKey: .size) {
            self.size = String(intVal)
        } else {
            self.size = nil
        }
        self.sizeName = try container.decodeIfPresent(String.self, forKey: .sizeName)
    }
}

private struct PasswordHintRequest: Encodable, Sendable {
    let email: String
}

private struct CipherCollectionsRequest: Encodable, Sendable {
    let collectionIds: [String]
}

// MARK: - BitwardenAPIClient

/// Complete Bitwarden / Vaultwarden REST API client routing every authenticated request
/// through `AuthMiddleware` (proactive refresh, single-flight 401 retry, ABA lease fencing)
/// and `HTTPTransport` (ephemeral session, zero cookies, redirect blocking, path validation).
public actor BitwardenAPIClient {
    public let environment: ServerEnvironment
    public let transport: HTTPTransport
    public let authMiddleware: AuthMiddleware
    private var refreshHandler: TokenRefreshHandler

    public init(
        environment: ServerEnvironment,
        transport: HTTPTransport? = nil,
        authMiddleware: AuthMiddleware = AuthMiddleware(),
        refreshHandler: TokenRefreshHandler? = nil
    ) {
        self.environment = environment
        self.transport = transport ?? HTTPTransport(environment: environment)
        self.authMiddleware = authMiddleware
        self.refreshHandler = refreshHandler ?? { _, _ in
            throw NetworkingError.accessTokenUnavailable
        }
    }

    /// Updates the token refresh handler used by authenticated endpoints.
    public func setRefreshHandler(_ handler: @escaping TokenRefreshHandler) {
        self.refreshHandler = handler
    }

    // MARK: - Unauthenticated Endpoints

    private static let unauthenticatedMaximumResponseBytes = HTTPTransport.defaultUploadMaximumResponseBytes

    /// Health check (`GET /api/alive`).
    public func alive() async throws {
        let url = try environment.apiURL(pathComponents: ["alive"])
        let request = makeRequest(url: url, method: "GET")
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data)
    }

    /// Server configuration (`GET /api/config`).
    public func config() async throws -> ServerConfigResponse {
        let url = try environment.apiURL(pathComponents: ["config"])
        let request = makeRequest(url: url, method: "GET")
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data)
        return try await decodeJSON(ServerConfigResponse.self, from: data)
    }

    /// Prelogin KDF discovery (`POST /identity/accounts/prelogin`).
    public func prelogin(email: String) async throws -> PreloginResponse {
        let url = try environment.identityURL(pathComponents: ["accounts", "prelogin"])
        let body = try encodeJSON(PreloginRequest(email: email))
        let request = makeRequest(url: url, method: "POST", contentType: "application/json", body: body)
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data)
        return try await decodeJSON(PreloginResponse.self, from: data)
    }

    /// Master password OAuth token exchange (`POST /identity/connect/token`).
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

        let body = Self.formURLEncoded(fields)
        var request = makeRequest(
            url: url,
            method: "POST",
            contentType: "application/x-www-form-urlencoded; charset=utf-8",
            body: body
        )
        let authEmail = Base64URL.encode(Data(email.lowercased().utf8))
        request.setValue(authEmail, forHTTPHeaderField: "Auth-Email")

        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data, parseTwoFactorChallenge: true)
        return try await decodeJSON(TokenResponse.self, from: data)
    }

    /// OAuth refresh token exchange (`POST /identity/connect/token`).
    public func refreshToken(
        _ refreshToken: String,
        device: DeviceMetadata
    ) async throws -> TokenResponse {
        let url = try environment.identityURL(pathComponents: ["connect", "token"])
        let fields: [(String, String)] = [
            ("grant_type", "refresh_token"),
            ("client_id", Self.clientID(for: device)),
            ("refresh_token", refreshToken),
        ]
        let body = Self.formURLEncoded(fields)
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
        try validateHTTPStatus(response, data: data, treatInvalidGrantAsUnauthorized: true)
        return try await decodeJSON(TokenResponse.self, from: data)
    }

    /// Initiates an unauthenticated login-with-device request (`POST /api/auth-requests`).
    public func createDeviceApprovalRequest(
        _ requestBody: DeviceApprovalCreateRequest,
        deviceType: Int? = nil
    ) async throws -> DeviceApprovalResponse {
        let url = try environment.apiURL(pathComponents: ["auth-requests"])
        let body = try encodeJSON(requestBody)
        var request = makeRequest(
            url: url,
            method: "POST",
            contentType: "application/json",
            body: body
        )
        request.setValue(requestBody.deviceIdentifier, forHTTPHeaderField: "Device-Identifier")
        if let deviceType {
            request.setValue(String(deviceType), forHTTPHeaderField: "Device-Type")
        }
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data)
        return try await decodeJSON(DeviceApprovalResponse.self, from: data)
    }

    /// Polls an unauthenticated login-with-device request for approval (`GET /api/auth-requests/{id}/response?code={accessCode}`).
    public func deviceApprovalResponse(
        id: String,
        accessCode: String,
        device: DeviceMetadata? = nil
    ) async throws -> DeviceApprovalResponse {
        let url = try environment.apiURL(
            pathComponents: ["auth-requests", id, "response"],
            queryItems: [URLQueryItem(name: "code", value: accessCode)]
        )
        var request = makeRequest(url: url, method: "GET")
        if let device {
            request.setValue(device.identifier, forHTTPHeaderField: "Device-Identifier")
            request.setValue(String(device.type), forHTTPHeaderField: "Device-Type")
        }
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data)
        return try await decodeJSON(DeviceApprovalResponse.self, from: data)
    }

    /// Login-with-device token exchange (`POST /identity/connect/token`).
    public func deviceLoginToken(
        email: String,
        requestID: String,
        accessCode: String,
        device: DeviceMetadata,
        twoFactor: TwoFactorLoginRequest? = nil
    ) async throws -> TokenResponse {
        let url = try environment.identityURL(pathComponents: ["connect", "token"])
        var fields: [(String, String)] = [
            ("grant_type", "password"),
            ("username", email),
            ("password", accessCode),
            ("authRequest", requestID),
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
        let body = Self.formURLEncoded(fields)
        var request = makeRequest(
            url: url,
            method: "POST",
            contentType: "application/x-www-form-urlencoded; charset=utf-8",
            body: body
        )
        let authEmail = Base64URL.encode(Data(email.lowercased().utf8))
        request.setValue(authEmail, forHTTPHeaderField: "Auth-Email")

        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data, parseTwoFactorChallenge: true)
        return try await decodeJSON(TokenResponse.self, from: data)
    }

    /// Requests a login email verification code (`POST /api/two-factor/send-email-login`).
    public func sendTwoFactorEmailLogin(_ requestBody: TwoFactorEmailLoginRequest) async throws {
        let url = try environment.apiURL(pathComponents: ["two-factor", "send-email-login"])
        let body = try encodeJSON(requestBody)
        let request = makeRequest(url: url, method: "POST", contentType: "application/json", body: body)
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data)
    }

    /// Convenience overload for `POST /api/two-factor/send-email-login`.
    public func sendTwoFactorEmailLogin(
        email: String,
        masterPasswordHash: String,
        ssoEmail2faSessionToken: String? = nil
    ) async throws {
        try await sendTwoFactorEmailLogin(
            TwoFactorEmailLoginRequest(
                email: email,
                masterPasswordHash: masterPasswordHash,
                ssoEmail2faSessionToken: ssoEmail2faSessionToken
            )
        )
    }

    /// Requests a master password hint email (`POST /api/accounts/password-hint`).
    public func passwordHint(email: String) async throws {
        let url = try environment.apiURL(pathComponents: ["accounts", "password-hint"])
        let body = try encodeJSON(PasswordHintRequest(email: email))
        let request = makeRequest(url: url, method: "POST", contentType: "application/json", body: body)
        let (data, response) = try await transport.perform(
            request,
            maximumResponseBytes: Self.unauthenticatedMaximumResponseBytes
        )
        try validateHTTPStatus(response, data: data)
    }

    // MARK: - Sync & Revision

    /// Fetches the account's latest revision timestamp (`GET /api/accounts/revision-date`).
    public func revisionDate(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> RevisionDateResponse {
        let url = try environment.apiURL(pathComponents: ["accounts", "revision-date"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            lease: lease
        )
    }

    /// Performs a full vault sync (`GET /api/sync`).
    public func sync(
        accountID: String,
        lease: AccountSessionLease,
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
            lease: lease
        )
    }

    /// Fetches the authenticated account profile (`GET /api/accounts/profile`).
    public func profile(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> ProfileResponse {
        let url = try environment.apiURL(pathComponents: ["accounts", "profile"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            lease: lease
        )
    }

    /// Changes the account master password and re-encrypted user key (`POST /api/accounts/password`).
    public func changeMasterPassword(
        _ requestBody: ChangeMasterPasswordRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["accounts", "password"])
        let body = try encodeJSON(requestBody)
        try await performAuthenticatedVoid(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Changes the account KDF algorithm/parameters and re-encrypted user key (`POST /api/accounts/kdf`).
    public func changeKDF(
        _ requestBody: ChangeKDFRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["accounts", "kdf"])
        let body = try encodeJSON(requestBody)
        try await performAuthenticatedVoid(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    // MARK: - Ciphers

    /// Fetches a single cipher by ID (`GET /api/ciphers/{id}`) for incremental sync.
    public func fetchCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            lease: lease
        )
    }

    /// Updates collection assignments for an existing organization cipher (`PUT /api/ciphers/{id}/collections`).
    public func updateCipherCollections(
        id: String,
        collectionIDs: [String],
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "collections"])
        let body = try encodeJSON(CipherCollectionsRequest(collectionIds: collectionIDs))
        try await performAuthenticatedVoid(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Creates a personal cipher (`POST /api/ciphers`).
    ///
    /// Uses `isCipherCreate: true` and disables post-send 401 retry so non-idempotent POSTs
    /// are never double-transmitted.
    public func createCipher(
        _ requestBody: CipherRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease,
            isCipherCreate: true,
            allowRetryOn401: false
        )
    }

    /// Creates a cipher assigned to organization collections (`POST /api/ciphers/create`).
    ///
    /// Uses `isCipherCreate: true` and disables post-send 401 retry so non-idempotent POSTs
    /// are never double-transmitted.
    public func createCipherWithCollections(
        _ requestBody: CipherCreateWithCollectionsRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", "create"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease,
            isCipherCreate: true,
            allowRetryOn401: false
        )
    }

    /// Updates an existing cipher (`PUT /api/ciphers/{id}`).
    public func updateCipher(
        id: String,
        request requestBody: CipherRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Permanently deletes a cipher (`DELETE /api/ciphers/{id}`).
    public func deleteCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", id])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            lease: lease
        )
    }

    /// Moves a cipher to trash (`PUT /api/ciphers/{id}/delete`).
    public func softDeleteCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "delete"])
        try await performAuthenticatedVoid(
            url: url,
            method: "PUT",
            accountID: accountID,
            lease: lease
        )
    }

    /// Restores a trashed cipher (`PUT /api/ciphers/{id}/restore`).
    public func restoreCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "restore"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            lease: lease
        )
    }

    /// Archives a cipher (`PUT /api/ciphers/{id}/archive`).
    public func archiveCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "archive"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            lease: lease
        )
    }

    /// Unarchives a cipher (`PUT /api/ciphers/{id}/unarchive`).
    public func unarchiveCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", id, "unarchive"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            lease: lease
        )
    }

    // MARK: - Folders

    /// Lists all folders (`GET /api/folders`).
    public func folders(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [FolderResponse] {
        let url = try environment.apiURL(pathComponents: ["folders"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            lease: lease
        )
    }

    /// Creates a folder (`POST /api/folders`).
    public func createFolder(
        _ requestBody: FolderRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> FolderResponse {
        let url = try environment.apiURL(pathComponents: ["folders"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Updates a folder (`PUT /api/folders/{id}`).
    public func updateFolder(
        id: String,
        request requestBody: FolderRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> FolderResponse {
        let url = try environment.apiURL(pathComponents: ["folders", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Deletes a folder (`DELETE /api/folders/{id}`).
    public func deleteFolder(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["folders", id])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            lease: lease
        )
    }

    // MARK: - Sends

    /// Lists all Sends (`GET /api/sends`).
    public func sends(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [SendResponse] {
        let url = try environment.apiURL(pathComponents: ["sends"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            lease: lease
        )
    }

    /// Creates a text Send (`POST /api/sends`).
    public func createTextSend(
        _ requestBody: SendRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        let url = try environment.apiURL(pathComponents: ["sends"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Creates file Send metadata (`POST /api/sends/file/v2`).
    public func createFileSend(
        _ requestBody: SendRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendUploadResponse {
        let url = try environment.apiURL(pathComponents: ["sends", "file", "v2"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Uploads an encrypted Send file (`POST /api/sends/{id}/file/{fileID}` for direct upload,
    /// or `PUT` to validated Azure URL for Azure Blob upload).
    public func uploadSendFile(
        sendID: String,
        fileID: String,
        fileURL: URL,
        encryptedFileName: String? = nil,
        uploadURL: URL? = nil,
        uploadType: FileUploadType = .direct,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        switch uploadType {
        case .direct:
            let url = try environment.apiURL(pathComponents: ["sends", sendID, "file", fileID])
            try await performAuthenticatedMultipartUpload(
                url: url,
                fileURL: fileURL,
                fileName: encryptedFileName ?? "data",
                accountID: accountID,
                lease: lease
            )
        case .azure:
            guard let uploadURL else {
                throw NetworkingError.invalidServerURL
            }
            // Validate full (scheme, host, port) origin so private homelab proxy headers and SPKI
            // pinning are strictly scoped to the configured Bitwarden server origin.
            let (validated, isSameOrigin) = try environment.validateDownloadURL(uploadURL)
            var request = makeRequest(
                url: validated,
                method: "PUT",
                contentType: "application/octet-stream",
                includeCustomHeaders: isSameOrigin
            )
            request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
            let (data, response) = try await transport.uploadFile(
                request,
                fileURL: fileURL,
                applyServerPin: isSameOrigin
            )
            try validateHTTPStatus(response, data: data)
        }
    }

    /// Updates a Send (`PUT /api/sends/{id}`).
    public func updateSend(
        id: String,
        request requestBody: SendRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        let url = try environment.apiURL(pathComponents: ["sends", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Removes the password from a Send (`PUT /api/sends/{id}/remove-password`).
    public func removeSendPassword(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        let url = try environment.apiURL(pathComponents: ["sends", id, "remove-password"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            accountID: accountID,
            lease: lease
        )
    }

    /// Deletes a Send (`DELETE /api/sends/{id}`).
    public func deleteSend(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["sends", id])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            lease: lease
        )
    }

    // MARK: - Attachments

    /// Initiates attachment upload (`POST /api/ciphers/{id}/attachment/v2`).
    public func createAttachment(
        cipherID: String,
        request requestBody: AttachmentUploadRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> AttachmentUploadResponse {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", "v2"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Uploads an encrypted cipher attachment (`POST /api/ciphers/{id}/attachment/{attachmentID}`
    /// for direct upload, or `PUT` to validated Azure URL).
    public func uploadAttachment(
        cipherID: String,
        attachmentID: String,
        fileURL: URL,
        uploadURL: URL? = nil,
        uploadType: FileUploadType = .direct,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        switch uploadType {
        case .direct:
            let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
            try await performAuthenticatedMultipartUpload(
                url: url,
                fileURL: fileURL,
                accountID: accountID,
                lease: lease
            )
        case .azure:
            guard let uploadURL else {
                throw NetworkingError.invalidServerURL
            }
            // Validate full (scheme, host, port) origin so private homelab proxy headers and SPKI
            // pinning are strictly scoped to the configured Bitwarden server origin.
            let (validated, isSameOrigin) = try environment.validateDownloadURL(uploadURL)
            var request = makeRequest(
                url: validated,
                method: "PUT",
                contentType: "application/octet-stream",
                includeCustomHeaders: isSameOrigin
            )
            request.setValue("BlockBlob", forHTTPHeaderField: "x-ms-blob-type")
            let (data, response) = try await transport.uploadFile(
                request,
                fileURL: fileURL,
                applyServerPin: isSameOrigin
            )
            try validateHTTPStatus(response, data: data)
        }
    }

    /// Fetches download metadata for an attachment (`GET /api/ciphers/{cipherID}/attachment/{attachmentID}`).
    public func attachmentDownloadInfo(
        cipherID: String,
        attachmentID: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> AttachmentDownloadInfo {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            lease: lease
        )
    }

    /// Streams encrypted attachment bytes from a server-issued download URL directly to
    /// `destinationURL`, enforcing same-origin pinning/headers or cross-origin SSRF restrictions
    /// and a strict `maximumBytes` ceiling.
    public func downloadAttachment(
        from rawURL: URL,
        to destinationURL: URL,
        maximumBytes: Int
    ) async throws {
        let (validatedURL, isSameOrigin) = try environment.validateDownloadURL(rawURL)
        let request = makeRequest(
            url: validatedURL,
            method: "GET",
            includeCustomHeaders: isSameOrigin
        )
        let response = try await transport.downloadToFile(
            request,
            destinationURL: destinationURL,
            applyServerPin: isSameOrigin,
            maximumResponseBytes: maximumBytes
        )
        try validateHTTPStatus(response, data: Data())
    }

    /// Deletes an attachment (`DELETE /api/ciphers/{cipherID}/attachment/{attachmentID}`).
    public func deleteAttachment(
        cipherID: String,
        attachmentID: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let url = try environment.apiURL(pathComponents: ["ciphers", cipherID, "attachment", attachmentID])
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            accountID: accountID,
            lease: lease
        )
    }

    // MARK: - Account Security (2FA, Device Approval, Emergency Access)

    /// Lists configured two-factor providers (`GET /api/two-factor`).
    public func twoFactorProviders(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [TwoFactorProviderResponse] {
        let url = try environment.apiURL(pathComponents: ["two-factor"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            lease: lease
        )
    }

    /// Verifies identity to retrieve two-factor provider setup details (`POST /api/two-factor/get-<provider>`).
    public func verifyTwoFactor(
        provider: TwoFactorProvider = .authenticator,
        request requestBody: TwoFactorVerifyRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> TwoFactorProviderSetupResponse {
        let endpointSegment: String
        switch provider {
        case .authenticator:
            endpointSegment = "get-authenticator"
        case .email:
            endpointSegment = "get-email"
        case .duo, .organizationDuo:
            endpointSegment = "get-duo"
        case .yubikey:
            endpointSegment = "get-yubi"
        case .webAuthn, .u2f:
            endpointSegment = "get-webauthn"
        case .remember:
            throw NetworkingError.invalidPathComponent("remember")
        }

        let url = try environment.apiURL(pathComponents: ["two-factor", endpointSegment])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Enables or updates TOTP authenticator 2FA (`PUT /api/two-factor/authenticator`).
    public func enableAuthenticator(
        _ requestBody: TwoFactorAuthenticatorRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> TwoFactorProviderSetupResponse {
        let url = try environment.apiURL(pathComponents: ["two-factor", "authenticator"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Disables a two-factor provider (`DELETE /api/two-factor/<provider>`).
    public func disableTwoFactor(
        _ requestBody: TwoFactorDisableRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> TwoFactorProviderResponse {
        let pathComponents: [String]
        switch requestBody.type {
        case .authenticator:
            pathComponents = ["two-factor", "authenticator"]
        case .email:
            pathComponents = ["two-factor", "email"]
        case .duo, .organizationDuo:
            pathComponents = ["two-factor", "duo"]
        case .yubikey:
            pathComponents = ["two-factor", "yubikey"]
        case .webAuthn, .u2f:
            pathComponents = ["two-factor", "webauthn", "all"]
        case .remember:
            throw NetworkingError.invalidPathComponent("remember")
        }
        let url = try environment.apiURL(pathComponents: pathComponents)
        let body = try encodeJSON(requestBody)
        // Modern Vaultwarden returns HTTP 200 with an empty body on `DELETE /api/two-factor/<provider>`.
        try await performAuthenticatedVoid(
            url: url,
            method: "DELETE",
            body: body,
            accountID: accountID,
            lease: lease
        )
        return TwoFactorProviderResponse(enabled: false, type: requestBody.type)
    }

    /// Retrieves the account's two-factor recovery code (`POST /api/two-factor/get-recover`).
    public func twoFactorRecoveryCode(
        _ requestBody: TwoFactorVerifyRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> TwoFactorRecoveryCodeResponse {
        let url = try environment.apiURL(pathComponents: ["two-factor", "get-recover"])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Lists pending login-with-device requests (`GET /api/auth-requests/pending`).
    public func deviceApprovalPending(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [DeviceApprovalResponse] {
        let url = try environment.apiURL(pathComponents: ["auth-requests", "pending"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            lease: lease
        )
    }

    /// Approves or denies a login-with-device request (`PUT /api/auth-requests/{id}`).
    public func respondDeviceApproval(
        id: String,
        request requestBody: DeviceApprovalResponseRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> DeviceApprovalResponse {
        let url = try environment.apiURL(pathComponents: ["auth-requests", id])
        let body = try encodeJSON(requestBody)
        return try await performAuthenticatedJSON(
            url: url,
            method: "PUT",
            body: body,
            accountID: accountID,
            lease: lease
        )
    }

    /// Lists trusted emergency contacts configured on this account (`GET /api/emergency-access/trusted`).
    public func emergencyAccessTrusted(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [EmergencyAccessGranteeResponse] {
        let url = try environment.apiURL(pathComponents: ["emergency-access", "trusted"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            lease: lease
        )
    }

    /// Lists emergency access grants received from other accounts (`GET /api/emergency-access/granted`).
    public func emergencyAccessGranted(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [EmergencyAccessGrantorResponse] {
        let url = try environment.apiURL(pathComponents: ["emergency-access", "granted"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            lease: lease
        )
    }

    /// Views an approved grantor's emergency access vault (`POST /api/emergency-access/{id}/view`).
    public func emergencyAccessView(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> EmergencyAccessViewResponse {
        let url = try environment.apiURL(pathComponents: ["emergency-access", id, "view"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "POST",
            accountID: accountID,
            lease: lease
        )
    }

    // MARK: - Authenticated Execution Helpers

    private func performAuthenticatedJSON<Response: Decodable & Sendable>(
        url: URL,
        method: String,
        body: Data? = nil,
        accountID: String,
        lease: AccountSessionLease,
        isCipherCreate: Bool = false,
        allowRetryOn401: Bool = true
    ) async throws -> Response {
        let transport = self.transport
        let handler = self.refreshHandler
        let customHeaders = self.environment.customHeaders
        let data = try await authMiddleware.executeAuthenticated(
            accountID: accountID,
            expectedLease: lease,
            allowRetryOn401: allowRetryOn401,
            refreshHandler: handler
        ) { bearer in
            var request = Self.buildRequest(
                url: url,
                method: method,
                contentType: body != nil ? "application/json" : nil,
                body: body,
                customHeaders: customHeaders
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await transport.perform(request, isCipherCreate: isCipherCreate)
            try Self.checkHTTPStatus(response, data: data)
            return data
        }
        return try await decodeJSON(Response.self, from: data)
    }

    private func performAuthenticatedList<Element: Decodable & Sendable>(
        url: URL,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [Element] {
        let envelope: ListResponse<Element> = try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            lease: lease
        )
        if let token = envelope.continuationToken, !token.isEmpty {
            throw NetworkingError.paginationUnsupported
        }
        return envelope.data
    }

    private func performAuthenticatedVoid(
        url: URL,
        method: String,
        body: Data? = nil,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let transport = self.transport
        let handler = self.refreshHandler
        let customHeaders = self.environment.customHeaders
        _ = try await authMiddleware.executeAuthenticated(
            accountID: accountID,
            expectedLease: lease,
            allowRetryOn401: true,
            refreshHandler: handler
        ) { bearer in
            var request = Self.buildRequest(
                url: url,
                method: method,
                contentType: body != nil ? "application/json" : nil,
                body: body,
                customHeaders: customHeaders
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await transport.perform(request)
            try Self.checkHTTPStatus(response, data: data)
        }
    }

    private func performAuthenticatedMultipartUpload(
        url: URL,
        fileURL: URL,
        fileName: String = "data",
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        let boundary = "OpenVault-\(UUID().uuidString)"
        let multipartURL = try Self.writeMultipartTempFile(
            from: fileURL,
            boundary: boundary,
            fileName: fileName
        )
        defer {
            try? FileManager.default.removeItem(at: multipartURL)
        }

        let transport = self.transport
        let handler = self.refreshHandler
        let customHeaders = self.environment.customHeaders
        _ = try await authMiddleware.executeAuthenticated(
            accountID: accountID,
            expectedLease: lease,
            allowRetryOn401: true,
            refreshHandler: handler
        ) { bearer in
            var request = Self.buildRequest(
                url: url,
                method: "POST",
                contentType: "multipart/form-data; boundary=\(boundary)",
                customHeaders: customHeaders
            )
            request.setValue("Bearer \(bearer)", forHTTPHeaderField: "Authorization")
            let (data, response) = try await transport.uploadFile(request, fileURL: multipartURL)
            try Self.checkHTTPStatus(response, data: data)
        }
    }

    // MARK: - Request / Response Utilities

    /// Returns `true` when `url` targets the same host as the configured Bitwarden API or base URL
    /// so SPKI certificate pinning remains enforced for same-origin upload targets.
    static func shouldApplyServerPin(for url: URL, environment: ServerEnvironment) -> Bool {
        guard let targetHost = normalizedHost(url) else { return false }
        let serverHosts = [environment.apiBaseURL, environment.baseURL].compactMap(normalizedHost)
        return serverHosts.contains(targetHost)
    }

    private static func normalizedHost(_ url: URL) -> String? {
        guard var host = url.host?.lowercased(), !host.isEmpty else { return nil }
        if host.hasSuffix(".") {
            host.removeLast()
        }
        return host.isEmpty ? nil : host
    }

    private func makeRequest(
        url: URL,
        method: String,
        contentType: String? = nil,
        body: Data? = nil,
        includeCustomHeaders: Bool = true
    ) -> URLRequest {
        Self.buildRequest(
            url: url,
            method: method,
            contentType: contentType,
            body: body,
            customHeaders: includeCustomHeaders ? environment.customHeaders : [:]
        )
    }

    private static func buildRequest(
        url: URL,
        method: String,
        contentType: String? = nil,
        body: Data? = nil,
        customHeaders: [String: String] = [:]
    ) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.httpShouldHandleCookies = false
        request.cachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        #if os(iOS)
        request.setValue("mobile", forHTTPHeaderField: "Bitwarden-Client-Name")
        #else
        request.setValue("desktop", forHTTPHeaderField: "Bitwarden-Client-Name")
        #endif
        request.setValue("2025.12.0", forHTTPHeaderField: "Bitwarden-Client-Version")
        if let contentType {
            request.setValue(contentType, forHTTPHeaderField: "Content-Type")
        }
        ServerEnvironment.applyCustomHeaders(customHeaders, to: &request)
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

    /// Decodes JSON off `BitwardenAPIClient`'s actor executor on the cooperative concurrent pool
    /// so parsing multi-MB `SyncResponse` payloads never blocks concurrent API calls.
    private nonisolated func decodeJSON<T: Decodable & Sendable>(_ type: T.Type, from data: Data) async throws -> T {
        do {
            return try BitwardenJSON.decoder(preservingSyncScopes: T.self == SyncResponse.self).decode(T.self, from: data)
        } catch {
            throw NetworkingError.decodingFailed(String(describing: error))
        }
    }

    private func validateHTTPStatus(
        _ response: HTTPURLResponse,
        data: Data,
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        try Self.checkHTTPStatus(
            response,
            data: data,
            parseTwoFactorChallenge: parseTwoFactorChallenge,
            treatInvalidGrantAsUnauthorized: treatInvalidGrantAsUnauthorized
        )
    }

    private static func checkHTTPStatus(
        _ response: HTTPURLResponse,
        data: Data,
        parseTwoFactorChallenge: Bool = false,
        treatInvalidGrantAsUnauthorized: Bool = false
    ) throws {
        let status = response.statusCode
        if (200...299).contains(status) {
            return
        }

        if parseTwoFactorChallenge,
           status == 400,
           let twoFactorError = parseTwoFactorError(from: data) {
            throw twoFactorError
        }

        let extractedMessage = extractErrorMessage(from: data)
        if status == 401 {
            throw NetworkingError.unauthorized(message: extractedMessage)
        }

        if treatInvalidGrantAsUnauthorized,
           status == 400,
           isInvalidGrantError(from: data) {
            throw NetworkingError.unauthorized(message: extractedMessage)
        }

        let retryAfter = parseRetryAfter(from: response)
        throw NetworkingError.httpStatus(status, message: extractedMessage, retryAfter: retryAfter)
    }

    private static func parseTwoFactorError(from data: Data) -> NetworkingError? {
        guard !data.isEmpty,
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return nil
        }
        let folded = Dictionary(
            json.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        guard let rawProviders = folded["twofactorproviders"] as? [Any], !rawProviders.isEmpty else {
            return nil
        }

        var providers: [TwoFactorProvider] = []
        for entry in rawProviders {
            if let intVal = entry as? Int, let provider = TwoFactorProvider(rawValue: intVal) {
                providers.append(provider)
            } else if let strVal = entry as? String,
                      let intVal = Int(strVal),
                      let provider = TwoFactorProvider(rawValue: intVal) {
                providers.append(provider)
            }
        }
        guard !providers.isEmpty else { return nil }

        var details: [String: String] = [:]
        if let providers2 = folded["twofactorproviders2"] as? [String: Any] {
            for (providerKey, rawValue) in providers2 {
                // Preserve the full WebAuthn (`"7"`) challenge payload intact so nested
                // `allowCredentials` arrays and provider-scoped keys are never lost or clobbered.
                if providerKey == String(TwoFactorProvider.webAuthn.rawValue),
                   let jsonPayload = stringifyJSONValue(rawValue) {
                    details[WebAuthnTwoFactorChallenge.rawPayloadDetailKey] = jsonPayload
                }
                if let dict = rawValue as? [String: Any] {
                    for (k, v) in dict {
                        if let str = stringifyJSONValue(v) {
                            details[k] = str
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
        let folded = Dictionary(
            json.map { ($0.key.lowercased(), $0.value) },
            uniquingKeysWith: { first, _ in first }
        )
        return (folded["error"] as? String)?.lowercased() == "invalid_grant"
    }

    private static func extractErrorMessage(from data: Data) -> String? {
        guard !data.isEmpty else { return nil }
        if let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            let folded = Dictionary(
                json.map { ($0.key.lowercased(), $0.value) },
                uniquingKeysWith: { first, _ in first }
            )
            if let errorModel = folded["errormodel"] as? [String: Any] {
                let modelFolded = Dictionary(
                    errorModel.map { ($0.key.lowercased(), $0.value) },
                    uniquingKeysWith: { first, _ in first }
                )
                if let msg = modelFolded["message"] as? String, !msg.isEmpty {
                    return msg
                }
            }
            for key in ["message", "error_description", "exceptionmessage", "error"] {
                if let msg = folded[key] as? String, !msg.isEmpty {
                    return msg
                }
            }
        }
        return nil
    }

    private static func parseRetryAfter(from response: HTTPURLResponse) -> TimeInterval? {
        guard let raw = response.value(forHTTPHeaderField: "Retry-After")?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        if let seconds = TimeInterval(raw) {
            return max(0, seconds)
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        if let date = formatter.date(from: raw) {
            return max(0, date.timeIntervalSinceNow)
        }
        return nil
    }

    private static func clientID(for device: DeviceMetadata) -> String {
        device.type == DeviceMetadata.DeviceType.iOS ? "mobile" : "desktop"
    }

    private static let formURLEncodeAllowed: CharacterSet = {
        var set = CharacterSet.alphanumerics
        set.insert(charactersIn: "-._~")
        return set
    }()

    static func formURLEncoded(_ fields: [(String, String)]) -> Data {
        let encoded = fields.map { key, value in
            let k = key.addingPercentEncoding(withAllowedCharacters: formURLEncodeAllowed) ?? key
            let v = value.addingPercentEncoding(withAllowedCharacters: formURLEncodeAllowed) ?? value
            return "\(k)=\(v)"
        }.joined(separator: "&")
        return Data(encoded.utf8)
    }

    private static func writeMultipartTempFile(
        from fileURL: URL,
        boundary: String,
        fileName: String = "data"
    ) throws -> URL {
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-upload-\(UUID().uuidString).multipart")
        let restrictedAttributes: [FileAttributeKey: Any] = [
            .posixPermissions: NSNumber(value: Int16(0o600)),
        ]
        guard FileManager.default.createFile(
            atPath: tempURL.path,
            contents: nil,
            attributes: restrictedAttributes
        ) else {
            throw NetworkingError.encodingFailed("Unable to create temporary multipart upload file.")
        }
        try? FileManager.default.setAttributes(restrictedAttributes, ofItemAtPath: tempURL.path)

        do {
            let output = try FileHandle(forWritingTo: tempURL)
            defer { try? output.close() }

            let input = try FileHandle(forReadingFrom: fileURL)
            defer { try? input.close() }

            let safeFileName = fileName
                .replacingOccurrences(of: "\\", with: "\\\\")
                .replacingOccurrences(of: "\"", with: "\\\"")
                .replacingOccurrences(of: "\r", with: "")
                .replacingOccurrences(of: "\n", with: "")
            let header = "--\(boundary)\r\nContent-Disposition: form-data; name=\"data\"; filename=\"\(safeFileName)\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            try output.write(contentsOf: Data(header.utf8))

            let chunkSize = 64 * 1024
            while true {
                let chunk = try input.read(upToCount: chunkSize)
                guard let chunk, !chunk.isEmpty else { break }
                try output.write(contentsOf: chunk)
            }

            let footer = "\r\n--\(boundary)--\r\n"
            try output.write(contentsOf: Data(footer.utf8))
            return tempURL
        } catch {
            try? FileManager.default.removeItem(at: tempURL)
            throw NetworkingError.encodingFailed(String(describing: error))
        }
    }
}
