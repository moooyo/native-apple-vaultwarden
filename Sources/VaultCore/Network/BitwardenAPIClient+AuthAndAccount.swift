import Foundation
import VaultPrimitives

extension BitwardenAPIClient {
    // MARK: - Unauthenticated Endpoints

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

    // MARK: - Authenticated Account Profile & Credential Management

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
            lease: lease,
            allowRetryOn429: true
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
            lease: lease,
            allowRetryOn401: false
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
            lease: lease,
            allowRetryOn401: false
        )
    }

    // MARK: - Account Security (2FA & Device Approval)

    /// Lists configured two-factor providers (`GET /api/two-factor`).
    public func twoFactorProviders(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> [TwoFactorProviderResponse] {
        let url = try environment.apiURL(pathComponents: ["two-factor"])
        return try await performAuthenticatedList(
            url: url,
            accountID: accountID,
            lease: lease,
            allowRetryOn429: true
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
            lease: lease,
            allowRetryOn401: false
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
            lease: lease,
            allowRetryOn401: false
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
            lease: lease,
            allowRetryOn401: false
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
            lease: lease,
            allowRetryOn429: true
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
}
