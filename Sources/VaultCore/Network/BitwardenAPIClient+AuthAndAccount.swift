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

    // MARK: - Authenticated Account Profile

    /// Fetches the authenticated account profile (`GET /api/accounts/profile`).
    public func profile(
        accountID: String,
        generation: UInt64
    ) async throws -> ProfileResponse {
        let url = try environment.apiURL(pathComponents: ["accounts", "profile"])
        return try await performAuthenticatedJSON(
            url: url,
            method: "GET",
            accountID: accountID,
            generation: generation,
            allowRetryOn429: true
        )
    }
}
