import Foundation
import VaultPrimitives
import VaultCoreAPI

/// Dedicated actor managing online-only two-factor authentication settings and ephemeral
/// server `userVerificationToken` JWTs (strictly in-memory, wiped on lock/sign-out).
actor TwoFactorService {
    private static let authenticatorUVTLifetime: TimeInterval = 5 * 60

    private struct PendingUVT {
        let secretKey: String
        let token: String
        let issuedAt: Date
    }

    private let now: @Sendable () -> Date
    private var pendingUVTs: [String: PendingUVT] = [:]

    init(now: @escaping @Sendable () -> Date) {
        self.now = now
    }

    func clearPendingUVT(accountID: String) {
        pendingUVTs.removeValue(forKey: accountID)
    }

    func clearAllPendingUVTs() {
        pendingUVTs.removeAll(keepingCapacity: false)
    }

    func providerStatuses(
        accountID: String,
        lease: AccountSessionLease,
        client: BitwardenAPIClient,
        verifyUnlocked: @Sendable () async throws -> Void
    ) async throws -> [TwoFactorProviderStatus] {
        let responses: [TwoFactorProviderResponse]
        do {
            responses = try await client.twoFactorProviders(accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }
        try await verifyUnlocked()

        let order: [TwoFactorProvider] = [.authenticator, .webAuthn, .email, .yubikey, .duo]
        let byType = Dictionary(
            responses.map { ($0.type, $0.enabled) },
            uniquingKeysWith: { $0 || $1 }
        )

        var results: [TwoFactorProviderStatus] = order.map { provider in
            TwoFactorProviderStatus(provider: provider, enabled: byType[provider] ?? false)
        }
        var seen = Set(order)
        for response in responses where response.enabled && response.type != .remember && !seen.contains(response.type) {
            seen.insert(response.type)
            results.append(TwoFactorProviderStatus(provider: response.type, enabled: true))
        }
        return results
    }

    func beginAuthenticatorSetup(
        accountID: String,
        email: String,
        serverURL: String?,
        passwordHash: String,
        lease: AccountSessionLease,
        client: BitwardenAPIClient,
        verifyUnlocked: @Sendable () async throws -> Void
    ) async throws -> AuthenticatorTwoFactorSetup {
        let setup: TwoFactorProviderSetupResponse
        do {
            setup = try await client.verifyTwoFactor(
                provider: .authenticator,
                request: TwoFactorVerifyRequest(masterPasswordHash: passwordHash),
                accountID: accountID,
                lease: lease
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        try await verifyUnlocked()

        let rawKey = String((setup.key ?? "").filter { !$0.isWhitespace }).uppercased()
        guard !rawKey.isEmpty,
              let decodedSecret = try? Base32.decode(rawKey),
              !decodedSecret.isEmpty else {
            throw VaultCoreError.invalidInput("Server returned an invalid TOTP authenticator secret key.")
        }

        if let uvt = setup.userVerificationToken?.trimmingCharacters(in: .whitespacesAndNewlines),
           !uvt.isEmpty {
            pendingUVTs[accountID] = PendingUVT(secretKey: rawKey, token: uvt, issuedAt: now())
        } else {
            pendingUVTs.removeValue(forKey: accountID)
        }

        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let issuer = Self.issuerLabel(for: serverURL)
        let otpauthURI = try Self.makeAuthenticatorOtpauthURI(
            secretKey: rawKey,
            email: trimmedEmail,
            issuer: issuer
        )

        return AuthenticatorTwoFactorSetup(
            enabled: setup.enabled,
            secretKey: rawKey,
            otpauthURI: otpauthURI
        )
    }

    func enableAuthenticator(
        accountID: String,
        normalizedKey: String,
        normalizedCode: String,
        passwordHash: String,
        lease: AccountSessionLease,
        client: BitwardenAPIClient
    ) async throws {
        let cachedUVT: String?
        if let entry = pendingUVTs[accountID],
           entry.secretKey == normalizedKey,
           now().timeIntervalSince(entry.issuedAt) <= Self.authenticatorUVTLifetime {
            cachedUVT = entry.token
        } else {
            cachedUVT = nil
        }

        do {
            let response = try await client.enableAuthenticator(
                TwoFactorAuthenticatorRequest(
                    token: normalizedCode,
                    key: normalizedKey,
                    masterPasswordHash: passwordHash,
                    userVerificationToken: cachedUVT
                ),
                accountID: accountID,
                lease: lease
            )
            guard response.enabled else {
                throw VaultCoreError.invalidInput("Server did not confirm authenticator activation.")
            }
            pendingUVTs.removeValue(forKey: accountID)
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    func disableProvider(
        accountID: String,
        provider: TwoFactorProvider,
        passwordHash: String,
        lease: AccountSessionLease,
        client: BitwardenAPIClient,
        verifyUnlocked: @Sendable () async throws -> Void
    ) async throws {
        let verified: TwoFactorProviderSetupResponse?
        do {
            verified = try await client.verifyTwoFactor(
                provider: provider,
                request: TwoFactorVerifyRequest(masterPasswordHash: passwordHash),
                accountID: accountID,
                lease: lease
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch let error as NetworkingError {
            if case .httpStatus(let code, _, _) = error, code == 404 || code == 405 {
                verified = nil
            } else {
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        try Task.checkCancellation()
        try await verifyUnlocked()

        do {
            _ = try await client.disableTwoFactor(
                TwoFactorDisableRequest(
                    type: provider,
                    masterPasswordHash: passwordHash,
                    key: verified?.key,
                    userVerificationToken: verified?.userVerificationToken
                ),
                accountID: accountID,
                lease: lease
            )
            if provider == .authenticator {
                pendingUVTs.removeValue(forKey: accountID)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    func recoveryCode(
        accountID: String,
        passwordHash: String,
        lease: AccountSessionLease,
        client: BitwardenAPIClient,
        verifyUnlocked: @Sendable () async throws -> Void
    ) async throws -> TwoFactorRecoveryCode {
        let response: TwoFactorRecoveryCodeResponse
        do {
            response = try await client.twoFactorRecoveryCode(
                TwoFactorVerifyRequest(masterPasswordHash: passwordHash),
                accountID: accountID,
                lease: lease
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        try await verifyUnlocked()

        let code = (response.code ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else {
            throw VaultCoreError.invalidInput(
                "No two-factor recovery code is available yet. Enable at least one 2FA method first."
            )
        }
        return TwoFactorRecoveryCode(code: code)
    }

    private static func issuerLabel(for serverURLString: String?) -> String {
        if let raw = serverURLString,
           let url = URL(string: raw),
           let host = url.host,
           !host.isEmpty {
            return host
        }
        return "OpenVault"
    }

    private static let otpauthLabelAllowed: CharacterSet = {
        var allowed = CharacterSet.urlPathAllowed
        allowed.remove(charactersIn: "/:")
        return allowed
    }()

    private static func makeAuthenticatorOtpauthURI(
        secretKey: String,
        email: String,
        issuer: String
    ) throws -> String {
        let encodedIssuer = issuer.addingPercentEncoding(withAllowedCharacters: otpauthLabelAllowed) ?? "OpenVault"
        let encodedPath: String
        if email.isEmpty {
            encodedPath = "/\(encodedIssuer)"
        } else {
            let encodedEmail = email.addingPercentEncoding(withAllowedCharacters: otpauthLabelAllowed) ?? ""
            encodedPath = encodedEmail.isEmpty ? "/\(encodedIssuer)" : "/\(encodedIssuer):\(encodedEmail)"
        }

        var components = URLComponents()
        components.scheme = "otpauth"
        components.host = "totp"
        components.percentEncodedPath = encodedPath
        components.queryItems = [
            URLQueryItem(name: "secret", value: secretKey),
            URLQueryItem(name: "issuer", value: issuer),
            URLQueryItem(name: "algorithm", value: "SHA1"),
            URLQueryItem(name: "digits", value: "6"),
            URLQueryItem(name: "period", value: "30"),
        ]
        guard let url = components.url else {
            throw VaultCoreError.invalidInput("Unable to encode authenticator setup URI.")
        }
        return url.absoluteString
    }
}
