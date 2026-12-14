import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    private static let authenticatorUVTLifetime: TimeInterval = 5 * 60

    // MARK: - In-App Two-Factor Management

    /// Lists configured two-factor authentication providers for an unlocked account
    /// (`GET /api/two-factor`).
    public func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] {
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let responses: [TwoFactorProviderResponse]
        do {
            responses = try await client.twoFactorProviders(accountID: accountID, lease: lease)
        } catch {
            throw VaultCoreError.map(error)
        }
        try await requireUnlocked(accountID: accountID)

        // Canonical display order: Authenticator, WebAuthn, Email, YubiKey, Duo.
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

    /// Verifies `masterPassword` and retrieves the account's TOTP authenticator setup key
    /// (`POST /api/two-factor/get-authenticator`), retaining any server `userVerificationToken`
    /// strictly inside `AccountRuntime` (never crossing XPC) and returning the Base32 key plus
    /// canonical `otpauth://totp/...` URI for QR rendering.
    public func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        // Re-verify unlock state after slow KDF await so concurrent lock cannot resurrect a lease.
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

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
        try await requireUnlocked(accountID: accountID)

        let rawKey = String((setup.key ?? "").filter { !$0.isWhitespace }).uppercased()
        guard !rawKey.isEmpty,
              let decodedSecret = try? Base32.decode(rawKey),
              !decodedSecret.isEmpty else {
            throw VaultCoreError.invalidInput("Server returned an invalid TOTP authenticator secret key.")
        }

        let issuedAt = now()
        if let uvt = setup.userVerificationToken?.trimmingCharacters(in: .whitespacesAndNewlines),
           !uvt.isEmpty {
            await accountEngine(for: accountID).setPendingAuthenticatorUVT(
                (secretKey: rawKey, token: uvt, issuedAt: issuedAt)
            )
        } else {
            await accountEngine(for: accountID).setPendingAuthenticatorUVT(nil)
        }

        let email = (accountRow.email ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let issuer = Self.issuerLabel(for: accountRow.serverURL)
        let otpauthURI = try Self.makeAuthenticatorOtpauthURI(
            secretKey: rawKey,
            email: email,
            issuer: issuer
        )

        return AuthenticatorTwoFactorSetup(
            enabled: setup.enabled,
            secretKey: rawKey,
            otpauthURI: otpauthURI
        )
    }

    /// Confirms and enables TOTP authenticator 2FA (`PUT /api/two-factor/authenticator`).
    public func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws {
        try await requireUnlocked(accountID: accountID)
        let normalizedKey = String(secretKey.filter { !$0.isWhitespace }).uppercased()
        guard !normalizedKey.isEmpty,
              let decodedSecret = try? Base32.decode(normalizedKey),
              !decodedSecret.isEmpty else {
            throw VaultCoreError.invalidInput("Authenticator secret key is invalid.")
        }
        let normalizedCode = String(verificationCode.filter { !$0.isWhitespace })
        guard normalizedCode.count == 6,
              normalizedCode.allSatisfy(\.isASCII),
              normalizedCode.allSatisfy(\.isNumber) else {
            throw VaultCoreError.invalidInput("Enter a valid 6-digit verification code.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        let cachedUVT: String?
        if let entry = await accountEngine(for: accountID).currentPendingAuthenticatorUVT(),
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
            await accountEngine(for: accountID).setPendingAuthenticatorUVT(nil)
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    /// Disables a configured two-factor provider (`DELETE /api/two-factor/<provider>`).
    public func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {
        try await requireUnlocked(accountID: accountID)
        guard provider != .remember else {
            throw VaultCoreError.invalidInput("Unsupported two-factor provider.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        // Obtain fresh `userVerificationToken` (and current `key` for authenticator) required
        // by modern Bitwarden/Vaultwarden `DELETE /api/two-factor/<provider>` endpoints.
        // Never swallow cancellation, auth, rate-limit, or transport errors.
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
        try await requireUnlocked(accountID: accountID)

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
                await accountEngine(for: accountID).setPendingAuthenticatorUVT(nil)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    /// Retrieves the account's two-factor recovery code (`POST /api/two-factor/get-recover`).
    public func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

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
        try await requireUnlocked(accountID: accountID)

        let code = (response.code ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else {
            throw VaultCoreError.invalidInput(
                "No two-factor recovery code is available yet. Enable at least one 2FA method first."
            )
        }
        return TwoFactorRecoveryCode(code: code)
    }

    // MARK: - Private Helpers

    /// Locally verifies `masterPassword` against the stored `protectedUserKey` (preventing
    /// unnecessary failed server calls on typos) and derives the Bitwarden server authorization
    /// `masterPasswordHash` off the cooperative executor.
    func deriveVerifiedServerMasterPasswordHash(
        accountRow: AccountRow,
        masterPassword: String
    ) async throws -> String {
        guard !masterPassword.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }
        let (kdfParameters, email, protectedUserKey, _, _) = try await loadUnlockMaterials(for: accountRow)

        return try await computePool.run {
            let masterKey: SecretBox
            do {
                masterKey = try KDF.deriveMasterKey(
                    password: masterPassword,
                    email: email,
                    parameters: kdfParameters
                )
            } catch {
                throw VaultCoreError.invalidCredentials
            }

            let stretchedKey = KeyStretch.stretchMasterKey(masterKey)
            defer { stretchedKey.erase() }

            var decryptedUserKey: Data
            do {
                if protectedUserKey.type == .coseEncrypt0_B64 {
                    decryptedUserKey = try COSEEncrypt0.decrypt(protectedUserKey, using: stretchedKey)
                } else {
                    decryptedUserKey = try SymmetricCrypto.decrypt(protectedUserKey, using: stretchedKey)
                }
            } catch {
                throw VaultCoreError.invalidCredentials
            }
            defer { decryptedUserKey.withUnsafeMutableBytes(SecureBytes.erase) }

            guard decryptedUserKey.count == 64, !decryptedUserKey.allSatisfy({ $0 == 0 }) else {
                throw VaultCoreError.invalidCredentials
            }

            do {
                return try KDF.masterPasswordHash(
                    masterKey: masterKey,
                    password: masterPassword,
                    purpose: .serverAuthorization
                )
            } catch {
                throw VaultCoreError.crypto(error.localizedDescription)
            }
        }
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
