import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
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

        // Canonical display order: Authenticator, WebAuthn, Email, YubiKey, Duo.
        let order: [TwoFactorProvider] = [.authenticator, .webAuthn, .email, .yubikey, .duo]
        let byType = Dictionary(uniqueKeysWithValues: responses.map { ($0.type, $0.enabled) })

        var results: [TwoFactorProviderStatus] = order.map { provider in
            TwoFactorProviderStatus(provider: provider, enabled: byType[provider] ?? false)
        }
        // Append any extra server-reported enabled providers not in the standard list.
        for response in responses where !order.contains(response.type) && response.type != .remember {
            if response.enabled {
                results.append(TwoFactorProviderStatus(provider: response.type, enabled: true))
            }
        }
        return results
    }

    /// Verifies `masterPassword` and retrieves the account's TOTP authenticator setup key
    /// (`POST /api/two-factor/get-authenticator`), returning the Base32 key and canonical
    /// `otpauth://totp/...` URI for QR rendering.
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

        let rawKey = (setup.key ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawKey.isEmpty else {
            throw VaultCoreError.invalidInput("Server did not return a TOTP authenticator secret key.")
        }

        let email = (accountRow.email ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let issuer = Self.issuerLabel(for: accountRow.serverURL)
        let otpauthURI = Self.makeAuthenticatorOtpauthURI(
            secretKey: rawKey,
            email: email,
            issuer: issuer
        )

        return AuthenticatorTwoFactorSetup(
            enabled: setup.enabled,
            secretKey: rawKey,
            otpauthURI: otpauthURI,
            userVerificationToken: setup.userVerificationToken
        )
    }

    /// Confirms and enables TOTP authenticator 2FA (`PUT /api/two-factor/authenticator`).
    public func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String,
        userVerificationToken: String? = nil
    ) async throws {
        try await requireUnlocked(accountID: accountID)
        let normalizedKey = secretKey.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedKey.isEmpty else {
            throw VaultCoreError.invalidInput("Authenticator secret key is required.")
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
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        do {
            let response = try await client.enableAuthenticator(
                TwoFactorAuthenticatorRequest(
                    token: normalizedCode,
                    key: normalizedKey,
                    masterPasswordHash: passwordHash,
                    userVerificationToken: userVerificationToken
                ),
                accountID: accountID,
                lease: lease
            )
            guard response.enabled else {
                throw VaultCoreError.invalidInput("Server did not confirm authenticator activation.")
            }
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    /// Disables a configured two-factor provider (`POST /api/two-factor/disable`).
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
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)

        do {
            // Obtain fresh `userVerificationToken` (and current `key` for authenticator) required
            // by modern Bitwarden/Vaultwarden `DELETE /api/two-factor/<provider>` endpoints.
            let verified = try? await client.verifyTwoFactor(
                provider: provider,
                request: TwoFactorVerifyRequest(masterPasswordHash: passwordHash),
                accountID: accountID,
                lease: lease
            )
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
    private func deriveVerifiedServerMasterPasswordHash(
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

    private static func makeAuthenticatorOtpauthURI(
        secretKey: String,
        email: String,
        issuer: String
    ) -> String {
        let label = email.isEmpty ? issuer : "\(issuer):\(email)"
        var components = URLComponents()
        components.scheme = "otpauth"
        components.host = "totp"
        components.path = "/\(label)"
        components.queryItems = [
            URLQueryItem(name: "secret", value: secretKey),
            URLQueryItem(name: "issuer", value: issuer),
            URLQueryItem(name: "algorithm", value: "SHA1"),
            URLQueryItem(name: "digits", value: "6"),
            URLQueryItem(name: "period", value: "30"),
        ]
        return components.url?.absoluteString
            ?? "otpauth://totp/\(label)?secret=\(secretKey)&issuer=\(issuer)&digits=6&period=30"
    }
}
