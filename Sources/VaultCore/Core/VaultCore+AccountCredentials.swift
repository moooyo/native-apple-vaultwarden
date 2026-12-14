import Foundation
import VaultAutoFillEngine
import VaultCoreAPI
import VaultPrimitives

extension VaultContainer {
    private static let minimumMasterPasswordLength = 8
    private static let maximumPBKDF2Iterations = 2_000_000
    private static let validArgon2IterationsRange = 1...10
    private static let validArgon2MemoryMiBRange = 15...1024
    private static let validArgon2ParallelismRange = 1...16

    // MARK: - In-App Master Password Change & KDF Upgrade

    /// Changes the unlocked account's master password on the server (`POST /api/accounts/password`),
    /// re-wrapping the existing 64-byte `UserKey` under the new stretched master key without
    /// re-encrypting vault items, updating local SQLCipher metadata, and silently refreshing OAuth tokens.
    public func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult {
        try await requireUnlocked(accountID: accountID)
        guard newPassword.count >= Self.minimumMasterPasswordLength else {
            throw VaultCoreError.invalidInput(
                "New master password must be at least \(Self.minimumMasterPasswordLength) characters."
            )
        }
        guard newPassword != currentPassword else {
            throw VaultCoreError.invalidInput("New master password must be different from your current password.")
        }

        let normalizedHint: String? = {
            let trimmed = (hint ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? nil : trimmed
        }()
        if let normalizedHint, normalizedHint.localizedCaseInsensitiveContains(newPassword) {
            throw VaultCoreError.invalidInput("Password hint must not contain your master password.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let (kdfParameters, email, _, _, _) = try await loadUnlockMaterials(for: accountRow)

        let currentHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: currentPassword
        )
        try await requireUnlocked(accountID: accountID)

        let (newHash, newStretchedKey): (String, SymmetricCryptoKey) = try await computePool.run {
            let newMasterKey = try KDF.deriveMasterKey(
                password: newPassword,
                email: email,
                parameters: kdfParameters
            )
            let hash = try KDF.masterPasswordHash(
                masterKey: newMasterKey,
                password: newPassword,
                purpose: .serverAuthorization
            )
            let stretched = KeyStretch.stretchMasterKey(newMasterKey)
            return (hash, stretched)
        }
        defer { newStretchedKey.erase() }

        try await requireUnlocked(accountID: accountID)
        let newProtectedUserKey: EncString
        do {
            newProtectedUserKey = try await keyring.wrapUserKey(
                accountID: accountID,
                using: newStretchedKey
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        do {
            try await client.changeMasterPassword(
                ChangeMasterPasswordRequest(
                    masterPasswordHash: currentHash,
                    newMasterPasswordHash: newHash,
                    masterPasswordHint: normalizedHint,
                    key: newProtectedUserKey.stringValue
                ),
                accountID: accountID,
                lease: lease
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        try await requireUnlocked(accountID: accountID)
        let updatedRow = AccountRow(
            id: accountRow.id,
            email: accountRow.email,
            serverURL: accountRow.serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL,
            kdfType: accountRow.kdfType,
            kdfIterations: accountRow.kdfIterations,
            kdfMemory: accountRow.kdfMemory,
            kdfParallelism: accountRow.kdfParallelism,
            revisionDate: accountRow.revisionDate,
            securityStamp: accountRow.securityStamp,
            encUserKey: newProtectedUserKey.stringValue,
            encPrivateKey: accountRow.encPrivateKey
        )
        try await mutationCoordinator.run { [database] in
            try await database.upsertAccount(updatedRow)
        }

        let sessionRequiresReauth = await silentlyRefreshTokensAfterCredentialChange(
            accountID: accountID,
            email: email,
            newMasterPasswordHash: newHash,
            client: client,
            lease: lease
        )

        let sessionRow = try? await database.session(accountID: accountID)
        let accountInfo = try await buildAccountInfo(accountRow: updatedRow, sessionRow: sessionRow)
        return AccountCredentialChangeResult(
            account: accountInfo,
            sessionRequiresReauth: sessionRequiresReauth
        )
    }

    /// Updates the unlocked account's KDF algorithm and parameters (`POST /api/accounts/kdf`),
    /// such as upgrading PBKDF2-SHA256 to Argon2id, re-wrapping the live 64-byte `UserKey`
    /// under the newly derived stretched master key, persisting updated local KDF metadata,
    /// and silently refreshing OAuth tokens.
    public func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        try await requireUnlocked(accountID: accountID)
        try Self.validateTargetKdfParameters(newParameters)

        let accountRow = try await requireAccountRow(accountID: accountID)
        let (currentKDF, email, _, _, _) = try await loadUnlockMaterials(for: accountRow)
        guard newParameters != currentKDF else {
            throw VaultCoreError.invalidInput("The selected KDF settings are already active on this account.")
        }

        let currentHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)

        let (newHash, newStretchedKey): (String, SymmetricCryptoKey) = try await computePool.run {
            let newMasterKey = try KDF.deriveMasterKey(
                password: masterPassword,
                email: email,
                parameters: newParameters
            )
            let hash = try KDF.masterPasswordHash(
                masterKey: newMasterKey,
                password: masterPassword,
                purpose: .serverAuthorization
            )
            let stretched = KeyStretch.stretchMasterKey(newMasterKey)
            return (hash, stretched)
        }
        defer { newStretchedKey.erase() }

        try await requireUnlocked(accountID: accountID)
        let newProtectedUserKey: EncString
        do {
            newProtectedUserKey = try await keyring.wrapUserKey(
                accountID: accountID,
                using: newStretchedKey
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let kdfTypeRaw: Int
        let kdfIterations: Int
        let kdfMemory: Int?
        let kdfParallelism: Int?
        switch newParameters {
        case .pbkdf2(let iterations):
            kdfTypeRaw = KdfType.pbkdf2.rawValue
            kdfIterations = iterations
            kdfMemory = nil
            kdfParallelism = nil
        case .argon2id(let iterations, let memoryMiB, let parallelism):
            kdfTypeRaw = KdfType.argon2id.rawValue
            kdfIterations = iterations
            kdfMemory = memoryMiB
            kdfParallelism = parallelism
        }

        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        let normalizedSalt = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let kdfSpec = KDFSpecPayload(
            kdfType: kdfTypeRaw,
            iterations: kdfIterations,
            memory: kdfMemory,
            parallelism: kdfParallelism
        )
        do {
            try await client.changeKDF(
                ChangeKDFRequest(
                    masterPasswordHash: currentHash,
                    authenticationData: KDFAuthenticationDataPayload(
                        kdf: kdfSpec,
                        masterPasswordAuthenticationHash: newHash,
                        salt: normalizedSalt
                    ),
                    unlockData: KDFUnlockDataPayload(
                        kdf: kdfSpec,
                        masterKeyWrappedUserKey: newProtectedUserKey.stringValue,
                        salt: normalizedSalt
                    )
                ),
                accountID: accountID,
                lease: lease
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        try await requireUnlocked(accountID: accountID)
        let updatedRow = AccountRow(
            id: accountRow.id,
            email: accountRow.email,
            serverURL: accountRow.serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL,
            kdfType: kdfTypeRaw,
            kdfIterations: kdfIterations,
            kdfMemory: kdfMemory,
            kdfParallelism: kdfParallelism,
            revisionDate: accountRow.revisionDate,
            securityStamp: accountRow.securityStamp,
            encUserKey: newProtectedUserKey.stringValue,
            encPrivateKey: accountRow.encPrivateKey
        )
        try await mutationCoordinator.run { [database] in
            try await database.upsertAccount(updatedRow)
        }

        let sessionRequiresReauth = await silentlyRefreshTokensAfterCredentialChange(
            accountID: accountID,
            email: email,
            newMasterPasswordHash: newHash,
            client: client,
            lease: lease
        )

        let sessionRow = try? await database.session(accountID: accountID)
        let accountInfo = try await buildAccountInfo(accountRow: updatedRow, sessionRow: sessionRow)
        return AccountCredentialChangeResult(
            account: accountInfo,
            sessionRequiresReauth: sessionRequiresReauth
        )
    }

    // MARK: - Private Helpers

    private static func validateTargetKdfParameters(_ parameters: KdfParameters) throws {
        switch parameters {
        case .pbkdf2(let iterations):
            guard iterations >= KDF.recommendedPBKDF2Iterations,
                  iterations <= maximumPBKDF2Iterations else {
                throw VaultCoreError.invalidInput(
                    "PBKDF2 iterations must be between \(KDF.recommendedPBKDF2Iterations) and \(maximumPBKDF2Iterations)."
                )
            }
        case .argon2id(let iterations, let memoryMiB, let parallelism):
            guard validArgon2IterationsRange.contains(iterations) else {
                throw VaultCoreError.invalidInput("Argon2id iterations must be between 1 and 10.")
            }
            guard validArgon2MemoryMiBRange.contains(memoryMiB) else {
                throw VaultCoreError.invalidInput("Argon2id memory must be between 15 and 1024 MiB.")
            }
            guard validArgon2ParallelismRange.contains(parallelism) else {
                throw VaultCoreError.invalidInput("Argon2id parallelism must be between 1 and 16.")
            }
        }
    }

    /// Re-acquires fresh OAuth access & refresh tokens using `newMasterPasswordHash` because
    /// Bitwarden/Vaultwarden rotates `security_stamp` upon master password or KDF changes.
    /// Returns `true` if re-authentication requires user interaction (e.g. active 2FA without a remembered token).
    private func silentlyRefreshTokensAfterCredentialChange(
        accountID: String,
        email: String,
        newMasterPasswordHash: String,
        client: BitwardenAPIClient,
        lease: AccountSessionLease
    ) async -> Bool {
        let rememberedToken = try? await sessionTokenStore.rememberedDevice(accountID: accountID)
        let twoFactor: TwoFactorLoginRequest? = rememberedToken.flatMap { token -> TwoFactorLoginRequest? in
            let trimmed = token.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return nil }
            return TwoFactorLoginRequest(provider: .remember, token: trimmed, remember: true)
        }

        do {
            let tokenResponse = try await client.passwordToken(
                email: email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                masterPasswordHash: newMasterPasswordHash,
                device: configuration.deviceMetadata,
                twoFactor: twoFactor
            )
            let grant = AccessGrant(
                token: tokenResponse.accessToken,
                expiresIn: TimeInterval(tokenResponse.expiresIn)
            )
            await authMiddleware.installGrant(
                accountID: accountID,
                lease: lease,
                grant: grant
            )
            if let refresh = tokenResponse.refreshToken, !refresh.isEmpty {
                try? await sessionTokenStore.setRefreshToken(
                    refresh,
                    accountID: accountID,
                    sessionID: lease.sessionID
                )
            }
            if let newRemembered = tokenResponse.twoFactorToken, !newRemembered.isEmpty {
                try? await sessionTokenStore.setRememberedDevice(newRemembered, accountID: accountID)
            }
            return false
        } catch {
            // Security stamp rotated and silent re-auth failed (e.g. 2FA required).
            // Revoke stale access grant so the next sync surfaces a clean re-auth prompt.
            await authMiddleware.revoke(accountID: accountID)
            return true
        }
    }
}
