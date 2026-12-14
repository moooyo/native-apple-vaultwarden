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
        let sessionActor = sessionActor(for: accountID)
        return try await sessionActor.runSerializedTransition { [self] _ in
            try await self.performChangeMasterPassword(
                accountID: accountID,
                currentPassword: currentPassword,
                newPassword: newPassword,
                hint: hint
            )
        }
    }

    private func performChangeMasterPassword(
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

        let (newHash, newStretchedKey): (String, SymmetricCryptoKey)
        do {
            (newHash, newStretchedKey) = try await computePool.run(accountID: accountID) {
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
        } catch {
            throw VaultCoreError.map(error)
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
        let engine = try await syncEngine(for: accountID)

        // Run the server rotation, SQLCipher commit, and token refresh mutually exclusively with
        // SyncEngine's per-account single-flight sync coordinator so an in-flight full sync can
        // never compare a pre-rotation `profile.key` against the newly committed `encUserKey`.
        return try await engine.runExclusiveWithSync(accountID: accountID) { [self] in
            try await self.commitMasterPasswordRotation(
                accountID: accountID,
                accountRow: accountRow,
                email: email,
                currentHash: currentHash,
                newHash: newHash,
                normalizedHint: normalizedHint,
                newProtectedUserKey: newProtectedUserKey,
                client: client,
                lease: lease
            )
        }
    }

    private func commitMasterPasswordRotation(
        accountID: String,
        accountRow: AccountRow,
        email: String,
        currentHash: String,
        newHash: String,
        normalizedHint: String?,
        newProtectedUserKey: EncString,
        client: BitwardenAPIClient,
        lease: AccountSessionLease
    ) async throws -> AccountCredentialChangeResult {
        // Pause SignalR push before mutating credentials so the server's `PushType::LogOut`
        // broadcast on security-stamp rotation cannot lock the vault mid-commit.
        await stopRealtimePush(accountID: accountID)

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
            if await keyring.isUnlocked(accountID: accountID),
               await accountEngine(for: accountID).currentSessionLease()?.matches(lease) == true {
                await startRealtimePushIfEnabled(accountID: accountID, lease: lease)
            }
            throw VaultCoreError.map(error)
        }

        // Server has committed the new wrapped key: unconditionally persist it to SQLCipher
        // (unless the account was deleted by sign-out) so server and local state never split-brain.
        let kdfTypeRaw = accountRow.kdfType ?? KdfType.pbkdf2.rawValue
        let kdfIterations = accountRow.kdfIterations ?? KDF.recommendedPBKDF2Iterations
        let updatedRow: AccountRow? = try await mutationCoordinator(for: accountID).run { [database] in
            try await database.updateAccountCredentials(
                id: accountRow.id,
                kdfType: kdfTypeRaw,
                kdfIterations: kdfIterations,
                kdfMemory: accountRow.kdfMemory,
                kdfParallelism: accountRow.kdfParallelism,
                encUserKey: newProtectedUserKey.stringValue
            )
        }
        guard let committedRow = updatedRow else {
            throw VaultCoreError.accountNotFound
        }

        let sessionRequiresReauth = await silentlyRefreshTokensAfterCredentialChange(
            accountID: accountID,
            email: email,
            newMasterPasswordHash: newHash,
            client: client,
            lease: lease
        )

        let sessionRow = try? await database.session(accountID: accountID)
        let accountInfo = try await buildAccountInfo(accountRow: committedRow, sessionRow: sessionRow)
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
        let sessionActor = sessionActor(for: accountID)
        return try await sessionActor.runSerializedTransition { [self] _ in
            try await self.performChangeKDF(
                accountID: accountID,
                masterPassword: masterPassword,
                newParameters: newParameters
            )
        }
    }

    private func performChangeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        try await requireUnlocked(accountID: accountID)
        try Self.validateTargetKDFParameters(newParameters)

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

        let (newHash, newStretchedKey): (String, SymmetricCryptoKey)
        do {
            (newHash, newStretchedKey) = try await computePool.run(accountID: accountID) {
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
        } catch {
            throw VaultCoreError.map(error)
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
        let engine = try await syncEngine(for: accountID)
        let normalizedSalt = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let kdfSpec = KDFSpecPayload(
            kdfType: kdfTypeRaw,
            iterations: kdfIterations,
            memory: kdfMemory,
            parallelism: kdfParallelism
        )

        return try await engine.runExclusiveWithSync(accountID: accountID) { [self] in
            try await self.commitKDFRotation(
                accountID: accountID,
                accountRowID: accountRow.id,
                email: email,
                normalizedSalt: normalizedSalt,
                kdfSpec: kdfSpec,
                kdfTypeRaw: kdfTypeRaw,
                kdfIterations: kdfIterations,
                kdfMemory: kdfMemory,
                kdfParallelism: kdfParallelism,
                currentHash: currentHash,
                newHash: newHash,
                newProtectedUserKey: newProtectedUserKey,
                client: client,
                lease: lease
            )
        }
    }

    private func commitKDFRotation(
        accountID: String,
        accountRowID: String,
        email: String,
        normalizedSalt: String,
        kdfSpec: KDFSpecPayload,
        kdfTypeRaw: Int,
        kdfIterations: Int,
        kdfMemory: Int?,
        kdfParallelism: Int?,
        currentHash: String,
        newHash: String,
        newProtectedUserKey: EncString,
        client: BitwardenAPIClient,
        lease: AccountSessionLease
    ) async throws -> AccountCredentialChangeResult {
        // Pause SignalR push before mutating KDF so the server's `PushType::LogOut`
        // broadcast on security-stamp rotation cannot lock the vault mid-commit.
        await stopRealtimePush(accountID: accountID)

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
            if await keyring.isUnlocked(accountID: accountID),
               await accountEngine(for: accountID).currentSessionLease()?.matches(lease) == true {
                await startRealtimePushIfEnabled(accountID: accountID, lease: lease)
            }
            throw VaultCoreError.map(error)
        }

        // Server has committed the new KDF and wrapped key: unconditionally persist both
        // (clearing nullable kdf_memory/kdf_parallelism on PBKDF2 switch) unless deleted by sign-out.
        let updatedRow: AccountRow? = try await mutationCoordinator(for: accountID).run { [database] in
            try await database.updateAccountCredentials(
                id: accountRowID,
                kdfType: kdfTypeRaw,
                kdfIterations: kdfIterations,
                kdfMemory: kdfMemory,
                kdfParallelism: kdfParallelism,
                encUserKey: newProtectedUserKey.stringValue
            )
        }
        guard let committedRow = updatedRow else {
            throw VaultCoreError.accountNotFound
        }

        let sessionRequiresReauth = await silentlyRefreshTokensAfterCredentialChange(
            accountID: accountID,
            email: email,
            newMasterPasswordHash: newHash,
            client: client,
            lease: lease
        )

        let sessionRow = try? await database.session(accountID: accountID)
        let accountInfo = try await buildAccountInfo(accountRow: committedRow, sessionRow: sessionRow)
        return AccountCredentialChangeResult(
            account: accountInfo,
            sessionRequiresReauth: sessionRequiresReauth
        )
    }

    // MARK: - Private Helpers

    private static func validateTargetKDFParameters(_ parameters: KdfParameters) throws {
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
            guard iterations * memoryMiB <= KDF.maximumArgon2WorkMiBPasses else {
                throw VaultCoreError.invalidInput(
                    "Argon2id iterations × memory must not exceed \(KDF.maximumArgon2WorkMiBPasses) MiB-passes."
                )
            }
        }
        do {
            try KDF.validate(parameters)
        } catch {
            throw VaultCoreError.invalidInput(error.localizedDescription)
        }
    }

    /// Re-acquires fresh OAuth access & refresh tokens using `newMasterPasswordHash` because
    /// Bitwarden/Vaultwarden rotates `security_stamp` upon master password or KDF changes.
    ///
    /// Re-checks unlock state, active lease, and DB session after suspending so concurrent
    /// lock or sign-out can never have tokens or grants resurrected. Restarts SignalR push on
    /// success and purges stale refresh tokens on failure.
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

            // Guard against concurrent lock or sign-out while `passwordToken` was in flight.
            guard await keyring.isUnlocked(accountID: accountID),
                  await accountEngine(for: accountID).currentSessionLease()?.matches(lease) == true,
                  let liveSession = try? await database.session(accountID: accountID),
                  liveSession.sessionID == lease.sessionID else {
                return true
            }

            guard let refresh = tokenResponse.refreshToken, !refresh.isEmpty else {
                await authMiddleware.revoke(accountID: accountID)
                try? await sessionTokenStore.removeRefreshToken(accountID: accountID)
                return true
            }
            try await sessionTokenStore.setRefreshToken(
                refresh,
                accountID: accountID,
                sessionID: lease.sessionID
            )
            if let newRemembered = tokenResponse.twoFactorToken, !newRemembered.isEmpty {
                try? await sessionTokenStore.setRememberedDevice(newRemembered, accountID: accountID)
            }

            let grant = AccessGrant(
                token: tokenResponse.accessToken,
                expiresIn: TimeInterval(tokenResponse.expiresIn)
            )
            await authMiddleware.installGrant(
                accountID: accountID,
                lease: lease,
                grant: grant
            )
            await startRealtimePushIfEnabled(accountID: accountID, lease: lease)
            return false
        } catch {
            await authMiddleware.revoke(accountID: accountID)
            try? await sessionTokenStore.removeRefreshToken(accountID: accountID)
            await stopRealtimePush(accountID: accountID)
            return true
        }
    }
}
