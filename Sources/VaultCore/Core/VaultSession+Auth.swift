import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultSession {
    // MARK: - Unauthenticated Server Discovery & Sign-In

    public func testServerConnection(
        serverURL: String,
        customHeaders: [String: String] = [:]
    ) async throws -> ServerConnectionTestResult {
        let client = try makeEphemeralAPIClient(serverURL: serverURL, customHeaders: customHeaders)
        defer { client.invalidateAndCancel() }

        let start = ContinuousClock.now
        do {
            try await client.alive()
            let config = try? await client.config()
            let elapsed = ContinuousClock.now - start
            let ms = Int(elapsed.components.seconds * 1_000)
                + Int(elapsed.components.attoseconds / 1_000_000_000_000_000)
            return ServerConnectionTestResult(
                reachable: true,
                serverVersion: config?.version,
                latencyMilliseconds: max(0, ms)
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func prelogin(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String,
        customHeaders: [String: String] = [:]
    ) async throws -> KdfParameters {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !trimmedEmail.isEmpty else {
            throw VaultCoreError.invalidInput("Email address is required.")
        }
        let client = try makeEphemeralAPIClient(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            customHeaders: customHeaders
        )
        defer { client.invalidateAndCancel() }

        do {
            let response = try await client.prelogin(email: trimmedEmail)
            guard let params = KdfParameters.fromWire(
                kdf: response.kdf,
                iterations: response.kdfIterations,
                memory: response.kdfMemory,
                parallelism: response.kdfParallelism
            ) else {
                throw VaultCoreError.unsupported("Server returned unsupported KDF type (\(response.kdf)).")
            }
            return params
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func sendTwoFactorEmail(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String,
        masterPassword: String,
        customHeaders: [String: String] = [:]
    ) async throws {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let kdf = try await prelogin(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: normalizedEmail,
            customHeaders: customHeaders
        )
        let material = try await deriveLoginMaterial(password: masterPassword, salt: normalizedEmail, kdf: kdf)
        material.masterKeyBuffer.erase()
        let hash = material.passwordHash
        let client = try makeEphemeralAPIClient(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            customHeaders: customHeaders
        )
        defer { client.invalidateAndCancel() }

        do {
            try await client.sendTwoFactorEmailLogin(email: normalizedEmail, masterPasswordHash: hash)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func requestPasswordHint(
        serverURL: String,
        email: String,
        customHeaders: [String: String] = [:]
    ) async throws {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedEmail.isEmpty else {
            throw VaultCoreError.invalidInput("Email address is required.")
        }
        let client = try makeEphemeralAPIClient(serverURL: serverURL, customHeaders: customHeaders)
        defer { client.invalidateAndCancel() }

        do {
            try await client.passwordHint(email: normalizedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    /// Signs in with master password (and optional 2FA), unlocks the new single-active session,
    /// performs an initial `/api/sync`, builds in-memory projections, and publishes AutoFill state.
    public func signIn(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String,
        masterPassword: String,
        twoFactor: TwoFactorLoginRequest? = nil,
        customHeaders: [String: String] = [:]
    ) async throws -> SignInOutcome {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !normalizedEmail.isEmpty else {
            throw VaultCoreError.invalidInput("Email address is required.")
        }
        guard !masterPassword.isEmpty else {
            throw VaultCoreError.invalidInput("Master password is required.")
        }

        let kdf = try await prelogin(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: normalizedEmail,
            customHeaders: customHeaders
        )
        let derivedLogin = try await deriveLoginMaterial(
            password: masterPassword,
            salt: normalizedEmail,
            kdf: kdf
        )
        defer { derivedLogin.masterKeyBuffer.erase() }
        let passwordHash = derivedLogin.passwordHash

        let client = try makeEphemeralAPIClient(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            customHeaders: customHeaders
        )

        // Reuse remembered-device token if signing back in for an existing account without explicit 2FA.
        var effectiveTwoFactor = twoFactor
        if effectiveTwoFactor == nil,
           let existing = try? await findAccount(email: normalizedEmail, serverURL: serverURL),
           let remembered = try? await sessionTokenStore.rememberedDevice(accountID: existing.id),
           !remembered.isEmpty {
            effectiveTwoFactor = TwoFactorLoginRequest(
                provider: .remember,
                token: remembered,
                remember: false
            )
        }

        let tokenResponse: TokenResponse
        do {
            tokenResponse = try await client.passwordToken(
                email: normalizedEmail,
                masterPasswordHash: passwordHash,
                device: configuration.deviceMetadata,
                twoFactor: effectiveTwoFactor
            )
        } catch NetworkingError.twoFactorRequired(let providers, let details) {
            client.invalidateAndCancel()
            return .twoFactorRequired(TwoFactorChallenge(providers: providers, details: details))
        } catch {
            client.invalidateAndCancel()
            throw VaultCoreError.map(error)
        }

        let v2Unlock = tokenResponse.userDecryptionOptions?.masterPasswordUnlock
        let effectiveKDF: KdfParameters
        if let v2Kdf = v2Unlock?.kdf,
           let k = v2Kdf.kdfType,
           let iters = v2Kdf.iterations,
           let parsed = KdfParameters.fromWire(
               kdf: k,
               iterations: iters,
               memory: v2Kdf.memory,
               parallelism: v2Kdf.parallelism
           ) {
            effectiveKDF = parsed
        } else if let k = tokenResponse.kdf, let iters = tokenResponse.kdfIterations,
           let parsed = KdfParameters.fromWire(
               kdf: k,
               iterations: iters,
               memory: tokenResponse.kdfMemory,
               parallelism: tokenResponse.kdfParallelism
           ) {
            effectiveKDF = parsed
        } else {
            effectiveKDF = kdf
        }

        // Fetch profile with the freshly issued access token to obtain canonical account UUID & key.
        let tempAccountID = "signin-\(UUID().uuidString)"
        let tempGen: UInt64 = 1
        await client.authMiddleware.installGrant(
            accountID: tempAccountID,
            generation: tempGen,
            grant: AccessGrant(token: tokenResponse.accessToken, expiresIn: TimeInterval(tokenResponse.expiresIn))
        )

        let profile: ProfileResponse
        do {
            profile = try await client.profile(accountID: tempAccountID, generation: tempGen)
        } catch {
            client.invalidateAndCancel()
            throw VaultCoreError.map(error)
        }
        client.invalidateAndCancel()

        guard let protectedKey = v2Unlock?.masterKeyEncryptedUserKey ?? tokenResponse.key ?? profile.key else {
            throw VaultCoreError.crypto("Server did not return an encrypted UserKey.")
        }

        let effectiveSalt = v2Unlock?.salt?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let storedKdfSalt = (effectiveSalt?.isEmpty == false && effectiveSalt != profile.email.lowercased())
            ? effectiveSalt
            : nil
        let unlockSalt = storedKdfSalt ?? profile.email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()

        // Enforce single-active session: lock any currently unlocked account before installing the new one.
        await lockAll()

        let existingAccount = try? await fileStore.account(id: profile.id)
        let sessionID = UUID()
        let stored = StoredAccount(
            id: profile.id,
            email: profile.email,
            name: profile.name,
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            kdfType: effectiveKDF.kdfType,
            kdfIterations: effectiveKDF.iterations,
            kdfMemory: effectiveKDF.memoryMiB,
            kdfParallelism: effectiveKDF.parallelism,
            kdfSalt: storedKdfSalt,
            protectedUserKey: protectedKey.stringValue,
            securityStamp: profile.securityStamp,
            biometricUnlockEnabled: existingAccount?.biometricUnlockEnabled ?? false,
            sessionID: sessionID,
            sessionStatus: .active,
            createdAt: existingAccount?.createdAt ?? Date()
        )

        // Unlock keyring reusing the already-derived masterKey whenever KDF parameters and salt match.
        do {
            if effectiveKDF == kdf, unlockSalt == normalizedEmail {
                let masterBox = try derivedLogin.masterKeyBuffer.withLiveBytes { raw -> SecretBox in
                    var box = SecretBox(count: raw.count)
                    box.withUnsafeMutableBytes { dst in
                        dst.copyMemory(from: raw)
                    }
                    return box
                }
                _ = try await keyring.unlock(
                    accountID: stored.id,
                    masterKey: masterBox,
                    protectedUserKey: protectedKey
                )
            } else {
                _ = try await keyring.unlock(
                    accountID: stored.id,
                    password: masterPassword,
                    email: unlockSalt,
                    parameters: effectiveKDF,
                    protectedUserKey: protectedKey
                )
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        // Persist tokens, headers, and account metadata; roll back the unlocked keyring on failure.
        do {
            if let refresh = tokenResponse.refreshToken, !refresh.isEmpty {
                try await sessionTokenStore.setRefreshToken(refresh, accountID: stored.id, sessionID: sessionID)
            }
            if let remembered = tokenResponse.twoFactorToken, !remembered.isEmpty {
                try await sessionTokenStore.setRememberedDevice(remembered, accountID: stored.id)
            }
            let sanitizedHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
            if !sanitizedHeaders.isEmpty {
                try await sessionTokenStore.setHomelabSecrets(
                    HomelabSecretBundle(customHeaders: sanitizedHeaders),
                    accountID: stored.id
                )
            }

            try await fileStore.upsertAccount(stored, setActive: true)
        } catch {
            await keyring.lockAll()
            throw error
        }
        invalidateAPIClient(accountID: stored.id)

        generation &+= 1
        let activeGen = generation
        activeAccountID = stored.id
        unlockedAccountID = stored.id

        await authMiddleware.installGrant(
            accountID: stored.id,
            generation: activeGen,
            grant: AccessGrant(token: tokenResponse.accessToken, expiresIn: TimeInterval(tokenResponse.expiresIn))
        )

        // Sync personal vault immediately after sign-in; only run fallback index/projection
        // rebuild if the initial sync failed or skipped rebuilding.
        let initialSyncOutcome = try? await sync(forceFullSync: true)
        await syncAutoFillAccessState(accountID: stored.id, isUnlocked: true)
        if initialSyncOutcome == nil || initialSyncOutcome?.skippedUnchanged == true {
            try? await rebuildInMemoryIndex(accountID: stored.id, expectedGeneration: activeGen)
            await refreshDerivedProjections(accountID: stored.id, expectedGeneration: activeGen)
        }
        restartBackgroundSyncLoop()
        emit(.sessionChanged)

        let info = await buildAccountInfo(for: stored, activeID: stored.id)
        return .authenticated(info)
    }

    // MARK: - Unlock / Lock / Sign-Out

    @discardableResult
    public func unlockWithPassword(
        _ masterPassword: String,
        accountID: String? = nil
    ) async throws -> AccountInfo {
        let targetID: String
        if let accountID {
            targetID = accountID
        } else if let current = await currentActiveAccountID() {
            targetID = current
        } else {
            throw VaultCoreError.accountNotFound
        }

        guard let account = try await fileStore.account(id: targetID) else {
            throw VaultCoreError.accountNotFound
        }
        guard let protectedKey = try? EncString(parsing: account.protectedUserKey) else {
            throw VaultCoreError.crypto("Stored encrypted UserKey is corrupt.")
        }

        if unlockedAccountID != nil && unlockedAccountID != targetID {
            await lockAll()
        }

        do {
            _ = try await keyring.unlock(
                accountID: account.id,
                password: masterPassword,
                email: account.effectiveKdfSalt,
                parameters: account.kdfConfig,
                protectedUserKey: protectedKey
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        do {
            try await completeUnlock(account: account)
        } catch {
            await keyring.lockAll()
            unlockedAccountID = nil
            throw error
        }
        return await buildAccountInfo(for: account, activeID: account.id)
    }

    @discardableResult
    public func unlockWithBiometrics(
        accountID: String? = nil,
        reason: String = "Unlock OpenVault"
    ) async throws -> AccountInfo {
        let targetID: String
        if let accountID {
            targetID = accountID
        } else if let current = await currentActiveAccountID() {
            targetID = current
        } else {
            throw VaultCoreError.accountNotFound
        }

        guard let account = try await fileStore.account(id: targetID) else {
            throw VaultCoreError.accountNotFound
        }
        guard account.biometricUnlockEnabled else {
            throw VaultCoreError.biometricUnavailable
        }

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(reason: reason, accountID: account.id)
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { userKey.erase() }

        if unlockedAccountID != nil && unlockedAccountID != targetID {
            await lockAll()
        }

        do {
            _ = try await keyring.unlock(accountID: account.id, userKey: userKey)
        } catch {
            throw VaultCoreError.map(error)
        }

        do {
            try await completeUnlock(account: account)
        } catch {
            await keyring.lockAll()
            unlockedAccountID = nil
            throw error
        }
        return await buildAccountInfo(for: account, activeID: account.id)
    }

    private func completeUnlock(account: StoredAccount) async throws {
        try await fileStore.setActiveAccount(id: account.id)
        generation &+= 1
        let activeGen = generation
        activeAccountID = account.id
        unlockedAccountID = account.id

        await authMiddleware.registerSession(accountID: account.id, generation: activeGen)
        try await rebuildInMemoryIndex(accountID: account.id, expectedGeneration: activeGen)
        await syncAutoFillAccessState(accountID: account.id, isUnlocked: true)
        await refreshDerivedProjections(accountID: account.id, expectedGeneration: activeGen)
        restartBackgroundSyncLoop()
        emit(.sessionChanged)
        emit(.vaultChanged(accountID: account.id))

        // Best-effort drain any queued offline outbox mutations & AutoFill events on unlock.
        _ = try? await drainOutbox()
        _ = try? await drainAutoFillInbox()
    }

    public func lock() async {
        await lockAll()
    }

    public func lockAll() async {
        let previousAccountID = unlockedAccountID
        generation &+= 1
        unlockedAccountID = nil
        stopBackgroundSyncLoop()
        await keyring.lockAll()
        await authMiddleware.revokeAll()
        clearInMemoryVaultState()
        await fileStore.evictMemoryCaches()
        await sshController.clearApprovals()
        if let previousAccountID {
            await syncAutoFillAccessState(accountID: previousAccountID, isUnlocked: false)
        }
        emit(.sessionChanged)
    }

    public func signOut(accountID: String) async throws {
        let wasActive = (await currentActiveAccountID() == accountID)
        let wasUnlocked = (unlockedAccountID == accountID)
        if wasUnlocked {
            await lockAll()
        }

        invalidateAPIClient(accountID: accountID)
        await authMiddleware.revoke(accountID: accountID)
        await sessionTokenStore.clearAccount(accountID: accountID)
        await keychain.disableBiometricUnlock(accountID: accountID)
        await ConditionalPasskeyUpgradeTicketStore(keychain: keychain).clear(accountID: accountID)
        await snapshotStore?.deleteSnapshot(accountID: accountID)
        await eventInbox?.clearAccount(accountID: accountID)
        if let activeState = try? await autoFillAccessState?.currentState(), activeState.accountID == accountID {
            await autoFillAccessState?.clear()
        }
        if wasActive {
            await identityPublisher.removeAll()
        }
        try await fileStore.deleteAccount(id: accountID)
        activeAccountID = try await fileStore.activeAccountID()
        emit(.sessionChanged)
    }

    // MARK: - Master Password Verification, Biometrics & AutoFill Access

    public func verifyMasterPassword(_ password: String) async throws -> Bool {
        let (account, _) = try await requireUnlockedAccount()
        guard let protectedKey = try? EncString(parsing: account.protectedUserKey) else {
            return false
        }
        let salt = account.effectiveKdfSalt
        let kdf = account.kdfConfig
        return (try? await computePool.run {
            guard let masterKey = try? KDF.deriveMasterKey(
                password: password,
                email: salt,
                parameters: kdf
            ) else {
                return false
            }
            let stretched = KeyStretch.stretchMasterKey(masterKey)
            defer { stretched.erase() }
            guard var unwrapped = try? SymmetricCrypto.decrypt(protectedKey, using: stretched) else {
                return false
            }
            unwrapped.withUnsafeMutableBytes(SecureBytes.erase)
            return unwrapped.count == 64
        }) ?? false
    }

    func requireRepromptIfNeeded(reprompt: Int, password: String?) async throws {
        guard reprompt != 0 else { return }
        guard let password, !password.isEmpty else {
            throw VaultCoreError.repromptRequired
        }
        let valid = try await verifyMasterPassword(password)
        guard valid else {
            throw VaultCoreError.invalidMasterPassword
        }
    }

    @discardableResult
    public func setBiometricUnlock(enabled: Bool) async throws -> AccountInfo {
        var (account, _) = try await requireUnlockedAccount()

        if enabled {
            let exported = try await keyring.exportUserKeyForWrapping(accountID: account.id)
            defer { exported.erase() }
            do {
                try await keychain.enableBiometricUnlock(userKey: exported, accountID: account.id)
            } catch {
                throw VaultCoreError.map(error)
            }
        } else {
            await keychain.disableBiometricUnlock(accountID: account.id)
        }

        account.biometricUnlockEnabled = enabled
        try await fileStore.upsertAccount(account, setActive: false)
        emit(.sessionChanged)
        return await buildAccountInfo(for: account, activeID: activeAccountID)
    }

    @discardableResult
    public func configureAutoFillAccess(mode: AutoFillAccessMode) async throws -> AccountInfo {
        let (account, expectedGen) = try await requireUnlockedAccount()

        // Both activeAppSession and independentBiometric use Secure Enclave biometric UserKey wrapping
        // inside the shared Keychain so the AutoFill extension can unwrap the OVS2 snapshot key.
        if !(await keychain.isBiometricUnlockEnabled(accountID: account.id)) {
            let exported = try await keyring.exportUserKeyForWrapping(accountID: account.id)
            defer { exported.erase() }
            do {
                try await keychain.enableBiometricUnlock(userKey: exported, accountID: account.id)
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        try await fileStore.mutateLocalState(accountID: account.id) { state in
            state.autoFillAccessMode = mode
        }

        await syncAutoFillAccessState(accountID: account.id, isUnlocked: true)
        await refreshDerivedProjections(accountID: account.id, expectedGeneration: expectedGen)
        emit(.sessionChanged)
        return await buildAccountInfo(for: account, activeID: activeAccountID)
    }

    func syncAutoFillAccessState(accountID: String, isUnlocked: Bool) async {
        guard let autoFillAccessState else { return }
        let localState = (try? await fileStore.loadLocalState(accountID: accountID)) ?? AccountLocalState()
        if isUnlocked {
            _ = try? await autoFillAccessState.publish(
                accountID: accountID,
                mode: localState.autoFillAccessMode,
                hostUnlocked: true
            )
        } else {
            await autoFillAccessState.markHostLocked(accountID: accountID)
        }
    }

    // MARK: - Homelab Custom Headers

    public func homelabNetworkConfig(accountID: String) async throws -> HomelabNetworkConfig {
        let secrets = try await sessionTokenStore.homelabSecrets(accountID: accountID)
        return HomelabNetworkConfig(customHeaderNames: secrets?.customHeaders.keys.sorted() ?? [])
    }

    @discardableResult
    public func updateHomelabNetworkConfig(
        _ patch: HomelabNetworkConfigPatch,
        accountID: String
    ) async throws -> HomelabNetworkConfig {
        guard try await fileStore.account(id: accountID) != nil else {
            throw VaultCoreError.accountNotFound
        }
        if let headers = patch.customHeaders {
            let sanitized = ServerEnvironment.sanitizeCustomHeaders(headers)
            if sanitized.isEmpty {
                try await sessionTokenStore.setHomelabSecrets(nil, accountID: accountID)
            } else {
                try await sessionTokenStore.setHomelabSecrets(
                    HomelabSecretBundle(customHeaders: sanitized),
                    accountID: accountID
                )
            }
            invalidateAPIClient(accountID: accountID)
        }
        emit(.sessionChanged)
        return try await homelabNetworkConfig(accountID: accountID)
    }

    // MARK: - Single-Flight OAuth Token Refresh

    func refreshAccessToken(accountID: String, generation expectedGen: UInt64) async throws -> AccessGrant {
        guard generation == expectedGen,
              unlockedAccountID == accountID,
              let account = try await fileStore.account(id: accountID) else {
            throw NetworkingError.accessTokenUnavailable
        }
        guard let currentRefresh = try await sessionTokenStore.refreshToken(
            accountID: account.id,
            sessionID: account.sessionID
        ) else {
            _ = try? await fileStore.mutateAccount(id: account.id) { stored in
                stored.sessionStatus = .reauthenticationRequired
            }
            emit(.sessionChanged)
            throw NetworkingError.accessTokenUnavailable
        }

        let client = try await apiClient(for: account)
        do {
            let token = try await client.refreshToken(currentRefresh, device: configuration.deviceMetadata)
            if let rotated = token.refreshToken, !rotated.isEmpty, rotated != currentRefresh {
                _ = try? await sessionTokenStore.rotateRefreshToken(
                    rotated,
                    accountID: account.id,
                    sessionID: account.sessionID,
                    expectedToken: currentRefresh
                )
            }
            if account.sessionStatus != .active {
                _ = try? await fileStore.mutateAccount(id: account.id) { stored in
                    stored.sessionStatus = .active
                }
                emit(.sessionChanged)
            }
            return AccessGrant(token: token.accessToken, expiresIn: TimeInterval(token.expiresIn))
        } catch let error as NetworkingError {
            if case .unauthorized = error {
                _ = try? await fileStore.mutateAccount(id: account.id) { stored in
                    stored.sessionStatus = .reauthenticationRequired
                }
                emit(.sessionChanged)
            }
            throw error
        }
    }

    // MARK: - Helpers

    private func findAccount(email: String, serverURL: String) async throws -> StoredAccount? {
        let all = try await fileStore.accounts()
        return all.first {
            $0.email.lowercased() == email.lowercased()
                && $0.serverURL.lowercased() == serverURL.lowercased()
        }
    }

    private func makeEphemeralAPIClient(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        customHeaders: [String: String] = [:]
    ) throws -> BitwardenAPIClient {
        guard let baseURL = URL(string: serverURL.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw VaultCoreError.invalidInput("Server URL is invalid.")
        }
        let env = try ServerEnvironment(
            baseURL: baseURL,
            identityURL: identityURL.flatMap(URL.init(string:)),
            apiURL: apiURL.flatMap(URL.init(string:)),
            allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
            customHeaders: customHeaders
        )
        let transport = HTTPTransport(
            environment: env,
            baseConfiguration: configuration.urlSessionConfiguration
        )
        return BitwardenAPIClient(environment: env, transport: transport)
    }

    private struct DerivedLoginMaterial: Sendable {
        let masterKeyBuffer: ErasableBuffer
        let passwordHash: String
    }

    private func deriveLoginMaterial(
        password: String,
        salt: String,
        kdf: KdfParameters
    ) async throws -> DerivedLoginMaterial {
        do {
            return try await computePool.run {
                let masterKey = try KDF.deriveMasterKey(password: password, email: salt, parameters: kdf)
                let hash = try KDF.masterPasswordHash(masterKey: masterKey, password: password)
                let buffer = ErasableBuffer(copying: masterKey)
                return DerivedLoginMaterial(masterKeyBuffer: buffer, passwordHash: hash)
            }
        } catch {
            throw VaultCoreError.map(error)
        }
    }
}
