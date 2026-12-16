import Foundation
import VaultBase

extension VaultEngine {
    // MARK: - Sign In & Account Lifecycle

    /// Signs into a personal Vaultwarden / Bitwarden account.
    /// Replaces any previously stored local account atomically (single personal account).
    @discardableResult
    public func signIn(
        serverURL: String,
        email: String,
        password: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        customHeaders: [String: String] = [:],
        twoFactor: TwoFactorLoginRequest? = nil
    ) async throws -> AccountInfo {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEmail.isEmpty, !password.isEmpty else {
            throw VaultCoreError.invalidInput("Email and master password are required.")
        }
        guard let baseURL = URL(string: serverURL.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw VaultCoreError.invalidInput("Enter a valid HTTPS server URL.")
        }

        let sanitizedHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        let environment: ServerEnvironment
        do {
            environment = try ServerEnvironment(
                baseURL: baseURL,
                identityURL: identityURL.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : URL(string: $0) },
                apiURL: apiURL.flatMap { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? nil : URL(string: $0) },
                allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
                customHeaders: sanitizedHeaders
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let tempAuth = AuthMiddleware()
        let tempTransport = HTTPTransport(environment: environment, baseConfiguration: configuration.urlSessionConfiguration)
        let tempClient = BitwardenAPIClient(environment: environment, transport: tempTransport, authMiddleware: tempAuth)
        defer { tempClient.invalidateAndCancel() }

        // 1. Prelogin KDF discovery
        let prelogin: PreloginResponse
        do {
            prelogin = try await tempClient.prelogin(email: trimmedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }
        let kdfConfig = KdfParameters.fromWire(
            kdf: prelogin.kdf,
            iterations: prelogin.kdfIterations,
            memory: prelogin.kdfMemory,
            parallelism: prelogin.kdfParallelism
        ) ?? .pbkdf2(iterations: prelogin.kdfIterations)

        // 2. Derive master key & authorization hash off the cooperative pool
        let (masterKey, authHash): (SecretBox, String) = try await ComputePool.shared.run { ctx in
            try ctx.checkCancellation()
            let mk = try KDF.deriveMasterKey(password: password, email: trimmedEmail, parameters: kdfConfig)
            do {
                let hash = try KDF.masterPasswordHash(masterKey: mk, password: password)
                return (mk, hash)
            } catch {
                mk.erase()
                throw error
            }
        }
        defer { masterKey.erase() }

        // 3. Auto-attach remembered-device 2FA token if none explicitly supplied
        var effectiveTwoFactor = twoFactor
        var usedRememberedDevice = false
        if effectiveTwoFactor == nil,
           let remembered = try? await tokenStore.rememberedDevice(),
           !remembered.isEmpty {
            effectiveTwoFactor = TwoFactorLoginRequest(provider: .remember, token: remembered, remember: true)
            usedRememberedDevice = true
        }

        // 4. Token exchange
        let tokenResponse: TokenResponse
        do {
            tokenResponse = try await tempClient.passwordToken(
                email: trimmedEmail,
                masterPasswordHash: authHash,
                device: configuration.device,
                twoFactor: effectiveTwoFactor
            )
        } catch let netError as NetworkingError {
            // Clear stale remembered-device token when server rejects it so retries don't loop.
            if usedRememberedDevice {
                if case .twoFactorRequired = netError {
                    try? await tokenStore.setRememberedDevice(nil)
                } else if case .unauthorized = netError {
                    try? await tokenStore.setRememberedDevice(nil)
                } else if case .httpStatus(400, _, _) = netError {
                    try? await tokenStore.setRememberedDevice(nil)
                }
            }
            if case .httpStatus(400, let msg, _) = netError,
               msg?.localizedCaseInsensitiveContains("invalid") == true || msg?.localizedCaseInsensitiveContains("username") == true {
                throw VaultCoreError.invalidCredentials
            }
            throw VaultCoreError.map(netError)
        } catch {
            throw VaultCoreError.map(error)
        }

        // 5. Fetch account profile using the freshly issued access token
        await tempAuth.installGrant(
            epoch: 1,
            grant: AccessGrant(token: tokenResponse.accessToken, expiresIn: TimeInterval(tokenResponse.expiresIn))
        )
        let profile: ProfileResponse
        do {
            profile = try await tempClient.profile(epoch: 1)
        } catch {
            throw VaultCoreError.map(error)
        }

        let protectedUserKey = tokenResponse.key
            ?? tokenResponse.userDecryptionOptions?.masterPasswordUnlock?.masterKeyEncryptedUserKey
            ?? profile.key
        guard let protectedUserKey else {
            throw VaultCoreError.crypto("Server response did not include a protected UserKey.")
        }

        let effectiveSalt = tokenResponse.userDecryptionOptions?.masterPasswordUnlock?.salt
            ?? (profile.email.isEmpty ? trimmedEmail : profile.email)

        // 6. Unwrap UserKey (re-derive if server returned a custom v2 salt different from trimmedEmail)
        let userKey: SymmetricCryptoKey
        do {
            if effectiveSalt.lowercased() == trimmedEmail.lowercased() {
                let stretched = try KeyStretch.stretchMasterKey(masterKey)
                defer { stretched.erase() }
                let box = try SymmetricCrypto.decryptToSecretBox(protectedUserKey, using: stretched)
                userKey = try SymmetricCryptoKey(combined: box)
            } else {
                let (unwrapped, _) = try await VaultCrypto.unwrapUserKey(
                    password: password,
                    kdfSalt: effectiveSalt,
                    kdfConfig: kdfConfig,
                    protectedUserKey: protectedUserKey.stringValue
                )
                userKey = unwrapped
            }
        } catch {
            throw VaultCoreError.invalidCredentials
        }

        // 7. Commit single-account state atomically under a fresh epoch
        let existingAccount = try? await database.loadAccount()
        let isSameUser = existingAccount?.id == profile.id && existingAccount?.serverURL == environment.baseURL.absoluteString
        if !isSameUser {
            await keychain.disableBiometricUnlock()
            try await database.clearAccountAndVault()
            await identityPublisher.removeAll()
        }

        let sessionID = UUID()
        let stored = StoredAccount(
            id: profile.id,
            email: profile.email.isEmpty ? trimmedEmail : profile.email,
            name: profile.name,
            serverURL: environment.baseURL.absoluteString,
            identityURL: identityURL?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? environment.identityBaseURL.absoluteString : nil,
            apiURL: apiURL?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false ? environment.apiBaseURL.absoluteString : nil,
            kdfConfig: kdfConfig,
            kdfSalt: effectiveSalt,
            protectedUserKey: protectedUserKey.stringValue,
            securityStamp: profile.securityStamp,
            biometricUnlockEnabled: isSameUser ? (existingAccount?.biometricUnlockEnabled ?? false) : false,
            sessionID: sessionID,
            sessionStatus: .active,
            createdAt: isSameUser ? (existingAccount?.createdAt ?? Date()) : Date(),
            lastSyncDate: isSameUser ? existingAccount?.lastSyncDate : nil,
            lastRevisionDate: isSameUser ? existingAccount?.lastRevisionDate : nil
        )

        if let refresh = tokenResponse.refreshToken, !refresh.isEmpty {
            try await tokenStore.setRefreshToken(refresh, sessionID: sessionID)
        }
        if let newRemembered = tokenResponse.twoFactorToken, !newRemembered.isEmpty {
            try await tokenStore.setRememberedDevice(newRemembered)
        }
        // Always persist sanitized headers (clearing previous Keychain headers when empty).
        try await tokenStore.setHomelabSecrets(
            sanitizedHeaders.isEmpty ? nil : HomelabSecretBundle(customHeaders: sanitizedHeaders)
        )
        try await database.saveAccount(stored)

        let grant = AccessGrant(token: tokenResponse.accessToken, expiresIn: TimeInterval(tokenResponse.expiresIn))
        try await installUnlockedState(account: stored, userKey: userKey, initialGrant: grant)
        return AccountInfo(from: stored)
    }

    public func sendTwoFactorEmail(
        serverURL: String,
        email: String,
        password: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        customHeaders: [String: String] = [:]
    ) async throws {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEmail.isEmpty, !password.isEmpty,
              let baseURL = URL(string: serverURL.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw VaultCoreError.invalidInput("Server URL, email, and master password are required.")
        }
        let env = try ServerEnvironment(
            baseURL: baseURL,
            identityURL: identityURL.flatMap(URL.init(string:)),
            apiURL: apiURL.flatMap(URL.init(string:)),
            allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
            customHeaders: customHeaders
        )
        let client = BitwardenAPIClient(
            environment: env,
            transport: HTTPTransport(environment: env, baseConfiguration: configuration.urlSessionConfiguration)
        )
        defer { client.invalidateAndCancel() }

        let prelogin = try await client.prelogin(email: trimmedEmail)
        let kdf = KdfParameters.fromWire(
            kdf: prelogin.kdf,
            iterations: prelogin.kdfIterations,
            memory: prelogin.kdfMemory,
            parallelism: prelogin.kdfParallelism
        ) ?? .pbkdf2(iterations: prelogin.kdfIterations)

        let authHash: String = try await ComputePool.shared.run {
            let mk = try KDF.deriveMasterKey(password: password, email: trimmedEmail, parameters: kdf)
            defer { mk.erase() }
            return try KDF.masterPasswordHash(masterKey: mk, password: password)
        }
        do {
            try await client.sendTwoFactorEmailLogin(email: trimmedEmail, masterPasswordHash: authHash)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func requestPasswordHint(
        serverURL: String,
        email: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        customHeaders: [String: String] = [:]
    ) async throws {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEmail.isEmpty,
              let baseURL = URL(string: serverURL.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw VaultCoreError.invalidInput("Server URL and email are required.")
        }
        let env = try ServerEnvironment(
            baseURL: baseURL,
            identityURL: identityURL.flatMap(URL.init(string:)),
            apiURL: apiURL.flatMap(URL.init(string:)),
            allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
            customHeaders: customHeaders
        )
        let client = BitwardenAPIClient(
            environment: env,
            transport: HTTPTransport(environment: env, baseConfiguration: configuration.urlSessionConfiguration)
        )
        defer { client.invalidateAndCancel() }
        do {
            try await client.passwordHint(email: trimmedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Unlock, Lock & Sign Out

    @discardableResult
    public func unlockWithPassword(_ password: String) async throws -> AccountInfo {
        guard !password.isEmpty else { throw VaultCoreError.invalidCredentials }
        guard let account = try await database.loadAccount() else {
            throw VaultCoreError.noAccount
        }

        let userKey: SymmetricCryptoKey
        do {
            let (derived, _) = try await VaultCrypto.unwrapUserKey(
                password: password,
                kdfSalt: account.effectiveKdfSalt,
                kdfConfig: account.kdfConfig,
                protectedUserKey: account.protectedUserKey
            )
            userKey = derived
        } catch is CancellationError {
            throw VaultCoreError.cancelled
        } catch {
            throw VaultCoreError.invalidCredentials
        }

        try await installUnlockedState(account: account, userKey: userKey, initialGrant: nil)
        return AccountInfo(from: account)
    }

    @discardableResult
    public func unlockWithBiometrics(reason: String = "Unlock your OpenVault vault") async throws -> AccountInfo {
        guard let account = try await database.loadAccount() else {
            throw VaultCoreError.noAccount
        }
        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(reason: reason)
        } catch SecurityBridgeError.biometricInvalidated {
            _ = try? await database.mutateAccount { $0.biometricUnlockEnabled = false }
            throw VaultCoreError.securityBridge(.biometricInvalidated)
        } catch {
            throw VaultCoreError.map(error)
        }

        try await installUnlockedState(account: account, userKey: userKey, initialGrant: nil)
        return AccountInfo(from: account)
    }

    public func verifyMasterPassword(_ password: String) async throws -> Bool {
        let (account, userKey, _) = try requireUnlocked()
        guard !password.isEmpty else { return false }
        return try await VaultCrypto.verifyMasterPassword(
            password: password,
            kdfSalt: account.effectiveKdfSalt,
            kdfConfig: account.kdfConfig,
            protectedUserKey: account.protectedUserKey,
            expectedUserKey: userKey
        )
    }

    public func enableBiometricUnlock() async throws {
        let (_, userKey, _) = try requireUnlocked()
        do {
            try await keychain.enableBiometricUnlock(userKey: userKey)
        } catch {
            throw VaultCoreError.map(error)
        }
        if let updated = try await database.mutateAccount({ $0.biometricUnlockEnabled = true }) {
            unlockedAccount = updated
        }
        emit(.sessionChanged)
    }

    public func disableBiometricUnlock() async {
        await keychain.disableBiometricUnlock()
        if let updated = try? await database.mutateAccount({ $0.biometricUnlockEnabled = false }) {
            if unlockedAccount != nil { unlockedAccount = updated }
        }
        emit(.sessionChanged)
    }

    public func isBiometricUnlockAvailable() async -> Bool {
        let account: StoredAccount?
        if let unlockedAccount {
            account = unlockedAccount
        } else {
            account = try? await database.loadAccount()
        }
        guard let account, account.biometricUnlockEnabled else {
            return false
        }
        return await keychain.isBiometricUnlockEnabled()
    }

    /// Locks the vault immediately, erasing `UserKey`, clearing decrypted projections,
    /// cancelling background work, and closing the SQLite connection.
    public func lock() async {
        epoch &+= 1
        pauseBackgroundWork()
        await authMiddleware.revoke()
        invalidateAPIClient()

        unlockedUserKey?.erase()
        unlockedUserKey = nil
        unlockedAccount = nil
        cachedItemsByID.removeAll()
        cachedFolders.removeAll()
        projectionRevision &+= 1

        await conditionalTickets.clear()
        await sshAgentManager.clearApprovals()
        await database.closeConnection()
        emit(.sessionChanged)
    }

    /// Signs out completely, wiping Keychain secrets, biometrics, SQLite cache, and OS AutoFill identities.
    public func signOut() async {
        await lock()
        await keychain.disableBiometricUnlock()
        await headlessQueue.clearPublicKey()
        await tokenStore.clearAll()
        try? await database.clearAccountAndVault()
        await database.closeConnection()
        await identityPublisher.removeAll()
        emit(.sessionChanged)
    }

    // MARK: - Homelab Custom Headers

    public func homelabNetworkConfig() async -> HomelabNetworkConfig {
        let bundle = (try? await tokenStore.homelabSecrets()) ?? HomelabSecretBundle()
        return HomelabNetworkConfig(customHeaders: bundle.customHeaders)
    }

    public func updateHomelabNetworkConfig(_ config: HomelabNetworkConfig) async throws {
        let sanitized = ServerEnvironment.sanitizeCustomHeaders(config.customHeaders)
        try await tokenStore.setHomelabSecrets(sanitized.isEmpty ? nil : HomelabSecretBundle(customHeaders: sanitized))
        invalidateAPIClient()
    }

    // MARK: - Internal Unlock Commit & OAuth Token Refresh

    private func installUnlockedState(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        initialGrant: AccessGrant?
    ) async throws {
        // Bump epoch immediately before any suspension so concurrent lock() fences cleanly.
        epoch &+= 1
        let targetEpoch = epoch

        pauseBackgroundWork()
        invalidateAPIClient()
        unlockedUserKey?.erase()
        unlockedUserKey = userKey
        unlockedAccount = account

        if let initialGrant {
            await authMiddleware.installGrant(epoch: targetEpoch, grant: initialGrant)
        } else {
            await authMiddleware.registerSession(epoch: targetEpoch)
        }

        do {
            try await rebuildInMemoryProjections(userKey: userKey, expectedEpoch: targetEpoch)
            try requireEpoch(targetEpoch)

            // Publish write-only X25519 recipient public key for Safari headless callbacks.
            try? await headlessQueue.publishPublicKey(from: userKey)
        } catch {
            // Symmetric full rollback on any unlock failure.
            if epoch == targetEpoch {
                await lock()
            }
            throw VaultCoreError.map(error)
        }

        let currentPolicy = await policy()
        restartBackgroundSyncLoopIfEnabled(policy: currentPolicy)
        emit(.sessionChanged)
        emit(.vaultChanged)

        // Drain any Safari headless events asynchronously without blocking unlock UI.
        backgroundDrainTask = Task { [weak self] in
            guard let self else { return }
            _ = try? await self.drainHeadlessEvents()
            await self.sshAgentManager.refreshPublicIdentities()
        }
    }

    func refreshAccessToken(expectedEpoch: UInt64) async throws -> AccessGrant {
        try requireEpoch(expectedEpoch)
        guard let account = unlockedAccount else {
            throw NetworkingError.accessTokenUnavailable
        }
        guard let storedRefresh = try await tokenStore.refreshToken(sessionID: account.sessionID) else {
            try requireEpoch(expectedEpoch)
            if let updated = try? await database.mutateAccount({ $0.sessionStatus = .reauthenticationRequired }) {
                if epoch == expectedEpoch { unlockedAccount = updated }
            }
            emit(.sessionChanged)
            throw NetworkingError.unauthorized(message: "Refresh token is unavailable.")
        }

        let client = try await apiClient(for: account)
        let response: TokenResponse
        do {
            response = try await client.refreshToken(storedRefresh, device: configuration.device)
        } catch NetworkingError.unauthorized {
            if epoch == expectedEpoch {
                if let updated = try? await database.mutateAccount({ $0.sessionStatus = .reauthenticationRequired }) {
                    unlockedAccount = updated
                }
                emit(.sessionChanged)
            }
            throw NetworkingError.unauthorized(message: "Session expired.")
        }

        try requireEpoch(expectedEpoch)
        if let newRefresh = response.refreshToken, !newRefresh.isEmpty, newRefresh != storedRefresh {
            _ = try? await tokenStore.rotateRefreshToken(
                newRefresh,
                sessionID: account.sessionID,
                expectedToken: storedRefresh
            )
        }
        if account.sessionStatus != .active,
           let updated = try? await database.mutateAccount({ $0.sessionStatus = .active }) {
            unlockedAccount = updated
            emit(.sessionChanged)
        }
        return AccessGrant(token: response.accessToken, expiresIn: TimeInterval(response.expiresIn))
    }
}
