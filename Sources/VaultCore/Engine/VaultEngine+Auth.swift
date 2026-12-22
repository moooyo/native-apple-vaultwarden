import Foundation
import LocalAuthentication
import VaultBase

extension VaultEngine {
    // MARK: - Sign In & Account Lifecycle

    private func withTemporaryClient<T>(
        serverURL: String,
        customHeaders: [String: String],
        _ body: (ServerEnvironment, BitwardenAPIClient) async throws -> T
    ) async throws -> T {
        guard let baseURL = ServerEnvironment.parseServerURL(serverURL) else {
            throw VaultCoreError.invalidInput("Enter a valid HTTPS server URL.")
        }
        let sanitizedHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        let environment: ServerEnvironment
        do {
            environment = try ServerEnvironment(
                baseURL: baseURL,
                allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
                customHeaders: sanitizedHeaders
            )
        } catch {
            throw VaultCoreError.map(error)
        }
        let client = BitwardenAPIClient(
            environment: environment,
            transport: HTTPTransport(environment: environment, baseConfiguration: configuration.urlSessionConfiguration)
        )
        defer { client.invalidateAndCancel() }
        return try await body(environment, client)
    }

    @discardableResult
    public func signIn(
        serverURL: String,
        email: String,
        password: String,
        customHeaders: [String: String] = [:],
        twoFactor: TwoFactorLoginRequest? = nil
    ) async throws -> AccountInfo {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEmail.isEmpty, !password.isEmpty else {
            throw VaultCoreError.invalidInput("Email and master password are required.")
        }

        let sanitizedHeaders = ServerEnvironment.sanitizeCustomHeaders(customHeaders)
        return try await withTemporaryClient(serverURL: serverURL, customHeaders: sanitizedHeaders) { environment, tempClient in
            let prelogin: PreloginResponse
            do { prelogin = try await tempClient.prelogin(email: trimmedEmail) }
            catch { throw VaultCoreError.map(error) }

            guard let kdfConfig = prelogin.kdfParameters else {
                throw VaultCoreError.crypto("Server requested unsupported KDF type (\(prelogin.kdf)).")
            }

            let (masterKey, authHash): (SecretBox, String) = try await offloadBlocking {
                let mk = try KDF.deriveMasterKey(password: password, email: trimmedEmail, parameters: kdfConfig)
                do {
                    return (mk, try KDF.masterPasswordHash(masterKey: mk, password: password))
                } catch {
                    mk.erase()
                    throw error
                }
            }
            defer { masterKey.erase() }

            var effectiveTwoFactor = twoFactor
            var usedRememberedDevice = false
            if effectiveTwoFactor == nil,
               let remembered = try? await keychain.rememberedDevice(),
               !remembered.isEmpty {
                effectiveTwoFactor = TwoFactorLoginRequest(provider: .remember, token: remembered, remember: true)
                usedRememberedDevice = true
            }

            let tokenResponse: TokenResponse
            do {
                tokenResponse = try await tempClient.passwordToken(
                    email: trimmedEmail,
                    masterPasswordHash: authHash,
                    device: configuration.device,
                    twoFactor: effectiveTwoFactor
                )
            } catch let netError as NetworkingError {
                if usedRememberedDevice {
                    switch netError {
                    case .twoFactorRequired, .unauthorized, .httpStatus(400, _, _):
                        try? await keychain.setRememberedDevice(nil)
                    default: break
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

            let grant = AccessGrant(token: tokenResponse.accessToken, expiresIn: TimeInterval(tokenResponse.expiresIn))
            await tempClient.installGrant(grant)
            let profile: ProfileResponse
            do { profile = try await tempClient.profile() }
            catch { throw VaultCoreError.map(error) }

            let protectedUserKey = tokenResponse.key
                ?? tokenResponse.userDecryptionOptions?.masterPasswordUnlock?.masterKeyEncryptedUserKey
                ?? profile.key
            guard let protectedUserKey else {
                throw VaultCoreError.crypto("Server response did not include a protected UserKey.")
            }

            let effectiveSalt = tokenResponse.userDecryptionOptions?.masterPasswordUnlock?.salt
                ?? (profile.email.isEmpty ? trimmedEmail : profile.email)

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

            let existingAccount = try? await database.loadAccount()
            let isSameUser = existingAccount?.id == profile.id && existingAccount?.serverURL == environment.baseURL.absoluteString
            if !isSameUser {
                await keychain.disableBiometricUnlock()
                await keychain.clearSessionSecrets()
                try await database.clearAccountAndVault()
                await identityPublisher.removeAll()
            }

            let stored = StoredAccount(
                id: profile.id,
                email: profile.email.isEmpty ? trimmedEmail : profile.email,
                name: profile.name,
                serverURL: environment.baseURL.absoluteString,
                kdfConfig: kdfConfig,
                kdfSalt: effectiveSalt,
                protectedUserKey: protectedUserKey.stringValue,
                securityStamp: profile.securityStamp,
                biometricUnlockEnabled: isSameUser ? (existingAccount?.biometricUnlockEnabled ?? false) : false,
                sessionStatus: .active,
                createdAt: isSameUser ? (existingAccount?.createdAt ?? Date()) : Date(),
                lastSyncDate: isSameUser ? existingAccount?.lastSyncDate : nil,
                lastRevisionDate: isSameUser ? existingAccount?.lastRevisionDate : nil
            )

            if let refresh = tokenResponse.refreshToken, !refresh.isEmpty {
                try await keychain.setRefreshToken(refresh)
            }
            if let newRemembered = tokenResponse.twoFactorToken, !newRemembered.isEmpty {
                try await keychain.setRememberedDevice(newRemembered)
            }
            try await keychain.setCustomHeaders(sanitizedHeaders)
            try await database.saveAccount(stored)
            _ = try? await database.recordRecentServer(url: environment.baseURL.absoluteString)

            try await installUnlockedState(account: stored, userKey: userKey, initialGrant: grant)
            return AccountInfo(from: stored)
        }
    }

    public func sendTwoFactorEmail(
        serverURL: String,
        email: String,
        password: String,
        customHeaders: [String: String] = [:]
    ) async throws {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEmail.isEmpty, !password.isEmpty else {
            throw VaultCoreError.invalidInput("Server URL, email, and master password are required.")
        }
        try await withTemporaryClient(serverURL: serverURL, customHeaders: customHeaders) { _, client in
            let prelogin = try await client.prelogin(email: trimmedEmail)
            guard let kdf = prelogin.kdfParameters else {
                throw VaultCoreError.crypto("Server requested unsupported KDF type (\(prelogin.kdf)).")
            }

            let authHash: String = try await offloadBlocking {
                let mk = try KDF.deriveMasterKey(password: password, email: trimmedEmail, parameters: kdf)
                defer { mk.erase() }
                return try KDF.masterPasswordHash(masterKey: mk, password: password)
            }
            do { try await client.sendTwoFactorEmailLogin(email: trimmedEmail, masterPasswordHash: authHash) }
            catch { throw VaultCoreError.map(error) }
        }
    }

    public func requestPasswordHint(
        serverURL: String,
        email: String,
        customHeaders: [String: String] = [:]
    ) async throws {
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEmail.isEmpty else {
            throw VaultCoreError.invalidInput("Server URL and email are required.")
        }
        try await withTemporaryClient(serverURL: serverURL, customHeaders: customHeaders) { _, client in
            do { try await client.passwordHint(email: trimmedEmail) }
            catch { throw VaultCoreError.map(error) }
        }
    }

    // MARK: - Unlock, Lock & Sign Out

    private var effectiveKDFMaximumMemoryKiB: Int {
        configuration.mode == .autoFill
            ? KDF.extensionSafeMaximumMemoryKiB
            : KDF.defaultMaximumMemoryKiB
    }

    @discardableResult
    public func unlockWithPassword(_ password: String) async throws -> AccountInfo {
        guard !password.isEmpty else { throw VaultCoreError.invalidCredentials }
        guard let account = try await database.loadAccount() else { throw VaultCoreError.noAccount }

        let userKey: SymmetricCryptoKey
        do {
            (userKey, _) = try await VaultCrypto.unwrapUserKey(
                password: password,
                kdfSalt: account.effectiveKdfSalt,
                kdfConfig: account.kdfConfig,
                protectedUserKey: account.protectedUserKey,
                maximumMemoryKiB: effectiveKDFMaximumMemoryKiB,
                computeAuthHash: false
            )
        } catch is CancellationError {
            throw VaultCoreError.cancelled
        } catch CryptoError.excessiveKdfParameters where configuration.mode == .autoFill {
            throw VaultCoreError.crypto(
                "This account's Argon2id memory setting exceeds the AutoFill extension limit. Enable Face ID / Touch ID unlock in OpenVault to use AutoFill."
            )
        } catch {
            throw VaultCoreError.invalidCredentials
        }

        try await installUnlockedState(account: account, userKey: userKey, initialGrant: nil)
        return AccountInfo(from: account)
    }

    @discardableResult
    public func unlockWithBiometrics(
        reason: String = "Unlock your OpenVault vault",
        fallbackTitle: String? = nil,
        context externalContext: BiometricContextBox? = nil
    ) async throws -> AccountInfo {
        guard let account = try await database.loadAccount() else { throw VaultCoreError.noAccount }
        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(
                reason: reason,
                fallbackTitle: fallbackTitle,
                context: externalContext
            )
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
            expectedUserKey: userKey,
            maximumMemoryKiB: effectiveKDFMaximumMemoryKiB
        )
    }

    public func enableBiometricUnlock() async throws {
        let (_, userKey, _) = try requireUnlocked()
        do { try await keychain.enableBiometricUnlock(userKey: userKey) }
        catch { throw VaultCoreError.map(error) }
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
        let account: StoredAccount? = if let unlockedAccount { unlockedAccount } else { try? await database.loadAccount() }
        guard let account, account.biometricUnlockEnabled else { return false }
        return await keychain.isBiometricUnlockEnabled()
    }

    public func lock() async {
        epoch &+= 1
        pauseBackgroundWork()
        invalidateAPIClient()

        unlockedUserKey?.erase()
        unlockedUserKey = nil
        unlockedAccount = nil
        cachedItemsByID.removeAll()
        cachedFolders.removeAll()
        cachedSends.removeAll()
        cachedAutoFillLoginItems = nil
        didLoadAutoFillLocalState = false
        rawEquivalentDomainGroups = []
        didBuildEquivalentMatcher = false
        equivalentMatcher = EquivalentDomainMatcher()
        recentUseCache = [:]
        didLoadRecentUse = false
        projectionRevision &+= 1

        await sshAgentManager.clearApprovals()
        await database.closeConnection()
        emit(.sessionChanged)
    }

    public func signOut() async {
        await lock()
        await sshAgentManager.stopForTeardown()
        _ = try? await database.savePolicy({
            var p = (try? await database.loadPolicy()) ?? CorePolicySnapshot()
            p.sshAgentEnabled = false
            p.sshAgentBitwardenCompatEnabled = false
            return p
        }())
        await keychain.disableBiometricUnlock()
        await keychain.clearSessionSecrets()
        try? await database.clearAccountAndVault()
        await database.closeConnection()
        await identityPublisher.removeAll()
        emit(.sessionChanged)
    }

    // MARK: - Homelab Custom Headers

    public func customHeaders() async -> [String: String] {
        (try? await keychain.customHeaders()) ?? [:]
    }

    public func updateCustomHeaders(_ headers: [String: String]) async throws {
        try await keychain.setCustomHeaders(headers)
        invalidateAPIClient()
    }

    // MARK: - Internal Unlock Commit

    private func installUnlockedState(
        account: StoredAccount,
        userKey: SymmetricCryptoKey,
        initialGrant: AccessGrant?
    ) async throws {
        epoch &+= 1
        let targetEpoch = epoch

        pauseBackgroundWork()
        invalidateAPIClient()
        unlockedUserKey?.erase()
        unlockedUserKey = userKey
        unlockedAccount = account
        pendingInitialGrant = initialGrant
        cachedAutoFillLoginItems = nil
        didLoadAutoFillLocalState = false
        rawEquivalentDomainGroups = []
        didBuildEquivalentMatcher = false
        equivalentMatcher = EquivalentDomainMatcher()
        recentUseCache = [:]
        didLoadRecentUse = false

        if configuration.mode == .autoFill {
            return
        }

        do {
            try await rebuildInMemoryProjections(userKey: userKey, expectedEpoch: targetEpoch)
            try requireEpoch(targetEpoch)
        } catch {
            if epoch == targetEpoch { await lock() }
            throw VaultCoreError.map(error)
        }

        restartBackgroundSyncLoopIfEnabled(policy: await policy())
        emit(.sessionChanged)
        emit(.vaultChanged)

        if !(sshAgentManager is NoopSSHAgentManager) {
            Task { [weak self] in
                guard let self else { return }
                let before = await self.sshAgentStatus()
                await self.sshAgentManager.refreshPublicIdentities()
                let after = await self.sshAgentStatus()
                if before != after {
                    await self.emit(.vaultChanged)
                }
            }
        }
    }
}
