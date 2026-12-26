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
        let environment: ServerEnvironment
        do {
            environment = try ServerEnvironment(
                baseURL: baseURL,
                allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
                customHeaders: customHeaders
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

        return try await withTemporaryClient(serverURL: serverURL, customHeaders: customHeaders) { environment, tempClient in
            let prelogin: PreloginResponse
            do { prelogin = try await tempClient.prelogin(email: trimmedEmail) }
            catch { throw VaultCoreError.map(error) }

            guard let preloginKdfConfig = prelogin.kdfParameters else {
                throw VaultCoreError.crypto("Server requested unsupported KDF type (\(prelogin.kdf)).")
            }

            let (masterKey, authHash): (SecretBox, String)
            do {
                (masterKey, authHash) = try await offloadBlocking {
                    let mk = try KDF.deriveMasterKey(password: password, email: trimmedEmail, parameters: preloginKdfConfig)
                    do {
                        return (mk, try KDF.masterPasswordHash(masterKey: mk, password: password))
                    } catch {
                        mk.erase()
                        throw error
                    }
                }
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { masterKey.erase() }

            // Load existing account BEFORE reading remembered-device 2FA token so a token from
            // one server or account is never leaked to a different server/account.
            let existingAccount = try? await database.loadAccount()
            let matchesExistingServerAndEmail = existingAccount != nil
                && existingAccount?.serverURL == environment.baseURL.absoluteString
                && existingAccount?.email.lowercased() == trimmedEmail.lowercased()

            var effectiveTwoFactor = twoFactor
            var usedRememberedDevice = false
            if effectiveTwoFactor == nil,
               matchesExistingServerAndEmail,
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
                    case .twoFactorRequired, .unauthorized, .httpStatus(400, _):
                        try? await keychain.setRememberedDevice(nil)
                    default: break
                    }
                }
                if case .httpStatus(400, let msg) = netError {
                    if effectiveTwoFactor == nil,
                       msg?.localizedCaseInsensitiveContains("invalid") == true
                           || msg?.localizedCaseInsensitiveContains("username") == true {
                        throw VaultCoreError.invalidCredentials
                    }
                    if effectiveTwoFactor != nil {
                        let detail = msg.map(LogRedaction.redact)?.trimmingCharacters(in: .whitespacesAndNewlines)
                        if let detail, !detail.isEmpty {
                            throw VaultCoreError.invalidInput(detail)
                        }
                        throw VaultCoreError.invalidInput("Invalid verification code. Please try again.")
                    }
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

            let effectiveKdfConfig = Self.resolveEffectiveKdfParameters(
                unlockKdf: tokenResponse.userDecryptionOptions?.masterPasswordUnlock?.kdf,
                fallback: preloginKdfConfig
            )

            let userKey: SymmetricCryptoKey
            do {
                if effectiveSalt.lowercased() == trimmedEmail.lowercased() && effectiveKdfConfig == preloginKdfConfig {
                    let stretched = try KeyStretch.stretchMasterKey(masterKey)
                    defer { stretched.erase() }
                    let box = try SymmetricCrypto.decryptToSecretBox(protectedUserKey, using: stretched)
                    do {
                        userKey = try SymmetricCryptoKey(taking: box)
                    } catch {
                        box.erase()
                        throw error
                    }
                } else {
                    let (unwrapped, _) = try await VaultCrypto.unwrapUserKey(
                        password: password,
                        kdfSalt: effectiveSalt,
                        kdfConfig: effectiveKdfConfig,
                        protectedUserKey: protectedUserKey.stringValue,
                        computeAuthHash: false
                    )
                    userKey = unwrapped
                }
            } catch is CancellationError {
                throw VaultCoreError.cancelled
            } catch CryptoError.excessiveKdfParameters {
                throw VaultCoreError.map(CryptoError.excessiveKdfParameters)
            } catch CryptoError.macMismatch, CryptoError.decryptionFailed, CryptoError.invalidKeyLength {
                throw VaultCoreError.invalidCredentials
            } catch {
                throw VaultCoreError.map(error)
            }

            let latestExistingAccount = (try? await database.loadAccount()) ?? existingAccount
            let isSameUser = latestExistingAccount?.id == profile.id
                && latestExistingAccount?.serverURL == environment.baseURL.absoluteString
            let didRotateUserKey = isSameUser
                && latestExistingAccount?.protectedUserKey != protectedUserKey.stringValue

            var biometricEnabled = false
            if !isSameUser {
                await lock()
                await sshAgentManager.clearApprovals()
                await sshAgentManager.stopForTeardown()
                await resetSSHAgentPolicyForTeardown()
                lastSyncError = nil
                await keychain.disableBiometricUnlock()
                await keychain.clearSessionSecrets()
                try await database.clearAccountAndVault()
                await identityPublisher.removeAll()
            } else if didRotateUserKey {
                // Protected UserKey rotated on the server; invalidate any stale Secure Enclave wrapped key.
                await keychain.disableBiometricUnlock()
                biometricEnabled = false
            } else {
                biometricEnabled = latestExistingAccount?.biometricUnlockEnabled ?? false
            }

            let stored = StoredAccount(
                id: profile.id,
                email: profile.email.isEmpty ? trimmedEmail : profile.email,
                name: profile.name,
                serverURL: environment.baseURL.absoluteString,
                kdfConfig: effectiveKdfConfig,
                kdfSalt: effectiveSalt,
                protectedUserKey: protectedUserKey.stringValue,
                securityStamp: profile.securityStamp,
                biometricUnlockEnabled: biometricEnabled,
                sessionStatus: .active,
                createdAt: isSameUser ? (latestExistingAccount?.createdAt ?? Date()) : Date(),
                lastSyncDate: isSameUser ? latestExistingAccount?.lastSyncDate : nil,
                lastRevisionDate: isSameUser ? latestExistingAccount?.lastRevisionDate : nil
            )

            do {
                if let refresh = tokenResponse.refreshToken, !refresh.isEmpty {
                    try await keychain.setRefreshToken(refresh)
                }
                if let newRemembered = tokenResponse.twoFactorToken, !newRemembered.isEmpty {
                    try await keychain.setRememberedDevice(newRemembered)
                }
                try await keychain.setCustomHeaders(environment.customHeaders)
                try await database.saveAccount(stored)
                _ = try? await database.recordRecentServer(url: environment.baseURL.absoluteString)
            } catch {
                userKey.erase()
                throw VaultCoreError.map(error)
            }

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
            do {
                let prelogin = try await client.prelogin(email: trimmedEmail)
                guard let kdf = prelogin.kdfParameters else {
                    throw VaultCoreError.crypto("Server requested unsupported KDF type (\(prelogin.kdf)).")
                }

                let authHash: String = try await offloadBlocking {
                    let mk = try KDF.deriveMasterKey(password: password, email: trimmedEmail, parameters: kdf)
                    defer { mk.erase() }
                    return try KDF.masterPasswordHash(masterKey: mk, password: password)
                }
                try await client.sendTwoFactorEmailLogin(email: trimmedEmail, masterPasswordHash: authHash)
            } catch {
                throw VaultCoreError.map(error)
            }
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
        let startEpoch = epoch
        guard let account = try await database.loadAccount() else { throw VaultCoreError.noAccount }
        guard epoch == startEpoch else { throw VaultCoreError.cancelled }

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
        } catch CryptoError.excessiveKdfParameters {
            if configuration.mode == .autoFill {
                throw VaultCoreError.crypto(
                    "This account's Argon2id memory setting exceeds the AutoFill extension limit. Enable Face ID / Touch ID unlock in OpenVault to use AutoFill."
                )
            }
            throw VaultCoreError.map(CryptoError.excessiveKdfParameters)
        } catch CryptoError.macMismatch, CryptoError.decryptionFailed, CryptoError.invalidKeyLength {
            throw VaultCoreError.invalidCredentials
        } catch {
            throw VaultCoreError.map(error)
        }

        // Verify the account wasn't signed out or switched while KDF was running off-actor.
        guard epoch == startEpoch,
              let currentAccount = try? await database.loadAccount(),
              currentAccount.id == account.id,
              currentAccount.serverURL == account.serverURL,
              currentAccount.protectedUserKey == account.protectedUserKey else {
            userKey.erase()
            throw VaultCoreError.cancelled
        }

        try await installUnlockedState(account: currentAccount, userKey: userKey, initialGrant: nil)
        return AccountInfo(from: currentAccount)
    }

    @discardableResult
    public func unlockWithBiometrics(
        reason: String = "Unlock your OpenVault vault",
        fallbackTitle: String? = nil,
        context externalContext: BiometricContextBox? = nil
    ) async throws -> AccountInfo {
        let startEpoch = epoch
        guard let account = try await database.loadAccount() else { throw VaultCoreError.noAccount }
        guard epoch == startEpoch else { throw VaultCoreError.cancelled }

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(
                reason: reason,
                fallbackTitle: fallbackTitle,
                context: externalContext
            )
        } catch SecurityBridgeError.biometricInvalidated {
            guard !Task.isCancelled, epoch == startEpoch else {
                throw VaultCoreError.cancelled
            }
            await keychain.disableBiometricUnlock()
            guard !Task.isCancelled, epoch == startEpoch else {
                throw VaultCoreError.cancelled
            }
            _ = try? await database.mutateAccount { $0.biometricUnlockEnabled = false }
            emit(.sessionChanged)
            throw VaultCoreError.securityBridge(.biometricInvalidated)
        } catch {
            throw VaultCoreError.map(error)
        }

        guard epoch == startEpoch,
              let currentAccount = try? await database.loadAccount(),
              currentAccount.id == account.id,
              currentAccount.serverURL == account.serverURL else {
            userKey.erase()
            throw VaultCoreError.cancelled
        }

        try await installUnlockedState(account: currentAccount, userKey: userKey, initialGrant: nil)
        return AccountInfo(from: currentAccount)
    }

    public func verifyMasterPassword(_ password: String) async throws -> Bool {
        let (account, userKey, expectedEpoch) = try requireUnlocked()
        guard !password.isEmpty else { return false }
        let keyCopy = userKey.isolatedCopy()
        defer { keyCopy.erase() }
        let verified = try await VaultCrypto.verifyMasterPassword(
            password: password,
            kdfSalt: account.effectiveKdfSalt,
            kdfConfig: account.kdfConfig,
            protectedUserKey: account.protectedUserKey,
            expectedUserKey: keyCopy,
            maximumMemoryKiB: effectiveKDFMaximumMemoryKiB
        )
        try requireEpoch(expectedEpoch)
        return verified
    }

    public func enableBiometricUnlock() async throws {
        let (_, userKey, expectedEpoch) = try requireUnlocked()
        let keyCopy = userKey.isolatedCopy()
        defer { keyCopy.erase() }
        do {
            try await keychain.enableBiometricUnlock(userKey: keyCopy)
        } catch {
            throw VaultCoreError.map(error)
        }
        guard epoch == expectedEpoch, unlockedUserKey != nil else {
            await keychain.disableBiometricUnlock()
            throw VaultCoreError.locked
        }
        let updated = try await database.mutateAccount { $0.biometricUnlockEnabled = true }
        try requireEpoch(expectedEpoch)
        if let updated {
            unlockedAccount = updated
        }
        emit(.sessionChanged)
    }

    public func disableBiometricUnlock() async {
        guard let (_, _, expectedEpoch) = try? requireUnlocked() else { return }
        await keychain.disableBiometricUnlock()
        guard epoch == expectedEpoch, unlockedUserKey != nil else { return }
        if let updated = try? await database.mutateAccount({ $0.biometricUnlockEnabled = false }) {
            if epoch == expectedEpoch, unlockedAccount != nil {
                unlockedAccount = updated
            }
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
        let lockEpoch = epoch
        pauseBackgroundWork()
        invalidateAPIClient()

        unlockedUserKey?.erase()
        unlockedUserKey = nil
        unlockedAccount = nil
        lastSyncError = nil
        cachedItemsByID.removeAll()
        cachedFolders.removeAll()
        cachedSends.removeAll()
        cachedAutoFillLoginItems = nil
        cachedAutoFillPasskeyItems = nil
        didLoadAutoFillLocalState = false
        rawEquivalentDomainGroups = []
        didBuildEquivalentMatcher = false
        equivalentMatcher = EquivalentDomainMatcher()
        recentUseCache = [:]
        didLoadRecentUse = false
        projectionRevision &+= 1

        if configuration.mode == .app {
            await autoFillSessionBridge.clearUnlockedSession(epoch: lockEpoch)
        }
        await sshAgentManager.clearApprovals()
        await database.closeConnection()
        emit(.sessionChanged)
    }

    public func signOut() async {
        await lock()
        await sshAgentManager.stopForTeardown()
        await resetSSHAgentPolicyForTeardown()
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

    // MARK: - Internal Unlock Commit & KDF Helper

    private static func resolveEffectiveKdfParameters(
        unlockKdf: MasterPasswordUnlockKdf?,
        fallback: KdfParameters
    ) -> KdfParameters {
        guard let unlockKdf, let kdfType = unlockKdf.kdfType, let iterations = unlockKdf.iterations, iterations > 0 else {
            return fallback
        }
        switch kdfType {
        case 0:
            return .pbkdf2(iterations: iterations)
        case 1:
            if let memory = unlockKdf.memory, memory > 0,
               let parallelism = unlockKdf.parallelism, parallelism > 0 {
                return .argon2id(iterations: iterations, memoryMiB: memory, parallelism: parallelism)
            }
            return fallback
        default:
            return fallback
        }
    }

    func installUnlockedState(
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
        cachedAutoFillPasskeyItems = nil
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

        let currentPolicy = await policy()
        try requireEpoch(targetEpoch)

        let sessionKeyCopy = userKey.isolatedCopy()
        defer { sessionKeyCopy.erase() }
        await autoFillSessionBridge.publishUnlockedSession(
            account: account,
            userKey: sessionKeyCopy,
            policy: currentPolicy,
            epoch: targetEpoch
        )
        try requireEpoch(targetEpoch)

        restartBackgroundSyncLoopIfEnabled(policy: currentPolicy)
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
