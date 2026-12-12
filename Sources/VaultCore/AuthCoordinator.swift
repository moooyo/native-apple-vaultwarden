import Foundation
import VaultCrypto
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultSecurityBridge
import VaultStorage

extension VaultContainer {
    // MARK: - Accounts

    public func accounts() async throws -> [AccountInfo] {
        do {
            let accountRows = try await database.allAccounts()
            let sessions = try await database.allSessions()
            let sessionsByAccountID = Dictionary(uniqueKeysWithValues: sessions.map { ($0.accountID, $0) })

            var result: [AccountInfo] = []
            result.reserveCapacity(accountRows.count)
            for row in accountRows {
                let info = try await buildAccountInfo(
                    accountRow: row,
                    sessionRow: sessionsByAccountID[row.id]
                )
                result.append(info)
            }
            return result
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func activeAccount() async throws -> AccountInfo? {
        do {
            guard let session = try await database.activeSession(),
                  let accountRow = try await database.account(id: session.accountID) else {
                return nil
            }
            return try await buildAccountInfo(accountRow: accountRow, sessionRow: session)
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        let accountRow = try await requireAccountRow(accountID: accountID)
        let session = try await requireSessionRow(accountID: accountID)

        do {
            try await database.setActiveAccount(accountID: accountID)
        } catch VaultStorageError.notFound {
            throw VaultCoreError.accountNotFound
        } catch {
            throw VaultCoreError.map(error)
        }

        // Update AutoFill lease to reflect the newly active account when unlocked.
        if await keyring.isUnlocked(accountID: accountID) {
            try? await publishAutoFillLeaseIfAvailable(accountID: accountID, sessionID: session.sessionID)
            if sshAgentEnabled {
                await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
            }
        } else {
            try? await autoFillLease.revoke()
        }

        emit(.activeAccountChanged(accountID: accountID))
        let updatedSession = try await database.session(accountID: accountID)
        return try await buildAccountInfo(accountRow: accountRow, sessionRow: updatedSession)
    }

    // MARK: - Sign In & Two-Factor

    public func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        let normalizedEmail = request.email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedEmail.isEmpty else {
            throw VaultCoreError.invalidInput("Email address is required.")
        }
        guard !request.password.isEmpty else {
            throw VaultCoreError.invalidInput("Master password is required.")
        }

        let environment = try makeServerEnvironment(
            serverURL: request.serverURL,
            identityURL: request.identityURL,
            apiURL: request.apiURL
        )
        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)

        let prelogin: PreloginResponse
        do {
            prelogin = try await client.prelogin(email: normalizedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }

        let kdfParameters = try Self.makeKdfParameters(
            kdfTypeRaw: prelogin.kdf,
            iterations: prelogin.kdfIterations,
            memory: prelogin.kdfMemory,
            parallelism: prelogin.kdfParallelism
        )

        let masterPasswordHash: String
        do {
            let masterKey = try KDF.deriveMasterKey(
                password: request.password,
                email: normalizedEmail,
                parameters: kdfParameters
            )
            masterPasswordHash = try KDF.masterPasswordHash(
                masterKey: masterKey,
                password: request.password,
                purpose: .serverAuthorization
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let twoFactorRequest: TwoFactorLoginRequest?
        if let provider = request.twoFactorProvider,
           let token = request.twoFactorToken?.trimmingCharacters(in: .whitespacesAndNewlines),
           !token.isEmpty {
            twoFactorRequest = TwoFactorLoginRequest(
                provider: provider,
                token: token,
                remember: request.rememberTwoFactor
            )
        } else {
            twoFactorRequest = nil
        }

        let tokenResponse: TokenResponse
        do {
            tokenResponse = try await client.passwordToken(
                email: normalizedEmail,
                masterPasswordHash: masterPasswordHash,
                device: configuration.deviceMetadata,
                twoFactor: twoFactorRequest
            )
        } catch let error as NetworkingError {
            switch error {
            case .twoFactorRequired(let providers, let details):
                return .twoFactorRequired(providers: providers, details: details)
            case .unauthorized:
                throw VaultCoreError.invalidCredentials
            case .httpStatus(400, let message, _):
                let lower = (message ?? "").lowercased()
                if lower.contains("username") || lower.contains("password") || lower.contains("invalid_grant") || lower.contains("invalid") {
                    throw VaultCoreError.invalidCredentials
                }
                throw VaultCoreError.mapNetworkingError(error)
            default:
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            throw VaultCoreError.map(error)
        }

        // Resolve canonical account identity and keys via /api/accounts/profile (falling back to JWT sub).
        // Use an isolated provisional auth key so a failed re-login never clobbers or revokes an
        // already-active session's live `AuthMiddleware` grant for the same `accountID`.
        let jwtSubject = Self.extractJWTSubject(from: tokenResponse.accessToken)
            ?? UUID().uuidString.lowercased()
        let provisionalAuthKey = "__signin__.\(UUID().uuidString.lowercased())"
        let provisionalLease = AccountSessionLease(
            accountID: provisionalAuthKey,
            sessionID: UUID(),
            generation: 0,
            issuedAt: now()
        )
        let accessGrant = AccessGrant(
            token: tokenResponse.accessToken,
            expiresIn: TimeInterval(tokenResponse.expiresIn)
        )
        await authMiddleware.installGrant(
            accountID: provisionalAuthKey,
            lease: provisionalLease,
            grant: accessGrant
        )

        let profile: ProfileResponse?
        do {
            profile = try await client.profile(accountID: provisionalAuthKey, lease: provisionalLease)
        } catch let error as NetworkingError {
            await authMiddleware.revoke(accountID: provisionalAuthKey)
            if case .httpStatus(404, _, _) = error {
                profile = nil
            } else {
                throw VaultCoreError.mapNetworkingError(error)
            }
        } catch {
            await authMiddleware.revoke(accountID: provisionalAuthKey)
            throw VaultCoreError.map(error)
        }
        await authMiddleware.revoke(accountID: provisionalAuthKey)

        let accountID = profile?.id ?? jwtSubject

        guard let protectedUserKey = tokenResponse.key ?? profile?.key else {
            throw VaultCoreError.crypto("Server did not return a protected user key.")
        }
        let protectedPrivateKey = tokenResponse.privateKey ?? profile?.privateKey

        let effectiveKdfType = tokenResponse.kdf ?? prelogin.kdf
        let effectiveIterations = tokenResponse.kdfIterations ?? prelogin.kdfIterations
        let effectiveMemory = tokenResponse.kdfMemory ?? prelogin.kdfMemory
        let effectiveParallelism = tokenResponse.kdfParallelism ?? prelogin.kdfParallelism
        let effectiveKdfParameters = try Self.makeKdfParameters(
            kdfTypeRaw: effectiveKdfType,
            iterations: effectiveIterations,
            memory: effectiveMemory,
            parallelism: effectiveParallelism
        )

        var protectedOrgKeys: [String: EncString] = [:]
        if let profile {
            for org in profile.organizations where org.enabled {
                if let orgKey = org.key {
                    protectedOrgKeys[org.id] = orgKey
                }
            }
        }

        // Unlock keyring first to verify master password against protectedUserKey before persisting.
        let generation: UInt64
        do {
            generation = try await keyring.unlock(
                accountID: accountID,
                password: request.password,
                email: profile?.email ?? normalizedEmail,
                parameters: effectiveKdfParameters,
                protectedUserKey: protectedUserKey,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        let sessionID = UUID()
        let accountRow = AccountRow(
            id: accountID,
            email: profile?.email ?? normalizedEmail,
            serverURL: environment.baseURL.absoluteString,
            identityURL: request.identityURL,
            apiURL: request.apiURL,
            kdfType: effectiveKdfType,
            kdfIterations: effectiveIterations,
            kdfMemory: effectiveMemory,
            kdfParallelism: effectiveParallelism,
            revisionDate: nil,
            securityStamp: profile?.securityStamp,
            encUserKey: protectedUserKey.stringValue,
            encPrivateKey: protectedPrivateKey?.stringValue
        )
        let sessionRow = AccountSessionRow(
            accountID: accountID,
            sessionID: sessionID,
            refreshToken: tokenResponse.refreshToken,
            biometricEnvelope: nil,
            isActive: true,
            updatedAt: now()
        )

        do {
            try await mutationCoordinator.run { [database, profile] in
                try await database.upsertAccount(accountRow)
                try await database.upsertSession(sessionRow)
                if let organizations = profile?.organizations, !organizations.isEmpty {
                    let orgRows = organizations.map { org in
                        OrganizationRow(
                            id: org.id,
                            accountID: accountID,
                            name: org.name,
                            encOrgKey: org.key?.stringValue,
                            status: org.status,
                            enabled: org.enabled
                        )
                    }
                    try await database.upsertOrganizations(orgRows)
                }
                if let rememberedToken = tokenResponse.twoFactorToken,
                   !rememberedToken.isEmpty,
                   request.rememberTwoFactor {
                    try await database.setRememberedDevice(rememberedToken, accountID: accountID)
                }
            }
        } catch {
            await keyring.lock(accountID: accountID)
            await authMiddleware.revoke(accountID: accountID)
            throw VaultCoreError.map(error)
        }

        // Clear any stale Secure Enclave biometric wrap from a prior session/key rotation
        // so re-signing in never leaves an outdated biometric key active.
        await keychain.disableBiometricUnlock(accountID: accountID)

        if let refreshToken = tokenResponse.refreshToken, !refreshToken.isEmpty {
            do {
                try await keychain.setSecret(
                    Data(refreshToken.utf8),
                    account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID),
                    biometryGated: false
                )
            } catch {
                try? await keychain.removeSecret(
                    account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
                )
            }
        }

        let finalLease = AccountSessionLease(
            accountID: accountID,
            sessionID: sessionID,
            generation: generation,
            issuedAt: now()
        )
        sessionLeases[accountID] = finalLease
        await authMiddleware.installGrant(
            accountID: accountID,
            lease: finalLease,
            grant: accessGrant
        )

        apiClients[accountID] = (environment, client)
        syncEngines.removeValue(forKey: accountID)
        invalidateSummaryCache(accountID: accountID)

        _ = try? await writeOnlyBox.ensureKeyPair(accountID: accountID, keyring: keyring)
        try? await publishAutoFillLeaseIfAvailable(accountID: accountID, sessionID: sessionID)
        startRealtimePushIfEnabled(accountID: accountID, lease: finalLease)

        let info = try await buildAccountInfo(accountRow: accountRow, sessionRow: sessionRow)
        emit(.signedIn(info))
        emit(.unlocked(accountID: accountID))
        emit(.activeAccountChanged(accountID: accountID))
        return .authenticated(info)
    }

    public func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String,
        password: String
    ) async throws {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedEmail.isEmpty, !password.isEmpty else {
            throw VaultCoreError.invalidInput("Email and master password are required.")
        }

        let environment = try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL
        )
        let client = apiClientFactory(environment, authMiddleware)

        let prelogin: PreloginResponse
        do {
            prelogin = try await client.prelogin(email: normalizedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }

        let kdfParameters = try Self.makeKdfParameters(
            kdfTypeRaw: prelogin.kdf,
            iterations: prelogin.kdfIterations,
            memory: prelogin.kdfMemory,
            parallelism: prelogin.kdfParallelism
        )

        let hash: String
        do {
            let masterKey = try KDF.deriveMasterKey(
                password: password,
                email: normalizedEmail,
                parameters: kdfParameters
            )
            hash = try KDF.masterPasswordHash(
                masterKey: masterKey,
                password: password,
                purpose: .serverAuthorization
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        do {
            try await client.sendTwoFactorEmailLogin(
                email: normalizedEmail,
                masterPasswordHash: hash
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func requestPasswordHint(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String
    ) async throws {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedEmail.isEmpty, normalizedEmail.contains("@") else {
            throw VaultCoreError.invalidInput("A valid email address is required.")
        }

        let environment = try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL
        )
        let client = apiClientFactory(environment, authMiddleware)

        do {
            try await client.passwordHint(email: normalizedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    // MARK: - Unlock / Biometrics / Lock / Sign Out

    public func unlockWithMasterPassword(
        accountID: String,
        password: String
    ) async throws -> AccountInfo {
        guard !password.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let session = try await requireSessionRow(accountID: accountID)
        let (kdfParameters, email, protectedUserKey, protectedPrivateKey, protectedOrgKeys) =
            try await loadUnlockMaterials(for: accountRow)

        let generation: UInt64
        do {
            generation = try await keyring.unlock(
                accountID: accountID,
                password: password,
                email: email,
                parameters: kdfParameters,
                protectedUserKey: protectedUserKey,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await finishUnlock(
            accountRow: accountRow,
            session: session,
            generation: generation
        )
    }

    public func unlockWithBiometrics(
        accountID: String,
        reason: String,
        externalizedContext: Data?
    ) async throws -> AccountInfo {
        let accountRow = try await requireAccountRow(accountID: accountID)
        let session = try await requireSessionRow(accountID: accountID)
        let (_, _, _, protectedPrivateKey, protectedOrgKeys) =
            try await loadUnlockMaterials(for: accountRow)

        let userKey = try await unwrapBiometricUserKey(
            accountID: accountID,
            sessionID: session.sessionID,
            reason: reason,
            externalizedContext: externalizedContext
        )
        defer { userKey.erase() }

        let generation: UInt64
        do {
            generation = try await keyring.unlock(
                accountID: accountID,
                userKey: userKey,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await finishUnlock(
            accountRow: accountRow,
            session: session,
            generation: generation
        )
    }

    /// Unlocks `accountID` using a 64-byte `SymmetricCryptoKey` already unwrapped inside the
    /// same-PID macOS UI process that evaluated embedded `LAAuthenticationView` Touch ID.
    public func unlockWithPreverifiedBiometricUserKey(
        accountID: String,
        userKeyData: consuming Data
    ) async throws -> AccountInfo {
        var mutableBytes = consume userKeyData
        defer { mutableBytes.withUnsafeMutableBytes(SecureBytes.erase) }

        guard mutableBytes.count == 64, !mutableBytes.allSatisfy({ $0 == 0 }) else {
            throw VaultCoreError.biometricFailed
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let session = try await requireSessionRow(accountID: accountID)
        let (_, _, _, protectedPrivateKey, protectedOrgKeys) =
            try await loadUnlockMaterials(for: accountRow)

        let userKey: SymmetricCryptoKey
        do {
            userKey = try SymmetricCryptoKey(combined: mutableBytes)
        } catch {
            throw VaultCoreError.biometricFailed
        }
        defer { userKey.erase() }

        let generation: UInt64
        do {
            generation = try await keyring.unlock(
                accountID: accountID,
                userKey: userKey,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        return try await finishUnlock(
            accountRow: accountRow,
            session: session,
            generation: generation
        )
    }

    public func enableBiometricUnlock(accountID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let session = try await requireSessionRow(accountID: accountID)

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keyring.exportUserKeyForWrapping(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { userKey.erase() }

        switch configuration.runtimeProfile {
        case .local:
            guard let wrapper = localBiometricWrapper else {
                throw VaultCoreError.biometricUnavailable
            }
            let binding = Self.biometricBinding(accountID: accountID, sessionID: session.sessionID)
            let envelope: Data
            do {
                envelope = try wrapper.wrap(userKey, binding: binding)
            } catch {
                throw VaultCoreError.map(error)
            }
            do {
                let updated = try await database.setBiometricEnvelope(
                    envelope,
                    accountID: accountID,
                    sessionID: session.sessionID
                )
                guard updated else {
                    throw VaultCoreError.notAuthenticated
                }
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }

        case .signed:
            do {
                try await keychain.enableBiometricUnlock(userKey: userKey, accountID: accountID)
            } catch {
                // Fall back to local biometric wrapper when provided (e.g. macOS XPC handoff).
                if let wrapper = localBiometricWrapper {
                    let binding = Self.biometricBinding(accountID: accountID, sessionID: session.sessionID)
                    do {
                        let envelope = try wrapper.wrap(userKey, binding: binding)
                        _ = try await database.setBiometricEnvelope(
                            envelope,
                            accountID: accountID,
                            sessionID: session.sessionID
                        )
                    } catch {
                        throw VaultCoreError.map(error)
                    }
                } else {
                    throw VaultCoreError.map(error)
                }
            }
        }

        if session.isActive, autoFillAccessMode == .independentBiometric {
            try? await publishAutoFillLeaseIfAvailable(accountID: accountID, sessionID: session.sessionID)
        }
    }

    public func disableBiometricUnlock(accountID: String) async throws {
        let session = try await requireSessionRow(accountID: accountID)

        await keychain.disableBiometricUnlock(accountID: accountID)
        await conditionalTicketStore.clear()
        do {
            _ = try await database.setBiometricEnvelope(
                nil,
                accountID: accountID,
                sessionID: session.sessionID
            )
        } catch {
            throw VaultCoreError.map(error)
        }

        if autoFillAccessMode == .independentBiometric {
            autoFillAccessMode = .activeAppSession
            if session.isActive, await keyring.isUnlocked(accountID: accountID) {
                try? await publishAutoFillLeaseIfAvailable(
                    accountID: accountID,
                    sessionID: session.sessionID
                )
            } else {
                try? await autoFillLease.revokeIfMatching(accountID: accountID)
            }
        }
    }

    public func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        let targetAccountID: String?
        if let accountID, !accountID.isEmpty {
            targetAccountID = accountID
        } else {
            targetAccountID = try? await database.activeSession()?.accountID
        }

        if enabled {
            if let targetAccountID {
                let hasBio = await hasSharedKeychainBiometricUnlock(accountID: targetAccountID)
                guard hasBio else {
                    throw VaultCoreError.biometricUnavailable
                }
                autoFillAccessMode = .independentBiometric
                if await keyring.isUnlocked(accountID: targetAccountID),
                   let session = try? await database.session(accountID: targetAccountID),
                   session.isActive {
                    _ = try? await writeOnlyBox.ensureKeyPair(accountID: targetAccountID, keyring: keyring)
                    try? await publishAutoFillLeaseIfAvailable(
                        accountID: targetAccountID,
                        sessionID: session.sessionID
                    )
                }
            } else {
                autoFillAccessMode = .independentBiometric
            }
        } else {
            autoFillAccessMode = .activeAppSession
            if let targetAccountID,
               await keyring.isUnlocked(accountID: targetAccountID),
               let session = try? await database.session(accountID: targetAccountID),
               session.isActive {
                try? await publishAutoFillLeaseIfAvailable(
                    accountID: targetAccountID,
                    sessionID: session.sessionID
                )
            } else {
                try? await autoFillLease.revoke()
            }
        }
        _ = try? await updateCorePolicyPreferences(
            CorePolicyPatch(autoFillIndependentBiometric: enabled)
        )
    }

    public func lock(accountID: String) async {
        stopRealtimePush(accountID: accountID)
        await keyring.lock(accountID: accountID)
        invalidateSummaryCache(accountID: accountID)
        await authMiddleware.revoke(accountID: accountID)
        sessionLeases.removeValue(forKey: accountID)
        await conditionalTicketStore.clear()
        let keepIndependentLease: Bool
        if autoFillAccessMode == .independentBiometric {
            keepIndependentLease = await hasSharedKeychainBiometricUnlock(accountID: accountID)
        } else {
            keepIndependentLease = false
        }
        if !keepIndependentLease {
            try? await autoFillLease.revokeIfMatching(accountID: accountID)
        }
        emit(.locked(accountID: accountID))
    }

    public func lockAll() async {
        stopAllRealtimePush()
        let unlockedIDs = await keyring.unlockedAccountIDs()
        await keyring.lockAll()
        clearAllSummaryCaches()
        await authMiddleware.revokeAll()
        sessionLeases.removeAll(keepingCapacity: false)
        await conditionalTicketStore.clear()

        var keepIndependentLease = false
        if autoFillAccessMode == .independentBiometric,
           let current = try? await autoFillLease.currentRecord(),
           current.mode == .independentBiometric {
            keepIndependentLease = await hasSharedKeychainBiometricUnlock(accountID: current.accountID)
        }
        if !keepIndependentLease {
            try? await autoFillLease.revoke()
        }

        for accountID in unlockedIDs {
            emit(.locked(accountID: accountID))
        }
    }

    public func signOut(accountID: String) async throws {
        stopRealtimePush(accountID: accountID)
        let wasActive = (try? await database.activeSession()?.accountID) == accountID

        await keyring.lock(accountID: accountID)
        invalidateSummaryCache(accountID: accountID)
        await authMiddleware.revoke(accountID: accountID)
        sessionLeases.removeValue(forKey: accountID)

        if let engineEntry = syncEngines.removeValue(forKey: accountID) {
            await engineEntry.engine.clearPublishedIdentities(accountID: accountID)
        } else {
            await identityCoordinator.clearAccount(accountID)
        }
        apiClients.removeValue(forKey: accountID)

        await keychain.disableBiometricUnlock(accountID: accountID)
        await conditionalTicketStore.clear()
        await writeOnlyBox.deleteKeyPair(accountID: accountID)
        await credentialUpdateQueue?.clearAccount(accountID: accountID)
        await passwordSaveHandoff?.clearAccount(accountID: accountID)
        try? await keychain.removeSecret(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
        )
        try? await autoFillLease.revokeIfMatching(accountID: accountID)

        do {
            try await database.deleteAccount(id: accountID)
        } catch VaultStorageError.notFound {
            throw VaultCoreError.accountNotFound
        } catch {
            throw VaultCoreError.map(error)
        }

        if wasActive {
            let remaining = (try? await database.allSessions()) ?? []
            if let next = remaining.first {
                try? await database.setActiveAccount(accountID: next.accountID)
                emit(.activeAccountChanged(accountID: next.accountID))
            } else {
                emit(.activeAccountChanged(accountID: nil))
            }
        }

        emit(.signedOut(accountID: accountID))
    }

    // MARK: - AuthMiddleware Token Refresh Handler

    func refreshAccessGrant(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> AccessGrant {
        guard let currentLease = sessionLeases[accountID],
              currentLease.matches(lease) else {
            throw NetworkingError.accessTokenUnavailable
        }

        guard let session = try? await database.session(accountID: accountID),
              session.sessionID == lease.sessionID else {
            throw NetworkingError.accessTokenUnavailable
        }

        // Prefer SQLCipher's atomically CAS-updated `session.refreshToken` so a transient Keychain
        // mirror write failure during token rotation can never replay a revoked older token.
        let refreshToken: String?
        if let dbToken = session.refreshToken, !dbToken.isEmpty {
            refreshToken = dbToken
        } else if let storedKeychainData = try? await keychain.getSecret(
            account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
        ),
                  let token = String(data: storedKeychainData, encoding: .utf8),
                  !token.isEmpty {
            refreshToken = token
        } else {
            refreshToken = nil
        }

        guard let activeRefreshToken = refreshToken else {
            throw NetworkingError.accessTokenUnavailable
        }

        let client: BitwardenAPIClient
        do {
            client = try await apiClient(for: accountID)
        } catch {
            throw NetworkingError.accessTokenUnavailable
        }

        let tokenResponse = try await client.refreshToken(
            activeRefreshToken,
            device: configuration.deviceMetadata
        )

        if let rotated = tokenResponse.refreshToken, !rotated.isEmpty, rotated != activeRefreshToken {
            let swapped = try? await database.updateRefreshToken(
                rotated,
                accountID: accountID,
                sessionID: lease.sessionID,
                expectedToken: session.refreshToken
            )
            if swapped == true {
                do {
                    try await keychain.setSecret(
                        Data(rotated.utf8),
                        account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID),
                        biometryGated: false
                    )
                } catch {
                    try? await keychain.removeSecret(
                        account: OpenVaultConstants.KeychainAccount.refreshToken(accountID: accountID)
                    )
                }
            }
        }

        return AccessGrant(
            token: tokenResponse.accessToken,
            expiresIn: TimeInterval(tokenResponse.expiresIn)
        )
    }

    // MARK: - Internal Auth Helpers

    func buildAccountInfo(
        accountRow: AccountRow,
        sessionRow: AccountSessionRow?
    ) async throws -> AccountInfo {
        let kdfType = KdfType(rawValue: accountRow.kdfType ?? KdfType.pbkdf2.rawValue) ?? .pbkdf2
        let kdfIterations = accountRow.kdfIterations ?? KDF.recommendedPBKDF2Iterations
        let isUnlocked = await keyring.isUnlocked(accountID: accountRow.id)

        let hasLocalEnvelope = (sessionRow?.biometricEnvelope?.isEmpty == false)
        let hasKeychainBiometric = await keychain.isBiometricUnlockEnabled(accountID: accountRow.id)
        let biometricEnabled = hasLocalEnvelope || hasKeychainBiometric

        let isBelowRecommendation: Bool = switch kdfType {
        case .pbkdf2:
            KDF.isPBKDF2BelowRecommendation(iterations: kdfIterations)
        case .argon2id:
            false
        }

        let syncState = try? await database.syncState(accountID: accountRow.id)
        let lastSyncedAt = syncState?.lastFullSyncAt.flatMap(BitwardenJSON.parseISO8601Date)

        return AccountInfo(
            id: accountRow.id,
            email: accountRow.email ?? "",
            serverURL: accountRow.serverURL ?? "",
            kdfType: kdfType,
            kdfIterations: kdfIterations,
            kdfMemory: accountRow.kdfMemory,
            kdfParallelism: accountRow.kdfParallelism,
            isActive: sessionRow?.isActive ?? false,
            isUnlocked: isUnlocked,
            biometricEnabled: biometricEnabled,
            isKdfBelowRecommendation: isBelowRecommendation,
            lastSyncedAt: lastSyncedAt
        )
    }

    func verifyMasterPassword(accountID: String, password: String) async throws {
        guard !password.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }
        let accountRow = try await requireAccountRow(accountID: accountID)
        let (kdfParameters, email, protectedUserKey, _, _) = try await loadUnlockMaterials(for: accountRow)

        let masterKey: SecretBox
        do {
            masterKey = try KDF.deriveMasterKey(
                password: password,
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
            decryptedUserKey = try SymmetricCrypto.decrypt(protectedUserKey, using: stretchedKey)
        } catch {
            throw VaultCoreError.invalidCredentials
        }
        defer { decryptedUserKey.withUnsafeMutableBytes(SecureBytes.erase) }

        guard decryptedUserKey.count == 64, !decryptedUserKey.allSatisfy({ $0 == 0 }) else {
            throw VaultCoreError.invalidCredentials
        }
    }

    private func finishUnlock(
        accountRow: AccountRow,
        session: AccountSessionRow,
        generation: UInt64
    ) async throws -> AccountInfo {
        let lease = AccountSessionLease(
            accountID: accountRow.id,
            sessionID: session.sessionID,
            generation: generation,
            issuedAt: now()
        )
        sessionLeases[accountRow.id] = lease
        await authMiddleware.registerLease(accountID: accountRow.id, lease: lease)

        invalidateSummaryCache(accountID: accountRow.id)
        _ = try? await writeOnlyBox.ensureKeyPair(accountID: accountRow.id, keyring: keyring)
        if session.isActive {
            try? await publishAutoFillLeaseIfAvailable(
                accountID: accountRow.id,
                sessionID: session.sessionID
            )
            if sshAgentEnabled {
                await refreshSSHPublicIdentitiesBestEffort(accountID: accountRow.id)
            }
        }

        startRealtimePushIfEnabled(accountID: accountRow.id, lease: lease)

        emit(.unlocked(accountID: accountRow.id))
        return try await buildAccountInfo(accountRow: accountRow, sessionRow: session)
    }

    private func loadUnlockMaterials(
        for accountRow: AccountRow
    ) async throws -> (
        parameters: KdfParameters,
        email: String,
        protectedUserKey: EncString,
        protectedPrivateKey: EncString?,
        protectedOrgKeys: [String: EncString]
    ) {
        guard let email = accountRow.email, !email.isEmpty else {
            throw VaultCoreError.invalidInput("Account is missing an email address.")
        }
        guard let rawUserKey = accountRow.encUserKey, !rawUserKey.isEmpty else {
            throw VaultCoreError.crypto("Account is missing its protected user key.")
        }
        let protectedUserKey: EncString
        do {
            protectedUserKey = try EncString(parsing: rawUserKey)
        } catch {
            throw VaultCoreError.crypto("Protected user key is malformed.")
        }

        let protectedPrivateKey: EncString?
        if let rawPrivateKey = accountRow.encPrivateKey, !rawPrivateKey.isEmpty {
            protectedPrivateKey = try? EncString(parsing: rawPrivateKey)
        } else {
            protectedPrivateKey = nil
        }

        let parameters = try Self.makeKdfParameters(
            kdfTypeRaw: accountRow.kdfType ?? KdfType.pbkdf2.rawValue,
            iterations: accountRow.kdfIterations ?? KDF.recommendedPBKDF2Iterations,
            memory: accountRow.kdfMemory,
            parallelism: accountRow.kdfParallelism
        )

        var protectedOrgKeys: [String: EncString] = [:]
        let organizations = (try? await database.organizations(accountID: accountRow.id)) ?? []
        for org in organizations where org.enabled {
            if let rawOrgKey = org.encOrgKey,
               let parsed = try? EncString(parsing: rawOrgKey) {
                protectedOrgKeys[org.id] = parsed
            }
        }

        return (parameters, email, protectedUserKey, protectedPrivateKey, protectedOrgKeys)
    }

    private func unwrapBiometricUserKey(
        accountID: String,
        sessionID: UUID,
        reason: String,
        externalizedContext: Data?
    ) async throws -> SymmetricCryptoKey {
        let localEnvelope = try? await database.biometricEnvelope(
            accountID: accountID,
            sessionID: sessionID
        )

        if let envelope = localEnvelope, let wrapper = localBiometricWrapper {
            let binding = Self.biometricBinding(accountID: accountID, sessionID: sessionID)
            do {
                #if os(macOS)
                if let externalizedContext,
                   let touchIDWrapper = wrapper as? any MacTouchIDKeyWrapping {
                    return try await touchIDWrapper.unwrap(
                        envelope,
                        binding: binding,
                        externalizedContext: externalizedContext
                    )
                }
                #endif
                return try await wrapper.unwrap(
                    envelope,
                    binding: binding,
                    reason: reason,
                    fallbackTitle: "Use Master Password"
                )
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        if configuration.runtimeProfile == .signed {
            do {
                return try await keychain.unlockWithBiometrics(
                    reason: reason,
                    accountID: accountID,
                    externalizedContext: externalizedContext
                )
            } catch {
                throw VaultCoreError.map(error)
            }
        }

        throw VaultCoreError.biometricUnavailable
    }

    /// Independent biometric AutoFill runs inside `OpenVaultAutoFill.appex`, which can ONLY
    /// unwrap the Secure Enclave biometric key stored in the shared Data Protection Keychain
    /// (never the main-app-only SQLCipher `biometricEnvelope`).
    private func hasSharedKeychainBiometricUnlock(accountID: String) async -> Bool {
        await keychain.isBiometricUnlockEnabled(accountID: accountID)
    }

    private func publishAutoFillLeaseIfAvailable(
        accountID: String,
        sessionID: UUID
    ) async throws {
        let effectiveMode: AutoFillAccessMode
        let effectiveLifetime: TimeInterval?
        if autoFillAccessMode == .independentBiometric,
           await hasSharedKeychainBiometricUnlock(accountID: accountID) {
            effectiveMode = .independentBiometric
            effectiveLifetime = nil
        } else {
            effectiveMode = .activeAppSession
            effectiveLifetime = configuration.autoFillLeaseLifetime
        }

        _ = try await autoFillLease.publish(
            accountID: accountID,
            sessionID: sessionID,
            mode: effectiveMode,
            lifetime: effectiveLifetime
        )
    }

    static func biometricBinding(accountID: String, sessionID: UUID) -> Data {
        Data("openvault.biometric-binding.v1:\(accountID):\(sessionID.uuidString)".utf8)
    }

    static func makeKdfParameters(
        kdfTypeRaw: Int,
        iterations: Int,
        memory: Int?,
        parallelism: Int?
    ) throws -> KdfParameters {
        guard let kdfType = KdfType(rawValue: kdfTypeRaw) else {
            throw VaultCoreError.crypto("Unsupported KDF type \(kdfTypeRaw).")
        }
        let parameters: KdfParameters
        switch kdfType {
        case .pbkdf2:
            parameters = .pbkdf2(iterations: iterations)
        case .argon2id:
            guard let memory, let parallelism else {
                throw VaultCoreError.crypto("Missing Argon2id memory or parallelism parameters.")
            }
            parameters = .argon2id(
                iterations: iterations,
                memoryMiB: memory,
                parallelism: parallelism
            )
        }
        do {
            try KDF.validate(parameters)
        } catch {
            throw VaultCoreError.crypto("Invalid KDF parameters: \(error)")
        }
        return parameters
    }

    static func extractJWTSubject(from token: String) -> String? {
        let parts = token.split(separator: ".")
        guard parts.count >= 2,
              let payloadData = Base64URL.decode(String(parts[1])),
              let json = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
              let sub = json["sub"] as? String,
              !sub.isEmpty else {
            return nil
        }
        return sub
    }
}
