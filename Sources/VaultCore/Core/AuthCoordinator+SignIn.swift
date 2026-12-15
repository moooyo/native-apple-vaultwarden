import Foundation
import os
import VaultPrimitives
import VaultAutoFillEngine

extension VaultContainer {
    static let authLogger = Logger(
        subsystem: "dev.moooyo.openvault.core",
        category: "AuthCoordinator"
    )

    // MARK: - Accounts

    public func accounts() async throws -> [AccountInfo] {
        do {
            let accountRows = try await database.allAccounts()
            let sessions = try await database.allSessions()
            let sessionsByAccountID = Dictionary(uniqueKeysWithValues: sessions.map { ($0.accountID, $0) })

            var result: [AccountInfo] = []
            result.reserveCapacity(accountRows.count)
            for row in accountRows where sessionsByAccountID[row.id] != nil {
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

        // Clear any cached SSH approvals for the previously active account before switching.
        await sshAgentController.clearAllApprovals()

        // Update AutoFill lease and SSH public identity index to reflect the newly active account.
        let isUnlocked = await keyring.isUnlocked(accountID: accountID)
        let accountMode = await autoFillAccessMode(for: accountID)
        if isUnlocked {
            try? await publishAutoFillLeaseIfAvailable(
                accountID: accountID,
                sessionID: session.sessionID,
                setAsActive: true
            )
            if await sshAgentController.isEnabled {
                await refreshSSHPublicIdentitiesBestEffort(accountID: accountID)
            }
        } else {
            if accountMode == .independentBiometric,
               await hasSharedKeychainBiometricUnlock(accountID: accountID) {
                try? await publishAutoFillLeaseIfAvailable(
                    accountID: accountID,
                    sessionID: session.sessionID,
                    setAsActive: true
                )
            } else {
                // Revoke only the locked target account's lease and point `activeAccountID`
                // to it so untargeted picker calls fail closed without erasing other accounts'
                // valid QuickType leases.
                try? await autoFillLease.revokeIfMatching(accountID: accountID)
                try? await autoFillLease.setActiveAccount(accountID)
            }
        }

        emit(.activeAccountChanged(accountID: accountID))
        let updatedSession = try await database.session(accountID: accountID)
        return try await buildAccountInfo(accountRow: accountRow, sessionRow: updatedSession)
    }

    // MARK: - Sign In & Two-Factor

    func loginEnvironment(
        serverURL: String, identityURL: String?, apiURL: String?, homelab: HomelabNetworkConfigPatch?
    ) throws -> ServerEnvironment {
        try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            pinnedSPKISHA256Strings: homelab?.pinnedSPKISHA256 ?? [],
            customRootCADER: homelab?.customRootCADER ?? [],
            customHeaders: homelab?.customHeaders ?? [:],
            clientCertificatePKCS12: homelab?.clientCertificatePKCS12 ?? nil,
            clientCertificatePassword: homelab?.clientCertificatePassword ?? nil
        )
    }

    public func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        let normalizedEmail = request.email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedEmail.isEmpty else {
            throw VaultCoreError.invalidInput("Email address is required.")
        }
        guard !request.password.isEmpty else {
            throw VaultCoreError.invalidInput("Master password is required.")
        }

        try await sessionRegistry.waitUntilLockAllIdle()

        let environment = try loginEnvironment(
            serverURL: request.serverURL, identityURL: request.identityURL,
            apiURL: request.apiURL, homelab: request.homelabConfig
        )
        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)

        let prelogin: PreloginResponse
        do {
            prelogin = try await client.prelogin(email: normalizedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }

        let kdfParameters = try VaultCoreHelpers.makeKdfParameters(
            kdfTypeRaw: prelogin.kdf,
            iterations: prelogin.kdfIterations,
            memory: prelogin.kdfMemory,
            parallelism: prelogin.kdfParallelism
        )

        let password = request.password
        let masterPasswordHash: String
        do {
            masterPasswordHash = try await computePool.run {
                let masterKey = try KDF.deriveMasterKey(
                    password: password,
                    email: normalizedEmail,
                    parameters: kdfParameters
                )
                return try KDF.masterPasswordHash(
                    masterKey: masterKey,
                    password: password,
                    purpose: .serverAuthorization
                )
            }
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
        let jwtSubject = VaultCoreHelpers.extractJWTSubject(from: tokenResponse.accessToken)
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

        guard let subject = profile?.id ?? jwtSubject, !subject.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }
        let accountID = try await database.resolveAccount(
            environment: environment,
            subject: RemoteUserID(rawValue: subject)
        ).rawValue

        guard let protectedUserKey = tokenResponse.key ?? profile?.key else {
            throw VaultCoreError.crypto("Server did not return a protected user key.")
        }
        let protectedPrivateKey = tokenResponse.privateKey ?? profile?.privateKey

        let effectiveKdfType = tokenResponse.kdf ?? prelogin.kdf
        let effectiveIterations = tokenResponse.kdfIterations ?? prelogin.kdfIterations
        let effectiveMemory = tokenResponse.kdfMemory ?? prelogin.kdfMemory
        let effectiveParallelism = tokenResponse.kdfParallelism ?? prelogin.kdfParallelism
        let effectiveKdfParameters = try VaultCoreHelpers.makeKdfParameters(
            kdfTypeRaw: effectiveKdfType,
            iterations: effectiveIterations,
            memory: effectiveMemory,
            parallelism: effectiveParallelism
        )

        var protectedOrgKeys: [String: EncString] = [:]
        if let profile {
            for org in profile.organizations where org.enabled && org.status == 2 {
                if let orgKey = org.key {
                    protectedOrgKeys[org.id] = orgKey
                }
            }
        }
        let immutableOrgKeys = protectedOrgKeys

        return try await sessionRegistry.withEngineWhenLockAllIdle(for: accountID, createIfMissing: true) { engine in
            try await engine.sessionActor.runSerializedTransition(priority: .normal) { [self] _ in
                try await self.performSignInCommit(
                    accountID: accountID,
                    request: request,
                    normalizedEmail: normalizedEmail,
                    environment: environment,
                    client: client,
                    tokenResponse: tokenResponse,
                    accessGrant: accessGrant,
                    profile: profile,
                    protectedUserKey: protectedUserKey,
                    protectedPrivateKey: protectedPrivateKey,
                    protectedOrgKeys: immutableOrgKeys,
                    effectiveKdfType: effectiveKdfType,
                    effectiveIterations: effectiveIterations,
                    effectiveMemory: effectiveMemory,
                    effectiveParallelism: effectiveParallelism,
                    effectiveKdfParameters: effectiveKdfParameters,
                    engine: engine,
                    preUnwrappedUserKey: nil
                )
            }
        }
    }

    func performSignInCommit(
        accountID: String,
        request: LoginRequest,
        normalizedEmail: String,
        environment: ServerEnvironment,
        client: BitwardenAPIClient,
        tokenResponse: TokenResponse,
        accessGrant: AccessGrant,
        profile: ProfileResponse?,
        protectedUserKey: EncString,
        protectedPrivateKey: EncString?,
        protectedOrgKeys: [String: EncString],
        effectiveKdfType: Int,
        effectiveIterations: Int,
        effectiveMemory: Int?,
        effectiveParallelism: Int?,
        effectiveKdfParameters: KdfParameters,
        engine: AccountEngine,
        preUnwrappedUserKey: SymmetricCryptoKey? = nil
    ) async throws -> LoginOutcome {
        let sessionActor = engine.sessionActor
        let epoch = await sessionActor.setState(.unlocking)
        do {
            let effectiveEmail = profile?.email ?? normalizedEmail
            let password = request.password

            // Offload master key derivation + user key unwrap onto the non-cooperative worker pool
            // before installing into VaultKeyring (or reuse the RSA-unwrapped user key for Login with Device).
            let userKey: SymmetricCryptoKey
            if let preUnwrappedUserKey {
                userKey = preUnwrappedUserKey.isolatedCopy()
            } else {
                do {
                    userKey = try await computePool.run {
                        try Self.deriveAndUnwrapUserKey(
                            password: password,
                            email: effectiveEmail,
                            parameters: effectiveKdfParameters,
                            protectedUserKey: protectedUserKey
                        )
                    }
                } catch is CancellationError {
                    throw CancellationError()
                } catch {
                    throw VaultCoreError.map(error)
                }
            }
            defer { userKey.erase() }

            try Task.checkCancellation()
            guard await sessionActor.isCurrent(epoch: epoch) else {
                throw VaultCoreError.locked
            }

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

            let stillCurrent = await sessionActor.isCurrent(epoch: epoch)
            if Task.isCancelled || !stillCurrent {
                await keyring.lock(accountID: accountID)
                throw Task.isCancelled ? CancellationError() : VaultCoreError.locked
            }

            let sessionID = UUID()
            let accountRow = AccountRow(
                id: accountID,
                email: effectiveEmail,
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
                isActive: true,
                updatedAt: now()
            )

            let didRotateExistingAccountKey: Bool
            do {
                didRotateExistingAccountKey = try await mutationCoordinator(for: accountID).run { [database, profile] in
                    try await database.inTransaction { db in
                        var rotated = false
                        if let existingAccount = try db.account(id: accountID),
                           let priorEncKey = existingAccount.encUserKey,
                           !priorEncKey.isEmpty,
                           priorEncKey != accountRow.encUserKey {
                            rotated = true
                        }
                        try db.upsertAccount(accountRow)
                        try db.upsertSession(sessionRow)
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
                            try db.upsertOrganizations(orgRows)
                        }
                        return rotated
                    }
                }
            } catch {
                await keyring.lock(accountID: accountID)
                await authMiddleware.revoke(accountID: accountID)
                throw VaultCoreError.map(error)
            }
            if didRotateExistingAccountKey {
                await snapshotStore?.deleteSnapshot(accountID: accountID)
            }

            // Clear any stale Secure Enclave biometric wrap from a prior session/key rotation
            // so re-signing in never leaves an outdated biometric key active.
            await keychain.disableBiometricUnlock(accountID: accountID)

            // Store OAuth refresh token and 2FA remembered-device token exclusively in Core-private
            // SessionTokenStoring (NEVER in SQLCipher or the shared AutoFill Keychain access group).
            if let refreshToken = tokenResponse.refreshToken, !refreshToken.isEmpty {
                do {
                    try await sessionTokenStore.setRefreshToken(
                        refreshToken,
                        accountID: accountID,
                        sessionID: sessionID
                    )
                } catch {
                    try? await sessionTokenStore.removeRefreshToken(accountID: accountID)
                }
            } else {
                try? await sessionTokenStore.removeRefreshToken(accountID: accountID)
            }
            if let rememberedToken = tokenResponse.twoFactorToken,
               !rememberedToken.isEmpty,
               request.rememberTwoFactor {
                try? await sessionTokenStore.setRememberedDevice(rememberedToken, accountID: accountID)
            }
            if let homelabPatch = request.homelabConfig {
                do {
                    _ = try await updateHomelabNetworkConfig(accountID: accountID, patch: homelabPatch)
                } catch {
                    await keyring.lock(accountID: accountID)
                    await authMiddleware.revoke(accountID: accountID)
                    _ = try? await database.removeSession(accountID: accountID, sessionID: sessionID)
                    try? await sessionTokenStore.removeRefreshToken(accountID: accountID)
                    throw error
                }
            }

            guard await sessionActor.isCurrent(epoch: epoch) else {
                await keyring.lock(accountID: accountID)
                await authMiddleware.revoke(accountID: accountID)
                throw VaultCoreError.locked
            }

            let finalLease = AccountSessionLease(
                accountID: accountID,
                sessionID: sessionID,
                generation: generation,
                issuedAt: now()
            )
            await refreshProviderPolicy()
            try await sessionActor.installLease(finalLease, epoch: epoch)
            await engine.clearInMemoryIndex()
            await authMiddleware.installGrant(
                accountID: accountID,
                lease: finalLease,
                grant: accessGrant
            )

            guard await sessionActor.isCurrent(epoch: epoch) else {
                await sessionActor.revokeLease(epoch: epoch)
                await keyring.lock(accountID: accountID)
                await authMiddleware.revoke(accountID: accountID)
                throw VaultCoreError.locked
            }

            await engine.installAPIClient(client, environment: environment)
            await engine.invalidateSearchIndex()

            _ = try? await writeOnlyBox.ensureKeyPair(accountID: accountID, keyring: keyring)

            guard await sessionActor.isCurrent(epoch: epoch) else {
                throw VaultCoreError.locked
            }

            try? await publishAutoFillLeaseIfAvailable(accountID: accountID, sessionID: sessionID)

            guard await sessionActor.isCurrent(epoch: epoch) else {
                try? await autoFillLease.revokeIfMatching(accountID: accountID, sessionID: sessionID)
                throw VaultCoreError.locked
            }

            let info = try await buildAccountInfo(accountRow: accountRow, sessionRow: sessionRow)

            guard await sessionActor.isCurrent(epoch: epoch) else {
                try? await autoFillLease.revokeIfMatching(accountID: accountID, sessionID: sessionID)
                throw VaultCoreError.locked
            }

            let unlockedEpoch = await sessionActor.setState(.unlocked)
            guard await sessionActor.isCurrent(epoch: unlockedEpoch) else {
                throw VaultCoreError.locked
            }

            emit(.signedIn(info))
            emit(.unlocked(accountID: accountID))
            emit(.activeAccountChanged(accountID: accountID))
            return .authenticated(info)
        } catch {
            if await sessionActor.isCurrent(epoch: epoch) {
                let isUnlocked = await keyring.isUnlocked(accountID: accountID)
                let fallbackState: AccountSessionActor.State
                if isUnlocked {
                    fallbackState = .unlocked
                } else if (try? await database.account(id: accountID)) != nil {
                    fallbackState = .locked
                } else {
                    fallbackState = .signedOut
                }
                _ = await sessionActor.setState(fallbackState)
            }
            throw error
        }
    }

    public func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        email: String,
        password: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedEmail.isEmpty, !password.isEmpty else {
            throw VaultCoreError.invalidInput("Email and master password are required.")
        }

        let environment = try loginEnvironment(
            serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, homelab: homelabConfig
        )
        let client = apiClientFactory(environment, authMiddleware)

        let prelogin: PreloginResponse
        do {
            prelogin = try await client.prelogin(email: normalizedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }

        let kdfParameters = try VaultCoreHelpers.makeKdfParameters(
            kdfTypeRaw: prelogin.kdf,
            iterations: prelogin.kdfIterations,
            memory: prelogin.kdfMemory,
            parallelism: prelogin.kdfParallelism
        )

        let hash: String
        do {
            hash = try await computePool.run {
                let masterKey = try KDF.deriveMasterKey(
                    password: password,
                    email: normalizedEmail,
                    parameters: kdfParameters
                )
                return try KDF.masterPasswordHash(
                    masterKey: masterKey,
                    password: password,
                    purpose: .serverAuthorization
                )
            }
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
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {
        let normalizedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedEmail.isEmpty, normalizedEmail.contains("@") else {
            throw VaultCoreError.invalidInput("A valid email address is required.")
        }

        let environment = try loginEnvironment(
            serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, homelab: homelabConfig
        )
        let client = apiClientFactory(environment, authMiddleware)

        do {
            try await client.passwordHint(email: normalizedEmail)
        } catch {
            throw VaultCoreError.map(error)
        }
    }

}
