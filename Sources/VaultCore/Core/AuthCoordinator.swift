import Foundation
import os
import VaultPrimitives
import VaultAutoFillEngine

extension VaultContainer {
    private static let authLogger = Logger(
        subsystem: "dev.moooyo.openvault.core",
        category: "AuthCoordinator"
    )

    // MARK: - Accounts

    public func accounts() async throws -> [AccountInfo] {
        await resumeRemovalCleanup()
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
            relocationTickets.removeAll()
        } catch VaultStorageError.notFound {
            throw VaultCoreError.accountNotFound
        } catch {
            throw VaultCoreError.map(error)
        }

        // Clear any cached SSH approvals for the previously active account before switching.
        if let server = sshAgentServer {
            await server.approvalCache.clearAll()
        }

        // Update AutoFill lease and SSH public identity index to reflect the newly active account.
        let isUnlocked = await keyring.isUnlocked(accountID: accountID)
        let accountMode = await autoFillAccessMode(for: accountID)
        if isUnlocked {
            try? await publishAutoFillLeaseIfAvailable(
                accountID: accountID,
                sessionID: session.sessionID,
                setAsActive: true
            )
            if sshAgentEnabled {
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
            notificationsURL: homelab?.notificationsURL ?? nil,
            iconsURL: homelab?.iconsURL ?? nil,
            pinnedSPKISHA256Strings: homelab?.pinnedSPKISHA256 ?? [],
            customRootCADER: homelab?.customRootCADER ?? [],
            customHeaders: homelab?.customHeaders ?? [:],
            clientCertificatePKCS12: homelab?.clientCertificatePKCS12 ?? nil,
            clientCertificatePassword: homelab?.clientCertificatePassword ?? nil
        )
    }

    public func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        try await passwordSignIn(request, relocation: nil)
    }

    func passwordSignIn(_ request: LoginRequest, relocation: RelocationTicket?) async throws -> LoginOutcome {
        let normalizedEmail = request.email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedEmail.isEmpty else {
            throw VaultCoreError.invalidInput("Email address is required.")
        }
        guard !request.password.isEmpty else {
            throw VaultCoreError.invalidInput("Master password is required.")
        }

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

        let kdfParameters = try Self.makeKdfParameters(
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

        if let relocation { try await validateRelocation(relocation) }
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
            if let relocation { try await validateRelocation(relocation) }
            let candidate = try await client.profile(accountID: provisionalAuthKey, lease: provisionalLease)
            if let relocation {
                try await validateRelocation(relocation)
                let profile = candidate
                guard profile.id == relocation.source.subject,
                      jwtSubject == nil || jwtSubject == profile.id,
                      profile.email.lowercased() == normalizedEmail.lowercased(),
                      let key = tokenResponse.key ?? profile.key,
                      key.stringValue == relocation.source.account.encUserKey,
                      profile.key == nil || profile.key == key else {
                    throw VaultCoreError.conflict("The destination account does not match the original vault.")
                }
                let inventory = try await client.sync(accountID: provisionalAuthKey, lease: provisionalLease, excludeDomains: true)
                guard inventory.profile.key == key else { throw VaultCoreError.keyChanged }
                try await database.checkRelocationInventory(inventory, source: relocation.source)
            }
            profile = candidate
        } catch let error as NetworkingError {
            await authMiddleware.revoke(accountID: provisionalAuthKey)
            if relocation == nil, case .httpStatus(404, _, _) = error {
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
        let accountID: String
        if let relocation {
            accountID = relocation.lease.accountID
        } else {
            accountID = try await database.resolveAccount(
                environment: environment, subject: RemoteUserID(rawValue: subject)
            ).rawValue
        }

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
            for org in profile.organizations where org.enabled && org.status == 2 {
                if let orgKey = org.key {
                    protectedOrgKeys[org.id] = orgKey
                }
            }
        }
        let immutableOrgKeys = protectedOrgKeys

        let actor = sessionActor(for: accountID)
        let install: @Sendable (RelocationActivation?, SymmetricCryptoKey?) async throws -> LoginOutcome = { [self] activation, verifiedKey in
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
                sessionActor: actor,
                preUnwrappedUserKey: verifiedKey,
                relocation: activation
            )
        }
        guard let relocation else {
            return try await actor.runSerializedTransition { _ in try await install(nil, nil) }
        }
        let candidateKey = try await computePool.run(accountID: accountID) {
            try Self.deriveAndUnwrapUserKey(password: password, email: normalizedEmail,
                                           parameters: effectiveKdfParameters, protectedUserKey: protectedUserKey)
        }
        defer { candidateKey.erase() }
        return try await actor.runSerializedTransition { [self] _ in
            try await self.validateRelocation(relocation)
            let local = try await keyring.exportUserKeyForWrapping(accountID: accountID)
            defer { local.erase() }
            guard local == candidateKey else { throw VaultCoreError.keyChanged }
            return try await self.cutOverServer(relocation, environment: environment) { activation in
                try await install(activation, candidateKey)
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
        sessionActor: AccountSessionActor,
        preUnwrappedUserKey: SymmetricCryptoKey? = nil,
        relocation: RelocationActivation? = nil
    ) async throws -> LoginOutcome {
        let route = ServerRoute(environment)
        if relocation == nil {
            try await database.requireBinding(accountID: accountID, route: route)
            try await recoverServerMoveIfNeeded(accountID)
        }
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
                    userKey = try await computePool.run(accountID: accountID) {
                        try Self.deriveAndUnwrapUserKey(
                            password: password,
                            email: effectiveEmail,
                            parameters: effectiveKdfParameters,
                            protectedUserKey: protectedUserKey
                        )
                    }
                } catch {
                    throw VaultCoreError.map(error)
                }
            }
            defer { userKey.erase() }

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

            guard await sessionActor.isCurrent(epoch: epoch) else {
                await keyring.lock(accountID: accountID)
                throw VaultCoreError.locked
            }

            let sessionID = UUID()
            // The relocation form confirms canonical URLs, including derived defaults.
            // Persist only genuine overrides so a split-host move can also be undone.
            let defaults = try relocation.map { try loginEnvironment(serverURL: $0.ticket.destination.base, identityURL: nil, apiURL: nil, homelab: nil) }
            let accountRow = AccountRow(
                id: accountID,
                email: effectiveEmail,
                serverURL: environment.baseURL.absoluteString,
                identityURL: defaults?.identityBaseURL == environment.identityBaseURL ? nil : request.identityURL,
                apiURL: defaults?.apiBaseURL == environment.apiBaseURL ? nil : request.apiURL,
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
                        // A removal may retire a binding after prelogin reserved it.
                        if let relocation { try db.activateRelocation(relocation) }
                        try db.requireBinding(accountID: accountID, route: route)
                        var rotated = false
                        if let existingAccount = try db.account(id: accountID),
                           let priorEncKey = existingAccount.encUserKey,
                           !priorEncKey.isEmpty,
                           priorEncKey != accountRow.encUserKey {
                            // Account key rotated on server before re-sign-in: park local outbox
                            // mutations encrypted under the old key so sync cannot corrupt items.
                            try db.parkOutboxForChangedAccountKey(accountID: accountID)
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
            if relocation == nil, let homelabPatch = request.homelabConfig {
                do {
                    _ = try await updateHomelabNetworkConfig(accountID: accountID, patch: homelabPatch)
                } catch {
                    await database.fenceWriter(accountID: accountID)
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
            let acctEngine = accountEngine(for: accountID)
            try await database.activateWriter(finalLease)
            await refreshProviderPolicy()
            await acctEngine.setSessionLease(finalLease)
            await authMiddleware.installGrant(
                accountID: accountID,
                lease: finalLease,
                grant: accessGrant
            )

            guard await sessionActor.isCurrent(epoch: epoch) else {
                await keyring.lock(accountID: accountID)
                await authMiddleware.revoke(accountID: accountID)
                await acctEngine.setSessionLease(nil)
                throw VaultCoreError.locked
            }

            await acctEngine.installAPIClient(client, environment: environment)
            await acctEngine.invalidateSearchIndex()

            try await eventInbox?.reopenRetainedInbox(accountID: accountID)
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

            await startRealtimePushIfEnabled(accountID: accountID, lease: finalLease)
            await scheduleDelivery(lease: finalLease)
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

        let kdfParameters = try Self.makeKdfParameters(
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

    // MARK: - Unlock / Biometrics / Lock / Sign Out

    public func unlockWithMasterPassword(
        accountID: String,
        password: String
    ) async throws -> AccountInfo {
        guard !password.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }

        let actor = sessionActor(for: accountID)
        return try await actor.runSerializedTransition { [self] _ in
            try await self.performUnlockWithMasterPassword(
                accountID: accountID,
                password: password,
                sessionActor: actor
            )
        }
    }

    private func performUnlockWithMasterPassword(
        accountID: String,
        password: String,
        sessionActor: AccountSessionActor
    ) async throws -> AccountInfo {
        let epoch = await sessionActor.setState(.unlocking)
        do {
            let accountRow = try await requireAccountRow(accountID: accountID)
            let session = try await requireSessionRow(accountID: accountID)
            try await recoverServerMoveIfNeeded(accountID)
            let (kdfParameters, email, protectedUserKey, protectedPrivateKey, protectedOrgKeys) =
                try await loadUnlockMaterials(for: accountRow)

            let userKey: SymmetricCryptoKey
            do {
                userKey = try await computePool.run(accountID: accountID) {
                    try Self.deriveAndUnwrapUserKey(
                        password: password,
                        email: email,
                        parameters: kdfParameters,
                        protectedUserKey: protectedUserKey
                    )
                }
            } catch {
                throw VaultCoreError.map(error)
            }
            defer { userKey.erase() }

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

            await accountEngine(for: accountID).bumpMasterPasswordUnlockGeneration()
            return try await finishUnlock(
                accountRow: accountRow,
                session: session,
                generation: generation,
                sessionActor: sessionActor,
                epoch: epoch
            )
        } catch {
            if await sessionActor.isCurrent(epoch: epoch) {
                let isStillUnlocked = await keyring.isUnlocked(accountID: accountID)
                _ = await sessionActor.setState(isStillUnlocked ? .unlocked : .locked)
            }
            throw error
        }
    }

    public func unlockWithBiometrics(
        accountID: String,
        reason: String
    ) async throws -> AccountInfo {
        let actor = sessionActor(for: accountID)
        return try await actor.runSerializedTransition { [self] _ in
            try await self.performUnlockWithBiometrics(
                accountID: accountID,
                reason: reason,
                sessionActor: actor
            )
        }
    }

    private func performUnlockWithBiometrics(
        accountID: String,
        reason: String,
        sessionActor: AccountSessionActor
    ) async throws -> AccountInfo {
        let epoch = await sessionActor.setState(.unlocking)
        do {
            let accountRow = try await requireAccountRow(accountID: accountID)
            let session = try await requireSessionRow(accountID: accountID)
            try await recoverServerMoveIfNeeded(accountID)
            let (_, _, _, protectedPrivateKey, protectedOrgKeys) =
                try await loadUnlockMaterials(for: accountRow)

            let userKey = try await unwrapBiometricUserKey(
                accountID: accountID,
                sessionID: session.sessionID,
                reason: reason
            )
            defer { userKey.erase() }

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

            return try await finishUnlock(
                accountRow: accountRow,
                session: session,
                generation: generation,
                sessionActor: sessionActor,
                epoch: epoch
            )
        } catch {
            if await sessionActor.isCurrent(epoch: epoch) {
                let isStillUnlocked = await keyring.isUnlocked(accountID: accountID)
                _ = await sessionActor.setState(isStillUnlocked ? .unlocked : .locked)
            }
            throw error
        }
    }

    public func enableBiometricUnlock(accountID: String) async throws {
        let actor = sessionActor(for: accountID)
        try await actor.runSerializedTransition { [self] _ in
            try await self.performEnableBiometricUnlock(accountID: accountID)
        }
    }

    private func performEnableBiometricUnlock(accountID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let session = try await requireSessionRow(accountID: accountID)

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keyring.exportUserKeyForWrapping(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { userKey.erase() }

        do {
            try await keychain.enableBiometricUnlock(userKey: userKey, accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }

        if session.isActive, await autoFillAccessMode(for: accountID) == .independentBiometric {
            try? await publishAutoFillLeaseIfAvailable(accountID: accountID, sessionID: session.sessionID)
        }
    }

    public func disableBiometricUnlock(accountID: String) async throws {
        let actor = sessionActor(for: accountID)
        try await actor.runSerializedTransition { [self] _ in
            try await self.performDisableBiometricUnlock(accountID: accountID)
        }
    }

    private func performDisableBiometricUnlock(accountID: String) async throws {
        try await requireUnlocked(accountID: accountID)
        let session = try await requireSessionRow(accountID: accountID)

        await keychain.disableBiometricUnlock(accountID: accountID)
        await conditionalTicketStore.clear(accountID: accountID)

        if await autoFillAccessMode(for: accountID) == .independentBiometric {
            try await setAutoFillAccessMode(.activeAppSession, for: accountID)
            if session.isActive {
                _ = try? await applyCorePolicyPatch(CorePolicyPatch(autoFillIndependentBiometric: false))
                if await keyring.isUnlocked(accountID: accountID) {
                    try? await publishAutoFillLeaseIfAvailable(
                        accountID: accountID,
                        sessionID: session.sessionID
                    )
                } else {
                    try? await autoFillLease.revokeIfMatching(accountID: accountID)
                }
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

        if let targetAccountID {
            let actor = sessionActor(for: targetAccountID)
            try await actor.runSerializedTransition { [self] _ in
                try await self.performSetAutoFillIndependentBiometric(
                    enabled,
                    accountID: targetAccountID
                )
            }
        } else {
            if enabled {
                try await requireAnyUnlockedAccount()
                autoFillAccessMode = .independentBiometric
            } else {
                autoFillAccessMode = .activeAppSession
                try? await autoFillLease.revoke()
            }
            _ = try? await applyCorePolicyPatch(
                CorePolicyPatch(autoFillIndependentBiometric: enabled)
            )
        }
    }

    private func performSetAutoFillIndependentBiometric(
        _ enabled: Bool,
        accountID targetAccountID: String
    ) async throws {
        let session = try? await database.session(accountID: targetAccountID)
        let isActive = session?.isActive ?? false

        if enabled {
            try await requireUnlocked(accountID: targetAccountID)
            let hasBio = await hasSharedKeychainBiometricUnlock(accountID: targetAccountID)
            guard hasBio else {
                throw VaultCoreError.biometricUnavailable
            }
            try await setAutoFillAccessMode(.independentBiometric, for: targetAccountID)
            if let session, isActive {
                _ = try? await writeOnlyBox.ensureKeyPair(accountID: targetAccountID, keyring: keyring)
                try? await publishAutoFillLeaseIfAvailable(
                    accountID: targetAccountID,
                    sessionID: session.sessionID
                )
            }
        } else {
            try await autoFillLease.revokeIfMatching(accountID: targetAccountID)
            try await setAutoFillAccessMode(.activeAppSession, for: targetAccountID)
            if let session, isActive, await keyring.isUnlocked(accountID: targetAccountID) {
                try? await publishAutoFillLeaseIfAvailable(
                    accountID: targetAccountID,
                    sessionID: session.sessionID
                )
            } else {
                try? await autoFillLease.revokeIfMatching(accountID: targetAccountID)
            }
        }

        if isActive {
            _ = try? await applyCorePolicyPatch(
                CorePolicyPatch(autoFillIndependentBiometric: enabled)
            )
        }
    }

    @discardableResult
    public func lock(accountID: String) async -> LockResult {
        let actor = sessionActor(for: accountID)
        return await actor.runSerializedNonThrowingTransition { [self] _ in
            await self.performLock(accountID: accountID, sessionActor: actor)
        }
    }

    /// Check inside the serialized transition, not before waiting behind a login.
    func lockForRemoteChange(lease: AccountSessionLease, permit: SyncWritePermit, changedKey: Bool) async throws {
        let id = lease.accountID
        let actor = sessionActor(for: id)
        try await actor.runSerializedTransition(priority: .lock) { [self] _ in
            try await database.withSyncPermit(permit) { db in db.fenceWriter(accountID: id) }
            if changedKey { await keychain.disableBiometricUnlock(accountID: id) }
            _ = await self.performLock(accountID: id, sessionActor: actor)
        }
    }

    private func performLock(
        accountID: String,
        sessionActor: AccountSessionActor
    ) async -> LockResult {
        _ = await sessionActor.setState(.locking)
        relocationTickets[accountID] = nil
        await database.fenceWriter(accountID: accountID)
        await teardownRuntimeForLock(accountID: accountID)
        await keyring.lock(accountID: accountID)
        await authMiddleware.revoke(accountID: accountID)
        await conditionalTicketStore.clear(accountID: accountID)
        let keepIndependentLease: Bool
        if await autoFillAccessMode(for: accountID) == .independentBiometric {
            keepIndependentLease = await hasSharedKeychainBiometricUnlock(accountID: accountID)
        } else {
            keepIndependentLease = false
        }
        if !keepIndependentLease {
            try? await autoFillLease.revokeIfMatching(accountID: accountID)
        }
        _ = await sessionActor.setState(.locked)
        emit(.locked(accountID: accountID))
        return await buildLockResult()
    }

    @discardableResult
    public func lockAll() async -> LockResult {
        let actors = await sortedSessionActorsForAllAccounts()
        return await runAcrossSessionActors(actors) { [self] in
            await self.performLockAll(sessionActors: actors)
        }
    }

    private func sortedSessionActorsForAllAccounts() async -> [AccountSessionActor] {
        var ids = Set(allKnownSessionAccountIDs())
        ids.formUnion(await keyring.unlockedAccountIDs())
        if let rows = try? await database.allSessions() {
            ids.formUnion(rows.map(\.accountID))
        }
        return ids.sorted().map { sessionActor(for: $0) }
    }

    private func runAcrossSessionActors<T: Sendable>(
        _ actors: [AccountSessionActor],
        index: Int = 0,
        body: @escaping @Sendable () async -> T
    ) async -> T {
        guard index < actors.count else {
            return await body()
        }
        let actor = actors[index]
        return await actor.runSerializedNonThrowingTransition { _ in
            await self.runAcrossSessionActors(actors, index: index + 1, body: body)
        }
    }

    private func performLockAll(sessionActors: [AccountSessionActor]) async -> LockResult {
        for actor in sessionActors {
            _ = await actor.setState(.locking)
        }
        let unlockedIDs = await keyring.unlockedAccountIDs()
        relocationTickets.removeAll()
        await database.fenceAllWriters()
        await teardownAllRuntimesForLock()
        await keyring.lockAll()
        await authMiddleware.revokeAll()
        await conditionalTicketStore.clear()

        let storedLeases = (try? await autoFillLease.allCurrentRecords()) ?? []
        if storedLeases.isEmpty {
            try? await autoFillLease.revoke()
        } else {
            for record in storedLeases {
                let keepIndependent: Bool
                if record.mode == .independentBiometric,
                   await autoFillAccessMode(for: record.accountID) == .independentBiometric {
                    keepIndependent = await hasSharedKeychainBiometricUnlock(accountID: record.accountID)
                } else {
                    keepIndependent = false
                }
                if !keepIndependent {
                    try? await autoFillLease.revokeIfMatching(accountID: record.accountID)
                }
            }
        }

        for actor in sessionActors {
            _ = await actor.setState(.locked)
        }
        for accountID in unlockedIDs {
            emit(.locked(accountID: accountID))
        }
        return await buildLockResult()
    }

    private func buildLockResult() async -> LockResult {
        let currentAccounts = (try? await accounts()) ?? []
        let activeID = currentAccounts.first(where: \.isActive)?.id ?? currentAccounts.first?.id
        let anyUnlocked = currentAccounts.contains(where: \.isUnlocked)
        let persistedSSH = (try? await corePolicyPreferences().sshAgentEnabled) ?? sshAgentEnabled
        return LockResult(
            accounts: currentAccounts,
            activeAccountID: activeID,
            anyAccountRemainsUnlocked: anyUnlocked,
            sshAgentShouldStayListening: persistedSSH
        )
    }

    public func signOut(accountID: String) async throws {
        let actor = sessionActor(for: accountID)
        try await actor.runSerializedTransition(priority: .lock) { [self] _ in
            try await self.performSignOut(accountID: accountID, sessionActor: actor)
        }
    }

    func performSignOut(
        accountID: String,
        sessionActor: AccountSessionActor
    ) async throws {
        _ = await sessionActor.setState(.locking)
        await database.fenceWriter(accountID: accountID)
        relocationTickets[accountID] = nil
        removalAssessments.removeValue(forKey: accountID)
        let wasActive = (try? await database.activeSession()?.accountID) == accountID

        await keyring.lock(accountID: accountID)
        await authMiddleware.revoke(accountID: accountID)
        let detachedSyncEngine = await teardownAndRemoveRuntimeForSignOut(accountID: accountID)

        if let detachedSyncEngine {
            await detachedSyncEngine.clearPublishedIdentities(accountID: accountID)
        } else {
            await identityCoordinator.clearAccount(accountID)
        }

        await keychain.disableBiometricUnlock(accountID: accountID)
        await conditionalTicketStore.clear(accountID: accountID)
        await writeOnlyBox.retirePublicKey(accountID: accountID)
        await snapshotStore?.deleteSnapshot(accountID: accountID)
        if let server = sshAgentServer {
            await server.approvalCache.clear(accountID: accountID)
        }
        try await networkConfigGate.run { [self] in
            await sessionTokenStore.clearAccount(accountID: accountID)
            try await sessionTokenStore.setHomelabSecrets(nil, accountID: accountID + ":network-alt")
            await clearHomelabPublicConfigOnSignOut(accountID: accountID)
            try? await database.clearRelocationCleanupMarker(accountID: accountID)
        }
        try? await autoFillLease.revokeIfMatching(accountID: accountID)
        await resetAutoFillAccessModeOnSignOut(for: accountID)

        do {
            // A sign-out ends access, never ownership. Pending work and sealed inbox
            // material must remain available after reauthentication on this profile.
            try await database.inTransaction { db in
                guard try db.removeSession(accountID: accountID) else { throw VaultStorageError.notFound }
                try db.clearPublishedCredentialIdentities(accountID: accountID)
                try db.bumpVaultRevision(accountID: accountID, dirtyTargets: .all)
            }
        } catch VaultStorageError.notFound {
            _ = await sessionActor.setState(.signedOut)
            throw VaultCoreError.accountNotFound
        } catch {
            _ = await sessionActor.setState(.locked)
            throw VaultCoreError.map(error)
        }

        _ = await sessionActor.setState(.signedOut)

        if wasActive {
            let remaining = (try? await database.allSessions()) ?? []
            if let next = remaining.first {
                try? await database.setActiveAccount(accountID: next.accountID)
                let nextUnlocked = await keyring.isUnlocked(accountID: next.accountID)
                let nextMode = await autoFillAccessMode(for: next.accountID)
                if nextUnlocked {
                    try? await publishAutoFillLeaseIfAvailable(
                        accountID: next.accountID,
                        sessionID: next.sessionID
                    )
                    if sshAgentEnabled {
                        await refreshSSHPublicIdentitiesBestEffort(accountID: next.accountID)
                    }
                } else {
                    if nextMode == .independentBiometric,
                       await hasSharedKeychainBiometricUnlock(accountID: next.accountID) {
                        try? await publishAutoFillLeaseIfAvailable(
                            accountID: next.accountID,
                            sessionID: next.sessionID
                        )
                    }
                }
                emit(.activeAccountChanged(accountID: next.accountID))
            } else {
                emit(.activeAccountChanged(accountID: nil))
            }
        }

        emit(.signedOut(accountID: accountID))
    }

    // MARK: - AuthMiddleware Token Refresh Handler

    nonisolated func refreshAccessGrant(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> AccessGrant {
        guard let currentLease = await existingAccountEngine(for: accountID)?.currentSessionLease(),
              currentLease.matches(lease) else {
            throw NetworkingError.accessTokenUnavailable
        }

        guard let session = try? await database.session(accountID: accountID),
              session.sessionID == lease.sessionID else {
            throw NetworkingError.accessTokenUnavailable
        }

        // Read OAuth refresh token strictly from Core-private SessionTokenStoring (fenced by sessionID).
        guard let activeRefreshToken = try? await sessionTokenStore.refreshToken(
            accountID: accountID,
            sessionID: lease.sessionID
        ), !activeRefreshToken.isEmpty else {
            throw NetworkingError.accessTokenUnavailable
        }

        let client: BitwardenAPIClient
        do {
            client = try await apiClient(for: accountID)
        } catch {
            throw NetworkingError.accessTokenUnavailable
        }

        guard (try? await database.accepts(lease)) == true else { throw NetworkingError.accessTokenUnavailable }
        let tokenResponse = try await client.refreshToken(
            activeRefreshToken,
            device: configuration.deviceMetadata
        )

        if let rotated = tokenResponse.refreshToken, !rotated.isEmpty, rotated != activeRefreshToken {
            do {
                let persisted = try await sessionTokenStore.rotateRefreshToken(
                    rotated,
                    accountID: accountID,
                    sessionID: lease.sessionID,
                    expectedToken: activeRefreshToken
                )
                if !persisted {
                    Self.authLogger.error(
                        "Rotated refresh token rejected due to session/token fence mismatch for account \(LogRedaction.redact(accountID), privacy: .public)."
                    )
                    throw NetworkingError.accessTokenUnavailable
                }
            } catch let error as NetworkingError {
                throw error
            } catch {
                // Retry once before failing so transient Keychain errors do not drop a single-use
                // rotated refresh token; log and propagate explicitly if persistence still fails.
                Self.authLogger.error(
                    "Failed to persist rotated refresh token for account \(LogRedaction.redact(accountID), privacy: .public): \(LogRedaction.redact(String(describing: error)), privacy: .public). Retrying once."
                )
                do {
                    let retried = try await sessionTokenStore.rotateRefreshToken(
                        rotated,
                        accountID: accountID,
                        sessionID: lease.sessionID,
                        expectedToken: activeRefreshToken
                    )
                    if !retried {
                        Self.authLogger.error(
                            "Retry of rotated refresh token rejected due to session/token fence mismatch for account \(LogRedaction.redact(accountID), privacy: .public)."
                        )
                        throw NetworkingError.accessTokenUnavailable
                    }
                } catch let retryNetError as NetworkingError {
                    throw retryNetError
                } catch {
                    Self.authLogger.fault(
                        "Failed to persist rotated refresh token after retry for account \(LogRedaction.redact(accountID), privacy: .public): \(LogRedaction.redact(String(describing: error)), privacy: .public)."
                    )
                    throw VaultCoreError.map(error)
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

        let biometricEnabled = await keychain.isBiometricUnlockEnabled(accountID: accountRow.id)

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

        try await computePool.run(accountID: accountID) {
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
    }

    private func finishUnlock(
        accountRow: AccountRow,
        session: AccountSessionRow,
        generation: UInt64,
        sessionActor: AccountSessionActor,
        epoch: UInt64
    ) async throws -> AccountInfo {
        guard await sessionActor.isCurrent(epoch: epoch) else {
            throw VaultCoreError.locked
        }

        let lease = AccountSessionLease(
            accountID: accountRow.id,
            sessionID: session.sessionID,
            generation: generation,
            issuedAt: now()
        )
        try await database.activateWriter(lease)
        await refreshProviderPolicy()
        await accountEngine(for: accountRow.id).setSessionLease(lease)
        await authMiddleware.registerLease(accountID: accountRow.id, lease: lease)

        guard await sessionActor.isCurrent(epoch: epoch) else {
            throw VaultCoreError.locked
        }

        await invalidateSummaryCache(accountID: accountRow.id)
        _ = try? await writeOnlyBox.ensureKeyPair(accountID: accountRow.id, keyring: keyring)

        guard await sessionActor.isCurrent(epoch: epoch) else {
            throw VaultCoreError.locked
        }

        var unlockForceTargets: Set<ProjectionTarget> = []
        if let snapshotStore, !(await snapshotStore.hasSnapshot(accountID: accountRow.id)) {
            unlockForceTargets.insert(.autofillSnapshot)
        }
        if session.isActive, sshAgentEnabled {
            unlockForceTargets.insert(.sshIdentities)
        }
        await reconcileProjections(
            accountID: accountRow.id,
            forceTargets: unlockForceTargets
        )

        guard await sessionActor.isCurrent(epoch: epoch) else {
            throw VaultCoreError.locked
        }

        try? await publishAutoFillLeaseIfAvailable(
            accountID: accountRow.id,
            sessionID: session.sessionID,
            setAsActive: session.isActive
        )
        guard await sessionActor.isCurrent(epoch: epoch) else {
            try? await autoFillLease.revokeIfMatching(
                accountID: accountRow.id,
                sessionID: session.sessionID
            )
            throw VaultCoreError.locked
        }

        guard await sessionActor.isCurrent(epoch: epoch) else {
            try? await autoFillLease.revokeIfMatching(
                accountID: accountRow.id,
                sessionID: session.sessionID
            )
            throw VaultCoreError.locked
        }

        let unlockedEpoch = await sessionActor.setState(.unlocked)
        guard await sessionActor.isCurrent(epoch: unlockedEpoch) else {
            throw VaultCoreError.locked
        }

        await startRealtimePushIfEnabled(accountID: accountRow.id, lease: lease)
        await scheduleDelivery(lease: lease)
        emit(.unlocked(accountID: accountRow.id))
        return try await buildAccountInfo(accountRow: accountRow, sessionRow: session)
    }

    func loadUnlockMaterials(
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
        for org in organizations where org.enabled && org.status == 2 {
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
        reason: String
    ) async throws -> SymmetricCryptoKey {
        _ = sessionID
        do {
            return try await keychain.unlockWithBiometrics(
                reason: reason,
                accountID: accountID
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    /// Independent biometric AutoFill runs inside `OpenVaultAutoFill.appex`, which unwraps
    /// the Secure Enclave biometric key stored in the shared Data Protection Keychain.
    private func hasSharedKeychainBiometricUnlock(accountID: String) async -> Bool {
        await keychain.isBiometricUnlockEnabled(accountID: accountID)
    }

    private func resolvedActiveAppSessionLeaseLifetime() async -> TimeInterval? {
        let configuredMax = configuration.autoFillLeaseLifetime
        let policy: AutoLockPolicy
        do {
            if let json = try await corePolicyPreferences().autoLockPolicyJSON {
                policy = try JSONDecoder().decode(AutoLockPolicy.self, from: Data(json.utf8))
            } else {
                policy = .minutes(15)
            }
        } catch { return 0 }
        switch policy {
        case .minutes(let minutes), .onSystemIdle(let minutes):
            let policySeconds = TimeInterval(max(minutes, 1)) * 60
            return configuredMax.map { min($0, policySeconds) } ?? policySeconds
        case .immediately:
            let shortTTL: TimeInterval = 60
            return configuredMax.map { min($0, shortTTL) } ?? shortTTL
        case .onSleep, .onScreenLock, .onRestart, .never:
            return configuredMax
        }
    }

    private func publishAutoFillLeaseIfAvailable(
        accountID: String,
        sessionID: UUID,
        setAsActive: Bool = true
    ) async throws {
        let effectiveMode: AutoFillAccessMode
        let effectiveLifetime: TimeInterval?
        if await autoFillAccessMode(for: accountID) == .independentBiometric,
           await hasSharedKeychainBiometricUnlock(accountID: accountID) {
            effectiveMode = .independentBiometric
            effectiveLifetime = nil
        } else {
            effectiveMode = .activeAppSession
            effectiveLifetime = await resolvedActiveAppSessionLeaseLifetime()
            if let effectiveLifetime, effectiveLifetime <= 0 {
                try await autoFillLease.revokeIfMatching(accountID: accountID)
                throw VaultCoreError.locked
            }
        }

        _ = try await autoFillLease.publish(
            accountID: accountID,
            sessionID: sessionID,
            mode: effectiveMode,
            lifetime: effectiveLifetime,
            setAsActive: setAsActive
        )
    }

    /// Derives the master key via KDF, stretches it, and unwraps the 64-byte user key off
    /// Swift's cooperative thread pool with error classification identical to `VaultKeyring`.
    private static func deriveAndUnwrapUserKey(
        password: String,
        email: String,
        parameters: KdfParameters,
        protectedUserKey: EncString
    ) throws -> SymmetricCryptoKey {
        let masterKey: SecretBox
        do {
            masterKey = try KDF.deriveMasterKey(
                password: password,
                email: email,
                parameters: parameters
            )
        } catch {
            throw VaultKeyringError.unlockFailed
        }

        let stretchedKey = KeyStretch.stretchMasterKey(masterKey)
        defer { stretchedKey.erase() }

        var userKeyData: Data
        do {
            if protectedUserKey.type == .coseEncrypt0_B64 {
                userKeyData = try COSEEncrypt0.decrypt(protectedUserKey, using: stretchedKey)
            } else {
                userKeyData = try SymmetricCrypto.decrypt(protectedUserKey, using: stretchedKey)
            }
        } catch let cryptoError as CryptoError {
            switch cryptoError {
            case .unsupportedEncStringType(let raw):
                throw VaultKeyringError.unsupportedEncryptionType(raw)
            default:
                throw VaultKeyringError.unlockFailed
            }
        } catch {
            throw VaultKeyringError.unlockFailed
        }
        defer { userKeyData.withUnsafeMutableBytes(SecureBytes.erase) }

        guard userKeyData.count == 64 else {
            throw VaultKeyringError.invalidUserKey
        }

        do {
            return try SymmetricCryptoKey(combined: userKeyData)
        } catch {
            throw VaultKeyringError.invalidUserKey
        }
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
