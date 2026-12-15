import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    public func signOut(accountID: String) async throws {
        try await sessionRegistry.withEngine(for: accountID, createIfMissing: true) { engine in
            try await engine.sessionActor.runSerializedTransition(priority: .signOut, cancellable: false) { [self] epoch in
                try await self.performSignOut(accountID: accountID, engine: engine, epoch: epoch)
            }
        }
    }

    func performSignOut(
        accountID: String,
        engine: AccountEngine,
        epoch: UInt64
    ) async throws {
        let sessionActor = engine.sessionActor
        await sessionActor.revokeLease(epoch: epoch)
        _ = await sessionActor.setState(.locking)
        let wasActive = (try? await database.activeSession()?.accountID) == accountID

        await keyring.lock(accountID: accountID)
        await authMiddleware.revoke(accountID: accountID)
        let detachedSyncEngine = await teardownRuntimeForSignOut(engine: engine)

        if let detachedSyncEngine {
            await detachedSyncEngine.clearPublishedIdentities(accountID: accountID)
        } else {
            await identityCoordinator.clearAccount(accountID)
        }

        await keychain.disableBiometricUnlock(accountID: accountID)
        await conditionalTicketStore.clear(accountID: accountID)
        await writeOnlyBox.deleteKeyPair(accountID: accountID)
        await snapshotStore?.deleteSnapshot(accountID: accountID)
        await eventInbox?.clearAccount(accountID: accountID)
        await sshAgentController.clearApprovals(accountID: accountID)
        try await configGate.run { [self] in
            await sessionTokenStore.clearAccount(accountID: accountID)
            await clearHomelabPublicConfigOnSignOut(accountID: accountID)
        }
        try? await autoFillLease.revokeIfMatching(accountID: accountID)
        await resetAutoFillAccessModeOnSignOut(for: accountID)

        do {
            try await database.inTransaction { db in
                guard try db.removeSession(accountID: accountID) else { throw VaultStorageError.notFound }
                try db.clearPublishedCredentialIdentities(accountID: accountID)
                try db.deleteAccount(id: accountID)
                let prefs = try db.prepareWrite("DELETE FROM app_preference WHERE key IN (?, ?);")
                try prefs.bind(Self.autoFillAccessModePreferenceKey(for: accountID), at: 1)
                try prefs.bind(Self.homelabConfigPreferenceKey(for: accountID), at: 2)
                try prefs.stepDone()
            }
            await database.clearCommittedRevision(accountID: accountID)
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
                    if await sshAgentController.isEnabled {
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
        guard existingAccountEngine(for: accountID)?.sessionActor.matchesActiveLease(lease) == true else {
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

        guard await isLeaseActive(lease) else { throw NetworkingError.accessTokenUnavailable }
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

        try await computePool.run {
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

    func finishUnlock(
        accountRow: AccountRow,
        session: AccountSessionRow,
        generation: UInt64,
        engine: AccountEngine,
        epoch: UInt64
    ) async throws -> AccountInfo {
        let sessionActor = engine.sessionActor
        guard await sessionActor.isCurrent(epoch: epoch) else {
            throw VaultCoreError.locked
        }

        let lease = AccountSessionLease(
            accountID: accountRow.id,
            sessionID: session.sessionID,
            generation: generation,
            issuedAt: now()
        )
        await refreshProviderPolicy()
        try await sessionActor.installLease(lease, epoch: epoch)
        await engine.clearInMemoryIndex()
        await authMiddleware.registerLease(accountID: accountRow.id, lease: lease)

        guard await sessionActor.isCurrent(epoch: epoch) else {
            throw VaultCoreError.locked
        }

        await invalidateSummaryCache(accountID: accountRow.id)
        _ = try? await writeOnlyBox.ensureKeyPair(accountID: accountRow.id, keyring: keyring)

        guard await sessionActor.isCurrent(epoch: epoch) else {
            throw VaultCoreError.locked
        }

        var unlockTargets: Set<DerivedProjectionTarget> = [.osCredentialStore]
        if let snapshotStore, !(await snapshotStore.hasCurrentVersionSnapshot(accountID: accountRow.id)) {
            unlockTargets.insert(.autofillSnapshot)
        }
        if session.isActive, await sshAgentController.isEnabled {
            unlockTargets.insert(.sshIdentities)
        }
        await refreshDerivedProjections(
            accountID: accountRow.id,
            targets: unlockTargets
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

    func unwrapBiometricUserKey(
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
    func hasSharedKeychainBiometricUnlock(accountID: String) async -> Bool {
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

    func publishAutoFillLeaseIfAvailable(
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
    static func deriveAndUnwrapUserKey(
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
            userKeyData = try SymmetricCrypto.decrypt(protectedUserKey, using: stretchedKey)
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
