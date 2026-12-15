import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

extension VaultContainer {
    // MARK: - Unlock / Biometrics / Lock / Sign Out

    public func unlockWithMasterPassword(
        accountID: String,
        password: String
    ) async throws -> AccountInfo {
        guard !password.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }

        let actor = borrowSessionActor(for: accountID)
        defer { releaseSessionActor(for: accountID, actor: actor) }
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
            let (kdfParameters, email, protectedUserKey, protectedPrivateKey, protectedOrgKeys) =
                try await loadUnlockMaterials(for: accountRow)

            let userKey: SymmetricCryptoKey
            do {
                userKey = try await computePool.run {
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
        let actor = borrowSessionActor(for: accountID)
        defer { releaseSessionActor(for: accountID, actor: actor) }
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
            } else {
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
        let actor = borrowSessionActor(for: accountID)
        defer { releaseSessionActor(for: accountID, actor: actor) }
        return await actor.runSerializedNonThrowingTransition { [self] _ in
            await self.performLock(accountID: accountID, sessionActor: actor)
        }
    }

    func lockForRemoteChange(lease: AccountSessionLease, changedKey: Bool) async throws {
        let id = lease.accountID
        let actor = borrowSessionActor(for: id)
        defer { releaseSessionActor(for: id, actor: actor) }
        try await actor.runSerializedTransition(priority: .lock) { [self] _ in
            try await requireActiveLease(lease)
            if changedKey { await keychain.disableBiometricUnlock(accountID: id) }
            _ = await self.performLock(accountID: id, sessionActor: actor)
        }
    }

    private func performLock(
        accountID: String,
        sessionActor: AccountSessionActor
    ) async -> LockResult {
        _ = await sessionActor.setState(.locking)
        await keyring.lock(accountID: accountID)
        await teardownRuntimeForLock(accountID: accountID)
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
        let fallbackSSH = await sshAgentController.isEnabled
        let persistedSSH = (try? await corePolicyPreferences().sshAgentEnabled) ?? fallbackSSH
        return LockResult(
            accounts: currentAccounts,
            activeAccountID: activeID,
            anyAccountRemainsUnlocked: anyUnlocked,
            sshAgentShouldStayListening: persistedSSH
        )
    }

}
