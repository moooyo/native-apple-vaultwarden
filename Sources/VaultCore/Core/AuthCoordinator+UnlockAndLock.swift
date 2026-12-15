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

        try await sessionRegistry.waitUntilLockAllIdle()
        return try await sessionRegistry.withEngineWhenLockAllIdle(for: accountID, createIfMissing: true) { engine in
            try await engine.sessionActor.runSerializedTransition(priority: .normal) { [self] _ in
                try await self.performUnlockWithMasterPassword(
                    accountID: accountID,
                    password: password,
                    engine: engine
                )
            }
        }
    }

    private func performUnlockWithMasterPassword(
        accountID: String,
        password: String,
        engine: AccountEngine
    ) async throws -> AccountInfo {
        let sessionActor = engine.sessionActor
        let epoch = await sessionActor.setState(.unlocking)
        var unlockedKeyringInThisAttempt = false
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
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                throw VaultCoreError.map(error)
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
            unlockedKeyringInThisAttempt = true

            let stillCurrent = await sessionActor.isCurrent(epoch: epoch)
            if Task.isCancelled || !stillCurrent {
                await keyring.lock(accountID: accountID)
                throw Task.isCancelled ? CancellationError() : VaultCoreError.locked
            }

            await engine.bumpMasterPasswordUnlockGeneration()
            return try await finishUnlock(
                accountRow: accountRow,
                session: session,
                generation: generation,
                engine: engine,
                epoch: epoch
            )
        } catch {
            await rollbackFailedUnlockIfNeeded(
                accountID: accountID,
                engine: engine,
                epoch: epoch,
                unlockedKeyringInThisAttempt: unlockedKeyringInThisAttempt
            )
            throw error
        }
    }

    public func unlockWithBiometrics(
        accountID: String,
        reason: String
    ) async throws -> AccountInfo {
        try await sessionRegistry.waitUntilLockAllIdle()
        return try await sessionRegistry.withEngineWhenLockAllIdle(for: accountID, createIfMissing: true) { engine in
            try await engine.sessionActor.runSerializedTransition(priority: .normal) { [self] _ in
                try await self.performUnlockWithBiometrics(
                    accountID: accountID,
                    reason: reason,
                    engine: engine
                )
            }
        }
    }

    private func performUnlockWithBiometrics(
        accountID: String,
        reason: String,
        engine: AccountEngine
    ) async throws -> AccountInfo {
        let sessionActor = engine.sessionActor
        let epoch = await sessionActor.setState(.unlocking)
        var unlockedKeyringInThisAttempt = false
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
            unlockedKeyringInThisAttempt = true

            let stillCurrent = await sessionActor.isCurrent(epoch: epoch)
            if Task.isCancelled || !stillCurrent {
                await keyring.lock(accountID: accountID)
                throw Task.isCancelled ? CancellationError() : VaultCoreError.locked
            }

            return try await finishUnlock(
                accountRow: accountRow,
                session: session,
                generation: generation,
                engine: engine,
                epoch: epoch
            )
        } catch {
            await rollbackFailedUnlockIfNeeded(
                accountID: accountID,
                engine: engine,
                epoch: epoch,
                unlockedKeyringInThisAttempt: unlockedKeyringInThisAttempt
            )
            throw error
        }
    }

    private func rollbackFailedUnlockIfNeeded(
        accountID: String,
        engine: AccountEngine,
        epoch: UInt64,
        unlockedKeyringInThisAttempt: Bool
    ) async {
        let sessionActor = engine.sessionActor
        if unlockedKeyringInThisAttempt {
            if await sessionActor.isCurrent(epoch: epoch) {
                await sessionActor.revokeLease(epoch: epoch)
                await keyring.lock(accountID: accountID)
                await teardownRuntimeForLock(engine: engine)
                await authMiddleware.revoke(accountID: accountID)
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
            } else if sessionActor.currentLeaseSync() == nil {
                await keyring.lock(accountID: accountID)
            }
        } else if await sessionActor.isCurrent(epoch: epoch) {
            let isStillUnlocked = await keyring.isUnlocked(accountID: accountID)
            _ = await sessionActor.setState(isStillUnlocked ? .unlocked : .locked)
        }
    }

    public func enableBiometricUnlock(accountID: String) async throws {
        try await sessionRegistry.withEngine(for: accountID, createIfMissing: true) { engine in
            try await engine.sessionActor.runSerializedTransition { [self] _ in
                try await self.performEnableBiometricUnlock(accountID: accountID)
            }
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
        try await sessionRegistry.withEngine(for: accountID, createIfMissing: true) { engine in
            try await engine.sessionActor.runSerializedTransition { [self] _ in
                try await self.performDisableBiometricUnlock(accountID: accountID)
            }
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
            try await sessionRegistry.withEngine(for: targetAccountID, createIfMissing: true) { engine in
                try await engine.sessionActor.runSerializedTransition { [self] _ in
                    try await self.performSetAutoFillIndependentBiometric(
                        enabled,
                        accountID: targetAccountID
                    )
                }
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
        await sessionRegistry.withEngineNonThrowing(for: accountID) { engine in
            await engine.sessionActor.runSerializedNonThrowingTransition(priority: .lock) { [self] epoch in
                await self.performLock(accountID: accountID, engine: engine, epoch: epoch)
            }
        }
    }

    func lockForRemoteChange(lease: AccountSessionLease, changedKey: Bool) async throws {
        let id = lease.accountID
        try await sessionRegistry.withEngine(for: id, createIfMissing: true) { engine in
            try await engine.sessionActor.runSerializedTransition(priority: .lock, cancellable: false) { [self] epoch in
                try await requireActiveLease(lease)
                if changedKey { await keychain.disableBiometricUnlock(accountID: id) }
                _ = await self.performLock(accountID: id, engine: engine, epoch: epoch)
            }
        }
    }

    private func performLock(
        accountID: String,
        engine: AccountEngine,
        epoch: UInt64
    ) async -> LockResult {
        let sessionActor = engine.sessionActor
        let wasSignedOut = await sessionActor.currentState() == .signedOut
        await sessionActor.revokeLease(epoch: epoch)
        if !wasSignedOut {
            _ = await sessionActor.setState(.locking)
        }
        await keyring.lock(accountID: accountID)
        await teardownRuntimeForLock(engine: engine)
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
        let hasPersistedSession = (try? await database.session(accountID: accountID)) != nil
        if wasSignedOut && !hasPersistedSession {
            _ = await sessionActor.setState(.signedOut)
        } else {
            _ = await sessionActor.setState(.locked)
        }
        emit(.locked(accountID: accountID))
        return await buildLockResult()
    }

    @discardableResult
    public func lockAll() async -> LockResult {
        var additionalIDs = Set(await keyring.unlockedAccountIDs())
        if let rows = try? await database.allSessions() {
            additionalIDs.formUnion(rows.map(\.accountID))
        }
        let pinned = sessionRegistry.beginLockAll(additionalAccountIDs: additionalIDs)
        defer { sessionRegistry.endLockAll(pinned: pinned) }
        let engines = pinned.map(\.engine)
        return await runAcrossSessionActors(engines) { [self] epochs in
            await self.performLockAll(engines: engines, epochs: epochs)
        }
    }

    private func runAcrossSessionActors<T: Sendable>(
        _ engines: [AccountEngine],
        index: Int = 0,
        collectedEpochs: [UInt64] = [],
        body: @escaping @Sendable ([UInt64]) async -> T
    ) async -> T {
        guard index < engines.count else {
            return await body(collectedEpochs)
        }
        let actor = engines[index].sessionActor
        return await actor.runSerializedNonThrowingTransition(priority: .lock) { epoch in
            var nextEpochs = collectedEpochs
            nextEpochs.append(epoch)
            return await self.runAcrossSessionActors(
                engines,
                index: index + 1,
                collectedEpochs: nextEpochs,
                body: body
            )
        }
    }

    private func performLockAll(engines: [AccountEngine], epochs: [UInt64]) async -> LockResult {
        var signedOutIndices: Set<Int> = []
        for (idx, engine) in engines.enumerated() {
            let actor = engine.sessionActor
            let wasSignedOut = await actor.currentState() == .signedOut
            await actor.revokeLease(epoch: epochs[idx])
            if wasSignedOut {
                signedOutIndices.insert(idx)
            } else {
                _ = await actor.setState(.locking)
            }
        }
        let unlockedIDs = await keyring.unlockedAccountIDs()
        await teardownAllRuntimesForLock(engines: engines)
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

        let liveSessionIDs = Set(((try? await database.allSessions()) ?? []).map(\.accountID))
        for (idx, engine) in engines.enumerated() {
            if signedOutIndices.contains(idx) && !liveSessionIDs.contains(engine.accountID) {
                _ = await engine.sessionActor.setState(.signedOut)
            } else {
                _ = await engine.sessionActor.setState(.locked)
            }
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
