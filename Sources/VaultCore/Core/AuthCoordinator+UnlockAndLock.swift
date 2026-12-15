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
            try await engine.runSerializedTransition(priority: .normal) { [self] _ in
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
        let epoch = await engine.setState(.unlocking)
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
            guard await engine.isCurrent(epoch: epoch) else {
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

            let stillCurrent = await engine.isCurrent(epoch: epoch)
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
            try await engine.runSerializedTransition(priority: .normal) { [self] _ in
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
        let epoch = await engine.setState(.unlocking)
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
            guard await engine.isCurrent(epoch: epoch) else {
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

            let stillCurrent = await engine.isCurrent(epoch: epoch)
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
        if unlockedKeyringInThisAttempt {
            if await engine.isCurrent(epoch: epoch) {
                await engine.revokeLease(epoch: epoch)
                await keyring.lock(accountID: accountID)
                await teardownRuntimeForLock(engine: engine)
                await authMiddleware.revoke(accountID: accountID)
                await autoFillAccessState.markHostLocked(accountID: accountID)
                _ = await engine.setState(.locked)
            } else if engine.currentLeaseSync() == nil {
                await keyring.lock(accountID: accountID)
            }
        } else if await engine.isCurrent(epoch: epoch) {
            let isStillUnlocked = await keyring.isUnlocked(accountID: accountID)
            _ = await engine.setState(isStillUnlocked ? .unlocked : .locked)
        }
    }

    public func enableBiometricUnlock(accountID: String) async throws {
        try await sessionRegistry.withEngine(for: accountID, createIfMissing: true) { engine in
            try await engine.runSerializedTransition { [self] _ in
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
            try? await publishAutoFillAccessState(accountID: accountID, hostUnlocked: true)
        }
    }

    public func disableBiometricUnlock(accountID: String) async throws {
        try await sessionRegistry.withEngine(for: accountID, createIfMissing: true) { engine in
            try await engine.runSerializedTransition { [self] _ in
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
                let isUnlocked = await keyring.isUnlocked(accountID: accountID)
                try? await publishAutoFillAccessState(accountID: accountID, hostUnlocked: isUnlocked)
            } else {
                await autoFillAccessState.markHostLocked(accountID: accountID)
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
                try await engine.runSerializedTransition { [self] _ in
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
                await autoFillAccessState.clear()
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
            if isActive {
                try? await publishAutoFillAccessState(accountID: targetAccountID, hostUnlocked: true)
            }
        } else {
            try await setAutoFillAccessMode(.activeAppSession, for: targetAccountID)
            if isActive {
                let isUnlocked = await keyring.isUnlocked(accountID: targetAccountID)
                try? await publishAutoFillAccessState(accountID: targetAccountID, hostUnlocked: isUnlocked)
            } else {
                await autoFillAccessState.markHostLocked(accountID: targetAccountID)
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
            await engine.runSerializedNonThrowingTransition(priority: .lock) { [self] epoch in
                await self.performLock(accountID: accountID, engine: engine, epoch: epoch)
            }
        }
    }

    func lockForRemoteChange(lease: AccountSessionLease, changedKey: Bool) async throws {
        let id = lease.accountID
        try await sessionRegistry.withEngine(for: id, createIfMissing: true) { engine in
            try await engine.runSerializedTransition(priority: .lock, cancellable: false) { [self] epoch in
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
        let wasSignedOut = await engine.currentState() == .signedOut
        await engine.revokeLease(epoch: epoch)
        if !wasSignedOut {
            _ = await engine.setState(.locking)
        }
        await keyring.lock(accountID: accountID)
        await teardownRuntimeForLock(engine: engine)
        await authMiddleware.revoke(accountID: accountID)
        await conditionalTicketStore.clear(accountID: accountID)
        await autoFillAccessState.markHostLocked(accountID: accountID)
        let hasPersistedSession = (try? await database.session(accountID: accountID)) != nil
        if wasSignedOut && !hasPersistedSession {
            _ = await engine.setState(.signedOut)
        } else {
            _ = await engine.setState(.locked)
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
        return await runAcrossAccountRuntimes(engines) { [self] epochs in
            await self.performLockAll(engines: engines, epochs: epochs)
        }
    }

    private func runAcrossAccountRuntimes<T: Sendable>(
        _ engines: [AccountEngine],
        index: Int = 0,
        collectedEpochs: [UInt64] = [],
        body: @escaping @Sendable ([UInt64]) async -> T
    ) async -> T {
        guard index < engines.count else {
            return await body(collectedEpochs)
        }
        return await engines[index].runSerializedNonThrowingTransition(priority: .lock) { epoch in
            var nextEpochs = collectedEpochs
            nextEpochs.append(epoch)
            return await self.runAcrossAccountRuntimes(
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
            let wasSignedOut = await engine.currentState() == .signedOut
            await engine.revokeLease(epoch: epochs[idx])
            if wasSignedOut {
                signedOutIndices.insert(idx)
            } else {
                _ = await engine.setState(.locking)
            }
        }
        let unlockedIDs = await keyring.unlockedAccountIDs()
        await teardownAllRuntimesForLock(engines: engines)
        await keyring.lockAll()
        await authMiddleware.revokeAll()
        await conditionalTicketStore.clear()
        await autoFillAccessState.markHostLocked()

        let liveSessionIDs = Set(((try? await database.allSessions()) ?? []).map(\.accountID))
        for (idx, engine) in engines.enumerated() {
            if signedOutIndices.contains(idx) && !liveSessionIDs.contains(engine.accountID) {
                _ = await engine.setState(.signedOut)
            } else {
                _ = await engine.setState(.locked)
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
