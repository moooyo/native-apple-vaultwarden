import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Thin `VaultContainer` facade routing SSH Agent, Two-Factor, Device Approval,
/// online-only Sends, and single-pass Transfer operations to their dedicated services.
extension VaultContainer {
    // MARK: - SSH Agent (`SSHAgentController`)

    public func sshAgentStatus() async -> SSHAgentStatus {
        await sshAgentController.status()
    }

    public func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool
    ) async throws -> SSHAgentStatus {
        try await requireAnyUnlockedAccount()
        return try await sshAgentController.applyEnabled(
            enabled,
            useBitwardenCompatPath: useBitwardenCompatPath,
            persistPolicy: { [weak self] patch in
                guard let self else { return }
                _ = try? await self.applyCorePolicyPatch(patch)
            },
            isLeaseActive: { [weak self] accountID in
                guard let self else { return nil }
                return self.currentLeaseSync(for: accountID)
            },
            onEphemeralRelock: { [weak self] accountID in
                guard let self else { return }
                _ = await self.lock(accountID: accountID)
            }
        )
    }

    public func stopSSHAgentForTeardown() async {
        await sshAgentController.stopForTeardown()
    }

    public func restoreSSHAgentListenerIfPersisted() async {
        guard let policy = try? await corePolicyPreferences(),
              policy.sshAgentEnabled else {
            return
        }
        _ = try? await sshAgentController.applyEnabled(
            true,
            useBitwardenCompatPath: policy.sshAgentUseCompatPath,
            persistPolicy: nil,
            isLeaseActive: { [weak self] accountID in
                guard let self else { return nil }
                return self.currentLeaseSync(for: accountID)
            },
            onEphemeralRelock: { [weak self] accountID in
                guard let self else { return }
                _ = await self.lock(accountID: accountID)
            }
        )
    }

    @discardableResult
    func refreshSSHPublicIdentitiesBestEffort(accountID: String) async -> Bool {
        await sshAgentController.refreshPublicIdentitiesBestEffort(
            accountID: accountID,
            activeLeaseProvider: { [weak self] id in
                guard let self else { return nil }
                return self.currentLeaseSync(for: id)
            }
        )
    }

    // MARK: - In-App Two-Factor Management (`TwoFactorService`)

    public func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] {
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        return try await twoFactorService.providerStatuses(
            accountID: accountID,
            lease: lease,
            client: client,
            verifyUnlocked: { try await self.requireUnlocked(accountID: accountID) }
        )
    }

    public func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        return try await twoFactorService.beginAuthenticatorSetup(
            accountID: accountID,
            email: accountRow.email ?? "",
            serverURL: accountRow.serverURL,
            passwordHash: passwordHash,
            lease: lease,
            client: client,
            verifyUnlocked: { try await self.requireUnlocked(accountID: accountID) }
        )
    }

    public func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws {
        try await requireUnlocked(accountID: accountID)
        let normalizedKey = String(secretKey.filter { !$0.isWhitespace }).uppercased()
        guard !normalizedKey.isEmpty,
              let decodedSecret = try? Base32.decode(normalizedKey),
              !decodedSecret.isEmpty else {
            throw VaultCoreError.invalidInput("Authenticator secret key is invalid.")
        }
        let normalizedCode = String(verificationCode.filter { !$0.isWhitespace })
        guard normalizedCode.count == 6,
              normalizedCode.allSatisfy(\.isASCII),
              normalizedCode.allSatisfy(\.isNumber) else {
            throw VaultCoreError.invalidInput("Enter a valid 6-digit verification code.")
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        try await twoFactorService.enableAuthenticator(
            accountID: accountID,
            normalizedKey: normalizedKey,
            normalizedCode: normalizedCode,
            passwordHash: passwordHash,
            lease: lease,
            client: client
        )
    }

    public func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {
        try await requireUnlocked(accountID: accountID)
        guard provider != .remember else {
            throw VaultCoreError.invalidInput("Unsupported two-factor provider.")
        }
        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        try await twoFactorService.disableProvider(
            accountID: accountID,
            provider: provider,
            passwordHash: passwordHash,
            lease: lease,
            client: client,
            verifyUnlocked: { try await self.requireUnlocked(accountID: accountID) }
        )
    }

    public func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let passwordHash = try await deriveVerifiedServerMasterPasswordHash(
            accountRow: accountRow,
            masterPassword: masterPassword
        )
        try await requireUnlocked(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        return try await twoFactorService.recoveryCode(
            accountID: accountID,
            passwordHash: passwordHash,
            lease: lease,
            client: client,
            verifyUnlocked: { try await self.requireUnlocked(accountID: accountID) }
        )
    }

    func deriveVerifiedServerMasterPasswordHash(
        accountRow: AccountRow,
        masterPassword: String
    ) async throws -> String {
        guard !masterPassword.isEmpty else {
            throw VaultCoreError.invalidCredentials
        }
        let (kdfParameters, email, protectedUserKey, _, _) = try await loadUnlockMaterials(for: accountRow)

        return try await computePool.run {
            let masterKey: SecretBox
            do {
                masterKey = try KDF.deriveMasterKey(
                    password: masterPassword,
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

            do {
                return try KDF.masterPasswordHash(
                    masterKey: masterKey,
                    password: masterPassword,
                    purpose: .serverAuthorization
                )
            } catch {
                throw VaultCoreError.crypto(error.localizedDescription)
            }
        }
    }

    // MARK: - Login with Device (`DeviceApprovalService`)

    public func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws -> PendingDeviceLoginRequest {
        let environment = try loginEnvironment(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            homelab: homelabConfig
        )
        return try await deviceApprovalService.requestLogin(
            serverURL: serverURL,
            identityURL: identityURL,
            apiURL: apiURL,
            email: email,
            homelabConfig: homelabConfig,
            environment: environment,
            wireRefresh: { client in await self.wireRefreshHandler(on: client) }
        )
    }

    public func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider? = nil,
        twoFactorToken: String? = nil,
        rememberTwoFactor: Bool = false
    ) async throws -> DeviceLoginPollOutcome {
        let pollResult = try await deviceApprovalService.pollLogin(
            requestID: requestID,
            twoFactorProvider: twoFactorProvider,
            twoFactorToken: twoFactorToken,
            rememberTwoFactor: rememberTwoFactor,
            resolveEnvironment: { serverURL, identityURL, apiURL, homelab in
                try await self.loginEnvironment(
                    serverURL: serverURL,
                    identityURL: identityURL,
                    apiURL: apiURL,
                    homelab: homelab
                )
            },
            wireRefresh: { client in await self.wireRefreshHandler(on: client) }
        )

        switch pollResult {
        case .pending:
            return .pending
        case .denied:
            return .denied
        case .expired:
            return .expired
        case .twoFactorRequired(let providers, let details):
            return .twoFactorRequired(providers: providers, details: details)
        case .approved(let payload):
            defer { payload.unwrappedUserKey.erase() }
            try await sessionRegistry.waitUntilLockAllIdle()
            let outcome = try await sessionRegistry.withEngineWhenLockAllIdle(for: payload.accountID, createIfMissing: true) { engine in
                try await engine.sessionActor.runSerializedTransition(priority: .normal) { [self] _ in
                    try await self.performSignInCommit(
                        accountID: payload.accountID,
                        request: payload.loginRequest,
                        normalizedEmail: payload.normalizedEmail,
                        environment: payload.environment,
                        client: payload.client,
                        tokenResponse: payload.tokenResponse,
                        accessGrant: payload.accessGrant,
                        profile: payload.profile,
                        protectedUserKey: payload.protectedUserKey,
                        protectedPrivateKey: payload.protectedPrivateKey,
                        protectedOrgKeys: payload.protectedOrgKeys,
                        effectiveKdfType: payload.effectiveKdfType,
                        effectiveIterations: payload.effectiveIterations,
                        effectiveMemory: payload.effectiveMemory,
                        effectiveParallelism: payload.effectiveParallelism,
                        effectiveKdfParameters: payload.effectiveKdfParameters,
                        engine: engine,
                        preUnwrappedUserKey: payload.unwrappedUserKey
                    )
                }
            }
            switch outcome {
            case .authenticated(let info):
                return .authenticated(info)
            case .twoFactorRequired(let providers, let details):
                return .twoFactorRequired(providers: providers, details: details)
            }
        }
    }

    public func cancelDeviceLogin(requestID: String) async {
        await deviceApprovalService.cancelLogin(requestID: requestID)
    }

    public func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        return try await deviceApprovalService.pendingApprovals(
            accountID: accountID,
            email: accountRow.email ?? "",
            lease: lease,
            client: client
        )
    }

    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        try await deviceApprovalService.respondToApproval(
            accountID: accountID,
            email: accountRow.email ?? "",
            requestID: requestID,
            approve: approve,
            expectedFingerprintPhrase: expectedFingerprintPhrase,
            lease: lease,
            client: client
        )
    }

    // MARK: - Online-Only Bitwarden Sends (`SendService`)

    public func listSends(accountID: String) async throws -> [PlaintextSend] {
        let lease = try await activeLease(for: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let client = try await apiClient(for: accountID)
        return try await sendService.listSends(
            accountID: accountID,
            lease: lease,
            client: client,
            vaultBaseURL: accountRow.serverURL.flatMap(URL.init(string:)),
            verifyLease: { try await self.requireActiveLease(lease) }
        )
    }

    public func createSend(
        accountID: String,
        draft: SendDraftInput,
        fileURL: URL?
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        let created = try await sendService.createSend(
            accountID: accountID,
            draft: draft,
            fileURL: fileURL,
            lease: lease,
            client: client,
            vaultBaseURL: accountRow.serverURL.flatMap(URL.init(string:)),
            verifyLease: { try await self.requireActiveLease(lease) }
        )
        emit(.vaultChanged(accountID: accountID))
        return created
    }

    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        let updated = try await sendService.updateSend(
            accountID: accountID,
            sendID: sendID,
            draft: draft,
            lease: lease,
            client: client,
            vaultBaseURL: accountRow.serverURL.flatMap(URL.init(string:)),
            verifyLease: { try await self.requireActiveLease(lease) }
        )
        emit(.vaultChanged(accountID: accountID))
        return updated
    }

    public func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> PlaintextSend {
        try await requireUnlocked(accountID: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        let updated = try await sendService.removeSendPassword(
            accountID: accountID,
            sendID: sendID,
            lease: lease,
            client: client,
            vaultBaseURL: accountRow.serverURL.flatMap(URL.init(string:)),
            verifyLease: { try await self.requireActiveLease(lease) }
        )
        emit(.vaultChanged(accountID: accountID))
        return updated
    }

    public func deleteSend(accountID: String, sendID: String) async throws {
        let lease = try await activeLease(for: accountID)
        let client = try await apiClient(for: accountID)
        try await sendService.deleteSend(
            accountID: accountID,
            sendID: sendID,
            lease: lease,
            client: client,
            verifyLease: { try await self.requireActiveLease(lease) }
        )
        emit(.vaultChanged(accountID: accountID))
    }

    // MARK: - Single-Pass Transfer Import & Export (`TransferService`)

    package nonisolated func exportStagingDirectory() -> URL {
        transferService.exportStagingDirectory()
    }

    public nonisolated func previewImport(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportPreview {
        try await transferService.previewImport(
            accountID: accountID,
            data: data,
            format: format,
            password: password,
            destinationFolderID: destinationFolderID,
            requireUnlocked: { try await self.requireUnlocked(accountID: accountID) }
        )
    }

    public nonisolated func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        let lease = try await activeLease(for: accountID)
        return try await transferService.importVault(
            accountID: accountID,
            lease: lease,
            data: data,
            format: format,
            password: password,
            destinationFolderID: destinationFolderID,
            requireUnlocked: { try await self.requireUnlocked(accountID: accountID) },
            requireActiveLease: { try await self.requireActiveLease(lease) },
            createFolder: { name in try await self.createFolder(accountID: accountID, name: name) },
            commitCipherBatch: { batch in
                try await self.commitImportedCiphers(
                    accountID: accountID,
                    drafts: batch,
                    expectedLease: lease,
                    refreshAfterCommit: false
                )
            },
            refreshAfterImport: { ids in
                await self.postVaultMutationRefresh(accountID: accountID, changedCipherIDs: ids)
            }
        )
    }

    public nonisolated func exportVaultToFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportFile {
        let staged = try await exportVaultToTemporaryFile(
            accountID: accountID,
            masterPassword: masterPassword,
            format: format,
            exportPassword: exportPassword,
            temporaryDirectory: nil
        )
        return staged.toTransferExportFile()
    }

    package nonisolated func exportVaultToTemporaryFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?,
        maxOutputBytes: Int? = nil,
        temporaryDirectory: URL? = nil
    ) async throws -> StagedTransferExportFile {
        try await accountEngine(for: accountID).run { _ in
            do {
                try Task.checkCancellation()
                try await self.requireUnlocked(accountID: accountID)
                let lease = try await self.activeLease(for: accountID)
                try await self.verifyMasterPassword(accountID: accountID, password: masterPassword)
                return try await self.transferService.exportPersonalVaultToFile(
                    accountID: accountID,
                    lease: lease,
                    format: format,
                    exportPassword: exportPassword,
                    maxOutputBytes: maxOutputBytes,
                    temporaryDirectory: temporaryDirectory,
                    requireUnlocked: { try await self.requireUnlocked(accountID: accountID) },
                    requireActiveLease: { try await self.requireActiveLease(lease) },
                    decryptCipherRow: { row in try await self.decryptSingleRow(accountID: accountID, row: row) }
                )
            } catch is CancellationError {
                throw CancellationError()
            } catch let error as VaultCoreError {
                throw error
            } catch {
                throw VaultCoreError.map(error)
            }
        }
    }
}
