import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Thin `VaultHub` (`VaultContainer`) facade routing SSH Agent, Two-Factor, Device Approval,
/// online-only Sends, and single-pass Transfer operations to their dedicated services via
/// `AccountExecutionContext` and thin host delegates.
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
            persistPolicy: true,
            host: self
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
            persistPolicy: false,
            host: self
        )
    }

    @discardableResult
    func refreshSSHPublicIdentitiesBestEffort(accountID: String) async -> Bool {
        await sshAgentController.refreshPublicIdentitiesBestEffort(
            accountID: accountID,
            host: self
        )
    }

    // MARK: - In-App Two-Factor Management (`TwoFactorService`)

    public func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] {
        try await withExecutionContext(for: accountID) { context in
            try await self.twoFactorService.providerStatuses(context: context)
        }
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
        return try await withExecutionContext(for: accountID) { context in
            try await self.twoFactorService.beginAuthenticatorSetup(
                context: context,
                email: accountRow.email ?? "",
                serverURL: accountRow.serverURL,
                passwordHash: passwordHash
            )
        }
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
        try await withExecutionContext(for: accountID) { context in
            try await self.twoFactorService.enableAuthenticator(
                context: context,
                normalizedKey: normalizedKey,
                normalizedCode: normalizedCode,
                passwordHash: passwordHash
            )
        }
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
        try await withExecutionContext(for: accountID) { context in
            try await self.twoFactorService.disableProvider(
                context: context,
                provider: provider,
                passwordHash: passwordHash
            )
        }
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
        return try await withExecutionContext(for: accountID) { context in
            try await self.twoFactorService.recoveryCode(
                context: context,
                passwordHash: passwordHash
            )
        }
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
                try self.loginEnvironment(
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
        try await withExecutionContext(for: accountID) { context in
            try await self.deviceApprovalService.pendingApprovals(context: context)
        }
    }

    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        try await withExecutionContext(for: accountID) { context in
            try await self.deviceApprovalService.respondToApproval(
                context: context,
                requestID: requestID,
                approve: approve,
                expectedFingerprintPhrase: expectedFingerprintPhrase
            )
        }
    }

    // MARK: - Online-Only Bitwarden Sends (`SendService`)

    public func listSendSummaries(accountID: String) async throws -> [SendSummary] {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.listSendSummaries(context: context)
        }
    }

    public func sendDetail(accountID: String, sendID: String) async throws -> SendDetailView {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.sendDetail(context: context, sendID: sendID)
        }
    }

    public func revealSendSecret(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.revealSendSecret(
                context: context,
                sendID: sendID,
                field: field
            )
        }
    }

    public func sendEditDraft(accountID: String, sendID: String) async throws -> SendEditDraft {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.sendEditDraft(context: context, sendID: sendID)
        }
    }

    public func createSend(
        accountID: String,
        draft: SendDraftInput,
        fileURL: URL?
    ) async throws -> SendSummary {
        let created = try await withExecutionContext(for: accountID) { context in
            try await self.sendService.createSend(
                context: context,
                draft: draft,
                fileURL: fileURL
            )
        }
        emit(.sendsChanged(accountID: accountID))
        return created
    }

    public func updateSend(
        accountID: String,
        sendID: String,
        draft: SendDraftInput
    ) async throws -> SendSummary {
        let updated = try await withExecutionContext(for: accountID) { context in
            try await self.sendService.updateSend(
                context: context,
                sendID: sendID,
                draft: draft
            )
        }
        emit(.sendsChanged(accountID: accountID))
        return updated
    }

    public func removeSendPassword(
        accountID: String,
        sendID: String
    ) async throws -> SendSummary {
        let updated = try await withExecutionContext(for: accountID) { context in
            try await self.sendService.removeSendPassword(
                context: context,
                sendID: sendID
            )
        }
        emit(.sendsChanged(accountID: accountID))
        return updated
    }

    public func deleteSend(accountID: String, sendID: String) async throws {
        try await withExecutionContext(for: accountID) { context in
            try await self.sendService.deleteSend(context: context, sendID: sendID)
        }
        emit(.sendsChanged(accountID: accountID))
    }

    // MARK: - Single-Pass Transfer Import & Export (`TransferService`)

    package func exportStagingDirectory() -> URL {
        transferService.exportStagingDirectory()
    }

    public func previewImport(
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
            host: self
        )
    }

    public func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        try await withExecutionContext(for: accountID) { context in
            try await self.transferService.importVault(
                context: context,
                data: data,
                format: format,
                password: password,
                destinationFolderID: destinationFolderID,
                host: self
            )
        }
    }

    public func exportVaultToFile(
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

    package func exportVaultToTemporaryFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?,
        maxOutputBytes: Int? = nil,
        temporaryDirectory: URL? = nil
    ) async throws -> StagedTransferExportFile {
        try await withPinnedEngineIfPresent(for: accountID) { engine in
            try await engine.run { _ in
                do {
                    try Task.checkCancellation()
                    return try await self.withExecutionContext(for: accountID) { context in
                        try await self.verifyMasterPassword(accountID: accountID, password: masterPassword)
                        return try await self.transferService.exportPersonalVaultToFile(
                            context: context,
                            format: format,
                            exportPassword: exportPassword,
                            maxOutputBytes: maxOutputBytes,
                            temporaryDirectory: temporaryDirectory,
                            host: self
                        )
                    }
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
}
