import Foundation
import VaultPrimitives

/// Session, account, unlock, and lifecycle event operations.
public protocol VaultSessionServicing: Sendable {
    func events() async -> AsyncStream<VaultSessionEvent>
    func accounts() async throws -> [AccountInfo]
    func activeAccount() async throws -> AccountInfo?
    func switchActiveAccount(accountID: String) async throws -> AccountInfo

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome
    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo
    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo
    func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch?
    ) async throws -> PendingDeviceLoginRequest
    func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome
    func cancelDeviceLogin(requestID: String) async
    func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval]
    func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws
    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String,
        homelabConfig: HomelabNetworkConfigPatch?
    ) async throws
    func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch?
    ) async throws
    func enableBiometricUnlock(accountID: String) async throws
    func disableBiometricUnlock(accountID: String) async throws
    @discardableResult
    func lock(accountID: String) async -> LockResult
    @discardableResult
    func lockAll() async -> LockResult
    func signOut(accountID: String) async throws
}

/// Summary-first vault browsing, redacted JIT item inspection, TOTP codes, and cipher/folder mutations.
public protocol VaultItemServicing: Sendable {
    func vaultOverview(accountID: String) async throws -> VaultOverview
    func querySummaries(accountID: String, request: SummaryQueryRequest) async throws -> SummaryPageResponse
    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView
    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary
    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary
    func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary
    func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary
    func trashCipher(accountID: String, cipherID: String) async throws
    func restoreCipher(accountID: String, cipherID: String) async throws
    func archiveCipher(accountID: String, cipherID: String) async throws
    func unarchiveCipher(accountID: String, cipherID: String) async throws
    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws
    func emptyTrash(accountID: String) async throws -> Int
    func createFolder(accountID: String, name: String) async throws -> FolderSummary
    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary
    func deleteFolder(accountID: String, folderID: String) async throws
    func activeTOTPCodes(accountID: String, at: Date) async throws -> [TOTPCodeSnapshot]

    func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft
    func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String
    func totpCode(accountID: String, cipherID: String, at: Date) async throws -> TOTPCodeSnapshot
    func deletePasskey(
        accountID: String,
        cipherID: String,
        credentialID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView
    func recordUse(accountID: String, cipherID: String, context: String) async throws

    func uploadAttachment(
        accountID: String,
        cipherID: String,
        fileURL: URL,
        fileName: String?,
        repromptPassword: String?
    ) async throws -> CipherDetailView
    func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment
    func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView
}

/// Non-sensitive account-level counts of staged AutoFill inbox files awaiting host import.
/// Safe to query while an account is locked; never exposes item names, domains, or secrets.
public struct PendingAutoFillHandoffStatus: Sendable, Equatable {
    public let pendingEventCount: Int
    public let quarantinedEventCount: Int

    public var hasPendingEvents: Bool { pendingEventCount > 0 }
    public var hasQuarantinedEvents: Bool { quarantinedEventCount > 0 }
    public var hasAnyPendingWork: Bool { pendingEventCount > 0 || quarantinedEventCount > 0 }

    public init(
        pendingEventCount: Int = 0,
        quarantinedEventCount: Int = 0
    ) {
        self.pendingEventCount = max(0, pendingEventCount)
        self.quarantinedEventCount = max(0, quarantinedEventCount)
    }
}

/// Sync and AutoFill handoff draining.
public protocol VaultSyncServicing: Sendable {
    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome
    func drainPasskeyHandoffs(accountID: String) async throws -> Int
    func pendingAutoFillHandoffStatus(accountID: String) async throws -> PendingAutoFillHandoffStatus
    func requiresFullRefresh(accountID: String) async throws -> Bool
}

/// Bitwarden Send operations (redacted summary/detail boundary with just-in-time secret reveal).
public protocol VaultSendServicing: Sendable {
    func listSendSummaries(accountID: String) async throws -> [SendSummary]
    func sendDetail(accountID: String, sendID: String) async throws -> SendDetailView
    func revealSendSecret(
        accountID: String,
        sendID: String,
        field: SendSecretFieldKind
    ) async throws -> String
    func sendEditDraft(accountID: String, sendID: String) async throws -> SendEditDraft
    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> SendSummary
    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> SendSummary
    func removeSendPassword(accountID: String, sendID: String) async throws -> SendSummary
    func deleteSend(accountID: String, sendID: String) async throws
}

/// Import and protected-file export operations.
public protocol VaultTransferServicing: Sendable {
    func previewImport(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportPreview
    func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary
    func exportVaultToFile(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportFile
}

/// Import/export, generator history, account security management, and AutoFill policy tools.
public protocol VaultToolsServicing: VaultTransferServicing {
    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem]
    func recordGeneratedSecret(accountID: String, value: String) async throws
    func clearGeneratorHistory(accountID: String) async throws
    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws
    func corePolicyPreferences() async throws -> CorePolicySnapshot
    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot
    func homelabNetworkConfig(accountID: String) async throws -> HomelabNetworkConfig
    func updateHomelabNetworkConfig(
        accountID: String,
        patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig
    func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus]
    func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup
    func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws
    func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws
    func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode
    func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult
    func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult
}

/// In-process OpenSSH agent control operations.
public protocol VaultSSHAgentServicing: Sendable {
    func sshAgentStatus() async -> SSHAgentStatus
    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus
}

/// Platform-local SQLCipher background suspension lifecycle (used exclusively by composition roots,
/// never exposed to UI ViewModels).
public protocol VaultBackgroundLifecycle: Sendable {
    func suspendForBackground() async throws
    func resumeFromBackground(passphrase: Data) async throws
}

/// Full-surface asynchronous vault domain service consumed by `VaultUI` view models and
/// platform composition roots on macOS, iOS, and iPadOS.
public typealias VaultCoreServicing =
    VaultSessionServicing
    & VaultItemServicing
    & VaultSyncServicing
    & VaultSendServicing
    & VaultToolsServicing
    & VaultSSHAgentServicing

extension VaultItemServicing {
    /// Convenience full-scope snapshot assembled via bounded `vaultOverview` + `querySummaries` pages.
    public func vaultSnapshot(accountID: String, scope: VaultScope = .active) async throws -> VaultSnapshot {
        let overview = try await vaultOverview(accountID: accountID)
        var allItems: [CipherSummary] = []
        var restarts = 0
        var cursor: SummaryPageCursor?
        repeat {
            let page = try await querySummaries(
                accountID: accountID,
                request: SummaryQueryRequest(
                    scope: scope,
                    sortOrder: .name,
                    cursor: cursor,
                    limit: SummaryQueryRequest.maximumPageSize
                )
            )
            if page.didRestartPagination {
                restarts += 1
                guard restarts <= 2 else { throw VaultCoreError.conflict("Vault changed during pagination.") }
                allItems.removeAll(keepingCapacity: true)
            }
            allItems.append(contentsOf: page.items)
            cursor = page.nextCursor
        } while cursor != nil

        return VaultSnapshot(
            accountID: overview.accountID,
            summaries: allItems,
            folders: overview.folders,
            organizations: overview.organizations,
            collections: overview.collections,
            archivedCount: overview.archivedCount,
            trashedCount: overview.trashedCount
        )
    }

    /// Convenience search helper backed directly by `querySummaries(accountID:request:)`.
    public func searchSummaries(
        accountID: String,
        query: String,
        scope: VaultScope = .active,
        typeFilter: CipherType? = nil,
        folderID: String? = nil
    ) async throws -> [CipherSummary] {
        let trimmed = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let page = try await querySummaries(
            accountID: accountID,
            request: SummaryQueryRequest(
                scope: scope,
                typeFilter: typeFilter,
                folderID: folderID,
                searchQuery: trimmed.isEmpty ? nil : trimmed,
                sortOrder: .name,
                limit: 200
            )
        )
        return page.items
    }

    public func cipherEditDraft(
        accountID: String,
        cipherID: String
    ) async throws -> CipherEditDraft {
        try await cipherEditDraft(accountID: accountID, cipherID: cipherID, repromptPassword: nil)
    }

    public func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind
    ) async throws -> String {
        try await revealSecret(
            accountID: accountID,
            cipherID: cipherID,
            field: field,
            repromptPassword: nil
        )
    }

    public func totpCode(accountID: String, cipherID: String) async throws -> TOTPCodeSnapshot {
        try await totpCode(accountID: accountID, cipherID: cipherID, at: Date())
    }

    public func activeTOTPCodes(accountID: String) async throws -> [TOTPCodeSnapshot] {
        try await activeTOTPCodes(accountID: accountID, at: Date())
    }
}

extension VaultSyncServicing {
    public func sync(accountID: String) async throws -> SyncOutcome {
        try await sync(accountID: accountID, forceFullSync: false)
    }

    public func pendingAutoFillHandoffStatus(
        accountID: String
    ) async throws -> PendingAutoFillHandoffStatus {
        _ = accountID
        return PendingAutoFillHandoffStatus()
    }

    public func requiresFullRefresh(accountID: String) async throws -> Bool {
        _ = accountID
        return false
    }
}
