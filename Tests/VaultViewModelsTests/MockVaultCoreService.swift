import Foundation
import VaultCoreAPI
import VaultPrimitives

/// Deterministic PRNG for repeatable `GeneratorViewModel` tests.
final class SeededRandomSource: RandomSource, @unchecked Sendable {
    private let lock = NSLock()
    private var state: UInt64

    init(seed: UInt64 = 0x1234_5678_9ABC_DEF0) {
        self.state = seed
    }

    func bytes(count: Int) throws -> Data {
        guard count >= 0 else {
            throw RandomSourceError.invalidCount(count)
        }
        lock.lock()
        defer { lock.unlock() }

        var data = Data(count: count)
        for index in 0..<count {
            // SplitMix64 step
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            z = z ^ (z >> 31)
            data[index] = UInt8(truncatingIfNeeded: z)
        }
        return data
    }
}

/// Full in-memory `VaultCoreServicing` + `ServerRelocationServicing` mock supporting multicast
/// event streaming, controllable async hooks for race/fencing tests, and call recording.
actor MockVaultCoreService: VaultCoreServicing, ServerRelocationServicing {
    // MARK: - Event Stream

    private var continuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]

    func events() async -> AsyncStream<VaultSessionEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            self.continuations[id] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeContinuation(id) }
            }
        }
    }

    private func removeContinuation(_ id: UUID) {
        continuations.removeValue(forKey: id)
    }

    func emit(_ event: VaultSessionEvent) {
        for continuation in continuations.values {
            continuation.yield(event)
        }
    }

    var activeSubscriberCount: Int {
        continuations.count
    }

    // MARK: - Stored State

    var storedAccounts: [AccountInfo] = []
    var activeAccountID: String?
    var snapshotsByScope: [VaultScope: VaultSnapshot] = [:]
    var searchResults: [CipherSummary] = []
    var ciphersByID: [String: PlaintextCipher] = [:]
    var secretsByKey: [String: String] = [:]
    var totpSnapshotsByCipherID: [String: TOTPCodeSnapshot] = [:]
    var activeTOTPs: [TOTPCodeSnapshot] = []
    var sends: [PlaintextSend] = []
    var outboxRows: [OutboxRow] = []
    var generatorHistoryItems: [GeneratorHistoryItem] = []
    var healthReportToReturn: VaultHealthReport?
    var upgradeSummaryToReturn = CipherKeyUpgradeSummary(upgradedCount: 2, skippedCount: 0, stoppedEarly: false)
    var syncOutcomeToReturn = SyncOutcome(syncedCiphers: 3, syncedFolders: 1)
    var drainedPasskeyCount = 0
    var sshStatus = SSHAgentStatus(
        isEnabled: false,
        isRunning: false,
        socketPath: "/tmp/openvault-ssh.sock",
        useBitwardenCompatPath: false,
        indexedKeyCount: 0
    )

    // MARK: - Call Recording & Hooks

    var autoFillIndependentBiometricCalls: [(enabled: Bool, accountID: String?)] = []
    var autoFillIndependentBiometricError: Error?
    var storedCorePolicy = CorePolicySnapshot()
    var websiteIconsByDomain: [String: Data] = [:]
    var websiteIconFetchCalls: [(accountID: String, domain: String)] = []
    var revealSecretDelay: Duration = .zero

    func setRevealSecretDelay(_ delay: Duration) {
        revealSecretDelay = delay
    }

    func setExpectedRepromptPassword(_ password: String?) {
        expectedRepromptPassword = password
    }

    func setWebsiteIcon(_ data: Data?, for domain: String) {
        websiteIconsByDomain[domain.lowercased()] = data
    }

    func setPendingDeviceLogin(_ pending: PendingDeviceLoginRequest?, pollOutcomes: [DeviceLoginPollOutcome]) {
        pendingDeviceLoginToReturn = pending
        deviceLoginPollOutcomes = pollOutcomes
    }

    func setPendingDeviceApprovals(_ approvals: [PendingDeviceApproval]) {
        storedPendingDeviceApprovals = approvals
    }

    var signInRequests: [LoginRequest] = []
    var deviceLoginRequestCount = 0
    var deviceLoginPollCount = 0
    var previewServerRelocationCalls: [(accountID: String, serverURL: String, identityURL: String?, apiURL: String?)] = []
    var confirmServerRelocationCalls: [(preview: ServerRelocationPreview, request: LoginRequest)] = []
    var cancelServerRelocationCalls: [ServerRelocationPreview] = []
    var previewServerRelocationHandler: (@Sendable (String, String, String?, String?) async throws -> ServerRelocationPreview)?
    var confirmServerRelocationHandler: (@Sendable (ServerRelocationPreview, LoginRequest) async throws -> LoginOutcome)?
    var cancelServerRelocationHandler: (@Sendable (ServerRelocationPreview) async -> Void)?
    var pendingDeviceLoginToReturn: PendingDeviceLoginRequest?
    var deviceLoginPollOutcomes: [DeviceLoginPollOutcome] = [.pending]
    var cancelledDeviceLoginIDs: [String] = []
    var storedPendingDeviceApprovals: [PendingDeviceApproval] = []
    var respondedDeviceApprovals: [(requestID: String, approve: Bool)] = []
    var emailCodeRequests: [(serverURL: String, identityURL: String?, apiURL: String?, email: String, password: String)] = []
    var passwordHintRequests: [(serverURL: String, identityURL: String?, apiURL: String?, email: String)] = []
    var searchCalls: [(accountID: String, query: String, scope: VaultScope, typeFilter: CipherType?, folderID: String?)] = []
    var createdCiphers: [CipherCreateInput] = []
    var patchedCiphers: [CipherPatch] = []
    var updatedCiphers: [PlaintextCipher] = []
    var trashedCipherIDs: [String] = []
    var restoredCipherIDs: [String] = []
    var archivedCipherIDs: [String] = []
    var unarchivedCipherIDs: [String] = []
    var deletedCipherIDs: [String] = []
    var recordedUseCalls: [(cipherID: String, context: String)] = []
    var expectedRepromptPassword: String?
    var attachmentPayloadsByID: [String: Data] = [:]
    var attachmentUploadCalls: [(cipherID: String, fileName: String?, repromptPassword: String?)] = []
    var attachmentDownloadCalls: [(cipherID: String, attachmentID: String, repromptPassword: String?)] = []
    var attachmentDeleteCalls: [(cipherID: String, attachmentID: String, repromptPassword: String?)] = []
    var resolvedOutboxCalls: [(outboxID: Int64, action: OutboxResolutionAction)] = []
    var biometricUnlockCallCount = 0
    var syncCalls: [(accountID: String, forceFullSync: Bool)] = []
    var exportCalls: [(masterPassword: String, format: TransferExportFormat, exportPassword: String?)] = []
    var importCalls: [(format: TransferImportFormat, password: String?, destinationFolderID: String?)] = []

    var signInHandler: (@Sendable (LoginRequest) async throws -> LoginOutcome)?
    var unlockPasswordHandler: (@Sendable (String, String) async throws -> AccountInfo)?
    var unlockBiometricsHandler: (@Sendable (String, String) async throws -> AccountInfo)?
    var searchHandler: (@Sendable (String, String, VaultScope, CipherType?, String?) async throws -> [CipherSummary])?
    var snapshotHandler: (@Sendable (String, VaultScope) async throws -> VaultSnapshot)?
    var detailHandler: (@Sendable (String, String) async throws -> CipherDetailView)?
    var activeTOTPHandler: (@Sendable (String, Date) async throws -> [TOTPCodeSnapshot])?
    var totpCodeHandler: (@Sendable (String, String, Date) async throws -> TOTPCodeSnapshot)?
    var importHandler: (@Sendable (Data, TransferImportFormat, String?, String?) async throws -> TransferImportSummary)?
    var exportHandler: (@Sendable (String, TransferExportFormat, String?) async throws -> TransferExportPayload)?
    var generatorHistoryHandler: (@Sendable (String) async throws -> [GeneratorHistoryItem])?
    var recordGeneratedSecretHandler: (@Sendable (String, String) async throws -> Void)?
    var createSendHandler: (@Sendable (String, SendDraftInput, URL?) async throws -> PlaintextSend)?
    var updateSendHandler: (@Sendable (String, String, SendDraftInput) async throws -> PlaintextSend)?
    var removeSendPasswordHandler: (@Sendable (String, String) async throws -> PlaintextSend)?
    var deleteSendHandler: (@Sendable (String, String) async throws -> Void)?
    var emailCodeError: (any Error)?
    var passwordHintError: (any Error)?
    var biometricToggleError: (any Error)?
    var sshToggleError: (any Error)?

    // MARK: - Mutators for Tests

    func setAccounts(_ accounts: [AccountInfo], activeID: String?) {
        self.storedAccounts = accounts
        self.activeAccountID = activeID
    }

    func setAccountUnlocked(_ accountID: String, isUnlocked: Bool) {
        storedAccounts = storedAccounts.map { account in
            guard account.id == accountID else { return account }
            return AccountInfo(
                id: account.id,
                email: account.email,
                serverURL: account.serverURL,
                kdfType: account.kdfType,
                kdfIterations: account.kdfIterations,
                kdfMemory: account.kdfMemory,
                kdfParallelism: account.kdfParallelism,
                isActive: account.id == activeAccountID,
                isUnlocked: isUnlocked,
                biometricEnabled: account.biometricEnabled,
                isKdfBelowRecommendation: account.isKdfBelowRecommendation,
                lastSyncedAt: account.lastSyncedAt
            )
        }
    }

    func setSnapshot(_ snapshot: VaultSnapshot, for scope: VaultScope = .active) {
        snapshotsByScope[scope] = snapshot
    }

    func setSearchResults(_ summaries: [CipherSummary]) {
        searchResults = summaries
    }

    func setCipherDetail(_ cipher: PlaintextCipher, id: String) {
        ciphersByID[id] = cipher
    }

    func setSecret(_ value: String, cipherID: String, field: SecretFieldKind) {
        secretsByKey["\(cipherID)|\(field)"] = value
    }

    func setTOTP(_ snapshot: TOTPCodeSnapshot) {
        totpSnapshotsByCipherID[snapshot.cipherID] = snapshot
    }

    func setActiveTOTPs(_ snapshots: [TOTPCodeSnapshot]) {
        activeTOTPs = snapshots
    }

    func setSends(_ sends: [PlaintextSend]) {
        self.sends = sends
    }

    func setOutbox(_ rows: [OutboxRow]) {
        self.outboxRows = rows
    }

    func setHealthReport(_ report: VaultHealthReport) {
        self.healthReportToReturn = report
    }

    func setDrainedPasskeyCount(_ count: Int) {
        self.drainedPasskeyCount = count
    }

    func setSignInHandler(_ handler: (@Sendable (LoginRequest) async throws -> LoginOutcome)?) {
        signInHandler = handler
    }

    func setUnlockPasswordHandler(_ handler: (@Sendable (String, String) async throws -> AccountInfo)?) {
        unlockPasswordHandler = handler
    }

    func setUnlockBiometricsHandler(_ handler: (@Sendable (String, String) async throws -> AccountInfo)?) {
        unlockBiometricsHandler = handler
    }

    func setSearchHandler(_ handler: (@Sendable (String, String, VaultScope, CipherType?, String?) async throws -> [CipherSummary])?) {
        searchHandler = handler
    }

    func setSnapshotHandler(_ handler: (@Sendable (String, VaultScope) async throws -> VaultSnapshot)?) {
        snapshotHandler = handler
    }

    func setDetailHandler(_ handler: (@Sendable (String, String) async throws -> CipherDetailView)?) {
        detailHandler = handler
    }

    func setActiveTOTPHandler(_ handler: (@Sendable (String, Date) async throws -> [TOTPCodeSnapshot])?) {
        activeTOTPHandler = handler
    }

    func setTOTPCodeHandler(_ handler: (@Sendable (String, String, Date) async throws -> TOTPCodeSnapshot)?) {
        totpCodeHandler = handler
    }

    func setImportHandler(_ handler: (@Sendable (Data, TransferImportFormat, String?, String?) async throws -> TransferImportSummary)?) {
        importHandler = handler
    }

    func setExportHandler(_ handler: (@Sendable (String, TransferExportFormat, String?) async throws -> TransferExportPayload)?) {
        exportHandler = handler
    }

    func setGeneratorHistoryHandler(_ handler: (@Sendable (String) async throws -> [GeneratorHistoryItem])?) {
        generatorHistoryHandler = handler
    }

    func setRecordGeneratedSecretHandler(_ handler: (@Sendable (String, String) async throws -> Void)?) {
        recordGeneratedSecretHandler = handler
    }

    func setCreateSendHandler(_ handler: (@Sendable (String, SendDraftInput, URL?) async throws -> PlaintextSend)?) {
        createSendHandler = handler
    }

    func setUpdateSendHandler(_ handler: (@Sendable (String, String, SendDraftInput) async throws -> PlaintextSend)?) {
        updateSendHandler = handler
    }

    func setRemoveSendPasswordHandler(_ handler: (@Sendable (String, String) async throws -> PlaintextSend)?) {
        removeSendPasswordHandler = handler
    }

    func setDeleteSendHandler(_ handler: (@Sendable (String, String) async throws -> Void)?) {
        deleteSendHandler = handler
    }

    func setPreviewServerRelocationHandler(
        _ handler: (@Sendable (String, String, String?, String?) async throws -> ServerRelocationPreview)?
    ) {
        previewServerRelocationHandler = handler
    }

    func setConfirmServerRelocationHandler(
        _ handler: (@Sendable (ServerRelocationPreview, LoginRequest) async throws -> LoginOutcome)?
    ) {
        confirmServerRelocationHandler = handler
    }

    func setCancelServerRelocationHandler(
        _ handler: (@Sendable (ServerRelocationPreview) async -> Void)?
    ) {
        cancelServerRelocationHandler = handler
    }

    // MARK: - ServerRelocationServicing

    func previewServerRelocation(
        accountID: String,
        serverURL: String,
        identityURL: String?,
        apiURL: String?
    ) async throws -> ServerRelocationPreview {
        previewServerRelocationCalls.append(
            (accountID: accountID, serverURL: serverURL, identityURL: identityURL, apiURL: apiURL)
        )
        if let previewServerRelocationHandler {
            return try await previewServerRelocationHandler(accountID, serverURL, identityURL, apiURL)
        }
        let trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw VaultCoreError.invalidInput("Destination server URL is required.")
        }
        let base = trimmed.hasSuffix("/") ? String(trimmed.dropLast()) : trimmed
        let sourceURL = storedAccounts.first(where: { $0.id == accountID })?.serverURL ?? "https://old.example.com"
        return ServerRelocationPreview(
            accountID: accountID,
            sourceURL: sourceURL,
            destinationURL: base,
            identityURL: identityURL ?? "\(base)/identity",
            apiURL: apiURL ?? "\(base)/api",
            otherAccountsOnSource: max(0, storedAccounts.filter { $0.serverURL == sourceURL && $0.id != accountID }.count),
            queuedChanges: 0,
            blockedChanges: 0,
            stagedEvents: 0,
            unfinishedImports: 0,
            pendingUploads: 0
        )
    }

    func confirmServerRelocation(
        _ preview: ServerRelocationPreview,
        request: LoginRequest
    ) async throws -> LoginOutcome {
        confirmServerRelocationCalls.append((preview: preview, request: request))
        if let confirmServerRelocationHandler {
            return try await confirmServerRelocationHandler(preview, request)
        }
        let updated = AccountInfo(
            id: preview.accountID,
            email: request.email,
            serverURL: preview.destinationURL,
            kdfType: .argon2id,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4,
            isActive: true,
            isUnlocked: true,
            biometricEnabled: false,
            isKdfBelowRecommendation: false
        )
        if let idx = storedAccounts.firstIndex(where: { $0.id == preview.accountID }) {
            storedAccounts[idx] = updated
        } else {
            storedAccounts.append(updated)
        }
        activeAccountID = updated.id
        return .authenticated(updated)
    }

    func cancelServerRelocation(_ preview: ServerRelocationPreview) async {
        cancelServerRelocationCalls.append(preview)
        if let cancelServerRelocationHandler {
            await cancelServerRelocationHandler(preview)
        }
    }

    // MARK: - VaultCoreServicing: Events & Accounts

    var accountsCallCount = 0

    func accounts() async throws -> [AccountInfo] {
        accountsCallCount += 1
        return storedAccounts
    }

    func activeAccount() async throws -> AccountInfo? {
        guard let activeAccountID else { return nil }
        return storedAccounts.first { $0.id == activeAccountID }
    }

    func switchActiveAccount(accountID: String) async throws -> AccountInfo {
        guard storedAccounts.contains(where: { $0.id == accountID }) else {
            throw VaultCoreError.accountNotFound
        }
        activeAccountID = accountID
        storedAccounts = storedAccounts.map { account in
            AccountInfo(
                id: account.id,
                email: account.email,
                serverURL: account.serverURL,
                kdfType: account.kdfType,
                kdfIterations: account.kdfIterations,
                kdfMemory: account.kdfMemory,
                kdfParallelism: account.kdfParallelism,
                isActive: account.id == accountID,
                isUnlocked: account.isUnlocked,
                biometricEnabled: account.biometricEnabled,
                isKdfBelowRecommendation: account.isKdfBelowRecommendation,
                lastSyncedAt: account.lastSyncedAt
            )
        }
        emit(.activeAccountChanged(accountID: accountID))
        return storedAccounts.first { $0.id == accountID }!
    }

    // MARK: - VaultCoreServicing: Auth & Unlock

    func signIn(_ request: LoginRequest) async throws -> LoginOutcome {
        signInRequests.append(request)
        if let signInHandler {
            return try await signInHandler(request)
        }
        let account = MockFixtures.account(id: "acct-1", email: request.email, serverURL: request.serverURL, isUnlocked: true)
        storedAccounts = [account]
        activeAccountID = account.id
        emit(.signedIn(account))
        return .authenticated(account)
    }

    func requestDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws -> PendingDeviceLoginRequest {
        deviceLoginRequestCount += 1
        if let configured = pendingDeviceLoginToReturn {
            return configured
        }
        return PendingDeviceLoginRequest(
            requestID: "req-\(UUID().uuidString.prefix(8))",
            email: email,
            fingerprintPhrase: "apple-banana-cedar-delta-eagle"
        )
    }

    func pollDeviceLogin(
        requestID: String,
        twoFactorProvider: TwoFactorProvider?,
        twoFactorToken: String?,
        rememberTwoFactor: Bool
    ) async throws -> DeviceLoginPollOutcome {
        deviceLoginPollCount += 1
        _ = (requestID, twoFactorProvider, twoFactorToken, rememberTwoFactor)
        guard !deviceLoginPollOutcomes.isEmpty else {
            return .pending
        }
        if deviceLoginPollOutcomes.count == 1 {
            return deviceLoginPollOutcomes[0]
        }
        return deviceLoginPollOutcomes.removeFirst()
    }

    func cancelDeviceLogin(requestID: String) async {
        cancelledDeviceLoginIDs.append(requestID)
    }

    func pendingDeviceApprovals(accountID: String) async throws -> [PendingDeviceApproval] {
        _ = accountID
        return storedPendingDeviceApprovals
    }

    func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String?
    ) async throws {
        _ = accountID
        _ = expectedFingerprintPhrase
        respondedDeviceApprovals.append((requestID: requestID, approve: approve))
        storedPendingDeviceApprovals.removeAll { $0.id == requestID }
    }

    var storedTwoFactorStatuses: [TwoFactorProviderStatus] = [
        TwoFactorProviderStatus(provider: .authenticator, enabled: false),
        TwoFactorProviderStatus(provider: .webAuthn, enabled: false),
    ]
    var storedAuthenticatorSetup = AuthenticatorTwoFactorSetup(
        enabled: false,
        secretKey: "JBSWY3DPEHPK3PXP",
        otpauthURI: "otpauth://totp/vault.example.com:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=vault.example.com"
    )
    var storedRecoveryCode: String = "MOCK-RECOVER-1234"

    func twoFactorProviderStatuses(accountID: String) async throws -> [TwoFactorProviderStatus] {
        _ = accountID
        return storedTwoFactorStatuses
    }

    func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        _ = (accountID, masterPassword)
        return storedAuthenticatorSetup
    }

    func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        secretKey: String,
        verificationCode: String
    ) async throws {
        _ = (accountID, masterPassword, secretKey, verificationCode)
        storedTwoFactorStatuses = storedTwoFactorStatuses.map {
            $0.provider == .authenticator ? TwoFactorProviderStatus(provider: .authenticator, enabled: true) : $0
        }
    }

    func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {
        _ = (accountID, masterPassword)
        storedTwoFactorStatuses = storedTwoFactorStatuses.map {
            $0.provider == provider ? TwoFactorProviderStatus(provider: provider, enabled: false) : $0
        }
    }

    var storedVaultBreachReport = VaultBreachReport(
        scannedLoginCount: 2,
        checkedUniquePasswords: 2,
        findings: [
            BreachFinding(cipherID: "c1", cipherName: "GitHub", username: "alice", exposureCount: 512),
        ],
        skippedCount: 0,
        generatedAt: Date()
    )
    var storedSingleBreachResult = PasswordBreachCheckResult(
        isBreached: true,
        exposureCount: 512,
        checkedAt: Date()
    )
    var clonedCipherIDs: [String] = []
    var deletedPasskeys: [(cipherID: String, credentialID: String)] = []
    var changedMasterPasswords: [(accountID: String, hint: String?)] = []
    var changedKDFs: [(accountID: String, parameters: KdfParameters)] = []

    func setCipher(_ cipher: PlaintextCipher) {
        if let id = cipher.id {
            ciphersByID[id] = cipher
        }
    }

    func checkVaultBreaches(accountID: String) async throws -> VaultBreachReport {
        _ = accountID
        return storedVaultBreachReport
    }

    func checkCipherPasswordBreach(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> PasswordBreachCheckResult {
        _ = (accountID, cipherID, repromptPassword)
        return storedSingleBreachResult
    }

    func cloneCipher(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherSummary {
        _ = repromptPassword
        clonedCipherIDs.append(cipherID)
        let base = ciphersByID[cipherID] ?? PlaintextCipher(id: cipherID, name: "Item")
        let cloneID = "\(cipherID)-clone"
        var cloned = base
        cloned.id = cloneID
        cloned.name = "\(base.name) - Clone"
        ciphersByID[cloneID] = cloned
        return MockFixtures.summary(
            id: cloneID,
            accountID: accountID,
            type: cloned.type,
            name: cloned.name,
            folderID: cloned.folderID,
            favorite: false,
            hasTOTP: cloned.login?.totp != nil
        )
    }

    func deletePasskey(
        accountID: String,
        cipherID: String,
        credentialID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        _ = repromptPassword
        deletedPasskeys.append((cipherID: cipherID, credentialID: credentialID))
        var existing = ciphersByID[cipherID] ?? PlaintextCipher(id: cipherID, name: "Item")
        if var login = existing.login {
            login.passkeys.removeAll { $0.credentialID == credentialID }
            existing.login = login
        }
        ciphersByID[cipherID] = existing
        return try await cipherDetail(accountID: accountID, cipherID: cipherID)
    }

    func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult {
        _ = (currentPassword, newPassword)
        changedMasterPasswords.append((accountID: accountID, hint: hint))
        let acct = storedAccounts.first(where: { $0.id == accountID }) ?? MockFixtures.account(id: accountID)
        return AccountCredentialChangeResult(account: acct, sessionRequiresReauth: false)
    }

    func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        _ = masterPassword
        changedKDFs.append((accountID: accountID, parameters: newParameters))
        let acct = storedAccounts.first(where: { $0.id == accountID }) ?? MockFixtures.account(id: accountID)
        return AccountCredentialChangeResult(account: acct, sessionRequiresReauth: false)
    }

    func twoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> TwoFactorRecoveryCode {
        _ = (accountID, masterPassword)
        return TwoFactorRecoveryCode(code: storedRecoveryCode)
    }

    func sendTwoFactorEmailCode(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        password: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {
        emailCodeRequests.append((serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, email: email, password: password))
        if let emailCodeError {
            throw emailCodeError
        }
    }

    func requestPasswordHint(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch? = nil
    ) async throws {
        passwordHintRequests.append((serverURL: serverURL, identityURL: identityURL, apiURL: apiURL, email: email))
        if let passwordHintError {
            throw passwordHintError
        }
    }

    func unlockWithMasterPassword(accountID: String, password: String) async throws -> AccountInfo {
        if let unlockPasswordHandler {
            return try await unlockPasswordHandler(accountID, password)
        }
        setAccountUnlocked(accountID, isUnlocked: true)
        guard let account = storedAccounts.first(where: { $0.id == accountID }) else {
            throw VaultCoreError.accountNotFound
        }
        emit(.unlocked(accountID: accountID))
        return account
    }

    func unlockWithBiometrics(accountID: String, reason: String) async throws -> AccountInfo {
        biometricUnlockCallCount += 1
        if let unlockBiometricsHandler {
            return try await unlockBiometricsHandler(accountID, reason)
        }
        setAccountUnlocked(accountID, isUnlocked: true)
        guard let account = storedAccounts.first(where: { $0.id == accountID }) else {
            throw VaultCoreError.accountNotFound
        }
        emit(.unlocked(accountID: accountID))
        return account
    }

    func enableBiometricUnlock(accountID: String) async throws {
        if let biometricToggleError { throw biometricToggleError }
        storedAccounts = storedAccounts.map { account in
            guard account.id == accountID else { return account }
            return AccountInfo(
                id: account.id,
                email: account.email,
                serverURL: account.serverURL,
                kdfType: account.kdfType,
                kdfIterations: account.kdfIterations,
                kdfMemory: account.kdfMemory,
                kdfParallelism: account.kdfParallelism,
                isActive: account.isActive,
                isUnlocked: account.isUnlocked,
                biometricEnabled: true,
                isKdfBelowRecommendation: account.isKdfBelowRecommendation,
                lastSyncedAt: account.lastSyncedAt
            )
        }
    }

    func disableBiometricUnlock(accountID: String) async throws {
        if let biometricToggleError { throw biometricToggleError }
        storedAccounts = storedAccounts.map { account in
            guard account.id == accountID else { return account }
            return AccountInfo(
                id: account.id,
                email: account.email,
                serverURL: account.serverURL,
                kdfType: account.kdfType,
                kdfIterations: account.kdfIterations,
                kdfMemory: account.kdfMemory,
                kdfParallelism: account.kdfParallelism,
                isActive: account.isActive,
                isUnlocked: account.isUnlocked,
                biometricEnabled: false,
                isKdfBelowRecommendation: account.isKdfBelowRecommendation,
                lastSyncedAt: account.lastSyncedAt
            )
        }
    }

    @discardableResult
    func lock(accountID: String) async -> LockResult {
        setAccountUnlocked(accountID, isUnlocked: false)
        emit(.locked(accountID: accountID))
        return LockResult(
            accounts: storedAccounts,
            activeAccountID: activeAccountID,
            anyAccountRemainsUnlocked: storedAccounts.contains(where: \.isUnlocked),
            sshAgentShouldStayListening: storedCorePolicy.sshAgentEnabled
        )
    }

    @discardableResult
    func lockAll() async -> LockResult {
        for account in storedAccounts {
            setAccountUnlocked(account.id, isUnlocked: false)
            emit(.locked(accountID: account.id))
        }
        return LockResult(
            accounts: storedAccounts,
            activeAccountID: activeAccountID,
            anyAccountRemainsUnlocked: false,
            sshAgentShouldStayListening: storedCorePolicy.sshAgentEnabled
        )
    }

    func signOut(accountID: String) async throws {
        storedAccounts.removeAll { $0.id == accountID }
        if activeAccountID == accountID {
            activeAccountID = storedAccounts.first?.id
        }
        emit(.signedOut(accountID: accountID))
    }

    // MARK: - VaultCoreServicing: SQL Overview & Paginated Summary Queries

    func vaultOverview(accountID: String) async throws -> VaultOverview {
        let activeSnap: VaultSnapshot
        if let snapshotHandler {
            let fetched = try await snapshotHandler(accountID, .active)
            snapshotsByScope[.active] = fetched
            activeSnap = fetched
        } else {
            activeSnap = snapshotsByScope[.active] ?? VaultSnapshot(
                accountID: accountID,
                summaries: [],
                folders: [],
                organizations: [],
                collections: [],
                pendingOutboxCount: 0,
                outboxIssuesCount: 0
            )
        }
        let archivedSnap = snapshotsByScope[.archived]
        let trashedSnap = snapshotsByScope[.trashed]

        var typeCounts: [CipherType: Int] = [:]
        var pinned: [CipherSummary] = []
        var codesCount = 0
        var unfiledCount = 0
        for item in activeSnap.summaries {
            typeCounts[item.type, default: 0] += 1
            if item.favorite { pinned.append(item) }
            if item.hasTOTP { codesCount += 1 }
            if item.folderID == nil || item.folderID?.isEmpty == true { unfiledCount += 1 }
        }
        pinned.sort { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
        let recent = activeSnap.summaries.sorted {
            if $0.revisionDate != $1.revisionDate { return $0.revisionDate > $1.revisionDate }
            return $0.name.localizedStandardCompare($1.name) == .orderedAscending
        }

        return VaultOverview(
            accountID: accountID,
            totalActiveCount: activeSnap.summaries.count,
            pinnedCount: pinned.count,
            codesCount: codesCount,
            unfiledCount: unfiledCount,
            archivedCount: max(activeSnap.archivedCount, archivedSnap?.summaries.count ?? 0),
            trashedCount: max(activeSnap.trashedCount, trashedSnap?.summaries.count ?? 0),
            typeCounts: typeCounts,
            folders: activeSnap.folders,
            organizations: activeSnap.organizations,
            collections: activeSnap.collections,
            pendingOutboxCount: activeSnap.pendingOutboxCount,
            outboxIssuesCount: activeSnap.outboxIssuesCount,
            pinnedSummaries: Array(pinned.prefix(20)),
            recentActiveSummaries: Array(recent.prefix(20))
        )
    }

    func querySummaries(
        accountID: String,
        request: SummaryQueryRequest
    ) async throws -> SummaryPageResponse {
        let trimmed = request.searchQuery?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmed.isEmpty {
            searchCalls.append((accountID, trimmed, request.scope, request.typeFilter, request.folderID))
            let results: [CipherSummary]
            if let searchHandler {
                results = try await searchHandler(accountID, trimmed, request.scope, request.typeFilter, request.folderID)
            } else {
                results = searchResults
            }
            let offset: Int
            if case .searchOffset(let rawOffset) = request.cursor {
                offset = max(0, rawOffset)
            } else {
                offset = 0
            }
            let total = results.count
            guard offset < total else {
                return SummaryPageResponse(items: [], nextCursor: nil, totalMatchedCount: total, isSearchResult: true)
            }
            let end = min(offset + request.limit, total)
            let pageItems = Array(results[offset..<end])
            let next: SummaryPageCursor? = end < total ? .searchOffset(end) : nil
            return SummaryPageResponse(items: pageItems, nextCursor: next, totalMatchedCount: total, isSearchResult: true)
        }

        let snap: VaultSnapshot
        if let cached = snapshotsByScope[request.scope] {
            snap = cached
        } else if let snapshotHandler {
            let fetched = try await snapshotHandler(accountID, request.scope)
            snapshotsByScope[request.scope] = fetched
            snap = fetched
        } else {
            snap = VaultSnapshot(
                accountID: accountID,
                summaries: [],
                folders: [],
                organizations: [],
                collections: [],
                pendingOutboxCount: 0,
                outboxIssuesCount: 0
            )
        }

        var filtered = snap.summaries.filter { item in
            if let typeFilter = request.typeFilter, item.type != typeFilter { return false }
            if let folderID = request.folderID {
                if item.folderID != folderID { return false }
            } else if request.unfiledOnly {
                if let fid = item.folderID, !fid.isEmpty { return false }
            }
            if request.favoritesOnly && !item.favorite { return false }
            if request.codesOnly && !item.hasTOTP { return false }
            if let orgID = request.organizationID, item.organizationID != orgID { return false }
            if let colID = request.collectionID, !item.collectionIDs.contains(colID) { return false }
            return true
        }

        filtered.sort { lhs, rhs in
            if request.sortPinnedFirst && lhs.favorite != rhs.favorite {
                return lhs.favorite && !rhs.favorite
            }
            switch request.sortOrder {
            case .name:
                let cmp = lhs.name.localizedStandardCompare(rhs.name)
                return cmp != .orderedSame ? (cmp == .orderedAscending) : (lhs.id < rhs.id)
            case .modifiedDate:
                if lhs.revisionDate != rhs.revisionDate { return lhs.revisionDate > rhs.revisionDate }
                let cmp = lhs.name.localizedStandardCompare(rhs.name)
                return cmp != .orderedSame ? (cmp == .orderedAscending) : (lhs.id < rhs.id)
            case .type:
                if lhs.type.rawValue != rhs.type.rawValue { return lhs.type.rawValue < rhs.type.rawValue }
                let cmp = lhs.name.localizedStandardCompare(rhs.name)
                return cmp != .orderedSame ? (cmp == .orderedAscending) : (lhs.id < rhs.id)
            }
        }

        let total = filtered.count
        var startIndex = 0
        if case .keyset(_, _, _, _, let afterID) = request.cursor,
           let idx = filtered.firstIndex(where: { $0.id == afterID }) {
            startIndex = idx + 1
        }
        guard startIndex < total else {
            return SummaryPageResponse(items: [], nextCursor: nil, totalMatchedCount: total, isSearchResult: false)
        }
        let end = min(startIndex + request.limit, total)
        let pageItems = Array(filtered[startIndex..<end])
        let nextCursor: SummaryPageCursor?
        if end < total, let last = pageItems.last {
            nextCursor = .keyset(
                favorite: last.favorite,
                nameFolded: last.name.lowercased(),
                revisionEpoch: last.revisionDate.timeIntervalSince1970,
                cipherTypeRaw: last.type.rawValue,
                cipherID: last.id
            )
        } else {
            nextCursor = nil
        }
        return SummaryPageResponse(
            items: pageItems,
            nextCursor: nextCursor,
            totalMatchedCount: total,
            isSearchResult: false
        )
    }

    // MARK: - VaultCoreServicing: Redacted JIT Detail & Mutations

    func cipherDetail(accountID: String, cipherID: String) async throws -> CipherDetailView {
        if let detailHandler {
            return try await detailHandler(accountID, cipherID)
        }
        guard let cipher = ciphersByID[cipherID] else {
            throw VaultCoreError.storage("Cipher not found")
        }
        return CipherDetailView(redacting: cipher, id: cipherID)
    }

    func cipherEditDraft(
        accountID: String,
        cipherID: String,
        repromptPassword: String?
    ) async throws -> CipherEditDraft {
        _ = repromptPassword
        guard let cipher = ciphersByID[cipherID] else {
            throw VaultCoreError.storage("Cipher not found")
        }
        return CipherEditDraft(redacting: cipher, id: cipherID)
    }

    func revealSecret(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        repromptPassword: String?
    ) async throws -> String {
        _ = repromptPassword
        if revealSecretDelay > .zero {
            try await Task.sleep(for: revealSecretDelay)
        }
        if let value = secretsByKey["\(cipherID)|\(field)"] {
            return value
        }
        throw VaultCoreError.storage("Secret unavailable")
    }

    func totpCode(accountID: String, cipherID: String, at date: Date) async throws -> TOTPCodeSnapshot {
        if let totpCodeHandler {
            return try await totpCodeHandler(accountID, cipherID, date)
        }
        guard let snapshot = totpSnapshotsByCipherID[cipherID] else {
            throw VaultCoreError.invalidInput("No TOTP configured")
        }
        return snapshot
    }

    func activeTOTPCodes(accountID: String, at date: Date) async throws -> [TOTPCodeSnapshot] {
        if let activeTOTPHandler {
            return try await activeTOTPHandler(accountID, date)
        }
        return activeTOTPs
    }

    func createCipher(accountID: String, draft: CipherCreateInput) async throws -> CipherSummary {
        createdCiphers.append(draft)
        let id = "created-\(createdCiphers.count)"
        var stored = draft.toPlaintextCipher()
        stored.id = id
        ciphersByID[id] = stored
        return MockFixtures.summary(
            id: id,
            accountID: accountID,
            type: draft.type,
            name: draft.name,
            folderID: draft.folderID,
            favorite: draft.favorite,
            hasTOTP: draft.login?.totp != nil
        )
    }

    var updatedCipherCollections: [(cipherID: String, collectionIDs: [String], repromptPassword: String?)] = []

    func updateCipherCollections(
        accountID: String,
        cipherID: String,
        collectionIDs: [String],
        repromptPassword: String?
    ) async throws -> CipherSummary {
        updatedCipherCollections.append((cipherID: cipherID, collectionIDs: collectionIDs, repromptPassword: repromptPassword))
        var existing = ciphersByID[cipherID] ?? PlaintextCipher(id: cipherID, name: "Item")
        existing.collectionIDs = collectionIDs
        ciphersByID[cipherID] = existing
        return MockFixtures.summary(
            id: cipherID,
            accountID: accountID,
            type: existing.type,
            name: existing.name,
            folderID: existing.folderID,
            favorite: existing.favorite,
            hasTOTP: existing.login?.totp != nil
        )
    }

    func patchCipher(accountID: String, patch: CipherPatch) async throws -> CipherSummary {
        patchedCiphers.append(patch)
        let base = ciphersByID[patch.cipherID] ?? PlaintextCipher(id: patch.cipherID, name: patch.name ?? "Item")
        let updated = try base.applying(patch)
        ciphersByID[patch.cipherID] = updated
        updatedCiphers.append(updated)
        return MockFixtures.summary(
            id: patch.cipherID,
            accountID: accountID,
            type: updated.type,
            name: updated.name,
            folderID: updated.folderID,
            favorite: updated.favorite,
            hasTOTP: updated.login?.totp != nil
        )
    }

    func trashCipher(accountID: String, cipherID: String) async throws {
        trashedCipherIDs.append(cipherID)
    }

    func restoreCipher(accountID: String, cipherID: String) async throws {
        restoredCipherIDs.append(cipherID)
    }

    func archiveCipher(accountID: String, cipherID: String) async throws {
        archivedCipherIDs.append(cipherID)
    }

    func unarchiveCipher(accountID: String, cipherID: String) async throws {
        unarchivedCipherIDs.append(cipherID)
    }

    func permanentlyDeleteCipher(accountID: String, cipherID: String) async throws {
        deletedCipherIDs.append(cipherID)
    }

    func emptyTrash(accountID: String) async throws -> Int {
        let count = snapshotsByScope[.trashed]?.summaries.count ?? 0
        snapshotsByScope[.trashed] = VaultSnapshot(
            accountID: accountID,
            summaries: [],
            folders: snapshotsByScope[.active]?.folders ?? [],
            organizations: [],
            collections: [],
            pendingOutboxCount: 0,
            outboxIssuesCount: 0
        )
        return count
    }

    func recordUse(accountID: String, cipherID: String, context: String) async throws {
        recordedUseCalls.append((cipherID: cipherID, context: context))
    }

    func uploadAttachment(
        accountID: String,
        cipherID: String,
        fileURL: URL,
        fileName: String?,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        attachmentUploadCalls.append((cipherID: cipherID, fileName: fileName, repromptPassword: repromptPassword))
        guard var cipher = ciphersByID[cipherID] else {
            throw VaultCoreError.invalidInput("Cipher \(cipherID) not found")
        }
        if cipher.reprompt != 0,
           let expected = expectedRepromptPassword,
           repromptPassword != expected {
            throw VaultCoreError.invalidCredentials
        }
        let data = try Data(contentsOf: fileURL)
        let resolvedName = (fileName?.isEmpty == false) ? fileName! : fileURL.lastPathComponent
        let newID = "att-\(attachmentPayloadsByID.count + 1)"
        attachmentPayloadsByID[newID] = data
        cipher.attachments.append(
            PlaintextAttachment(
                id: newID,
                fileName: resolvedName,
                size: String(data.count),
                sizeName: ByteCountFormatter.string(fromByteCount: Int64(data.count), countStyle: .file),
                url: nil,
                hasEncryptionKey: true
            )
        )
        ciphersByID[cipherID] = cipher
        return CipherDetailView(redacting: cipher, id: cipherID)
    }

    func downloadAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> DownloadedAttachment {
        attachmentDownloadCalls.append((
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword
        ))
        guard let cipher = ciphersByID[cipherID] else {
            throw VaultCoreError.invalidInput("Cipher \(cipherID) not found")
        }
        if cipher.reprompt != 0,
           let expected = expectedRepromptPassword,
           repromptPassword != expected {
            throw VaultCoreError.invalidCredentials
        }
        guard let att = cipher.attachments.first(where: { $0.id == attachmentID }) else {
            throw VaultCoreError.invalidInput("Attachment \(attachmentID) not found")
        }
        let data = attachmentPayloadsByID[attachmentID] ?? Data()
        return DownloadedAttachment(id: att.id, fileName: att.fileName, data: data)
    }

    func deleteAttachment(
        accountID: String,
        cipherID: String,
        attachmentID: String,
        repromptPassword: String?
    ) async throws -> CipherDetailView {
        attachmentDeleteCalls.append((
            cipherID: cipherID,
            attachmentID: attachmentID,
            repromptPassword: repromptPassword
        ))
        guard var cipher = ciphersByID[cipherID] else {
            throw VaultCoreError.invalidInput("Cipher \(cipherID) not found")
        }
        if cipher.reprompt != 0,
           let expected = expectedRepromptPassword,
           repromptPassword != expected {
            throw VaultCoreError.invalidCredentials
        }
        cipher.attachments.removeAll { $0.id == attachmentID }
        attachmentPayloadsByID.removeValue(forKey: attachmentID)
        ciphersByID[cipherID] = cipher
        return CipherDetailView(redacting: cipher, id: cipherID)
    }

    // MARK: - VaultCoreServicing: Folders

    func createFolder(accountID: String, name: String) async throws -> FolderSummary {
        let created = FolderSummary(id: "folder-\(UUID().uuidString)", accountID: accountID, name: name)
        var snapshot = snapshotsByScope[.active] ?? VaultSnapshot(
            accountID: accountID,
            summaries: [],
            folders: [],
            organizations: [],
            collections: [],
            pendingOutboxCount: 0,
            outboxIssuesCount: 0
        )
        var folders = snapshot.folders
        folders.append(created)
        snapshot = VaultSnapshot(
            accountID: snapshot.accountID,
            summaries: snapshot.summaries,
            folders: folders,
            organizations: snapshot.organizations,
            collections: snapshot.collections,
            pendingOutboxCount: snapshot.pendingOutboxCount,
            outboxIssuesCount: snapshot.outboxIssuesCount
        )
        snapshotsByScope[.active] = snapshot
        return created
    }

    func renameFolder(accountID: String, folderID: String, name: String) async throws -> FolderSummary {
        let renamed = FolderSummary(id: folderID, accountID: accountID, name: name)
        if let snapshot = snapshotsByScope[.active] {
            let folders = snapshot.folders.map { $0.id == folderID ? renamed : $0 }
            snapshotsByScope[.active] = VaultSnapshot(
                accountID: snapshot.accountID,
                summaries: snapshot.summaries,
                folders: folders,
                organizations: snapshot.organizations,
                collections: snapshot.collections,
                pendingOutboxCount: snapshot.pendingOutboxCount,
                outboxIssuesCount: snapshot.outboxIssuesCount
            )
        }
        return renamed
    }

    func deleteFolder(accountID: String, folderID: String) async throws {
        if let snapshot = snapshotsByScope[.active] {
            let folders = snapshot.folders.filter { $0.id != folderID }
            snapshotsByScope[.active] = VaultSnapshot(
                accountID: snapshot.accountID,
                summaries: snapshot.summaries,
                folders: folders,
                organizations: snapshot.organizations,
                collections: snapshot.collections,
                pendingOutboxCount: snapshot.pendingOutboxCount,
                outboxIssuesCount: snapshot.outboxIssuesCount
            )
        }
    }

    // MARK: - VaultCoreServicing: Sync & Outbox

    func sync(accountID: String, forceFullSync: Bool) async throws -> SyncOutcome {
        syncCalls.append((accountID, forceFullSync))
        emit(.syncCompleted(accountID: accountID, outcome: syncOutcomeToReturn))
        return syncOutcomeToReturn
    }

    func pendingChanges(accountID: String) async throws -> [PendingChangeSummary] {
        outboxRows.map(PendingChangeSummary.init)
    }

    func resolveOutboxIssue(accountID: String, outboxID: Int64, action: OutboxResolutionAction) async throws {
        resolvedOutboxCalls.append((outboxID, action))
        outboxRows.removeAll { $0.id == outboxID }
    }

    func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        drainedPasskeyCount
    }

    // MARK: - VaultCoreServicing: Sends

    func listSends(accountID: String) async throws -> [PlaintextSend] {
        sends
    }

    func createSend(accountID: String, draft: SendDraftInput, fileURL: URL?) async throws -> PlaintextSend {
        if let createSendHandler {
            return try await createSendHandler(accountID, draft, fileURL)
        }
        let created = PlaintextSend(
            id: "send-\(sends.count + 1)",
            accessID: "access-\(sends.count + 1)",
            type: draft.type,
            name: draft.name,
            notes: draft.notes,
            text: draft.text,
            textHidden: draft.textHidden,
            fileName: draft.fileName ?? fileURL?.lastPathComponent,
            hasPassword: draft.password?.isEmpty == false,
            maxAccessCount: draft.maxAccessCount,
            disabled: draft.disabled,
            hideEmail: draft.hideEmail,
            revisionDate: Date(),
            expirationDate: draft.expirationDate,
            deletionDate: draft.deletionDate,
            shareURL: "https://vault.example.com/#/send/access-\(sends.count + 1)/testkey"
        )
        sends.append(created)
        return created
    }

    func updateSend(accountID: String, sendID: String, draft: SendDraftInput) async throws -> PlaintextSend {
        if let updateSendHandler {
            return try await updateSendHandler(accountID, sendID, draft)
        }
        guard let index = sends.firstIndex(where: { $0.id == sendID }) else {
            throw VaultCoreError.storage("Send not found")
        }
        var updated = sends[index]
        updated.name = draft.name
        updated.notes = draft.notes
        updated.text = draft.text
        updated.textHidden = draft.textHidden
        updated.disabled = draft.disabled
        updated.hideEmail = draft.hideEmail
        updated.deletionDate = draft.deletionDate
        updated.expirationDate = draft.expirationDate
        updated.maxAccessCount = draft.maxAccessCount
        if draft.password?.isEmpty == false {
            updated.hasPassword = true
        }
        updated.revisionDate = Date()
        sends[index] = updated
        return updated
    }

    func removeSendPassword(accountID: String, sendID: String) async throws -> PlaintextSend {
        if let removeSendPasswordHandler {
            return try await removeSendPasswordHandler(accountID, sendID)
        }
        guard let index = sends.firstIndex(where: { $0.id == sendID }) else {
            throw VaultCoreError.storage("Send not found")
        }
        sends[index].hasPassword = false
        return sends[index]
    }

    func deleteSend(accountID: String, sendID: String) async throws {
        if let deleteSendHandler {
            try await deleteSendHandler(accountID, sendID)
            return
        }
        sends.removeAll { $0.id == sendID }
    }

    // MARK: - VaultCoreServicing: Transfer, Audit & Security Tools

    func fetchWebsiteIcon(accountID: String, domain: String) async throws -> Data? {
        websiteIconFetchCalls.append((accountID: accountID, domain: domain))
        return websiteIconsByDomain[domain.lowercased()]
    }

    func importVault(
        accountID: String,
        data: Data,
        format: TransferImportFormat,
        password: String?,
        destinationFolderID: String?
    ) async throws -> TransferImportSummary {
        importCalls.append((format, password, destinationFolderID))
        if let importHandler {
            return try await importHandler(data, format, password, destinationFolderID)
        }
        return TransferImportSummary(importedFolderCount: 0, importedCipherCount: 0, skippedCount: 0, warnings: [])
    }

    func exportVault(
        accountID: String,
        masterPassword: String,
        format: TransferExportFormat,
        exportPassword: String?
    ) async throws -> TransferExportPayload {
        exportCalls.append((masterPassword, format, exportPassword))
        if let exportHandler {
            return try await exportHandler(masterPassword, format, exportPassword)
        }
        return TransferExportPayload(
            data: Data("{}".utf8),
            suggestedFileExtension: "json",
            isEncrypted: format == .bitwardenEncryptedJSON,
            excludedAttachmentsCount: 0,
            excludedTrashCount: 0
        )
    }

    func healthReport(accountID: String) async throws -> VaultHealthReport {
        if let healthReportToReturn {
            return healthReportToReturn
        }
        return VaultHealthReport(
            accountID: accountID,
            scannedLoginCount: 10,
            weakFindings: [],
            reusedGroups: [],
            insecureURLFindings: [],
            legacyUserKeyedCount: 2,
            generatedAt: Date()
        )
    }

    func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        let base = healthReportToReturn ?? VaultHealthReport(
            accountID: accountID,
            scannedLoginCount: 10,
            weakFindings: [],
            reusedGroups: [],
            insecureURLFindings: [],
            legacyUserKeyedCount: 2,
            generatedAt: Date()
        )
        healthReportToReturn = VaultHealthReport(
            accountID: base.accountID,
            scannedLoginCount: base.scannedLoginCount,
            weakFindings: base.weakFindings,
            reusedGroups: base.reusedGroups,
            insecureURLFindings: base.insecureURLFindings,
            legacyUserKeyedCount: 0,
            generatedAt: Date()
        )
        return upgradeSummaryToReturn
    }

    func generatorHistory(accountID: String) async throws -> [GeneratorHistoryItem] {
        if let generatorHistoryHandler {
            return try await generatorHistoryHandler(accountID)
        }
        return generatorHistoryItems
    }

    func recordGeneratedSecret(accountID: String, value: String) async throws {
        if let recordGeneratedSecretHandler {
            try await recordGeneratedSecretHandler(accountID, value)
            return
        }
        generatorHistoryItems.insert(GeneratorHistoryItem(value: value), at: 0)
    }

    func clearGeneratorHistory(accountID: String) async throws {
        generatorHistoryItems.removeAll()
    }

    // MARK: - VaultCoreServicing: SSH Agent & Lifecycle

    func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        if let autoFillIndependentBiometricError {
            throw autoFillIndependentBiometricError
        }
        autoFillIndependentBiometricCalls.append((enabled, accountID))
        storedCorePolicy.autoFillIndependentBiometric = enabled
    }

    func corePolicyPreferences() async throws -> CorePolicySnapshot {
        storedCorePolicy
    }

    func updateCorePolicyPreferences(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        if let v = patch.autoFillIndependentBiometric { storedCorePolicy.autoFillIndependentBiometric = v }
        if let v = patch.conditionalPasskeyUpgradeEnabled { storedCorePolicy.conditionalPasskeyUpgradeEnabled = v }
        if let v = patch.copyCodeAfterFill { storedCorePolicy.copyCodeAfterFill = v }
        if let v = patch.autoLockPolicyJSON { storedCorePolicy.autoLockPolicyJSON = v }
        if let v = patch.sshAgentEnabled { storedCorePolicy.sshAgentEnabled = v }
        if let v = patch.sshAgentUseCompatPath { storedCorePolicy.sshAgentUseCompatPath = v }
        if let v = patch.sshApprovalPolicy { storedCorePolicy.sshApprovalPolicy = v }
        return storedCorePolicy
    }

    func sshAgentStatus() async -> SSHAgentStatus {
        sshStatus
    }

    func setSSHAgentEnabled(_ enabled: Bool, useBitwardenCompatPath: Bool) async throws -> SSHAgentStatus {
        if let sshToggleError { throw sshToggleError }
        sshStatus = SSHAgentStatus(
            isEnabled: enabled,
            isRunning: enabled,
            socketPath: useBitwardenCompatPath ? "/tmp/bw-ssh.sock" : "/tmp/openvault-ssh.sock",
            useBitwardenCompatPath: useBitwardenCompatPath,
            indexedKeyCount: enabled ? 3 : 0
        )
        return sshStatus
    }
}

/// Reusable test fixtures.
enum MockFixtures {
    static func account(
        id: String = "acct-1",
        email: String = "alice@example.com",
        serverURL: String = "https://vault.example.com",
        isActive: Bool = true,
        isUnlocked: Bool = false,
        biometricEnabled: Bool = false
    ) -> AccountInfo {
        AccountInfo(
            id: id,
            email: email,
            serverURL: serverURL,
            kdfType: .argon2id,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4,
            isActive: isActive,
            isUnlocked: isUnlocked,
            biometricEnabled: biometricEnabled,
            isKdfBelowRecommendation: false,
            lastSyncedAt: nil
        )
    }

    static func summary(
        id: String,
        accountID: String = "acct-1",
        type: CipherType = .login,
        name: String,
        subtitle: String? = nil,
        folderID: String? = nil,
        favorite: Bool = false,
        hasTOTP: Bool = false,
        domains: [String] = [],
        revisionDate: Date = Date(timeIntervalSince1970: 1_700_000_000)
    ) -> CipherSummary {
        CipherSummary(
            id: id,
            accountID: accountID,
            type: type,
            name: name,
            subtitle: subtitle,
            folderID: folderID,
            favorite: favorite,
            hasTOTP: hasTOTP,
            domains: domains,
            revisionDate: revisionDate
        )
    }
}

/// Async gate used to pause a mock call at a deterministic suspension point.
actor AsyncGate {
    private var startedContinuation: CheckedContinuation<Void, Never>?
    private var releaseContinuation: CheckedContinuation<Void, Never>?
    private var hasStarted = false
    private var isReleased = false

    func waitUntilStarted() async {
        if hasStarted { return }
        await withCheckedContinuation { continuation in
            startedContinuation = continuation
        }
    }

    func enterAndWaitForRelease() async {
        hasStarted = true
        startedContinuation?.resume()
        startedContinuation = nil

        if isReleased { return }
        await withCheckedContinuation { continuation in
            releaseContinuation = continuation
        }
    }

    func release() {
        isReleased = true
        releaseContinuation?.resume()
        releaseContinuation = nil
    }
}
