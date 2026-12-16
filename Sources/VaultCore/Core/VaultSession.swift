import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Configuration for `VaultSession`.
public struct VaultSessionConfiguration: Sendable {
    public let deviceMetadata: DeviceMetadata
    public let sshAgentSocketPath: String
    public let allowLoopbackHTTPPort: Int?
    public let maximumSendFileBytes: Int
    public let urlSessionConfiguration: URLSessionConfiguration?
    public let enableAutomaticBackgroundSync: Bool

    public init(
        deviceMetadata: DeviceMetadata = DeviceMetadata(
            type: DeviceMetadata.DeviceType.macOSDesktop,
            identifier: UUID().uuidString.lowercased(),
            name: "OpenVault"
        ),
        sshAgentSocketPath: String = Self.defaultSSHAgentSocketPath(),
        allowLoopbackHTTPPort: Int? = nil,
        maximumSendFileBytes: Int = 100 * 1_024 * 1_024,
        urlSessionConfiguration: URLSessionConfiguration? = nil,
        enableAutomaticBackgroundSync: Bool = true
    ) {
        self.deviceMetadata = deviceMetadata
        self.sshAgentSocketPath = sshAgentSocketPath
        self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
        self.maximumSendFileBytes = maximumSendFileBytes
        self.urlSessionConfiguration = urlSessionConfiguration
        self.enableAutomaticBackgroundSync = enableAutomaticBackgroundSync
    }

    public static func defaultSSHAgentSocketPath() -> String {
        #if os(macOS)
        FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".openvault", isDirectory: true)
            .appendingPathComponent("agent.sock", isDirectory: false)
            .path
        #else
        ""
        #endif
    }
}

/// Single-active personal vault domain actor.
///
/// Architectural invariants:
/// - Multi-account storage (`accounts.json` + per-account `vault-cache.json` & `local-state.json`),
///   strictly **single-active unlocked session** in memory at any moment.
/// - Switching accounts or locking atomically increments `generation`, erases `UserKey` from
///   `VaultKeyring`, clears all in-memory summaries/search docs/Send caches, and cancels any
///   in-flight background sync or token refresh.
/// - Zero SQLite3, zero `AccountSessionLease` ABA matrices, zero organization/collection RBAC.
public actor VaultSession {
    public let fileStore: VaultSQLiteStore
    public let keyring: VaultKeyring
    public let keychain: KeychainBridge
    public let sessionTokenStore: any SessionTokenStoring
    public let autoFillAccessState: AutoFillAccessStateStore?
    public let snapshotStore: AutoFillSnapshotStore?
    public let eventInbox: AutoFillEventInbox?
    public let identityPublisher: any CredentialIdentityPublishing
    public let configuration: VaultSessionConfiguration

    let computePool = NonCooperativeWorkerPool.shared
    let authMiddleware = AuthMiddleware()
    let syncService: VaultSyncService
    let sshController: any SSHAgentManaging

    // Single-active session state
    var activeAccountID: String?
    var unlockedAccountID: String?
    var generation: UInt64 = 0

    // In-memory decrypted projections for the currently unlocked account ONLY
    var cachedSummaries: [CipherSummary] = []
    var cachedSearchDocs: [String: SearchDocumentCipher] = [:]
    var cachedIdentityProjections: [LoginIdentityProjection] = []
    var cachedAutoFillDisplays: [String: AutoFillDisplayRecordInput] = [:]
    var cachedFolders: [FolderSummary] = []
    var cachedRecentUse: [String: Date] = [:]
    var cachedSends: [String: SendResponse] = [:]
    var projectionRevision: UInt64 = 0
    var lastSyncErrorMessage: String?
    var suppressDerivedProjectionRefresh: Bool = false

    private var apiClients: [String: BitwardenAPIClient] = [:]
    private var apiClientEpochs: [String: UInt64] = [:]
    private var eventContinuations: [UUID: AsyncStream<VaultEvent>.Continuation] = [:]
    var activeScope: UnlockedVaultScope?
    var inFlightInboxDrain: Task<Int, Error>?

    public init(
        fileStore: VaultSQLiteStore,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        sessionTokenStore: any SessionTokenStoring,
        autoFillAccessState: AutoFillAccessStateStore? = nil,
        snapshotStore: AutoFillSnapshotStore? = nil,
        eventInbox: AutoFillEventInbox? = nil,
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        sshAgentManager: any SSHAgentManaging = NoopSSHAgentManager(),
        configuration: VaultSessionConfiguration = VaultSessionConfiguration()
    ) {
        self.fileStore = fileStore
        self.keyring = keyring
        self.keychain = keychain
        self.sessionTokenStore = sessionTokenStore
        self.autoFillAccessState = autoFillAccessState
        self.snapshotStore = snapshotStore
        self.eventInbox = eventInbox
        self.identityPublisher = identityPublisher
        self.configuration = configuration
        self.syncService = VaultSyncService(fileStore: fileStore)
        self.sshController = sshAgentManager
    }

    deinit {
        activeScope?.invalidate()
        inFlightInboxDrain?.cancel()
        for client in apiClients.values {
            client.invalidateAndCancel()
        }
        for continuation in eventContinuations.values {
            continuation.finish()
        }
    }

    // MARK: - Event Stream

    public func events() -> AsyncStream<VaultEvent> {
        let id = UUID()
        let (stream, continuation) = AsyncStream<VaultEvent>.makeStream()
        eventContinuations[id] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { [weak self] in
                await self?.removeEventSubscriber(id: id)
            }
        }
        return stream
    }

    private func removeEventSubscriber(id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }

    func emit(_ event: VaultEvent) {
        for continuation in eventContinuations.values {
            continuation.yield(event)
        }
    }

    // MARK: - Active Account & Session Inspection

    public func loadInitialState() async throws -> [AccountInfo] {
        activeAccountID = try await fileStore.activeAccountID()
        return try await accounts()
    }

    public func currentActiveAccountID() async -> String? {
        if let activeAccountID {
            return activeAccountID
        }
        let persisted = try? await fileStore.activeAccountID()
        activeAccountID = persisted
        return persisted
    }

    public func isUnlocked(accountID: String? = nil) -> Bool {
        guard let unlocked = unlockedAccountID else { return false }
        if let accountID {
            return unlocked == accountID
        }
        return true
    }

    public func accounts() async throws -> [AccountInfo] {
        let stored = try await fileStore.accounts()
        let currentActive = try await fileStore.activeAccountID()
        if activeAccountID == nil {
            activeAccountID = currentActive
        }
        var results: [AccountInfo] = []
        results.reserveCapacity(stored.count)
        for account in stored {
            results.append(await buildAccountInfo(for: account, activeID: currentActive))
        }
        return results
    }

    public func activeAccount() async throws -> AccountInfo? {
        guard let id = await currentActiveAccountID(),
              let stored = try await fileStore.account(id: id) else {
            return nil
        }
        return await buildAccountInfo(for: stored, activeID: id)
    }

    /// Switches the active account. Enforces single-active session semantics by locking any
    /// previously unlocked account first.
    @discardableResult
    public func switchActiveAccount(to accountID: String) async throws -> AccountInfo {
        guard let target = try await fileStore.account(id: accountID) else {
            throw VaultCoreError.accountNotFound
        }
        if unlockedAccountID != nil && unlockedAccountID != accountID {
            await lockAll()
        }
        try await fileStore.setActiveAccount(id: accountID)
        activeAccountID = accountID
        emit(.sessionChanged)
        return await buildAccountInfo(for: target, activeID: accountID)
    }

    // MARK: - Policy (`preferences.json`)

    public func policy() async -> CorePolicySnapshot {
        (try? await fileStore.loadPolicy()) ?? CorePolicySnapshot()
    }

    @discardableResult
    public func updatePolicy(_ patch: CorePolicyPatch) async throws -> CorePolicySnapshot {
        let current = try await fileStore.mutatePolicy { current in
            if let v = patch.autoLockPolicy {
                current.autoLockPolicy = v
                current.autoLockMinutes = CorePolicySnapshot.minutes(for: v)
            } else if let v = patch.autoLockMinutes {
                let clamped = max(0, v)
                current.autoLockMinutes = clamped
                current.autoLockPolicy = clamped == 0 ? .never : .minutes(clamped)
            }
            if let v = patch.lockOnSleep { current.lockOnSleep = v }
            if let v = patch.lockOnScreenLock { current.lockOnScreenLock = v }
            if let v = patch.clipboardClearSeconds { current.clipboardClearSeconds = max(0, v) }
            if let v = patch.appearanceMode { current.appearanceMode = v }
            if let v = patch.syncIntervalSeconds { current.syncIntervalSeconds = max(30, v) }
            if let v = patch.sshAgentEnabled { current.sshAgentEnabled = v }
            if let v = patch.sshApprovalPolicy { current.sshApprovalPolicy = v }
        }

        if let newSSHPolicy = patch.sshApprovalPolicy {
            await sshController.updateApprovalPolicy(newSSHPolicy)
            let updatedStatus = await sshController.status(approvalPolicy: current.sshApprovalPolicy)
            emit(.sshAgentChanged(updatedStatus))
        }

        emit(.policyChanged(current))
        if unlockedAccountID != nil {
            restartBackgroundSyncLoop()
        }
        return current
    }

    // MARK: - SSH Agent Control

    public func sshAgentStatus() async -> SSHAgentStatus {
        let currentPolicy = await policy()
        return await sshController.status(approvalPolicy: currentPolicy.sshApprovalPolicy)
    }

    @discardableResult
    public func setSSHAgentEnabled(_ enabled: Bool) async throws -> SSHAgentStatus {
        let updatedPolicy = try await updatePolicy(CorePolicyPatch(sshAgentEnabled: enabled))
        let status = try await sshController.applyEnabled(
            enabled,
            approvalPolicy: updatedPolicy.sshApprovalPolicy,
            onEphemeralRelock: { [weak self] _ in
                await self?.lockAll()
            }
        )
        emit(.sshAgentChanged(status))
        return status
    }

    public func clearSSHApprovals() async {
        await sshController.clearApprovals()
        let status = await sshAgentStatus()
        emit(.sshAgentChanged(status))
    }

    public func restoreSSHAgentIfPersisted() async {
        let currentPolicy = await policy()
        guard currentPolicy.sshAgentEnabled else { return }
        if let status = try? await sshController.applyEnabled(
            true,
            approvalPolicy: currentPolicy.sshApprovalPolicy,
            onEphemeralRelock: { [weak self] _ in
                await self?.lockAll()
            }
        ) {
            emit(.sshAgentChanged(status))
        }
    }

    public func stopSSHAgentForTeardown() async {
        await sshController.stopForTeardown()
    }

    // MARK: - Internal Helpers

    func requireUnlockedAccount() async throws -> (account: StoredAccount, generation: UInt64) {
        let expectedGen = generation
        guard let accountID = unlockedAccountID,
              await keyring.isUnlocked(accountID: accountID),
              let account = try await fileStore.account(id: accountID),
              generation == expectedGen,
              unlockedAccountID == accountID else {
            throw VaultCoreError.locked
        }
        return (account, expectedGen)
    }

    func requireGeneration(_ expected: UInt64, accountID: String) throws {
        guard generation == expected, unlockedAccountID == accountID else {
            throw VaultCoreError.locked
        }
    }

    func clearInMemoryVaultState() {
        cachedSummaries.removeAll(keepingCapacity: false)
        cachedSearchDocs.removeAll(keepingCapacity: false)
        cachedIdentityProjections.removeAll(keepingCapacity: false)
        cachedAutoFillDisplays.removeAll(keepingCapacity: false)
        cachedFolders.removeAll(keepingCapacity: false)
        cachedRecentUse.removeAll(keepingCapacity: false)
        cachedSends.removeAll(keepingCapacity: false)
        projectionRevision &+= 1
        lastSyncErrorMessage = nil
    }

    func rebuildInMemoryIndex(accountID: String, expectedGeneration: UInt64) async throws {
        let cache: VaultCache
        do {
            cache = try await fileStore.loadVaultCache(accountID: accountID)
        } catch {
            // Recover from a corrupt local mirror so unlock succeeds and sync can rebuild it.
            try? await fileStore.clearVaultCache(accountID: accountID)
            cache = VaultCache()
        }
        let localState = (try? await fileStore.loadLocalState(accountID: accountID)) ?? AccountLocalState()
        let records = cache.ciphers.values
            .filter { $0.organizationId == nil }
            .map { CipherRecordInput(accountID: accountID, response: $0) }

        let projections = try await keyring.decryptVaultProjections(
            accountID: accountID,
            records: records,
            scope: .all,
            onMissingKey: .placeholder()
        )
        let folderInputs = cache.folders.values.map {
            (id: $0.id, encName: Optional($0.name), revisionDate: $0.revisionDate)
        }
        let rawFolders = try await keyring.decryptFolderNames(
            accountID: accountID,
            folders: folderInputs
        )

        var countsByFolder: [String: Int] = [:]
        for summary in projections.summaries where summary.isActive {
            if let folderID = summary.folderID {
                countsByFolder[folderID, default: 0] += 1
            }
        }
        let folders = rawFolders
            .map {
                FolderSummary(
                    id: $0.id,
                    accountID: $0.accountID,
                    name: $0.name,
                    itemCount: countsByFolder[$0.id] ?? 0,
                    revisionDate: $0.revisionDate
                )
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        try requireGeneration(expectedGeneration, accountID: accountID)
        self.cachedSummaries = projections.summaries
        self.cachedSearchDocs = projections.searchDocuments
        self.cachedIdentityProjections = projections.identityProjections
        self.cachedAutoFillDisplays = projections.autoFillDisplayInputs
        self.cachedFolders = folders
        self.cachedRecentUse = localState.recentUse
        self.projectionRevision &+= 1
    }

    /// Incrementally decrypts and updates a single personal cipher in the in-memory projections
    /// without re-decrypting the entire vault.
    func applyIncrementalCipher(
        _ response: CipherResponse,
        accountID: String,
        expectedGeneration: UInt64
    ) async throws -> CipherSummary {
        let record = CipherRecordInput(accountID: accountID, response: response)
        let projections = try await keyring.decryptVaultProjections(
            accountID: accountID,
            records: [record],
            scope: .all,
            onMissingKey: .placeholder()
        )
        try requireGeneration(expectedGeneration, accountID: accountID)
        guard let summary = projections.summaries.first else {
            throw VaultCoreError.itemNotFound
        }

        if let idx = cachedSummaries.firstIndex(where: { $0.id == response.id }) {
            cachedSummaries[idx] = summary
        } else {
            cachedSummaries.append(summary)
        }
        if let doc = projections.searchDocuments[response.id] {
            cachedSearchDocs[response.id] = doc
        } else {
            cachedSearchDocs.removeValue(forKey: response.id)
        }
        cachedIdentityProjections.removeAll { $0.cipherID == response.id }
        if let proj = projections.identityProjections.first {
            cachedIdentityProjections.append(proj)
        }
        if let display = projections.autoFillDisplayInputs[response.id] {
            cachedAutoFillDisplays[response.id] = display
        } else {
            cachedAutoFillDisplays.removeValue(forKey: response.id)
        }
        recomputeFolderCounts()
        projectionRevision &+= 1
        return summary
    }

    /// Incrementally removes a permanently deleted cipher from in-memory projections.
    func removeIncrementalCipher(id: String) {
        cachedSummaries.removeAll { $0.id == id }
        cachedSearchDocs.removeValue(forKey: id)
        cachedIdentityProjections.removeAll { $0.cipherID == id }
        cachedAutoFillDisplays.removeValue(forKey: id)
        recomputeFolderCounts()
        projectionRevision &+= 1
    }

    /// Recomputes `FolderSummary.itemCount` across `cachedFolders` in memory (zero crypto).
    func recomputeFolderCounts() {
        var countsByFolder: [String: Int] = [:]
        for summary in cachedSummaries where summary.isActive {
            if let folderID = summary.folderID {
                countsByFolder[folderID, default: 0] += 1
            }
        }
        cachedFolders = cachedFolders
            .map {
                FolderSummary(
                    id: $0.id,
                    accountID: $0.accountID,
                    name: $0.name,
                    itemCount: countsByFolder[$0.id] ?? 0,
                    revisionDate: $0.revisionDate
                )
            }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    func apiClient(for account: StoredAccount) async throws -> BitwardenAPIClient {
        if let existing = apiClients[account.id] {
            return existing
        }
        let startEpoch = apiClientEpochs[account.id] ?? 0
        let secrets = try? await sessionTokenStore.homelabSecrets(accountID: account.id)
        if let existing = apiClients[account.id] {
            return existing
        }
        guard let baseURL = URL(string: account.serverURL) else {
            throw VaultCoreError.invalidInput("Stored server URL is invalid.")
        }
        let environment = try ServerEnvironment(
            baseURL: baseURL,
            identityURL: account.identityURL.flatMap(URL.init(string:)),
            apiURL: account.apiURL.flatMap(URL.init(string:)),
            allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
            customHeaders: secrets?.customHeaders ?? [:]
        )
        let transport = HTTPTransport(
            environment: environment,
            baseConfiguration: configuration.urlSessionConfiguration
        )
        let client = BitwardenAPIClient(
            environment: environment,
            transport: transport,
            authMiddleware: authMiddleware,
            refreshHandler: { [weak self] accountID, gen in
                guard let self else { throw NetworkingError.accessTokenUnavailable }
                return try await self.refreshAccessToken(accountID: accountID, generation: gen)
            }
        )
        if (apiClientEpochs[account.id] ?? 0) == startEpoch {
            apiClients[account.id] = client
        }
        return client
    }

    func invalidateAPIClient(accountID: String) {
        apiClientEpochs[accountID, default: 0] &+= 1
        if let existing = apiClients.removeValue(forKey: accountID) {
            existing.invalidateAndCancel()
        }
    }

    func buildAccountInfo(for account: StoredAccount, activeID: String?) async -> AccountInfo {
        let secrets = try? await sessionTokenStore.homelabSecrets(accountID: account.id)
        let localState = (try? await fileStore.loadLocalState(accountID: account.id)) ?? AccountLocalState()
        let autoFillKeyAvailable = await keychain.isBiometricUnlockEnabled(accountID: account.id)
        let keyringUnlocked = await keyring.isUnlocked(accountID: account.id)
        let isAccountUnlocked = (unlockedAccountID == account.id) && keyringUnlocked
        let lastSync: Date?
        if let persisted = account.lastSyncDate {
            lastSync = persisted
        } else if isAccountUnlocked {
            lastSync = (try? await fileStore.loadSyncMetadata(accountID: account.id))?.syncState.lastSyncDate
        } else {
            lastSync = nil
        }

        return AccountInfo(
            id: account.id,
            email: account.email,
            name: account.name,
            serverURL: account.serverURL,
            identityURL: account.identityURL,
            apiURL: account.apiURL,
            customHeaderNames: secrets?.customHeaders.keys.sorted() ?? [],
            isActive: account.id == activeID,
            isUnlocked: isAccountUnlocked,
            biometricUnlockEnabled: account.biometricUnlockEnabled,
            kdfConfig: account.kdfConfig,
            autoFillAccessMode: localState.autoFillAccessMode,
            autoFillKeyAvailable: autoFillKeyAvailable,
            sessionStatus: account.sessionStatus,
            lastSyncDate: lastSync
        )
    }

    func restartBackgroundSyncLoop() {
        activeScope?.invalidate()
        activeScope = nil
        guard configuration.enableAutomaticBackgroundSync,
              let accountID = unlockedAccountID else {
            return
        }
        let expectedGen = generation
        let scope = UnlockedVaultScope(accountID: accountID, generation: expectedGen)
        activeScope = scope

        // 1. Periodic reconciliation sync loop.
        scope.attachPeriodicSync(Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let interval = await self.policy().syncIntervalSeconds
                do {
                    try await Task.sleep(for: .seconds(max(30, interval)))
                } catch {
                    return
                }
                guard !Task.isCancelled else { return }
                guard await self.isActiveGeneration(expectedGen, accountID: accountID) else { return }
                _ = try? await self.sync(forceFullSync: false)
            }
        })

        // 2. Real-time SignalR WebSocket push listener (`/notifications/hub`).
        Task { [weak self, weak scope] in
            guard let self, let scope,
                  await self.isActiveGeneration(expectedGen, accountID: accountID),
                  let account = try? await self.fileStore.account(id: accountID),
                  let client = try? await self.apiClient(for: account) else {
                return
            }
            let notifications = VaultNotificationsClient(
                environment: client.environment,
                transport: client.transport
            )
            let wsTask = Task { [weak self] in
                await notifications.run(
                    tokenProvider: { [weak self] in
                        guard let self else { throw NetworkingError.accessTokenUnavailable }
                        return try await self.authMiddleware.validBearer(
                            accountID: accountID,
                            generation: expectedGen,
                            refreshHandler: { [weak self] acct, gen in
                                guard let self else { throw NetworkingError.accessTokenUnavailable }
                                return try await self.refreshAccessToken(accountID: acct, generation: gen)
                            }
                        )
                    },
                    onEvent: { [weak self] event in
                        await self?.handlePushEvent(event, accountID: accountID, expectedGeneration: expectedGen)
                    }
                )
            }
            await self.attachNotificationsToScope(scope, client: notifications, task: wsTask)
        }

        // 3. `NWPathMonitor` connectivity watcher: auto-drain offline outbox & sync on reconnect.
        scope.attachConnectivity(Task { [weak self] in
            var wasOffline = false
            for await isOnline in NetworkPathWatcher.connectivityChanges() {
                guard !Task.isCancelled else { return }
                if !isOnline {
                    wasOffline = true
                    continue
                }
                guard wasOffline, let self else { continue }
                wasOffline = false
                guard await self.isActiveGeneration(expectedGen, accountID: accountID) else { return }
                _ = try? await self.drainOutbox()
                _ = try? await self.drainAutoFillInbox()
                _ = try? await self.sync(forceFullSync: false)
            }
        })
    }

    private func attachNotificationsToScope(
        _ scope: UnlockedVaultScope,
        client: VaultNotificationsClient,
        task: Task<Void, Never>
    ) {
        guard activeScope === scope else {
            task.cancel()
            Task { await client.stop() }
            return
        }
        scope.attachNotifications(client: client, task: task)
    }

    func stopBackgroundSyncLoop() {
        activeScope?.invalidate()
        activeScope = nil
    }

    private func isActiveGeneration(_ expected: UInt64, accountID: String) -> Bool {
        generation == expected && unlockedAccountID == accountID
    }
}
