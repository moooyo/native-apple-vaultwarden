import CryptoKit
import Foundation
import VaultBase

/// Unified single-entry serialized personal vault engine serving both host apps (`.app`)
/// and the memory-constrained AutoFill extension (`.autoFill`).
public actor VaultEngine {
    public enum Mode: Sendable, Equatable {
        case app
        case autoFill
    }

    public struct Configuration: Sendable {
        public var mode: Mode
        public var device: DeviceMetadata
        public var allowLoopbackHTTPPort: Int?
        public var urlSessionConfiguration: URLSessionConfiguration?
        public var maximumAttachmentBytes: Int
        public var enableAutomaticBackgroundSync: Bool

        public init(
            mode: Mode = .app,
            device: DeviceMetadata = DeviceMetadata(
                type: DeviceMetadata.DeviceType.macOSDesktop,
                identifier: UUID().uuidString.lowercased(),
                name: "OpenVault"
            ),
            allowLoopbackHTTPPort: Int? = nil,
            urlSessionConfiguration: URLSessionConfiguration? = nil,
            maximumAttachmentBytes: Int = 100 * 1024 * 1024,
            enableAutomaticBackgroundSync: Bool = true
        ) {
            self.mode = mode
            self.device = device
            self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
            self.urlSessionConfiguration = urlSessionConfiguration
            self.maximumAttachmentBytes = maximumAttachmentBytes
            self.enableAutomaticBackgroundSync = (mode == .app) ? enableAutomaticBackgroundSync : false
        }
    }

    public nonisolated let database: VaultDatabase
    public nonisolated let keychain: KeychainStore
    public nonisolated let identityPublisher: any CredentialIdentityPublishing
    public nonisolated let configuration: Configuration

    var sshAgentManager: any SSHAgentManaging

    var epoch: UInt64 = 0
    var unlockedUserKey: SymmetricCryptoKey?
    var unlockedAccount: StoredAccount?

    var cachedItemsByID: [String: VaultItemIndex] = [:]
    var cachedFolders: [FolderSummary] = []
    var cachedSends: [SendSummary] = []
    var projectionRevision: UInt64 = 0
    var lastLoadedDBRevision: UInt64 = 0

    // Lazy AutoFill & identity-ranking state
    var cachedAutoFillLoginItems: [VaultItemIndex]?
    var didLoadAutoFillLocalState = false
    var rawEquivalentDomainGroups: [[String]] = []
    var didBuildEquivalentMatcher = false
    var equivalentMatcher = EquivalentDomainMatcher()
    var recentUseCache: [String: Date] = [:]
    var didLoadRecentUse = false

    var cachedAPIClient: BitwardenAPIClient?
    var pendingInitialGrant: AccessGrant?

    var isSyncing = false
    var lastSyncError: String?
    var periodicSyncTask: Task<Void, Never>?

    private var barrierBusy = false
    private var barrierWaiters: [(id: UUID, continuation: CheckedContinuation<Void, Error>)] = []
    private var eventContinuations: [UUID: AsyncStream<VaultEvent>.Continuation] = [:]

    public init(
        database: VaultDatabase,
        keychain: KeychainStore = .unavailable(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        sshAgentManager: any SSHAgentManaging = NoopSSHAgentManager(),
        configuration: Configuration = Configuration()
    ) {
        ProcessHardening.disableCoreDumps()
        self.database = database
        self.keychain = keychain
        self.identityPublisher = identityPublisher
        self.sshAgentManager = sshAgentManager
        self.configuration = configuration
    }

    isolated deinit {
        periodicSyncTask?.cancel()
        unlockedUserKey?.erase()
        cachedAPIClient?.invalidateAndCancel()
        for waiter in barrierWaiters {
            waiter.continuation.resume(throwing: CancellationError())
        }
        barrierWaiters.removeAll()
        for cont in eventContinuations.values { cont.finish() }
    }

    public func setSSHAgentManager(_ manager: any SSHAgentManaging) {
        self.sshAgentManager = manager
    }

    // MARK: - Event Stream

    public func events() -> AsyncStream<VaultEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            self.eventContinuations[id] = continuation
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeEventContinuation(id: id) }
            }
        }
    }

    private func removeEventContinuation(id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }

    func emit(_ event: VaultEvent) {
        for cont in eventContinuations.values { cont.yield(event) }
    }

    // MARK: - Cancellation-Aware Serial Barrier

    private func cancelBarrierWaiter(id: UUID) {
        if let idx = barrierWaiters.firstIndex(where: { $0.id == id }) {
            let waiter = barrierWaiters.remove(at: idx)
            waiter.continuation.resume(throwing: CancellationError())
        }
    }

    func withSerialBarrier<T: Sendable>(_ operation: () async throws -> T) async throws -> T {
        try Task.checkCancellation()
        if barrierBusy {
            let waiterID = UUID()
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                    if Task.isCancelled {
                        cont.resume(throwing: CancellationError())
                    } else if !barrierBusy {
                        barrierBusy = true
                        cont.resume()
                    } else {
                        barrierWaiters.append((id: waiterID, continuation: cont))
                    }
                }
            } onCancel: {
                Task { await self.cancelBarrierWaiter(id: waiterID) }
            }
        } else {
            barrierBusy = true
        }
        defer {
            if !barrierWaiters.isEmpty {
                let next = barrierWaiters.removeFirst()
                next.continuation.resume()
            } else {
                barrierBusy = false
            }
        }
        return try await operation()
    }

    // MARK: - State Inspection & Policy

    public var isUnlocked: Bool {
        unlockedUserKey != nil && unlockedAccount != nil
    }

    public func accountInfo() async -> AccountInfo? {
        if let unlockedAccount { return AccountInfo(from: unlockedAccount) }
        guard let stored = try? await database.loadAccount() else { return nil }
        return AccountInfo(from: stored)
    }

    public func snapshot() -> VaultSnapshot {
        VaultSnapshot(
            revision: projectionRevision,
            items: Array(cachedItemsByID.values),
            folders: cachedFolders,
            sends: cachedSends
        )
    }

    public func policy() async -> CorePolicySnapshot {
        (try? await database.loadPolicy()) ?? CorePolicySnapshot()
    }

    @discardableResult
    public func updatePolicy(_ update: @Sendable (inout CorePolicySnapshot) -> Void) async throws -> CorePolicySnapshot {
        var current = await policy()
        update(&current)
        try await database.savePolicy(current)
        emit(.policyChanged(current))
        if isUnlocked && configuration.mode == .app {
            restartBackgroundSyncLoopIfEnabled(policy: current)
        }
        return current
    }

    public func syncStatus() async -> SyncStatus {
        let acct: StoredAccount? = if let unlockedAccount { unlockedAccount } else { try? await database.loadAccount() }
        return SyncStatus(
            lastSyncDate: acct?.lastSyncDate,
            lastRevisionDate: acct?.lastRevisionDate,
            isSyncing: isSyncing,
            lastError: lastSyncError
        )
    }

    public func sshAgentStatus() async -> SSHAgentStatus {
        await sshAgentManager.status(approvalPolicy: (await policy()).sshApprovalPolicy)
    }

    @discardableResult
    public func setSSHAgentEnabled(_ enabled: Bool) async throws -> SSHAgentStatus {
        let updated = try await updatePolicy { $0.sshAgentEnabled = enabled }
        return try await sshAgentManager.applyEnabled(
            enabled,
            bitwardenCompatEnabled: updated.sshAgentBitwardenCompatEnabled,
            approvalPolicy: updated.sshApprovalPolicy
        )
    }

    @discardableResult
    public func setSSHAgentBitwardenCompatEnabled(_ enabled: Bool) async throws -> SSHAgentStatus {
        let updated = try await updatePolicy { $0.sshAgentBitwardenCompatEnabled = enabled }
        return try await sshAgentManager.applyEnabled(
            updated.sshAgentEnabled,
            bitwardenCompatEnabled: enabled,
            approvalPolicy: updated.sshApprovalPolicy
        )
    }

    public func updateSSHApprovalPolicy(_ preference: SSHApprovalPolicyPreference) async throws {
        _ = try await updatePolicy { $0.sshApprovalPolicy = preference }
        await sshAgentManager.updateApprovalPolicy(preference)
    }

    public func clearSSHApprovals() async {
        await sshAgentManager.clearApprovals()
    }

    public func restoreSSHAgentIfPersisted() async {
        let currentPolicy = await policy()
        guard currentPolicy.sshAgentEnabled else { return }
        _ = try? await sshAgentManager.applyEnabled(
            true,
            bitwardenCompatEnabled: currentPolicy.sshAgentBitwardenCompatEnabled,
            approvalPolicy: currentPolicy.sshApprovalPolicy
        )
    }

    public func stopSSHAgentForTeardown() async {
        await sshAgentManager.stopForTeardown()
        sshAgentManager = NoopSSHAgentManager()
    }

    public func pauseBackgroundWork() {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
    }

    public func resumeBackgroundWork() async {
        guard isUnlocked, configuration.mode == .app else { return }
        await reloadFromDatabaseIfStale()
        restartBackgroundSyncLoopIfEnabled(policy: await policy())
    }

    /// Detects cross-process SQLite writes (e.g., passwords or passkeys saved in AutoFill)
    /// and rebuilds in-memory projections only when the shared database revision has advanced.
    @discardableResult
    public func reloadFromDatabaseIfStale() async -> Bool {
        guard configuration.mode == .app,
              let (_, userKey, expectedEpoch) = try? requireUnlocked() else {
            return false
        }
        guard let currentRev = try? await database.localMutationRevision(),
              currentRev != lastLoadedDBRevision else {
            return false
        }
        do {
            try await rebuildInMemoryProjections(userKey: userKey, expectedEpoch: expectedEpoch)
            emit(.vaultChanged)
            await publishCredentialIdentities()
            await sshAgentManager.refreshPublicIdentities()
            return true
        } catch {
            return false
        }
    }

    // MARK: - Internal Helpers

    func requireUnlocked() throws -> (account: StoredAccount, userKey: SymmetricCryptoKey, epoch: UInt64) {
        guard let account = unlockedAccount, let key = unlockedUserKey, !key.isErased else {
            throw VaultCoreError.locked
        }
        return (account, key, epoch)
    }

    func requireEpoch(_ expected: UInt64) throws {
        guard epoch == expected, unlockedUserKey != nil else { throw VaultCoreError.locked }
    }

    func apiClient(for account: StoredAccount) async throws -> BitwardenAPIClient {
        if let existing = cachedAPIClient { return existing }
        let startEpoch = epoch
        let initialGrant = pendingInitialGrant
        let client = try await BitwardenAPIClient.makeAuthenticated(
            account: account,
            database: database,
            keychain: keychain,
            device: configuration.device,
            allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
            urlSessionConfiguration: configuration.urlSessionConfiguration,
            initialGrant: initialGrant,
            onReauthRequired: { [weak self] in
                await self?.markReauthenticationRequired(expectedEpoch: startEpoch)
            }
        )
        guard epoch == startEpoch else {
            client.invalidateAndCancel()
            throw VaultCoreError.locked
        }
        if let existing = cachedAPIClient {
            client.invalidateAndCancel()
            return existing
        }
        pendingInitialGrant = nil
        cachedAPIClient = client
        return client
    }

    private func markReauthenticationRequired(expectedEpoch: UInt64) {
        guard epoch == expectedEpoch else { return }
        unlockedAccount?.sessionStatus = .reauthenticationRequired
        emit(.sessionChanged)
    }

    func invalidateAPIClient() {
        pendingInitialGrant = nil
        cachedAPIClient?.invalidateAndCancel()
        cachedAPIClient = nil
    }

    func applyProjections(
        items: [VaultItemIndex],
        folders: [FolderResponse],
        sends: [SendResponse]? = nil,
        serverBaseURL: String? = nil,
        userKey: SymmetricCryptoKey
    ) {
        var map: [String: VaultItemIndex] = Dictionary(minimumCapacity: items.count)
        var folderCounts: [String: Int] = [:]
        for item in items {
            map[item.id] = item
            if item.isActive, let fid = item.folderID {
                folderCounts[fid, default: 0] += 1
            }
        }
        cachedItemsByID = map
        cachedFolders = folders
            .map { VaultCrypto.decryptFolder($0, itemCount: folderCounts[$0.id] ?? 0, using: userKey) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
        if let sends {
            let baseURL = serverBaseURL ?? unlockedAccount?.serverURL ?? ""
            cachedSends = sends.compactMap { try? SendCrypto.decrypt($0, serverBaseURL: baseURL, using: userKey) }
            sortCachedSends()
        }
        projectionRevision &+= 1
    }

    func rebuildInMemoryProjections(userKey: SymmetricCryptoKey, expectedEpoch: UInt64) async throws {
        let dbRev = (try? await database.localMutationRevision()) ?? 0
        let ciphers = try await database.allCiphers()
        let folders = try await database.allFolders()
        let sends = (try? await database.allSends()) ?? []
        let localState = (try? await database.loadLocalState()) ?? AccountLocalState()
        try requireEpoch(expectedEpoch)

        let items = try await VaultCrypto.buildItemIndicesOffloaded(from: ciphers, using: userKey)
        try requireEpoch(expectedEpoch)

        recentUseCache = localState.recentUse
        didLoadRecentUse = true
        applyProjections(items: items, folders: folders, sends: sends, userKey: userKey)
        lastLoadedDBRevision = dbRev
    }

    func recalculateFolderCounts() {
        var counts: [String: Int] = [:]
        for item in cachedItemsByID.values where item.isActive {
            if let fid = item.folderID { counts[fid, default: 0] += 1 }
        }
        cachedFolders = cachedFolders.map {
            FolderSummary(id: $0.id, name: $0.name, itemCount: counts[$0.id] ?? 0, revisionDate: $0.revisionDate)
        }
    }

    func publishCredentialIdentities() async {
        guard configuration.mode == .app else { return }
        let local = (try? await database.loadLocalState()) ?? AccountLocalState()
        recentUseCache = local.recentUse
        didLoadRecentUse = true
        let identities = SystemCredentialIdentityPublisher.buildIdentities(
            items: Array(cachedItemsByID.values),
            recentUse: recentUseCache
        )
        await identityPublisher.replaceAll(identities)
    }

    func publishCredentialIdentityDelta(
        oldItem: VaultItemIndex?,
        newItem: VaultItemIndex?
    ) async {
        guard configuration.mode == .app else { return }
        let oldPublishable = oldItem.map { $0.isActive && $0.type == .login && $0.reprompt == 0 } ?? false
        let newPublishable = newItem.map { $0.isActive && $0.type == .login && $0.reprompt == 0 } ?? false
        guard oldPublishable || newPublishable else { return }

        if !didLoadRecentUse {
            recentUseCache = (try? await database.loadLocalState())?.recentUse ?? [:]
            didLoadRecentUse = true
        }

        let oldIdentities = oldItem.map {
            SystemCredentialIdentityPublisher.buildIdentities(items: [$0], recentUse: recentUseCache)
        } ?? []
        let newIdentities = newItem.map {
            SystemCredentialIdentityPublisher.buildIdentities(items: [$0], recentUse: recentUseCache)
        } ?? []

        let oldSet = Set(oldIdentities)
        let newSet = Set(newIdentities)
        guard oldSet != newSet else { return }

        let removed = oldIdentities.filter { !newSet.contains($0) }
        let added = newIdentities.filter { !oldSet.contains($0) }
        let applied = await identityPublisher.applyDelta(removing: removed, saving: added)
        if !applied {
            await publishCredentialIdentities()
        }
    }

    func restartBackgroundSyncLoopIfEnabled(policy: CorePolicySnapshot) {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
        guard configuration.mode == .app, configuration.enableAutomaticBackgroundSync, isUnlocked else { return }
        let interval = max(30, policy.syncIntervalSeconds)
        periodicSyncTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(interval))
                guard !Task.isCancelled, let self else { break }
                if await self.isUnlocked {
                    _ = try? await self.sync(forceFullSync: false)
                }
            }
        }
    }

    /// Returns an isolated copy of the unlocked `UserKey` strictly for the in-process macOS SSH agent.
    public func copyUnlockedUserKeyForSSHAgent() throws -> SymmetricCryptoKey {
        let (_, userKey, _) = try requireUnlocked()
        return userKey.isolatedCopy()
    }
}
