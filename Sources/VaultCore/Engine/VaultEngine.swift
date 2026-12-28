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
    public nonisolated let autoFillSessionBridge: any AutoFillSessionBridging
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
    var cachedAutoFillPasskeyItems: [VaultItemIndex]?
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
        autoFillSessionBridge: any AutoFillSessionBridging = NoopAutoFillSessionBridge(),
        configuration: Configuration = Configuration()
    ) {
        ProcessHardening.disableCoreDumps()
        self.database = database
        self.keychain = keychain
        self.identityPublisher = identityPublisher
        self.sshAgentManager = sshAgentManager
        self.autoFillSessionBridge = autoFillSessionBridge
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
        try await withSerialBarrier {
            let (account, userKey, expectedEpoch) = try requireUnlocked()
            var current = try await database.loadPolicy()
            try requireEpoch(expectedEpoch)
            update(&current)
            try await database.savePolicy(current)
            try requireEpoch(expectedEpoch)
            if configuration.mode == .app {
                let keyCopy = userKey.isolatedCopy()
                defer { keyCopy.erase() }
                await autoFillSessionBridge.updateUnlockedSessionPolicy(
                    current,
                    account: account,
                    userKey: keyCopy,
                    epoch: expectedEpoch
                )
                try requireEpoch(expectedEpoch)
            }
            emit(.policyChanged(current))
            if configuration.mode == .app {
                restartBackgroundSyncLoopIfEnabled(policy: current)
            }
            return current
        }
    }

    func resetSSHAgentPolicyForTeardown() async {
        var current = (try? await database.loadPolicy()) ?? CorePolicySnapshot()
        guard current.sshAgentEnabled || current.sshAgentBitwardenCompatEnabled else { return }
        current.sshAgentEnabled = false
        current.sshAgentBitwardenCompatEnabled = false
        try? await database.savePolicy(current)
        emit(.policyChanged(current))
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
        try await withSerialBarrier {
            let (_, _, expectedEpoch) = try requireUnlocked()
            var next = try await database.loadPolicy()
            try requireEpoch(expectedEpoch)
            next.sshAgentEnabled = enabled
            let status = try await sshAgentManager.applyEnabled(
                enabled,
                bitwardenCompatEnabled: next.sshAgentBitwardenCompatEnabled,
                approvalPolicy: next.sshApprovalPolicy
            )
            try requireEpoch(expectedEpoch)
            try await database.savePolicy(next)
            try requireEpoch(expectedEpoch)
            emit(.policyChanged(next))
            return status
        }
    }

    @discardableResult
    public func setSSHAgentBitwardenCompatEnabled(_ enabled: Bool) async throws -> SSHAgentStatus {
        try await withSerialBarrier {
            let (_, _, expectedEpoch) = try requireUnlocked()
            var next = try await database.loadPolicy()
            try requireEpoch(expectedEpoch)
            next.sshAgentBitwardenCompatEnabled = enabled
            let status = try await sshAgentManager.applyEnabled(
                next.sshAgentEnabled,
                bitwardenCompatEnabled: enabled,
                approvalPolicy: next.sshApprovalPolicy
            )
            try requireEpoch(expectedEpoch)
            try await database.savePolicy(next)
            try requireEpoch(expectedEpoch)
            emit(.policyChanged(next))
            return status
        }
    }

    public func updateSSHApprovalPolicy(_ preference: SSHApprovalPolicyPreference) async throws {
        _ = try await updatePolicy { $0.sshApprovalPolicy = preference }
        await sshAgentManager.updateApprovalPolicy(preference)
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

    public func refreshAutoFillHostSessionActivity() async {
        guard configuration.mode == .app,
              let (account, userKey, expectedEpoch) = try? requireUnlocked() else {
            return
        }
        let currentPolicy = await policy()
        guard (try? requireEpoch(expectedEpoch)) != nil else { return }
        let keyCopy = userKey.isolatedCopy()
        defer { keyCopy.erase() }
        await autoFillSessionBridge.refreshUnlockedSessionActivity(
            account: account,
            userKey: keyCopy,
            policy: currentPolicy,
            epoch: expectedEpoch
        )
    }

    public func clearAutoFillHostSession() async {
        guard configuration.mode == .app else { return }
        await autoFillSessionBridge.clearUnlockedSession(epoch: epoch)
    }

    public func setAutoFillClipboardClearHandler(_ handler: (@Sendable (Int, TimeInterval) -> Void)?) {
        guard configuration.mode == .app else { return }
        autoFillSessionBridge.setClipboardClearHandler(handler)
    }

    public func setAutoFillRecentDomainHandler(_ handler: (@Sendable (String) -> Void)?) {
        guard configuration.mode == .app else { return }
        autoFillSessionBridge.setRecentDomainHandler(handler)
    }

    public func stopAutoFillSessionBridgeForTeardown() async {
        guard configuration.mode == .app else { return }
        autoFillSessionBridge.setClipboardClearHandler(nil)
        autoFillSessionBridge.setRecentDomainHandler(nil)
        await autoFillSessionBridge.stopForTeardown()
    }

    public func pauseBackgroundWork() {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
    }

    public func resumeBackgroundWork() async {
        guard isUnlocked, configuration.mode == .app else { return }
        await reloadFromDatabaseIfStale()
        guard isUnlocked else { return }
        restartBackgroundSyncLoopIfEnabled(policy: await policy())
    }

    /// Detects cross-process SQLite writes (e.g., passwords or passkeys saved in AutoFill)
    /// and rebuilds in-memory projections only when the shared database revision has advanced.
    /// Serialized under `withSerialBarrier` so stale DB snapshots cannot overwrite newer mutations.
    @discardableResult
    public func reloadFromDatabaseIfStale() async -> Bool {
        guard configuration.mode == .app else { return false }
        return (try? await withSerialBarrier {
            let (_, userKey, expectedEpoch) = try requireUnlocked()
            let currentRev = try await database.localMutationRevision()
            try requireEpoch(expectedEpoch)
            guard currentRev != lastLoadedDBRevision else { return false }
            try await rebuildInMemoryProjections(userKey: userKey, expectedEpoch: expectedEpoch)
            try requireEpoch(expectedEpoch)
            emit(.vaultChanged)
            await publishCredentialIdentities(expectedEpoch: expectedEpoch)
            guard epoch == expectedEpoch, unlockedUserKey != nil else { return false }
            await sshAgentManager.refreshPublicIdentities()
            return true
        }) ?? false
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

        rawEquivalentDomainGroups = localState.equivalentDomains
        didBuildEquivalentMatcher = false
        equivalentMatcher = EquivalentDomainMatcher()
        didLoadAutoFillLocalState = true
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

    /// Incrementally updates folder item counts in O(F) when a single item changes folder or active state,
    /// avoiding an O(N) scan of all cached vault items.
    func adjustFolderCounts(oldItem: VaultItemIndex?, newItem: VaultItemIndex?) {
        let oldFolder = (oldItem?.isActive == true) ? oldItem?.folderID : nil
        let newFolder = (newItem?.isActive == true) ? newItem?.folderID : nil
        guard oldFolder != newFolder else { return }
        cachedFolders = cachedFolders.map { folder in
            var count = folder.itemCount
            if folder.id == oldFolder { count = max(0, count - 1) }
            if folder.id == newFolder { count += 1 }
            guard count != folder.itemCount else { return folder }
            return FolderSummary(id: folder.id, name: folder.name, itemCount: count, revisionDate: folder.revisionDate)
        }
    }

    func publishCredentialIdentities(expectedEpoch: UInt64? = nil) async {
        guard configuration.mode == .app else { return }
        let targetEpoch = expectedEpoch ?? epoch
        guard epoch == targetEpoch, unlockedUserKey != nil else { return }
        if !didLoadRecentUse {
            let local = (try? await database.loadLocalState()) ?? AccountLocalState()
            guard epoch == targetEpoch, unlockedUserKey != nil else { return }
            recentUseCache = local.recentUse
            didLoadRecentUse = true
        }
        let identities = SystemCredentialIdentityPublisher.buildIdentities(
            items: Array(cachedItemsByID.values),
            recentUse: recentUseCache
        )
        guard epoch == targetEpoch, unlockedUserKey != nil else { return }
        await identityPublisher.replaceAll(identities)
    }

    func publishCredentialIdentityDelta(
        oldItem: VaultItemIndex?,
        newItem: VaultItemIndex?,
        expectedEpoch: UInt64? = nil
    ) async {
        guard configuration.mode == .app else { return }
        let targetEpoch = expectedEpoch ?? epoch
        guard epoch == targetEpoch, unlockedUserKey != nil else { return }
        let oldPublishable = oldItem.map { $0.isActive && $0.type == .login && $0.reprompt == 0 } ?? false
        let newPublishable = newItem.map { $0.isActive && $0.type == .login && $0.reprompt == 0 } ?? false
        guard oldPublishable || newPublishable else { return }

        if !didLoadRecentUse {
            let local = (try? await database.loadLocalState()) ?? AccountLocalState()
            guard epoch == targetEpoch, unlockedUserKey != nil else { return }
            recentUseCache = local.recentUse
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
        guard epoch == targetEpoch, unlockedUserKey != nil else { return }
        let applied = await identityPublisher.applyDelta(removing: removed, saving: added)
        if !applied {
            await publishCredentialIdentities(expectedEpoch: targetEpoch)
        }
    }

    func publishCredentialIdentityBatchDelta(
        oldItems: [VaultItemIndex],
        newItems: [VaultItemIndex],
        expectedEpoch: UInt64
    ) async {
        guard configuration.mode == .app else { return }
        guard epoch == expectedEpoch, unlockedUserKey != nil else { return }
        if !didLoadRecentUse {
            let local = (try? await database.loadLocalState()) ?? AccountLocalState()
            guard epoch == expectedEpoch, unlockedUserKey != nil else { return }
            recentUseCache = local.recentUse
            didLoadRecentUse = true
        }
        let oldIdentities = SystemCredentialIdentityPublisher.buildIdentities(items: oldItems, recentUse: recentUseCache)
        let newIdentities = SystemCredentialIdentityPublisher.buildIdentities(items: newItems, recentUse: recentUseCache)
        let oldSet = Set(oldIdentities)
        let newSet = Set(newIdentities)
        guard oldSet != newSet else { return }
        let removed = oldIdentities.filter { !newSet.contains($0) }
        let added = newIdentities.filter { !oldSet.contains($0) }
        guard epoch == expectedEpoch, unlockedUserKey != nil else { return }
        let applied = await identityPublisher.applyDelta(removing: removed, saving: added)
        if !applied {
            await publishCredentialIdentities(expectedEpoch: expectedEpoch)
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
