import CryptoKit
import Foundation
import VaultBase

/// Single-entry serialized personal vault engine.
public actor VaultEngine {
    public struct Configuration: Sendable {
        public var device: DeviceMetadata
        public var allowLoopbackHTTPPort: Int?
        public var urlSessionConfiguration: URLSessionConfiguration?
        public var maximumAttachmentBytes: Int
        public var enableAutomaticBackgroundSync: Bool

        public init(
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
            self.device = device
            self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
            self.urlSessionConfiguration = urlSessionConfiguration
            self.maximumAttachmentBytes = maximumAttachmentBytes
            self.enableAutomaticBackgroundSync = enableAutomaticBackgroundSync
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
    var projectionRevision: UInt64 = 0

    var cachedAPIClient: BitwardenAPIClient?
    var pendingInitialGrant: AccessGrant?

    var isSyncing = false
    var lastSyncError: String?
    var periodicSyncTask: Task<Void, Never>?

    private var barrierBusy = false
    private var barrierWaiters: [CheckedContinuation<Void, Never>] = []
    private var eventContinuations: [UUID: AsyncStream<VaultEvent>.Continuation] = [:]

    public init(
        database: VaultDatabase,
        keychain: KeychainStore = .unavailable(),
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        sshAgentManager: any SSHAgentManaging = NoopSSHAgentManager(),
        configuration: Configuration = Configuration()
    ) {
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

    // MARK: - Serial Barrier

    func withSerialBarrier<T: Sendable>(_ operation: () async throws -> T) async throws -> T {
        if barrierBusy {
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                barrierWaiters.append(cont)
            }
        }
        barrierBusy = true
        defer {
            if !barrierWaiters.isEmpty {
                barrierWaiters.removeFirst().resume()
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
            folders: cachedFolders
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
        if isUnlocked {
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
        return try await sshAgentManager.applyEnabled(enabled, approvalPolicy: updated.sshApprovalPolicy)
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
        _ = try? await sshAgentManager.applyEnabled(true, approvalPolicy: currentPolicy.sshApprovalPolicy)
    }

    public func stopSSHAgentForTeardown() async {
        await sshAgentManager.stopForTeardown()
    }

    public func pauseBackgroundWork() {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
    }

    public func resumeBackgroundWork() async {
        guard isUnlocked else { return }
        restartBackgroundSyncLoopIfEnabled(policy: await policy())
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

    func rebuildInMemoryProjections(userKey: SymmetricCryptoKey, expectedEpoch: UInt64) async throws {
        let ciphers = try await database.allCiphers()
        let folders = try await database.allFolders()
        try requireEpoch(expectedEpoch)

        let items = try VaultCrypto.buildItemIndices(from: ciphers, using: userKey)
        try requireEpoch(expectedEpoch)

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
        projectionRevision &+= 1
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
        let local = (try? await database.loadLocalState()) ?? AccountLocalState()
        let identities = SystemCredentialIdentityPublisher.buildIdentities(
            items: Array(cachedItemsByID.values),
            recentUse: local.recentUse
        )
        await identityPublisher.replaceAll(identities)
    }

    func restartBackgroundSyncLoopIfEnabled(policy: CorePolicySnapshot) {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
        guard configuration.enableAutomaticBackgroundSync, isUnlocked else { return }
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
