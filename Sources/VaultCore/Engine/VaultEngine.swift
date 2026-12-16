import CryptoKit
import Foundation
import VaultBase

/// Single-entry serialized personal vault engine.
///
/// Replaces the V8 multi-actor tangle (`VaultSession` + `VaultSyncService` + `VaultKeyring` +
/// `VaultSession+Outbox`) with one authoritative actor holding:
/// - A single monotonic `epoch: UInt64` (shared directly with `AuthMiddleware`)
/// - The unlocked `UserKey` (erased immediately on lock/sign-out/deinit)
/// - An async FIFO serial barrier ensuring `/api/sync` and host CRUD can never interleave and clobber each other
/// - O(1) dictionary-indexed unified `VaultItemIndex` projections (zero duplicate decryption)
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
    public nonisolated let tokenStore: any SessionTokenStoring
    public nonisolated let headlessQueue: HeadlessEventQueue
    public nonisolated let conditionalTickets: ConditionalPasskeyTicketStore
    public nonisolated let identityPublisher: any CredentialIdentityPublishing
    public nonisolated let configuration: Configuration

    var sshAgentManager: any SSHAgentManaging
    let authMiddleware: AuthMiddleware

    // MARK: - Authoritative Single-Account State

    var epoch: UInt64 = 0
    var unlockedUserKey: SymmetricCryptoKey?
    var unlockedAccount: StoredAccount?

    var cachedItemsByID: [String: VaultItemIndex] = [:]
    var cachedFolders: [FolderSummary] = []
    var projectionRevision: UInt64 = 0

    var cachedAPIClient: BitwardenAPIClient?
    var apiClientEpoch: UInt64 = 0

    var isSyncing = false
    var lastSyncError: String?
    var periodicSyncTask: Task<Void, Never>?
    var backgroundDrainTask: Task<Void, Never>?

    // FIFO async serial barrier preventing concurrent sync vs CRUD clobbering.
    private var barrierBusy = false
    private var barrierWaiters: [CheckedContinuation<Void, Never>] = []

    // Event broadcast streams.
    private var eventContinuations: [UUID: AsyncStream<VaultEvent>.Continuation] = [:]

    public init(
        database: VaultDatabase,
        keychain: KeychainStore = .unavailable(),
        tokenStore: (any SessionTokenStoring)? = nil,
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        sshAgentManager: any SSHAgentManaging = NoopSSHAgentManager(),
        authMiddleware: AuthMiddleware = AuthMiddleware(),
        configuration: Configuration = Configuration()
    ) {
        self.database = database
        self.keychain = keychain
        self.tokenStore = tokenStore ?? KeychainSessionTokenStore(keychain: keychain)
        self.headlessQueue = HeadlessEventQueue(keychain: keychain, database: database)
        self.conditionalTickets = ConditionalPasskeyTicketStore(keychain: keychain)
        self.identityPublisher = identityPublisher
        self.sshAgentManager = sshAgentManager
        self.authMiddleware = authMiddleware
        self.configuration = configuration
    }

    isolated deinit {
        periodicSyncTask?.cancel()
        backgroundDrainTask?.cancel()
        unlockedUserKey?.erase()
        cachedAPIClient?.invalidateAndCancel()
        for cont in eventContinuations.values {
            cont.finish()
        }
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
        for cont in eventContinuations.values {
            cont.yield(event)
        }
    }

    // MARK: - Serial Barrier (Eliminates Sync vs CRUD Clobbering)

    func withSerialBarrier<T: Sendable>(_ operation: () async throws -> T) async throws -> T {
        if barrierBusy {
            await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                barrierWaiters.append(cont)
            }
        }
        barrierBusy = true
        defer {
            if !barrierWaiters.isEmpty {
                let next = barrierWaiters.removeFirst()
                next.resume()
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
        if let unlockedAccount {
            return AccountInfo(from: unlockedAccount)
        }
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
        let acct: StoredAccount?
        if let unlockedAccount {
            acct = unlockedAccount
        } else {
            acct = try? await database.loadAccount()
        }
        let pendingHeadless = await headlessQueue.pendingCount()
        return SyncStatus(
            lastSyncDate: acct?.lastSyncDate,
            lastRevisionDate: acct?.lastRevisionDate,
            isSyncing: isSyncing,
            pendingHeadlessEvents: pendingHeadless,
            lastError: lastSyncError
        )
    }

    public func sshAgentStatus() async -> SSHAgentStatus {
        let currentPolicy = await policy()
        return await sshAgentManager.status(approvalPolicy: currentPolicy.sshApprovalPolicy)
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

    /// Pauses periodic background sync (called on iOS background entry before `database.closeConnection()`).
    public func pauseBackgroundWork() {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
        backgroundDrainTask?.cancel()
        backgroundDrainTask = nil
    }

    /// Resumes periodic background sync when unlocked and returning to foreground.
    public func resumeBackgroundWork() async {
        guard isUnlocked else { return }
        let currentPolicy = await policy()
        restartBackgroundSyncLoopIfEnabled(policy: currentPolicy)
    }

    // MARK: - Internal Helpers (Guards, API Client, Projections)

    func requireUnlocked() throws -> (account: StoredAccount, userKey: SymmetricCryptoKey, epoch: UInt64) {
        guard let account = unlockedAccount, let key = unlockedUserKey, !key.isErased else {
            throw VaultCoreError.locked
        }
        return (account, key, epoch)
    }

    func requireEpoch(_ expected: UInt64) throws {
        guard epoch == expected, unlockedUserKey != nil else {
            throw VaultCoreError.locked
        }
    }

    /// Returns a validated `BitwardenAPIClient` bound to the active account's server environment & Homelab headers.
    func apiClient(for account: StoredAccount) async throws -> BitwardenAPIClient {
        if let existing = cachedAPIClient {
            return existing
        }
        let startEpoch = apiClientEpoch
        let secrets = try? await tokenStore.homelabSecrets()
        if let existing = cachedAPIClient, apiClientEpoch == startEpoch {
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
            refreshHandler: { [weak self] reqEpoch in
                guard let self else { throw NetworkingError.accessTokenUnavailable }
                return try await self.refreshAccessToken(expectedEpoch: reqEpoch)
            }
        )
        if apiClientEpoch == startEpoch {
            cachedAPIClient = client
        } else {
            // Invalidated mid-suspension; close the stale client and rebuild fresh.
            client.invalidateAndCancel()
            return try await apiClient(for: account)
        }
        return client
    }

    func invalidateAPIClient() {
        apiClientEpoch &+= 1
        if let existing = cachedAPIClient {
            cachedAPIClient = nil
            existing.invalidateAndCancel()
        }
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
        let folderSummaries = folders
            .map { VaultCrypto.decryptFolder($0, itemCount: folderCounts[$0.id] ?? 0, using: userKey) }
            .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }

        cachedItemsByID = map
        cachedFolders = folderSummaries
        projectionRevision &+= 1
    }

    func recalculateFolderCounts() {
        var counts: [String: Int] = [:]
        for item in cachedItemsByID.values where item.isActive {
            if let fid = item.folderID {
                counts[fid, default: 0] += 1
            }
        }
        cachedFolders = cachedFolders.map { folder in
            FolderSummary(
                id: folder.id,
                name: folder.name,
                itemCount: counts[folder.id] ?? 0,
                revisionDate: folder.revisionDate
            )
        }
    }

    func restartBackgroundSyncLoopIfEnabled(policy: CorePolicySnapshot) {
        periodicSyncTask?.cancel()
        periodicSyncTask = nil
        guard configuration.enableAutomaticBackgroundSync, isUnlocked else { return }
        let interval = max(30, policy.syncIntervalSeconds)
        let currentEpoch = epoch
        periodicSyncTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(interval))
                guard !Task.isCancelled, let self else { break }
                let stillSame = await self.isEpochActive(currentEpoch)
                guard stillSame else { break }
                _ = try? await self.sync(forceFullSync: false)
            }
        }
    }

    private func isEpochActive(_ expected: UInt64) -> Bool {
        epoch == expected && isUnlocked
    }

    /// Exposes a fresh copy of the live `UserKey` strictly for in-process `VaultSSHAgent` signing.
    public func copyUnlockedUserKeyForSSHAgent() throws -> SymmetricCryptoKey {
        let (_, key, _) = try requireUnlocked()
        let copy = try key.withLiveCombinedSpan { SecretBox(copying: $0) }
        return try SymmetricCryptoKey(combined: copy)
    }
}
