import Foundation
import os
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Architecture v4 alias highlighting `VaultContainer`'s role as the lightweight cross-account
/// router (`VaultHub`) dispatching single-account operations onto isolated `AccountEngine` actors.
public typealias VaultHub = VaultContainer

/// Default SSH approval prompter that denies all requests when no interactive UI prompter is supplied.
public struct DenyAllSSHApprovalPrompter: SSHApprovalPrompter {
    public init() {}

    public func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        _ = request
        return .denied
    }
}

/// Static runtime configuration for `VaultContainer`.
public struct VaultContainerConfiguration: Sendable {
    public let deviceMetadata: DeviceMetadata
    public let pinnedSPKISHA256: Set<Data>
    public let allowLoopbackHTTPPort: Int?
    public let sshAgentSocketPath: String
    public let sshAgentCompatSocketPath: String?
    public let autoFillAccessMode: AutoFillAccessMode
    public let autoFillLeaseLifetime: TimeInterval?
    public let maximumSendFileBytes: Int
    public let generatorHistoryLimit: Int
    public let enableRealtimePush: Bool

    public init(
        deviceMetadata: DeviceMetadata = VaultContainerConfiguration.defaultDeviceMetadata(),
        pinnedSPKISHA256: Set<Data> = [],
        allowLoopbackHTTPPort: Int? = nil,
        sshAgentSocketPath: String = VaultContainerConfiguration.defaultSSHAgentSocketPath(),
        sshAgentCompatSocketPath: String? = nil,
        autoFillAccessMode: AutoFillAccessMode = .activeAppSession,
        autoFillLeaseLifetime: TimeInterval? = 3600,
        maximumSendFileBytes: Int = 100 * 1_024 * 1_024,
        generatorHistoryLimit: Int = 100,
        enableRealtimePush: Bool = true
    ) {
        self.deviceMetadata = deviceMetadata
        self.pinnedSPKISHA256 = pinnedSPKISHA256
        self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
        self.sshAgentSocketPath = sshAgentSocketPath
        self.sshAgentCompatSocketPath = sshAgentCompatSocketPath
        self.autoFillAccessMode = autoFillAccessMode
        self.autoFillLeaseLifetime = autoFillLeaseLifetime
        self.maximumSendFileBytes = maximumSendFileBytes
        self.generatorHistoryLimit = max(1, generatorHistoryLimit)
        self.enableRealtimePush = enableRealtimePush
    }

    public static func defaultDeviceMetadata() -> DeviceMetadata {
        #if os(iOS)
        return DeviceMetadata(
            type: DeviceMetadata.DeviceType.iOS,
            identifier: UUID().uuidString.lowercased(),
            name: "OpenVault iOS"
        )
        #else
        return DeviceMetadata(
            type: DeviceMetadata.DeviceType.macOSDesktop,
            identifier: UUID().uuidString.lowercased(),
            name: "OpenVault macOS"
        )
        #endif
    }

    public static func defaultSSHAgentSocketPath() -> String {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-ssh-agent.sock")
            .path
    }
}

/// Factory closure for constructing `BitwardenAPIClient` instances for validated server environments.
public typealias VaultAPIClientFactory = @Sendable (
    _ environment: ServerEnvironment,
    _ authMiddleware: AuthMiddleware
) -> BitwardenAPIClient

/// Factory closure for constructing per-account `WebsiteIconFetcher` instances.
public typealias WebsiteIconFetcherFactory = @Sendable (
    _ environment: ServerEnvironment
) -> WebsiteIconFetcher

/// Core domain actor composing cryptographic keyring, SQLCipher storage, security bridge,
/// Bitwarden/Vaultwarden REST networking, synchronization, transfer, audit, and SSH agent services.
///
/// Conforms to `VaultCoreServicing` for unified in-process consumption across macOS, iOS, iPadOS,
/// and automated test suites.
public actor VaultContainer: VaultCoreServicing, VaultBackgroundLifecycle {
    // MARK: - Injected Dependencies

    let database: VaultDatabase
    let keyring: VaultKeyring
    let keychain: KeychainBridge
    let sessionTokenStore: any SessionTokenStoring
    let autoFillLease: LockFreeAutoFillLease
    let snapshotStore: AutoFillSnapshotStore?
    let eventInbox: AutoFillEventInbox?
    let writeOnlyBox: AutoFillWriteOnlyBox
    let conditionalTicketStore: ConditionalPasskeyUpgradeTicketStore
    let identityPublisher: any CredentialIdentityPublishing
    let identityCoordinator: MultiAccountIdentityCoordinator
    let sshApprovalPrompter: any SSHApprovalPrompter
    let authMiddleware: AuthMiddleware
    let mutationCoordinator: VaultMutationCoordinator
    let configuration: VaultContainerConfiguration
    let apiClientFactory: VaultAPIClientFactory
    let websiteIconFetcherFactory: WebsiteIconFetcherFactory
    let hibpChecker: HIBPBreachChecker
    let projectionCoordinator: ProjectionCoordinator
    let now: @Sendable () -> Date

    // MARK: - Actor State

    internal let computePool = NonCooperativeWorkerPool()

    /// Cached decrypted folder, organization, and collection metadata per unlocked account.
    struct SnapshotMetadataCache: Sendable {
        let folders: [FolderSummary]
        let organizations: [OrganizationSummary]
        let collections: [CollectionSummary]
    }

    /// Per-account `AccountEngine` actor table protected by an unfair lock so `accountEngine(for:)`
    /// routes single-account operations directly onto each account's dedicated actor executor
    /// without ever contending on `VaultContainer` (`VaultHub`).
    private let enginesLock = OSAllocatedUnfairLock<[String: AccountEngine]>(initialState: [:])
    private let eventsLock = OSAllocatedUnfairLock<[UUID: AsyncStream<VaultSessionEvent>.Continuation]>(initialState: [:])

    var autoFillAccessMode: AutoFillAccessMode

    /// In-memory ephemeral Login with Device requester state (RSA-2048 private key never leaves Core).
    struct EphemeralDeviceLoginSession {
        let requestID: String
        let serverURL: String
        let identityURL: String?
        let apiURL: String?
        let email: String
        let accessCode: String
        let privateKeyPKCS8: ErasableBuffer
        let createdAt: Date

        func erase() {
            privateKeyPKCS8.erase()
        }
    }

    var pendingDeviceLogins: [String: EphemeralDeviceLoginSession] = [:]
    var inFlightDeviceLoginPolls: Set<String> = []

    /// Embedded in-process SSH agent server state.
    var sshAgentServer: SSHAgentServer?
    var sshAgentEnabled: Bool = false
    var sshAgentUseBitwardenCompatPath: Bool = false

    public nonisolated func masterPasswordUnlockGeneration(for accountID: String) async -> UInt64 {
        guard let engine = existingAccountEngine(for: accountID) else { return 0 }
        return await engine.currentMasterPasswordUnlockGeneration()
    }

    /// Returns or lazily creates the isolated `AccountEngine` actor for `accountID` without
    /// hopping onto `VaultContainer`'s actor executor.
    public nonisolated func accountEngine(for accountID: String) -> AccountEngine {
        enginesLock.withLock { map in
            if let existing = map[accountID] {
                return existing
            }
            let created = AccountEngine(
                accountID: accountID,
                database: database,
                mutationCoordinator: VaultMutationCoordinator(),
                now: now
            )
            map[accountID] = created
            return created
        }
    }

    nonisolated func existingAccountEngine(for accountID: String) -> AccountEngine? {
        enginesLock.withLock { $0[accountID] }
    }

    nonisolated func allAccountEngines() -> [AccountEngine] {
        enginesLock.withLock { Array($0.values) }
    }

    nonisolated func removeAccountEngine(for accountID: String) -> AccountEngine? {
        enginesLock.withLock { $0.removeValue(forKey: accountID) }
    }

    /// Returns the per-account FIFO `VaultMutationCoordinator` owned by `accountID`'s `AccountEngine`.
    nonisolated func mutationCoordinator(for accountID: String) -> VaultMutationCoordinator {
        accountEngine(for: accountID).mutationCoordinator
    }

    /// Returns the per-account `ProjectionCoordinator` owned by `accountID`'s `AccountEngine`.
    nonisolated func projectionCoordinator(for accountID: String) -> ProjectionCoordinator {
        accountEngine(for: accountID).projectionCoordinator
    }

    /// Inspection helper verifying whether `accountID` currently has a live `AccountEngine` entry.
    package nonisolated func hasAccountRuntime(accountID: String) -> Bool {
        existingAccountEngine(for: accountID) != nil
    }

    // MARK: - Initialization

    public init(
        database: VaultDatabase,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        sessionTokenStore: (any SessionTokenStoring)? = nil,
        autoFillLease: LockFreeAutoFillLease? = nil,
        snapshotStore: AutoFillSnapshotStore? = nil,
        eventInbox: AutoFillEventInbox? = nil,
        writeOnlyBox: AutoFillWriteOnlyBox? = nil,
        conditionalTicketStore: ConditionalPasskeyUpgradeTicketStore? = nil,
        identityPublisher: any CredentialIdentityPublishing = NoopCredentialIdentityPublisher(),
        sshApprovalPrompter: any SSHApprovalPrompter = DenyAllSSHApprovalPrompter(),
        authMiddleware: AuthMiddleware = AuthMiddleware(),
        mutationCoordinator: VaultMutationCoordinator = VaultMutationCoordinator(),
        configuration: VaultContainerConfiguration = VaultContainerConfiguration(),
        apiClientFactory: VaultAPIClientFactory? = nil,
        websiteIconFetcherFactory: WebsiteIconFetcherFactory? = nil,
        hibpChecker: HIBPBreachChecker = HIBPBreachChecker(),
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.database = database
        self.keyring = keyring
        self.keychain = keychain
        self.sessionTokenStore = sessionTokenStore ?? KeychainSessionTokenStore(keychain: keychain)
        self.autoFillLease = autoFillLease ?? LockFreeAutoFillLease(keychain: keychain)
        self.snapshotStore = snapshotStore
        self.eventInbox = eventInbox
        self.writeOnlyBox = writeOnlyBox ?? AutoFillWriteOnlyBox(keychain: keychain)
        self.conditionalTicketStore = conditionalTicketStore
            ?? ConditionalPasskeyUpgradeTicketStore(keychain: keychain)
        self.identityPublisher = identityPublisher
        self.identityCoordinator = MultiAccountIdentityCoordinator(
            underlying: identityPublisher,
            coldLaunchSeedProvider: { [database] in
                (try? await database.loadAllPublishedCredentialIdentities()) ?? [:]
            },
            onAccountIdentitiesCommitted: { [database, now] accountID, identities in
                try? await database.savePublishedCredentialIdentities(
                    accountID: accountID,
                    identities: identities,
                    at: now()
                )
            },
            onAccountIdentitiesCleared: { [database] accountID in
                try? await database.clearPublishedCredentialIdentities(accountID: accountID)
            }
        )
        self.sshApprovalPrompter = sshApprovalPrompter
        self.authMiddleware = authMiddleware
        self.mutationCoordinator = mutationCoordinator
        self.configuration = configuration
        self.autoFillAccessMode = configuration.autoFillAccessMode
        self.apiClientFactory = apiClientFactory ?? { environment, auth in
            BitwardenAPIClient(
                environment: environment,
                transport: HTTPTransport(environment: environment),
                authMiddleware: auth
            )
        }
        self.websiteIconFetcherFactory = websiteIconFetcherFactory ?? { environment in
            WebsiteIconFetcher(environment: environment, enabled: true)
        }
        self.hibpChecker = hibpChecker
        self.projectionCoordinator = ProjectionCoordinator(database: database, now: now)
        self.now = now
    }

    // MARK: - Website Icons

    /// Fetches, validates, downsamples (<=128px PNG), and caches a public website icon via
    /// the account's hardened `WebsiteIconFetcher` on that account's isolated `AccountEngine`.
    public nonisolated func fetchWebsiteIcon(accountID: String, domain: String) async throws -> Data? {
        let engine = accountEngine(for: accountID)
        return try await engine.run { isolatedEngine in
            try await self.requireUnlocked(accountID: accountID)
            guard WebsiteIconFetcher.isAllowedDomain(domain) else {
                return nil
            }

            let accountRow = try await self.requireAccountRow(accountID: accountID)
            let environment = try self.serverEnvironment(for: accountRow)

            // Re-verify unlocked state after suspending so concurrent lock/sign-out never
            // resurrects a zombie AccountEngine or performs network fetches while locked.
            guard await self.keyring.isUnlocked(accountID: accountID) else {
                throw VaultCoreError.locked
            }

            let fetcher: WebsiteIconFetcher
            if let cached = isolatedEngine.currentIconFetcher(for: environment) {
                fetcher = cached
            } else {
                let created = self.websiteIconFetcherFactory(environment)
                let previousFetcher = isolatedEngine.replaceIconFetcher(created, environment: environment)
                if let previousFetcher {
                    Task {
                        await previousFetcher.setEnabled(false)
                        await previousFetcher.clearCache()
                    }
                }
                fetcher = created
            }

            return await fetcher.iconData(for: domain)
        }
    }

    deinit {
        let engines = enginesLock.withLock { map -> [AccountEngine] in
            let list = Array(map.values)
            map.removeAll(keepingCapacity: false)
            return list
        }
        for engine in engines {
            Task {
                let (pushTask, signalRClient) = await engine.detachRealtimePush()
                pushTask?.cancel()
                if let signalRClient {
                    await signalRClient.disconnect()
                }
            }
        }
        let continuations = eventsLock.withLock { map -> [AsyncStream<VaultSessionEvent>.Continuation] in
            let list = Array(map.values)
            map.removeAll(keepingCapacity: false)
            return list
        }
        for continuation in continuations {
            continuation.finish()
        }
    }

    // MARK: - Event Stream

    public nonisolated func events() async -> AsyncStream<VaultSessionEvent> {
        let subscriberID = UUID()
        let (stream, continuation) = AsyncStream<VaultSessionEvent>.makeStream()
        eventsLock.withLock { $0[subscriberID] = continuation }
        continuation.onTermination = { [weak self] _ in
            self?.removeEventSubscriber(id: subscriberID)
        }
        return stream
    }

    private nonisolated func removeEventSubscriber(id: UUID) {
        _ = eventsLock.withLock { $0.removeValue(forKey: id) }
    }

    nonisolated func emit(_ event: VaultSessionEvent) {
        let continuations = eventsLock.withLock { Array($0.values) }
        for continuation in continuations {
            continuation.yield(event)
        }
    }

    // MARK: - Search Index & Metadata Cache Management

    nonisolated func invalidateMetadataCache(accountID: String) async {
        await accountEngine(for: accountID).invalidateMetadata()
    }

    nonisolated func invalidateSummaryCache(accountID: String) async {
        await accountEngine(for: accountID).invalidateSearchIndex()
    }

    nonisolated func clearAllSummaryCaches() async {
        for engine in allAccountEngines() {
            await engine.invalidateSearchIndex()
        }
    }

    /// Inspection helper returning how many full `syncSearchIndex` passes ran for `accountID`.
    package nonisolated func searchIndexFullSyncCount(accountID: String) async -> Int {
        guard let engine = existingAccountEngine(for: accountID) else { return 0 }
        return await engine.currentFullIndexSyncCount()
    }

    /// Inspection helper verifying whether a real-time SignalR push task is active for `accountID`.
    package nonisolated func hasActivePushTask(accountID: String) async -> Bool {
        guard let engine = existingAccountEngine(for: accountID) else { return false }
        return await engine.hasActivePushTask()
    }

    /// Inspection helper verifying whether `accountID`'s `UserKey`-encrypted search index DB is open.
    package nonisolated func hasOpenSearchIndexDatabase(accountID: String) async -> Bool {
        guard let engine = existingAccountEngine(for: accountID) else { return false }
        return await engine.hasOpenSearchIndexDatabase()
    }

    /// Returns (opening lazily if needed) the per-account `HKDF(UserKey)`-encrypted SQLCipher
    /// search index database for an unlocked account, executing strictly on `accountID`'s `AccountEngine`.
    nonisolated func searchIndexDatabase(for accountID: String) async throws -> VaultSearchIndexDatabase {
        try await requireUnlocked(accountID: accountID)
        let engine = accountEngine(for: accountID)
        if let existing = await engine.currentSearchIndexDatabase(), await existing.isOpen {
            return existing
        }

        let indexKey: ErasableBuffer
        do {
            indexKey = try await keyring.deriveSearchIndexDatabaseKey(accountID: accountID)
        } catch {
            throw VaultCoreError.map(error)
        }
        defer { indexKey.erase() }

        let indexURL: URL
        if let dir = database.searchIndexDirectoryURL {
            indexURL = VaultSearchIndexDatabase.databaseURL(for: accountID, in: dir)
        } else {
            indexURL = URL(fileURLWithPath: ":memory:")
        }

        let opened: VaultSearchIndexDatabase
        do {
            opened = try VaultSearchIndexDatabase.openOrRecreate(databaseURL: indexURL, key: indexKey)
        } catch {
            throw VaultCoreError.map(error)
        }

        // Re-verify account did not lock across any suspension points before installing.
        guard await keyring.isUnlocked(accountID: accountID) else {
            try? await opened.suspendAndClose()
            throw VaultCoreError.locked
        }
        // If another concurrent caller already opened and installed a live search index DB while
        // we were suspended, reuse the live handle instead of closing it out from under active queries.
        if let alreadyInstalled = await engine.currentSearchIndexDatabase(),
           await alreadyInstalled.isOpen {
            try? await opened.suspendAndClose()
            return alreadyInstalled
        }
        let previous = await engine.installSearchIndexDatabase(opened)
        if let previous {
            try? await previous.suspendAndClose()
        }
        return opened
    }

    /// Atomically tears down all unlocked runtime resources for `accountID` (SignalR push,
    /// `UserKey` search index DB, metadata cache, session lease, and generation fences).
    nonisolated func teardownRuntimeForLock(accountID: String) async {
        guard let engine = existingAccountEngine(for: accountID) else { return }
        let detached = await engine.detachResourcesForLock()
        detached.pushTask?.cancel()
        if let client = detached.signalRClient {
            Task { await client.disconnect() }
        }
        if let fetcher = detached.iconFetcher {
            Task {
                await fetcher.setEnabled(false)
                await fetcher.clearCache()
            }
        }
        if let indexDB = detached.searchIndexDatabase {
            try? await indexDB.suspendAndClose()
        }
    }

    /// Atomically tears down unlocked runtime resources across every tracked account.
    func teardownAllRuntimesForLock() async {
        // Erase any ephemeral Login with Device RSA-2048 private keys on global lock.
        for session in pendingDeviceLogins.values {
            session.erase()
        }
        pendingDeviceLogins.removeAll(keepingCapacity: false)
        inFlightDeviceLoginPolls.removeAll(keepingCapacity: false)

        var detachedList: [AccountEngine.DetachedLockResources] = []
        for engine in allAccountEngines() {
            detachedList.append(await engine.detachResourcesForLock())
        }
        for detached in detachedList {
            detached.pushTask?.cancel()
            if let client = detached.signalRClient {
                Task { await client.disconnect() }
            }
            if let fetcher = detached.iconFetcher {
                Task {
                    await fetcher.setEnabled(false)
                    await fetcher.clearCache()
                }
            }
            if let indexDB = detached.searchIndexDatabase {
                try? await indexDB.suspendAndClose()
            }
        }
    }

    /// Atomically tears down and removes the entire `AccountEngine` on sign-out, deleting the
    /// derived per-account search index files from disk and returning any detached `SyncEngine`.
    nonisolated func teardownAndRemoveRuntimeForSignOut(accountID: String) async -> SyncEngine? {
        let engine = removeAccountEngine(for: accountID)
        let detached = await engine?.detachResourcesForSignOut()
        detached?.pushTask?.cancel()
        if let client = detached?.signalRClient {
            Task { await client.disconnect() }
        }
        if let fetcher = detached?.iconFetcher {
            Task {
                await fetcher.setEnabled(false)
                await fetcher.clearCache()
            }
        }
        if let indexDB = detached?.searchIndexDatabase {
            try? await indexDB.suspendAndClose()
        }
        if let dir = database.searchIndexDirectoryURL {
            VaultSearchIndexDatabase.removeFiles(for: accountID, in: dir)
        }
        return detached?.syncEngine
    }

    /// Closes all open `UserKey`-encrypted search index database handles without revoking leases
    /// (used for iOS background suspension to prevent `0xdead10cc` file-lock terminations).
    nonisolated func closeAllSearchIndexDatabases() async {
        var openDBs: [VaultSearchIndexDatabase] = []
        for engine in allAccountEngines() {
            if let db = await engine.detachSearchIndexDatabase() {
                openDBs.append(db)
            }
        }
        for indexDB in openDBs {
            try? await indexDB.suspendAndClose()
        }
    }

    // MARK: - Per-Account Session FSM & AutoFill Access Mode

    static let autoFillAccessModePreferenceKeyPrefix = "autoFillAccessMode."

    static func autoFillAccessModePreferenceKey(for accountID: String) -> String {
        "\(autoFillAccessModePreferenceKeyPrefix)\(accountID)"
    }

    /// Returns the dedicated per-account finite-state-machine actor for `accountID`,
    /// creating its `AccountEngine` lazily on first access.
    package nonisolated func sessionActor(for accountID: String) -> AccountSessionActor {
        accountEngine(for: accountID).sessionActor
    }

    nonisolated func allKnownSessionAccountIDs() -> [String] {
        enginesLock.withLock { Array($0.keys) }
    }

    /// Resolves the AutoFill access mode strictly scoped to `accountID`.
    package func autoFillAccessMode(for accountID: String) async -> AutoFillAccessMode {
        let engine = accountEngine(for: accountID)
        if let cached = await engine.currentAutoFillAccessMode() {
            return cached
        }
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let raw = try? await database.preferenceJSON(forKey: key),
           let data = raw.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(AutoFillAccessMode.self, from: data) {
            await engine.setAutoFillAccessMode(decoded)
            return decoded
        }

        let resolved: AutoFillAccessMode
        if let allPrefs = try? await database.allPreferences(),
           !allPrefs.keys.contains(where: { $0.hasPrefix(Self.autoFillAccessModePreferenceKeyPrefix) }),
           let legacyRaw = allPrefs["openvault.core.policy.v1"],
           let legacyData = legacyRaw.data(using: .utf8),
           let legacyPolicy = try? JSONDecoder().decode(CorePolicySnapshot.self, from: legacyData) {
            resolved = legacyPolicy.autoFillIndependentBiometric ? .independentBiometric : .activeAppSession
        } else {
            resolved = autoFillAccessMode
        }
        await engine.setAutoFillAccessMode(resolved)
        return resolved
    }

    func setAutoFillAccessMode(_ mode: AutoFillAccessMode, for accountID: String) async {
        await accountEngine(for: accountID).setAutoFillAccessMode(mode)
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let encoded = try? JSONEncoder().encode(mode),
           let json = String(data: encoded, encoding: .utf8) {
            try? await database.setPreferenceJSON(json, forKey: key, at: now())
        }
    }

    func resetAutoFillAccessModeOnSignOut(for accountID: String) async {
        await existingAccountEngine(for: accountID)?.setAutoFillAccessMode(nil)
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let encoded = try? JSONEncoder().encode(configuration.autoFillAccessMode),
           let json = String(data: encoded, encoding: .utf8) {
            try? await database.setPreferenceJSON(json, forKey: key, at: now())
        }
    }

    // MARK: - Background Lifecycle

    public func suspendForBackground() async throws {
        await stopAllRealtimePush()
        await closeAllSearchIndexDatabases()
        do {
            try await database.suspendAndClose()
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func resumeFromBackground(passphrase: Data) async throws {
        do {
            try await database.reopen(passphrase: passphrase)
        } catch {
            throw VaultCoreError.map(error)
        }

        // Restart SignalR real-time push for any accounts that remained unlocked across backgrounding.
        for engine in allAccountEngines() {
            if let lease = await engine.currentSessionLease(),
               await keyring.isUnlocked(accountID: engine.accountID) {
                await startRealtimePushIfEnabled(accountID: engine.accountID, lease: lease)
            }
        }
    }

    // MARK: - Shared Account & Client Resolution Helpers

    nonisolated func makeServerEnvironment(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil
    ) throws -> ServerEnvironment {
        let trimmedBase = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedBase.isEmpty, let base = URL(string: trimmedBase) else {
            throw VaultCoreError.invalidInput("Invalid server URL.")
        }

        let parsedIdentity: URL?
        if let rawIdentity = identityURL?.trimmingCharacters(in: .whitespacesAndNewlines), !rawIdentity.isEmpty {
            guard let url = URL(string: rawIdentity) else {
                throw VaultCoreError.invalidInput("Invalid identity URL.")
            }
            parsedIdentity = url
        } else {
            parsedIdentity = nil
        }

        let parsedAPI: URL?
        if let rawAPI = apiURL?.trimmingCharacters(in: .whitespacesAndNewlines), !rawAPI.isEmpty {
            guard let url = URL(string: rawAPI) else {
                throw VaultCoreError.invalidInput("Invalid API URL.")
            }
            parsedAPI = url
        } else {
            parsedAPI = nil
        }

        do {
            return try ServerEnvironment(
                baseURL: base,
                identityURL: parsedIdentity,
                apiURL: parsedAPI,
                notificationsURL: nil,
                iconsURL: nil,
                pinnedSPKISHA256: configuration.pinnedSPKISHA256,
                allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    nonisolated func serverEnvironment(for accountRow: AccountRow) throws -> ServerEnvironment {
        guard let serverURL = accountRow.serverURL, !serverURL.isEmpty else {
            throw VaultCoreError.invalidInput("Account is missing a server URL.")
        }
        return try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL
        )
    }

    nonisolated func apiClient(for accountID: String) async throws -> BitwardenAPIClient {
        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try serverEnvironment(for: accountRow)
        let engine = accountEngine(for: accountID)

        if let cached = await engine.currentAPIClient(for: environment) {
            return cached
        }

        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)
        await engine.installAPIClient(client, environment: environment)
        return client
    }

    nonisolated func syncEngine(for accountID: String) async throws -> SyncEngine {
        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try serverEnvironment(for: accountRow)
        let acctEngine = accountEngine(for: accountID)

        if let cached = await acctEngine.currentSyncEngine(for: environment) {
            return cached
        }

        let client = try await apiClient(for: accountID)
        let engine = SyncEngine(
            api: client,
            database: database,
            keyring: keyring,
            mutationCoordinator: acctEngine.mutationCoordinator,
            identityPublisher: identityCoordinator.publisher(for: accountID),
            now: now
        )
        await acctEngine.installSyncEngine(engine, environment: environment)
        return engine
    }

    nonisolated func wireRefreshHandler(on client: BitwardenAPIClient) async {
        await client.setRefreshHandler { [weak self] refreshedAccountID, lease in
            guard let self else {
                throw NetworkingError.accessTokenUnavailable
            }
            return try await self.refreshAccessGrant(accountID: refreshedAccountID, lease: lease)
        }
    }

    nonisolated func requireAccountRow(accountID: String) async throws -> AccountRow {
        do {
            guard let row = try await database.account(id: accountID) else {
                throw VaultCoreError.accountNotFound
            }
            return row
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    nonisolated func requireSessionRow(accountID: String) async throws -> AccountSessionRow {
        do {
            guard let row = try await database.session(accountID: accountID) else {
                throw VaultCoreError.notAuthenticated
            }
            return row
        } catch let error as VaultCoreError {
            throw error
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public nonisolated func isAccountUnlocked(accountID: String) async -> Bool {
        await keyring.isUnlocked(accountID: accountID)
    }

    public nonisolated func hasAnyUnlockedAccount() async -> Bool {
        let unlocked = await keyring.unlockedAccountIDs()
        return !unlocked.isEmpty
    }

    public nonisolated func isBiometricUnlockEnabled(accountID: String) async -> Bool {
        await keychain.isBiometricUnlockEnabled(accountID: accountID)
    }

    nonisolated func requireUnlocked(accountID: String) async throws {
        guard await keyring.isUnlocked(accountID: accountID) else {
            throw VaultCoreError.locked
        }
    }

    nonisolated func activeLease(for accountID: String) async throws -> AccountSessionLease {
        // Strictly refuse to issue or reuse a session lease for a locked account so actor
        // reentrancy across slow KDF or network awaits can never resurrect a revoked lease.
        guard let generation = await keyring.generation(for: accountID) else {
            throw VaultCoreError.locked
        }
        let engine = accountEngine(for: accountID)
        if let existing = await engine.currentSessionLease(),
           existing.generation == generation {
            return existing
        }
        let session = try await requireSessionRow(accountID: accountID)
        // Re-verify unlock generation after database await before registering the lease.
        guard let postGeneration = await keyring.generation(for: accountID),
              postGeneration == generation else {
            throw VaultCoreError.locked
        }
        let lease = AccountSessionLease(
            accountID: accountID,
            sessionID: session.sessionID,
            generation: postGeneration,
            issuedAt: now()
        )
        await engine.setSessionLease(lease)
        await authMiddleware.registerLease(accountID: accountID, lease: lease)
        return lease
    }
}
