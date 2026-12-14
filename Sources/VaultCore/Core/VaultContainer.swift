import Foundation
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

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
    /// When `true` (macOS signed production), `OpenVaultSSHBridge` LaunchAgent owns the Unix
    /// domain socket and reads `<AppGroup>/ssh/identities.bin`, so `OpenVaultCore.xpc` never
    /// binds a socket or cold-respawns after lock.
    public let useExternalSSHBridge: Bool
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
        useExternalSSHBridge: Bool = false,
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
        self.useExternalSSHBridge = useExternalSSHBridge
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
/// Conforms to `VaultCoreServicing` for both direct in-process consumption (iOS, unit tests)
/// and XPC RPC dispatch (`OpenVaultCore.xpc` on macOS).
public actor VaultContainer: VaultCoreServicing, VaultBackgroundLifecycle {
    // MARK: - Injected Dependencies

    let database: VaultDatabase
    let keyring: VaultKeyring
    let keychain: KeychainBridge
    let sessionTokenStore: any SessionTokenStoring
    let autoFillLease: LockFreeAutoFillLease
    let snapshotStore: AutoFillSnapshotStore?
    let sshIdentitySnapshotStore: SSHPublicIdentitySnapshotStore?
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

    /// Single per-account runtime table replacing all scattered per-account dictionaries
    /// (session FSM actor, leases, API clients, sync engines, search index DB handles,
    /// generation fences, SignalR push tasks/clients, and AutoFill access modes).
    var accountRuntimes: [String: AccountRuntime] = [:]

    var autoFillAccessMode: AutoFillAccessMode
    var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]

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

    /// Embedded SSH agent server state (and approval cache for external SSH bridge signing).
    var sshAgentServer: SSHAgentServer?
    let sshBridgeApprovalCache = SSHApprovalCache()
    var sshBridgeApprovalCacheSubscribed: Bool = false
    var sshAgentEnabled: Bool = false
    var sshAgentUseBitwardenCompatPath: Bool = false

    public func masterPasswordUnlockGeneration(for accountID: String) -> UInt64 {
        accountRuntimes[accountID]?.masterPasswordUnlockGeneration ?? 0
    }

    /// Returns or lazily creates the `AccountRuntime` entry for `accountID`.
    func withRuntime<T>(_ accountID: String, _ mutate: (inout AccountRuntime) -> T) -> T {
        if accountRuntimes[accountID] == nil {
            accountRuntimes[accountID] = AccountRuntime(accountID: accountID)
        }
        return mutate(&accountRuntimes[accountID]!)
    }

    /// Inspection helper verifying whether `accountID` currently has a live runtime entry.
    package func hasAccountRuntime(accountID: String) -> Bool {
        accountRuntimes[accountID] != nil
    }

    // MARK: - Initialization

    public init(
        database: VaultDatabase,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        sessionTokenStore: (any SessionTokenStoring)? = nil,
        autoFillLease: LockFreeAutoFillLease? = nil,
        snapshotStore: AutoFillSnapshotStore? = nil,
        sshIdentitySnapshotStore: SSHPublicIdentitySnapshotStore? = nil,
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
        self.sshIdentitySnapshotStore = sshIdentitySnapshotStore
        self.eventInbox = eventInbox
        self.writeOnlyBox = writeOnlyBox ?? AutoFillWriteOnlyBox(keychain: keychain)
        self.conditionalTicketStore = conditionalTicketStore
            ?? ConditionalPasskeyUpgradeTicketStore(keychain: keychain)
        self.identityPublisher = identityPublisher
        self.identityCoordinator = MultiAccountIdentityCoordinator(underlying: identityPublisher)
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
    /// the account's hardened `WebsiteIconFetcher` so the zero-network UI process never opens
    /// sockets or parses untrusted remote image containers.
    public func fetchWebsiteIcon(accountID: String, domain: String) async throws -> Data? {
        try await requireUnlocked(accountID: accountID)
        guard WebsiteIconFetcher.isAllowedDomain(domain) else {
            return nil
        }

        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try serverEnvironment(for: accountRow)

        // Re-verify unlocked state after suspending so concurrent lock/sign-out never
        // resurrects a zombie AccountRuntime or performs network fetches while locked.
        guard await keyring.isUnlocked(accountID: accountID) else {
            throw VaultCoreError.locked
        }

        let fetcher: WebsiteIconFetcher
        if let cached = accountRuntimes[accountID]?.iconFetcher, cached.environment == environment {
            fetcher = cached.fetcher
        } else {
            let created = websiteIconFetcherFactory(environment)
            let previousFetcher = withRuntime(accountID) { runtime -> WebsiteIconFetcher? in
                let old = runtime.iconFetcher?.fetcher
                runtime.iconFetcher = (environment: environment, fetcher: created)
                return old
            }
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

    deinit {
        for runtime in accountRuntimes.values {
            runtime.pushTask?.cancel()
        }
        for continuation in eventContinuations.values {
            continuation.finish()
        }
    }

    // MARK: - Event Stream

    public func events() async -> AsyncStream<VaultSessionEvent> {
        let subscriberID = UUID()
        let (stream, continuation) = AsyncStream<VaultSessionEvent>.makeStream()
        eventContinuations[subscriberID] = continuation
        continuation.onTermination = { [weak self] _ in
            Task { [weak self] in
                await self?.removeEventSubscriber(id: subscriberID)
            }
        }
        return stream
    }

    private func removeEventSubscriber(id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }

    func emit(_ event: VaultSessionEvent) {
        for continuation in eventContinuations.values {
            continuation.yield(event)
        }
    }

    // MARK: - Search Index & Metadata Cache Management

    func invalidateMetadataCache(accountID: String) {
        withRuntime(accountID) { $0.invalidateMetadata() }
    }

    func invalidateSummaryCache(accountID: String) {
        withRuntime(accountID) { $0.invalidateSearchIndex() }
    }

    func clearAllSummaryCaches() {
        for accountID in Array(accountRuntimes.keys) {
            accountRuntimes[accountID]?.invalidateSearchIndex()
        }
    }

    /// Inspection helper returning how many full `syncSearchIndex` passes ran for `accountID`.
    package func searchIndexFullSyncCount(accountID: String) -> Int {
        accountRuntimes[accountID]?.fullIndexSyncCount ?? 0
    }

    /// Inspection helper verifying whether a real-time SignalR push task is active for `accountID`.
    package func hasActivePushTask(accountID: String) -> Bool {
        accountRuntimes[accountID]?.pushTask != nil
    }

    /// Inspection helper verifying whether `accountID`'s `UserKey`-encrypted search index DB is open.
    package func hasOpenSearchIndexDatabase(accountID: String) -> Bool {
        accountRuntimes[accountID]?.searchIndexDatabase != nil
    }

    /// Returns (opening lazily if needed) the per-account `HKDF(UserKey)`-encrypted SQLCipher
    /// search index database for an unlocked account.
    func searchIndexDatabase(for accountID: String) async throws -> VaultSearchIndexDatabase {
        try await requireUnlocked(accountID: accountID)
        if let existing = accountRuntimes[accountID]?.searchIndexDatabase, await existing.isOpen {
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
        if let alreadyInstalled = accountRuntimes[accountID]?.searchIndexDatabase,
           await alreadyInstalled.isOpen {
            try? await opened.suspendAndClose()
            return alreadyInstalled
        }
        let previous = withRuntime(accountID) { runtime -> VaultSearchIndexDatabase? in
            let old = runtime.searchIndexDatabase
            runtime.searchIndexDatabase = opened
            return old
        }
        if let previous {
            try? await previous.suspendAndClose()
        }
        return opened
    }

    /// Atomically tears down all unlocked runtime resources for `accountID` (SignalR push,
    /// `UserKey` search index DB, metadata cache, session lease, and generation fences).
    func teardownRuntimeForLock(accountID: String) async {
        guard let detached = accountRuntimes[accountID]?.detachResourcesForLock() else { return }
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

        var detachedList: [AccountRuntime.DetachedLockResources] = []
        for accountID in Array(accountRuntimes.keys) {
            if let detached = accountRuntimes[accountID]?.detachResourcesForLock() {
                detachedList.append(detached)
            }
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

    /// Atomically tears down and removes the entire `AccountRuntime` on sign-out, deleting the
    /// derived per-account search index files from disk and returning any detached `SyncEngine`.
    func teardownAndRemoveRuntimeForSignOut(accountID: String) async -> SyncEngine? {
        var runtime = accountRuntimes.removeValue(forKey: accountID)
        let detached = runtime?.detachResourcesForSignOut()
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
    func closeAllSearchIndexDatabases() async {
        var openDBs: [VaultSearchIndexDatabase] = []
        for accountID in Array(accountRuntimes.keys) {
            if let db = accountRuntimes[accountID]?.searchIndexDatabase {
                accountRuntimes[accountID]?.searchIndexDatabase = nil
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
    /// creating its `AccountRuntime` lazily on first access.
    package func sessionActor(for accountID: String) -> AccountSessionActor {
        withRuntime(accountID) { $0.sessionActor }
    }

    func allKnownSessionAccountIDs() -> [String] {
        Array(accountRuntimes.keys)
    }

    /// Resolves the AutoFill access mode strictly scoped to `accountID`.
    ///
    /// Lookup order:
    /// 1. In-memory cache on `accountRuntimes[accountID]?.autoFillAccessMode`.
    /// 2. Persisted per-account preference `"autoFillAccessMode.\(accountID)"` in `app_preference`.
    /// 3. Legacy global `openvault.core.policy.v1.autoFillIndependentBiometric` fallback only when
    ///    no per-account preference keys exist yet in `app_preference`.
    /// 4. Container default `autoFillAccessMode` (`configuration.autoFillAccessMode`).
    package func autoFillAccessMode(for accountID: String) async -> AutoFillAccessMode {
        if let cached = accountRuntimes[accountID]?.autoFillAccessMode {
            return cached
        }
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let raw = try? await database.preferenceJSON(forKey: key),
           let data = raw.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(AutoFillAccessMode.self, from: data) {
            withRuntime(accountID) { $0.autoFillAccessMode = decoded }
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
        withRuntime(accountID) { $0.autoFillAccessMode = resolved }
        return resolved
    }

    func setAutoFillAccessMode(_ mode: AutoFillAccessMode, for accountID: String) async {
        withRuntime(accountID) { $0.autoFillAccessMode = mode }
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let encoded = try? JSONEncoder().encode(mode),
           let json = String(data: encoded, encoding: .utf8) {
            try? await database.setPreferenceJSON(json, forKey: key, at: now())
        }
    }

    func resetAutoFillAccessModeOnSignOut(for accountID: String) async {
        accountRuntimes[accountID]?.autoFillAccessMode = nil
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let encoded = try? JSONEncoder().encode(configuration.autoFillAccessMode),
           let json = String(data: encoded, encoding: .utf8) {
            try? await database.setPreferenceJSON(json, forKey: key, at: now())
        }
    }

    // MARK: - Background Lifecycle

    public func suspendForBackground() async throws {
        stopAllRealtimePush()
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
        for (accountID, runtime) in accountRuntimes {
            if let lease = runtime.sessionLease,
               await keyring.isUnlocked(accountID: accountID) {
                startRealtimePushIfEnabled(accountID: accountID, lease: lease)
            }
        }
    }

    // MARK: - Shared Account & Client Resolution Helpers

    func makeServerEnvironment(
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

    func serverEnvironment(for accountRow: AccountRow) throws -> ServerEnvironment {
        guard let serverURL = accountRow.serverURL, !serverURL.isEmpty else {
            throw VaultCoreError.invalidInput("Account is missing a server URL.")
        }
        return try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL
        )
    }

    func apiClient(for accountID: String) async throws -> BitwardenAPIClient {
        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try serverEnvironment(for: accountRow)

        if let cached = accountRuntimes[accountID]?.apiClient, cached.environment == environment {
            return cached.client
        }

        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)
        withRuntime(accountID) { runtime in
            runtime.apiClient = (environment, client)
            runtime.syncEngine = nil
        }
        return client
    }

    func syncEngine(for accountID: String) async throws -> SyncEngine {
        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try serverEnvironment(for: accountRow)

        if let cached = accountRuntimes[accountID]?.syncEngine, cached.environment == environment {
            return cached.engine
        }

        let client = try await apiClient(for: accountID)
        let engine = SyncEngine(
            api: client,
            database: database,
            keyring: keyring,
            mutationCoordinator: mutationCoordinator,
            identityPublisher: identityCoordinator.publisher(for: accountID),
            now: now
        )
        withRuntime(accountID) { $0.syncEngine = (environment, engine) }
        return engine
    }

    func wireRefreshHandler(on client: BitwardenAPIClient) async {
        await client.setRefreshHandler { [weak self] refreshedAccountID, lease in
            guard let self else {
                throw NetworkingError.accessTokenUnavailable
            }
            return try await self.refreshAccessGrant(accountID: refreshedAccountID, lease: lease)
        }
    }

    func requireAccountRow(accountID: String) async throws -> AccountRow {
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

    func requireSessionRow(accountID: String) async throws -> AccountSessionRow {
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

    public func isAccountUnlocked(accountID: String) async -> Bool {
        await keyring.isUnlocked(accountID: accountID)
    }

    public func hasAnyUnlockedAccount() async -> Bool {
        let unlocked = await keyring.unlockedAccountIDs()
        return !unlocked.isEmpty
    }

    public func isBiometricUnlockEnabled(accountID: String) async -> Bool {
        await keychain.isBiometricUnlockEnabled(accountID: accountID)
    }

    func requireUnlocked(accountID: String) async throws {
        guard await keyring.isUnlocked(accountID: accountID) else {
            throw VaultCoreError.locked
        }
    }

    func activeLease(for accountID: String) async throws -> AccountSessionLease {
        // Strictly refuse to issue or reuse a session lease for a locked account so actor
        // reentrancy across slow KDF or network awaits can never resurrect a revoked lease.
        guard let generation = await keyring.generation(for: accountID) else {
            throw VaultCoreError.locked
        }
        if let existing = accountRuntimes[accountID]?.sessionLease,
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
        withRuntime(accountID) { $0.sessionLease = lease }
        await authMiddleware.registerLease(accountID: accountID, lease: lease)
        return lease
    }
}
