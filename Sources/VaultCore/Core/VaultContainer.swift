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
    let now: @Sendable () -> Date

    // MARK: - Actor State

    internal let computePool = NonCooperativeWorkerPool()
    private var sessionActors: [String: AccountSessionActor] = [:]

    var autoFillAccessMode: AutoFillAccessMode
    var autoFillAccessModesByAccount: [String: AutoFillAccessMode] = [:]
    var eventContinuations: [UUID: AsyncStream<VaultSessionEvent>.Continuation] = [:]
    var sessionLeases: [String: AccountSessionLease] = [:]
    var apiClients: [String: (environment: ServerEnvironment, client: BitwardenAPIClient)] = [:]
    var syncEngines: [String: (environment: ServerEnvironment, engine: SyncEngine)] = [:]

    /// Pre-folded UI-safe search index entry derived from `CipherSummary`.
    struct FoldedSearchSummary: Sendable {
        let summary: CipherSummary
        let foldedName: String
        let foldedSubtitle: String
        let foldedDomains: [String]
        let foldedIconDomain: String
    }

    /// Cached decrypted folder, organization, and collection metadata per unlocked account.
    struct SnapshotMetadataCache: Sendable {
        let folders: [FolderSummary]
        let organizations: [OrganizationSummary]
        let collections: [CollectionSummary]
    }

    /// In-memory UI-safe summary cache (`VaultScope.all`) per unlocked account.
    /// Strictly cleared on lock, sign-out, and mutated/invalidated via generation tokens.
    var summaryCache: [String: [CipherSummary]] = [:]
    var searchIndexCache: [String: [FoldedSearchSummary]] = [:]
    var metadataCache: [String: SnapshotMetadataCache] = [:]
    var summaryCacheGenerations: [String: UInt64] = [:]
    var summaryCacheFullBuildCounts: [String: Int] = [:]

    /// Embedded SSH agent server state (and approval cache for external SSH bridge signing).
    var sshAgentServer: SSHAgentServer?
    let sshBridgeApprovalCache = SSHApprovalCache()
    var sshBridgeApprovalCacheSubscribed: Bool = false
    var sshAgentEnabled: Bool = false
    var sshAgentUseBitwardenCompatPath: Bool = false
    /// Monotonic counter incremented exclusively by `unlockWithMasterPassword` per account
    /// so locked-vault SSH approval fallback can verify a fresh master-password unlock occurred.
    var masterPasswordUnlockGenerations: [String: UInt64] = [:]

    public func masterPasswordUnlockGeneration(for accountID: String) -> UInt64 {
        masterPasswordUnlockGenerations[accountID] ?? 0
    }

    /// Per-account `HKDF(UserKey)`-encrypted derived SQLCipher search index databases
    /// (`index-<acctTag>.sqlite`). Opened strictly while the account is unlocked, closed on lock
    /// or background suspension, and deleted on sign-out.
    var searchIndexDatabases: [String: VaultSearchIndexDatabase] = [:]

    /// Active SignalR push listeners per unlocked account.
    var pushTasks: [String: Task<Void, Never>] = [:]
    var signalRClients: [String: SignalRClient] = [:]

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
        self.now = now
    }

    deinit {
        for task in pushTasks.values {
            task.cancel()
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

    // MARK: - Summary Cache Management

    func invalidateMetadataCache(accountID: String) {
        metadataCache.removeValue(forKey: accountID)
        summaryCacheGenerations[accountID] = (summaryCacheGenerations[accountID] ?? 0) &+ 1
    }

    func invalidateSummaryCache(accountID: String) {
        summaryCache.removeValue(forKey: accountID)
        searchIndexCache.removeValue(forKey: accountID)
        metadataCache.removeValue(forKey: accountID)
        summaryCacheGenerations[accountID] = (summaryCacheGenerations[accountID] ?? 0) &+ 1
    }

    func clearAllSummaryCaches() {
        let keys = Set(summaryCache.keys)
            .union(searchIndexCache.keys)
            .union(metadataCache.keys)
            .union(summaryCacheGenerations.keys)
        summaryCache.removeAll(keepingCapacity: false)
        searchIndexCache.removeAll(keepingCapacity: false)
        metadataCache.removeAll(keepingCapacity: false)
        for accountID in keys {
            summaryCacheGenerations[accountID] = (summaryCacheGenerations[accountID] ?? 0) &+ 1
        }
    }

    /// Inspection helper verifying whether `summaryCache` currently holds entries for `accountID`.
    package func hasCachedSummaries(accountID: String) -> Bool {
        summaryCache[accountID] != nil
    }

    /// Inspection helper returning how many full O(N) summary cache builds ran for `accountID`.
    package func summaryCacheBuildCount(accountID: String) -> Int {
        summaryCacheFullBuildCounts[accountID] ?? 0
    }

    /// Inspection helper verifying whether a real-time SignalR push task is active for `accountID`.
    package func hasActivePushTask(accountID: String) -> Bool {
        pushTasks[accountID] != nil
    }

    /// Inspection helper verifying whether `accountID`'s `UserKey`-encrypted search index DB is open.
    package func hasOpenSearchIndexDatabase(accountID: String) -> Bool {
        searchIndexDatabases[accountID] != nil
    }

    /// Returns (opening lazily if needed) the per-account `HKDF(UserKey)`-encrypted SQLCipher
    /// search index database for an unlocked account.
    func searchIndexDatabase(for accountID: String) async throws -> VaultSearchIndexDatabase {
        try await requireUnlocked(accountID: accountID)
        if let existing = searchIndexDatabases[accountID], await existing.isOpen {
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
        if let previous = searchIndexDatabases.removeValue(forKey: accountID) {
            try? await previous.suspendAndClose()
        }
        searchIndexDatabases[accountID] = opened
        return opened
    }

    /// Closes and releases `accountID`'s `UserKey`-encrypted search index database handle.
    func closeSearchIndexDatabase(accountID: String) async {
        if let indexDB = searchIndexDatabases.removeValue(forKey: accountID) {
            try? await indexDB.suspendAndClose()
        }
    }

    /// Closes and releases all open `UserKey`-encrypted search index database handles.
    func closeAllSearchIndexDatabases() async {
        let openDBs = Array(searchIndexDatabases.values)
        searchIndexDatabases.removeAll(keepingCapacity: false)
        for indexDB in openDBs {
            try? await indexDB.suspendAndClose()
        }
    }

    /// Closes and permanently deletes `accountID`'s derived search index files from disk (sign-out).
    func deleteSearchIndexDatabase(accountID: String) async {
        await closeSearchIndexDatabase(accountID: accountID)
        if let dir = database.searchIndexDirectoryURL {
            VaultSearchIndexDatabase.removeFiles(for: accountID, in: dir)
        }
    }

    // MARK: - Per-Account Session FSM & AutoFill Access Mode

    static let autoFillAccessModePreferenceKeyPrefix = "autoFillAccessMode."

    static func autoFillAccessModePreferenceKey(for accountID: String) -> String {
        "\(autoFillAccessModePreferenceKeyPrefix)\(accountID)"
    }

    /// Returns the dedicated per-account finite-state-machine actor for `accountID`,
    /// creating it lazily on first access.
    package func sessionActor(for accountID: String) -> AccountSessionActor {
        if let existing = sessionActors[accountID] {
            return existing
        }
        let actor = AccountSessionActor(accountID: accountID)
        sessionActors[accountID] = actor
        return actor
    }

    func allKnownSessionAccountIDs() -> [String] {
        Array(sessionActors.keys)
    }

    /// Resolves the AutoFill access mode strictly scoped to `accountID`.
    ///
    /// Lookup order:
    /// 1. In-memory cache `autoFillAccessModesByAccount[accountID]`.
    /// 2. Persisted per-account preference `"autoFillAccessMode.\(accountID)"` in `app_preference`.
    /// 3. Legacy global `openvault.core.policy.v1.autoFillIndependentBiometric` fallback only when
    ///    no per-account preference keys exist yet in `app_preference`.
    /// 4. Container default `autoFillAccessMode` (`configuration.autoFillAccessMode`).
    package func autoFillAccessMode(for accountID: String) async -> AutoFillAccessMode {
        if let cached = autoFillAccessModesByAccount[accountID] {
            return cached
        }
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let raw = try? await database.preferenceJSON(forKey: key),
           let data = raw.data(using: .utf8),
           let decoded = try? JSONDecoder().decode(AutoFillAccessMode.self, from: data) {
            autoFillAccessModesByAccount[accountID] = decoded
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
        autoFillAccessModesByAccount[accountID] = resolved
        return resolved
    }

    func setAutoFillAccessMode(_ mode: AutoFillAccessMode, for accountID: String) async {
        autoFillAccessModesByAccount[accountID] = mode
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        if let encoded = try? JSONEncoder().encode(mode),
           let json = String(data: encoded, encoding: .utf8) {
            try? await database.setPreferenceJSON(json, forKey: key, at: now())
        }
    }

    func resetAutoFillAccessModeOnSignOut(for accountID: String) async {
        autoFillAccessModesByAccount.removeValue(forKey: accountID)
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
        for (accountID, lease) in sessionLeases {
            if await keyring.isUnlocked(accountID: accountID) {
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

        if let cached = apiClients[accountID], cached.environment == environment {
            return cached.client
        }

        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)
        apiClients[accountID] = (environment, client)
        syncEngines.removeValue(forKey: accountID)
        return client
    }

    func syncEngine(for accountID: String) async throws -> SyncEngine {
        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try serverEnvironment(for: accountRow)

        if let cached = syncEngines[accountID], cached.environment == environment {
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
        syncEngines[accountID] = (environment, engine)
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
        if let existing = sessionLeases[accountID] {
            return existing
        }
        let session = try await requireSessionRow(accountID: accountID)
        let generation = await keyring.generation(for: accountID) ?? 0
        let lease = AccountSessionLease(
            accountID: accountID,
            sessionID: session.sessionID,
            generation: generation,
            issuedAt: now()
        )
        sessionLeases[accountID] = lease
        await authMiddleware.registerLease(accountID: accountID, lease: lease)
        return lease
    }
}
