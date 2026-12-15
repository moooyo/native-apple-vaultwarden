import Darwin
import Foundation
import os
import VaultPrimitives
import VaultAutoFillEngine
import VaultCoreAPI

/// Shared stateless security & cryptographic utility helpers used across `VaultCore` services.
enum VaultCoreHelpers {
    /// Creates an owner-only (`0o600`), non-symlink temporary file (`O_EXCL | O_NOFOLLOW | O_CLOEXEC`)
    /// with `NSFileProtectionComplete` on iOS.
    static func createPrivateAttachmentTempFile(prefix: String) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased()).tmp", isDirectory: false)
        let fd = Darwin.open(
            url.path,
            O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0o600
        )
        guard fd >= 0 else {
            throw VaultCoreError.storage("Unable to create temporary file for attachment processing.")
        }
        _ = Darwin.close(fd)
        #if os(iOS)
        do {
            try FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: url.path)
        } catch {
            try? FileManager.default.removeItem(at: url)
            throw VaultCoreError.storage("Could not protect the temporary encrypted file.")
        }
        #endif
        return url
    }

    /// Validates and builds `KdfParameters` from raw Bitwarden wire integers.
    static func makeKdfParameters(
        kdfTypeRaw: Int,
        iterations: Int,
        memory: Int?,
        parallelism: Int?
    ) throws -> KdfParameters {
        guard let kdfType = KdfType(rawValue: kdfTypeRaw) else {
            throw VaultCoreError.crypto("Unsupported KDF type \(kdfTypeRaw).")
        }
        let parameters: KdfParameters
        switch kdfType {
        case .pbkdf2:
            parameters = .pbkdf2(iterations: iterations)
        case .argon2id:
            guard let memory, let parallelism else {
                throw VaultCoreError.crypto("Missing Argon2id memory or parallelism parameters.")
            }
            parameters = .argon2id(
                iterations: iterations,
                memoryMiB: memory,
                parallelism: parallelism
            )
        }
        do {
            try KDF.validate(parameters)
        } catch {
            throw VaultCoreError.crypto("Invalid KDF parameters: \(error)")
        }
        return parameters
    }

    /// Extracts the `sub` claim from a JWT access token without verifying its signature
    /// (used strictly as a fallback when `/api/accounts/profile` returns 404).
    static func extractJWTSubject(from token: String) -> String? {
        let parts = token.split(separator: ".")
        guard parts.count >= 2,
              let payloadData = Base64URL.decode(String(parts[1])),
              let json = try? JSONSerialization.jsonObject(with: payloadData) as? [String: Any],
              let sub = json["sub"] as? String,
              !sub.isEmpty else {
            return nil
        }
        return sub
    }
}

/// Global coordinator serializing `CorePolicySnapshot` mutations and provider policy publication.
final class CorePolicyCoordinator: Sendable {
    private let gate = VaultMutationCoordinator()

    func run<T: Sendable>(_ operation: @Sendable () async throws -> T) async throws -> T {
        try await gate.run(operation)
    }
}

/// Source-compatible alias preserving `VaultContainer` naming across host apps and tests.
public typealias VaultContainer = VaultHub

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
    public let allowLoopbackHTTPPort: Int?
    public let sshAgentSocketPath: String
    public let sshAgentCompatSocketPath: String?
    public let autoFillAccessMode: AutoFillAccessMode
    public let autoFillLeaseLifetime: TimeInterval?
    public let maximumSendFileBytes: Int
    public let generatorHistoryLimit: Int
    public let projectionDebounceDelay: Duration

    public init(
        deviceMetadata: DeviceMetadata = VaultContainerConfiguration.defaultDeviceMetadata(),
        allowLoopbackHTTPPort: Int? = nil,
        sshAgentSocketPath: String = VaultContainerConfiguration.defaultSSHAgentSocketPath(),
        sshAgentCompatSocketPath: String? = nil,
        autoFillAccessMode: AutoFillAccessMode = .activeAppSession,
        autoFillLeaseLifetime: TimeInterval? = 3600,
        maximumSendFileBytes: Int = 100 * 1_024 * 1_024,
        generatorHistoryLimit: Int = 100,
        projectionDebounceDelay: Duration = .zero
    ) {
        self.deviceMetadata = deviceMetadata
        self.allowLoopbackHTTPPort = allowLoopbackHTTPPort
        self.sshAgentSocketPath = sshAgentSocketPath
        self.sshAgentCompatSocketPath = sshAgentCompatSocketPath
        self.autoFillAccessMode = autoFillAccessMode
        self.autoFillLeaseLifetime = autoFillLeaseLifetime
        self.maximumSendFileBytes = maximumSendFileBytes
        self.generatorHistoryLimit = max(1, generatorHistoryLimit)
        self.projectionDebounceDelay = projectionDebounceDelay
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

/// Lock-free, Sendable cross-account domain router composing cryptographic keyring, SQLite
/// storage, security bridge, Bitwarden/Vaultwarden REST networking, synchronization, transfer,
/// and SSH agent services, dispatching per-account state onto isolated `AccountRuntime` actors.
///
/// Conforms to `VaultCoreServicing` for unified in-process consumption across macOS, iOS, iPadOS,
/// and automated test suites.
public final class VaultHub: VaultCoreServicing, VaultBackgroundLifecycle, Sendable {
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
    let authMiddleware: AuthMiddleware
    let configuration: VaultContainerConfiguration
    let apiClientFactory: VaultAPIClientFactory
    let policyCoordinator = CorePolicyCoordinator()
    let now: @Sendable () -> Date

    // MARK: - Extracted Domain Services

    internal let computePool = NonCooperativeWorkerPool()
    let sshAgentController: SSHAgentController
    let sendService: SendService

    // MARK: - Registry & Event Stream

    /// Unified per-account registry owning `AccountRuntime` instances (including their inline
    /// session FSM), reference-counted safe eviction on sign-out, and the `lockAll()` barrier.
    package let sessionRegistry = AccountSessionRegistry()
    private let eventsLock = OSAllocatedUnfairLock<[UUID: AsyncStream<VaultSessionEvent>.Continuation]>(initialState: [:])

    public func masterPasswordUnlockGeneration(for accountID: String) async -> UInt64 {
        guard let engine = existingAccountEngine(for: accountID) else { return 0 }
        return await engine.currentMasterPasswordUnlockGeneration()
    }

    /// Returns or lazily creates the isolated `AccountRuntime` actor for `accountID`.
    public func accountEngine(for accountID: String) -> AccountRuntime {
        sessionRegistry.engine(for: accountID)
    }

    func existingAccountEngine(for accountID: String) -> AccountRuntime? {
        sessionRegistry.existingEngine(for: accountID)
    }

    func allAccountEngines() -> [AccountRuntime] {
        sessionRegistry.allEngines()
    }

    /// Inspection helper returning the per-account `DerivedProjectionRefresher` if registered
    /// without lazily creating an unpinned `AccountRuntime` entry.
    func projectionRefresher(for accountID: String) -> DerivedProjectionRefresher? {
        existingAccountEngine(for: accountID)?.projectionRefresher
    }

    /// Pins `accountID`'s existing `AccountRuntime` across `body`, throwing `.locked` if absent.
    func withPinnedEngineIfPresent<T: Sendable>(
        for accountID: String,
        _ body: @Sendable (AccountRuntime) async throws -> T
    ) async throws -> T {
        guard let result = try await sessionRegistry.withEngineIfPresent(for: accountID, body) else {
            throw VaultCoreError.locked
        }
        return result
    }

    /// Inspection helper verifying whether `accountID` currently has a live `AccountRuntime` entry.
    package func hasAccountRuntime(accountID: String) -> Bool {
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
        self.eventInbox = eventInbox
        self.writeOnlyBox = writeOnlyBox ?? AutoFillWriteOnlyBox(keychain: keychain)
        self.conditionalTicketStore = conditionalTicketStore
            ?? ConditionalPasskeyUpgradeTicketStore(keychain: keychain)
        self.identityPublisher = identityPublisher
        let registry = self.sessionRegistry
        self.identityCoordinator = MultiAccountIdentityCoordinator(
            underlying: identityPublisher,
            coldLaunchSeedProvider: { [database] in
                try await database.loadAllPublishedCredentialIdentities()
            },
            onAccountIdentitiesCommitted: { [database, now, registry] accountID, identities, lease in
                guard let lease,
                      lease.accountID == accountID,
                      registry.existingEngine(for: accountID)?.matchesActiveLease(lease) == true else {
                    throw VaultCoreError.locked
                }
                try await database.inTransaction { db in
                    guard registry.existingEngine(for: accountID)?.matchesActiveLease(lease) == true,
                          try db.session(accountID: accountID)?.sessionID == lease.sessionID else {
                        throw VaultCoreError.locked
                    }
                    try db.savePublishedCredentialIdentities(accountID: accountID, identities: identities, at: now())
                }
            },
            onAccountIdentitiesCleared: { [database] accountID in
                try await database.clearPublishedCredentialIdentities(accountID: accountID)
            },
            onAllIdentitiesCleared: { [database] in
                try await database.inTransaction { db in
                    try db.clearAllPublishedCredentialIdentities()
                }
            }
        )
        self.authMiddleware = authMiddleware
        self.configuration = configuration
        let resolvedFactory: VaultAPIClientFactory = apiClientFactory ?? { environment, auth in
            BitwardenAPIClient(
                environment: environment,
                transport: HTTPTransport(environment: environment),
                authMiddleware: auth
            )
        }
        self.apiClientFactory = resolvedFactory
        self.now = now
        self.sshAgentController = SSHAgentController(
            database: database,
            keyring: keyring,
            prompter: sshApprovalPrompter,
            socketPath: configuration.sshAgentSocketPath,
            compatSocketPath: configuration.sshAgentCompatSocketPath
        )
        self.sendService = SendService(
            keyring: keyring,
            computePool: self.computePool,
            maximumSendFileBytes: configuration.maximumSendFileBytes
        )
    }

    deinit {
        sessionRegistry.removeAll()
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

    public func events() async -> AsyncStream<VaultSessionEvent> {
        let subscriberID = UUID()
        let (stream, continuation) = AsyncStream<VaultSessionEvent>.makeStream()
        eventsLock.withLock { $0[subscriberID] = continuation }
        continuation.onTermination = { [weak self] _ in
            self?.removeEventSubscriber(id: subscriberID)
        }
        return stream
    }

    private func removeEventSubscriber(id: UUID) {
        _ = eventsLock.withLock { $0.removeValue(forKey: id) }
    }

    func emit(_ event: VaultSessionEvent) {
        let continuations = eventsLock.withLock { Array($0.values) }
        for continuation in continuations {
            continuation.yield(event)
        }
    }

    // MARK: - Search Index & Metadata Cache Management

    func invalidateMetadataCache(accountID: String) async {
        await existingAccountEngine(for: accountID)?.invalidateMetadata()
    }

    func invalidateSummaryCache(accountID: String) async {
        await existingAccountEngine(for: accountID)?.invalidateSearchIndex()
    }

    func clearAllSummaryCaches() async {
        for engine in allAccountEngines() {
            await engine.invalidateSearchIndex()
        }
    }

    /// Inspection helper returning how many full `syncSearchIndex` passes ran for `accountID`.
    package func searchIndexFullSyncCount(accountID: String) async -> Int {
        guard let engine = existingAccountEngine(for: accountID) else { return 0 }
        return await engine.currentFullIndexSyncCount()
    }

    /// Inspection helper verifying whether `accountID` currently holds a loaded in-memory index.
    package func hasLoadedInMemoryIndex(accountID: String) async -> Bool {
        guard let engine = existingAccountEngine(for: accountID) else { return false }
        return await engine.hasLoadedInMemoryIndex()
    }

    /// Atomically tears down all unlocked runtime resources for `engine` (in-memory
    /// summary/search index, Send ciphertext cache, and metadata cache).
    func teardownRuntimeForLock(engine: AccountRuntime) async {
        await sendService.clearCache(accountID: engine.accountID)
        await engine.clearResourcesForLock()
    }

    /// Atomically tears down unlocked runtime resources across every tracked account.
    func teardownAllRuntimesForLock(engines: [AccountRuntime]) async {
        await sendService.clearAllCaches()

        var seen = Set<String>()
        for engine in engines {
            seen.insert(engine.accountID)
            await engine.clearResourcesForLock()
        }
        for engine in allAccountEngines() where !seen.contains(engine.accountID) {
            await engine.clearResourcesForLock()
        }
    }

    /// Atomically tears down `engine`'s runtime resources on sign-out without prematurely
    /// removing it from `sessionRegistry` (safe eviction occurs on unpin once signed out and idle).
    func teardownRuntimeForSignOut(engine: AccountRuntime) async -> SyncEngine? {
        let accountID = engine.accountID
        await sendService.clearCache(accountID: accountID)
        let detached = await engine.detachResourcesForSignOut()
        return detached.syncEngine
    }

    // MARK: - Per-Account Session FSM & AutoFill Access Mode

    static let autoFillAccessModePreferenceKeyPrefix = "autoFillAccessMode."

    static func autoFillAccessModePreferenceKey(for accountID: String) -> String {
        "\(autoFillAccessModePreferenceKeyPrefix)\(accountID)"
    }

    /// Resolves the AutoFill access mode strictly scoped to `accountID`.
    package func autoFillAccessMode(for accountID: String) async -> AutoFillAccessMode {
        if let engine = existingAccountEngine(for: accountID),
           let cached = await engine.currentAutoFillAccessMode() {
            return cached
        }
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        do {
            guard let raw = try await database.preferenceJSON(forKey: key) else { return configuration.autoFillAccessMode }
            let mode = try JSONDecoder().decode(AutoFillAccessMode.self, from: Data(raw.utf8))
            await existingAccountEngine(for: accountID)?.setAutoFillAccessMode(mode)
            return mode
        } catch {
            return .activeAppSession
        }
    }

    func setAutoFillAccessMode(_ mode: AutoFillAccessMode, for accountID: String) async throws {
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        let json = String(decoding: try JSONEncoder().encode(mode), as: UTF8.self)
        try await database.setPreferenceJSON(json, forKey: key, at: now())
        await existingAccountEngine(for: accountID)?.setAutoFillAccessMode(mode)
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
        do {
            try await database.suspendAndClose()
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    public func resumeFromBackground() async throws {
        do {
            try await database.reopen()
        } catch {
            throw VaultCoreError.map(error)
        }

        await sendService.clearAllCaches()

        // Renew session leases for any accounts that remained unlocked across backgrounding.
        for id in sessionRegistry.allAccountIDs().sorted() {
            _ = try await sessionRegistry.withEngineIfPresent(for: id) { engine in
                await engine.syncSupervisor.cancelAll(throwing: VaultCoreError.locked)
                await engine.invalidateSearchIndex()
                try await engine.runSerializedTransition(cancellable: false) { [self] epoch in
                    guard let old = engine.currentLeaseSync(),
                          await keyring.isUnlocked(accountID: id),
                          try await database.session(accountID: id)?.sessionID == old.sessionID else { return }
                    let generation = try await keyring.renewGeneration(accountID: id, expected: old.generation)
                    let lease = AccountSessionLease(
                        accountID: id,
                        sessionID: old.sessionID,
                        generation: generation,
                        issuedAt: now()
                    )
                    try await engine.installLease(lease, epoch: epoch)
                    await engine.clearInMemoryIndex()
                    await sendService.clearCache(accountID: id)
                    await authMiddleware.registerLease(accountID: id, lease: lease)
                }
            }
        }
    }

    // MARK: - Per-Account Custom HTTP Headers (e.g. Cloudflare Access)

    /// Returns the redacted per-account custom HTTP header names for UI display
    /// (header values remain strictly inside Core's private Keychain).
    public func homelabNetworkConfig(accountID: String) async throws -> HomelabNetworkConfig {
        _ = try await requireAccountRow(accountID: accountID)
        let secrets = (try await sessionTokenStore.homelabSecrets(accountID: accountID)) ?? HomelabSecretBundle()
        return HomelabNetworkConfig(
            customHeaderNames: secrets.customHeaders.keys.sorted()
        )
    }

    /// Validates, persists, and live-applies per-account custom HTTP headers in Core's private
    /// Keychain, then recycles the account's cached network clients.
    public func updateHomelabNetworkConfig(
        accountID: String,
        patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig {
        let session = try await requireSessionRow(accountID: accountID)
        return try await sessionRegistry.withEngine(for: accountID, createIfMissing: true) { runtime in
            try await runtime.localCommitGate.run { [self] in
                try await applyNetworkPatch(accountID: accountID, session: session, patch: patch, runtime: runtime)
            }
        }
    }

    private func applyNetworkPatch(
        accountID: String, session: AccountSessionRow, patch: HomelabNetworkConfigPatch, runtime: AccountRuntime
    ) async throws -> HomelabNetworkConfig {
        guard try await database.session(accountID: accountID)?.sessionID == session.sessionID else {
            throw VaultCoreError.notAuthenticated
        }
        let accountRow = try await requireAccountRow(accountID: accountID)
        guard let serverURL = accountRow.serverURL, !serverURL.isEmpty else {
            throw VaultCoreError.invalidInput("Account is missing a server URL.")
        }

        let existingSecrets = (try await sessionTokenStore.homelabSecrets(accountID: accountID)) ?? HomelabSecretBundle()
        let nextHeaders: [String: String]
        if let patchedHeaders = patch.customHeaders {
            var sanitized: [String: String] = [:]
            for (rawKey, rawValue) in patchedHeaders {
                let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
                let value = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !key.isEmpty else { continue }
                let lower = key.lowercased()
                if ServerEnvironment.forbiddenCustomHeaderNames.contains(lower) {
                    throw VaultCoreError.invalidInput("Custom header '\(key)' cannot override reserved HTTP headers.")
                }
                sanitized[key] = value
            }
            nextHeaders = sanitized
        } else {
            nextHeaders = existingSecrets.customHeaders
        }

        let nextSecrets = HomelabSecretBundle(customHeaders: nextHeaders)

        // Validate the assembled ServerEnvironment BEFORE persisting anything.
        _ = try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL,
            customHeaders: nextSecrets.customHeaders
        )

        try await sessionTokenStore.setHomelabSecrets(nextSecrets.isEmpty ? nil : nextSecrets, accountID: accountID)

        // Recycle cached network clients.
        await runtime.invalidateNetworkClients()

        return HomelabNetworkConfig(
            customHeaderNames: nextSecrets.customHeaders.keys.sorted()
        )
    }

    // MARK: - Shared Account & Client Resolution Helpers

    func makeServerEnvironment(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        customHeaders: [String: String] = [:]
    ) throws -> ServerEnvironment {
        let trimmedBase = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedBase.isEmpty, let base = URL(string: trimmedBase) else {
            throw VaultCoreError.invalidInput("Invalid server URL.")
        }

        func parseOptionalURL(_ raw: String?, label: String) throws -> URL? {
            guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
                return nil
            }
            guard let url = URL(string: trimmed) else {
                throw VaultCoreError.invalidInput("Invalid \(label).")
            }
            return url
        }

        let parsedIdentity = try parseOptionalURL(identityURL, label: "identity URL")
        let parsedAPI = try parseOptionalURL(apiURL, label: "API URL")

        do {
            return try ServerEnvironment(
                baseURL: base,
                identityURL: parsedIdentity,
                apiURL: parsedAPI,
                allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
                customHeaders: customHeaders
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    func serverEnvironment(for accountRow: AccountRow) async throws -> ServerEnvironment {
        guard let serverURL = accountRow.serverURL, !serverURL.isEmpty else {
            throw VaultCoreError.invalidInput("Account is missing a server URL.")
        }
        let secrets = (try await sessionTokenStore.homelabSecrets(accountID: accountRow.id)) ?? HomelabSecretBundle()
        guard let current = try await database.account(id: accountRow.id),
              current.serverURL == accountRow.serverURL, current.identityURL == accountRow.identityURL,
              current.apiURL == accountRow.apiURL else { throw VaultCoreError.notAuthenticated }
        return try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL,
            customHeaders: secrets.customHeaders
        )
    }

    func apiClient(for accountID: String) async throws -> BitwardenAPIClient {
        // Pin the runtime before any suspension. A delayed route lookup
        // cannot install a client into a replacement runtime after relocation.
        try await withPinnedEngineIfPresent(for: accountID) { engine in
            let accountRow = try await self.requireAccountRow(accountID: accountID)
            let environment = try await self.serverEnvironment(for: accountRow)

            if let cached = await engine.currentAPIClient(for: environment) {
                return cached
            }

            let client = self.apiClientFactory(environment, self.authMiddleware)
            await self.wireRefreshHandler(on: client)
            return try await engine.installClientIfAbsent(client, environment: environment)
        }
    }

    func syncEngine(for accountID: String) async throws -> SyncEngine {
        try await withPinnedEngineIfPresent(for: accountID) { acctEngine in
            let subject = try? await self.database.remoteUserID(for: accountID)
            let accountRow = try await self.requireAccountRow(accountID: accountID)
            let environment = try await self.serverEnvironment(for: accountRow)

            if let cached = await acctEngine.currentSyncEngine(for: environment) {
                return cached
            }

            let client = try await self.apiClient(for: accountID)
            let engine = SyncEngine(
                api: client,
                database: self.database,
                keyring: self.keyring,
                mutationCoordinator: acctEngine.localCommitGate,
                identityCoordinator: self.identityCoordinator,
                publishIdentitiesOnPull: false,
                boundSubject: subject,
                accountID: accountID,
                hostGate: acctEngine.syncGate,
                supervisor: acctEngine.syncSupervisor,
                sessionValidator: { [weak self] lease in
                    guard let self else { return false }
                    return await self.isLeaseActive(lease)
                },
                now: self.now
            )
            return try await acctEngine.installSyncEngine(engine, environment: environment)
        }
    }

    func wireRefreshHandler(on client: BitwardenAPIClient) async {
        client.setRefreshHandler { [weak self] refreshedAccountID, lease in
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

    func currentLeaseSync(for accountID: String) -> AccountSessionLease? {
        existingAccountEngine(for: accountID)?.currentLeaseSync()
    }

    func isLeaseActiveSync(_ lease: AccountSessionLease) -> Bool {
        existingAccountEngine(for: lease.accountID)?.matchesActiveLease(lease) == true
    }

    func isLeaseActive(_ lease: AccountSessionLease) async -> Bool {
        isLeaseActiveSync(lease)
    }

    func requireActiveLease(_ lease: AccountSessionLease) async throws {
        guard isLeaseActiveSync(lease) else { throw VaultCoreError.locked }
    }

    /// Non-mutating O(1) active lease lookup reading `AccountRuntime`'s atomic shadow
    /// and verifying keyring generation consistency. Never lazily mints or resurrects a lease.
    func activeLease(for accountID: String) async throws -> AccountSessionLease {
        guard let engine = existingAccountEngine(for: accountID),
              let lease = engine.currentLeaseSync() else {
            throw VaultCoreError.locked
        }
        guard let generation = await keyring.generation(for: accountID),
              generation == lease.generation,
              engine.matchesActiveLease(lease) else {
            throw VaultCoreError.locked
        }
        return lease
    }
}

extension VaultHub: SSHAgentHostDelegate {}
