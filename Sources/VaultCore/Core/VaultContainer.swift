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

    public init(
        deviceMetadata: DeviceMetadata = VaultContainerConfiguration.defaultDeviceMetadata(),
        pinnedSPKISHA256: Set<Data> = [],
        allowLoopbackHTTPPort: Int? = nil,
        sshAgentSocketPath: String = VaultContainerConfiguration.defaultSSHAgentSocketPath(),
        sshAgentCompatSocketPath: String? = nil,
        autoFillAccessMode: AutoFillAccessMode = .activeAppSession,
        autoFillLeaseLifetime: TimeInterval? = 3600,
        maximumSendFileBytes: Int = 100 * 1_024 * 1_024,
        generatorHistoryLimit: Int = 100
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
/// Bitwarden/Vaultwarden REST networking, synchronization, transfer, and SSH agent services.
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
    let authMiddleware: AuthMiddleware
    let configuration: VaultContainerConfiguration
    let apiClientFactory: VaultAPIClientFactory
    let configGate = VaultMutationCoordinator()
    let now: @Sendable () -> Date

    // MARK: - Extracted Domain Services

    internal let computePool = NonCooperativeWorkerPool()
    let sshAgentController: SSHAgentController
    let twoFactorService: TwoFactorService
    let deviceApprovalService: DeviceApprovalService
    let sendService: SendService
    let transferService: TransferService

    // MARK: - Actor State

    /// Cached decrypted folder, organization, and collection metadata per unlocked account.
    struct SnapshotMetadataCache: Sendable {
        let folders: [FolderSummary]
        let organizations: [OrganizationSummary]
        let collections: [CollectionSummary]
    }

    /// Per-account `AccountEngine` actor table protected by an unfair lock so `accountEngine(for:)`
    /// routes single-account operations directly onto each account's dedicated actor executor
    /// without ever contending on `VaultContainer` (`VaultHub`).
    private struct SessionOwnerEntry {
        let actor: AccountSessionActor
        var activeTransitions: Int = 0
        var evictWhenIdle: Bool = false
    }

    // The session serializer outlives the unlocked runtime. A login arriving during
    // sign-out must not install new grants on a replacement actor mid-cleanup.
    private let sessionOwners = OSAllocatedUnfairLock<[String: SessionOwnerEntry]>(initialState: [:])
    private let enginesLock = OSAllocatedUnfairLock<[String: AccountEngine]>(initialState: [:])
    private let eventsLock = OSAllocatedUnfairLock<[UUID: AsyncStream<VaultSessionEvent>.Continuation]>(initialState: [:])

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
                sessionActor: sessionActor(for: accountID),
                mutationCoordinator: VaultMutationCoordinator()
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

    /// Returns the per-account `DerivedProjectionRefresher` owned by `accountID`'s `AccountEngine`.
    nonisolated func projectionRefresher(for accountID: String) -> DerivedProjectionRefresher {
        accountEngine(for: accountID).projectionRefresher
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
        self.identityCoordinator = MultiAccountIdentityCoordinator(
            underlying: identityPublisher,
            coldLaunchSeedProvider: { [database] in
                try await database.loadAllPublishedCredentialIdentities()
            },
            onAccountIdentitiesCommitted: { [database, now] accountID, identities in
                guard let lease = IdentityPublicationContext.lease,
                      lease.accountID == accountID else { throw VaultCoreError.locked }
                try await database.inTransaction { db in
                    try db.savePublishedCredentialIdentities(accountID: accountID, identities: identities, at: now())
                }
            },
            onAccountIdentitiesCleared: { [database] accountID in
                try await database.clearPublishedCredentialIdentities(accountID: accountID)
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
        self.twoFactorService = TwoFactorService(now: now)
        self.deviceApprovalService = DeviceApprovalService(
            database: database,
            keyring: keyring,
            authMiddleware: authMiddleware,
            computePool: self.computePool,
            deviceMetadata: configuration.deviceMetadata,
            apiClientFactory: resolvedFactory,
            now: now
        )
        self.sendService = SendService(
            keyring: keyring,
            computePool: self.computePool,
            maximumSendFileBytes: configuration.maximumSendFileBytes
        )
        self.transferService = TransferService(
            database: database,
            keyring: keyring,
            computePool: self.computePool
        )
    }

    deinit {
        enginesLock.withLock { map in
            map.removeAll(keepingCapacity: false)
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

    /// Inspection helper verifying whether `accountID` currently holds a loaded in-memory index.
    package nonisolated func hasLoadedInMemoryIndex(accountID: String) async -> Bool {
        guard let engine = existingAccountEngine(for: accountID) else { return false }
        return await engine.hasLoadedInMemoryIndex()
    }

    /// Atomically tears down all unlocked runtime resources for `accountID` (in-memory
    /// summary/search index, metadata cache, session lease, and generation fences).
    nonisolated func teardownRuntimeForLock(accountID: String) async {
        await twoFactorService.clearPendingUVT(accountID: accountID)
        guard let engine = existingAccountEngine(for: accountID) else { return }
        await engine.clearResourcesForLock()
    }

    /// Atomically tears down unlocked runtime resources across every tracked account.
    func teardownAllRuntimesForLock() async {
        await deviceApprovalService.eraseAllPendingLogins()
        await twoFactorService.clearAllPendingUVTs()

        for engine in allAccountEngines() {
            await engine.clearResourcesForLock()
        }
    }

    /// Atomically tears down and removes the entire `AccountEngine` on sign-out, wiping
    /// in-memory search state and returning any detached `SyncEngine`.
    nonisolated func teardownAndRemoveRuntimeForSignOut(accountID: String) async -> SyncEngine? {
        await twoFactorService.clearPendingUVT(accountID: accountID)
        transferService.removeImportGate(for: accountID)
        let engine = removeAccountEngine(for: accountID)
        let detached = await engine?.detachResourcesForSignOut()
        return detached?.syncEngine
    }

    // MARK: - Per-Account Session FSM & AutoFill Access Mode

    static let autoFillAccessModePreferenceKeyPrefix = "autoFillAccessMode."

    static func autoFillAccessModePreferenceKey(for accountID: String) -> String {
        "\(autoFillAccessModePreferenceKeyPrefix)\(accountID)"
    }

    package nonisolated func sessionActor(for accountID: String) -> AccountSessionActor {
        sessionOwners.withLock { owners in
            if let existing = owners[accountID] {
                return existing.actor
            }
            let actor = AccountSessionActor(accountID: accountID)
            owners[accountID] = SessionOwnerEntry(actor: actor)
            return actor
        }
    }

    nonisolated func borrowSessionActor(for accountID: String) -> AccountSessionActor {
        sessionOwners.withLock { owners in
            if var existing = owners[accountID] {
                existing.activeTransitions += 1
                existing.evictWhenIdle = false
                owners[accountID] = existing
                return existing.actor
            }
            let actor = AccountSessionActor(accountID: accountID)
            owners[accountID] = SessionOwnerEntry(actor: actor, activeTransitions: 1)
            return actor
        }
    }

    nonisolated func releaseSessionActor(for accountID: String, actor: AccountSessionActor, evictIfIdle: Bool = false) {
        sessionOwners.withLock { owners in
            guard var entry = owners[accountID], entry.actor === actor else { return }
            entry.activeTransitions = max(0, entry.activeTransitions - 1)
            if evictIfIdle {
                entry.evictWhenIdle = true
            }
            if entry.evictWhenIdle && entry.activeTransitions == 0 {
                owners.removeValue(forKey: accountID)
            } else {
                owners[accountID] = entry
            }
        }
    }

    nonisolated func allKnownSessionAccountIDs() -> [String] {
        sessionOwners.withLock { Array($0.keys) }
    }

    /// Resolves the AutoFill access mode strictly scoped to `accountID`.
    package func autoFillAccessMode(for accountID: String) async -> AutoFillAccessMode {
        let engine = accountEngine(for: accountID)
        if let cached = await engine.currentAutoFillAccessMode() {
            return cached
        }
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        do {
            guard let raw = try await database.preferenceJSON(forKey: key) else { return configuration.autoFillAccessMode }
            let mode = try JSONDecoder().decode(AutoFillAccessMode.self, from: Data(raw.utf8))
            await engine.setAutoFillAccessMode(mode)
            return mode
        } catch {
            return .activeAppSession
        }
    }

    func setAutoFillAccessMode(_ mode: AutoFillAccessMode, for accountID: String) async throws {
        let key = Self.autoFillAccessModePreferenceKey(for: accountID)
        let json = String(decoding: try JSONEncoder().encode(mode), as: UTF8.self)
        try await database.setPreferenceJSON(json, forKey: key, at: now())
        await accountEngine(for: accountID).setAutoFillAccessMode(mode)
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

    public func resumeFromBackground(passphrase: Data) async throws {
        do {
            try await database.reopen(passphrase: passphrase)
        } catch {
            throw VaultCoreError.map(error)
        }

        // Renew session leases for any accounts that remained unlocked across backgrounding.
        for engine in allAccountEngines() {
            await engine.invalidateSearchIndex()
            let id = engine.accountID
            try await engine.sessionActor.runSerializedTransition(cancellable: false) { [self] _ in
                guard let old = await engine.currentSessionLease(),
                      await keyring.isUnlocked(accountID: id),
                      try await database.session(accountID: id)?.sessionID == old.sessionID else { return }
                let generation = try await keyring.renewGeneration(accountID: id, expected: old.generation)
                let lease = AccountSessionLease(accountID: id, sessionID: old.sessionID,
                                                generation: generation, issuedAt: now())
                await engine.setSessionLease(lease)
                await authMiddleware.registerLease(accountID: id, lease: lease)
            }
        }
    }

    // MARK: - Homelab Per-Account Networking Configuration

    struct StoredHomelabPublicConfig: Codable, Sendable, Equatable {
        var version: UUID?
        var alternateSlot = false
        var requiresSecrets = false
        var pinnedSPKISHA256: [String]
        var customRootCADER: [Data]
    }

    static let homelabConfigPreferenceKeyPrefix = "homelabNetworkConfig."

    static func homelabConfigPreferenceKey(for accountID: String) -> String {
        "\(homelabConfigPreferenceKeyPrefix)\(accountID)"
    }

    /// Returns the redacted per-account Homelab networking configuration for UI display
    /// (sensitive custom HTTP header values and mTLS PKCS#12 credentials remain strictly inside
    /// Core's private Keychain).
    public nonisolated func homelabNetworkConfig(accountID: String) async throws -> HomelabNetworkConfig {
        _ = try await requireAccountRow(accountID: accountID)
        let (publicConfig, secrets) = try await activeNetworkConfig(accountID: accountID)
        return HomelabNetworkConfig(
            pinnedSPKISHA256: publicConfig.pinnedSPKISHA256,
            customRootCADER: publicConfig.customRootCADER,
            customHeaderNames: secrets.customHeaders.keys.sorted(),
            hasClientCertificate: secrets.clientCertificatePKCS12 != nil
        )
    }

    /// Validates, persists, and live-applies per-account Homelab networking settings, storing
    /// non-secret endpoints/CA certs/pins in SQLCipher and sensitive headers/mTLS PKCS#12 strictly
    /// in Core's private Keychain, then recycling the account's cached network clients.
    public nonisolated func updateHomelabNetworkConfig(
        accountID: String,
        patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig {
        // A patch queued behind a relocation must not inherit the new session.
        let session = try await requireSessionRow(accountID: accountID)
        return try await configGate.run { [self] in
            try await applyNetworkPatch(accountID: accountID, session: session, patch: patch)
        }
    }

    private nonisolated func applyNetworkPatch(
        accountID: String, session: AccountSessionRow, patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig {
        guard try await database.session(accountID: accountID)?.sessionID == session.sessionID else {
            throw VaultCoreError.notAuthenticated
        }
        let accountRow = try await requireAccountRow(accountID: accountID)
        guard let serverURL = accountRow.serverURL, !serverURL.isEmpty else {
            throw VaultCoreError.invalidInput("Account is missing a server URL.")
        }

        let (previous, existingSecrets) = try await activeNetworkConfig(accountID: accountID)
        var publicConfig = previous
        publicConfig.version = UUID()
        publicConfig.alternateSlot = previous.version != nil && !previous.alternateSlot

        if let nextPins = patch.pinnedSPKISHA256 {
            let cleaned = nextPins
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            let decodedPins = ServerEnvironment.decodeSPKIPins(Set(cleaned))
            if cleaned.count != decodedPins.count {
                throw VaultCoreError.invalidInput("One or more SPKI SHA-256 certificate pins are invalid.")
            }
            publicConfig.pinnedSPKISHA256 = decodedPins.map { $0.base64EncodedString() }.sorted()
        }
        if let nextCAs = patch.customRootCADER {
            publicConfig.customRootCADER = nextCAs.filter { !$0.isEmpty }
        }

        let nextHeaders: [String: String]
        if let patchedHeaders = patch.customHeaders {
            var sanitized: [String: String] = [:]
            for (rawKey, rawValue) in patchedHeaders {
                let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
                let value = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !key.isEmpty else { continue }
                let lower = key.lowercased()
                if lower == "authorization" || lower == "content-type" || lower == "host" {
                    throw VaultCoreError.invalidInput("Custom header '\(key)' cannot override reserved HTTP headers.")
                }
                sanitized[key] = value
            }
            nextHeaders = sanitized
        } else {
            nextHeaders = existingSecrets.customHeaders
        }

        let nextP12: Data? = if let patchedP12 = patch.clientCertificatePKCS12 {
            patchedP12.flatMap { $0.isEmpty ? nil : $0 }
        } else {
            existingSecrets.clientCertificatePKCS12
        }
        let nextP12Password: String? = if let patchedPass = patch.clientCertificatePassword {
            patchedPass.flatMap { $0.isEmpty ? nil : $0 }
        } else if nextP12 == nil {
            nil
        } else {
            existingSecrets.clientCertificatePassword
        }

        let nextSecrets = HomelabSecretBundle(
            version: publicConfig.version,
            customHeaders: nextHeaders,
            clientCertificatePKCS12: nextP12,
            clientCertificatePassword: nextP12Password
        )

        // Validate the assembled ServerEnvironment BEFORE persisting anything.
        _ = try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL,
            pinnedSPKISHA256Strings: publicConfig.pinnedSPKISHA256,
            customRootCADER: publicConfig.customRootCADER,
            customHeaders: nextSecrets.customHeaders,
            clientCertificatePKCS12: nextSecrets.clientCertificatePKCS12,
            clientCertificatePassword: nextSecrets.clientCertificatePassword
        )

        publicConfig.requiresSecrets = !nextSecrets.isEmpty
        try await persistHomelabConfig(
            accountID: accountID, sessionID: session.sessionID,
            publicConfig: publicConfig,
            secrets: nextSecrets
        )

        // Recycle cached network clients.
        let engine = accountEngine(for: accountID)
        await engine.invalidateNetworkClients()

        return HomelabNetworkConfig(
            pinnedSPKISHA256: publicConfig.pinnedSPKISHA256,
            customRootCADER: publicConfig.customRootCADER,
            customHeaderNames: nextSecrets.customHeaders.keys.sorted(),
            hasClientCertificate: nextSecrets.clientCertificatePKCS12 != nil
        )
    }

    nonisolated func clearHomelabPublicConfigOnSignOut(accountID: String) async {
        let key = Self.homelabConfigPreferenceKey(for: accountID)
        let empty = StoredHomelabPublicConfig(
            pinnedSPKISHA256: [],
            customRootCADER: []
        )
        if let data = try? JSONEncoder().encode(empty),
           let json = String(data: data, encoding: .utf8) {
            try? await database.setPreferenceJSON(json, forKey: key, at: now())
        }
    }

    private nonisolated func activeNetworkConfig(
        accountID: String
    ) async throws -> (StoredHomelabPublicConfig, HomelabSecretBundle) {
        let key = Self.homelabConfigPreferenceKey(for: accountID)
        guard let raw = try await database.preferenceJSON(forKey: key) else {
            return (StoredHomelabPublicConfig(pinnedSPKISHA256: [], customRootCADER: []), HomelabSecretBundle())
        }
        let config = try JSONDecoder().decode(StoredHomelabPublicConfig.self, from: Data(raw.utf8))
        guard config.requiresSecrets else { return (config, HomelabSecretBundle()) }
        let slot = config.alternateSlot ? accountID + ":network-alt" : accountID
        guard let version = config.version, let secrets = try await sessionTokenStore.homelabSecrets(accountID: slot),
              secrets.version == version, !secrets.isEmpty else {
            throw VaultCoreError.storage("The active network settings could not be loaded.")
        }
        return (config, secrets)
    }

    /// Two bounded Keychain slots. An interruption before the SQL pointer switch leaves
    /// the previous pair active; after it, only the newly verified version can be read.
    private nonisolated func persistHomelabConfig(
        accountID: String, sessionID: UUID, publicConfig: StoredHomelabPublicConfig, secrets: HomelabSecretBundle
    ) async throws {
        let key = Self.homelabConfigPreferenceKey(for: accountID)
        let json = String(decoding: try JSONEncoder().encode(publicConfig), as: UTF8.self)
        let slot = publicConfig.alternateSlot ? accountID + ":network-alt" : accountID
        let previous = publicConfig.alternateSlot ? accountID : accountID + ":network-alt"
        let staged = secrets.isEmpty ? nil : secrets
        try await sessionTokenStore.setHomelabSecrets(staged, accountID: slot)
        do {
            guard try await sessionTokenStore.homelabSecrets(accountID: slot) == staged else {
                throw VaultCoreError.storage("Could not verify staged network settings.")
            }
            let date = now()
            try await database.inTransaction { db in
                guard try db.session(accountID: accountID)?.sessionID == sessionID else {
                    throw VaultCoreError.notAuthenticated
                }
                try db.setPreferenceJSON(json, forKey: key, at: date)
            }
        } catch {
            try? await sessionTokenStore.setHomelabSecrets(nil, accountID: slot)
            throw VaultCoreError.map(error)
        }
        try? await sessionTokenStore.setHomelabSecrets(nil, accountID: previous)
    }

    // MARK: - Shared Account & Client Resolution Helpers

    nonisolated func makeServerEnvironment(
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        pinnedSPKISHA256Strings: [String] = [],
        customRootCADER: [Data] = [],
        customHeaders: [String: String] = [:],
        clientCertificatePKCS12: Data? = nil,
        clientCertificatePassword: String? = nil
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

        var combinedPins = configuration.pinnedSPKISHA256
        if !pinnedSPKISHA256Strings.isEmpty {
            let decoded = ServerEnvironment.decodeSPKIPins(Set(pinnedSPKISHA256Strings))
            if decoded.count != Set(pinnedSPKISHA256Strings.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }).count {
                throw VaultCoreError.invalidInput("One or more SPKI SHA-256 certificate pins are invalid.")
            }
            combinedPins.formUnion(decoded)
        }

        do {
            return try ServerEnvironment(
                baseURL: base,
                identityURL: parsedIdentity,
                apiURL: parsedAPI,
                pinnedSPKISHA256: combinedPins,
                allowLoopbackHTTPPort: configuration.allowLoopbackHTTPPort,
                customHeaders: customHeaders,
                customRootCADER: customRootCADER,
                clientCertificatePKCS12: clientCertificatePKCS12,
                clientCertificatePassword: clientCertificatePassword
            )
        } catch {
            throw VaultCoreError.map(error)
        }
    }

    nonisolated func serverEnvironment(for accountRow: AccountRow) async throws -> ServerEnvironment {
        guard let serverURL = accountRow.serverURL, !serverURL.isEmpty else {
            throw VaultCoreError.invalidInput("Account is missing a server URL.")
        }
        let (publicConfig, secrets) = try await activeNetworkConfig(accountID: accountRow.id)
        guard let current = try await database.account(id: accountRow.id),
              current.serverURL == accountRow.serverURL, current.identityURL == accountRow.identityURL,
              current.apiURL == accountRow.apiURL else { throw VaultCoreError.notAuthenticated }
        return try makeServerEnvironment(
            serverURL: serverURL,
            identityURL: accountRow.identityURL,
            apiURL: accountRow.apiURL,
            pinnedSPKISHA256Strings: publicConfig.pinnedSPKISHA256,
            customRootCADER: publicConfig.customRootCADER,
            customHeaders: secrets.customHeaders,
            clientCertificatePKCS12: secrets.clientCertificatePKCS12,
            clientCertificatePassword: secrets.clientCertificatePassword
        )
    }

    nonisolated func apiClient(for accountID: String) async throws -> BitwardenAPIClient {
        // Capture the runtime before any suspension. A delayed route lookup
        // cannot install a client into a replacement runtime after relocation.
        let engine = accountEngine(for: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try await serverEnvironment(for: accountRow)

        if let cached = await engine.currentAPIClient(for: environment) {
            return cached
        }

        let client = apiClientFactory(environment, authMiddleware)
        await wireRefreshHandler(on: client)
        return try await engine.installClientIfAbsent(client, environment: environment)
    }

    nonisolated func syncEngine(for accountID: String) async throws -> SyncEngine {
        let acctEngine = accountEngine(for: accountID)
        let subject = try? await database.remoteUserID(for: accountID)
        let accountRow = try await requireAccountRow(accountID: accountID)
        let environment = try await serverEnvironment(for: accountRow)

        if let cached = await acctEngine.currentSyncEngine(for: environment) {
            return cached
        }

        let client = try await apiClient(for: accountID)
        let engine = SyncEngine(
            api: client,
            database: database,
            keyring: keyring,
            mutationCoordinator: acctEngine.mutationCoordinator,
            identityCoordinator: identityCoordinator,
            publishIdentitiesOnPull: false,
            boundSubject: subject,
            accountID: accountID,
            hostGate: acctEngine.syncGate,
            sessionValidator: { [weak self] lease in
                guard let self else { return false }
                return await self.isLeaseActive(lease)
            },
            now: now
        )
        return try await acctEngine.installSyncEngine(engine, environment: environment)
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

    nonisolated func isLeaseActive(_ lease: AccountSessionLease) async -> Bool {
        guard let engine = existingAccountEngine(for: lease.accountID) else { return false }
        return await engine.currentSessionLease()?.matches(lease) == true
    }

    nonisolated func requireActiveLease(_ lease: AccountSessionLease) async throws {
        guard await isLeaseActive(lease) else { throw VaultCoreError.locked }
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
        return try await engine.run { isolatedEngine in
            let fsmState = await isolatedEngine.sessionActor.currentState()
            guard fsmState != .locking, fsmState != .locked, fsmState != .signedOut else {
                throw VaultCoreError.locked
            }
            guard let postGeneration = await self.keyring.generation(for: accountID),
                  postGeneration == generation else {
                throw VaultCoreError.locked
            }
            if let existing = isolatedEngine.currentSessionLease(),
               existing.generation == postGeneration,
               existing.sessionID == session.sessionID {
                return existing
            }
            let lease = AccountSessionLease(
                accountID: accountID,
                sessionID: session.sessionID,
                generation: postGeneration,
                issuedAt: self.now()
            )
            isolatedEngine.setSessionLease(lease)
            await self.authMiddleware.registerLease(accountID: accountID, lease: lease)
            // Final fence in case `lock()` ran while registering with `authMiddleware`.
            guard await self.keyring.generation(for: accountID) == postGeneration,
                  isolatedEngine.currentSessionLease()?.matches(lease) == true else {
                await self.authMiddleware.revoke(accountID: accountID)
                throw VaultCoreError.locked
            }
            return lease
        }
    }
}
