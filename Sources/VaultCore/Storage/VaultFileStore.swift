import Foundation
import VaultAutoFillEngine
import VaultPrimitives

// MARK: - File Store Errors

public enum VaultFileStoreError: Error, LocalizedError, Sendable, Equatable {
    case directoryCreationFailed(String)
    case readFailed(String)
    case writeFailed(String)
    case invalidAccountID

    public var errorDescription: String? {
        switch self {
        case .directoryCreationFailed(let detail):
            return "Unable to prepare local vault storage: \(detail)"
        case .readFailed(let detail):
            return "Unable to read local vault cache: \(detail)"
        case .writeFailed(let detail):
            return "Unable to save local vault cache: \(detail)"
        case .invalidAccountID:
            return "Account identifier is empty."
        }
    }
}

// MARK: - Persisted Disk Schemas

/// Account metadata persisted in `accounts.json`.
///
/// Security boundary: NEVER stores OAuth refresh tokens, 2FA remembered-device tokens,
/// Homelab custom header secrets, or unwrapped UserKeys (those live strictly in Keychain).
public struct StoredAccount: Identifiable, Codable, Sendable, Equatable {
    public let id: String
    public var email: String
    public var name: String?
    public var serverURL: String
    public var identityURL: String?
    public var apiURL: String?
    public var kdfType: Int
    public var kdfIterations: Int
    public var kdfMemory: Int?
    public var kdfParallelism: Int?
    /// Optional Bitwarden v2 `userDecryptionOptions.masterPasswordUnlock.salt` (defaults to `email` when nil).
    public var kdfSalt: String?
    /// Bitwarden server-protected UserKey (`EncString`, Type 2). Encrypted under stretched MasterKey.
    public var protectedUserKey: String
    public var securityStamp: String?
    public var biometricUnlockEnabled: Bool
    /// Random session incarnation UUID bound to Keychain refresh token envelope.
    public var sessionID: UUID
    public var sessionStatus: AccountSessionStatus
    public var createdAt: Date
    public var lastSyncDate: Date?

    public var effectiveKdfSalt: String {
        if let kdfSalt, !kdfSalt.isEmpty {
            return kdfSalt
        }
        return email
    }

    public var kdfConfig: KdfParameters {
        KdfParameters.fromWire(
            kdf: kdfType,
            iterations: kdfIterations,
            memory: kdfMemory,
            parallelism: kdfParallelism
        ) ?? .pbkdf2(iterations: kdfIterations)
    }

    public init(
        id: String,
        email: String,
        name: String? = nil,
        serverURL: String,
        identityURL: String? = nil,
        apiURL: String? = nil,
        kdfType: Int = 0,
        kdfIterations: Int = KDF.recommendedPBKDF2Iterations,
        kdfMemory: Int? = nil,
        kdfParallelism: Int? = nil,
        kdfSalt: String? = nil,
        protectedUserKey: String,
        securityStamp: String? = nil,
        biometricUnlockEnabled: Bool = false,
        sessionID: UUID = UUID(),
        sessionStatus: AccountSessionStatus = .active,
        createdAt: Date = Date(),
        lastSyncDate: Date? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.serverURL = serverURL
        self.identityURL = identityURL
        self.apiURL = apiURL
        self.kdfType = kdfType
        self.kdfIterations = kdfIterations
        self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
        self.kdfSalt = kdfSalt
        self.protectedUserKey = protectedUserKey
        self.securityStamp = securityStamp
        self.biometricUnlockEnabled = biometricUnlockEnabled
        self.sessionID = sessionID
        self.sessionStatus = sessionStatus
        self.createdAt = createdAt
        self.lastSyncDate = lastSyncDate
    }
}

/// Root `accounts.json` registry.
public struct AccountsRegistry: Codable, Sendable, Equatable {
    public var schemaVersion: Int
    public var activeAccountID: String?
    public var accounts: [String: StoredAccount]

    public init(
        schemaVersion: Int = 1,
        activeAccountID: String? = nil,
        accounts: [String: StoredAccount] = [:]
    ) {
        self.schemaVersion = schemaVersion
        self.activeAccountID = activeAccountID
        self.accounts = accounts
    }
}

/// Sync cursor metadata stored inside `vault-cache.json`.
public struct VaultSyncState: Codable, Sendable, Equatable {
    public var lastSyncDate: Date?
    public var lastRevisionDate: String?

    public init(lastSyncDate: Date? = nil, lastRevisionDate: String? = nil) {
        self.lastSyncDate = lastSyncDate
        self.lastRevisionDate = lastRevisionDate
    }
}

/// Per-account rebuildable server mirror stored in `accounts/<tag>/vault-cache.json`.
///
/// Every cipher and folder payload remains Bitwarden E2EE (`EncString`) ciphertext on disk.
/// Deleting this file merely triggers a fresh `/api/sync` on next unlock.
public struct VaultCache: Codable, Sendable, Equatable {
    public var schemaVersion: Int
    public var ciphers: [String: CipherResponse]
    public var folders: [String: FolderResponse]
    public var syncState: VaultSyncState
    public var equivalentDomains: [[String]]

    public init(
        schemaVersion: Int = 1,
        ciphers: [String: CipherResponse] = [:],
        folders: [String: FolderResponse] = [:],
        syncState: VaultSyncState = VaultSyncState(),
        equivalentDomains: [[String]] = []
    ) {
        self.schemaVersion = schemaVersion
        self.ciphers = ciphers
        self.folders = folders
        self.syncState = syncState
        self.equivalentDomains = equivalentDomains
    }
}

/// Non-secret SSH public identity cached so the SSH Agent can answer `REQUEST_IDENTITIES`
/// cleanly while the vault is locked (signing still requires an unlocked UserKey + approval).
public struct SSHPublicIdentityRecord: Codable, Sendable, Equatable, Hashable {
    public let cipherID: String
    public let itemName: String
    public let publicKeyBlobBase64: String
    public let revisionDate: String

    public init(
        cipherID: String,
        itemName: String,
        publicKeyBlobBase64: String,
        revisionDate: String
    ) {
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKeyBlobBase64 = publicKeyBlobBase64
        self.revisionDate = revisionDate
    }
}

/// Per-account device-local metadata stored in `accounts/<tag>/local-state.json`.
/// Separated from `vault-cache.json` so a full sync or cache wipe never loses local preferences,
/// generator history, or passkey idempotency receipts.
public struct AccountLocalState: Codable, Sendable, Equatable {
    public var schemaVersion: Int
    public var recentUse: [String: Date]
    public var generatorHistory: [EncryptedGeneratorHistoryItem]
    public var passkeyImportReceipts: [String: Date]
    public var sshPublicIdentities: [SSHPublicIdentityRecord]
    public var autoFillAccessMode: AutoFillAccessMode
    public var autoFillSnapshotPublishedAt: Date?

    public init(
        schemaVersion: Int = 1,
        recentUse: [String: Date] = [:],
        generatorHistory: [EncryptedGeneratorHistoryItem] = [],
        passkeyImportReceipts: [String: Date] = [:],
        sshPublicIdentities: [SSHPublicIdentityRecord] = [],
        autoFillAccessMode: AutoFillAccessMode = .activeAppSession,
        autoFillSnapshotPublishedAt: Date? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.recentUse = recentUse
        self.generatorHistory = generatorHistory
        self.passkeyImportReceipts = passkeyImportReceipts
        self.sshPublicIdentities = sshPublicIdentities
        self.autoFillAccessMode = autoFillAccessMode
        self.autoFillSnapshotPublishedAt = autoFillSnapshotPublishedAt
    }
}

// MARK: - VaultFileStore Actor

/// Atomic JSON file-based local store replacing SQLite3 entirely.
///
/// Layout under `rootDirectory` (e.g., `Application Support/OpenVault/`):
/// - `accounts.json`: stored accounts + active account ID
/// - `preferences.json`: global `CorePolicySnapshot`
/// - `accounts/<accountTag>/vault-cache.json`: E2EE ciphers, folders, sync cursor, equivalent domains
/// - `accounts/<accountTag>/local-state.json`: recent use, generator history, passkey receipts, SSH public keys, AutoFill mode
///
/// All files are written atomically (`0o600`, `isExcludedFromBackup = true`, iOS `.completeFileProtection`),
/// eliminating WAL locks and iOS `0xdead10cc` background termination risk.
public actor VaultFileStore {
    public nonisolated let rootDirectory: URL
    private nonisolated let ioQueue = DispatchSerialQueue(label: "dev.moooyo.openvault.filestore", qos: .userInitiated)

    public nonisolated var unownedExecutor: UnownedSerialExecutor {
        ioQueue.asUnownedSerialExecutor()
    }

    private var cachedRegistry: AccountsRegistry?
    private var cachedPolicy: CorePolicySnapshot?
    private var cachedVaults: [String: VaultCache] = [:]
    private var cachedLocalStates: [String: AccountLocalState] = [:]

    private let maxGeneratorHistoryCount = 100
    private let maxPasskeyReceiptsCount = 500

    public init(rootDirectory: URL) throws {
        self.rootDirectory = rootDirectory
        try Self.ensurePrivateDirectory(rootDirectory)
    }

    // MARK: - File Paths

    private var accountsFileURL: URL {
        rootDirectory.appendingPathComponent("accounts.json")
    }

    private var preferencesFileURL: URL {
        rootDirectory.appendingPathComponent("preferences.json")
    }

    private func accountDirectoryURL(for accountID: String) throws -> URL {
        guard !accountID.isEmpty else { throw VaultFileStoreError.invalidAccountID }
        let tag = CredentialRecordIdentifier.accountTag(for: accountID)
        return rootDirectory
            .appendingPathComponent("accounts", isDirectory: true)
            .appendingPathComponent(tag, isDirectory: true)
    }

    private func vaultCacheURL(for accountID: String) throws -> URL {
        try accountDirectoryURL(for: accountID).appendingPathComponent("vault-cache.json")
    }

    private func localStateURL(for accountID: String) throws -> URL {
        try accountDirectoryURL(for: accountID).appendingPathComponent("local-state.json")
    }

    // MARK: - Accounts Registry

    public func loadRegistry() throws -> AccountsRegistry {
        if let cachedRegistry {
            return cachedRegistry
        }
        let loaded: AccountsRegistry = try readJSONIfPresent(from: accountsFileURL) ?? AccountsRegistry()
        cachedRegistry = loaded
        return loaded
    }

    public func accounts() throws -> [StoredAccount] {
        let registry = try loadRegistry()
        return registry.accounts.values.sorted {
            if $0.createdAt != $1.createdAt { return $0.createdAt < $1.createdAt }
            return $0.email.localizedCaseInsensitiveCompare($1.email) == .orderedAscending
        }
    }

    public func account(id: String) throws -> StoredAccount? {
        try loadRegistry().accounts[id]
    }

    public func activeAccountID() throws -> String? {
        let registry = try loadRegistry()
        if let activeID = registry.activeAccountID, registry.accounts[activeID] != nil {
            return activeID
        }
        return registry.accounts.values.sorted(by: { $0.createdAt < $1.createdAt }).first?.id
    }

    public func upsertAccount(_ account: StoredAccount, setActive: Bool = false) throws {
        var registry = try loadRegistry()
        registry.accounts[account.id] = account
        if setActive || registry.activeAccountID == nil {
            registry.activeAccountID = account.id
        }
        try writeJSON(registry, to: accountsFileURL)
        cachedRegistry = registry
    }

    @discardableResult
    public func mutateAccount(
        id: String,
        _ body: (inout StoredAccount) -> Void
    ) throws -> StoredAccount? {
        var registry = try loadRegistry()
        guard var account = registry.accounts[id] else { return nil }
        let before = account
        body(&account)
        guard account != before else { return account }
        registry.accounts[id] = account
        try writeJSON(registry, to: accountsFileURL)
        cachedRegistry = registry
        return account
    }

    public func setActiveAccount(id: String?) throws {
        var registry = try loadRegistry()
        if let id, registry.accounts[id] == nil {
            throw VaultFileStoreError.invalidAccountID
        }
        registry.activeAccountID = id
        try writeJSON(registry, to: accountsFileURL)
        cachedRegistry = registry
    }

    public func deleteAccount(id: String) throws {
        var registry = try loadRegistry()
        registry.accounts.removeValue(forKey: id)
        if registry.activeAccountID == id {
            registry.activeAccountID = registry.accounts.values
                .sorted(by: { $0.createdAt < $1.createdAt })
                .first?.id
        }
        try writeJSON(registry, to: accountsFileURL)
        cachedRegistry = registry
        cachedVaults.removeValue(forKey: id)
        cachedLocalStates.removeValue(forKey: id)

        if let dir = try? accountDirectoryURL(for: id),
           FileManager.default.fileExists(atPath: dir.path) {
            try? FileManager.default.removeItem(at: dir)
        }
    }

    // MARK: - Global Policy (`preferences.json`)

    public func loadPolicy() throws -> CorePolicySnapshot {
        if let cachedPolicy {
            return cachedPolicy
        }
        let loaded: CorePolicySnapshot = try readJSONIfPresent(from: preferencesFileURL) ?? CorePolicySnapshot()
        cachedPolicy = loaded
        return loaded
    }

    public func savePolicy(_ policy: CorePolicySnapshot) throws {
        try writeJSON(policy, to: preferencesFileURL)
        cachedPolicy = policy
    }

    @discardableResult
    public func mutatePolicy(
        _ body: (inout CorePolicySnapshot) -> Void
    ) throws -> CorePolicySnapshot {
        var current = try loadPolicy()
        body(&current)
        try savePolicy(current)
        return current
    }

    // MARK: - Per-Account Vault Cache (`vault-cache.json`)

    public func loadVaultCache(accountID: String) throws -> VaultCache {
        if let cached = cachedVaults[accountID] {
            return cached
        }
        let url = try vaultCacheURL(for: accountID)
        let loaded: VaultCache = try readJSONIfPresent(from: url) ?? VaultCache()
        cachedVaults[accountID] = loaded
        return loaded
    }

    public func saveVaultCache(_ cache: VaultCache, accountID: String) throws {
        let dir = try accountDirectoryURL(for: accountID)
        try Self.ensurePrivateDirectory(dir)
        let url = dir.appendingPathComponent("vault-cache.json")
        try writeJSON(cache, to: url)
        cachedVaults[accountID] = cache
    }

    @discardableResult
    public func mutateVaultCache<T: Sendable>(
        accountID: String,
        _ body: (inout VaultCache) throws -> T
    ) throws -> T {
        var cache = try loadVaultCache(accountID: accountID)
        let result = try body(&cache)
        try saveVaultCache(cache, accountID: accountID)
        return result
    }

    public func clearVaultCache(accountID: String) throws {
        cachedVaults.removeValue(forKey: accountID)
        let url = try vaultCacheURL(for: accountID)
        if FileManager.default.fileExists(atPath: url.path) {
            try FileManager.default.removeItem(at: url)
        }
    }

    // MARK: - Per-Account Local State (`local-state.json`)

    public func loadLocalState(accountID: String) throws -> AccountLocalState {
        if let cached = cachedLocalStates[accountID] {
            return cached
        }
        let url = try localStateURL(for: accountID)
        let loaded: AccountLocalState = try readJSONIfPresent(from: url) ?? AccountLocalState()
        cachedLocalStates[accountID] = loaded
        return loaded
    }

    public func saveLocalState(_ state: AccountLocalState, accountID: String) throws {
        var bounded = state
        if bounded.generatorHistory.count > maxGeneratorHistoryCount {
            bounded.generatorHistory = Array(bounded.generatorHistory.prefix(maxGeneratorHistoryCount))
        }
        if bounded.passkeyImportReceipts.count > maxPasskeyReceiptsCount {
            let kept = bounded.passkeyImportReceipts
                .sorted { $0.value > $1.value }
                .prefix(maxPasskeyReceiptsCount)
            bounded.passkeyImportReceipts = Dictionary(uniqueKeysWithValues: kept.map { ($0.key, $0.value) })
        }

        let dir = try accountDirectoryURL(for: accountID)
        try Self.ensurePrivateDirectory(dir)
        let url = dir.appendingPathComponent("local-state.json")
        try writeJSON(bounded, to: url)
        cachedLocalStates[accountID] = bounded
    }

    @discardableResult
    public func mutateLocalState<T: Sendable>(
        accountID: String,
        _ body: (inout AccountLocalState) throws -> T
    ) throws -> T {
        var state = try loadLocalState(accountID: accountID)
        let result = try body(&state)
        try saveLocalState(state, accountID: accountID)
        return result
    }

    /// Evicts in-memory decoded caches (e.g., on memory pressure or lock) without touching disk.
    public func evictMemoryCaches() {
        cachedVaults.removeAll(keepingCapacity: false)
        cachedLocalStates.removeAll(keepingCapacity: false)
    }

    // MARK: - Atomic JSON I/O Helpers

    private func readJSONIfPresent<T: Decodable>(from url: URL) throws -> T? {
        guard FileManager.default.fileExists(atPath: url.path) else {
            return nil
        }
        do {
            let data = try Data(contentsOf: url)
            return try BitwardenJSON.decoder().decode(T.self, from: data)
        } catch {
            throw VaultFileStoreError.readFailed("\(url.lastPathComponent): \(error.localizedDescription)")
        }
    }

    private func writeJSON<T: Encodable>(_ value: T, to url: URL) throws {
        do {
            let data = try BitwardenJSON.encoder(sortedKeys: true).encode(value)
            #if os(iOS)
            let options: Data.WritingOptions = [.atomic, .completeFileProtection]
            #else
            let options: Data.WritingOptions = [.atomic]
            #endif
            try data.write(to: url, options: options)
            try? FileManager.default.setAttributes(
                [.posixPermissions: 0o600],
                ofItemAtPath: url.path
            )
            var mutableURL = url
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? mutableURL.setResourceValues(values)
        } catch {
            throw VaultFileStoreError.writeFailed("\(url.lastPathComponent): \(error.localizedDescription)")
        }
    }

    private static func ensurePrivateDirectory(_ url: URL) throws {
        do {
            try FileManager.default.createDirectory(
                at: url,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            try? FileManager.default.setAttributes(
                [.posixPermissions: 0o700],
                ofItemAtPath: url.path
            )
            var mutableURL = url
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            try? mutableURL.setResourceValues(values)
        } catch {
            throw VaultFileStoreError.directoryCreationFailed(error.localizedDescription)
        }
    }
}
