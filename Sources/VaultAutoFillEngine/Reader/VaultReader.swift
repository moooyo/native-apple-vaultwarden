import CryptoKit
import Foundation
import VaultPrimitives
import VaultStorage

/// Hybrid SQLite-backed AutoFill reader & writer designed for the iOS/macOS Credential Provider
/// Extension memory budget.
///
/// - **Read path**: 100% local SQLite `display_index` (O(1) keyed HMAC token JOINs) + O(1) single-row
///   `SELECT enc_json FROM ciphers WHERE cipher_id = ?`. Zero full-vault deserialization.
/// - **Write path**: Atomically commits optimistic E2EE ciphers + sealed `display_index` +
///   `outbox_mutations` in one SQLite transaction, attempts an optional bounded direct Vaultwarden
///   upload when online, and falls back seamlessly to the queued SQLite Outbox when offline.
/// - **Lifecycle**: Explicitly closes the SQLite handle on `lock()` to prevent iOS `0xdead10cc`.
public actor VaultReader {
    static let maximumSearchLimit = 500
    static let recentLookupLimit = 100
    static let outboxHKDFInfo = "OpenVault.Outbox.v1"

    let store: VaultSQLiteStore
    let keyring: VaultKeyring
    private let keychain: KeychainBridge
    let eventStore: AutoFillOutboxEventStore
    let directUploader: (any AutoFillDirectUploader)?

    private var unlockedAccountID: String?
    private var activeDisplayKeys: AutoFillDisplayIndex.DerivedKeys?
    private var activeEquivalentDomains: EquivalentDomainMatcher = EquivalentDomainMatcher(equivalentDomains: [])
    private var cachedRecentRank: [String: Int] = [:]
    private var cachedInboxSnapshot: AutoFillInboxSnapshot?
    private var cachedInboxAccountID: String?
    private var inFlightUnlock: (targetAccountID: String?, task: Task<String, Error>)?

    public init(
        store: VaultSQLiteStore,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        eventStore: AutoFillOutboxEventStore? = nil,
        directUploader: (any AutoFillDirectUploader)? = nil
    ) {
        self.store = store
        self.keyring = keyring
        self.keychain = keychain
        self.eventStore = eventStore ?? AutoFillOutboxEventStore(keychain: keychain, store: store)
        self.directUploader = directUploader
    }

    public var activeAccountID: String? { unlockedAccountID }

    public var isUnlocked: Bool {
        get async {
            guard let accountID = unlockedAccountID, activeDisplayKeys != nil else { return false }
            return await keyring.isUnlocked(accountID: accountID)
        }
    }

    // MARK: - Unlock & Lifecycle (Single Biometric Policy)

    /// Single-flight biometric unlock coalescing concurrent callers targeting the same account.
    @discardableResult
    public func ensureUnlocked(
        reason: String,
        targetAccountID: String? = nil
    ) async throws -> String {
        try Task.checkCancellation()

        if let accountID = unlockedAccountID,
           activeDisplayKeys != nil,
           await keyring.isUnlocked(accountID: accountID),
           targetAccountID == nil || accountID == targetAccountID {
            return accountID
        }

        let task: Task<String, Error>
        if let existing = inFlightUnlock, existing.targetAccountID == targetAccountID {
            task = existing.task
        } else {
            inFlightUnlock?.task.cancel()
            let created = Task<String, Error> {
                defer { self.inFlightUnlock = nil }
                return try await self.unlockWithBiometrics(reason: reason, targetAccountID: targetAccountID)
            }
            inFlightUnlock = (targetAccountID, created)
            task = created
        }

        return try await task.value
    }

    /// Resolves the target/active account from SQLite, unwraps `UserKey` via Secure Enclave
    /// biometrics, unlocks `VaultKeyring`, and derives per-row `display_index` keys.
    @discardableResult
    public func unlockWithBiometrics(
        reason: String,
        targetAccountID: String? = nil
    ) async throws -> String {
        try Task.checkCancellation()

        let resolvedAccountID: String
        if let explicit = targetAccountID, !explicit.isEmpty {
            resolvedAccountID = explicit
        } else {
            let activeID = (try? await store.activeAccountID()) ?? nil
            guard let id = activeID, !id.isEmpty else {
                await lock()
                throw VaultReaderError.biometricUnavailable
            }
            resolvedAccountID = id
        }

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(reason: reason, accountID: resolvedAccountID)
        } catch SecurityBridgeError.userCanceled {
            throw VaultReaderError.userCanceled
        } catch SecurityBridgeError.biometricInvalidated {
            throw VaultReaderError.biometricInvalidated
        } catch {
            throw VaultReaderError.biometricUnavailable
        }
        defer { userKey.erase() }

        guard !Task.isCancelled else { throw CancellationError() }

        await keyring.lockAll()
        invalidateInboxCache()

        do {
            _ = try await keyring.unlock(accountID: resolvedAccountID, userKey: userKey)
        } catch {
            await lock()
            throw VaultReaderError.biometricUnavailable
        }

        let displayKeys: AutoFillDisplayIndex.DerivedKeys
        do {
            displayKeys = try await AutoFillDisplayIndex.deriveKeys(accountID: resolvedAccountID, keyring: keyring)
        } catch {
            await lock()
            throw VaultReaderError.biometricUnavailable
        }

        guard !Task.isCancelled else {
            await lock()
            throw CancellationError()
        }

        let syncMeta = (try? await store.loadSyncMetadata(accountID: resolvedAccountID))
            ?? (syncState: VaultSyncState(), equivalentDomains: [])
        let localState = (try? await store.loadLocalState(accountID: resolvedAccountID)) ?? AccountLocalState()
        let recentIDs = localState.recentUse
            .sorted { $0.value > $1.value }
            .prefix(Self.recentLookupLimit)
            .map(\.key)

        activeDisplayKeys = displayKeys
        activeEquivalentDomains = EquivalentDomainMatcher(equivalentDomains: syncMeta.equivalentDomains)
        cachedRecentRank = Dictionary(uniqueKeysWithValues: recentIDs.enumerated().map { ($1, $0) })
        unlockedAccountID = resolvedAccountID
        return resolvedAccountID
    }

    /// Wipes `VaultKeyring`, clears cached metadata, and explicitly closes the SQLite connection
    /// so iOS never terminates the extension with `0xdead10cc`.
    public func lock() async {
        inFlightUnlock?.task.cancel()
        inFlightUnlock = nil
        activeDisplayKeys = nil
        activeEquivalentDomains = EquivalentDomainMatcher(equivalentDomains: [])
        cachedRecentRank = [:]
        invalidateInboxCache()
        unlockedAccountID = nil
        await keyring.lockAll()
        await store.closeConnection()
    }

    /// Clears cached inbox state on OS memory pressure and releases idle SQLite handles.
    public func handleMemoryWarning() async {
        invalidateInboxCache()
        await store.closeConnection()
    }

    // MARK: - Internal Helpers

    func equivalentDomainMatcher() -> EquivalentDomainMatcher { activeEquivalentDomains }
    func recentRankByCipherID() -> [String: Int] { cachedRecentRank }

    func requireActiveSession() async throws -> (accountID: String, keys: AutoFillDisplayIndex.DerivedKeys) {
        guard let accountID = unlockedAccountID, let keys = activeDisplayKeys else {
            throw VaultReaderError.locked
        }
        guard await keyring.isUnlocked(accountID: accountID) else {
            await lock()
            throw VaultReaderError.locked
        }
        return (accountID, keys)
    }

    func openDisplayRecord(
        cipherID: String,
        accountID: String,
        keys: AutoFillDisplayIndex.DerivedKeys
    ) async throws -> AutoFillDisplayRecord? {
        guard let row = try await store.displayIndexRow(cipherID: cipherID, accountID: accountID) else {
            return nil
        }
        return AutoFillDisplayIndex.open(row: row, accountID: accountID, keys: keys)
    }

    func lookupDisplayRecords(
        accountID: String,
        tokenKind: DisplayIndexTokenKind,
        tokenHash: Data,
        keys: AutoFillDisplayIndex.DerivedKeys
    ) async throws -> [AutoFillDisplayRecord] {
        let rows = try await store.lookupDisplayIndexRows(
            accountID: accountID,
            tokenKind: tokenKind,
            tokenHash: tokenHash
        )
        return rows.compactMap { AutoFillDisplayIndex.open(row: $0, accountID: accountID, keys: keys) }
    }

    func allDisplayRecords(
        accountID: String,
        requiredKindMask: Int = 0,
        keys: AutoFillDisplayIndex.DerivedKeys
    ) async throws -> [AutoFillDisplayRecord] {
        let rows = try await store.allDisplayIndexRows(accountID: accountID, requiredKindMask: requiredKindMask)
        return rows.compactMap { AutoFillDisplayIndex.open(row: $0, accountID: accountID, keys: keys) }
    }

    func cachedPendingInboxSnapshot(
        accountID: String,
        forceRefresh: Bool = false
    ) async throws -> AutoFillInboxSnapshot {
        if !forceRefresh,
           let cached = cachedInboxSnapshot,
           cachedInboxAccountID == accountID {
            return cached
        }
        let fresh: AutoFillInboxSnapshot
        do {
            fresh = try await eventStore.inspectPendingSnapshot(accountID: accountID)
        } catch {
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }
        cachedInboxSnapshot = fresh
        cachedInboxAccountID = accountID
        return fresh
    }

    func invalidateInboxCache() {
        cachedInboxSnapshot = nil
        cachedInboxAccountID = nil
    }

    /// Seals a `CipherRequest` with AES-256-GCM using the exact same `OpenVault.Outbox.v1`
    /// key and AAD used by `VaultSession+Outbox` so the host drains AutoFill offline mutations natively.
    func sealOutboxCipherRequest(_ request: CipherRequest, accountID: String) async throws -> Data {
        let keyBuf = try await keyring.derivePurposeKey(accountID: accountID, info: Self.outboxHKDFInfo)
        defer { keyBuf.erase() }
        let symKey = try keyBuf.withLiveBytes { SymmetricKey(data: $0) }
        let plaintext = try BitwardenJSON.encoder().encode(request)
        let aad = Data("OpenVault.Outbox.v1:\(accountID)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: symKey, authenticating: aad)
        guard let combined = sealed.combined else {
            throw VaultReaderError.storageError("Failed to seal outbox cipher request.")
        }
        return combined
    }

    static func makeOptimisticCipherResponse(
        id: String,
        request: CipherRequest,
        revisionDate: Date,
        creationDate: Date? = nil,
        attachments: [AttachmentModel]? = nil
    ) -> CipherResponse {
        CipherResponse(
            id: id,
            organizationId: nil,
            folderId: request.folderId,
            type: request.type,
            name: request.name,
            notes: request.notes,
            favorite: request.favorite,
            reprompt: request.reprompt,
            edit: true,
            viewPassword: true,
            login: request.login,
            card: request.card,
            identity: request.identity,
            secureNote: request.secureNote,
            sshKey: request.sshKey,
            fields: request.fields,
            attachments: attachments,
            collectionIds: nil,
            passwordHistory: request.passwordHistory,
            key: request.key,
            revisionDate: revisionDate,
            creationDate: creationDate,
            deletedDate: nil,
            archivedDate: nil
        )
    }
}
