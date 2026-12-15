import Foundation
import VaultPrimitives

/// Least-privilege, zero-SQLite, zero-network AutoFill reader designed for the strict
/// iOS/macOS Credential Provider Extension memory budget.
///
/// Reads immutable `OVS1` snapshots (`O_RDONLY | O_NOFOLLOW`) encrypted under a `UserKey`-derived
/// HKDF key, decrypts passwords/TOTP/FIDO2 private keys strictly just-in-time for a single chosen
/// item, and merges pending Keychain-backed `AutoFillEventInbox` entries.
public actor VaultReader {
    static let maximumSearchLimit = 500
    static let recentLookupLimit = 100

    let snapshotStore: AutoFillSnapshotStore
    let keyring: VaultKeyring
    private let keychain: KeychainBridge
    let accessState: AutoFillAccessStateStore
    let eventInbox: AutoFillEventInbox

    private var unlockedAccountID: String?
    private var activeSnapshot: AutoFillSnapshotReader?
    private var activeEquivalentDomains: EquivalentDomainMatcher = EquivalentDomainMatcher(equivalentDomains: [])
    private var cachedInboxSnapshot: AutoFillInboxSnapshot?
    private var cachedInboxAccountID: String?
    private var inFlightUnlock: (targetAccountID: String?, task: Task<String, Error>)?

    public init(
        snapshotStore: AutoFillSnapshotStore,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        accessState: AutoFillAccessStateStore,
        eventInbox: AutoFillEventInbox
    ) {
        self.snapshotStore = snapshotStore
        self.keyring = keyring
        self.keychain = keychain
        self.accessState = accessState
        self.eventInbox = eventInbox
    }

    public var activeAccountID: String? { unlockedAccountID }

    public var isUnlocked: Bool {
        get async {
            guard let accountID = unlockedAccountID, activeSnapshot != nil else { return false }
            return await keyring.isUnlocked(accountID: accountID)
        }
    }

    // MARK: - Unlock & Lifecycle

    /// Single-flight biometric unlock coalescing concurrent callers targeting the same account.
    @discardableResult
    public func ensureUnlocked(
        reason: String,
        targetAccountID: String? = nil
    ) async throws -> String {
        try Task.checkCancellation()

        if let accountID = unlockedAccountID,
           activeSnapshot != nil,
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

    /// Evaluates `AutoFillAccessStateStore`, unwraps `UserKey` via Secure Enclave biometrics,
    /// unlocks `VaultKeyring`, and opens the account's `OVS1` snapshot.
    @discardableResult
    public func unlockWithBiometrics(
        reason: String,
        targetAccountID: String? = nil
    ) async throws -> String {
        try Task.checkCancellation()

        let authorizedState: AutoFillAccessState
        do {
            authorizedState = try await accessState.requireFillAuthorized(expectedAccountID: targetAccountID)
        } catch {
            await lock()
            throw VaultReaderError.leaseRevoked
        }
        let accountID = authorizedState.accountID

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(reason: reason, accountID: accountID)
        } catch {
            throw VaultReaderError.biometricUnavailable
        }
        defer { userKey.erase() }

        guard !Task.isCancelled else { throw CancellationError() }

        // Re-check authorization after biometric prompt in case the host locked or signed out.
        do {
            _ = try await accessState.requireFillAuthorized(expectedAccountID: accountID)
        } catch {
            await lock()
            throw VaultReaderError.leaseRevoked
        }

        if let previous = activeSnapshot {
            await previous.close()
            activeSnapshot = nil
        }
        await keyring.lockAll()
        invalidateInboxCache()

        do {
            _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        } catch {
            await lock()
            throw VaultReaderError.biometricUnavailable
        }

        let snapshot: AutoFillSnapshotReader
        do {
            snapshot = try await snapshotStore.openSnapshot(accountID: accountID, keyring: keyring)
        } catch SecurityBridgeError.unsupportedSnapshotVersion {
            await lock()
            throw VaultReaderError.snapshotUpgradeRequired
        } catch SecurityBridgeError.notFound {
            await lock()
            throw VaultReaderError.storageError("AutoFill snapshot not found.")
        } catch {
            await lock()
            throw VaultReaderError.storageError(LogRedaction.redact(String(describing: error)))
        }

        guard !Task.isCancelled else {
            await snapshot.close()
            await lock()
            throw CancellationError()
        }

        activeSnapshot = snapshot
        activeEquivalentDomains = EquivalentDomainMatcher(equivalentDomains: snapshot.equivalentDomains)
        unlockedAccountID = accountID
        return accountID
    }

    /// Closes the snapshot file descriptor, wipes `VaultKeyring`, and clears session state.
    public func lock() async {
        inFlightUnlock?.task.cancel()
        inFlightUnlock = nil
        if let snapshot = activeSnapshot {
            await snapshot.close()
        }
        activeSnapshot = nil
        activeEquivalentDomains = EquivalentDomainMatcher(equivalentDomains: [])
        invalidateInboxCache()
        unlockedAccountID = nil
        await keyring.lockAll()
    }

    /// Clears cached inbox state on OS memory pressure.
    public func handleMemoryWarning() {
        invalidateInboxCache()
    }

    // MARK: - Internal Helpers

    func equivalentDomainMatcher() -> EquivalentDomainMatcher { activeEquivalentDomains }

    func requireActiveSession() async throws -> (accountID: String, snapshot: AutoFillSnapshotReader) {
        guard let accountID = unlockedAccountID, let snapshot = activeSnapshot else {
            throw VaultReaderError.locked
        }
        guard await keyring.isUnlocked(accountID: accountID) else {
            await lock()
            throw VaultReaderError.locked
        }
        return (accountID, snapshot)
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
            fresh = try await eventInbox.inspectPendingSnapshot(accountID: accountID)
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
}
