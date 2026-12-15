import Foundation
import VaultPrimitives

/// Least-privilege, zero-SQLCipher AutoFill facade designed for the strict iOS/macOS
/// AutoFill credential provider extension memory budget (<120 MB).
///
/// Architectural guarantees:
/// - Reads strictly immutable, AES-256-GCM paged `.ovsnap` snapshots (`O_RDONLY | O_NOFOLLOW`)
///   encrypted under a `UserKey`-derived HKDF subkey — zero SQLCipher, zero POSIX locks,
///   zero WAL/SHM, and zero shared database passphrase.
/// - Validates `LockFreeAutoFillLease` on unlock (before and after biometrics) and before every
///   credential operation without any background timer or App Group `flock`.
/// - Performs O(log N) zero-allocation binary search over sorted blind indexes across
///   arbitrarily large vaults (zero 200-item cap) and decrypts only touched 64 KiB pages.
/// - Decrypts only display metadata during listing and search; passwords, TOTP seeds, and FIDO2
///   private keys are decrypted strictly just-in-time for a single chosen credential.
/// - Merges un-drained `AutoFillEventInbox` entries into discovery, search, direct assertion,
///   monotonic `signCount`, password saves, and complete `excludeCredentials` checks.
public actor VaultReader {
    static let searchBatchSize = 200
    static let maximumSearchLimit = 500
    static let recentLookupLimit = 100

    let snapshotStore: AutoFillSnapshotStore
    let keyring: VaultKeyring
    private let keychain: KeychainBridge
    let lease: LockFreeAutoFillLease
    let eventInbox: AutoFillEventInbox

    private struct InFlightUnlock {
        let id: UUID
        let targetAccountID: String?
        let task: Task<String, Error>
    }

    private var unlockedLease: AutoFillLeaseRecord?
    private var activeSnapshot: AutoFillSnapshotReader?
    private var activeEquivalentDomains: EquivalentDomainMatcher = EquivalentDomainMatcher(equivalentDomains: [])
    private var cachedInboxSnapshot: AutoFillInboxSnapshot?
    private var cachedInboxAccountID: String?
    private var inFlightUnlock: InFlightUnlock?

    /// Creates a `VaultReader` backed by an immutable `.ovsnap` `AutoFillSnapshotStore`.
    public init(
        snapshotStore: AutoFillSnapshotStore,
        keyring: VaultKeyring = VaultKeyring(),
        keychain: KeychainBridge,
        lease: LockFreeAutoFillLease,
        eventInbox: AutoFillEventInbox
    ) {
        self.snapshotStore = snapshotStore
        self.keyring = keyring
        self.keychain = keychain
        self.lease = lease
        self.eventInbox = eventInbox
    }

    /// Account identifier of the currently unlocked session, if any.
    public var activeAccountID: String? {
        unlockedLease?.accountID
    }

    /// Returns `true` when an account session is unlocked in both `VaultReader` and `VaultKeyring`.
    public var isUnlocked: Bool {
        get async {
            guard let activeLease = unlockedLease, activeSnapshot != nil else { return false }
            return await keyring.isUnlocked(accountID: activeLease.accountID)
        }
    }

    // MARK: - Unlock & Lock-Free Lease Validation

    /// Returns all currently leased account identifiers ordered with the active account first.
    public func availableLeasedAccountIDs() async -> [String] {
        (try? await lease.allActiveLeases().map(\.accountID)) ?? []
    }

    /// Single-flight biometric unlock: returns immediately if already unlocked for
    /// `targetAccountID` (or any unlocked session when `targetAccountID == nil`), coalesces
    /// concurrent unlock requests targeting the same account onto one biometric prompt, and
    /// cleanly supersedes an in-flight unlock when `targetAccountID` changes.
    @discardableResult
    public func ensureUnlocked(
        reason: String,
        targetAccountID: String? = nil
    ) async throws -> String {
        if let activeLease = unlockedLease,
           activeSnapshot != nil,
           await keyring.isUnlocked(accountID: activeLease.accountID) {
            if targetAccountID == nil || activeLease.accountID == targetAccountID {
                return activeLease.accountID
            }
        }

        if let existing = inFlightUnlock {
            if existing.targetAccountID == targetAccountID {
                return try await existing.task.value
            }
            existing.task.cancel()
            inFlightUnlock = nil
        }

        let unlockID = UUID()
        let task = Task<String, Error> {
            try await self.unlockWithBiometrics(
                reason: reason,
                targetAccountID: targetAccountID
            )
        }
        inFlightUnlock = InFlightUnlock(
            id: unlockID,
            targetAccountID: targetAccountID,
            task: task
        )
        defer {
            if inFlightUnlock?.id == unlockID {
                inFlightUnlock = nil
            }
        }
        return try await task.value
    }

    /// Validates the cross-process AutoFill lease for `targetAccountID` (or the default active
    /// account when `nil`), unwraps the account's `UserKey` via biometrics, re-validates the
    /// lease to close cross-process account-switch/lock races, unlocks `VaultKeyring`, opens
    /// the immutable `.ovsnap` snapshot using the `UserKey`-derived snapshot key, and installs
    /// any enabled organization keys from snapshot metadata.
    @discardableResult
    public func unlockWithBiometrics(
        reason: String,
        targetAccountID: String? = nil
    ) async throws -> String {
        try Task.checkCancellation()
        let initialLease = try await validateLeaseOrFail(
            expectedAccountID: targetAccountID,
            expectedSessionID: nil
        )
        try Task.checkCancellation()

        let userKey: SymmetricCryptoKey
        do {
            userKey = try await keychain.unlockWithBiometrics(
                reason: reason,
                accountID: initialLease.accountID
            )
        } catch is CancellationError {
            throw CancellationError()
        } catch let bridgeError as SecurityBridgeError {
            throw Self.mapBiometricError(bridgeError)
        } catch {
            throw VaultReaderError.biometricUnavailable
        }
        defer { userKey.erase() }

        try Task.checkCancellation()

        // Re-validate lease after the interactive biometric prompt to fence against
        // cross-process lock, sign-out, expiry, or (for untargeted active-account unlock)
        // an active-account switch during user interaction.
        let confirmedLease = try await validateLeaseOrFail(
            expectedAccountID: targetAccountID,
            expectedSessionID: initialLease.sessionID
        )
        guard confirmedLease.accountID == initialLease.accountID else {
            await lock()
            throw VaultReaderError.leaseRevoked
        }
        try Task.checkCancellation()

        activeSnapshot?.close()
        activeSnapshot = nil
        activeEquivalentDomains = EquivalentDomainMatcher(equivalentDomains: [])
        cachedInboxSnapshot = nil
        cachedInboxAccountID = nil
        await keyring.lockAll()
        unlockedLease = nil

        do {
            _ = try await keyring.unlock(
                accountID: confirmedLease.accountID,
                userKey: userKey
            )
        } catch {
            throw VaultReaderError.invalidCredentialMaterial
        }

        let snapshot: AutoFillSnapshotReader
        do {
            let snapshotKey = try await keyring.deriveAutoFillSnapshotKey(
                accountID: confirmedLease.accountID
            )
            defer { snapshotKey.erase() }
            snapshot = try await snapshotStore.openSnapshot(
                accountID: confirmedLease.accountID,
                snapshotKey: snapshotKey
            )
        } catch {
            await keyring.lockAll()
            throw Self.mapStorageError(error)
        }

        if Task.isCancelled {
            snapshot.close()
            if unlockedLease?.accountID != confirmedLease.accountID {
                await keyring.lock(accountID: confirmedLease.accountID)
            }
            throw CancellationError()
        }

        await installOrganizationKeysBestEffort(
            accountID: confirmedLease.accountID,
            metadata: snapshot.metadata
        )

        if Task.isCancelled {
            snapshot.close()
            if unlockedLease?.accountID != confirmedLease.accountID {
                await keyring.lock(accountID: confirmedLease.accountID)
            }
            throw CancellationError()
        }

        activeSnapshot = snapshot
        activeEquivalentDomains = EquivalentDomainMatcher(
            equivalentDomains: snapshot.metadata.equivalentDomains
        )
        unlockedLease = confirmedLease
        return confirmedLease.accountID
    }

    /// Immediately closes the snapshot file descriptor, erases cached pages & all in-memory
    /// key material in `VaultKeyring`, and clears active session state.
    public func lock() async {
        inFlightUnlock?.task.cancel()
        inFlightUnlock = nil
        activeSnapshot?.close()
        activeSnapshot = nil
        activeEquivalentDomains = EquivalentDomainMatcher(equivalentDomains: [])
        cachedInboxSnapshot = nil
        cachedInboxAccountID = nil
        unlockedLease = nil
        await keyring.lockAll()
    }

    /// Responds to OS memory warnings by evicting the bounded snapshot page cache and
    /// cached decrypted inbox snapshot while keeping the active unlocked handle usable.
    public func handleMemoryWarning() {
        activeSnapshot?.evictPageCache()
        invalidateInboxCache()
    }

    func equivalentDomainMatcher() -> EquivalentDomainMatcher {
        activeEquivalentDomains
    }

    /// Returns the decrypted `AutoFillEventInbox` snapshot for `accountID` via zero-side-effect
    /// `inspectPendingSnapshot`, reusing the per-session cache until invalidated by a write,
    /// memory warning, or lock/unlock transition.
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
            fresh = try await eventInbox.inspectPendingSnapshot(
                accountID: accountID,
                keyring: keyring
            )
        } catch VaultKeyringError.locked {
            throw VaultReaderError.locked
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

    // MARK: - Internal Session & Lease Helpers

    private func validateLeaseOrFail(
        expectedAccountID: String?,
        expectedSessionID: UUID?
    ) async throws -> AutoFillLeaseRecord {
        let validation: LockFreeAutoFillLease.ValidationResult
        do {
            validation = try await lease.validate(
                expectedAccountID: expectedAccountID,
                expectedSessionID: expectedSessionID
            )
        } catch {
            await lock()
            throw VaultReaderError.leaseRevoked
        }

        guard case .valid(let record) = validation else {
            await lock()
            throw VaultReaderError.leaseRevoked
        }
        return record
    }

    func requireActiveSession() async throws -> AutoFillLeaseRecord {
        guard let activeLease = unlockedLease, activeSnapshot != nil else {
            throw VaultReaderError.locked
        }
        guard await keyring.isUnlocked(accountID: activeLease.accountID) else {
            await lock()
            throw VaultReaderError.locked
        }
        return try await validateLeaseOrFail(
            expectedAccountID: activeLease.accountID,
            expectedSessionID: activeLease.sessionID
        )
    }

    func requireSnapshot() throws -> AutoFillSnapshotReader {
        guard let activeSnapshot else {
            throw VaultReaderError.locked
        }
        return activeSnapshot
    }

    private func installOrganizationKeysBestEffort(
        accountID: String,
        metadata: AutoFillSnapshotMetadata
    ) async {
        let protectedPrivateKey: EncString? = metadata.encPrivateKey.flatMap {
            try? EncString(parsing: $0)
        }
        var protectedOrgKeys: [String: EncString] = [:]
        for org in metadata.organizations {
            if let enc = try? EncString(parsing: org.encOrgKey) {
                protectedOrgKeys[org.id] = enc
            }
        }

        guard protectedPrivateKey != nil || !protectedOrgKeys.isEmpty else {
            return
        }

        do {
            try await keyring.installOrganizationKeys(
                accountID: accountID,
                protectedPrivateKey: protectedPrivateKey,
                protectedOrgKeys: protectedOrgKeys,
                replaceExisting: true
            )
        } catch {
            if let protectedPrivateKey {
                try? await keyring.installOrganizationKeys(
                    accountID: accountID,
                    protectedPrivateKey: protectedPrivateKey,
                    protectedOrgKeys: [:],
                    replaceExisting: true
                )
            }
            for (orgID, encKey) in protectedOrgKeys {
                try? await keyring.installOrganizationKeys(
                    accountID: accountID,
                    protectedPrivateKey: nil,
                    protectedOrgKeys: [orgID: encKey],
                    replaceExisting: false
                )
            }
        }
    }
}
