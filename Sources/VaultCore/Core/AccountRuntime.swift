import Foundation
import VaultAutoFillEngine
import VaultPrimitives

/// Consolidated per-account runtime state owned by `VaultContainer`.
///
/// Replaces 13 separate account-keyed dictionaries with a single cohesive runtime unit per account
/// so lock, sign-out, and background suspension tear down every per-account handle (SignalR push
/// task, WebSocket client, `HKDF(UserKey)` search index database, metadata cache, API client,
/// sync engine, and session lease) atomically with zero risk of cross-account residue.
struct AccountRuntime: Sendable {
    struct DetachedLockResources: Sendable {
        let pushTask: Task<Void, Never>?
        let signalRClient: SignalRClient?
        let searchIndexDatabase: VaultSearchIndexDatabase?
        let iconFetcher: WebsiteIconFetcher?
    }

    struct DetachedSignOutResources: Sendable {
        let pushTask: Task<Void, Never>?
        let signalRClient: SignalRClient?
        let searchIndexDatabase: VaultSearchIndexDatabase?
        let iconFetcher: WebsiteIconFetcher?
        let syncEngine: SyncEngine?
    }

    let accountID: String
    let sessionActor: AccountSessionActor

    var autoFillAccessMode: AutoFillAccessMode?
    var sessionLease: AccountSessionLease?
    var apiClient: (environment: ServerEnvironment, client: BitwardenAPIClient)?
    var syncEngine: (environment: ServerEnvironment, engine: SyncEngine)?
    var iconFetcher: (environment: ServerEnvironment, fetcher: WebsiteIconFetcher)?

    var metadataCache: VaultContainer.SnapshotMetadataCache?
    var indexGeneration: UInt64 = 0
    var syncedIndexGeneration: UInt64?
    var fullIndexSyncCount: Int = 0
    var masterPasswordUnlockGeneration: UInt64 = 0

    var searchIndexDatabase: VaultSearchIndexDatabase?
    var pushTask: Task<Void, Never>?
    var signalRClient: SignalRClient?
    /// Ephemeral Bitwarden/Vaultwarden `userVerificationToken` JWT returned by
    /// `POST /api/two-factor/get-authenticator`, retained strictly inside Core memory and wiped
    /// on lock, sign-out, or authenticator activation.
    var pendingAuthenticatorUVT: (secretKey: String, token: String, issuedAt: Date)?

    init(accountID: String) {
        self.accountID = accountID
        self.sessionActor = AccountSessionActor(accountID: accountID)
    }

    mutating func invalidateMetadata() {
        metadataCache = nil
        indexGeneration &+= 1
    }

    mutating func invalidateSearchIndex() {
        syncedIndexGeneration = nil
        metadataCache = nil
        indexGeneration &+= 1
    }

    mutating func detachRealtimePush() -> (Task<Void, Never>?, SignalRClient?) {
        let task = pushTask
        let client = signalRClient
        pushTask = nil
        signalRClient = nil
        return (task, client)
    }

    mutating func detachResourcesForLock() -> DetachedLockResources {
        let detached = DetachedLockResources(
            pushTask: pushTask,
            signalRClient: signalRClient,
            searchIndexDatabase: searchIndexDatabase,
            iconFetcher: iconFetcher?.fetcher
        )
        pushTask = nil
        signalRClient = nil
        searchIndexDatabase = nil
        iconFetcher = nil
        sessionLease = nil
        pendingAuthenticatorUVT = nil
        metadataCache = nil
        syncedIndexGeneration = nil
        indexGeneration &+= 1
        return detached
    }

    mutating func detachResourcesForSignOut() -> DetachedSignOutResources {
        let lockResources = detachResourcesForLock()
        let detachedEngine = syncEngine?.engine
        syncEngine = nil
        apiClient = nil
        autoFillAccessMode = nil
        return DetachedSignOutResources(
            pushTask: lockResources.pushTask,
            signalRClient: lockResources.signalRClient,
            searchIndexDatabase: lockResources.searchIndexDatabase,
            iconFetcher: lockResources.iconFetcher,
            syncEngine: detachedEngine
        )
    }
}
