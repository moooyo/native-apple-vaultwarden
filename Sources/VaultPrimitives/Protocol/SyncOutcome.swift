import Foundation

/// Summary of a completed `SyncEngine` synchronization cycle.
public struct SyncOutcome: Codable, Sendable, Equatable {
    /// `true` when `GET /api/accounts/revision-date` matched the cached `lastRevisionDate`
    /// and the local outbox was empty, avoiding a full `GET /api/sync` pull.
    public let skippedUnchanged: Bool
    /// Number of valid server ciphers upserted or reconciled during the sync.
    public let syncedCiphers: Int
    /// Number of local ciphers deleted by omission during a clean full sync.
    public let deletedCiphers: Int
    /// Number of valid server folders synced.
    public let syncedFolders: Int
    /// Number of organization memberships synced.
    public let syncedOrganizations: Int
    /// Number of organization collections synced.
    public let syncedCollections: Int
    /// Number of `.unconfirmedCreate` outbox rows matched and reconciled atomically.
    public let reconciledCreates: Int
    /// Number of offline cipher update conflicts automatically resolved via field-level 3-way merge.
    public let mergedConflicts: Int
    /// Number of queued outbox operations successfully flushed to the server.
    public package(set) var flushedOutboxOperations: Int
    /// The pull committed, but the delivery round could not finish.
    public package(set) var deliveryInterrupted: Bool
    /// Commands withheld because this pull could not verify their prerequisites.
    public package(set) var deferredForCoverage: Int
    public var partialPull: Bool { !droppedMessages.isEmpty }
    /// Redacted diagnostic messages for soft-failed / dropped wire records.
    public let droppedMessages: [String]
    /// `true` when `profile.key` differed from the stored `account.encUserKey`;
    /// outbox rows were parked as `.accountKeyChanged` and local data was not overwritten.
    public let accountKeyChanged: Bool
    /// Canonical ISO-8601 revision timestamp recorded in `sync_state.lastRevisionDate`, if known.
    public let revisionDate: String?
    /// `true` when this outcome represents a narrow incremental push (single-item refresh)
    /// rather than a full inventory sync. Incremental outcomes must never advance
    /// `lastSuccessfulPullAt` or clear a broader pull failure (R24).
    public let isIncremental: Bool

    public init(
        skippedUnchanged: Bool = false,
        syncedCiphers: Int = 0,
        deletedCiphers: Int = 0,
        syncedFolders: Int = 0,
        syncedOrganizations: Int = 0,
        syncedCollections: Int = 0,
        reconciledCreates: Int = 0,
        mergedConflicts: Int = 0,
        flushedOutboxOperations: Int = 0,
        deliveryInterrupted: Bool = false,
        deferredForCoverage: Int = 0,
        droppedMessages: [String] = [],
        accountKeyChanged: Bool = false,
        revisionDate: String? = nil,
        isIncremental: Bool = false
    ) {
        self.skippedUnchanged = skippedUnchanged
        self.syncedCiphers = syncedCiphers
        self.deletedCiphers = deletedCiphers
        self.syncedFolders = syncedFolders
        self.syncedOrganizations = syncedOrganizations
        self.syncedCollections = syncedCollections
        self.reconciledCreates = reconciledCreates
        self.mergedConflicts = mergedConflicts
        self.flushedOutboxOperations = flushedOutboxOperations
        self.deliveryInterrupted = deliveryInterrupted
        self.deferredForCoverage = deferredForCoverage
        self.droppedMessages = droppedMessages
        self.accountKeyChanged = accountKeyChanged
        self.revisionDate = revisionDate
        self.isIncremental = isIncremental
    }
}
