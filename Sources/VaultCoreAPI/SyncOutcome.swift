import Foundation
import VaultPrimitives

/// Summary of a completed `SyncEngine` synchronization cycle.
public struct SyncOutcome: Codable, Sendable, Equatable {
    /// `true` when `GET /api/accounts/revision-date` matched the cached `lastRevisionDate`,
    /// avoiding a full `GET /api/sync` pull.
    public let skippedUnchanged: Bool
    /// Number of valid server ciphers upserted during the sync.
    public let syncedCiphers: Int
    /// Number of local ciphers deleted by omission during a clean full sync.
    public let deletedCiphers: Int
    /// Number of valid server folders synced.
    public let syncedFolders: Int
    /// Number of organization memberships synced.
    public let syncedOrganizations: Int
    /// Number of organization collections synced.
    public let syncedCollections: Int
    public var partialPull: Bool { !droppedMessages.isEmpty }
    /// Redacted diagnostic messages for soft-failed / dropped wire records.
    public let droppedMessages: [String]
    /// `true` when `profile.key` differed from the stored `account.encUserKey`.
    public let accountKeyChanged: Bool
    /// Canonical ISO-8601 revision timestamp recorded in `sync_state.lastRevisionDate`, if known.
    public let revisionDate: String?
    /// `true` when this outcome represents a narrow single-item refresh rather than a full pull.
    public let isIncremental: Bool

    public init(
        skippedUnchanged: Bool = false,
        syncedCiphers: Int = 0,
        deletedCiphers: Int = 0,
        syncedFolders: Int = 0,
        syncedOrganizations: Int = 0,
        syncedCollections: Int = 0,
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
        self.droppedMessages = droppedMessages
        self.accountKeyChanged = accountKeyChanged
        self.revisionDate = revisionDate
        self.isIncremental = isIncremental
    }
}
