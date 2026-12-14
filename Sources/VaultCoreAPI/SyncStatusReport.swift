import Foundation
import VaultPrimitives

// MARK: - Separate Sync Outcomes & Pending Reasons (Package D)

/// Distinguishes why a locally accepted change has not yet been confirmed by the server.
public enum PendingDeliveryReason: Sendable, Equatable, Hashable {
    /// Actively sending or verifying against the server right now.
    case inFlight
    /// Saved locally on this device and eligible to send on the next sync pass.
    case readyToSend
    /// Deferred until a retry backoff deadline (or eligible to retry once due).
    case waitingForRetryTime(Date?)
    /// Blocked on an earlier pending change or prerequisite before dispatch is permitted.
    case waitingOnPrerequisite
    /// Previous dispatch result is unknown; verify against the server before discarding (no blind resend).
    case unknownResultNeedsVerification
    /// Local and server edits diverged; user review required (`.updateConflict` / `.deleteConflict`).
    case needsConflictReview
    /// Account encryption key changed on the server; sign-in or review required (`.accountKeyChanged`).
    case blockedByAccountKeyChange
    /// Server rejected this mutation due to permissions or validation (`.validationRejected`).
    case blockedByPermissionOrValidation

    /// Composite key identifying a single local entity across pending outbox commands.
    public struct EntityKey: Hashable, Sendable {
        public let entityType: OutboxEntityType
        public let entityID: String

        public init(entityType: OutboxEntityType, entityID: String) {
            self.entityType = entityType
            self.entityID = entityID
        }
    }

    /// Computes the earliest (minimum) pending outbox command ID per `(entityType, entityID)` in O(n).
    public static func earliestCommandIDs(in rows: [PendingChangeSummary]) -> [EntityKey: Int64] {
        var earliest: [EntityKey: Int64] = [:]
        earliest.reserveCapacity(rows.count)
        for row in rows {
            let key = EntityKey(entityType: row.entityType, entityID: row.entityID)
            if let existing = earliest[key] {
                if row.id < existing {
                    earliest[key] = row.id
                }
            } else {
                earliest[key] = row.id
            }
        }
        return earliest
    }

    /// Classifies `row` in O(1) using precomputed `earliestCommandIDForEntity`.
    public static func classify(
        _ row: PendingChangeSummary,
        earliestCommandIDForEntity: Int64?
    ) -> PendingDeliveryReason {
        if row.status == .inFlight {
            return .inFlight
        }
        switch row.issue {
        case .unconfirmedCreate:
            return .unknownResultNeedsVerification
        case .updateConflict, .deleteConflict:
            return .needsConflictReview
        case .accountKeyChanged:
            return .blockedByAccountKeyChange
        case .validationRejected:
            return .blockedByPermissionOrValidation
        case nil:
            break
        }

        switch row.status {
        case .inFlight:
            return .inFlight
        case .uncertain:
            return .unknownResultNeedsVerification
        case .conflict:
            return .needsConflictReview
        case .blocked:
            return .waitingOnPrerequisite
        case .retryScheduled:
            return .waitingForRetryTime(row.retryAt)
        case .queued:
            if let earliestID = earliestCommandIDForEntity, earliestID < row.id {
                return .waitingOnPrerequisite
            }
            if let retryAt = row.retryAt {
                return .waitingForRetryTime(retryAt)
            }
            return .readyToSend
        }
    }

    /// Classifies `row` using its durable status, issue, retry deadline, and any earlier pending rows
    /// for the same entity within `allPendingRows`.
    public static func classify(
        _ row: PendingChangeSummary,
        within allPendingRows: [PendingChangeSummary]
    ) -> PendingDeliveryReason {
        var earliestID: Int64?
        for candidate in allPendingRows
            where candidate.entityType == row.entityType && candidate.entityID == row.entityID {
            if let current = earliestID {
                if candidate.id < current { earliestID = candidate.id }
            } else {
                earliestID = candidate.id
            }
        }
        return classify(row, earliestCommandIDForEntity: earliestID)
    }
}

/// Independent status of server-to-device pull coverage.
public enum SyncPullReport: Sendable, Equatable {
    /// No sync has run in this session and no durable refresh obligation is recorded.
    case notRun
    /// Durable state indicates a previous pull was incomplete (e.g. missing safe watermark after relaunch)
    /// and a full refresh is still required.
    case refreshRequired
    /// Remote revision matched local watermark cleanly with complete coverage.
    case upToDate
    /// Full pull completed cleanly and committed validated server data.
    case completed(syncedCiphers: Int, syncedFolders: Int, deletedCiphers: Int)
    /// Pull committed permitted data, but some server records or scopes could not be refreshed.
    case partial(syncedCiphers: Int, syncedFolders: Int, droppedCount: Int)
    /// Server account encryption key changed; local data was not overwritten and delivery was paused.
    case accountKeyChanged
    /// Most recent sync attempt failed before a pull result could be committed.
    case failed

    /// `true` strictly when server pull coverage is verified complete.
    public var isComplete: Bool {
        switch self {
        case .upToDate, .completed:
            return true
        case .notRun, .refreshRequired, .partial, .accountKeyChanged, .failed:
            return false
        }
    }

    /// `true` when pull coverage is incomplete, failed, or requires user action.
    public var needsAttention: Bool {
        switch self {
        case .refreshRequired, .partial, .accountKeyChanged, .failed:
            return true
        case .notRun, .upToDate, .completed:
            return false
        }
    }
}

/// Independent status of local-to-server delivery, separating outcomes and pending reasons.
public struct SyncDeliveryReport: Sendable, Equatable {
    public let flushedCount: Int
    public let interrupted: Bool
    public let inFlightCount: Int
    public let readyToSendCount: Int
    public let waitingForRetryCount: Int
    public let waitingOnPrerequisiteCount: Int
    public let uncertainCount: Int
    public let conflictCount: Int
    public let keyChangedCount: Int
    public let rejectedCount: Int
    public let pendingFileUploadCount: Int
    public let fileUploadIssueCount: Int
    public let earliestRetryAt: Date?

    public init(
        flushedCount: Int = 0,
        interrupted: Bool = false,
        inFlightCount: Int = 0,
        readyToSendCount: Int = 0,
        waitingForRetryCount: Int = 0,
        waitingOnPrerequisiteCount: Int = 0,
        uncertainCount: Int = 0,
        conflictCount: Int = 0,
        keyChangedCount: Int = 0,
        rejectedCount: Int = 0,
        pendingFileUploadCount: Int = 0,
        fileUploadIssueCount: Int = 0,
        earliestRetryAt: Date? = nil
    ) {
        self.flushedCount = flushedCount
        self.interrupted = interrupted
        self.inFlightCount = inFlightCount
        self.readyToSendCount = readyToSendCount
        self.waitingForRetryCount = waitingForRetryCount
        self.waitingOnPrerequisiteCount = waitingOnPrerequisiteCount
        self.uncertainCount = uncertainCount
        self.conflictCount = conflictCount
        self.keyChangedCount = keyChangedCount
        self.rejectedCount = rejectedCount
        self.pendingFileUploadCount = pendingFileUploadCount
        self.fileUploadIssueCount = fileUploadIssueCount
        self.earliestRetryAt = earliestRetryAt
    }

    public var totalPendingOutboxCount: Int {
        inFlightCount
            + readyToSendCount
            + waitingForRetryCount
            + waitingOnPrerequisiteCount
            + uncertainCount
            + conflictCount
            + keyChangedCount
            + rejectedCount
    }

    public var needsUserAttentionCount: Int {
        uncertainCount + conflictCount + keyChangedCount + rejectedCount + fileUploadIssueCount
    }

    public var hasPendingWork: Bool {
        totalPendingOutboxCount > 0 || pendingFileUploadCount > 0
    }

    public var isConfirmed: Bool {
        !interrupted && !hasPendingWork
    }
}

/// Independent status of local derived targets on this device (AutoFill snapshot,
/// system credential suggestions, and disposable local search index).
public struct SyncPublicationReport: Sendable, Equatable {
    public let autoFillSnapshotPending: Bool
    public let systemSuggestionsPending: Bool
    public let searchIndexStatus: SearchIndexStatus?

    public init(
        autoFillSnapshotPending: Bool = false,
        systemSuggestionsPending: Bool = false,
        searchIndexStatus: SearchIndexStatus? = nil
    ) {
        self.autoFillSnapshotPending = autoFillSnapshotPending
        self.systemSuggestionsPending = systemSuggestionsPending
        self.searchIndexStatus = searchIndexStatus
    }

    public var isSearchBehind: Bool {
        guard let searchIndexStatus else { return false }
        return searchIndexStatus != .ready
    }

    public var hasAnyLag: Bool {
        autoFillSnapshotPending || systemSuggestionsPending || isSearchBehind
    }

    public var canRetrySearchOnly: Bool {
        searchIndexStatus == .unavailable
    }
}

/// Truthful, non-collapsed status report separating pull coverage, server delivery,
/// on-device publication health, and AutoFill handoff inbox state.
public struct SyncStatusReport: Sendable, Equatable {
    public let pull: SyncPullReport
    public let delivery: SyncDeliveryReport
    public let publication: SyncPublicationReport
    public let hasStagedAutoFillHandoffs: Bool
    public let hasAutoFillHandoffIssues: Bool

    public init(
        pull: SyncPullReport,
        delivery: SyncDeliveryReport,
        publication: SyncPublicationReport,
        hasStagedAutoFillHandoffs: Bool = false,
        hasAutoFillHandoffIssues: Bool = false
    ) {
        self.pull = pull
        self.delivery = delivery
        self.publication = publication
        self.hasStagedAutoFillHandoffs = hasStagedAutoFillHandoffs
        self.hasAutoFillHandoffIssues = hasAutoFillHandoffIssues
    }

    /// `true` strictly when pull completed cleanly, all local deliveries are confirmed,
    /// no on-device publication targets are behind, and no AutoFill handoffs remain pending or broken.
    public var isFullySynchronized: Bool {
        pull.isComplete
            && delivery.isConfirmed
            && !publication.hasAnyLag
            && !hasStagedAutoFillHandoffs
            && !hasAutoFillHandoffIssues
    }

    /// `true` when any dimension requires user attention, review, or recovery action.
    public var needsAttention: Bool {
        pull.needsAttention
            || delivery.interrupted
            || delivery.needsUserAttentionCount > 0
            || publication.searchIndexStatus == .unavailable
            || hasAutoFillHandoffIssues
    }

    /// `true` when work is still pending (server delivery, local publication catch-up,
    /// or staged AutoFill handoffs).
    public var hasPendingWork: Bool {
        delivery.hasPendingWork
            || publication.hasAnyLag
            || hasStagedAutoFillHandoffs
    }
}
