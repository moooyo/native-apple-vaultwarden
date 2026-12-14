import Foundation
import VaultPrimitives

// MARK: - Pending Delivery Classification

/// Distinguishes why a locally accepted change has not yet been confirmed by the server.
public enum PendingDeliveryReason: Sendable, Equatable, Hashable {
    case inFlight
    case readyToSend
    case waitingForRetryTime(Date?)
    case waitingOnPrerequisite
    case unknownResultNeedsVerification
    case needsConflictReview
    case blockedByAccountKeyChange
    case blockedByPermissionOrValidation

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
                if row.id < existing { earliest[key] = row.id }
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
        if row.status == .inFlight { return .inFlight }
        switch row.issue {
        case .unconfirmedCreate: return .unknownResultNeedsVerification
        case .updateConflict, .deleteConflict: return .needsConflictReview
        case .accountKeyChanged: return .blockedByAccountKeyChange
        case .validationRejected: return .blockedByPermissionOrValidation
        case nil: break
        }

        switch row.status {
        case .inFlight: return .inFlight
        case .uncertain: return .unknownResultNeedsVerification
        case .conflict: return .needsConflictReview
        case .blocked: return .waitingOnPrerequisite
        case .retryScheduled: return .waitingForRetryTime(row.retryAt)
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

    /// Classifies `row` using its durable status, issue, retry deadline, and earlier pending rows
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

// MARK: - Pull & Delivery Reports

/// Status of server-to-device pull coverage.
public enum SyncPullReport: Sendable, Equatable {
    case notRun
    case refreshRequired
    case upToDate
    case completed(syncedCiphers: Int, syncedFolders: Int, deletedCiphers: Int)
    case partial(syncedCiphers: Int, syncedFolders: Int, droppedCount: Int)
    case accountKeyChanged
    case failed

    public var isComplete: Bool {
        switch self {
        case .upToDate, .completed: true
        case .notRun, .refreshRequired, .partial, .accountKeyChanged, .failed: false
        }
    }

    public var needsAttention: Bool {
        switch self {
        case .refreshRequired, .partial, .accountKeyChanged, .failed: true
        case .notRun, .upToDate, .completed: false
        }
    }
}

/// Status of local-to-server delivery across outbox commands and pending file uploads.
public struct SyncDeliveryReport: Sendable, Equatable {
    public let flushedCount: Int
    public let interrupted: Bool
    public let deferredForCoverageCount: Int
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
        deferredForCoverageCount: Int = 0,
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
        self.deferredForCoverageCount = max(0, deferredForCoverageCount)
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
        inFlightCount + readyToSendCount + waitingForRetryCount + waitingOnPrerequisiteCount
            + uncertainCount + conflictCount + keyChangedCount + rejectedCount
    }

    public var needsUserAttentionCount: Int {
        uncertainCount + conflictCount + keyChangedCount + rejectedCount + fileUploadIssueCount
    }

    public var hasPendingWork: Bool {
        totalPendingOutboxCount > 0 || pendingFileUploadCount > 0 || deferredForCoverageCount > 0
    }

    public var isConfirmed: Bool {
        !interrupted && !hasPendingWork
    }
}

// MARK: - Centralized Sync Status Report

/// High-level sync status classification shared by `SyncStatusScreen`, Settings, and accessibility.
public enum SyncStatusHeadline: Sendable, Equatable {
    case accountKeyChanged
    case syncFailed
    case deliveryInterrupted
    case needsReview(issueCount: Int)
    case partialSync
    case refreshRequired
    case waitingToSync
    case checkingStatus
    case upToDate
}

/// Pure input to `SyncStatusReport.reduce(_:)`.
public struct SyncStatusReportInput: Sendable, Equatable {
    public let lastOutcome: SyncOutcome?
    public let lastSyncAttemptFailed: Bool
    public let isLoading: Bool
    public let pendingCommands: [PendingChangeSummary]
    public let fileUploads: [PendingFileUpload]
    public let rescanRequired: Bool
    public let autoFillInbox: PendingAutoFillHandoffStatus
    public let autoFillInboxUnavailable: Bool
    public let statusReadFailed: Bool

    public init(
        lastOutcome: SyncOutcome? = nil,
        lastSyncAttemptFailed: Bool = false,
        isLoading: Bool = false,
        pendingCommands: [PendingChangeSummary] = [],
        fileUploads: [PendingFileUpload] = [],
        rescanRequired: Bool = false,
        autoFillInbox: PendingAutoFillHandoffStatus = PendingAutoFillHandoffStatus(),
        autoFillInboxUnavailable: Bool = false,
        statusReadFailed: Bool = false
    ) {
        self.lastOutcome = lastOutcome
        self.lastSyncAttemptFailed = lastSyncAttemptFailed
        self.isLoading = isLoading
        self.pendingCommands = pendingCommands
        self.fileUploads = fileUploads
        self.rescanRequired = rescanRequired
        self.autoFillInbox = autoFillInbox
        self.autoFillInboxUnavailable = autoFillInboxUnavailable
        self.statusReadFailed = statusReadFailed
    }
}

/// Truthful personal-vault sync status report combining pull coverage, server delivery,
/// and AutoFill handoff inbox state.
public struct SyncStatusReport: Sendable, Equatable {
    public let pull: SyncPullReport
    public let delivery: SyncDeliveryReport
    public let rescanRequired: Bool
    public let isLoading: Bool
    public let statusReadFailed: Bool
    public let autoFillInbox: PendingAutoFillHandoffStatus
    public let autoFillInboxUnavailable: Bool

    public init(
        pull: SyncPullReport,
        delivery: SyncDeliveryReport,
        rescanRequired: Bool = false,
        isLoading: Bool = false,
        statusReadFailed: Bool = false,
        autoFillInbox: PendingAutoFillHandoffStatus = PendingAutoFillHandoffStatus(),
        autoFillInboxUnavailable: Bool = false
    ) {
        self.pull = pull
        self.delivery = delivery
        self.rescanRequired = rescanRequired
        self.isLoading = isLoading
        self.statusReadFailed = statusReadFailed
        self.autoFillInbox = autoFillInbox
        self.autoFillInboxUnavailable = autoFillInboxUnavailable
    }

    public static func reduce(
        _ input: SyncStatusReportInput,
        earliestCommandIDs precomputedEarliest: [PendingDeliveryReason.EntityKey: Int64]? = nil
    ) -> SyncStatusReport {
        let pull: SyncPullReport
        if input.lastSyncAttemptFailed {
            pull = .failed
        } else if let outcome = input.lastOutcome {
            if outcome.accountKeyChanged {
                pull = .accountKeyChanged
            } else if outcome.partialPull {
                pull = .partial(
                    syncedCiphers: outcome.syncedCiphers,
                    syncedFolders: outcome.syncedFolders,
                    droppedCount: outcome.droppedMessages.count
                )
            } else if input.rescanRequired {
                pull = .refreshRequired
            } else if outcome.skippedUnchanged {
                pull = .upToDate
            } else {
                pull = .completed(
                    syncedCiphers: outcome.syncedCiphers,
                    syncedFolders: outcome.syncedFolders,
                    deletedCiphers: outcome.deletedCiphers
                )
            }
        } else if input.rescanRequired {
            pull = .refreshRequired
        } else {
            pull = .notRun
        }

        let earliestByEntity = precomputedEarliest ?? PendingDeliveryReason.earliestCommandIDs(in: input.pendingCommands)
        var inFlight = 0, ready = 0, waitingRetry = 0, waitingPrereq = 0
        var uncertain = 0, conflict = 0, keyChanged = 0, rejected = 0
        var earliestRetryAt: Date?

        for row in input.pendingCommands {
            let key = PendingDeliveryReason.EntityKey(entityType: row.entityType, entityID: row.entityID)
            switch PendingDeliveryReason.classify(row, earliestCommandIDForEntity: earliestByEntity[key]) {
            case .inFlight: inFlight += 1
            case .readyToSend: ready += 1
            case .waitingForRetryTime(let retryAt):
                waitingRetry += 1
                if let retryAt {
                    earliestRetryAt = earliestRetryAt.map { min($0, retryAt) } ?? retryAt
                }
            case .waitingOnPrerequisite: waitingPrereq += 1
            case .unknownResultNeedsVerification: uncertain += 1
            case .needsConflictReview: conflict += 1
            case .blockedByAccountKeyChange: keyChanged += 1
            case .blockedByPermissionOrValidation: rejected += 1
            }
        }

        let fileIssueCount = input.fileUploads.reduce(into: 0) { count, upload in
            if upload.state == .needsReview || upload.state == .unavailable { count += 1 }
        }

        let delivery = SyncDeliveryReport(
            flushedCount: input.lastSyncAttemptFailed ? 0 : (input.lastOutcome?.flushedOutboxOperations ?? 0),
            interrupted: input.lastOutcome?.deliveryInterrupted == true,
            deferredForCoverageCount: input.lastSyncAttemptFailed ? 0 : (input.lastOutcome?.deferredForCoverage ?? 0),
            inFlightCount: inFlight,
            readyToSendCount: ready,
            waitingForRetryCount: waitingRetry,
            waitingOnPrerequisiteCount: waitingPrereq,
            uncertainCount: uncertain,
            conflictCount: conflict,
            keyChangedCount: keyChanged,
            rejectedCount: rejected,
            pendingFileUploadCount: input.fileUploads.count,
            fileUploadIssueCount: fileIssueCount,
            earliestRetryAt: earliestRetryAt
        )

        return SyncStatusReport(
            pull: pull,
            delivery: delivery,
            rescanRequired: input.rescanRequired,
            isLoading: input.isLoading,
            statusReadFailed: input.statusReadFailed,
            autoFillInbox: input.autoFillInbox,
            autoFillInboxUnavailable: input.autoFillInboxUnavailable
        )
    }

    public var hasStagedAutoFillHandoffs: Bool {
        autoFillInbox.hasPendingEvents
    }

    public var hasAutoFillHandoffIssues: Bool {
        autoFillInboxUnavailable || autoFillInbox.hasQuarantinedEvents
    }

    public var isFullySynchronized: Bool {
        pull.isComplete
            && !rescanRequired
            && !isLoading
            && !statusReadFailed
            && delivery.isConfirmed
            && !hasStagedAutoFillHandoffs
            && !hasAutoFillHandoffIssues
    }

    public var needsAttention: Bool {
        pull.needsAttention
            || delivery.interrupted
            || delivery.needsUserAttentionCount > 0
            || hasAutoFillHandoffIssues
            || statusReadFailed
    }

    public var hasPendingWork: Bool {
        delivery.hasPendingWork || hasStagedAutoFillHandoffs
    }

    public var headline: SyncStatusHeadline {
        if pull == .accountKeyChanged { return .accountKeyChanged }
        if pull == .failed { return .syncFailed }
        if delivery.interrupted { return .deliveryInterrupted }
        let totalReviewCount = delivery.needsUserAttentionCount + autoFillInbox.quarantinedEventCount
        if totalReviewCount > 0 { return .needsReview(issueCount: totalReviewCount) }
        if case .partial = pull { return .partialSync }
        if pull == .refreshRequired || rescanRequired { return .refreshRequired }
        if statusReadFailed || autoFillInboxUnavailable { return .syncFailed }
        if delivery.hasPendingWork || hasStagedAutoFillHandoffs { return .waitingToSync }
        if isLoading { return .checkingStatus }
        if isFullySynchronized { return .upToDate }
        return .checkingStatus
    }
}
