import Foundation
import VaultPrimitives

// MARK: - Explicit Status Observations (Package N)

/// Identifies each independent status source contributing to `SyncStatusReport`.
public enum SyncStatusSource: String, CaseIterable, Sendable, Equatable, Hashable {
    /// Local pending and conflicted outbox commands.
    case pendingCommands
    /// Pending encrypted attachment and file Send upload jobs.
    case fileUploads
    /// Durable server-refresh / rescan obligation (`sync_state.lastRevisionDate == nil`).
    case rescanState
    /// On-device AutoFill snapshot publication status.
    case autoFillSnapshot
    /// System credential suggestions publication status.
    case systemSuggestions
    /// Local disposable search index status.
    case searchIndex
    /// AutoFill handoff inbox counts (staged and quarantined saves).
    case autoFillInbox

    /// Convenience group covering all sources returned by `ProjectionHealthServicing`.
    public static let projectionHealth: Set<SyncStatusSource> = [
        .rescanState,
        .autoFillSnapshot,
        .systemSuggestions,
    ]

    /// Convenience group covering all host SQLCipher database status sources.
    public static let hostDatabase: Set<SyncStatusSource> = [
        .pendingCommands,
        .fileUploads,
        .rescanState,
        .autoFillSnapshot,
        .systemSuggestions,
    ]
}

/// Redacted, non-sensitive reason why a configured status source could not be verified.
public enum SyncStatusUnavailableReason: String, Sendable, Equatable, Hashable {
    /// No runtime service was provided for a source not designated `.unsupported` by the composition root.
    case serviceUnavailable
    /// The account is locked or its session lease changed before sampling completed.
    case locked
    /// Local host storage or the AutoFill inbox could not be read.
    case storageUnavailable
    /// Vault state changed repeatedly while sampling; bounded retries were exhausted.
    case sampleChanged
    /// Another redacted read failure prevented verifying this source.
    case readFailed
}

/// Explicit per-source observation state.
///
/// Missing evidence is never collapsed into an empty list or `false`.
/// A previous confirmed value may remain attached as `lastKnown` for visibly stale display,
/// but it can never certify a new sample.
public enum SyncStatusObservation<Value: Sendable & Equatable>: Sendable, Equatable {
    /// Configured as applicable, but no read has been requested yet.
    case notRequested
    /// A read is currently in flight; `lastKnown` retains any visibly stale prior value.
    case loading(lastKnown: Value? = nil)
    /// Freshly verified value from the latest coherent sample.
    case known(Value)
    /// The latest read failed or the runtime service is absent; `lastKnown` is visibly stale only.
    case unavailable(reason: SyncStatusUnavailableReason, lastKnown: Value? = nil)
    /// Explicitly designated as not applicable by the composition root.
    case unsupported

    /// Returns the value strictly when this observation is `.known`; never returns stale values.
    public var knownValue: Value? {
        guard case .known(let value) = self else { return nil }
        return value
    }

    /// Returns the fresh value for `.known`, or the visibly stale `lastKnown` value if retained.
    public var displayValue: Value? {
        switch self {
        case .known(let value):
            return value
        case .loading(let lastKnown), .unavailable(_, let lastKnown):
            return lastKnown
        case .notRequested, .unsupported:
            return nil
        }
    }

    /// `true` when `displayValue` comes from a previous sample rather than a fresh `.known` read.
    public var isStaleDisplayValue: Bool {
        switch self {
        case .loading(let lastKnown), .unavailable(_, let lastKnown):
            return lastKnown != nil
        case .notRequested, .known, .unsupported:
            return false
        }
    }

    /// `true` strictly when the source is verified (`.known`) or explicitly `.unsupported`.
    public var isVerified: Bool {
        switch self {
        case .known, .unsupported:
            return true
        case .notRequested, .loading, .unavailable:
            return false
        }
    }

    public var isNotRequested: Bool {
        if case .notRequested = self { return true }
        return false
    }

    public var isLoading: Bool {
        if case .loading = self { return true }
        return false
    }

    public var isUnavailable: Bool {
        if case .unavailable = self { return true }
        return false
    }

    public var isUnsupported: Bool {
        if case .unsupported = self { return true }
        return false
    }

    public var unavailableReason: SyncStatusUnavailableReason? {
        guard case .unavailable(let reason, _) = self else { return nil }
        return reason
    }

    /// Transforms the inner value while preserving the observation state.
    public func map<U: Sendable & Equatable>(_ transform: (Value) -> U) -> SyncStatusObservation<U> {
        switch self {
        case .notRequested:
            return .notRequested
        case .loading(let lastKnown):
            return .loading(lastKnown: lastKnown.map(transform))
        case .known(let value):
            return .known(transform(value))
        case .unavailable(let reason, let lastKnown):
            return .unavailable(reason: reason, lastKnown: lastKnown.map(transform))
        case .unsupported:
            return .unsupported
        }
    }

    /// Transitions a configured source into `.loading`, retaining any prior value as visibly stale.
    public func transitioningToLoading() -> SyncStatusObservation<Value> {
        if case .unsupported = self {
            return .unsupported
        }
        return .loading(lastKnown: displayValue)
    }

    /// Transitions a configured source into `.unavailable`, retaining any prior value as visibly stale.
    public func transitioningToUnavailable(
        reason: SyncStatusUnavailableReason
    ) -> SyncStatusObservation<Value> {
        if case .unsupported = self {
            return .unsupported
        }
        return .unavailable(reason: reason, lastKnown: displayValue)
    }
}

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

/// Independent status of local-to-server delivery, separating outcomes, pending reasons,
/// and observation integrity.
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
    public let pendingCommandsObservation: SyncStatusObservation<Int>
    public let fileUploadsObservation: SyncStatusObservation<Int>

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
        earliestRetryAt: Date? = nil,
        pendingCommandsObservation: SyncStatusObservation<Int>? = nil,
        fileUploadsObservation: SyncStatusObservation<Int>? = nil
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

        let totalOutbox = inFlightCount
            + readyToSendCount
            + waitingForRetryCount
            + waitingOnPrerequisiteCount
            + uncertainCount
            + conflictCount
            + keyChangedCount
            + rejectedCount
        self.pendingCommandsObservation = pendingCommandsObservation ?? .known(totalOutbox)
        self.fileUploadsObservation = fileUploadsObservation ?? .known(pendingFileUploadCount)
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
        totalPendingOutboxCount > 0 || pendingFileUploadCount > 0 || deferredForCoverageCount > 0
    }

    public var isPendingCommandsVerified: Bool {
        pendingCommandsObservation.isVerified
    }

    public var isFileUploadsVerified: Bool {
        fileUploadsObservation.isVerified
    }

    public var isVerified: Bool {
        isPendingCommandsVerified && isFileUploadsVerified
    }

    public var hasUnavailableSources: Bool {
        pendingCommandsObservation.isUnavailable || fileUploadsObservation.isUnavailable
    }

    public var isLoading: Bool {
        pendingCommandsObservation.isLoading || fileUploadsObservation.isLoading
    }

    public var isConfirmed: Bool {
        !interrupted && !hasPendingWork && isVerified
    }
}

/// Independent status of local derived targets on this device (AutoFill snapshot,
/// system credential suggestions, and disposable local search index).
public struct SyncPublicationReport: Sendable, Equatable {
    public let autoFillSnapshotObservation: SyncStatusObservation<Bool>
    public let systemSuggestionsObservation: SyncStatusObservation<Bool>
    public let searchIndexObservation: SyncStatusObservation<SearchIndexStatus>

    public var autoFillSnapshotPending: Bool {
        autoFillSnapshotObservation.displayValue ?? false
    }

    public var systemSuggestionsPending: Bool {
        systemSuggestionsObservation.displayValue ?? false
    }

    public var searchIndexStatus: SearchIndexStatus? {
        searchIndexObservation.displayValue
    }

    public init(
        autoFillSnapshotPending: Bool = false,
        systemSuggestionsPending: Bool = false,
        searchIndexStatus: SearchIndexStatus? = nil
    ) {
        self.autoFillSnapshotObservation = .known(autoFillSnapshotPending)
        self.systemSuggestionsObservation = .known(systemSuggestionsPending)
        self.searchIndexObservation = searchIndexStatus.map { .known($0) } ?? .unsupported
    }

    public init(
        autoFillSnapshotObservation: SyncStatusObservation<Bool>,
        systemSuggestionsObservation: SyncStatusObservation<Bool>,
        searchIndexObservation: SyncStatusObservation<SearchIndexStatus>
    ) {
        self.autoFillSnapshotObservation = autoFillSnapshotObservation
        self.systemSuggestionsObservation = systemSuggestionsObservation
        self.searchIndexObservation = searchIndexObservation
    }

    public var isSearchBehind: Bool {
        guard let searchIndexStatus else { return false }
        return searchIndexStatus != .ready
    }

    public var hasAnyLag: Bool {
        autoFillSnapshotPending || systemSuggestionsPending || isSearchBehind
    }

    /// `true` strictly when the search index service positively reported `.unavailable`
    /// (requiring local index repair), never when the status read itself failed.
    public var canRetrySearchOnly: Bool {
        searchIndexObservation == .known(.unavailable)
    }

    public var isVerified: Bool {
        autoFillSnapshotObservation.isVerified
            && systemSuggestionsObservation.isVerified
            && searchIndexObservation.isVerified
    }

    public var hasUnavailableSources: Bool {
        autoFillSnapshotObservation.isUnavailable
            || systemSuggestionsObservation.isUnavailable
            || searchIndexObservation.isUnavailable
    }

    public var isLoading: Bool {
        autoFillSnapshotObservation.isLoading
            || systemSuggestionsObservation.isLoading
            || searchIndexObservation.isLoading
    }
}

/// Centralized high-level status classification shared by `SyncStatusScreen`,
/// Settings, handoff feedback, and accessibility announcements.
public enum SyncStatusHeadline: Sendable, Equatable {
    case accountKeyChanged
    case syncFailed
    case deliveryInterrupted
    case needsReview(issueCount: Int)
    case partialSync
    case refreshRequired
    case statusUnavailable(sources: [SyncStatusSource])
    case waitingToSync
    case localRepairNeeded
    case updatingDevice
    case checkingStatus
    case notVerified
    case upToDate
}

/// Pure input to the centralized `SyncStatusReport.reduce(_:)` classifier.
public struct SyncStatusReportInput: Sendable, Equatable {
    public let lastOutcome: SyncOutcome?
    public let lastSyncAttemptFailed: Bool
    public let pendingCommands: SyncStatusObservation<[PendingChangeSummary]>
    public let fileUploads: SyncStatusObservation<[PendingFileUpload]>
    public let rescanRequired: SyncStatusObservation<Bool>
    public let autoFillSnapshotPending: SyncStatusObservation<Bool>
    public let systemSuggestionsPending: SyncStatusObservation<Bool>
    public let searchIndex: SyncStatusObservation<SearchIndexStatus>
    public let autoFillInbox: SyncStatusObservation<PendingAutoFillHandoffStatus>

    public init(
        lastOutcome: SyncOutcome? = nil,
        lastSyncAttemptFailed: Bool = false,
        pendingCommands: SyncStatusObservation<[PendingChangeSummary]> = .notRequested,
        fileUploads: SyncStatusObservation<[PendingFileUpload]> = .notRequested,
        rescanRequired: SyncStatusObservation<Bool> = .notRequested,
        autoFillSnapshotPending: SyncStatusObservation<Bool> = .notRequested,
        systemSuggestionsPending: SyncStatusObservation<Bool> = .notRequested,
        searchIndex: SyncStatusObservation<SearchIndexStatus> = .notRequested,
        autoFillInbox: SyncStatusObservation<PendingAutoFillHandoffStatus> = .notRequested
    ) {
        self.lastOutcome = lastOutcome
        self.lastSyncAttemptFailed = lastSyncAttemptFailed
        self.pendingCommands = pendingCommands
        self.fileUploads = fileUploads
        self.rescanRequired = rescanRequired
        self.autoFillSnapshotPending = autoFillSnapshotPending
        self.systemSuggestionsPending = systemSuggestionsPending
        self.searchIndex = searchIndex
        self.autoFillInbox = autoFillInbox
    }
}

/// Truthful, non-collapsed status report separating pull coverage, server delivery,
/// on-device publication health, AutoFill handoff inbox state, and observation integrity.
public struct SyncStatusReport: Sendable, Equatable {
    public let pull: SyncPullReport
    public let delivery: SyncDeliveryReport
    public let publication: SyncPublicationReport
    public let rescanObservation: SyncStatusObservation<Bool>
    public let autoFillInboxObservation: SyncStatusObservation<PendingAutoFillHandoffStatus>
    public let hasStagedAutoFillHandoffs: Bool
    public let hasAutoFillHandoffIssues: Bool

    public init(
        pull: SyncPullReport,
        delivery: SyncDeliveryReport,
        publication: SyncPublicationReport,
        rescanObservation: SyncStatusObservation<Bool> = .known(false),
        autoFillInboxObservation: SyncStatusObservation<PendingAutoFillHandoffStatus>? = nil,
        hasStagedAutoFillHandoffs: Bool = false,
        hasAutoFillHandoffIssues: Bool = false
    ) {
        self.pull = pull
        self.delivery = delivery
        self.publication = publication
        self.rescanObservation = rescanObservation
        if let autoFillInboxObservation {
            self.autoFillInboxObservation = autoFillInboxObservation
        } else {
            self.autoFillInboxObservation = .known(
                PendingAutoFillHandoffStatus(
                    pendingEventCount: hasStagedAutoFillHandoffs ? 1 : 0,
                    quarantinedEventCount: hasAutoFillHandoffIssues ? 1 : 0
                )
            )
        }
        self.hasStagedAutoFillHandoffs = hasStagedAutoFillHandoffs
        self.hasAutoFillHandoffIssues = hasAutoFillHandoffIssues
    }

    /// Pure O(n) centralized reducer turning raw observations and pull outcomes into a `SyncStatusReport`.
    public static func reduce(
        _ input: SyncStatusReportInput,
        earliestCommandIDs precomputedEarliest: [PendingDeliveryReason.EntityKey: Int64]? = nil
    ) -> SyncStatusReport {
        let requiresRefreshDisplay = input.rescanRequired.displayValue == true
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
            } else if input.rescanRequired == .known(true) {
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
        } else if requiresRefreshDisplay {
            pull = .refreshRequired
        } else {
            pull = .notRun
        }

        let displayRows = input.pendingCommands.displayValue ?? []
        let earliestByEntity = precomputedEarliest ?? PendingDeliveryReason.earliestCommandIDs(in: displayRows)

        var inFlightCount = 0
        var readyToSendCount = 0
        var waitingForRetryCount = 0
        var waitingOnPrerequisiteCount = 0
        var uncertainCount = 0
        var conflictCount = 0
        var keyChangedCount = 0
        var rejectedCount = 0
        var earliestRetryAt: Date?

        for row in displayRows {
            let key = PendingDeliveryReason.EntityKey(entityType: row.entityType, entityID: row.entityID)
            switch PendingDeliveryReason.classify(row, earliestCommandIDForEntity: earliestByEntity[key]) {
            case .inFlight:
                inFlightCount += 1
            case .readyToSend:
                readyToSendCount += 1
            case .waitingForRetryTime(let retryAt):
                waitingForRetryCount += 1
                if let retryAt {
                    if let current = earliestRetryAt {
                        earliestRetryAt = min(current, retryAt)
                    } else {
                        earliestRetryAt = retryAt
                    }
                }
            case .waitingOnPrerequisite:
                waitingOnPrerequisiteCount += 1
            case .unknownResultNeedsVerification:
                uncertainCount += 1
            case .needsConflictReview:
                conflictCount += 1
            case .blockedByAccountKeyChange:
                keyChangedCount += 1
            case .blockedByPermissionOrValidation:
                rejectedCount += 1
            }
        }

        let displayUploads = input.fileUploads.displayValue ?? []
        let fileIssueCount = displayUploads.reduce(into: 0) { count, upload in
            if upload.state == .needsReview || upload.state == .unavailable {
                count += 1
            }
        }

        let delivery = SyncDeliveryReport(
            flushedCount: input.lastSyncAttemptFailed ? 0 : (input.lastOutcome?.flushedOutboxOperations ?? 0),
            interrupted: input.lastOutcome?.deliveryInterrupted == true,
            deferredForCoverageCount: input.lastSyncAttemptFailed ? 0 : (input.lastOutcome?.deferredForCoverage ?? 0),
            inFlightCount: inFlightCount,
            readyToSendCount: readyToSendCount,
            waitingForRetryCount: waitingForRetryCount,
            waitingOnPrerequisiteCount: waitingOnPrerequisiteCount,
            uncertainCount: uncertainCount,
            conflictCount: conflictCount,
            keyChangedCount: keyChangedCount,
            rejectedCount: rejectedCount,
            pendingFileUploadCount: displayUploads.count,
            fileUploadIssueCount: fileIssueCount,
            earliestRetryAt: earliestRetryAt,
            pendingCommandsObservation: input.pendingCommands.map(\.count),
            fileUploadsObservation: input.fileUploads.map(\.count)
        )

        let publication = SyncPublicationReport(
            autoFillSnapshotObservation: input.autoFillSnapshotPending,
            systemSuggestionsObservation: input.systemSuggestionsPending,
            searchIndexObservation: input.searchIndex
        )

        let displayInbox = input.autoFillInbox.displayValue
        let hasStaged = displayInbox?.hasPendingEvents == true
        let hasInboxIssues = input.autoFillInbox.isUnavailable || (displayInbox?.hasQuarantinedEvents == true)

        return SyncStatusReport(
            pull: pull,
            delivery: delivery,
            publication: publication,
            rescanObservation: input.rescanRequired,
            autoFillInboxObservation: input.autoFillInbox,
            hasStagedAutoFillHandoffs: hasStaged,
            hasAutoFillHandoffIssues: hasInboxIssues
        )
    }

    /// All configured sources whose latest observation is `.unavailable`, in deterministic order.
    public var unavailableSources: [SyncStatusSource] {
        var result: [SyncStatusSource] = []
        if delivery.pendingCommandsObservation.isUnavailable { result.append(.pendingCommands) }
        if delivery.fileUploadsObservation.isUnavailable { result.append(.fileUploads) }
        if rescanObservation.isUnavailable { result.append(.rescanState) }
        if publication.autoFillSnapshotObservation.isUnavailable { result.append(.autoFillSnapshot) }
        if publication.systemSuggestionsObservation.isUnavailable { result.append(.systemSuggestions) }
        if publication.searchIndexObservation.isUnavailable { result.append(.searchIndex) }
        if autoFillInboxObservation.isUnavailable { result.append(.autoFillInbox) }
        return result
    }

    /// All configured sources currently in `.loading`.
    public var loadingSources: [SyncStatusSource] {
        var result: [SyncStatusSource] = []
        if delivery.pendingCommandsObservation.isLoading { result.append(.pendingCommands) }
        if delivery.fileUploadsObservation.isLoading { result.append(.fileUploads) }
        if rescanObservation.isLoading { result.append(.rescanState) }
        if publication.autoFillSnapshotObservation.isLoading { result.append(.autoFillSnapshot) }
        if publication.systemSuggestionsObservation.isLoading { result.append(.systemSuggestions) }
        if publication.searchIndexObservation.isLoading { result.append(.searchIndex) }
        if autoFillInboxObservation.isLoading { result.append(.autoFillInbox) }
        return result
    }

    /// All configured sources still in `.notRequested`.
    public var unrequestedSources: [SyncStatusSource] {
        var result: [SyncStatusSource] = []
        if delivery.pendingCommandsObservation.isNotRequested { result.append(.pendingCommands) }
        if delivery.fileUploadsObservation.isNotRequested { result.append(.fileUploads) }
        if rescanObservation.isNotRequested { result.append(.rescanState) }
        if publication.autoFillSnapshotObservation.isNotRequested { result.append(.autoFillSnapshot) }
        if publication.systemSuggestionsObservation.isNotRequested { result.append(.systemSuggestions) }
        if publication.searchIndexObservation.isNotRequested { result.append(.searchIndex) }
        if autoFillInboxObservation.isNotRequested { result.append(.autoFillInbox) }
        return result
    }

    /// Returns the redacted unavailable reason for `source`, if its observation is `.unavailable`.
    public func unavailableReason(for source: SyncStatusSource) -> SyncStatusUnavailableReason? {
        switch source {
        case .pendingCommands:
            return delivery.pendingCommandsObservation.unavailableReason
        case .fileUploads:
            return delivery.fileUploadsObservation.unavailableReason
        case .rescanState:
            return rescanObservation.unavailableReason
        case .autoFillSnapshot:
            return publication.autoFillSnapshotObservation.unavailableReason
        case .systemSuggestions:
            return publication.systemSuggestionsObservation.unavailableReason
        case .searchIndex:
            return publication.searchIndexObservation.unavailableReason
        case .autoFillInbox:
            return autoFillInboxObservation.unavailableReason
        }
    }

    public var hasUnavailableSources: Bool {
        delivery.hasUnavailableSources
            || rescanObservation.isUnavailable
            || publication.hasUnavailableSources
            || autoFillInboxObservation.isUnavailable
    }

    public var isLoadingObservations: Bool {
        delivery.isLoading
            || rescanObservation.isLoading
            || publication.isLoading
            || autoFillInboxObservation.isLoading
    }

    public var allObservationsVerified: Bool {
        rescanObservation.isVerified
            && delivery.isVerified
            && publication.isVerified
            && autoFillInboxObservation.isVerified
    }

    public var hasUnverifiedSources: Bool {
        !allObservationsVerified
    }

    /// `true` strictly when pull completed cleanly with no rescan obligation,
    /// every required observation is verified (`.known` or `.unsupported`),
    /// all local deliveries are confirmed, no on-device publication targets are behind,
    /// and no AutoFill handoffs remain pending or broken.
    public var isFullySynchronized: Bool {
        pull.isComplete
            && rescanObservation != .known(true)
            && allObservationsVerified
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
            || publication.searchIndexObservation == .known(.unavailable)
            || hasAutoFillHandoffIssues
            || hasUnavailableSources
    }

    /// `true` when work is still pending (server delivery, local publication catch-up,
    /// or staged AutoFill handoffs).
    public var hasPendingWork: Bool {
        delivery.hasPendingWork
            || publication.hasAnyLag
            || hasStagedAutoFillHandoffs
    }

    /// Single centralized headline decision consumed by `SyncStatusScreen`,
    /// `SettingsScreen`, handoff feedback, and accessibility announcements.
    public var headline: SyncStatusHeadline {
        if pull == .accountKeyChanged {
            return .accountKeyChanged
        }
        if pull == .failed {
            return .syncFailed
        }
        if delivery.interrupted {
            return .deliveryInterrupted
        }
        let quarantinedCount = autoFillInboxObservation.displayValue?.quarantinedEventCount ?? 0
        let totalReviewCount = delivery.needsUserAttentionCount + quarantinedCount
        if totalReviewCount > 0 {
            return .needsReview(issueCount: totalReviewCount)
        }
        if case .partial = pull {
            return .partialSync
        }
        if pull == .refreshRequired {
            return .refreshRequired
        }
        let missing = unavailableSources
        if !missing.isEmpty {
            return .statusUnavailable(sources: missing)
        }
        if delivery.hasPendingWork || hasStagedAutoFillHandoffs {
            return .waitingToSync
        }
        if publication.searchIndexObservation == .known(.unavailable) {
            return .localRepairNeeded
        }
        if publication.hasAnyLag {
            return .updatingDevice
        }
        if isLoadingObservations {
            return .checkingStatus
        }
        if isFullySynchronized {
            return .upToDate
        }
        return .notVerified
    }
}
