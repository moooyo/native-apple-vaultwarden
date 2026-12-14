import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - Sync & Outbox Status

/// Truthful user-visible status of AutoFill handoff staging, local import, and server delivery.
public enum AutoFillHandoffFeedback: Sendable, Equatable {
    /// Staged AutoFill saves exist in the inbox while the account is locked.
    case waitingForUnlock(pendingCount: Int)
    /// Staged AutoFill saves were committed locally and confirmed synced to the server.
    case importedAndSynced(importedCount: Int)
    /// Staged AutoFill saves were committed locally on this device and queued for server sync.
    case importedPendingSync(importedCount: Int, queuedOutboxCount: Int)
    /// Drain completed, but staged or quarantined inbox entries still remain.
    case stagedRemaining(importedCount: Int, pendingCount: Int, quarantinedCount: Int)
    /// Quarantined or unreadable AutoFill inbox entries need attention.
    case needsAttention(quarantinedCount: Int, isIndeterminate: Bool)
}

/// Synchronization, pending outbox inspection/conflict resolution, and AutoFill handoff ViewModel.
@MainActor
@Observable
public final class SyncStatusViewModel {
    /// Bounded number of fresh-sample retries when host state changes during independent reads.
    public static let maxFreshnessSampleAttempts = 3

    public private(set) var isSyncing: Bool = false
    public private(set) var lastOutcome: SyncOutcome?
    /// Timestamp of the most recent sync attempt (including failed or partial attempts).
    public private(set) var lastAttemptedSyncAt: Date?
    /// Timestamp of the most recent complete server pull (never advanced by partial/failed/keyChanged pulls).
    public private(set) var lastSuccessfulPullAt: Date?
    /// Timestamp when `statusReport.isFullySynchronized` was last positively verified.
    public private(set) var lastFullyVerifiedAt: Date?
    public var lastSyncedAt: Date? { lastSuccessfulPullAt }
    public private(set) var lastSyncAttemptFailed: Bool = false

    // MARK: - Explicit Per-Source Observations (Package N)

    public private(set) var pendingCommandsObservation: SyncStatusObservation<[PendingChangeSummary]> {
        didSet {
            earliestPendingIDByEntity = PendingDeliveryReason.earliestCommandIDs(in: pendingOutbox)
        }
    }
    public private(set) var fileUploadsObservation: SyncStatusObservation<[PendingFileUpload]>
    public private(set) var rescanObservation: SyncStatusObservation<Bool>
    public private(set) var autoFillSnapshotObservation: SyncStatusObservation<Bool>
    public private(set) var systemSuggestionsObservation: SyncStatusObservation<Bool>
    public private(set) var searchIndexObservation: SyncStatusObservation<SearchIndexStatus>
    public private(set) var autoFillInboxObservation: SyncStatusObservation<PendingAutoFillHandoffStatus>

    public private(set) var activeAccountID: String?
    public private(set) var lastSampleContext: SyncStatusSampleContext?
    public private(set) var lastSampleSequence: UInt64 = 0
    public private(set) var isRetryingStatusReads: Bool = false
    public private(set) var isRetryingSearchIndex: Bool = false
    public private(set) var activeFileUploadID: UUID?
    public private(set) var isResolvingOutbox: Bool = false
    public private(set) var isDrainingPasskeys: Bool = false
    public private(set) var lastDrainedPasskeyCount: Int = 0
    public private(set) var lastHandoffOutcome: AutoFillHandoffFeedback?
    public private(set) var hasQueuedPostImportSync: Bool = false
    public var errorMessage: String?

    // MARK: - Compatibility Projections (Display Values; Never Certify Unknowns)

    public var pendingOutbox: [PendingChangeSummary] {
        pendingCommandsObservation.displayValue ?? []
    }

    public var pendingFileUploads: [PendingFileUpload] {
        fileUploadsObservation.displayValue ?? []
    }

    public var projectionHealth: ProjectionHealth? {
        let snapshot = autoFillSnapshotObservation.displayValue
        let suggestions = systemSuggestionsObservation.displayValue
        let refresh = rescanObservation.displayValue
        guard snapshot != nil || suggestions != nil || refresh != nil else {
            return nil
        }
        return ProjectionHealth(
            snapshotPending: snapshot ?? false,
            suggestionsPending: suggestions ?? false,
            requiresFullRefresh: refresh ?? false
        )
    }

    public var searchIndexStatus: SearchIndexStatus? {
        searchIndexObservation.displayValue
    }

    public var pendingAutoFillStatus: PendingAutoFillHandoffStatus {
        autoFillInboxObservation.displayValue ?? PendingAutoFillHandoffStatus()
    }

    public var isAutoFillStatusIndeterminate: Bool {
        autoFillInboxObservation.isUnavailable
    }

    public var isPendingOutboxStale: Bool {
        pendingCommandsObservation.isStaleDisplayValue
    }

    public var isPendingFileUploadsStale: Bool {
        fileUploadsObservation.isStaleDisplayValue
    }

    public var isProjectionHealthStale: Bool {
        rescanObservation.isStaleDisplayValue
            || autoFillSnapshotObservation.isStaleDisplayValue
            || systemSuggestionsObservation.isStaleDisplayValue
    }

    public var isSearchIndexStatusStale: Bool {
        searchIndexObservation.isStaleDisplayValue
    }

    public var isAutoFillStatusStale: Bool {
        autoFillInboxObservation.isStaleDisplayValue
    }

    public var conflictedOutbox: [PendingChangeSummary] {
        pendingOutbox.filter { $0.issue != nil && $0.status != .inFlight }
    }

    public var queuedOutbox: [PendingChangeSummary] {
        pendingOutbox.filter { $0.issue == nil || $0.status == .inFlight }
    }

    public var hasOutboxIssues: Bool {
        !conflictedOutbox.isEmpty
    }

    public var hasPendingServerDelivery: Bool {
        !queuedOutbox.isEmpty
    }

    public var isUpdatingFileUpload: Bool {
        activeFileUploadID != nil
    }

    public var hasPendingFileUploads: Bool {
        !pendingFileUploads.isEmpty
    }

    public var fileUploadIssueCount: Int {
        pendingFileUploads.filter { $0.state == .needsReview || $0.state == .unavailable }.count
    }

    public var hasFileUploadIssues: Bool {
        fileUploadIssueCount > 0
    }

    public func canResumeFileUpload(_ upload: PendingFileUpload) -> Bool {
        !upload.isActive && activeFileUploadID == nil && upload.state != .unavailable
    }

    public func canDiscardFileUpload(_ upload: PendingFileUpload) -> Bool {
        !upload.isActive && activeFileUploadID == nil
    }

    public var hasPendingAutoFillHandoffs: Bool {
        pendingAutoFillStatus.hasAnyPendingWork || isAutoFillStatusIndeterminate
    }

    /// Classifies why `row` is still awaiting server confirmation in O(1) using precomputed queue order.
    public func pendingReason(for row: PendingChangeSummary) -> PendingDeliveryReason {
        let key = PendingDeliveryReason.EntityKey(entityType: row.entityType, entityID: row.entityID)
        return PendingDeliveryReason.classify(row, earliestCommandIDForEntity: earliestPendingIDByEntity[key])
    }

    /// Centralized, non-collapsed status report reduced purely from explicit observations.
    public var statusReport: SyncStatusReport {
        SyncStatusReport.reduce(
            SyncStatusReportInput(
                lastOutcome: lastOutcome,
                lastSyncAttemptFailed: lastSyncAttemptFailed,
                pendingCommands: pendingCommandsObservation,
                fileUploads: fileUploadsObservation,
                rescanRequired: rescanObservation,
                autoFillSnapshotPending: autoFillSnapshotObservation,
                systemSuggestionsPending: systemSuggestionsObservation,
                searchIndex: searchIndexObservation,
                autoFillInbox: autoFillInboxObservation
            ),
            earliestCommandIDs: earliestPendingIDByEntity
        )
    }

    public var hasPartialPull: Bool {
        switch statusReport.pull {
        case .partial, .refreshRequired:
            return true
        case .notRun, .upToDate, .completed, .accountKeyChanged, .failed:
            return false
        }
    }

    public var isDeliveryInterrupted: Bool {
        statusReport.delivery.interrupted
    }

    public var hasPublicationLag: Bool {
        statusReport.publication.hasAnyLag
    }

    @ObservationIgnored private var earliestPendingIDByEntity: [PendingDeliveryReason.EntityKey: Int64] = [:]
    private let syncService: any VaultSyncServicing
    private let eventStreamProvider: (@Sendable () async -> AsyncStream<VaultSessionEvent>)?
    private let statusSampler: (any SyncStatusSamplingServicing)?
    private let projectionHealthService: (any ProjectionHealthServicing)?
    private let fileUploadRecoveryService: (any FileUploadRecoveryServicing)?
    private let searchRecoveryService: (any SearchRecoveryServicing)?
    private let unsupportedSources: Set<SyncStatusSource>
    private let now: @Sendable () -> Date

    private var generation: UInt64 = 0
    private var scopedAccountID: String?
    private var sampleSequence: UInt64 = 0
    private var pendingCommandsSequence: UInt64 = 0
    private var fileUploadsSequence: UInt64 = 0
    private var rescanSequence: UInt64 = 0
    private var snapshotSequence: UInt64 = 0
    private var suggestionsSequence: UInt64 = 0
    private var searchSequence: UInt64 = 0
    private var inboxSequence: UInt64 = 0
    private var queuedFollowUpSyncAccountID: String?
    private var pendingImportedCountForSync: Int = 0

    public init(
        capabilities: SyncStatusCapabilities,
        now: @escaping @Sendable () -> Date = Date.init
    ) {
        self.syncService = capabilities.sync
        self.eventStreamProvider = capabilities.eventStream
        self.statusSampler = capabilities.statusSampler
        self.projectionHealthService = capabilities.projectionHealth
        self.fileUploadRecoveryService = capabilities.fileUploadRecovery
        self.searchRecoveryService = capabilities.searchRecovery
        self.unsupportedSources = capabilities.unsupportedSources
        self.now = now

        let unsupported = capabilities.unsupportedSources
        self.pendingCommandsObservation = unsupported.contains(.pendingCommands) ? .unsupported : .notRequested
        self.fileUploadsObservation = unsupported.contains(.fileUploads) ? .unsupported : .notRequested
        self.rescanObservation = unsupported.contains(.rescanState) ? .unsupported : .notRequested
        self.autoFillSnapshotObservation = unsupported.contains(.autoFillSnapshot) ? .unsupported : .notRequested
        self.systemSuggestionsObservation = unsupported.contains(.systemSuggestions) ? .unsupported : .notRequested
        self.searchIndexObservation = unsupported.contains(.searchIndex) ? .unsupported : .notRequested
        self.autoFillInboxObservation = unsupported.contains(.autoFillInbox) ? .unsupported : .notRequested
    }

    public convenience init(
        core: any VaultSyncServicing,
        events: (any VaultEventServicing)? = nil,
        statusSampler: (any SyncStatusSamplingServicing)? = nil,
        projectionHealth: (any ProjectionHealthServicing)? = nil,
        fileUploadRecovery: (any FileUploadRecoveryServicing)? = nil,
        searchRecovery: (any SearchRecoveryServicing)? = nil,
        unsupportedSources: Set<SyncStatusSource> = []
    ) {
        self.init(
            capabilities: SyncStatusCapabilities(
                sync: core,
                events: events,
                statusSampler: statusSampler,
                projectionHealth: projectionHealth,
                fileUploadRecovery: fileUploadRecovery,
                searchRecovery: searchRecovery,
                unsupportedSources: unsupportedSources
            )
        )
    }

    private func ensureAccountScope(_ accountID: String) {
        if let previous = scopedAccountID, previous != accountID {
            clear()
        }
        scopedAccountID = accountID
        activeAccountID = accountID
    }

    private func initialObservation<T: Sendable & Equatable>(for source: SyncStatusSource) -> SyncStatusObservation<T> {
        unsupportedSources.contains(source) ? .unsupported : .notRequested
    }

    private func recordPullOutcome(_ outcome: SyncOutcome, at timestamp: Date) {
        lastAttemptedSyncAt = timestamp
        lastOutcome = outcome
        lastSyncAttemptFailed = false
        // Only a complete pull advances `lastSuccessfulPullAt`. Partial pulls and key changes do not.
        if !outcome.accountKeyChanged && !outcome.partialPull {
            lastSuccessfulPullAt = timestamp
        }
    }

    private func markObservationsLoadingBeforePostSyncRead() {
        pendingCommandsObservation = pendingCommandsObservation.transitioningToLoading()
        fileUploadsObservation = fileUploadsObservation.transitioningToLoading()
        rescanObservation = rescanObservation.transitioningToLoading()
        autoFillSnapshotObservation = autoFillSnapshotObservation.transitioningToLoading()
        systemSuggestionsObservation = systemSuggestionsObservation.transitioningToLoading()
        searchIndexObservation = searchIndexObservation.transitioningToLoading()
        autoFillInboxObservation = autoFillInboxObservation.transitioningToLoading()
    }

    private func updateLastFullyVerifiedIfAppropriate() {
        if statusReport.isFullySynchronized {
            lastFullyVerifiedAt = now()
        }
    }

    private static func mapUnavailableReason(_ error: Error) -> SyncStatusUnavailableReason {
        if let coreError = error as? VaultCoreError {
            switch coreError {
            case .locked, .notAuthenticated:
                return .locked
            case .storage:
                return .storageUnavailable
            case .conflict:
                return .sampleChanged
            default:
                return .readFailed
            }
        }
        return .readFailed
    }

    // MARK: - Sync

    /// Triggers a vault sync (incremental by default, or full when `forceFullSync` is `true`).
    @discardableResult
    public func sync(accountID: String, forceFullSync: Bool = false) async throws -> SyncOutcome {
        ensureAccountScope(accountID)
        let opGeneration = generation
        isSyncing = true
        lastSyncAttemptFailed = false
        lastAttemptedSyncAt = now()
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isSyncing = false
            }
        }

        do {
            var outcome = try await syncService.sync(accountID: accountID, forceFullSync: forceFullSync)
            guard generation == opGeneration else {
                return outcome
            }
            // Transition observations to `.loading` before storing `lastOutcome` so there is
            // never an optimistic green window certified by pre-sync observations.
            markObservationsLoadingBeforePostSyncRead()
            recordPullOutcome(outcome, at: now())

            await refreshStatusSample(
                accountID: accountID,
                includeInbox: true,
                isAccountLocked: false,
                preserveExistingError: true
            )
            guard generation == opGeneration else {
                return outcome
            }

            // If an AutoFill handoff imported items while this sync was in flight, run one
            // coalesced follow-up sync pass so newly queued outbox work is not stranded.
            if !outcome.accountKeyChanged,
               !Task.isCancelled,
               queuedFollowUpSyncAccountID == accountID {
                queuedFollowUpSyncAccountID = nil
                do {
                    let followUpOutcome = try await syncService.sync(accountID: accountID, forceFullSync: false)
                    guard generation == opGeneration else {
                        return followUpOutcome
                    }
                    outcome = followUpOutcome
                    markObservationsLoadingBeforePostSyncRead()
                    recordPullOutcome(followUpOutcome, at: now())
                    await refreshStatusSample(
                        accountID: accountID,
                        includeInbox: true,
                        isAccountLocked: false,
                        preserveExistingError: true
                    )
                } catch {
                    if generation == opGeneration {
                        lastAttemptedSyncAt = now()
                        lastSyncAttemptFailed = true
                        errorMessage = error.localizedDescription
                        await refreshStatusSample(
                            accountID: accountID,
                            includeInbox: true,
                            isAccountLocked: false,
                            preserveExistingError: true
                        )
                    }
                }
            }

            return outcome
        } catch {
            if generation == opGeneration {
                lastAttemptedSyncAt = now()
                lastSyncAttemptFailed = true
                errorMessage = error.localizedDescription
                await refreshStatusSample(
                    accountID: accountID,
                    includeInbox: true,
                    isAccountLocked: false,
                    preserveExistingError: true
                )
            }
            throw error
        }
    }

    /// Best-effort automatic vault sync that skips overlapping in-flight syncs.
    @discardableResult
    public func syncIfNeeded(accountID: String, forceFullSync: Bool = false) async -> SyncOutcome? {
        guard !isSyncing else { return nil }
        return try? await sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    // MARK: - Coherent Status Sampling & Targeted Read Retries

    /// Loads a fresh coherent status sample across pending commands, file uploads,
    /// projection health / rescan state, search index, and AutoFill inbox for `accountID`.
    public func loadOutbox(accountID: String) async {
        await refreshStatusSample(
            accountID: accountID,
            includeInbox: true,
            isAccountLocked: false,
            preserveExistingError: false
        )
    }

    /// Targeted read-only retry for every source currently marked `.unavailable`.
    /// Never replays mutations, never triggers server sync, and never rebuilds the search index.
    public func retryUnavailableStatusReads(accountID: String) async {
        ensureAccountScope(accountID)
        let targets = Set(statusReport.unavailableSources)
        guard !targets.isEmpty else { return }

        let opGeneration = generation
        isRetryingStatusReads = true
        let clearPriorReadError = !lastSyncAttemptFailed
        if clearPriorReadError {
            errorMessage = nil
        }
        defer {
            if generation == opGeneration {
                isRetryingStatusReads = false
            }
        }

        // Even an inbox-only failure may have outlived its host snapshot.
        // A successful read cannot certify a newly queued command as absent.
        if statusSampler != nil {
            await refreshStatusSample(
                accountID: accountID,
                includeInbox: true,
                isAccountLocked: false,
                preserveExistingError: !clearPriorReadError
            )
            return
        }

        for source in SyncStatusSource.allCases where targets.contains(source) {
            guard generation == opGeneration else { return }
            if source == .autoFillSnapshot || source == .systemSuggestions {
                // Handled together with `.rescanState` if `.rescanState` was already retried above.
                if targets.contains(.rescanState) { continue }
                if source == .systemSuggestions && targets.contains(.autoFillSnapshot) { continue }
            }
            await retryStatusRead(for: source, accountID: accountID, preserveExistingError: !clearPriorReadError)
        }
    }

    /// Targeted read-only retry for a single status source.
    /// Never replays mutations or triggers a network sync.
    public func retryStatusRead(for source: SyncStatusSource, accountID: String) async {
        await retryStatusRead(for: source, accountID: accountID, preserveExistingError: lastSyncAttemptFailed)
    }

    private func retryStatusRead(
        for source: SyncStatusSource,
        accountID: String,
        preserveExistingError: Bool
    ) async {
        ensureAccountScope(accountID)
        guard !unsupportedSources.contains(source) else { return }

        if statusSampler != nil {
            await refreshStatusSample(
                accountID: accountID,
                includeInbox: true,
                isAccountLocked: false,
                preserveExistingError: preserveExistingError
            )
            return
        }

        switch source {
        case .pendingCommands:
            await readPendingCommandsOnly(accountID: accountID, preserveExistingError: preserveExistingError)
        case .fileUploads:
            await loadPendingFileUploads(accountID: accountID, preserveExistingError: preserveExistingError)
        case .rescanState, .autoFillSnapshot, .systemSuggestions:
            await readProjectionHealthOnly(accountID: accountID, preserveExistingError: preserveExistingError)
        case .searchIndex:
            await readSearchIndexOnly(accountID: accountID, preserveExistingError: preserveExistingError)
        case .autoFillInbox:
            _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
        }
    }

    private struct SampledHostValues {
        var context: SyncStatusSampleContext?
        var pendingCommands: SyncStatusObservation<[PendingChangeSummary]>
        var fileUploads: SyncStatusObservation<[PendingFileUpload]>
        var rescan: SyncStatusObservation<Bool>
        var snapshot: SyncStatusObservation<Bool>
        var suggestions: SyncStatusObservation<Bool>
        var firstErrorDescription: String?
    }

    private func refreshStatusSample(
        accountID: String,
        includeInbox: Bool,
        isAccountLocked: Bool,
        preserveExistingError: Bool
    ) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        sampleSequence &+= 1
        let seq = sampleSequence

        pendingCommandsSequence &+= 1
        let cmdSeq = pendingCommandsSequence
        fileUploadsSequence &+= 1
        let fileSeq = fileUploadsSequence
        rescanSequence &+= 1
        let rescanSeq = rescanSequence
        snapshotSequence &+= 1
        let snapSeq = snapshotSequence
        suggestionsSequence &+= 1
        let suggSeq = suggestionsSequence
        searchSequence &+= 1
        let searchSeq = searchSequence
        var inboxSeq: UInt64?
        if includeInbox {
            inboxSequence &+= 1
            inboxSeq = inboxSequence
        }

        if !preserveExistingError {
            errorMessage = nil
        }

        // Preserve any previously known values as visibly stale while reading.
        let priorCommands = pendingCommandsObservation.displayValue
        let priorUploads = fileUploadsObservation.displayValue
        let priorRescan = rescanObservation.displayValue
        let priorSnapshot = autoFillSnapshotObservation.displayValue
        let priorSuggestions = systemSuggestionsObservation.displayValue
        let priorSearch = searchIndexObservation.displayValue
        let priorInbox = autoFillInboxObservation.displayValue

        pendingCommandsObservation = pendingCommandsObservation.transitioningToLoading()
        fileUploadsObservation = fileUploadsObservation.transitioningToLoading()
        rescanObservation = rescanObservation.transitioningToLoading()
        autoFillSnapshotObservation = autoFillSnapshotObservation.transitioningToLoading()
        systemSuggestionsObservation = systemSuggestionsObservation.transitioningToLoading()
        searchIndexObservation = searchIndexObservation.transitioningToLoading()
        if includeInbox {
            autoFillInboxObservation = autoFillInboxObservation.transitioningToLoading()
        }

        let maxAttempts = statusSampler != nil ? Self.maxFreshnessSampleAttempts : 1
        var finalHost: SampledHostValues?
        var finalSearch: SyncStatusObservation<SearchIndexStatus> = searchIndexObservation
        var finalInbox: SyncStatusObservation<PendingAutoFillHandoffStatus> = autoFillInboxObservation

        for attempt in 1...maxAttempts {
            guard generation == opGeneration, sampleSequence == seq else { return }

            var hostValues = await readHostSources(
                accountID: accountID,
                priorCommands: priorCommands,
                priorUploads: priorUploads,
                priorRescan: priorRescan,
                priorSnapshot: priorSnapshot,
                priorSuggestions: priorSuggestions
            )
            guard generation == opGeneration, sampleSequence == seq else { return }

            let searchResult = await readSearchObservation(accountID: accountID, prior: priorSearch)
            guard generation == opGeneration, sampleSequence == seq else { return }

            let inboxResult: SyncStatusObservation<PendingAutoFillHandoffStatus>
            if includeInbox {
                inboxResult = await readInboxObservation(accountID: accountID, prior: priorInbox)
                guard generation == opGeneration, sampleSequence == seq else { return }
            } else {
                inboxResult = autoFillInboxObservation
            }

            if let sampler = statusSampler, let context = hostValues.context {
                do {
                    let fresh = try await sampler.isHostSyncStatusSampleFresh(context)
                    guard generation == opGeneration, sampleSequence == seq else { return }
                    if !fresh {
                        if attempt < maxAttempts {
                            continue
                        }
                        hostValues.context = nil
                        hostValues.pendingCommands = unsupportedSources.contains(.pendingCommands)
                            ? .unsupported
                            : .unavailable(reason: .sampleChanged, lastKnown: priorCommands)
                        hostValues.fileUploads = unsupportedSources.contains(.fileUploads)
                            ? .unsupported
                            : .unavailable(reason: .sampleChanged, lastKnown: priorUploads)
                        hostValues.rescan = unsupportedSources.contains(.rescanState)
                            ? .unsupported
                            : .unavailable(reason: .sampleChanged, lastKnown: priorRescan)
                        hostValues.snapshot = unsupportedSources.contains(.autoFillSnapshot)
                            ? .unsupported
                            : .unavailable(reason: .sampleChanged, lastKnown: priorSnapshot)
                        hostValues.suggestions = unsupportedSources.contains(.systemSuggestions)
                            ? .unsupported
                            : .unavailable(reason: .sampleChanged, lastKnown: priorSuggestions)
                    }
                } catch {
                    guard generation == opGeneration, sampleSequence == seq else { return }
                    let reason = Self.mapUnavailableReason(error)
                    hostValues.context = nil
                    hostValues.pendingCommands = unsupportedSources.contains(.pendingCommands)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorCommands)
                    hostValues.fileUploads = unsupportedSources.contains(.fileUploads)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorUploads)
                    hostValues.rescan = unsupportedSources.contains(.rescanState)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorRescan)
                    hostValues.snapshot = unsupportedSources.contains(.autoFillSnapshot)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorSnapshot)
                    hostValues.suggestions = unsupportedSources.contains(.systemSuggestions)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorSuggestions)
                    if hostValues.firstErrorDescription == nil {
                        hostValues.firstErrorDescription = error.localizedDescription
                    }
                }
            }

            finalHost = hostValues
            finalSearch = searchResult
            finalInbox = inboxResult
            break
        }

        guard generation == opGeneration, let host = finalHost else { return }

        if pendingCommandsSequence == cmdSeq {
            pendingCommandsObservation = host.pendingCommands
        }
        if fileUploadsSequence == fileSeq {
            fileUploadsObservation = host.fileUploads
        }
        if rescanSequence == rescanSeq {
            rescanObservation = host.rescan
        }
        if snapshotSequence == snapSeq {
            autoFillSnapshotObservation = host.snapshot
        }
        if suggestionsSequence == suggSeq {
            systemSuggestionsObservation = host.suggestions
        }
        if searchSequence == searchSeq {
            searchIndexObservation = finalSearch
        }
        if let inboxSeq, inboxSequence == inboxSeq {
            autoFillInboxObservation = finalInbox
        }
        if sampleSequence == seq {
            lastSampleContext = host.context
            lastSampleSequence = seq
        }
        if let readError = host.firstErrorDescription, (!preserveExistingError || errorMessage == nil) {
            errorMessage = readError
        }

        if includeInbox {
            applyInboxFeedback(isAccountLocked: isAccountLocked)
        }
        reconcilePostSyncHandoffState()
        updateLastFullyVerifiedIfAppropriate()
    }

    private func readHostSources(
        accountID: String,
        priorCommands: [PendingChangeSummary]?,
        priorUploads: [PendingFileUpload]?,
        priorRescan: Bool?,
        priorSnapshot: Bool?,
        priorSuggestions: Bool?
    ) async -> SampledHostValues {
        if let sampler = statusSampler {
            do {
                let sample = try await sampler.hostSyncStatusSample(accountID: accountID)
                return SampledHostValues(
                    context: sample.context,
                    pendingCommands: applySupportFilter(sample.pendingCommands, source: .pendingCommands, prior: priorCommands),
                    fileUploads: applySupportFilter(sample.fileUploads, source: .fileUploads, prior: priorUploads),
                    rescan: applySupportFilter(sample.rescanRequired, source: .rescanState, prior: priorRescan),
                    snapshot: applySupportFilter(sample.autoFillSnapshotPending, source: .autoFillSnapshot, prior: priorSnapshot),
                    suggestions: applySupportFilter(sample.systemSuggestionsPending, source: .systemSuggestions, prior: priorSuggestions),
                    firstErrorDescription: nil
                )
            } catch {
                let reason = Self.mapUnavailableReason(error)
                return SampledHostValues(
                    context: nil,
                    pendingCommands: unsupportedSources.contains(.pendingCommands)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorCommands),
                    fileUploads: unsupportedSources.contains(.fileUploads)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorUploads),
                    rescan: unsupportedSources.contains(.rescanState)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorRescan),
                    snapshot: unsupportedSources.contains(.autoFillSnapshot)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorSnapshot),
                    suggestions: unsupportedSources.contains(.systemSuggestions)
                        ? .unsupported
                        : .unavailable(reason: reason, lastKnown: priorSuggestions),
                    firstErrorDescription: error.localizedDescription
                )
            }
        }

        // Fallback independent reads for narrow doubles that do not implement `SyncStatusSamplingServicing`.
        var firstError: String?

        let commandsObs: SyncStatusObservation<[PendingChangeSummary]>
        if unsupportedSources.contains(.pendingCommands) {
            commandsObs = .unsupported
        } else {
            do {
                let rows = try await syncService.pendingChanges(accountID: accountID)
                commandsObs = .known(rows)
            } catch {
                firstError = firstError ?? error.localizedDescription
                commandsObs = .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: priorCommands)
            }
        }

        let rescanObs: SyncStatusObservation<Bool>
        let snapshotObs: SyncStatusObservation<Bool>
        let suggestionsObs: SyncStatusObservation<Bool>
        let needsAnyProjectionHealth = !unsupportedSources.contains(.rescanState)
            || !unsupportedSources.contains(.autoFillSnapshot)
            || !unsupportedSources.contains(.systemSuggestions)

        if !needsAnyProjectionHealth {
            rescanObs = .unsupported
            snapshotObs = .unsupported
            suggestionsObs = .unsupported
        } else if let service = projectionHealthService {
            do {
                let health = try await service.projectionHealth(accountID: accountID)
                rescanObs = unsupportedSources.contains(.rescanState) ? .unsupported : .known(health.requiresFullRefresh)
                snapshotObs = unsupportedSources.contains(.autoFillSnapshot) ? .unsupported : .known(health.snapshotPending)
                suggestionsObs = unsupportedSources.contains(.systemSuggestions) ? .unsupported : .known(health.suggestionsPending)
            } catch {
                firstError = firstError ?? error.localizedDescription
                let reason = Self.mapUnavailableReason(error)
                rescanObs = unsupportedSources.contains(.rescanState) ? .unsupported : .unavailable(reason: reason, lastKnown: priorRescan)
                snapshotObs = unsupportedSources.contains(.autoFillSnapshot) ? .unsupported : .unavailable(reason: reason, lastKnown: priorSnapshot)
                suggestionsObs = unsupportedSources.contains(.systemSuggestions) ? .unsupported : .unavailable(reason: reason, lastKnown: priorSuggestions)
            }
        } else {
            rescanObs = unsupportedSources.contains(.rescanState) ? .unsupported : .unavailable(reason: .serviceUnavailable, lastKnown: priorRescan)
            snapshotObs = unsupportedSources.contains(.autoFillSnapshot) ? .unsupported : .unavailable(reason: .serviceUnavailable, lastKnown: priorSnapshot)
            suggestionsObs = unsupportedSources.contains(.systemSuggestions) ? .unsupported : .unavailable(reason: .serviceUnavailable, lastKnown: priorSuggestions)
        }

        let uploadsObs: SyncStatusObservation<[PendingFileUpload]>
        if unsupportedSources.contains(.fileUploads) {
            uploadsObs = .unsupported
        } else if let service = fileUploadRecoveryService {
            do {
                let uploads = try await service.pendingFileUploads(accountID: accountID)
                uploadsObs = .known(uploads)
            } catch {
                firstError = firstError ?? error.localizedDescription
                uploadsObs = .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: priorUploads)
            }
        } else {
            uploadsObs = .unavailable(reason: .serviceUnavailable, lastKnown: priorUploads)
        }

        return SampledHostValues(
            context: nil,
            pendingCommands: commandsObs,
            fileUploads: uploadsObs,
            rescan: rescanObs,
            snapshot: snapshotObs,
            suggestions: suggestionsObs,
            firstErrorDescription: firstError
        )
    }

    private func applySupportFilter<T: Sendable & Equatable>(
        _ observation: SyncStatusObservation<T>,
        source: SyncStatusSource,
        prior: T?
    ) -> SyncStatusObservation<T> {
        if unsupportedSources.contains(source) {
            return .unsupported
        }
        switch observation {
        case .unavailable(let reason, let lastKnown):
            return .unavailable(reason: reason, lastKnown: lastKnown ?? prior)
        case .loading(let lastKnown):
            return .loading(lastKnown: lastKnown ?? prior)
        default:
            return observation
        }
    }

    private func readSearchObservation(
        accountID: String,
        prior: SearchIndexStatus?
    ) async -> SyncStatusObservation<SearchIndexStatus> {
        if unsupportedSources.contains(.searchIndex) {
            return .unsupported
        }
        guard let service = searchRecoveryService else {
            return .unavailable(reason: .serviceUnavailable, lastKnown: prior)
        }
        do {
            let status = try await service.searchIndexStatus(accountID: accountID)
            return .known(status)
        } catch {
            return .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: prior)
        }
    }

    private func readInboxObservation(
        accountID: String,
        prior: PendingAutoFillHandoffStatus?
    ) async -> SyncStatusObservation<PendingAutoFillHandoffStatus> {
        if unsupportedSources.contains(.autoFillInbox) {
            return .unsupported
        }
        do {
            let status = try await syncService.pendingAutoFillHandoffStatus(accountID: accountID)
            return .known(status)
        } catch {
            return .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: prior)
        }
    }

    private func readPendingCommandsOnly(accountID: String, preserveExistingError: Bool) async {
        ensureAccountScope(accountID)
        guard !unsupportedSources.contains(.pendingCommands) else { return }
        let opGeneration = generation
        pendingCommandsSequence &+= 1
        let seq = pendingCommandsSequence
        let prior = pendingCommandsObservation.displayValue
        pendingCommandsObservation = pendingCommandsObservation.transitioningToLoading()
        if !preserveExistingError {
            errorMessage = nil
        }
        do {
            let rows = try await syncService.pendingChanges(accountID: accountID)
            guard generation == opGeneration, pendingCommandsSequence == seq else { return }
            pendingCommandsObservation = .known(rows)
            reconcilePostSyncHandoffState()
            updateLastFullyVerifiedIfAppropriate()
        } catch {
            guard generation == opGeneration, pendingCommandsSequence == seq else { return }
            pendingCommandsObservation = .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: prior)
            if !preserveExistingError || errorMessage == nil {
                errorMessage = error.localizedDescription
            }
            reconcilePostSyncHandoffState()
        }
    }

    private func readProjectionHealthOnly(accountID: String, preserveExistingError: Bool) async {
        ensureAccountScope(accountID)
        let opGeneration = generation
        rescanSequence &+= 1
        let rSeq = rescanSequence
        snapshotSequence &+= 1
        let sSeq = snapshotSequence
        suggestionsSequence &+= 1
        let gSeq = suggestionsSequence

        let priorRescan = rescanObservation.displayValue
        let priorSnapshot = autoFillSnapshotObservation.displayValue
        let priorSuggestions = systemSuggestionsObservation.displayValue

        rescanObservation = rescanObservation.transitioningToLoading()
        autoFillSnapshotObservation = autoFillSnapshotObservation.transitioningToLoading()
        systemSuggestionsObservation = systemSuggestionsObservation.transitioningToLoading()

        if !preserveExistingError {
            errorMessage = nil
        }

        guard let service = projectionHealthService else {
            guard generation == opGeneration else { return }
            if rescanSequence == rSeq, !unsupportedSources.contains(.rescanState) {
                rescanObservation = .unavailable(reason: .serviceUnavailable, lastKnown: priorRescan)
            }
            if snapshotSequence == sSeq, !unsupportedSources.contains(.autoFillSnapshot) {
                autoFillSnapshotObservation = .unavailable(reason: .serviceUnavailable, lastKnown: priorSnapshot)
            }
            if suggestionsSequence == gSeq, !unsupportedSources.contains(.systemSuggestions) {
                systemSuggestionsObservation = .unavailable(reason: .serviceUnavailable, lastKnown: priorSuggestions)
            }
            reconcilePostSyncHandoffState()
            return
        }

        do {
            let health = try await service.projectionHealth(accountID: accountID)
            guard generation == opGeneration else { return }
            if rescanSequence == rSeq, !unsupportedSources.contains(.rescanState) {
                rescanObservation = .known(health.requiresFullRefresh)
            }
            if snapshotSequence == sSeq, !unsupportedSources.contains(.autoFillSnapshot) {
                autoFillSnapshotObservation = .known(health.snapshotPending)
            }
            if suggestionsSequence == gSeq, !unsupportedSources.contains(.systemSuggestions) {
                systemSuggestionsObservation = .known(health.suggestionsPending)
            }
            reconcilePostSyncHandoffState()
            updateLastFullyVerifiedIfAppropriate()
        } catch {
            guard generation == opGeneration else { return }
            let reason = Self.mapUnavailableReason(error)
            if rescanSequence == rSeq, !unsupportedSources.contains(.rescanState) {
                rescanObservation = .unavailable(reason: reason, lastKnown: priorRescan)
            }
            if snapshotSequence == sSeq, !unsupportedSources.contains(.autoFillSnapshot) {
                autoFillSnapshotObservation = .unavailable(reason: reason, lastKnown: priorSnapshot)
            }
            if suggestionsSequence == gSeq, !unsupportedSources.contains(.systemSuggestions) {
                systemSuggestionsObservation = .unavailable(reason: reason, lastKnown: priorSuggestions)
            }
            if !preserveExistingError || errorMessage == nil {
                errorMessage = error.localizedDescription
            }
            reconcilePostSyncHandoffState()
        }
    }

    private func readSearchIndexOnly(accountID: String, preserveExistingError: Bool) async {
        ensureAccountScope(accountID)
        guard !unsupportedSources.contains(.searchIndex) else { return }
        let opGeneration = generation
        searchSequence &+= 1
        let seq = searchSequence
        let prior = searchIndexObservation.displayValue
        searchIndexObservation = searchIndexObservation.transitioningToLoading()
        if !preserveExistingError {
            errorMessage = nil
        }
        let observed = await readSearchObservation(accountID: accountID, prior: prior)
        guard generation == opGeneration, searchSequence == seq else { return }
        searchIndexObservation = observed
        reconcilePostSyncHandoffState()
        updateLastFullyVerifiedIfAppropriate()
    }

    // MARK: - Search Recovery

    /// Retries rebuilding only the local disposable search index for `accountID`
    /// without triggering a network sync or modifying server delivery state.
    public func retrySearchIndex(accountID: String) async {
        ensureAccountScope(accountID)
        guard let service = searchRecoveryService, !isRetryingSearchIndex else { return }
        let opGeneration = generation
        searchSequence &+= 1
        let seq = searchSequence
        let prior = searchIndexObservation.displayValue
        isRetryingSearchIndex = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isRetryingSearchIndex = false
            }
        }
        do {
            try await service.retrySearchIndex(accountID: accountID)
            guard generation == opGeneration else { return }
            let status = try await service.searchIndexStatus(accountID: accountID)
            if generation == opGeneration, searchSequence == seq {
                searchIndexObservation = .known(status)
                reconcilePostSyncHandoffState()
                updateLastFullyVerifiedIfAppropriate()
            }
        } catch {
            if generation == opGeneration {
                if searchSequence == seq {
                    searchIndexObservation = .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: prior)
                }
                errorMessage = error.localizedDescription
                reconcilePostSyncHandoffState()
            }
        }
    }

    // MARK: - Multi-Scene Observation

    /// Subscribe before reading so an upload, outbox update, or sync completing in another scene
    /// cannot leave stale status visible until the next manual refresh.
    func observeSyncStatus(accountID: String) async {
        ensureAccountScope(accountID)
        let captured = generation
        let events: AsyncStream<VaultSessionEvent>?
        if let eventStreamProvider {
            events = await eventStreamProvider()
        } else {
            events = nil
        }
        guard !Task.isCancelled, generation == captured else { return }
        await loadOutbox(accountID: accountID)
        guard !Task.isCancelled, generation == captured else { return }
        guard let events else { return }
        for await event in events {
            guard !Task.isCancelled, generation == captured else { return }
            switch event {
            case .syncCompleted(let id, let outcome) where id == accountID:
                if !isSyncing {
                    markObservationsLoadingBeforePostSyncRead()
                    recordPullOutcome(outcome, at: now())
                    await refreshStatusSample(
                        accountID: accountID,
                        includeInbox: true,
                        isAccountLocked: false,
                        preserveExistingError: true
                    )
                }
            case .vaultChanged(let id) where id == accountID:
                await refreshStatusSample(
                    accountID: accountID,
                    includeInbox: true,
                    isAccountLocked: false,
                    preserveExistingError: true
                )
            case .locked(let id) where id == accountID, .signedOut(let id) where id == accountID:
                clear()
                return
            default:
                continue
            }
        }
    }

    // MARK: - File Upload Recovery

    /// Loads redacted pending file upload jobs for `accountID`.
    public func loadPendingFileUploads(accountID: String) async {
        await loadPendingFileUploads(accountID: accountID, preserveExistingError: false)
    }

    private func loadPendingFileUploads(accountID: String, preserveExistingError: Bool) async {
        ensureAccountScope(accountID)
        guard !unsupportedSources.contains(.fileUploads) else { return }
        let opGeneration = generation
        fileUploadsSequence &+= 1
        let read = fileUploadsSequence
        let prior = fileUploadsObservation.displayValue
        fileUploadsObservation = fileUploadsObservation.transitioningToLoading()
        if !preserveExistingError {
            errorMessage = nil
        }
        guard let service = fileUploadRecoveryService else {
            if generation == opGeneration && fileUploadsSequence == read {
                fileUploadsObservation = .unavailable(reason: .serviceUnavailable, lastKnown: prior)
                reconcilePostSyncHandoffState()
            }
            return
        }
        do {
            let uploads = try await service.pendingFileUploads(accountID: accountID)
            guard generation == opGeneration && fileUploadsSequence == read else { return }
            fileUploadsObservation = .known(uploads)
            reconcilePostSyncHandoffState()
            updateLastFullyVerifiedIfAppropriate()
        } catch {
            if generation == opGeneration && fileUploadsSequence == read {
                fileUploadsObservation = .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: prior)
                if !preserveExistingError || errorMessage == nil {
                    errorMessage = error.localizedDescription
                }
                reconcilePostSyncHandoffState()
            }
        }
    }

    /// Continues known-safe upload work or checks the server for `jobID`.
    /// Never runs against an active or unavailable job, and passes `repromptPassword` when required.
    public func resumeFileUpload(
        accountID: String,
        jobID: UUID,
        repromptPassword: String? = nil
    ) async throws {
        ensureAccountScope(accountID)
        if let existing = pendingFileUploads.first(where: { $0.id == jobID }),
           existing.isActive || existing.state == .unavailable {
            return
        }
        guard activeFileUploadID == nil else { return }
        guard let service = fileUploadRecoveryService else { return }

        let opGeneration = generation
        activeFileUploadID = jobID
        errorMessage = nil
        defer {
            if generation == opGeneration, activeFileUploadID == jobID {
                activeFileUploadID = nil
            }
        }

        do {
            try await service.resumeFileUpload(
                accountID: accountID,
                jobID: jobID,
                repromptPassword: repromptPassword
            )
            guard generation == opGeneration else { return }
            await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
                await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
            }
            throw error
        }
    }

    /// Explicitly discards only the local file upload job on this device without deleting remote files.
    /// Never runs against an active job.
    public func discardFileUpload(
        accountID: String,
        jobID: UUID
    ) async throws {
        ensureAccountScope(accountID)
        if pendingFileUploads.first(where: { $0.id == jobID })?.isActive == true {
            return
        }
        guard activeFileUploadID == nil else { return }
        guard let service = fileUploadRecoveryService else { return }

        let opGeneration = generation
        activeFileUploadID = jobID
        errorMessage = nil
        defer {
            if generation == opGeneration, activeFileUploadID == jobID {
                activeFileUploadID = nil
            }
        }

        do {
            try await service.discardFileUpload(accountID: accountID, jobID: jobID)
            guard generation == opGeneration else { return }
            await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
                await loadPendingFileUploads(accountID: accountID, preserveExistingError: true)
            }
            throw error
        }
    }

    // MARK: - AutoFill Handoff Inbox

    /// Refreshes non-sensitive account-level counts of staged and quarantined AutoFill inbox files.
    ///
    /// Safe to invoke whether `accountID` is locked or unlocked; never decrypts envelopes and
    /// never overwrites an unreadable storage error with zero.
    @discardableResult
    public func refreshPendingAutoFillHandoffs(
        accountID: String,
        isAccountLocked: Bool = false
    ) async -> PendingAutoFillHandoffStatus? {
        ensureAccountScope(accountID)
        guard !unsupportedSources.contains(.autoFillInbox) else { return nil }
        let opGeneration = generation
        inboxSequence &+= 1
        let seq = inboxSequence
        let prior = autoFillInboxObservation.displayValue
        autoFillInboxObservation = autoFillInboxObservation.transitioningToLoading()

        do {
            let status = try await syncService.pendingAutoFillHandoffStatus(accountID: accountID)
            guard generation == opGeneration, inboxSequence == seq else {
                return status
            }
            autoFillInboxObservation = .known(status)
            applyInboxFeedback(isAccountLocked: isAccountLocked)
            if !isAccountLocked {
                reconcilePostSyncHandoffState()
                updateLastFullyVerifiedIfAppropriate()
            }
            return status
        } catch {
            if generation == opGeneration, inboxSequence == seq {
                autoFillInboxObservation = .unavailable(reason: Self.mapUnavailableReason(error), lastKnown: prior)
                lastHandoffOutcome = .needsAttention(
                    quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                    isIndeterminate: true
                )
            }
            return nil
        }
    }

    private func applyInboxFeedback(isAccountLocked: Bool) {
        if autoFillInboxObservation.isUnavailable {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: true
            )
            return
        }
        guard let status = autoFillInboxObservation.knownValue else { return }
        if isAccountLocked {
            if status.hasPendingEvents {
                lastHandoffOutcome = .waitingForUnlock(pendingCount: status.pendingEventCount)
            } else if status.hasQuarantinedEvents {
                lastHandoffOutcome = .needsAttention(
                    quarantinedCount: status.quarantinedEventCount,
                    isIndeterminate: false
                )
            } else if case .waitingForUnlock = lastHandoffOutcome {
                lastHandoffOutcome = nil
            }
        } else if status.hasQuarantinedEvents, lastHandoffOutcome == nil {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: status.quarantinedEventCount,
                isIndeterminate: false
            )
        } else if !status.hasAnyPendingWork, case .waitingForUnlock = lastHandoffOutcome {
            lastHandoffOutcome = nil
        }
    }

    // MARK: - Outbox Resolution & Handoff Drain

    /// Resolves a conflicted outbox row using `.useServer` or `.keepLocalCopy`.
    public func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        ensureAccountScope(accountID)
        let opGeneration = generation
        isResolvingOutbox = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isResolvingOutbox = false
            }
        }

        do {
            try await syncService.resolveOutboxIssue(
                accountID: accountID,
                outboxID: outboxID,
                action: action
            )
            guard generation == opGeneration else { return }
            await refreshStatusSample(
                accountID: accountID,
                includeInbox: false,
                isAccountLocked: false,
                preserveExistingError: true
            )
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Drains any pending AutoFill handoffs into the encrypted local vault, refreshes outbox and
    /// inbox status, and optionally queues a follow-up sync when items were imported.
    @discardableResult
    public func drainPasskeyHandoffs(
        accountID: String,
        queueSyncAfterImport: Bool = false
    ) async throws -> Int {
        ensureAccountScope(accountID)
        let opGeneration = generation
        isDrainingPasskeys = true
        errorMessage = nil

        let count: Int
        do {
            count = try await syncService.drainPasskeyHandoffs(accountID: accountID)
            guard generation == opGeneration else {
                return count
            }
            if count > 0 {
                lastDrainedPasskeyCount = count
                pendingImportedCountForSync += count
            }
            await refreshStatusSample(
                accountID: accountID,
                includeInbox: true,
                isAccountLocked: false,
                preserveExistingError: true
            )
            if generation == opGeneration {
                isDrainingPasskeys = false
                updatePostDrainFeedback(importedCount: count)
            }
        } catch {
            if generation == opGeneration {
                isDrainingPasskeys = false
                errorMessage = error.localizedDescription
                _ = await refreshPendingAutoFillHandoffs(accountID: accountID, isAccountLocked: false)
            }
            throw error
        }

        guard generation == opGeneration else {
            return count
        }

        if queueSyncAfterImport,
           count > 0 || (hasQueuedPostImportSync && hasPendingServerDelivery) {
            _ = await syncAfterHandoffImportIfNeeded(
                accountID: accountID,
                importedCount: count > 0 ? count : pendingImportedCountForSync
            )
        }

        return count
    }

    /// Queues or executes a best-effort sync after AutoFill handoff import.
    ///
    /// If another sync is already in flight, records a coalesced follow-up sync so newly imported
    /// outbox rows are flushed once the active sync finishes. Offline or transport failures keep
    /// the local import truthful (`.importedPendingSync`) without erasing local state.
    @discardableResult
    public func syncAfterHandoffImportIfNeeded(
        accountID: String,
        importedCount: Int
    ) async -> SyncOutcome? {
        ensureAccountScope(accountID)
        let opGeneration = generation
        if importedCount > 0 && pendingImportedCountForSync == 0 {
            pendingImportedCountForSync = importedCount
        }
        hasQueuedPostImportSync = true

        if isSyncing {
            queuedFollowUpSyncAccountID = accountID
            reconcilePostSyncHandoffState()
            return nil
        }

        queuedFollowUpSyncAccountID = nil
        do {
            let outcome = try await sync(accountID: accountID, forceFullSync: false)
            return outcome
        } catch {
            if generation == opGeneration {
                hasQueuedPostImportSync = hasPendingServerDelivery || pendingImportedCountForSync > 0
                reconcilePostSyncHandoffState()
            }
            return nil
        }
    }

    /// Clears all account-scoped status, observations, and timestamps on lock or account switch.
    public func clear() {
        generation &+= 1
        sampleSequence &+= 1
        pendingCommandsSequence &+= 1
        fileUploadsSequence &+= 1
        rescanSequence &+= 1
        snapshotSequence &+= 1
        suggestionsSequence &+= 1
        searchSequence &+= 1
        inboxSequence &+= 1

        scopedAccountID = nil
        activeAccountID = nil
        lastSampleContext = nil
        lastSampleSequence = 0
        isSyncing = false
        lastOutcome = nil
        lastAttemptedSyncAt = nil
        lastSuccessfulPullAt = nil
        lastFullyVerifiedAt = nil
        lastSyncAttemptFailed = false
        pendingCommandsObservation = initialObservation(for: .pendingCommands)
        fileUploadsObservation = initialObservation(for: .fileUploads)
        rescanObservation = initialObservation(for: .rescanState)
        autoFillSnapshotObservation = initialObservation(for: .autoFillSnapshot)
        systemSuggestionsObservation = initialObservation(for: .systemSuggestions)
        searchIndexObservation = initialObservation(for: .searchIndex)
        autoFillInboxObservation = initialObservation(for: .autoFillInbox)
        activeFileUploadID = nil
        isRetryingStatusReads = false
        isRetryingSearchIndex = false
        isResolvingOutbox = false
        isDrainingPasskeys = false
        lastDrainedPasskeyCount = 0
        lastHandoffOutcome = nil
        hasQueuedPostImportSync = false
        queuedFollowUpSyncAccountID = nil
        pendingImportedCountForSync = 0
        errorMessage = nil
    }

    // MARK: - Private Feedback Helpers

    private func updatePostDrainFeedback(importedCount: Int) {
        if isAutoFillStatusIndeterminate {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: true
            )
            return
        }

        if pendingAutoFillStatus.hasPendingEvents {
            lastHandoffOutcome = .stagedRemaining(
                importedCount: importedCount,
                pendingCount: pendingAutoFillStatus.pendingEventCount,
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount
            )
            return
        }

        if importedCount > 0 {
            lastHandoffOutcome = .importedPendingSync(
                importedCount: pendingImportedCountForSync,
                queuedOutboxCount: queuedOutbox.count
            )
            hasQueuedPostImportSync = hasPendingServerDelivery || hasQueuedPostImportSync
        } else if pendingAutoFillStatus.hasQuarantinedEvents {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: false
            )
        } else if case .waitingForUnlock = lastHandoffOutcome {
            lastHandoffOutcome = nil
        }
    }

    private func reconcilePostSyncHandoffState() {
        let report = statusReport

        if isAutoFillStatusIndeterminate {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: true
            )
            return
        }

        if pendingAutoFillStatus.hasPendingEvents {
            lastHandoffOutcome = .stagedRemaining(
                importedCount: pendingImportedCountForSync > 0 ? pendingImportedCountForSync : lastDrainedPasskeyCount,
                pendingCount: pendingAutoFillStatus.pendingEventCount,
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount
            )
            return
        }

        if pendingImportedCountForSync > 0 {
            if report.isFullySynchronized
                && errorMessage == nil
                && !lastSyncAttemptFailed
                && queuedFollowUpSyncAccountID == nil {
                lastHandoffOutcome = .importedAndSynced(importedCount: pendingImportedCountForSync)
                pendingImportedCountForSync = 0
                hasQueuedPostImportSync = false
            } else if report.hasUnavailableSources {
                lastHandoffOutcome = .needsAttention(
                    quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                    isIndeterminate: true
                )
                hasQueuedPostImportSync = hasPendingServerDelivery
                    || queuedFollowUpSyncAccountID != nil
                    || errorMessage != nil
                    || lastOutcome?.deliveryInterrupted == true
            } else {
                lastHandoffOutcome = .importedPendingSync(
                    importedCount: pendingImportedCountForSync,
                    queuedOutboxCount: queuedOutbox.count
                )
                hasQueuedPostImportSync = hasPendingServerDelivery
                    || queuedFollowUpSyncAccountID != nil
                    || errorMessage != nil
                    || lastOutcome?.deliveryInterrupted == true
            }
            return
        }

        if pendingAutoFillStatus.hasQuarantinedEvents {
            lastHandoffOutcome = .needsAttention(
                quarantinedCount: pendingAutoFillStatus.quarantinedEventCount,
                isIndeterminate: false
            )
        } else if !hasPendingServerDelivery && queuedFollowUpSyncAccountID == nil {
            hasQueuedPostImportSync = false
            if case .needsAttention(_, true) = lastHandoffOutcome, !report.hasUnavailableSources {
                lastHandoffOutcome = nil
            }
        }
    }
}
