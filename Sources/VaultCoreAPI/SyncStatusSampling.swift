import Foundation
import VaultPrimitives

/// Redacted identity and revision context for a coherent host-database sync status sample.
public struct SyncStatusSampleContext: Sendable, Equatable, Hashable {
    public let accountID: String
    /// Opaque session incarnation identifier for lease fencing (never a secret or token).
    public let sessionID: UUID?
    /// Monotonic lease generation captured at the time of the host read.
    public let leaseGeneration: UInt64
    /// Authoritative host `vault_revision.revision` observed in the same snapshot.
    public let sampleRevision: UInt64
    /// Optional non-sensitive structural digest of outbox/upload/projection/rescan metadata
    /// used to detect host status changes even when `vault_revision.revision` itself did not advance.
    public let stateDigest: UInt64?

    public init(
        accountID: String,
        sessionID: UUID? = nil,
        leaseGeneration: UInt64 = 0,
        sampleRevision: UInt64,
        stateDigest: UInt64? = nil
    ) {
        self.accountID = accountID
        self.sessionID = sessionID
        self.leaseGeneration = leaseGeneration
        self.sampleRevision = sampleRevision
        self.stateDigest = stateDigest
    }
}

/// Coherent host-database snapshot combining pending outbox commands, file upload jobs,
/// rescan obligation, and derived projection targets from a single consistent host read.
public struct SyncHostStatusSample: Sendable, Equatable {
    public let context: SyncStatusSampleContext
    public let pendingCommands: SyncStatusObservation<[PendingChangeSummary]>
    public let fileUploads: SyncStatusObservation<[PendingFileUpload]>
    public let rescanRequired: SyncStatusObservation<Bool>
    public let autoFillSnapshotPending: SyncStatusObservation<Bool>
    public let systemSuggestionsPending: SyncStatusObservation<Bool>

    public init(
        context: SyncStatusSampleContext,
        pendingCommands: SyncStatusObservation<[PendingChangeSummary]>,
        fileUploads: SyncStatusObservation<[PendingFileUpload]>,
        rescanRequired: SyncStatusObservation<Bool>,
        autoFillSnapshotPending: SyncStatusObservation<Bool>,
        systemSuggestionsPending: SyncStatusObservation<Bool>
    ) {
        self.context = context
        self.pendingCommands = pendingCommands
        self.fileUploads = fileUploads
        self.rescanRequired = rescanRequired
        self.autoFillSnapshotPending = autoFillSnapshotPending
        self.systemSuggestionsPending = systemSuggestionsPending
    }
}

/// Narrow read-only capability for obtaining a single coherent host-database sync status sample
/// and verifying that the captured account context and host state remained unchanged after
/// sampling independent out-of-database sources (search index and AutoFill inbox).
public protocol SyncStatusSamplingServicing: Sendable {
    /// Reads pending commands, file upload jobs, rescan obligation, and projection targets
    /// in one short consistent host read bound to the current active session lease.
    func hostSyncStatusSample(accountID: String) async throws -> SyncHostStatusSample

    /// Rechecks that the captured session lease, generation, and host status state are still
    /// current. Returns `false` when the host state mutated after the sample was captured.
    func isHostSyncStatusSampleFresh(_ context: SyncStatusSampleContext) async throws -> Bool
}
