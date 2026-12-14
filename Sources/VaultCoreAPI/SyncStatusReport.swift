import Foundation
import VaultPrimitives

/// High-level sync status headline for the online-first personal client.
public enum SyncStatusHeadline: Sendable, Equatable, Hashable {
    case accountKeyChanged
    case syncFailed
    case partialSync
    case refreshRequired
    case pendingAutoFillSaves
    case upToDate
}

/// Lightweight status summary for sync state and staged AutoFill saves.
public struct SyncStatusReport: Sendable, Equatable {
    public let headline: SyncStatusHeadline
    public let pendingAutoFillCount: Int
    public let quarantinedAutoFillCount: Int
    public let isAutoFillStatusIndeterminate: Bool
    public let partialPullDropCount: Int
    public let rescanRequired: Bool

    public var needsAttention: Bool {
        headline != .upToDate
    }

    public init(
        headline: SyncStatusHeadline = .upToDate,
        pendingAutoFillCount: Int = 0,
        quarantinedAutoFillCount: Int = 0,
        isAutoFillStatusIndeterminate: Bool = false,
        partialPullDropCount: Int = 0,
        rescanRequired: Bool = false
    ) {
        self.headline = headline
        self.pendingAutoFillCount = max(0, pendingAutoFillCount)
        self.quarantinedAutoFillCount = max(0, quarantinedAutoFillCount)
        self.isAutoFillStatusIndeterminate = isAutoFillStatusIndeterminate
        self.partialPullDropCount = max(0, partialPullDropCount)
        self.rescanRequired = rescanRequired
    }

    public static func reduce(
        lastOutcome: SyncOutcome?,
        lastSyncAttemptFailed: Bool,
        rescanRequired: Bool,
        autoFillInbox: PendingAutoFillHandoffStatus,
        autoFillStatusIndeterminate: Bool = false
    ) -> SyncStatusReport {
        let dropCount = lastOutcome?.droppedMessages.count ?? 0
        let headline: SyncStatusHeadline
        if lastOutcome?.accountKeyChanged == true {
            headline = .accountKeyChanged
        } else if lastSyncAttemptFailed {
            headline = .syncFailed
        } else if lastOutcome?.partialPull == true {
            headline = .partialSync
        } else if rescanRequired {
            headline = .refreshRequired
        } else if autoFillInbox.hasAnyPendingWork || autoFillStatusIndeterminate {
            headline = .pendingAutoFillSaves
        } else {
            headline = .upToDate
        }

        return SyncStatusReport(
            headline: headline,
            pendingAutoFillCount: autoFillInbox.pendingEventCount,
            quarantinedAutoFillCount: autoFillInbox.quarantinedEventCount,
            isAutoFillStatusIndeterminate: autoFillStatusIndeterminate,
            partialPullDropCount: dropCount,
            rescanRequired: rescanRequired
        )
    }
}
