import SwiftUI
import VaultCoreAPI
import VaultPrimitives

// MARK: - Centralized Sync Status Presentation (Package N)

/// Semantic visual tone shared by `SyncStatusScreen` and `SettingsScreen`.
/// `.strong` (green) is strictly reserved for `report.isFullySynchronized == true`.
public enum SyncStatusTone: Sendable, Equatable {
    case strong
    case fair
    case weak
    case neutral

    var color: Color {
        switch self {
        case .strong:
            return VaultTokens.Colors.strong
        case .fair:
            return VaultTokens.Colors.fair
        case .weak:
            return VaultTokens.Colors.weak
        case .neutral:
            return .secondary
        }
    }
}

/// Pure presentation descriptor for the primary sync status pill badge.
public struct SyncStatusBadgePresentation: Sendable, Equatable {
    public let titleKey: String
    public let systemImage: String
    public let tone: SyncStatusTone

    public func localizedTitle(locale: Locale? = nil) -> String {
        VaultSharedStrings.localized(titleKey, locale: locale)
    }
}

/// Pure presentation descriptor for the compact sync status row in Settings.
public struct SettingsSyncRowPresentation: Sendable, Equatable {
    public let labelKey: String
    public let tone: SyncStatusTone
    /// `true` strictly when `report.isFullySynchronized` is verified and a timestamp may be displayed as "Synced · <relative>".
    public let showsVerifiedRelativeTimestamp: Bool
    /// `true` when status is not yet verified in this session and a historical timestamp may be shown neutrally as "Last synced · <relative>".
    public let showsHistoricalRelativeTimestamp: Bool

    public func localizedLabel(locale: Locale? = nil) -> String {
        VaultSharedStrings.localized(labelKey, locale: locale)
    }
}

/// Compact badge shown on the `Sync Status` navigation row inside Settings.
public struct SettingsToolsSyncBadgePresentation: Sendable, Equatable {
    public let labelKey: String?
    public let numericBadge: Int?
    public let accessibilityLabelKey: String
    public let tone: SyncStatusTone
}

/// Single pure presentation mapper consuming `SyncStatusReport.headline` across
/// `SyncStatusScreen`, `SettingsScreen`, and VoiceOver announcements.
public enum SyncStatusPresentation {
    public static func badge(for report: SyncStatusReport) -> SyncStatusBadgePresentation {
        switch report.headline {
        case .accountKeyChanged, .syncFailed, .deliveryInterrupted, .needsReview:
            return SyncStatusBadgePresentation(
                titleKey: "Attention Needed",
                systemImage: "exclamationmark.triangle.fill",
                tone: .weak
            )
        case .partialSync:
            return SyncStatusBadgePresentation(
                titleKey: "Partial Sync",
                systemImage: "exclamationmark.triangle.fill",
                tone: .fair
            )
        case .refreshRequired:
            return SyncStatusBadgePresentation(
                titleKey: "Refresh Required",
                systemImage: "arrow.clockwise.circle.fill",
                tone: .fair
            )
        case .statusUnavailable:
            return SyncStatusBadgePresentation(
                titleKey: "Status Unavailable",
                systemImage: "questionmark.circle.fill",
                tone: .weak
            )
        case .waitingToSync:
            return SyncStatusBadgePresentation(
                titleKey: "Waiting to Sync",
                systemImage: "clock.arrow.trianglehead.2.counterclockwise.rotate.90",
                tone: .fair
            )
        case .localRepairNeeded:
            return SyncStatusBadgePresentation(
                titleKey: "Local Repair Needed",
                systemImage: "wrench.and.screwdriver.fill",
                tone: .weak
            )
        case .updatingDevice:
            return SyncStatusBadgePresentation(
                titleKey: "Updating Device",
                systemImage: "iphone.and.arrow.forward.inward",
                tone: .fair
            )
        case .checkingStatus:
            return SyncStatusBadgePresentation(
                titleKey: "Checking Status",
                systemImage: "arrow.triangle.2.circlepath",
                tone: .neutral
            )
        case .notVerified:
            return SyncStatusBadgePresentation(
                titleKey: "Not Verified",
                systemImage: "circle.dashed",
                tone: .neutral
            )
        case .upToDate:
            return SyncStatusBadgePresentation(
                titleKey: "Up to Date",
                systemImage: "checkmark.circle.fill",
                tone: .strong
            )
        }
    }

    public static func settingsRow(
        for report: SyncStatusReport,
        errorMessage: String? = nil,
        hasTimestamp: Bool = false
    ) -> SettingsSyncRowPresentation {
        switch report.headline {
        case .syncFailed:
            return SettingsSyncRowPresentation(
                labelKey: "Sync failed",
                tone: .weak,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .accountKeyChanged:
            return SettingsSyncRowPresentation(
                labelKey: "Key changed · Review needed",
                tone: .weak,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .deliveryInterrupted:
            return SettingsSyncRowPresentation(
                labelKey: "Delivery interrupted",
                tone: .weak,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .needsReview:
            return SettingsSyncRowPresentation(
                labelKey: "Attention Needed",
                tone: .weak,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .partialSync:
            return SettingsSyncRowPresentation(
                labelKey: "Partial sync · Retry needed",
                tone: .fair,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .refreshRequired:
            return SettingsSyncRowPresentation(
                labelKey: "Refresh Required",
                tone: .fair,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .statusUnavailable:
            return SettingsSyncRowPresentation(
                labelKey: "Status unavailable · Retry check",
                tone: .weak,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .waitingToSync:
            return SettingsSyncRowPresentation(
                labelKey: "Waiting to Sync",
                tone: .fair,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .localRepairNeeded:
            return SettingsSyncRowPresentation(
                labelKey: "Local Repair Needed",
                tone: .weak,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .updatingDevice:
            return SettingsSyncRowPresentation(
                labelKey: "Updating Device",
                tone: .fair,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .checkingStatus:
            return SettingsSyncRowPresentation(
                labelKey: "Checking status…",
                tone: .neutral,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .notVerified:
            if errorMessage != nil {
                return SettingsSyncRowPresentation(
                    labelKey: "Status unavailable · Retry check",
                    tone: .weak,
                    showsVerifiedRelativeTimestamp: false,
                    showsHistoricalRelativeTimestamp: false
                )
            }
            return SettingsSyncRowPresentation(
                labelKey: "Not yet synced in this session",
                tone: .neutral,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: hasTimestamp
            )
        case .upToDate:
            if errorMessage != nil {
                return SettingsSyncRowPresentation(
                    labelKey: "Sync failed",
                    tone: .weak,
                    showsVerifiedRelativeTimestamp: false,
                    showsHistoricalRelativeTimestamp: false
                )
            }
            return SettingsSyncRowPresentation(
                labelKey: "Synced",
                tone: .strong,
                showsVerifiedRelativeTimestamp: hasTimestamp,
                showsHistoricalRelativeTimestamp: false
            )
        }
    }

    public static func settingsToolsBadge(for report: SyncStatusReport) -> SettingsToolsSyncBadgePresentation? {
        switch report.headline {
        case .accountKeyChanged, .syncFailed, .deliveryInterrupted:
            return SettingsToolsSyncBadgePresentation(
                labelKey: "!",
                numericBadge: nil,
                accessibilityLabelKey: "Attention Needed",
                tone: .weak
            )
        case .needsReview(let count):
            return SettingsToolsSyncBadgePresentation(
                labelKey: nil,
                numericBadge: count,
                accessibilityLabelKey: "Attention Needed",
                tone: .weak
            )
        case .partialSync:
            return SettingsToolsSyncBadgePresentation(
                labelKey: "Partial Sync",
                numericBadge: nil,
                accessibilityLabelKey: "Partial Sync",
                tone: .fair
            )
        case .refreshRequired:
            return SettingsToolsSyncBadgePresentation(
                labelKey: "Refresh Required",
                numericBadge: nil,
                accessibilityLabelKey: "Refresh Required",
                tone: .fair
            )
        case .statusUnavailable:
            return SettingsToolsSyncBadgePresentation(
                labelKey: "Status Unavailable",
                numericBadge: nil,
                accessibilityLabelKey: "Status Unavailable",
                tone: .weak
            )
        case .waitingToSync:
            let count = report.delivery.totalPendingOutboxCount
                + report.delivery.pendingFileUploadCount
                + report.delivery.deferredForCoverageCount
            if count > 0 {
                return SettingsToolsSyncBadgePresentation(
                    labelKey: nil,
                    numericBadge: count,
                    accessibilityLabelKey: "Waiting to Sync",
                    tone: .neutral
                )
            }
            return SettingsToolsSyncBadgePresentation(
                labelKey: "Waiting to Sync",
                numericBadge: nil,
                accessibilityLabelKey: "Waiting to Sync",
                tone: .fair
            )
        case .localRepairNeeded:
            return SettingsToolsSyncBadgePresentation(
                labelKey: "Local Repair Needed",
                numericBadge: nil,
                accessibilityLabelKey: "Local Repair Needed",
                tone: .weak
            )
        case .updatingDevice:
            return SettingsToolsSyncBadgePresentation(
                labelKey: "Updating Device",
                numericBadge: nil,
                accessibilityLabelKey: "Updating Device",
                tone: .fair
            )
        case .checkingStatus:
            return SettingsToolsSyncBadgePresentation(
                labelKey: "Checking Status",
                numericBadge: nil,
                accessibilityLabelKey: "Checking Status",
                tone: .neutral
            )
        case .notVerified, .upToDate:
            return nil
        }
    }

    /// VoiceOver announcement localization key derived from the same centralized `headline`.
    /// Never announces completion (`.upToDate`) unless `report.isFullySynchronized == true`.
    public static func announcementKey(for report: SyncStatusReport) -> String? {
        switch report.headline {
        case .accountKeyChanged:
            return "Account encryption key changed on the server. Local changes were paused for review."
        case .syncFailed:
            return "Could not refresh from the server. Saved data on this device was kept."
        case .deliveryInterrupted:
            return "Delivery interrupted before all local changes could be confirmed."
        case .needsReview:
            return "Attention Needed"
        case .partialSync:
            return "Partial sync · Retry needed"
        case .refreshRequired:
            return "Refresh Required"
        case .statusUnavailable:
            return "Some sync status information is unavailable. Retry status check."
        case .localRepairNeeded:
            return "Local search index is unavailable and needs repair."
        case .upToDate:
            return "Up to Date"
        case .waitingToSync, .updatingDevice, .checkingStatus, .notVerified:
            return nil
        }
    }

    public static func localizedAnnouncement(
        for report: SyncStatusReport,
        locale: Locale? = nil
    ) -> String? {
        guard let key = announcementKey(for: report) else { return nil }
        return VaultSharedStrings.localized(key, locale: locale)
    }

    /// Determines whether the error banner's Retry button should perform a targeted read-only
    /// status retry rather than replaying a network sync/mutation.
    public static func shouldRetryReadOnly(
        report: SyncStatusReport,
        lastSyncAttemptFailed: Bool
    ) -> Bool {
        report.hasUnavailableSources && !lastSyncAttemptFailed
    }

    public static func sourceLabelKey(_ source: SyncStatusSource) -> String {
        switch source {
        case .pendingCommands:
            return "Pending changes"
        case .fileUploads:
            return "Pending file uploads"
        case .rescanState:
            return "Server refresh status"
        case .autoFillSnapshot:
            return "AutoFill data status"
        case .systemSuggestions:
            return "System suggestions status"
        case .searchIndex:
            return "Local search index status"
        case .autoFillInbox:
            return "AutoFill handoff inbox"
        }
    }

    public static func unavailableReasonKey(_ reason: SyncStatusUnavailableReason) -> String {
        switch reason {
        case .serviceUnavailable:
            return "Status source is unavailable in this session."
        case .locked:
            return "Vault is locked or session changed."
        case .storageUnavailable:
            return "Local storage could not be read."
        case .sampleChanged:
            return "Vault state changed while checking status."
        case .readFailed:
            return "Status could not be read."
        }
    }

    public static func localizedSourceLabel(
        _ source: SyncStatusSource,
        locale: Locale? = nil
    ) -> String {
        VaultSharedStrings.localized(sourceLabelKey(source), locale: locale)
    }

    public static func localizedUnavailableReason(
        _ reason: SyncStatusUnavailableReason,
        locale: Locale? = nil
    ) -> String {
        VaultSharedStrings.localized(unavailableReasonKey(reason), locale: locale)
    }

    /// Keyboard shortcut contract for `SyncStatusScreen` actions (macOS).
    public static let syncNowShortcutKey = "r"
    public static let retryStatusReadShortcutKey = "r"
}
