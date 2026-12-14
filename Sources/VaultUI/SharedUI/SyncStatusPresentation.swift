import SwiftUI
import VaultCoreAPI
import VaultPrimitives

// MARK: - Centralized Sync Status Presentation

/// Semantic visual tone shared by `SyncStatusScreen` and `SettingsScreen`.
/// `.strong` (green) is strictly reserved for `report.isFullySynchronized == true`.
public enum SyncStatusTone: Sendable, Equatable {
    case strong
    case fair
    case weak
    case neutral

    var color: Color {
        switch self {
        case .strong: VaultTokens.Colors.strong
        case .fair: VaultTokens.Colors.fair
        case .weak: VaultTokens.Colors.weak
        case .neutral: .secondary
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
    public let showsVerifiedRelativeTimestamp: Bool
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
        case .waitingToSync:
            return SyncStatusBadgePresentation(
                titleKey: "Waiting to Sync",
                systemImage: "clock.arrow.trianglehead.2.counterclockwise.rotate.90",
                tone: .fair
            )
        case .checkingStatus:
            if report.isLoading {
                return SyncStatusBadgePresentation(
                    titleKey: "Checking Status",
                    systemImage: "arrow.triangle.2.circlepath",
                    tone: .neutral
                )
            }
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
        case .waitingToSync:
            return SettingsSyncRowPresentation(
                labelKey: "Waiting to Sync",
                tone: .fair,
                showsVerifiedRelativeTimestamp: false,
                showsHistoricalRelativeTimestamp: false
            )
        case .checkingStatus:
            if report.isLoading {
                return SettingsSyncRowPresentation(
                    labelKey: "Checking status…",
                    tone: .neutral,
                    showsVerifiedRelativeTimestamp: false,
                    showsHistoricalRelativeTimestamp: false
                )
            }
            if errorMessage != nil {
                return SettingsSyncRowPresentation(
                    labelKey: "Sync failed",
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
        case .checkingStatus, .upToDate:
            return nil
        }
    }

    /// VoiceOver announcement localization key derived from `headline`.
    /// Never announces `.upToDate` unless `report.isFullySynchronized == true`.
    public static func announcementKey(for report: SyncStatusReport) -> String? {
        switch report.headline {
        case .accountKeyChanged:
            "Account encryption key changed on the server. Local changes were paused for review."
        case .syncFailed:
            "Could not refresh from the server. Saved data on this device was kept."
        case .deliveryInterrupted:
            "Delivery interrupted before all local changes could be confirmed."
        case .needsReview:
            "Attention Needed"
        case .partialSync:
            "Partial sync · Retry needed"
        case .refreshRequired:
            "Refresh Required"
        case .upToDate:
            "Up to Date"
        case .waitingToSync, .checkingStatus:
            nil
        }
    }

    public static func localizedAnnouncement(
        for report: SyncStatusReport,
        locale: Locale? = nil
    ) -> String? {
        guard let key = announcementKey(for: report) else { return nil }
        return VaultSharedStrings.localized(key, locale: locale)
    }

    /// Keyboard shortcut contract for `SyncStatusScreen` actions (macOS).
    public static let syncNowShortcutKey = "r"
}
