import Foundation
import VaultCoreAPI
import VaultPrimitives

/// Bulk operation action type formatted by `VaultFeedbackFormatter.bulkToast(...)`.
public enum VaultBulkFeedbackAction: Sendable, Equatable, Hashable {
    case moved
    case archived
    case unarchived
    case trashed
    case restored
    case deletedPermanently
}

/// Cross-platform user-facing feedback and subtitle formatter shared across macOS and iOS/iPadOS
/// host shells (undo banners, bulk mutation toasts, restore toasts, and hidden-item subtitles).
public enum VaultFeedbackFormatter {
    public static func localized(
        _ key: String.LocalizationValue,
        locale: Locale? = nil,
        bundle: Bundle = .main
    ) -> String {
        if let locale {
            var resource = LocalizedStringResource(key, bundle: .atURL(bundle.bundleURL))
            resource.locale = locale
            return String(localized: resource)
        }
        return String(localized: key, bundle: bundle)
    }

    public static func undoBannerMessage(
        _ kind: UndoActionKind,
        locale: Locale? = nil,
        bundle: Bundle = .main
    ) -> String {
        switch kind {
        case .archived(_, let name):
            return localized("Archived \"\(name)\"", locale: locale, bundle: bundle)
        case .unarchived(_, let name):
            return localized("Unarchived \"\(name)\"", locale: locale, bundle: bundle)
        case .trashed(_, let name):
            return localized("Moved \"\(name)\" to Trash", locale: locale, bundle: bundle)
        case .restored(_, let name):
            return localized("Restored \"\(name)\"", locale: locale, bundle: bundle)
        }
    }

    public static func bulkToast(
        action: VaultBulkFeedbackAction,
        result: VaultListViewModel.BulkOperationResult,
        locale: Locale? = nil,
        bundle: Bundle = .main
    ) -> String {
        let ok = result.succeededCount
        let skipped = result.failedCount
        switch action {
        case .moved:
            return skipped > 0
                ? localized("Moved \(ok) items (\(skipped) skipped)", locale: locale, bundle: bundle)
                : localized("Moved \(ok) items", locale: locale, bundle: bundle)
        case .archived:
            return skipped > 0
                ? localized("Archived \(ok) items (\(skipped) skipped)", locale: locale, bundle: bundle)
                : localized("Archived \(ok) items", locale: locale, bundle: bundle)
        case .unarchived:
            return skipped > 0
                ? localized("Unarchived \(ok) items (\(skipped) skipped)", locale: locale, bundle: bundle)
                : localized("Unarchived \(ok) items", locale: locale, bundle: bundle)
        case .trashed:
            return skipped > 0
                ? localized("Moved \(ok) items to Trash (\(skipped) skipped)", locale: locale, bundle: bundle)
                : localized("Moved \(ok) items to Trash", locale: locale, bundle: bundle)
        case .restored:
            return skipped > 0
                ? localized("Restored \(ok) items (\(skipped) skipped)", locale: locale, bundle: bundle)
                : localized("Restored \(ok) items", locale: locale, bundle: bundle)
        case .deletedPermanently:
            return skipped > 0
                ? localized("Permanently deleted \(ok) items (\(skipped) skipped)", locale: locale, bundle: bundle)
                : localized("Permanently deleted \(ok) items", locale: locale, bundle: bundle)
        }
    }

    public static func restoreToast(
        for summary: CipherSummary?,
        folders: [FolderSummary],
        locale: Locale? = nil,
        bundle: Bundle = .main
    ) -> String {
        if let folderID = summary?.folderID,
           let folderName = folders.first(where: { $0.id == folderID })?.name {
            return localized("Restored to \"\(folderName)\"", locale: locale, bundle: bundle)
        }
        if let name = summary?.name, !name.isEmpty {
            return localized("Restored \"\(name)\"", locale: locale, bundle: bundle)
        }
        return localized("Restored item", locale: locale, bundle: bundle)
    }

    public static func hiddenSubtitle(
        for summary: CipherSummary,
        folderNamesByID: [String: String],
        locale: Locale? = nil,
        bundle: Bundle = .main
    ) -> String? {
        let activeLocale = locale ?? .current
        if summary.isTrashed {
            let effectiveDate = summary.deletedDate ?? summary.revisionDate
            let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
            if let folderID = summary.folderID,
               let folderName = folderNamesByID[folderID] {
                return localized("Deleted \(dateText) · Was in \(folderName)", locale: locale, bundle: bundle)
            }
            return localized("Deleted \(dateText)", locale: locale, bundle: bundle)
        }
        if summary.isArchived {
            let effectiveDate = summary.archivedDate ?? summary.revisionDate
            let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
            if let folderID = summary.folderID,
               let folderName = folderNamesByID[folderID] {
                return localized("Archived \(dateText) · \(folderName)", locale: locale, bundle: bundle)
            }
            return localized("Archived \(dateText)", locale: locale, bundle: bundle)
        }
        return nil
    }
}
