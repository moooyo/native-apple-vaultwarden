import Foundation
import VaultBase
import VaultCore

/// Cross-platform user-facing feedback, error, and subtitle formatter shared across macOS and iOS.
public enum VaultFeedbackFormatter {
    public static func message(for error: Error) -> String {
        VaultCoreError.map(error).localizedDescription
    }

    public static func localized(
        _ key: String.LocalizationValue,
        locale: Locale? = nil,
        bundle: Bundle? = nil
    ) -> String {
        let resolvedBundle = bundle ?? .module
        if let locale {
            var resource = LocalizedStringResource(key, bundle: .atURL(resolvedBundle.bundleURL))
            resource.locale = locale
            return String(localized: resource)
        }
        return String(localized: key, bundle: resolvedBundle)
    }

    public static func hiddenSubtitle(
        for item: VaultItemIndex,
        folderNamesByID: [String: String],
        locale: Locale? = nil
    ) -> String? {
        let activeLocale = locale ?? .current
        if item.isTrashed {
            let effectiveDate = item.deletedDate ?? item.revisionDate
            let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
            if let fid = item.folderID, let folderName = folderNamesByID[fid] {
                return localized("Deleted \(dateText) · Was in \(folderName)", locale: locale)
            }
            return localized("Deleted \(dateText)", locale: locale)
        }
        if item.isArchived {
            let effectiveDate = item.archivedDate ?? item.revisionDate
            let dateText = effectiveDate.formatted(.dateTime.month(.abbreviated).day().locale(activeLocale))
            if let fid = item.folderID, let folderName = folderNamesByID[fid] {
                return localized("Archived \(dateText) · \(folderName)", locale: locale)
            }
            return localized("Archived \(dateText)", locale: locale)
        }
        return nil
    }
}
