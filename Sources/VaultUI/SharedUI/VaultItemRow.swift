import SwiftUI
import VaultBase

/// Summary-first vault list row consuming ONLY zero-secret `VaultItemIndex`.
/// Aligned with `Main.dc.html` (36pt tile, no star/indicators), `iPad-Vault.dc.html` (38pt tile + trailing pin star),
/// and `Mac-Vault.dc.html` (30pt tile, 13pt name / 12pt subtitle, 50pt row).
public struct VaultItemRow: View, Equatable {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private let summary: VaultItemIndex
    private let showUsername: Bool
    private let showWebsiteIcons: Bool
    private let showTrailingPinStar: Bool
    private let subtitleOverride: String?

    public nonisolated static func == (lhs: VaultItemRow, rhs: VaultItemRow) -> Bool {
        lhs.summary == rhs.summary
            && lhs.showUsername == rhs.showUsername
            && lhs.showWebsiteIcons == rhs.showWebsiteIcons
            && lhs.showTrailingPinStar == rhs.showTrailingPinStar
            && lhs.subtitleOverride == rhs.subtitleOverride
    }

    public init(
        summary: VaultItemIndex,
        showUsername: Bool = true,
        showWebsiteIcons: Bool = true,
        showTrailingPinStar: Bool = false,
        subtitleOverride: String? = nil
    ) {
        self.summary = summary
        self.showUsername = showUsername
        self.showWebsiteIcons = showWebsiteIcons
        self.showTrailingPinStar = showTrailingPinStar
        self.subtitleOverride = subtitleOverride
    }

    private var tileSize: CGFloat {
        #if os(macOS)
        30
        #else
        showTrailingPinStar ? 38 : 36
        #endif
    }

    public var body: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let lineLimit = isAccessibility ? 3 : 1

        HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
            summary.tileBadge(size: tileSize, showWebsiteIcons: showWebsiteIcons)

            VStack(alignment: .leading, spacing: 2) {
                Text(summary.name)
                    #if os(macOS)
                    .font(VaultTokens.Typography.macBodySemibold)
                    #else
                    .font(VaultTokens.Typography.body)
                    #endif
                    .foregroundStyle(.primary)
                    .lineLimit(lineLimit)

                if let subtitleText = resolvedSubtitleText {
                    subtitleText
                        #if os(macOS)
                        .font(VaultTokens.Typography.macSubheadline)
                        #else
                        .font(VaultTokens.Typography.subheadline)
                        #endif
                        .foregroundStyle(.secondary)
                        .lineLimit(lineLimit)
                        .truncationMode(.tail)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if showTrailingPinStar && summary.favorite {
                Image(systemName: "star.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(VaultTokens.Colors.pinned)
                    .accessibilityLabel(Text("Pinned", bundle: .module))
            }
        }
        #if os(macOS)
        .frame(minHeight: 46)
        .padding(.vertical, 2)
        #else
        .frame(minHeight: 52)
        .padding(.vertical, 2)
        #endif
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("vault-item-\(summary.id)")
    }

    private var resolvedSubtitleText: Text? {
        if let subtitleOverride, !subtitleOverride.isEmpty {
            return Text(subtitleOverride)
        }
        return Self.defaultSubtitleText(for: summary, showLoginUsername: showUsername)
    }

    private enum ResolvedSubtitle {
        case plain(String)
        case typeOnly(CipherType)
        case typeWithDetail(CipherType, String)
    }

    private static func resolveSubtitle(for summary: VaultItemIndex, showLoginUsername: Bool) -> ResolvedSubtitle? {
        switch summary.type {
        case .login:
            if showLoginUsername, let sub = summary.subtitle, !sub.isEmpty { return .plain(sub) }
            return nil
        case .card:
            if let sub = summary.subtitle, !sub.isEmpty { return .plain(sub) }
            return .typeOnly(.card)
        case .identity:
            if let sub = summary.subtitle, !sub.isEmpty { return .typeWithDetail(.identity, sub) }
            return .typeOnly(.identity)
        case .sshKey:
            if let sub = summary.subtitle, !sub.isEmpty, !sub.hasPrefix("SHA256:") {
                return .typeWithDetail(.sshKey, sub)
            }
            return .typeOnly(.sshKey)
        case .secureNote:
            return .typeOnly(.secureNote)
        }
    }

    private static func localizedTypeName(for type: CipherType) -> String {
        switch type {
        case .login: String(localized: "Login", bundle: .module)
        case .secureNote: String(localized: "Secure Note", bundle: .module)
        case .card: String(localized: "Card", bundle: .module)
        case .identity: String(localized: "Identity", bundle: .module)
        case .sshKey: String(localized: "SSH Key", bundle: .module)
        }
    }

    public static func defaultSubtitleText(for summary: VaultItemIndex, showLoginUsername: Bool) -> Text? {
        switch resolveSubtitle(for: summary, showLoginUsername: showLoginUsername) {
        case nil:
            return nil
        case .plain(let sub):
            return Text(verbatim: sub)
        case .typeOnly(let type):
            return Text(type.localizationKey, bundle: .module)
        case .typeWithDetail(let type, let sub):
            return Text("\(Text(type.localizationKey, bundle: .module)) · \(Text(verbatim: sub))")
        }
    }

    public static func defaultSubtitle(for summary: VaultItemIndex, showLoginUsername: Bool) -> String? {
        switch resolveSubtitle(for: summary, showLoginUsername: showLoginUsername) {
        case nil:
            return nil
        case .plain(let sub):
            return sub
        case .typeOnly(let type):
            return localizedTypeName(for: type)
        case .typeWithDetail(let type, let sub):
            return "\(localizedTypeName(for: type)) · \(sub)"
        }
    }
}
