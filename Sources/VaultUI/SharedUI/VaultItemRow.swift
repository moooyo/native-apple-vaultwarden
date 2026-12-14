import SwiftUI
import VaultPrimitives

/// Summary-first vault list row aligned with the 2026-12-09 handoff:
/// - Consumes ONLY `CipherSummary` and NEVER holds or renders secret material.
/// - Displays `"Secure Note"` only for notes (never exposing note text).
/// - Uses fixed system orange for the pinned star indicator.
public struct VaultItemRow: View, Equatable {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.locale) private var locale
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let summary: CipherSummary
    private let showUsername: Bool
    private let showWebsiteIcons: Bool
    private let subtitleOverride: String?
    private let isSelected: Bool

    public nonisolated static func == (lhs: VaultItemRow, rhs: VaultItemRow) -> Bool {
        lhs.summary == rhs.summary
            && lhs.showUsername == rhs.showUsername
            && lhs.showWebsiteIcons == rhs.showWebsiteIcons
            && lhs.subtitleOverride == rhs.subtitleOverride
            && lhs.isSelected == rhs.isSelected
    }

    public init(
        summary: CipherSummary,
        showUsername: Bool = true,
        showWebsiteIcons: Bool = false,
        subtitleOverride: String? = nil,
        isSelected: Bool = false
    ) {
        self.summary = summary
        self.showUsername = showUsername
        self.showWebsiteIcons = showWebsiteIcons
        self.subtitleOverride = subtitleOverride
        self.isSelected = isSelected
    }

    public var body: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let lineLimit = isAccessibility ? 3 : 1
        let useWebsiteMonogram = showWebsiteIcons && summary.type == .login && !summary.domains.isEmpty
        let hasIndicators = summary.hasTOTP || summary.hasPasskey || summary.hasAttachments || summary.pendingIssue != nil || summary.hasPendingChanges
        #if os(macOS)
        let isActiveSelected = isSelected && controlActiveState == .key
        #else
        let isActiveSelected = isSelected
        #endif
        let onAccent = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: contrast
        )
        let titleColor: Color = isActiveSelected ? onAccent : .primary
        let subtitleColor: Color = isActiveSelected ? onAccent.opacity(0.84) : .secondary
        let badgeAccent: Color = isActiveSelected ? onAccent : summary.type.accentColor
        let starColor: Color = isActiveSelected ? onAccent : VaultTokens.Colors.pinned
        let selectedBadgeOnAccent: Color? = isActiveSelected ? onAccent : nil

        Group {
            if isAccessibility {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                        ItemTileBadge(
                            symbolName: useWebsiteMonogram ? nil : summary.type.symbolName,
                            monogram: summary.name,
                            iconDomain: useWebsiteMonogram ? summary.domains.first : nil,
                            accentColor: badgeAccent,
                            size: 32
                        )
                        Text(summary.name)
                            .font(VaultTokens.Typography.headline)
                            .foregroundStyle(titleColor)
                            .lineLimit(lineLimit)
                            .fixedSize(horizontal: false, vertical: true)

                        if summary.favorite {
                            Image(systemName: "star.fill")
                                .font(.caption)
                                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                .foregroundStyle(starColor)
                                .accessibilityLabel(Text("Pinned", bundle: .module))
                        }

                        Spacer(minLength: 0)
                    }

                    if let subtitle = resolvedSubtitle {
                        subtitle
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(subtitleColor)
                            .lineLimit(lineLimit)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    if hasIndicators {
                        indicatorBadges(onAccent: selectedBadgeOnAccent)
                            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                            .padding(.top, 2)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
                    ItemTileBadge(
                        symbolName: useWebsiteMonogram ? nil : summary.type.symbolName,
                        monogram: summary.name,
                        iconDomain: useWebsiteMonogram ? summary.domains.first : nil,
                        accentColor: badgeAccent,
                        size: 36
                    )

                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        HStack(spacing: VaultTokens.Spacing.xs) {
                            Text(summary.name)
                                .font(VaultTokens.Typography.headline)
                                .foregroundStyle(titleColor)
                                .lineLimit(1)

                            if summary.favorite {
                                Image(systemName: "star.fill")
                                    .font(.caption)
                                    .foregroundStyle(starColor)
                                    .accessibilityLabel(Text("Pinned", bundle: .module))
                            }
                        }

                        if let subtitle = resolvedSubtitle {
                            subtitle
                                .font(VaultTokens.Typography.subheadline)
                                .foregroundStyle(subtitleColor)
                                .lineLimit(1)
                        }
                    }
                    .alignmentGuide(.listRowSeparatorLeading) { dimensions in
                        dimensions[.leading]
                    }

                    Spacer(minLength: VaultTokens.Spacing.sm)

                    indicatorBadges(onAccent: selectedBadgeOnAccent)
                }
            }
        }
        .padding(.vertical, VaultTokens.Spacing.xs)
        .frame(minHeight: 52)
        .contentShape(Rectangle())
        #if os(macOS)
        .accessibilityElement(children: .combine)
        #endif
    }

    private var resolvedSubtitle: Text? {
        if let subtitleOverride, !subtitleOverride.isEmpty {
            return Text(subtitleOverride)
        }
        switch summary.type {
        case .secureNote:
            // Never expose note contents in list rows (§5.3, §9.4)
            return Text("Secure Note", bundle: .module)
        case .login:
            guard showUsername, let sub = summary.subtitle, !sub.isEmpty else {
                return nil
            }
            return Text(sub)
        case .card:
            if let sub = summary.subtitle, !sub.isEmpty {
                return Text(sub)
            }
            return summary.type.labelText
        case .identity:
            let identityLabel = VaultSharedStrings.localized("Identity", locale: locale)
            if let sub = summary.subtitle, !sub.isEmpty {
                if sub.hasPrefix(identityLabel) {
                    return Text(sub)
                }
                return Text("\(identityLabel) · \(sub)", bundle: .module)
            }
            return Text("\(identityLabel) · \(summary.name)", bundle: .module)
        case .sshKey:
            let sshLabel = VaultSharedStrings.localized("SSH Key", locale: locale)
            if let algo = inferredSSHAlgorithm {
                return Text("\(sshLabel) · \(algo)", bundle: .module)
            }
            return Text(sshLabel)
        }
    }

    private var inferredSSHAlgorithm: String? {
        let combined = "\(summary.name) \(summary.subtitle ?? "")".lowercased()
        if combined.contains("ed25519") { return "ed25519" }
        if combined.contains("ecdsa") { return "ecdsa" }
        if combined.contains("rsa") { return "rsa" }
        return nil
    }

    @ViewBuilder
    private func indicatorBadges(onAccent: Color?) -> some View {
        HStack(spacing: VaultTokens.Spacing.xs) {
            if summary.hasTOTP {
                Image(systemName: "timer")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(onAccent?.opacity(0.88) ?? Color.secondary)
                    .accessibilityLabel(Text("Verification code configured", bundle: .module))
            }

            if summary.hasPasskey {
                Image(systemName: "person.badge.key.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(onAccent ?? Color.accentColor)
                    .accessibilityLabel(Text("Passkey", bundle: .module))
            }

            if summary.hasAttachments {
                Image(systemName: "paperclip")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(onAccent?.opacity(0.88) ?? Color.secondary)
                    .accessibilityLabel(Text("Has attachments", bundle: .module))
            }

            if summary.pendingIssue != nil {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(onAccent ?? VaultTokens.Colors.expiring)
                    .accessibilityLabel(Text("Sync conflict", bundle: .module))
            } else if summary.hasPendingChanges {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(onAccent?.opacity(0.88) ?? Color.secondary)
                    .accessibilityLabel(Text("Pending sync", bundle: .module))
            }
        }
    }
}
