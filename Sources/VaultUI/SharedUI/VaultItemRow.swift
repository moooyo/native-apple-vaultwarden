import SwiftUI
import VaultBase

/// Summary-first vault list row consuming ONLY zero-secret `VaultItemIndex`.
public struct VaultItemRow: View, Equatable {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private let summary: VaultItemIndex
    private let showUsername: Bool
    private let subtitleOverride: String?

    public nonisolated static func == (lhs: VaultItemRow, rhs: VaultItemRow) -> Bool {
        lhs.summary == rhs.summary
            && lhs.showUsername == rhs.showUsername
            && lhs.subtitleOverride == rhs.subtitleOverride
    }

    public init(
        summary: VaultItemIndex,
        showUsername: Bool = true,
        subtitleOverride: String? = nil
    ) {
        self.summary = summary
        self.showUsername = showUsername
        self.subtitleOverride = subtitleOverride
    }

    public var body: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let lineLimit = isAccessibility ? 3 : 1
        let hasIndicators = summary.hasTOTP || summary.hasPasskey || summary.hasAttachments

        Group {
            if isAccessibility {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                        ItemTileBadge(
                            symbolName: summary.type.symbolName,
                            monogram: summary.name,
                            accentColor: summary.type.accentColor,
                            size: 36
                        )
                        Text(summary.name)
                            .font(VaultTokens.Typography.headline)
                            .foregroundStyle(.primary)
                            .lineLimit(lineLimit)
                            .fixedSize(horizontal: false, vertical: true)

                        if summary.favorite {
                            Image(systemName: "star.fill")
                                .font(.caption)
                                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                                .foregroundStyle(VaultTokens.Colors.pinned)
                                .accessibilityLabel(Text("Pinned", bundle: .module))
                        }

                        Spacer(minLength: 0)
                    }

                    if let subtitle = resolvedSubtitle {
                        subtitle
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                            .lineLimit(lineLimit)
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    if hasIndicators {
                        indicatorBadges
                            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                            .padding(.top, 2)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                HStack(alignment: .center, spacing: VaultTokens.Spacing.md) {
                    ItemTileBadge(
                        symbolName: summary.type.symbolName,
                        monogram: summary.name,
                        accentColor: summary.type.accentColor,
                        size: 36
                    )

                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        HStack(spacing: VaultTokens.Spacing.xs) {
                            Text(summary.name)
                                .font(VaultTokens.Typography.headline)
                                .foregroundStyle(.primary)
                                .lineLimit(1)

                            if summary.favorite {
                                Image(systemName: "star.fill")
                                    .font(.caption)
                                    .foregroundStyle(VaultTokens.Colors.pinned)
                                    .accessibilityLabel(Text("Pinned", bundle: .module))
                            }
                        }

                        if let subtitle = resolvedSubtitle {
                            subtitle
                                .font(VaultTokens.Typography.subheadline)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .alignmentGuide(.listRowSeparatorLeading) { dimensions in
                        dimensions[.leading]
                    }

                    Spacer(minLength: VaultTokens.Spacing.sm)

                    indicatorBadges
                }
            }
        }
        #if os(macOS)
        .padding(.vertical, VaultTokens.Spacing.xxs)
        .frame(minHeight: 40)
        #else
        .padding(.vertical, VaultTokens.Spacing.xs)
        .frame(minHeight: 52)
        #endif
        .contentShape(Rectangle())
        .accessibilityElement(children: .combine)
    }

    private var resolvedSubtitle: Text? {
        if let subtitleOverride, !subtitleOverride.isEmpty {
            return Text(subtitleOverride)
        }
        switch summary.type {
        case .secureNote:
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
            let identityLabel = String(localized: "Identity", bundle: .module)
            if let sub = summary.subtitle, !sub.isEmpty {
                return Text(sub.hasPrefix(identityLabel) ? sub : "\(identityLabel) · \(sub)")
            }
            return Text("\(identityLabel) · \(summary.name)")
        case .sshKey:
            let sshLabel = String(localized: "SSH Key", bundle: .module)
            if let algo = inferredSSHAlgorithm {
                return Text("\(sshLabel) · \(algo)")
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
    private var indicatorBadges: some View {
        HStack(spacing: VaultTokens.Spacing.xs) {
            if summary.hasTOTP {
                Image(systemName: "timer")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.secondary)
                    .accessibilityLabel(Text("Verification code configured", bundle: .module))
            }

            if summary.hasPasskey {
                Image(systemName: "person.badge.key.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
                    .accessibilityLabel(Text("Passkey", bundle: .module))
            }

            if summary.hasAttachments {
                Image(systemName: "paperclip")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.secondary)
                    .accessibilityLabel(Text("Has attachments", bundle: .module))
            }
        }
    }
}
