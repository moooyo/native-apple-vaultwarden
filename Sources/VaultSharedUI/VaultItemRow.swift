import SwiftUI
import VaultDesignSystem
import VaultProtocol

/// Summary-first vault list row.
///
/// Architectural invariant: consumes ONLY `CipherSummary` and NEVER holds or renders secret material.
public struct VaultItemRow: View {
    private let summary: CipherSummary

    public init(summary: CipherSummary) {
        self.summary = summary
    }

    public var body: some View {
        HStack(spacing: VaultTokens.Spacing.md) {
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
                            .foregroundStyle(.yellow)
                            .accessibilityLabel(Text("Favorite", bundle: .module))
                    }
                }

                if let subtitle = summary.subtitle, !subtitle.isEmpty {
                    Text(subtitle)
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: VaultTokens.Spacing.sm)

            indicatorBadges
        }
        .padding(.vertical, VaultTokens.Spacing.xs)
        .frame(minHeight: 52)
        .contentShape(Rectangle())
    }

    @ViewBuilder
    private var indicatorBadges: some View {
        HStack(spacing: VaultTokens.Spacing.xs) {
            if summary.hasTOTP {
                Image(systemName: "timer")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(Text("Verification code configured", bundle: .module))
            }

            if summary.hasPasskey {
                Image(systemName: "person.badge.key.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.accentColor)
                    .accessibilityLabel(Text("Passkey saved", bundle: .module))
            }

            if summary.hasAttachments {
                Image(systemName: "paperclip")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(Text("Has attachments", bundle: .module))
            }

            if summary.pendingIssue != nil {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(VaultTokens.Colors.expiring)
                    .accessibilityLabel(Text("Sync conflict", bundle: .module))
            } else if summary.hasPendingChanges {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityLabel(Text("Pending sync", bundle: .module))
            }
        }
    }
}
