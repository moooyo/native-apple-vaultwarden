import SwiftUI

/// Rounded-square OpenVault brand icon tile housing the folded-key logo.
public struct OpenVaultAppIconTile: View {
    @Environment(\.colorSchemeContrast) private var contrast

    public let size: CGFloat

    public init(size: CGFloat = 64) {
        self.size = size
    }

    public var body: some View {
        let cornerRadius = size * 0.225
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(cornerRadius)), isUniform: true)

        ZStack {
            shape.fill(VaultTokens.Colors.cardBackground)
            OpenVaultMark(size: size * 0.76)
        }
        .frame(width: size, height: size)
        .overlay {
            if contrast == .increased {
                shape.stroke(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
            }
        }
        .accessibilityHidden(true)
    }
}

/// App icon tile with a native SF Symbol lock badge.
public struct OpenVaultLockBadgeIcon: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.layoutDirection) private var layoutDirection

    public let size: CGFloat

    public init(size: CGFloat = 96) {
        self.size = size
    }

    public var body: some View {
        let badgeSize = round(size * 0.354)
        let badgeOffset = round(size * 0.083)

        OpenVaultAppIconTile(size: size)
            .overlay(alignment: .bottomTrailing) {
                Image(systemName: "lock.fill")
                    .font(.system(size: badgeSize * 0.48, weight: .semibold))
                    .foregroundStyle(.primary)
                    .frame(width: badgeSize, height: badgeSize)
                    .background(VaultTokens.Colors.cardBackground, in: Circle())
                    .overlay {
                        if contrast == .increased {
                            Circle().strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                        }
                    }
                    .offset(
                        x: layoutDirection == .rightToLeft ? -badgeOffset : badgeOffset,
                        y: badgeOffset
                    )
            }
            .accessibilityHidden(true)
    }
}

public struct AccountInitialsAvatar: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @ScaledMetric(relativeTo: .body) private var scaleFactor: CGFloat = 1

    public let email: String
    public let size: CGFloat

    public init(email: String, size: CGFloat = 28) {
        self.email = email
        self.size = size
    }

    nonisolated public static func initials(from email: String) -> String {
        let local = email.split(separator: "@").first.map(String.init) ?? email
        let parts = local
            .split { $0 == "." || $0 == "_" || $0 == "-" || $0 == " " }
            .filter { !$0.isEmpty }

        if parts.count >= 2, let first = parts[0].first, let second = parts[1].first {
            return "\(first)\(second)".uppercased()
        }
        let cleaned = local.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return "OV" }
        return String(cleaned.prefix(2)).uppercased()
    }

    public var body: some View {
        let resolvedSize = size * min(scaleFactor, 1.35)
        ZStack {
            Circle()
                .fill(VaultTokens.Colors.subtleFill)

            Text(Self.initials(from: email))
                .font(.system(size: resolvedSize * 0.42, weight: .semibold, design: .rounded))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
        }
        .frame(width: resolvedSize, height: resolvedSize)
        .overlay {
            if contrast == .increased {
                Circle().strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
            }
        }
        .accessibilityHidden(true)
    }
}
