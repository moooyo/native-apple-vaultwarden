import SwiftUI

/// Rounded-square OpenVault brand icon tile housing the folded-key logo.
public struct OpenVaultAppIconTile: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    public let size: CGFloat

    public init(size: CGFloat = 64) {
        self.size = size
    }

    public var body: some View {
        let cornerRadius = size * 0.225
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        let gradientColors: [Color] = colorScheme == .dark
            ? [Color(white: 0.17), Color(white: 0.09)]
            : [Color.white, Color(white: 0.94)]
        let ringOpacity: Double = contrast == .increased ? 0.45 : (colorScheme == .dark ? 0.18 : 0.12)
        let shadowColor: Color = colorScheme == .dark
            ? Color.black.opacity(0.45)
            : Color.accentColor.opacity(0.14)

        ZStack {
            shape.fill(LinearGradient(colors: gradientColors, startPoint: .top, endPoint: .bottom))
            OpenVaultMark(size: size * 0.76)
        }
        .frame(width: size, height: size)
        .overlay {
            shape.strokeBorder(
                (colorScheme == .dark ? Color.white : Color.black).opacity(ringOpacity),
                lineWidth: contrast == .increased ? 1 : 0.5
            )
        }
        .shadow(color: shadowColor, radius: size * 0.16, y: size * 0.08)
        .accessibilityHidden(true)
    }
}

/// App icon tile with a native SF Symbol lock badge.
public struct OpenVaultLockBadgeIcon: View {
    @Environment(\.colorScheme) private var colorScheme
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
                ZStack {
                    Circle()
                        .fill(VaultTokens.Colors.groupedBackground)
                        .overlay {
                            Circle().strokeBorder(
                                contrast == .increased
                                    ? VaultTokens.Colors.highContrastBorder
                                    : VaultTokens.Colors.separator,
                                lineWidth: contrast == .increased ? 1 : 0.5
                            )
                        }
                        .shadow(
                            color: Color.black.opacity(colorScheme == .dark ? 0.36 : 0.12),
                            radius: 5,
                            y: 2
                        )

                    Image(systemName: "lock.fill")
                        .font(.system(size: badgeSize * 0.48, weight: .semibold))
                        .foregroundStyle(Color.primary)
                }
                .frame(width: badgeSize, height: badgeSize)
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
        ZStack {
            Circle()
                .fill(Color.secondary.opacity(contrast == .increased ? 0.36 : 0.24))

            Text(Self.initials(from: email))
                .font(.system(size: size * 0.42, weight: .semibold, design: .rounded))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
        }
        .frame(width: size, height: size)
        .overlay {
            if contrast == .increased {
                Circle().strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
            }
        }
        .accessibilityHidden(true)
    }
}
