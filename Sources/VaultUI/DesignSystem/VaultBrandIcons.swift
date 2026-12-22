import SwiftUI

/// Rounded-square OpenVault brand icon tile housing the folded-key logo with subtle gradient and depth.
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
        let gradient: LinearGradient = colorScheme == .dark
            ? LinearGradient(
                colors: [Color(red: 0.180, green: 0.188, blue: 0.220), Color(red: 0.090, green: 0.094, blue: 0.110)],
                startPoint: .top,
                endPoint: .bottom
            )
            : LinearGradient(
                colors: [Color.white, Color(red: 0.933, green: 0.949, blue: 0.980)],
                startPoint: .top,
                endPoint: .bottom
            )

        ZStack {
            shape.fill(gradient)
            OpenVaultMark(size: size * 0.76)
        }
        .frame(width: size, height: size)
        .overlay {
            if contrast == .increased {
                shape.strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
            } else {
                shape.strokeBorder(
                    colorScheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.10),
                    lineWidth: 0.5
                )
            }
        }
        .shadow(
            color: colorScheme == .dark ? Color.black.opacity(0.45) : Color(red: 0.094, green: 0.251, blue: 0.745).opacity(0.16),
            radius: size >= 64 ? 14 : 6,
            y: size >= 64 ? 6 : 2
        )
        .accessibilityHidden(true)
    }
}

/// App icon tile with an animated lock badge that opens and ripples on unlock.
public struct OpenVaultLockBadgeIcon: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.layoutDirection) private var layoutDirection
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    public let size: CGFloat
    public let isLocked: Bool
    public let unlockTrigger: Int

    public init(size: CGFloat = 96, isLocked: Bool = true, unlockTrigger: Int = 0) {
        self.size = size
        self.isLocked = isLocked
        self.unlockTrigger = unlockTrigger
    }

    public var body: some View {
        let badgeSize = round(size * 0.354)
        let badgeOffset = round(size * 0.083)

        OpenVaultAppIconTile(size: size)
            .phaseAnimator([1.0, 1.08, 1.0], trigger: unlockTrigger) { content, scale in
                content.scaleEffect(reduceMotion ? 1.0 : scale)
            } animation: { _ in
                .spring(duration: 0.4, bounce: 0.3)
            }
            .overlay(alignment: .bottomTrailing) {
                Image(systemName: isLocked ? "lock.fill" : "lock.open.fill")
                    .font(.system(size: badgeSize * 0.48, weight: .semibold))
                    .foregroundStyle(isLocked ? Color.primary : Color.accentColor)
                    .contentTransition(reduceMotion ? .opacity : .symbolEffect(.replace))
                    .frame(width: badgeSize, height: badgeSize)
                    .background(VaultTokens.Colors.cardBackground, in: Circle())
                    .overlay {
                        Circle().strokeBorder(
                            contrast == .increased ? VaultTokens.Colors.highContrastBorder : VaultTokens.Colors.separator.opacity(0.6),
                            lineWidth: contrast == .increased ? 1 : 0.5
                        )
                    }
                    .shadow(color: Color.black.opacity(0.12), radius: 5, y: 2)
                    .offset(
                        x: layoutDirection == .rightToLeft ? -badgeOffset : badgeOffset,
                        y: badgeOffset
                    )
            }
            .accessibilityHidden(true)
    }
}

/// Solid system-gray circular initials avatar with optional active selection ring.
public struct AccountInitialsAvatar: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @ScaledMetric(relativeTo: .body) private var scaleFactor: CGFloat = 1

    public let email: String
    public let name: String?
    public let size: CGFloat
    public let isSelected: Bool

    public init(email: String, name: String? = nil, size: CGFloat = 28, isSelected: Bool = false) {
        self.email = email
        self.name = name
        self.size = size
        self.isSelected = isSelected
    }

    nonisolated public static func initials(from email: String, name: String? = nil) -> String {
        if let name {
            let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                let words = trimmed.split(whereSeparator: \.isWhitespace)
                if words.count >= 2, let f = words[0].first, let s = words[1].first {
                    return "\(f)\(s)".uppercased()
                }
                if trimmed.allSatisfy(\.isASCII) {
                    return String(trimmed.prefix(2)).uppercased()
                }
                return String(trimmed.prefix(1))
            }
        }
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
        let fg = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)

        ZStack {
            Circle()
                .fill(VaultTokens.Colors.systemGray)

            Text(Self.initials(from: email, name: name))
                .font(.system(size: resolvedSize * 0.40, weight: .semibold, design: .rounded))
                .foregroundStyle(fg)
                .lineLimit(1)
                .minimumScaleFactor(0.6)
        }
        .frame(width: resolvedSize, height: resolvedSize)
        .overlay {
            if isSelected {
                Circle().strokeBorder(Color.accentColor, lineWidth: 2.5)
            } else if contrast == .increased {
                Circle().strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
            }
        }
        .accessibilityHidden(true)
    }

    #if os(iOS)
    private struct TabImageCacheKey: Hashable {
        let initials: String
        let size: Int
        let isSelected: Bool
        let userInterfaceStyle: Int
        let accessibilityContrast: Int
    }

    @MainActor
    private static var tabImageCache: [TabImageCacheKey: UIImage] = [:]

    /// Renders the circular initials avatar as an original-mode UIImage so UIKit/SwiftUI `Tab`
    /// keeps the circular fill and active ring instead of stripping shapes to bare text.
    /// Cached by `(initials, size, isSelected, userInterfaceStyle, accessibilityContrast)` so `body`
    /// re-evaluations never redraw CoreGraphics bitmaps while respecting light/dark & contrast changes.
    @MainActor
    public static func renderTabImage(
        email: String,
        name: String? = nil,
        size: CGFloat = 32,
        isSelected: Bool = false,
        traits: UITraitCollection = .current
    ) -> UIImage {
        let label = initials(from: email, name: name)
        let key = TabImageCacheKey(
            initials: label,
            size: Int((size * 2).rounded()),
            isSelected: isSelected,
            userInterfaceStyle: traits.userInterfaceStyle.rawValue,
            accessibilityContrast: traits.accessibilityContrast.rawValue
        )
        if let cached = tabImageCache[key] {
            return cached
        }
        let colorScheme: ColorScheme = traits.userInterfaceStyle == .dark ? .dark : .light
        let contrast: ColorSchemeContrast = traits.accessibilityContrast == .high ? .increased : .standard
        let foregroundColor = UIColor(VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast))
        let fillColor = UIColor.systemGray.resolvedColor(with: traits)
        let ringColor = UIColor.tintColor.resolvedColor(with: traits)

        let renderer = UIGraphicsImageRenderer(size: CGSize(width: size, height: size))
        let image = renderer.image { _ in
            let rect = CGRect(x: 0, y: 0, width: size, height: size)
            let inset: CGFloat = isSelected ? 2 : 0
            let circleRect = rect.insetBy(dx: inset, dy: inset)
            fillColor.setFill()
            UIBezierPath(ovalIn: circleRect).fill()

            if isSelected {
                ringColor.setStroke()
                let ring = UIBezierPath(ovalIn: rect.insetBy(dx: 1.25, dy: 1.25))
                ring.lineWidth = 2.5
                ring.stroke()
            }

            let text = label as NSString
            let font = UIFont.systemFont(ofSize: size * 0.38, weight: .semibold)
            let attrs: [NSAttributedString.Key: Any] = [
                .font: font,
                .foregroundColor: foregroundColor,
            ]
            let textSize = text.size(withAttributes: attrs)
            let textRect = CGRect(
                x: (size - textSize.width) / 2,
                y: (size - textSize.height) / 2,
                width: textSize.width,
                height: textSize.height
            )
            text.draw(in: textRect, withAttributes: attrs)
        }.withRenderingMode(.alwaysOriginal)
        if tabImageCache.count >= 16 {
            tabImageCache.removeAll(keepingCapacity: true)
        }
        tabImageCache[key] = image
        return image
    }
    #endif
}
