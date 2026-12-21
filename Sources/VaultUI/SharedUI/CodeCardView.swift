import SwiftUI
import VaultBase
import VaultCore

/// Presentation density for `CodeCardView`.
public enum CodeCardStyle: Sendable, Equatable {
    /// macOS and iPadOS adaptive grid card (104 pt fixed height).
    case regular
    /// iPhone 2-column compact card (88 pt minimum height).
    case compact
}

/// Reusable solid-surface verification code card aligned with `CodeCard.dc.html`, `States.dc.html`, and `iPhone.dc.html`.
///
/// Liquid Glass is intentionally NOT applied to the card surface (content layer); glass is reserved
/// for floating pointer-hover action buttons and menus.
public struct CodeCardView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.openURL) private var openURL

    private let entry: TOTPEntry
    private let style: CodeCardStyle
    private let now: Date
    private let isCopied: Bool
    private let showWebsiteIcons: Bool
    private let previewForceHover: Bool
    private let onCopyPrimary: () -> Void
    private let onCopyCurrent: () -> Void
    private let onCopyNext: () -> Void
    private let onOpenLoginItem: (() -> Void)?
    private let onTogglePin: () -> Void
    private let onEditLoginItem: (() -> Void)?

    @State private var isHovered = false

    public init(
        entry: TOTPEntry,
        style: CodeCardStyle,
        now: Date,
        isCopied: Bool,
        showWebsiteIcons: Bool,
        previewForceHover: Bool = false,
        onCopyPrimary: @escaping () -> Void,
        onCopyCurrent: @escaping () -> Void,
        onCopyNext: @escaping () -> Void,
        onOpenLoginItem: (() -> Void)? = nil,
        onTogglePin: @escaping () -> Void,
        onEditLoginItem: (() -> Void)? = nil
    ) {
        self.entry = entry
        self.style = style
        self.now = now
        self.isCopied = isCopied
        self.showWebsiteIcons = showWebsiteIcons
        self.previewForceHover = previewForceHover
        self.onCopyPrimary = onCopyPrimary
        self.onCopyCurrent = onCopyCurrent
        self.onCopyNext = onCopyNext
        self.onOpenLoginItem = onOpenLoginItem
        self.onTogglePin = onTogglePin
        self.onEditLoginItem = onEditLoginItem
    }

    private var isCompact: Bool { style == .compact }
    private var isLocked: Bool { entry.snapshot.reprompt != 0 }

    private var remainingSeconds: TimeInterval {
        let period = Double(max(1, entry.snapshot.period))
        let raw = entry.snapshot.expirationDate.timeIntervalSince(now)
        if raw > 0 && raw <= period { return raw }
        let elapsed = now.timeIntervalSince1970.truncatingRemainder(dividingBy: period)
        return max(0.01, period - (elapsed >= 0 ? elapsed : elapsed + period))
    }

    private var wholeSecondsRemaining: Int {
        max(0, Int(ceil(remainingSeconds)))
    }

    private var isExpiring: Bool {
        !isLocked && OTPRingMath.isExpiring(secondsRemaining: remainingSeconds)
    }

    private var showHoverActions: Bool {
        !isCompact && (isHovered || previewForceHover)
    }

    private var showNonStandardPeriodRing: Bool {
        entry.snapshot.period != 30 && !showHoverActions
    }

    private var websiteURL: URL? {
        if let raw = entry.snapshot.primaryWebsiteURL ?? entry.item.uris.first?.rawURI {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return URL(string: trimmed.contains("://") ? trimmed : "https://\(trimmed)")
            }
        }
        if let host = entry.snapshot.primaryWebsiteHost ?? entry.item.uris.first?.host ?? entry.item.domains.first,
           !host.isEmpty {
            return URL(string: "https://\(host)")
        }
        return nil
    }

    private var accountSubtitle: String {
        entry.item.username ?? entry.snapshot.subtitle ?? ""
    }

    private var cardShape: RoundedRectangle {
        RoundedRectangle(cornerRadius: VaultTokens.codeCardCornerRadius, style: .continuous)
    }

    public var body: some View {
        let cardPadding: EdgeInsets = isCompact
            ? EdgeInsets(top: 12, leading: 13, bottom: 11, trailing: 12)
            : EdgeInsets(top: 14, leading: 16, bottom: 14, trailing: 14)

        Button(action: onCopyPrimary) {
            VStack(alignment: .leading, spacing: 0) {
                headerRow
                Spacer(minLength: isCompact ? 8 : 10)
                codeRow
            }
            .padding(cardPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .frame(
                minHeight: isCompact ? VaultTokens.codeCardHeightCompact : VaultTokens.codeCardHeightRegular,
                maxHeight: isCompact ? nil : VaultTokens.codeCardHeightRegular,
                alignment: .topLeading
            )
            .background(VaultTokens.Colors.codeWallCardBackground(colorScheme: colorScheme), in: cardShape)
            .overlay {
                if isCopied {
                    cardShape.strokeBorder(
                        Color.green.opacity(contrast == .increased ? 0.9 : 0.55),
                        lineWidth: 1.5
                    )
                } else {
                    cardShape.strokeBorder(
                        VaultTokens.Colors.separator,
                        lineWidth: contrast == .increased ? 1 : 0.5
                    )
                }
            }
            .shadow(
                color: shadowColor,
                radius: showHoverActions ? 12 : 3,
                y: showHoverActions ? 6 : 1
            )
            .contentShape(cardShape)
        }
        .buttonStyle(.plain)
        .overlay(alignment: .topTrailing) {
            if showHoverActions {
                hoverGlassButtons
                    .frame(height: 30, alignment: .center)
                    .padding(.top, 14)
                    .padding(.trailing, 14)
                    .transition(.opacity)
            }
        }
        .offset(y: (showHoverActions && !reduceMotion) ? -2 : 0)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: isHovered)
        .onHover { hovering in
            guard !isCompact else { return }
            isHovered = hovering
        }
        .contextMenu { cardMenuItems }
        .accessibilityLabel(accessibilityLabelText)
        .accessibilityActions {
            Button(action: onCopyNext) {
                Text("Copy Next Verification Code", bundle: .module)
            }
            if let onOpenLoginItem {
                Button(action: onOpenLoginItem) {
                    Text("Open Login Item", bundle: .module)
                }
            }
            if let url = websiteURL {
                Button { openURL(url) } label: {
                    Text("Open Website", bundle: .module)
                }
            }
            Button(action: onTogglePin) {
                Text(entry.item.favorite ? "Unpin" : "Pin", bundle: .module)
            }
            if let onEditLoginItem {
                Button(action: onEditLoginItem) {
                    Text("Edit…", bundle: .module)
                }
            }
        }
    }

    private var shadowColor: Color {
        if showHoverActions {
            return Color.black.opacity(colorScheme == .dark ? 0.36 : 0.13)
        }
        return Color.black.opacity(colorScheme == .dark ? 0.18 : 0.04)
    }

    // MARK: - Header Row

    private var headerRow: some View {
        let tileSize: CGFloat = isCompact ? 24 : 30
        let tileSpacing: CGFloat = isCompact ? 8 : 9

        return HStack(alignment: .center, spacing: tileSpacing) {
            entry.item.tileBadge(size: tileSize, showWebsiteIcons: showWebsiteIcons)

            VStack(alignment: .leading, spacing: 1) {
                Text(entry.item.name)
                    .font(isCompact ? .footnote.weight(.semibold) : .system(size: 13, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                subtitleSlot
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.trailing, showHoverActions ? 62 : 0)

            if showNonStandardPeriodRing {
                OTPRingCountdown(
                    secondsRemaining: remainingSeconds,
                    period: TimeInterval(entry.snapshot.period),
                    size: isCompact ? 22 : 26,
                    lineWidth: 2,
                    centerLabel: "\(entry.snapshot.period)",
                    accessibilityLabel: Text("Period \(entry.snapshot.period) seconds", bundle: .module)
                )
            }
        }
        .frame(minHeight: isCompact ? 28 : 30, alignment: .center)
    }

    /// Status priority: Copied > Master password required > Last 5 seconds > Default account.
    @ViewBuilder
    private var subtitleSlot: some View {
        if isCopied {
            HStack(spacing: 3) {
                Image(systemName: "checkmark")
                    .font(.system(size: 9.5, weight: .bold))
                Text("Copied", bundle: .module)
                    .font(isCompact ? .caption2.weight(.semibold) : .system(size: 11, weight: .semibold))
            }
            .foregroundStyle(Color.green)
            .lineLimit(1)
        } else if isLocked {
            HStack(spacing: 3) {
                Image(systemName: "lock.fill")
                    .font(.system(size: 9.5, weight: .semibold))
                Text("Master password required", bundle: .module)
                    .font(isCompact ? .caption2 : .system(size: 11))
            }
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.tail)
        } else if isExpiring, let next = entry.snapshot.nextCode {
            let formattedNext = OTPRingMath.formattedCode(next)
            let codeSegment = Text(formattedNext)
                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                .foregroundStyle(.primary)
            Text("Next \(codeSegment)", bundle: .module)
                .font(isCompact ? .caption2 : .system(size: 11))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .privacySensitive()
        } else {
            Text(accountSubtitle.isEmpty ? " " : accountSubtitle)
                .font(isCompact ? .caption2 : .system(size: 11))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .accessibilityHidden(accountSubtitle.isEmpty)
        }
    }

    // MARK: - Hover Liquid Glass Controls (Mac / iPad pointer)

    private func hoverGlassCircleGlyph(_ systemName: String, fontSize: CGFloat, weight: Font.Weight = .semibold) -> some View {
        Image(systemName: systemName)
            .font(.system(size: fontSize, weight: weight))
            .foregroundStyle(.primary)
            .frame(width: 26, height: 26)
            .background(VaultTokens.Colors.subtleFill, in: Circle())
            .overlay(
                Circle().strokeBorder(
                    VaultTokens.Colors.separator,
                    lineWidth: contrast == .increased ? 1 : 0.5
                )
            )
            .contentShape(Circle())
            .glassEffect(.regular.interactive(), in: Circle())
            .shadow(
                color: Color.black.opacity(colorScheme == .dark ? 0.28 : 0.08),
                radius: 4,
                y: 2
            )
            .frame(width: 26, height: 26)
    }

    private var hoverGlassButtons: some View {
        GlassEffectContainer(spacing: 5) {
            HStack(alignment: .center, spacing: 5) {
                if let onOpenLoginItem {
                    Button(action: onOpenLoginItem) {
                        hoverGlassCircleGlyph("arrow.up.right", fontSize: 11.5, weight: .semibold)
                    }
                    .buttonStyle(.plain)
                    .frame(width: 26, height: 26)
                    .help(Text("Open Login Item", bundle: .module))
                    .accessibilityLabel(Text("Open Login Item", bundle: .module))
                }

                Menu {
                    cardMenuItems
                } label: {
                    hoverGlassCircleGlyph("ellipsis", fontSize: 12, weight: .semibold)
                }
                .menuStyle(.button)
                .buttonStyle(.plain)
                .menuIndicator(.hidden)
                .frame(width: 26, height: 26)
                .accessibilityLabel(Text("More", bundle: .module))
            }
        }
    }

    // MARK: - Code Row

    @ViewBuilder
    private var codeRow: some View {
        if isLocked {
            let dotSize: CGFloat = isCompact ? 7 : 9
            let dotSpacing: CGFloat = isCompact ? 5 : 7
            HStack(spacing: dotSpacing) {
                ForEach(0..<3, id: \.self) { _ in
                    Circle()
                        .fill(Color.secondary.opacity(0.42))
                        .frame(width: dotSize, height: dotSize)
                }
                Spacer().frame(width: isCompact ? 4 : 7)
                ForEach(0..<3, id: \.self) { _ in
                    Circle()
                        .fill(Color.secondary.opacity(0.42))
                        .frame(width: dotSize, height: dotSize)
                }
            }
            .frame(height: isCompact ? 28 : 34, alignment: .leading)
            .accessibilityHidden(true)
        } else {
            let rawCode = entry.snapshot.code ?? ""
            let formatted = rawCode.isEmpty ? "••• •••" : OTPRingMath.formattedCode(rawCode)
            let isLongCode = rawCode.filter { !$0.isWhitespace }.count > 6
            let fontSize: CGFloat = isCompact
                ? (isLongCode ? 20 : 24)
                : (isLongCode ? 25 : 30)

            Text(formatted)
                .font(.system(size: fontSize, weight: .medium, design: .monospaced))
                .monospacedDigit()
                .tracking(isCompact ? 0.5 : 1.0)
                .foregroundStyle(
                    rawCode.isEmpty
                        ? Color.secondary
                        : (isExpiring ? VaultTokens.Colors.expiring : Color.primary)
                )
                .lineLimit(1)
                .minimumScaleFactor(0.8)
                .contentTransition(reduceMotion ? .identity : .numericText())
                .environment(\.layoutDirection, .leftToRight)
                .privacySensitive()
                .frame(height: isCompact ? 28 : 34, alignment: .leading)
        }
    }

    // MARK: - Context / More Menu

    @ViewBuilder
    private var cardMenuItems: some View {
        Button(action: onCopyCurrent) {
            Label { Text("Copy Verification Code", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
        }
        Button(action: onCopyNext) {
            Label { Text("Copy Next Verification Code", bundle: .module) } icon: { Image(systemName: "forward") }
        }

        if onOpenLoginItem != nil || websiteURL != nil {
            Divider()
            if let onOpenLoginItem {
                Button(action: onOpenLoginItem) {
                    Label { Text("Open Login Item", bundle: .module) } icon: { Image(systemName: "arrow.up.right") }
                }
            }
            if let url = websiteURL {
                Button { openURL(url) } label: {
                    Label { Text("Open Website", bundle: .module) } icon: { Image(systemName: "safari") }
                }
            }
        }

        Divider()

        Button(action: onTogglePin) {
            Label {
                Text(entry.item.favorite ? "Unpin" : "Pin", bundle: .module)
            } icon: {
                Image(systemName: entry.item.favorite ? "star.slash" : "star")
            }
        }

        if let onEditLoginItem {
            Button(action: onEditLoginItem) {
                Label { Text("Edit…", bundle: .module) } icon: { Image(systemName: "pencil") }
            }
        }
    }

    private var accessibilityLabelText: Text {
        if isLocked {
            return Text("\(entry.item.name), master password required", bundle: .module)
        }
        return Text("Copy \(entry.item.name) verification code, \(wholeSecondsRemaining) seconds remaining", bundle: .module)
    }
}
