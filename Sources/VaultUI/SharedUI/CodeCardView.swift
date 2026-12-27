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

/// Shared TOTP remaining-time math with clamped rollover so stale codes never wrap back to a full period.
enum TOTPRemainingTime {
    static func secondsRemaining(for snapshot: TOTPCodeSnapshot, at now: Date) -> TimeInterval {
        let period = Double(max(1, snapshot.period))
        let raw = snapshot.expirationDate.timeIntervalSince(now)
        if !raw.isFinite || raw <= 0 {
            return 0
        }
        return min(raw, period)
    }

    static func wholeSecondsRemaining(for snapshot: TOTPCodeSnapshot, at now: Date) -> Int {
        max(0, Int(ceil(secondsRemaining(for: snapshot, at: now))))
    }

    static func wholeSecondAnchor(from date: Date = Date()) -> Date {
        Date(timeIntervalSince1970: floor(date.timeIntervalSince1970))
    }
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
    private let now: Date?
    private let isExpiringOverride: Bool?
    private let isLiveTicking: Bool
    private let isCopied: Bool
    private let copiedNext: Bool
    private let isFocused: Bool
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
        now: Date? = nil,
        isExpiring: Bool? = nil,
        isLiveTicking: Bool = false,
        isCopied: Bool,
        copiedNext: Bool = false,
        isFocused: Bool = false,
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
        self.isExpiringOverride = isExpiring
        self.isLiveTicking = isLiveTicking
        self.isCopied = isCopied
        self.copiedNext = copiedNext
        self.isFocused = isFocused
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

    private var staticRemainingSeconds: TimeInterval {
        TOTPRemainingTime.secondsRemaining(for: entry.snapshot, at: now ?? Date())
    }

    private var wholeSecondsRemaining: Int {
        TOTPRemainingTime.wholeSecondsRemaining(for: entry.snapshot, at: now ?? Date())
    }

    private var isExpiring: Bool {
        guard !isLocked else { return false }
        if let isExpiringOverride { return isExpiringOverride }
        return OTPRingMath.isExpiring(secondsRemaining: staticRemainingSeconds)
    }

    private var showHoverHighlight: Bool {
        !isCompact && (isHovered || previewForceHover)
    }

    private var showNonStandardPeriodRing: Bool {
        entry.snapshot.period != 30
    }

    private var websiteURL: URL? {
        if let raw = entry.snapshot.primaryWebsiteURL ?? entry.item.uris.first?.rawURI {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty,
               let candidate = URL(string: trimmed.contains("://") ? trimmed : "https://\(trimmed)"),
               let scheme = candidate.scheme?.lowercased(),
               scheme == "http" || scheme == "https" {
                return candidate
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

    private var showMoreMenu: Bool {
        guard !isCompact else { return false }
        #if os(macOS)
        return showHoverHighlight || isFocused
        #else
        return true
        #endif
    }

    public var body: some View {
        let cardPadding: EdgeInsets = isCompact
            ? EdgeInsets(top: 10, leading: 11, bottom: 9, trailing: 11)
            : EdgeInsets(top: 11, leading: 13, bottom: 11, trailing: 12)

        ZStack(alignment: .bottomTrailing) {
            Button(action: onCopyPrimary) {
                VStack(alignment: .leading, spacing: 0) {
                    headerRow
                    Spacer(minLength: isCompact ? 6 : 8)
                    codeRow
                }
                .padding(cardPadding)
                .frame(maxWidth: .infinity, alignment: .leading)
                .frame(
                    minHeight: isCompact ? VaultTokens.codeCardHeightCompact : VaultTokens.codeCardHeightRegular,
                    alignment: .topLeading
                )
                .background(cardSurfaceColor, in: cardShape)
                .overlay {
                    if isFocused {
                        cardShape.strokeBorder(Color.accentColor, lineWidth: 2)
                    } else if isCopied {
                        cardShape.strokeBorder(
                            accessibleGreen.opacity(contrast == .increased ? 0.9 : 0.55),
                            lineWidth: 1.5
                        )
                    } else {
                        cardShape.strokeBorder(
                            VaultTokens.Colors.separator.opacity(colorScheme == .dark ? 0.9 : 0.75),
                            lineWidth: contrast == .increased ? 1 : 0.5
                        )
                    }
                }
                .shadow(
                    color: shadowColor,
                    radius: showHoverHighlight ? 10 : 2,
                    y: showHoverHighlight ? 5 : 1
                )
                .contentShape(cardShape)
            }
            .buttonStyle(.plain)
            .accessibilityLabel(accessibilityLabelText)
            .accessibilityActions {
                Button(action: onCopyCurrent) {
                    Text("Copy Current Verification Code", bundle: .module)
                }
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

            if !isCompact {
                Menu {
                    cardMenuItems
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.secondary)
                        .frame(width: 24, height: 24)
                        .background(
                            showHoverHighlight ? VaultTokens.Colors.subtleFill : Color.clear,
                            in: Circle()
                        )
                        .contentShape(Circle())
                }
                #if os(macOS)
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                #else
                .buttonStyle(.plain)
                #endif
                .accessibilityLabel(Text("More Actions", bundle: .module))
                .padding(.trailing, 8)
                .padding(.bottom, 10)
                .opacity(showMoreMenu ? (showHoverHighlight || isFocused ? 1 : 0.6) : 0)
                .allowsHitTesting(showMoreMenu)
            }
        }
        .offset(y: (showHoverHighlight && !reduceMotion) ? -2 : 0)
        .animation(reduceMotion ? nil : .easeOut(duration: 0.14), value: isHovered)
        .onHover { hovering in
            guard !isCompact else { return }
            isHovered = hovering
        }
        .contextMenu { cardMenuItems }
    }

    private var cardSurfaceColor: Color {
        #if os(macOS)
        if colorScheme == .dark {
            let base = Color(nsColor: .windowBackgroundColor)
            return base.mix(with: .white, by: showHoverHighlight ? 0.105 : 0.068)
        }
        #endif
        return VaultTokens.Colors.codeWallCardBackground(colorScheme: colorScheme)
    }

    private var accessibleGreen: Color {
        VaultTokens.Colors.accessibleGreen(colorScheme: colorScheme)
    }

    private var accessibleExpiring: Color {
        VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme)
    }

    private var shadowColor: Color {
        if showHoverHighlight {
            return Color.black.opacity(colorScheme == .dark ? 0.36 : 0.11)
        }
        return Color.black.opacity(colorScheme == .dark ? 0.22 : 0.035)
    }

    // MARK: - Header Row

    private var headerRow: some View {
        let tileSize: CGFloat = isCompact ? 22 : 26
        let tileSpacing: CGFloat = isCompact ? 7 : 8

        return HStack(alignment: .center, spacing: tileSpacing) {
            entry.item.tileBadge(size: tileSize, showWebsiteIcons: showWebsiteIcons)

            VStack(alignment: .leading, spacing: 1) {
                Text(entry.item.name)
                    .font(isCompact ? .caption.weight(.semibold) : .system(size: 12.5, weight: .semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .truncationMode(.tail)

                subtitleSlot
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if showNonStandardPeriodRing {
                nonStandardPeriodRing
            }
        }
        .frame(minHeight: isCompact ? 24 : 26, alignment: .center)
    }

    @ViewBuilder
    private var nonStandardPeriodRing: some View {
        if now == nil && isLiveTicking {
            TimelineView(.periodic(from: TOTPRemainingTime.wholeSecondAnchor(), by: 1.0)) { context in
                periodRing(secondsRemaining: TOTPRemainingTime.secondsRemaining(for: entry.snapshot, at: context.date))
            }
        } else {
            periodRing(secondsRemaining: staticRemainingSeconds)
        }
    }

    private func periodRing(secondsRemaining: TimeInterval) -> some View {
        OTPRingCountdown(
            secondsRemaining: secondsRemaining,
            period: TimeInterval(entry.snapshot.period),
            size: isCompact ? 18 : 20,
            lineWidth: 1.6,
            accessibilityLabel: Text("Period \(entry.snapshot.period) seconds", bundle: .module)
        )
    }

    /// Status priority: Copied > Master password required > Last 5 seconds > Default account.
    @ViewBuilder
    private var subtitleSlot: some View {
        if isCopied {
            HStack(spacing: 3) {
                Image(systemName: "checkmark")
                    .font(.system(size: 9, weight: .bold))
                Text(copiedNext ? "Copied next" : "Copied", bundle: .module)
                    .font(isCompact ? .caption2.weight(.semibold) : .system(size: 10.5, weight: .semibold))
            }
            .foregroundStyle(accessibleGreen)
            .lineLimit(1)
        } else if isLocked {
            HStack(spacing: 3) {
                Image(systemName: "lock")
                    .font(.system(size: 9, weight: .medium))
                Text("Master password required", bundle: .module)
                    .font(isCompact ? .caption2 : .system(size: 10.5))
            }
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .truncationMode(.tail)
        } else if isExpiring, let next = entry.snapshot.nextCode {
            let formattedNext = OTPRingMath.formattedCode(next)
            let codeSegment = Text(formattedNext)
                .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                .foregroundStyle(.primary)
            Text("Next \(codeSegment)", bundle: .module)
                .font(isCompact ? .caption2 : .system(size: 10.5))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .privacySensitive()
        } else {
            Text(accountSubtitle.isEmpty ? " " : accountSubtitle)
                .font(isCompact ? .caption2 : .system(size: 10.5))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.tail)
                .accessibilityHidden(accountSubtitle.isEmpty)
        }
    }

    // MARK: - Code Row

    @ViewBuilder
    private var codeRow: some View {
        if isLocked {
            let dotSize: CGFloat = isCompact ? 5.5 : 6.5
            let dotSpacing: CGFloat = isCompact ? 4 : 4.5
            HStack(spacing: dotSpacing) {
                ForEach(0..<3, id: \.self) { _ in
                    Circle()
                        .fill(Color.secondary.opacity(0.42))
                        .frame(width: dotSize, height: dotSize)
                }
                Spacer().frame(width: isCompact ? 4 : 6)
                ForEach(0..<3, id: \.self) { _ in
                    Circle()
                        .fill(Color.secondary.opacity(0.42))
                        .frame(width: dotSize, height: dotSize)
                }
            }
            .frame(height: isCompact ? 24 : 28, alignment: .leading)
            .accessibilityHidden(true)
        } else {
            let rawCode = entry.snapshot.code ?? ""
            let compactDigits = rawCode.filter { !$0.isWhitespace }
            let isLongCode = compactDigits.count > 6
            let fontSize: CGFloat = isCompact
                ? (isLongCode ? 18 : 21)
                : (isLongCode ? 20 : 24)
            let digitColor: Color = rawCode.isEmpty
                ? .secondary
                : (isExpiring ? accessibleExpiring : .primary)

            Group {
                if rawCode.isEmpty {
                    Text("••• •••")
                } else if compactDigits.count >= 6, compactDigits.allSatisfy(\.isASCII) {
                    let mid = compactDigits.count / 2
                    let firstHalf = String(compactDigits.prefix(mid))
                    let secondHalf = String(compactDigits.dropFirst(mid))
                    HStack(spacing: isCompact ? 6 : 7) {
                        Text(firstHalf)
                        Text(secondHalf)
                    }
                } else {
                    Text(OTPRingMath.formattedCode(rawCode))
                }
            }
            .font(.system(size: fontSize, weight: .semibold, design: .monospaced))
            .monospacedDigit()
            .tracking(0.2)
            .foregroundStyle(digitColor)
            .lineLimit(1)
            .minimumScaleFactor(0.8)
            .contentTransition(reduceMotion ? .identity : .numericText())
            .environment(\.layoutDirection, .leftToRight)
            .privacySensitive()
            .padding(.trailing, showMoreMenu ? 26 : 0)
            .frame(height: isCompact ? 24 : 28, alignment: .leading)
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
        let subtitle = accountSubtitle.trimmingCharacters(in: .whitespacesAndNewlines)
        let targetName = subtitle.isEmpty ? entry.item.name : "\(entry.item.name), \(subtitle)"
        if isLocked {
            return Text("\(targetName), master password required", bundle: .module)
        }
        let codeToSpeak = (isExpiring ? (entry.snapshot.nextCode ?? entry.snapshot.code) : entry.snapshot.code)
            .map(OTPRingMath.formattedCode) ?? ""
        if isExpiring && !codeToSpeak.isEmpty {
            return Text("Copy next verification code for \(targetName), \(codeToSpeak)", bundle: .module)
        }
        if !codeToSpeak.isEmpty {
            return Text("Copy verification code for \(targetName), \(codeToSpeak)", bundle: .module)
        }
        return Text("Copy \(targetName) verification code", bundle: .module)
    }
}
