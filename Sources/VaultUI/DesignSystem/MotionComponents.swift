import SwiftUI

// MARK: - OpenVaultAppIconTile

/// Rounded-square OpenVault brand icon tile matching the 2026-12-09 handoff:
/// light gradient tile in Light appearance, near-black gradient tile in Dark appearance,
/// hairline rim, and soft elevation shadow housing the folded-key logo.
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

        let ringOpacity: Double = contrast == .increased
            ? 0.45
            : (colorScheme == .dark ? 0.18 : 0.12)

        let shadowColor: Color = colorScheme == .dark
            ? Color.black.opacity(0.45)
            : Color.accentColor.opacity(0.14)

        ZStack {
            shape
                .fill(
                    LinearGradient(
                        colors: gradientColors,
                        startPoint: .top,
                        endPoint: .bottom
                    )
                )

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

// MARK: - OpenVaultLockBadgeIcon

/// App icon tile with the bottom-right circular lock badge that swings open (`24°`),
/// transitions to accent tint, bumps (`1 -> 1.08 -> 1`), and emits an expanding accent
/// ripple ring upon unlock.
public struct OpenVaultLockBadgeIcon: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.layoutDirection) private var layoutDirection

    public let size: CGFloat
    public let isUnlocked: Bool
    public let unlockTrigger: Int

    @State private var ripplePhase: CGFloat = 0
    @State private var showRipple = false
    @State private var rippleTask: Task<Void, Never>?
    @State private var lastRippledTrigger: Int = 0

    public init(
        size: CGFloat = 96,
        isUnlocked: Bool = false,
        unlockTrigger: Int = 0
    ) {
        self.size = size
        self.isUnlocked = isUnlocked
        self.unlockTrigger = unlockTrigger
    }

    public var body: some View {
        let badgeSize = round(size * 0.354)
        let badgeOffset = round(size * 0.083)
        let cornerRadius = size * 0.225

        ZStack {
            // Expanding accent ripple ring on unlock
            if !reduceMotion && showRipple {
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(
                        Color.accentColor.opacity(Double(1 - ripplePhase) * 0.48),
                        lineWidth: 3 - 1.5 * ripplePhase
                    )
                    .frame(width: size, height: size)
                    .scaleEffect(1.0 + 0.42 * ripplePhase)
                    .allowsHitTesting(false)
            }

            OpenVaultAppIconTile(size: size)
                .overlay(alignment: .bottomTrailing) {
                    lockBadge(diameter: badgeSize)
                        .offset(
                            x: layoutDirection == .rightToLeft ? -badgeOffset : badgeOffset,
                            y: badgeOffset
                        )
                }
        }
        .phaseAnimator([1.0, 1.08, 1.0], trigger: unlockTrigger) { content, scale in
            content.scaleEffect(reduceMotion ? 1.0 : scale)
        } animation: { phase in
            phase == 1.08
                ? .spring(duration: 0.22, bounce: 0.35)
                : .spring(duration: 0.28, bounce: 0.25)
        }
        .onChange(of: unlockTrigger) { _, newValue in
            guard newValue != lastRippledTrigger else { return }
            lastRippledTrigger = newValue
            triggerRipple()
        }
        .onChange(of: isUnlocked) { _, unlocked in
            if unlocked {
                if unlockTrigger == lastRippledTrigger {
                    triggerRipple()
                }
            } else {
                rippleTask?.cancel()
                rippleTask = nil
                showRipple = false
                ripplePhase = 0
            }
        }
        .onDisappear {
            rippleTask?.cancel()
            rippleTask = nil
        }
        .accessibilityHidden(true)
    }

    private func triggerRipple() {
        rippleTask?.cancel()
        rippleTask = nil
        guard !reduceMotion else {
            showRipple = false
            return
        }
        ripplePhase = 0
        showRipple = true
        rippleTask = Task { @MainActor in
            await Task.yield()
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.58)) {
                ripplePhase = 1
            }
            try? await Task.sleep(for: .milliseconds(600))
            guard !Task.isCancelled else { return }
            if ripplePhase >= 0.99 {
                showRipple = false
            }
        }
    }

    private func lockBadge(diameter: CGFloat) -> some View {
        let fill = VaultTokens.Colors.groupedBackground

        return ZStack {
            Circle()
                .fill(fill)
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

            AnimatedLockGlyph(isUnlocked: isUnlocked)
                .frame(width: diameter * 0.52, height: diameter * 0.52)
                .foregroundStyle(isUnlocked ? Color.accentColor : Color.primary)
        }
        .frame(width: diameter, height: diameter)
    }
}

/// Two-part lock symbol whose shackle smoothly rotates open (`24°`) and lifts (`-1.6 pt`)
/// when unlocked, or cross-fades cleanly between `lock.fill` and `lock.open.fill` under Reduce Motion.
private struct AnimatedLockGlyph: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let isUnlocked: Bool

    var body: some View {
        GeometryReader { proxy in
            let w = proxy.size.width
            let h = proxy.size.height
            let strokeWidth = max(1.8, w * 0.14)

            if reduceMotion {
                Image(systemName: isUnlocked ? "lock.open.fill" : "lock.fill")
                    .font(.system(size: min(w, h) * 0.85, weight: .semibold))
                    .contentTransition(.opacity)
                    .animation(.easeInOut(duration: VaultMotion.reducedFadeDuration), value: isUnlocked)
                    .frame(width: w, height: h)
            } else {
                ZStack {
                    // Shackle (swings open around bottom-right pivot)
                    Path { path in
                        let leftX = w * 0.29
                        let rightX = w * 0.71
                        let baseY = h * 0.46
                        let radius = (rightX - leftX) / 2
                        let centerY = baseY - radius * 0.65
                        path.move(to: CGPoint(x: leftX, y: baseY))
                        path.addLine(to: CGPoint(x: leftX, y: centerY))
                        path.addArc(
                            center: CGPoint(x: (leftX + rightX) / 2, y: centerY),
                            radius: radius,
                            startAngle: .degrees(180),
                            endAngle: .degrees(0),
                            clockwise: false
                        )
                        path.addLine(to: CGPoint(x: rightX, y: baseY))
                    }
                    .stroke(style: StrokeStyle(lineWidth: strokeWidth, lineCap: .round, lineJoin: .round))
                    .rotationEffect(
                        .degrees(isUnlocked ? 24 : 0),
                        anchor: UnitPoint(x: 0.71, y: 0.46)
                    )
                    .offset(y: isUnlocked ? -h * 0.10 : 0)

                    // Solid lock body
                    RoundedRectangle(cornerRadius: max(2.0, w * 0.14), style: .continuous)
                        .fill(.foreground)
                        .frame(width: w * 0.70, height: h * 0.50)
                        .offset(y: h * 0.22)
                }
                .animation(.spring(duration: 0.32, bounce: 0.32), value: isUnlocked)
            }
        }
    }
}

// MARK: - OTPRingCountdown

/// Compact circular OTP countdown ring that shrinks clockwise, turns orange at `<= 5s`
/// alongside an explicit numeric countdown, and steps discretely once per second under Reduce Motion.
public struct OTPRingCountdown: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var lastFraction: Double?

    private let secondsRemaining: TimeInterval
    private let period: TimeInterval
    private let size: CGFloat

    public init(
        secondsRemaining: TimeInterval,
        period: TimeInterval = 30,
        size: CGFloat = 28
    ) {
        self.secondsRemaining = secondsRemaining
        self.period = period
        self.size = size
    }

    public var body: some View {
        let effective = OTPRingMath.effectiveSecondsRemaining(secondsRemaining, reduceMotion: reduceMotion)
        let fraction = OTPRingMath.fraction(secondsRemaining: effective, period: period)
        let expiring = OTPRingMath.isExpiring(secondsRemaining: effective)
        let wholeSeconds = max(0, Int(ceil(effective)))
        let ringColor: Color = expiring ? VaultTokens.Colors.expiring : .accentColor
        let isResetting = lastFraction.map { fraction > $0 + 0.1 } ?? false

        ZStack {
            Circle()
                .stroke(VaultTokens.Colors.subtleFill, lineWidth: 2.5)

            Circle()
                .trim(from: 0, to: fraction)
                .stroke(
                    ringColor,
                    style: StrokeStyle(lineWidth: 2.5, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
                .animation(
                    isResetting ? nil : VaultMotion.countdownStep(reduceMotion: reduceMotion),
                    value: fraction
                )

            Text("\(wholeSeconds)")
                .font(.system(size: size * 0.36, weight: .semibold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(expiring ? VaultTokens.Colors.expiring : .secondary)
                .contentTransition(reduceMotion ? .identity : .numericText(countsDown: true))
        }
        .frame(width: size, height: size)
        .onChange(of: fraction, initial: true) { _, newValue in
            lastFraction = newValue
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(Text("Time remaining", bundle: .module))
        .accessibilityValue(Text("\(wholeSeconds) seconds remaining", bundle: .module))
    }
}

// MARK: - VaultToastBanner

/// Floating Liquid Glass operation toast supporting both result-only (`2.4s`)
/// and undoable (`4.0s`) notifications.
public struct VaultToastBanner: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    let message: String
    let undoTitle: String?
    let onUndo: (() -> Void)?
    let onDismiss: () -> Void

    public init(
        message: String,
        undoTitle: String? = nil,
        onUndo: (() -> Void)? = nil,
        onDismiss: @escaping () -> Void
    ) {
        self.message = message
        self.undoTitle = undoTitle
        self.onUndo = onUndo
        self.onDismiss = onDismiss
    }

    public var body: some View {
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                GlassScrim(in: RoundedRectangle(cornerRadius: 20, style: .continuous), interactive: true) {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        Text(message)
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.primary)
                            .fixedSize(horizontal: false, vertical: true)

                        HStack(spacing: VaultTokens.Spacing.sm) {
                            if let onUndo {
                                Button(action: onUndo) {
                                    Group {
                                        if let undoTitle, undoTitle != "Undo" {
                                            Text(undoTitle)
                                        } else {
                                            Text("Undo", bundle: .module)
                                        }
                                    }
                                    .font(VaultTokens.Typography.subheadline.weight(.semibold))
                                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                                }
                                .buttonStyle(.borderless)
                                .tint(.accentColor)
                            }
                            Spacer(minLength: 0)
                            Button(action: onDismiss) {
                                Image(systemName: "xmark")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .frame(
                                        minWidth: VaultTokens.Spacing.minTouchTarget,
                                        minHeight: VaultTokens.Spacing.minTouchTarget
                                    )
                                    .contentShape(Circle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(Text("Dismiss", bundle: .module))
                        }
                    }
                    .padding(.horizontal, VaultTokens.Spacing.lg)
                    .padding(.vertical, VaultTokens.Spacing.sm)
                }
            } else {
                GlassScrim(in: Capsule(), interactive: true) {
                    HStack(spacing: VaultTokens.Spacing.xs) {
                        Text(message)
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.primary)
                            .lineLimit(2)
                            .padding(.leading, VaultTokens.Spacing.lg)
                            .padding(.vertical, VaultTokens.Spacing.sm + 2)

                        if let onUndo {
                            Button(action: onUndo) {
                                Group {
                                    if let undoTitle, undoTitle != "Undo" {
                                        Text(undoTitle)
                                    } else {
                                        Text("Undo", bundle: .module)
                                    }
                                }
                                .font(VaultTokens.Typography.subheadline.weight(.semibold))
                                .padding(.horizontal, VaultTokens.Spacing.sm)
                                .frame(
                                    minWidth: VaultTokens.Spacing.minTouchTarget,
                                    minHeight: VaultTokens.Spacing.minTouchTarget
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.borderless)
                            .tint(.accentColor)
                        }

                        Button(action: onDismiss) {
                            Image(systemName: "xmark")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .frame(
                                    minWidth: VaultTokens.Spacing.minTouchTarget,
                                    minHeight: VaultTokens.Spacing.minTouchTarget
                                )
                                .contentShape(Circle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(Text("Dismiss", bundle: .module))
                    }
                    .padding(.trailing, VaultTokens.Spacing.xs)
                }
            }
        }
        .onAppear {
            VaultAccessibility.announce(message)
        }
        .onChange(of: message) { _, newMessage in
            VaultAccessibility.announce(newMessage)
        }
    }
}

// MARK: - VaultToastCoordinator

/// Single-active-toast coordinator preventing glass-on-glass banner stacking across
/// workspace, tab, and pushed detail views.
public struct VaultToastRequest: Identifiable, Sendable {
    public let id: UUID
    public let message: String
    public let undoTitle: String?
    public let onUndo: (@MainActor @Sendable () -> Void)?
    public let onDismiss: (@MainActor @Sendable () -> Void)?

    public init(
        id: UUID = UUID(),
        message: String,
        undoTitle: String? = nil,
        onUndo: (@MainActor @Sendable () -> Void)? = nil,
        onDismiss: (@MainActor @Sendable () -> Void)? = nil
    ) {
        self.id = id
        self.message = message
        self.undoTitle = undoTitle
        self.onUndo = onUndo
        self.onDismiss = onDismiss
    }
}

@MainActor
@Observable
public final class VaultToastCoordinator {
    public private(set) var activeToast: VaultToastRequest?
    private var dismissTask: Task<Void, Never>?

    public init() {}

    public func show(
        message: String,
        id: UUID = UUID(),
        undoTitle: String? = nil,
        duration: Duration? = nil,
        onUndo: (@MainActor @Sendable () -> Void)? = nil,
        onDismiss: (@MainActor @Sendable () -> Void)? = nil
    ) {
        dismissTask?.cancel()
        let request = VaultToastRequest(
            id: id,
            message: message,
            undoTitle: undoTitle,
            onUndo: onUndo,
            onDismiss: onDismiss
        )
        activeToast = request
        let resolvedDuration: Duration = if let duration {
            duration
        } else if onUndo != nil {
            VaultAccessibility.isVoiceOverRunning ? .seconds(12) : VaultMotion.undoToastDuration
        } else {
            .seconds(2.2)
        }
        dismissTask = Task { [weak self] in
            try? await Task.sleep(for: resolvedDuration)
            guard !Task.isCancelled, let self else { return }
            if self.activeToast?.id == request.id {
                self.activeToast = nil
                request.onDismiss?()
            }
        }
    }

    public func dismiss(id: UUID? = nil) {
        if let id, activeToast?.id != id {
            return
        }
        dismissTask?.cancel()
        dismissTask = nil
        let previous = activeToast
        activeToast = nil
        previous?.onDismiss?()
    }
}

private struct VaultToastCoordinatorKey: EnvironmentKey {
    static let defaultValue: VaultToastCoordinator? = nil
}

public extension EnvironmentValues {
    var vaultToastCoordinator: VaultToastCoordinator? {
        get { self[VaultToastCoordinatorKey.self] }
        set { self[VaultToastCoordinatorKey.self] = newValue }
    }
}

public extension View {
    /// Presents the active `VaultToastCoordinator` banner inside the bottom safe area
    /// so it clears the iOS 26 floating Tab Bar and bottom Search bar without glass-on-glass overlap.
    func vaultToastHost(
        coordinator: VaultToastCoordinator,
        isActive: Bool = true
    ) -> some View {
        modifier(VaultToastHostModifier(coordinator: coordinator, isActive: isActive))
    }
}

private struct VaultToastHostModifier: ViewModifier {
    let coordinator: VaultToastCoordinator
    let isActive: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        let toast = isActive ? coordinator.activeToast : nil
        content
            .overlay(alignment: .bottom) {
                ZStack {
                    if let toast {
                        VaultToastBanner(
                            message: toast.message,
                            undoTitle: toast.undoTitle,
                            onUndo: toast.onUndo.map { action in
                                {
                                    coordinator.dismiss(id: toast.id)
                                    action()
                                }
                            },
                            onDismiss: {
                                coordinator.dismiss(id: toast.id)
                            }
                        )
                        .id(toast.id)
                        .padding(.horizontal, VaultTokens.Spacing.lg)
                        #if os(macOS)
                        .padding(.bottom, VaultTokens.Spacing.xl)
                        #else
                        .padding(.bottom, VaultTokens.Spacing.sm)
                        #endif
                        .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                    }
                }
                .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: toast?.id)
            }
    }
}

// MARK: - AccountInitialsAvatar

/// Circular account initials avatar used in Settings account cards and the macOS sidebar account row.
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

        if parts.count >= 2,
           let first = parts[0].first,
           let second = parts[1].first {
            return "\(first)\(second)".uppercased()
        }
        let cleaned = local.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty else { return "OV" }
        return String(cleaned.prefix(2)).uppercased()
    }

    public var body: some View {
        let text = Self.initials(from: email)

        ZStack {
            Circle()
                .fill(Color.secondary.opacity(contrast == .increased ? 0.36 : 0.24))

            Text(text)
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

// MARK: - LargeTypePasswordPopover & FadingLongSecretText

/// Large-type character-grouped password inspector for clipped long secrets on macOS
/// (4-character groups, 12pt group gap, 22pt cells, 20pt SF Mono semibold, 10pt position indices).
public struct LargeTypePasswordPopover: View {
    public let secret: String

    public init(secret: String) {
        self.secret = secret
    }

    private struct IndexedCharacter: Identifiable {
        let id: Int
        let character: Character
    }

    private var groups: [[IndexedCharacter]] {
        let indexed = secret.enumerated().map { IndexedCharacter(id: $0.offset + 1, character: $0.element) }
        var result: [[IndexedCharacter]] = []
        var idx = 0
        while idx < indexed.count {
            let end = min(idx + 4, indexed.count)
            result.append(Array(indexed[idx..<end]))
            idx = end
        }
        return result
    }

    /// Upper bound for per-character indexed grid cells; longer or multi-line secrets
    /// (such as PEM SSH private keys) render in a bounded scrollable monospaced block.
    nonisolated private static let maxGroupedCharacters = 128

    private var usesScrollableBlock: Bool {
        secret.count > Self.maxGroupedCharacters || secret.contains("\n")
    }

    public var body: some View {
        Group {
            if usesScrollableBlock {
                ScrollView {
                    Text(secret)
                        .font(.system(size: 13, weight: .medium, design: .monospaced))
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(width: 420, height: 220)
            } else {
                VaultFlowLayout(horizontalSpacing: 12, verticalSpacing: 10) {
                    ForEach(Array(groups.enumerated()), id: \.offset) { _, group in
                        HStack(spacing: 2) {
                            ForEach(group) { cell in
                                VStack(spacing: 1) {
                                    Text(String(cell.character))
                                        .font(.system(size: 20, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(color(for: cell.character))
                                    Text("\(cell.id)")
                                        .font(.system(size: 10, weight: .regular))
                                        .monospacedDigit()
                                        .foregroundStyle(.secondary)
                                }
                                .frame(width: 22)
                                .accessibilityElement(children: .ignore)
                                .accessibilityLabel(
                                    Text("Position \(cell.id): \(String(cell.character))", bundle: .module)
                                )
                            }
                        }
                    }
                }
                .frame(maxWidth: 440, alignment: .leading)
            }
        }
        .environment(\.layoutDirection, .leftToRight)
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
        .privacySensitive()
        #if os(macOS)
        .macScreenCaptureProtected()
        #endif
    }

    private func color(for character: Character) -> Color {
        switch ColoredSecretText.classify(character) {
        case .digit: VaultTokens.Colors.secretDigit
        case .symbol: VaultTokens.Colors.secretSymbol
        case .letter: VaultTokens.Colors.secretLetter
        }
    }
}

/// Simple wrapping flow layout for 4-character groups inside `LargeTypePasswordPopover`.
private struct VaultFlowLayout: Layout {
    let horizontalSpacing: CGFloat
    let verticalSpacing: CGFloat

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let maxWidth = proposal.width ?? 412
        var x: CGFloat = 0
        var y: CGFloat = 0
        var rowHeight: CGFloat = 0
        var usedWidth: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > 0 && x + size.width > maxWidth {
                x = 0
                y += rowHeight + verticalSpacing
                rowHeight = 0
            }
            usedWidth = max(usedWidth, x + size.width)
            rowHeight = max(rowHeight, size.height)
            x += size.width + horizontalSpacing
        }
        return CGSize(width: usedWidth, height: y + rowHeight)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        var x = bounds.minX
        var y = bounds.minY
        var rowHeight: CGFloat = 0

        for subview in subviews {
            let size = subview.sizeThatFits(.unspecified)
            if x > bounds.minX && x + size.width > bounds.maxX {
                x = bounds.minX
                y += rowHeight + verticalSpacing
                rowHeight = 0
            }
            subview.place(
                at: CGPoint(x: x, y: y),
                proposal: ProposedViewSize(width: size.width, height: size.height)
            )
            rowHeight = max(rowHeight, size.height)
            x += size.width + horizontalSpacing
        }
    }
}

/// Single-line secret text that never changes row dimensions: masks the trailing 40pt with
/// a smooth alpha fade whenever the revealed value overflows its available width.
public struct FadingLongSecretText: View {
    public let secret: String
    public let font: Font
    public let isRevealed: Bool
    public let onTruncationChanged: ((Bool) -> Void)?

    @State private var isTruncated = false
    @State private var containerWidth: CGFloat = 0
    @State private var intrinsicWidth: CGFloat = 0

    public init(
        _ secret: String,
        font: Font = VaultTokens.Typography.monospacedSecret,
        isRevealed: Bool = true,
        onTruncationChanged: ((Bool) -> Void)? = nil
    ) {
        self.secret = secret
        self.font = font
        self.isRevealed = isRevealed
        self.onTruncationChanged = onTruncationChanged
    }

    /// Maximum characters shaped/measured for a single-line row preview.
    /// Any secret exceeding this length is already wider than any detail card and clipped offscreen.
    nonisolated private static let maxSingleLinePreviewChars = 160

    private var singleLinePreview: String {
        let bounded = secret.count > Self.maxSingleLinePreviewChars
            ? String(secret.prefix(Self.maxSingleLinePreviewChars))
            : secret
        if bounded.contains("\n") || bounded.contains("\r") {
            return bounded
                .replacingOccurrences(of: "\r\n", with: " ")
                .replacingOccurrences(of: "\n", with: " ")
                .replacingOccurrences(of: "\r", with: " ")
        }
        return bounded
    }

    private var exceedsPreviewCap: Bool {
        secret.count > Self.maxSingleLinePreviewChars || secret.contains("\n")
    }

    public var body: some View {
        let preview = singleLinePreview
        let shouldFade = isRevealed && (isTruncated || exceedsPreviewCap)

        // Use a single-line height anchor with minWidth: 0 so a long secret never inflates
        // the surrounding HStack width; render the bounded un-ellipsized preview inside an overlay
        // clipped to the actual container bounds with a 40pt trailing fade when truncated (§7.4).
        Text(" ")
            .font(font)
            .lineLimit(1)
            .hidden()
            .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
            .overlay(alignment: .leading) {
                ColoredSecretText(
                    preview,
                    font: font,
                    isRevealed: isRevealed,
                    lineLimit: 1
                )
                .fixedSize(horizontal: true, vertical: false)
            }
            .clipped()
            .mask {
                if shouldFade {
                    HStack(spacing: 0) {
                        Rectangle().fill(Color.black)
                        LinearGradient(
                            colors: [.black, .clear],
                            startPoint: .leading,
                            endPoint: .trailing
                        )
                        .frame(width: 40)
                    }
                } else {
                    Rectangle().fill(Color.black)
                }
            }
            .environment(\.layoutDirection, .leftToRight)
            .background {
                // Off-layout intrinsic width measurer bounded to `preview` so multi-KB secrets
                // (e.g. RSA SSH private keys) never stall CoreText layout on the main thread.
                if !exceedsPreviewCap {
                    Text(preview)
                        .font(font)
                        .monospacedDigit()
                        .lineLimit(1)
                        .fixedSize(horizontal: true, vertical: false)
                        .hidden()
                        .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width in
                            intrinsicWidth = width
                            updateTruncation()
                        }
                }
            }
            .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width in
                containerWidth = width
                updateTruncation()
            }
            .onChange(of: secret) { _, _ in
                updateTruncation()
            }
    }

    private func updateTruncation() {
        let truncated = exceedsPreviewCap || (containerWidth > 0 && intrinsicWidth > containerWidth + 2)
        if truncated != isTruncated {
            isTruncated = truncated
            onTruncationChanged?(truncated)
        }
    }
}

// MARK: - VaultSkeletonBackdrop

/// Pure-shape frosted 3-column macOS workspace skeleton shown behind the lock screen.
/// Architectural invariant: draws ONLY placeholder shapes and NEVER renders real vault items.
public struct VaultSkeletonBackdrop: View {
    @Environment(\.colorScheme) private var colorScheme

    public init() {}

    public var body: some View {
        let barColor = Color.primary.opacity(colorScheme == .dark ? 0.14 : 0.11)
        let cardColor = VaultTokens.Colors.cardBackground

        GeometryReader { proxy in
            let totalWidth = proxy.size.width
            let sidebarWidth = min(232, max(170, totalWidth * 0.20))
            let listWidth = min(300, max(220, totalWidth * 0.25))

            HStack(spacing: 0) {
                // Floating sidebar skeleton
                VStack(alignment: .leading, spacing: 10) {
                    Spacer().frame(height: 44)
                    ForEach([76.0, 48.0, 58.0], id: \.self) { w in
                        skeletonSidebarRow(width: w, color: barColor)
                    }
                    skeletonBar(width: 34, height: 8, color: barColor.opacity(0.6))
                        .padding(.top, 8)
                    ForEach([44.0, 62.0, 48.0, 70.0, 60.0], id: \.self) { w in
                        skeletonSidebarRow(width: w, color: barColor)
                    }
                    skeletonBar(width: 46, height: 8, color: barColor.opacity(0.6))
                        .padding(.top, 8)
                    ForEach([52.0, 46.0, 56.0], id: \.self) { w in
                        skeletonSidebarRow(width: w, color: barColor)
                    }
                    Spacer()
                    HStack(spacing: 10) {
                        Circle().fill(barColor).frame(width: 26, height: 26)
                        skeletonBar(width: 118, height: 9, color: barColor)
                    }
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .frame(width: sidebarWidth)
                .background(cardColor.opacity(0.85), in: RoundedRectangle(cornerRadius: 18, style: .continuous))
                .padding(8)

                // List column skeleton
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        skeletonBar(width: 84, height: 12, color: barColor)
                        Spacer()
                        Capsule().fill(barColor).frame(width: 72, height: 28)
                    }
                    .padding(.horizontal, 14)
                    .frame(height: 52)

                    ForEach(0..<10, id: \.self) { idx in
                        HStack(spacing: 10) {
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(barColor)
                                .frame(width: 30, height: 30)
                            VStack(alignment: .leading, spacing: 6) {
                                skeletonBar(width: CGFloat(72 + (idx * 23) % 56), height: 9, color: barColor)
                                skeletonBar(width: CGFloat(92 + (idx * 31) % 64), height: 7, color: barColor.opacity(0.65))
                            }
                            Spacer()
                        }
                        .padding(.horizontal, 14)
                        .frame(height: 48)
                    }
                    Spacer()
                }
                .frame(width: listWidth)

                Divider()

                // Detail column skeleton
                VStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: 10) {
                        Spacer()
                        Capsule().fill(barColor).frame(width: 38, height: 30)
                        Capsule().fill(barColor).frame(width: 108, height: 30)
                        Capsule().fill(barColor).frame(width: 196, height: 30)
                    }
                    .padding(.horizontal, 14)
                    .frame(height: 52)

                    VStack(alignment: .leading, spacing: 18) {
                        HStack(spacing: 16) {
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .fill(barColor)
                                .frame(width: 56, height: 56)
                            skeletonBar(width: 156, height: 16, color: barColor)
                        }

                        VStack(spacing: 16) {
                            ForEach([150.0, 190.0, 118.0, 168.0], id: \.self) { w in
                                HStack(spacing: 32) {
                                    skeletonBar(width: 52, height: 9, color: barColor.opacity(0.65))
                                    skeletonBar(width: w, height: 9, color: barColor)
                                    Spacer()
                                }
                            }
                        }
                        .padding(18)
                        .background(cardColor, in: RoundedRectangle(cornerRadius: 12, style: .continuous))

                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .fill(cardColor)
                            .frame(height: 76)
                    }
                    .frame(maxWidth: 560)
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, 48)
                    .padding(.top, 36)

                    Spacer()
                }
            }
        }
        .background(VaultTokens.Colors.groupedBackground)
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }

    private func skeletonSidebarRow(width: CGFloat, color: Color) -> some View {
        HStack(spacing: 10) {
            RoundedRectangle(cornerRadius: 5, style: .continuous)
                .fill(color)
                .frame(width: 16, height: 16)
            skeletonBar(width: width, height: 9, color: color)
            Spacer()
        }
        .frame(height: 18)
    }

    private func skeletonBar(width: CGFloat, height: CGFloat, color: Color) -> some View {
        RoundedRectangle(cornerRadius: height / 2, style: .continuous)
            .fill(color)
            .frame(width: width, height: height)
    }
}
