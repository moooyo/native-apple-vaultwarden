import SwiftUI

// MARK: - OpenVaultAppIconTile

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

// MARK: - OpenVaultLockBadgeIcon

/// App icon tile with a native SF Symbol lock badge using SwiftUI symbol transitions.
public struct OpenVaultLockBadgeIcon: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.layoutDirection) private var layoutDirection

    public let size: CGFloat
    public let isUnlocked: Bool
    public let unlockTrigger: Int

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

                    Image(systemName: isUnlocked ? "lock.open.fill" : "lock.fill")
                        .font(.system(size: badgeSize * 0.48, weight: .semibold))
                        .foregroundStyle(isUnlocked ? Color.accentColor : Color.primary)
                        .contentTransition(reduceMotion ? .opacity : .symbolEffect(.replace))
                        .symbolEffect(.bounce, value: reduceMotion ? 0 : unlockTrigger)
                        .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24), value: isUnlocked)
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

// MARK: - OTPRingCountdown

/// Compact circular OTP countdown ring that turns orange at `<= 5s`
/// and steps discretely once per second under Reduce Motion.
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
                .stroke(ringColor, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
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

// MARK: - VaultToastBanner & VaultToastCoordinator

/// Floating operation toast supporting result-only and undoable notifications.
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
                            undoButton
                            Spacer(minLength: 0)
                            dismissButton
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

                        undoButton
                        dismissButton
                    }
                    .padding(.trailing, VaultTokens.Spacing.xs)
                }
            }
        }
        .onAppear { VaultAccessibility.announce(message) }
        .onChange(of: message) { _, newMessage in VaultAccessibility.announce(newMessage) }
    }

    @ViewBuilder
    private var undoButton: some View {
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
                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                .contentShape(Rectangle())
            }
            .buttonStyle(.borderless)
            .tint(.accentColor)
        }
    }

    private var dismissButton: some View {
        Button(action: onDismiss) {
            Image(systemName: "xmark")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(Text("Dismiss", bundle: .module))
    }
}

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
            VaultMotion.resultToastDuration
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
        if let id, activeToast?.id != id { return }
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
                            onDismiss: { coordinator.dismiss(id: toast.id) }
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

// MARK: - LargeTypePasswordPopover & FadingLongSecretText

/// Large-type character-grouped password inspector for long secrets.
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
        return stride(from: 0, to: indexed.count, by: 4).map {
            Array(indexed[$0..<min($0 + 4, indexed.count)])
        }
    }

    nonisolated private static let maxGroupedCharacters = 128

    public var body: some View {
        Group {
            if secret.count > Self.maxGroupedCharacters || secret.contains("\n") {
                ScrollView {
                    Text(secret)
                        .font(.system(size: 13, weight: .medium, design: .monospaced))
                        .foregroundStyle(.primary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(width: 420, height: 220)
            } else {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 94), spacing: 12, alignment: .leading)], alignment: .leading, spacing: 10) {
                    ForEach(Array(groups.enumerated()), id: \.offset) { _, group in
                        HStack(spacing: 2) {
                            ForEach(group) { cell in
                                VStack(spacing: 1) {
                                    Text(String(cell.character))
                                        .font(.system(size: 20, weight: .semibold, design: .monospaced))
                                        .foregroundStyle(color(for: cell.character))
                                    Text("\(cell.id)")
                                        .font(.system(size: 10))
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

/// Single-line secret preview with native SwiftUI truncation.
public struct FadingLongSecretText: View {
    public let secret: String
    public let font: Font
    public let isRevealed: Bool
    public let onTruncationChanged: ((Bool) -> Void)?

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

    private var singleLinePreview: String {
        let bounded = secret.count > 160 ? String(secret.prefix(160)) : secret
        return bounded
            .replacingOccurrences(of: "\r\n", with: " ")
            .replacingOccurrences(of: "\n", with: " ")
            .replacingOccurrences(of: "\r", with: " ")
    }

    public var body: some View {
        ColoredSecretText(
            singleLinePreview,
            font: font,
            isRevealed: isRevealed,
            lineLimit: 1
        )
        .truncationMode(.tail)
        .frame(maxWidth: .infinity, alignment: .leading)
        .environment(\.layoutDirection, .leftToRight)
        .onAppear {
            onTruncationChanged?(secret.count > 24 || secret.contains("\n"))
        }
        .onChange(of: secret) { _, newValue in
            onTruncationChanged?(newValue.count > 24 || newValue.contains("\n"))
        }
    }
}

// MARK: - VaultSkeletonBackdrop

/// Lightweight frosted backdrop rendered behind the macOS lock screen (never renders real vault items).
public struct VaultSkeletonBackdrop: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    public init() {}

    public var body: some View {
        let opaque = reduceTransparency || contrast == .increased
        #if os(macOS)
        let baseColor = Color(nsColor: .windowBackgroundColor)
        #else
        let baseColor = VaultTokens.Colors.groupedBackground
        #endif
        ZStack {
            if opaque {
                baseColor
                    .ignoresSafeArea()
            } else {
                Rectangle()
                    .fill(VaultTokens.Colors.groupedBackground)
                    .overlay(.ultraThinMaterial)
                    .blur(radius: 12)
                    .scaleEffect(reduceMotion ? 1.0 : 1.015)

                baseColor
                    .opacity(0.46)
                    .ignoresSafeArea()
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}
