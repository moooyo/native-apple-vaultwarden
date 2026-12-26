import SwiftUI

/// Visual style for `VaultToastBanner`.
public enum VaultToastStyle: Sendable, Equatable {
    case success
    case info
    case destructive
}

/// Floating Liquid Glass operation toast supporting result-only and undoable notifications.
public struct VaultToastBanner: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    let message: String
    let style: VaultToastStyle
    let undoTitle: String?
    let onUndo: (() -> Void)?
    let onDismiss: () -> Void

    public init(
        message: String,
        style: VaultToastStyle = .success,
        undoTitle: String? = nil,
        onUndo: (() -> Void)? = nil,
        onDismiss: @escaping () -> Void
    ) {
        self.message = message
        self.style = style
        self.undoTitle = undoTitle
        self.onUndo = onUndo
        self.onDismiss = onDismiss
    }

    private var iconName: String {
        switch style {
        case .success: "checkmark.circle.fill"
        case .info: "info.circle.fill"
        case .destructive: "trash.circle.fill"
        }
    }

    private var iconColor: Color {
        switch style {
        case .success: VaultTokens.Colors.strong
        case .info: .secondary
        case .destructive: VaultTokens.Colors.error
        }
    }

    public var body: some View {
        let accessibilityShape = ConcentricRectangle(corners: .concentric(minimum: .fixed(16)), isUniform: true)
        Group {
            if dynamicTypeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    Text(message)
                        .font(VaultTokens.Typography.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)

                    if onUndo != nil {
                        HStack {
                            Spacer(minLength: 0)
                            undoButton
                        }
                    }
                }
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.vertical, VaultTokens.Spacing.sm)
                .glassEffect(.regular, in: accessibilityShape)
                .contentShape(accessibilityShape)
            } else {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: iconName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(iconColor)
                        .accessibilityHidden(true)

                    Text(message)
                        #if os(macOS)
                        .font(VaultTokens.Typography.macBodySemibold)
                        #else
                        .font(VaultTokens.Typography.subheadline.weight(.semibold))
                        #endif
                        .foregroundStyle(.primary)
                        .lineLimit(2)

                    undoButton
                }
                .padding(.leading, 14)
                .padding(.trailing, onUndo != nil ? 12 : 16)
                #if os(macOS)
                .frame(minHeight: 40)
                #else
                .frame(minHeight: 44)
                #endif
                .glassEffect(.regular, in: Capsule())
                .contentShape(Capsule())
            }
        }
        .privacySensitive()
        .onTapGesture {
            if onUndo == nil { onDismiss() }
        }
        .gesture(
            DragGesture(minimumDistance: 12)
                .onEnded { value in
                    if value.translation.height > 16 {
                        onDismiss()
                    }
                }
        )
        .accessibilityAction(.escape) {
            onDismiss()
        }
        .glassEffectTransition(reduceMotion ? .identity : .materialize)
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
                #if os(macOS)
                .font(VaultTokens.Typography.macBodySemibold)
                .padding(.horizontal, 8)
                .frame(minHeight: 26)
                #else
                .font(VaultTokens.Typography.subheadline.weight(.semibold))
                .foregroundStyle(Color.accentColor)
                .padding(.horizontal, 10)
                .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                #endif
                .contentShape(Capsule())
            }
            #if os(macOS)
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            #else
            .buttonStyle(.plain)
            #endif
        }
    }
}

public struct VaultToastRequest: Identifiable, Sendable {
    public let id: UUID
    public let message: String
    public let style: VaultToastStyle
    public let undoTitle: String?
    public let duration: Duration?
    public let onUndo: (@MainActor @Sendable () -> Void)?

    public init(
        id: UUID = UUID(),
        message: String,
        style: VaultToastStyle = .success,
        undoTitle: String? = nil,
        duration: Duration? = nil,
        onUndo: (@MainActor @Sendable () -> Void)? = nil
    ) {
        self.id = id
        self.message = message
        self.style = style
        self.undoTitle = undoTitle
        self.duration = duration
        self.onUndo = onUndo
    }
}

@MainActor
@Observable
public final class VaultToastCoordinator {
    public private(set) var activeToast: VaultToastRequest?
    @ObservationIgnored private var queuedToast: VaultToastRequest?
    @ObservationIgnored private var dismissTask: Task<Void, Never>?

    public init() {}

    isolated deinit {
        dismissTask?.cancel()
    }

    public func show(
        message: String,
        id: UUID = UUID(),
        style: VaultToastStyle = .success,
        undoTitle: String? = nil,
        duration: Duration? = nil,
        onUndo: (@MainActor @Sendable () -> Void)? = nil
    ) {
        let request = VaultToastRequest(
            id: id,
            message: message,
            style: style,
            undoTitle: undoTitle,
            duration: duration,
            onUndo: onUndo
        )
        // Preserve an active undoable toast when a result-only toast arrives; queue the latter
        // so the user never loses their undo recovery window.
        if activeToast?.onUndo != nil && onUndo == nil {
            queuedToast = request
            VaultAccessibility.announce(message)
            return
        }
        queuedToast = nil
        present(request)
    }

    private func present(_ request: VaultToastRequest) {
        dismissTask?.cancel()
        activeToast = request
        VaultAccessibility.announce(request.message)
        let resolvedDuration: Duration = if let duration = request.duration {
            duration
        } else if request.onUndo != nil {
            VaultAccessibility.isVoiceOverRunning ? .seconds(12) : VaultMotion.undoToastDuration
        } else {
            VaultMotion.resultToastDuration
        }
        dismissTask = Task { [weak self] in
            try? await Task.sleep(for: resolvedDuration)
            guard !Task.isCancelled, let self else { return }
            if self.activeToast?.id == request.id {
                self.advanceOrClear()
            }
        }
    }

    private func advanceOrClear() {
        dismissTask?.cancel()
        dismissTask = nil
        if let next = queuedToast {
            queuedToast = nil
            present(next)
        } else {
            activeToast = nil
        }
    }

    public func dismiss(id: UUID? = nil) {
        if let id, activeToast?.id != id { return }
        advanceOrClear()
    }
}

public extension View {
    /// Attaches a bottom-floating Liquid Glass toast host that never obscures top navigation controls
    /// or shifts underlying tab bars.
    func vaultToastHost(coordinator: VaultToastCoordinator, bottomInset: CGFloat? = nil) -> some View {
        modifier(VaultToastHostModifier(coordinator: coordinator, bottomInset: bottomInset))
    }
}

private struct VaultToastHostModifier: ViewModifier {
    let coordinator: VaultToastCoordinator
    let bottomInset: CGFloat?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        content.overlay(alignment: .bottom) { banner }
    }

    private var resolvedBottomPadding: CGFloat {
        if let bottomInset { return bottomInset }
        #if os(macOS)
        return 28
        #else
        return 16
        #endif
    }

    private var banner: some View {
        let toast = coordinator.activeToast
        return GlassEffectContainer {
            if let toast {
                VaultToastBanner(
                    message: toast.message,
                    style: toast.style,
                    undoTitle: toast.undoTitle,
                    onUndo: toast.onUndo.map { action in
                        {
                            coordinator.dismiss(id: toast.id)
                            action()
                        }
                    },
                    onDismiss: { coordinator.dismiss(id: toast.id) }
                )
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.bottom, resolvedBottomPadding)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            }
        }
        .animation(VaultMotion.toastSpring(reduceMotion: reduceMotion), value: toast?.id)
    }
}
