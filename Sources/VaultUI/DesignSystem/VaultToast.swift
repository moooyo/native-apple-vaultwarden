import SwiftUI

/// Floating Liquid Glass operation toast supporting result-only and undoable notifications.
public struct VaultToastBanner: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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
            } else {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(VaultTokens.Colors.strong)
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
            }
        }
        .contentShape(Capsule())
        .onTapGesture {
            if onUndo == nil { onDismiss() }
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
                .padding(.horizontal, 8)
                .frame(minHeight: 30)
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
        VaultAccessibility.announce(message)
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

public extension View {
    /// Attaches a bottom-floating Liquid Glass toast host that never obscures top navigation controls.
    func vaultToastHost(coordinator: VaultToastCoordinator) -> some View {
        modifier(VaultToastHostModifier(coordinator: coordinator))
    }
}

private struct VaultToastHostModifier: ViewModifier {
    let coordinator: VaultToastCoordinator
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func body(content: Content) -> some View {
        #if os(macOS)
        content.overlay(alignment: .bottom) { banner }
        #else
        content.safeAreaInset(edge: .bottom, spacing: 0) { banner }
        #endif
    }

    private var banner: some View {
        let toast = coordinator.activeToast
        return GlassEffectContainer {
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
                .padding(.horizontal, VaultTokens.Spacing.lg)
                #if os(macOS)
                .padding(.bottom, 28)
                #else
                .padding(.bottom, 16)
                #endif
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            }
        }
        .animation(VaultMotion.toastSpring(reduceMotion: reduceMotion), value: toast?.id)
    }
}
