import SwiftUI

/// Floating operation toast supporting result-only and undoable notifications.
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
                .glassEffect(.regular, in: accessibilityShape)
            } else {
                HStack(spacing: VaultTokens.Spacing.xs) {
                    Text(message)
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .padding(.leading, VaultTokens.Spacing.lg)
                        .padding(.vertical, VaultTokens.Spacing.sm)

                    undoButton
                    dismissButton
                }
                .padding(.trailing, VaultTokens.Spacing.xs)
                .glassEffect(.regular, in: Capsule())
            }
        }
        .glassEffectTransition(reduceMotion ? .identity : .materialize)
    }

    private var buttonTargetDimension: CGFloat {
        #if os(macOS)
        28
        #else
        VaultTokens.Spacing.minTouchTarget
        #endif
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
                .frame(minWidth: buttonTargetDimension, minHeight: buttonTargetDimension)
                .contentShape(Capsule())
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
                .frame(minWidth: buttonTargetDimension, minHeight: buttonTargetDimension)
                .contentShape(Circle())
        }
        .buttonStyle(.borderless)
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
        #if os(macOS)
        let alignment: Alignment = .bottom
        #else
        let alignment: Alignment = .top
        #endif
        content
            .overlay(alignment: alignment) {
                GlassEffectContainer {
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
                        .padding(.bottom, VaultTokens.Spacing.xl)
                        #else
                        .padding(.top, VaultTokens.Spacing.sm)
                        #endif
                        .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                    }
                }
                .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: toast != nil)
            }
            .onChange(of: toast?.id, initial: true) { _, _ in
                if let toast { VaultAccessibility.announce(toast.message) }
            }
    }
}
