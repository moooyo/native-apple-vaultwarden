import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass
import VaultBase
import VaultCore
import VaultUI

// MARK: - App Entry Point

@main
struct OpenVaultIOSApp: App {
    @State private var root = IOSCompositionRoot()

    init() {
        ProcessHardening.disableCoreDumps()
    }

    var body: some Scene {
        WindowGroup("OpenVault") {
            IOSRootView(root: root)
        }
    }
}

// MARK: - Root Scene Lifecycle & Privacy Shield

private struct IOSRootView: View {
    let root: IOSCompositionRoot

    @Environment(\.scenePhase) private var scenePhase
    @State private var isScreenCaptured = false

    private var isUnlocked: Bool {
        root.store?.isUnlocked == true
    }

    private var isLocked: Bool {
        if case .locked = root.store?.phase { return true }
        return false
    }

    private var showPrivacyShield: Bool {
        guard root.store != nil, !isLocked else { return false }
        return scenePhase != .active || !root.foregroundReady || (isUnlocked && isScreenCaptured)
    }

    var body: some View {
        content
            .allowsHitTesting(!showPrivacyShield)
            .accessibilityHidden(showPrivacyShield)
            .background(
                IOSWindowPrivacyShieldOverlay(
                    isVisible: showPrivacyShield,
                    protectScreenCapture: isUnlocked,
                    dismissKeyboard: scenePhase == .background,
                    onScreenCaptureChanged: { isScreenCaptured = $0 }
                )
                .allowsHitTesting(false)
            )
            .background(
                IOSPassiveUserActivityObserver(
                    isEnabled: isUnlocked && !showPrivacyShield,
                    onActivity: { root.recordPassiveUserActivity() }
                )
                .allowsHitTesting(false)
            )
            .onChange(of: scenePhase, initial: true) { _, newPhase in
                root.updateScenePhase(newPhase)
            }
    }

    @ViewBuilder
    private var content: some View {
        if let error = root.bootstrapError {
            VStack(spacing: VaultTokens.Spacing.lg) {
                OpenVaultAppIconTile(size: 64)
                Text("Unable to Open Vault", bundle: .vaultUI)
                    .font(VaultTokens.Typography.title)
                    .accessibilityAddTraits(.isHeader)
                Text(error)
                    .font(VaultTokens.Typography.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 360)
                Button {
                    Task { await root.retryBootstrap() }
                } label: {
                    Label { Text("Retry", bundle: .vaultUI) } icon: { Image(systemName: "arrow.clockwise") }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
            }
            .padding(VaultTokens.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        } else if let store = root.store {
            VaultSessionRouterView(
                store: store,
                isBiometricAutoTriggerPaused: !root.foregroundReady,
                animatePhaseTransitions: scenePhase == .active && root.foregroundReady,
                onAuthenticated: { root.recordUserActivity() },
                onSignOut: { Task { await store.signOut() } }
            ) { _ in
                IOSUnlockedWorkspace(store: store, onActivity: { root.recordUserActivity() })
                    .id(store.contentGeneration)
            }
            .onChange(of: store.phase) { oldPhase, newPhase in
                if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
                   oldAccount.id == newAccount.id {
                    return
                }
                if case .unlocked(let account) = newPhase {
                    root.recordUserActivity()
                    if account.lastSyncDate == nil {
                        Task { _ = await store.sync(forceFullSync: false) }
                    }
                }
            }
            .onChange(of: store.contentGeneration) { _, _ in
                root.clearUnlockedViewModels()
            }
        } else {
            VStack(spacing: VaultTokens.Spacing.lg) {
                OpenVaultAppIconTile(size: 72)
                ProgressView().accessibilityLabel(Text("Loading OpenVault", bundle: .vaultUI))
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        }
    }
}

// MARK: - Passive Window-Level User Activity Observer

/// Non-interfering `UIGestureRecognizer` that reports touch activity without ever cancelling,
/// delaying, or preventing scrolling, taps, swipes, context menus, or modal sheets.
@MainActor
private final class PassiveActivityGestureRecognizer: UIGestureRecognizer {
    var onTouchActivity: (@MainActor () -> Void)?

    init(onTouchActivity: @escaping @MainActor () -> Void) {
        self.onTouchActivity = onTouchActivity
        super.init(target: nil, action: nil)
        cancelsTouchesInView = false
        delaysTouchesBegan = false
        delaysTouchesEnded = false
        requiresExclusiveTouchType = false
    }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesBegan(touches, with: event)
        onTouchActivity?()
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesMoved(touches, with: event)
        onTouchActivity?()
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesEnded(touches, with: event)
        if event.allTouches?.allSatisfy({ $0.phase == .ended || $0.phase == .cancelled }) ?? true {
            state = .failed
        }
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent) {
        super.touchesCancelled(touches, with: event)
        if event.allTouches?.allSatisfy({ $0.phase == .ended || $0.phase == .cancelled }) ?? true {
            state = .failed
        }
    }

    override func canPrevent(_ preventedGestureRecognizer: UIGestureRecognizer) -> Bool {
        false
    }

    override func canBePrevented(by preventingGestureRecognizer: UIGestureRecognizer) -> Bool {
        false
    }

    override func shouldRequireFailure(of otherGestureRecognizer: UIGestureRecognizer) -> Bool {
        false
    }

    override func shouldBeRequiredToFail(by otherGestureRecognizer: UIGestureRecognizer) -> Bool {
        false
    }
}

/// Observes passive window touches and text-field/text-view edits (throttled to ~2 seconds)
/// so idle auto-lock never fires while the user is actively reading, scrolling, or typing.
private struct IOSPassiveUserActivityObserver: UIViewRepresentable {
    let isEnabled: Bool
    let onActivity: @MainActor () -> Void

    @MainActor
    final class Coordinator {
        private weak var attachedWindow: UIWindow?
        private var gestureRecognizer: PassiveActivityGestureRecognizer?
        private var textObservers: [any NSObjectProtocol] = []
        private var isEnabled = false
        private var onActivity: (@MainActor () -> Void)?
        private var lastReportedAt: ContinuousClock.Instant?

        isolated deinit {
            tearDown()
        }

        func update(for hostView: UIView, isEnabled: Bool, onActivity: @escaping @MainActor () -> Void) {
            self.isEnabled = isEnabled
            self.onActivity = onActivity

            if !isEnabled {
                lastReportedAt = nil
            }

            let window = hostView.window
            if attachedWindow !== window {
                detachGestureRecognizer()
                if let window {
                    let recognizer = PassiveActivityGestureRecognizer { [weak self] in
                        self?.notifyActivity()
                    }
                    recognizer.isEnabled = isEnabled
                    window.addGestureRecognizer(recognizer)
                    attachedWindow = window
                    gestureRecognizer = recognizer
                }
            } else {
                gestureRecognizer?.isEnabled = isEnabled
            }

            if isEnabled {
                installTextObserversIfNeeded()
            } else {
                removeTextObservers()
            }
        }

        private func notifyActivity() {
            guard isEnabled else { return }
            let now = ContinuousClock.now
            if let lastReportedAt, now - lastReportedAt < .seconds(2) {
                return
            }
            lastReportedAt = now
            onActivity?()
        }

        private func installTextObserversIfNeeded() {
            guard textObservers.isEmpty else { return }
            let center = NotificationCenter.default
            textObservers = [
                center.addObserver(
                    forName: UITextField.textDidChangeNotification,
                    object: nil,
                    queue: .main
                ) { [weak self] _ in
                    MainActor.assumeIsolated {
                        self?.notifyActivity()
                    }
                },
                center.addObserver(
                    forName: UITextView.textDidChangeNotification,
                    object: nil,
                    queue: .main
                ) { [weak self] _ in
                    MainActor.assumeIsolated {
                        self?.notifyActivity()
                    }
                },
            ]
        }

        private func removeTextObservers() {
            for observer in textObservers {
                NotificationCenter.default.removeObserver(observer)
            }
            textObservers.removeAll()
        }

        private func detachGestureRecognizer() {
            if let recognizer = gestureRecognizer {
                recognizer.onTouchActivity = nil
                attachedWindow?.removeGestureRecognizer(recognizer)
            }
            gestureRecognizer = nil
            attachedWindow = nil
        }

        func tearDown() {
            isEnabled = false
            onActivity = nil
            lastReportedAt = nil
            removeTextObservers()
            detachGestureRecognizer()
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> ActivityAnchorView {
        let view = ActivityAnchorView()
        view.backgroundColor = .clear
        view.isUserInteractionEnabled = false
        view.onWindowChanged = { [weak coordinator = context.coordinator] anchor in
            coordinator?.update(for: anchor, isEnabled: isEnabled, onActivity: onActivity)
        }
        return view
    }

    func updateUIView(_ uiView: ActivityAnchorView, context: Context) {
        uiView.onWindowChanged = { [weak coordinator = context.coordinator] anchor in
            coordinator?.update(for: anchor, isEnabled: isEnabled, onActivity: onActivity)
        }
        context.coordinator.update(for: uiView, isEnabled: isEnabled, onActivity: onActivity)
    }

    static func dismantleUIView(_ uiView: ActivityAnchorView, coordinator: Coordinator) {
        uiView.onWindowChanged = nil
        coordinator.tearDown()
    }

    final class ActivityAnchorView: UIView {
        var onWindowChanged: ((UIView) -> Void)?
        override func didMoveToWindow() {
            super.didMoveToWindow()
            onWindowChanged?(self)
        }
    }
}
