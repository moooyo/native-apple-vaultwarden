import Observation
import SwiftUI
import UIKit
import VaultUI

/// Observes `UIScreen.capturedDidChangeNotification` across all connected scenes so the
/// privacy shield activates immediately whenever screen recording, AirPlay, or mirroring begins.
@MainActor
@Observable
final class IOSScreenCaptureMonitor {
    private(set) var isScreenCaptured: Bool = IOSScreenCaptureMonitor.anyScreenCaptured()
    private var captureObserver: (any NSObjectProtocol)?

    init() {
        captureObserver = NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.refresh()
            }
        }
    }

    isolated deinit {
        if let captureObserver {
            NotificationCenter.default.removeObserver(captureObserver)
        }
    }

    func refresh(changedScreen: UIScreen? = nil) {
        if changedScreen?.isCaptured == true {
            isScreenCaptured = true
            return
        }
        isScreenCaptured = Self.anyScreenCaptured()
    }

    private static func anyScreenCaptured() -> Bool {
        let sceneScreens = UIApplication.shared.connectedScenes
            .compactMap { ($0 as? UIWindowScene)?.screen }
        if !sceneScreens.isEmpty {
            return sceneScreens.contains(where: \.isCaptured)
        }
        return false
    }
}

/// Shared visual content rendered by both the fallback in-tree `IOSPrivacyShield`
/// and the top-level `UIWindow` privacy overlay.
private struct IOSPrivacyShieldContent: View {
    var body: some View {
        ZStack {
            VaultTokens.Colors.groupedBackground
                .ignoresSafeArea()

            VStack(spacing: VaultTokens.Spacing.md) {
                OpenVaultAppIconTile(size: 76)

                Text("OpenVault")
                    .font(VaultTokens.Typography.title)
                    .foregroundStyle(.primary)
            }
            .accessibilityHidden(true)
        }
        .contentShape(Rectangle())
        .allowsHitTesting(true)
        .accessibilityElement(children: .ignore)
        .accessibilityHidden(true)
    }
}

/// Opaque full-screen privacy shield covering the root SwiftUI tree whenever the scene
/// is inactive, backgrounded, or awaiting foreground SQLCipher reopen and auto-lock evaluation.
///
/// Paired with `IOSWindowPrivacyShieldOverlay` so presented `.sheet` and `.popover` modals
/// are also covered in OS app-switcher snapshots.
struct IOSPrivacyShield: View {
    let isVisible: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var captureMonitor = IOSScreenCaptureMonitor()

    private var effectivelyVisible: Bool {
        isVisible || captureMonitor.isScreenCaptured
    }

    var body: some View {
        Group {
            if effectivelyVisible {
                IOSPrivacyShieldContent()
                    .transition(.opacity)
            }
        }
        .onAppear {
            captureMonitor.refresh()
        }
        .transaction { transaction in
            if effectivelyVisible {
                transaction.animation = nil
            } else {
                transaction.animation = VaultMotion.standard(reduceMotion: reduceMotion)
            }
        }
    }
}

/// Dedicated high-`windowLevel` `UIWindow` overlay attached to the hosting `UIWindowScene`
/// so modal `.sheet` and `.popover` controllers (such as `ItemEditSheet` or Generator History)
/// are completely covered during `.inactive`/`.background` transitions and app-switcher snapshots.
struct IOSWindowPrivacyShieldOverlay: UIViewRepresentable {
    let isVisible: Bool

    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    final class Coordinator {
        var shieldWindow: UIWindow?
        var currentScene: UIWindowScene?
        var isCurrentlyVisible: Bool = false

        @MainActor
        func update(for hostView: UIView, isVisible: Bool, reduceMotion: Bool) {
            guard let scene = hostView.window?.windowScene else {
                return
            }

            if currentScene !== scene {
                tearDown()
                currentScene = scene
            }

            if isVisible {
                let window: UIWindow
                if let existing = shieldWindow {
                    window = existing
                } else {
                    let created = UIWindow(windowScene: scene)
                    created.windowLevel = .alert + 1
                    created.backgroundColor = .clear
                    created.accessibilityViewIsModal = true
                    let controller = UIHostingController(rootView: IOSPrivacyShieldContent())
                    controller.view.backgroundColor = .clear
                    created.rootViewController = controller
                    shieldWindow = created
                    window = created
                }
                window.layer.removeAllAnimations()
                window.alpha = 1
                window.isHidden = false
                isCurrentlyVisible = true
            } else if let window = shieldWindow, isCurrentlyVisible {
                isCurrentlyVisible = false
                if reduceMotion {
                    window.isHidden = true
                    window.alpha = 0
                } else {
                    UIView.animate(
                        withDuration: 0.18,
                        delay: 0,
                        options: [.beginFromCurrentState, .curveEaseOut],
                        animations: {
                            window.alpha = 0
                        },
                        completion: { [weak self, weak window] _ in
                            guard let self, let window, !self.isCurrentlyVisible else { return }
                            window.isHidden = true
                        }
                    )
                }
            }
        }

        @MainActor
        func tearDown() {
            shieldWindow?.isHidden = true
            shieldWindow?.rootViewController = nil
            shieldWindow = nil
            currentScene = nil
            isCurrentlyVisible = false
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    func makeUIView(context: Context) -> ShieldAnchorView {
        let view = ShieldAnchorView()
        view.backgroundColor = .clear
        view.isUserInteractionEnabled = false
        view.onWindowAttached = { [weak coordinator = context.coordinator] hostView in
            coordinator?.update(for: hostView, isVisible: isVisible, reduceMotion: reduceMotion)
        }
        return view
    }

    func updateUIView(_ uiView: ShieldAnchorView, context: Context) {
        uiView.onWindowAttached = { [weak coordinator = context.coordinator] hostView in
            coordinator?.update(for: hostView, isVisible: isVisible, reduceMotion: reduceMotion)
        }
        context.coordinator.update(for: uiView, isVisible: isVisible, reduceMotion: reduceMotion)
    }

    static func dismantleUIView(_ uiView: ShieldAnchorView, coordinator: Coordinator) {
        uiView.onWindowAttached = nil
        coordinator.tearDown()
    }

    final class ShieldAnchorView: UIView {
        var onWindowAttached: ((UIView) -> Void)?

        override func didMoveToWindow() {
            super.didMoveToWindow()
            if window != nil {
                onWindowAttached?(self)
            }
        }
    }
}
