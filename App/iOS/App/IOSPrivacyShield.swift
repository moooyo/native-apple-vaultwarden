import SwiftUI
import UIKit
import VaultUI

fileprivate struct IOSPrivacyShieldContent: View {
    let isScreenCaptureBlocked: Bool

    var body: some View {
        ZStack {
            VaultTokens.Colors.groupedBackground.ignoresSafeArea()
            VStack(spacing: VaultTokens.Spacing.md) {
                OpenVaultAppIconTile(size: 76)
                Text("OpenVault").font(VaultTokens.Typography.title)
                if isScreenCaptureBlocked {
                    Text("Vault hidden while screen recording or mirroring is active.", bundle: .vaultUI)
                        .font(VaultTokens.Typography.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 32)
                        .frame(maxWidth: 360)
                }
            }
        }
        .contentShape(Rectangle())
        .allowsHitTesting(true)
        .accessibilityElement(children: isScreenCaptureBlocked ? .combine : .ignore)
        .accessibilityHidden(!isScreenCaptureBlocked)
    }
}

/// Dedicated high-`windowLevel` `UIWindow` overlay so modal `.sheet`/`.popover` controllers
/// are also covered during `.inactive`/`.background` transitions, app-switcher snapshots,
/// and active screen recording / AirPlay mirroring while unlocked.
struct IOSWindowPrivacyShieldOverlay: UIViewRepresentable {
    let isVisible: Bool
    let protectScreenCapture: Bool
    let dismissKeyboard: Bool
    var onScreenCaptureChanged: ((Bool) -> Void)? = nil
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @MainActor
    final class Coordinator {
        var shieldWindow: UIWindow?
        fileprivate var hostingController: UIHostingController<IOSPrivacyShieldContent>?
        weak var currentScene: UIWindowScene?
        var isCurrentlyVisible = false
        var lastIsVisible = false
        var lastProtectScreenCapture = false
        var lastReduceMotion = false
        var lastScreenCaptureBlocked = false
        var didDismissKeyboard = false
        var lastReportedCaptured: Bool?
        var onScreenCaptureChanged: ((Bool) -> Void)?
        var captureObserver: (any NSObjectProtocol)?

        isolated deinit {
            if let captureObserver {
                NotificationCenter.default.removeObserver(captureObserver)
            }
        }

        func update(
            for hostView: UIView,
            isVisible: Bool,
            protectScreenCapture: Bool,
            dismissKeyboard: Bool,
            reduceMotion: Bool,
            onScreenCaptureChanged: ((Bool) -> Void)?
        ) {
            lastIsVisible = isVisible
            lastProtectScreenCapture = protectScreenCapture
            lastReduceMotion = reduceMotion
            self.onScreenCaptureChanged = onScreenCaptureChanged

            guard let scene = hostView.window?.windowScene else { return }
            if currentScene !== scene {
                tearDownWindow()
                currentScene = scene
                lastReportedCaptured = nil
            }
            ensureCaptureObserver()

            if dismissKeyboard {
                if !didDismissKeyboard {
                    didDismissKeyboard = true
                    for window in scene.windows where window !== shieldWindow {
                        window.endEditing(true)
                    }
                }
            } else {
                didDismissKeyboard = false
            }

            let captured = scene.screen.isCaptured
            if lastReportedCaptured != captured {
                lastReportedCaptured = captured
                let callback = onScreenCaptureChanged
                Task { @MainActor in
                    callback?(captured)
                }
            }

            let screenCaptureBlocked = protectScreenCapture && captured
            applyVisibility(
                scene: scene,
                effectiveVisible: isVisible || screenCaptureBlocked,
                isScreenCaptureBlocked: screenCaptureBlocked,
                reduceMotion: reduceMotion
            )
        }

        private func ensureCaptureObserver() {
            guard captureObserver == nil else { return }
            captureObserver = NotificationCenter.default.addObserver(
                forName: UIScreen.capturedDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleScreenCaptureChange()
                }
            }
        }

        private func handleScreenCaptureChange() {
            guard let scene = currentScene else { return }
            let captured = scene.screen.isCaptured
            if lastReportedCaptured != captured {
                lastReportedCaptured = captured
                onScreenCaptureChanged?(captured)
            }
            let screenCaptureBlocked = lastProtectScreenCapture && captured
            applyVisibility(
                scene: scene,
                effectiveVisible: lastIsVisible || screenCaptureBlocked,
                isScreenCaptureBlocked: screenCaptureBlocked,
                reduceMotion: lastReduceMotion
            )
        }

        private func applyVisibility(
            scene: UIWindowScene,
            effectiveVisible: Bool,
            isScreenCaptureBlocked: Bool,
            reduceMotion: Bool
        ) {
            if effectiveVisible {
                let window = shieldWindow ?? {
                    let created = UIWindow(windowScene: scene)
                    created.windowLevel = .alert + 1
                    created.backgroundColor = .systemGroupedBackground
                    created.accessibilityViewIsModal = true
                    let controller = UIHostingController(
                        rootView: IOSPrivacyShieldContent(isScreenCaptureBlocked: isScreenCaptureBlocked)
                    )
                    controller.view.backgroundColor = .systemGroupedBackground
                    created.rootViewController = controller
                    created.layoutIfNeeded()
                    hostingController = controller
                    lastScreenCaptureBlocked = isScreenCaptureBlocked
                    shieldWindow = created
                    return created
                }()
                if lastScreenCaptureBlocked != isScreenCaptureBlocked {
                    lastScreenCaptureBlocked = isScreenCaptureBlocked
                    hostingController?.rootView = IOSPrivacyShieldContent(isScreenCaptureBlocked: isScreenCaptureBlocked)
                }
                window.layer.removeAllAnimations()
                window.alpha = 1
                window.isHidden = false
                window.layoutIfNeeded()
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
                        animations: { window.alpha = 0 },
                        completion: { [weak self, weak window] _ in
                            guard let self, let window, !self.isCurrentlyVisible else { return }
                            window.isHidden = true
                        }
                    )
                }
            }
        }

        private func tearDownWindow() {
            shieldWindow?.isHidden = true
            shieldWindow?.rootViewController = nil
            shieldWindow = nil
            isCurrentlyVisible = false
        }

        func tearDown() {
            if let captureObserver {
                NotificationCenter.default.removeObserver(captureObserver)
                self.captureObserver = nil
            }
            tearDownWindow()
            currentScene = nil
            didDismissKeyboard = false
            lastReportedCaptured = nil
            onScreenCaptureChanged = nil
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> ShieldAnchorView {
        let view = ShieldAnchorView()
        view.backgroundColor = .clear
        view.isUserInteractionEnabled = false
        view.onWindowAttached = { [weak coordinator = context.coordinator] in
            coordinator?.update(
                for: $0,
                isVisible: isVisible,
                protectScreenCapture: protectScreenCapture,
                dismissKeyboard: dismissKeyboard,
                reduceMotion: reduceMotion,
                onScreenCaptureChanged: onScreenCaptureChanged
            )
        }
        return view
    }

    func updateUIView(_ uiView: ShieldAnchorView, context: Context) {
        uiView.onWindowAttached = { [weak coordinator = context.coordinator] in
            coordinator?.update(
                for: $0,
                isVisible: isVisible,
                protectScreenCapture: protectScreenCapture,
                dismissKeyboard: dismissKeyboard,
                reduceMotion: reduceMotion,
                onScreenCaptureChanged: onScreenCaptureChanged
            )
        }
        context.coordinator.update(
            for: uiView,
            isVisible: isVisible,
            protectScreenCapture: protectScreenCapture,
            dismissKeyboard: dismissKeyboard,
            reduceMotion: reduceMotion,
            onScreenCaptureChanged: onScreenCaptureChanged
        )
    }

    static func dismantleUIView(_ uiView: ShieldAnchorView, coordinator: Coordinator) {
        uiView.onWindowAttached = nil
        coordinator.tearDown()
    }

    final class ShieldAnchorView: UIView {
        var onWindowAttached: ((UIView) -> Void)?
        override func didMoveToWindow() {
            super.didMoveToWindow()
            if window != nil { onWindowAttached?(self) }
        }
    }
}
