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
    @ObservationIgnored private var captureObserver: (any NSObjectProtocol)?

    init() {
        captureObserver = NotificationCenter.default.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated { self?.refresh() }
        }
    }

    isolated deinit {
        if let captureObserver { NotificationCenter.default.removeObserver(captureObserver) }
    }

    func refresh(changedScreen: UIScreen? = nil) {
        isScreenCaptured = changedScreen?.isCaptured == true || Self.anyScreenCaptured()
    }

    private static func anyScreenCaptured() -> Bool {
        UIApplication.shared.connectedScenes
            .compactMap { ($0 as? UIWindowScene)?.screen }
            .contains(where: \.isCaptured)
    }
}

private struct IOSPrivacyShieldContent: View {
    var body: some View {
        ZStack {
            VaultTokens.Colors.groupedBackground.ignoresSafeArea()
            VStack(spacing: VaultTokens.Spacing.md) {
                OpenVaultAppIconTile(size: 76)
                Text("OpenVault").font(VaultTokens.Typography.title)
            }
        }
        .contentShape(Rectangle())
        .allowsHitTesting(true)
        .accessibilityElement(children: .ignore)
        .accessibilityHidden(true)
    }
}

struct IOSPrivacyShield: View {
    let isVisible: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Group {
            if isVisible {
                IOSPrivacyShieldContent().transition(.opacity)
            }
        }
        .transaction { transaction in
            transaction.animation = isVisible ? nil : VaultMotion.standard(reduceMotion: reduceMotion)
        }
    }
}

/// Dedicated high-`windowLevel` `UIWindow` overlay so modal `.sheet`/`.popover` controllers
/// are also covered during `.inactive`/`.background` transitions and app-switcher snapshots.
struct IOSWindowPrivacyShieldOverlay: UIViewRepresentable {
    let isVisible: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    final class Coordinator {
        var shieldWindow: UIWindow?
        var currentScene: UIWindowScene?
        var isCurrentlyVisible = false

        @MainActor
        func update(for hostView: UIView, isVisible: Bool, reduceMotion: Bool) {
            guard let scene = hostView.window?.windowScene else { return }
            if currentScene !== scene {
                tearDown()
                currentScene = scene
            }

            if isVisible {
                let window = shieldWindow ?? {
                    let created = UIWindow(windowScene: scene)
                    created.windowLevel = .alert + 1
                    created.backgroundColor = .clear
                    created.accessibilityViewIsModal = true
                    let controller = UIHostingController(rootView: IOSPrivacyShieldContent())
                    controller.view.backgroundColor = .clear
                    created.rootViewController = controller
                    shieldWindow = created
                    return created
                }()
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
                        animations: { window.alpha = 0 },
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

    func makeCoordinator() -> Coordinator { Coordinator() }

    func makeUIView(context: Context) -> ShieldAnchorView {
        let view = ShieldAnchorView()
        view.backgroundColor = .clear
        view.isUserInteractionEnabled = false
        view.onWindowAttached = { [weak coordinator = context.coordinator] in
            coordinator?.update(for: $0, isVisible: isVisible, reduceMotion: reduceMotion)
        }
        return view
    }

    func updateUIView(_ uiView: ShieldAnchorView, context: Context) {
        uiView.onWindowAttached = { [weak coordinator = context.coordinator] in
            coordinator?.update(for: $0, isVisible: isVisible, reduceMotion: reduceMotion)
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
            if window != nil { onWindowAttached?(self) }
        }
    }
}
