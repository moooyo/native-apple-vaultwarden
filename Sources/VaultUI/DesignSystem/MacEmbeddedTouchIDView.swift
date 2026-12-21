#if os(macOS)
import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// SwiftUI bridge around macOS AppKit's native `LAAuthenticationView(context:controlSize:)`.
///
/// `LAAuthenticationView` renders at a fixed `fittingSize` per control size
/// (`.mini`: 16×16, `.small`: 32×32, `.regular`: 64×64, `.large`: 128×128) and ignores smaller
/// SwiftUI frame constraints. Call sites should match their container `.frame` to the chosen
/// control size and pair with `.id(ObjectIdentifier(context))` so each fresh `LAContext` mounts
/// a new authentication view.
public struct MacEmbeddedTouchIDView: NSViewRepresentable {
    public let context: LAContext
    public let controlSize: NSControl.ControlSize

    public init(
        context: LAContext,
        controlSize: NSControl.ControlSize = .regular
    ) {
        self.context = context
        self.controlSize = controlSize
    }

    public func makeNSView(context _: Context) -> LAAuthenticationView {
        let view = LAAuthenticationView(context: self.context, controlSize: controlSize)
        view.setContentHuggingPriority(.required, for: .horizontal)
        view.setContentHuggingPriority(.required, for: .vertical)
        return view
    }

    public func updateNSView(_ nsView: LAAuthenticationView, context _: Context) {}
}

/// Observes the hosting `NSWindow`'s AppKit key focus (`window.isKeyWindow && NSApp.isActive`)
/// via native `NotificationCenter` events so embedded `LAAuthenticationView` stays synchronized
/// on both regular windows and floating `MenuBarExtra` panels.
private struct MacWindowKeyFocusObserver: NSViewRepresentable {
    let onWindowChanged: @MainActor (NSWindow?) -> Void
    let onKeyStateChanged: @MainActor (Bool) -> Void

    @MainActor
    final class Coordinator {
        weak var observedWindow: NSWindow?
        nonisolated(unsafe) var observers: [NSObjectProtocol] = []
        var onWindowChanged: @MainActor (NSWindow?) -> Void
        var onKeyStateChanged: @MainActor (Bool) -> Void

        init(
            onWindowChanged: @escaping @MainActor (NSWindow?) -> Void,
            onKeyStateChanged: @escaping @MainActor (Bool) -> Void
        ) {
            self.onWindowChanged = onWindowChanged
            self.onKeyStateChanged = onKeyStateChanged
        }

        func attach(to window: NSWindow?) {
            guard observedWindow !== window else {
                if let window {
                    onKeyStateChanged(window.isKeyWindow && NSApp.isActive)
                }
                return
            }
            detach()
            observedWindow = window
            onWindowChanged(window)
            guard let window else {
                onKeyStateChanged(false)
                return
            }

            let center = NotificationCenter.default
            let sync: @MainActor () -> Void = { [weak self, weak window] in
                guard let self, let window else { return }
                self.onKeyStateChanged(window.isKeyWindow && NSApp.isActive)
            }
            let resign: @MainActor () -> Void = { [weak self] in
                self?.onKeyStateChanged(false)
            }

            observers = [
                center.addObserver(forName: NSWindow.didBecomeKeyNotification, object: window, queue: .main) { _ in
                    MainActor.assumeIsolated { sync() }
                },
                center.addObserver(forName: NSWindow.didResignKeyNotification, object: window, queue: .main) { _ in
                    MainActor.assumeIsolated { resign() }
                },
                center.addObserver(forName: NSApplication.didBecomeActiveNotification, object: NSApp, queue: .main) { _ in
                    MainActor.assumeIsolated { sync() }
                },
                center.addObserver(forName: NSApplication.didResignActiveNotification, object: NSApp, queue: .main) { _ in
                    MainActor.assumeIsolated { resign() }
                },
            ]
            sync()
        }

        func detach() {
            for observer in observers {
                NotificationCenter.default.removeObserver(observer)
            }
            observers.removeAll()
            observedWindow = nil
        }

        deinit {
            for observer in observers {
                NotificationCenter.default.removeObserver(observer)
            }
        }
    }

    final class ProbeView: NSView {
        var onMoveToWindow: ((NSWindow?) -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            onMoveToWindow?(window)
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(onWindowChanged: onWindowChanged, onKeyStateChanged: onKeyStateChanged)
    }

    func makeNSView(context: Context) -> ProbeView {
        let view = ProbeView(frame: .zero)
        let coordinator = context.coordinator
        view.onMoveToWindow = { [weak coordinator] window in
            DispatchQueue.main.async {
                coordinator?.attach(to: window)
            }
        }
        return view
    }

    func updateNSView(_ nsView: ProbeView, context: Context) {
        context.coordinator.onWindowChanged = onWindowChanged
        context.coordinator.onKeyStateChanged = onKeyStateChanged
        let window = nsView.window
        if context.coordinator.observedWindow !== window {
            DispatchQueue.main.async {
                context.coordinator.attach(to: window)
            }
        }
    }

    static func dismantleNSView(_ nsView: ProbeView, coordinator: Coordinator) {
        nsView.onMoveToWindow = nil
        coordinator.detach()
    }
}

public extension View {
    /// Tracks the hosting `NSWindow` and its real AppKit key focus (`isKeyWindow && NSApp.isActive`).
    func macWindowKeyFocusObserver(
        window: Binding<NSWindow?>,
        isKey: Binding<Bool?>
    ) -> some View {
        background(
            MacWindowKeyFocusObserver(
                onWindowChanged: { newWindow in
                    if window.wrappedValue !== newWindow {
                        window.wrappedValue = newWindow
                    }
                },
                onKeyStateChanged: { newKeyState in
                    if isKey.wrappedValue != newKeyState {
                        isKey.wrappedValue = newKeyState
                    }
                }
            )
            .frame(width: 0, height: 0)
            .accessibilityHidden(true)
        )
    }
}
#endif
