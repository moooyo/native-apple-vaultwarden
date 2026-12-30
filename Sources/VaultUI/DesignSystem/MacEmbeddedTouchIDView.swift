#if os(macOS)
import AppKit
import LocalAuthentication
import LocalAuthenticationEmbeddedUI
import Observation
import SwiftUI
import VaultCore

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
        var isDismantled = false
        var onWindowChanged: @MainActor (NSWindow?) -> Void
        var onKeyStateChanged: @MainActor (Bool) -> Void

        init(
            onWindowChanged: @escaping @MainActor (NSWindow?) -> Void,
            onKeyStateChanged: @escaping @MainActor (Bool) -> Void
        ) {
            self.onWindowChanged = onWindowChanged
            self.onKeyStateChanged = onKeyStateChanged
        }

        private static let isAppExtension: Bool =
            Bundle.main.bundleURL.pathExtension == "appex"

        private static func effectiveKeyState(for window: NSWindow) -> Bool {
            if isAppExtension {
                return window.isKeyWindow
            }
            if let panel = window as? NSPanel, panel.styleMask.contains(.nonactivatingPanel) {
                return window.isKeyWindow
            }
            return window.isKeyWindow && NSApp.isActive
        }

        func attach(to window: NSWindow?) {
            guard !isDismantled else { return }
            guard observedWindow !== window else {
                if let window {
                    onKeyStateChanged(Self.effectiveKeyState(for: window))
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
            let tracksAppActivation = !Self.isAppExtension
                && (window as? NSPanel)?.styleMask.contains(.nonactivatingPanel) != true
            let sync: @MainActor () -> Void = { [weak self, weak window] in
                guard let self, let window else { return }
                self.onKeyStateChanged(Self.effectiveKeyState(for: window))
            }
            let resign: @MainActor () -> Void = { [weak self] in
                self?.onKeyStateChanged(false)
            }

            var newObservers: [NSObjectProtocol] = [
                center.addObserver(forName: NSWindow.didBecomeKeyNotification, object: window, queue: .main) { _ in
                    MainActor.assumeIsolated { sync() }
                },
                center.addObserver(forName: NSWindow.didResignKeyNotification, object: window, queue: .main) { _ in
                    MainActor.assumeIsolated { resign() }
                },
            ]
            if tracksAppActivation {
                newObservers.append(
                    center.addObserver(forName: NSApplication.didBecomeActiveNotification, object: NSApp, queue: .main) { _ in
                        MainActor.assumeIsolated { sync() }
                    }
                )
                newObservers.append(
                    center.addObserver(forName: NSApplication.didResignActiveNotification, object: NSApp, queue: .main) { _ in
                        MainActor.assumeIsolated { resign() }
                    }
                )
            }
            observers = newObservers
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
                guard let coordinator, !coordinator.isDismantled else { return }
                coordinator.attach(to: window)
            }
        }
        return view
    }

    func updateNSView(_ nsView: ProbeView, context: Context) {
        let coordinator = context.coordinator
        coordinator.onWindowChanged = onWindowChanged
        coordinator.onKeyStateChanged = onKeyStateChanged
        let window = nsView.window
        if coordinator.observedWindow !== window {
            DispatchQueue.main.async { [weak coordinator] in
                guard let coordinator, !coordinator.isDismantled else { return }
                coordinator.attach(to: window)
            }
        }
    }

    static func dismantleNSView(_ nsView: ProbeView, coordinator: Coordinator) {
        nsView.onMoveToWindow = nil
        coordinator.isDismantled = true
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

/// Shared macOS embedded `LAAuthenticationView` lifecycle controller handling RunLoop attachment,
/// system-dialog fallback on `.embeddedPresentationUnavailable`, and bounded automatic re-arming.
@MainActor
@Observable
public final class MacEmbeddedBiometricController {
    public enum Outcome: Sendable {
        case succeeded
        case cancelled
        case userFallback
        case embeddedUnavailable
        case authFailed(String?)
        case otherError(String?)
    }

    public private(set) var contextBox: BiometricContextBox?
    public private(set) var isRunning = false
    public private(set) var fallbackActive = false

    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var rearmTask: Task<Void, Never>?
    @ObservationIgnored private var activeAttemptID: UUID?
    @ObservationIgnored private var retryCount = 0
    @ObservationIgnored private var hasAttemptedFallbackAutoPrompt = false

    public init() {}

    isolated deinit {
        rearmTask?.cancel()
        task?.cancel()
        contextBox?.invalidate()
    }

    public func resetRetries() {
        retryCount = 0
    }

    public func resetFallback() {
        fallbackActive = false
        hasAttemptedFallbackAutoPrompt = false
    }

    public func cancel(onlyIfEmbedded: Bool = false) {
        if onlyIfEmbedded && contextBox == nil {
            rearmTask?.cancel()
            rearmTask = nil
            return
        }
        rearmTask?.cancel()
        rearmTask = nil
        activeAttemptID = nil
        task?.cancel()
        task = nil
        contextBox?.invalidate()
        contextBox = nil
        isRunning = false
    }

    public func start(
        automatic: Bool,
        useEmbedded: Bool,
        allowAutomaticSystemFallback: Bool = true,
        canRearm: @escaping @MainActor () -> Bool,
        evaluate: @escaping @MainActor (BiometricContextBox?) async -> Outcome,
        onOutcome: @escaping @MainActor (_ outcome: Outcome, _ willRearm: Bool) -> Void
    ) {
        guard !isRunning else { return }
        cancel()
        isRunning = true

        let attemptID = UUID()
        activeAttemptID = attemptID
        let shouldEmbed = useEmbedded && !fallbackActive
        let box: BiometricContextBox? = shouldEmbed ? BiometricContextBox() : nil
        contextBox = box

        task = Task { [weak self] in
            defer {
                box?.invalidate()
                if let self, self.activeAttemptID == attemptID {
                    self.activeAttemptID = nil
                    self.isRunning = false
                    self.task = nil
                    if let box, self.contextBox === box {
                        self.contextBox = nil
                    }
                }
            }
            guard let self else { return }
            var shouldRetryWithSystemDialog = false

            if shouldEmbed {
                // Wait one main RunLoop turn so LAAuthenticationView attaches to the host window
                // before LocalAuthentication evaluates the paired LAContext.
                await withCheckedContinuation { continuation in
                    DispatchQueue.main.async {
                        continuation.resume()
                    }
                }
                guard !Task.isCancelled, self.activeAttemptID == attemptID else { return }
            }

            let outcome = await evaluate(box)
            guard !Task.isCancelled, self.activeAttemptID == attemptID else { return }

            switch outcome {
            case .embeddedUnavailable:
                self.fallbackActive = true
                if !automatic || (allowAutomaticSystemFallback && !self.hasAttemptedFallbackAutoPrompt) {
                    self.hasAttemptedFallbackAutoPrompt = true
                    shouldRetryWithSystemDialog = true
                }
                onOutcome(outcome, false)

            case .authFailed:
                let willRearm = shouldEmbed && canRearm() && self.retryCount < 3
                onOutcome(outcome, willRearm)
                if willRearm, self.activeAttemptID == attemptID {
                    self.retryCount += 1
                    self.rearmTask = Task { [weak self] in
                        try? await Task.sleep(for: .milliseconds(350))
                        guard let self,
                              !Task.isCancelled,
                              !self.fallbackActive,
                              !self.isRunning,
                              canRearm() else { return }
                        self.start(
                            automatic: true,
                            useEmbedded: true,
                            allowAutomaticSystemFallback: allowAutomaticSystemFallback,
                            canRearm: canRearm,
                            evaluate: evaluate,
                            onOutcome: onOutcome
                        )
                    }
                }

            case .succeeded, .cancelled, .userFallback, .otherError:
                onOutcome(outcome, false)
            }

            if shouldRetryWithSystemDialog, self.activeAttemptID == attemptID, canRearm() {
                box?.invalidate()
                self.activeAttemptID = nil
                self.isRunning = false
                self.task = nil
                if let box, self.contextBox === box {
                    self.contextBox = nil
                }
                self.start(
                    automatic: false,
                    useEmbedded: false,
                    allowAutomaticSystemFallback: allowAutomaticSystemFallback,
                    canRearm: canRearm,
                    evaluate: evaluate,
                    onOutcome: onOutcome
                )
            }
        }
    }
}

/// Unified 64×64 macOS Touch ID glyph slot shared across the main lock screen, menu bar
/// popover, SSH approval panel, and AutoFill unlock surfaces.
public struct MacTouchIDGlyphSlot: View {
    public enum FallbackStyle: Sendable {
        case touchID
        case lock
    }

    private static let touchIDGradient = LinearGradient(
        colors: [
            Color(red: 1.0, green: 0.361, blue: 0.510),
            Color(red: 0.878, green: 0.141, blue: 0.298),
        ],
        startPoint: .top,
        endPoint: .bottom
    )

    public let contextBox: BiometricContextBox?
    public let isShowingEmbedded: Bool
    public let isWindowForeground: Bool
    public let isBusy: Bool
    public let didSucceed: Bool
    public let fallbackStyle: FallbackStyle
    public let shakeTrigger: Int
    public let accessibilityLabel: LocalizedStringKey
    public let onTap: () -> Void

    public init(
        contextBox: BiometricContextBox?,
        isShowingEmbedded: Bool,
        isWindowForeground: Bool,
        isBusy: Bool,
        didSucceed: Bool = false,
        fallbackStyle: FallbackStyle = .touchID,
        shakeTrigger: Int = 0,
        accessibilityLabel: LocalizedStringKey = "Unlock with Touch ID",
        onTap: @escaping () -> Void
    ) {
        self.contextBox = contextBox
        self.isShowingEmbedded = isShowingEmbedded
        self.isWindowForeground = isWindowForeground
        self.isBusy = isBusy
        self.didSucceed = didSucceed
        self.fallbackStyle = fallbackStyle
        self.shakeTrigger = shakeTrigger
        self.accessibilityLabel = accessibilityLabel
        self.onTap = onTap
    }

    public var body: some View {
        Group {
            if isShowingEmbedded, let box = contextBox {
                MacEmbeddedTouchIDView(context: box.context, controlSize: .regular)
                    .id(ObjectIdentifier(box.context))
                    .frame(width: 64, height: 64)
                    .transaction { $0.animation = nil }
                    .accessibilityLabel(Text(accessibilityLabel, bundle: .module))
            } else {
                Button(action: onTap) {
                    ZStack {
                        if didSucceed {
                            Image(systemName: "checkmark.circle")
                                .font(.system(size: 46, weight: .regular))
                                .foregroundStyle(Color.accentColor)
                        } else if isBusy {
                            ProgressView()
                                .controlSize(.regular)
                        } else {
                            switch fallbackStyle {
                            case .touchID:
                                Image(systemName: "touchid")
                                    .font(.system(size: 46, weight: .light))
                                    .foregroundStyle(Self.touchIDGradient)
                                    .opacity(isWindowForeground ? 1.0 : 0.32)
                                    .saturation(isWindowForeground ? 1.0 : 0.0)
                            case .lock:
                                Image(systemName: "lock.fill")
                                    .font(.system(size: 28, weight: .medium))
                                    .foregroundStyle(Color.accentColor)
                                    .frame(width: 56, height: 56)
                                    .background(Color.accentColor.opacity(0.12), in: Circle())
                                    .opacity(isWindowForeground ? 1.0 : 0.32)
                                    .saturation(isWindowForeground ? 1.0 : 0.0)
                            }
                        }
                    }
                    .frame(width: 64, height: 64)
                    .contentShape(Rectangle())
                    .vaultShake(trigger: shakeTrigger)
                }
                .buttonStyle(.plain)
                .disabled(isBusy || didSucceed)
                .accessibilityLabel(Text(accessibilityLabel, bundle: .module))
            }
        }
        .transaction { $0.animation = nil }
    }
}
#endif
