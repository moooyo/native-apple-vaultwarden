import AppKit
import KeychainBridge
import LocalAuthenticationEmbeddedUI
import SwiftUI

/// The SDK's SwiftUI API requires a label. AppKit gives us a glyph-only view and a
/// window/layout callback for starting the policy after the UI actually attaches.
struct MacEmbeddedTouchID: NSViewRepresentable {
    let request: MacTouchIDRequest
    let controlSize: NSControl.ControlSize
    let onReady: (MacTouchIDRequest) -> Void

    func makeNSView(context: Context) -> Host { Host(request: request, controlSize: controlSize) }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView host: Host, context: Context) -> CGSize? {
        host.authenticationView.fittingSize
    }

    func updateNSView(_ host: Host, context: Context) {
        host.onReady = onReady
        host.reportReadiness()
    }

    final class Host: NSView {
        let authenticationView: LAAuthenticationView
        private let request: MacTouchIDRequest
        var onReady: ((MacTouchIDRequest) -> Void)?
        private var reporting = false
        private var ready = false

        init(request: MacTouchIDRequest, controlSize: NSControl.ControlSize) {
            self.request = request
            authenticationView = LAAuthenticationView(context: request.context, controlSize: controlSize)
            super.init(frame: .zero)
            authenticationView.autoresizingMask = []
            addSubview(authenticationView)
        }

        @available(*, unavailable)
        required init?(coder: NSCoder) { fatalError() }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            reportReadiness()
        }

        override func setFrameSize(_ newSize: NSSize) {
            super.setFrameSize(newSize)
            // LAAuthenticationView chooses its own size. Center it without changing its bounds.
            let size = authenticationView.fittingSize
            authenticationView.frame = NSRect(x: bounds.midX - size.width / 2, y: bounds.midY - size.height / 2,
                                              width: size.width, height: size.height)
            reportReadiness()
        }

        private var isLaidOut: Bool {
            window != nil && !bounds.isEmpty && !authenticationView.bounds.isEmpty
                && bounds.contains(authenticationView.frame)
        }

        func reportReadiness() {
            guard !ready, !reporting, onReady != nil, isLaidOut else { return }
            reporting = true
            // Do not start a policy while SwiftUI is attaching or laying out the NSView.
            Task { @MainActor [weak self] in
                guard let self else { return }
                reporting = false
                guard let onReady, isLaidOut else { return }
                ready = true
                onReady(request)
            }
        }
    }
}

/// The system's passive Touch ID glyph; evaluation and its animations remain AppKit-owned.
struct MacTouchIDGlyph: View {
    let size: CGFloat

    var body: some View {
        Image(systemName: "touchid").font(.system(size: size)).foregroundStyle(.pink)
            .accessibilityHidden(true)
    }
}

/// Watches this window's events only. Once the field is visible, the secure AppKit
/// editor owns all editing, input-method, keyboard layout, and shortcut handling.
struct MacCredentialKeyCapture: NSViewRepresentable {
    final class Input {
        weak var window: NSWindow?
        @MainActor var isKey: Bool { window?.isKeyWindow == true && window?.attachedSheet == nil }
    }

    let input: Input
    let onCharacter: (String) -> Bool

    func makeNSView(context: Context) -> KeyView { KeyView(frame: .zero) }

    func updateNSView(_ view: KeyView, context: Context) {
        view.input = input
        view.onCharacter = onCharacter
    }

    static func dismantleNSView(_ view: KeyView, coordinator: ()) { view.removeMonitor() }

    final class KeyView: NSView {
        var input: Input? { didSet { input?.window = window } }
        var onCharacter: ((String) -> Bool)?
        private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            input?.window = window
            removeMonitor()
            if window != nil {
                monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { [weak self] event in
                    let consumed = MainActor.assumeIsolated { self?.consume(event) == true }
                    return consumed ? nil : event
                }
            }
        }

        func removeMonitor() {
            if let monitor { NSEvent.removeMonitor(monitor) }
            monitor = nil
        }

        func consume(_ event: NSEvent) -> Bool {
            guard let window, event.window === window, input?.isKey == true,
                  !(window.firstResponder is NSTextView), let text = Self.printableCharacter(in: event) else { return false }
            return onCharacter?(text) == true
        }

        static func printableCharacter(in event: NSEvent) -> String? {
            guard event.type == .keyDown, !event.isARepeat,
                  event.modifierFlags.intersection([.command, .control, .option]).isEmpty,
                  let text = event.characters, !text.isEmpty,
                  text.unicodeScalars.allSatisfy({ scalar in
                      switch scalar.properties.generalCategory {
                      case .control, .privateUse, .surrogate, .unassigned, .spaceSeparator, .lineSeparator, .paragraphSeparator: false
                      default: true
                      }
                  }), text.unicodeScalars.contains(where: { scalar in
                      switch scalar.properties.generalCategory {
                      case .format, .nonspacingMark, .spacingMark, .enclosingMark: false
                      default: true
                      }
                  }) else { return nil }
            return text
        }
    }
}

struct MacCredentialSlot: View {
    enum Progress { case idle, checking, succeeded }

    @Binding var password: String
    let showsPassword: Bool
    let acceptsPassword: Bool
    let progress: Progress
    let prompt: String
    let submitLabel: String
    let status: String
    var passwordAffordance = false
    var height: CGFloat = 40
    var reduceMotionOverride: Bool? = nil
    let identifier: String
    let errorCount: Int
    let onReveal: (String) -> Bool
    let onHide: () -> Void
    let onSubmit: () -> Void
    @State private var fieldFocused = false
    @State private var keyInput = MacCredentialKeyCapture.Input()
    @Environment(\.accessibilityReduceMotion) private var systemReduceMotion
    @Environment(\.colorSchemeContrast) private var contrast

    private var reduceMotion: Bool { reduceMotionOverride ?? systemReduceMotion }

    var body: some View {
        ZStack {
            if showsPassword {
                passwordRow
                    .transition(passwordTransition)
                    .onAppear { fieldFocused = true }
            } else {
                statusRow
                    .transition(statusTransition)
            }
        }
        .animation(reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.34), value: showsPassword)
        .frame(width: 280, height: height)
        .background {
            MacCredentialKeyCapture(input: keyInput) { character in
                guard !showsPassword, acceptsPassword else { return false }
                return onReveal(character)
            }
        }
    }

    @ViewBuilder private var statusRow: some View {
        if passwordAffordance {
            Button(action: revealWithoutTyping) {
                Text(verbatim: status)
            }
            .buttonStyle(.link)
            .accessibilityIdentifier("\(identifier).use-password")
        } else {
            Text(verbatim: status)
                .contentTransition(.opacity)
                .animation(reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.34), value: status)
                .accessibilityIdentifier("\(identifier).status")
                .accessibilityAction(named: Text(verbatim: prompt), revealWithoutTyping)
        }
    }

    private var passwordRow: some View {
        let shape = RoundedRectangle(cornerRadius: 10)
        return HStack(spacing: 4) {
            MacMasterPasswordField(text: $password, prompt: prompt, isFocused: $fieldFocused,
                                   accessibilityIdentifier: "\(identifier).password", focusRequiresKeyWindow: true,
                                   onCancelEmpty: onHide) {
                if keyInput.isKey { onSubmit() }
            }
            .disabled(progress != .idle)
            .privacySensitive()
            Button {
                if keyInput.isKey { onSubmit() }
            } label: {
                switch progress {
                case .idle: Image(systemName: "arrow.right").font(.system(size: 12, weight: .semibold))
                case .checking: ProgressView().controlSize(.small)
                case .succeeded: Image(systemName: "checkmark").font(.system(size: 12, weight: .semibold))
                }
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.circle)
            .controlSize(.small)
            .frame(width: 28, height: 28)
            .disabled((password.isEmpty && progress == .idle) || progress != .idle)
            .accessibilityLabel(submitLabel)
            .accessibilityIdentifier("\(identifier).submit")
        }
        .padding(.leading, 12).padding(.trailing, 4)
        .frame(height: 36)
        .background(Color(nsColor: .controlBackgroundColor), in: shape)
        .overlay {
            shape.strokeBorder(fieldFocused ? Color.accentColor : Color(nsColor: .separatorColor),
                               lineWidth: fieldFocused || contrast == .increased ? 1 : 0.5)
                .allowsHitTesting(false)
        }
        .modifier(MacCredentialShake(trigger: errorCount, reduceMotion: reduceMotion))
        .onChange(of: progress) { _, value in if value == .idle { fieldFocused = true } }
    }

    private func revealWithoutTyping() {
        if acceptsPassword, keyInput.isKey { _ = onReveal("") }
    }

    private var statusTransition: AnyTransition {
        if reduceMotion { return .opacity }
        return .asymmetric(insertion: .opacity, removal: .opacity.combined(with: .offset(y: -10)))
    }

    private var passwordTransition: AnyTransition {
        guard !reduceMotion else { return .opacity }
        let appear = AnyTransition.offset(y: 12).combined(with: .scale(scale: 0.94)).combined(with: .opacity)
            .animation(.spring(duration: 0.46, bounce: 0.3).delay(0.06))
        return .asymmetric(insertion: appear, removal: .opacity.animation(.easeOut(duration: 0.18)))
    }
}

struct MacCredentialError: View {
    let message: String
    let highContrast: Bool
    let identifier: String
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        HStack(spacing: 4) {
            if highContrast { Image(systemName: "exclamationmark.circle.fill").accessibilityHidden(true) }
            Text(verbatim: message).accessibilityIdentifier(identifier)
        }
        .foregroundStyle(highContrast ? Color.primary : errorColor)
        .font(.system(size: 12))
    }

    private var errorColor: Color {
        // System red is below 4.5:1 on the light window surface at this text size.
        colorScheme == .dark
            ? Color(red: 1, green: 107.0 / 255, blue: 120.0 / 255)
            : Color(red: 180.0 / 255, green: 19.0 / 255, blue: 38.0 / 255)
    }
}

private struct MacCredentialShake: ViewModifier {
    let trigger: Int
    let reduceMotion: Bool

    func body(content: Content) -> some View {
        if reduceMotion {
            content
        } else {
            content.keyframeAnimator(initialValue: 0.0, trigger: trigger) { content, x in
                content.offset(x: x)
            } keyframes: { _ in
                KeyframeTrack {
                    CubicKeyframe(-11, duration: 0.07)
                    CubicKeyframe(10, duration: 0.07)
                    CubicKeyframe(-7, duration: 0.07)
                    CubicKeyframe(5, duration: 0.07)
                    CubicKeyframe(-3, duration: 0.07)
                    CubicKeyframe(1, duration: 0.07)
                    CubicKeyframe(0, duration: 0.08)
                }
            }
        }
    }
}
