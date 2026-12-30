#if os(macOS)
import AppKit
import SwiftUI

/// AppKit-backed single-line `NSSecureTextField` for macOS unlock, AutoFill, SSH approval,
/// and inline reprompt prompts.
///
/// Unlike SwiftUI's `SecureField` paired with `@FocusState`, becoming first responder with
/// seeded text (e.g. when the user starts typing while Touch ID is active) places the insertion
/// caret at the end instead of selecting all text and overwriting the first typed character.
public struct MacSecurePasswordField: NSViewRepresentable {
    @Binding public var text: String
    public var isFocused: Binding<Bool>?
    public var focusTrigger: Int
    public var autoFocus: Bool
    public var isDisabled: Bool
    public var accessibilityLabel: String
    public var onSubmit: () -> Void
    public var onCancel: (() -> Bool)?

    public init(
        text: Binding<String>,
        isFocused: Binding<Bool>? = nil,
        focusTrigger: Int = 0,
        autoFocus: Bool = true,
        isDisabled: Bool = false,
        accessibilityLabel: String,
        onSubmit: @escaping () -> Void,
        onCancel: (() -> Bool)? = nil
    ) {
        self._text = text
        self.isFocused = isFocused
        self.focusTrigger = focusTrigger
        self.autoFocus = autoFocus
        self.isDisabled = isDisabled
        self.accessibilityLabel = accessibilityLabel
        self.onSubmit = onSubmit
        self.onCancel = onCancel
    }

    public func makeCoordinator() -> Coordinator {
        Coordinator(self)
    }

    public func makeNSView(context: Context) -> CaretEndSecureTextField {
        let field = CaretEndSecureTextField()
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.font = .systemFont(ofSize: 14)
        field.textColor = .labelColor
        field.usesSingleLineMode = true
        field.lineBreakMode = .byTruncatingTail
        field.cell?.isScrollable = true
        field.allowsEditingTextAttributes = false
        field.contentType = NSTextContentType(rawValue: "none")
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.setContentHuggingPriority(.required, for: .vertical)
        field.setAccessibilityLabel(accessibilityLabel)
        field.stringValue = text
        field.isEnabled = !isDisabled
        field.autoFocusOnAttach = autoFocus
        field.delegate = context.coordinator
        let coordinator = context.coordinator
        field.onFocusChanged = { [weak coordinator] focused in
            coordinator?.reportFocus(focused)
        }
        context.coordinator.shouldCollapseSelectionOnBeginEditing = !text.isEmpty
        context.coordinator.lastFocusTrigger = focusTrigger
        return field
    }

    public func updateNSView(_ field: CaretEndSecureTextField, context: Context) {
        context.coordinator.parent = self
        field.autoFocusOnAttach = autoFocus
        let coordinator = context.coordinator
        field.onFocusChanged = { [weak coordinator] focused in
            coordinator?.reportFocus(focused)
        }
        if field.isEnabled != !isDisabled {
            field.isEnabled = !isDisabled
        }
        if field.accessibilityLabel() != accessibilityLabel {
            field.setAccessibilityLabel(accessibilityLabel)
        }
        if field.stringValue != text {
            field.stringValue = text
            if let editor = field.currentEditor() as? NSTextView {
                let end = (text as NSString).length
                editor.selectedRange = NSRange(location: end, length: 0)
            } else if !text.isEmpty {
                context.coordinator.shouldCollapseSelectionOnBeginEditing = true
            }
        }
        if context.coordinator.lastFocusTrigger != focusTrigger {
            context.coordinator.lastFocusTrigger = focusTrigger
            if !text.isEmpty {
                context.coordinator.shouldCollapseSelectionOnBeginEditing = true
            }
            field.focusAndPlaceCaretAtEnd()
        }
    }

    public final class CaretEndSecureTextField: NSSecureTextField {
        var autoFocusOnAttach = true
        var onFocusChanged: ((Bool) -> Void)?
        private var didAutoFocus = false

        public override func becomeFirstResponder() -> Bool {
            let became = super.becomeFirstResponder()
            if became {
                onFocusChanged?(true)
            }
            return became
        }

        public override func textDidEndEditing(_ notification: Notification) {
            super.textDidEndEditing(notification)
            onFocusChanged?(false)
        }

        public override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            guard window != nil, autoFocusOnAttach, !didAutoFocus else { return }
            didAutoFocus = true
            focusAndPlaceCaretAtEnd()
        }

        func focusAndPlaceCaretAtEnd() {
            guard isEnabled, let window else { return }
            if window.firstResponder !== currentEditor() {
                window.makeFirstResponder(self)
            }
            if window.firstResponder === currentEditor() || window.firstResponder === self {
                onFocusChanged?(true)
            }
            collapseSelectionToEnd()
            if window.firstResponder !== currentEditor() {
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.isEnabled, let window = self.window else { return }
                    if window.firstResponder !== self.currentEditor() {
                        window.makeFirstResponder(self)
                    }
                    if window.firstResponder === self.currentEditor() || window.firstResponder === self {
                        self.onFocusChanged?(true)
                    }
                    self.collapseSelectionToEnd()
                }
            }
        }

        func collapseSelectionToEnd() {
            guard let editor = currentEditor() as? NSTextView else { return }
            let end = (stringValue as NSString).length
            editor.selectedRange = NSRange(location: end, length: 0)
        }
    }

    @MainActor
    public final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: MacSecurePasswordField
        var shouldCollapseSelectionOnBeginEditing = false
        var lastFocusTrigger = 0

        init(_ parent: MacSecurePasswordField) {
            self.parent = parent
        }

        func reportFocus(_ focused: Bool) {
            guard let isFocused = parent.isFocused else { return }
            DispatchQueue.main.async {
                if isFocused.wrappedValue != focused {
                    isFocused.wrappedValue = focused
                }
            }
        }

        public func controlTextDidBeginEditing(_ obj: Notification) {
            if shouldCollapseSelectionOnBeginEditing,
               let field = obj.object as? CaretEndSecureTextField {
                shouldCollapseSelectionOnBeginEditing = false
                field.collapseSelectionToEnd()
            }
            reportFocus(true)
        }

        public func controlTextDidEndEditing(_ obj: Notification) {
            reportFocus(false)
        }

        public func controlTextDidChange(_ obj: Notification) {
            guard let field = obj.object as? NSTextField else { return }
            shouldCollapseSelectionOnBeginEditing = false
            if parent.text != field.stringValue {
                parent.text = field.stringValue
            }
        }

        public func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            switch commandSelector {
            case #selector(NSResponder.insertNewline(_:)):
                parent.onSubmit()
                return true
            case #selector(NSResponder.cancelOperation(_:)):
                return parent.onCancel?() ?? false
            default:
                return false
            }
        }
    }
}

private struct MacPasswordFocusRingModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let isFocused: Bool
    let cornerRadius: CGFloat

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        content
            .background(VaultTokens.Colors.cardBackground, in: shape)
            .clipShape(shape)
            .overlay {
                shape.strokeBorder(
                    isFocused ? Color.accentColor.opacity(0.80) : VaultTokens.Colors.separator,
                    lineWidth: isFocused ? 1.75 : (contrast == .increased ? 1 : 0.5)
                )
            }
            .overlay {
                if isFocused {
                    shape
                        .stroke(Color.accentColor.opacity(colorScheme == .dark ? 0.30 : 0.24), lineWidth: 3.5)
                        .padding(-1.5)
                }
            }
    }
}

public extension View {
    /// Applies the unified macOS password input surface, border, and native accent focus ring.
    func macPasswordFocusRing(isFocused: Bool, cornerRadius: CGFloat) -> some View {
        modifier(MacPasswordFocusRingModifier(isFocused: isFocused, cornerRadius: cornerRadius))
    }
}

/// Unified 280×36 macOS Master Password capsule shared across the main lock screen,
/// SSH approval panel, and AutoFill unlock surfaces.
public struct MacPasswordCapsule: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    @Binding public var text: String
    public var isWindowForeground: Bool
    public var focusTrigger: Int
    public var isBusy: Bool
    public var didSucceed: Bool
    public var shakeTrigger: Int
    public var submitAccessibilityLabel: LocalizedStringKey
    public var useDefaultActionShortcut: Bool
    public var onSubmit: () -> Void
    public var onCancel: (() -> Bool)?
    public var onTextChanged: ((String) -> Void)?

    @State private var isFieldFocused = false

    public init(
        text: Binding<String>,
        isWindowForeground: Bool,
        focusTrigger: Int = 0,
        isBusy: Bool = false,
        didSucceed: Bool = false,
        shakeTrigger: Int = 0,
        submitAccessibilityLabel: LocalizedStringKey = "Unlock",
        useDefaultActionShortcut: Bool = false,
        onSubmit: @escaping () -> Void,
        onCancel: (() -> Bool)? = nil,
        onTextChanged: ((String) -> Void)? = nil
    ) {
        self._text = text
        self.isWindowForeground = isWindowForeground
        self.focusTrigger = focusTrigger
        self.isBusy = isBusy
        self.didSucceed = didSucceed
        self.shakeTrigger = shakeTrigger
        self.submitAccessibilityLabel = submitAccessibilityLabel
        self.useDefaultActionShortcut = useDefaultActionShortcut
        self.onSubmit = onSubmit
        self.onCancel = onCancel
        self.onTextChanged = onTextChanged
    }

    private var isSubmitDisabled: Bool {
        text.isEmpty || isBusy || didSucceed
    }

    private var showsDisabledVisual: Bool {
        text.isEmpty && !isBusy && !didSucceed
    }

    public var body: some View {
        HStack(spacing: 6) {
            MacSecurePasswordField(
                text: $text,
                isFocused: $isFieldFocused,
                focusTrigger: focusTrigger,
                autoFocus: true,
                isDisabled: isBusy || didSucceed,
                accessibilityLabel: String(localized: "Master Password", bundle: .module),
                onSubmit: onSubmit,
                onCancel: onCancel
            )
            .macPlaceholder(when: text.isEmpty) {
                Text("Master Password", bundle: .module)
                    .font(.system(size: 14))
            }
            .privacySensitive()
            .onChange(of: text) { _, newValue in
                onTextChanged?(newValue)
            }

            Button(action: onSubmit) {
                Group {
                    if didSucceed {
                        Image(systemName: "checkmark")
                            .font(.system(size: 13, weight: .bold))
                    } else if isBusy {
                        ProgressView()
                            .controlSize(.mini)
                    } else {
                        Image(systemName: "arrow.right")
                            .font(.system(size: 13, weight: .semibold))
                    }
                }
                .foregroundStyle(
                    showsDisabledVisual
                        ? AnyShapeStyle(colorScheme == .dark ? Color.white.opacity(0.45) : Color.black.opacity(0.40))
                        : AnyShapeStyle(VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast))
                )
                .frame(width: 28, height: 28)
                .background(
                    showsDisabledVisual
                        ? (colorScheme == .dark ? VaultTokens.Colors.subtleFill : Color.black.opacity(0.08))
                        : Color.accentColor,
                    in: Circle()
                )
            }
            .buttonStyle(.plain)
            .disabled(isSubmitDisabled)
            .keyboardShortcut(useDefaultActionShortcut ? .defaultAction : nil)
            .accessibilityLabel(Text(submitAccessibilityLabel, bundle: .module))
        }
        .padding(.leading, 14)
        .padding(.trailing, 4)
        .frame(width: 280, height: 36)
        .macPasswordFocusRing(isFocused: isFieldFocused && isWindowForeground, cornerRadius: 18)
        .vaultShake(trigger: shakeTrigger)
    }
}
#endif
