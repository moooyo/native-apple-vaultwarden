import AppKit
import SwiftUI
import DesignSystem

enum MacDetailToolbarLayout {
    static let buttonSize: CGFloat = 36
    static let spacing: CGFloat = 8
    static let preferredSearchWidth: CGFloat = 210
    private static let minimumSearchWidth: CGFloat = 96
    private static let actionsWidth = 4 * buttonSize + 2 * spacing
    static let slotWidth = actionsWidth + preferredSearchWidth
    // Keep room for the titlebar's trailing inset and overflow affordance, in addition to the controls.
    private static let nonSearchWidth = actionsWidth + 56
    static let minimumColumnWidth = nonSearchWidth + minimumSearchWidth

    static func searchWidth(for columnWidth: CGFloat) -> CGFloat {
        min(preferredSearchWidth, max(minimumSearchWidth, columnWidth - nonSearchWidth))
    }
}

struct MacDetailToolbarButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 16, weight: .medium))
            .frame(width: MacDetailToolbarLayout.buttonSize, height: MacDetailToolbarLayout.buttonSize)
            .contentShape(Rectangle())
            .background { Circle().fill(Palette.controlFill).opacity(configuration.isPressed ? 1 : 0) }
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// The AppKit search field is a child of the same toolbar item as the detail actions.
/// Using `.searchable` here would install a separate item and its own flexible space.
struct MacDetailToolbarSearchField: NSViewRepresentable {
    @Binding var text: String
    @Binding var focusRequested: Bool
    @Binding var isFocused: Bool
    let prompt: String

    func makeCoordinator() -> Coordinator { Coordinator(owner: self) }

    func makeNSView(context: Context) -> Field {
        let field = Field()
        let coordinator = context.coordinator
        field.controlSize = .large
        field.maximumRecents = 0
        field.sendsSearchStringImmediately = true
        field.setAccessibilityIdentifier("mac.workspace.search")
        field.delegate = coordinator
        field.target = coordinator
        field.action = #selector(Coordinator.searchChanged(_:))
        field.didAttach = { [weak coordinator, weak field] in
            if let field { coordinator?.focusIfRequested(field) }
        }
        field.didFocus = { [weak coordinator, weak field] in
            if let field { coordinator?.reportFocus(field) }
        }
        return field
    }

    func updateNSView(_ field: Field, context: Context) {
        let coordinator = context.coordinator
        coordinator.owner = self
        if field.stringValue != text { field.stringValue = text }
        if field.placeholderString != prompt {
            field.placeholderString = prompt
            field.setAccessibilityLabel(prompt)
        }
        coordinator.focusIfRequested(field)
    }

    func sizeThatFits(_ proposal: ProposedViewSize, nsView field: Field, context: Context) -> CGSize? {
        CGSize(width: proposal.width ?? MacDetailToolbarLayout.preferredSearchWidth, height: field.intrinsicContentSize.height)
    }

    final class Field: NSSearchField {
        var didAttach: (() -> Void)?
        var didFocus: (() -> Void)?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if window != nil { didAttach?() }
        }

        override func becomeFirstResponder() -> Bool {
            let focused = super.becomeFirstResponder()
            if focused { didFocus?() }
            return focused
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var owner: MacDetailToolbarSearchField

        init(owner: MacDetailToolbarSearchField) { self.owner = owner }

        func focusIfRequested(_ field: NSSearchField) {
            guard owner.focusRequested else { return }
            Task { [weak self, weak field] in
                guard let self, owner.focusRequested, let field, let window = field.window else { return }
                owner.focusRequested = false
                if window.makeFirstResponder(field) { reportFocus(field) }
            }
        }

        func reportFocus(_ field: NSSearchField) {
            // AppKit may still be installing or releasing the shared field editor during this callback.
            Task { [weak self, weak field] in
                guard let self, let field, let window = field.window else { return }
                let focused = field.currentEditor() != nil || window.firstResponder === field
                if owner.isFocused != focused { owner.isFocused = focused }
            }
        }

        @objc func searchChanged(_ field: NSSearchField) {
            if owner.text != field.stringValue { owner.text = field.stringValue }
        }

        func controlTextDidChange(_ notification: Notification) {
            if let field = notification.object as? NSSearchField { searchChanged(field) }
        }

        func controlTextDidEndEditing(_ notification: Notification) {
            if let field = notification.object as? NSSearchField { reportFocus(field) }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy command: Selector) -> Bool {
            guard command == #selector(NSResponder.cancelOperation(_:)),
                  !textView.hasMarkedText(), let field = control as? NSSearchField else { return false }
            field.stringValue = ""
            searchChanged(field)
            field.window?.makeFirstResponder(nil)
            reportFocus(field)
            return true
        }
    }
}
