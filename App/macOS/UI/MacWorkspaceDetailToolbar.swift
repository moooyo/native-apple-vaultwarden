import AppKit
import SwiftUI
import DesignSystem

enum MacDetailToolbarLayout {
    static let buttonSize: CGFloat = 36
    static let spacing: CGFloat = 8
    static let preferredSearchWidth: CGFloat = 210
    static let minimumSearchWidth: CGFloat = 96
    static let actionsWidth = 4 * buttonSize + spacing
    // Reserve room for the native title bar insets in addition to the SwiftUI controls.
    private static let titleBarAllowance: CGFloat = 56
    static let minimumItemWidth = actionsWidth + spacing + minimumSearchWidth
    static let minimumColumnWidth = minimumItemWidth + titleBarAllowance
    static let preferredItemWidth = actionsWidth + spacing + preferredSearchWidth

    static func itemWidth(for columnWidth: CGFloat) -> CGFloat {
        min(preferredItemWidth, max(minimumItemWidth, columnWidth - titleBarAllowance))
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
        coordinator.field = field
        return field
    }

    func updateNSView(_ field: Field, context: Context) {
        let coordinator = context.coordinator
        coordinator.owner = self
        if field.stringValue != text, (field.currentEditor() as? NSTextView)?.hasMarkedText() != true {
            field.stringValue = text
        }
        if field.placeholderString != prompt {
            field.placeholderString = prompt
            field.setAccessibilityLabel(prompt)
        }
        coordinator.focusIfRequested(field)
    }

    static func dismantleNSView(_ field: Field, coordinator: Coordinator) {
        let owner = coordinator.owner
        coordinator.field = nil
        // The coordinator can be released before AppKit finishes detaching the view.
        Task { if owner.isFocused { owner.isFocused = false } }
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
        weak var field: NSSearchField?
        private weak var previousResponder: NSView?

        init(owner: MacDetailToolbarSearchField) { self.owner = owner }

        func focusIfRequested(_ field: NSSearchField) {
            guard owner.focusRequested else { return }
            Task { [weak self, weak field] in
                guard let self, owner.focusRequested, let field, field === self.field, let window = field.window else { return }
                if !ownsFocus(field) {
                    let previous = window.firstResponder as? NSView
                    guard window.makeFirstResponder(field), ownsFocus(field) else { return }
                    previousResponder = previous
                }
                owner.focusRequested = false
                publishFocus(true)
            }
        }

        private func ownsFocus(_ field: NSSearchField) -> Bool {
            guard let window = field.window else { return false }
            return field.currentEditor() != nil || window.firstResponder === field
        }

        private func publishFocus(_ focused: Bool) {
            if owner.isFocused != focused { owner.isFocused = focused }
        }

        func reportFocus(_ field: NSSearchField) {
            // AppKit may still be installing or releasing the shared field editor during this callback.
            Task { [weak self, weak field] in
                guard let self, let field, field === self.field else { return }
                publishFocus(ownsFocus(field))
                if field.window == nil { previousResponder = nil }
            }
        }

        @objc func searchChanged(_ field: NSSearchField) {
            guard field === self.field, (field.currentEditor() as? NSTextView)?.hasMarkedText() != true else { return }
            if owner.text != field.stringValue { owner.text = field.stringValue }
        }

        func controlTextDidChange(_ notification: Notification) {
            if let field = notification.object as? NSSearchField { searchChanged(field) }
        }

        func controlTextDidEndEditing(_ notification: Notification) {
            if let field = notification.object as? NSSearchField {
                searchChanged(field)
                reportFocus(field)
            }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy command: Selector) -> Bool {
            guard command == #selector(NSResponder.cancelOperation(_:)),
                  !textView.hasMarkedText(), let field, control === field, let window = field.window else { return false }
            field.stringValue = ""
            searchChanged(field)
            if let previous = previousResponder, previous.window === window,
               (previous as? NSTextView)?.isFieldEditor != true, window.makeFirstResponder(previous) {
                previousResponder = nil
            } else {
                window.makeFirstResponder(nil)
            }
            reportFocus(field)
            return true
        }
    }
}
