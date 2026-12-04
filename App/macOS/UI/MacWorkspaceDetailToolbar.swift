import AppKit
import SwiftUI
import DesignSystem

/// Resigns first responder before SwiftUI tears down or replaces a window's `NSToolbar`.
///
/// Removing an `NSToolbar` while a toolbar `NSSearchField` holds an active IMK input session
/// can spin a nested `CFRunLoop` during `-[NSWindow setToolbar:]`, re-entering SwiftUI's
/// `AppKitWindowController.updateToolbarIfNeeded` and throwing a duplicate KVO removal exception.
@MainActor
enum MacToolbarFocusGuard {
    static func endToolbarEditing(in windows: [NSWindow] = NSApplication.shared.windows) {
        for window in windows {
            endToolbarEditing(in: window)
        }
    }

    static func endToolbarEditing(in window: NSWindow) {
        guard isToolbarResponder(window.firstResponder, in: window) else { return }
        resign(window)
    }

    /// End text editing in regular windows (and any attached sheets) before locking or tearing
    /// down the workspace. Skips `NSPanel` windows such as the floating SSH approval panel.
    static func endEditingBeforeLock(in windows: [NSWindow] = NSApplication.shared.windows) {
        for window in windows where !(window is NSPanel) {
            if let sheet = window.attachedSheet {
                endTextOrToolbarEditing(in: sheet)
            }
            endTextOrToolbarEditing(in: window)
        }
    }

    private static func endTextOrToolbarEditing(in window: NSWindow) {
        guard isTextOrToolbarResponder(window.firstResponder, in: window) else { return }
        resign(window)
    }

    private static func resign(_ window: NSWindow) {
        if !window.makeFirstResponder(nil) {
            window.endEditing(for: nil)
        }
    }

    private static func isToolbarResponder(_ responder: NSResponder?, in window: NSWindow) -> Bool {
        if responder is NSSearchField { return true }
        if let editor = responder as? NSTextView, editor.isFieldEditor {
            if editor.delegate is NSSearchField { return true }
            if let delegateView = editor.delegate as? NSView, isInToolbar(delegateView, in: window) {
                return true
            }
        }
        if let view = responder as? NSView, isInToolbar(view, in: window) {
            return true
        }
        return false
    }

    private static func isTextOrToolbarResponder(_ responder: NSResponder?, in window: NSWindow) -> Bool {
        if isToolbarResponder(responder, in: window) { return true }
        if responder is NSTextView || responder is NSTextField { return true }
        return false
    }

    private static func isInToolbar(_ view: NSView, in window: NSWindow) -> Bool {
        guard let contentView = window.contentView else { return false }
        return !view.isDescendant(of: contentView)
    }
}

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
        coordinator.cancelPendingFocus()
        coordinator.field = nil
        field.didAttach = nil
        field.didFocus = nil
        field.delegate = nil
        field.target = nil
        field.action = nil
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
        private var focusTask: Task<Void, Never>?

        init(owner: MacDetailToolbarSearchField) { self.owner = owner }

        func cancelPendingFocus() {
            focusTask?.cancel()
            focusTask = nil
        }

        func focusIfRequested(_ field: NSSearchField) {
            guard owner.focusRequested else {
                cancelPendingFocus()
                return
            }
            cancelPendingFocus()
            focusTask = Task { [weak self, weak field] in
                guard let self, !Task.isCancelled, owner.focusRequested,
                      let field, field === self.field, let window = field.window else { return }
                focusTask = nil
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
