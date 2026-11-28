import AppKit
import SwiftUI

/// Keep SwiftUI's native search control, including focus and overflow, while sizing and aligning it.
struct MacWorkspaceSearchSizing: NSViewRepresentable {
    let trailingActions: Bool

    func makeNSView(context: Context) -> SizingView { SizingView() }
    func updateNSView(_ view: SizingView, context: Context) {
        view.trailingActions = trailingActions
        view.scheduleUpdate()
    }

    final class SizingView: NSView {
        var trailingActions = false
        private weak var searchItem: NSSearchToolbarItem?
        private weak var searchField: NSSearchField?
        private var searchWidth: NSLayoutConstraint?
        private var updateScheduled = false
        private var hasRoom = false

        override var isFlipped: Bool { true }

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            let center = NotificationCenter.default
            center.removeObserver(self)
            if window == nil {
                searchWidth?.isActive = false
                searchWidth = nil
                return
            }
            for name in [NSToolbar.willAddItemNotification, NSToolbar.didRemoveItemNotification] {
                center.addObserver(self, selector: #selector(toolbarChanged(_:)), name: name, object: nil)
            }
            scheduleUpdate()
        }

        override func layout() {
            super.layout()
            // Four detail actions and their group spacing also need room before we reserve 210 points.
            let fits = bounds.width >= 400
            if fits != hasRoom {
                hasRoom = fits
                scheduleUpdate()
            }
        }

        @objc private func toolbarChanged(_ notification: Notification) {
            guard let toolbar = notification.object as? NSToolbar, toolbar === window?.toolbar else { return }
            scheduleUpdate()
        }

        func scheduleUpdate() {
            guard !updateScheduled else { return }
            updateScheduled = true
            DispatchQueue.main.async { [weak self] in
                guard let self else { return }
                updateScheduled = false
                updateSearchField()
            }
        }

        private func updateSearchField() {
            let toolbar = window?.toolbar
            let item = toolbar?.items.lazy.compactMap { $0 as? NSSearchToolbarItem }.first
            if let item, item !== searchItem || item.preferredWidthForSearchField != 210 {
                item.preferredWidthForSearchField = 210
                searchItem = item
            }
            // SwiftUI inserts a spring immediately before native search. This detail
            // column already declares a leading spring; keeping both splits the controls.
            if trailingActions, let toolbar, let item,
               let index = toolbar.items.firstIndex(where: { $0 === item }), index > 1,
               toolbar.items[index - 1].itemIdentifier == .flexibleSpace,
               toolbar.items[index - 2].itemIdentifier != .flexibleSpace,
               !(toolbar.items[index - 2] is NSTrackingSeparatorToolbarItem) {
                toolbar.removeItem(at: index - 1)
            }
            let field = item?.searchField
            if field !== searchField || searchWidth == nil {
                searchWidth?.isActive = false
                searchField = field
                searchWidth = field?.widthAnchor.constraint(equalToConstant: 210)
                searchWidth?.priority = .defaultHigh
            }
            if searchWidth?.isActive != hasRoom { searchWidth?.isActive = hasRoom }
        }
    }
}
