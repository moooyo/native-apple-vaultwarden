import AppKit
import SwiftUI
import UIShared
import VaultRepository

extension ReviewBoards {
    func checkWorkspaceDetail() async throws {
        let renderer = WindowRenderer(directory: FileManager.default.temporaryDirectory, dark: false)
        let dark = WindowRenderer(directory: FileManager.default.temporaryDirectory, dark: true)
        try await checkNarrowWorkspaceToolbar(using: dark)
        try await checkWorkspaceToolbar(using: renderer)
        try await checkDetailSearchFocus(using: renderer)
        try checkToolbarFocusGuard()
        try await checkCollectionToolbars(using: renderer)
        try await checkPasswordFit(using: renderer, reduceMotion: false)
        try await checkPasswordFit(using: dark, reduceMotion: true)
        try await checkDetailCopy(using: renderer)
        print("Mac workspace: toolbar alignment and stability through first load, sync, refresh and resize; native search, detail actions, password fit, reveal and copy passed.")
    }

    private func checkWorkspaceToolbar(using renderer: WindowRenderer) async throws {
        let item = PlaintextCipher(id: "toolbar", name: "Toolbar fixture", notes: "Initial fixture notes", folderID: "work",
                                   favorite: true, login: .init(username: "toolbar@example.invalid"))
        let service = FakeVaultService(stored: [item], folders: [.init(id: "work", name: "Synthetic folder")])
        let revision = ReviewVaultRevision()
        let sync = SyncStatusModel(vault: service, onSuccess: { await revision.advance() })
        let firstListing = ReviewVaultReadGate()
        let firstOutbox = ReviewVaultReadGate()
        let syncListing = ReviewVaultReadGate()
        let manualListing = ReviewVaultReadGate()
        await service.beforeNextListing { await firstListing.suspend() }
        await service.beforeNextOutboxRead { await firstOutbox.suspend() }
        defer { Task { await firstListing.release(); await firstOutbox.release(); await syncListing.release(); await manualListing.release() } }

        try await renderer.inspect(width: 1280, height: 800, title: "OpenVault", settlesBeforeChecks: false) {
            ReviewVaultWindow(auth: auth, vault: service, sync: sync, revision: revision)
        } perform: { window in
            try await firstListing.waitUntilSuspended("the initial vault read starts")
            let toolbar = try await installedWorkspaceToolbar(in: window)
            try require(toolbar.buttons.isEmpty && sync.syncAttempt == 0, "search mounts before the first selection and sync")
            let items = toolbar.native.items
            guard let divider = toolbar.detailDivider,
                  let dividerIndex = items.firstIndex(where: { $0 === divider }),
                  let createIndex = items.firstIndex(where: { $0.label == "新建条目" }) else {
                throw CheckFailure(message: "Missing the list toolbar or its tracking divider")
            }
            try require(createIndex < dividerIndex && items.last === toolbar.item && !items.contains { $0 is NSSearchToolbarItem },
                        "the rightmost native toolbar item contains both the field and the detail actions")
            try require(!items.contains { $0.label == "立即同步" || $0.label.contains("⌘K") },
                        "the toolbar does not advertise Sync or a search shortcut")
            let mutations = WorkspaceToolbarMutations(toolbar: toolbar.native)
            defer { mutations.stop() }

            await firstListing.release()
            let initial = try await observeWorkspaceToolbar(toolbar, in: window, phase: "first selection", for: .milliseconds(260))
            try require(abs(initial.search.width - 210) <= 1, "the wide workspace uses a 210-point search field")
            try await firstOutbox.waitUntilSuspended("the initial outbox read starts")
            await service.beforeNextListing { await syncListing.suspend() }
            await firstOutbox.release()
            _ = try await observeWorkspaceToolbar(toolbar, in: window, phase: "first sync and pending refresh", for: .milliseconds(240), expected: initial)
            try await syncListing.waitUntilSuspended("first sync starts a local refresh")
            await syncListing.release()
            _ = try await observeWorkspaceToolbar(toolbar, in: window, phase: "first sync refresh commits", for: .milliseconds(240), expected: initial)

            var refreshed = item
            refreshed.notes = "Refreshed fixture notes"
            await service.setStored([refreshed])
            await service.beforeNextListing { await manualListing.suspend() }
            guard let syncAction = MacWorkspaceActions.sync(using: sync, onFailure: { _ in }) else {
                throw CheckFailure(message: "The workspace sync action was not available")
            }
            syncAction()
            _ = try await observeWorkspaceToolbar(toolbar, in: window, phase: "manual sync", for: .milliseconds(240), expected: initial)
            try await manualListing.waitUntilSuspended("manual sync starts a local refresh")
            await manualListing.release()
            // Resize while the manual refresh and the transient sync status finish updating the workspace.
            try await checkWorkspaceToolbarResize(toolbar, in: window)
            _ = try await observeWorkspaceToolbar(toolbar, in: window, phase: "resize and sync feedback settle", for: .milliseconds(300), expected: initial)
            _ = try await reviewAX(.staticText, named: refreshed.notes, in: window)
            try require(mutations.count == 0, "the installed detail item and flexible spaces were not inserted or removed during these transitions")
            try require(toolbar.search.placeholderString == "搜索" && window.title == "全部条目", "search prompt and navigation title stay localized")
            try require(reviewNode(.staticText, named: nil, in: window) {
                let value: String? = $0.accessibilityValue?()
                return value?.hasSuffix(" 个条目") == true
            } == nil, "the list does not repeat a total count")

            try await checkWorkspaceToolbarActions(toolbar, in: window)
        }
    }

    private func checkNarrowWorkspaceToolbar(using renderer: WindowRenderer) async throws {
        let minimum = MacWindowSize.vaultMinimum
        let service = FakeVaultService(stored: [.init(id: "compact", name: "Compact toolbar fixture")])
        let sync = SyncStatusModel(vault: service)
        let firstListing = ReviewVaultReadGate()
        await service.beforeNextListing { await firstListing.suspend() }
        defer { Task { await firstListing.release() } }
        try await renderer.inspect(width: minimum.width, height: minimum.height, title: "OpenVault", settlesBeforeChecks: false) {
            MacMainView(auth: auth, vault: service, syncModel: sync, dataRevision: 0) {}
        } perform: { window in
            try await firstListing.waitUntilSuspended("the compact workspace starts reading the vault")
            let toolbar = try await installedWorkspaceToolbar(in: window)
            let loading = try toolbar.measure(in: window, phase: "loading at minimum width", expectsActions: false)
            await firstListing.release()
            let selected = try await observeWorkspaceToolbar(toolbar, in: window, phase: "first selection at minimum width", for: .milliseconds(240))
            try require(selected.search == loading.search, "the first selection doesn't move or resize the search field")
            try require(window.frame.width == minimum.width, "the workspace toolbar does not enlarge the minimum window")
            try await checkWorkspaceDividerResize(toolbar, in: window)
        }
    }

    private func installedWorkspaceToolbar(in window: NSWindow) async throws -> ReviewWorkspaceToolbar {
        try await waitFor("find a native search field inside the detail toolbar") { ReviewWorkspaceToolbar(window) != nil }
        guard let toolbar = ReviewWorkspaceToolbar(window) else { throw CheckFailure(message: "Missing the workspace toolbar") }
        return toolbar
    }

    private func observeWorkspaceToolbar(_ toolbar: ReviewWorkspaceToolbar, in window: NSWindow, phase: String,
                                         for duration: Duration, expected: WorkspaceToolbarGeometry? = nil) async throws -> WorkspaceToolbarGeometry {
        let end = ContinuousClock.now.advanced(by: duration)
        var baseline = expected
        repeat {
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            let buttons = toolbar.buttons
            if baseline != nil || !buttons.isEmpty {
                let sample = try toolbar.measure(in: window, phase: phase, buttons: buttons)
                if let baseline {
                    try require(sample.matches(baseline), "detail toolbar moved at a fixed width during \(phase): \(baseline) → \(sample)")
                } else { baseline = sample }
            }
            try await Task.sleep(for: .milliseconds(5))
        } while ContinuousClock.now < end
        guard let baseline else { throw CheckFailure(message: "The detail actions did not appear during \(phase)") }
        return baseline
    }

    private func checkWorkspaceToolbarResize(_ toolbar: ReviewWorkspaceToolbar, in window: NSWindow) async throws {
        let initialFrame = window.frame
        let minimum = MacWindowSize.vaultMinimum
        let shrinking = Array(stride(from: initialFrame.width - 5, to: minimum.width, by: -5)) + [minimum.width]
        let widths = shrinking + shrinking.dropLast().reversed() + [initialFrame.width]
        let initial = try toolbar.measure(in: window, phase: "before resize")
        var previous = initial
        for (index, width) in widths.enumerated() {
            var frame = initialFrame
            frame.size = CGSize(width: width, height: index == widths.count - 1 ? initialFrame.height : minimum.height + CGFloat(index % 18) * 5)
            window.setFrame(frame, display: true)
            // Measure before and after queued SwiftUI/AppKit work, rather than only after settling.
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            let immediate = try toolbar.measure(in: window, phase: "immediately after resize")
            try await Task.sleep(for: .milliseconds(8))
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            let settled = try toolbar.measure(in: window, phase: "next run loop turn after resize")
            try require(immediate.isContinuous(from: previous) && settled.isContinuous(from: previous)
                        && immediate.isBetween(previous, settled),
                        "detail toolbar jumped during resize: \(previous) → \(immediate) → \(settled)")
            previous = settled
        }
        try require(previous.matches(initial), "restoring the window size restores the toolbar geometry")

        var compact = initialFrame
        compact.size = minimum
        for frame in [compact, initialFrame] {
            window.setFrame(frame, display: true)
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            _ = try toolbar.measure(in: window, phase: "immediately after a large size change")
            try await Task.sleep(for: .milliseconds(16))
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            _ = try toolbar.measure(in: window, phase: "after a large size change")
        }
    }

    private func checkWorkspaceDividerResize(_ toolbar: ReviewWorkspaceToolbar, in window: NSWindow) async throws {
        guard let separator = toolbar.detailDivider else { throw CheckFailure(message: "Missing detail-column divider") }
        let split = separator.splitView
        let divider = separator.dividerIndex
        let initial = split.arrangedSubviews[divider].frame.maxX + split.dividerThickness / 2
        let end = split.maxPossiblePositionOfDivider(at: divider)
        let positions = Array(stride(from: initial + 4, to: end, by: 4)) + [end]
        let baseline = try toolbar.measure(in: window, phase: "before divider resize")
        var previous = baseline
        let mutations = WorkspaceToolbarMutations(toolbar: toolbar.native)
        defer { mutations.stop() }
        var narrowestSearch = baseline.search.width
        for position in positions + positions.dropLast().reversed() + [initial] {
            split.setPosition(position, ofDividerAt: divider)
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            let immediate = try toolbar.measure(in: window, phase: "immediately after divider resize")
            try await Task.sleep(for: .milliseconds(12))
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            let settled = try toolbar.measure(in: window, phase: "next run loop turn after divider resize")
            // Programmatic divider moves can briefly shift the native toolbar by two points at the split limit.
            // Require alignment and containment in both samples, but allow that native rounding and relayout.
            try require(immediate.isContinuous(from: previous, followsDivider: true, tolerance: 2)
                        && settled.isContinuous(from: immediate, followsDivider: true, tolerance: 2),
                        "detail toolbar jumped while moving the divider: \(previous) → \(immediate) → \(settled)")
            narrowestSearch = min(narrowestSearch, settled.search.width)
            previous = settled
        }
        try require(narrowestSearch < baseline.search.width - 4, "moving the divider actually compresses the search field")
        try require(previous.matches(baseline), "restoring the divider restores the toolbar layout")
        try require(mutations.count == 0, "resizing the divider doesn't replace native toolbar items")
    }

    private func checkWorkspaceToolbarActions(_ toolbar: ReviewWorkspaceToolbar, in window: NSWindow) async throws {
        let selected = try toolbar.measure(in: window, phase: "before filtering")
        let mutations = WorkspaceToolbarMutations(toolbar: toolbar.native)
        defer { mutations.stop() }
        try require(window.makeFirstResponder(toolbar.search), "the native toolbar search accepts keyboard focus")
        try setText("no-matching-workspace-fixture", in: toolbar.search)
        try await waitFor("search clears a selection that no longer matches") { toolbar.buttons.isEmpty }
        let empty = try toolbar.measure(in: window, phase: "no results", expectsActions: false)
        try require(empty.search == selected.search, "clearing the selection leaves the search field in place")
        try require(mutations.count == 0, "filtering never replaces the search field or changes the toolbar items")
        guard let editor = toolbar.search.currentEditor() as? NSTextView else { throw CheckFailure(message: "Search lost its field editor") }
        editor.doCommand(by: #selector(NSResponder.cancelOperation(_:)))
        try await waitFor("Escape clears search and restores a selected item") { toolbar.search.stringValue.isEmpty && toolbar.buttons.count == 4 }
        try require(toolbar.search.currentEditor() == nil, "Escape releases the native search field editor")

        let edit = try await reviewAX(.button, named: "mac.detail.edit", in: window)
        try require(edit.accessibilityPerformPress?() == true, "the grouped Edit button opens the selected item")
        _ = try await reviewAX(.button, named: "存储", in: window)
        let cancel = try await reviewAX(.button, named: "取消", in: window)
        try require(cancel.accessibilityPerformPress?() == true, "dismiss the real edit sheet")
        try await waitFor("dismissed edit sheet") { window.attachedSheet == nil }

        let existingWindows = Set(NSApp.windows.map(ObjectIdentifier.init))
        let info = try await reviewAX(.button, named: "mac.detail.info", in: window)
        try require(info.accessibilityPerformPress?() == true, "the grouped info button opens the metadata popover")
        func visibleMetadata() -> NSWindow? {
            NSApp.windows.first {
                !existingWindows.contains(ObjectIdentifier($0)) && $0.isVisible
                    && reviewNode(.staticText, named: "Synthetic folder", in: $0) != nil
            }
        }
        try await waitFor("the native metadata popover shows the selected item's folder") { visibleMetadata() != nil }
        let openInfo = try await reviewAX(.button, named: "mac.detail.info", in: window)
        try require(openInfo.accessibilityPerformPress?() == true, "the grouped info button also dismisses the popover")
        try await waitFor("the metadata popover closes") { visibleMetadata() == nil }
        let restored = try toolbar.measure(in: window, phase: "after search, edit cancellation and info dismissal")
        try require(restored.matches(selected), "restoring the selection restores the same toolbar geometry")
        try require(mutations.count == 0, "search and item actions don't change the native toolbar items")
    }

    private func checkDetailSearchFocus(using renderer: WindowRenderer) async throws {
        let state = WorkspaceSearchFixtureState()
        try await renderer.inspect(width: 720, height: 200) {
            WorkspaceSearchFixture(state: state)
        } perform: { window in
            @MainActor
            func nativeSearch(in view: NSView) -> NSSearchField? {
                if let field = view as? NSSearchField { return field }
                return view.subviews.lazy.compactMap(nativeSearch).first
            }
            guard let content = window.contentView, let field = nativeSearch(in: content) else {
                throw CheckFailure(message: "Missing the native search field")
            }
            // Focus a native list-like view so the bridge can return to it without sharing a field editor.
            let priorView = WorkspaceSearchFocusTarget(frame: .zero)
            window.contentView?.addSubview(priorView)
            defer { priorView.removeFromSuperview() }
            try require(window.makeFirstResponder(priorView) && window.firstResponder === priorView,
                        "the previous control can hold keyboard focus")
            state.focusRequested = true
            try await waitFor("the request uses the installed native field editor") { state.isFocused && !state.focusRequested }
            guard let editor = field.currentEditor() as? NSTextView else { throw CheckFailure(message: "Missing native search field editor") }
            editor.selectedRange = NSRange(location: 1, length: 3)
            state.focusRequested = true
            try await waitFor("a second request is acknowledged") { !state.focusRequested }
            try require(field.currentEditor() === editor && editor.selectedRange == NSRange(location: 1, length: 3),
                        "repeating the request does not replace the field editor or its selection")

            editor.setMarkedText("候选", selectedRange: NSRange(location: 1, length: 0), replacementRange: editor.selectedRange)
            let marked = editor.markedRange()
            try require(editor.hasMarkedText(), "the editor is composing text")
            state.focusRequested = true
            try await waitFor("a request during composition is acknowledged") { !state.focusRequested }
            try require(field.currentEditor() === editor && editor.markedRange() == marked && editor.hasMarkedText(),
                        "updating the toolbar does not interrupt native text composition")
            editor.unmarkText()
            editor.doCommand(by: #selector(NSResponder.cancelOperation(_:)))
            try await waitFor("Escape clears the query and restores the previous responder") {
                state.text.isEmpty && !state.isFocused && window.firstResponder === priorView
            }

            state.focusRequested = true
            try await waitFor("focus can return after Escape") { state.isFocused && !state.focusRequested }
            state.installed = false
            try await waitFor("unmounting the field clears its focus state") { !state.isFocused }
        }
    }

    private func checkToolbarFocusGuard() throws {
        let regular = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 420, height: 220),
                               styleMask: [.titled, .closable], backing: .buffered, defer: false)
        let searchField = NSSearchField(frame: NSRect(x: 12, y: 120, width: 200, height: 28))
        let bodyField = NSTextField(frame: NSRect(x: 12, y: 60, width: 200, height: 24))
        regular.contentView?.addSubview(searchField)
        regular.contentView?.addSubview(bodyField)

        // Search field composing marked text: endToolbarEditing must release the field editor
        // before SwiftUI tears down or replaces the toolbar.
        try require(regular.makeFirstResponder(searchField), "focus search field")
        guard let searchEditor = searchField.currentEditor() as? NSTextView else {
            throw CheckFailure(message: "Missing search field editor")
        }
        searchEditor.setMarkedText("候选", selectedRange: NSRange(location: 2, length: 0),
                                   replacementRange: NSRange(location: NSNotFound, length: 0))
        try require(searchEditor.hasMarkedText(), "search field enters IME composition")
        MacToolbarFocusGuard.endToolbarEditing(in: regular)
        try require(searchField.currentEditor() == nil && regular.firstResponder !== searchEditor,
                    "endToolbarEditing resigns search field composition")

        // Regular body text field: endToolbarEditing leaves it untouched, while
        // endEditingBeforeLock releases it so lock teardown does not deactivate IME mid-layout.
        try require(regular.makeFirstResponder(bodyField), "focus body text field")
        guard let bodyEditor = bodyField.currentEditor() as? NSTextView else {
            throw CheckFailure(message: "Missing body field editor")
        }
        bodyEditor.setMarkedText("正文", selectedRange: NSRange(location: 2, length: 0),
                                 replacementRange: NSRange(location: NSNotFound, length: 0))
        MacToolbarFocusGuard.endToolbarEditing(in: regular)
        try require(bodyField.currentEditor() === bodyEditor,
                    "endToolbarEditing does not disturb non-toolbar content fields")

        // Floating NSPanel (such as the locked SSH approval panel): endEditingBeforeLock must skip it.
        let panel = NSPanel(contentRect: NSRect(x: 0, y: 0, width: 320, height: 140),
                            styleMask: [.titled, .nonactivatingPanel], backing: .buffered, defer: false)
        let panelField = NSTextField(frame: NSRect(x: 12, y: 40, width: 200, height: 24))
        panel.contentView?.addSubview(panelField)
        try require(panel.makeFirstResponder(panelField), "focus panel text field")
        guard let panelEditor = panelField.currentEditor() as? NSTextView else {
            throw CheckFailure(message: "Missing panel field editor")
        }

        MacToolbarFocusGuard.endEditingBeforeLock(in: [regular, panel])
        try require(bodyField.currentEditor() == nil && regular.firstResponder !== bodyEditor,
                    "endEditingBeforeLock resigns regular-window text editing")
        try require(panelField.currentEditor() === panelEditor,
                    "endEditingBeforeLock leaves floating NSPanel input undisturbed")
    }

    private func checkCollectionToolbars(using renderer: WindowRenderer) async throws {
        let archived = PlaintextCipher(id: "archived-fixture", name: "Archived fixture", login: .init(password: "unshown"), archivedDate: .now)
        let trashed = PlaintextCipher(id: "trashed-fixture", name: "Trashed fixture", login: .init(password: "unshown"), deletedDate: .now)
        let hidden = FakeVaultService(stored: [archived, trashed])
        let collections: [(MacDestination, String, String)] = [(.archive, "归档", "排序方式"),
                                                               (.trash, "回收站", "清空回收站…"),
                                                               (.authenticator, "验证码", "新建验证码")]
        for (destination, title, action) in collections {
            let service = destination == .authenticator ? vault : hidden
            let model = SyncStatusModel(vault: service)
            try await renderer.inspect(width: 1280, height: 800, title: "OpenVault") {
                MacMainView(auth: auth, vault: service, syncModel: model, dataRevision: 0, initialDestination: destination) {}
            } perform: { window in
                try await waitFor("\(title) retains the expected native actions and toolbar search") {
                    let items = window.toolbar?.items ?? []
                    return window.title == title && ReviewWorkspaceToolbar(window) != nil && items.contains { $0.label == action }
                        && (!destination.isHiddenCollection || reviewNode(.button, named: "mac.detail.info", in: window) != nil)
                }
                try require(reviewNode(.button, named: "mac.detail.edit", in: window) == nil
                            && window.toolbar?.items.contains { $0.label == "新建条目" } == false,
                            "collection-specific toolbars do not expose active credential actions")
            }
        }
    }

    private func checkPasswordFit(using renderer: WindowRenderer, reduceMotion: Bool) async throws {
        let state = WorkspacePasswordFixtureState()
        let finishAnimation: Duration = .milliseconds(310)
        try await renderer.inspect(width: 680, height: 400) {
            WorkspacePasswordFixture(state: state, reduceMotion: reduceMotion)
        } perform: { window in
            let row = try await reviewAX(.button, named: "review.password-row", in: window)
            guard let frame = row.accessibilityFrame?() else { throw CheckFailure(message: "Missing password row geometry") }
            @MainActor func panel() -> AnyObject? { reviewNode(.staticText, named: "mac.detail.password-large-type", in: window) }
            func near(_ a: CGFloat, _ b: CGFloat) -> Bool { abs(a - b) <= 1 }
            try require(panel() == nil, "no secret panel appears by default")

            state.presence.hovered = true
            try await Task.sleep(for: .milliseconds(220))
            try require(panel() == nil, "hover does not open large type before 450 ms")
            state.presence.hovered = false
            try await Task.sleep(for: .milliseconds(480))
            try require(panel() == nil, "leaving early cancels delayed large type")
            state.presence.hovered = true
            try await waitFor("a sustained hover opens large type") { panel() != nil }
            try await Task.sleep(for: finishAnimation)
            guard let popup = panel()?.accessibilityFrame?(),
                  let revealed = reviewNode(.button, named: "review.password-row", in: window) else {
                throw CheckFailure(message: "Missing revealed password geometry")
            }
            try require(near(popup.minX, frame.minX + 16 + 88 + 12) && near(popup.maxY, frame.minY - 4),
                        "large type aligns to the value start directly below the row")
            try require(popup.width <= 440 && popup.width >= 439, "large type caps its content at four groups per line")
            try require(revealed.accessibilityFrame?() == frame && revealed.accessibilityLabel?()?.contains(state.password) != true,
                        "hover does not resize the row or publish the password in its accessibility label")
            try require(revealed.accessibilityPerformPress?() == true, "the row is still directly copyable while the panel is shown")
            try await waitFor("the revealed row invokes its copy action") { state.copyCount == 1 }
            try require(reviewNode(.button, named: "review.password-row", in: window)?.accessibilityFrame?() == frame,
                        "the copy receipt does not change the row dimensions")
            state.presence.hovered = false
            try await waitFor("leaving the row immediately removes large type") { panel() == nil }

            state.presence.focused = true
            try await Task.sleep(for: .milliseconds(140))
            try require(panel() != nil, "keyboard focus shows large type without the hover delay")
            state.width = 530
            try await waitFor("the same password fits at a wider width") { panel() == nil }
            state.width = 300
            try await waitFor("resizing narrower again reveals the same focused value") { panel() != nil }
            state.password = "a0#bc"
            try await waitFor("a fitting replacement does not keep a stale large-type panel") { panel() == nil }
            // At the same length and available width, broad fallback glyphs may overflow while ASCII fits.
            state.width = 270
            state.password = String(repeating: "a", count: 9)
            try await Task.sleep(for: .milliseconds(120))
            try require(panel() == nil, "the nine-character ASCII value fits")
            state.password = String(repeating: "🌻", count: 9)
            try await waitFor("actual glyph width, not character count, detects overflow") { panel() != nil }
            state.active = false
            try await waitFor("deactivating the detail removes the focused secret") { panel() == nil }
            state.presence = MacPasswordPresence()
            state.active = true
            try await Task.sleep(for: .milliseconds(120))
            try require(panel() == nil, "reactivation does not replay a reveal")
        }
    }

    private func checkDetailCopy(using renderer: WindowRenderer) async throws {
        let rawPassword = "fixture-é\u{301}-🌻#\t090-" + String(repeating: "z", count: 42)
        let rawWebsite = "https://workspace.example.invalid/login?source=fixture"
        let item = PlaintextCipher(id: "detail-fixture", name: "Detail fixture", notes: "Disposable note text.", folderID: "fixture-folder",
                                   favorite: true, login: .init(username: "fixture@example.invalid", password: rawPassword, totp: "JBSWY3DPEHPK3PXP",
                                                                uris: [.init(uri: rawWebsite)],
                                                                fido2Credentials: [.init(rpId: "private.example.invalid", rpName: "Unshown RP name")]),
                                   revisionDate: .now, creationDate: .now)
        let service = FakeVaultService(stored: [item])
        var copies: [String] = []
        var acceptsCopy = true
        try await renderer.inspect(width: 780, height: 510, title: "Detail fixture") {
            MacItemDetailView(cipher: item, vault: service, writeCopy: { value in
                guard acceptsCopy else { return false }
                copies.append(value)
                return true
            })
        } perform: { window in
            guard let password = detailNode(.button, named: "mac.detail.copy.password", in: window),
                  let website = detailNode(.button, named: "mac.detail.copy.uri-0", in: window) else {
                throw CheckFailure(message: "Missing credential copy buttons")
            }
            try require(detailNode(.staticText, named: "已保存", in: window) != nil
                        && detailNode(.staticText, named: "Disposable note text.", in: window) != nil,
                        "the grouped credentials say Saved for passkeys and keep notes visible")
            try require(detailNode(.staticText, named: "Unshown RP name", in: window) == nil
                        && detailNode(.staticText, named: "Synthetic folder", in: window) == nil,
                        "passkey metadata and folder information are not shown in the detail")
            guard let frame = password.accessibilityFrame?(), let siteFrame = website.accessibilityFrame?() else {
                throw CheckFailure(message: "Missing credential row geometry")
            }
            try require(abs(frame.width - 560) <= 1 && abs(siteFrame.width - 560) <= 1 && frame.minX == siteFrame.minX,
                        "credential rows align in the centered 560-point column")
            try require(password.accessibilityPerformPress?() == true, "copy the masked password through its real button")
            try require(copies.first.map { Array($0.utf8) } == Array(rawPassword.utf8), "copy keeps the original unmodified bytes")
            try await waitFor("the password row acknowledges a successful write") {
                let value: String? = detailNode(.button, named: "mac.detail.copy.password", in: window)?.accessibilityValue?()
                return value == "已拷贝"
            }
            let useDeadline = ContinuousClock.now.advanced(by: .seconds(2))
            while try await service.recentItemIDs(limit: 1) != ["detail-fixture"] {
                try require(ContinuousClock.now < useDeadline, "copy records use for the active item")
                try await Task.sleep(for: .milliseconds(20))
            }
            acceptsCopy = false
            try require(password.accessibilityPerformPress?() == true && copies.count == 1, "a failed copy does not produce a new value")
            try await waitFor("a failed copy removes the old receipt") {
                let value: String? = detailNode(.button, named: "mac.detail.copy.password", in: window)?.accessibilityValue?()
                return value?.isEmpty != false
            }
            acceptsCopy = true
            try require(website.accessibilityPerformPress?() == true, "copy from the website row")
            try await waitFor("the website row copies the full URL, not just its host") {
                let value: String? = detailNode(.button, named: "mac.detail.copy.uri-0", in: window)?.accessibilityValue?()
                return copies.last == rawWebsite && value == "已拷贝"
            }
            try await waitFor("the website receipt expires") {
                let value: String? = detailNode(.button, named: "mac.detail.copy.uri-0", in: window)?.accessibilityValue?()
                return value != "已拷贝"
            }
        }
    }

    private func detailNode(_ role: NSAccessibility.Role, named name: String, in window: NSWindow) -> AnyObject? {
        if let node = reviewNode(role, named: name, in: window) { return node }
        // Offscreen SwiftUI scroll views may omit their rendered contents from accessibilityChildren.
        // Query the hosting view locally without moving the system pointer or sending any events.
        guard let host = window.contentView else { return nil }
        let content = window.contentLayoutRect
        let x = content.midX - MacDetailColumnLayout.item.maximumWidth / 2 + 128
        for y in stride(from: content.maxY - 4, through: content.minY + 4, by: -8) {
            let location = window.convertPoint(toScreen: CGPoint(x: x, y: y))
            guard let element = host.accessibilityHitTest(location) else { continue }
            let node = element as AnyObject
            let value: String? = role == .staticText ? node.accessibilityValue?() : nil
            if node.accessibilityRole?() == role,
               node.accessibilityIdentifier?() == name || node.accessibilityLabel?() == name || value == name { return node }
        }
        return nil
    }
}

@MainActor
struct ReviewWorkspaceToolbar {
    private static let actionIDs = ["mac.detail.edit", "mac.detail.archive", "mac.detail.trash", "mac.detail.info"]
    let native: NSToolbar
    let item: NSToolbarItem
    let view: NSView
    let search: NSSearchField

    init?(_ window: NSWindow) {
        guard let native = window.toolbar else { return nil }
        for item in native.items {
            guard let view = item.view, let search = Self.findSearch(in: view) else { continue }
            self.native = native
            self.item = item
            self.view = view
            self.search = search
            return
        }
        return nil
    }

    private static func findSearch(in view: NSView) -> NSSearchField? {
        if let field = view as? NSSearchField, field.accessibilityIdentifier() == "mac.workspace.search" { return field }
        return view.subviews.lazy.compactMap(findSearch).first
    }

    var detailDivider: NSTrackingSeparatorToolbarItem? {
        native.items.compactMap { $0 as? NSTrackingSeparatorToolbarItem }.last
    }

    var buttons: [AnyObject] {
        var pending: [AnyObject] = [view]
        var visited = Set<ObjectIdentifier>()
        var found: [String: AnyObject] = [:]
        while let node = pending.popLast() {
            guard visited.insert(ObjectIdentifier(node)).inserted else { continue }
            if node.accessibilityRole?() == .button, let id = node.accessibilityIdentifier?(), Self.actionIDs.contains(id) {
                found[id] = node
            }
            if let children = node.accessibilityChildren?() { pending += children.map { $0 as AnyObject } }
        }
        return Self.actionIDs.compactMap { found[$0] }
    }

    fileprivate func measure(in window: NSWindow, phase: String, buttons: [AnyObject]? = nil,
                             expectsActions: Bool = true) throws -> WorkspaceToolbarGeometry {
        let prefix = "\(phase) at \(window.frame.size)"
        guard window.toolbar === native, native.visibleItems?.contains(where: { $0 === item }) == true,
              item.view === view, search.window === window,
              !search.isHiddenOrHasHiddenAncestor && search.bounds.width > 0 else {
            throw CheckFailure(message: "\(prefix): the original toolbar item and search must stay visible")
        }
        let actionFrames = (buttons ?? self.buttons).compactMap { $0.accessibilityFrame?() }
        let searchFrame = window.convertToScreen(search.convert(search.bounds, to: nil))
        let rowFrame = window.convertToScreen(view.convert(view.bounds, to: nil))
        guard actionFrames.count == (expectsActions ? Self.actionIDs.count : 0),
              let split = detailDivider?.splitView, let column = split.arrangedSubviews.last else {
            throw CheckFailure(message: "\(prefix): unexpected detail actions or missing split column: \(actionFrames)")
        }
        let columnFrame = window.convertToScreen(column.convert(column.bounds, to: nil))
        try checkDividerAlignment(in: window, columnLeadingEdge: columnFrame.minX, before: rowFrame, phase: prefix)
        let controls = actionFrames + [searchFrame]
        let visibleRow = rowFrame.insetBy(dx: -1, dy: -1).intersection(window.frame.insetBy(dx: -1, dy: -1))
        guard controls.allSatisfy({ !$0.isEmpty && visibleRow.contains($0) && $0.minX >= columnFrame.minX - 1 }),
              zip(controls, controls.dropFirst()).allSatisfy({ left, right in
                  (-1...14).contains(right.minX - left.maxX) && abs(right.midY - left.midY) <= 2
              }) else {
            throw CheckFailure(message: "\(prefix): toolbar actions and search must fit next to one another without overlap: row \(rowFrame), column \(columnFrame), controls \(controls)")
        }
        return WorkspaceToolbarGeometry(window: window.frame, columnWidth: columnFrame.width, search: searchFrame, actions: actionFrames)
    }

    private func checkDividerAlignment(in window: NSWindow, columnLeadingEdge: CGFloat, before row: CGRect, phase: String) throws {
        // AppKit doesn't expose a tracking separator's rendered frame on the item itself.
        // Inspect only this fixture's title bar, not the item's ideal split-view coordinate.
        guard let root = window.contentView?.superview else {
            throw CheckFailure(message: "\(phase): missing the title bar view")
        }
        var pending = [root]
        var separators: [CGRect] = []
        while let candidate = pending.popLast() {
            guard candidate !== window.contentView, !candidate.isHiddenOrHasHiddenAncestor else { continue }
            if String(describing: type(of: candidate)) == "NSSeparatorToolbarItemView" {
                let frame = window.convertToScreen(candidate.convert(candidate.bounds, to: nil))
                if !frame.isEmpty && frame.midX <= row.minX && (frame.minY...frame.maxY).contains(row.midY) {
                    separators.append(frame)
                }
            }
            pending += candidate.subviews
        }
        guard let separator = separators.max(by: { $0.midX < $1.midX }) else {
            throw CheckFailure(message: "\(phase): missing the visible separator before the detail toolbar")
        }
        guard abs(separator.midX - columnLeadingEdge) <= 1 else {
            throw CheckFailure(message: "\(phase): title bar separator at \(separator.midX) does not follow the detail column at \(columnLeadingEdge)")
        }
    }
}

private struct WorkspaceToolbarGeometry: CustomStringConvertible {
    let window: CGRect
    let columnWidth: CGFloat
    let search: CGRect
    let actions: [CGRect]

    private var trailingInsets: [CGFloat] { (actions + [search]).map { window.maxX - $0.maxX } }
    private var topInsets: [CGFloat] { (actions + [search]).map { window.maxY - $0.maxY } }
    private var widths: [CGFloat] { (actions + [search]).map(\.width) }

    var description: String { "window \(window.size), column \(columnWidth), search \(search.width), trailing insets \(trailingInsets)" }

    func matches(_ other: Self) -> Bool {
        close(trailingInsets, other.trailingInsets) && close(topInsets, other.topInsets) && close(widths, other.widths)
    }

    func isContinuous(from previous: Self, followsDivider: Bool = false, tolerance: CGFloat = 1) -> Bool {
        let windowStep = abs(window.width - previous.window.width)
        let columnStep = followsDivider ? abs(columnWidth - previous.columnWidth) : 0
        let step = max(windowStep, columnStep)
        return zip(trailingInsets, previous.trailingInsets).allSatisfy { abs($0 - $1) <= step + tolerance }
            && abs(search.width - previous.search.width) <= step + tolerance
            && close(topInsets, previous.topInsets)
            && close(actions.map(\.width), previous.actions.map(\.width))
    }

    func isBetween(_ earlier: Self, _ later: Self) -> Bool {
        zip(trailingInsets, zip(earlier.trailingInsets, later.trailingInsets)).allSatisfy { value, ends in
            (min(ends.0, ends.1) - 1...max(ends.0, ends.1) + 1).contains(value)
        }
    }

    private func close(_ lhs: [CGFloat], _ rhs: [CGFloat]) -> Bool {
        zip(lhs, rhs).allSatisfy { abs($0 - $1) <= 1 }
    }
}

@MainActor private final class WorkspaceToolbarMutations: NSObject {
    let toolbar: NSToolbar
    private(set) var count = 0

    init(toolbar: NSToolbar) {
        self.toolbar = toolbar
        super.init()
        for name in [NSToolbar.willAddItemNotification, NSToolbar.didRemoveItemNotification] {
            NotificationCenter.default.addObserver(self, selector: #selector(changed(_:)), name: name, object: toolbar)
        }
    }

    @objc private func changed(_ note: Notification) {
        count += 1
    }

    func stop() { NotificationCenter.default.removeObserver(self) }
}

@MainActor @Observable private final class WorkspaceSearchFixtureState {
    var text = "sample search"
    var focusRequested = false
    var isFocused = false
    var installed = true
}

private struct WorkspaceSearchFixture: View {
    @Bindable var state: WorkspaceSearchFixtureState

    var body: some View {
        if state.installed {
            MacDetailToolbarSearchField(text: $state.text, focusRequested: $state.focusRequested,
                                        isFocused: $state.isFocused, prompt: "Search")
                .frame(width: 210, height: 36)
        }
    }
}

private final class WorkspaceSearchFocusTarget: NSView {
    override var acceptsFirstResponder: Bool { true }
}

@MainActor @Observable private final class WorkspacePasswordFixtureState {
    var password = String(repeating: "a0#c", count: 7)
    var presence = MacPasswordPresence()
    var active = true
    var width: CGFloat = 340
    var copyCount = 0
}

private struct WorkspacePasswordFixture: View {
    let state: WorkspacePasswordFixtureState
    let reduceMotion: Bool

    var body: some View {
        VStack(alignment: .leading) {
            MacDetailCopyRow(label: "Password", copied: state.copyCount > 0, action: { state.copyCount += 1 }) { _ in
                MacPasswordValue(password: state.password, presence: state.active ? state.presence : .init(), reduceMotionOverride: reduceMotion)
            }
            .accessibilityIdentifier("review.password-row")
            .frame(width: state.width)
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(24)
        .overlayPreferenceValue(MacPasswordAnchorKey.self, alignment: .topLeading) { anchor in
            MacPasswordLargeType(password: state.password, anchor: anchor, isAllowed: state.active, reduceMotionOverride: reduceMotion)
        }
    }
}
