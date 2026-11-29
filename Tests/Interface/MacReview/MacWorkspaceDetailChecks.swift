import AppKit
import SwiftUI
import UIShared
import VaultRepository

extension ReviewBoards {
    func checkWorkspaceDetail() async throws {
        let renderer = WindowRenderer(directory: FileManager.default.temporaryDirectory, dark: false)
        try await checkWorkspaceToolbar(using: renderer)
        try await checkCollectionToolbars(using: renderer)
        try await checkPasswordFit(using: renderer, reduceMotion: false)
        let dark = WindowRenderer(directory: FileManager.default.temporaryDirectory, dark: true)
        try await checkPasswordFit(using: dark, reduceMotion: true)
        try await checkDetailCopy(using: renderer)
        print("Mac workspace: per-column toolbar and resize stability, credential grouping, actual password fit, hover and keyboard reveal, Reduced Motion, and detail copy passed.")
    }

    private func checkWorkspaceToolbar(using renderer: WindowRenderer) async throws {
        // There is no toolbar sync button; the same command action is exercised by the item-change flow.
        try await renderer.inspect(width: 1280, height: 800, title: "OpenVault") {
            MacMainView(auth: auth, vault: vault, syncModel: sync, dataRevision: 0) {}
        } perform: { window in
            try await waitFor("native vault toolbar is installed") {
                window.toolbar?.items.contains(where: { $0.label == "条目信息" }) == true
                    && window.toolbar?.items.contains(where: { $0 is NSSearchToolbarItem }) == true
            }
            guard let items = window.toolbar?.items,
                  let newItem = items.first(where: { $0.label == "新建条目" }),
                  let edit = items.first(where: { $0.label == "编辑条目" }),
                  let divider = items.firstIndex(where: { $0.itemIdentifier.rawValue.hasSuffix("splitViewSeparator-1") }),
                  let createIndex = items.firstIndex(where: { $0 === newItem }),
                  let editIndex = items.firstIndex(where: { $0 === edit }),
                  let search = items.compactMap({ $0 as? NSSearchToolbarItem }).first else {
                throw CheckFailure(message: "Missing list or detail toolbar controls")
            }
            try require(createIndex < divider && divider < editIndex && items.last === search,
                        "creation remains in the list toolbar, while edit and search stay in the detail toolbar")
            try require(!items.contains { $0.label == "立即同步" || $0.label.contains("⌘K") },
                        "the toolbar does not advertise Sync or a search shortcut")
            try await waitFor("the native search control uses the 210-point field") {
                search.preferredWidthForSearchField == 210 && abs(search.searchField.frame.width - 210) <= 1
            }
            try await checkWorkspaceToolbarResize(in: window, search: search)
            try require(search.searchField.placeholderString == "搜索", "only the localized search prompt is displayed")
            try require(window.title == "全部条目", "the list category remains the native navigation title")
            try require(reviewNode(.staticText, named: nil, in: window) {
                let value: String? = $0.accessibilityValue?()
                return value?.hasSuffix(" 个条目") == true
            } == nil, "the list no longer repeats a total count")
            search.beginSearchInteraction()
            try setText("no-matching-workspace-fixture", in: search.searchField)
            try await waitFor("native search clears a selection that no longer matches") {
                window.toolbar?.items.contains { $0.label == "编辑条目" } == false
            }
            try setText("", in: search.searchField)
            try await waitFor("clearing search restores a selected item and its detail actions") {
                window.toolbar?.items.contains { $0.label == "编辑条目" } == true
            }
        }
        try await renderer.inspect(width: 850, height: 560, title: "OpenVault") {
            MacMainView(auth: auth, vault: vault, syncModel: sync, dataRevision: 0) {}
        } perform: { window in
            try await waitFor("minimum-width workspace keeps its action and search controls") {
                let items = window.toolbar?.items ?? []
                return items.contains { $0.label == "编辑条目" } && items.contains { $0 is NSSearchToolbarItem }
            }
            try require(window.frame.width == 850, "the workspace toolbar does not enlarge the minimum window")
        }
    }

    private func checkWorkspaceToolbarResize(in window: NSWindow, search: NSSearchToolbarItem) async throws {
        let initialFrame = window.frame
        let minimumWidth = MacWindowSize.vaultMinimum.width
        let shrinking = Array(stride(from: initialFrame.width - 5, to: minimumWidth, by: -5)) + [minimumWidth]
        let widths = shrinking + shrinking.dropLast().reversed() + [initialFrame.width]
        let initial = try measureWorkspaceToolbar(in: window, search: search)
        var previous = initial
        var previousWidth = initialFrame.width
        for width in widths {
            var frame = initialFrame
            frame.size.width = width
            window.setFrame(frame, display: true)
            window.contentView?.superview?.layoutSubtreeIfNeeded()
            try await Task.sleep(for: .milliseconds(16))
            let measured = try measureWorkspaceToolbar(in: window, search: search)
            let step = width - previousWidth
            // Allow one point for rounding, but never let shrinking the window grow the search field or shove the buttons left.
            let expected = (min(0, step) - 1)...(max(0, step) + 1)
            try require(expected.contains(measured.searchWidth - previous.searchWidth)
                        && expected.contains(measured.infoInset - previous.infoInset),
                        "detail toolbar jumps at width \(width): search \(previous.searchWidth) → \(measured.searchWidth), info inset \(previous.infoInset) → \(measured.infoInset)")
            previous = measured
            previousWidth = width
        }
        try require(abs(previous.searchWidth - initial.searchWidth) <= 1 && abs(previous.infoInset - initial.infoInset) <= 1,
                    "restoring the window width restores the toolbar geometry")
    }

    private func measureWorkspaceToolbar(in window: NSWindow, search: NSSearchToolbarItem) throws -> (searchWidth: CGFloat, infoInset: CGFloat) {
        // Measure the on-screen frames and visible items, not just their order in NSToolbar.items.
        guard let info = reviewNode(.button, named: "mac.detail.info", in: window)
            ?? reviewNode(.button, named: "条目信息", in: window),
              let infoFrame = info.accessibilityFrame?(), !infoFrame.isEmpty,
              let searchFrame = search.searchField.superview?.convert(search.searchField.frame, to: nil), !searchFrame.isEmpty else {
            throw CheckFailure(message: "Missing measurable detail toolbar controls at width \(window.frame.width)")
        }
        let visible = window.toolbar?.visibleItems ?? []
        try require(visible.contains { $0 === search } && Set(["编辑条目", "归档", "移到回收站", "条目信息"]).isSubset(of: visible.map(\.label)),
                    "search and all detail actions are visible at width \(window.frame.width)")
        let gap = window.convertToScreen(searchFrame).minX - infoFrame.maxX
        try require((0...44).contains(gap), "detail actions and search are adjacent at the trailing edge (gap \(gap))")
        return (searchFrame.width, window.frame.maxX - infoFrame.maxX)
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
                    return window.title == title && items.contains { $0 is NSSearchToolbarItem }
                        && items.contains { $0.label == action }
                        && (!destination.isHiddenCollection || items.contains { $0.label == "条目信息" })
                }
                try require(window.toolbar?.items.contains { $0.label == "编辑条目" || $0.label == "新建条目" } == false,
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
            MacItemDetailView(cipher: item, vault: service, folderName: "Synthetic folder", writeCopy: { value in
                guard acceptsCopy else { return false }
                copies.append(value)
                return true
            }, onEdit: {}, onChanged: {})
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
