import Accessibility
import AppKit
import SwiftUI
import DesignSystem
import UIShared
import VaultModels
import VaultRepository

struct MacMainView: View {
    let auth: AuthService
    let vault: VaultService
    let syncModel: SyncStatusModel
    let dataRevision: UInt64
    let onLock: () async -> Void
    private let workspaceLease: AccountSessionLease?
    private let writeQuickCopy: @MainActor (String, NSWindow?) -> Bool

    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(MacClipboardPreference.showsQuickCopyActions) private var showsQuickCopyActions = false
    @State private var listModel: VaultListModel
    @State private var generatorModel: GeneratorModel
    @State private var codeClock = MacCodeClock()
    @State private var entries: [MacTOTPEntry] = []
    @State private var snapshotRevealed = false
    @State private var destination: MacDestination = .all
    @State private var selectedID: String?
    @State private var searchText = ""
    @State private var detailToolbarWidth = MacDetailToolbarLayout.preferredItemWidth
    @State private var detailSearchRequested = false
    @State private var detailSearchFocused = false
    @State private var sort: MacItemSort = .name
    @State private var columns: NavigationSplitViewVisibility = .all
    @State private var sheet: WorkspaceSheet?
    @State private var showingNewSend = false
    @State private var observedSends: (attempt: UInt64, count: Int?)?
    @State private var editingFolder = false
    @State private var folderID: String?
    @State private var folderName = ""
    @State private var confirmation: Confirmation?
    @State private var feedback: OperationFeedback?
    @State private var failure: String?
    @State private var changing = false
    @State private var updatingFavorites = Set<String>()
    @State private var favoriteError = false
    @State private var showingItemInfo = false
    @State private var locking = false
    @State private var recentSync = false
    @State private var operationTask: Task<Void, Never>?
    @State private var quickCopyTask: Task<Void, Never>?
    @State private var copyReceipt: MacQuickCopyReceipt?

    init(auth: AuthService, vault: VaultService, syncModel: SyncStatusModel, dataRevision: UInt64,
         initialDestination: MacDestination = .all,
         workspaceLease: AccountSessionLease? = nil,
         writeQuickCopy: @escaping @MainActor (String, NSWindow?) -> Bool = { value, window in
             let application = NSApplication.shared
             guard let window, application.isActive, application.keyWindow === window else { return false }
             return MacClipboard.copyItem(value, from: window)
         },
         onLock: @escaping () async -> Void) {
        self.auth = auth
        self.vault = vault
        self.syncModel = syncModel
        self.dataRevision = dataRevision
        self.onLock = onLock
        self.workspaceLease = workspaceLease
        self.writeQuickCopy = writeQuickCopy
        _destination = State(initialValue: initialDestination)
        _listModel = State(initialValue: VaultListModel(vault: vault))
        _generatorModel = State(initialValue: GeneratorModel(vault: vault))
    }

    private var query: String { searchText.trimmingCharacters(in: .whitespacesAndNewlines) }
    private var visibleEntries: [MacTOTPEntry] {
        let term = query
        return entries.filter { $0.cipher.matchesMacSearch(term, in: .authenticator) }
    }
    private var visibleItems: [PlaintextCipher] {
        let source = switch destination {
        case .trash: listModel.trashedItems
        case .archive: listModel.archivedItems
        default: listModel.items
        }
        let term = query
        let folderNames = destination.isHiddenCollection && !term.isEmpty
            ? listModel.folders.reduce(into: [String: String]()) { $0[$1.id] = $1.name } : [:]
        return source.filter { destination.matches($0) && $0.matchesMacSearch(term, in: destination, folderNames: folderNames) }
            .sorted(by: sort.precedes)
    }
    private var selectedCipher: PlaintextCipher? { visibleItems.first { $0.macStableID == selectedID } }
    private var detailItem: PlaintextCipher? {
        guard destination != .authenticator, listModel.canShowMacSnapshot else { return nil }
        return selectedCipher
    }

    private func changeableDetailID(_ cipher: PlaintextCipher) -> String? {
        guard let id = cipher.id,
              allowsDetailInteraction, listModel.canPresentCounts, !changing, !destination.isHiddenCollection,
              cipher.deletedDate == nil, cipher.archivedDate == nil, !updatingFavorites.contains(id) else {
            return nil
        }
        return id
    }

    private func canChangeDetailItem(_ cipher: PlaintextCipher) -> Bool {
        changeableDetailID(cipher) != nil
    }

    private var title: String {
        listModel.folders.first { $0.id == destination.folderID }?.name ?? MacLocalization.text(destination.titleKey, locale: locale)
    }
    private var counts: MacSidebarCounts? {
        guard listModel.canShowMacSnapshot else { return nil }
        return MacSidebarCounts(items: listModel.items, authenticators: entries.count, archived: listModel.archivedItems.count,
                                trashed: listModel.trashedItems.count, sends: sendCount)
    }
    private var sendCount: Int? {
        guard vault.sendService != nil else { return nil }
        if let access = syncModel.syncAccess { return syncModel.isSyncing ? nil : access.sendCount }
        if let observedSends, observedSends.attempt == syncModel.syncAttempt { return observedSends.count }
        guard !syncModel.isSyncing, syncModel.errorMessage == nil else { return nil }
        return syncModel.lastOutcome?.sendCount
    }
    private var personalItemCount: Int? {
        guard listModel.canPresentCounts else { return nil }
        return listModel.items.count { $0.organizationID == nil } + listModel.archivedItems.count { $0.organizationID == nil }
    }
    private var searchPrompt: String {
        if destination != .send { return MacLocalization.text("Search", locale: locale) }
        return MacLocalization.text("搜索 Send", locale: locale)
    }

    private var hasPresentedDialog: Bool {
        sheet != nil || showingNewSend || editingFolder || confirmation != nil || failure != nil || favoriteError
    }

    private var allowsDetailInteraction: Bool { snapshotRevealed && !hasPresentedDialog && !locking }

    private var syncSubtitle: String {
        if syncModel.isSyncing || syncModel.isResolving || syncModel.hasOutstandingChanges
            || syncModel.isOutboxStatusUnavailable || syncModel.errorMessage != nil {
            MacLocalization.syncStatusDescription(syncModel, locale: locale)
        } else {
            recentSync ? MacLocalization.text("Synced", locale: locale) : ""
        }
    }

    var body: some View {
        layout
            .navigationSplitViewStyle(.balanced)
            .focusedSceneValue(\.macWorkspaceActions, hasPresentedDialog || locking ? nil : actions)
            .sheet(item: $sheet, content: sheetContent)
            .alert(folderID == nil ? "新建文件夹" : "重命名文件夹", isPresented: $editingFolder) {
                TextField("文件夹名称", text: $folderName)
                Button("取消", role: .cancel) {}
                Button("存储", action: saveFolder).disabled(folderName.nilIfBlank == nil)
            }
            .confirmationDialog(confirmation?.title ?? "", isPresented: Binding(get: { confirmation != nil }, set: { if !$0 { confirmation = nil } }),
                                titleVisibility: .visible, presenting: confirmation) { pending in
                Button(pending.buttonTitle, role: .destructive) { confirm(pending) }
                Button("取消", role: .cancel) {}.keyboardShortcut(.defaultAction)
            } message: { pending in Text(pending.message) }
            .alert("操作未完成", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
                Button("好", role: .cancel) {}
            } message: { Text(MacLocalization.text(failure ?? "")) }
            .alert("无法更改置顶状态", isPresented: $favoriteError) { Button("好", role: .cancel) {} }
            .overlay(alignment: .bottom) {
                ZStack { feedbackView }
                    .animation(VaultMotion.toastAnimation(reduceMotion: reduceMotion), value: feedback?.id)
            }
            .task(id: feedback?.id) {
                guard let notice = feedback else { return }
                do { try await Task.sleep(until: notice.expires, clock: .continuous) } catch { return }
                if feedback?.id == notice.id { feedback = nil }
            }
            .task(id: copyReceipt?.token) {
                guard let token = copyReceipt?.token else { return }
                do { try await Task.sleep(for: .milliseconds(1600)) } catch { return }
                if copyReceipt?.token == token { copyReceipt = nil }
            }
            .task {
                await reloadVault()
                guard !Task.isCancelled, syncModel.lastSync == nil else { return }
                await syncModel.sync()
            }
            .task(id: syncModel.lastSync) {
                guard let last = syncModel.lastSync, last.timeIntervalSinceNow >= -2 else { recentSync = false; return }
                recentSync = true
                do { try await Task.sleep(for: .seconds(2)); recentSync = false } catch {}
            }
            .onChange(of: dataRevision) { Task { await reloadVault() } }
            .onChange(of: syncModel.syncAccess?.backgroundOutboxRevision) { Task { await syncModel.refreshOutbox() } }
            .onChange(of: destination) { _, next in
                searchText = ""
                showingItemInfo = false
                if next == .generator { detailSearchRequested = false; detailSearchFocused = false }
                normalizeSelection()
            }
            .onChange(of: searchText) { _, _ in normalizeSelection() }
            .onChange(of: selectedID) { showingItemInfo = false }
            .onChange(of: allowsDetailInteraction) { _, allowed in
                if !allowed { showingItemInfo = false }
            }
            .onChange(of: showsQuickCopyActions) { _, enabled in
                if !enabled { quickCopyTask?.cancel(); copyReceipt = nil }
            }
            .task(id: destination == .authenticator) {
                guard destination == .authenticator else { return }
                while !Task.isCancelled {
                    let now = Date.now
                    codeClock.date = now
                    let remaining = 1 - now.timeIntervalSince1970.truncatingRemainder(dividingBy: 1)
                    do { try await Task.sleep(for: .seconds(remaining)) } catch { return }
                }
            }
            .onDisappear {
                detailSearchRequested = false
                detailSearchFocused = false
                operationTask?.cancel()
                quickCopyTask?.cancel()
                copyReceipt = nil
                snapshotRevealed = false
                entries = []
                observedSends = nil
                listModel.clearDecryptedItems()
            }
    }

    private func selectDestination(_ next: MacDestination) {
        guard destination != next else { return }
        detailSearchRequested = false
        detailSearchFocused = false
        MacToolbarFocusGuard.endToolbarEditing()
        destination = next
    }

    @ToolbarContentBuilder private var sendToolbar: some ToolbarContent {
        ToolbarSpacer(.flexible, placement: .primaryAction)
        ToolbarItem(placement: .primaryAction) {
            MacDetailToolbarSearchField(text: $searchText, focusRequested: $detailSearchRequested,
                                        isFocused: $detailSearchFocused, prompt: searchPrompt)
                .frame(minWidth: MacDetailToolbarLayout.minimumSearchWidth,
                       idealWidth: MacDetailToolbarLayout.preferredSearchWidth,
                       maxWidth: MacDetailToolbarLayout.preferredSearchWidth)
                .frame(height: MacDetailToolbarLayout.buttonSize)
                .glassStyle()
        }
        .sharedBackgroundVisibility(.hidden)
    }

    @ViewBuilder private var layout: some View {
        if destination.hasList {
            let cipher = detailItem
            NavigationSplitView(columnVisibility: $columns) {
                sidebar
            } content: {
                listColumn
                    .frame(minWidth: 245, idealWidth: 300)
                    .navigationSplitViewColumnWidth(min: 245, ideal: 300, max: 390)
                    .navigationTitle(title)
                    .toolbar(removing: .title)
                    .toolbar { listToolbar }
            } detail: {
                detailColumn(for: cipher)
                    .macVaultSnapshotReveal(snapshotRevealed)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .onGeometryChange(for: CGFloat.self) { geometry in
                        MacDetailToolbarLayout.itemWidth(for: geometry.size.width)
                    } action: { detailToolbarWidth = $0 }
                    .navigationSplitViewColumnWidth(min: MacDetailToolbarLayout.minimumColumnWidth, ideal: 720)
                    .toolbar { detailToolbar(for: cipher) }
            }
        } else {
            NavigationSplitView(columnVisibility: $columns) {
                sidebar
            } detail: {
                if destination == .send {
                    MacSendView(vault: vault, showComposer: $showingNewSend,
                                query: SendWorkspaceSelection.scopedQuery($searchText) { destination == .send },
                                onCountChange: { count in
                                    if destination == .send { observedSends = (syncModel.syncAttempt, count) }
                                }, dataRevision: dataRevision, syncAccess: syncModel.syncAccess)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                        .navigationTitle("Send")
                        .toolbar { sendToolbar }
                } else {
                    MacGeneratorView(model: generatorModel).navigationTitle("生成器")
                }
            }
            .navigationTitle(title)
        }
    }

    @ToolbarContentBuilder private var listToolbar: some ToolbarContent {
        ToolbarItem(placement: .navigation) {
            Text(title)
                .font(.system(size: 15, weight: .semibold))
                .lineLimit(1)
                .frame(maxWidth: 132, alignment: .leading)
                .accessibilityAddTraits(.isHeader)
                .accessibilityIdentifier("mac.workspace.category")
        }
        .sharedBackgroundVisibility(.hidden)
        ToolbarSpacer(.flexible, placement: .primaryAction)
        ToolbarItemGroup(placement: .primaryAction) {
            if destination != .authenticator && destination != .trash {
                Menu {
                    Picker("Sort order", selection: $sort) {
                        ForEach(MacItemSort.allCases, id: \.self) { order in
                            Text(order.title(locale: locale)).tag(order)
                        }
                    }
                } label: {
                    Label("Sort order", systemImage: "arrow.up.arrow.down")
                }
                .menuIndicator(.hidden)
                .help(Text(MacLocalization.format("Sort order: %@", sort.title(locale: locale), locale: locale)))
                .accessibilityIdentifier("mac.workspace.sort")
            }
            if destination == .trash {
                Button("清空回收站…", systemImage: "trash.slash", role: .destructive, action: emptyTrash)
                    .help("清空回收站…")
                    .disabled(!listModel.canPresentCounts || changing || !listModel.trashedItems.contains { $0.id != nil })
            } else if !destination.isHiddenCollection {
                Button(destination == .authenticator ? "新建验证码" : "新建条目", systemImage: "plus", action: newItem)
                    .help(destination == .authenticator ? "新建带验证码的登录条目" : "新建条目")
                    .accessibilityIdentifier("mac.workspace.new-item")
            }
        }
    }

    @ToolbarContentBuilder private func detailToolbar(for cipher: PlaintextCipher?) -> some ToolbarContent {
        ToolbarSpacer(.flexible, placement: .primaryAction)
        // Install the whole row once, outside the selected item's identity and reveal animation.
        ToolbarItem(placement: .primaryAction) {
            HStack(spacing: MacDetailToolbarLayout.spacing) {
                HStack(spacing: MacDetailToolbarLayout.spacing) {
                    if let cipher { detailToolbarActions(for: cipher) }
                }
                // Leave the native search field in place when the selection is cleared.
                .frame(width: MacDetailToolbarLayout.actionsWidth, alignment: .trailing)
                MacDetailToolbarSearchField(text: $searchText, focusRequested: $detailSearchRequested,
                                            isFocused: $detailSearchFocused, prompt: searchPrompt)
                    .frame(minWidth: MacDetailToolbarLayout.minimumSearchWidth, idealWidth: MacDetailToolbarLayout.preferredSearchWidth,
                           maxWidth: MacDetailToolbarLayout.preferredSearchWidth)
                    .frame(height: MacDetailToolbarLayout.buttonSize)
                    .glassStyle()
            }
            .labelStyle(.iconOnly)
            .buttonStyle(MacDetailToolbarButtonStyle())
            .accessibilityElement(children: .contain)
            // Cap the whole item to the detail column; let the toolbar compress the field within that cap.
            .frame(minWidth: MacDetailToolbarLayout.minimumItemWidth, idealWidth: detailToolbarWidth,
                   maxWidth: detailToolbarWidth)
            .animation(nil, value: detailToolbarWidth)
        }
        .sharedBackgroundVisibility(.hidden)
    }

    @ViewBuilder private func detailToolbarActions(for cipher: PlaintextCipher) -> some View {
        let showsChanges = !destination.isHiddenCollection
        let canChange = canChangeDetailItem(cipher)
        if showsChanges {
            Button("编辑条目", systemImage: "pencil") { sheet = .edit(cipher) }
                .help("编辑条目")
                .accessibilityIdentifier("mac.detail.edit")
                .disabled(!canChange)
                .glassStyle(in: Circle())
        }
        HStack(spacing: 0) {
            if showsChanges {
                Button("归档", systemImage: "archivebox") { change(cipher, action: .archive) }
                    .help("归档")
                    .accessibilityIdentifier("mac.detail.archive")
                    .disabled(!canChange)
                Button("移到回收站", systemImage: "trash") { change(cipher, action: .trash) }
                    .help("移到回收站")
                    .accessibilityIdentifier("mac.detail.trash")
                    .disabled(!canChange)
            }
            let folderName = listModel.folders.first { $0.id == cipher.folderID }?.name
            MacItemInfoButton(cipher: cipher, folderName: folderName, showingInfo: $showingItemInfo)
                .disabled(!allowsDetailInteraction)
        }
        .glassStyle()
    }

    private var sidebar: some View {
        MacSidebarView(selection: Binding(get: { destination }, set: { selectDestination($0) }),
                       counts: counts, folders: listModel.folders,
                       onNewFolder: { editFolder(nil) }, onRenameFolder: editFolder) { folder in
            let allItems = listModel.items + listModel.archivedItems + listModel.trashedItems
            confirmation = .folder(id: folder.id, count: allItems.count { $0.folderID == folder.id })
        }
        .navigationSplitViewColumnWidth(min: 180, ideal: 248, max: 300)
    }

    @ViewBuilder private var listColumn: some View {
        if destination == .authenticator {
            MacAuthenticatorListView(entries: listModel.canShowMacSnapshot ? visibleEntries : [], clock: codeClock,
                                     model: listModel, selection: userSelection, isFiltering: !query.isEmpty,
                                     onRetry: retryRead, snapshotRevealed: snapshotRevealed)
        } else {
            MacItemListView(items: listModel.canShowMacSnapshot ? visibleItems : [], model: listModel,
                            isSearching: !query.isEmpty, destination: destination, selection: userSelection,
                            onRetry: retryRead, snapshotRevealed: snapshotRevealed,
                            onQuickCopy: quickCopyAction, copyReceipt: copyReceipt)
                .safeAreaInset(edge: .bottom, spacing: 0) {
                    if !syncSubtitle.isEmpty {
                        Text(syncSubtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 6)
                            .background(.bar)
                    }
                }
        }
    }

    private func emptyTrash() {
        confirmation = .empty(TrashRemovalBatch(ids: listModel.trashedItems.compactMap(\.id)))
    }

    @ViewBuilder private func detailColumn(for cipher: PlaintextCipher?) -> some View {
        if !listModel.canShowMacSnapshot {
            Color.clear.accessibilityHidden(true)
        } else if destination == .authenticator, let entry = visibleEntries.first(where: { $0.id == selectedID }) {
            MacAuthenticatorDetailView(entry: entry, clock: codeClock, onCopy: {
                if let id = entry.cipher.id { Task { await vault.recordUse(id: id) } }
            }) {
                selectDestination(.all)
                selectedID = entry.id
            }.id(entry.id)
        } else if let cipher {
            if destination.isHiddenCollection {
                hiddenDetail(cipher)
            } else {
                let canChange = canChangeDetailItem(cipher)
                MacItemDetailView(cipher: cipher, vault: vault, allowsInteraction: allowsDetailInteraction,
                                  showingInfo: showingItemInfo, onEdit: canChange ? { sheet = .edit(cipher) } : nil,
                                  onInfo: allowsDetailInteraction ? { showingItemInfo.toggle() } : nil,
                                  onToggleFavorite: canChange ? { toggleFavorite(cipher) } : nil)
                    .id(cipher.macStableID)
            }
        } else if destination.isHiddenCollection && query.isEmpty && visibleItems.isEmpty {
            ContentUnavailableView(destination == .trash ? "回收站是空的" : "没有归档的条目", systemImage: destination.systemImage,
                                   description: Text(destination == .trash ? "移到回收站的条目会显示在这里。" : "归档的条目会显示在这里。"))
        } else {
            ContentUnavailableView(destination == .authenticator ? "选择验证码" : "未选择条目", systemImage: destination.systemImage,
                                   description: Text("从列表中选择一个条目以查看详情。"))
        }
    }

    private func hiddenDetail(_ cipher: PlaintextCipher) -> some View {
        let isTrashed = destination == .trash
        let date = isTrashed ? cipher.deletedDate : cipher.archivedDate
        return MacDetailColumn(layout: .item) {
            MacItemDetailHeader(cipher: cipher)
            VStack(alignment: .leading, spacing: 14) {
                hiddenActions(cipher, date: date)
                hiddenFields(cipher)
            }
        }
        .privacySensitive()
        .id(cipher.macStableID)
    }

    @ViewBuilder private func hiddenFields(_ cipher: PlaintextCipher) -> some View {
        let username = cipher.login?.username?.nilIfBlank
        let hasPassword = cipher.login?.password?.isEmpty == false
        let website = cipher.login?.uris.first.flatMap { macWebsiteURL($0.uri)?.host }
        let otherValue = cipher.login == nil ? cipher.macSubtitle(in: locale) : nil
        if username != nil || hasPassword || website != nil || otherValue != nil {
            MacDetailCard {
                VStack(alignment: .leading, spacing: 0) {
                    if let username { MacDetailRow("用户名") { Text(username) } }
                    if hasPassword {
                        if username != nil { Divider().padding(.leading, 16) }
                        MacDetailRow("密码") { Text("••••••••").font(.body.monospaced()) }
                    }
                    if let website {
                        if username != nil || hasPassword { Divider().padding(.leading, 16) }
                        MacDetailRow("网站") { Text(website) }
                    }
                    if let otherValue { MacDetailRow("Preview") { Text(otherValue) } }
                }
            }
        }
    }

    private func hiddenActions(_ cipher: PlaintextCipher, date: Date?) -> some View {
        MacDetailCard {
            HStack {
                VStack(alignment: .leading, spacing: 3) {
                    Label(destination == .trash ? "此条目在回收站中" : "此条目已归档", systemImage: destination.systemImage)
                    if let date {
                        Text(MacLocalization.hiddenItemDate(date, trashed: destination == .trash, locale: locale))
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
                Spacer()
                if destination == .trash {
                    Button("永久删除…", role: .destructive) {
                        if let id = cipher.id { confirmation = .item(id: id) }
                    }
                }
                Button(destination == .trash ? "恢复" : "取消归档") { change(cipher, action: destination == .trash ? .restore : .unarchive) }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(destination == .trash && !detailSearchFocused && !hasPresentedDialog ? .defaultAction : nil)
            }
            .frame(minHeight: 52)
            .padding(.horizontal, 12)
        }
        .disabled(changing || cipher.id == nil || !listModel.canPresentCounts)
    }

    @ViewBuilder private func sheetContent(_ sheet: WorkspaceSheet) -> some View {
        switch sheet {
        case .item(let origin):
            MacItemEditView(vault: vault, initialType: origin.initialType, initialFolderID: origin.folderID,
                            requiresCode: origin == .authenticator) { id in
                self.sheet = nil
                Task {
                    await reloadVault()
                    if origin == .authenticator {
                        selectDestination(.authenticator)
                        if !visibleEntries.contains(where: { $0.id == id }) { searchText = "" }
                    } else {
                        searchText = ""
                        if !visibleItems.contains(where: { $0.id == id }) { selectDestination(.all) }
                    }
                    selectedID = id
                }
            }
        case .edit(let cipher):
            MacItemEditView(vault: vault, existing: cipher) { _ in Task { await reloadVault() } }
        case .transfer(let mode):
            VaultTransferView(mode: mode, auth: auth, vault: vault, personalItemCount: personalItemCount, onImported: reloadVault)
        }
    }

    private var actions: MacWorkspaceActions {
        MacWorkspaceActions(
            newItemTitle: MacLocalization.text(destination == .authenticator ? "New verification code…" : "New item…"),
            newItem: newItem, newFolder: { editFolder(nil) },
            newSend: { selectDestination(.send); showingNewSend = true },
            showImport: { sheet = .transfer(.importItems) }, showExport: { sheet = .transfer(.exportItems) },
            search: openSearch, sync: MacWorkspaceActions.sync(using: syncModel) { failure = $0 },
            archive: selectionAction(.archive), trash: selectionAction(.trash),
            lock: lock
        )
    }

    private func newItem() { sheet = .item(destination) }

    private var canQuickCopy: Bool {
        showsQuickCopyActions && workspaceLease != nil && !destination.isHiddenCollection && destination != .authenticator
            && destination.hasList && listModel.canShowMacSnapshot && allowsDetailInteraction
    }

    private var quickCopyAction: ((String, MacQuickCopyField) -> Void)? {
        guard canQuickCopy else { return nil }
        return { id, field in quickCopy(id: id, field: field) }
    }

    private func quickCopy(id: String, field: MacQuickCopyField) {
        guard canQuickCopy, let workspaceLease else { return }
        quickCopyTask?.cancel()
        copyReceipt = nil
        let window = NSApplication.shared.keyWindow
        quickCopyTask = Task { [weak window] in
            guard await auth.transferSession() == workspaceLease, !Task.isCancelled,
                  let latest = try? await vault.cipher(id: id), latest.id == id,
                  await auth.transferSession() == workspaceLease, !Task.isCancelled,
                  canQuickCopy, listModel.items.contains(where: { $0.id == id }),
                  destination.matches(latest), latest.matchesMacSearch(query, in: destination),
                  let value = field.value(in: latest), writeQuickCopy(value, window) else { return }
            copyReceipt = MacQuickCopyReceipt(itemID: id, field: field)
            AccessibilityNotification.Announcement(MacLocalization.text("Copied", locale: locale)).post()
        }
    }

    private func openSearch() {
        if destination == .generator { selectDestination(.all) }
        detailSearchRequested = true
    }

    private func toggleFavorite(_ cipher: PlaintextCipher) {
        guard let id = changeableDetailID(cipher) else { return }
        updatingFavorites.insert(id)
        Task {
            defer { updatingFavorites.remove(id) }
            do {
                var updated = try await vault.cipher(id: id)
                updated.favorite.toggle()
                try await vault.updateCipher(id: id, updated)
                Task { await reloadVault() }
            } catch { favoriteError = true }
        }
    }

    private func selectionAction(_ action: ItemChange) -> (() -> Void)? {
        guard listModel.canPresentCounts, !changing, !destination.isHiddenCollection, let selectedCipher else { return nil }
        return { change(selectedCipher, action: action) }
    }

    private func editFolder(_ folder: PlaintextFolder?) {
        folderID = folder?.id
        folderName = folder?.name ?? ""
        editingFolder = true
    }

    private func saveFolder() {
        guard let name = folderName.nilIfBlank else { return }
        let existing = folderID
        perform {
            if let existing {
                try await vault.renameFolder(id: existing, name: name)
            } else {
                let id = try await vault.createFolder(name: name)
                selectDestination(.folder(id))
            }
        }
    }

    private func change(_ cipher: PlaintextCipher, action: ItemChange) {
        guard let id = cipher.id else { return }
        change(id: id, action: action)
    }

    private func change(id: String, action: ItemChange) {
        perform {
            switch action {
            case .trash: try await vault.trashCipher(id: id)
            case .restore: try await vault.restoreCipher(id: id)
            case .archive: try await vault.archiveCipher(id: id)
            case .unarchive: try await vault.unarchiveCipher(id: id)
            }
            feedback = OperationFeedback(message: action.message, undoID: id, undo: action.undo)
        }
    }

    private func confirm(_ pending: Confirmation) {
        perform {
            let message: String
            switch pending {
            case .item(let id):
                let count = try await TrashRemovalBatch(ids: [id]).perform { try await vault.permanentlyDeleteCipher(id: $0) }
                message = MacLocalization.trashReceipt(count)
            case .empty(let removal):
                let count = try await removal.perform { try await vault.permanentlyDeleteCipher(id: $0) }
                message = MacLocalization.trashReceipt(count)
            case .folder(let id, _):
                try await vault.deleteFolder(id: id)
                if destination == .folder(id) { selectDestination(.unfiled) }
                message = MacLocalization.text("Folder deleted")
            }
            feedback = OperationFeedback(message: message)
        }
    }

    private func perform(_ operation: @escaping @MainActor () async throws -> Void) {
        guard !changing else { return }
        changing = true
        feedback = nil
        operationTask = Task {
            defer { changing = false; operationTask = nil }
            do { try await operation() }
            catch is CancellationError { return }
            catch let incomplete as TrashRemovalBatch.Failure { failure = MacLocalization.trashFailure(incomplete) }
            catch { failure = "请检查服务器连接，完成同步后再试。" }
            guard !Task.isCancelled else { return }
            await reloadVault()
        }
    }

    @ViewBuilder private var feedbackView: some View {
        if let feedback {
            HStack {
                Text(feedback.message)
                if let action = feedback.undo, let id = feedback.undoID {
                    Button("撤销") {
                        guard self.feedback?.id == feedback.id, .now < feedback.expires else { return }
                        change(id: id, action: action)
                    }
                    .disabled(changing)
                }
            }
            .padding(.horizontal, 14).padding(.vertical, 8)
            .glassStyle(in: Capsule()).padding(.bottom, 20)
            .accessibilityElement(children: .contain)
            .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            .onChange(of: feedback.id, initial: true) { AccessibilityNotification.Announcement(feedback.message).post() }
        }
    }

    private func lock() {
        guard !locking else { return }
        locking = true
        detailSearchRequested = false
        detailSearchFocused = false
        quickCopyTask?.cancel()
        MacToolbarFocusGuard.endEditingBeforeLock()
        Task {
            await onLock()
            locking = false
        }
    }

    private func retryRead() {
        Task { await reloadVault() }
    }

    private func reloadVault() async {
        await listModel.load {
            guard listModel.canShowMacSnapshot else {
                entries = []
                selectedID = nil
                observedSends = nil
                return
            }
            let refreshedEntries = MacTOTPEntry.entries(from: listModel.items)
            if entries != refreshedEntries { entries = refreshedEntries }
            if let id = destination.folderID, !listModel.folders.contains(where: { $0.id == id }) {
                selectDestination(.all)
            }
            normalizeSelection()
            if !snapshotRevealed { snapshotRevealed = true }
        }
        guard !Task.isCancelled else { return }
        await syncModel.refreshOutbox()
    }

    private func normalizeSelection() {
        let ids = destination == .authenticator ? visibleEntries.map(\.id) : visibleItems.map(\.macStableID)
        if !ids.contains(where: { $0 == selectedID }) { selectedID = ids.first }
    }

    private var userSelection: Binding<String?> {
        Binding(get: { selectedID }, set: { selection in
            selectedID = selection
            guard let selection, !destination.isHiddenCollection,
                  listModel.items.contains(where: { $0.id == selection }) else { return }
            Task { await vault.recordUse(id: selection) }
        })
    }
}

private enum WorkspaceSheet: Identifiable {
    case item(MacDestination), edit(PlaintextCipher), transfer(VaultTransferMode)

    var id: String {
        switch self {
        case .item: "new"
        case .edit(let cipher): "edit-\(cipher.macStableID)"
        case .transfer(.importItems): "import"
        case .transfer(.exportItems): "export"
        }
    }
}

private enum ItemChange {
    case trash, restore, archive, unarchive

    var message: String {
        let key = switch self {
        case .trash: "已移到回收站"
        case .restore: "已恢复条目"
        case .archive: "已归档"
        case .unarchive: "已取消归档"
        }
        return MacLocalization.text(key)
    }

    var undo: ItemChange? {
        switch self {
        case .trash: .restore
        case .archive: .unarchive
        default: nil
        }
    }
}

private struct OperationFeedback: Identifiable {
    let id = UUID()
    let expires = ContinuousClock.now.advanced(by: .seconds(4))
    let message: String
    var undoID: String?
    var undo: ItemChange?
}

private enum Confirmation {
    case item(id: String), empty(TrashRemovalBatch), folder(id: String, count: Int)

    var title: String {
        switch self {
        case .item: MacLocalization.text("永久删除这个条目？")
        case .empty(let removal): MacLocalization.format("永久删除回收站中的 %lld 个条目？", removal.ids.count)
        case .folder: MacLocalization.text("删除这个文件夹？")
        }
    }

    var message: String {
        switch self {
        case .folder(_, let count): MacLocalization.format("其中 %lld 个条目将移到“无文件夹”，条目不会被删除。", count)
        case .item, .empty: MacLocalization.text(TrashRemovalBatch.confirmationMessage)
        }
    }

    var buttonTitle: String {
        switch self {
        case .folder: MacLocalization.text("删除文件夹")
        case .item, .empty: MacLocalization.text("永久删除")
        }
    }
}
