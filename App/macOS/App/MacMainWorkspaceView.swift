import AppKit
import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - 3-Column Native macOS Workspace (§7.4)

struct MacMainWorkspaceView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.layoutDirection) private var layoutDirection
    @Bindable var appState: MacAppState
    let account: AccountInfo
    var isFrostingForLock: Bool = false
    var animateEntrance: Bool = true

    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var hasEntered: Bool = false
    @State private var isConfirmingEmptyTrash: Bool = false
    @State private var pendingPermanentDeleteID: String?

    var body: some View {
        let isWorkspaceOnly = appState.sidebarSelection?.isWorkspaceOnly == true
        let isBlurred = (!hasEntered || isFrostingForLock) && !reduceMotion && !reduceTransparency
        let showFrostScrim = !hasEntered || isFrostingForLock
        let sidebarEntryOffset: CGFloat = layoutDirection == .rightToLeft ? 18 : -18
        @Bindable var vaultListModel = appState.vaultListModel

        Group {
            if isWorkspaceOnly {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, account: account)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                        .offset(x: (hasEntered || reduceMotion) ? 0 : sidebarEntryOffset)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration),
                            value: hasEntered
                        )
                } detail: {
                    MacVaultDetailColumnView(
                        appState: appState,
                        account: account,
                        pendingPermanentDeleteID: $pendingPermanentDeleteID
                    )
                        .navigationSplitViewColumnWidth(min: 540, ideal: 960)
                        .offset(y: (hasEntered || reduceMotion) ? 0 : 10)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration)
                                .delay(reduceMotion ? 0 : VaultMotion.macColumnStaggerStep),
                            value: hasEntered
                        )
                }
            } else {
                NavigationSplitView(columnVisibility: $columnVisibility) {
                    MacSidebarColumnView(appState: appState, account: account)
                        .navigationSplitViewColumnWidth(min: 232, ideal: 260, max: 310)
                        .offset(x: (hasEntered || reduceMotion) ? 0 : sidebarEntryOffset)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration),
                            value: hasEntered
                        )
                } content: {
                    MacVaultListColumnView(
                        appState: appState,
                        account: account,
                        isConfirmingEmptyTrash: $isConfirmingEmptyTrash,
                        pendingPermanentDeleteID: $pendingPermanentDeleteID
                    )
                        .navigationSplitViewColumnWidth(min: 270, ideal: 300, max: 420)
                        .offset(y: (hasEntered || reduceMotion) ? 0 : 10)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration)
                                .delay(reduceMotion ? 0 : VaultMotion.macColumnStaggerStep),
                            value: hasEntered
                        )
                } detail: {
                    MacVaultDetailColumnView(
                        appState: appState,
                        account: account,
                        pendingPermanentDeleteID: $pendingPermanentDeleteID
                    )
                        .navigationSplitViewColumnWidth(min: 420, ideal: 620)
                        .searchable(
                            text: $vaultListModel.searchQuery,
                            isPresented: $appState.isSearchPresented,
                            placement: .toolbar,
                            prompt: Text("Search")
                        )
                        .offset(y: (hasEntered || reduceMotion) ? 0 : 10)
                        .opacity(hasEntered ? 1 : 0)
                        .animation(
                            VaultMotion.smooth(reduceMotion: reduceMotion, duration: VaultMotion.macColumnEnterDuration)
                                .delay(reduceMotion ? 0 : VaultMotion.macColumnStaggerStep * 2),
                            value: hasEntered
                        )
                }
            }
        }
        .modifier(ConditionalBlurModifier(radius: isBlurred ? 12 : 0))
        .overlay {
            if showFrostScrim {
                Color(nsColor: .windowBackgroundColor)
                    .opacity(reduceTransparency ? 1.0 : 0.46)
                    .ignoresSafeArea()
                    .allowsHitTesting(false)
            }
        }
        .animation(VaultMotion.macFrost(isLocked: false, reduceMotion: reduceMotion), value: hasEntered)
        .animation(VaultMotion.macFrost(isLocked: true, reduceMotion: reduceMotion), value: isFrostingForLock)
        .onAppear {
            if !animateEntrance {
                var tx = Transaction()
                tx.disablesAnimations = true
                withTransaction(tx) {
                    hasEntered = true
                }
            } else {
                hasEntered = true
            }
        }
        .overlay(alignment: .bottom) {
            MacWorkspaceToastOverlay(appState: appState, account: account)
        }
        // New / Edit Item Sheet: Fixed height 614pt per §7.5 & §9.6 #6
        .sheet(item: Binding(
            get: { appState.activeEditModel.map(EditSheetToken.init) },
            set: { token in
                if token == nil {
                    appState.dismissEditSheet()
                }
            }
        )) { token in
            ItemEditSheet(
                viewModel: token.viewModel,
                accountID: account.id,
                folders: appState.vaultListModel.folders,
                onSaved: { savedSummary in
                    appState.dismissEditSheet()
                    appState.vaultListModel.selectedCipherID = savedSummary.id
                    if appState.sidebarSelection?.isWorkspaceOnly == true {
                        appState.sidebarSelection = .allItems
                    }
                    Task {
                        await appState.vaultListModel.load(accountID: account.id)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        await appState.itemDetailModel.load(
                            accountID: account.id,
                            cipherID: savedSummary.id
                        )
                    }
                },
                onCancel: {
                    appState.dismissEditSheet()
                }
            )
            .onDisappear {
                token.viewModel.clear()
            }
            .frame(width: 560, height: 614)
        }
        // Dedicated Import / Export modal sheet (§7.10)
        .sheet(item: $appState.transferSheetMode) { mode in
            NavigationStack {
                TransferScreen(
                    viewModel: appState.transferModel,
                    accountID: account.id,
                    folders: appState.vaultListModel.folders,
                    lockedMode: mode == .importVault ? .importVault : .exportVault,
                    accountEmail: account.email,
                    itemCount: appState.vaultListModel.totalActiveCount
                )
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("Close") {
                            appState.transferSheetMode = nil
                        }
                        .keyboardShortcut(.cancelAction)
                    }
                }
            }
            .frame(width: 560, height: mode == .importVault ? 300 : 440)
        }
        .alert("New Folder", isPresented: $appState.isPresentingNewFolderAlert) {
            TextField("Folder name", text: $appState.newFolderName)
            Button("Save") {
                let name = appState.newFolderName
                appState.newFolderName = ""
                Task {
                    _ = try? await appState.vaultListModel.createFolder(
                        accountID: account.id,
                        name: name
                    )
                }
            }
            .disabled(appState.newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                appState.newFolderName = ""
            }
        }
        .alert(
            "Rename Folder",
            isPresented: Binding(
                get: { appState.renamingFolder != nil },
                set: { presented in
                    if !presented {
                        appState.renamingFolder = nil
                        appState.renameFolderName = ""
                    }
                }
            )
        ) {
            TextField("Folder name", text: $appState.renameFolderName)
            Button("Save") {
                guard let folder = appState.renamingFolder else { return }
                let updatedName = appState.renameFolderName
                appState.renamingFolder = nil
                appState.renameFolderName = ""
                Task {
                    _ = try? await appState.vaultListModel.renameFolder(
                        accountID: account.id,
                        folderID: folder.id,
                        name: updatedName
                    )
                }
            }
            .disabled(appState.renameFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            Button("Cancel", role: .cancel) {
                appState.renamingFolder = nil
                appState.renameFolderName = ""
            }
        }
        .alert(
            appState.deletingFolder.map { Text("Delete \"\($0.name)\"?") } ?? Text("Delete Folder?"),
            isPresented: Binding(
                get: { appState.deletingFolder != nil },
                set: { if !$0 { appState.deletingFolder = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) {
                appState.deletingFolder = nil
            }
            Button("Delete Folder", role: .destructive) {
                guard let folder = appState.deletingFolder else { return }
                appState.deletingFolder = nil
                Task {
                    try? await appState.vaultListModel.deleteFolder(accountID: account.id, folderID: folder.id)
                    if appState.sidebarSelection == .folder(folder.id) {
                        appState.sidebarSelection = .allItems
                    }
                }
            }
        } message: {
            if let folder = appState.deletingFolder {
                Text("The \(folder.itemCount) item(s) in this folder will not be deleted and will move to Unfiled.")
            }
        }
        .alert("Empty Trash?", isPresented: $isConfirmingEmptyTrash) {
            Button("Cancel", role: .cancel) {}
            Button("Empty Trash", role: .destructive) {
                Task {
                    do {
                        _ = try await appState.vaultListModel.emptyTrash(accountID: account.id)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        appState.showResultToast(appState.localized("Trash emptied"))
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }
        } message: {
            Text("All trashed items will be permanently destroyed and cannot be recovered.")
        }
        .alert(
            "Delete Permanently?",
            isPresented: Binding(
                get: { pendingPermanentDeleteID != nil },
                set: { if !$0 { pendingPermanentDeleteID = nil } }
            )
        ) {
            Button("Cancel", role: .cancel) {
                pendingPermanentDeleteID = nil
            }
            Button("Delete Permanently", role: .destructive) {
                guard let targetID = pendingPermanentDeleteID else { return }
                pendingPermanentDeleteID = nil
                Task {
                    do {
                        try await appState.vaultListModel.permanentlyDeleteCipher(accountID: account.id, cipherID: targetID)
                        await appState.refreshRecentActiveSummaries(accountID: account.id)
                        if appState.itemDetailModel.cipherID == targetID {
                            appState.itemDetailModel.clear()
                        }
                        appState.showResultToast(appState.localized("Deleted permanently"))
                    } catch {
                        appState.showResultToast(error.localizedDescription)
                    }
                }
            }
        } message: {
            Text("This item will be permanently destroyed and cannot be recovered.")
        }
        .onChange(of: appState.sidebarSelection) { _, newValue in
            guard let destination = newValue else { return }
            Task {
                await appState.applySidebarSelection(destination, accountID: account.id)
            }
        }
        .task(id: "\(account.id)::\(appState.vaultListModel.searchQuery)") {
            let trimmed = appState.vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                await appState.vaultListModel.restoreCachedSnapshotIfAvailable(accountID: account.id)
                return
            }
            try? await Task.sleep(for: .milliseconds(120))
            guard !Task.isCancelled else { return }
            await appState.vaultListModel.search(accountID: account.id)
        }
        .task(id: account.id) {
            await appState.applySidebarSelection(appState.sidebarSelection ?? .allItems, accountID: account.id)
        }
    }
}

/// Applies `.blur(radius:)` only when non-zero so resting views avoid an offscreen compositing pass.
private struct ConditionalBlurModifier: ViewModifier {
    let radius: CGFloat

    func body(content: Content) -> some View {
        if radius > 0 {
            content.blur(radius: radius)
        } else {
            content
        }
    }
}

/// Isolated toast / undo banner overlay so transient feedback never re-evaluates workspace columns.
private struct MacWorkspaceToastOverlay: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let appState: MacAppState
    let account: AccountInfo

    var body: some View {
        Group {
            if let resultToast = appState.resultToastMessage {
                VaultToastBanner(message: resultToast) {
                    appState.resultToastMessage = nil
                }
                .id(resultToast)
                .padding(.bottom, 24)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
            } else if let banner = appState.vaultListModel.undoBanner {
                VaultToastBanner(
                    message: appState.undoBannerMessage(banner.kind),
                    undoTitle: appState.localized("Undo"),
                    onUndo: {
                        Task {
                            try? await appState.vaultListModel.performUndo(accountID: account.id)
                            await appState.refreshRecentActiveSummaries(accountID: account.id)
                        }
                    },
                    onDismiss: {
                        appState.vaultListModel.dismissUndoBanner()
                    }
                )
                .id(banner.id)
                .padding(.bottom, 24)
                .transition(VaultMotion.toastTransition(reduceMotion: reduceMotion))
                .task(id: banner.id) {
                    let duration: Duration = VaultAccessibility.isVoiceOverRunning
                        ? .seconds(12)
                        : VaultMotion.undoToastDuration
                    try? await Task.sleep(for: duration)
                    guard !Task.isCancelled else { return }
                    if appState.vaultListModel.undoBanner?.id == banner.id {
                        appState.vaultListModel.dismissUndoBanner()
                    }
                }
            }
        }
        .onChange(of: appState.vaultListModel.undoBanner?.id) { _, newBannerID in
            if newBannerID != nil {
                appState.resultToastMessage = nil
            }
        }
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: appState.vaultListModel.undoBanner?.id)
        .animation(VaultMotion.feedback(reduceMotion: reduceMotion), value: appState.resultToastMessage)
    }
}

// MARK: Sidebar Column (§1.1 #10, §7)

private struct MacSidebarColumnView: View {
    @Environment(\.openSettings) private var openSettings
    @Bindable var appState: MacAppState
    let account: AccountInfo

    var body: some View {
        VStack(spacing: 0) {
            List(selection: $appState.sidebarSelection) {
                Section {
                    Label("All Items", systemImage: "tray.full.fill")
                        .badge(appState.vaultListModel.totalActiveCount)
                        .tag(MacSidebarDestination.allItems)

                    Label {
                        Text("Pinned")
                    } icon: {
                        Image(systemName: "star.fill")
                            .foregroundStyle(VaultTokens.Colors.pinned)
                    }
                    .badge(appState.vaultListModel.pinnedCount)
                    .tag(MacSidebarDestination.favorites)

                    Label("Codes", systemImage: "clock.badge.checkmark.fill")
                        .badge(appState.vaultListModel.codesCount)
                        .tag(MacSidebarDestination.codes)
                }

                Section("Types") {
                    ForEach([CipherType.login, .card, .identity, .secureNote, .sshKey], id: \.self) { cipherType in
                        Label(cipherType.macDisplayTitle, systemImage: cipherType.macSystemImage)
                            .badge(appState.vaultListModel.count(for: cipherType))
                            .tag(MacSidebarDestination.type(cipherType))
                    }
                }

                Section {
                    ForEach(appState.vaultListModel.folders) { folder in
                        Label(folder.name, systemImage: "folder.fill")
                            .badge(folder.itemCount)
                            .tag(MacSidebarDestination.folder(folder.id))
                            .contextMenu {
                                Button("Rename Folder…") {
                                    appState.renamingFolder = folder
                                    appState.renameFolderName = folder.name
                                }
                                Button("Delete Folder", role: .destructive) {
                                    if folder.itemCount == 0 {
                                        Task {
                                            try? await appState.vaultListModel.deleteFolder(
                                                accountID: account.id,
                                                folderID: folder.id
                                            )
                                            if appState.sidebarSelection == .folder(folder.id) {
                                                appState.sidebarSelection = .allItems
                                            }
                                        }
                                    } else {
                                        appState.deletingFolder = folder
                                    }
                                }
                            }
                    }
                    if appState.vaultListModel.unfiledCount > 0 {
                        Label("Unfiled", systemImage: "tray")
                            .badge(appState.vaultListModel.unfiledCount)
                            .tag(MacSidebarDestination.unfiled)
                    }
                } header: {
                    HStack {
                        Text("Folders")
                        Spacer()
                        Button {
                            appState.newFolderName = ""
                            appState.isPresentingNewFolderAlert = true
                        } label: {
                            Image(systemName: "plus")
                                .font(.caption)
                        }
                        .buttonStyle(.plain)
                        .help("New Folder")
                        .accessibilityLabel("New Folder")
                    }
                }

                Section("Tools") {
                    Label("Send", systemImage: "paperplane.fill")
                        .tag(MacSidebarDestination.send)

                    Label("Generator", systemImage: "wand.and.stars")
                        .tag(MacSidebarDestination.generator)

                    let pendingOutboxCount = appState.syncModel.pendingOutbox.count
                    Label {
                        Text("Sync Status")
                    } icon: {
                        Image(
                            systemName: appState.syncModel.hasOutboxIssues
                                ? "exclamationmark.triangle.fill"
                                : "arrow.triangle.2.circlepath"
                        )
                        .foregroundStyle(appState.syncModel.hasOutboxIssues ? VaultTokens.Colors.weak : Color.secondary)
                    }
                    .badge(pendingOutboxCount > 0 ? pendingOutboxCount : 0)
                    .tag(MacSidebarDestination.sync)
                }

                Section("Hidden Items") {
                    Label("Archive", systemImage: "archivebox.fill")
                        .badge(appState.archivedCount)
                        .tag(MacSidebarDestination.archive)

                    Label("Trash", systemImage: "trash.fill")
                        .badge(appState.trashedCount)
                        .tag(MacSidebarDestination.trash)
                }
            }
            .listStyle(.sidebar)

            Divider()

            sidebarAccountFooter
        }
    }

    /// Sidebar bottom account row & upward Account Menu (§0, §1.1 #2, §7)
    private var sidebarAccountFooter: some View {
        HStack(spacing: 6) {
            Menu {
                Section {
                    Text(account.email)
                    Text(account.serverURL)
                }

                Divider()

                Button("Settings…") {
                    openSettings()
                }
                .keyboardShortcut(",", modifiers: .command)

                Button("Import…") {
                    appState.transferSheetMode = .importVault
                }

                Button("Export…") {
                    appState.transferSheetMode = .exportVault
                }

                Divider()

                Button("Lock Vault") {
                    appState.lockVault()
                }
                .keyboardShortcut("l", modifiers: .command)
            } label: {
                HStack(spacing: 8) {
                    AccountInitialsAvatar(email: account.email, size: 26)
                    Text(account.email)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Spacer(minLength: 0)
                }
                .padding(.horizontal, 4)
                .frame(height: 34)
                .contentShape(RoundedRectangle(cornerRadius: 9, style: .continuous))
            }
            .menuStyle(.button)
            .menuIndicator(.hidden)
            .buttonStyle(.plain)

            Button {
                appState.lockVault()
            } label: {
                Image(systemName: "lock.fill")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
                    .frame(width: 26, height: 26)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help("Lock Vault (⌘L)")
            .accessibilityLabel("Lock Vault")
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 8)
    }
}
