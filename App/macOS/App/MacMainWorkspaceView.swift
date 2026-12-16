import AppKit
import SwiftUI
import VaultCore
import VaultUI
import VaultPrimitives

// MARK: - 3-Column Native macOS Workspace (§7.4)

struct MacMainWorkspaceView: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var colorSchemeContrast
    @Environment(\.layoutDirection) private var layoutDirection
    @Bindable var appState: MacAppState
    let account: AccountInfo
    var isFrostingForLock: Bool = false
    var animateEntrance: Bool = true

    @State private var columnVisibility: NavigationSplitViewVisibility = .all
    @State private var hasEntered: Bool = false

    var body: some View {
        let isWorkspaceOnly = appState.sidebarSelection?.isWorkspaceOnly == true
        let useOpaqueFrost = !GlassResolution.resolve(
            reduceTransparency: reduceTransparency,
            colorSchemeContrast: colorSchemeContrast
        ).isTranslucent
        let isBlurred = (!hasEntered || isFrostingForLock) && !reduceMotion && !useOpaqueFrost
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
                        account: account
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
                        account: account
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
                        account: account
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
                    .opacity(useOpaqueFrost ? 1.0 : 0.46)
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
        .environment(\.vaultToastCoordinator, appState.toastCoordinator)
        .vaultToastHost(coordinator: appState.toastCoordinator)
        .vaultUndoBannerToast(
            vaultListModel: appState.vaultListModel,
            toastCoordinator: appState.toastCoordinator,
            accountID: account.id
        )
        .workspaceAlertsAndReprompt(
            coordinator: appState.commandCoordinator,
            accountID: account.id
        )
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
                    appState.vaultListModel.selectedCipherIDs = [savedSummary.id]
                    if appState.sidebarSelection?.isWorkspaceOnly == true {
                        appState.sidebarSelection = .allItems
                    }
                    Task {
                        await appState.store.refreshVaultProjections()
                        await appState.vaultListModel.reload()
                        await appState.itemDetailModel.load(cipherID: savedSummary.id)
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
        .onChange(of: appState.sidebarSelection) { _, newValue in
            guard let destination = newValue else { return }
            Task {
                await appState.applySidebarSelection(destination, accountID: account.id)
            }
        }
        .onChange(of: appState.vaultListModel.sortOrder) { _, _ in
            Task {
                await appState.vaultListModel.reload()
            }
        }
        .onChange(of: appState.store.vaultRevision) { _, _ in
            Task {
                await appState.vaultListModel.reload()
                appState.reconcileSidebarSelectionAfterVaultReload()
            }
        }
        .task(id: "\(account.id)::\(appState.vaultListModel.searchQuery)") {
            let trimmed = appState.vaultListModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                try? await Task.sleep(for: .milliseconds(80))
                guard !Task.isCancelled else { return }
            }
            await appState.vaultListModel.reload()
        }
        .task(id: account.id) {
            await appState.applySidebarSelection(appState.sidebarSelection ?? .allItems, accountID: account.id)
        }
    }
}

/// Applies `.blur(radius:)` unconditionally with a stable view identity so toggling between
/// blurred and clear states never tears down the underlying `NavigationSplitView`.
private struct ConditionalBlurModifier: ViewModifier {
    let radius: CGFloat

    func body(content: Content) -> some View {
        content.blur(radius: radius)
    }
}

// MARK: Sidebar Column (§1.1 #10, §7)

private struct MacSidebarColumnView: View {
    @Bindable var appState: MacAppState
    let account: AccountInfo

    var body: some View {
        List(selection: $appState.sidebarSelection) {
                Section {
                    Label("All Items", systemImage: "tray.full.fill")
                        .badge(appState.vaultListModel.activeCount)
                        .tag(MacSidebarDestination.allItems)

                    Label {
                        Text("Pinned")
                    } icon: {
                        Image(systemName: "star.fill")
                            .foregroundStyle(VaultTokens.Colors.pinned)
                    }
                    .badge(appState.vaultListModel.favoritesCount)
                    .tag(MacSidebarDestination.favorites)

                    Label("Codes", systemImage: "clock.badge.checkmark.fill")
                        .badge(appState.vaultListModel.totpCount)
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
                                    appState.commandCoordinator.beginRenameFolder(folder)
                                }
                                Button("Delete Folder", role: .destructive) {
                                    appState.commandCoordinator.beginDeleteFolder(folder)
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
                            appState.commandCoordinator.beginCreateFolder()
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

                    let syncReport = appState.syncModel.statusReport
                    Label {
                        Text("Sync Status")
                    } icon: {
                        Image(
                            systemName: syncReport.needsAttention
                                ? "exclamationmark.triangle.fill"
                                : "arrow.triangle.2.circlepath"
                        )
                        .foregroundStyle(
                            syncReport.lastError != nil
                                ? VaultTokens.Colors.weak
                                : (syncReport.needsAttention ? VaultTokens.Colors.expiring : Color.secondary)
                        )
                    }
                    .badge(syncReport.pendingHandoffs.totalPendingCount)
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
    }
}
