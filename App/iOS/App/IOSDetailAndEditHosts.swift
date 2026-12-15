import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Detail & Editor Host Wrappers

struct IOSDismissibleDetailWrapper<Content: View>: View {
    @Environment(\.dismiss) private var dismiss
    let dismissTrigger: Int
    @ViewBuilder let content: (@escaping () -> Void) -> Content

    var body: some View {
        content {
            dismiss()
        }
        .onChange(of: dismissTrigger) { _, newValue in
            if newValue > 0 {
                dismiss()
            }
        }
    }
}

struct IOSItemDetailHost: View {
    @State private var viewModel: ItemDetailViewModel
    let dispatcher: VaultEventDispatcher?
    let accountID: String
    let cipherID: String
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let reloadToken: Int
    let editCommandTrigger: Int
    let onEdit: (CipherEditDraft, String?) -> Void
    let onTrash: () -> Void
    let onArchive: () -> Void
    let onToggleFavorite: (() -> Void)?
    let onRestore: (() -> Void)?
    let onDeletePermanently: (() -> Void)?
    let onCloned: ((CipherSummary) -> Void)?
    let onPasskeyDeleted: (() -> Void)?

    @Environment(\.scenePhase) private var scenePhase

    init(
        core: any VaultCoreServicing,
        dispatcher: VaultEventDispatcher? = nil,
        accountID: String,
        cipherID: String,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary],
        reloadToken: Int = 0,
        editCommandTrigger: Int = 0,
        onEdit: @escaping (CipherEditDraft, String?) -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void,
        onToggleFavorite: (() -> Void)?,
        onRestore: (() -> Void)? = nil,
        onDeletePermanently: (() -> Void)? = nil,
        onCloned: ((CipherSummary) -> Void)? = nil,
        onPasskeyDeleted: (() -> Void)? = nil
    ) {
        _viewModel = State(initialValue: ItemDetailViewModel(core: core))
        self.dispatcher = dispatcher
        self.accountID = accountID
        self.cipherID = cipherID
        self.clipboardLifetime = clipboardLifetime
        self.folders = folders
        self.reloadToken = reloadToken
        self.editCommandTrigger = editCommandTrigger
        self.onEdit = onEdit
        self.onTrash = onTrash
        self.onArchive = onArchive
        self.onToggleFavorite = onToggleFavorite
        self.onRestore = onRestore
        self.onDeletePermanently = onDeletePermanently
        self.onCloned = onCloned
        self.onPasskeyDeleted = onPasskeyDeleted
    }

    var body: some View {
        ItemDetailScreen(
            viewModel: viewModel,
            accountID: accountID,
            cipherID: cipherID,
            clipboardLifetime: clipboardLifetime,
            folders: folders,
            reloadToken: reloadToken,
            editCommandTrigger: editCommandTrigger,
            onEdit: { draft in
                onEdit(draft, viewModel.consumePendingEditRepromptPassword())
            },
            onTrash: onTrash,
            onArchive: onArchive,
            onToggleFavorite: onToggleFavorite,
            onRestore: onRestore,
            onDeletePermanently: onDeletePermanently,
            onCloned: onCloned,
            onPasskeyDeleted: onPasskeyDeleted
        )
        .onAppear {
            if let dispatcher {
                viewModel.observe(accountID: accountID, via: dispatcher)
            }
        }
        .onChange(of: accountID) { _, newAccountID in
            if let dispatcher {
                viewModel.observe(accountID: newAccountID, via: dispatcher)
            }
        }
        .onDisappear {
            viewModel.stopObserving()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                viewModel.hideAllSecrets()
            }
        }
    }
}

struct IOSItemEditHost: View {
    @State private var viewModel: ItemEditViewModel
    let accountID: String
    let folders: [FolderSummary]
    let organizations: [OrganizationSummary]
    let collections: [CollectionSummary]
    let onSaved: (CipherSummary) -> Void
    let onCancel: () -> Void

    init(
        core: any VaultCoreServicing,
        accountID: String,
        folders: [FolderSummary],
        organizations: [OrganizationSummary] = [],
        collections: [CollectionSummary] = [],
        presentation: IOSEditPresentation,
        onSaved: @escaping (CipherSummary) -> Void,
        onCancel: @escaping () -> Void
    ) {
        switch presentation {
        case .create(let type, let folderID, let organizationID, let collectionIDs):
            _viewModel = State(
                initialValue: ItemEditViewModel(
                    core: core,
                    type: type,
                    folderID: folderID,
                    organizationID: organizationID,
                    collectionIDs: collectionIDs
                )
            )
        case .edit(let cipher, let repromptPassword):
            _viewModel = State(
                initialValue: ItemEditViewModel(
                    core: core,
                    existing: cipher,
                    repromptPassword: repromptPassword
                )
            )
        }
        self.accountID = accountID
        self.folders = folders
        self.organizations = organizations
        self.collections = collections
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    var body: some View {
        ItemEditSheet(
            viewModel: viewModel,
            accountID: accountID,
            folders: folders,
            organizations: organizations,
            collections: collections,
            onSaved: { summary in
                viewModel.clear()
                onSaved(summary)
            },
            onCancel: {
                viewModel.clear()
                onCancel()
            }
        )
        .onDisappear {
            viewModel.clear()
        }
    }
}

// MARK: - Supporting Controls

struct IOSTypeFilterStrip: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let vaultListModel: VaultListViewModel
    let onChipChanged: () -> Void

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                chip(
                    title: "All",
                    count: vaultListModel.totalActiveCount,
                    systemImage: "square.grid.2x2.fill",
                    isSelected: vaultListModel.typeFilter == nil
                        && !vaultListModel.favoritesOnly
                        && !vaultListModel.codesOnly
                        && vaultListModel.folderFilter == nil
                        && !vaultListModel.unfiledOnly
                        && vaultListModel.organizationFilter == nil
                        && vaultListModel.collectionFilter == nil
                ) {
                    vaultListModel.applyFilters(
                        typeFilter: nil,
                        folderFilter: nil,
                        unfiledOnly: false,
                        favoritesOnly: false,
                        codesOnly: false,
                        organizationFilter: nil,
                        collectionFilter: nil
                    )
                    onChipChanged()
                }

                chip(
                    title: "Pinned",
                    count: vaultListModel.pinnedCount,
                    systemImage: "star.fill",
                    isSelected: vaultListModel.favoritesOnly
                ) {
                    let next = !vaultListModel.favoritesOnly
                    vaultListModel.applyFilters(
                        typeFilter: nil,
                        folderFilter: vaultListModel.folderFilter,
                        unfiledOnly: vaultListModel.unfiledOnly,
                        favoritesOnly: next,
                        codesOnly: false,
                        organizationFilter: vaultListModel.organizationFilter,
                        collectionFilter: vaultListModel.collectionFilter
                    )
                    onChipChanged()
                }

                chip(
                    title: "Logins",
                    count: vaultListModel.count(for: .login),
                    systemImage: "key.fill",
                    isSelected: vaultListModel.typeFilter == .login
                ) {
                    toggle(.login)
                }

                chip(
                    title: "Codes",
                    count: vaultListModel.codesCount,
                    systemImage: "timer",
                    isSelected: vaultListModel.codesOnly
                ) {
                    let next = !vaultListModel.codesOnly
                    vaultListModel.applyFilters(
                        typeFilter: nil,
                        folderFilter: vaultListModel.folderFilter,
                        unfiledOnly: vaultListModel.unfiledOnly,
                        favoritesOnly: false,
                        codesOnly: next,
                        organizationFilter: vaultListModel.organizationFilter,
                        collectionFilter: vaultListModel.collectionFilter
                    )
                    onChipChanged()
                }

                chip(
                    title: "Cards",
                    count: vaultListModel.count(for: .card),
                    systemImage: "creditcard.fill",
                    isSelected: vaultListModel.typeFilter == .card
                ) {
                    toggle(.card)
                }

                chip(
                    title: "Identities",
                    count: vaultListModel.count(for: .identity),
                    systemImage: "person.text.rectangle.fill",
                    isSelected: vaultListModel.typeFilter == .identity
                ) {
                    toggle(.identity)
                }

                chip(
                    title: "Notes",
                    count: vaultListModel.count(for: .secureNote),
                    systemImage: "note.text",
                    isSelected: vaultListModel.typeFilter == .secureNote
                ) {
                    toggle(.secureNote)
                }

                chip(
                    title: "SSH",
                    count: vaultListModel.count(for: .sshKey),
                    systemImage: "terminal.fill",
                    isSelected: vaultListModel.typeFilter == .sshKey
                ) {
                    toggle(.sshKey)
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
        }
        .scrollEdgeEffectStyle(.soft, for: .horizontal)
    }

    private func toggle(_ type: CipherType) {
        let next: CipherType? = (vaultListModel.typeFilter == type) ? nil : type
        vaultListModel.applyFilters(
            typeFilter: next,
            folderFilter: vaultListModel.folderFilter,
            unfiledOnly: vaultListModel.unfiledOnly,
            favoritesOnly: false,
            codesOnly: false,
            organizationFilter: vaultListModel.organizationFilter,
            collectionFilter: vaultListModel.collectionFilter
        )
        onChipChanged()
    }

    private func chip(
        title: LocalizedStringKey,
        count: Int,
        systemImage: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let selectedFg = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: contrast
        )
        let unselectedFill: Color = colorScheme == .dark
            ? VaultTokens.Colors.subtleFill
            : VaultTokens.Colors.cardBackground

        return Button(action: action) {
            HStack(spacing: 5) {
                Image(systemName: systemImage)
                    .font(.caption.weight(.semibold))
                    .accessibilityHidden(true)
                // Constant semibold weight avoids width shifts on selection (§9.6 #8)
                Text(title)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                if count > 0 {
                    Text("\(count)")
                        .font(VaultTokens.Typography.caption.weight(.semibold))
                        .monospacedDigit()
                        .opacity(isSelected ? 0.85 : 0.65)
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.md)
            .padding(.vertical, VaultTokens.Spacing.sm)
            .background(
                isSelected ? Color.accentColor : unselectedFill,
                in: Capsule()
            )
            .overlay {
                if !isSelected {
                    if contrast == .increased {
                        Capsule()
                            .strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                    } else if colorScheme == .dark {
                        Capsule()
                            .strokeBorder(Color.white.opacity(0.14), lineWidth: 0.5)
                    }
                }
            }
            .foregroundStyle(isSelected ? selectedFg : Color.primary)
            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
            .contentShape(Capsule())
        }
        .buttonStyle(VaultPressButtonStyle(pressedScale: 0.93))
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }
}
