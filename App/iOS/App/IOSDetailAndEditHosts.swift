import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Detail & Editor Host Wrappers

struct IOSDismissibleDetailWrapper<Content: View>: View {
    @Environment(\.dismiss) private var dismiss
    let dismissTrigger: Int
    @ViewBuilder let content: (@escaping () -> Void) -> Content

    var body: some View {
        content { dismiss() }
            .onChange(of: dismissTrigger) { _, newValue in
                if newValue > 0 { dismiss() }
            }
    }
}

struct IOSItemDetailHost: View {
    @State private var viewModel: ItemDetailViewModel
    let cipherID: String
    let clipboardLifetime: TimeInterval?
    let folders: [FolderSummary]
    let reloadToken: Int
    let editCommandTrigger: Int
    let onEdit: (PlaintextCipher, String?) -> Void
    let onTrash: () -> Void
    let onArchive: () -> Void
    let onToggleFavorite: (() -> Void)?
    let onRestore: (() -> Void)?
    let onDeletePermanently: (() -> Void)?
    let onCloned: ((String) -> Void)?
    let onPasskeyDeleted: (() -> Void)?

    init(
        store: VaultStore,
        cipherID: String,
        clipboardLifetime: TimeInterval?,
        folders: [FolderSummary],
        reloadToken: Int = 0,
        editCommandTrigger: Int = 0,
        onEdit: @escaping (PlaintextCipher, String?) -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void,
        onToggleFavorite: (() -> Void)?,
        onRestore: (() -> Void)? = nil,
        onDeletePermanently: (() -> Void)? = nil,
        onCloned: ((String) -> Void)? = nil,
        onPasskeyDeleted: (() -> Void)? = nil
    ) {
        _viewModel = State(initialValue: ItemDetailViewModel(store: store))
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
            cipherID: cipherID,
            clipboardLifetime: clipboardLifetime,
            folders: folders,
            reloadToken: reloadToken,
            editCommandTrigger: editCommandTrigger,
            onEdit: { onEdit($0, viewModel.currentVerifiedRepromptPassword()) },
            onTrash: onTrash,
            onArchive: onArchive,
            onToggleFavorite: onToggleFavorite,
            onRestore: onRestore,
            onDeletePermanently: onDeletePermanently,
            onCloned: onCloned,
            onPasskeyDeleted: onPasskeyDeleted
        )
    }
}

struct IOSItemEditHost: View {
    @State private var viewModel: ItemEditViewModel
    let folders: [FolderSummary]
    let onSaved: (PlaintextCipher) -> Void
    let onCancel: () -> Void

    init(
        store: VaultStore,
        folders: [FolderSummary],
        presentation: IOSEditPresentation,
        onSaved: @escaping (PlaintextCipher) -> Void,
        onCancel: @escaping () -> Void
    ) {
        switch presentation {
        case .create(let type, let folderID):
            _viewModel = State(initialValue: ItemEditViewModel(store: store, type: type, folderID: folderID))
        case .edit(let cipher, let repromptPassword):
            _viewModel = State(initialValue: ItemEditViewModel(store: store, existing: cipher, repromptPassword: repromptPassword))
        }
        self.folders = folders
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    var body: some View {
        ItemEditSheet(
            viewModel: viewModel,
            folders: folders,
            onSaved: { saved in
                viewModel.clear()
                onSaved(saved)
            },
            onCancel: {
                viewModel.clear()
                onCancel()
            }
        )
        .onDisappear { viewModel.clear() }
    }
}

// MARK: - Shared Row Actions & Settings Gear Button

struct IOSSettingsGearButton: View {
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: "gearshape")
        }
        .accessibilityLabel("Settings")
        .accessibilityIdentifier("settings-gear-button")
    }
}

extension View {
    func iosVaultRowActions(
        item: VaultItemIndex,
        enabled: Bool = true,
        onCopyPassword: @escaping () -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void
    ) -> some View {
        self
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                if enabled, item.type == .login {
                    Button(action: onCopyPassword) {
                        Label("Copy Password", systemImage: "key.fill")
                    }
                    .tint(.blue)
                }
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                if enabled {
                    Button(role: .destructive, action: onTrash) {
                        Label("Trash", systemImage: "trash")
                    }
                    Button(action: onArchive) {
                        Label("Archive", systemImage: "archivebox")
                    }
                    .tint(.orange)
                }
            }
            .contextMenu {
                if enabled {
                    if item.type == .login {
                        Button(action: onCopyPassword) {
                            Label("Copy Password", systemImage: "key.fill")
                        }
                    }
                    Button(role: .destructive, action: onTrash) {
                        Label("Move to Trash", systemImage: "trash")
                    }
                    Button(action: onArchive) {
                        Label("Archive", systemImage: "archivebox")
                    }
                }
            }
    }
}

// MARK: - Type Filter Strip (Native OS 26 Liquid Glass Pills)

struct IOSTypeFilterStrip: View {
    let store: VaultStore
    @Binding var typeFilter: CipherType?
    @Binding var onlyFavorites: Bool
    var onResetFolder: (() -> Void)? = nil
    let onChipChanged: () -> Void

    private static let filterTypes: [CipherType] = [.login, .card, .identity, .secureNote, .sshKey]

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            GlassEffectContainer(spacing: VaultTokens.Spacing.sm) {
                HStack(spacing: VaultTokens.Spacing.sm) {
                    chip(
                        title: "All",
                        count: store.activeCount(),
                        systemImage: "square.grid.2x2.fill",
                        isSelected: typeFilter == nil && !onlyFavorites && store.folderFilter == .all
                    ) {
                        typeFilter = nil
                        onlyFavorites = false
                        onResetFolder?()
                        onChipChanged()
                    }

                    chip(
                        title: "Pinned",
                        count: store.activeCount(favoritesOnly: true),
                        systemImage: "star.fill",
                        isSelected: onlyFavorites
                    ) {
                        typeFilter = nil
                        onlyFavorites.toggle()
                        onChipChanged()
                    }

                    ForEach(Self.filterTypes, id: \.self) { cipherType in
                        chip(
                            title: cipherType.pluralLocalizationKey,
                            count: store.activeCount(for: cipherType),
                            systemImage: cipherType.symbolName,
                            isSelected: typeFilter == cipherType
                        ) {
                            typeFilter = (typeFilter == cipherType) ? nil : cipherType
                            onlyFavorites = false
                            onChipChanged()
                        }
                    }
                }
                .padding(.horizontal, VaultTokens.Spacing.lg)
                .padding(.vertical, 2)
            }
        }
        .scrollEdgeEffectStyle(.soft, for: .horizontal)
    }

    @ViewBuilder
    private func chip(
        title: LocalizedStringKey,
        count: Int,
        systemImage: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let label = HStack(spacing: 5) {
            Image(systemName: systemImage)
                .font(.caption.weight(.semibold))
                .accessibilityHidden(true)
            Text(title).font(VaultTokens.Typography.footnote.weight(.semibold))
            if count > 0 {
                Text("\(count)")
                    .font(VaultTokens.Typography.caption.weight(.semibold))
                    .monospacedDigit()
                    .opacity(isSelected ? 0.85 : 0.65)
            }
        }

        if isSelected {
            Button(action: action) { label }
                .buttonStyle(.glassProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.small)
                .accessibilityAddTraits(.isSelected)
        } else {
            Button(action: action) { label }
                .buttonStyle(.glass)
                .buttonBorderShape(.capsule)
                .controlSize(.small)
        }
    }
}
