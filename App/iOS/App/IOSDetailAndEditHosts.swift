import SwiftUI
import VaultCore
import VaultPrimitives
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
    let accountID: String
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
    let onCloned: ((CipherSummary) -> Void)?
    let onPasskeyDeleted: (() -> Void)?

    @Environment(\.scenePhase) private var scenePhase

    init(
        session: VaultSession,
        accountID: String,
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
        onCloned: ((CipherSummary) -> Void)? = nil,
        onPasskeyDeleted: (() -> Void)? = nil
    ) {
        _viewModel = State(initialValue: ItemDetailViewModel(session: session))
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
            onEdit: { onEdit($0, viewModel.consumePendingEditRepromptPassword()) },
            onTrash: onTrash,
            onArchive: onArchive,
            onToggleFavorite: onToggleFavorite,
            onRestore: onRestore,
            onDeletePermanently: onDeletePermanently,
            onCloned: onCloned,
            onPasskeyDeleted: onPasskeyDeleted
        )
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active { viewModel.hideAllSecrets() }
        }
    }
}

struct IOSItemEditHost: View {
    @State private var viewModel: ItemEditViewModel
    let accountID: String
    let folders: [FolderSummary]
    let onSaved: (CipherSummary) -> Void
    let onCancel: () -> Void

    init(
        session: VaultSession,
        accountID: String,
        folders: [FolderSummary],
        presentation: IOSEditPresentation,
        onSaved: @escaping (CipherSummary) -> Void,
        onCancel: @escaping () -> Void
    ) {
        switch presentation {
        case .create(let type, let folderID):
            _viewModel = State(initialValue: ItemEditViewModel(session: session, type: type, folderID: folderID))
        case .edit(let cipher, let repromptPassword):
            _viewModel = State(initialValue: ItemEditViewModel(session: session, existing: cipher, repromptPassword: repromptPassword))
        }
        self.accountID = accountID
        self.folders = folders
        self.onSaved = onSaved
        self.onCancel = onCancel
    }

    var body: some View {
        ItemEditSheet(
            viewModel: viewModel,
            accountID: accountID,
            folders: folders,
            onSaved: { summary in
                viewModel.clear()
                onSaved(summary)
            },
            onCancel: {
                viewModel.clear()
                onCancel()
            }
        )
        .onDisappear { viewModel.clear() }
    }
}

// MARK: - Shared Row Actions & Password Copy Helper

@MainActor
enum IOSVaultRowHelper {
    static func copyPassword(
        summary: CipherSummary,
        session: VaultSession,
        platformBridge: any PlatformBridge,
        clipboardLifetime: TimeInterval?,
        commandCoordinator: WorkspaceCommandCoordinator,
        toastCoordinator: VaultToastCoordinator?,
        locale: Locale
    ) {
        let toast = IOSLocalized.text("Copied password", locale: locale)
        if summary.reprompt != 0 {
            commandCoordinator.pendingRepromptAction = .copySecret(
                cipherID: summary.id,
                field: .password,
                toastMessage: toast
            )
            return
        }
        Task {
            if let detail = try? await session.cipherDetail(id: summary.id),
               let password = detail.login?.password, !password.isEmpty {
                platformBridge.copySecret(password, lifetime: clipboardLifetime)
                await session.recordItemUse(id: summary.id)
                toastCoordinator?.show(message: toast)
            }
        }
    }
}

extension View {
    func iosVaultRowActions(
        summary: CipherSummary,
        enabled: Bool = true,
        onCopyPassword: @escaping () -> Void,
        onTrash: @escaping () -> Void,
        onArchive: @escaping () -> Void
    ) -> some View {
        self
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                if enabled, summary.type == .login {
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
                    if summary.type == .login {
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

// MARK: - Type Filter Strip

struct IOSTypeFilterStrip: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let vaultListModel: VaultListViewModel
    let onChipChanged: () -> Void

    private static let chipTypes: [(type: CipherType, title: LocalizedStringKey, symbol: String)] = [
        (.login, "Logins", "key.fill"),
        (.card, "Cards", "creditcard.fill"),
        (.identity, "Identities", "person.text.rectangle.fill"),
        (.secureNote, "Notes", "note.text"),
        (.sshKey, "SSH", "terminal.fill"),
    ]

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                chip(
                    title: "All",
                    count: vaultListModel.activeCount,
                    systemImage: "square.grid.2x2.fill",
                    isSelected: vaultListModel.typeFilter == nil
                        && !vaultListModel.onlyFavorites
                        && !vaultListModel.onlyWithTOTP
                        && vaultListModel.folderFilter == nil
                        && !vaultListModel.unfiledOnly
                ) {
                    vaultListModel.typeFilter = nil
                    vaultListModel.folderFilter = nil
                    vaultListModel.unfiledOnly = false
                    vaultListModel.onlyFavorites = false
                    vaultListModel.onlyWithTOTP = false
                    onChipChanged()
                }

                chip(
                    title: "Pinned",
                    count: vaultListModel.favoritesCount,
                    systemImage: "star.fill",
                    isSelected: vaultListModel.onlyFavorites
                ) {
                    vaultListModel.typeFilter = nil
                    vaultListModel.onlyFavorites.toggle()
                    vaultListModel.onlyWithTOTP = false
                    onChipChanged()
                }

                chip(
                    title: "Codes",
                    count: vaultListModel.totpCount,
                    systemImage: "timer",
                    isSelected: vaultListModel.onlyWithTOTP
                ) {
                    vaultListModel.typeFilter = nil
                    vaultListModel.onlyFavorites = false
                    vaultListModel.onlyWithTOTP.toggle()
                    onChipChanged()
                }

                ForEach(Self.chipTypes, id: \.type) { item in
                    chip(
                        title: item.title,
                        count: vaultListModel.count(for: item.type),
                        systemImage: item.symbol,
                        isSelected: vaultListModel.typeFilter == item.type
                    ) {
                        vaultListModel.typeFilter = (vaultListModel.typeFilter == item.type) ? nil : item.type
                        vaultListModel.onlyFavorites = false
                        vaultListModel.onlyWithTOTP = false
                        onChipChanged()
                    }
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
        }
        .scrollEdgeEffectStyle(.soft, for: .horizontal)
    }

    private func chip(
        title: LocalizedStringKey,
        count: Int,
        systemImage: String,
        isSelected: Bool,
        action: @escaping () -> Void
    ) -> some View {
        let selectedFg = VaultTokens.Colors.onAccentForeground(colorScheme: colorScheme, contrast: contrast)
        let unselectedFill: Color = colorScheme == .dark ? VaultTokens.Colors.subtleFill : VaultTokens.Colors.cardBackground

        return Button(action: action) {
            HStack(spacing: 5) {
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
            .padding(.horizontal, VaultTokens.Spacing.md)
            .padding(.vertical, VaultTokens.Spacing.sm)
            .background(isSelected ? Color.accentColor : unselectedFill, in: Capsule())
            .overlay {
                if !isSelected {
                    if contrast == .increased {
                        Capsule().strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                    } else if colorScheme == .dark {
                        Capsule().strokeBorder(Color.white.opacity(0.14), lineWidth: 0.5)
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
