import SwiftUI
import VaultBase
import VaultCore

/// Presents workspace alerts and the master-password reprompt for the active window or sheet.
public struct WorkspaceAlertsAndRepromptModifier: ViewModifier {
    @Bindable var store: VaultStore
    let isActive: Bool
    let isModalSheetPresented: Bool
    let onFolderDeleted: (@MainActor () -> Void)?

    @State private var presenterID = UUID()
    @State private var ownsDialogPresentation = false
    @State private var ownsErrorPresentation = false
    @State private var ownsRepromptPresentation = false

    public init(
        store: VaultStore,
        isActive: Bool = true,
        isModalSheetPresented: Bool = false,
        onFolderDeleted: (@MainActor () -> Void)? = nil
    ) {
        self.store = store
        self.isActive = isActive
        self.isModalSheetPresented = isModalSheetPresented
        self.onFolderDeleted = onFolderDeleted
    }

    private var canPresentDialog: Bool {
        ownsDialogPresentation && store.dialogPresentationOwnerID == presenterID
    }

    private var canPresentError: Bool {
        store.activeDialog == nil
            && store.pendingReprompt == nil
            && !isModalSheetPresented
            && ownsErrorPresentation
            && store.errorPresentationOwnerID == presenterID
    }

    private var canPresentReprompt: Bool {
        store.activeDialog == nil && ownsRepromptPresentation && store.repromptPresentationOwnerID == presenterID
    }

    private var isDialogPresented: Binding<Bool> {
        Binding(
            get: { canPresentDialog && store.activeDialog != nil },
            set: { presented in
                guard canPresentDialog else { return }
                if !presented {
                    ownsDialogPresentation = false
                    if store.dialogPresentationOwnerID == presenterID {
                        store.dialogPresentationOwnerID = nil
                    }
                    store.activeDialog = nil
                    store.folderNameDraft = ""
                }
            }
        )
    }

    private var isErrorPresented: Binding<Bool> {
        Binding(
            get: { canPresentError && store.errorMessage != nil },
            set: { presented in
                guard canPresentError else { return }
                if !presented {
                    ownsErrorPresentation = false
                    if store.errorPresentationOwnerID == presenterID {
                        store.errorPresentationOwnerID = nil
                    }
                    store.errorMessage = nil
                }
            }
        )
    }

    private var activeRepromptBinding: Binding<PendingReprompt?> {
        Binding(
            get: { canPresentReprompt ? store.pendingReprompt : nil },
            set: { newValue in
                guard canPresentReprompt else { return }
                if newValue == nil {
                    ownsRepromptPresentation = false
                    if store.repromptPresentationOwnerID == presenterID {
                        store.repromptPresentationOwnerID = nil
                    }
                    store.pendingReprompt = nil
                } else {
                    store.pendingReprompt = newValue
                }
            }
        )
    }

    private func syncPresentationOwnership() {
        if store.activeDialog == nil {
            ownsDialogPresentation = false
            if store.dialogPresentationOwnerID == presenterID {
                store.dialogPresentationOwnerID = nil
            }
        } else if isActive && (store.dialogPresentationOwnerID == nil || store.dialogPresentationOwnerID == presenterID) {
            store.dialogPresentationOwnerID = presenterID
            ownsDialogPresentation = true
        } else if store.dialogPresentationOwnerID != presenterID {
            ownsDialogPresentation = false
        }

        if store.errorMessage == nil {
            ownsErrorPresentation = false
            if store.errorPresentationOwnerID == presenterID {
                store.errorPresentationOwnerID = nil
            }
        } else if isActive
            && store.activeDialog == nil
            && store.pendingReprompt == nil
            && !isModalSheetPresented
            && (store.errorPresentationOwnerID == nil || store.errorPresentationOwnerID == presenterID) {
            store.errorPresentationOwnerID = presenterID
            ownsErrorPresentation = true
        } else {
            ownsErrorPresentation = false
            if store.errorPresentationOwnerID == presenterID {
                store.errorPresentationOwnerID = nil
            }
        }

        if store.pendingReprompt == nil {
            ownsRepromptPresentation = false
            if store.repromptPresentationOwnerID == presenterID {
                store.repromptPresentationOwnerID = nil
            }
        } else if isActive && store.activeDialog == nil && (store.repromptPresentationOwnerID == nil || store.repromptPresentationOwnerID == presenterID) {
            store.repromptPresentationOwnerID = presenterID
            ownsRepromptPresentation = true
        } else if store.repromptPresentationOwnerID != presenterID {
            ownsRepromptPresentation = false
        }
    }

    private func releasePresentationOwnership() {
        ownsDialogPresentation = false
        if store.dialogPresentationOwnerID == presenterID {
            store.dialogPresentationOwnerID = nil
        }
        ownsErrorPresentation = false
        if store.errorPresentationOwnerID == presenterID {
            store.errorPresentationOwnerID = nil
        }
        ownsRepromptPresentation = false
        if store.repromptPresentationOwnerID == presenterID {
            store.repromptPresentationOwnerID = nil
        }
    }

    public func body(content: Content) -> some View {
        let dialog = store.activeDialog
        content
            .sheet(item: activeRepromptBinding) { pending in
                RepromptPasswordSheet(
                    message: Text(verbatim: pending.reason),
                    onVerify: { pw in try await store.confirmReprompt(password: pw) },
                    onCancel: {
                        ownsRepromptPresentation = false
                        if store.repromptPresentationOwnerID == presenterID {
                            store.repromptPresentationOwnerID = nil
                        }
                        store.pendingReprompt = nil
                    }
                )
            }
            .alert(dialog.map(dialogTitle) ?? Text(""), isPresented: isDialogPresented, presenting: dialog) { dialog in
                dialogActions(dialog)
                Button(role: .cancel) {}
            } message: { dialog in
                switch dialog {
                case .createFolder, .renameFolder:
                    EmptyView()
                case .deleteFolder(let folder):
                    if folder.itemCount == 1 {
                        Text("The 1 item in \"\(folder.name)\" will not be deleted and will be moved to \"No Folder\".", bundle: .module)
                    } else {
                        Text("The \(folder.itemCount) items in \"\(folder.name)\" will not be deleted and will be moved to \"No Folder\".", bundle: .module)
                    }
                case .permanentDelete:
                    Text("This item will be permanently deleted from the server and cannot be undone.", bundle: .module)
                case .bulkPermanentDelete(let items):
                    Text("These \(items.count) items will be permanently deleted from the server and cannot be undone.", bundle: .module)
                case .emptyTrash(let count):
                    Text("All \(count) items in Trash will be permanently deleted from the server and cannot be undone.", bundle: .module)
                }
            }
            .alert(Text("Error", bundle: .module), isPresented: isErrorPresented, presenting: store.errorMessage) { _ in
                Button(role: .close) {}
            } message: { error in
                Text(verbatim: error)
            }
            .onAppear { syncPresentationOwnership() }
            .onDisappear { releasePresentationOwnership() }
            .onChange(of: isActive) { _, _ in syncPresentationOwnership() }
            .onChange(of: isModalSheetPresented) { _, _ in syncPresentationOwnership() }
            .onChange(of: store.activeDialog?.id) { _, _ in syncPresentationOwnership() }
            .onChange(of: store.errorMessage) { _, _ in syncPresentationOwnership() }
            .onChange(of: store.pendingReprompt?.id) { _, _ in syncPresentationOwnership() }
            .onChange(of: store.dialogPresentationOwnerID) { _, _ in syncPresentationOwnership() }
            .onChange(of: store.errorPresentationOwnerID) { _, _ in syncPresentationOwnership() }
            .onChange(of: store.repromptPresentationOwnerID) { _, _ in syncPresentationOwnership() }
    }

    @ViewBuilder
    private func dialogActions(_ dialog: VaultWorkspaceDialog) -> some View {
        switch dialog {
        case .createFolder, .renameFolder:
            TextField(text: $store.folderNameDraft, prompt: Text("Folder name", bundle: .module)) {
                Text("Folder name", bundle: .module)
            }
            Button(role: .confirm) {
                let name = store.folderNameDraft
                switch dialog {
                case .createFolder:
                    Task { await store.confirmCreateFolder(name: name) }
                case .renameFolder(let folder):
                    Task { await store.confirmRenameFolder(folder, name: name) }
                default:
                    break
                }
            } label: { Text("Save", bundle: .module) }
                .disabled(store.folderNameDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        case .deleteFolder(let folder):
            Button(role: .destructive) {
                Task { await store.confirmDeleteFolder(folder, onDeleted: onFolderDeleted) }
            } label: { Text("Delete", bundle: .module) }
        case .permanentDelete(let item):
            Button(role: .destructive) { store.confirmPermanentDelete(item) } label: {
                Text("Delete Permanently", bundle: .module)
            }
        case .bulkPermanentDelete(let items):
            Button(role: .destructive) { store.confirmBulkPermanentDelete(items) } label: {
                Text("Delete Permanently", bundle: .module)
            }
        case .emptyTrash:
            Button(role: .destructive) { store.confirmEmptyTrash() } label: {
                Text("Empty Trash", bundle: .module)
            }
        }
    }

    private func dialogTitle(_ dialog: VaultWorkspaceDialog) -> Text {
        switch dialog {
        case .createFolder: Text("New Folder", bundle: .module)
        case .renameFolder: Text("Rename Folder", bundle: .module)
        case .deleteFolder: Text("Delete Folder?", bundle: .module)
        case .permanentDelete(let item): Text("Delete \"\(item.name)\" Permanently?", bundle: .module)
        case .bulkPermanentDelete(let items): Text("Delete \(items.count) Items Permanently?", bundle: .module)
        case .emptyTrash: Text("Empty Trash?", bundle: .module)
        }
    }
}

public extension View {
    func workspaceAlertsAndReprompt(
        store: VaultStore,
        isActive: Bool = true,
        isModalSheetPresented: Bool = false,
        onFolderDeleted: (@MainActor () -> Void)? = nil
    ) -> some View {
        modifier(
            WorkspaceAlertsAndRepromptModifier(
                store: store,
                isActive: isActive,
                isModalSheetPresented: isModalSheetPresented,
                onFolderDeleted: onFolderDeleted
            )
        )
    }
}
