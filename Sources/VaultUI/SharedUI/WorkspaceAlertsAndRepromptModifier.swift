import SwiftUI
import VaultBase
import VaultCore

/// Presents workspace alerts and the master-password reprompt for the active window or sheet.
public struct WorkspaceAlertsAndRepromptModifier: ViewModifier {
    @Bindable var store: VaultStore
    let isActive: Bool
    let onFolderDeleted: (@MainActor () -> Void)?

    public init(store: VaultStore, isActive: Bool = true, onFolderDeleted: (@MainActor () -> Void)? = nil) {
        self.store = store
        self.isActive = isActive
        self.onFolderDeleted = onFolderDeleted
    }

    private var isDialogPresented: Binding<Bool> {
        Binding(
            get: { isActive && store.activeDialog != nil },
            set: { if !$0 { store.activeDialog = nil; store.folderNameDraft = "" } }
        )
    }

    private var isErrorPresented: Binding<Bool> {
        Binding(
            get: { isActive && store.errorMessage != nil },
            set: { if !$0 { store.errorMessage = nil } }
        )
    }

    private var activeRepromptBinding: Binding<PendingReprompt?> {
        Binding(
            get: { isActive ? store.pendingReprompt : nil },
            set: { store.pendingReprompt = $0 }
        )
    }

    public func body(content: Content) -> some View {
        let dialog = store.activeDialog
        content
            .sheet(item: activeRepromptBinding) { pending in
                RepromptPasswordSheet(
                    message: Text(verbatim: pending.reason),
                    onVerify: { pw in try await store.confirmReprompt(password: pw) },
                    onCancel: { store.pendingReprompt = nil }
                )
            }
            .alert(dialog.map(dialogTitle) ?? Text(""), isPresented: isDialogPresented, presenting: dialog) { dialog in
                dialogActions(dialog)
                Button(role: .cancel) {}
            } message: { dialog in
                switch dialog {
                case .createFolder, .renameFolder:
                    EmptyView()
                case .deleteFolder:
                    Text("Items inside this folder will become unfiled and will not be deleted.", bundle: .module)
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
        onFolderDeleted: (@MainActor () -> Void)? = nil
    ) -> some View {
        modifier(WorkspaceAlertsAndRepromptModifier(store: store, isActive: isActive, onFolderDeleted: onFolderDeleted))
    }
}
