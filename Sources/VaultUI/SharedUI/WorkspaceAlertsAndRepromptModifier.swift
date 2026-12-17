import SwiftUI
import VaultBase
import VaultCore

/// Single workspace-level modifier presenting the unified `RepromptPasswordSheet`, folder
/// create/rename/delete alerts, destructive confirmations, and error alerts directly from `VaultStore`.
public struct WorkspaceAlertsAndRepromptModifier: ViewModifier {
    @Bindable var store: VaultStore
    let isActive: Bool
    let onFolderDeleted: (@MainActor () -> Void)?

    public init(store: VaultStore, isActive: Bool = true, onFolderDeleted: (@MainActor () -> Void)? = nil) {
        self.store = store
        self.isActive = isActive
        self.onFolderDeleted = onFolderDeleted
    }

    private var isTextFolderDialogPresented: Binding<Bool> {
        Binding(
            get: {
                guard isActive else { return false }
                switch store.activeDialog {
                case .createFolder, .renameFolder: return true
                default: return false
                }
            },
            set: { if !$0 { store.activeDialog = nil; store.folderNameDraft = "" } }
        )
    }

    private var isDeleteFolderPresented: Binding<Bool> {
        Binding(
            get: {
                guard isActive else { return false }
                if case .deleteFolder = store.activeDialog { return true }
                return false
            },
            set: { if !$0 { store.activeDialog = nil } }
        )
    }

    private var isDestructivePresented: Binding<Bool> {
        Binding(
            get: {
                guard isActive else { return false }
                switch store.activeDialog {
                case .permanentDelete, .bulkPermanentDelete, .emptyTrash: return true
                default: return false
                }
            },
            set: { if !$0 { store.activeDialog = nil } }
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
        let isRename: Bool = { if case .renameFolder = store.activeDialog { return true }; return false }()
        let trimmedName = store.folderNameDraft.trimmingCharacters(in: .whitespacesAndNewlines)

        content
            .sheet(item: activeRepromptBinding) { pending in
                RepromptPasswordSheet(
                    message: Text(verbatim: pending.reason),
                    onVerify: { pw in try await store.confirmReprompt(password: pw) },
                    onCancel: { store.pendingReprompt = nil }
                )
            }
            .alert(Text(isRename ? "Rename Folder" : "New Folder", bundle: .module), isPresented: isTextFolderDialogPresented) {
                TextField(text: $store.folderNameDraft, prompt: Text("Folder name", bundle: .module)) {
                    Text("Folder name", bundle: .module)
                }
                .onSubmit { submitFolderTextDialog() }
                Button { submitFolderTextDialog() } label: { Text("Save", bundle: .module) }
                    .disabled(trimmedName.isEmpty)
                Button(role: .cancel) {
                    store.activeDialog = nil
                    store.folderNameDraft = ""
                } label: { Text("Cancel", bundle: .module) }
            }
            .alert(Text("Delete Folder?", bundle: .module), isPresented: isDeleteFolderPresented) {
                Button(role: .destructive) {
                    if case .deleteFolder(let folder) = store.activeDialog {
                        Task { await store.confirmDeleteFolder(folder, onDeleted: onFolderDeleted) }
                    }
                } label: { Text("Delete", bundle: .module) }
                Button(role: .cancel) { store.activeDialog = nil } label: { Text("Cancel", bundle: .module) }
            } message: {
                Text("Items inside this folder will become unfiled and will not be deleted.", bundle: .module)
            }
            .confirmationDialog(destructiveTitle, isPresented: isDestructivePresented, titleVisibility: .visible) {
                Button(role: .destructive) {
                    switch store.activeDialog {
                    case .permanentDelete(let item):
                        store.confirmPermanentDelete(item)
                    case .bulkPermanentDelete(let items):
                        store.confirmBulkPermanentDelete(items)
                    case .emptyTrash:
                        store.confirmEmptyTrash()
                    default:
                        break
                    }
                } label: { destructiveButtonLabel }
                Button(role: .cancel) { store.activeDialog = nil } label: { Text("Cancel", bundle: .module) }
            } message: {
                Text("This action cannot be undone.", bundle: .module)
            }
            .alert(Text("Error", bundle: .module), isPresented: isErrorPresented) {
                Button(role: .cancel) { store.errorMessage = nil } label: { Text("OK", bundle: .module) }
            } message: {
                Text(verbatim: store.errorMessage ?? "")
            }
    }

    private func submitFolderTextDialog() {
        guard !store.folderNameDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        switch store.activeDialog {
        case .createFolder:
            Task { await store.confirmCreateFolder() }
        case .renameFolder(let folder):
            Task { await store.confirmRenameFolder(folder) }
        default:
            break
        }
    }

    private var destructiveTitle: Text {
        switch store.activeDialog {
        case .emptyTrash: Text("Empty Trash?", bundle: .module)
        case .permanentDelete: Text("Delete Item Permanently?", bundle: .module)
        case .bulkPermanentDelete(let items): Text("Delete \(items.count) Items Permanently?", bundle: .module)
        default: Text("")
        }
    }

    private var destructiveButtonLabel: Text {
        switch store.activeDialog {
        case .emptyTrash: Text("Empty Trash", bundle: .module)
        default: Text("Delete Permanently", bundle: .module)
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
