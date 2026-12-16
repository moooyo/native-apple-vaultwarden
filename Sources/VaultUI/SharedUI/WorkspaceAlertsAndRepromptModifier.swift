import SwiftUI
import VaultCore
import VaultPrimitives

/// Reusable SwiftUI `ViewModifier` attaching `RepromptPasswordSheet`, folder create/rename/delete
/// alerts, and destructive confirmations driven by `WorkspaceCommandCoordinator`.
public struct WorkspaceAlertsAndRepromptModifier: ViewModifier {
    @Bindable var coordinator: WorkspaceCommandCoordinator
    let accountID: String

    public init(coordinator: WorkspaceCommandCoordinator, accountID: String) {
        self.coordinator = coordinator
        self.accountID = accountID
    }

    private var isTextFolderDialogPresented: Binding<Bool> {
        Binding(
            get: {
                switch coordinator.activeFolderDialog {
                case .create, .rename: return true
                default: return false
                }
            },
            set: { if !$0 { coordinator.activeFolderDialog = nil; coordinator.folderDialogName = "" } }
        )
    }

    private var isDeleteFolderPresented: Binding<Bool> {
        Binding(
            get: { if case .delete = coordinator.activeFolderDialog { return true }; return false },
            set: { if !$0 { coordinator.activeFolderDialog = nil } }
        )
    }

    private var isDestructivePresented: Binding<Bool> {
        Binding(
            get: { coordinator.destructiveConfirmation != nil },
            set: { if !$0 { coordinator.destructiveConfirmation = nil } }
        )
    }

    public func body(content: Content) -> some View {
        let isRename: Bool = { if case .rename = coordinator.activeFolderDialog { return true }; return false }()
        let trimmedName = coordinator.folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines)

        content
            .sheet(item: $coordinator.pendingRepromptAction) { action in
                RepromptPasswordSheet(
                    onVerify: { pw in try await coordinator.performPendingRepromptAction(action, password: pw) },
                    onCancel: { coordinator.pendingRepromptAction = nil }
                )
            }
            .alert(Text(isRename ? "Rename Folder" : "New Folder", bundle: .module), isPresented: isTextFolderDialogPresented) {
                TextField(text: $coordinator.folderDialogName, prompt: Text("Folder name", bundle: .module)) {
                    Text("Folder name", bundle: .module)
                }
                .onSubmit { submitFolderTextDialog() }
                Button { submitFolderTextDialog() } label: { Text("Save", bundle: .module) }
                    .disabled(trimmedName.isEmpty)
                Button(role: .cancel) {
                    coordinator.activeFolderDialog = nil
                    coordinator.folderDialogName = ""
                } label: { Text("Cancel", bundle: .module) }
            }
            .alert(Text("Delete Folder?", bundle: .module), isPresented: isDeleteFolderPresented) {
                Button(role: .destructive) {
                    if case .delete(let folder) = coordinator.activeFolderDialog {
                        Task { await coordinator.performDeleteFolder(folder: folder) }
                    }
                } label: { Text("Delete", bundle: .module) }
                Button(role: .cancel) { coordinator.activeFolderDialog = nil } label: { Text("Cancel", bundle: .module) }
            } message: {
                Text("Items inside this folder will become unfiled and will not be deleted.", bundle: .module)
            }
            .confirmationDialog(destructiveTitle, isPresented: isDestructivePresented, titleVisibility: .visible) {
                Button(role: .destructive) {
                    guard let action = coordinator.destructiveConfirmation else { return }
                    coordinator.destructiveConfirmation = nil
                    Task { await executeDestructive(action) }
                } label: { destructiveButtonLabel }
                Button(role: .cancel) { coordinator.destructiveConfirmation = nil } label: { Text("Cancel", bundle: .module) }
            } message: {
                Text("This action cannot be undone.", bundle: .module)
            }
    }

    private func submitFolderTextDialog() {
        guard !coordinator.folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return }
        switch coordinator.activeFolderDialog {
        case .create: Task { await coordinator.confirmCreateFolder() }
        case .rename(let folder): Task { await coordinator.confirmRenameFolder(folder: folder) }
        default: break
        }
    }

    private var destructiveTitle: Text {
        switch coordinator.destructiveConfirmation {
        case .emptyTrash: Text("Empty Trash?", bundle: .module)
        case .permanentlyDeleteCipher: Text("Delete Item Permanently?", bundle: .module)
        case .bulkPermanentlyDelete(let ids): Text("Delete \(ids.count) Items Permanently?", bundle: .module)
        case nil: Text("")
        }
    }

    private var destructiveButtonLabel: Text {
        switch coordinator.destructiveConfirmation {
        case .emptyTrash: Text("Empty Trash", bundle: .module)
        default: Text("Delete Permanently", bundle: .module)
        }
    }

    private func executeDestructive(_ action: WorkspaceDestructiveConfirmation) async {
        switch action {
        case .emptyTrash: await coordinator.confirmEmptyTrash()
        case .permanentlyDeleteCipher(let id): await coordinator.confirmPermanentDelete(cipherID: id)
        case .bulkPermanentlyDelete(let ids): await coordinator.confirmBulkPermanentDelete(cipherIDs: ids)
        }
    }
}

public extension View {
    func workspaceAlertsAndReprompt(
        coordinator: WorkspaceCommandCoordinator,
        accountID: String
    ) -> some View {
        modifier(WorkspaceAlertsAndRepromptModifier(coordinator: coordinator, accountID: accountID))
    }
}
