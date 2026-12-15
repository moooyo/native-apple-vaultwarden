import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Reusable SwiftUI `ViewModifier` attaching the shared `RepromptPasswordSheet`, folder
/// create/rename/delete alerts, and empty-trash / permanent-delete confirmations driven by
/// `WorkspaceCommandCoordinator`.
public struct WorkspaceAlertsAndRepromptModifier: ViewModifier {
    @Bindable var coordinator: WorkspaceCommandCoordinator
    let accountID: String

    public init(coordinator: WorkspaceCommandCoordinator, accountID: String) {
        self.coordinator = coordinator
        self.accountID = accountID
    }

    public func body(content: Content) -> some View {
        content
            .sheet(item: $coordinator.pendingRepromptAction) { action in
                RepromptPasswordSheet(
                    onVerify: { password in
                        try await coordinator.performPendingRepromptAction(action, password: password)
                    },
                    onCancel: {
                        coordinator.pendingRepromptAction = nil
                    }
                )
            }
            .alert(
                Text("New Folder", bundle: .module),
                isPresented: Binding(
                    get: {
                        if case .create = coordinator.activeFolderDialog { return true }
                        return false
                    },
                    set: { presented in
                        if !presented, case .create = coordinator.activeFolderDialog {
                            coordinator.activeFolderDialog = nil
                            coordinator.folderDialogName = ""
                        }
                    }
                )
            ) {
                TextField(
                    text: $coordinator.folderDialogName,
                    prompt: Text("Folder name", bundle: .module)
                ) {
                    Text("Folder name", bundle: .module)
                }
                .onSubmit {
                    guard !coordinator.folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                        return
                    }
                    Task {
                        await coordinator.confirmCreateFolder(accountID: accountID)
                    }
                }
                Button {
                    Task {
                        await coordinator.confirmCreateFolder(accountID: accountID)
                    }
                } label: {
                    Text("Save", bundle: .module)
                }
                .disabled(coordinator.folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Button(role: .cancel) {
                    coordinator.activeFolderDialog = nil
                    coordinator.folderDialogName = ""
                } label: {
                    Text("Cancel", bundle: .module)
                }
            }
            .alert(
                Text("Rename Folder", bundle: .module),
                isPresented: Binding(
                    get: {
                        if case .rename = coordinator.activeFolderDialog { return true }
                        return false
                    },
                    set: { presented in
                        if !presented, case .rename = coordinator.activeFolderDialog {
                            coordinator.activeFolderDialog = nil
                            coordinator.folderDialogName = ""
                        }
                    }
                )
            ) {
                TextField(
                    text: $coordinator.folderDialogName,
                    prompt: Text("Folder name", bundle: .module)
                ) {
                    Text("Folder name", bundle: .module)
                }
                .onSubmit {
                    guard case .rename(let folder) = coordinator.activeFolderDialog,
                          !coordinator.folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                        return
                    }
                    Task {
                        await coordinator.confirmRenameFolder(accountID: accountID, folder: folder)
                    }
                }
                Button {
                    guard case .rename(let folder) = coordinator.activeFolderDialog else { return }
                    Task {
                        await coordinator.confirmRenameFolder(accountID: accountID, folder: folder)
                    }
                } label: {
                    Text("Save", bundle: .module)
                }
                .disabled(coordinator.folderDialogName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                Button(role: .cancel) {
                    coordinator.activeFolderDialog = nil
                    coordinator.folderDialogName = ""
                } label: {
                    Text("Cancel", bundle: .module)
                }
            }
            .alert(
                deleteFolderTitle,
                isPresented: Binding(
                    get: {
                        if case .delete = coordinator.activeFolderDialog { return true }
                        return false
                    },
                    set: { presented in
                        if !presented, case .delete = coordinator.activeFolderDialog {
                            coordinator.activeFolderDialog = nil
                        }
                    }
                )
            ) {
                Button(role: .cancel) {
                    coordinator.activeFolderDialog = nil
                } label: {
                    Text("Cancel", bundle: .module)
                }
                Button(role: .destructive) {
                    guard case .delete(let folder) = coordinator.activeFolderDialog else { return }
                    Task {
                        await coordinator.performDeleteFolder(accountID: accountID, folder: folder)
                    }
                } label: {
                    Text("Delete Folder", bundle: .module)
                }
            } message: {
                if case .delete(let folder) = coordinator.activeFolderDialog {
                    Text(
                        "The \(folder.itemCount) item(s) in this folder will not be deleted and will move to Unfiled.",
                        bundle: .module
                    )
                }
            }
            .alert(
                Text("Empty Trash?", bundle: .module),
                isPresented: Binding(
                    get: {
                        if case .emptyTrash = coordinator.destructiveConfirmation { return true }
                        return false
                    },
                    set: { presented in
                        if !presented, case .emptyTrash = coordinator.destructiveConfirmation {
                            coordinator.destructiveConfirmation = nil
                        }
                    }
                )
            ) {
                Button(role: .cancel) {
                    coordinator.destructiveConfirmation = nil
                } label: {
                    Text("Cancel", bundle: .module)
                }
                Button(role: .destructive) {
                    Task {
                        await coordinator.confirmEmptyTrash(accountID: accountID)
                    }
                } label: {
                    Text("Empty Trash", bundle: .module)
                }
            } message: {
                Text(
                    "All trashed items will be permanently destroyed and cannot be recovered.",
                    bundle: .module
                )
            }
            .alert(
                Text("Delete Permanently?", bundle: .module),
                isPresented: Binding(
                    get: {
                        if case .permanentlyDeleteCipher = coordinator.destructiveConfirmation { return true }
                        return false
                    },
                    set: { presented in
                        if !presented, case .permanentlyDeleteCipher = coordinator.destructiveConfirmation {
                            coordinator.destructiveConfirmation = nil
                        }
                    }
                )
            ) {
                Button(role: .cancel) {
                    coordinator.destructiveConfirmation = nil
                } label: {
                    Text("Cancel", bundle: .module)
                }
                Button(role: .destructive) {
                    guard case .permanentlyDeleteCipher(let cipherID) = coordinator.destructiveConfirmation else {
                        return
                    }
                    Task {
                        await coordinator.confirmPermanentDelete(accountID: accountID, cipherID: cipherID)
                    }
                } label: {
                    Text("Delete Permanently", bundle: .module)
                }
            } message: {
                Text(
                    "This item will be permanently destroyed and cannot be recovered.",
                    bundle: .module
                )
            }
            .alert(
                bulkDeleteTitle,
                isPresented: Binding(
                    get: {
                        if case .bulkPermanentlyDelete = coordinator.destructiveConfirmation { return true }
                        return false
                    },
                    set: { presented in
                        if !presented, case .bulkPermanentlyDelete = coordinator.destructiveConfirmation {
                            coordinator.destructiveConfirmation = nil
                        }
                    }
                )
            ) {
                Button(role: .cancel) {
                    coordinator.destructiveConfirmation = nil
                } label: {
                    Text("Cancel", bundle: .module)
                }
                Button(role: .destructive) {
                    guard case .bulkPermanentlyDelete(let ids) = coordinator.destructiveConfirmation else {
                        return
                    }
                    Task {
                        await coordinator.confirmBulkPermanentDelete(accountID: accountID, cipherIDs: ids)
                    }
                } label: {
                    Text("Delete Permanently", bundle: .module)
                }
            } message: {
                Text(
                    "These items will be permanently destroyed and cannot be recovered.",
                    bundle: .module
                )
            }
    }

    private var deleteFolderTitle: Text {
        if case .delete(let folder) = coordinator.activeFolderDialog {
            return Text("Delete \"\(folder.name)\"?", bundle: .module)
        }
        return Text("Delete Folder?", bundle: .module)
    }

    private var bulkDeleteTitle: Text {
        if case .bulkPermanentlyDelete(let ids) = coordinator.destructiveConfirmation {
            return Text("Delete \(ids.count) Items Permanently?", bundle: .module)
        }
        return Text("Delete Permanently?", bundle: .module)
    }
}

public extension View {
    func workspaceAlertsAndReprompt(
        coordinator: WorkspaceCommandCoordinator,
        accountID: String
    ) -> some View {
        modifier(
            WorkspaceAlertsAndRepromptModifier(
                coordinator: coordinator,
                accountID: accountID
            )
        )
    }
}
