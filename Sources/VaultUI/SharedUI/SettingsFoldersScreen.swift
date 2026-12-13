import SwiftUI
import VaultPrimitives

// MARK: - Settings Folders Management Screen (§5.7, §5.11, §6.9)

struct SettingsFoldersScreen: View {
    let folders: [FolderSummary]
    let onCreateFolder: ((String) async -> Void)?
    let onRenameFolder: ((String, String) async -> Void)?
    let onDeleteFolder: ((String) async -> Void)?

    @State private var showCreateAlert = false
    @State private var newFolderName = ""
    @State private var renamingFolder: FolderSummary?
    @State private var renameDraft = ""
    @State private var pendingDeleteFolder: FolderSummary?
    @State private var successHapticTrigger = 0
    @State private var warningHapticTrigger = 0

    var body: some View {
        List {
            if folders.isEmpty {
                ContentUnavailableView {
                    Label {
                        Text("No Folders", bundle: .module)
                    } icon: {
                        Image(systemName: "folder")
                    }
                } description: {
                    Text("Create a folder to organize your vault items.", bundle: .module)
                }
            } else {
                ForEach(folders) { folder in
                    HStack {
                        Label(folder.name, systemImage: "folder")
                        Spacer()
                        Text("\(folder.itemCount)")
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                            .accessibilityLabel(Text("\(folder.itemCount) items", bundle: .module))
                    }
                    .accessibilityElement(children: .combine)
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        if onDeleteFolder != nil {
                            Button(role: .destructive) {
                                warningHapticTrigger &+= 1
                                if folder.itemCount == 0 {
                                    Task { await onDeleteFolder?(folder.id) }
                                } else {
                                    pendingDeleteFolder = folder
                                }
                            } label: {
                                Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
                            }
                        }
                        if onRenameFolder != nil {
                            Button {
                                renamingFolder = folder
                                renameDraft = folder.name
                            } label: {
                                Label { Text("Rename", bundle: .module) } icon: { Image(systemName: "pencil") }
                            }
                            .tint(.accentColor)
                        }
                    }
                    .contextMenu {
                        if onRenameFolder != nil {
                            Button {
                                renamingFolder = folder
                                renameDraft = folder.name
                            } label: {
                                Label { Text("Rename", bundle: .module) } icon: { Image(systemName: "pencil") }
                            }
                        }
                        if onDeleteFolder != nil {
                            Button(role: .destructive) {
                                warningHapticTrigger &+= 1
                                if folder.itemCount == 0 {
                                    Task { await onDeleteFolder?(folder.id) }
                                } else {
                                    pendingDeleteFolder = folder
                                }
                            } label: {
                                Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
                            }
                        }
                    }
                }
            }
        }
        #if os(iOS)
        .listStyle(.insetGrouped)
        #else
        .listStyle(.inset)
        #endif
        .navigationTitle(Text("Folders", bundle: .module))
        .vaultHaptic(.success, trigger: successHapticTrigger)
        .vaultHaptic(.warning, trigger: warningHapticTrigger)
        .toolbar {
            if onCreateFolder != nil {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        newFolderName = ""
                        showCreateAlert = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .accessibilityLabel(Text("New Folder", bundle: .module))
                }
            }
        }
        .alert(Text("New Folder", bundle: .module), isPresented: $showCreateAlert) {
            TextField(text: $newFolderName) {
                Text("Folder name", bundle: .module)
            }
            .onSubmit {
                let trimmed = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return }
                newFolderName = ""
                showCreateAlert = false
                successHapticTrigger &+= 1
                Task { await onCreateFolder?(trimmed) }
            }
            Button(role: .cancel) { newFolderName = "" } label: { Text("Cancel", bundle: .module) }
            Button {
                let trimmed = newFolderName.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { return }
                newFolderName = ""
                Task { await onCreateFolder?(trimmed) }
            } label: {
                Text("Save", bundle: .module)
            }
            .disabled(newFolderName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .alert(
            Text("Rename Folder", bundle: .module),
            isPresented: Binding(
                get: { renamingFolder != nil },
                set: { if !$0 { renamingFolder = nil } }
            )
        ) {
            TextField(text: $renameDraft) {
                Text("Folder name", bundle: .module)
            }
            .onSubmit {
                let trimmed = renameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let folder = renamingFolder, !trimmed.isEmpty else { return }
                renamingFolder = nil
                Task { await onRenameFolder?(folder.id, trimmed) }
            }
            Button(role: .cancel) { renamingFolder = nil } label: { Text("Cancel", bundle: .module) }
            Button {
                let trimmed = renameDraft.trimmingCharacters(in: .whitespacesAndNewlines)
                guard let folder = renamingFolder, !trimmed.isEmpty else { return }
                renamingFolder = nil
                Task { await onRenameFolder?(folder.id, trimmed) }
            } label: {
                Text("Save", bundle: .module)
            }
            .disabled(renameDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
        .alert(
            Text("Delete \"\(pendingDeleteFolder?.name ?? "")\"?", bundle: .module),
            isPresented: Binding(
                get: { pendingDeleteFolder != nil },
                set: { if !$0 { pendingDeleteFolder = nil } }
            )
        ) {
            Button(role: .cancel) { pendingDeleteFolder = nil } label: { Text("Cancel", bundle: .module) }
            Button(role: .destructive) {
                guard let folder = pendingDeleteFolder else { return }
                pendingDeleteFolder = nil
                Task { await onDeleteFolder?(folder.id) }
            } label: {
                Text("Delete", bundle: .module)
            }
        } message: {
            Text(
                "The \(pendingDeleteFolder?.itemCount ?? 0) items in this folder will not be deleted and will move to Unfiled.",
                bundle: .module
            )
        }
    }
}
