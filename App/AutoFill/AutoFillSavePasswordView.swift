#if os(iOS)
import SwiftUI
import VaultBase
import VaultCore
import VaultUI

/// Confirmation sheet presented for iOS `SupportsSavePasswordCredentials` (`ASSavePasswordRequest`).
/// Allows saving a brand-new login or updating an existing matching login's password.
struct AutoFillSavePasswordView: View {
    let serviceIdentifier: String
    let existingMatches: [CredentialCandidate]
    let folders: [FolderSummary]
    let initialTitle: String
    let initialUsername: String
    let password: String
    let onSave: @MainActor (_ title: String, _ username: String, _ targetCipherID: String?, _ folderID: String?) async throws -> Void
    let onComplete: @MainActor () async -> Void
    let onCancel: () -> Void

    @State private var title: String
    @State private var username: String
    @State private var selectedTargetCipherID: String?
    @State private var selectedFolderID: String?
    @State private var revealPassword: Bool = false
    @State private var isSaving: Bool = false
    @State private var errorMessage: String?
    @State private var revealHapticTrigger: Int = 0
    @State private var saveHapticTrigger: Int = 0
    @State private var errorHapticTrigger: Int = 0
    @State private var saveTask: Task<Void, Never>?

    init(
        serviceIdentifier: String,
        existingMatches: [CredentialCandidate],
        folders: [FolderSummary] = [],
        initialTitle: String,
        initialUsername: String,
        password: String,
        onSave: @escaping @MainActor (_ title: String, _ username: String, _ targetCipherID: String?, _ folderID: String?) async throws -> Void,
        onComplete: @escaping @MainActor () async -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.serviceIdentifier = serviceIdentifier
        self.existingMatches = existingMatches
        self.folders = folders
        self.initialTitle = initialTitle
        self.initialUsername = initialUsername
        self.password = password
        self.onSave = onSave
        self.onComplete = onComplete
        self.onCancel = onCancel

        let trimmedUser = initialUsername.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let exactUserMatch = existingMatches.first { candidate in
            !trimmedUser.isEmpty
                && candidate.username?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == trimmedUser
        }
        let defaultMatch: CredentialCandidate? = if let exactUserMatch {
            exactUserMatch
        } else if trimmedUser.isEmpty, existingMatches.count == 1 {
            existingMatches[0]
        } else {
            nil
        }
        let resolvedUsername: String = if !initialUsername.isEmpty {
            initialUsername
        } else if let defaultMatch {
            defaultMatch.username ?? ""
        } else {
            ""
        }
        _title = State(initialValue: defaultMatch?.title ?? (initialTitle.isEmpty ? serviceIdentifier : initialTitle))
        _username = State(initialValue: resolvedUsername)
        _selectedTargetCipherID = State(initialValue: defaultMatch?.cipherID)
    }

    private var selectedExistingMatch: CredentialCandidate? {
        guard let selectedTargetCipherID else { return nil }
        return existingMatches.first(where: { $0.cipherID == selectedTargetCipherID })
    }

    private var isTitleMissing: Bool {
        selectedTargetCipherID == nil
            && title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    private var willOverwriteSavedUsername: Bool {
        guard let match = selectedExistingMatch else { return false }
        let entered = username.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !entered.isEmpty else { return false }
        let saved = match.username?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return !saved.isEmpty && entered != saved
    }

    var body: some View {
        NavigationStack {
            Form {
                if let errorMessage {
                    Section {
                        ErrorBannerView(message: errorMessage, isInline: true)
                    }
                }

                if !existingMatches.isEmpty {
                    Section {
                        Picker(selection: $selectedTargetCipherID) {
                            Text("Create New Login", bundle: .vaultUI).tag(String?.none)
                            ForEach(existingMatches) { match in
                                let detail = match.username.flatMap { $0.isEmpty ? nil : " (\($0))" } ?? ""
                                Text("Update \(match.title)\(detail)", bundle: .vaultUI).tag(Optional(match.cipherID))
                            }
                        } label: {
                            Text("Action", bundle: .vaultUI)
                        }
                    } header: {
                        Text("Destination", bundle: .vaultUI)
                    } footer: {
                        if selectedExistingMatch?.reprompt ?? 0 != 0 {
                            Text("Master password confirmation is required to update this item.", bundle: .vaultUI)
                        }
                    }
                }

                Section {
                    LabeledContent {
                        Text(serviceIdentifier)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } label: {
                        Text("Website", bundle: .vaultUI)
                    }

                    if selectedTargetCipherID == nil {
                        TextField(text: $title) { Text("Title", bundle: .vaultUI) }
                            .autocorrectionDisabled()

                        Picker(selection: $selectedFolderID) {
                            Text("No Folder", bundle: .vaultUI).tag(String?.none)
                            ForEach(folders) { folder in
                                Text(folder.name).tag(Optional(folder.id))
                            }
                        } label: {
                            Text("Folder", bundle: .vaultUI)
                        }
                    }

                    TextField(text: $username) { Text("Username", bundle: .vaultUI) }
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)

                    HStack(alignment: .center, spacing: 8) {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Password", bundle: .vaultUI)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            if revealPassword {
                                ColoredSecretText(password, font: .body.monospaced())
                                    .fixedSize(horizontal: false, vertical: true)
                            } else {
                                Text("••••••••••••")
                                    .font(.body.monospaced())
                                    .foregroundStyle(.secondary)
                                    .accessibilityLabel(Text("Hidden", bundle: .vaultUI))
                            }
                        }
                        Spacer(minLength: 8)
                        Button {
                            revealPassword.toggle()
                            revealHapticTrigger &+= 1
                        } label: {
                            Image(systemName: revealPassword ? "eye.slash" : "eye")
                                .foregroundStyle(.secondary)
                                .frame(
                                    minWidth: VaultTokens.Spacing.minTouchTarget,
                                    minHeight: VaultTokens.Spacing.minTouchTarget
                                )
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.borderless)
                        .accessibilityLabel(Text(revealPassword ? "Hide password" : "Show password", bundle: .vaultUI))
                    }
                } header: {
                    Text("Credential Details", bundle: .vaultUI)
                } footer: {
                    if isTitleMissing {
                        Text("Enter a title to save this login.", bundle: .vaultUI)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    } else if willOverwriteSavedUsername, let previousUser = selectedExistingMatch?.username {
                        Text("Saving will replace the saved username \"\(previousUser)\".", bundle: .vaultUI)
                    }
                }
            }
            .navigationTitle(Text(selectedTargetCipherID == nil ? "Save Password" : "Update Password", bundle: .vaultUI))
            .navigationBarTitleDisplayMode(.inline)
            .interactiveDismissDisabled(isSaving)
            .sensoryFeedback(.selection, trigger: revealHapticTrigger)
            .sensoryFeedback(.success, trigger: saveHapticTrigger)
            .sensoryFeedback(.error, trigger: errorHapticTrigger)
            .onChange(of: selectedTargetCipherID) { _, newTargetID in
                guard let newTargetID,
                      let match = existingMatches.first(where: { $0.cipherID == newTargetID }) else {
                    return
                }
                if username.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                   let matchUser = match.username, !matchUser.isEmpty {
                    username = matchUser
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) {
                        saveTask?.cancel()
                        saveTask = nil
                        onCancel()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(role: .confirm) {
                        isSaving = true
                        errorMessage = nil
                        saveTask?.cancel()
                        let folderID = selectedTargetCipherID == nil ? selectedFolderID : nil
                        saveTask = Task { @MainActor in
                            do {
                                try await onSave(title, username, selectedTargetCipherID, folderID)
                                guard !Task.isCancelled else { return }
                                // Fire haptic before tearing down the view and completing the extension request.
                                saveHapticTrigger &+= 1
                                saveTask = nil
                                try? await Task.sleep(for: .milliseconds(20))
                                await onComplete()
                            } catch {
                                guard !Task.isCancelled else { return }
                                saveTask = nil
                                isSaving = false
                                if case VaultCoreError.cancelled = error { return }
                                if case AutoFillError.cancelled = error { return }
                                errorMessage = error.localizedDescription
                                errorHapticTrigger &+= 1
                            }
                        }
                    } label: {
                        if isSaving {
                            ProgressView()
                                .controlSize(.small)
                                .accessibilityLabel(Text("Saving…", bundle: .vaultUI))
                        } else {
                            Text("Save", bundle: .vaultUI)
                        }
                    }
                    .disabled(isSaving || password.isEmpty || isTitleMissing)
                    .accessibilityHint(
                        isTitleMissing
                            ? Text("Enter a title to save this login.", bundle: .vaultUI)
                            : Text("")
                    )
                }
            }
            .onDisappear {
                saveTask?.cancel()
                saveTask = nil
            }
        }
    }
}
#endif
