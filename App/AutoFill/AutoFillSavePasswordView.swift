#if os(iOS)
import SwiftUI
import VaultCore
import VaultUI

/// Confirmation sheet presented for iOS `SupportsSavePasswordCredentials` (`ASSavePasswordRequest`).
/// Allows saving a brand-new login or updating an existing matching login's password.
struct AutoFillSavePasswordView: View {
    let serviceIdentifier: String
    let existingMatches: [CredentialCandidate]
    let initialTitle: String
    let initialUsername: String
    let password: String
    let onSave: @MainActor (_ title: String, _ username: String, _ targetCipherID: String?) async throws -> Void
    let onComplete: @MainActor () async -> Void
    let onCancel: () -> Void

    @State private var title: String
    @State private var username: String
    @State private var selectedTargetCipherID: String?
    @State private var revealPassword: Bool = false
    @State private var isSaving: Bool = false
    @State private var errorMessage: String?
    @State private var revealHapticTrigger: Int = 0
    @State private var saveHapticTrigger: Int = 0
    @State private var saveTask: Task<Void, Never>?

    init(
        serviceIdentifier: String,
        existingMatches: [CredentialCandidate],
        initialTitle: String,
        initialUsername: String,
        password: String,
        onSave: @escaping @MainActor (_ title: String, _ username: String, _ targetCipherID: String?) async throws -> Void,
        onComplete: @escaping @MainActor () async -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.serviceIdentifier = serviceIdentifier
        self.existingMatches = existingMatches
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
        _title = State(initialValue: exactUserMatch?.title ?? (initialTitle.isEmpty ? serviceIdentifier : initialTitle))
        _username = State(initialValue: initialUsername)
        _selectedTargetCipherID = State(initialValue: exactUserMatch?.cipherID)
    }

    var body: some View {
        NavigationStack {
            Form {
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
                    }

                    TextField(text: $username) { Text("Username", bundle: .vaultUI) }
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)

                    HStack {
                        if revealPassword {
                            ColoredSecretText(password, font: .body.monospaced(), lineLimit: 2)
                        } else {
                            Text("••••••••••••")
                                .font(.body.monospaced())
                                .foregroundStyle(.secondary)
                                .accessibilityLabel(Text("Hidden", bundle: .vaultUI))
                        }
                        Spacer()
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
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "exclamationmark.triangle.fill")
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle(Text(selectedTargetCipherID == nil ? "Save Password" : "Update Password", bundle: .vaultUI))
            .navigationBarTitleDisplayMode(.inline)
            .interactiveDismissDisabled(isSaving)
            .sensoryFeedback(.selection, trigger: revealHapticTrigger)
            .sensoryFeedback(.success, trigger: saveHapticTrigger)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) {
                        saveTask?.cancel()
                        saveTask = nil
                        onCancel()
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    let isTitleMissing = selectedTargetCipherID == nil
                        && title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    Button(role: .confirm) {
                        isSaving = true
                        errorMessage = nil
                        saveTask?.cancel()
                        saveTask = Task { @MainActor in
                            do {
                                try await onSave(title, username, selectedTargetCipherID)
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
                                errorMessage = error.localizedDescription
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
