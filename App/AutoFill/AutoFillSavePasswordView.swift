#if os(iOS)
import SwiftUI
import VaultDesignSystem
import VaultAutoFillEngine

/// Confirmation sheet presented for iOS `SupportsSavePasswordCredentials` (`ASSavePasswordRequest`).
/// Allows saving a brand-new login or updating an existing matching login's password.
struct AutoFillSavePasswordView: View {
    let serviceIdentifier: String
    let existingMatches: [CredentialCandidate]
    let initialTitle: String
    let initialUsername: String
    let password: String
    let onSave: (_ title: String, _ username: String, _ targetCipherID: String?) -> Void
    let onCancel: () -> Void

    @State private var title: String
    @State private var username: String
    @State private var selectedTargetCipherID: String?
    @State private var revealPassword: Bool = false
    @State private var isSaving: Bool = false
    @State private var revealHapticTrigger: Int = 0
    @State private var saveHapticTrigger: Int = 0

    init(
        serviceIdentifier: String,
        existingMatches: [CredentialCandidate],
        initialTitle: String,
        initialUsername: String,
        password: String,
        onSave: @escaping (_ title: String, _ username: String, _ targetCipherID: String?) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.serviceIdentifier = serviceIdentifier
        self.existingMatches = existingMatches
        self.initialTitle = initialTitle
        self.initialUsername = initialUsername
        self.password = password
        self.onSave = onSave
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
                Section("Destination") {
                    Picker("Action", selection: $selectedTargetCipherID) {
                        Text("Create New Login").tag(String?.none)
                        ForEach(existingMatches) { match in
                            let detail = match.username.flatMap { $0.isEmpty ? nil : " (\($0))" } ?? ""
                            Text("Update \(match.title)\(detail)").tag(Optional(match.cipherID))
                        }
                    }
                }

                Section("Credential Details") {
                    LabeledContent("Website") {
                        Text(serviceIdentifier)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }

                    if selectedTargetCipherID == nil {
                        TextField("Title", text: $title)
                            .autocorrectionDisabled()
                    }

                    TextField("Username", text: $username)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)

                    HStack {
                        if revealPassword {
                            ColoredSecretText(
                                password,
                                font: .body.monospaced(),
                                isRevealed: true,
                                lineLimit: 2
                            )
                            .privacySensitive()
                        } else {
                            Text("••••••••••••")
                                .font(.body.monospaced())
                                .foregroundStyle(.secondary)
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
                        .buttonStyle(.plain)
                        .accessibilityLabel(revealPassword ? "Hide password" : "Show password")
                    }
                }
            }
            .navigationTitle(selectedTargetCipherID == nil ? "Save Password" : "Update Password")
            .navigationBarTitleDisplayMode(.inline)
            .interactiveDismissDisabled(isSaving)
            .vaultHaptic(.selection, trigger: revealHapticTrigger)
            .vaultHaptic(.success, trigger: saveHapticTrigger)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                        .disabled(isSaving)
                }
                ToolbarItem(placement: .confirmationAction) {
                    let isTitleMissing = selectedTargetCipherID == nil
                        && title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    Button {
                        isSaving = true
                        saveHapticTrigger &+= 1
                        onSave(title, username, selectedTargetCipherID)
                    } label: {
                        if isSaving {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Save")
                                .fontWeight(.semibold)
                        }
                    }
                    .disabled(isSaving || password.isEmpty || isTitleMissing)
                }
            }
        }
    }
}
#endif
