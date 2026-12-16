import SwiftUI
import VaultCore
import VaultPrimitives

/// Modal master-password confirmation sheet for ciphers protected by `reprompt != 0`.
public struct RepromptPasswordSheet: View {
    @Environment(\.scenePhase) private var scenePhase

    private let title: Text
    private let message: Text
    private let onVerify: (String) async throws -> Void
    private let onCancel: () -> Void

    @State private var password = ""
    @State private var showPassword = false
    @State private var isVerifying = false
    @State private var errorMessage: String?
    @State private var failCount = 0
    @FocusState private var isPasswordFocused: Bool

    public init(
        title: Text? = nil,
        message: Text? = nil,
        onVerify: @escaping (String) async throws -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.title = title ?? Text("Master Password Required", bundle: .module)
        self.message = message ?? Text("Enter your master password to continue.", bundle: .module)
        self.onVerify = onVerify
        self.onCancel = onCancel
    }

    public var body: some View {
        NavigationStack {
            Form {
                if let errorMessage {
                    Section { ErrorBannerView(message: errorMessage) }
                }
                Section {
                    HStack {
                        Group {
                            if showPassword {
                                TextField(text: $password, prompt: Text("Enter master password", bundle: .module)) {
                                    Text("Master Password", bundle: .module)
                                }
                            } else {
                                SecureField(text: $password, prompt: Text("Enter master password", bundle: .module)) {
                                    Text("Master Password", bundle: .module)
                                }
                            }
                        }
                        .textContentType(.password)
                        .focused($isPasswordFocused)
                        .onSubmit { submit() }

                        Button { showPassword.toggle() } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye").foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                } header: { message }
            }
            .formStyle(.grouped)
            .navigationTitle(title)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button { password = ""; onCancel() } label: { Text("Cancel", bundle: .module) }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button { submit() } label: {
                        if isVerifying { ProgressView().controlSize(.small) } else { Text("Verify", bundle: .module) }
                    }
                    .disabled(password.isEmpty || isVerifying)
                }
            }
            .vaultHaptic(.error, trigger: failCount)
            .onAppear { isPasswordFocused = true }
            .onDisappear { password = "" }
            .onChange(of: scenePhase) { _, phase in if phase != .active { password = "" } }
        }
        #if os(macOS)
        .frame(minWidth: 380, idealWidth: 420, minHeight: 200)
        #endif
    }

    private func submit() {
        let candidate = password
        guard !candidate.isEmpty, !isVerifying else { return }
        password = ""
        isVerifying = true
        errorMessage = nil
        Task {
            defer { isVerifying = false }
            do {
                try await onVerify(candidate)
            } catch {
                errorMessage = VaultCoreError.map(error).localizedDescription
                failCount &+= 1
                isPasswordFocused = true
            }
        }
    }
}
