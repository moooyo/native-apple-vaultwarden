import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Modal master-password confirmation sheet for ciphers protected by `reprompt != 0`.
///
/// Clears the entered password immediately before asynchronous verification and on
/// cancel, disappearance, or scene backgrounding so plaintext credentials never linger
/// in observable view state.
public struct RepromptPasswordSheet: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.scenePhase) private var scenePhase
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let title: Text
    private let message: Text
    private let onVerify: (String) async throws -> Void
    private let onCancel: () -> Void

    @State private var password: String = ""
    @State private var showPassword: Bool = false
    @State private var isVerifying: Bool = false
    @State private var errorMessage: String?
    @State private var failCount: Int = 0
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
                    Section {
                        ErrorBannerView(message: errorMessage)
                    }
                }

                Section {
                    HStack(spacing: VaultTokens.Spacing.xs) {
                        Group {
                            if showPassword {
                                TextField(
                                    text: $password,
                                    prompt: Text("Enter master password", bundle: .module)
                                ) {
                                    Text("Master Password", bundle: .module)
                                }
                            } else {
                                SecureField(
                                    text: $password,
                                    prompt: Text("Enter master password", bundle: .module)
                                ) {
                                    Text("Master Password", bundle: .module)
                                }
                            }
                        }
                        .textContentType(.password)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .submitLabel(.done)
                        #endif
                        .privacySensitive()
                        .focused($isPasswordFocused)
                        .disabled(isVerifying)
                        .onChange(of: password) { _, newValue in
                            if !newValue.isEmpty {
                                errorMessage = nil
                            }
                        }
                        .onSubmit {
                            submit()
                        }

                        Button {
                            let wasFocused = isPasswordFocused
                            showPassword.toggle()
                            if wasFocused {
                                Task { @MainActor in
                                    isPasswordFocused = true
                                }
                            }
                        } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye")
                                .foregroundStyle(.secondary)
                                #if os(macOS)
                                .frame(width: 24, height: 24)
                                .contentShape(Rectangle())
                                #else
                                .frame(
                                    minWidth: VaultTokens.Spacing.minTouchTarget,
                                    minHeight: VaultTokens.Spacing.minTouchTarget
                                )
                                .contentShape(Rectangle())
                                #endif
                        }
                        .buttonStyle(.plain)
                        .disabled(isVerifying)
                        #if os(macOS)
                        .help(
                            showPassword
                                ? Text("Hide password", bundle: .module)
                                : Text("Show password", bundle: .module)
                        )
                        #endif
                        .accessibilityLabel(
                            showPassword
                                ? Text("Hide password", bundle: .module)
                                : Text("Show password", bundle: .module)
                        )
                    }
                    .vaultShake(trigger: failCount)
                    .vaultHaptic(.error, trigger: failCount)
                } header: {
                    HStack(spacing: VaultTokens.Spacing.xs) {
                        Image(systemName: "lock.shield.fill")
                            .foregroundStyle(Color.accentColor)
                            .accessibilityHidden(true)
                        Text("Master Password", bundle: .module)
                    }
                } footer: {
                    message
                }
            }
            .formStyle(.grouped)
            .navigationTitle(title)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        password = ""
                        onCancel()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(isVerifying)
                }

                ToolbarItem(placement: .confirmationAction) {
                    let isEnabled = !password.isEmpty && !isVerifying
                    #if os(macOS)
                    let useDarkHCBlack = isEnabled && controlActiveState == .key && colorScheme == .dark && contrast == .increased
                    Button {
                        submit()
                    } label: {
                        let continueLabel = Group {
                            if isVerifying {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(useDarkHCBlack ? Color.black : nil)
                            } else {
                                Text("Continue", bundle: .module)
                                    .fontWeight(.semibold)
                            }
                        }
                        if useDarkHCBlack {
                            continueLabel.foregroundStyle(Color.black)
                        } else {
                            continueLabel
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isEnabled)
                    #else
                    Button {
                        submit()
                    } label: {
                        if isVerifying {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Continue", bundle: .module)
                                .fontWeight(.semibold)
                        }
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!isEnabled)
                    #endif
                }
            }
            .onAppear {
                Task { @MainActor in
                    isPasswordFocused = true
                }
            }
            .onDisappear {
                password = ""
            }
            .onChange(of: scenePhase) { _, newPhase in
                if newPhase != .active {
                    password = ""
                }
            }
        }
        .interactiveDismissDisabled(isVerifying)
        #if os(macOS)
        .frame(width: 420)
        .frame(minHeight: 240, idealHeight: 270)
        .macScreenCaptureProtected()
        #else
        .presentationDetents([.medium, .large])
        .presentationDragIndicator(.visible)
        .presentationSizing(.form)
        #endif
    }

    private func submit() {
        let entered = password
        guard !entered.isEmpty, !isVerifying else { return }
        // Clear observable password immediately before any suspension point.
        password = ""
        errorMessage = nil
        isVerifying = true

        Task {
            do {
                try await onVerify(entered)
                isVerifying = false
            } catch {
                isVerifying = false
                errorMessage = error.localizedDescription
                failCount &+= 1
                await Task.yield()
                isPasswordFocused = true
            }
        }
    }
}
