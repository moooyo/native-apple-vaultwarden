import SwiftUI
import VaultBase
import VaultCore

/// Modal master-password confirmation sheet for ciphers protected by `reprompt != 0`.
public struct RepromptPasswordSheet: View {
    @Environment(\.scenePhase) private var scenePhase
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let title: Text
    private let message: Text
    private let onVerify: (String) async throws -> Void
    private let onCancel: () -> Void

    @State private var password = ""
    @State private var showPassword = false
    @State private var isVerifying = false
    @State private var errorMessage: String?
    @State private var failCount = 0
    @State private var verifyTask: Task<Void, Never>?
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
        Group {
            #if os(macOS)
            macBody
            #else
            iosBody
            #endif
        }
        .interactiveDismissDisabled(isVerifying)
        .sensoryFeedback(.error, trigger: failCount)
        .onAppear { isPasswordFocused = true }
        .onChange(of: password) { _, newValue in
            if !newValue.isEmpty, errorMessage != nil {
                errorMessage = nil
            }
        }
        .onDisappear {
            verifyTask?.cancel()
            verifyTask = nil
            password = ""
            showPassword = false
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                password = ""
                showPassword = false
            }
        }
    }

    #if os(macOS)
    private var macBody: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 14) {
                title
                    .font(.system(size: 16, weight: .bold))

                if let errorMessage {
                    ErrorBannerView(message: errorMessage, isInline: true)
                }

                HStack(spacing: 8) {
                    Group {
                        if showPassword {
                            TextField("", text: $password)
                        } else {
                            SecureField("", text: $password)
                        }
                    }
                    .labelsHidden()
                    .textFieldStyle(.plain)
                    .font(.system(size: 14))
                    .macPlaceholder(when: password.isEmpty) {
                        Text("Enter master password", bundle: .module)
                            .font(.system(size: 14))
                    }
                    .accessibilityLabel(Text("Master Password", bundle: .module))
                    .disablePasswordAutoFill()
                    .privacySensitive()
                    .focused($isPasswordFocused)
                    .onSubmit { submit() }

                    Button {
                        showPassword.toggle()
                        Task { @MainActor in isPasswordFocused = true }
                    } label: {
                        Image(systemName: showPassword ? "eye.slash" : "eye")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                            .frame(width: 24, height: 24)
                    }
                    .buttonStyle(.plain)
                    .help(Text(showPassword ? "Hide password" : "Show password", bundle: .module))
                    .accessibilityLabel(Text(showPassword ? "Hide password" : "Show password", bundle: .module))
                }
                .padding(.horizontal, 12)
                .frame(height: 38)
                .macPasswordFocusRing(
                    isFocused: isPasswordFocused && controlActiveState == .key,
                    cornerRadius: VaultTokens.detailCardCornerRadius
                )
                .vaultShake(trigger: failCount)

                message
                    .font(VaultTokens.Typography.macFootnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(20)

            Spacer(minLength: 0)

            Divider()

            HStack {
                Spacer()
                Button(role: .cancel) {
                    cancelAndDismiss()
                } label: {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .disabled(isVerifying)
                .keyboardShortcut(.cancelAction)

                Button { submit() } label: {
                    if isVerifying {
                        ProgressView()
                            .controlSize(.small)
                            .accessibilityLabel(Text("Verifying…", bundle: .module))
                    } else {
                        Text("Verify", bundle: .module)
                    }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .disabled(password.isEmpty || isVerifying)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
        }
        .frame(width: 420)
        .fixedSize(horizontal: false, vertical: true)
        .frame(minHeight: 210)
        .background(VaultTokens.Colors.groupedBackground)
    }
    #else
    private var iosBody: some View {
        NavigationStack {
            Form {
                if let errorMessage {
                    Section { ErrorBannerView(message: errorMessage, isInline: true) }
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
                        .disablePasswordAutoFill()
                        .privacySensitive()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .focused($isPasswordFocused)
                        .onSubmit { submit() }

                        Button {
                            showPassword.toggle()
                            Task { @MainActor in isPasswordFocused = true }
                        } label: {
                            Label {
                                Text(showPassword ? "Hide password" : "Show password", bundle: .module)
                            } icon: {
                                Image(systemName: showPassword ? "eye.slash" : "eye")
                            }
                            .labelStyle(.iconOnly)
                            #if os(iOS)
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            .contentShape(Rectangle())
                            #endif
                        }
                        .buttonStyle(.borderless)
                        .help(Text(showPassword ? "Hide password" : "Show password", bundle: .module))
                    }
                    .vaultShake(trigger: failCount)
                } footer: { message }
            }
            .formStyle(.grouped)
            .navigationTitle(title)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel) { cancelAndDismiss() }
                        .disabled(isVerifying)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button(role: .confirm) { submit() } label: {
                        if isVerifying {
                            ProgressView()
                                .controlSize(.small)
                                .accessibilityLabel(Text("Verifying…", bundle: .module))
                        } else {
                            Text("Verify", bundle: .module)
                        }
                    }
                    .disabled(password.isEmpty || isVerifying)
                }
            }
        }
    }
    #endif

    private func cancelAndDismiss() {
        verifyTask?.cancel()
        verifyTask = nil
        password = ""
        showPassword = false
        onCancel()
    }

    private func submit() {
        let candidate = password
        guard !candidate.isEmpty, !isVerifying else { return }
        password = ""
        isVerifying = true
        errorMessage = nil
        verifyTask?.cancel()
        verifyTask = Task {
            defer {
                isVerifying = false
                verifyTask = nil
            }
            do {
                try await onVerify(candidate)
            } catch {
                guard !Task.isCancelled else { return }
                let mapped = VaultCoreError.map(error)
                if mapped == .invalidCredentials {
                    errorMessage = String(localized: "Incorrect master password", bundle: .module)
                } else {
                    errorMessage = mapped.localizedDescription
                }
                failCount &+= 1
                isPasswordFocused = true
            }
        }
    }
}
