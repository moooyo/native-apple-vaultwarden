#if os(iOS)
import SwiftUI
import VaultDesignSystem
import VaultPrimitives

/// Interactive password generator sheet presented for iOS `SupportsGeneratePasswordCredentialsWithUI`
/// (`ASGeneratePasswordsRequest`), strictly honoring merged Apple Password Rules.
struct AutoFillGeneratePasswordView: View {
    let serviceIdentifier: String
    let rules: ApplePasswordRules
    let onUsePassword: (_ kind: ApplePasswordRules.CandidateKind, _ value: String) -> Void
    let onCancel: () -> Void

    @State private var selectedKind: ApplePasswordRules.CandidateKind = .strong
    @State private var preferredLength: Int
    @State private var passphraseWords: Int = 4
    @State private var generatedValue: String = ""
    @State private var regenerateHapticTrigger: Int = 0
    @State private var optionHapticTrigger: Int = 0

    private let allowAlphanumeric: Bool
    private let allowPassphrase: Bool

    init(
        serviceIdentifier: String,
        rules: ApplePasswordRules,
        onUsePassword: @escaping (_ kind: ApplePasswordRules.CandidateKind, _ value: String) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.serviceIdentifier = serviceIdentifier
        self.rules = rules
        self.onUsePassword = onUsePassword
        self.onCancel = onCancel

        let initialLen = rules.resolvedLength(preferred: 20)
        _preferredLength = State(initialValue: initialLen)
        self.allowAlphanumeric = (try? rules.generateAlphanumeric(preferredLength: initialLen)) != nil
        self.allowPassphrase = (try? rules.generatePassphrase(wordCount: 4)) != nil
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        if !serviceIdentifier.isEmpty {
                            Text("For \(serviceIdentifier)")
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(.secondary)
                        }
                        ColoredSecretText(
                            generatedValue,
                            font: .title3.monospaced().weight(.medium),
                            isRevealed: true,
                            lineLimit: 3
                        )
                        .privacySensitive()
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.vertical, 6)

                        HStack {
                            Button {
                                regenerateHapticTrigger &+= 1
                                regenerate()
                            } label: {
                                Label("Regenerate", systemImage: "arrow.clockwise")
                                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.large)

                            Spacer()

                            if rules.hasConstraints {
                                Label("Site Rules Applied", systemImage: "checkmark.shield")
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(VaultTokens.Colors.strong)
                            }
                        }
                    }
                } header: {
                    Text("Generated Password")
                }

                Section("Options") {
                    Picker("Style", selection: $selectedKind) {
                        Text("Strong").tag(ApplePasswordRules.CandidateKind.strong)
                        if allowAlphanumeric {
                            Text("Alphanumeric").tag(ApplePasswordRules.CandidateKind.alphanumeric)
                        }
                        if allowPassphrase {
                            Text("Passphrase").tag(ApplePasswordRules.CandidateKind.passphrase)
                        }
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: selectedKind) { _, _ in
                        optionHapticTrigger &+= 1
                        regenerate()
                    }

                    if selectedKind == .passphrase {
                        Stepper("Words: \(passphraseWords)", value: $passphraseWords, in: 3...8)
                            .onChange(of: passphraseWords) { _, _ in
                                optionHapticTrigger &+= 1
                                regenerate()
                            }
                    } else {
                        let maxLen = max(1, min(rules.maxLength ?? 64, 128))
                        let minLen = min(max(rules.minLength ?? 8, 5), maxLen)
                        let range = minLen...maxLen
                        Stepper("Length: \(preferredLength)", value: $preferredLength, in: range)
                            .onChange(of: preferredLength) { _, _ in
                                optionHapticTrigger &+= 1
                                regenerate()
                            }
                    }
                }
            }
            .navigationTitle("Generate Password")
            .navigationBarTitleDisplayMode(.inline)
            .vaultHaptic(.lightImpact, trigger: regenerateHapticTrigger)
            .vaultHaptic(.selection, trigger: optionHapticTrigger)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Use Password") {
                        onUsePassword(selectedKind, generatedValue)
                    }
                    .fontWeight(.semibold)
                    .disabled(generatedValue.isEmpty)
                }
            }
            .onAppear {
                if generatedValue.isEmpty {
                    regenerate()
                }
            }
        }
    }

    private func regenerate() {
        switch selectedKind {
        case .strong:
            if let value = try? rules.generateStrong(preferredLength: preferredLength) {
                generatedValue = value
                return
            }
        case .alphanumeric:
            if let value = try? rules.generateAlphanumeric(preferredLength: preferredLength) {
                generatedValue = value
                return
            }
        case .passphrase:
            if let value = try? rules.generatePassphrase(wordCount: passphraseWords) {
                generatedValue = value
                return
            }
        }
        generatedValue = (try? rules.generateStrong(preferredLength: preferredLength))
            ?? (try? PasswordGenerator.generate(options: PasswordOptions(length: rules.resolvedLength(preferred: preferredLength))))
            ?? ""
    }
}
#endif
