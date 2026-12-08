import SwiftUI
import VaultCoreAPI
import VaultProtocol
import VaultDesignSystem
import VaultGenerators
import VaultViewModels

/// Password, passphrase, and username generator workspace with live monospaced output,
/// 4-segment `PasswordStrengthStyle` meter, copy-and-record, and encrypted local history.
public struct GeneratorScreen: View {
    @Environment(\.platformBridge) private var platformBridge

    private let viewModel: GeneratorViewModel
    private let accountID: String
    private let clipboardLifetime: TimeInterval?

    @State private var showCopiedBadge = false
    @State private var copiedHistoryID: UUID?
    @State private var showClearHistoryConfirmation = false

    public init(
        viewModel: GeneratorViewModel,
        accountID: String,
        clipboardLifetime: TimeInterval?
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.clipboardLifetime = clipboardLifetime
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        ScrollView {
            VStack(spacing: VaultTokens.Spacing.lg) {
                Picker(selection: $viewModel.mode) {
                    ForEach(GeneratorMode.allCases, id: \.self) { mode in
                        mode.labelText.tag(mode)
                    }
                } label: {
                    Text("Generator Mode", bundle: .module)
                }
                .pickerStyle(.segmented)

                outputCard(viewModel: viewModel)

                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                }

                optionsCard(viewModel: viewModel)
                historyCard(viewModel: viewModel)
            }
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.lg)
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .navigationTitle(Text("Generator", bundle: .module))
        .task(id: accountID) {
            if viewModel.generatedValue.isEmpty {
                viewModel.generate()
            }
            await viewModel.loadHistory(accountID: accountID)
        }
        .onChange(of: viewModel.mode) { _, _ in
            viewModel.generate()
        }
        .onChange(of: viewModel.passwordOptions) { _, _ in
            if viewModel.mode == .password {
                viewModel.generate()
            }
        }
        .onChange(of: viewModel.passphraseOptions) { _, _ in
            if viewModel.mode == .passphrase {
                viewModel.generate()
            }
        }
        .alert(
            Text("Clear Generator History?", bundle: .module),
            isPresented: $showClearHistoryConfirmation
        ) {
            Button(role: .cancel) {
            } label: {
                Text("Cancel", bundle: .module)
            }
            Button(role: .destructive) {
                Task {
                    await viewModel.clearHistory(accountID: accountID)
                }
            } label: {
                Text("Clear History", bundle: .module)
            }
        } message: {
            Text("This removes all saved generated values stored locally on this device.", bundle: .module)
        }
    }

    // MARK: - Output Card

    private func outputCard(viewModel: GeneratorViewModel) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                    Group {
                        if viewModel.mode == .username {
                            Text(viewModel.generatedValue.isEmpty ? "—" : viewModel.generatedValue)
                                .font(VaultTokens.Typography.monospacedCode)
                                .foregroundStyle(.primary)
                                .textSelection(.enabled)
                        } else {
                            ColoredSecretText(
                                viewModel.generatedValue,
                                font: VaultTokens.Typography.monospacedCode,
                                isRevealed: true
                            )
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)

                    InlineCopyBadge(isPresented: $showCopiedBadge)
                }

                if viewModel.mode != .username {
                    strengthBar(
                        style: PasswordStrengthStyle(score: viewModel.strengthLevel.rawValue),
                        entropyBits: viewModel.entropyBits
                    )
                }

                HStack(spacing: VaultTokens.Spacing.sm) {
                    ProminentActionButton(
                        "Copy",
                        bundle: .module,
                        systemImage: "doc.on.doc"
                    ) {
                        copyGeneratedValue()
                    }
                    .disabled(viewModel.generatedValue.isEmpty)

                    Button {
                        viewModel.generate()
                    } label: {
                        Label {
                            Text("Regenerate", bundle: .module)
                        } icon: {
                            Image(systemName: "arrow.clockwise")
                        }
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                }
            }
        }
    }

    private func strengthBar(style: PasswordStrengthStyle, entropyBits: Double) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
            HStack(spacing: VaultTokens.Spacing.xxs) {
                ForEach(0..<PasswordStrengthStyle.totalSegments, id: \.self) { index in
                    Capsule()
                        .fill(index < style.segmentCount ? style.color : VaultTokens.Colors.subtleFill)
                        .frame(height: 5)
                }
            }

            HStack {
                style.labelText
                    .font(VaultTokens.Typography.caption.weight(.semibold))
                    .foregroundStyle(style.color)

                Spacer()

                Text("\(Int(entropyBits.rounded())) bits", bundle: .module)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(style.accessibilityLabelText)
    }

    // MARK: - Options Card

    @ViewBuilder
    private func optionsCard(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel

        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Options", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)

                switch viewModel.mode {
                case .password:
                    passwordOptionsView(viewModel: viewModel)
                case .passphrase:
                    passphraseOptionsView(viewModel: viewModel)
                case .username:
                    usernameOptionsView(viewModel: viewModel)
                }
            }
        }
    }

    @ViewBuilder
    private func passwordOptionsView(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel

        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            HStack {
                Text("Length", bundle: .module)
                Spacer()
                Text("\(viewModel.passwordOptions.length)")
                    .font(VaultTokens.Typography.monospacedSecret)
                    .monospacedDigit()
            }
            Slider(
                value: Binding(
                    get: { Double(viewModel.passwordOptions.length) },
                    set: { viewModel.passwordOptions.length = Int($0.rounded()) }
                ),
                in: Double(PasswordGenerator.validLengthRange.lowerBound)...64,
                step: 1
            )

            Divider()

            Toggle(isOn: $viewModel.passwordOptions.includeUppercase) {
                Text("Uppercase (A-Z)", bundle: .module)
            }
            Toggle(isOn: $viewModel.passwordOptions.includeLowercase) {
                Text("Lowercase (a-z)", bundle: .module)
            }
            Toggle(isOn: $viewModel.passwordOptions.includeDigits) {
                Text("Numbers (0-9)", bundle: .module)
            }
            Toggle(isOn: $viewModel.passwordOptions.includeSymbols) {
                Text("Symbols (!@#$%^&*)", bundle: .module)
            }
            Toggle(isOn: $viewModel.passwordOptions.avoidAmbiguous) {
                Text("Avoid Ambiguous Characters", bundle: .module)
            }

            if viewModel.passwordOptions.includeDigits {
                Stepper(
                    value: $viewModel.passwordOptions.minDigits,
                    in: 0...max(0, viewModel.passwordOptions.length - viewModel.passwordOptions.minSymbols)
                ) {
                    Text("Minimum Numbers: \(viewModel.passwordOptions.minDigits)", bundle: .module)
                }
            }

            if viewModel.passwordOptions.includeSymbols {
                Stepper(
                    value: $viewModel.passwordOptions.minSymbols,
                    in: 0...max(0, viewModel.passwordOptions.length - viewModel.passwordOptions.minDigits)
                ) {
                    Text("Minimum Symbols: \(viewModel.passwordOptions.minSymbols)", bundle: .module)
                }
            }
        }
    }

    @ViewBuilder
    private func passphraseOptionsView(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel

        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            Stepper(
                value: $viewModel.passphraseOptions.wordCount,
                in: PassphraseGenerator.validWordCountRange
            ) {
                Text("Words: \(viewModel.passphraseOptions.wordCount)", bundle: .module)
            }

            HStack {
                Text("Word Separator", bundle: .module)
                Spacer()
                TextField(
                    text: $viewModel.passphraseOptions.separator,
                    prompt: Text("-", bundle: .module)
                ) {
                    Text("Word Separator", bundle: .module)
                }
                .textFieldStyle(.roundedBorder)
                .frame(width: 72)
                .multilineTextAlignment(.center)
            }

            Toggle(isOn: $viewModel.passphraseOptions.capitalize) {
                Text("Capitalize Words", bundle: .module)
            }
            Toggle(isOn: $viewModel.passphraseOptions.includeNumber) {
                Text("Include Number", bundle: .module)
            }
        }
    }

    @ViewBuilder
    private func usernameOptionsView(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel

        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            Picker(selection: $viewModel.usernameStrategy) {
                ForEach(UsernameStrategy.allCases, id: \.self) { strategy in
                    strategy.labelText.tag(strategy)
                }
            } label: {
                Text("Username Type", bundle: .module)
            }

            switch viewModel.usernameStrategy {
            case .plusAddressedEmail:
                TextField(
                    text: $viewModel.usernameBaseEmail,
                    prompt: Text("you@example.com", bundle: .module)
                ) {
                    Text("Base Email", bundle: .module)
                }
                .textFieldStyle(.roundedBorder)
                .textContentType(.emailAddress)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.emailAddress)
                #endif

                Stepper(
                    value: $viewModel.usernameRandomLength,
                    in: UsernameGenerator.validRandomLengthRange
                ) {
                    Text("Tag Length: \(viewModel.usernameRandomLength)", bundle: .module)
                }

            case .catchAllEmail:
                TextField(
                    text: $viewModel.usernameCatchAllDomain,
                    prompt: Text("example.com", bundle: .module)
                ) {
                    Text("Domain", bundle: .module)
                }
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif

                Toggle(isOn: $viewModel.usernameCapitalize) {
                    Text("Capitalize", bundle: .module)
                }
                Toggle(isOn: $viewModel.usernameIncludeNumber) {
                    Text("Include Number", bundle: .module)
                }

            case .randomWord:
                Toggle(isOn: $viewModel.usernameCapitalize) {
                    Text("Capitalize", bundle: .module)
                }
                Toggle(isOn: $viewModel.usernameIncludeNumber) {
                    Text("Include Number", bundle: .module)
                }
                if viewModel.usernameIncludeNumber {
                    Stepper(
                        value: $viewModel.usernameDigitCount,
                        in: UsernameGenerator.validDigitCountRange
                    ) {
                        Text("Digits: \(viewModel.usernameDigitCount)", bundle: .module)
                    }
                }
            }
        }
    }

    // MARK: - Encrypted History Card

    private func historyCard(viewModel: GeneratorViewModel) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Text("History", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)

                    Spacer()

                    if !viewModel.history.isEmpty {
                        Button(role: .destructive) {
                            showClearHistoryConfirmation = true
                        } label: {
                            Text("Clear", bundle: .module)
                                .font(VaultTokens.Typography.footnote.weight(.medium))
                        }
                        .buttonStyle(.borderless)
                    }
                }

                if viewModel.isLoadingHistory {
                    ProgressView()
                        .frame(maxWidth: .infinity)
                } else if viewModel.history.isEmpty {
                    Text("Generated values you copy appear here in local encrypted storage.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(viewModel.history.enumerated()), id: \.element.id) { index, item in
                        if index > 0 {
                            Divider()
                        }
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            Button {
                                platformBridge.copySecret(item.value, lifetime: clipboardLifetime)
                                copiedHistoryID = item.id
                            } label: {
                                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                                    Text(item.value)
                                        .font(VaultTokens.Typography.monospacedSecret)
                                        .foregroundStyle(.primary)
                                        .lineLimit(2)
                                        .privacySensitive()

                                    Text(item.createdAt, format: .dateTime.month().day().hour().minute())
                                        .font(VaultTokens.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            InlineCopyBadge(
                                isPresented: Binding(
                                    get: { copiedHistoryID == item.id },
                                    set: { presented in
                                        if !presented && copiedHistoryID == item.id {
                                            copiedHistoryID = nil
                                        }
                                    }
                                )
                            )
                        }
                    }
                }
            }
        }
    }

    // MARK: - Actions

    private func copyGeneratedValue() {
        let value = viewModel.generatedValue
        guard !value.isEmpty else { return }
        platformBridge.copySecret(value, lifetime: clipboardLifetime)
        showCopiedBadge = true
        Task {
            await viewModel.recordCurrentSecret(accountID: accountID)
        }
    }
}
