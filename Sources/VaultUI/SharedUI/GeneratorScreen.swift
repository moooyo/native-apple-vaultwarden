import SwiftUI
import VaultCore
import VaultPrimitives

/// Unified Password, Passphrase, and Username generator workspace.
public struct GeneratorScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let viewModel: GeneratorViewModel
    private let accountID: String
    private let clipboardLifetime: TimeInterval?

    @State private var showCopiedBadge = false
    @State private var copiedHistoryID: String?
    @State private var showClearHistoryConfirmation = false
    @State private var showHistoryInspector = true
    @State private var showHistorySheet = false
    @State private var copyTrigger = 0
    @State private var regenerateTrigger = 0
    @State private var modeSwitchTrigger = 0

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

        Group {
            #if os(macOS)
            HStack(spacing: 0) {
                mainScroll(viewModel: viewModel)
                if showHistoryInspector {
                    Divider()
                    historyList(viewModel: viewModel)
                        .frame(width: 280)
                }
            }
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button { showHistoryInspector.toggle() } label: {
                        Label { Text("History", bundle: .module) } icon: { Image(systemName: "clock.arrow.circlepath") }
                    }
                }
            }
            #else
            mainScroll(viewModel: viewModel)
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button { showHistorySheet = true } label: {
                            Label { Text("History", bundle: .module) } icon: { Image(systemName: "clock.arrow.circlepath") }
                        }
                    }
                }
                .sheet(isPresented: $showHistorySheet) {
                    NavigationStack {
                        historyList(viewModel: viewModel)
                            .navigationTitle(Text("History", bundle: .module))
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button { showHistorySheet = false } label: { Text("Done", bundle: .module) }
                                }
                            }
                    }
                    .presentationDetents([.medium, .large])
                }
            #endif
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .navigationTitle(Text("Generator", bundle: .module))
        .vaultHaptic(.lightImpact, trigger: copyTrigger)
        .vaultHaptic(.lightImpact, trigger: regenerateTrigger)
        .vaultHaptic(.selection, trigger: modeSwitchTrigger)
        .task(id: accountID) {
            if viewModel.generatedValue.isEmpty { viewModel.generate() }
            await viewModel.loadHistory()
        }
        .onChange(of: viewModel.mode) { _, _ in modeSwitchTrigger &+= 1; viewModel.generate() }
        .onChange(of: viewModel.passwordOptions) { _, _ in if viewModel.mode == .password { viewModel.generate() } }
        .onChange(of: viewModel.passphraseOptions) { _, _ in if viewModel.mode == .passphrase { viewModel.generate() } }
        .onChange(of: viewModel.usernameStrategy) { _, _ in if viewModel.mode == .username { viewModel.generate() } }
        .onChange(of: viewModel.usernameBaseEmail) { _, _ in viewModel.refreshUsernamePreservingRandomPart() }
        .onChange(of: viewModel.usernameCatchAllDomain) { _, _ in viewModel.refreshUsernamePreservingRandomPart() }
        .onChange(of: viewModel.usernameRandomLength) { _, _ in if viewModel.mode == .username { viewModel.generate() } }
        .onChange(of: viewModel.usernameCapitalize) { _, _ in if viewModel.mode == .username { viewModel.generate() } }
        .onChange(of: viewModel.usernameIncludeNumber) { _, _ in if viewModel.mode == .username { viewModel.generate() } }
        .onChange(of: viewModel.usernameDigitCount) { _, _ in if viewModel.mode == .username { viewModel.generate() } }
        .confirmationDialog(
            Text("Clear Generator History?", bundle: .module),
            isPresented: $showClearHistoryConfirmation,
            titleVisibility: .visible
        ) {
            Button(role: .destructive) {
                Task { await viewModel.clearHistory() }
            } label: { Text("Clear History", bundle: .module) }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        }
    }

    private func mainScroll(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return ScrollView {
            VStack(spacing: VaultTokens.Spacing.lg) {
                Picker(selection: $viewModel.mode) {
                    ForEach(GeneratorMode.allCases, id: \.self) { mode in
                        mode.labelText.tag(mode)
                    }
                } label: {
                    Text("Mode", bundle: .module)
                }
                .pickerStyle(.segmented)

                outputCard(viewModel: viewModel)

                ConcentricRectangleCard {
                    switch viewModel.mode {
                    case .password: passwordControls(viewModel: viewModel)
                    case .passphrase: passphraseControls(viewModel: viewModel)
                    case .username: usernameControls(viewModel: viewModel)
                    }
                }
            }
            .frame(maxWidth: 560)
            .padding(VaultTokens.Spacing.lg)
            .frame(maxWidth: .infinity)
        }
    }

    private func outputCard(viewModel: GeneratorViewModel) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Group {
                    if viewModel.generatedValue.isEmpty {
                        Text("Enter a valid email or domain below", bundle: .module)
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    } else if viewModel.mode == .username {
                        Text(viewModel.generatedValue)
                            .font(VaultTokens.Typography.monospacedSecret)
                            .textSelection(.enabled)
                    } else {
                        ColoredSecretText(viewModel.generatedValue, font: VaultTokens.Typography.monospacedSecret)
                            .textSelection(.enabled)
                    }
                }
                .frame(maxWidth: .infinity, minHeight: 68, alignment: .leading)

                if viewModel.mode != .username && !viewModel.generatedValue.isEmpty {
                    let style = PasswordStrengthStyle.resolve(score: strengthScore(viewModel.strengthLevel))
                    HStack(spacing: 8) {
                        HStack(spacing: 4) {
                            ForEach(0..<PasswordStrengthStyle.totalSegments, id: \.self) { idx in
                                Capsule()
                                    .fill(idx < style.segmentCount ? style.color : VaultTokens.Colors.separator.opacity(0.4))
                                    .frame(height: 4)
                            }
                        }
                        Text(style.localizedLabel(locale: locale))
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(style.color)
                        Text("· \(Int(viewModel.entropyBits.rounded())) bits")
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                }

                HStack(spacing: VaultTokens.Spacing.sm) {
                    Button {
                        copyGenerated(viewModel.generatedValue)
                    } label: {
                        Label {
                            Text(showCopiedBadge ? "Copied" : "Copy", bundle: .module)
                        } icon: {
                            Image(systemName: showCopiedBadge ? "checkmark" : "doc.on.doc")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(viewModel.generatedValue.isEmpty)

                    Button {
                        regenerateTrigger &+= 1
                        viewModel.generate()
                    } label: {
                        Label { Text("Regenerate", bundle: .module) } icon: { Image(systemName: "arrow.clockwise") }
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
    }

    private func passwordControls(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return VStack(spacing: VaultTokens.Spacing.md) {
            VStack(alignment: .leading, spacing: 4) {
                HStack {
                    Text("Length", bundle: .module)
                    Spacer()
                    Text("\(viewModel.passwordOptions.length)").monospacedDigit().foregroundStyle(.secondary)
                }
                Slider(
                    value: Binding(
                        get: { Double(viewModel.passwordOptions.length) },
                        set: { viewModel.passwordOptions.length = Int($0.rounded()) }
                    ),
                    in: Double(GeneratorViewModel.passwordLengthRange.lowerBound)...Double(GeneratorViewModel.passwordLengthRange.upperBound),
                    step: 1
                )
            }
            Divider()
            Toggle(isOn: $viewModel.passwordOptions.includeUppercase) { Text("A–Z (Uppercase)", bundle: .module) }
            Toggle(isOn: $viewModel.passwordOptions.includeLowercase) { Text("a–z (Lowercase)", bundle: .module) }
            Toggle(isOn: $viewModel.passwordOptions.includeDigits) { Text("0–9 (Numbers)", bundle: .module) }
            Toggle(isOn: $viewModel.passwordOptions.includeSymbols) { Text("!@#$ (Symbols)", bundle: .module) }
            Toggle(isOn: $viewModel.passwordOptions.avoidAmbiguous) { Text("Avoid Ambiguous Characters", bundle: .module) }
            if viewModel.passwordOptions.includeDigits {
                Stepper(value: $viewModel.passwordOptions.minDigits, in: 0...viewModel.passwordOptions.length) {
                    Text("Minimum Numbers: \(viewModel.passwordOptions.minDigits)", bundle: .module)
                }
            }
            if viewModel.passwordOptions.includeSymbols {
                Stepper(value: $viewModel.passwordOptions.minSymbols, in: 0...viewModel.passwordOptions.length) {
                    Text("Minimum Symbols: \(viewModel.passwordOptions.minSymbols)", bundle: .module)
                }
            }
        }
    }

    private func passphraseControls(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return VStack(spacing: VaultTokens.Spacing.md) {
            Stepper(value: $viewModel.passphraseOptions.wordCount, in: GeneratorViewModel.passphraseWordCountRange) {
                Text("Words: \(viewModel.passphraseOptions.wordCount)", bundle: .module)
            }
            HStack {
                Text("Word Separator", bundle: .module)
                Spacer()
                TextField("-", text: $viewModel.passphraseOptions.separator)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 64)
                    .multilineTextAlignment(.center)
            }
            Toggle(isOn: $viewModel.passphraseOptions.capitalize) { Text("Capitalize Words", bundle: .module) }
            Toggle(isOn: $viewModel.passphraseOptions.includeNumber) { Text("Include Number", bundle: .module) }
        }
    }

    private func usernameControls(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return VStack(spacing: VaultTokens.Spacing.md) {
            Picker(selection: $viewModel.usernameStrategy) {
                ForEach(UsernameStrategy.allCases, id: \.self) { s in s.labelText.tag(s) }
            } label: { Text("Strategy", bundle: .module) }

            switch viewModel.usernameStrategy {
            case .plusAddressedEmail:
                TextField(text: $viewModel.usernameBaseEmail, prompt: Text("you@example.com", bundle: .module)) {
                    Text("Base Email", bundle: .module)
                }
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.emailAddress)
                #endif
                Stepper(value: $viewModel.usernameRandomLength, in: GeneratorViewModel.usernameRandomLengthRange) {
                    Text("Random Tag Length: \(viewModel.usernameRandomLength)", bundle: .module)
                }
            case .catchAllEmail:
                TextField(text: $viewModel.usernameCatchAllDomain, prompt: Text("example.com", bundle: .module)) {
                    Text("Domain", bundle: .module)
                }
                .textFieldStyle(.roundedBorder)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                #endif
                Stepper(value: $viewModel.usernameRandomLength, in: GeneratorViewModel.usernameRandomLengthRange) {
                    Text("Random Prefix Length: \(viewModel.usernameRandomLength)", bundle: .module)
                }
            case .randomWord:
                Toggle(isOn: $viewModel.usernameCapitalize) { Text("Capitalize Word", bundle: .module) }
                Toggle(isOn: $viewModel.usernameIncludeNumber) { Text("Include Number", bundle: .module) }
                if viewModel.usernameIncludeNumber {
                    Stepper(value: $viewModel.usernameDigitCount, in: GeneratorViewModel.usernameDigitCountRange) {
                        Text("Digits: \(viewModel.usernameDigitCount)", bundle: .module)
                    }
                }
            }
        }
    }

    private func historyList(viewModel: GeneratorViewModel) -> some View {
        VStack(spacing: 0) {
            HStack {
                Text("Recent History", bundle: .module).font(VaultTokens.Typography.headline)
                Spacer()
                if !viewModel.history.isEmpty {
                    Button(role: .destructive) { showClearHistoryConfirmation = true } label: {
                        Text("Clear", bundle: .module).font(VaultTokens.Typography.caption)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(VaultTokens.Spacing.md)
            Divider()
            if viewModel.history.isEmpty {
                ContentUnavailableView {
                    Label { Text("No History", bundle: .module) } icon: { Image(systemName: "clock") }
                } description: {
                    Text("Copied passwords appear here encrypted.", bundle: .module)
                }
            } else {
                List(viewModel.history) { item in
                    Button {
                        platformBridge.copySecret(item.value, lifetime: clipboardLifetime)
                        copiedHistoryID = item.id
                        copyTrigger &+= 1
                        let id = item.id
                        Task {
                            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
                            if copiedHistoryID == id { copiedHistoryID = nil }
                        }
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(item.value)
                                    .font(VaultTokens.Typography.monospacedSecret)
                                    .lineLimit(1)
                                Text(item.createdAt, style: .relative)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if copiedHistoryID == item.id {
                                Image(systemName: "checkmark").foregroundStyle(VaultTokens.Colors.strong)
                            }
                        }
                    }
                    .buttonStyle(.plain)
                }
                .listStyle(.plain)
            }
        }
    }

    private func copyGenerated(_ value: String) {
        guard !value.isEmpty else { return }
        platformBridge.copySecret(value, lifetime: clipboardLifetime)
        Task { await viewModel.recordCurrentSecret() }
        showCopiedBadge = true
        copyTrigger &+= 1
        Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            showCopiedBadge = false
        }
    }

    private func strengthScore(_ level: PasswordStrengthLevel) -> Int {
        switch level {
        case .veryWeak: return 0
        case .weak: return 1
        case .fair: return 2
        case .strong: return 3
        case .veryStrong: return 4
        }
    }
}
