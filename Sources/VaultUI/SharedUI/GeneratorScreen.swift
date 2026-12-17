import SwiftUI
import VaultBase
import VaultCore

/// Unified Password, Passphrase, and Username generator workspace.
public struct GeneratorScreen: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    @State private var viewModel: GeneratorViewModel
    private let clipboardLifetime: TimeInterval?

    @State private var showCopiedBadge = false
    @State private var copiedHistoryID: String?
    @State private var copyBadgeTask: Task<Void, Never>?
    @State private var historyBadgeTask: Task<Void, Never>?
    @State private var showClearHistoryConfirmation = false
    @State private var showHistoryInspector = true
    @State private var showHistorySheet = false
    @State private var copyTrigger = 0
    @State private var regenerateTrigger = 0
    @State private var modeSwitchTrigger = 0

    public init(store: VaultStore) {
        self._viewModel = State(initialValue: GeneratorViewModel(engine: store.engine))
        self.clipboardLifetime = store.clipboardLifetime
    }

    public init(
        viewModel: GeneratorViewModel,
        clipboardLifetime: TimeInterval?
    ) {
        self._viewModel = State(initialValue: viewModel)
        self.clipboardLifetime = clipboardLifetime
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        Group {
            #if os(macOS)
            mainForm(viewModel: viewModel)
                .inspector(isPresented: $showHistoryInspector) {
                    historyList(viewModel: viewModel)
                        .navigationTitle(Text("History", bundle: .module))
                        .inspectorColumnWidth(min: 240, ideal: 280, max: 400)
                }
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button { showHistoryInspector.toggle() } label: {
                            Label { Text("History", bundle: .module) } icon: { Image(systemName: "clock.arrow.circlepath") }
                        }
                    }
                }
            #else
            mainForm(viewModel: viewModel)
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
                            .navigationBarTitleDisplayMode(.inline)
                            .toolbar {
                                ToolbarItem(placement: .cancellationAction) {
                                    Button(role: .close) { showHistorySheet = false } label: { Text("Close", bundle: .module) }
                                }
                            }
                    }
                    .presentationDetents([.medium, .large])
                }
            #endif
        }
        .navigationTitle(Text("Generator", bundle: .module))
        .sensoryFeedback(.impact(weight: .light), trigger: copyTrigger)
        .sensoryFeedback(.impact(weight: .light), trigger: regenerateTrigger)
        .sensoryFeedback(.selection, trigger: modeSwitchTrigger)
        .task {
            if viewModel.generatedValue.isEmpty { viewModel.generate() }
            await viewModel.loadHistory()
        }
        .onDisappear { viewModel.clear() }
        .onChange(of: viewModel.mode) { _, _ in modeSwitchTrigger &+= 1 }
    }

    private func mainForm(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Form {
            Section {
                Picker(selection: $viewModel.mode) {
                    ForEach(GeneratorMode.allCases, id: \.self) { mode in
                        mode.labelText.tag(mode)
                    }
                } label: {
                    Text("Mode", bundle: .module)
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                outputCard(viewModel: viewModel)
            }

            Section {
                switch viewModel.mode {
                case .password: passwordControls(viewModel: viewModel)
                case .passphrase: passphraseControls(viewModel: viewModel)
                case .username: usernameControls(viewModel: viewModel)
                }
            }
        }
        .formStyle(.grouped)
    }

    private func outputCard(viewModel: GeneratorViewModel) -> some View {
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
                        .privacySensitive()
                } else {
                    ColoredSecretText(viewModel.generatedValue, font: VaultTokens.Typography.monospacedSecret)
                        .textSelection(.enabled)
                }
            }
            .frame(maxWidth: .infinity, minHeight: 68, alignment: .leading)

            if viewModel.mode != .username && !viewModel.generatedValue.isEmpty {
                let level = viewModel.strengthLevel
                HStack(spacing: 8) {
                    HStack(spacing: 4) {
                        ForEach(0..<4, id: \.self) { idx in
                            Capsule()
                                .fill(idx < level.filledSegments ? level.strengthColor : VaultTokens.Colors.separator.opacity(0.4))
                                .frame(height: 4)
                        }
                    }
                    .accessibilityHidden(true)
                    Text(level.strengthLabelKey, bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(level.strengthColor)
                    Text("· \(Int(viewModel.entropyBits.rounded())) bits", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                .accessibilityElement(children: .combine)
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
                .animation(VaultMotion.snappy(reduceMotion: reduceMotion), value: showCopiedBadge)

                Button {
                    regenerateTrigger &+= 1
                    viewModel.generate()
                } label: {
                    Label { Text("Regenerate", bundle: .module) } icon: { Image(systemName: "arrow.clockwise") }
                }
                .buttonStyle(.bordered)
            }
            #if os(iOS)
            .controlSize(.large)
            #endif
        }
    }

    private func passwordControls(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Group {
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
                ) {
                    Text("Length", bundle: .module)
                }
                .labelsHidden()
            }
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
        return Group {
            Stepper(value: $viewModel.passphraseOptions.wordCount, in: GeneratorViewModel.passphraseWordCountRange) {
                Text("Words: \(viewModel.passphraseOptions.wordCount)", bundle: .module)
            }
            TextField(text: $viewModel.passphraseOptions.separator, prompt: Text(verbatim: "-")) {
                Text("Word Separator", bundle: .module)
            }
            Toggle(isOn: $viewModel.passphraseOptions.capitalize) { Text("Capitalize Words", bundle: .module) }
            Toggle(isOn: $viewModel.passphraseOptions.includeNumber) { Text("Include Number", bundle: .module) }
        }
    }

    private func usernameControls(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Group {
            Picker(selection: $viewModel.usernameStrategy) {
                ForEach(UsernameStrategy.allCases, id: \.self) { s in s.labelText.tag(s) }
            } label: { Text("Strategy", bundle: .module) }

            switch viewModel.usernameStrategy {
            case .plusAddressedEmail:
                TextField(text: $viewModel.usernameBaseEmail, prompt: Text("you@example.com", bundle: .module)) {
                    Text("Base Email", bundle: .module)
                }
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
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
                #endif
                Toggle(isOn: $viewModel.usernameCapitalize) { Text("Capitalize Word", bundle: .module) }
                Toggle(isOn: $viewModel.usernameIncludeNumber) { Text("Include Number", bundle: .module) }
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
        List(viewModel.history) { item in
            Button {
                VaultClipboard.shared.copySecret(item.value, lifetime: clipboardLifetime)
                copiedHistoryID = item.id
                copyTrigger &+= 1
                let id = item.id
                historyBadgeTask?.cancel()
                historyBadgeTask = Task {
                    try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
                    guard !Task.isCancelled else { return }
                    if copiedHistoryID == id { copiedHistoryID = nil }
                }
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(item.value)
                            .font(VaultTokens.Typography.monospacedSecret)
                            .lineLimit(1)
                            .privacySensitive()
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
            .accessibilityHint(Text("Copies to clipboard", bundle: .module))
        }
        .overlay {
            if viewModel.history.isEmpty {
                ContentUnavailableView {
                    Label { Text("No History", bundle: .module) } icon: { Image(systemName: "clock") }
                } description: {
                    Text("Copied passwords appear here encrypted.", bundle: .module)
                }
            }
        }
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button(role: .destructive) { showClearHistoryConfirmation = true } label: {
                    Label { Text("Clear History", bundle: .module) } icon: { Image(systemName: "trash") }
                }
                .disabled(viewModel.history.isEmpty)
                .alert(Text("Clear Generator History?", bundle: .module), isPresented: $showClearHistoryConfirmation) {
                    Button(role: .destructive) {
                        Task { await viewModel.clearHistory() }
                    } label: { Text("Clear History", bundle: .module) }
                    Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
                }
            }
        }
    }

    private func copyGenerated(_ value: String) {
        guard !value.isEmpty else { return }
        VaultClipboard.shared.copySecret(value, lifetime: clipboardLifetime)
        Task { await viewModel.recordCurrentSecret() }
        showCopiedBadge = true
        copyTrigger &+= 1
        copyBadgeTask?.cancel()
        copyBadgeTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            showCopiedBadge = false
        }
    }
}
