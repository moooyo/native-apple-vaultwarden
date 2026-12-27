import SwiftUI
import VaultBase
import VaultCore

/// Unified Password, Passphrase, and Username generator workspace aligned with
/// `iPhone-Generator`, `iPad-Generator` (`CHANGES-2026-12-18.md §6`), and `Mac-Generator`.
public struct GeneratorScreen: View {
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.locale) private var locale
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    @State private var viewModel: GeneratorViewModel
    private let store: VaultStore?
    private let clipboardLifetimeProvider: () -> TimeInterval?

    @State private var showCopied = false
    @State private var copiedHistoryID: String?
    @State private var copyBadgeTask: Task<Void, Never>?
    @State private var showHistoryInspector = true
    @State private var showHistorySheet = false
    @State private var showHistoryPopover = false
    #if !os(macOS)
    @State private var showPhoneClearHistoryAlert = false
    @State private var showPadClearHistoryAlert = false
    #else
    @State private var showClearHistoryAlert = false
    @State private var hoveredHistoryID: String?
    #endif
    @State private var copyTrigger = 0
    @State private var regenerateTrigger = 0
    @State private var modeSwitchTrigger = 0

    public init(store: VaultStore) {
        let email = store.activeAccount?.email
        self._viewModel = State(initialValue: GeneratorViewModel(engine: store.engine, defaultEmail: email))
        self.store = store
        self.clipboardLifetimeProvider = { store.clipboardLifetime }
    }

    public init(
        viewModel: GeneratorViewModel,
        clipboardLifetime: TimeInterval?
    ) {
        self._viewModel = State(initialValue: viewModel)
        self.store = nil
        self.clipboardLifetimeProvider = { clipboardLifetime }
    }

    private var currentAccountEmail: String? {
        store?.activeAccount?.email
    }

    private var isPadRegular: Bool {
        #if os(macOS)
        return false
        #else
        return horizontalSizeClass == .regular
        #endif
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        Group {
            #if os(macOS)
            HStack(spacing: 0) {
                macGeneratorBody(viewModel: viewModel)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                if showHistoryInspector {
                    Divider()
                    macHistoryInspector(viewModel: viewModel)
                        .frame(width: 260)
                        .frame(maxHeight: .infinity)
                        .background(VaultTokens.Colors.groupedBackground)
                }
            }
            .background(VaultTokens.Colors.groupedBackground)
            .toolbar {
                ToolbarSpacer(.flexible, placement: .primaryAction)
                ToolbarItem(placement: .primaryAction) {
                    Button { showHistoryInspector.toggle() } label: {
                        Image(systemName: "sidebar.trailing")
                    }
                    .accessibilityLabel(
                        showHistoryInspector
                            ? Text("Hide Generation History", bundle: .module)
                            : Text("Show Generation History", bundle: .module)
                    )
                    .help(Text("Generation History", bundle: .module))
                }
            }
            #else
            Group {
                if isPadRegular {
                    padGeneratorBody(viewModel: viewModel)
                } else {
                    phoneGeneratorBody(viewModel: viewModel)
                }
            }
            .background(VaultTokens.Colors.groupedBackground)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        if isPadRegular {
                            showHistoryPopover.toggle()
                        } else {
                            showHistorySheet = true
                        }
                    } label: {
                        Image(systemName: "clock.arrow.circlepath")
                    }
                    .accessibilityLabel(Text("Generation History", bundle: .module))
                    .popover(isPresented: $showHistoryPopover, arrowEdge: .top) {
                        padHistoryPopover(viewModel: viewModel)
                    }
                }
            }
            .sheet(isPresented: $showHistorySheet) {
                phoneHistorySheet(viewModel: viewModel)
            }
            #endif
        }
        .navigationTitle(Text("Generator", bundle: .module))
        .sensoryFeedback(.impact(weight: .light), trigger: copyTrigger)
        .sensoryFeedback(.selection, trigger: modeSwitchTrigger)
        .sensoryFeedback(.selection, trigger: regenerateTrigger)
        .task {
            await prepareActiveGenerator()
        }
        .onChange(of: viewModel.mode) { _, _ in
            resetCopyFeedback()
            modeSwitchTrigger &+= 1
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                clearTransientSecrets()
            } else if phase == .active, viewModel.generatedValue.isEmpty {
                Task { await prepareActiveGenerator() }
            }
        }
        .onChange(of: store?.isUnlocked ?? true) { _, unlocked in
            if !unlocked {
                clearAllSecrets()
            }
        }
        .onDisappear {
            clearTransientSecrets()
        }
    }

    private func prepareActiveGenerator() async {
        viewModel.configureDefaultAlias(fromEmail: currentAccountEmail)
        if viewModel.generatedValue.isEmpty { _ = viewModel.generate() }
        await viewModel.loadHistory()
    }

    private func resetCopyFeedback() {
        copyBadgeTask?.cancel()
        copyBadgeTask = nil
        showCopied = false
    }

    private func clearTransientSecrets() {
        resetCopyFeedback()
        copiedHistoryID = nil
        viewModel.clearTransientSecrets()
    }

    private func clearAllSecrets() {
        resetCopyFeedback()
        copiedHistoryID = nil
        viewModel.clear()
    }

    private func enabledCharacterSetCount(for options: PasswordOptions) -> Int {
        (options.includeUppercase ? 1 : 0)
            + (options.includeLowercase ? 1 : 0)
            + (options.includeDigits ? 1 : 0)
            + (options.includeSymbols ? 1 : 0)
    }

    // MARK: - iPhone Single-Column Layout (`iPhone-Generator.dc.html`)

    #if !os(macOS)
    private func phoneGeneratorBody(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                modePicker(viewModel: viewModel)
                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                }
                outputCard(viewModel: viewModel, fontSize: 22, minHeight: 60, centered: false)
                iosActionButtons(viewModel: viewModel)

                Text("Options", bundle: .module)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 16)
                    .padding(.top, 4)

                iosOptionsCard(viewModel: viewModel)
            }
            .padding(.horizontal, 16)
            .padding(.top, 8)
            .padding(.bottom, 96)
        }
    }

    // MARK: - iPad Full-Width 2-Column Layout (`iPad-Generator.dc.html` & `CHANGES-2026-12-18.md §6`)
    // NO max-width cap; fills available width with 1.1 : 1 columns, 28pt spacing & side margins, 76pt output min-height.

    private func padGeneratorBody(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return GeometryReader { proxy in
            let available = max(0, proxy.size.width - 56 - 28)
            let leftWidth = available * (1.1 / 2.1)
            let rightWidth = available * (1.0 / 2.1)

            ScrollView {
                HStack(alignment: .top, spacing: 28) {
                    VStack(alignment: .leading, spacing: 16) {
                        modePicker(viewModel: viewModel)
                        if let error = viewModel.errorMessage {
                            ErrorBannerView(message: error)
                        }
                        outputCard(viewModel: viewModel, fontSize: 28, minHeight: 76, centered: false)
                        iosActionButtons(viewModel: viewModel)
                    }
                    .frame(width: leftWidth)

                    VStack(alignment: .leading, spacing: 8) {
                        Text("Options", bundle: .module)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 16)
                        iosOptionsCard(viewModel: viewModel)
                    }
                    .frame(width: rightWidth)
                }
                .padding(.horizontal, 28)
                .padding(.top, 12)
                .padding(.bottom, 40)
                .frame(maxWidth: .infinity, alignment: .top)
            }
        }
    }

    private func iosActionButtons(viewModel: GeneratorViewModel) -> some View {
        HStack(spacing: 12) {
            Button {
                regenerate(viewModel)
            } label: {
                Label {
                    Text("Regenerate", bundle: .module)
                } icon: {
                    Image(systemName: "arrow.clockwise")
                }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)
            .buttonBorderShape(.capsule)
            .controlSize(.extraLarge)

            Button {
                copyCurrent(viewModel)
            } label: {
                Label {
                    if showCopied {
                        Text("Copied", bundle: .module)
                    } else {
                        Text("Copy", bundle: .module)
                    }
                } icon: {
                    Image(systemName: showCopied ? "checkmark" : "doc.on.doc")
                }
                .font(.body.weight(.semibold))
                .frame(maxWidth: .infinity)
            }
            .buttonStyle(.borderedProminent)
            .buttonBorderShape(.capsule)
            .controlSize(.extraLarge)
            .disabled(viewModel.generatedValue.isEmpty)
        }
    }

    @ViewBuilder
    private func iosOptionsCard(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let groupShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        VStack(spacing: 0) {
            switch viewModel.mode {
            case .password:
                let enabledSets = enabledCharacterSetCount(for: viewModel.passwordOptions)
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("Length", bundle: .module).font(.body)
                        Spacer()
                        Text("\(viewModel.passwordOptions.length)")
                            .font(.system(.body, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    Slider(
                        value: Binding(
                            get: { Double(viewModel.passwordOptions.length) },
                            set: { viewModel.passwordOptions.length = Int($0.rounded()) }
                        ),
                        in: 8...64,
                        step: 1
                    )
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                Divider().padding(.leading, 16)
                iosOptionToggle(
                    title: "Uppercase",
                    hint: "A–Z",
                    isOn: $viewModel.passwordOptions.includeUppercase,
                    isDisabled: viewModel.passwordOptions.includeUppercase && enabledSets <= 1
                )
                Divider().padding(.leading, 16)
                iosOptionToggle(
                    title: "Lowercase",
                    hint: "a–z",
                    isOn: $viewModel.passwordOptions.includeLowercase,
                    isDisabled: viewModel.passwordOptions.includeLowercase && enabledSets <= 1
                )
                Divider().padding(.leading, 16)
                iosOptionToggle(
                    title: "Numbers",
                    hint: "0–9",
                    isOn: $viewModel.passwordOptions.includeDigits,
                    isDisabled: viewModel.passwordOptions.includeDigits && enabledSets <= 1
                )
                Divider().padding(.leading, 16)
                iosOptionToggle(
                    title: "Symbols",
                    hint: "!@#$%",
                    isOn: $viewModel.passwordOptions.includeSymbols,
                    isDisabled: viewModel.passwordOptions.includeSymbols && enabledSets <= 1
                )
                Divider().padding(.leading, 16)
                iosOptionToggle(title: "Avoid Ambiguous Characters", hint: "l 1 O 0", isOn: $viewModel.passwordOptions.avoidAmbiguous)

            case .passphrase:
                HStack {
                    Text("Word Count", bundle: .module).font(.body)
                    Spacer()
                    Stepper(
                        value: $viewModel.passphraseOptions.wordCount,
                        in: GeneratorViewModel.passphraseWordCountRange
                    ) {
                        Text("\(viewModel.passphraseOptions.wordCount)")
                            .font(.system(.body, design: .monospaced))
                    }
                    .fixedSize()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 16)

                VStack(alignment: .leading, spacing: 8) {
                    Text("Separator", bundle: .module).font(.body)
                    separatorSegmentedPicker(viewModel: viewModel)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                Divider().padding(.leading, 16)
                iosOptionToggle(title: "Capitalize", hint: nil, isOn: $viewModel.passphraseOptions.capitalize)
                Divider().padding(.leading, 16)
                iosOptionToggle(title: "Include Number", hint: nil, isOn: $viewModel.passphraseOptions.includeNumber)

            case .username:
                VStack(alignment: .leading, spacing: 8) {
                    Text("Alias Style", bundle: .module).font(.body)
                    aliasModeSegmentedPicker(viewModel: viewModel)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                Divider().padding(.leading, 16)

                Group {
                    if dynamicTypeSize.isAccessibilitySize {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Base Name", bundle: .module)
                                .font(.body)
                            TextField(
                                "",
                                text: $viewModel.aliasBaseName,
                                prompt: viewModel.aliasMode == .plusAddress
                                    ? Text(verbatim: "user")
                                    : Text("Optional", bundle: .module)
                            )
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        }
                    } else {
                        HStack(spacing: 12) {
                            Text("Base Name", bundle: .module)
                                .font(.body)
                                .fixedSize(horizontal: true, vertical: false)
                                .frame(minWidth: 96, alignment: .leading)
                            TextField(
                                "",
                                text: $viewModel.aliasBaseName,
                                prompt: viewModel.aliasMode == .plusAddress
                                    ? Text(verbatim: "user")
                                    : Text("Optional", bundle: .module)
                            )
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .frame(minHeight: 52)

                Divider().padding(.leading, 16)

                Group {
                    if dynamicTypeSize.isAccessibilitySize {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("Email Domain", bundle: .module)
                                .font(.body)
                            TextField("", text: $viewModel.aliasDomain, prompt: Text(verbatim: "example.com"))
                                .labelsHidden()
                                .textFieldStyle(.plain)
                                .textInputAutocapitalization(.never)
                                .keyboardType(.URL)
                                .autocorrectionDisabled()
                        }
                    } else {
                        HStack(spacing: 12) {
                            Text("Email Domain", bundle: .module)
                                .font(.body)
                                .fixedSize(horizontal: true, vertical: false)
                                .frame(minWidth: 96, alignment: .leading)
                            TextField("", text: $viewModel.aliasDomain, prompt: Text(verbatim: "example.com"))
                                .labelsHidden()
                                .textFieldStyle(.plain)
                                .textInputAutocapitalization(.never)
                                .keyboardType(.URL)
                                .autocorrectionDisabled()
                        }
                    }
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .frame(minHeight: 52)

                Divider().padding(.leading, 16)

                HStack {
                    Text("Random Suffix", bundle: .module).font(.body)
                    Spacer()
                    Stepper(value: $viewModel.aliasSuffixLength, in: 2...12) {
                        Text("\(viewModel.aliasSuffixLength) chars", bundle: .module)
                            .font(.system(.body, design: .monospaced))
                    }
                    .fixedSize()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
        }
        .background(VaultTokens.Colors.cardBackground, in: groupShape)
        .overlay {
            if contrast == .increased {
                groupShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
            }
        }
    }

    private func iosOptionToggle(
        title: LocalizedStringKey,
        hint: String?,
        isOn: Binding<Bool>,
        isDisabled: Bool = false
    ) -> some View {
        Toggle(isOn: isOn) {
            HStack(spacing: 6) {
                Text(title, bundle: .module)
                    .font(.body)
                    .lineLimit(1)
                    .minimumScaleFactor(0.85)
                if let hint {
                    Text(hint)
                        .font(.system(.subheadline, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
        .disabled(isDisabled)
        .padding(.horizontal, 16)
        .frame(minHeight: 46)
    }

    private func phoneHistorySheet(viewModel: GeneratorViewModel) -> some View {
        NavigationStack {
            historyRowsBody(viewModel: viewModel, showModePrefix: false)
                .background(VaultTokens.Colors.groupedBackground)
                .navigationTitle(Text("Generation History", bundle: .module))
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button { showHistorySheet = false } label: {
                            Image(systemName: "xmark")
                        }
                        .accessibilityLabel(Text("Close", bundle: .module))
                    }
                    if !viewModel.history.isEmpty {
                        ToolbarItem(placement: .primaryAction) {
                            Menu {
                                Button(role: .destructive) {
                                    showPhoneClearHistoryAlert = true
                                } label: {
                                    Label { Text("Clear History", bundle: .module) } icon: { Image(systemName: "trash") }
                                }
                            } label: {
                                Image(systemName: "ellipsis")
                            }
                            .accessibilityLabel(Text("More Actions", bundle: .module))
                        }
                    }
                }
                .alert(Text("Clear Generation History?", bundle: .module), isPresented: $showPhoneClearHistoryAlert) {
                    Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
                    Button(role: .destructive) {
                        Task { await viewModel.clearHistory() }
                    } label: {
                        Text("Clear History", bundle: .module)
                    }
                } message: {
                    Text("All previously copied passwords, passphrases, and usernames will be removed from this device.", bundle: .module)
                }
        }
        .presentationDetents([.medium, .large])
    }

    private func padHistoryPopover(viewModel: GeneratorViewModel) -> some View {
        VStack(spacing: 0) {
            HStack {
                Text("Generation History", bundle: .module)
                    .font(.headline)
                Spacer()
                if !viewModel.history.isEmpty {
                    Button(role: .destructive) {
                        showPadClearHistoryAlert = true
                    } label: {
                        Text("Clear", bundle: .module)
                            .font(.subheadline.weight(.semibold))
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .controlSize(.small)
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)

            Divider()

            historyRowsBody(viewModel: viewModel, showModePrefix: false)
        }
        .frame(width: 400, height: 360)
        .alert(Text("Clear Generation History?", bundle: .module), isPresented: $showPadClearHistoryAlert) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
            Button(role: .destructive) {
                Task { await viewModel.clearHistory() }
            } label: {
                Text("Clear History", bundle: .module)
            }
        } message: {
            Text("All previously copied passwords, passphrases, and usernames will be removed from this device.", bundle: .module)
        }
    }
    #endif

    // MARK: - macOS Centered 560pt Layout (`Mac-Generator.dc.html`)

    #if os(macOS)
    private func macGeneratorBody(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        let cardShape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)

        return ScrollView {
            VStack(spacing: 18) {
                modePicker(viewModel: viewModel)
                    .frame(width: 320)

                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                }

                outputCard(viewModel: viewModel, fontSize: 24, minHeight: 72, centered: true)

                // Centered action buttons below card: left = Regenerate, right = Copy (default)
                HStack(spacing: 10) {
                    Button {
                        regenerate(viewModel)
                    } label: {
                        Label {
                            Text("Regenerate", bundle: .module)
                        } icon: {
                            Image(systemName: "arrow.clockwise")
                        }
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)

                    Button {
                        copyCurrent(viewModel)
                    } label: {
                        Label {
                            if showCopied {
                                Text("Copied", bundle: .module)
                            } else {
                                Text("Copy", bundle: .module)
                            }
                        } icon: {
                            Image(systemName: showCopied ? "checkmark" : "doc.on.doc")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                    .disabled(viewModel.generatedValue.isEmpty)
                }

                // Options card
                VStack(spacing: 0) {
                    switch viewModel.mode {
                    case .password:
                        let enabledSets = enabledCharacterSetCount(for: viewModel.passwordOptions)
                        HStack(spacing: 12) {
                            Text("Length", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .frame(width: 72, alignment: .leading)
                            Slider(
                                value: Binding(
                                    get: { Double(viewModel.passwordOptions.length) },
                                    set: { viewModel.passwordOptions.length = Int($0.rounded()) }
                                ),
                                in: 8...64,
                                step: 1
                            )
                            Text("\(viewModel.passwordOptions.length)")
                                .font(.system(size: 13, design: .monospaced))
                                .frame(width: 44, height: 24)
                                .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 6))
                                .overlay(RoundedRectangle(cornerRadius: 6).strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 40)

                        Divider().padding(.horizontal, 12)
                        macOptionCheckbox(
                            title: "Uppercase",
                            hint: "A–Z",
                            isOn: $viewModel.passwordOptions.includeUppercase,
                            isDisabled: viewModel.passwordOptions.includeUppercase && enabledSets <= 1
                        )
                        Divider().padding(.horizontal, 12)
                        macOptionCheckbox(
                            title: "Lowercase",
                            hint: "a–z",
                            isOn: $viewModel.passwordOptions.includeLowercase,
                            isDisabled: viewModel.passwordOptions.includeLowercase && enabledSets <= 1
                        )
                        Divider().padding(.horizontal, 12)
                        macOptionCheckbox(
                            title: "Numbers",
                            hint: "0–9",
                            isOn: $viewModel.passwordOptions.includeDigits,
                            isDisabled: viewModel.passwordOptions.includeDigits && enabledSets <= 1
                        )
                        Divider().padding(.horizontal, 12)
                        macOptionCheckbox(
                            title: "Symbols",
                            hint: "!@#$%",
                            isOn: $viewModel.passwordOptions.includeSymbols,
                            isDisabled: viewModel.passwordOptions.includeSymbols && enabledSets <= 1
                        )
                        Divider().padding(.horizontal, 12)
                        macOptionCheckbox(title: "Avoid Ambiguous Characters", hint: "l 1 O 0", isOn: $viewModel.passwordOptions.avoidAmbiguous)

                    case .passphrase:
                        HStack {
                            Text("Word Count", bundle: .module).font(VaultTokens.Typography.macBody)
                            Spacer()
                            Stepper(
                                value: $viewModel.passphraseOptions.wordCount,
                                in: GeneratorViewModel.passphraseWordCountRange
                            ) {
                                Text("\(viewModel.passphraseOptions.wordCount)")
                                    .font(.system(size: 13, design: .monospaced))
                            }
                            .fixedSize()
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 40)

                        Divider().padding(.horizontal, 12)

                        HStack {
                            Text("Separator", bundle: .module).font(VaultTokens.Typography.macBody)
                            Spacer()
                            separatorSegmentedPicker(viewModel: viewModel)
                                .frame(width: 220)
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 40)

                        Divider().padding(.horizontal, 12)
                        macOptionCheckbox(title: "Capitalize", hint: nil, isOn: $viewModel.passphraseOptions.capitalize)
                        Divider().padding(.horizontal, 12)
                        macOptionCheckbox(title: "Include Number", hint: nil, isOn: $viewModel.passphraseOptions.includeNumber)

                    case .username:
                        HStack {
                            Text("Alias Style", bundle: .module).font(VaultTokens.Typography.macBody)
                            Spacer()
                            aliasModeSegmentedPicker(viewModel: viewModel)
                                .frame(width: 260)
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 40)

                        Divider().padding(.horizontal, 12)

                        HStack {
                            Text("Alias Prefix", bundle: .module).font(VaultTokens.Typography.macBody)
                            Spacer()
                            TextField("", text: $viewModel.aliasBaseName)
                                .labelsHidden()
                                .textFieldStyle(.plain)
                                .multilineTextAlignment(.trailing)
                                .macPlaceholder(when: viewModel.aliasBaseName.isEmpty, alignment: .trailing) {
                                    if viewModel.aliasMode == .plusAddress {
                                        Text(verbatim: "user").font(VaultTokens.Typography.macBody)
                                    } else {
                                        Text("Optional", bundle: .module).font(VaultTokens.Typography.macBody)
                                    }
                                }
                                .accessibilityLabel(Text("Alias Prefix", bundle: .module))
                                .frame(width: 220)
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 40)

                        Divider().padding(.horizontal, 12)

                        HStack {
                            Text("Domain", bundle: .module).font(VaultTokens.Typography.macBody)
                            Spacer()
                            TextField("", text: $viewModel.aliasDomain)
                                .labelsHidden()
                                .textFieldStyle(.plain)
                                .multilineTextAlignment(.trailing)
                                .macPlaceholder(when: viewModel.aliasDomain.isEmpty, alignment: .trailing) {
                                    Text(verbatim: "example.com").font(VaultTokens.Typography.macBody)
                                }
                                .accessibilityLabel(Text("Domain", bundle: .module))
                                .frame(width: 220)
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 40)

                        Divider().padding(.horizontal, 12)

                        HStack {
                            Text("Random Suffix", bundle: .module).font(VaultTokens.Typography.macBody)
                            Spacer()
                            Stepper(value: $viewModel.aliasSuffixLength, in: 2...12) {
                                Text("\(viewModel.aliasSuffixLength) chars", bundle: .module)
                                    .font(.system(size: 13, design: .monospaced))
                            }
                            .fixedSize()
                        }
                        .padding(.horizontal, 14)
                        .frame(minHeight: 40)
                    }
                }
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
                .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
            }
            .frame(maxWidth: 560)
            .padding(.horizontal, 36)
            .padding(.vertical, 28)
            .frame(maxWidth: .infinity)
        }
    }

    private func macOptionCheckbox(
        title: LocalizedStringKey,
        hint: String?,
        isOn: Binding<Bool>,
        isDisabled: Bool = false
    ) -> some View {
        HStack {
            Toggle(isOn: isOn) {
                Text(title, bundle: .module).font(VaultTokens.Typography.macBody)
            }
            .toggleStyle(.checkbox)
            .disabled(isDisabled)
            Spacer()
            if let hint {
                Text(hint)
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 38)
    }

    private func macHistoryInspector(viewModel: GeneratorViewModel) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Generation History", bundle: .module)
                    .font(VaultTokens.Typography.macSectionHeader)
                    .foregroundStyle(.secondary)
                Spacer()
                if !viewModel.history.isEmpty {
                    Button {
                        showClearHistoryAlert = true
                    } label: {
                        Text("Clear", bundle: .module)
                            .font(VaultTokens.Typography.macFootnote)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            Divider()

            historyRowsBody(viewModel: viewModel, showModePrefix: true)
        }
        .alert(Text("Clear Generation History?", bundle: .module), isPresented: $showClearHistoryAlert) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
            Button(role: .destructive) {
                Task { await viewModel.clearHistory() }
            } label: {
                Text("Clear History", bundle: .module)
            }
        } message: {
            Text("All previously copied passwords, passphrases, and usernames will be removed from this device.", bundle: .module)
        }
    }
    #endif

    // MARK: - Shared Subviews

    private func modePicker(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Picker(String(localized: "Generation Type", bundle: .module), selection: $viewModel.mode) {
            ForEach(GeneratorMode.allCases, id: \.self) { mode in
                mode.labelText.tag(mode)
            }
        }
        .pickerStyle(.segmented)
        .labelsHidden()
    }

    private func aliasModeSegmentedPicker(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Picker(String(localized: "Alias Style", bundle: .module), selection: $viewModel.aliasMode) {
            Text("Plus Address (+)", bundle: .module).tag(UsernameAliasMode.plusAddress)
            Text("Catch-All Domain", bundle: .module).tag(UsernameAliasMode.catchAll)
        }
        .pickerStyle(.segmented)
        .labelsHidden()
    }

    private func outputCard(
        viewModel: GeneratorViewModel,
        fontSize: CGFloat,
        minHeight: CGFloat,
        centered: Bool
    ) -> some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)

        return VStack(alignment: centered ? .center : .leading, spacing: 14) {
            Group {
                if viewModel.mode == .username {
                    Text(viewModel.generatedValue)
                        .font(.system(size: fontSize, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.primary)
                        .environment(\.layoutDirection, .leftToRight)
                        .privacySensitive()
                } else {
                    ColoredSecretText(
                        viewModel.generatedValue,
                        font: .system(size: fontSize, weight: .semibold, design: .monospaced),
                        isRevealed: true
                    )
                }
            }
            .multilineTextAlignment(centered ? .center : .leading)
            .textSelection(.enabled)
            .frame(maxWidth: .infinity, minHeight: minHeight, alignment: centered ? .center : .topLeading)

            if viewModel.mode == .username {
                Text(
                    viewModel.aliasMode == .plusAddress
                        ? "Creates a unique +alias delivered to your inbox."
                        : "Creates a unique address on your custom catch-all domain.",
                    bundle: .module
                )
                .font(.footnote)
                .foregroundStyle(.secondary)
            } else {
                let bits = Int(viewModel.entropyBits.rounded())
                let labelText = Text("\(Text(viewModel.strengthLevel.strengthLabelKey, bundle: .module)) · \(Text("~\(bits) bits of entropy", bundle: .module))")
                PasswordStrengthBar(
                    segmentsFilled: viewModel.strengthLevel.filledSegments,
                    tint: viewModel.strengthLevel.strengthColor,
                    labelText: labelText
                )
            }
        }
        .padding(.horizontal, 20)
        .padding(.top, 20)
        .padding(.bottom, 16)
        .background(VaultTokens.Colors.cardBackground, in: shape)
        .overlay {
            if contrast == .increased {
                shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
            }
            #if os(macOS)
            if contrast != .increased {
                shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5)
            }
            #endif
        }
    }

    private func separatorSegmentedPicker(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel
        return Picker(String(localized: "Separator", bundle: .module), selection: $viewModel.passphraseOptions.separator) {
            Text("-").tag("-")
            Text("Space", bundle: .module).tag(" ")
            Text(".").tag(".")
            Text("_").tag("_")
        }
        .pickerStyle(.segmented)
        .labelsHidden()
    }

    @ViewBuilder
    private func historyRowsBody(viewModel: GeneratorViewModel, showModePrefix: Bool) -> some View {
        if viewModel.history.isEmpty {
            VStack(spacing: 10) {
                Image(systemName: "clock.arrow.circlepath")
                    .font(.system(size: 30, weight: .regular))
                    .foregroundStyle(.secondary)
                Text("No Generation History", bundle: .module)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(.primary)
                Text("Copied passwords, passphrases, and usernames appear here.", bundle: .module)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            ScrollView {
                LazyVStack(spacing: 2) {
                    ForEach(viewModel.history) { entry in
                        let rowButton = Button {
                            copyHistory(entry)
                        } label: {
                            HStack(spacing: 10) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(entry.value)
                                        .font(.system(size: 14, design: .monospaced))
                                        .foregroundStyle(.primary)
                                        .lineLimit(2)
                                        .truncationMode(.tail)
                                        .privacySensitive()

                                    historyMetadataText(entry, showModePrefix: showModePrefix)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer(minLength: 8)
                                InlineCopyBadge(
                                    isPresented: Binding(
                                        get: { copiedHistoryID == entry.id },
                                        set: { if !$0 && copiedHistoryID == entry.id { copiedHistoryID = nil } }
                                    ),
                                    trigger: copyTrigger
                                )
                            }
                            .padding(.horizontal, 14)
                            .padding(.vertical, 8)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)

                        #if os(macOS)
                        rowButton
                            .background(
                                hoveredHistoryID == entry.id ? Color.primary.opacity(0.05) : Color.clear,
                                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                            )
                            .padding(.horizontal, 6)
                            .onHover { hovering in
                                if hovering {
                                    hoveredHistoryID = entry.id
                                } else if hoveredHistoryID == entry.id {
                                    hoveredHistoryID = nil
                                }
                            }
                        #else
                        rowButton
                        #endif
                    }
                }
                .padding(.vertical, 6)
            }
        }
    }

    private func historyMetadataText(_ entry: GeneratorHistoryItem, showModePrefix: Bool) -> Text {
        let timeStr = entry.createdAt.formatted(.relative(presentation: .named).locale(locale))
        guard showModePrefix, let rawMode = entry.mode, let mode = GeneratorMode(rawValue: rawMode) else {
            return Text(timeStr)
        }
        return Text("\(mode.labelText) · \(Text(timeStr))")
    }

    // MARK: - Actions

    private func regenerate(_ viewModel: GeneratorViewModel) {
        resetCopyFeedback()
        _ = viewModel.generate()
        regenerateTrigger &+= 1
    }

    private func copyCurrent(_ viewModel: GeneratorViewModel) {
        let capturedValue = viewModel.generatedValue
        let capturedMode = viewModel.mode
        guard !capturedValue.isEmpty else { return }
        VaultClipboard.shared.copySecret(capturedValue, lifetime: clipboardLifetimeProvider())
        VaultAccessibility.announce("Copied", bundle: .module, locale: locale)
        copyTrigger &+= 1
        showCopied = true
        copyBadgeTask?.cancel()
        copyBadgeTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            showCopied = false
        }
        Task { await viewModel.recordSecret(capturedValue, mode: capturedMode) }
    }

    private func copyHistory(_ entry: GeneratorHistoryItem) {
        VaultClipboard.shared.copySecret(entry.value, lifetime: clipboardLifetimeProvider())
        copyTrigger &+= 1
        copiedHistoryID = entry.id
    }
}
