import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Password, passphrase, and username generator workspace aligned with the 2026-12-09 handoff:
/// - Fixed-height output card across all 3 modes so options below never jump (§9.6 #10).
/// - Live editable username base email / domain preserving the random suffix (§5.9, §7.7).
/// - Collapsible right-hand encrypted History inspector on macOS; sheet & card on mobile.
public struct GeneratorScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.locale) private var locale
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private let viewModel: GeneratorViewModel
    private let accountID: String
    private let clipboardLifetime: TimeInterval?

    @State private var showCopiedBadge = false
    @State private var copiedHistoryID: UUID?
    @State private var showClearHistoryConfirmation = false
    @State private var showHistoryInspector = true
    @State private var showHistorySheet = false
    @State private var copyTrigger = 0
    @State private var regenerateTrigger = 0
    @State private var modeSwitchTrigger = 0
    @ScaledMetric(relativeTo: .title3) private var outputBoxHeight: CGFloat = 76
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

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
                generatorMainScroll(viewModel: viewModel, includeInlineHistory: false)

                if showHistoryInspector {
                    Divider()
                    macHistoryPane(viewModel: viewModel)
                        .frame(width: 280)
                        .transition(reduceMotion ? .opacity : .move(edge: .trailing).combined(with: .opacity))
                }
            }
            .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.28), value: showHistoryInspector)
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        showHistoryInspector.toggle()
                    } label: {
                        Label {
                            Text("History", bundle: .module)
                        } icon: {
                            Image(systemName: "clock.arrow.circlepath")
                        }
                    }
                    .help(Text("Toggle History", bundle: .module))
                    .accessibilityAddTraits(showHistoryInspector ? .isSelected : [])
                    .accessibilityValue(
                        showHistoryInspector
                            ? Text("Shown", bundle: .module)
                            : Text("Hidden", bundle: .module)
                    )
                }
            }
            #else
            generatorMainScroll(viewModel: viewModel, includeInlineHistory: false)
                .toolbar {
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            showHistorySheet = true
                        } label: {
                            Label {
                                Text("History", bundle: .module)
                            } icon: {
                                Image(systemName: "clock.arrow.circlepath")
                            }
                        }
                        .accessibilityLabel(Text("History", bundle: .module))
                        .popover(isPresented: Binding(
                            get: { showHistorySheet && horizontalSizeClass == .regular },
                            set: { showHistorySheet = $0 }
                        )) {
                            mobileHistorySheet(viewModel: viewModel)
                                .frame(minWidth: 340, minHeight: 360)
                        }
                    }
                }
                .sheet(isPresented: Binding(
                    get: { showHistorySheet && horizontalSizeClass != .regular },
                    set: { showHistorySheet = $0 }
                )) {
                    mobileHistorySheet(viewModel: viewModel)
                        .presentationDetents([.medium, .large])
                        .presentationDragIndicator(.visible)
                }
            #endif
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .navigationTitle(Text("Generator", bundle: .module))
        .vaultHaptic(.lightImpact, trigger: copyTrigger)
        .vaultHaptic(.lightImpact, trigger: regenerateTrigger)
        .vaultHaptic(.selection, trigger: modeSwitchTrigger)
        .task(id: accountID) {
            if viewModel.generatedValue.isEmpty {
                viewModel.generate()
            }
            await viewModel.loadHistory(accountID: accountID)
        }
        .onChange(of: viewModel.mode) { _, _ in
            modeSwitchTrigger &+= 1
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
        .onChange(of: viewModel.usernameStrategy) { _, _ in
            if viewModel.mode == .username {
                viewModel.generate()
            }
        }
        .onChange(of: viewModel.usernameRandomLength) { _, _ in
            if viewModel.mode == .username {
                viewModel.generate()
            }
        }
        .onChange(of: viewModel.usernameCapitalize) { _, _ in
            if viewModel.mode == .username {
                viewModel.generate()
            }
        }
        .onChange(of: viewModel.usernameIncludeNumber) { _, _ in
            if viewModel.mode == .username {
                viewModel.generate()
            }
        }
        .onChange(of: viewModel.usernameDigitCount) { _, _ in
            if viewModel.mode == .username {
                viewModel.generate()
            }
        }
        .onChange(of: viewModel.usernameBaseEmail) { _, _ in
            viewModel.refreshUsernamePreservingRandomPart()
        }
        .onChange(of: viewModel.usernameCatchAllDomain) { _, _ in
            viewModel.refreshUsernamePreservingRandomPart()
        }
        #if os(macOS)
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
        #endif
    }

    private func generatorMainScroll(
        viewModel: GeneratorViewModel,
        includeInlineHistory: Bool
    ) -> some View {
        @Bindable var viewModel = viewModel

        return ScrollView {
            VStack(spacing: VaultTokens.Spacing.md) {
                Picker(selection: $viewModel.mode) {
                    ForEach(GeneratorMode.allCases, id: \.self) { mode in
                        mode.labelText.tag(mode)
                    }
                } label: {
                    Text("Generator Mode", bundle: .module)
                }
                .pickerStyle(.segmented)
                .labelsHidden()

                outputCard(viewModel: viewModel)

                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error)
                }

                optionsCard(viewModel: viewModel)

                if includeInlineHistory {
                    historyCard(viewModel: viewModel)
                }
            }
            .frame(maxWidth: 560)
            .frame(maxWidth: .infinity)
            #if os(macOS)
            .padding(VaultTokens.Spacing.lg)
            #else
            .padding(.horizontal, VaultTokens.Spacing.lg)
            .padding(.top, VaultTokens.Spacing.sm)
            .padding(.bottom, VaultTokens.Spacing.xxl)
            #endif
        }
    }

    // MARK: - Output Card (Fixed Height Invariant §9.6 #10)

    private func outputCard(viewModel: GeneratorViewModel) -> some View {
        return ConcentricRectangleCard {
            let outputLayout = dynamicTypeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.xs))
                : AnyLayout(HStackLayout(alignment: .center, spacing: VaultTokens.Spacing.sm))

            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                outputLayout {
                    Group {
                        if viewModel.mode == .username {
                            Text(viewModel.generatedValue.isEmpty ? "—" : viewModel.generatedValue)
                                .font(VaultTokens.Typography.monospacedCode)
                                .foregroundStyle(.primary)
                                .lineLimit(dynamicTypeSize.isAccessibilitySize ? 5 : 3)
                                .minimumScaleFactor(0.75)
                                .textSelection(.enabled)
                        } else {
                            ColoredSecretText(
                                viewModel.generatedValue,
                                font: VaultTokens.Typography.monospacedCode,
                                isRevealed: true,
                                lineLimit: dynamicTypeSize.isAccessibilitySize ? 5 : 3
                            )
                            .minimumScaleFactor(0.75)
                        }
                    }
                    .environment(\.layoutDirection, .leftToRight)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .contentTransition(.opacity)

                    InlineCopyBadge(isPresented: $showCopiedBadge, trigger: copyTrigger)
                }
                .frame(minHeight: outputBoxHeight)

                // Render the real strength bar invisibly in username mode so vertical geometry
                // stays pixel-identical across all 3 modes and Dynamic Type sizes (§9.6 #10).
                strengthBar(
                    style: PasswordStrengthStyle(score: viewModel.strengthLevel.rawValue),
                    entropyBits: viewModel.entropyBits
                )
                .opacity(viewModel.mode == .username ? 0 : 1)
                .accessibilityHidden(viewModel.mode == .username)

                let actionLayout = dynamicTypeSize.isAccessibilitySize
                    ? AnyLayout(VStackLayout(spacing: VaultTokens.Spacing.sm))
                    : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.sm))

                actionLayout {
                    Button {
                        regenerateTrigger &+= 1
                        withAnimation(VaultMotion.snappy(reduceMotion: reduceMotion)) {
                            _ = viewModel.generate()
                        }
                        VaultAccessibility.announce("Generated new value", bundle: .module, locale: locale)
                    } label: {
                        Label {
                            Text("Regenerate", bundle: .module)
                                .lineLimit(1)
                                .minimumScaleFactor(0.75)
                        } icon: {
                            Image(systemName: "arrow.clockwise")
                        }
                        #if os(macOS)
                        .frame(maxWidth: .infinity)
                        #else
                        .frame(maxWidth: .infinity, minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                        #endif
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)

                    ProminentActionButton(
                        "Copy",
                        bundle: .module,
                        systemImage: "doc.on.doc"
                    ) {
                        copyGeneratedValue()
                    }
                    .disabled(viewModel.generatedValue.isEmpty)
                }
            }
        }
    }

    private func strengthBar(style: PasswordStrengthStyle, entropyBits: Double) -> some View {
        let roundedBits = Int(entropyBits.rounded())
        return VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
            HStack(spacing: VaultTokens.Spacing.xxs) {
                ForEach(0..<PasswordStrengthStyle.totalSegments, id: \.self) { index in
                    Capsule()
                        .fill(index < style.segmentCount ? style.color : VaultTokens.Colors.subtleFill)
                        .frame(height: 5)
                }
            }
            .animation(VaultMotion.smooth(reduceMotion: reduceMotion, duration: 0.24), value: style.segmentCount)

            HStack {
                style.labelText
                    .font(VaultTokens.Typography.caption.weight(.semibold))
                    .foregroundStyle(style.color)

                Spacer()

                Text("\(roundedBits) bits", bundle: .module)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(style.accessibilityLabelText)
        .accessibilityValue(Text("\(roundedBits) bits", bundle: .module))
    }

    // MARK: - Options Card

    @ViewBuilder
    private func optionsCard(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel

        #if os(macOS)
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                Text("Options", bundle: .module)
                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .accessibilityAddTraits(.isHeader)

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
        #else
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            Text("Options", bundle: .module)
                .font(VaultTokens.Typography.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, VaultTokens.Spacing.md)
                .accessibilityAddTraits(.isHeader)

            ConcentricRectangleCard {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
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
        #endif
    }

    @ViewBuilder
    private func passwordOptionsView(viewModel: GeneratorViewModel) -> some View {
        @Bindable var viewModel = viewModel

        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            #if os(macOS)
            Stepper(
                value: $viewModel.passwordOptions.length,
                in: PasswordGenerator.validLengthRange.lowerBound...64
            ) {
                HStack {
                    Text("Length", bundle: .module)
                    Spacer()
                    Text("\(viewModel.passwordOptions.length)")
                        .font(VaultTokens.Typography.monospacedSecret)
                        .monospacedDigit()
                }
            }
            #else
            HStack {
                Text("Length", bundle: .module)
                Spacer()
                Text("\(viewModel.passwordOptions.length)")
                    .font(VaultTokens.Typography.monospacedSecret)
                    .monospacedDigit()
            }
            .accessibilityHidden(true)
            Slider(
                value: Binding(
                    get: { Double(viewModel.passwordOptions.length) },
                    set: { viewModel.passwordOptions.length = Int($0.rounded()) }
                ),
                in: Double(PasswordGenerator.validLengthRange.lowerBound)...64,
                step: 1
            ) {
                Text("Length", bundle: .module)
            }
            .accessibilityLabel(Text("Length", bundle: .module))
            .accessibilityValue(Text("\(viewModel.passwordOptions.length)"))
            #endif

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

            if viewModel.passwordOptions.includeDigits || viewModel.passwordOptions.includeSymbols {
                Divider()
            }

            if viewModel.passwordOptions.includeDigits {
                let effectiveMinSymbols = viewModel.passwordOptions.includeSymbols
                    ? viewModel.passwordOptions.minSymbols
                    : 0
                Stepper(
                    value: $viewModel.passwordOptions.minDigits,
                    in: 0...max(0, viewModel.passwordOptions.length - effectiveMinSymbols)
                ) {
                    #if os(macOS)
                    HStack {
                        Text("Minimum Numbers", bundle: .module)
                        Spacer()
                        Text("\(viewModel.passwordOptions.minDigits)")
                            .font(VaultTokens.Typography.monospacedSecret)
                            .monospacedDigit()
                    }
                    #else
                    Text("Minimum Numbers: \(viewModel.passwordOptions.minDigits)", bundle: .module)
                    #endif
                }
            }

            if viewModel.passwordOptions.includeSymbols {
                let effectiveMinDigits = viewModel.passwordOptions.includeDigits
                    ? viewModel.passwordOptions.minDigits
                    : 0
                Stepper(
                    value: $viewModel.passwordOptions.minSymbols,
                    in: 0...max(0, viewModel.passwordOptions.length - effectiveMinDigits)
                ) {
                    #if os(macOS)
                    HStack {
                        Text("Minimum Symbols", bundle: .module)
                        Spacer()
                        Text("\(viewModel.passwordOptions.minSymbols)")
                            .font(VaultTokens.Typography.monospacedSecret)
                            .monospacedDigit()
                    }
                    #else
                    Text("Minimum Symbols: \(viewModel.passwordOptions.minSymbols)", bundle: .module)
                    #endif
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
                    .accessibilityHidden(true)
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

    // MARK: - Encrypted History (macOS Right Pane & Mobile Card)

    #if os(macOS)
    private func macHistoryPane(viewModel: GeneratorViewModel) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("History", bundle: .module)
                    .font(.system(size: 13, weight: .semibold))
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                if !viewModel.history.isEmpty {
                    Button(role: .destructive) {
                        showClearHistoryConfirmation = true
                    } label: {
                        Text("Clear", bundle: .module)
                            .font(.system(size: 12))
                    }
                    .buttonStyle(.borderless)
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)

            Divider()

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 8) {
                    if viewModel.isLoadingHistory {
                        ProgressView()
                            .frame(maxWidth: .infinity)
                            .padding(.top, 24)
                    } else if viewModel.history.isEmpty {
                        Text("Generated values you copy appear here.", bundle: .module)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .padding(14)
                    } else {
                        ForEach(viewModel.history) { item in
                            historyRow(item: item)
                                .padding(.horizontal, 12)
                                .padding(.vertical, 6)
                            Divider()
                                .padding(.leading, 12)
                        }
                    }
                }
                .padding(.vertical, 6)
            }
        }
        .background(VaultTokens.Colors.groupedBackground)
    }
    #endif

    private func historyCard(viewModel: GeneratorViewModel) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Text("History", bundle: .module)
                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .accessibilityAddTraits(.isHeader)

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
                    Text("Generated values you copy appear here.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(viewModel.history.enumerated()), id: \.element.id) { index, item in
                        if index > 0 {
                            Divider()
                        }
                        historyRow(item: item)
                    }
                }
            }
        }
    }

    #if !os(macOS)
    private func mobileHistorySheet(viewModel: GeneratorViewModel) -> some View {
        NavigationStack {
            List {
                if viewModel.isLoadingHistory && viewModel.history.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, alignment: .center)
                } else if viewModel.history.isEmpty {
                    ContentUnavailableView {
                        Label {
                            Text("History", bundle: .module)
                        } icon: {
                            Image(systemName: "clock.arrow.circlepath")
                        }
                    } description: {
                        Text("Generated values you copy appear here.", bundle: .module)
                    }
                } else {
                    ForEach(viewModel.history) { item in
                        historyRow(item: item)
                    }
                }
            }
            .listStyle(.insetGrouped)
            .navigationTitle(Text("History", bundle: .module))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if !viewModel.history.isEmpty {
                    ToolbarItem(placement: .topBarLeading) {
                        Button(role: .destructive) {
                            showClearHistoryConfirmation = true
                        } label: {
                            Text("Clear", bundle: .module)
                        }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .close) {
                        showHistorySheet = false
                    }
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
    }
    #endif

    private func historyRow(item: GeneratorHistoryItem) -> some View {
        Button {
            platformBridge.copySecret(item.value, lifetime: clipboardLifetime)
            copyTrigger &+= 1
            copiedHistoryID = item.id
        } label: {
            HStack(spacing: VaultTokens.Spacing.sm) {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                    Text(item.value)
                        .font(VaultTokens.Typography.monospacedSecret)
                        .foregroundStyle(.primary)
                        .lineLimit(2)
                        .environment(\.layoutDirection, .leftToRight)
                        .privacySensitive()

                    HStack(spacing: 4) {
                        inferredHistoryModeLabel(for: item.value)
                        Text("·")
                            .accessibilityHidden(true)
                        Text(item.createdAt, format: .relative(presentation: .named))
                    }
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)

                if copiedHistoryID == item.id {
                    InlineCopyBadge(
                        isPresented: Binding(
                            get: { copiedHistoryID == item.id },
                            set: { presented in
                                if !presented && copiedHistoryID == item.id {
                                    copiedHistoryID = nil
                                }
                            }
                        ),
                        trigger: copyTrigger
                    )
                } else {
                    Image(systemName: "doc.on.doc")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .accessibilityHidden(true)
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityHint(Text("Copy", bundle: .module))
    }

    // MARK: - Actions

    private func inferredHistoryModeLabel(for value: String) -> Text {
        // Distinguish email-shaped usernames from random passwords that happen to contain '@'.
        let parts = value.split(separator: "@", omittingEmptySubsequences: false)
        if parts.count == 2 {
            let local = parts[0]
            let domain = parts[1]
            let allowedLocal = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "._+-"))
            let allowedDomain = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: ".-"))
            if !local.isEmpty,
               !domain.isEmpty,
               domain.contains("."),
               local.unicodeScalars.allSatisfy(allowedLocal.contains),
               domain.unicodeScalars.allSatisfy(allowedDomain.contains) {
                return Text("Username", bundle: .module)
            }
        }
        // Passphrases consist of 3+ separator-delimited segments with at least two alphabetic words (optional trailing digits).
        let segments = value.split(separator: "-")
        if segments.count >= 3 {
            let wordSegments = segments.filter { seg in
                let lettersOnly = seg.filter(\.isLetter)
                return lettersOnly.count >= 3 && seg.allSatisfy { $0.isLetter || $0.isNumber }
            }
            if wordSegments.count >= 2 && segments.allSatisfy({ $0.allSatisfy { $0.isLetter || $0.isNumber } }) {
                return Text("Passphrase", bundle: .module)
            }
        }
        return Text("Password", bundle: .module)
    }

    private func copyGeneratedValue() {
        let value = viewModel.generatedValue
        guard !value.isEmpty else { return }
        platformBridge.copySecret(value, lifetime: clipboardLifetime)
        copyTrigger &+= 1
        showCopiedBadge = true
        Task {
            await viewModel.recordCurrentSecret(accountID: accountID)
        }
    }
}
