#if os(macOS)
import AppKit
import SwiftUI
import VaultBase
import VaultCore

/// Reusable macOS Menu Bar popover UI aligned with `Mac-MenuBar.dc.html` and `CHANGES-2026-12-18.md §5`.
public struct MacMenuBarPopoverContent: View {
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.controlActiveState) private var controlActiveState

    private let store: VaultStore
    private let autoPromptBiometrics: Bool
    private let onNavigateToCipher: (String) -> Void
    private let onGenerateAndCopyPassword: () -> Bool
    private let onOpenMainWindow: () -> Void

    private struct CachedTOTP {
        let period: Int
        let step: Int
        let code: String
    }

    internal enum InlineRepromptAction: Sendable, Equatable {
        case copyPassword
        case copyTOTP
        case copyPrimaryField

        var reasonKey: LocalizedStringKey {
            switch self {
            case .copyPassword: "Confirm master password to copy password"
            case .copyTOTP: "Confirm master password to copy verification code"
            case .copyPrimaryField: "Confirm master password to copy item"
            }
        }

        var copiedBadgeSuffix: String {
            switch self {
            case .copyPassword: "p"
            case .copyTOTP: "c"
            case .copyPrimaryField: "primary"
            }
        }
    }

    private struct PrimaryCopyField {
        let value: String
        let label: String
        let isSensitive: Bool
    }

    private struct InlineRepromptRequest {
        let id = UUID()
        let item: VaultItemIndex
        let action: InlineRepromptAction
    }

    @State private var quickQuery = ""
    @State private var selectedRowID: String?
    @State private var keyboardScrollTrigger = 0
    @State private var searchFocusTrigger = 0
    @State private var copiedKey: String?
    @State private var copiedResetTask: Task<Void, Never>?
    @State private var liveTOTPCodes: [String: CachedTOTP] = [:]
    @State private var isPopoverVisible = false
    @State private var unlockError: String?
    @State private var biometrics = MacEmbeddedBiometricController()
    @State private var shakeTrigger = 0
    @State private var hostWindow: NSWindow?
    @State private var hostWindowIsKey: Bool?
    @State private var pendingReprompt: InlineRepromptRequest?
    @State private var repromptPassword = ""
    @State private var isVerifyingReprompt = false
    @State private var repromptError: String?
    @State private var repromptShakeTrigger = 0
    @State private var repromptFocusTrigger = 0
    @State private var repromptTask: Task<Void, Never>?

    public init(
        store: VaultStore,
        autoPromptBiometrics: Bool = true,
        onNavigateToCipher: @escaping (String) -> Void,
        onGenerateAndCopyPassword: @escaping () -> Bool,
        onOpenMainWindow: @escaping () -> Void
    ) {
        self.store = store
        self.autoPromptBiometrics = autoPromptBiometrics
        self.onNavigateToCipher = onNavigateToCipher
        self.onGenerateAndCopyPassword = onGenerateAndCopyPassword
        self.onOpenMainWindow = onOpenMainWindow
    }

    private var displayedQuickItems: [VaultItemIndex] {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return Array(store.items(matching: VaultQuery(scope: .active, sortOrder: .modifiedDescending)).prefix(7))
        }
        return Array(store.items(matching: VaultQuery(scope: .active, searchQuery: trimmed, sortOrder: .nameAscending)).prefix(8))
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // CHANGES-2026-12-18.md §5: No redundant `● Unlocked` pill in header when unlocked.
            HStack(spacing: VaultTokens.Spacing.sm) {
                OpenVaultAppIconTile(size: 24)
                Text("OpenVault", bundle: .module)
                    .font(.system(size: 13, weight: .bold))
                Spacer()
                if !store.isUnlocked {
                    Text(store.phase == .signedOut ? "Signed Out" : "Locked", bundle: .module)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                } else if pendingReprompt != nil {
                    Text("Master Password Required", bundle: .module)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            switch store.phase {
            case .unlocked:
                if let pendingReprompt {
                    inlineRepromptContent(for: pendingReprompt)
                } else {
                    unlockedMenuContent
                }

            case .locked(let account):
                lockedMenuContent(account: account)

            case .signedOut:
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Sign in to access your vault from the menu bar.", bundle: .module)
                        .font(VaultTokens.Typography.macSubheadline)
                        .foregroundStyle(.secondary)
                    Button(action: onOpenMainWindow) {
                        Text("Open OpenVault", bundle: .module).frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .controlSize(.large)
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
            }
        }
        .frame(width: 380)
        .background(VaultTokens.Colors.groupedBackground)
        .onAppear {
            isPopoverVisible = true
            biometrics.resetFallback()
            biometrics.resetRetries()
            armBiometricsIfForeground()
        }
        .onDisappear {
            isPopoverVisible = false
            biometrics.cancel(onlyIfEmbedded: true)
            resetTransientState()
        }
        .macWindowKeyFocusObserver(window: $hostWindow, isKey: $hostWindowIsKey)
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if store.isUnlocked && pendingReprompt == nil {
                    searchFocusTrigger &+= 1
                }
                if !biometrics.fallbackActive {
                    biometrics.resetRetries()
                    armBiometricsIfForeground()
                }
            } else {
                repromptPassword = ""
                if !biometrics.fallbackActive {
                    biometrics.cancel(onlyIfEmbedded: true)
                }
            }
        }
        .onChange(of: store.phase) { _, newPhase in
            switch newPhase {
            case .unlocked:
                biometrics.cancel()
                if isPopoverVisible && isWindowForeground {
                    searchFocusTrigger &+= 1
                }
            case .signedOut:
                biometrics.cancel()
            case .locked:
                biometrics.resetRetries()
                armBiometricsIfForeground()
            }
        }
        .onChange(of: store.contentGeneration) { _, _ in
            resetTransientState()
        }
    }

    private var isWindowForeground: Bool {
        hostWindowIsKey ?? (controlActiveState == .key)
    }

    private func isShowingEmbeddedTouchID(for account: AccountInfo) -> Bool {
        isPopoverVisible
            && isWindowForeground
            && account.biometricUnlockEnabled
            && store.biometricAvailable
            && !biometrics.fallbackActive
            && biometrics.contextBox != nil
    }

    private func resetTransientState() {
        copiedResetTask?.cancel()
        copiedResetTask = nil
        copiedKey = nil
        quickQuery = ""
        selectedRowID = nil
        liveTOTPCodes = [:]
        unlockError = nil
        cancelReprompt()
    }

    private func armBiometricsIfForeground() {
        guard autoPromptBiometrics,
              isPopoverVisible,
              isWindowForeground,
              !biometrics.fallbackActive,
              !biometrics.isRunning,
              case .locked(let account) = store.phase,
              account.biometricUnlockEnabled && store.biometricAvailable else {
            return
        }
        startBiometricUnlock(for: account, automatic: true)
    }

    private func startBiometricUnlock(for account: AccountInfo, automatic: Bool) {
        guard account.biometricUnlockEnabled && store.biometricAvailable, !biometrics.isRunning else { return }
        unlockError = nil
        let useEmbedded = isPopoverVisible && isWindowForeground
        biometrics.start(
            automatic: automatic,
            useEmbedded: useEmbedded,
            allowAutomaticSystemFallback: false,
            canRearm: {
                if case .locked = store.phase {
                    return isPopoverVisible && isWindowForeground
                }
                return false
            },
            evaluate: { box in
                do {
                    try await store.unlockWithBiometrics(
                        reason: String(localized: "Unlock OpenVault for \(account.email)", bundle: .module),
                        context: box
                    )
                    return .succeeded
                } catch let error as VaultCoreError {
                    switch error {
                    case .securityBridge(.embeddedPresentationUnavailable): return .embeddedUnavailable
                    case .securityBridge(.userFallback): return .userFallback
                    case .cancelled, .securityBridge(.userCancelled): return .cancelled
                    case .securityBridge(.authenticationFailed): return .authFailed(nil)
                    default: return .otherError(error.localizedDescription)
                    }
                } catch {
                    return .otherError(VaultCoreError.map(error).localizedDescription)
                }
            },
            onOutcome: { outcome, _ in
                switch outcome {
                case .succeeded, .cancelled, .embeddedUnavailable:
                    break
                case .userFallback:
                    biometrics.cancel()
                    onOpenMainWindow()
                case .authFailed:
                    unlockError = String(localized: "Touch ID not recognized", bundle: .module)
                    shakeTrigger &+= 1
                case .otherError(let message):
                    unlockError = message
                }
            }
        )
    }

    private func lockedMenuContent(account: AccountInfo) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            Text(account.email)
                .font(VaultTokens.Typography.macSubheadline)
                .foregroundStyle(.secondary)
            if let error = unlockError { ErrorBannerView(message: error) }

            if account.biometricUnlockEnabled && store.biometricAvailable {
                Group {
                    if isShowingEmbeddedTouchID(for: account), let box = biometrics.contextBox {
                        VStack(spacing: 8) {
                            MacEmbeddedTouchIDView(context: box.context, controlSize: .regular)
                                .id(ObjectIdentifier(box.context))
                                .frame(width: 64, height: 64)
                                .transaction { $0.animation = nil }
                                .accessibilityLabel(Text("Unlock with Touch ID", bundle: .module))

                            Text("Unlock with Touch ID", bundle: .module)
                                .font(.system(size: 13, weight: .medium))
                                .foregroundStyle(.primary)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                    } else {
                        Button {
                            biometrics.resetRetries()
                            if !isWindowForeground, let window = hostWindow {
                                window.orderFrontRegardless()
                                window.makeKey()
                                if biometrics.fallbackActive || !autoPromptBiometrics {
                                    startBiometricUnlock(for: account, automatic: false)
                                }
                            } else {
                                startBiometricUnlock(for: account, automatic: false)
                            }
                        } label: {
                            HStack(spacing: VaultTokens.Spacing.sm) {
                                if biometrics.isRunning {
                                    ProgressView().controlSize(.small)
                                } else {
                                    Image(systemName: "touchid")
                                }
                                Text("Unlock with Touch ID", bundle: .module)
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)
                        .controlSize(.large)
                        .disabled(biometrics.isRunning)
                    }
                }
                .vaultShake(trigger: shakeTrigger)

                Button {
                    biometrics.cancel()
                    onOpenMainWindow()
                } label: {
                    Text("Open OpenVault", bundle: .module).frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
            } else {
                Button(action: onOpenMainWindow) {
                    Text("Open OpenVault", bundle: .module).frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
            }
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 14)
    }

    @ViewBuilder
    private var unlockedMenuContent: some View {
        let items = displayedQuickItems
        let isSearching = !quickQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let activeRowID = resolvedActiveRowID(in: items)
        let activeItem = items.first { $0.id == activeRowID }
        let activeUsername = (activeItem?.type == .login)
            ? activeItem?.subtitle.flatMap { $0.isEmpty ? nil : $0 }
            : nil
        let useGlobalLockHint = store.policy.globalLockHotKeyEnabled && !store.globalLockHotKeyConflict

        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            MenuBarVaultSearchField(
                query: $quickQuery,
                focusTrigger: searchFocusTrigger,
                onMoveSelection: moveSelection,
                onSubmit: copyActiveRowPrimarySecret,
                onCancel: {
                    if !quickQuery.isEmpty {
                        quickQuery = ""
                        searchFocusTrigger &+= 1
                    } else {
                        hostWindow?.close()
                    }
                }
            )
            .frame(maxWidth: .infinity)
            .frame(height: 20)
            .macPlaceholder(when: quickQuery.isEmpty) {
                Text("Search Vault", bundle: .module)
                    .font(.system(size: 13))
            }

            if !quickQuery.isEmpty {
                Button {
                    quickQuery = ""
                    searchFocusTrigger &+= 1
                } label: {
                    Image(systemName: "xmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Clear search", bundle: .module))
            }
        }
        .padding(.horizontal, 12)
        .frame(height: 32)
        .background(VaultTokens.Colors.subtleFill, in: Capsule())
        .padding(.horizontal, 14)
        .onChange(of: quickQuery) { _, _ in
            selectedRowID = nil
        }

        if !isSearching && items.isEmpty {
            VStack(spacing: 8) {
                Image(systemName: "tray")
                    .font(.system(size: 24, weight: .regular))
                    .foregroundStyle(.tertiary)
                    .accessibilityHidden(true)
                Text("No recent items", bundle: .module)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
            .frame(height: 160)
        } else {
            Text(isSearching ? "Results" : "Recent", bundle: .module)
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 4)
                .accessibilityAddTraits(.isHeader)

            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading, spacing: 2) {
                        if items.isEmpty {
                            Text("No matching items", bundle: .module)
                                .font(.system(size: 13))
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 24)
                        } else {
                            ForEach(items) { item in
                                quickItemRow(item: item, isActive: item.id == activeRowID)
                                    .id(item.id)
                            }
                        }
                    }
                    .padding(.horizontal, 8)
                }
                .frame(height: 338)
                .scrollEdgeEffectStyle(.soft, for: .vertical)
                .onChange(of: keyboardScrollTrigger) { _, _ in
                    if let id = selectedRowID {
                        proxy.scrollTo(id)
                    }
                }
            }
        }

        Divider().padding(.top, 4)

        VStack(spacing: 1) {
            MenuBarFooterButton(
                title: copiedKey == "gen" ? "Copied New Password" : "Generate & Copy Password",
                systemImage: "sparkles",
                shortcutHint: "⌥⌘G"
            ) {
                if onGenerateAndCopyPassword() {
                    flashCopied("gen")
                }
            }
            .keyboardShortcut("g", modifiers: [.option, .command])

            MenuBarFooterButton(title: "Open OpenVault", systemImage: "macwindow", shortcutHint: nil, action: onOpenMainWindow)

            MenuBarFooterButton(
                title: "Lock Vault",
                systemImage: "lock.fill",
                shortcutHint: useGlobalLockHint ? "⇧⌘L" : "⌘L"
            ) {
                Task { await store.lock() }
            }
            .keyboardShortcut("l", modifiers: .command)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
        .background {
            Group {
                Button("") {
                    if let item = activeItem, let username = activeUsername {
                        copyQuickUsername(username, cipherID: item.id)
                    }
                }
                .keyboardShortcut("u", modifiers: [.shift, .command])
                .disabled(activeItem == nil || activeUsername == nil)

                Button("") {
                    if let item = activeItem, item.hasPassword {
                        copyQuickPassword(item: item)
                    }
                }
                .keyboardShortcut("c", modifiers: [.shift, .command])
                .disabled(activeItem?.hasPassword != true)

                Button("") {
                    if let item = activeItem, item.hasValidTOTP {
                        copyQuickTOTP(item: item)
                    }
                }
                .keyboardShortcut("c", modifiers: [.option, .command])
                .disabled(activeItem?.hasValidTOTP != true)
            }
            .opacity(0)
            .frame(width: 0, height: 0)
            .allowsHitTesting(false)
            .accessibilityHidden(true)
        }
    }

    private func resolvedActiveRowID(in items: [VaultItemIndex]) -> String? {
        if let selectedRowID, items.contains(where: { $0.id == selectedRowID }) { return selectedRowID }
        return items.first?.id
    }

    private func quickItemRow(item: VaultItemIndex, isActive: Bool) -> some View {
        let username = (item.type == .login) ? item.subtitle.flatMap { $0.isEmpty ? nil : $0 } : nil

        return HStack(spacing: 6) {
            Button {
                selectedRowID = item.id
                copyPrimarySecret(for: item)
            } label: {
                HStack(spacing: 10) {
                    item.tileBadge(size: 28, showWebsiteIcons: store.policy.showWebsiteIcons)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(item.name)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if let subtitleText = VaultItemRow.defaultSubtitleText(
                            for: item,
                            showLoginUsername: store.policy.showUsernamesInList
                        ) {
                            subtitleText
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isActive ? .isSelected : [])
            .accessibilityActions {
                if let username {
                    Button { copyQuickUsername(username, cipherID: item.id) } label: { Text("Copy Username", bundle: .module) }
                }
                if item.hasPassword {
                    Button { copyQuickPassword(item: item) } label: { Text("Copy Password", bundle: .module) }
                }
                if item.hasValidTOTP {
                    Button { copyQuickTOTP(item: item) } label: { Text("Copy Verification Code", bundle: .module) }
                }
                if item.type != .login {
                    Button { copyQuickPrimaryField(item: item) } label: { Text("Copy", bundle: .module) }
                }
                Button {
                    onNavigateToCipher(item.id)
                    onOpenMainWindow()
                } label: {
                    Text("Open in OpenVault", bundle: .module)
                }
            }

            if copiedKey == "\(item.id)-primary" {
                Image(systemName: "checkmark")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .frame(width: 24, height: 28)
                    .accessibilityLabel(Text("Copied", bundle: .module))
            }

            if isActive {
                HStack(spacing: 4) {
                    if let username {
                        quickActionButton(
                            symbol: copiedKey == "\(item.id)-u" ? "checkmark" : "person",
                            help: "Copy Username"
                        ) { copyQuickUsername(username, cipherID: item.id) }
                    }

                    if item.hasPassword {
                        quickActionButton(
                            symbol: copiedKey == "\(item.id)-p" ? "checkmark" : "key.fill",
                            help: "Copy Password"
                        ) { copyQuickPassword(item: item) }
                    }

                    if item.hasValidTOTP && isPopoverVisible {
                        if item.reprompt != 0 {
                            quickActionButton(
                                symbol: copiedKey == "\(item.id)-c" ? "checkmark" : "lock.fill",
                                help: "Copy Verification Code"
                            ) {
                                copyQuickTOTP(item: item)
                            }
                        } else {
                            quickTOTPButton(item: item)
                        }
                    }

                    quickActionButton(
                        symbol: "arrow.up.forward.square",
                        help: "Open in OpenVault"
                    ) {
                        onNavigateToCipher(item.id)
                        onOpenMainWindow()
                    }
                }
            }
        }
        .padding(.horizontal, 8)
        .frame(minHeight: 46)
        .background(
            isActive ? VaultTokens.Colors.subtleFill : Color.clear,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .onHover { if $0 { selectedRowID = item.id } }
    }

    private func quickActionButton(symbol: String, help: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        return Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(symbol == "checkmark" ? VaultTokens.Colors.strong : .primary)
                .frame(width: 28, height: 28)
                .background(VaultTokens.Colors.cardBackground, in: shape)
                .overlay(shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
        }
        .buttonStyle(.plain)
        .help(Text(help, bundle: .module))
        .accessibilityLabel(Text(help, bundle: .module))
    }

    private func quickTOTPButton(item: VaultItemIndex) -> some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        let isCopied = copiedKey == "\(item.id)-c"
        let cached = liveTOTPCodes[item.id]
        let period = max(1, cached?.period ?? 30)
        let currentStep = Int(Date().timeIntervalSince1970) / period
        let formattedCode = (cached?.step == currentStep ? cached?.code : nil).map(OTPRingMath.formattedCode)

        return Button { copyQuickTOTP(item: item) } label: {
            Group {
                if isCopied {
                    Text("Copied", bundle: .module)
                        .foregroundStyle(VaultTokens.Colors.strong)
                } else if let formattedCode {
                    Text(formattedCode)
                        .environment(\.layoutDirection, .leftToRight)
                        .privacySensitive()
                } else {
                    Text("Code", bundle: .module)
                }
            }
            .font(.system(size: 12, weight: .semibold, design: isCopied ? .default : .monospaced))
            .monospacedDigit()
            .lineLimit(1)
            .frame(width: 64, height: 28)
            .background(VaultTokens.Colors.cardBackground, in: shape)
            .overlay(shape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
        }
        .buttonStyle(.plain)
        .help(Text("Copy Verification Code", bundle: .module))
        .accessibilityLabel(Text("Copy Verification Code", bundle: .module))
        .accessibilityValue(formattedCode.map(Text.init) ?? Text("Code", bundle: .module))
        .task(id: item.id) {
            guard item.reprompt == 0 else { return }
            // Debounce rapid pointer sweeps across menu bar rows before decrypting TOTP secret.
            if let existing = liveTOTPCodes[item.id],
               existing.step == Int(Date().timeIntervalSince1970) / max(1, existing.period) {
                let periodSeconds = Double(max(1, existing.period))
                let rem = periodSeconds - Date().timeIntervalSince1970.truncatingRemainder(dividingBy: periodSeconds)
                try? await Task.sleep(for: .seconds(max(0.1, rem + 0.05)))
            } else {
                try? await Task.sleep(for: .milliseconds(120))
            }
            while !Task.isCancelled {
                let now = Date()
                if let snapshot = try? await store.engine.totpCode(cipherID: item.id, at: now),
                   let code = snapshot.code {
                    let p = max(1, snapshot.period)
                    liveTOTPCodes[item.id] = CachedTOTP(period: p, step: Int(now.timeIntervalSince1970) / p, code: code)
                    let delay = max(0.1, snapshot.expirationDate.timeIntervalSinceNow + 0.05)
                    try? await Task.sleep(for: .seconds(delay))
                } else {
                    break
                }
            }
        }
    }

    private func moveSelection(delta: Int) {
        let items = displayedQuickItems
        guard !items.isEmpty else { return }
        let idx = items.firstIndex { $0.id == resolvedActiveRowID(in: items) } ?? 0
        selectedRowID = items[max(0, min(items.count - 1, idx + delta))].id
        keyboardScrollTrigger &+= 1
    }

    private func copyActiveRowPrimarySecret() {
        let items = displayedQuickItems
        guard let target = items.first(where: { $0.id == resolvedActiveRowID(in: items) }) else { return }
        copyPrimarySecret(for: target)
    }

    private func copyPrimarySecret(for item: VaultItemIndex) {
        if item.type == .login {
            if item.hasPassword {
                copyQuickPassword(item: item)
            } else if item.hasValidTOTP {
                copyQuickTOTP(item: item)
            } else if let username = item.subtitle, !username.isEmpty {
                copyQuickUsername(username, cipherID: item.id)
            } else {
                onNavigateToCipher(item.id)
                onOpenMainWindow()
            }
        } else {
            copyQuickPrimaryField(item: item)
        }
    }

    private static func primaryCopyableField(from detail: PlaintextCipher) -> PrimaryCopyField? {
        switch detail.type {
        case .login:
            if let password = detail.login?.password, !password.isEmpty {
                return PrimaryCopyField(value: password, label: String(localized: "Password", bundle: .module), isSensitive: true)
            }
            if let username = detail.login?.username, !username.isEmpty {
                return PrimaryCopyField(value: username, label: String(localized: "Username", bundle: .module), isSensitive: false)
            }
            return nil

        case .card:
            if let number = detail.card?.number, !number.isEmpty {
                return PrimaryCopyField(value: number, label: String(localized: "Card Number", bundle: .module), isSensitive: true)
            }
            if let code = detail.card?.code, !code.isEmpty {
                return PrimaryCopyField(value: code, label: String(localized: "Security Code", bundle: .module), isSensitive: true)
            }
            if let holder = detail.card?.cardholderName, !holder.isEmpty {
                return PrimaryCopyField(value: holder, label: String(localized: "Cardholder Name", bundle: .module), isSensitive: false)
            }
            return nil

        case .secureNote:
            if let notes = detail.notes, !notes.isEmpty {
                return PrimaryCopyField(value: notes, label: String(localized: "Content", bundle: .module), isSensitive: true)
            }
            return nil

        case .sshKey:
            if let publicKey = detail.sshKey?.publicKey, !publicKey.isEmpty {
                return PrimaryCopyField(value: publicKey, label: String(localized: "Public Key", bundle: .module), isSensitive: false)
            }
            if let fingerprint = detail.sshKey?.keyFingerprint, !fingerprint.isEmpty {
                return PrimaryCopyField(value: fingerprint, label: String(localized: "Fingerprint", bundle: .module), isSensitive: false)
            }
            return nil

        case .identity:
            if let email = detail.identity?.email, !email.isEmpty {
                return PrimaryCopyField(value: email, label: String(localized: "Email", bundle: .module), isSensitive: false)
            }
            if let identity = detail.identity {
                let fullName = [identity.title, identity.firstName, identity.middleName, identity.lastName]
                    .compactMap { $0?.isEmpty == false ? $0 : nil }
                    .joined(separator: " ")
                if !fullName.isEmpty {
                    return PrimaryCopyField(value: fullName, label: String(localized: "Name", bundle: .module), isSensitive: false)
                }
                if let phone = identity.phone, !phone.isEmpty {
                    return PrimaryCopyField(value: phone, label: String(localized: "Phone", bundle: .module), isSensitive: false)
                }
                if let username = identity.username, !username.isEmpty {
                    return PrimaryCopyField(value: username, label: String(localized: "Username", bundle: .module), isSensitive: false)
                }
            }
            return nil
        }
    }

    private func copyQuickUsername(_ username: String, cipherID: String) {
        store.copyPlaintext(
            username,
            label: String(localized: "Username", bundle: .module),
            cipherID: cipherID,
            isSensitive: false,
            showToast: false
        )
        flashCopied("\(cipherID)-u")
    }

    private func inlineRepromptContent(for pending: InlineRepromptRequest) -> some View {
        let cardShape = RoundedRectangle(cornerRadius: 12, style: .continuous)

        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                pending.item.tileBadge(size: 32, showWebsiteIcons: store.policy.showWebsiteIcons)
                VStack(alignment: .leading, spacing: 2) {
                    Text(pending.item.name)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(pending.action.reasonKey, bundle: .module)
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(10)
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(
                cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
            )

            if let repromptError {
                ErrorBannerView(message: repromptError, isInline: true)
            }

            HStack(spacing: 8) {
                MacSecurePasswordField(
                    text: $repromptPassword,
                    focusTrigger: repromptFocusTrigger,
                    autoFocus: true,
                    isDisabled: isVerifyingReprompt,
                    accessibilityLabel: String(localized: "Master Password", bundle: .module),
                    onSubmit: { submitReprompt() },
                    onCancel: {
                        guard !isVerifyingReprompt else { return true }
                        cancelReprompt()
                        return true
                    }
                )
                .macPlaceholder(when: repromptPassword.isEmpty) {
                    Text("Enter master password", bundle: .module)
                        .font(.system(size: 14))
                }
                .privacySensitive()
            }
            .padding(.horizontal, 12)
            .frame(height: 36)
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            .overlay(
                cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5)
            )
            .vaultShake(trigger: repromptShakeTrigger)

            HStack(spacing: 8) {
                Spacer()
                Button(role: .cancel) {
                    cancelReprompt()
                } label: {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .controlSize(.regular)
                .disabled(isVerifyingReprompt)
                .keyboardShortcut(.cancelAction)

                Button {
                    submitReprompt()
                } label: {
                    if isVerifyingReprompt {
                        ProgressView()
                            .controlSize(.small)
                            .accessibilityLabel(Text("Verifying…", bundle: .module))
                    } else {
                        Text("Verify", bundle: .module)
                    }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.regular)
                .disabled(repromptPassword.isEmpty || isVerifyingReprompt)
                .keyboardShortcut(.defaultAction)
            }
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 14)
    }

    private func beginInlineReprompt(for item: VaultItemIndex, action: InlineRepromptAction) {
        repromptTask?.cancel()
        repromptTask = nil
        selectedRowID = item.id
        repromptPassword = ""
        repromptError = nil
        isVerifyingReprompt = false
        pendingReprompt = InlineRepromptRequest(item: item, action: action)
        repromptFocusTrigger &+= 1
    }

    private func cancelReprompt() {
        let wasPending = pendingReprompt != nil
        repromptTask?.cancel()
        repromptTask = nil
        pendingReprompt = nil
        repromptPassword = ""
        isVerifyingReprompt = false
        repromptError = nil
        if wasPending && isPopoverVisible && isWindowForeground {
            searchFocusTrigger &+= 1
        }
    }

    private func submitReprompt() {
        guard let pending = pendingReprompt, !isVerifyingReprompt else { return }
        let candidate = repromptPassword
        guard !candidate.isEmpty else { return }
        repromptPassword = ""
        repromptError = nil
        isVerifyingReprompt = true
        let startGeneration = store.contentGeneration
        repromptTask?.cancel()
        repromptTask = Task {
            defer {
                if pendingReprompt?.id == pending.id {
                    isVerifyingReprompt = false
                    repromptTask = nil
                }
            }
            do {
                let didCopy = try await Self.executeInlineRepromptCopy(
                    item: pending.item,
                    action: pending.action,
                    password: candidate,
                    store: store,
                    expectedContentGeneration: startGeneration
                )
                guard !Task.isCancelled,
                      store.isUnlocked,
                      store.contentGeneration == startGeneration,
                      pendingReprompt?.id == pending.id else { return }
                pendingReprompt = nil
                isVerifyingReprompt = false
                repromptTask = nil
                repromptError = nil
                if didCopy {
                    flashCopied("\(pending.item.id)-\(pending.action.copiedBadgeSuffix)")
                } else if pending.action == .copyPrimaryField {
                    onNavigateToCipher(pending.item.id)
                    onOpenMainWindow()
                }
                searchFocusTrigger &+= 1
            } catch {
                guard !Task.isCancelled,
                      store.contentGeneration == startGeneration,
                      pendingReprompt?.id == pending.id else { return }
                isVerifyingReprompt = false
                let mapped = VaultCoreError.map(error)
                repromptError = mapped == .invalidCredentials
                    ? String(localized: "Incorrect master password.", bundle: .module)
                    : mapped.localizedDescription
                repromptShakeTrigger &+= 1
                repromptFocusTrigger &+= 1
            }
        }
    }

    @MainActor
    internal static func executeInlineRepromptCopy(
        item: VaultItemIndex,
        action: InlineRepromptAction,
        password: String,
        store: VaultStore,
        expectedContentGeneration: UInt64? = nil,
        copySecret: (@MainActor (_ value: String, _ label: String, _ cipherID: String) -> Void)? = nil
    ) async throws -> Bool {
        let generation = expectedContentGeneration ?? store.contentGeneration
        let deliverCopy: @MainActor (String, String, String) -> Void = copySecret ?? { value, label, cipherID in
            store.copyPlaintext(
                value,
                label: label,
                cipherID: cipherID,
                isSensitive: true,
                showToast: false
            )
        }
        switch action {
        case .copyPassword:
            let detail = try await store.engine.cipherDetail(id: item.id, repromptPassword: password)
            guard !Task.isCancelled,
                  store.isUnlocked,
                  store.contentGeneration == generation,
                  let value = detail.login?.password,
                  !value.isEmpty else { return false }
            deliverCopy(value, String(localized: "Password", bundle: .module), item.id)
            return true

        case .copyTOTP:
            let snapshot = try await store.engine.totpCode(cipherID: item.id, at: Date(), repromptPassword: password)
            guard !Task.isCancelled,
                  store.isUnlocked,
                  store.contentGeneration == generation,
                  let code = snapshot?.code,
                  !code.isEmpty else { return false }
            deliverCopy(code, String(localized: "Verification Code", bundle: .module), item.id)
            return true

        case .copyPrimaryField:
            let detail = try await store.engine.cipherDetail(id: item.id, repromptPassword: password)
            guard !Task.isCancelled,
                  store.isUnlocked,
                  store.contentGeneration == generation,
                  let primary = primaryCopyableField(from: detail) else { return false }
            if let copySecret {
                copySecret(primary.value, primary.label, item.id)
            } else {
                store.copyPlaintext(
                    primary.value,
                    label: primary.label,
                    cipherID: item.id,
                    isSensitive: primary.isSensitive,
                    showToast: false
                )
            }
            return true
        }
    }

    private func copyQuickPrimaryField(item: VaultItemIndex) {
        if item.reprompt != 0 {
            beginInlineReprompt(for: item, action: .copyPrimaryField)
            return
        }
        let startGeneration = store.contentGeneration
        Task {
            guard let detail = try? await store.engine.cipherDetail(id: item.id),
                  store.isUnlocked,
                  store.contentGeneration == startGeneration else { return }
            if let primary = Self.primaryCopyableField(from: detail) {
                store.copyPlaintext(
                    primary.value,
                    label: primary.label,
                    cipherID: item.id,
                    isSensitive: primary.isSensitive,
                    showToast: false
                )
                flashCopied("\(item.id)-primary")
            } else {
                onNavigateToCipher(item.id)
                onOpenMainWindow()
            }
        }
    }

    private func copyQuickPassword(item: VaultItemIndex) {
        if item.reprompt != 0 {
            beginInlineReprompt(for: item, action: .copyPassword)
            return
        }
        Task {
            if let detail = try? await store.engine.cipherDetail(id: item.id),
               let value = detail.login?.password, !value.isEmpty {
                store.copyPlaintext(
                    value,
                    label: String(localized: "Password", bundle: .module),
                    cipherID: item.id,
                    isSensitive: true,
                    showToast: false
                )
                flashCopied("\(item.id)-p")
            }
        }
    }

    private func copyQuickTOTP(item: VaultItemIndex) {
        if item.reprompt != 0 {
            beginInlineReprompt(for: item, action: .copyTOTP)
            return
        }
        Task {
            if let snapshot = try? await store.engine.totpCode(cipherID: item.id, at: Date()),
               let code = snapshot.code {
                store.copyPlaintext(
                    code,
                    label: String(localized: "Verification Code", bundle: .module),
                    cipherID: item.id,
                    isSensitive: true,
                    showToast: false
                )
                flashCopied("\(item.id)-c")
            }
        }
    }

    private func flashCopied(_ key: String) {
        copiedResetTask?.cancel()
        copiedKey = key
        copiedResetTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            if copiedKey == key { copiedKey = nil }
        }
    }
}

private struct MenuBarFooterButton: View {
    let title: LocalizedStringKey
    let systemImage: String
    let shortcutHint: String?
    let action: () -> Void

    @State private var isHovering = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 16)
                    .accessibilityHidden(true)
                Text(title, bundle: .module)
                    .font(.system(size: 13))
                    .foregroundStyle(.primary)
                Spacer()
                if let shortcutHint {
                    Text(shortcutHint)
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                        .environment(\.layoutDirection, .leftToRight)
                        .accessibilityHidden(true)
                }
            }
            .padding(.horizontal, 8)
            .frame(minHeight: 30)
            .background(
                isHovering ? Color.primary.opacity(0.06) : Color.clear,
                in: RoundedRectangle(cornerRadius: 8, style: .continuous)
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovering = $0 }
    }
}

/// Borderless AppKit text field inside the Menu Bar capsule search bar for auto-focus
/// and Up/Down/Return/Escape keyboard selection without `NSSearchFieldCell` icon/text overlap.
private struct MenuBarVaultSearchField: NSViewRepresentable {
    @Binding var query: String
    var focusTrigger: Int = 0
    let onMoveSelection: (Int) -> Void
    let onSubmit: () -> Void
    let onCancel: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> AutoFocusTextField {
        let field = AutoFocusTextField()
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.font = .systemFont(ofSize: 13)
        field.textColor = .labelColor
        field.usesSingleLineMode = true
        field.lineBreakMode = .byTruncatingTail
        field.cell?.isScrollable = true
        field.delegate = context.coordinator
        field.setAccessibilityLabel(Self.localizedPrompt(for: context.environment.locale))
        context.coordinator.lastFocusTrigger = focusTrigger
        return field
    }

    @MainActor
    private static var localizedPromptCache: [String: String] = [:]

    func updateNSView(_ field: AutoFocusTextField, context: Context) {
        context.coordinator.parent = self
        let prompt = Self.localizedPrompt(for: context.environment.locale)
        if field.accessibilityLabel() != prompt {
            field.setAccessibilityLabel(prompt)
        }
        if field.stringValue != query { field.stringValue = query }
        if context.coordinator.lastFocusTrigger != focusTrigger {
            context.coordinator.lastFocusTrigger = focusTrigger
            field.focusWithRetry()
        }
    }

    @MainActor
    private static func localizedPrompt(for locale: Locale) -> String {
        let key = locale.identifier
        if let cached = localizedPromptCache[key] {
            return cached
        }
        let identifier = key.replacingOccurrences(of: "_", with: "-")
        let candidates = [identifier, locale.language.languageCode?.identifier].compactMap { $0 }
        let resolved: String
        if let found = candidates.lazy.compactMap({ code -> String? in
            guard let path = Bundle.module.path(forResource: code, ofType: "lproj"),
                  let lproj = Bundle(path: path) else { return nil }
            return lproj.localizedString(forKey: "Search Vault", value: "Search Vault", table: nil)
        }).first {
            resolved = found
        } else {
            resolved = String(localized: "Search Vault", bundle: .module)
        }
        localizedPromptCache[key] = resolved
        return resolved
    }

    final class AutoFocusTextField: NSTextField {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            focusWithRetry()
        }

        func focusWithRetry() {
            guard let window else { return }
            if window.firstResponder !== currentEditor() {
                window.makeFirstResponder(self)
            }
            if window.firstResponder !== currentEditor() {
                DispatchQueue.main.async { [weak self] in
                    guard let self, let window = self.window else { return }
                    if window.firstResponder !== self.currentEditor() {
                        window.makeFirstResponder(self)
                    }
                }
            }
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: MenuBarVaultSearchField
        var lastFocusTrigger = 0

        init(_ parent: MenuBarVaultSearchField) { self.parent = parent }

        func controlTextDidChange(_ obj: Notification) {
            guard let field = obj.object as? NSTextField else { return }
            parent.query = field.stringValue
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            switch commandSelector {
            case #selector(NSResponder.moveDown(_:)): parent.onMoveSelection(1)
            case #selector(NSResponder.moveUp(_:)): parent.onMoveSelection(-1)
            case #selector(NSResponder.insertNewline(_:)): parent.onSubmit()
            case #selector(NSResponder.cancelOperation(_:)): parent.onCancel()
            default: return false
            }
            return true
        }
    }
}
#endif
