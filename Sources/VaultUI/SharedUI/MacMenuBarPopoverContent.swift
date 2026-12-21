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

    @State private var quickQuery = ""
    @State private var selectedRowID: String?
    @State private var copiedKey: String?
    @State private var copiedResetTask: Task<Void, Never>?
    @State private var liveTOTPCodes: [String: CachedTOTP] = [:]
    @State private var isPopoverVisible = false
    @State private var isUnlockingWithBiometrics = false
    @State private var unlockError: String?
    @State private var biometricBox: BiometricContextBox?
    @State private var biometricTask: Task<Void, Never>?
    @State private var rearmTask: Task<Void, Never>?
    @State private var activeBiometricAttemptID: UUID?
    @State private var embeddedFallbackActive = false
    @State private var embeddedRetryCount = 0
    @State private var shakeTrigger = 0
    @State private var hostWindow: NSWindow?
    @State private var hostWindowIsKey: Bool?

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
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            switch store.phase {
            case .unlocked:
                unlockedMenuContent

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
            embeddedRetryCount = 0
            armBiometricsIfForeground()
        }
        .onDisappear {
            isPopoverVisible = false
            cancelBiometricAttempt(onlyIfEmbedded: true)
            resetTransientState()
        }
        .macWindowKeyFocusObserver(window: $hostWindow, isKey: $hostWindowIsKey)
        .onChange(of: isWindowForeground) { _, isForeground in
            if isForeground {
                if !embeddedFallbackActive {
                    embeddedRetryCount = 0
                    armBiometricsIfForeground()
                }
            } else if !embeddedFallbackActive {
                cancelBiometricAttempt(onlyIfEmbedded: true)
            }
        }
        .onChange(of: store.phase) { _, newPhase in
            switch newPhase {
            case .unlocked, .signedOut:
                cancelBiometricAttempt()
            case .locked:
                embeddedRetryCount = 0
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
            && !embeddedFallbackActive
            && biometricBox != nil
    }

    private func resetTransientState() {
        copiedResetTask?.cancel()
        copiedResetTask = nil
        copiedKey = nil
        quickQuery = ""
        selectedRowID = nil
        liveTOTPCodes = [:]
        unlockError = nil
    }

    private func armBiometricsIfForeground() {
        guard autoPromptBiometrics,
              isPopoverVisible,
              isWindowForeground,
              !embeddedFallbackActive,
              !isUnlockingWithBiometrics,
              biometricTask == nil,
              case .locked(let account) = store.phase,
              account.biometricUnlockEnabled && store.biometricAvailable else {
            return
        }
        startBiometricUnlock(for: account, automatic: true)
    }

    private func cancelBiometricAttempt(onlyIfEmbedded: Bool = false) {
        if onlyIfEmbedded && biometricBox == nil {
            rearmTask?.cancel()
            rearmTask = nil
            return
        }
        rearmTask?.cancel()
        rearmTask = nil
        activeBiometricAttemptID = nil
        biometricTask?.cancel()
        biometricTask = nil
        biometricBox?.invalidate()
        biometricBox = nil
        isUnlockingWithBiometrics = false
    }

    private func startBiometricUnlock(for account: AccountInfo, automatic: Bool, preserveError: Bool = false) {
        guard account.biometricUnlockEnabled && store.biometricAvailable, !isUnlockingWithBiometrics else { return }
        cancelBiometricAttempt()
        isUnlockingWithBiometrics = true
        if !preserveError {
            unlockError = nil
        }

        let attemptID = UUID()
        activeBiometricAttemptID = attemptID

        let useEmbeddedView = !embeddedFallbackActive && isPopoverVisible && isWindowForeground
        let box: BiometricContextBox? = useEmbeddedView ? BiometricContextBox() : nil
        biometricBox = box

        biometricTask = Task {
            var shouldRetryWithSystemDialog = false
            defer {
                if activeBiometricAttemptID == attemptID {
                    activeBiometricAttemptID = nil
                    isUnlockingWithBiometrics = false
                    biometricTask = nil
                    if let box, biometricBox === box {
                        biometricBox = nil
                    }
                }
            }

            if useEmbeddedView {
                // Wait one main RunLoop turn so LAAuthenticationView attaches to the MenuBarExtra window
                // before LocalAuthentication evaluates the paired LAContext.
                await withCheckedContinuation { continuation in
                    DispatchQueue.main.async {
                        continuation.resume()
                    }
                }
                guard !Task.isCancelled else { return }
            }

            do {
                try await store.unlockWithBiometrics(
                    reason: String(localized: "Unlock OpenVault for \(account.email)", bundle: .module),
                    context: box
                )
            } catch let error as VaultCoreError {
                guard !Task.isCancelled else { return }
                switch error {
                case .securityBridge(.embeddedPresentationUnavailable):
                    embeddedFallbackActive = true
                    if !automatic {
                        shouldRetryWithSystemDialog = true
                    }
                case .cancelled, .securityBridge(.userCancelled):
                    // User cancelled: keep popover calm without an error banner.
                    break
                case .securityBridge(.authenticationFailed):
                    unlockError = String(localized: "Touch ID not recognized", bundle: .module)
                    shakeTrigger &+= 1
                    if useEmbeddedView && isPopoverVisible && isWindowForeground && embeddedRetryCount < 3 {
                        embeddedRetryCount += 1
                        rearmTask = Task {
                            try? await Task.sleep(for: .milliseconds(350))
                            guard !Task.isCancelled,
                                  isPopoverVisible,
                                  isWindowForeground,
                                  !embeddedFallbackActive,
                                  !isUnlockingWithBiometrics,
                                  case .locked(let currentAccount) = store.phase else { return }
                            startBiometricUnlock(for: currentAccount, automatic: true, preserveError: true)
                        }
                    }
                default:
                    unlockError = error.localizedDescription
                }
            } catch {
                guard !Task.isCancelled else { return }
                unlockError = VaultCoreError.map(error).localizedDescription
            }

            if shouldRetryWithSystemDialog {
                if activeBiometricAttemptID == attemptID {
                    activeBiometricAttemptID = nil
                    isUnlockingWithBiometrics = false
                    biometricTask = nil
                    if let box, biometricBox === box {
                        biometricBox = nil
                    }
                }
                startBiometricUnlock(for: account, automatic: false)
            }
        }
    }

    private func lockedMenuContent(account: AccountInfo) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            Text(account.email)
                .font(VaultTokens.Typography.macSubheadline)
                .foregroundStyle(.secondary)
            if let error = unlockError { ErrorBannerView(message: error) }

            if account.biometricUnlockEnabled && store.biometricAvailable {
                if isShowingEmbeddedTouchID(for: account), let box = biometricBox {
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
                        embeddedRetryCount = 0
                        if !isWindowForeground, let window = hostWindow {
                            NSApp.activate(ignoringOtherApps: true)
                            window.makeKeyAndOrderFront(nil)
                        } else {
                            startBiometricUnlock(for: account, automatic: false)
                        }
                    } label: {
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            if isUnlockingWithBiometrics {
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
                    .disabled(isUnlockingWithBiometrics)
                }

                Button {
                    cancelBiometricAttempt()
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
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)

            MenuBarVaultSearchField(
                query: $quickQuery,
                onMoveSelection: moveSelection,
                onSubmit: copyActiveRowPrimarySecret
            )
            .frame(maxWidth: .infinity)
            .frame(height: 20)
            .macPlaceholder(when: quickQuery.isEmpty) {
                Text("Search Vault", bundle: .module)
                    .font(.system(size: 13))
            }

            if !quickQuery.isEmpty {
                Button { quickQuery = "" } label: {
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

        let isSearching = !quickQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        Text(isSearching ? "Results" : "Recent", bundle: .module)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 4)
            .accessibilityAddTraits(.isHeader)

        ScrollView {
            LazyVStack(alignment: .leading, spacing: 2) {
                let items = displayedQuickItems
                if items.isEmpty {
                    Text(isSearching ? "No matching items" : "No recent items", bundle: .module)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 24)
                } else {
                    let activeRowID = resolvedActiveRowID(in: items)
                    ForEach(items) { item in
                        quickItemRow(item: item, isActive: item.id == activeRowID)
                    }
                }
            }
            .padding(.horizontal, 8)
        }
        .frame(height: 338)
        .scrollEdgeEffectStyle(.soft, for: .vertical)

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
                shortcutHint: "⇧⌘L"
            ) {
                Task { await store.lock() }
            }
            .keyboardShortcut("l", modifiers: [.shift, .command])
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
    }

    private func resolvedActiveRowID(in items: [VaultItemIndex]) -> String? {
        if let selectedRowID, items.contains(where: { $0.id == selectedRowID }) { return selectedRowID }
        return items.first?.id
    }

    private func quickItemRow(item: VaultItemIndex, isActive: Bool) -> some View {
        let username = (item.type == .login) ? item.subtitle.flatMap { $0.isEmpty ? nil : $0 } : nil

        return HStack(spacing: 6) {
            Button { selectedRowID = item.id } label: {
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
            }

            if isActive {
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
                        quickActionButton(symbol: "lock.fill", help: "Copy Verification Code") {
                            copyQuickTOTP(item: item)
                        }
                    } else {
                        quickTOTPButton(item: item)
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
                .frame(width: 30, height: 30)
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
            .frame(width: 68, height: 30)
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
    }

    private func copyActiveRowPrimarySecret() {
        let items = displayedQuickItems
        guard let target = items.first(where: { $0.id == resolvedActiveRowID(in: items) }) else { return }
        if target.hasPassword {
            copyQuickPassword(item: target)
        } else if target.hasValidTOTP {
            copyQuickTOTP(item: target)
        } else {
            onNavigateToCipher(target.id)
            onOpenMainWindow()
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

    private func copyQuickPassword(item: VaultItemIndex) {
        if item.reprompt != 0 {
            onNavigateToCipher(item.id)
            onOpenMainWindow()
            store.copyPassword(for: item)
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
            onNavigateToCipher(item.id)
            onOpenMainWindow()
            store.copyTOTP(for: item)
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
/// and Up/Down/Return keyboard selection without `NSSearchFieldCell` icon/text overlap.
private struct MenuBarVaultSearchField: NSViewRepresentable {
    @Binding var query: String
    let onMoveSelection: (Int) -> Void
    let onSubmit: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSTextField {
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
        return field
    }

    @MainActor
    private static var localizedPromptCache: [String: String] = [:]

    func updateNSView(_ field: NSTextField, context: Context) {
        context.coordinator.parent = self
        let prompt = Self.localizedPrompt(for: context.environment.locale)
        if field.accessibilityLabel() != prompt {
            field.setAccessibilityLabel(prompt)
        }
        if field.stringValue != query { field.stringValue = query }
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
            window?.makeFirstResponder(self)
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: MenuBarVaultSearchField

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
            default: return false
            }
            return true
        }
    }
}
#endif
