import AppKit
import SwiftUI
import VaultCore
import VaultPrimitives
import VaultUI

// MARK: - Menu Bar Extra Popover

struct MacMenuBarPopoverView: View {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState

    private struct CachedTOTP {
        let period: Int
        let step: Int
        let code: String
    }

    @State private var quickQuery = ""
    @State private var quickResults: [CipherSummary] = []
    @State private var selectedRowID: String?
    @State private var copiedKey: String?
    @State private var copiedResetTask: Task<Void, Never>?
    @State private var liveTOTPCodes: [String: CachedTOTP] = [:]
    @State private var isPopoverVisible = false
    @FocusState private var isSearchFocused: Bool

    private var statusPillTitle: LocalizedStringKey {
        switch appState.store.phase {
        case .unlocked: "Unlocked"
        case .locked: "Locked"
        case .signedOut, .loading: "Signed Out"
        }
    }

    private var displayedQuickItems: [CipherSummary] {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty
            ? Array(appState.store.recentActiveSummaries.prefix(7))
            : Array(quickResults.prefix(8))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                OpenVaultAppIconTile(size: 24)
                Text("OpenVault").font(.system(size: 13, weight: .bold))
                Spacer()
                HStack(spacing: 5) {
                    Circle()
                        .fill(appState.store.phase.isUnlocked ? VaultTokens.Colors.strong : Color.secondary)
                        .frame(width: 6, height: 6)
                    Text(statusPillTitle)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            switch appState.store.phase {
            case .unlocked(let account):
                unlockedMenuContent(account: account)

            case .locked(let account):
                lockedMenuContent(account: account)

            case .signedOut, .loading:
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Sign in to access your vault from the menu bar.")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    ProminentActionButton(title: appState.localized("Open OpenVault"), fullWidth: true) {
                        openMainWindow()
                    }
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
            }
        }
        .frame(width: 380)
        .macScreenCaptureProtected()
        .onAppear { isPopoverVisible = true }
        .onDisappear {
            isPopoverVisible = false
            resetTransientState()
        }
        .onChange(of: appState.store.contentGeneration) { _, _ in
            resetTransientState()
        }
    }

    private func resetTransientState() {
        copiedResetTask?.cancel()
        copiedResetTask = nil
        copiedKey = nil
        quickQuery = ""
        quickResults = []
        selectedRowID = nil
        liveTOTPCodes = [:]
    }

    private func lockedMenuContent(account: AccountInfo) -> some View {
        let unlockModel = appState.unlockViewModel(for: account)
        return VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            Text(account.email).font(.system(size: 13)).foregroundStyle(.secondary)
            if let error = unlockModel.errorMessage { ErrorBannerView(message: error) }

            if account.biometricEnabled && !unlockModel.biometricUnavailable {
                ProminentActionButton(
                    title: appState.localized("Unlock with Touch ID"),
                    systemImage: "touchid",
                    isLoading: unlockModel.isVerifying,
                    fullWidth: true
                ) {
                    Task {
                        unlockModel.resetBiometricRetries()
                        let unlocked = await unlockModel.unlockWithBiometrics(
                            reason: appState.localized("Unlock OpenVault for \(account.email)")
                        )
                        if unlocked == nil, unlockModel.showPasswordInput { openMainWindow() }
                    }
                }
                .disabled(unlockModel.isVerifying || unlockModel.didUnlock)
            }

            Button("Open OpenVault") { openMainWindow() }.frame(maxWidth: .infinity)
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 14)
    }

    @ViewBuilder
    private func unlockedMenuContent(account: AccountInfo) -> some View {
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField("Search vault", text: $quickQuery)
                .textFieldStyle(.plain)
                .font(.system(size: 13))
                .focused($isSearchFocused)
                .onKeyPress(.downArrow) { moveSelection(delta: 1); return .handled }
                .onKeyPress(.upArrow) { moveSelection(delta: -1); return .handled }
                .onSubmit { copyActiveRowPrimarySecret() }
        }
        .padding(.horizontal, 12)
        .frame(height: 32)
        .background(VaultTokens.Colors.subtleFill, in: Capsule())
        .padding(.horizontal, 10)
        .onAppear { Task { @MainActor in isSearchFocused = true } }
        .onChange(of: quickQuery) { _, newValue in
            selectedRowID = nil
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { quickResults = []; return }
            quickResults = appState.store.queryCiphers(
                filter: VaultFilter(scope: .active, searchQuery: trimmed),
                sort: .recentlyUsed
            )
        }

        let isSearching = !quickQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        Text(isSearching ? LocalizedStringKey("Results") : LocalizedStringKey("Recent"))
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 6)
            .accessibilityAddTraits(.isHeader)

        ScrollView {
            LazyVStack(alignment: .leading, spacing: 2) {
                let items = displayedQuickItems
                if items.isEmpty {
                    Text(isSearching ? LocalizedStringKey("No matching items") : LocalizedStringKey("No recent items"))
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 24)
                } else {
                    ForEach(items) { quickItemRow(summary: $0) }
                }
            }
            .padding(.horizontal, 8)
        }
        .frame(height: 338)
        .scrollEdgeEffectStyle(.soft, for: .bottom)

        Divider().padding(.top, 6)

        VStack(spacing: 1) {
            menuFooterButton(
                title: copiedKey == "gen" ? "Copied New Password" : "Generate & Copy Password",
                systemImage: "wand.and.stars",
                shortcutHint: "⌥⌘G"
            ) {
                if appState.generateAndCopyPassword(accountID: account.id, showToast: false) {
                    flashCopied("gen")
                }
            }
            .keyboardShortcut("g", modifiers: [.option, .command])

            menuFooterButton(title: "Open OpenVault", systemImage: "macwindow", shortcutHint: nil) {
                openMainWindow()
            }

            menuFooterButton(
                title: "Lock Vault",
                systemImage: "lock.fill",
                shortcutHint: appState.globalHotKeyManager.isRegistered ? "⇧⌘L" : nil
            ) {
                appState.lockVault()
            }
            .keyboardShortcut("l", modifiers: [.shift, .command])
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6)
    }

    private func menuFooterButton(
        title: LocalizedStringKey,
        systemImage: String,
        shortcutHint: String?,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: systemImage)
                    .font(.system(size: 12))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 16)
                Text(title).font(.system(size: 13)).foregroundStyle(.primary)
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
            .frame(height: 30)
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private func resolvedActiveRowID(in items: [CipherSummary]) -> String? {
        if let selectedRowID, items.contains(where: { $0.id == selectedRowID }) { return selectedRowID }
        return items.first?.id
    }

    private func quickItemRow(summary: CipherSummary) -> some View {
        let isActive = resolvedActiveRowID(in: displayedQuickItems) == summary.id
        let username = (summary.type == .login) ? summary.subtitle.flatMap { $0.isEmpty ? nil : $0 } : nil

        return HStack(spacing: 8) {
            Button { selectedRowID = summary.id } label: {
                HStack(spacing: 10) {
                    ItemTileBadge(
                        symbolName: summary.type.symbolName,
                        monogram: summary.name,
                        accentColor: summary.type.accentColor,
                        size: 28
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        Text(summary.name).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                        if summary.type == .secureNote {
                            Text("Secure Note").font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(1)
                        } else if appState.settingsModel.showUsernamesInList,
                                  let subtitle = summary.subtitle, !subtitle.isEmpty {
                            Text(subtitle).font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityAddTraits(isActive ? .isSelected : [])
            .accessibilityAction(named: Text("Copy Username")) {
                if let username { copyQuickUsername(username, cipherID: summary.id) }
            }
            .accessibilityAction(named: Text("Copy Password")) {
                if summary.type == .login { copyQuickPassword(summary: summary) }
            }
            .accessibilityAction(named: Text("Copy Verification Code")) {
                if summary.hasTOTP { copyQuickTOTP(cipherID: summary.id) }
            }

            if isActive {
                if let username {
                    quickActionButton(
                        symbol: copiedKey == "\(summary.id)-u" ? "checkmark" : "person",
                        help: "Copy Username"
                    ) { copyQuickUsername(username, cipherID: summary.id) }
                }

                if summary.type == .login {
                    quickActionButton(
                        symbol: copiedKey == "\(summary.id)-p" ? "checkmark" : "key.fill",
                        help: "Copy Password"
                    ) { copyQuickPassword(summary: summary) }
                }

                if summary.hasTOTP && isPopoverVisible {
                    quickTOTPButton(cipherID: summary.id)
                }
            }
        }
        .padding(.horizontal, 8)
        .frame(height: 46)
        .background(
            isActive ? VaultTokens.Colors.subtleFill.opacity(0.8) : Color.clear,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .onHover { if $0 { selectedRowID = summary.id } }
    }

    private func quickActionButton(symbol: String, help: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .medium))
                .frame(width: 30, height: 30)
                .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .help(help)
        .accessibilityLabel(help)
    }

    private func quickTOTPButton(cipherID: String) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let isCopied = copiedKey == "\(cipherID)-c"
            let cached = liveTOTPCodes[cipherID]
            let period = max(1, cached?.period ?? 30)
            let step = Int(context.date.timeIntervalSince1970) / period
            let formattedCode = (cached?.step == step ? cached?.code : nil).map { code in
                code.count == 6 ? "\(code.prefix(3)) \(code.suffix(3))" : code
            }
            Button { copyQuickTOTP(cipherID: cipherID) } label: {
                Group {
                    if isCopied {
                        Text("Copied")
                    } else if let formattedCode {
                        Text(formattedCode)
                            .environment(\.layoutDirection, .leftToRight)
                            .privacySensitive()
                    } else {
                        Text("Code")
                    }
                }
                .font(.system(size: 12, weight: .semibold, design: isCopied ? .default : .monospaced))
                .monospacedDigit()
                .frame(width: 68, height: 30)
                .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            .buttonStyle(.plain)
            .help("Copy Verification Code")
            .accessibilityLabel("Copy Verification Code")
            .accessibilityValue(formattedCode.map(Text.init) ?? Text("Code"))
            .task(id: "\(cipherID)-\(period)-\(step)") {
                if let existing = liveTOTPCodes[cipherID], existing.step == step { return }
                try? await Task.sleep(for: .milliseconds(150))
                guard !Task.isCancelled else { return }
                let now = Date()
                if let snapshot = try? await appState.session.totpCode(cipherID: cipherID, at: now) {
                    let p = max(1, snapshot.period)
                    liveTOTPCodes[cipherID] = CachedTOTP(period: p, step: Int(now.timeIntervalSince1970) / p, code: snapshot.code)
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
        if target.type == .login {
            copyQuickPassword(summary: target)
        } else if target.hasTOTP {
            copyQuickTOTP(cipherID: target.id)
        } else {
            appState.navigateToCipher(id: target.id)
            openMainWindow()
        }
    }

    private func copyQuickUsername(_ username: String, cipherID: String) {
        appState.copyUsername(username, cipherID: cipherID, showToast: false)
        flashCopied("\(cipherID)-u")
        VaultAccessibility.announce(appState.localized("Copied username"))
    }

    private func copyQuickPassword(summary: CipherSummary) {
        if summary.reprompt != 0 {
            appState.navigateToCipher(id: summary.id)
            openMainWindow()
            appState.copySecretWithRepromptSupport(
                cipherID: summary.id,
                reprompt: summary.reprompt,
                field: .password,
                toastMessage: appState.localized("Copied password")
            )
            return
        }
        let lifetime = appState.clipboardLifetime
        Task {
            if let detail = try? await appState.session.cipherDetail(id: summary.id),
               let value = detail.login?.password, !value.isEmpty {
                appState.platformBridge.copySecret(value, lifetime: lifetime)
                await appState.session.recordItemUse(id: summary.id)
                flashCopied("\(summary.id)-p")
                VaultAccessibility.announce(appState.localized("Copied password"))
            }
        }
    }

    private func copyQuickTOTP(cipherID: String) {
        if let summary = appState.store.summary(for: cipherID), summary.reprompt != 0 {
            openMainWindow()
            appState.copyTOTP(cipherID: cipherID)
            return
        }
        let lifetime = appState.clipboardLifetime
        Task {
            if let snapshot = try? await appState.session.totpCode(cipherID: cipherID, at: Date()) {
                appState.platformBridge.copySecret(snapshot.code, lifetime: lifetime)
                await appState.session.recordItemUse(id: cipherID)
                flashCopied("\(cipherID)-c")
                VaultAccessibility.announce(appState.localized("Copied verification code"))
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

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}
