import AppKit
import SwiftUI
import VaultCoreAPI
import VaultUI
import VaultPrimitives

// MARK: - Menu Bar Extra Popover (380x560 — §7.12, §9.6 #7)

struct MacMenuBarPopoverView: View {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState

    private struct CachedMenuBarTOTP {
        let period: Int
        let step: Int
        let code: String
    }

    @State private var quickQuery: String = ""
    @State private var quickResults: [CipherSummary] = []
    @State private var selectedRowID: String?
    @State private var copiedKey: String?
    @State private var copiedResetTask: Task<Void, Never>?
    @State private var liveTOTPCodes: [String: CachedMenuBarTOTP] = [:]

    private var statusPillTitle: LocalizedStringKey {
        switch appState.sessionModel.phase {
        case .unlocked:
            return "Unlocked"
        case .locked:
            return "Locked"
        case .signedOut, .loading:
            return "Signed Out"
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Header: brand icon + OpenVault + status pill (§7.12)
            HStack(spacing: 8) {
                OpenVaultAppIconTile(size: 24)
                Text("OpenVault")
                    .font(.system(size: 13, weight: .bold))
                Spacer()
                HStack(spacing: 5) {
                    Circle()
                        .fill(appState.sessionModel.phase.isUnlocked ? VaultTokens.Colors.strong : Color.secondary)
                        .frame(width: 6, height: 6)
                    Text(statusPillTitle)
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 10)

            switch appState.sessionModel.phase {
            case .unlocked(let account):
                unlockedMenuContent(account: account)

            case .locked(let account):
                let unlockModel = appState.unlockViewModel(for: account)
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text(account.email)
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)

                    if account.biometricEnabled {
                        ProminentActionButton(
                            title: appState.localized("Unlock with Touch ID"),
                            systemImage: "touchid",
                            isLoading: unlockModel.isVerifying,
                            fullWidth: true
                        ) {
                            Task {
                                // Under Option A, `OpenVaultCore.xpc` owns Touch ID presentation
                                // directly, so pass `externalizedContext: nil` matching `UnlockScreen`.
                                let reason = appState.localized("Unlock OpenVault for \(account.email)")
                                if !unlockModel.biometricUnavailable {
                                    unlockModel.resetBiometricRetries()
                                }
                                let unlocked = await unlockModel.unlockWithBiometrics(
                                    reason: reason,
                                    externalizedContext: nil
                                )
                                if unlocked == nil, unlockModel.showPasswordInput {
                                    openMainWindow()
                                }
                            }
                        }
                        .disabled(unlockModel.isVerifying || unlockModel.didUnlock)
                    }

                    Button("Open OpenVault") {
                        openMainWindow()
                    }
                    .frame(maxWidth: .infinity)
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)

            case .signedOut, .loading:
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Sign in to access your vault from the menu bar.")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Button("Open OpenVault") {
                        openMainWindow()
                    }
                    .buttonStyle(.borderedProminent)
                    .frame(maxWidth: .infinity)
                }
                .padding(.horizontal, 14)
                .padding(.bottom, 14)
            }
        }
        .frame(width: 380)
        .onChange(of: appState.sessionModel.contentGeneration) { _, _ in
            quickQuery = ""
            quickResults = []
            selectedRowID = nil
            copiedKey = nil
            liveTOTPCodes = [:]
        }
    }

    @ViewBuilder
    private func unlockedMenuContent(account: AccountInfo) -> some View {
        // Capsule search bar (no stacked glass on menu bar popover per §1.1 #2)
        HStack(spacing: 6) {
            Image(systemName: "magnifyingglass")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .accessibilityHidden(true)
            TextField("Search vault", text: $quickQuery)
                .textFieldStyle(.plain)
                .font(.system(size: 13))
        }
        .padding(.horizontal, 12)
        .frame(height: 32)
        .background(VaultTokens.Colors.subtleFill, in: Capsule())
        .padding(.horizontal, 10)
        .task(id: quickQuery) {
            let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                quickResults = []
                return
            }
            try? await Task.sleep(for: .milliseconds(120))
            guard !Task.isCancelled else { return }
            await refreshQuickResults(accountID: account.id)
        }

        Text(quickQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? LocalizedStringKey("Recent") : LocalizedStringKey("Results"))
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
                    Text(quickQuery.isEmpty ? LocalizedStringKey("No recent items") : LocalizedStringKey("No matching items"))
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .center)
                        .padding(.vertical, 24)
                } else {
                    ForEach(items) { summary in
                        quickItemRow(summary: summary, accountID: account.id)
                    }
                }
            }
            .padding(.horizontal, 8)
        }
        .frame(height: 338)

        Divider()
            .padding(.top, 6)

        // Footer actions (§7.12)
        VStack(spacing: 1) {
            menuFooterButton(
                title: copiedKey == "gen" ? "Copied New Password" : "Generate & Copy Password",
                systemImage: "wand.and.stars",
                shortcutHint: "⌥⌘G"
            ) {
                generateAndCopyPassword(accountID: account.id)
            }
            .keyboardShortcut("g", modifiers: [.option, .command])

            menuFooterButton(
                title: "Open OpenVault",
                systemImage: "macwindow",
                shortcutHint: nil
            ) {
                openMainWindow()
            }

            menuFooterButton(
                title: "Lock Vault",
                systemImage: "lock.fill",
                shortcutHint: "⇧⌘L"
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
                Text(title)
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
            .frame(height: 30)
            .contentShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
    }

    private var displayedQuickItems: [CipherSummary] {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty {
            return Array(quickResults.prefix(8))
        }
        let source = appState.recentActiveSummaries.isEmpty
            ? appState.vaultListModel.summaries
            : appState.recentActiveSummaries
        return Array(source.prefix(7))
    }

    private func quickItemRow(summary: CipherSummary, accountID: String) -> some View {
        let isActive = (selectedRowID ?? displayedQuickItems.first?.id) == summary.id

        return HStack(spacing: 8) {
            Button {
                selectedRowID = summary.id
            } label: {
                HStack(spacing: 10) {
                    ItemTileBadge(
                        symbolName: summary.type.symbolName,
                        monogram: summary.name,
                        accentColor: summary.type.accentColor,
                        size: 28
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        Text(summary.name)
                            .font(.system(size: 13, weight: .semibold))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        if summary.type == .secureNote {
                            Text("Secure Note")
                                .font(.system(size: 12))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else if let subtitle = summary.subtitle, !subtitle.isEmpty {
                            Text(subtitle)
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
            .accessibilityAction(named: Text("Copy Username")) {
                guard let username = summary.subtitle, !username.isEmpty, summary.type == .login else { return }
                appState.platformBridge.copySecret(
                    username,
                    lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                )
                flashCopied("\(summary.id)-u")
                VaultAccessibility.announce(appState.localized("Copied username"))
            }
            .accessibilityAction(named: Text("Copy Password")) {
                guard summary.type == .login else { return }
                copySecretField(accountID: accountID, cipherID: summary.id, field: .password, key: "\(summary.id)-p")
                VaultAccessibility.announce(appState.localized("Copied password"))
            }
            .accessibilityAction(named: Text("Copy Verification Code")) {
                guard summary.hasTOTP else { return }
                copyTOTP(accountID: accountID, cipherID: summary.id, key: "\(summary.id)-c")
                VaultAccessibility.announce(appState.localized("Copied verification code"))
            }

            if isActive {
                if let username = summary.subtitle, !username.isEmpty, summary.type == .login {
                    let isCopied = copiedKey == "\(summary.id)-u"
                    Button {
                        appState.platformBridge.copySecret(
                            username,
                            lifetime: appState.settingsModel.clipboardLifetime.timeInterval
                        )
                        flashCopied("\(summary.id)-u")
                        VaultAccessibility.announce(appState.localized("Copied username"))
                        Task {
                            try? await appState.core.recordUse(
                                accountID: accountID,
                                cipherID: summary.id,
                                context: "menubar.username"
                            )
                        }
                    } label: {
                        Image(systemName: isCopied ? "checkmark" : "person")
                            .font(.system(size: 12, weight: .medium))
                            .frame(width: 30, height: 30)
                            .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .help("Copy Username")
                    .accessibilityLabel("Copy Username")
                }

                if summary.type == .login {
                    let isCopied = copiedKey == "\(summary.id)-p"
                    Button {
                        copySecretField(accountID: accountID, cipherID: summary.id, field: .password, key: "\(summary.id)-p")
                        VaultAccessibility.announce(appState.localized("Copied password"))
                    } label: {
                        Image(systemName: isCopied ? "checkmark" : "key.fill")
                            .font(.system(size: 12, weight: .medium))
                            .frame(width: 30, height: 30)
                            .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    }
                    .buttonStyle(.plain)
                    .help("Copy Password")
                    .accessibilityLabel("Copy Password")
                }

                if summary.hasTOTP {
                    // Fixed 68pt width prevents adjacent buttons from shifting when label switches to "Copied" (§9.6 #7).
                    // Periodic 1-second TimelineView keeps TOTP codes fresh across 30-second boundaries while open.
                    TimelineView(.periodic(from: .now, by: 1)) { context in
                        let isCopied = copiedKey == "\(summary.id)-c"
                        let cachedTOTP = liveTOTPCodes[summary.id]
                        let effectivePeriod = max(1, cachedTOTP?.period ?? 30)
                        let currentStep = Int(context.date.timeIntervalSince1970) / effectivePeriod
                        let formattedLiveCode = (cachedTOTP?.step == currentStep ? cachedTOTP?.code : nil)
                            .map(formatSixDigitCode)
                        Button {
                            copyTOTP(accountID: accountID, cipherID: summary.id, key: "\(summary.id)-c")
                            VaultAccessibility.announce(appState.localized("Copied verification code"))
                        } label: {
                            Group {
                                if isCopied {
                                    Text("Copied")
                                } else if let formattedLiveCode {
                                    Text(formattedLiveCode)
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
                        .accessibilityValue(formattedLiveCode.map(Text.init) ?? Text("Code"))
                        .task(id: "\(summary.id)-\(effectivePeriod)-\(currentStep)") {
                            if let cached = liveTOTPCodes[summary.id],
                               cached.step == currentStep {
                                return
                            }
                            try? await Task.sleep(for: .milliseconds(150))
                            guard !Task.isCancelled else { return }
                            await loadLiveTOTP(accountID: accountID, cipherID: summary.id)
                        }
                    }
                }
            }
        }
        .padding(.horizontal, 8)
        .frame(height: 46)
        .background(
            isActive ? VaultTokens.Colors.subtleFill.opacity(0.8) : Color.clear,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .onHover { hovering in
            if hovering {
                selectedRowID = summary.id
            }
        }
    }

    private func refreshQuickResults(accountID: String) async {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            quickResults = []
            return
        }
        if let results = try? await appState.core.searchSummaries(
            accountID: accountID,
            query: trimmed,
            scope: .active,
            typeFilter: nil,
            folderID: nil
        ) {
            quickResults = results
        }
    }

    private func copySecretField(
        accountID: String,
        cipherID: String,
        field: SecretFieldKind,
        key: String
    ) {
        let lifetime = appState.settingsModel.clipboardLifetime.timeInterval
        Task {
            if let value = try? await appState.core.revealSecret(
                accountID: accountID,
                cipherID: cipherID,
                field: field
            ) {
                appState.platformBridge.copySecret(value, lifetime: lifetime)
                try? await appState.core.recordUse(
                    accountID: accountID,
                    cipherID: cipherID,
                    context: "menubar"
                )
                flashCopied(key)
            }
        }
    }

    private func loadLiveTOTP(accountID: String, cipherID: String) async {
        let now = Date()
        if let snapshot = try? await appState.core.totpCode(
            accountID: accountID,
            cipherID: cipherID,
            at: now
        ) {
            let period = max(1, snapshot.period)
            let resolvedStep = Int(now.timeIntervalSince1970) / period
            liveTOTPCodes[cipherID] = CachedMenuBarTOTP(period: period, step: resolvedStep, code: snapshot.code)
        }
    }

    private func formatSixDigitCode(_ raw: String) -> String {
        guard raw.count == 6 else { return raw }
        let idx = raw.index(raw.startIndex, offsetBy: 3)
        return "\(raw[..<idx]) \(raw[idx...])"
    }

    private func copyTOTP(accountID: String, cipherID: String, key: String) {
        let lifetime = appState.settingsModel.clipboardLifetime.timeInterval
        Task {
            if let snapshot = try? await appState.core.totpCode(
                accountID: accountID,
                cipherID: cipherID,
                at: Date()
            ) {
                appState.platformBridge.copySecret(snapshot.code, lifetime: lifetime)
                try? await appState.core.recordUse(
                    accountID: accountID,
                    cipherID: cipherID,
                    context: "menubar.totp"
                )
                flashCopied(key)
            }
        }
    }

    private func generateAndCopyPassword(accountID: String) {
        let lifetime = appState.settingsModel.clipboardLifetime.timeInterval
        appState.generatorModel.mode = .password
        let generated = appState.generatorModel.generate()
        guard !generated.isEmpty else { return }

        appState.platformBridge.copySecret(generated, lifetime: lifetime)
        flashCopied("gen")
        Task {
            await appState.generatorModel.recordSecret(generated, accountID: accountID)
        }
    }

    private func flashCopied(_ key: String) {
        copiedResetTask?.cancel()
        copiedKey = key
        copiedResetTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            if copiedKey == key {
                copiedKey = nil
            }
        }
    }

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}
