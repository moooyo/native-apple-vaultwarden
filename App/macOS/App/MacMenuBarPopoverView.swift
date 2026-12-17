import AppKit
import SwiftUI
import VaultBase
import VaultCore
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
    @State private var selectedRowID: String?
    @State private var copiedKey: String?
    @State private var copiedResetTask: Task<Void, Never>?
    @State private var liveTOTPCodes: [String: CachedTOTP] = [:]
    @State private var isPopoverVisible = false
    @State private var isUnlockingWithBiometrics = false
    @State private var unlockError: String?
    @FocusState private var isSearchFocused: Bool

    private var statusPillTitle: LocalizedStringKey {
        switch appState.store.phase {
        case .unlocked: "Unlocked"
        case .locked: "Locked"
        case .signedOut: "Signed Out"
        }
    }

    private var displayedQuickItems: [VaultItemIndex] {
        let active = appState.store.allItems.filter(\.isActive)
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return Array(
                active
                    .sorted { $0.revisionDate > $1.revisionDate }
                    .prefix(7)
            )
        }
        let tokens = trimmed.lowercased().split(whereSeparator: \.isWhitespace).map(String.init)
        return Array(
            active
                .filter { item in tokens.allSatisfy { tok in item.searchTerms.contains(where: { $0.contains(tok) }) } }
                .sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
                .prefix(8)
        )
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 8) {
                OpenVaultAppIconTile(size: 24)
                Text("OpenVault").font(.system(size: 13, weight: .bold))
                Spacer()
                HStack(spacing: 5) {
                    Circle()
                        .fill(appState.store.isUnlocked ? VaultTokens.Colors.strong : Color.secondary)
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
            case .unlocked:
                unlockedMenuContent

            case .locked(let account):
                lockedMenuContent(account: account)

            case .signedOut:
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    Text("Sign in to access your vault from the menu bar.")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Button { openMainWindow() } label: {
                        Text("Open OpenVault").frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.large)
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
        selectedRowID = nil
        liveTOTPCodes = [:]
        unlockError = nil
    }

    private func lockedMenuContent(account: AccountInfo) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            Text(account.email).font(.system(size: 13)).foregroundStyle(.secondary)
            if let error = unlockError { ErrorBannerView(message: error) }

            if account.biometricUnlockEnabled {
                Button {
                    guard !isUnlockingWithBiometrics else { return }
                    isUnlockingWithBiometrics = true
                    unlockError = nil
                    Task {
                        defer { isUnlockingWithBiometrics = false }
                        do {
                            try await appState.store.unlockWithBiometrics(
                                reason: String(localized: "Unlock OpenVault for \(account.email)", bundle: .main)
                            )
                        } catch {
                            unlockError = error.localizedDescription
                        }
                    }
                } label: {
                    HStack(spacing: 8) {
                        if isUnlockingWithBiometrics {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "touchid")
                        }
                        Text("Unlock with Touch ID")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(isUnlockingWithBiometrics)
            }

            Button("Open OpenVault") { openMainWindow() }.frame(maxWidth: .infinity)
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 14)
    }

    @ViewBuilder
    private var unlockedMenuContent: some View {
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
        .onChange(of: quickQuery) { _, _ in
            selectedRowID = nil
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
                    ForEach(items) { quickItemRow(item: $0) }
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
                if appState.generateAndCopyPassword(showToast: false) {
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
                Task { await appState.store.lock() }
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

    private func resolvedActiveRowID(in items: [VaultItemIndex]) -> String? {
        if let selectedRowID, items.contains(where: { $0.id == selectedRowID }) { return selectedRowID }
        return items.first?.id
    }

    private func quickItemRow(item: VaultItemIndex) -> some View {
        let isActive = resolvedActiveRowID(in: displayedQuickItems) == item.id
        let username = (item.type == .login) ? item.subtitle.flatMap { $0.isEmpty ? nil : $0 } : nil

        return HStack(spacing: 8) {
            Button { selectedRowID = item.id } label: {
                HStack(spacing: 10) {
                    ItemTileBadge(
                        symbolName: item.type.symbolName,
                        monogram: item.name,
                        accentColor: item.type.accentColor,
                        size: 28
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        Text(item.name).font(.system(size: 13, weight: .semibold)).lineLimit(1)
                        if item.type == .secureNote {
                            Text("Secure Note").font(.system(size: 12)).foregroundStyle(.secondary).lineLimit(1)
                        } else if appState.store.policy.showUsernamesInList,
                                  let subtitle = item.subtitle, !subtitle.isEmpty {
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
                if let username { copyQuickUsername(username, cipherID: item.id) }
            }
            .accessibilityAction(named: Text("Copy Password")) {
                if item.type == .login { copyQuickPassword(item: item) }
            }
            .accessibilityAction(named: Text("Copy Verification Code")) {
                if item.hasValidTOTP { copyQuickTOTP(item: item) }
            }

            if isActive {
                if let username {
                    quickActionButton(
                        symbol: copiedKey == "\(item.id)-u" ? "checkmark" : "person",
                        help: "Copy Username"
                    ) { copyQuickUsername(username, cipherID: item.id) }
                }

                if item.type == .login {
                    quickActionButton(
                        symbol: copiedKey == "\(item.id)-p" ? "checkmark" : "key.fill",
                        help: "Copy Password"
                    ) { copyQuickPassword(item: item) }
                }

                // Security invariant: never hover-reveal live TOTP for reprompt-protected items.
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
        .frame(height: 46)
        .background(
            isActive ? VaultTokens.Colors.subtleFill.opacity(0.8) : Color.clear,
            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
        )
        .onHover { if $0 { selectedRowID = item.id } }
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

    private func quickTOTPButton(item: VaultItemIndex) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let isCopied = copiedKey == "\(item.id)-c"
            let cached = liveTOTPCodes[item.id]
            let period = max(1, cached?.period ?? 30)
            let step = Int(context.date.timeIntervalSince1970) / period
            let formattedCode = (cached?.step == step ? cached?.code : nil).map { code in
                code.count == 6 ? "\(code.prefix(3)) \(code.suffix(3))" : code
            }
            Button { copyQuickTOTP(item: item) } label: {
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
            .task(id: "\(item.id)-\(period)-\(step)") {
                guard item.reprompt == 0 else { return }
                if let existing = liveTOTPCodes[item.id], existing.step == step { return }
                try? await Task.sleep(for: .milliseconds(150))
                guard !Task.isCancelled else { return }
                let now = Date()
                if let snapshot = try? await appState.engine.totpCode(cipherID: item.id, at: now),
                   let code = snapshot.code {
                    let p = max(1, snapshot.period)
                    liveTOTPCodes[item.id] = CachedTOTP(period: p, step: Int(now.timeIntervalSince1970) / p, code: code)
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
            copyQuickPassword(item: target)
        } else if target.hasValidTOTP {
            copyQuickTOTP(item: target)
        } else {
            appState.navigateToCipher(id: target.id)
            openMainWindow()
        }
    }

    private func copyQuickUsername(_ username: String, cipherID: String) {
        VaultClipboard.shared.copyPlaintext(username)
        Task { await appState.engine.recordItemUse(cipherID: cipherID) }
        flashCopied("\(cipherID)-u")
        VaultAccessibility.announce(String(localized: "Copied username", bundle: .main))
    }

    private func copyQuickPassword(item: VaultItemIndex) {
        if item.reprompt != 0 {
            appState.navigateToCipher(id: item.id)
            openMainWindow()
            appState.store.copyPassword(for: item)
            return
        }
        let lifetime = appState.clipboardLifetime
        Task {
            if let detail = try? await appState.engine.cipherDetail(id: item.id),
               let value = detail.login?.password, !value.isEmpty {
                VaultClipboard.shared.copySecret(value, lifetime: lifetime)
                await appState.engine.recordItemUse(cipherID: item.id)
                flashCopied("\(item.id)-p")
                VaultAccessibility.announce(String(localized: "Copied password", bundle: .main))
            }
        }
    }

    private func copyQuickTOTP(item: VaultItemIndex) {
        if item.reprompt != 0 {
            appState.navigateToCipher(id: item.id)
            openMainWindow()
            appState.store.copyTOTP(for: item)
            return
        }
        let lifetime = appState.clipboardLifetime
        Task {
            if let snapshot = try? await appState.engine.totpCode(cipherID: item.id, at: Date()),
               let code = snapshot.code {
                VaultClipboard.shared.copySecret(code, lifetime: lifetime)
                await appState.engine.recordItemUse(cipherID: item.id)
                flashCopied("\(item.id)-c")
                VaultAccessibility.announce(String(localized: "Copied verification code", bundle: .main))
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
