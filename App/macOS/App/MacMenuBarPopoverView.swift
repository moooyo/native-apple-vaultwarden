import AppKit
import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - Menu Bar Extra Popover (`Mac-MenuBar.dc.html` + `CHANGES-2026-12-18.md §5`)

struct MacMenuBarPopoverView: View {
    @Environment(\.openWindow) private var openWindow
    let appState: MacAppState
    let store: VaultStore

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

    private var displayedQuickItems: [VaultItemIndex] {
        let trimmed = quickQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty {
            return Array(store.items(matching: VaultQuery(scope: .active, sortOrder: .modifiedDescending)).prefix(7))
        }
        return Array(store.items(matching: VaultQuery(scope: .active, searchQuery: trimmed, sortOrder: .nameAscending)).prefix(8))
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            // CHANGES-2026-12-18.md §5: No redundant `● Unlocked` pill in header when unlocked.
            HStack(spacing: VaultTokens.Spacing.sm) {
                OpenVaultAppIconTile(size: 24)
                Text("OpenVault", bundle: .vaultUI)
                    .font(.system(size: 13, weight: .bold))
                Spacer()
                if !store.isUnlocked {
                    Text(store.phase == .signedOut ? "Signed Out" : "Locked", bundle: .vaultUI)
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
                    Text("Sign in to access your vault from the menu bar.", bundle: .vaultUI)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                    Button { openMainWindow() } label: {
                        Text("Open OpenVault", bundle: .vaultUI).frame(maxWidth: .infinity)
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
        .onChange(of: store.contentGeneration) { _, _ in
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
            Text(account.email).font(VaultTokens.Typography.subheadline).foregroundStyle(.secondary)
            if let error = unlockError { ErrorBannerView(message: error) }

            if account.biometricUnlockEnabled && store.biometricAvailable {
                Button {
                    guard !isUnlockingWithBiometrics else { return }
                    isUnlockingWithBiometrics = true
                    unlockError = nil
                    Task {
                        defer { isUnlockingWithBiometrics = false }
                        do {
                            try await store.unlockWithBiometrics(
                                reason: String(localized: "Unlock OpenVault for \(account.email)", bundle: .vaultUI)
                            )
                        } catch {
                            unlockError = error.localizedDescription
                        }
                    }
                } label: {
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        if isUnlockingWithBiometrics {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName: "touchid")
                        }
                        Text("Unlock with Touch ID", bundle: .vaultUI)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(isUnlockingWithBiometrics)
            }

            Button { openMainWindow() } label: {
                Text("Open OpenVault", bundle: .vaultUI).frame(maxWidth: .infinity)
            }
            .controlSize(.large)
        }
        .padding(.horizontal, 14)
        .padding(.bottom, 14)
    }

    @ViewBuilder
    private var unlockedMenuContent: some View {
        MenuBarVaultSearchField(
            query: $quickQuery,
            onMoveSelection: moveSelection,
            onSubmit: copyActiveRowPrimarySecret
        )
        .fixedSize(horizontal: false, vertical: true)
        .padding(.horizontal, 12)
        .padding(.vertical, 4)
        .background(VaultTokens.Colors.subtleFill, in: Capsule())
        .padding(.horizontal, 14)
        .onChange(of: quickQuery) { _, _ in
            selectedRowID = nil
        }

        let isSearching = !quickQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        Text(isSearching ? "Results" : "Recent", bundle: .vaultUI)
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
                    Text(isSearching ? "No matching items" : "No recent items", bundle: .vaultUI)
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
        .scrollEdgeEffectStyle(.soft, for: .vertical)

        Divider().padding(.top, 4)

        VStack(spacing: 1) {
            menuFooterButton(
                title: copiedKey == "gen" ? "Copied New Password" : "Generate & Copy Password",
                systemImage: "sparkles",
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
                shortcutHint: "⇧⌘L"
            ) {
                Task { await store.lock() }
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
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Color.accentColor)
                    .frame(width: 16)
                    .accessibilityHidden(true)
                Text(title, bundle: .vaultUI)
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
            .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
    }

    private func resolvedActiveRowID(in items: [VaultItemIndex]) -> String? {
        if let selectedRowID, items.contains(where: { $0.id == selectedRowID }) { return selectedRowID }
        return items.first?.id
    }

    private func quickItemRow(item: VaultItemIndex) -> some View {
        let isActive = resolvedActiveRowID(in: displayedQuickItems) == item.id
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
                        if item.type == .secureNote {
                            Text("Secure Note", bundle: .vaultUI)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        } else if store.policy.showUsernamesInList,
                                  let subtitle = item.subtitle, !subtitle.isEmpty {
                            Text(subtitle)
                                .font(.system(size: 11))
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
                    Button { copyQuickUsername(username, cipherID: item.id) } label: { Text("Copy Username", bundle: .vaultUI) }
                }
                if item.hasPassword {
                    Button { copyQuickPassword(item: item) } label: { Text("Copy Password", bundle: .vaultUI) }
                }
                if item.hasValidTOTP {
                    Button { copyQuickTOTP(item: item) } label: { Text("Copy Verification Code", bundle: .vaultUI) }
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
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
        .onHover { if $0 { selectedRowID = item.id } }
    }

    private func quickActionButton(symbol: String, help: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .medium))
                .foregroundStyle(symbol == "checkmark" ? VaultTokens.Colors.strong : .primary)
                .frame(width: 30, height: 30)
                .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .buttonStyle(.plain)
        .help(Text(help, bundle: .vaultUI))
        .accessibilityLabel(Text(help, bundle: .vaultUI))
    }

    private func quickTOTPButton(item: VaultItemIndex) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let isCopied = copiedKey == "\(item.id)-c"
            let cached = liveTOTPCodes[item.id]
            let period = max(1, cached?.period ?? 30)
            let step = Int(context.date.timeIntervalSince1970) / period
            let formattedCode = (cached?.step == step ? cached?.code : nil).map(OTPRingMath.formattedCode)
            Button { copyQuickTOTP(item: item) } label: {
                Group {
                    if isCopied {
                        Image(systemName: "checkmark")
                            .foregroundStyle(VaultTokens.Colors.strong)
                    } else if let formattedCode {
                        Text(formattedCode)
                            .environment(\.layoutDirection, .leftToRight)
                            .privacySensitive()
                    } else {
                        Text("Code", bundle: .vaultUI)
                    }
                }
                .font(.system(size: 12, weight: .semibold, design: isCopied ? .default : .monospaced))
                .monospacedDigit()
                .frame(width: 68, height: 30)
                .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            }
            .buttonStyle(.plain)
            .help(Text("Copy Verification Code", bundle: .vaultUI))
            .accessibilityLabel(Text("Copy Verification Code", bundle: .vaultUI))
            .accessibilityValue(formattedCode.map(Text.init) ?? Text("Code", bundle: .vaultUI))
            .task(id: "\(item.id)-\(period)-\(step)") {
                guard item.reprompt == 0 else { return }
                if let existing = liveTOTPCodes[item.id], existing.step == step { return }
                try? await Task.sleep(for: .milliseconds(150))
                guard !Task.isCancelled else { return }
                let now = Date()
                if let snapshot = try? await store.engine.totpCode(cipherID: item.id, at: now),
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
        if target.hasPassword {
            copyQuickPassword(item: target)
        } else if target.hasValidTOTP {
            copyQuickTOTP(item: target)
        } else {
            appState.navigateToCipher(id: target.id)
            openMainWindow()
        }
    }

    private func copyQuickUsername(_ username: String, cipherID: String) {
        store.copyPlaintext(
            username,
            label: String(localized: "Username", bundle: .vaultUI),
            cipherID: cipherID,
            isSensitive: false,
            showToast: false
        )
        flashCopied("\(cipherID)-u")
    }

    private func copyQuickPassword(item: VaultItemIndex) {
        if item.reprompt != 0 {
            appState.navigateToCipher(id: item.id)
            openMainWindow()
            store.copyPassword(for: item)
            return
        }
        Task {
            if let detail = try? await store.engine.cipherDetail(id: item.id),
               let value = detail.login?.password, !value.isEmpty {
                store.copyPlaintext(
                    value,
                    label: String(localized: "Password", bundle: .vaultUI),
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
            appState.navigateToCipher(id: item.id)
            openMainWindow()
            store.copyTOTP(for: item)
            return
        }
        Task {
            if let snapshot = try? await store.engine.totpCode(cipherID: item.id, at: Date()),
               let code = snapshot.code {
                store.copyPlaintext(
                    code,
                    label: String(localized: "Verification Code", bundle: .vaultUI),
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

    private func openMainWindow() {
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: "main")
    }
}

/// The MenuBarExtra has no toolbar to host SwiftUI search, so use an inline AppKit search field.
private struct MenuBarVaultSearchField: NSViewRepresentable {
    @Binding var query: String
    let onMoveSelection: (Int) -> Void
    let onSubmit: () -> Void

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSSearchField {
        let field = SearchField()
        let prompt = String(localized: "Search Vault", bundle: .vaultUI)
        field.placeholderString = prompt
        field.setAccessibilityLabel(prompt)
        field.isBordered = false
        field.drawsBackground = false
        field.focusRingType = .none
        field.sendsSearchStringImmediately = true
        field.target = context.coordinator
        field.action = #selector(Coordinator.queryChanged(_:))
        field.delegate = context.coordinator
        return field
    }

    func updateNSView(_ field: NSSearchField, context: Context) {
        context.coordinator.parent = self
        if field.stringValue != query { field.stringValue = query }
    }

    final class SearchField: NSSearchField {
        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            window?.makeFirstResponder(self)
        }
    }

    @MainActor
    final class Coordinator: NSObject, NSSearchFieldDelegate {
        var parent: MenuBarVaultSearchField

        init(_ parent: MenuBarVaultSearchField) { self.parent = parent }

        @objc func queryChanged(_ field: NSSearchField) {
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
