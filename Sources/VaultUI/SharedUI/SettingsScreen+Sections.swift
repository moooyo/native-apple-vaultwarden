#if os(macOS)
import AppKit
#endif
import SwiftUI
import VaultCoreAPI
import VaultPrimitives

extension SettingsScreen {
    // MARK: - Account Section

    var accountSection: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        return Section {
            if isAccessibility {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                    AccountInitialsAvatar(email: account.email, size: 42)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.email)
                            .font(VaultTokens.Typography.headline)
                            .lineLimit(4)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(displayHost(account.serverURL))
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)
                            .environment(\.layoutDirection, .leftToRight)
                    }
                }
                .padding(.vertical, 2)
                .accessibilityElement(children: .combine)
            } else {
                HStack(spacing: VaultTokens.Spacing.md) {
                    AccountInitialsAvatar(email: account.email, size: 42)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(account.email)
                            .font(VaultTokens.Typography.headline)
                            .lineLimit(1)
                        Text(displayHost(account.serverURL))
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .environment(\.layoutDirection, .leftToRight)
                    }
                    Spacer()
                }
                .padding(.vertical, 2)
                .accessibilityElement(children: .combine)
            }

            let syncLayout = isAccessibility
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.sm))
                : AnyLayout(HStackLayout())

            let syncReport = syncModel.statusReport
            let syncDotColor: Color = if syncModel.errorMessage != nil
                || syncReport.pull == .failed
                || syncReport.pull == .accountKeyChanged
                || syncReport.delivery.interrupted
                || syncReport.delivery.needsUserAttentionCount > 0 {
                VaultTokens.Colors.weak
            } else if syncReport.pull == .refreshRequired
                || syncModel.hasPartialPull
                || syncReport.hasPendingWork
                || syncReport.hasAutoFillHandoffIssues {
                VaultTokens.Colors.fair
            } else {
                VaultTokens.Colors.strong
            }

            syncLayout {
                HStack(spacing: 6) {
                    Circle()
                        .fill(syncDotColor)
                        .frame(width: 7, height: 7)
                    if syncModel.errorMessage != nil || syncReport.pull == .failed {
                        Text("Sync failed", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    } else if syncReport.pull == .accountKeyChanged {
                        Text("Key changed · Review needed", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    } else if syncReport.delivery.interrupted {
                        Text("Delivery interrupted", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    } else if syncModel.hasPartialPull {
                        Text("Partial sync · Retry needed", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.fair)
                    } else if syncReport.delivery.needsUserAttentionCount > 0 {
                        Text("Attention Needed", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    } else if syncReport.delivery.hasPendingWork {
                        Text("Waiting to Sync", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.fair)
                    } else if syncReport.publication.hasAnyLag {
                        Text("Updating Device", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.fair)
                    } else if let syncedAt = syncModel.lastSyncedAt ?? account.lastSyncedAt {
                        Text("Synced · \(syncedAt, format: .relative(presentation: .named))", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    } else {
                        Text("Synced", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                if !isAccessibility {
                    Spacer()
                }
                Button {
                    Task {
                        _ = try? await syncModel.sync(accountID: account.id)
                    }
                } label: {
                    Group {
                        if syncModel.isSyncing {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Text("Sync Now", bundle: .module)
                                .font(VaultTokens.Typography.footnote.weight(.semibold))
                        }
                    }
                    #if !os(macOS)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 14)
                    #endif
                }
                .buttonStyle(.bordered)
                #if os(macOS)
                .controlSize(.small)
                #else
                .controlSize(.regular)
                .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                #endif
                .disabled(syncModel.isSyncing)
                .accessibilityLabel(Text("Sync Now", bundle: .module))
            }

            LabeledContent {
                Text(
                    account.kdfType == .argon2id
                        ? "Argon2id"
                        : "PBKDF2-SHA256 (\(account.kdfIterations))"
                )
                .foregroundStyle(.secondary)
                .monospacedDigit()
            } label: {
                Text("Key Derivation", bundle: .module)
            }

            if account.isKdfBelowRecommendation {
                HStack(alignment: .top, spacing: VaultTokens.Spacing.sm) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTokens.Colors.fair)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        Text("KDF Below Recommendation", bundle: .module)
                            .font(VaultTokens.Typography.footnote.weight(.semibold))
                        Text(
                            "Your account uses fewer than 600,000 PBKDF2 iterations. Consider upgrading to at least 600,000 iterations or Argon2id in your web vault.",
                            bundle: .module
                        )
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, VaultTokens.Spacing.xxs)
                .accessibilityElement(children: .combine)
            }

            if sessionModel.canRelocateServer,
               case .unlocked(let unlockedAccount) = sessionModel.phase,
               unlockedAccount.id == account.id {
                Button {
                    showServerRelocationSheet = true
                } label: {
                    HStack {
                        Text("Relocate Server…", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("settings-relocate-server-button")
            }
        } header: {
            Text("Account", bundle: .module)
        }
    }

    // MARK: - Multi-Account Switcher Section

    @ViewBuilder
    var accountsSwitcherSection: some View {
        let accounts = sessionModel.accounts
        if !accounts.isEmpty || onAddAccount != nil {
            Section {
                ForEach(accounts) { candidate in
                    let isActive = candidate.id == account.id
                    let rowContent = HStack(spacing: VaultTokens.Spacing.sm) {
                        AccountInitialsAvatar(email: candidate.email, size: 30)

                        VStack(alignment: .leading, spacing: 2) {
                            Text(candidate.email)
                                .font(VaultTokens.Typography.subheadline.weight(isActive ? .semibold : .regular))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(displayHost(candidate.serverURL))
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .environment(\.layoutDirection, .leftToRight)
                        }

                        Spacer(minLength: VaultTokens.Spacing.xs)

                        if isActive {
                            Image(systemName: "checkmark.circle.fill")
                                .foregroundStyle(Color.accentColor)
                                .accessibilityLabel(Text("Active Account", bundle: .module))
                        } else {
                            StatusPillBadge(
                                text: candidate.isUnlocked
                                    ? Text("Unlocked", bundle: .module)
                                    : Text("Locked", bundle: .module),
                                tint: candidate.isUnlocked ? VaultTokens.Colors.strong : .secondary
                            )
                        }
                    }
                    .contentShape(Rectangle())

                    if isActive {
                        rowContent
                            .accessibilityElement(children: .combine)
                            .accessibilityAddTraits(.isSelected)
                    } else {
                        Button {
                            guard !isSwitchingAccount else { return }
                            isSwitchingAccount = true
                            Task {
                                defer { isSwitchingAccount = false }
                                await sessionModel.switchAccount(candidate.id)
                            }
                        } label: {
                            rowContent
                        }
                        .buttonStyle(.plain)
                        .disabled(isSwitchingAccount)
                    }
                }

                if let onAddAccount {
                    Button(action: onAddAccount) {
                        Label {
                            Text("Add Account", bundle: .module)
                        } icon: {
                            Image(systemName: "person.badge.plus")
                        }
                    }
                }
            } header: {
                Text("Accounts", bundle: .module)
            }
        }
    }

    private func displayHost(_ rawURL: String) -> String {
        if let host = URL(string: rawURL)?.host, !host.isEmpty {
            return host
        }
        return rawURL
    }

    // MARK: - Custom Server Endpoints Section

    @ViewBuilder
    func customEndpointsSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel

        let hasInvalidEndpoint = !SettingsViewModel.isValidCustomEndpointURL(settingsModel.customIdentityURL)
            || !SettingsViewModel.isValidCustomEndpointURL(settingsModel.customAPIURL)

        Section {
            TextField(
                text: $settingsModel.customIdentityURL,
                prompt: Text("Identity URL (Optional)", bundle: .module)
            ) {
                Text("Identity URL", bundle: .module)
            }
            .textContentType(.URL)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif

            TextField(
                text: $settingsModel.customAPIURL,
                prompt: Text("API URL (Optional)", bundle: .module)
            ) {
                Text("API URL", bundle: .module)
            }
            .textContentType(.URL)
            .autocorrectionDisabled()
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.URL)
            #endif

            Button {
                showHomelabNetworkSheet = true
            } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Homelab Networking", bundle: .module)
                            .foregroundStyle(.primary)
                        Text(homelabSummaryText(settingsModel.homelabConfig))
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(2)
                    }
                    Spacer()
                    if settingsModel.homelabConfig.hasCustomConfiguration {
                        StatusPillBadge(
                            text: Text("Configured", bundle: .module),
                            tint: VaultTokens.Colors.strong
                        )
                    }
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.tertiary)
                }
            }
            .buttonStyle(.plain)
        } header: {
            Text("Custom Server Endpoints", bundle: .module)
        } footer: {
            if hasInvalidEndpoint {
                Text(
                    "Enter a valid https:// URL (or leave blank to derive endpoints from the server URL).",
                    bundle: .module
                )
                .foregroundStyle(VaultTokens.Colors.weak)
            } else {
                Text(
                    "Optional overrides for split-host Bitwarden, Cloudflare Access headers, custom Root CA, SPKI pins, or mTLS client certificates.",
                    bundle: .module
                )
            }
        }
    }

    private func homelabSummaryText(_ config: HomelabNetworkConfig) -> String {
        var parts: [String] = []
        if let notif = config.notificationsURL, !notif.isEmpty {
            parts.append("Push: \(displayHost(notif))")
        }
        if let icons = config.iconsURL, !icons.isEmpty {
            parts.append("Icons: \(displayHost(icons))")
        }
        if !config.pinnedSPKISHA256.isEmpty {
            parts.append("\(config.pinnedSPKISHA256.count) SPKI pin(s)")
        }
        if !config.customRootCADER.isEmpty {
            parts.append("\(config.customRootCADER.count) Root CA(s)")
        }
        if !config.customHeaderNames.isEmpty {
            parts.append("Headers: \(config.customHeaderNames.joined(separator: ", "))")
        }
        if config.hasClientCertificate {
            parts.append("mTLS client cert")
        }
        return parts.isEmpty ? "Default TLS & endpoints" : parts.joined(separator: " · ")
    }

    // MARK: - Security Section

    @ViewBuilder
    func securitySection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel

        let policyChoices: [AutoLockPolicy] = {
            if AutoLockPolicy.standardPresets.contains(settingsModel.autoLockPolicy) {
                return AutoLockPolicy.standardPresets
            }
            return [settingsModel.autoLockPolicy] + AutoLockPolicy.standardPresets
        }()

        Section {
            Toggle(
                isOn: Binding(
                    get: { settingsModel.biometricEnabled },
                    set: { enabled in
                        Task {
                            if (try? await settingsModel.setBiometricEnabled(
                                enabled,
                                accountID: account.id
                            )) != nil {
                                await sessionModel.refreshAccounts()
                            }
                        }
                    }
                )
            ) {
                #if os(macOS)
                Text("Unlock with Touch ID", bundle: .module)
                #else
                Text("Unlock with Face ID", bundle: .module)
                #endif
            }
            .disabled(settingsModel.isUpdatingBiometrics)

            Picker(selection: $settingsModel.autoLockPolicy) {
                ForEach(policyChoices, id: \.self) { policy in
                    policy.labelText.tag(policy)
                }
            } label: {
                Text("Auto-Lock", bundle: .module)
            }

            Picker(selection: $settingsModel.timeoutAction) {
                ForEach(TimeoutAction.allCases, id: \.self) { action in
                    action.labelText.tag(action)
                }
            } label: {
                Text("Timeout Action", bundle: .module)
            }

            #if os(macOS)
            Toggle(isOn: $settingsModel.lockOnSleepOrScreenLock) {
                Text("Lock Immediately on Sleep or Screen Lock", bundle: .module)
            }
            #endif

            Picker(selection: $settingsModel.clipboardLifetime) {
                ForEach(ClipboardLifetime.allCases, id: \.self) { lifetime in
                    lifetime.labelText.tag(lifetime)
                }
            } label: {
                Text("Clear Clipboard", bundle: .module)
            }

            Toggle(isOn: $settingsModel.copyCodeAfterFill) {
                Text("Copy Verification Code After AutoFill", bundle: .module)
            }

            if case .unlocked(let unlockedAccount) = sessionModel.phase,
               unlockedAccount.id == account.id {
                Button {
                    showDeviceApprovalsSheet = true
                    Task {
                        await settingsModel.loadPendingDeviceApprovals(accountID: account.id)
                    }
                } label: {
                    HStack {
                        Text("Pending Login Requests", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        if settingsModel.isLoadingDeviceApprovals {
                            ProgressView()
                                .controlSize(.small)
                        } else if !settingsModel.pendingDeviceApprovals.isEmpty {
                            StatusPillBadge(
                                text: Text("\(settingsModel.pendingDeviceApprovals.count)"),
                                tint: .orange
                            )
                        } else {
                            Text("None", bundle: .module)
                                .foregroundStyle(.secondary)
                        }
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)

                Button {
                    showTwoFactorSheet = true
                } label: {
                    HStack {
                        Text("Two-Step Verification", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        if settingsModel.isLoadingTwoFactorProviders && settingsModel.twoFactorProviders.isEmpty {
                            ProgressView()
                                .controlSize(.small)
                        } else if settingsModel.hasEnabledTwoFactorProvider {
                            StatusPillBadge(
                                text: Text("Enabled", bundle: .module),
                                tint: VaultTokens.Colors.strong
                            )
                        } else {
                            Text("Off", bundle: .module)
                                .foregroundStyle(.secondary)
                        }
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)

                Button {
                    showChangeMasterPasswordSheet = true
                } label: {
                    HStack {
                        Text("Change Master Password", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)

                Button {
                    showKDFSettingsSheet = true
                } label: {
                    HStack {
                        Text("Encryption KDF", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        if account.kdfType == .pbkdf2 || account.isKdfBelowRecommendation {
                            StatusPillBadge(
                                text: Text("Upgrade to Argon2id", bundle: .module),
                                tint: VaultTokens.Colors.fair
                            )
                        } else {
                            Text(KDFSettingsSheet.summaryLabel(for: account))
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                        }
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)
            }
        } header: {
            Text("Security", bundle: .module)
        }
    }

    var deviceApprovalsSheet: some View {
        NavigationStack {
            Group {
                if settingsModel.isLoadingDeviceApprovals && settingsModel.pendingDeviceApprovals.isEmpty {
                    VStack(spacing: VaultTokens.Spacing.md) {
                        ProgressView()
                        Text("Checking pending login requests…", bundle: .module)
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if settingsModel.pendingDeviceApprovals.isEmpty {
                    VStack(spacing: VaultTokens.Spacing.md) {
                        if let error = settingsModel.errorMessage {
                            ErrorBannerView(message: error)
                                .padding(.horizontal, VaultTokens.Spacing.lg)
                                .padding(.top, VaultTokens.Spacing.md)
                        }
                        ContentUnavailableView {
                            Label {
                                Text("No Pending Requests", bundle: .module)
                            } icon: {
                                Image(systemName: "checkmark.shield")
                            }
                        } description: {
                            Text("When another device requests to sign in to \(account.email), you can verify its fingerprint phrase and approve or deny it here.", bundle: .module)
                        }
                    }
                } else {
                    List {
                        if let error = settingsModel.errorMessage {
                            Section {
                                ErrorBannerView(message: error)
                            }
                        }
                        ForEach(settingsModel.pendingDeviceApprovals) { request in
                            VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                                HStack {
                                    Text(request.requestDeviceType ?? "Unknown Device")
                                        .font(VaultTokens.Typography.headline)
                                    Spacer()
                                    if let date = request.creationDate {
                                        Text(date, style: .relative)
                                            .font(VaultTokens.Typography.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }

                                if let ip = request.requestIPAddress, !ip.isEmpty {
                                    Text("IP: \(ip)", bundle: .module)
                                        .font(VaultTokens.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }
                                if let origin = request.origin, !origin.isEmpty {
                                    Text(origin)
                                        .font(VaultTokens.Typography.caption)
                                        .foregroundStyle(.secondary)
                                }

                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Fingerprint Phrase", bundle: .module)
                                        .font(VaultTokens.Typography.caption.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                    Text(request.fingerprintPhrase)
                                        .font(VaultTokens.Typography.monospacedCode)
                                        .textSelection(.enabled)
                                }
                                .padding(VaultTokens.Spacing.sm)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(
                                    VaultTokens.Colors.subtleFill,
                                    in: RoundedRectangle(cornerRadius: 8, style: .continuous)
                                )

                                HStack(spacing: VaultTokens.Spacing.sm) {
                                    Button(role: .destructive) {
                                        Task {
                                            try? await settingsModel.respondToDeviceApproval(
                                                accountID: account.id,
                                                requestID: request.id,
                                                approve: false
                                            )
                                        }
                                    } label: {
                                        Text("Deny", bundle: .module)
                                            .frame(maxWidth: .infinity)
                                    }
                                    .buttonStyle(.bordered)
                                    .disabled(settingsModel.respondingDeviceApprovalID != nil)

                                    Button {
                                        Task {
                                            try? await settingsModel.respondToDeviceApproval(
                                                accountID: account.id,
                                                requestID: request.id,
                                                approve: true,
                                                expectedFingerprintPhrase: request.fingerprintPhrase
                                            )
                                        }
                                    } label: {
                                        if settingsModel.respondingDeviceApprovalID == request.id {
                                            ProgressView()
                                                .controlSize(.small)
                                                .frame(maxWidth: .infinity)
                                        } else {
                                            Text("Approve", bundle: .module)
                                                .frame(maxWidth: .infinity)
                                        }
                                    }
                                    .buttonStyle(.borderedProminent)
                                    .disabled(settingsModel.respondingDeviceApprovalID != nil)
                                }
                            }
                            .padding(.vertical, VaultTokens.Spacing.xs)
                        }
                    }
                }
            }
            .navigationTitle(Text("Pending Login Requests", bundle: .module))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        showDeviceApprovalsSheet = false
                    } label: {
                        Text("Done", bundle: .module)
                    }
                }
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        Task {
                            await settingsModel.loadPendingDeviceApprovals(accountID: account.id)
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(settingsModel.isLoadingDeviceApprovals)
                    .accessibilityLabel(Text("Refresh", bundle: .module))
                }
            }
        }
        #if os(macOS)
        .frame(minWidth: 440, minHeight: 380)
        #endif
    }

    // MARK: - AutoFill & Build Profile Section

    var autoFillSection: some View {
        @Bindable var bindableSettings = settingsModel

        return Section {
            LabeledContent {
                if platformBridge.supportsSystemAutoFill {
                    StatusPillBadge(
                        text: Text("Enabled", bundle: .module),
                        systemImage: "checkmark.circle.fill",
                        tint: VaultTokens.Colors.strong
                    )
                } else {
                    StatusPillBadge(
                        text: Text("Unavailable", bundle: .module),
                        systemImage: "info.circle",
                        tint: .secondary
                    )
                }
            } label: {
                Text("System AutoFill & Passkeys", bundle: .module)
            }

            if platformBridge.supportsSystemAutoFill {
                Toggle(
                    isOn: Binding(
                        get: { settingsModel.autoFillIndependentBiometric },
                        set: { enabled in
                            Task {
                                _ = try? await settingsModel.setAutoFillIndependentBiometric(
                                    enabled,
                                    accountID: account.id
                                )
                            }
                        }
                    )
                ) {
                    Text("Independent Biometric AutoFill", bundle: .module)
                }
                .disabled(
                    settingsModel.isUpdatingAutoFillAccessMode
                        || (!settingsModel.biometricEnabled && !settingsModel.autoFillIndependentBiometric)
                )

                Toggle(isOn: $bindableSettings.autoFillConditionalPasskeyUpgrade) {
                    Text("Automatic Passkey Upgrade", bundle: .module)
                }
            }

            #if os(iOS)
            Button {
                if let url = URL(string: UIApplication.openSettingsURLString) {
                    openURL(url)
                }
            } label: {
                LabeledContent {
                    Text("System Settings", bundle: .module)
                        .foregroundStyle(.secondary)
                } label: {
                    Text("Passwords & Passkeys AutoFill", bundle: .module)
                }
            }
            #elseif os(macOS)
            Button {
                if let url = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension"),
                   NSWorkspace.shared.open(url) {
                    return
                }
                if let fallback = URL(string: "x-apple.systempreferences:") {
                    NSWorkspace.shared.open(fallback)
                }
            } label: {
                Text("Open System Settings…", bundle: .module)
            }
            #endif
        } header: {
            Text("AutoFill", bundle: .module)
        } footer: {
            if platformBridge.supportsSystemAutoFill {
                Text(
                    "Independent Biometric AutoFill lets Safari and apps unlock credentials with biometrics even when OpenVault is locked. Automatic Passkey Upgrade lets supported websites silently add a passkey right after you fill a password.",
                    bundle: .module
                )
            }
        }
    }

    // MARK: - SSH Agent Section (macOS only via platformBridge.supportsSSHAgent)

    @ViewBuilder
    func sshAgentSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel
        let status = settingsModel.sshAgentStatus

        Section {
            Toggle(
                isOn: Binding(
                    get: { status?.isEnabled ?? false },
                    set: { enabled in
                        Task {
                            _ = try? await settingsModel.setSSHAgentEnabled(enabled)
                        }
                    }
                )
            ) {
                Text("Enable SSH Agent", bundle: .module)
            }
            .disabled(settingsModel.isUpdatingSSHAgent)

            Picker(selection: $settingsModel.sshApprovalPolicy) {
                Text("Ask every time", bundle: .module).tag(SSHApprovalPolicy.askEveryTime)
                Text("Cache for 15 minutes", bundle: .module).tag(SSHApprovalPolicy.cache15Minutes)
                Text("Until vault locks", bundle: .module).tag(SSHApprovalPolicy.untilVaultLocks)
            } label: {
                Text("Before using key", bundle: .module)
            }
            .disabled(!(status?.isEnabled ?? false) || settingsModel.isUpdatingSSHAgent)

            if let status {
                LabeledContent {
                    StatusPillBadge(
                        text: status.isRunning
                            ? Text("Running", bundle: .module)
                            : Text("Stopped", bundle: .module),
                        tint: status.isRunning ? VaultTokens.Colors.strong : .secondary
                    )
                } label: {
                    Text("Status", bundle: .module)
                }

                LabeledContent {
                    Text("\(status.indexedKeyCount)")
                        .monospacedDigit()
                } label: {
                    Text("Available SSH Keys", bundle: .module)
                }

                if !status.socketPath.isEmpty {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Socket Path", bundle: .module)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                            Text(status.socketPath)
                                .font(VaultTokens.Typography.caption)
                                .monospaced()
                                .lineLimit(2)
                                .environment(\.layoutDirection, .leftToRight)
                        }
                        Spacer()
                        InlineCopyBadge(isPresented: $copiedSocketPath, trigger: copiedSocketTrigger)
                        Button {
                            platformBridge.copyPlaintext(status.socketPath)
                            copiedSocketTrigger &+= 1
                            copiedSocketPath = true
                        } label: {
                            Image(systemName: "doc.on.doc")
                                .foregroundStyle(.secondary)
                                #if os(macOS)
                                .frame(width: 24, height: 24)
                                .contentShape(Rectangle())
                                #endif
                        }
                        .buttonStyle(.plain)
                        .help(Text("Copy socket path", bundle: .module))
                        .accessibilityLabel(Text("Copy socket path", bundle: .module))
                    }
                }
            }
        } header: {
            Text("SSH Agent", bundle: .module)
        } footer: {
            if let socketPath = status?.socketPath, !socketPath.isEmpty {
                Text("Add `IdentityAgent \"\(socketPath)\"` to `~/.ssh/config` to connect OpenSSH to OpenVault.")
            }
        }
    }

    // MARK: - Appearance & Language Section (Appearance follows System per §1.1 #12)

    @ViewBuilder
    func appearanceAndLanguageSection(settingsModel: SettingsViewModel) -> some View {
        @Bindable var settingsModel = settingsModel

        Section {
            Toggle(isOn: $settingsModel.showWebsiteIcons) {
                Text("Show Website Icons", bundle: .module)
            }

            Toggle(isOn: $settingsModel.showUsernamesInList) {
                Text("Show Usernames in List", bundle: .module)
            }

            #if os(macOS)
            Toggle(isOn: $settingsModel.showInMenuBar) {
                Text("Show OpenVault in Menu Bar", bundle: .module)
            }
            #endif

            Picker(selection: $settingsModel.language) {
                ForEach(AppLanguage.allCases, id: \.self) { lang in
                    lang.labelText.tag(lang)
                }
            } label: {
                Text("Language", bundle: .module)
            }
        } header: {
            Text("Display", bundle: .module)
        }
    }

    // MARK: - Vault Tools Section

    var toolsSection: some View {
        Section {
            NavigationLink {
                SettingsFoldersScreen(
                    folders: folders,
                    onCreateFolder: onCreateFolder,
                    onRenameFolder: onRenameFolder,
                    onDeleteFolder: onDeleteFolder
                )
            } label: {
                LabeledContent {
                    Text("\(folders.count)")
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                } label: {
                    Label {
                        Text("Folders", bundle: .module)
                    } icon: {
                        Image(systemName: "folder")
                    }
                }
            }

            NavigationLink {
                TransferScreen(
                    viewModel: transferModel,
                    accountID: account.id,
                    folders: folders,
                    accountEmail: account.email,
                    itemCount: itemCount
                )
            } label: {
                Label {
                    Text("Import & Export", bundle: .module)
                } icon: {
                    Image(systemName: "arrow.up.arrow.down")
                }
            }

            NavigationLink {
                SyncStatusScreen(viewModel: syncModel, accountID: account.id)
            } label: {
                HStack {
                    Label {
                        Text("Sync Status", bundle: .module)
                    } icon: {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    Spacer()
                    if syncModel.hasOutboxIssues || syncModel.hasFileUploadIssues || syncModel.isDeliveryInterrupted {
                        let issueCount = syncModel.conflictedOutbox.count + syncModel.fileUploadIssueCount
                        StatusPillBadge(
                            text: issueCount > 0 ? Text("\(issueCount)") : Text("!"),
                            tint: VaultTokens.Colors.weak
                        )
                        .accessibilityLabel(
                            issueCount > 0
                                ? Text("Conflicts & Sync Issues (\(issueCount))", bundle: .module)
                                : Text("Attention Needed", bundle: .module)
                        )
                    } else if syncModel.hasPartialPull {
                        StatusPillBadge(
                            text: Text("Partial Sync", bundle: .module),
                            tint: VaultTokens.Colors.fair
                        )
                    } else if !syncModel.pendingOutbox.isEmpty || syncModel.hasPendingFileUploads {
                        let pendingCount = syncModel.pendingOutbox.count + syncModel.pendingFileUploads.count
                        StatusPillBadge(
                            text: Text("\(pendingCount)"),
                            tint: .secondary
                        )
                        .accessibilityLabel(
                            Text("Pending Changes (\(pendingCount))", bundle: .module)
                        )
                    } else if syncModel.hasPublicationLag {
                        StatusPillBadge(
                            text: Text("Updating Device", bundle: .module),
                            tint: VaultTokens.Colors.fair
                        )
                    }
                }
            }

            NavigationLink {
                AuditScreen(
                    viewModel: auditModel,
                    accountID: account.id,
                    onSelectCipher: onSelectAuditCipher
                )
            } label: {
                Label {
                    Text("Password Health", bundle: .module)
                } icon: {
                    Image(systemName: "shield.lefthalf.filled")
                }
            }
        } header: {
            Text("Vault", bundle: .module)
        }
    }

    // MARK: - Session Section

    var sessionSection: some View {
        Section {
            Button {
                if let onLockVault {
                    onLockVault()
                } else {
                    Task {
                        await sessionModel.lock()
                    }
                }
            } label: {
                Label {
                    Text("Lock Vault Now", bundle: .module)
                } icon: {
                    Image(systemName: "lock.fill")
                }
            }

            Button(role: .destructive) {
                showSignOutConfirmation = true
            } label: {
                Label {
                    Text("Sign Out", bundle: .module)
                } icon: {
                    Image(systemName: "rectangle.portrait.and.arrow.forward")
                }
            }
            if sessionModel.canRemoveFromDevice {
                Button(role: .destructive) {
                    Task {
                        let assessment = await sessionModel.assessRemoval(accountID: account.id)
                        if sessionModel.activeAccount?.id == account.id { removalAssessment = assessment }
                    }
                } label: {
                    Label {
                        Text("Remove from This Device", bundle: .module)
                    } icon: {
                        Image(systemName: "trash")
                    }
                }
                .alert(item: $removalAssessment) { assessment in
                    if assessment.hasPendingWork {
                        return Alert(
                            title: Text("Finish Pending Work First", bundle: .module),
                            message: Text("Queued changes: \(assessment.queued). File uploads: \(assessment.pendingUploads). AutoFill events: \(assessment.staged). Unfinished imports: \(assessment.unfinishedImports).", bundle: .module),
                            dismissButton: .cancel(Text("Cancel", bundle: .module))
                        )
                    }
                    return Alert(
                        title: Text("Remove from This Device", bundle: .module),
                        message: Text("Remove this local vault and its settings? The server account will not be deleted.", bundle: .module),
                        primaryButton: .destructive(Text("Remove", bundle: .module)) {
                            Task { await sessionModel.removeFromDevice(assessment) }
                        },
                        secondaryButton: .cancel(Text("Cancel", bundle: .module))
                    )
                }
            }
        } header: {
            Text("Session", bundle: .module)
        }
    }

    var aboutSection: some View {
        let appVersion = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
        let buildNumber = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return Section {
            HStack(spacing: VaultTokens.Spacing.md) {
                OpenVaultAppIconTile(size: 40)
                VStack(alignment: .leading, spacing: 2) {
                    Text("OpenVault")
                        .font(VaultTokens.Typography.headline)
                    Text("Version \(appVersion) (\(buildNumber))", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
            }
            .padding(.vertical, VaultTokens.Spacing.xxs)
            .accessibilityElement(children: .combine)
        } header: {
            Text("About", bundle: .module)
        }
    }
}
