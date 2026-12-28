import LocalAuthentication
import SwiftUI
import VaultBase
import VaultCore

/// Cross-platform settings screen aligned with:
/// - `iPhone-Settings` (grouped tab page with inline sync, Manage Folders, Import & Export)
/// - `iPad-Settings` (`CHANGES §7`: 2-column 7-category split, Account card hostname only)
/// - `Mac-Settings` (native 6-tab `Settings` `TabView`: General / Account / Security / Sync / SSH / AutoFill)
public struct SettingsScreen: View {
    @Environment(\.openURL) private var openURL
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    private let onLock: (() -> Void)?
    private let onSignOut: (() -> Void)?

    @State private var showSignOutAlert = false
    @State private var isPresentingHomelabSheet = false
    @State private var selectedPadCategory: PadSettingsCategory = .account
    @State private var isUpdatingBiometrics = false
    #if os(macOS)
    @State private var isUpdatingSSHAgent = false
    @State private var copiedSSHExportCommand = false
    @State private var sshCopyTask: Task<Void, Never>?
    #endif

    public enum PadSettingsCategory: String, CaseIterable, Identifiable {
        case account, security, autofill, appearance, folders, importExport, about
        public var id: String { rawValue }

        var titleKey: LocalizedStringKey {
            switch self {
            case .account: "Account"
            case .security: "Security"
            case .autofill: "AutoFill"
            case .appearance: "Appearance"
            case .folders: "Folders"
            case .importExport: "Import & Export"
            case .about: "About"
            }
        }

        var icon: String {
            switch self {
            case .account: "person.fill"
            case .security: "lock.fill"
            case .autofill: "key.fill"
            case .appearance: "paintbrush.fill"
            case .folders: "folder.fill"
            case .importExport: "arrow.up.arrow.down"
            case .about: "info.circle.fill"
            }
        }

        var color: Color {
            switch self {
            case .account: .blue
            case .security: .green
            case .autofill: .indigo
            case .appearance: .orange
            case .folders: .cyan
            case .importExport: .gray
            case .about: .teal
            }
        }
    }

    public init(
        store: VaultStore,
        onLock: (() -> Void)? = nil,
        onSignOut: (() -> Void)? = nil
    ) {
        self.store = store
        self.onLock = onLock
        self.onSignOut = onSignOut
    }

    private var appVersionDisplay: String {
        let short = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
        let build = Bundle.main.infoDictionary?["CFBundleVersion"] as? String ?? "1"
        return "\(short) (\(build))"
    }

    private var biometricToggleBinding: Binding<Bool> {
        Binding(
            get: { store.activeAccount?.biometricUnlockEnabled ?? false },
            set: { newValue in
                guard !isUpdatingBiometrics, store.isUnlocked else { return }
                isUpdatingBiometrics = true
                Task {
                    defer { isUpdatingBiometrics = false }
                    await store.setBiometricUnlock(newValue)
                }
            }
        )
    }

    public var body: some View {
        Group {
            #if os(macOS)
            macSettingsTabView
            #else
            if horizontalSizeClass == .regular {
                padSettingsSplit
            } else {
                phoneSettingsBody
            }
            #endif
        }
        .alert(Text("Sign Out?", bundle: .module), isPresented: $showSignOutAlert) {
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
            Button(role: .destructive) {
                if let onSignOut { onSignOut() } else { Task { await store.signOut() } }
            } label: {
                Text("Sign Out", bundle: .module)
            }
        } message: {
            Text(vaultSignOutConsequenceMessage())
        }
        .sheet(isPresented: $isPresentingHomelabSheet) {
            HomelabNetworkSheet(store: store, onDismiss: { isPresentingHomelabSheet = false })
        }
        .onChange(of: store.isUnlocked) { _, unlocked in
            if !unlocked {
                isPresentingHomelabSheet = false
            }
        }
        #if os(macOS)
        .onDisappear {
            sshCopyTask?.cancel()
            sshCopyTask = nil
        }
        #endif
    }

    // MARK: - iPhone Settings (`iPhone-Settings.dc.html`)

    #if !os(macOS)
    private var phoneSettingsBody: some View {
        List {
            // Account Card (no section header)
            if let account = store.activeAccount {
                Section {
                    HStack(spacing: 14) {
                        AccountInitialsAvatar(email: account.email, name: account.name, size: 54)
                        VStack(alignment: .leading, spacing: 2) {
                            if let name = account.name, !name.isEmpty {
                                Text(name).font(.headline)
                            }
                            Text(account.email)
                                .font(account.name?.isEmpty == false ? .subheadline : .headline)
                                .foregroundStyle(account.name?.isEmpty == false ? .secondary : .primary)
                                .lineLimit(1)
                            Text(hostDisplay(from: account.serverURL))
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }
                    .padding(.vertical, 4)

                    HStack(spacing: 10) {
                        Circle()
                            .fill(store.syncStatus.lastError == nil ? Color.green : Color.orange)
                            .frame(width: 8, height: 8)
                        syncStatusText
                            .font(.subheadline)
                            .foregroundStyle(.primary)
                        Spacer()
                        Button {
                            Task { _ = await store.sync(forceFullSync: true) }
                        } label: {
                            Label { Text("Sync Now", bundle: .module) } icon: { Image(systemName: "arrow.clockwise") }
                                .font(.subheadline.weight(.semibold))
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.small)
                        .disabled(store.isSyncing)
                    }

                    if let err = store.syncStatus.lastError, !err.isEmpty {
                        ErrorBannerView(message: err, isInline: true)
                    }
                }
            }

            // Security
            Section {
                Toggle(isOn: biometricToggleBinding) {
                    settingsIconRow(title: biometryToggleTitle, icon: VaultBiometryDisplay().symbolName, color: .green)
                }
                .disabled(isUpdatingBiometrics)

                Picker(selection: Binding(
                    get: { store.policy.autoLockPolicy },
                    set: { val in Task { await store.updatePolicy { $0.autoLockPolicy = val } } }
                )) {
                    ForEach(AutoLockPolicy.iosPresets, id: \.self) { p in
                        p.labelText.tag(p)
                    }
                } label: {
                    settingsIconRow(title: Text("Auto-Lock", bundle: .module), icon: "lock.fill", color: .orange)
                }

                Picker(selection: Binding(
                    get: { store.policy.timeoutAction },
                    set: { val in Task { await store.updatePolicy { $0.timeoutAction = val } } }
                )) {
                    Text("Lock", bundle: .module).tag(TimeoutAction.lock)
                    Text("Sign Out", bundle: .module).tag(TimeoutAction.signOut)
                } label: {
                    settingsIconRow(title: Text("Action After Lock", bundle: .module), icon: "trash.fill", color: .red)
                }

                Picker(selection: Binding(
                    get: { store.policy.clipboardClearSeconds },
                    set: { val in Task { await store.updatePolicy { $0.clipboardClearSeconds = val } } }
                )) {
                    Text("30 seconds", bundle: .module).tag(30)
                    Text("1 minute", bundle: .module).tag(60)
                    Text("2 minutes", bundle: .module).tag(120)
                    Text("Never", bundle: .module).tag(0)
                } label: {
                    settingsIconRow(title: Text("Clear Clipboard", bundle: .module), icon: "doc.on.doc.fill", color: .blue)
                }
            } header: {
                Text("Security", bundle: .module)
            } footer: {
                if store.policy.timeoutAction == .signOut {
                    Text("Signs out and removes the cached vault on this iPhone after timeout.", bundle: .module)
                }
            }

            // AutoFill
            Section {
                Button {
                    openSystemSettings()
                } label: {
                    HStack {
                        settingsIconRow(title: Text("Password & Passkey AutoFill", bundle: .module), icon: "key.fill", color: .indigo)
                        Spacer()
                        Text("System Settings", bundle: .module)
                            .foregroundStyle(.secondary)
                        Image(systemName: "arrow.up.right.square")
                            .font(.subheadline)
                            .foregroundStyle(.tertiary)
                    }
                }
                .buttonStyle(.plain)

                Toggle(isOn: Binding(
                    get: { store.policy.autoCopyTOTPOnFill },
                    set: { val in Task { await store.updatePolicy { $0.autoCopyTOTPOnFill = val } } }
                )) {
                    settingsIconRow(title: Text("Copy Verification Code After AutoFill", bundle: .module), icon: "clock.fill", color: .teal)
                }
            } header: {
                Text("AutoFill", bundle: .module)
            } footer: {
                Text("Select OpenVault in Settings › General › AutoFill & Passwords.", bundle: .module)
            }

            // Appearance (NO theme switcher — follows system automatically per HANDOFF §4.12)
            Section {
                Toggle(isOn: Binding(
                    get: { store.policy.showWebsiteIcons },
                    set: { val in Task { await store.updatePolicy { $0.showWebsiteIcons = val } } }
                )) {
                    Text("Show Website Icons", bundle: .module)
                }

                Toggle(isOn: Binding(
                    get: { store.policy.showUsernamesInList },
                    set: { val in Task { await store.updatePolicy { $0.showUsernamesInList = val } } }
                )) {
                    Text("Show Usernames in List", bundle: .module)
                }
            } header: {
                Text("Appearance", bundle: .module)
            }

            // Vault
            Section {
                NavigationLink {
                    ManageFoldersScreen(store: store)
                } label: {
                    HStack {
                        settingsIconRow(title: Text("Folders", bundle: .module), icon: "folder.fill", color: .cyan)
                        Spacer()
                        Text("\(store.folders.count)", bundle: .module)
                            .foregroundStyle(.secondary)
                    }
                }

                NavigationLink {
                    ImportExportScreen(store: store)
                } label: {
                    settingsIconRow(title: Text("Import & Export", bundle: .module), icon: "arrow.up.arrow.down", color: .gray)
                }

                Button {
                    isPresentingHomelabSheet = true
                } label: {
                    settingsIconRow(title: Text("Homelab Networking", bundle: .module), icon: "network", color: .teal)
                }
                .buttonStyle(.plain)
            } header: {
                Text("Vault", bundle: .module)
            }

            // Centered Lock Now & Sign Out card
            Section {
                Button {
                    if let onLock { onLock() } else { Task { await store.lock() } }
                } label: {
                    Text("Lock Now", bundle: .module)
                        .font(.body.weight(.medium))
                        .frame(maxWidth: .infinity)
                }

                Button(role: .destructive) {
                    showSignOutAlert = true
                } label: {
                    Text("Sign Out", bundle: .module)
                        .font(.body.weight(.medium))
                        .frame(maxWidth: .infinity)
                }
            } footer: {
                Text("OpenVault \(appVersionDisplay)")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .center)
                    .padding(.top, 8)
            }
        }
        .listStyle(.insetGrouped)
        .navigationTitle(Text("Settings", bundle: .module))
    }

    // MARK: - iPad 2-Column Split Settings (`iPad-Settings.dc.html` & `CHANGES-2026-12-18.md §7`)

    private var padSettingsSplit: some View {
        HStack(spacing: 0) {
            // Left categories list
            VStack(alignment: .leading, spacing: 0) {
                Text("Settings", bundle: .module)
                    .font(.title.weight(.bold))
                    .padding(.horizontal, 20)
                    .padding(.top, 16)
                    .padding(.bottom, 12)

                ScrollView {
                    VStack(spacing: 2) {
                        ForEach(PadSettingsCategory.allCases) { category in
                            let selected = selectedPadCategory == category
                            let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
                            Button {
                                selectedPadCategory = category
                            } label: {
                                HStack(spacing: 12) {
                                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                                        .fill(category.color)
                                        .frame(width: 28, height: 28)
                                        .overlay {
                                            Image(systemName: category.icon)
                                                .font(.system(size: 14, weight: .semibold))
                                                .foregroundStyle(onFill)
                                        }
                                    Text(category.titleKey, bundle: .module)
                                        .font(.body.weight(selected ? .semibold : .regular))
                                        .foregroundStyle(selected ? onFill : .primary)
                                    Spacer()
                                }
                                .padding(.horizontal, 12)
                                .frame(minHeight: 44)
                                .background(
                                    selected ? Color.accentColor : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 12, style: .continuous)
                                )
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.bottom, 24)
                }
            }
            .frame(width: 280)
            .background(VaultTokens.Colors.cardBackground)

            Divider()

            // Right detail pane
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text(selectedPadCategory.titleKey, bundle: .module)
                        .font(.title.weight(.bold))
                        .padding(.horizontal, 4)

                    padCategoryDetail(selectedPadCategory)
                }
                .frame(maxWidth: 600, alignment: .leading)
                .padding(.horizontal, 24)
                .padding(.top, 24)
                .padding(.bottom, 48)
                .frame(maxWidth: .infinity)
            }
            .background(VaultTokens.Colors.groupedBackground)
        }
    }

    @ViewBuilder
    private func padCategoryDetail(_ category: PadSettingsCategory) -> some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        switch category {
        case .account:
            if let account = store.activeAccount {
                VStack(spacing: 0) {
                    HStack(spacing: 14) {
                        AccountInitialsAvatar(email: account.email, name: account.name, size: 56)
                        VStack(alignment: .leading, spacing: 2) {
                            if let name = account.name, !name.isEmpty {
                                Text(name).font(.headline)
                            }
                            Text(account.email).font(.subheadline).foregroundStyle(.secondary)
                            // CHANGES-2026-12-18.md §7: hostname ONLY (server version lives in About)
                            Text(hostDisplay(from: account.serverURL)).font(.footnote).foregroundStyle(.secondary)
                        }
                        Spacer()
                    }
                    .padding(16)

                    Divider().padding(.leading, 16)

                    HStack(spacing: 10) {
                        Circle()
                            .fill(store.syncStatus.lastError == nil ? Color.green : Color.orange)
                            .frame(width: 8, height: 8)
                        syncStatusText.font(.subheadline)
                        Spacer()
                        Button {
                            Task { _ = await store.sync(forceFullSync: true) }
                        } label: {
                            Label { Text("Sync Now", bundle: .module) } icon: { Image(systemName: "arrow.clockwise") }
                                .font(.subheadline.weight(.semibold))
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.small)
                        .disabled(store.isSyncing)
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 52)

                    if let err = store.syncStatus.lastError, !err.isEmpty {
                        Divider().padding(.leading, 16)
                        ErrorBannerView(message: err, isInline: true)
                            .padding(.horizontal, 16)
                            .padding(.vertical, 12)
                    }
                }
                .background(VaultTokens.Colors.cardBackground, in: shape)

                VStack(spacing: 0) {
                    Button { isPresentingHomelabSheet = true } label: {
                        HStack {
                            Text("Homelab Networking", bundle: .module).font(.body)
                            Spacer()
                            Image(systemName: "chevron.right").font(.footnote).foregroundStyle(.tertiary)
                        }
                        .padding(.horizontal, 16)
                        .frame(minHeight: 52)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                .background(VaultTokens.Colors.cardBackground, in: shape)

                VStack(spacing: 0) {
                    Button {
                        if let onLock { onLock() } else { Task { await store.lock() } }
                    } label: {
                        Text("Lock Now", bundle: .module)
                            .font(.body.weight(.medium))
                            .foregroundStyle(Color.accentColor)
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: 52)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)

                    Divider().padding(.leading, 16)

                    Button(role: .destructive) {
                        showSignOutAlert = true
                    } label: {
                        Text("Sign Out", bundle: .module)
                            .font(.body.weight(.medium))
                            .foregroundStyle(.red)
                            .frame(maxWidth: .infinity)
                            .frame(minHeight: 52)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                .background(VaultTokens.Colors.cardBackground, in: shape)
            }

        case .security:
            VStack(spacing: 0) {
                Toggle(isOn: biometricToggleBinding) {
                    settingsIconRow(title: biometryToggleTitle, icon: VaultBiometryDisplay().symbolName, color: .green)
                }
                .disabled(isUpdatingBiometrics)
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 58)

                HStack {
                    settingsIconRow(title: Text("Auto-Lock", bundle: .module), icon: "lock.fill", color: .orange)
                    Spacer()
                    Picker("", selection: Binding(
                        get: { store.policy.autoLockPolicy },
                        set: { val in Task { await store.updatePolicy { $0.autoLockPolicy = val } } }
                    )) {
                        ForEach(AutoLockPolicy.iosPresets, id: \.self) { p in p.labelText.tag(p) }
                    }
                    .labelsHidden()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 58)

                HStack {
                    settingsIconRow(title: Text("Action After Lock", bundle: .module), icon: "trash.fill", color: .red)
                    Spacer()
                    Picker("", selection: Binding(
                        get: { store.policy.timeoutAction },
                        set: { val in Task { await store.updatePolicy { $0.timeoutAction = val } } }
                    )) {
                        Text("Lock", bundle: .module).tag(TimeoutAction.lock)
                        Text("Sign Out", bundle: .module).tag(TimeoutAction.signOut)
                    }
                    .labelsHidden()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 58)

                HStack {
                    settingsIconRow(title: Text("Clear Clipboard", bundle: .module), icon: "doc.on.doc.fill", color: .blue)
                    Spacer()
                    Picker("", selection: Binding(
                        get: { store.policy.clipboardClearSeconds },
                        set: { val in Task { await store.updatePolicy { $0.clipboardClearSeconds = val } } }
                    )) {
                        Text("30 seconds", bundle: .module).tag(30)
                        Text("1 minute", bundle: .module).tag(60)
                        Text("2 minutes", bundle: .module).tag(120)
                        Text("Never", bundle: .module).tag(0)
                    }
                    .labelsHidden()
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

            if store.policy.timeoutAction == .signOut {
                Text("Signs out and removes the cached vault on this iPad after timeout.", bundle: .module)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 16)
            }

        case .autofill:
            VStack(spacing: 0) {
                Button { openSystemSettings() } label: {
                    HStack {
                        settingsIconRow(title: Text("Password & Passkey AutoFill", bundle: .module), icon: "key.fill", color: .indigo)
                        Spacer()
                        Text("System Settings", bundle: .module).foregroundStyle(.secondary)
                        Image(systemName: "chevron.right").font(.footnote).foregroundStyle(.tertiary)
                    }
                    .padding(.horizontal, 16)
                    .frame(minHeight: 52)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Divider().padding(.leading, 58)

                Toggle(isOn: Binding(
                    get: { store.policy.autoCopyTOTPOnFill },
                    set: { val in Task { await store.updatePolicy { $0.autoCopyTOTPOnFill = val } } }
                )) {
                    settingsIconRow(title: Text("Copy Verification Code After AutoFill", bundle: .module), icon: "clock.fill", color: .teal)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

            Text("Select OpenVault in Settings › General › AutoFill & Passwords.", bundle: .module)
                .font(.footnote)
                .foregroundStyle(.secondary)
                .padding(.horizontal, 16)

        case .appearance:
            VStack(spacing: 0) {
                Toggle(isOn: Binding(
                    get: { store.policy.showWebsiteIcons },
                    set: { val in Task { await store.updatePolicy { $0.showWebsiteIcons = val } } }
                )) {
                    Text("Show Website Icons", bundle: .module)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)

                Divider().padding(.leading, 16)

                Toggle(isOn: Binding(
                    get: { store.policy.showUsernamesInList },
                    set: { val in Task { await store.updatePolicy { $0.showUsernamesInList = val } } }
                )) {
                    Text("Show Usernames in List", bundle: .module)
                }
                .padding(.horizontal, 16)
                .frame(minHeight: 52)
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

        case .folders:
            VStack(spacing: 0) {
                ForEach(Array(store.folders.enumerated()), id: \.element.id) { idx, folder in
                    if idx > 0 { Divider().padding(.leading, 58) }
                    HStack(spacing: 12) {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(VaultTokens.Colors.subtleFill)
                            .frame(width: 30, height: 30)
                            .overlay {
                                Image(systemName: "folder.fill").foregroundStyle(Color.accentColor)
                            }
                        Text(folder.name).font(.body)
                        Spacer()
                        Text("\(folder.itemCount) items", bundle: .module)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        HStack(spacing: 4) {
                            Button {
                                store.beginRenameFolder(folder)
                            } label: {
                                Image(systemName: "pencil")
                                    .foregroundStyle(Color.accentColor)
                                    .frame(
                                        minWidth: VaultTokens.Spacing.minTouchTarget,
                                        minHeight: VaultTokens.Spacing.minTouchTarget
                                    )
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(Text("Rename folder \"\(folder.name)\"", bundle: .module))

                            Button(role: .destructive) {
                                store.beginDeleteFolder(folder)
                            } label: {
                                Image(systemName: "trash")
                                    .foregroundStyle(.red)
                                    .frame(
                                        minWidth: VaultTokens.Spacing.minTouchTarget,
                                        minHeight: VaultTokens.Spacing.minTouchTarget
                                    )
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(Text("Delete folder \"\(folder.name)\"", bundle: .module))
                        }
                    }
                    .padding(.leading, 16)
                    .padding(.trailing, 8)
                    .frame(minHeight: 52)
                }

                if !store.folders.isEmpty { Divider().padding(.leading, 58) }
                Button { store.beginCreateFolder() } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "plus")
                            .frame(width: 30, height: 30)
                        Text("New Folder", bundle: .module).font(.body)
                        Spacer()
                    }
                    .foregroundStyle(Color.accentColor)
                    .padding(.horizontal, 16)
                    .frame(minHeight: 52)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
            .background(VaultTokens.Colors.cardBackground, in: shape)

        case .importExport:
            ImportExportScreen(store: store, embedded: true)

        case .about:
            VStack(spacing: 16) {
                VStack(spacing: 8) {
                    OpenVaultAppIconTile(size: 84)
                    Text("OpenVault").font(.title3.weight(.semibold))
                    Text("Version \(appVersionDisplay)", bundle: .module)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 10)

                VStack(spacing: 0) {
                    if let account = store.activeAccount {
                        aboutRow("Server", value: hostDisplay(from: account.serverURL))
                        Divider().padding(.leading, 16)
                        aboutRow("KDF", value: account.kdfConfig.detailedDisplayName)
                        Divider().padding(.leading, 16)
                    }
                    if let repoURL = URL(string: "https://github.com/moooyo/native-apple-vaultwarden") {
                        Link(destination: repoURL) {
                            HStack {
                                Text("Source Code", bundle: .module).foregroundStyle(Color.primary)
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.footnote)
                                    .foregroundStyle(Color(uiColor: .tertiaryLabel))
                            }
                            .padding(.horizontal, 16)
                            .frame(minHeight: 52)
                            .contentShape(Rectangle())
                        }
                        .tint(.primary)
                        Divider().padding(.leading, 16)
                    }
                    if let issuesURL = URL(string: "https://github.com/moooyo/native-apple-vaultwarden/issues") {
                        Link(destination: issuesURL) {
                            HStack {
                                Text("Report an Issue", bundle: .module).foregroundStyle(Color.primary)
                                Spacer()
                                Image(systemName: "chevron.right")
                                    .font(.footnote)
                                    .foregroundStyle(Color(uiColor: .tertiaryLabel))
                            }
                            .padding(.horizontal, 16)
                            .frame(minHeight: 52)
                            .contentShape(Rectangle())
                        }
                        .tint(.primary)
                    }
                }
                .background(VaultTokens.Colors.cardBackground, in: shape)
            }
        }
    }

    private func aboutRow(_ key: LocalizedStringKey, value: String) -> some View {
        HStack {
            Text(key, bundle: .module).font(.body)
            Spacer()
            Text(value).font(.body).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 16)
        .frame(minHeight: 52)
    }

    private func settingsIconRow(title: Text, icon: String, color: Color) -> some View {
        let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
        return HStack(spacing: 12) {
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(color)
                .frame(width: 30, height: 30)
                .overlay {
                    Image(systemName: icon)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(onFill)
                }
            title.font(.body).foregroundStyle(.primary)
        }
    }

    private func openSystemSettings() {
        if let url = URL(string: UIApplication.openSettingsURLString) {
            openURL(url)
        }
    }
    #endif

    // MARK: - macOS Native 6-Tab Settings Window (`Mac-Settings.dc.html`)

    #if os(macOS)
    internal static func macLockOnSleepToggleState(for policy: CorePolicySnapshot) -> (isOn: Bool, isForcedByAutoLock: Bool) {
        let forced = policy.autoLockPolicy == .onSleep
        return (isOn: forced || policy.lockOnSleep, isForcedByAutoLock: forced)
    }

    internal var macSecuritySettingsForm: some View {
        let unlocked = store.isUnlocked
        let sleepToggleState = Self.macLockOnSleepToggleState(for: store.policy)
        let biometryAvailable = VaultBiometryDisplay().biometryType != .none
        let biometryEnabled = store.activeAccount?.biometricUnlockEnabled ?? false

        return Form {
            Toggle(isOn: biometricToggleBinding) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Unlock with Touch ID", bundle: .module)
                        .foregroundStyle(biometryAvailable ? .primary : .secondary)
                    if !biometryAvailable {
                        Text("Touch ID is not available on this Mac.", bundle: .module)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .disabled(!unlocked || isUpdatingBiometrics || (!biometryAvailable && !biometryEnabled))

            Picker(selection: Binding(
                get: { store.policy.autoLockPolicy },
                set: { val in
                    guard store.isUnlocked else { return }
                    Task { await store.updatePolicy { $0.autoLockPolicy = val } }
                }
            )) {
                ForEach(AutoLockPolicy.macPresets, id: \.self) { p in p.labelText.tag(p) }
            } label: {
                Text("Auto-Lock", bundle: .module)
            }
            .disabled(!unlocked)

            Picker(selection: Binding(
                get: { store.policy.timeoutAction },
                set: { val in
                    guard store.isUnlocked else { return }
                    Task { await store.updatePolicy { $0.timeoutAction = val } }
                }
            )) {
                Text("Lock", bundle: .module).tag(TimeoutAction.lock)
                Text("Sign Out", bundle: .module).tag(TimeoutAction.signOut)
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Action After Lock", bundle: .module)
                    if store.policy.timeoutAction == .signOut {
                        Text("Signs out and removes the cached vault on this Mac after timeout.", bundle: .module)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .disabled(!unlocked)

            Toggle(isOn: Binding(
                get: { sleepToggleState.isOn },
                set: { val in
                    guard store.isUnlocked, !sleepToggleState.isForcedByAutoLock else { return }
                    Task { await store.updatePolicy { $0.lockOnSleep = val } }
                }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Lock immediately when Mac sleeps", bundle: .module)
                        .foregroundStyle(sleepToggleState.isForcedByAutoLock ? .secondary : .primary)
                    if sleepToggleState.isForcedByAutoLock {
                        Text("Always enabled when Auto-Lock is set to On System Sleep.", bundle: .module)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .disabled(!unlocked || sleepToggleState.isForcedByAutoLock)

            Toggle(isOn: Binding(
                get: { store.policy.lockOnScreenLock },
                set: { val in
                    guard store.isUnlocked else { return }
                    Task { await store.updatePolicy { $0.lockOnScreenLock = val } }
                }
            )) {
                Text("Lock immediately when screen locks", bundle: .module)
            }
            .disabled(!unlocked)

            Toggle(isOn: Binding(
                get: { store.policy.globalLockHotKeyEnabled },
                set: { val in
                    guard store.isUnlocked else { return }
                    Task { await store.updatePolicy { $0.globalLockHotKeyEnabled = val } }
                }
            )) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Global Lock Shortcut (⇧⌘L)", bundle: .module)
                    Text("Lock OpenVault from any app using Shift-Command-L.", bundle: .module)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if store.globalLockHotKeyConflict {
                        Label {
                            Text("Shortcut ⇧⌘L is already used by another app and could not be registered.", bundle: .module)
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill")
                        }
                        .font(.caption)
                        .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                        .padding(.top, 2)
                    }
                }
            }
            .disabled(!unlocked)
        }
        .formStyle(.grouped)
    }

    private var macSettingsTabView: some View {
        let unlocked = store.isUnlocked
        return VStack(spacing: 0) {
            if !unlocked {
                StatusNoticeBannerView(message: String(localized: "Unlock OpenVault to change settings.", bundle: .module))
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 4)
            }

            TabView {
                // 1. General
                Form {
                    Section {
                        Toggle(isOn: Binding(
                            get: { store.policy.showInMenuBar },
                            set: { val in
                                guard store.isUnlocked else { return }
                                Task { await store.updatePolicy { $0.showInMenuBar = val } }
                            }
                        )) {
                            Text("Show OpenVault in Menu Bar", bundle: .module)
                        }

                        if store.policy.showInMenuBar {
                            VStack(alignment: .leading, spacing: 4) {
                                Toggle(isOn: Binding(
                                    get: { store.policy.detectActiveWebsiteInMenuBar },
                                    set: { val in
                                        guard store.isUnlocked else { return }
                                        Task { await store.updatePolicy { $0.detectActiveWebsiteInMenuBar = val } }
                                    }
                                )) {
                                    Text("Detect Current Website in Menu Bar", bundle: .module)
                                }

                                Text("Identify your active browser tab on demand to prioritize matching logins and verification codes.", bundle: .module)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)

                                if store.policy.detectActiveWebsiteInMenuBar {
                                    Button {
                                        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation") {
                                            NSWorkspace.shared.open(url)
                                        }
                                    } label: {
                                        Text("Open Automation Settings…", bundle: .module)
                                            .font(.caption)
                                    }
                                    .buttonStyle(.link)
                                    .padding(.top, 1)
                                }
                            }
                        }

                        Picker(selection: Binding(
                            get: { store.policy.clipboardClearSeconds },
                            set: { val in
                                guard store.isUnlocked else { return }
                                Task { await store.updatePolicy { $0.clipboardClearSeconds = val } }
                            }
                        )) {
                            Text("After 30 seconds", bundle: .module).tag(30)
                            Text("After 1 minute", bundle: .module).tag(60)
                            Text("After 2 minutes", bundle: .module).tag(120)
                            Text("After 5 minutes", bundle: .module).tag(300)
                            Text("Never", bundle: .module).tag(0)
                        } label: {
                            Text("Clear Clipboard", bundle: .module)
                        }
                    }

                    Section {
                        Toggle(isOn: Binding(
                            get: { store.policy.showWebsiteIcons },
                            set: { val in
                                guard store.isUnlocked else { return }
                                Task { await store.updatePolicy { $0.showWebsiteIcons = val } }
                            }
                        )) {
                            Text("Show Website Icons", bundle: .module)
                        }

                        Toggle(isOn: Binding(
                            get: { store.policy.showUsernamesInList },
                            set: { val in
                                guard store.isUnlocked else { return }
                                Task { await store.updatePolicy { $0.showUsernamesInList = val } }
                            }
                        )) {
                            Text("Show Usernames in List", bundle: .module)
                        }
                    } header: {
                        Text("Appearance", bundle: .module)
                    }
                }
                .disabled(!unlocked)
                .formStyle(.grouped)
                .tabItem { Label { Text("General", bundle: .module) } icon: { Image(systemName: "gearshape") } }

                // 2. Account
                Form {
                    if let account = store.activeAccount {
                        Section {
                            HStack(spacing: 12) {
                                AccountInitialsAvatar(email: account.email, name: account.name, size: 44)
                                VStack(alignment: .leading, spacing: 2) {
                                    if let name = account.name, !name.isEmpty {
                                        Text(name).font(.headline)
                                    }
                                    Text(account.email).font(.subheadline).foregroundStyle(.secondary)
                                }
                            }
                            LabeledContent {
                                Text(hostDisplay(from: account.serverURL)).foregroundStyle(.secondary)
                            } label: {
                                Text("Server", bundle: .module)
                            }
                            LabeledContent {
                                Text(account.kdfConfig.displayName).foregroundStyle(.secondary)
                            } label: {
                                Text("Key Derivation", bundle: .module)
                            }
                            HStack {
                                Button {
                                    guard store.isUnlocked else { return }
                                    isPresentingHomelabSheet = true
                                } label: {
                                    Text("Homelab Networking…", bundle: .module)
                                }
                                .disabled(!unlocked)
                                Spacer()
                                Button(role: .destructive) { showSignOutAlert = true } label: {
                                    Text("Sign Out…", bundle: .module)
                                }
                            }
                        }
                    }
                }
                .formStyle(.grouped)
                .tabItem { Label { Text("Account", bundle: .module) } icon: { Image(systemName: "person.crop.circle") } }

                // 3. Security
                macSecuritySettingsForm
                    .tabItem { Label { Text("Security", bundle: .module) } icon: { Image(systemName: "lock.shield") } }

                // 4. Sync
                Form {
                    HStack(spacing: 10) {
                        Circle()
                            .fill(store.syncStatus.lastError == nil ? Color.green : Color.orange)
                            .frame(width: 8, height: 8)
                        syncStatusText
                        Spacer()
                        Button {
                            guard store.isUnlocked else { return }
                            Task { _ = await store.sync(forceFullSync: true) }
                        } label: {
                            Text(store.isSyncing ? "Syncing…" : "Sync Now", bundle: .module)
                        }
                        .disabled(!unlocked || store.isSyncing)
                    }
                    if let err = store.syncStatus.lastError, !err.isEmpty {
                        ErrorBannerView(message: err, isInline: true)
                    }
                }
                .formStyle(.grouped)
                .tabItem { Label { Text("Sync", bundle: .module) } icon: { Image(systemName: "arrow.triangle.2.circlepath") } }

                // 5. SSH
                Form {
                    Section {
                        Toggle(isOn: Binding(
                            get: { store.policy.sshAgentEnabled },
                            set: { val in
                                guard store.isUnlocked, !isUpdatingSSHAgent else { return }
                                isUpdatingSSHAgent = true
                                Task {
                                    defer { isUpdatingSSHAgent = false }
                                    await store.setSSHAgentEnabled(val)
                                }
                            }
                        )) {
                            Text("Enable SSH Agent", bundle: .module)
                        }
                        .disabled(!unlocked || isUpdatingSSHAgent)

                        Toggle(isOn: Binding(
                            get: { store.policy.sshAgentBitwardenCompatEnabled },
                            set: { val in
                                guard store.isUnlocked, !isUpdatingSSHAgent else { return }
                                isUpdatingSSHAgent = true
                                Task {
                                    defer { isUpdatingSSHAgent = false }
                                    await store.setSSHAgentBitwardenCompatEnabled(val)
                                }
                            }
                        )) {
                            Text("Also Listen on Bitwarden Path", bundle: .module)
                        }
                        .disabled(!unlocked || !store.policy.sshAgentEnabled || isUpdatingSSHAgent)

                        Picker(selection: Binding(
                            get: { store.policy.sshApprovalPolicy },
                            set: { val in
                                guard store.isUnlocked, !isUpdatingSSHAgent else { return }
                                isUpdatingSSHAgent = true
                                Task {
                                    defer { isUpdatingSSHAgent = false }
                                    await store.setSSHApprovalPolicy(val)
                                }
                            }
                        )) {
                            ForEach(SSHApprovalPolicyPreference.allCases, id: \.self) { option in
                                option.labelText.tag(option)
                            }
                        } label: {
                            Text("Default Approval Duration", bundle: .module)
                        }
                        .disabled(!unlocked || !store.policy.sshAgentEnabled || isUpdatingSSHAgent)

                        if store.policy.sshAgentEnabled {
                            let exportCommand = "export SSH_AUTH_SOCK=~/.openvault/agent.sock"
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Terminal Command", bundle: .module)
                                    Text(verbatim: exportCommand)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                        .textSelection(.enabled)
                                }
                                Spacer(minLength: 8)
                                Button {
                                    VaultClipboard.shared.copyPlaintext(exportCommand)
                                    copiedSSHExportCommand = true
                                    sshCopyTask?.cancel()
                                    sshCopyTask = Task {
                                        try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
                                        guard !Task.isCancelled else { return }
                                        copiedSSHExportCommand = false
                                    }
                                } label: {
                                    Label {
                                        Text(copiedSSHExportCommand ? "Copied" : "Copy", bundle: .module)
                                    } icon: {
                                        Image(systemName: copiedSSHExportCommand ? "checkmark" : "doc.on.doc")
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    } footer: {
                        if store.policy.sshAgentEnabled {
                            let count = store.sshAgentStatus.identityCount
                            VStack(alignment: .leading, spacing: 4) {
                                if store.sshAgentStatus.bitwardenCompatRunning {
                                    Text("Loaded \(count) SSH keys. Listening on `~/.openvault/agent.sock` and `~/.bitwarden-ssh-agent.sock`.", bundle: .module)
                                } else {
                                    Text("Loaded \(count) SSH keys. Run `export SSH_AUTH_SOCK=~/.openvault/agent.sock` in Terminal to use them.", bundle: .module)
                                }
                                if store.sshAgentStatus.bitwardenCompatConflict {
                                    Text("Another process is already listening on `~/.bitwarden-ssh-agent.sock`; skipped to avoid conflict.", bundle: .module)
                                        .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                                }
                            }
                        } else {
                            Text("Expose your vault's SSH keys to Terminal and Git through a local SSH agent.", bundle: .module)
                        }
                    }
                }
                .formStyle(.grouped)
                .tabItem { Label { Text("SSH", bundle: .module) } icon: { Image(systemName: "terminal") } }

                // 6. AutoFill
                Form {
                    Section {
                        HStack {
                            Text("Password & Passkey AutoFill", bundle: .module)
                            Spacer()
                            Text("Managed by System Settings", bundle: .module)
                                .foregroundStyle(.secondary)
                            Button {
                                if let url = URL(string: "x-apple.systempreferences:com.apple.Passwords-Settings.extension") {
                                    openURL(url)
                                }
                            } label: {
                                Text("Open System Settings…", bundle: .module)
                            }
                        }
                        Toggle(isOn: Binding(
                            get: { store.policy.autoCopyTOTPOnFill },
                            set: { val in
                                guard store.isUnlocked else { return }
                                Task { await store.updatePolicy { $0.autoCopyTOTPOnFill = val } }
                            }
                        )) {
                            Text("Copy Verification Code After AutoFill", bundle: .module)
                        }
                        .disabled(!unlocked)
                    } footer: {
                        Text("Select OpenVault in System Settings › General › AutoFill & Passwords.", bundle: .module)
                    }
                }
                .formStyle(.grouped)
                .tabItem { Label { Text("AutoFill", bundle: .module) } icon: { Image(systemName: "key") } }
            }
            .frame(width: 680)
            .padding(.vertical, 4)
        }
    }
    #endif

    // MARK: - Helpers

    private var biometryToggleTitle: Text {
        let display = VaultBiometryDisplay()
        return display.unlockTitle
    }

    private var syncStatusText: Text {
        if store.isSyncing {
            return Text("Syncing…", bundle: .module)
        }
        if let date = store.syncStatus.lastSyncDate {
            return Text("Synced · \(Text(date, style: .relative))", bundle: .module)
        }
        return Text("Not synced yet", bundle: .module)
    }

    private func hostDisplay(from rawURL: String) -> String {
        let candidate = rawURL.contains("://") ? rawURL : "https://\(rawURL)"
        if let comps = URLComponents(string: candidate), let host = comps.host, !host.isEmpty {
            if let port = comps.port { return "\(host):\(port)" }
            return host
        }
        return rawURL.replacingOccurrences(of: "https://", with: "").replacingOccurrences(of: "http://", with: "")
    }
}

// MARK: - Manage Folders Screen (`iPhone-Folders.dc.html`)

public struct ManageFoldersScreen: View {
    private let store: VaultStore
    @State private var folderPendingDelete: FolderSummary?

    public init(store: VaultStore) {
        self.store = store
    }

    public var body: some View {
        List {
            if store.folders.isEmpty {
                Text("No folders yet", bundle: .module)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(store.folders) { folder in
                    HStack {
                        Image(systemName: "folder.fill")
                            .foregroundStyle(Color.accentColor)
                        Text(folder.name)
                        Spacer()
                        Text("\(folder.itemCount)")
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                        Button(role: .destructive) {
                            if folder.itemCount == 0 {
                                Task { await store.confirmDeleteFolder(folder) }
                            } else {
                                folderPendingDelete = folder
                            }
                        } label: {
                            Text("Delete", bundle: .module)
                        }
                        Button {
                            store.beginRenameFolder(folder)
                        } label: {
                            Text("Rename", bundle: .module)
                        }
                        .tint(.blue)
                    }
                }
            }
        }
        #if !os(macOS)
        .listStyle(.insetGrouped)
        #endif
        .navigationTitle(Text("Folders", bundle: .module))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { store.beginCreateFolder() } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel(Text("New Folder", bundle: .module))
            }
        }
        .alert(
            Text("Delete Folder?", bundle: .module),
            isPresented: Binding(get: { folderPendingDelete != nil }, set: { if !$0 { folderPendingDelete = nil } })
        ) {
            Button(role: .cancel) { folderPendingDelete = nil } label: { Text("Cancel", bundle: .module) }
            if let folder = folderPendingDelete {
                Button(role: .destructive) {
                    folderPendingDelete = nil
                    Task { await store.confirmDeleteFolder(folder) }
                } label: {
                    Text("Delete", bundle: .module)
                }
            }
        } message: {
            if let folder = folderPendingDelete {
                Text("The \(folder.itemCount) items in this folder will not be deleted and will be moved to \"No Folder\".", bundle: .module)
            }
        }
    }
}
