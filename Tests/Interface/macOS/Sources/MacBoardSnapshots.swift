import AppKit
import Foundation
import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultGenerators
import VaultProtocol
import VaultSharedUI
import VaultTransfer
import VaultViewModels

/// Specification for a single macOS review board snapshot.
struct MacBoardSpec: Sendable {
    let name: String
    let size: CGSize
}

/// Top-level JSON manifest written to `<output-dir>/manifest.json`.
struct MacSnapshotManifest: Codable, Sendable {
    let generatedAtISO8601: String
    let platform: String
    let boardCount: Int
    let captureCount: Int
    let captures: [CapturedBoardMetrics]
}

/// Captures all 13 macOS design boards in both Light and Dark appearance using real
/// `VaultSharedUI` views, `VaultViewModels`, and `InterfaceFixtureCore`.
@MainActor
final class MacBoardSnapshots {
    static let allBoards: [MacBoardSpec] = [
        MacBoardSpec(name: "Mac-Login", size: CGSize(width: 560, height: 500)),
        MacBoardSpec(name: "Mac-Unlock", size: CGSize(width: 1280, height: 800)),
        MacBoardSpec(name: "Mac-Vault", size: CGSize(width: 1280, height: 800)),
        MacBoardSpec(name: "Mac-Codes", size: CGSize(width: 1280, height: 800)),
        MacBoardSpec(name: "Mac-Generator", size: CGSize(width: 1280, height: 800)),
        MacBoardSpec(name: "Mac-Edit", size: CGSize(width: 1280, height: 800)),
        MacBoardSpec(name: "Mac-Send", size: CGSize(width: 1280, height: 800)),
        MacBoardSpec(name: "Mac-Trash", size: CGSize(width: 1280, height: 800)),
        MacBoardSpec(name: "Mac-Settings", size: CGSize(width: 720, height: 520)),
        MacBoardSpec(name: "Mac-Transfer", size: CGSize(width: 640, height: 540)),
        MacBoardSpec(name: "Mac-Audit", size: CGSize(width: 760, height: 560)),
        MacBoardSpec(name: "Mac-Sync", size: CGSize(width: 760, height: 560)),
        MacBoardSpec(name: "Mac-MenuBar", size: CGSize(width: 380, height: 560)),
    ]

    private let renderer: OffscreenRenderer
    private let bridge: PreviewPlatformBridge

    init(renderer: OffscreenRenderer = OffscreenRenderer()) {
        self.renderer = renderer
        self.bridge = PreviewPlatformBridge(
            supportsSSHAgent: true,
            supportsSystemAutoFill: true,
            runtimeProfile: .local
        )
    }

    /// Captures all 13 boards in both Light and Dark appearances (26 PNGs total) and writes
    /// `<outputDir>/manifest.json`.
    func captureAll(outputDir: URL) async throws -> MacSnapshotManifest {
        try FileManager.default.createDirectory(at: outputDir, withIntermediateDirectories: true)

        let fixture = try await PreparedBoardFixtures.build()
        var metrics: [CapturedBoardMetrics] = []
        metrics.reserveCapacity(Self.allBoards.count * RenderAppearance.allCases.count)

        for appearance in RenderAppearance.allCases {
            for spec in Self.allBoards {
                let relativePath = "\(appearance.rawValue)/\(spec.name).png"
                let destination = outputDir.appendingPathComponent(relativePath)

                let boardMetrics = try await renderer.capture(
                    board: spec.name,
                    size: spec.size,
                    appearance: appearance,
                    outputURL: destination,
                    relativePath: relativePath
                ) {
                    self.makeBoardView(name: spec.name, fixture: fixture)
                        .environment(\.platformBridge, self.bridge)
                }

                metrics.append(boardMetrics)
                print(
                    String(
                        format: "[PASS] Capture %-14s (%-5s) %dx%d  %6d bytes  variance=%.1f",
                        (spec.name as NSString).utf8String!,
                        (appearance.rawValue as NSString).utf8String!,
                        boardMetrics.pixelWidth,
                        boardMetrics.pixelHeight,
                        boardMetrics.byteSize,
                        boardMetrics.luminanceVariance
                    )
                )
            }
        }

        let formatter = ISO8601DateFormatter()
        let manifest = MacSnapshotManifest(
            generatedAtISO8601: formatter.string(from: Date()),
            platform: "macOS",
            boardCount: Self.allBoards.count,
            captureCount: metrics.count,
            captures: metrics
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        let manifestData = try encoder.encode(manifest)
        let manifestURL = outputDir.appendingPathComponent("manifest.json")
        try manifestData.write(to: manifestURL, options: .atomic)
        print("[PASS] Wrote manifest: \(manifestURL.path) (\(metrics.count) PNGs)")

        return manifest
    }

    // MARK: - Board View Builder

    @ViewBuilder
    private func makeBoardView(name: String, fixture: PreparedBoardFixtures) -> some View {
        switch name {
        case "Mac-Login":
            LoginScreen(
                viewModel: fixture.loginModel,
                onAuthenticated: {}
            )

        case "Mac-Unlock":
            UnlockScreen(
                viewModel: fixture.unlockModel,
                onSignOut: {}
            )

        case "Mac-Vault":
            ReviewThreeColumnWorkspace(
                account: fixture.activeAccount,
                vaultListModel: fixture.activeListModel,
                itemDetailModel: fixture.githubDetailModel,
                selectedSection: .allItems
            )

        case "Mac-Codes":
            NavigationStack {
                CodesScreen(
                    viewModel: fixture.codesModel,
                    accountID: fixture.activeAccount.id,
                    clipboardLifetime: 60
                )
            }

        case "Mac-Generator":
            NavigationStack {
                GeneratorScreen(
                    viewModel: fixture.generatorModel,
                    accountID: fixture.activeAccount.id,
                    clipboardLifetime: 60
                )
            }

        case "Mac-Edit":
            ItemEditSheet(
                viewModel: fixture.editModel,
                accountID: fixture.activeAccount.id,
                folders: fixture.activeListModel.folders,
                onSaved: { _ in },
                onCancel: {}
            )

        case "Mac-Send":
            NavigationStack {
                SendWorkspaceScreen(
                    viewModel: fixture.sendModel,
                    accountID: fixture.activeAccount.id,
                    serverBaseURL: fixture.activeAccount.serverURL
                )
            }

        case "Mac-Trash":
            ReviewThreeColumnWorkspace(
                account: fixture.activeAccount,
                vaultListModel: fixture.trashListModel,
                itemDetailModel: fixture.trashedDetailModel,
                selectedSection: .trash
            )

        case "Mac-Settings":
            NavigationStack {
                SettingsScreen(
                    settingsModel: fixture.settingsModel,
                    syncModel: fixture.syncModel,
                    auditModel: fixture.auditModel,
                    transferModel: fixture.transferModel,
                    sessionModel: fixture.sessionModel,
                    account: fixture.activeAccount,
                    folders: fixture.activeListModel.folders
                )
            }

        case "Mac-Transfer":
            NavigationStack {
                TransferScreen(
                    viewModel: fixture.transferModel,
                    accountID: fixture.activeAccount.id,
                    folders: fixture.activeListModel.folders
                )
            }

        case "Mac-Audit":
            NavigationStack {
                AuditScreen(
                    viewModel: fixture.auditModel,
                    accountID: fixture.activeAccount.id
                )
            }

        case "Mac-Sync":
            NavigationStack {
                SyncStatusScreen(
                    viewModel: fixture.syncModel,
                    accountID: fixture.activeAccount.id
                )
            }

        case "Mac-MenuBar":
            ReviewMenuBarPanel(
                account: fixture.activeAccount,
                summaries: fixture.activeListModel.summaries
            )

        default:
            ContentUnavailableView("Unknown Board", systemImage: "exclamationmark.triangle")
        }
    }
}

// MARK: - Prepared Deterministic ViewModel Fixtures

@MainActor
private final class PreparedBoardFixtures {
    let activeAccount: AccountInfo
    let sessionModel: AppSessionViewModel
    let loginModel: LoginViewModel
    let unlockModel: UnlockViewModel
    let activeListModel: VaultListViewModel
    let trashListModel: VaultListViewModel
    let githubDetailModel: ItemDetailViewModel
    let trashedDetailModel: ItemDetailViewModel
    let codesModel: CodesViewModel
    let generatorModel: GeneratorViewModel
    let editModel: ItemEditViewModel
    let sendModel: SendWorkspaceViewModel
    let settingsModel: SettingsViewModel
    let transferModel: TransferViewModel
    let auditModel: AuditViewModel
    let syncModel: SyncStatusViewModel

    private init(
        activeAccount: AccountInfo,
        sessionModel: AppSessionViewModel,
        loginModel: LoginViewModel,
        unlockModel: UnlockViewModel,
        activeListModel: VaultListViewModel,
        trashListModel: VaultListViewModel,
        githubDetailModel: ItemDetailViewModel,
        trashedDetailModel: ItemDetailViewModel,
        codesModel: CodesViewModel,
        generatorModel: GeneratorViewModel,
        editModel: ItemEditViewModel,
        sendModel: SendWorkspaceViewModel,
        settingsModel: SettingsViewModel,
        transferModel: TransferViewModel,
        auditModel: AuditViewModel,
        syncModel: SyncStatusViewModel
    ) {
        self.activeAccount = activeAccount
        self.sessionModel = sessionModel
        self.loginModel = loginModel
        self.unlockModel = unlockModel
        self.activeListModel = activeListModel
        self.trashListModel = trashListModel
        self.githubDetailModel = githubDetailModel
        self.trashedDetailModel = trashedDetailModel
        self.codesModel = codesModel
        self.generatorModel = generatorModel
        self.editModel = editModel
        self.sendModel = sendModel
        self.settingsModel = settingsModel
        self.transferModel = transferModel
        self.auditModel = auditModel
        self.syncModel = syncModel
    }

    static func build() async throws -> PreparedBoardFixtures {
        let suiteName = "org.openvault.macreview.snapshots.\(UUID().uuidString)"
        let isolatedDefaults = UserDefaults(suiteName: suiteName) ?? .standard

        let unlockedCore = InterfaceFixtureCore(mode: .unlocked)
        let lockedCore = InterfaceFixtureCore(mode: .locked)
        let signedOutCore = InterfaceFixtureCore(mode: .signedOut)

        let sessionModel = AppSessionViewModel(core: unlockedCore)
        await sessionModel.start()
        guard let activeAccount = sessionModel.activeAccount else {
            throw VaultCoreError.accountNotFound
        }

        let loginModel = LoginViewModel(
            core: signedOutCore,
            defaults: isolatedDefaults,
            initialServerURL: InterfaceFixtureCore.serverURL
        )
        loginModel.email = "alex@example.test"

        let lockedAccount = try await lockedCore.activeAccount() ?? activeAccount
        let unlockModel = UnlockViewModel(core: lockedCore, account: lockedAccount)

        let activeListModel = VaultListViewModel(core: unlockedCore)
        activeListModel.scope = .active
        await activeListModel.load(accountID: activeAccount.id)
        activeListModel.selectedCipherID = "cipher-github"

        let trashListModel = VaultListViewModel(core: unlockedCore)
        trashListModel.scope = .trashed
        await trashListModel.load(accountID: activeAccount.id)
        trashListModel.selectedCipherID = "cipher-trashed"

        let githubDetailModel = ItemDetailViewModel(core: unlockedCore)
        _ = await githubDetailModel.load(accountID: activeAccount.id, cipherID: "cipher-github")

        let trashedDetailModel = ItemDetailViewModel(core: unlockedCore)
        _ = await trashedDetailModel.load(accountID: activeAccount.id, cipherID: "cipher-trashed")

        let codesModel = CodesViewModel(core: unlockedCore)
        await codesModel.load(accountID: activeAccount.id)

        let generatorModel = GeneratorViewModel(core: unlockedCore)
        generatorModel.mode = .password
        _ = generatorModel.generate()
        await generatorModel.loadHistory(accountID: activeAccount.id)

        let githubCipher = try await unlockedCore.cipherDetail(accountID: activeAccount.id, cipherID: "cipher-github")
        let editModel = ItemEditViewModel(core: unlockedCore, existing: githubCipher)

        let sendModel = SendWorkspaceViewModel(core: unlockedCore)
        await sendModel.load(accountID: activeAccount.id)

        let settingsModel = SettingsViewModel(core: unlockedCore, defaults: isolatedDefaults)
        await settingsModel.loadStatus(for: activeAccount)

        let transferModel = TransferViewModel(core: unlockedCore)

        let auditModel = AuditViewModel(core: unlockedCore)
        _ = await auditModel.runAudit(accountID: activeAccount.id)

        let syncModel = SyncStatusViewModel(core: unlockedCore)
        await syncModel.loadOutbox(accountID: activeAccount.id)

        return PreparedBoardFixtures(
            activeAccount: activeAccount,
            sessionModel: sessionModel,
            loginModel: loginModel,
            unlockModel: unlockModel,
            activeListModel: activeListModel,
            trashListModel: trashListModel,
            githubDetailModel: githubDetailModel,
            trashedDetailModel: trashedDetailModel,
            codesModel: codesModel,
            generatorModel: generatorModel,
            editModel: editModel,
            sendModel: sendModel,
            settingsModel: settingsModel,
            transferModel: transferModel,
            auditModel: auditModel,
            syncModel: syncModel
        )
    }
}

// MARK: - 3-Column macOS Workspace Mirror

private enum ReviewSidebarSection: Hashable {
    case allItems
    case favorites
    case codes
    case type(CipherType)
    case folder(String)
    case send
    case generator
    case audit
    case sync
    case archive
    case trash
}

private struct ReviewThreeColumnWorkspace: View {
    let account: AccountInfo
    let vaultListModel: VaultListViewModel
    let itemDetailModel: ItemDetailViewModel
    let selectedSection: ReviewSidebarSection

    var body: some View {
        HStack(spacing: 0) {
            sidebarColumn
                .frame(width: 230)
                .background(Color(nsColor: .underPageBackgroundColor))

            Divider()

            listColumn
                .frame(width: 320)
                .background(Color(nsColor: .controlBackgroundColor))

            Divider()

            detailColumn
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var sidebarColumn: some View {
        VStack(spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                    sidebarGroup("Vault") {
                        sidebarRow("All Items", systemImage: "tray.full.fill", section: .allItems)
                        sidebarRow("Favorites", systemImage: "star.fill", section: .favorites)
                        sidebarRow("Codes", systemImage: "clock.badge.checkmark.fill", section: .codes)
                    }

                    sidebarGroup("Types") {
                        sidebarRow("Logins", systemImage: "key.fill", section: .type(.login))
                        sidebarRow("Secure Notes", systemImage: "note.text", section: .type(.secureNote))
                        sidebarRow("Cards", systemImage: "creditcard.fill", section: .type(.card))
                        sidebarRow("Identities", systemImage: "person.text.rectangle.fill", section: .type(.identity))
                        sidebarRow("SSH Keys", systemImage: "terminal.fill", section: .type(.sshKey))
                    }

                    sidebarGroup("Folders") {
                        ForEach(vaultListModel.folders) { folder in
                            sidebarRow(
                                folder.name,
                                systemImage: "folder.fill",
                                badge: folder.itemCount,
                                section: .folder(folder.id)
                            )
                        }
                    }

                    sidebarGroup("Tools") {
                        sidebarRow("Send", systemImage: "paperplane.fill", section: .send)
                        sidebarRow("Generator", systemImage: "wand.and.stars", section: .generator)
                        sidebarRow("Audit", systemImage: "shield.lefthalf.filled", section: .audit)
                        sidebarRow(
                            "Sync",
                            systemImage: "arrow.triangle.2.circlepath",
                            badge: vaultListModel.outboxIssuesCount,
                            section: .sync
                        )
                    }

                    sidebarGroup("Status") {
                        sidebarRow("Archive", systemImage: "archivebox.fill", section: .archive)
                        sidebarRow("Trash", systemImage: "trash.fill", section: .trash)
                    }
                }
                .padding(.horizontal, VaultTokens.Spacing.sm)
                .padding(.vertical, VaultTokens.Spacing.md)
            }

            Divider()

            HStack(spacing: VaultTokens.Spacing.sm) {
                Image(systemName: "person.crop.circle.fill")
                    .foregroundStyle(.secondary)
                VStack(alignment: .leading, spacing: 1) {
                    Text(account.email)
                        .font(.caption.weight(.medium))
                        .lineLimit(1)
                    Text(account.serverURL)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer()
                Image(systemName: "lock.fill")
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, VaultTokens.Spacing.md)
            .padding(.vertical, VaultTokens.Spacing.sm)
            .background(.bar)
        }
    }

    private func sidebarGroup<Content: View>(
        _ title: String,
        @ViewBuilder content: () -> Content
    ) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, VaultTokens.Spacing.sm)
                .padding(.bottom, 2)
            content()
        }
    }

    private func sidebarRow(
        _ title: String,
        systemImage: String,
        badge: Int = 0,
        section: ReviewSidebarSection
    ) -> some View {
        let isSelected = selectedSection == section
        return HStack(spacing: VaultTokens.Spacing.sm) {
            Image(systemName: systemImage)
                .frame(width: 18)
                .foregroundStyle(isSelected ? Color.accentColor : Color.secondary)
            Text(title)
                .font(VaultTokens.Typography.subheadline.weight(isSelected ? .semibold : .regular))
                .foregroundStyle(.primary)
                .lineLimit(1)
            Spacer()
            if badge > 0 {
                Text("\(badge)")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, VaultTokens.Spacing.sm)
        .padding(.vertical, 6)
        .background(
            isSelected
                ? Color.accentColor.opacity(0.16)
                : Color.clear,
            in: RoundedRectangle(cornerRadius: 8, style: .continuous)
        )
    }

    private var listColumn: some View {
        VStack(spacing: 0) {
            HStack {
                Text(selectedSection == .trash ? "Trash" : "All Items")
                    .font(VaultTokens.Typography.headline)
                Spacer()
                if selectedSection == .trash {
                    Button("Empty Trash", role: .destructive) {}
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                } else {
                    Image(systemName: "arrow.triangle.2.circlepath")
                        .foregroundStyle(.secondary)
                    Image(systemName: "plus")
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.md)
            .padding(.vertical, VaultTokens.Spacing.sm)

            HStack(spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                Text("Search Vault")
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
                Spacer()
            }
            .padding(.horizontal, VaultTokens.Spacing.sm)
            .padding(.vertical, VaultTokens.Spacing.xs)
            .background(VaultTokens.Colors.subtleFill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
            .padding(.horizontal, VaultTokens.Spacing.md)
            .padding(.bottom, VaultTokens.Spacing.sm)

            Divider()

            List(selection: .constant(vaultListModel.selectedCipherID)) {
                ForEach(vaultListModel.summaries) { summary in
                    VaultItemRow(summary: summary)
                        .tag(summary.id)
                }
            }
            .listStyle(.inset)
        }
    }

    @ViewBuilder
    private var detailColumn: some View {
        if let selectedID = vaultListModel.selectedCipherID {
            NavigationStack {
                ItemDetailScreen(
                    viewModel: itemDetailModel,
                    accountID: account.id,
                    cipherID: selectedID,
                    clipboardLifetime: 60,
                    onEdit: { _ in },
                    onTrash: {},
                    onArchive: {}
                )
            }
        } else {
            ContentUnavailableView(
                "Select an Item",
                systemImage: "key.viewfinder",
                description: Text("Choose an item from the list to inspect details or copy credentials.")
            )
        }
    }
}

// MARK: - Menu Bar Popover Board Mirror

private struct ReviewMenuBarPanel: View {
    let account: AccountInfo
    let summaries: [CipherSummary]

    var body: some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                OpenVaultMark(size: 24)
                VStack(alignment: .leading, spacing: 1) {
                    Text("OpenVault")
                        .font(VaultTokens.Typography.headline)
                    Text(account.email)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("Unlocked")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(VaultTokens.Colors.strong.opacity(0.14), in: Capsule())
            }

            HStack(spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                Text("Quick Search…")
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
                Spacer()
                Text("⌘K")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.tertiary)
            }
            .padding(.horizontal, VaultTokens.Spacing.sm)
            .padding(.vertical, VaultTokens.Spacing.xs)
            .background(VaultTokens.Colors.subtleFill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))

            Text("Recent Items")
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(.secondary)

            ScrollView {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    ForEach(Array(summaries.prefix(6))) { summary in
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            VaultItemRow(summary: summary)

                            HStack(spacing: VaultTokens.Spacing.xs) {
                                if summary.type == .login {
                                    Image(systemName: "person")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    Image(systemName: "key.fill")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                if summary.hasTOTP {
                                    Image(systemName: "clock")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                            }
                        }
                        .padding(.horizontal, VaultTokens.Spacing.sm)
                        .padding(.vertical, VaultTokens.Spacing.xs)
                        .background(VaultTokens.Colors.cardBackground, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                    }
                }
            }

            Divider()

            HStack(spacing: VaultTokens.Spacing.sm) {
                Button {} label: {
                    Label("Generate", systemImage: "wand.and.stars")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()

                Button {} label: {
                    Label("Lock", systemImage: "lock.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {} label: {
                    Label("Open", systemImage: "macwindow")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
            }
        }
        .padding(VaultTokens.Spacing.lg)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(VaultTokens.Colors.groupedBackground)
    }
}
