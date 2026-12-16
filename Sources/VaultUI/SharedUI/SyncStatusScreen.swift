import SwiftUI
import VaultCore
import VaultPrimitives

/// Lightweight synchronization status screen displaying manual sync triggers,
/// last sync summary, and AutoFill handoff draining.
public struct SyncStatusScreen: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    @Environment(\.scenePhase) private var scenePhase

    private let viewModel: SyncStatusViewModel
    private let accountID: String
    private let showsNavigationTitle: Bool

    @State private var syncHapticTrigger = 0

    public init(
        viewModel: SyncStatusViewModel,
        accountID: String,
        showsNavigationTitle: Bool = true
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.showsNavigationTitle = showsNavigationTitle
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error) {
                        Task { await viewModel.loadStatus() }
                    }
                }

                syncSummaryCard
                autoFillHandoffCard
            }
            .padding(VaultTokens.Spacing.lg)
            .frame(maxWidth: 720, alignment: .leading)
            .frame(maxWidth: .infinity, alignment: .center)
        }
        .background(VaultTokens.Colors.groupedBackground)
        .modifier(ConditionalNavigationTitleModifier(title: "Sync Status", enabled: showsNavigationTitle))
        .task(id: accountID) {
            await viewModel.loadStatus()
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase == .active {
                Task { await viewModel.loadStatus() }
            }
        }
        .sensoryFeedback(.success, trigger: syncHapticTrigger)
    }

    // MARK: - Sync Summary Card

    private var syncSummaryCard: some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .font(.headline)
                    .foregroundStyle(Color.accentColor)
                Text("Vault Sync", bundle: .module)
                    .font(VaultTokens.Typography.headline)
                Spacer()
                statusBadge(for: viewModel.statusReport)
            }

            statusDetails(for: viewModel.statusReport)

            if let syncedAt = viewModel.lastSuccessfulPullAt {
                HStack(spacing: VaultTokens.Spacing.xs) {
                    Text("Last synced:", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                    Text(syncedAt, style: .relative)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                }
            }

            let buttonLayout = dynamicTypeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.sm))
                : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.sm))

            buttonLayout {
                Button {
                    triggerSync(forceFullSync: false)
                } label: {
                    HStack(spacing: VaultTokens.Spacing.xs) {
                        if viewModel.isSyncing {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                        Text("Sync Now", bundle: .module)
                            .fontWeight(.semibold)
                    }
                    .frame(minHeight: 36)
                }
                .buttonStyle(.borderedProminent)
                .disabled(viewModel.isSyncing)

                Button {
                    triggerSync(forceFullSync: true)
                } label: {
                    Text("Full Refresh", bundle: .module)
                        .frame(minHeight: 36)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isSyncing)
            }
        }
        .padding(VaultTokens.Spacing.lg)
        .background(
            VaultTokens.Colors.cardBackground,
            in: RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
                .strokeBorder(VaultTokens.Colors.separator.opacity(0.45), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func statusBadge(for report: SyncStatusReport) -> some View {
        if report.lastError != nil {
            StatusPillBadge(text: Text("Sync Failed", bundle: .module), tint: VaultTokens.Colors.weak)
        } else if report.pendingHandoffs.hasPendingEvents {
            StatusPillBadge(text: Text("AutoFill Pending", bundle: .module), tint: VaultTokens.Colors.expiring)
        } else {
            StatusPillBadge(text: Text("Up to Date", bundle: .module), tint: VaultTokens.Colors.strong)
        }
    }

    @ViewBuilder
    private func statusDetails(for report: SyncStatusReport) -> some View {
        if let error = report.lastError {
            Text(error)
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(VaultTokens.Colors.weak)
        } else if report.pendingHandoffs.hasPendingEvents {
            Text("Items saved from AutoFill are waiting to upload to Vaultwarden.", bundle: .module)
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(.secondary)
        } else if let outcome = viewModel.lastOutcome {
            Text(
                "Vault is up to date (\(outcome.cipherCount) items, \(outcome.folderCount) folders).",
                bundle: .module
            )
            .font(VaultTokens.Typography.subheadline)
            .foregroundStyle(.secondary)
        } else {
            Text("Changes are sent directly to your Vaultwarden server when online.", bundle: .module)
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - AutoFill Handoff Card

    private var autoFillHandoffCard: some View {
        let status = viewModel.pendingAutoFillStatus
        return VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                Image(systemName: "person.badge.key.fill")
                    .font(.headline)
                    .foregroundStyle(Color.accentColor)
                Text("AutoFill & Passkey Handoffs", bundle: .module)
                    .font(VaultTokens.Typography.headline)
                Spacer()
                if status.hasPendingEvents {
                    StatusPillBadge(text: Text("\(status.totalPendingCount)"), tint: VaultTokens.Colors.expiring)
                }
            }

            if let feedback = viewModel.lastHandoffOutcome {
                handoffFeedbackText(feedback)
                    .font(VaultTokens.Typography.subheadline)
            } else if status.hasPendingEvents {
                Text(
                    "\(status.totalPendingCount) item(s) saved by AutoFill are waiting to upload.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(.secondary)
            } else {
                Text("No pending AutoFill saves.", bundle: .module)
                    .font(VaultTokens.Typography.subheadline)
                    .foregroundStyle(.secondary)
            }

            Button {
                drainAutoFillHandoffs()
            } label: {
                HStack(spacing: VaultTokens.Spacing.xs) {
                    if viewModel.isDrainingPasskeys {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Image(systemName: "tray.and.arrow.up")
                    }
                    Text("Import AutoFill Saves", bundle: .module)
                }
                .frame(minHeight: 34)
            }
            .buttonStyle(.bordered)
            .disabled(viewModel.isDrainingPasskeys || viewModel.isSyncing)
        }
        .padding(VaultTokens.Spacing.lg)
        .background(
            VaultTokens.Colors.cardBackground,
            in: RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
                .strokeBorder(VaultTokens.Colors.separator.opacity(0.45), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func handoffFeedbackText(_ feedback: AutoFillHandoffFeedback) -> some View {
        switch feedback {
        case .imported(let count):
            Text("Uploaded \(count) AutoFill save(s) to Vaultwarden.", bundle: .module)
                .foregroundStyle(VaultTokens.Colors.strong)
        case .nonePending:
            Text("No pending AutoFill saves.", bundle: .module)
                .foregroundStyle(.secondary)
        case .failed(let message):
            Text(message)
                .foregroundStyle(VaultTokens.Colors.weak)
        }
    }

    // MARK: - Actions

    private func triggerSync(forceFullSync: Bool) {
        Task {
            do {
                _ = try await viewModel.sync(forceFullSync: forceFullSync)
                syncHapticTrigger += 1
            } catch {
                // Error surfaced via viewModel.errorMessage
            }
        }
    }

    private func drainAutoFillHandoffs() {
        Task {
            _ = await viewModel.drainAutoFillHandoffs()
        }
    }
}

private struct ConditionalNavigationTitleModifier: ViewModifier {
    let title: LocalizedStringKey
    let enabled: Bool

    func body(content: Content) -> some View {
        if enabled {
            content.navigationTitle(Text(title, bundle: .module))
        } else {
            content
        }
    }
}
