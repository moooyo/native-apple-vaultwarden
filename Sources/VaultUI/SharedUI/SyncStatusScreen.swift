import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Synchronization status screen displaying manual sync triggers, pending outbox mutations
/// separated from conflicted/blocked outbox issues (with `.useServer` and `.keepLocalCopy`
/// resolution actions), and AutoFill passkey handoff draining.
public struct SyncStatusScreen: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let viewModel: SyncStatusViewModel
    private let accountID: String
    private let showsNavigationTitle: Bool

    @State private var syncHapticTrigger = 0
    @State private var pendingDiscard: PendingChangeSummary?

    public init(
        viewModel: SyncStatusViewModel,
        accountID: String,
        showsNavigationTitle: Bool = true
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.showsNavigationTitle = showsNavigationTitle
    }

    private var queuedOutboxRows: [PendingChangeSummary] {
        viewModel.queuedOutbox
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                if let error = viewModel.errorMessage {
                    ErrorBannerView(message: error) {
                        Task {
                            _ = try? await viewModel.sync(accountID: accountID, forceFullSync: false)
                        }
                    }
                }

                syncSummaryCard

                if !viewModel.conflictedOutbox.isEmpty {
                    conflictsCard
                }

                pendingOutboxCard
                passkeyHandoffCard
            }
            .frame(maxWidth: 600, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.lg)
        }
        #if !os(macOS)
        .refreshable {
            syncHapticTrigger &+= 1
            _ = try? await viewModel.sync(accountID: accountID)
        }
        #endif
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        .modifier(SyncOptionalNavigationTitle(showsTitle: showsNavigationTitle))
        .vaultHaptic(.lightImpact, trigger: syncHapticTrigger)
        .alert(Text("Discard this local change?", bundle: .module), isPresented: Binding(
            get: { pendingDiscard != nil }, set: { if !$0 { pendingDiscard = nil } }
        ), presenting: pendingDiscard) { row in
            Button(role: .destructive) { resolve(row: row, action: .useServer) } label: {
                Text("Use Server", bundle: .module)
            }
            Button(role: .cancel) {} label: { Text("Cancel", bundle: .module) }
        } message: { _ in
            Text("This discards the local change. An earlier request may already have reached the server.", bundle: .module)
        }
        .task(id: accountID) {
            pendingDiscard = nil
            await viewModel.loadOutbox(accountID: accountID)
            await viewModel.refreshPendingAutoFillHandoffs(accountID: accountID)
        }
    }

    // MARK: - Sync Summary Card

    private var syncSummaryCard: some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let headerLayout = isAccessibility
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.xs))
            : AnyLayout(HStackLayout())
        let actionsLayout = isAccessibility
            ? AnyLayout(VStackLayout(spacing: VaultTokens.Spacing.sm))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.sm))

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                headerLayout {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        Text("Vault Synchronization", bundle: .module)
                            .font(VaultTokens.Typography.headline)
                            .accessibilityAddTraits(.isHeader)

                        if let lastSynced = viewModel.lastSyncedAt {
                            Text(
                                "Last synced \(lastSynced, format: .dateTime.month().day().hour().minute())",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        } else {
                            Text("Not yet synced in this session", bundle: .module)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                        }
                    }

                    if !isAccessibility {
                        Spacer()
                    }

                    if viewModel.hasOutboxIssues
                        || viewModel.isAutoFillStatusIndeterminate
                        || viewModel.pendingAutoFillStatus.hasQuarantinedEvents {
                        StatusPillBadge(
                            text: Text("Attention Needed", bundle: .module),
                            systemImage: "exclamationmark.triangle.fill",
                            tint: VaultTokens.Colors.weak
                        )
                    } else if viewModel.hasPendingServerDelivery || viewModel.pendingAutoFillStatus.hasPendingEvents {
                        StatusPillBadge(
                            text: Text("Waiting to Sync", bundle: .module),
                            systemImage: "clock.arrow.trianglehead.2.counterclockwise.rotate.90",
                            tint: VaultTokens.Colors.fair
                        )
                    }
                }

                if let health = viewModel.projectionHealth {
                    if health.snapshotPending {
                        Text("AutoFill data on this device is waiting to refresh.", bundle: .module)
                            .foregroundStyle(VaultTokens.Colors.fair)
                    }
                    if health.suggestionsPending {
                        Text("System suggestions are not up to date. Sync again to retry.", bundle: .module)
                            .foregroundStyle(VaultTokens.Colors.fair)
                    }
                }

                if let outcome = viewModel.lastOutcome {
                    outcomeSummaryView(outcome: outcome)
                }

                actionsLayout {
                    ProminentActionButton(
                        "Sync Now",
                        bundle: .module,
                        systemImage: "arrow.triangle.2.circlepath",
                        isLoading: viewModel.isSyncing
                    ) {
                        Task {
                            _ = try? await viewModel.sync(accountID: accountID, forceFullSync: false)
                        }
                    }

                    Button {
                        Task {
                            _ = try? await viewModel.sync(accountID: accountID, forceFullSync: true)
                        }
                    } label: {
                        Text("Full Sync", bundle: .module)
                            #if !os(macOS)
                            .frame(
                                maxWidth: isAccessibility ? .infinity : nil,
                                minHeight: VaultTokens.Spacing.minTouchTarget - 12
                            )
                            #endif
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.large)
                    .disabled(viewModel.isSyncing)
                }
            }
        }
    }

    private func outcomeSummaryView(outcome: SyncOutcome) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
            if outcome.accountKeyChanged {
                Text(
                    "Account encryption key changed on the server. Local changes were paused for review.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.weak)
            } else if viewModel.hasOutboxIssues {
                Text(
                    "Review conflict before all local changes can be confirmed on the server.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.weak)
            } else if viewModel.hasPendingServerDelivery {
                Text(
                    "Saved on this device. Waiting for server confirmation (\(viewModel.queuedOutbox.count) pending).",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.fair)
            } else if outcome.skippedUnchanged {
                Text("Vault is already up to date.", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.strong)
            } else {
                Text(
                    "Synced \(outcome.syncedCiphers) items, \(outcome.syncedFolders) folders · Flushed \(outcome.flushedOutboxOperations) changes",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.secondary)
            }

            if !outcome.droppedMessages.isEmpty {
                Text("Skipped \(outcome.droppedMessages.count) malformed server records.", bundle: .module)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.fair)
            }
        }
    }

    // MARK: - Conflicts Card

    private var conflictsCard: some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(VaultTokens.Colors.weak)
                        .accessibilityHidden(true)
                    Text("Conflicts & Sync Issues (\(viewModel.conflictedOutbox.count))", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                }

                ForEach(Array(viewModel.conflictedOutbox.enumerated()), id: \.element.id) { index, row in
                    if index > 0 {
                        Divider()
                    }
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        HStack {
                            row.entityType.labelText
                                .font(VaultTokens.Typography.subheadline.weight(.semibold))
                            Text("·")
                                .foregroundStyle(.secondary)
                                .accessibilityHidden(true)
                            row.opType.labelText
                                .font(VaultTokens.Typography.subheadline)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Text(row.entityID.prefix(8))
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                                .monospaced()
                        }
                        .accessibilityElement(children: .combine)

                        if let issue = row.issue {
                            issue.labelText
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(VaultTokens.Colors.fair)
                        }

                        let conflictActionsLayout = dynamicTypeSize.isAccessibilitySize
                            ? AnyLayout(VStackLayout(spacing: VaultTokens.Spacing.sm))
                            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.sm))

                        conflictActionsLayout {
                            Button {
                                syncHapticTrigger &+= 1
                                pendingDiscard = row
                            } label: {
                                Text("Use Server", bundle: .module)
                                    .frame(maxWidth: .infinity)
                                    #if !os(macOS)
                                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                                    #endif
                            }
                            .buttonStyle(.bordered)
                            #if !os(macOS)
                            .controlSize(.large)
                            #endif
                            .disabled(viewModel.isResolvingOutbox)

                            if row.issue != .unconfirmedCreate && row.issue != .accountKeyChanged {
                                #if os(macOS)
                                let useDarkHighContrast = controlActiveState == .key
                                    && colorScheme == .dark
                                    && contrast == .increased
                                    && !viewModel.isResolvingOutbox
                                Button {
                                    syncHapticTrigger &+= 1
                                    resolve(row: row, action: .keepLocalCopy)
                                } label: {
                                    Group {
                                        if useDarkHighContrast {
                                            Text("Keep Local Copy", bundle: .module)
                                                .foregroundStyle(Color.black)
                                        } else {
                                            Text("Keep Local Copy", bundle: .module)
                                        }
                                    }
                                    .frame(maxWidth: .infinity)
                                }
                                .buttonStyle(.borderedProminent)
                                .disabled(viewModel.isResolvingOutbox)
                                #else
                                Button {
                                    syncHapticTrigger &+= 1
                                    resolve(row: row, action: .keepLocalCopy)
                                } label: {
                                    Text("Keep Local Copy", bundle: .module)
                                        .foregroundStyle(
                                            viewModel.isResolvingOutbox
                                                ? Color.secondary
                                                : VaultTokens.Colors.onAccentForeground(
                                                    colorScheme: colorScheme,
                                                    contrast: contrast
                                                )
                                        )
                                        .frame(maxWidth: .infinity)
                                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.large)
                                .disabled(viewModel.isResolvingOutbox)
                                #endif
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - Pending Outbox Card

    private var pendingOutboxCard: some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Text("Pending Changes (\(queuedOutboxRows.count))", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                }

                if queuedOutboxRows.isEmpty {
                    Text("No local changes waiting to upload.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                } else {
                    Text(
                        "Saved on this device. Waiting for server confirmation.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.fair)

                    ForEach(Array(queuedOutboxRows.enumerated()), id: \.element.id) { index, row in
                        if index > 0 {
                            Divider()
                        }
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: VaultTokens.Spacing.xs) {
                                    row.opType.labelText
                                        .font(VaultTokens.Typography.subheadline.weight(.medium))
                                    row.entityType.labelText
                                        .font(VaultTokens.Typography.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                                Group {
                                    switch row.status {
                                    case .inFlight: Text("Sending to server", bundle: .module)
                                    case .retryScheduled: Text("Waiting to retry", bundle: .module)
                                    case .uncertain: Text("Waiting for server confirmation", bundle: .module)
                                    case .blocked, .conflict: Text("Needs attention", bundle: .module)
                                    case .queued: Text("Queued for sync", bundle: .module)
                                    }
                                    if row.attemptCount > 0 {
                                        Text("Attempts: \(row.attemptCount)", bundle: .module)
                                    }
                                    if let retryAt = row.retryAt { Text(retryAt, style: .relative) }
                                }
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                            }

                            Spacer()

                            if let createdAt = row.createdAt {
                                Text(createdAt, style: .relative)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .accessibilityElement(children: .combine)
                    }
                }
            }
        }
    }

    // MARK: - Passkey Handoff Card

    private var passkeyHandoffCard: some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Text("Passkey Handoff", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                    if viewModel.pendingAutoFillStatus.hasPendingEvents {
                        StatusPillBadge(
                            text: Text("\(viewModel.pendingAutoFillStatus.pendingEventCount) Staged", bundle: .module),
                            systemImage: "tray.and.arrow.down.fill",
                            tint: VaultTokens.Colors.fair
                        )
                    } else if viewModel.isAutoFillStatusIndeterminate
                        || viewModel.pendingAutoFillStatus.hasQuarantinedEvents {
                        StatusPillBadge(
                            text: Text("Attention Needed", bundle: .module),
                            systemImage: "exclamationmark.triangle.fill",
                            tint: VaultTokens.Colors.weak
                        )
                    }
                }

                Text(
                    "Import passkeys registered through the system AutoFill extension into your encrypted vault.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.secondary)

                if viewModel.isAutoFillStatusIndeterminate {
                    Text(
                        "Unable to read staged AutoFill saves. Verify storage availability and try importing again.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.weak)
                } else if viewModel.pendingAutoFillStatus.hasPendingEvents {
                    Text(
                        "Saved by AutoFill on this device (\(viewModel.pendingAutoFillStatus.pendingEventCount) pending). Import now to save into your vault and queue sync.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.fair)
                }

                if viewModel.pendingAutoFillStatus.hasQuarantinedEvents {
                    Text(
                        "\(viewModel.pendingAutoFillStatus.quarantinedEventCount) unreadable AutoFill item(s) were quarantined and need attention.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.weak)
                }

                Button {
                    Task {
                        _ = try? await viewModel.drainPasskeyHandoffs(
                            accountID: accountID,
                            queueSyncAfterImport: true
                        )
                    }
                } label: {
                    HStack(spacing: VaultTokens.Spacing.xs) {
                        if viewModel.isDrainingPasskeys {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "person.badge.key.fill")
                        }
                        Text("Import Pending Passkeys", bundle: .module)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isDrainingPasskeys)

                handoffFeedbackView
            }
        }
    }

    @ViewBuilder
    private var handoffFeedbackView: some View {
        if let feedback = viewModel.lastHandoffOutcome {
            switch feedback {
            case .waitingForUnlock(let pendingCount):
                Text(
                    "Open and unlock to finish saving (\(pendingCount) pending).",
                    bundle: .module
                )
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(VaultTokens.Colors.fair)

            case .importedAndSynced(let importedCount):
                Text(
                    "Imported \(importedCount) AutoFill item(s) and synced to server.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.caption)
                .foregroundStyle(VaultTokens.Colors.strong)

            case .importedPendingSync(let importedCount, let queuedOutboxCount):
                if queuedOutboxCount > 0 {
                    Text(
                        "Saved on this device (\(importedCount) imported). Waiting for server confirmation (\(queuedOutboxCount) pending).",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.fair)
                } else {
                    Text(
                        "Saved on this device (\(importedCount) imported). Waiting for server confirmation.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.fair)
                }

            case .stagedRemaining(let importedCount, let pendingCount, let quarantinedCount):
                if importedCount > 0 {
                    Text(
                        "Imported \(importedCount) item(s) on this device. \(pendingCount) staged item(s) still waiting to import.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.fair)
                } else if quarantinedCount > 0 {
                    Text(
                        "\(pendingCount) staged item(s) still waiting to import (\(quarantinedCount) quarantined).",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.weak)
                } else {
                    Text(
                        "\(pendingCount) staged AutoFill item(s) are still waiting to import.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.fair)
                }

            case .needsAttention(let quarantinedCount, let isIndeterminate):
                if isIndeterminate {
                    Text(
                        "AutoFill handoff status is unavailable and needs attention.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.weak)
                } else if quarantinedCount > 0 {
                    Text(
                        "\(quarantinedCount) unreadable AutoFill item(s) need attention.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(VaultTokens.Colors.weak)
                }
            }
        } else if viewModel.lastDrainedPasskeyCount > 0 {
            Text(
                "Imported \(viewModel.lastDrainedPasskeyCount) passkeys.",
                bundle: .module
            )
            .font(VaultTokens.Typography.caption)
            .foregroundStyle(VaultTokens.Colors.strong)
        }
    }

    // MARK: - Actions

    private func resolve(row: PendingChangeSummary, action: OutboxResolutionAction) {
        Task {
            _ = try? await viewModel.resolveOutboxIssue(
                accountID: accountID,
                outboxID: row.id,
                action: action
            )
        }
    }
}

private struct SyncOptionalNavigationTitle: ViewModifier {
    let showsTitle: Bool

    func body(content: Content) -> some View {
        if showsTitle {
            content.navigationTitle(Text("Sync Status", bundle: .module))
        } else {
            content
        }
    }
}
