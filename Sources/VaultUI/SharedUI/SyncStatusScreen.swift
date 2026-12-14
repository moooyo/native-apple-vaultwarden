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
    @Environment(\.locale) private var locale
    @Environment(\.scenePhase) private var scenePhase
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #endif

    private let viewModel: SyncStatusViewModel
    private let accountID: String
    private let showsNavigationTitle: Bool

    @State private var syncHapticTrigger = 0
    @State private var pendingDiscard: PendingChangeSummary?
    @State private var pendingFileUploadDiscard: PendingFileUpload?
    @State private var pendingResumeRepromptUpload: PendingFileUpload?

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
                            if SyncStatusPresentation.shouldRetryReadOnly(
                                report: viewModel.statusReport,
                                lastSyncAttemptFailed: viewModel.lastSyncAttemptFailed
                            ) {
                                await viewModel.retryUnavailableStatusReads(accountID: accountID)
                            } else {
                                _ = try? await viewModel.sync(accountID: accountID, forceFullSync: false)
                            }
                        }
                    }
                }

                syncSummaryCard

                if viewModel.statusReport.hasUnavailableSources {
                    unavailableSourcesCard
                }

                if viewModel.statusReport.publication.hasAnyLag
                    || viewModel.statusReport.publication.hasUnavailableSources {
                    localPublicationCard
                }

                if !viewModel.conflictedOutbox.isEmpty {
                    conflictsCard
                }

                if !viewModel.pendingFileUploads.isEmpty || viewModel.fileUploadsObservation.isUnavailable {
                    pendingFileUploadsCard
                }

                if !viewModel.pendingCommandsObservation.isUnsupported,
                   !queuedOutboxRows.isEmpty
                    || viewModel.pendingCommandsObservation.isUnavailable
                    || viewModel.pendingCommandsObservation.isLoading
                    || (!viewModel.hasPendingFileUploads && !viewModel.hasOutboxIssues) {
                    pendingOutboxCard
                }
                if !viewModel.autoFillInboxObservation.isUnsupported {
                    passkeyHandoffCard
                }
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
        .alert(Text("Discard Local File Upload?", bundle: .module), isPresented: Binding(
            get: { pendingFileUploadDiscard != nil },
            set: { if !$0 { pendingFileUploadDiscard = nil } }
        ), presenting: pendingFileUploadDiscard) { upload in
            Button(role: .destructive) {
                pendingFileUploadDiscard = nil
                discardUpload(upload)
            } label: {
                Text("Discard Local Copy", bundle: .module)
            }
            Button(role: .cancel) {
                pendingFileUploadDiscard = nil
            } label: {
                Text("Cancel", bundle: .module)
            }
        } message: { _ in
            Text(
                "This removes only the saved upload on this device. It does not delete any file or Send that may already exist on the server.",
                bundle: .module
            )
        }
        .sheet(item: $pendingResumeRepromptUpload) { upload in
            RepromptPasswordSheet(
                onVerify: { password in
                    try await performRepromptResume(upload: upload, password: password)
                },
                onCancel: {
                    pendingResumeRepromptUpload = nil
                }
            )
        }
        .task(id: accountID) {
            pendingDiscard = nil
            pendingFileUploadDiscard = nil
            pendingResumeRepromptUpload = nil
            await viewModel.observeSyncStatus(accountID: accountID)
        }
        .onDisappear {
            pendingDiscard = nil
            pendingFileUploadDiscard = nil
            pendingResumeRepromptUpload = nil
        }
        .onChange(of: scenePhase) { _, newPhase in
            if newPhase != .active {
                pendingResumeRepromptUpload = nil
            }
        }
        .onChange(of: viewModel.statusReport) { oldReport, newReport in
            guard !viewModel.isSyncing, !newReport.isLoadingObservations, oldReport != newReport else { return }
            if let key = SyncStatusPresentation.announcementKey(for: newReport) {
                VaultAccessibility.announce(VaultSharedStrings.localized(key, locale: locale))
            }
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

                        if let verifiedAt = viewModel.lastFullyVerifiedAt,
                           viewModel.statusReport.isFullySynchronized {
                            Text(
                                "Verified up to date \(verifiedAt, format: .dateTime.month().day().hour().minute())",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        } else if let pullAt = viewModel.lastSuccessfulPullAt {
                            Text(
                                "Last full pull \(pullAt, format: .dateTime.month().day().hour().minute())",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        } else if let attemptedAt = viewModel.lastAttemptedSyncAt {
                            Text(
                                "Last sync attempt \(attemptedAt, format: .dateTime.month().day().hour().minute())",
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

                    syncStatusBadge(for: viewModel.statusReport)
                }

                outcomeSummaryView(report: viewModel.statusReport)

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
                    #if os(macOS)
                    .keyboardShortcut("r", modifiers: .command)
                    #endif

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

    // MARK: - Unavailable Sources Card

    private var unavailableSourcesCard: some View {
        let report = viewModel.statusReport
        let unavailable = report.unavailableSources

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Image(systemName: "questionmark.circle.fill")
                        .foregroundStyle(VaultTokens.Colors.weak)
                        .accessibilityHidden(true)
                    Text("Status Unavailable", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                }

                Text(
                    "Some sync status information could not be read. Previously loaded counts may be out of date and cannot confirm current status.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

                ForEach(unavailable, id: \.self) { source in
                    HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                        Image(systemName: "exclamationmark.circle")
                            .foregroundStyle(VaultTokens.Colors.weak)
                            .accessibilityHidden(true)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(LocalizedStringKey(SyncStatusPresentation.sourceLabelKey(source)), bundle: .module)
                                .font(VaultTokens.Typography.subheadline.weight(.medium))
                            if let reason = report.unavailableReason(for: source) {
                                Text(LocalizedStringKey(SyncStatusPresentation.unavailableReasonKey(reason)), bundle: .module)
                                    .font(VaultTokens.Typography.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    .accessibilityElement(children: .combine)
                }

                Button {
                    Task {
                        await viewModel.retryUnavailableStatusReads(accountID: accountID)
                    }
                } label: {
                    HStack(spacing: VaultTokens.Spacing.xs) {
                        if viewModel.isRetryingStatusReads {
                            ProgressView()
                                .controlSize(.small)
                        } else {
                            Image(systemName: "arrow.clockwise")
                        }
                        Text("Retry Status Check", bundle: .module)
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(viewModel.isRetryingStatusReads)
                #if os(macOS)
                .keyboardShortcut("r", modifiers: [.command, .shift])
                #endif
            }
        }
    }

    @ViewBuilder
    private func syncStatusBadge(for report: SyncStatusReport) -> some View {
        let presentation = SyncStatusPresentation.badge(for: report)
        StatusPillBadge(
            text: Text(LocalizedStringKey(presentation.titleKey), bundle: .module),
            systemImage: presentation.systemImage,
            tint: presentation.tone.color
        )
    }

    private func outcomeSummaryView(report: SyncStatusReport) -> some View {
        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
            pullStatusRow(report.pull)
            deliveryStatusRow(report.delivery, pull: report.pull)
        }
    }

    @ViewBuilder
    private func pullStatusRow(_ pull: SyncPullReport) -> some View {
        switch pull {
        case .notRun:
            EmptyView()
        case .refreshRequired:
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "arrow.clockwise.circle.fill")
                    .foregroundStyle(VaultTokens.Colors.fair)
                    .accessibilityHidden(true)
                Text(
                    "Some server data could not be confirmed in a previous sync. Permitted local data was kept. Run Full Sync to refresh.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.fair)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        case .upToDate:
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "checkmark.icloud.fill")
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .accessibilityHidden(true)
                Text("Server data is up to date.", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.strong)
            }
            .accessibilityElement(children: .combine)
        case .completed(let syncedCiphers, let syncedFolders, _):
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "icloud.and.arrow.down.fill")
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .accessibilityHidden(true)
                Text(
                    "Server refresh complete: \(syncedCiphers) items, \(syncedFolders) folders.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        case .partial(let syncedCiphers, let syncedFolders, let droppedCount):
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(VaultTokens.Colors.fair)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(
                        "Partial refresh: \(syncedCiphers) items, \(syncedFolders) folders refreshed; \(droppedCount) server records could not be loaded.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.fair)
                    .fixedSize(horizontal: false, vertical: true)
                    Text(
                        "Permitted local data was retained. Retry sync to refresh missing records.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }
            }
            .accessibilityElement(children: .combine)
        case .accountKeyChanged:
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "key.slash.fill")
                    .foregroundStyle(VaultTokens.Colors.weak)
                    .accessibilityHidden(true)
                Text(
                    "Account encryption key changed on the server. Local changes were paused for review.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.weak)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        case .failed:
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "exclamationmark.icloud.fill")
                    .foregroundStyle(VaultTokens.Colors.weak)
                    .accessibilityHidden(true)
                Text(
                    "Could not refresh from the server. Saved data on this device was kept.",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.weak)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        }
    }

    @ViewBuilder
    private func deliveryStatusRow(_ delivery: SyncDeliveryReport, pull: SyncPullReport) -> some View {
        if delivery.interrupted {
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "exclamationmark.arrow.trianglehead.2.clockwise.rotate.90")
                    .foregroundStyle(VaultTokens.Colors.weak)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    if delivery.flushedCount > 0 && delivery.totalPendingOutboxCount > 0 {
                        Text(
                            "Delivery interrupted: \(delivery.flushedCount) change(s) confirmed, \(delivery.totalPendingOutboxCount) still waiting on this device.",
                            bundle: .module
                        )
                    } else if delivery.totalPendingOutboxCount > 0 {
                        Text(
                            "Delivery interrupted: \(delivery.totalPendingOutboxCount) local change(s) could not be confirmed on the server.",
                            bundle: .module
                        )
                    } else {
                        Text(
                            "Delivery interrupted before all local changes could be confirmed.",
                            bundle: .module
                        )
                    }
                }
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.weak)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        } else if delivery.needsUserAttentionCount > 0 {
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(VaultTokens.Colors.weak)
                    .accessibilityHidden(true)
                if delivery.flushedCount > 0 {
                    Text(
                        "\(delivery.flushedCount) change(s) confirmed on the server; \(delivery.needsUserAttentionCount) change(s) need review.",
                        bundle: .module
                    )
                } else {
                    Text(
                        "Review \(delivery.needsUserAttentionCount) item(s) before all local changes can be confirmed on the server.",
                        bundle: .module
                    )
                }
            }
            .font(VaultTokens.Typography.footnote)
            .foregroundStyle(VaultTokens.Colors.weak)
            .fixedSize(horizontal: false, vertical: true)
            .accessibilityElement(children: .combine)
        } else if delivery.hasPendingWork {
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "clock.fill")
                    .foregroundStyle(VaultTokens.Colors.fair)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    if delivery.totalPendingOutboxCount > 0 {
                        Text(
                            "Saved on this device. Waiting for server confirmation (\(delivery.totalPendingOutboxCount) pending).",
                            bundle: .module
                        )
                    }
                    if delivery.waitingForRetryCount > 0 {
                        if let earliest = delivery.earliestRetryAt {
                            Text(
                                "\(delivery.waitingForRetryCount) change(s) scheduled to retry \(earliest, style: .relative).",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        } else {
                            Text(
                                "\(delivery.waitingForRetryCount) change(s) waiting to retry.",
                                bundle: .module
                            )
                            .font(VaultTokens.Typography.caption)
                            .foregroundStyle(.secondary)
                        }
                    }
                    if delivery.waitingOnPrerequisiteCount > 0 {
                        Text(
                            "\(delivery.waitingOnPrerequisiteCount) change(s) waiting on an earlier change.",
                            bundle: .module
                        )
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    }
                    if delivery.deferredForCoverageCount > 0 {
                        Text(
                            "\(delivery.deferredForCoverageCount) change(s) deferred until full server coverage is confirmed.",
                            bundle: .module
                        )
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                    }
                    if delivery.pendingFileUploadCount > 0 {
                        Text("Pending File Uploads (\(delivery.pendingFileUploadCount))", bundle: .module)
                            .font(VaultTokens.Typography.caption)
                    }
                }
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.fair)
                .fixedSize(horizontal: false, vertical: true)
            }
            .accessibilityElement(children: .combine)
        } else if delivery.flushedCount > 0 && delivery.isVerified {
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .accessibilityHidden(true)
                Text(
                    "Server delivery confirmed (\(delivery.flushedCount) change(s)).",
                    bundle: .module
                )
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(VaultTokens.Colors.strong)
            }
            .accessibilityElement(children: .combine)
        } else if pull.isComplete && delivery.isConfirmed {
            HStack(alignment: .top, spacing: VaultTokens.Spacing.xs) {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(VaultTokens.Colors.strong)
                    .accessibilityHidden(true)
                Text("All local changes confirmed on the server.", bundle: .module)
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
        }
    }

    // MARK: - On-Device Publication Card

    private var localPublicationCard: some View {
        let publication = viewModel.statusReport.publication
        let report = viewModel.statusReport
        let isRepairOrUnavailable = publication.searchIndexObservation == .known(.unavailable)
            || publication.hasUnavailableSources

        return ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Image(systemName: "iphone.and.arrow.forward.inward")
                        .foregroundStyle(
                            isRepairOrUnavailable
                                ? VaultTokens.Colors.weak
                                : VaultTokens.Colors.fair
                        )
                        .accessibilityHidden(true)
                    Text("On-Device Data", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                    StatusPillBadge(
                        text: publication.searchIndexObservation == .known(.unavailable)
                            ? Text("Local Repair Needed", bundle: .module)
                            : publication.hasUnavailableSources
                                ? Text("Status Unavailable", bundle: .module)
                                : Text("Updating Locally", bundle: .module),
                        systemImage: publication.searchIndexObservation == .known(.unavailable)
                            ? "wrench.and.screwdriver.fill"
                            : publication.hasUnavailableSources
                                ? "questionmark.circle.fill"
                                : "arrow.triangle.2.circlepath",
                        tint: isRepairOrUnavailable
                            ? VaultTokens.Colors.weak
                            : VaultTokens.Colors.fair
                    )
                }

                if viewModel.isProjectionHealthStale || viewModel.isSearchIndexStatusStale {
                    Text("Last known · may be out of date", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                }

                if report.delivery.isConfirmed && report.pull.isComplete && report.rescanObservation.isVerified {
                    Text(
                        "Server changes are confirmed, but derived data on this device is still catching up.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                }

                if publication.autoFillSnapshotObservation.isUnavailable {
                    Text("Unable to verify AutoFill data status on this device.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(VaultTokens.Colors.weak)
                        .fixedSize(horizontal: false, vertical: true)
                } else if publication.autoFillSnapshotPending {
                    Text("AutoFill data on this device is waiting to refresh.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(VaultTokens.Colors.fair)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if publication.systemSuggestionsObservation.isUnavailable {
                    Text("Unable to verify system suggestions status.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(VaultTokens.Colors.weak)
                        .fixedSize(horizontal: false, vertical: true)
                } else if publication.systemSuggestionsPending {
                    Text("System suggestions are not up to date. Sync again to retry.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(VaultTokens.Colors.fair)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if publication.searchIndexObservation.isUnavailable {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        Text("Unable to read local search index status.", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.weak)
                            .fixedSize(horizontal: false, vertical: true)

                        Button {
                            Task {
                                await viewModel.retryStatusRead(for: .searchIndex, accountID: accountID)
                            }
                        } label: {
                            HStack(spacing: VaultTokens.Spacing.xs) {
                                Image(systemName: "arrow.clockwise")
                                Text("Retry Status Check", bundle: .module)
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .disabled(viewModel.isRetryingStatusReads)
                    }
                } else if case .known(let searchStatus) = publication.searchIndexObservation,
                          searchStatus != .ready {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        switch searchStatus {
                        case .rebuilding(let completed, let total):
                            if total > 0 {
                                Text(
                                    "Local search index is rebuilding (\(min(max(completed, 0), total))/\(total)).",
                                    bundle: .module
                                )
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(VaultTokens.Colors.fair)
                            } else {
                                Text("Local search index is rebuilding on this device.", bundle: .module)
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(VaultTokens.Colors.fair)
                            }
                        case .unavailable:
                            Text("Local search index is unavailable and needs repair.", bundle: .module)
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(VaultTokens.Colors.weak)
                                .fixedSize(horizontal: false, vertical: true)

                            Button {
                                Task {
                                    await viewModel.retrySearchIndex(accountID: accountID)
                                }
                            } label: {
                                HStack(spacing: VaultTokens.Spacing.xs) {
                                    if viewModel.isRetryingSearchIndex {
                                        ProgressView()
                                            .controlSize(.small)
                                    } else {
                                        Image(systemName: "magnifyingglass")
                                    }
                                    Text("Retry Search Index", bundle: .module)
                                }
                                .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .disabled(viewModel.isRetryingSearchIndex)
                        case .ready:
                            EmptyView()
                        }
                    }
                }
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

                        let reason = viewModel.pendingReason(for: row)
                        HStack(spacing: VaultTokens.Spacing.xs) {
                            pendingReasonPill(for: reason)
                            Spacer(minLength: 0)
                        }

                        if let issue = row.issue {
                            issue.labelText
                                .font(VaultTokens.Typography.footnote)
                                .foregroundStyle(VaultTokens.Colors.fair)
                                .fixedSize(horizontal: false, vertical: true)
                            if issue == .unconfirmedCreate {
                                Text(
                                    "Sync to verify whether this item already reached the server. OpenVault will not blindly create a duplicate.",
                                    bundle: .module
                                )
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                                .fixedSize(horizontal: false, vertical: true)
                            }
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

    // MARK: - Pending File Uploads Card

    private var pendingFileUploadsCard: some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack {
                    Image(systemName: "icloud.and.arrow.up")
                        .foregroundStyle(
                            viewModel.hasFileUploadIssues || viewModel.fileUploadsObservation.isUnavailable
                                ? VaultTokens.Colors.weak
                                : VaultTokens.Colors.fair
                        )
                        .accessibilityHidden(true)
                    Text("Pending File Uploads (\(viewModel.pendingFileUploads.count))", bundle: .module)
                        .font(VaultTokens.Typography.headline)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                }

                if viewModel.isPendingFileUploadsStale {
                    Text("Last known · may be out of date", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                }

                if viewModel.fileUploadsObservation.isUnavailable && viewModel.pendingFileUploads.isEmpty {
                    Text("Unable to verify pending file uploads.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(VaultTokens.Colors.weak)
                }

                ForEach(Array(viewModel.pendingFileUploads.enumerated()), id: \.element.id) { index, upload in
                    if index > 0 {
                        Divider()
                    }
                    pendingFileUploadRow(upload)
                }
            }
        }
    }

    @ViewBuilder
    private func pendingFileUploadRow(_ upload: PendingFileUpload) -> some View {
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let sizeText = ByteCountFormatter.string(fromByteCount: Int64(upload.byteCount), countStyle: .file)
        let actionsLayout = isAccessibility
            ? AnyLayout(VStackLayout(spacing: VaultTokens.Spacing.sm))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.sm))
        let isActionInFlight = viewModel.activeFileUploadID == upload.id
        let canResume = viewModel.canResumeFileUpload(upload)
        let canDiscard = viewModel.canDiscardFileUpload(upload)

        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
            HStack(spacing: VaultTokens.Spacing.xs) {
                upload.kind.labelText
                    .font(VaultTokens.Typography.subheadline.weight(.semibold))
                Text("·")
                    .foregroundStyle(.secondary)
                    .accessibilityHidden(true)
                Text(sizeText)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
                Spacer()
                Text(upload.createdAt, style: .relative)
                    .font(VaultTokens.Typography.caption)
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)

            HStack(spacing: VaultTokens.Spacing.xs) {
                if upload.isActive || isActionInFlight {
                    ProgressView()
                        .controlSize(.small)
                }
                fileUploadStatePill(for: upload)
                if upload.requiresReprompt {
                    StatusPillBadge(
                        text: Text("Reprompt", bundle: .module),
                        systemImage: "lock.fill",
                        tint: .orange
                    )
                }
                Spacer(minLength: 0)
            }

            fileUploadDescriptionText(for: upload)
                .font(VaultTokens.Typography.footnote)
                .foregroundStyle(fileUploadDescriptionColor(for: upload))
                .fixedSize(horizontal: false, vertical: true)

            actionsLayout {
                Button(role: .destructive) {
                    syncHapticTrigger &+= 1
                    pendingFileUploadDiscard = upload
                } label: {
                    Text("Discard Local Upload", bundle: .module)
                        .frame(maxWidth: .infinity)
                        #if !os(macOS)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                        #endif
                }
                .buttonStyle(.bordered)
                #if !os(macOS)
                .controlSize(.large)
                #endif
                .disabled(!canDiscard)

                if upload.state != .unavailable {
                    let primaryTitle: LocalizedStringKey = switch upload.state {
                    case .ready, .reserved:
                        "Continue Upload"
                    case .verifying, .needsReview:
                        "Check Server"
                    case .unavailable:
                        "Check Server"
                    }

                    #if os(macOS)
                    let useDarkHighContrast = controlActiveState == .key
                        && colorScheme == .dark
                        && contrast == .increased
                        && canResume
                    Button {
                        syncHapticTrigger &+= 1
                        beginResumeUpload(upload)
                    } label: {
                        Group {
                            if useDarkHighContrast {
                                Text(primaryTitle, bundle: .module)
                                    .foregroundStyle(Color.black)
                            } else {
                                Text(primaryTitle, bundle: .module)
                            }
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canResume)
                    #else
                    Button {
                        syncHapticTrigger &+= 1
                        beginResumeUpload(upload)
                    } label: {
                        Text(primaryTitle, bundle: .module)
                            .foregroundStyle(
                                !canResume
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
                    .disabled(!canResume)
                    #endif
                }
            }
        }
    }

    private func fileUploadStatePill(for upload: PendingFileUpload) -> some View {
        if upload.isActive {
            return StatusPillBadge(
                text: Text("In Progress", bundle: .module),
                systemImage: "arrow.triangle.2.circlepath",
                tint: .blue
            )
        }
        switch upload.state {
        case .ready:
            return StatusPillBadge(
                text: Text("Ready to Upload", bundle: .module),
                systemImage: "icloud.and.arrow.up",
                tint: .blue
            )
        case .reserved:
            return StatusPillBadge(
                text: Text("Upload Reserved", bundle: .module),
                systemImage: "icloud.and.arrow.up",
                tint: .blue
            )
        case .verifying:
            return StatusPillBadge(
                text: Text("Verifying on Server", bundle: .module),
                systemImage: "checkmark.icloud",
                tint: VaultTokens.Colors.fair
            )
        case .needsReview:
            return StatusPillBadge(
                text: Text("Needs Review", bundle: .module),
                systemImage: "exclamationmark.triangle.fill",
                tint: VaultTokens.Colors.weak
            )
        case .unavailable:
            return StatusPillBadge(
                text: Text("Source Unavailable", bundle: .module),
                systemImage: "exclamationmark.octagon.fill",
                tint: VaultTokens.Colors.weak
            )
        }
    }

    private func fileUploadDescriptionText(for upload: PendingFileUpload) -> Text {
        if upload.isActive {
            return Text(
                "This upload is currently in progress. Wait for it to finish before taking action.",
                bundle: .module
            )
        }
        switch upload.state {
        case .ready:
            return Text(
                "Encrypted file is saved on this device and ready to upload.",
                bundle: .module
            )
        case .reserved:
            return Text(
                "Upload slot is reserved on the server and ready to continue.",
                bundle: .module
            )
        case .verifying:
            return Text(
                "Waiting to verify whether the uploaded file reached the server.",
                bundle: .module
            )
        case .needsReview:
            return Text(
                "Cannot automatically verify whether this file reached the server. OpenVault will not resend it automatically. Check the server or discard the local upload.",
                bundle: .module
            )
        case .unavailable:
            return Text(
                "The encrypted local file is no longer accessible on this device. Discard this local upload to remove it from the list.",
                bundle: .module
            )
        }
    }

    private func fileUploadDescriptionColor(for upload: PendingFileUpload) -> Color {
        if upload.isActive {
            return .secondary
        }
        switch upload.state {
        case .ready, .reserved:
            return .secondary
        case .verifying:
            return VaultTokens.Colors.fair
        case .needsReview, .unavailable:
            return VaultTokens.Colors.weak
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

                if viewModel.isPendingOutboxStale {
                    Text("Last known · may be out of date", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                }

                if queuedOutboxRows.isEmpty {
                    switch viewModel.pendingCommandsObservation {
                    case .known:
                        Text("No local changes waiting to upload.", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    case .loading:
                        Text("Checking pending local changes…", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    case .notRequested:
                        Text("Pending local changes have not been checked yet.", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    case .unavailable:
                        Text("Unable to verify pending local changes.", bundle: .module)
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(VaultTokens.Colors.weak)
                    case .unsupported:
                        EmptyView()
                    }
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
                        let reason = viewModel.pendingReason(for: row)
                        HStack(alignment: .top) {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: VaultTokens.Spacing.xs) {
                                    row.opType.labelText
                                        .font(VaultTokens.Typography.subheadline.weight(.medium))
                                    row.entityType.labelText
                                        .font(VaultTokens.Typography.subheadline)
                                        .foregroundStyle(.secondary)
                                }
                                Group {
                                    switch reason {
                                    case .inFlight:
                                        if row.issue == .unconfirmedCreate {
                                            Text("Checking server for earlier creation", bundle: .module)
                                        } else {
                                            Text("Sending to server", bundle: .module)
                                        }
                                    case .readyToSend:
                                        Text("Saved on this device · Ready to send", bundle: .module)
                                    case .waitingForRetryTime(let retryAt):
                                        if let retryAt {
                                            HStack(spacing: VaultTokens.Spacing.xxs) {
                                                Text("Waiting to retry", bundle: .module)
                                                Text("·")
                                                    .accessibilityHidden(true)
                                                Text(retryAt, style: .relative)
                                            }
                                        } else {
                                            Text("Waiting to retry", bundle: .module)
                                        }
                                    case .waitingOnPrerequisite:
                                        Text("Waiting on an earlier change", bundle: .module)
                                    case .unknownResultNeedsVerification:
                                        Text("Unknown server result · Sync to verify", bundle: .module)
                                    case .needsConflictReview:
                                        Text("Needs review · Conflict with server", bundle: .module)
                                    case .blockedByAccountKeyChange:
                                        Text("Sign-in or review required · Encryption key changed", bundle: .module)
                                    case .blockedByPermissionOrValidation:
                                        Text("Blocked · Rejected by server or permission", bundle: .module)
                                    }
                                    if row.attemptCount > 0 {
                                        Text("Attempts: \(row.attemptCount)", bundle: .module)
                                    }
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

                if viewModel.isAutoFillStatusStale {
                    Text("Last known · may be out of date", bundle: .module)
                        .font(VaultTokens.Typography.caption)
                        .foregroundStyle(.secondary)
                }

                if viewModel.isAutoFillStatusIndeterminate {
                    Text(
                        "Unable to read staged AutoFill saves. Verify storage availability and retry the status check.",
                        bundle: .module
                    )
                    .font(VaultTokens.Typography.footnote)
                    .foregroundStyle(VaultTokens.Colors.weak)

                    Button {
                        Task {
                            await viewModel.retryStatusRead(for: .autoFillInbox, accountID: accountID)
                        }
                    } label: {
                        HStack(spacing: VaultTokens.Spacing.xs) {
                            Image(systemName: "arrow.clockwise")
                            Text("Retry Status Check", bundle: .module)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(viewModel.isRetryingStatusReads)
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

    // MARK: - Pending Reason Pills

    private func pendingReasonPill(for reason: PendingDeliveryReason) -> some View {
        switch reason {
        case .inFlight:
            return StatusPillBadge(
                text: Text("In Progress", bundle: .module),
                systemImage: "arrow.triangle.2.circlepath",
                tint: .blue
            )
        case .readyToSend:
            return StatusPillBadge(
                text: Text("Ready to Send", bundle: .module),
                systemImage: "icloud.and.arrow.up",
                tint: VaultTokens.Colors.fair
            )
        case .waitingForRetryTime:
            return StatusPillBadge(
                text: Text("Waiting for Retry", bundle: .module),
                systemImage: "clock.fill",
                tint: VaultTokens.Colors.fair
            )
        case .waitingOnPrerequisite:
            return StatusPillBadge(
                text: Text("Waiting on Prerequisite", bundle: .module),
                systemImage: "link",
                tint: VaultTokens.Colors.fair
            )
        case .unknownResultNeedsVerification:
            return StatusPillBadge(
                text: Text("Unknown Result", bundle: .module),
                systemImage: "questionmark.circle.fill",
                tint: VaultTokens.Colors.fair
            )
        case .needsConflictReview:
            return StatusPillBadge(
                text: Text("Needs Review", bundle: .module),
                systemImage: "exclamationmark.triangle.fill",
                tint: VaultTokens.Colors.weak
            )
        case .blockedByAccountKeyChange:
            return StatusPillBadge(
                text: Text("Key Changed", bundle: .module),
                systemImage: "key.slash.fill",
                tint: VaultTokens.Colors.weak
            )
        case .blockedByPermissionOrValidation:
            return StatusPillBadge(
                text: Text("Rejected by Server", bundle: .module),
                systemImage: "hand.raised.fill",
                tint: VaultTokens.Colors.weak
            )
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

    private func beginResumeUpload(_ upload: PendingFileUpload) {
        guard viewModel.canResumeFileUpload(upload) else { return }
        if upload.requiresReprompt {
            pendingResumeRepromptUpload = upload
            return
        }
        Task {
            _ = try? await viewModel.resumeFileUpload(
                accountID: accountID,
                jobID: upload.id,
                repromptPassword: nil
            )
        }
    }

    private func performRepromptResume(upload: PendingFileUpload, password: String) async throws {
        do {
            try await viewModel.resumeFileUpload(
                accountID: accountID,
                jobID: upload.id,
                repromptPassword: password
            )
            pendingResumeRepromptUpload = nil
        } catch VaultCoreError.invalidCredentials {
            viewModel.errorMessage = nil
            throw VaultCoreError.invalidCredentials
        } catch {
            pendingResumeRepromptUpload = nil
        }
    }

    private func discardUpload(_ upload: PendingFileUpload) {
        guard viewModel.canDiscardFileUpload(upload) else { return }
        Task {
            _ = try? await viewModel.discardFileUpload(
                accountID: accountID,
                jobID: upload.id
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
