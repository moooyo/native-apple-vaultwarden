import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Bitwarden Send workspace supporting All/Text/File filtering, search, creation/editing
/// of text and file Sends via `PlatformBridge`, JIT share link/text/notes reveal & copy,
/// password removal, and confirmed deletion.
public struct SendWorkspaceScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.scenePhase) private var scenePhase
    #if os(macOS)
    @Environment(\.controlActiveState) private var controlActiveState
    #else
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let viewModel: SendWorkspaceViewModel
    private let accountID: String
    private let serverBaseURL: String
    private let clipboardLifetime: TimeInterval?
    private let createTrigger: Int

    @State private var selectedSend: SendSummary?
    @State private var activeSplitSendID: String?
    @State private var availableWidth: CGFloat = 0
    @State private var isPresentingCreateSheet = false
    @State private var lastHandledCreateTrigger: Int = 0
    @State private var editingDraft: SendEditDraft?
    @State private var lifecycleEpoch: UInt64 = 0
    @State private var pendingDeleteSend: SendSummary?
    @State private var copiedSendID: String?
    @State private var copyHapticTrigger = 0
    @State private var filterHapticTrigger = 0
    @State private var deleteWarningHapticTrigger = 0
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    public init(
        viewModel: SendWorkspaceViewModel,
        accountID: String,
        serverBaseURL: String,
        clipboardLifetime: TimeInterval? = nil,
        createTrigger: Int = 0
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.serverBaseURL = serverBaseURL
        self.clipboardLifetime = clipboardLifetime
        self.createTrigger = createTrigger
    }

    private var usesSplitLayout: Bool {
        #if os(macOS)
        return true
        #else
        let minSplitWidth: CGFloat = dynamicTypeSize.isAccessibilitySize ? 960 : 680
        let meetsWidth = availableWidth == 0
            ? !dynamicTypeSize.isAccessibilitySize
            : availableWidth >= minSplitWidth
        return horizontalSizeClass == .regular && meetsWidth
        #endif
    }

    private var activeInspectedSendID: String? {
        if usesSplitLayout {
            return viewModel.filteredSends.first(where: { $0.id == activeSplitSendID })?.id
                ?? viewModel.filteredSends.first?.id
        }
        return selectedSend?.id
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        Group {
            if usesSplitLayout {
                HStack(spacing: 0) {
                    #if os(macOS)
                    sendListColumn(viewModel: viewModel)
                        .frame(minWidth: 280, idealWidth: 320, maxWidth: 380)

                    Divider()
                    #else
                    sendListColumn(viewModel: viewModel)
                        .frame(minWidth: 280, idealWidth: 320, maxWidth: 360)

                    VaultTokens.Colors.separator.opacity(0.45)
                        .frame(width: 0.5)
                        .ignoresSafeArea(.container, edges: .vertical)
                    #endif

                    if let activeSend = viewModel.filteredSends.first(where: { $0.id == activeSplitSendID })
                        ?? viewModel.filteredSends.first {
                        let matchingDetail = viewModel.selectedDetail?.id == activeSend.id ? viewModel.selectedDetail : nil
                        let revealed = viewModel.selectedDetail?.id == activeSend.id ? viewModel.revealedSecrets : [:]
                        SendDetailContent(
                            send: activeSend,
                            detail: matchingDetail,
                            revealedSecrets: revealed,
                            isSubmitting: viewModel.isSubmitting,
                            onRevealSecret: { field in
                                Task {
                                    _ = try? await viewModel.revealSecret(
                                        accountID: accountID,
                                        sendID: activeSend.id,
                                        field: field
                                    )
                                }
                            },
                            onHideSecret: { field in
                                viewModel.hideSecret(field: field)
                            },
                            onCopySecret: { field in
                                copySendSecret(sendID: activeSend.id, field: field, markRowCopied: false)
                            },
                            onEdit: {
                                openEditSheet(sendID: activeSend.id)
                            },
                            onRemovePassword: {
                                Task {
                                    if let updated = try? await viewModel.removePassword(
                                        accountID: accountID,
                                        sendID: activeSend.id
                                    ) {
                                        activeSplitSendID = updated.id
                                    }
                                }
                            },
                            onDelete: {
                                pendingDeleteSend = activeSend
                            }
                        )
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else {
                        ContentUnavailableView {
                            Label {
                                Text("Select a Send", bundle: .module)
                            } icon: {
                                Image(systemName: "paperplane")
                            }
                        } description: {
                            Text("Choose a Send to inspect its link and settings.", bundle: .module)
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
            } else {
                sendListColumn(viewModel: viewModel)
            }
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        #if !os(macOS)
        .onGeometryChange(for: CGFloat.self) { proxy in
            proxy.size.width
        } action: { newWidth in
            availableWidth = newWidth
        }
        .onChange(of: usesSplitLayout) { _, isSplit in
            if isSplit, let openSend = selectedSend {
                activeSplitSendID = openSend.id
                selectedSend = nil
            }
        }
        #endif
        #if os(macOS)
        .searchable(
            text: $viewModel.searchQuery,
            prompt: Text("Search Sends", bundle: .module)
        )
        #endif
        .navigationTitle(Text("Send", bundle: .module))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button {
                    isPresentingCreateSheet = true
                } label: {
                    Label {
                        Text("New Send", bundle: .module)
                    } icon: {
                        Image(systemName: "plus")
                    }
                }
            }
        }
        .task(id: accountID) {
            await viewModel.load(accountID: accountID)
            if activeSplitSendID == nil {
                activeSplitSendID = viewModel.filteredSends.first?.id
            }
        }
        .task(id: activeInspectedSendID) {
            viewModel.hideAllSecrets()
            guard let sendID = activeInspectedSendID else { return }
            await viewModel.loadDetail(accountID: accountID, sendID: sendID)
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active {
                lifecycleEpoch &+= 1
                editingDraft = nil
                viewModel.hideAllSecrets()
            }
        }
        .onChange(of: accountID) { _, _ in
            lifecycleEpoch &+= 1
            editingDraft = nil
            viewModel.hideAllSecrets()
        }
        .onDisappear {
            lifecycleEpoch &+= 1
            editingDraft = nil
            viewModel.hideAllSecrets()
        }
        .onAppear {
            if createTrigger > lastHandledCreateTrigger {
                lastHandledCreateTrigger = createTrigger
                isPresentingCreateSheet = true
            }
        }
        .onChange(of: createTrigger) { _, newValue in
            if newValue > lastHandledCreateTrigger {
                lastHandledCreateTrigger = newValue
                isPresentingCreateSheet = true
            }
        }
        .sheet(
            isPresented: $isPresentingCreateSheet,
            onDismiss: {
                platformBridge.cleanupStagedSendFile(at: nil)
            }
        ) {
            SendEditorSheet(
                viewModel: viewModel,
                accountID: accountID,
                serverBaseURL: serverBaseURL,
                clipboardLifetime: clipboardLifetime,
                existing: nil,
                onDismiss: { isPresentingCreateSheet = false }
            )
            #if os(iOS)
            .presentationSizing(.form)
            #else
            .frame(width: 600, height: 616)
            #endif
        }
        .sheet(item: $editingDraft) { draft in
            SendEditorSheet(
                viewModel: viewModel,
                accountID: accountID,
                serverBaseURL: serverBaseURL,
                clipboardLifetime: clipboardLifetime,
                existing: draft,
                onDismiss: { editingDraft = nil }
            )
            #if os(iOS)
            .presentationSizing(.form)
            #else
            .frame(width: 600, height: 616)
            #endif
        }
        .sheet(
            item: $selectedSend,
            onDismiss: {
                viewModel.hideAllSecrets()
            }
        ) { send in
            let latestSummary = viewModel.sends.first(where: { $0.id == send.id }) ?? send
            let matchingDetail = viewModel.selectedDetail?.id == latestSummary.id ? viewModel.selectedDetail : nil
            let revealed = viewModel.selectedDetail?.id == latestSummary.id ? viewModel.revealedSecrets : [:]
            SendDetailSheet(
                send: latestSummary,
                detail: matchingDetail,
                revealedSecrets: revealed,
                isSubmitting: viewModel.isSubmitting,
                onRevealSecret: { field in
                    Task {
                        _ = try? await viewModel.revealSecret(
                            accountID: accountID,
                            sendID: latestSummary.id,
                            field: field
                        )
                    }
                },
                onHideSecret: { field in
                    viewModel.hideSecret(field: field)
                },
                onCopySecret: { field in
                    copySendSecret(sendID: latestSummary.id, field: field, markRowCopied: false)
                },
                onEdit: {
                    let editID = latestSummary.id
                    selectedSend = nil
                    openEditSheet(sendID: editID)
                },
                onRemovePassword: {
                    Task {
                        if let updated = try? await viewModel.removePassword(
                            accountID: accountID,
                            sendID: latestSummary.id
                        ) {
                            selectedSend = updated
                        }
                    }
                },
                onDelete: {
                    selectedSend = nil
                    pendingDeleteSend = latestSummary
                },
                onClose: {
                    selectedSend = nil
                }
            )
        }
        .vaultHaptic(.lightImpact, trigger: copyHapticTrigger)
        .vaultHaptic(.selection, trigger: filterHapticTrigger)
        .vaultHaptic(.warning, trigger: deleteWarningHapticTrigger)
        .onChange(of: viewModel.filter) { _, _ in
            filterHapticTrigger &+= 1
        }
        .onChange(of: pendingDeleteSend?.id) { _, newValue in
            if newValue != nil {
                deleteWarningHapticTrigger &+= 1
            }
        }
        .alert(
            Text("Delete Send?", bundle: .module),
            isPresented: Binding(
                get: { pendingDeleteSend != nil },
                set: { presented in
                    if !presented { pendingDeleteSend = nil }
                }
            )
        ) {
            Button(role: .cancel) {
                pendingDeleteSend = nil
            } label: {
                Text("Cancel", bundle: .module)
            }
            Button(role: .destructive) {
                if let send = pendingDeleteSend {
                    pendingDeleteSend = nil
                    Task {
                        _ = try? await viewModel.deleteSend(accountID: accountID, sendID: send.id)
                    }
                }
            } label: {
                Text("Delete", bundle: .module)
            }
        } message: {
            if let send = pendingDeleteSend {
                switch send.publicationState {
                case .publishUncertain:
                    Text("Permanently delete \"\(send.name)\"? Upload confirmation is still pending; deleting will remove it from the server if created.", bundle: .module)
                case .published:
                    Text("Permanently delete \"\(send.name)\"? Once confirmed by the server, anyone with the link will lose access.", bundle: .module)
                }
            }
        }
    }

    // MARK: - Actions

    private func copySendSecret(sendID: String, field: SendSecretFieldKind, markRowCopied: Bool) {
        let capturedEpoch = lifecycleEpoch
        let capturedAccountID = accountID
        Task {
            guard let secret = try? await viewModel.fetchSecretForCopy(
                accountID: capturedAccountID,
                sendID: sendID,
                field: field
            ) else {
                return
            }
            guard lifecycleEpoch == capturedEpoch,
                  scenePhase == .active,
                  accountID == capturedAccountID else {
                return
            }
            platformBridge.copySecret(secret, lifetime: clipboardLifetime)
            copyHapticTrigger &+= 1
            if markRowCopied {
                copiedSendID = sendID
            }
        }
    }

    private func openEditSheet(sendID: String) {
        let capturedEpoch = lifecycleEpoch
        let capturedAccountID = accountID
        Task {
            if let draft = try? await viewModel.loadEditDraft(accountID: capturedAccountID, sendID: sendID) {
                guard lifecycleEpoch == capturedEpoch,
                      scenePhase == .active,
                      accountID == capturedAccountID else {
                    return
                }
                editingDraft = draft
            }
        }
    }

    // MARK: - Subviews

    private var emptyStateView: some View {
        Group {
            if !viewModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                ContentUnavailableView {
                    Label {
                        Text("No Matching Sends", bundle: .module)
                    } icon: {
                        Image(systemName: "magnifyingglass")
                    }
                } description: {
                    Text("No Sends match your search or filter.", bundle: .module)
                }
            } else {
                ContentUnavailableView {
                    Label {
                        Text("No Sends Yet", bundle: .module)
                    } icon: {
                        Image(systemName: "paperplane")
                    }
                } description: {
                    Text("Share encrypted text or files with an expiration date and optional password.", bundle: .module)
                } actions: {
                    ProminentActionButton(
                        "Create Send",
                        bundle: .module,
                        systemImage: "plus",
                        fullWidth: false
                    ) {
                        isPresentingCreateSheet = true
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    @ViewBuilder
    private func sendListColumn(viewModel: SendWorkspaceViewModel) -> some View {
        @Bindable var viewModel = viewModel

        #if os(macOS)
        VStack(spacing: 0) {
            Picker(selection: $viewModel.filter) {
                ForEach(SendFilter.allCases, id: \.self) { filter in
                    filter.labelText.tag(filter)
                }
            } label: {
                Text("Filter Sends", bundle: .module)
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .padding(.horizontal, VaultTokens.Spacing.lg)
            .padding(.vertical, VaultTokens.Spacing.sm)

            Group {
                if viewModel.isLoading && viewModel.sends.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if viewModel.filteredSends.isEmpty {
                    if let error = viewModel.errorMessage {
                        VStack(spacing: VaultTokens.Spacing.lg) {
                            ErrorBannerView(message: error) {
                                Task { await viewModel.load(accountID: accountID) }
                            }
                            .frame(maxWidth: 440)
                        }
                        .padding(VaultTokens.Spacing.lg)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    } else if let status = viewModel.statusMessage {
                        VStack(spacing: VaultTokens.Spacing.md) {
                            StatusNoticeBannerView(message: status) {
                                viewModel.statusMessage = nil
                            }
                            .padding(.horizontal, VaultTokens.Spacing.lg)
                            .padding(.top, VaultTokens.Spacing.sm)
                            emptyStateView
                        }
                    } else {
                        emptyStateView
                    }
                } else {
                    List(selection: $activeSplitSendID) {
                        if let status = viewModel.statusMessage {
                            Section {
                                StatusNoticeBannerView(message: status) {
                                    viewModel.statusMessage = nil
                                }
                            }
                        }

                        if let error = viewModel.errorMessage {
                            Section {
                                ErrorBannerView(message: error) {
                                    Task { await viewModel.load(accountID: accountID) }
                                }
                            }
                        }

                        ForEach(viewModel.filteredSends) { send in
                            sendRow(send)
                                .tag(send.id)
                        }
                    }
                    .listStyle(.inset)
                }
            }
        }
        .onChange(of: viewModel.filteredSends.map(\.id), initial: true) { _, ids in
            guard usesSplitLayout else { return }
            if let current = activeSplitSendID, ids.contains(current) {
                return
            }
            activeSplitSendID = ids.first
        }
        #else
        Group {
            if usesSplitLayout {
                List(selection: $activeSplitSendID) {
                    iosSendListSections(viewModel: viewModel)
                }
                .listStyle(.sidebar)
            } else {
                List {
                    iosSendListSections(viewModel: viewModel)
                }
                .listStyle(.insetGrouped)
            }
        }
        .onChange(of: viewModel.filteredSends.map(\.id), initial: true) { _, ids in
            guard usesSplitLayout else { return }
            if let current = activeSplitSendID, ids.contains(current) {
                return
            }
            activeSplitSendID = ids.first
        }
        #endif
    }

    #if !os(macOS)
    @ViewBuilder
    private func iosSendListSections(viewModel: SendWorkspaceViewModel) -> some View {
        Section {
            sendFilterCapsules(viewModel: viewModel)
                .listRowInsets(EdgeInsets(top: 6, leading: 0, bottom: 6, trailing: 0))
                .listRowBackground(Color.clear)
        }

        if let status = viewModel.statusMessage {
            Section {
                StatusNoticeBannerView(message: status) {
                    viewModel.statusMessage = nil
                }
            }
        }

        if let error = viewModel.errorMessage {
            Section {
                ErrorBannerView(message: error) {
                    Task { await viewModel.load(accountID: accountID) }
                }
            }
        }

        if viewModel.isLoading && viewModel.sends.isEmpty {
            Section {
                ProgressView()
                    .frame(maxWidth: .infinity, alignment: .center)
            }
            .listRowBackground(Color.clear)
        } else if viewModel.filteredSends.isEmpty {
            Section {
                emptyStateView
                    .listRowBackground(Color.clear)
            }
        } else if usesSplitLayout {
            ForEach(viewModel.filteredSends) { send in
                iosSendRow(send, viewModel: viewModel)
            }
        } else {
            Section {
                ForEach(viewModel.filteredSends) { send in
                    iosSendRow(send, viewModel: viewModel)
                }
            }
        }
    }

    private func iosSendRow(_ send: SendSummary, viewModel: SendWorkspaceViewModel) -> some View {
        let canShare = viewModel.canShare(send)

        return sendRow(send)
            .swipeActions(edge: .leading, allowsFullSwipe: true) {
                if canShare {
                    Button {
                        copySendSecret(sendID: send.id, field: .shareURL, markRowCopied: true)
                    } label: {
                        Label {
                            Text("Copy Link", bundle: .module)
                        } icon: {
                            Image(systemName: "link")
                        }
                    }
                    .tint(.blue)
                }
            }
            .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                Button(role: .destructive) {
                    pendingDeleteSend = send
                } label: {
                    Label {
                        Text("Delete", bundle: .module)
                    } icon: {
                        Image(systemName: "trash")
                    }
                }
            }
            .tag(send.id)
    }

    private func sendFilterCapsules(viewModel: SendWorkspaceViewModel) -> some View {
        let allCount = viewModel.sends.count
        let textCount = viewModel.sends.filter { $0.type == .text }.count
        let fileCount = viewModel.sends.filter { $0.type == .file }.count
        let selectedFg = VaultTokens.Colors.onAccentForeground(colorScheme: colorScheme, contrast: contrast)
        let unselectedFill: Color = colorScheme == .dark
            ? VaultTokens.Colors.subtleFill
            : VaultTokens.Colors.cardBackground

        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: VaultTokens.Spacing.sm) {
                ForEach(SendFilter.allCases, id: \.self) { filter in
                    let isSelected = viewModel.filter == filter
                    let count: Int = switch filter {
                    case .all: allCount
                    case .text: textCount
                    case .file: fileCount
                    }
                    Button {
                        viewModel.filter = filter
                    } label: {
                        HStack(spacing: 5) {
                            filter.labelText
                                .font(VaultTokens.Typography.footnote.weight(.semibold))
                            Text("\(count)")
                                .font(VaultTokens.Typography.caption.weight(.semibold))
                                .monospacedDigit()
                                .opacity(isSelected ? 0.85 : 0.65)
                        }
                        .padding(.horizontal, VaultTokens.Spacing.md)
                        .padding(.vertical, VaultTokens.Spacing.sm)
                        .background(
                            isSelected ? Color.accentColor : unselectedFill,
                            in: Capsule()
                        )
                        .overlay {
                            if !isSelected {
                                if contrast == .increased {
                                    Capsule()
                                        .strokeBorder(VaultTokens.Colors.highContrastBorder, lineWidth: 1)
                                } else if colorScheme == .dark {
                                    Capsule()
                                        .strokeBorder(Color.white.opacity(0.14), lineWidth: 0.5)
                                }
                            }
                        }
                        .foregroundStyle(isSelected ? selectedFg : Color.primary)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                        .contentShape(Capsule())
                    }
                    .buttonStyle(VaultPressButtonStyle(pressedScale: 0.93))
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
        }
        .scrollEdgeEffectStyle(.soft, for: .horizontal)
    }
    #endif

    private func sendRow(_ send: SendSummary) -> some View {
        let canShare = viewModel.canShare(send)
        let isExpired = send.expirationDate.map { $0 <= Date() } ?? false
        let isUnavailable = isExpired || send.disabled || !send.publicationState.allowsSharing
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let hasPills = send.hasPassword || send.disabled || isExpired || send.publicationState != .published
        #if os(macOS)
        let isSelectedAccentRow = usesSplitLayout && activeSplitSendID == send.id && controlActiveState == .key
        #else
        let isSelectedAccentRow = usesSplitLayout && activeSplitSendID == send.id
        #endif
        let onAccent = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: contrast
        )
        let titleColor: Color = isSelectedAccentRow ? onAccent : .primary
        let subtitleColor: Color = isSelectedAccentRow ? onAccent.opacity(0.84) : .secondary
        let badgeAccent: Color = isSelectedAccentRow ? onAccent : (isUnavailable ? .secondary : send.type.accentColor)
        let passwordPillTint: Color = isSelectedAccentRow ? onAccent : .blue
        let disabledPillTint: Color = isSelectedAccentRow ? onAccent : .secondary
        let expiredPillTint: Color = isSelectedAccentRow ? onAccent : VaultTokens.Colors.fair
        let linkIconColor: Color = isSelectedAccentRow ? onAccent : Color.accentColor

        let useVerticalSubtitle = isAccessibility || usesSplitLayout
        let subtitleLayout = useVerticalSubtitle
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.xs))

        let pillLayout = isAccessibility
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.xxs))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.xs))

        let subtitleView = subtitleLayout {
            if isExpired {
                Text("Deletes in \(send.deletionDate, style: .relative)", bundle: .module)
                    .lineLimit(1)
                if !useVerticalSubtitle {
                    Text("·")
                        .accessibilityHidden(true)
                }
                Text("Link expired", bundle: .module)
                    .lineLimit(1)
            } else {
                Text("Deletes in \(send.deletionDate, style: .relative)", bundle: .module)
                    .lineLimit(1)
                if !useVerticalSubtitle {
                    Text("·")
                        .accessibilityHidden(true)
                }
                if let maxAccess = send.maxAccessCount {
                    Text("Views: \(send.accessCount)/\(maxAccess)", bundle: .module)
                        .lineLimit(1)
                } else {
                    Text("Views: \(send.accessCount)", bundle: .module)
                        .lineLimit(1)
                }
            }
        }
        .font(VaultTokens.Typography.caption)
        .foregroundStyle(subtitleColor)
        .fixedSize(horizontal: false, vertical: true)

        let pillsView = Group {
            if hasPills {
                pillLayout {
                    if send.hasPassword {
                        StatusPillBadge(
                            text: Text("Password", bundle: .module),
                            systemImage: "lock.fill",
                            tint: passwordPillTint
                        )
                    }
                    if send.disabled {
                        StatusPillBadge(
                            text: Text("Disabled", bundle: .module),
                            systemImage: "nosign",
                            tint: disabledPillTint
                        )
                    }
                    if isExpired {
                        StatusPillBadge(
                            text: Text("Expired", bundle: .module),
                            systemImage: "clock.badge.exclamationmark",
                            tint: expiredPillTint
                        )
                    }
                    if let badge = Self.publicationPill(for: send.publicationState) {
                        StatusPillBadge(
                            text: Text(badge.title, bundle: .module),
                            systemImage: badge.symbol,
                            tint: isSelectedAccentRow ? onAccent : badge.tint
                        )
                    }
                }
                .padding(.top, isAccessibility ? 2 : 0)
            }
        }

        let rowLabel = Group {
            if isAccessibility {
                VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                    HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                        ItemTileBadge(
                            symbolName: send.type.symbolName,
                            monogram: send.name,
                            accentColor: badgeAccent,
                            size: 32
                        )
                        Text(send.name)
                            .font(VaultTokens.Typography.headline)
                            .foregroundStyle(titleColor)
                            .lineLimit(3)
                            .fixedSize(horizontal: false, vertical: true)
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }

                    subtitleView
                    pillsView
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .contentShape(Rectangle())
            } else {
                HStack(spacing: VaultTokens.Spacing.md) {
                    ItemTileBadge(
                        symbolName: send.type.symbolName,
                        monogram: send.name,
                        accentColor: badgeAccent,
                        size: 36
                    )

                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        Text(send.name)
                            .font(VaultTokens.Typography.headline)
                            .foregroundStyle(titleColor)
                            .lineLimit(1)

                        subtitleView
                        pillsView
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .alignmentGuide(.listRowSeparatorLeading) { dimensions in
                        dimensions[.leading]
                    }
                }
                .contentShape(Rectangle())
            }
        }

        return HStack(alignment: isAccessibility ? .top : .center, spacing: VaultTokens.Spacing.md) {
            if usesSplitLayout {
                rowLabel
            } else {
                Button {
                    selectedSend = send
                } label: {
                    rowLabel
                }
                .buttonStyle(.plain)
            }

            InlineCopyBadge(
                isPresented: Binding(
                    get: { copiedSendID == send.id },
                    set: { presented in
                        if !presented && copiedSendID == send.id {
                            copiedSendID = nil
                        }
                    }
                ),
                trigger: copyHapticTrigger
            )

            // Hide copy-link action for expired, disabled, or unconfirmed Sends (§5.13, §9.4)
            if canShare {
                Button {
                    copySendSecret(sendID: send.id, field: .shareURL, markRowCopied: true)
                } label: {
                    Image(systemName: "link")
                        .foregroundStyle(linkIconColor)
                        .frame(
                            minWidth: VaultTokens.Spacing.minTouchTarget,
                            minHeight: VaultTokens.Spacing.minTouchTarget
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel(Text("Copy share link", bundle: .module))
            }
        }
        .padding(.vertical, VaultTokens.Spacing.xxs)
        .contextMenu {
            if canShare {
                Button {
                    copySendSecret(sendID: send.id, field: .shareURL, markRowCopied: true)
                } label: {
                    Label {
                        Text("Copy Link", bundle: .module)
                    } icon: {
                        Image(systemName: "link")
                    }
                }
            }

            Button {
                openEditSheet(sendID: send.id)
            } label: {
                Label {
                    Text("Edit", bundle: .module)
                } icon: {
                    Image(systemName: "pencil")
                }
            }

            if send.hasPassword {
                Button {
                    Task {
                        _ = try? await viewModel.removePassword(accountID: accountID, sendID: send.id)
                    }
                } label: {
                    Label {
                        Text("Remove Password", bundle: .module)
                    } icon: {
                        Image(systemName: "lock.open")
                    }
                }
            }

            Divider()

            Button(role: .destructive) {
                pendingDeleteSend = send
            } label: {
                Label {
                    Text("Delete", bundle: .module)
                } icon: {
                    Image(systemName: "trash")
                }
            }
        }
    }

    private static func publicationPill(
        for state: SendPublicationState
    ) -> (title: LocalizedStringKey, symbol: String, tint: Color)? {
        switch state {
        case .published:
            return nil
        case .publishUncertain:
            return ("Unconfirmed", "exclamationmark.icloud", VaultTokens.Colors.fair)
        }
    }
}
