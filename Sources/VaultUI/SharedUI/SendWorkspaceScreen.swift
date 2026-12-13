import SwiftUI
import VaultCoreAPI
import VaultPrimitives

/// Bitwarden Send workspace supporting All/Text/File filtering, search, creation/editing
/// of text and file Sends via `PlatformBridge`, real share link copying, password removal,
/// and confirmed deletion.
public struct SendWorkspaceScreen: View {
    @Environment(\.platformBridge) private var platformBridge
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let viewModel: SendWorkspaceViewModel
    private let accountID: String
    private let serverBaseURL: String
    private let clipboardLifetime: TimeInterval?
    private let createTrigger: Int

    @State private var selectedSend: PlaintextSend?
    @State private var activeSplitSendID: String?
    @State private var availableWidth: CGFloat = 0
    @State private var isPresentingCreateSheet = false
    @State private var editingSend: PlaintextSend?
    @State private var pendingDeleteSend: PlaintextSend?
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

    public var body: some View {
        @Bindable var viewModel = viewModel

        Group {
            if usesSplitLayout {
                HStack(spacing: 0) {
                    sendListColumn(viewModel: viewModel)
                        #if os(macOS)
                        .frame(minWidth: 280, idealWidth: 320, maxWidth: 380)
                        #else
                        .frame(minWidth: 260, idealWidth: 300, maxWidth: 340)
                        #endif

                    Divider()

                    if let activeSend = viewModel.filteredSends.first(where: { $0.id == activeSplitSendID })
                        ?? viewModel.filteredSends.first {
                        SendDetailContent(
                            send: activeSend,
                            shareURL: viewModel.shareURL(for: activeSend, serverBaseURL: serverBaseURL),
                            isSubmitting: viewModel.isSubmitting,
                            onCopyLink: { link in
                                platformBridge.copySecret(link, lifetime: clipboardLifetime)
                                copyHapticTrigger &+= 1
                            },
                            onCopySecretText: { secretText in
                                platformBridge.copySecret(secretText, lifetime: clipboardLifetime)
                                copyHapticTrigger &+= 1
                            },
                            onEdit: {
                                editingSend = activeSend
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
        .onChange(of: createTrigger) { _, newValue in
            if newValue > 0 {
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
        .sheet(item: $editingSend) { send in
            SendEditorSheet(
                viewModel: viewModel,
                accountID: accountID,
                serverBaseURL: serverBaseURL,
                clipboardLifetime: clipboardLifetime,
                existing: send,
                onDismiss: { editingSend = nil }
            )
            #if os(iOS)
            .presentationSizing(.form)
            #else
            .frame(width: 600, height: 616)
            #endif
        }
        .sheet(item: $selectedSend) { send in
            SendDetailSheet(
                send: send,
                shareURL: viewModel.shareURL(for: send, serverBaseURL: serverBaseURL),
                isSubmitting: viewModel.isSubmitting,
                onCopyLink: { link in
                    platformBridge.copySecret(link, lifetime: clipboardLifetime)
                    copyHapticTrigger &+= 1
                },
                onCopySecretText: { secretText in
                    platformBridge.copySecret(secretText, lifetime: clipboardLifetime)
                    copyHapticTrigger &+= 1
                },
                onEdit: {
                    selectedSend = nil
                    editingSend = send
                },
                onRemovePassword: {
                    Task {
                        if let updated = try? await viewModel.removePassword(
                            accountID: accountID,
                            sendID: send.id
                        ) {
                            selectedSend = updated
                        }
                    }
                },
                onDelete: {
                    selectedSend = nil
                    pendingDeleteSend = send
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
                Text("Permanently delete \"\(send.name)\"? Anyone with the link will immediately lose access.", bundle: .module)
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

    private func sendListColumn(viewModel: SendWorkspaceViewModel) -> some View {
        @Bindable var viewModel = viewModel

        return VStack(spacing: 0) {
            #if os(macOS)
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
            #else
            sendFilterCapsules(viewModel: viewModel)
                .padding(.vertical, VaultTokens.Spacing.sm)
            #endif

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
                    } else {
                        emptyStateView
                    }
                } else {
                    #if os(macOS)
                    List(selection: $activeSplitSendID) {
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
                    #else
                    List {
                        if let error = viewModel.errorMessage {
                            Section {
                                ErrorBannerView(message: error) {
                                    Task { await viewModel.load(accountID: accountID) }
                                }
                            }
                        }

                        ForEach(viewModel.filteredSends) { send in
                            sendRow(send)
                        }
                    }
                    .listStyle(.insetGrouped)
                    #endif
                }
            }
        }
    }

    #if !os(macOS)
    private func sendFilterCapsules(viewModel: SendWorkspaceViewModel) -> some View {
        let allCount = viewModel.sends.count
        let textCount = viewModel.sends.filter { $0.type == .text }.count
        let fileCount = viewModel.sends.filter { $0.type == .file }.count
        let selectedFg = VaultTokens.Colors.onAccentForeground(colorScheme: colorScheme, contrast: contrast)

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
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 8)
                        .background(
                            isSelected ? Color.accentColor : VaultTokens.Colors.cardBackground,
                            in: Capsule()
                        )
                        .foregroundStyle(isSelected ? selectedFg : Color.primary)
                    }
                    .buttonStyle(VaultPressButtonStyle(pressedScale: 0.93))
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
            .padding(.horizontal, VaultTokens.Spacing.lg)
        }
    }
    #endif

    private func sendRow(_ send: PlaintextSend) -> some View {
        let shareLink = viewModel.shareURL(for: send, serverBaseURL: serverBaseURL)
        let isExpired = send.expirationDate.map { $0 <= Date() } ?? false
        let isUnavailable = isExpired || send.disabled
        let isAccessibility = dynamicTypeSize.isAccessibilitySize
        let hasPills = send.hasPassword || send.disabled || isExpired

        let subtitleLayout = isAccessibility
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 2))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.xs))

        let pillLayout = isAccessibility
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: VaultTokens.Spacing.xxs))
            : AnyLayout(HStackLayout(spacing: VaultTokens.Spacing.xs))

        let subtitleView = subtitleLayout {
            if isExpired {
                Text("Deletes in \(send.deletionDate, style: .relative)", bundle: .module)
                if !isAccessibility {
                    Text("·")
                        .accessibilityHidden(true)
                }
                Text("Link expired", bundle: .module)
            } else {
                Text("Deletes in \(send.deletionDate, style: .relative)", bundle: .module)
                if !isAccessibility {
                    Text("·")
                        .accessibilityHidden(true)
                }
                if let maxAccess = send.maxAccessCount {
                    Text("Views: \(send.accessCount)/\(maxAccess)", bundle: .module)
                } else {
                    Text("Views: \(send.accessCount)", bundle: .module)
                }
            }
        }
        .font(VaultTokens.Typography.caption)
        .foregroundStyle(.secondary)
        .fixedSize(horizontal: false, vertical: true)

        let pillsView = Group {
            if hasPills {
                pillLayout {
                    if send.hasPassword {
                        StatusPillBadge(
                            text: Text("Password", bundle: .module),
                            systemImage: "lock.fill",
                            tint: .blue
                        )
                    }
                    if send.disabled {
                        StatusPillBadge(
                            text: Text("Disabled", bundle: .module),
                            systemImage: "nosign",
                            tint: .secondary
                        )
                    }
                    if isExpired {
                        StatusPillBadge(
                            text: Text("Expired", bundle: .module),
                            systemImage: "clock.badge.exclamationmark",
                            tint: VaultTokens.Colors.fair
                        )
                    }
                }
                .padding(.top, isAccessibility ? 2 : 0)
            }
        }

        return HStack(alignment: isAccessibility ? .top : .center, spacing: VaultTokens.Spacing.md) {
            Button {
                if usesSplitLayout {
                    activeSplitSendID = send.id
                } else {
                    selectedSend = send
                }
            } label: {
                if isAccessibility {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                        HStack(alignment: .center, spacing: VaultTokens.Spacing.sm) {
                            ItemTileBadge(
                                symbolName: send.type.symbolName,
                                monogram: send.name,
                                accentColor: isUnavailable ? .secondary : send.type.accentColor,
                                size: 32
                            )
                            Text(send.name)
                                .font(VaultTokens.Typography.headline)
                                .foregroundStyle(.primary)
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
                            accentColor: isUnavailable ? .secondary : send.type.accentColor,
                            size: 36
                        )

                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                            Text(send.name)
                                .font(VaultTokens.Typography.headline)
                                .foregroundStyle(.primary)
                                .lineLimit(1)

                            subtitleView
                            pillsView
                        }

                        Spacer(minLength: VaultTokens.Spacing.xs)
                    }
                    .contentShape(Rectangle())
                }
            }
            .buttonStyle(.plain)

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

            // Hide copy-link action for expired or disabled Sends (§5.13, §9.4)
            if let shareLink, !isUnavailable {
                Button {
                    platformBridge.copySecret(shareLink, lifetime: clipboardLifetime)
                    copyHapticTrigger &+= 1
                    copiedSendID = send.id
                } label: {
                    Image(systemName: "link")
                        .foregroundStyle(Color.accentColor)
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
            if let shareLink, !isUnavailable {
                Button {
                    platformBridge.copySecret(shareLink, lifetime: clipboardLifetime)
                    copyHapticTrigger &+= 1
                    copiedSendID = send.id
                } label: {
                    Label {
                        Text("Copy Link", bundle: .module)
                    } icon: {
                        Image(systemName: "link")
                    }
                }
            }

            Button {
                editingSend = send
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
}
