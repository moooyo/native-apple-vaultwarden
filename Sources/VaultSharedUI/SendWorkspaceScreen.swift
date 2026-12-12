import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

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
                                platformBridge.copyPlaintext(link)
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
        .sheet(isPresented: $isPresentingCreateSheet) {
            SendEditorSheet(
                viewModel: viewModel,
                accountID: accountID,
                serverBaseURL: serverBaseURL,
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
                    platformBridge.copyPlaintext(link)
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
                    platformBridge.copyPlaintext(shareLink)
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
                    platformBridge.copyPlaintext(shareLink)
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

// MARK: - Send Detail Content & Sheet

private struct SendDetailContent: View {
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    let send: PlaintextSend
    let shareURL: String?
    let isSubmitting: Bool
    let onCopyLink: (String) -> Void
    let onCopySecretText: (String) -> Void
    let onEdit: () -> Void
    let onRemovePassword: () -> Void
    let onDelete: () -> Void

    @State private var copiedLink = false
    @State private var copyTrigger = 0
    @State private var copiedText = false
    @State private var textCopyTrigger = 0

    var body: some View {
        let isExpired = send.expirationDate.map { $0 <= Date() } ?? false
        let isUnavailable = isExpired || send.disabled
        let hasLeadingContentCard = (shareURL != nil && !isUnavailable)
            || (send.type == .text && (send.text?.isEmpty == false))
            || (send.type == .file && send.fileName != nil)

        ScrollView {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.lg) {
                if dynamicTypeSize.isAccessibilitySize {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        HStack {
                            ItemTileBadge(
                                symbolName: send.type.symbolName,
                                monogram: send.name,
                                accentColor: isUnavailable ? .secondary : send.type.accentColor,
                                size: 40
                            )
                            Spacer()
                            Button(action: onEdit) {
                                Text("Edit", bundle: .module)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }

                        Text(send.name)
                            .font(VaultTokens.Typography.title)
                            .fixedSize(horizontal: false, vertical: true)
                            .accessibilityAddTraits(.isHeader)

                        send.type.labelText
                            .font(VaultTokens.Typography.footnote)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    HStack(spacing: VaultTokens.Spacing.md) {
                        ItemTileBadge(
                            symbolName: send.type.symbolName,
                            monogram: send.name,
                            accentColor: isUnavailable ? .secondary : send.type.accentColor,
                            size: 44
                        )
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                            Text(send.name)
                                .font(VaultTokens.Typography.title)
                                .accessibilityAddTraits(.isHeader)
                            // Invariant §9.6 #2: On macOS, expired tag stays inline on the subtitle row so header height never shifts;
                            // on iOS/iPadOS, expired notice appears only as the footer below the first card (§6.6).
                            HStack(spacing: VaultTokens.Spacing.xs) {
                                send.type.labelText
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(.secondary)
                                #if os(macOS)
                                Text("·")
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(.secondary)
                                    .accessibilityHidden(true)
                                Text(send.revisionDate, format: .dateTime.month(.abbreviated).day())
                                    .font(VaultTokens.Typography.footnote)
                                    .foregroundStyle(.secondary)
                                if isExpired {
                                    Text("·")
                                        .font(VaultTokens.Typography.footnote)
                                        .foregroundStyle(.secondary)
                                        .accessibilityHidden(true)
                                    Text("Expired · Recipients cannot open", bundle: .module)
                                        .font(VaultTokens.Typography.footnote.weight(.medium))
                                        .foregroundStyle(VaultTokens.Colors.fair)
                                }
                                #endif
                            }
                        }
                        Spacer()

                        Button(action: onEdit) {
                            Text("Edit", bundle: .module)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }

                if let shareURL, !isUnavailable {
                    ConcentricRectangleCard {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                            HStack {
                                Text("Share Link", bundle: .module)
                                    .font(VaultTokens.Typography.footnote.weight(.semibold))
                                    .foregroundStyle(.secondary)
                                    .accessibilityAddTraits(.isHeader)
                                Spacer()
                                InlineCopyBadge(isPresented: $copiedLink, trigger: copyTrigger)
                            }

                            Text(shareURL)
                                .font(VaultTokens.Typography.monospacedSecret)
                                .environment(\.layoutDirection, .leftToRight)
                                .textSelection(.enabled)

                            HStack(spacing: VaultTokens.Spacing.sm) {
                                ProminentActionButton(
                                    "Copy Share Link",
                                    bundle: .module,
                                    systemImage: "link"
                                ) {
                                    onCopyLink(shareURL)
                                    copyTrigger &+= 1
                                    copiedLink = true
                                }

                                if let url = URL(string: shareURL) {
                                    ShareLink(item: url) {
                                        Image(systemName: "square.and.arrow.up")
                                            #if !os(macOS)
                                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget - 12)
                                            #endif
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.large)
                                    .accessibilityLabel(Text("Share link", bundle: .module))
                                }
                            }
                        }
                    }
                }

                    if send.type == .text, let text = send.text, !text.isEmpty {
                        ConcentricRectangleCard {
                            VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                                HStack {
                                    Text("Text Content", bundle: .module)
                                        .font(VaultTokens.Typography.footnote.weight(.semibold))
                                        .foregroundStyle(.secondary)
                                        .accessibilityAddTraits(.isHeader)
                                    Spacer()
                                    InlineCopyBadge(isPresented: $copiedText, trigger: textCopyTrigger)
                                }
                                Text(text)
                                    .font(VaultTokens.Typography.body)
                                    .privacySensitive()
                                    .textSelection(.enabled)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .contentShape(Rectangle())
                            .onTapGesture {
                                onCopySecretText(text)
                                textCopyTrigger &+= 1
                                copiedText = true
                            }
                            .accessibilityAddTraits(.isButton)
                            .accessibilityHint(Text("Tap to copy", bundle: .module))
                            .accessibilityAction(named: Text("Copy", bundle: .module)) {
                                onCopySecretText(text)
                                textCopyTrigger &+= 1
                                copiedText = true
                            }
                        }
                    } else if send.type == .file, let fileName = send.fileName {
                        ConcentricRectangleCard {
                            LabeledContent {
                                Text(send.fileSizeName ?? "")
                                    .foregroundStyle(.secondary)
                            } label: {
                                Label(fileName, systemImage: "doc.fill")
                            }
                        }
                    }

                // Invariant §9.6 #2: On iOS/iPadOS, expired explanation sits below the first card as a footer, never between header and first card.
                #if !os(macOS)
                if isExpired && hasLeadingContentCard {
                    Text("This Send has expired and recipients can no longer open it.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, VaultTokens.Spacing.xs)
                }
                #endif

                ConcentricRectangleCard {
                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.sm) {
                        LabeledContent {
                            if let maxAccess = send.maxAccessCount {
                                Text("\(send.accessCount) / \(maxAccess)")
                                    .environment(\.layoutDirection, .leftToRight)
                            } else {
                                Text("\(send.accessCount)")
                            }
                        } label: {
                            Text("Access Count", bundle: .module)
                                .foregroundStyle(.secondary)
                        }

                        LabeledContent {
                            Text(send.deletionDate, format: .dateTime.year().month().day().hour().minute())
                        } label: {
                            Text("Deletion Date", bundle: .module)
                                .foregroundStyle(.secondary)
                        }

                        if let expiration = send.expirationDate {
                            LabeledContent {
                                if isExpired {
                                    Text("Expired", bundle: .module)
                                        .foregroundStyle(VaultTokens.Colors.fair)
                                } else {
                                    Text(expiration, format: .dateTime.year().month().day().hour().minute())
                                }
                            } label: {
                                Text("Expiration Date", bundle: .module)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        LabeledContent {
                            Text(send.hasPassword ? "Protected" : "None", bundle: .module)
                        } label: {
                            Text("Password", bundle: .module)
                                .foregroundStyle(.secondary)
                        }

                        if send.type == .text {
                            LabeledContent {
                                Text(send.textHidden ? "Hidden by default" : "Visible", bundle: .module)
                            } label: {
                                Text("Display Mode", bundle: .module)
                                    .foregroundStyle(.secondary)
                            }
                        }

                        LabeledContent {
                            Text(send.hideEmail ? "Hidden" : "Visible", bundle: .module)
                        } label: {
                            Text("My Email", bundle: .module)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .font(VaultTokens.Typography.subheadline)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }

                #if !os(macOS)
                if isExpired && !hasLeadingContentCard {
                    Text("This Send has expired and recipients can no longer open it.", bundle: .module)
                        .font(VaultTokens.Typography.footnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, VaultTokens.Spacing.xs)
                }
                #endif

                if let notes = send.notes, !notes.isEmpty {
                    ConcentricRectangleCard {
                        VStack(alignment: .leading, spacing: VaultTokens.Spacing.xs) {
                            Text("Private Notes", bundle: .module)
                                .font(VaultTokens.Typography.footnote.weight(.semibold))
                                .foregroundStyle(.secondary)
                                .accessibilityAddTraits(.isHeader)
                            Text(notes)
                                .font(VaultTokens.Typography.body)
                                .textSelection(.enabled)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }

                if send.hasPassword {
                    Button {
                        onRemovePassword()
                    } label: {
                        Label {
                            Text("Remove Password", bundle: .module)
                        } icon: {
                            Image(systemName: "lock.open")
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isSubmitting)
                }

                Button(role: .destructive) {
                    onDelete()
                } label: {
                    Label {
                        Text("Delete Send", bundle: .module)
                    } icon: {
                        Image(systemName: "trash")
                    }
                    .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(isSubmitting)
            }
            .frame(maxWidth: 540, alignment: .leading)
            .frame(maxWidth: .infinity)
            .padding(VaultTokens.Spacing.lg)
        }
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }
}

private struct SendDetailSheet: View {
    let send: PlaintextSend
    let shareURL: String?
    let isSubmitting: Bool
    let onCopyLink: (String) -> Void
    let onCopySecretText: (String) -> Void
    let onEdit: () -> Void
    let onRemovePassword: () -> Void
    let onDelete: () -> Void
    let onClose: () -> Void

    var body: some View {
        NavigationStack {
            SendDetailContent(
                send: send,
                shareURL: shareURL,
                isSubmitting: isSubmitting,
                onCopyLink: onCopyLink,
                onCopySecretText: onCopySecretText,
                onEdit: onEdit,
                onRemovePassword: onRemovePassword,
                onDelete: onDelete
            )
            .navigationTitle(Text("Send Details", bundle: .module))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        onClose()
                    } label: {
                        Text("Done", bundle: .module)
                    }
                }
            }
        }
    }
}

// MARK: - Send Editor Sheet

private struct SendEditorSheet: View {
    @Environment(\.platformBridge) private var platformBridge
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let viewModel: SendWorkspaceViewModel
    let accountID: String
    let serverBaseURL: String
    let existing: PlaintextSend?
    let onDismiss: () -> Void

    @State private var sendType: SendType
    @State private var name: String
    @State private var hasManuallyEditedName: Bool
    @State private var textContent: String
    @State private var textHidden: Bool
    @State private var notes: String
    @State private var selectedFileURL: URL?
    @State private var deletionDate: Date
    @State private var hasExpirationDate: Bool
    @State private var expirationDate: Date
    @State private var hasMaxAccessCount: Bool
    @State private var maxAccessCount: Int
    @State private var maxAccessCountText: String
    @State private var password: String = ""
    @State private var disabled: Bool
    @State private var hideEmail: Bool
    @State private var pickerError: String?
    @FocusState private var isNameFieldFocused: Bool

    init(
        viewModel: SendWorkspaceViewModel,
        accountID: String,
        serverBaseURL: String,
        existing: PlaintextSend?,
        onDismiss: @escaping () -> Void
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.serverBaseURL = serverBaseURL
        self.existing = existing
        self.onDismiss = onDismiss

        let defaultDeletion = Date().addingTimeInterval(7 * 24 * 60 * 60)
        let initialMaxAccess = existing?.maxAccessCount ?? 5
        _sendType = State(initialValue: existing?.type ?? .text)
        _name = State(initialValue: existing?.name ?? "")
        _hasManuallyEditedName = State(initialValue: existing != nil)
        _textContent = State(initialValue: existing?.text ?? "")
        _textHidden = State(initialValue: existing?.textHidden ?? false)
        _notes = State(initialValue: existing?.notes ?? "")
        _deletionDate = State(initialValue: existing?.deletionDate ?? defaultDeletion)
        _hasExpirationDate = State(initialValue: existing?.expirationDate != nil)
        _expirationDate = State(initialValue: existing?.expirationDate ?? defaultDeletion)
        _hasMaxAccessCount = State(initialValue: existing?.maxAccessCount != nil)
        _maxAccessCount = State(initialValue: initialMaxAccess)
        _maxAccessCountText = State(initialValue: String(initialMaxAccess))
        _disabled = State(initialValue: existing?.disabled ?? false)
        _hideEmail = State(initialValue: existing?.hideEmail ?? false)
    }

    private var canSave: Bool {
        guard !viewModel.isSubmitting else { return false }
        guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        if existing == nil && sendType == .file && selectedFileURL == nil {
            return false
        }
        return true
    }

    var body: some View {
        NavigationStack {
            Form {
                if let error = pickerError ?? viewModel.errorMessage {
                    Section {
                        ErrorBannerView(message: error)
                    }
                }

                Section {
                    if existing == nil {
                        Picker(selection: $sendType) {
                            ForEach(SendType.allCases, id: \.self) { kind in
                                kind.labelText.tag(kind)
                            }
                        } label: {
                            Text("Send Type", bundle: .module)
                        }
                        .pickerStyle(.segmented)
                    }

                    TextField(
                        text: Binding(
                            get: { name },
                            set: { newValue in
                                name = newValue
                                hasManuallyEditedName = !newValue.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                            }
                        ),
                        prompt: Text("Send name", bundle: .module)
                    ) {
                        Text("Name", bundle: .module)
                    }
                    .focused($isNameFieldFocused)
                } header: {
                    Text("Details", bundle: .module)
                }

                if sendType == .text {
                    Section {
                        TextEditor(text: $textContent)
                            .frame(minHeight: 110)
                            .accessibilityLabel(Text("Text Content", bundle: .module))
                            .onChange(of: textContent) { _, newText in
                                guard !hasManuallyEditedName else { return }
                                let firstLine = newText
                                    .split(whereSeparator: \.isNewline)
                                    .first
                                    .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) } ?? ""
                                name = String(firstLine.prefix(40))
                            }

                        Toggle(isOn: $textHidden) {
                            Text("Hide text by default", bundle: .module)
                        }
                    } header: {
                        Text("Text", bundle: .module)
                    }
                } else {
                    Section {
                        if let existingFile = existing?.fileName, selectedFileURL == nil {
                            LabeledContent {
                                Text(existingFile)
                                    .foregroundStyle(.secondary)
                            } label: {
                                Text("Attached File", bundle: .module)
                            }
                        } else if let url = selectedFileURL {
                            LabeledContent {
                                Text(url.lastPathComponent)
                                    .foregroundStyle(.secondary)
                            } label: {
                                Text("Selected File", bundle: .module)
                            }
                        }

                        if existing == nil {
                            Button {
                                pickFile()
                            } label: {
                                Label {
                                    Text("Choose File…", bundle: .module)
                                } icon: {
                                    Image(systemName: "doc.badge.plus")
                                }
                            }
                        }
                    } header: {
                        Text("File", bundle: .module)
                    }
                }

                Section {
                    DatePicker(
                        selection: $deletionDate,
                        in: Date()...,
                        displayedComponents: [.date, .hourAndMinute]
                    ) {
                        Text("Deletion Date", bundle: .module)
                    }

                    Toggle(isOn: $hasExpirationDate) {
                        Text("Set Expiration Date", bundle: .module)
                    }
                    if hasExpirationDate {
                        DatePicker(
                            selection: $expirationDate,
                            in: Date()...,
                            displayedComponents: [.date, .hourAndMinute]
                        ) {
                            Text("Expiration Date", bundle: .module)
                        }
                    }

                    Toggle(isOn: $hasMaxAccessCount) {
                        Text("Limit Access Count", bundle: .module)
                    }
                    if hasMaxAccessCount {
                        HStack {
                            Text("Max Views", bundle: .module)
                                .accessibilityHidden(true)
                            Spacer()
                            TextField(
                                text: Binding(
                                    get: { maxAccessCountText },
                                    set: { raw in
                                        let digits = raw.filter { $0.isASCII && $0.isNumber }
                                        maxAccessCountText = digits
                                        if let parsed = Int(digits), parsed > 0 {
                                            maxAccessCount = min(parsed, 100_000)
                                        }
                                    }
                                ),
                                prompt: Text("5")
                            ) {
                                Text("Max Views", bundle: .module)
                            }
                            .accessibilityLabel(Text("Max Views", bundle: .module))
                            .multilineTextAlignment(.trailing)
                            .monospacedDigit()
                            .frame(width: 72)
                            #if os(iOS)
                            .keyboardType(.numberPad)
                            #endif

                            Stepper(
                                value: Binding(
                                    get: { maxAccessCount },
                                    set: { newValue in
                                        maxAccessCount = newValue
                                        maxAccessCountText = String(newValue)
                                    }
                                ),
                                in: 1...100_000
                            ) {
                                Text("Max Views", bundle: .module)
                            }
                            .labelsHidden()
                            .accessibilityLabel(Text("Max Views", bundle: .module))
                            .accessibilityValue(Text("\(maxAccessCount)"))
                        }
                    }

                    SecureField(
                        text: $password,
                        prompt: Text(
                            existing?.hasPassword == true
                                ? "New password (leave blank to keep)"
                                : "Optional access password",
                            bundle: .module
                        )
                    ) {
                        Text("Access Password", bundle: .module)
                    }

                    Toggle(isOn: $hideEmail) {
                        Text("Hide my email address", bundle: .module)
                    }

                    Toggle(isOn: $disabled) {
                        Text("Disable Send", bundle: .module)
                    }
                } header: {
                    Text("Options", bundle: .module)
                }

                Section {
                    TextEditor(text: $notes)
                        .frame(minHeight: 72)
                        .accessibilityLabel(Text("Private Notes", bundle: .module))
                } header: {
                    Text("Private Notes", bundle: .module)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(
                existing == nil
                    ? Text("New Send", bundle: .module)
                    : Text("Edit Send", bundle: .module)
            )
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button {
                        onDismiss()
                    } label: {
                        Text("Cancel", bundle: .module)
                    }
                    .keyboardShortcut(.cancelAction)
                    .disabled(viewModel.isSubmitting)
                }
                ToolbarItem(placement: .confirmationAction) {
                    let onAccent = VaultTokens.Colors.onAccentForeground(
                        colorScheme: colorScheme,
                        contrast: contrast
                    )
                    Button {
                        submit()
                    } label: {
                        if viewModel.isSubmitting {
                            ProgressView()
                                .controlSize(.small)
                                .tint(onAccent)
                        } else if existing == nil {
                            Text("Create & Copy Link", bundle: .module)
                                .fontWeight(.semibold)
                                .foregroundStyle(canSave ? onAccent : Color.secondary)
                        } else {
                            Text("Save", bundle: .module)
                                .fontWeight(.semibold)
                                .foregroundStyle(canSave ? onAccent : Color.secondary)
                        }
                    }
                    .accessibilityLabel(
                        existing == nil
                            ? Text("Create & Copy Link", bundle: .module)
                            : Text("Save", bundle: .module)
                    )
                    .buttonStyle(.borderedProminent)
                    .keyboardShortcut(.defaultAction)
                    .disabled(!canSave)
                }
            }
            .onAppear {
                if existing == nil {
                    Task { @MainActor in
                        isNameFieldFocused = true
                    }
                }
            }
            .onDisappear {
                cleanupStagedSendFile(selectedFileURL)
            }
        }
    }

    private func pickFile() {
        pickerError = nil
        Task {
            do {
                if let url = try await platformBridge.pickSendFileURL() {
                    if selectedFileURL != url {
                        cleanupStagedSendFile(selectedFileURL)
                    }
                    selectedFileURL = url
                    if !hasManuallyEditedName {
                        name = url.lastPathComponent
                    }
                }
            } catch {
                pickerError = error.localizedDescription
            }
        }
    }

    private func cleanupStagedSendFile(_ fileURL: URL?) {
        guard let fileURL else { return }
        let stagingRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-send-staging", isDirectory: true)
            .standardizedFileURL
        let standardized = fileURL.standardizedFileURL
        guard standardized.path.hasPrefix(stagingRoot.path + "/") else { return }
        // Remove the per-upload UUID directory under `tmp/openvault-send-staging/`.
        let parentDir = standardized.deletingLastPathComponent()
        if parentDir.deletingLastPathComponent() == stagingRoot {
            try? FileManager.default.removeItem(at: parentDir)
        } else {
            try? FileManager.default.removeItem(at: standardized)
        }
    }

    private func submit() {
        let trimmedNotes = notes.trimmingCharacters(in: .whitespacesAndNewlines)
        let draft = SendDraftInput(
            type: sendType,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            notes: trimmedNotes.isEmpty ? nil : trimmedNotes,
            text: sendType == .text ? textContent : nil,
            textHidden: textHidden,
            fileName: selectedFileURL?.lastPathComponent ?? existing?.fileName,
            deletionDate: deletionDate,
            expirationDate: hasExpirationDate ? expirationDate : nil,
            maxAccessCount: hasMaxAccessCount ? maxAccessCount : nil,
            password: password.isEmpty ? nil : password,
            disabled: disabled,
            hideEmail: hideEmail
        )

        Task {
            do {
                if let existing {
                    _ = try await viewModel.updateSend(
                        accountID: accountID,
                        sendID: existing.id,
                        draft: draft
                    )
                } else {
                    let created = try await viewModel.createSend(
                        accountID: accountID,
                        draft: draft,
                        fileURL: selectedFileURL
                    )
                    if let shareLink = viewModel.shareURL(for: created, serverBaseURL: serverBaseURL) {
                        platformBridge.copyPlaintext(shareLink)
                    }
                }
                onDismiss()
            } catch {
                // Error surfaced via viewModel.errorMessage
            }
        }
    }
}
