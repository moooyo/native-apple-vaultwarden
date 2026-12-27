import SwiftUI
import UniformTypeIdentifiers
import VaultBase
import VaultCore

public enum SendFilterTab: String, CaseIterable, Identifiable {
    case all
    case text
    case file

    public var id: String { rawValue }

    var titleKey: LocalizedStringKey {
        switch self {
        case .all: "All"
        case .text: "Text"
        case .file: "File"
        }
    }
}

/// Cross-platform Bitwarden Send workspace aligned with `iPhone-Send`, `iPad-Send`, and `Mac-Send`.
public struct SendScreen: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.locale) private var locale
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private struct InspectedSendToken: Identifiable {
        let id: String
    }

    private let store: VaultStore
    private let newSendTrigger: Int
    @State private var filter: SendFilterTab = .all
    @State private var searchQuery = ""
    @State private var selectedSendID: String?
    @State private var inspectedPhoneSend: InspectedSendToken?
    #if !os(macOS)
    @State private var pendingEditAfterPhoneDetailDismiss: SendSummary?
    @State private var phoneDetailSendPendingDelete: SendSummary?
    #endif
    @State private var isPresentingNewSend = false
    @State private var editingSend: SendSummary?
    @State private var sendPendingDelete: SendSummary?
    @State private var copiedSendID: String?
    @State private var copyTrigger = 0
    @State private var copyTask: Task<Void, Never>?

    public init(store: VaultStore, newSendTrigger: Int = 0) {
        self.store = store
        self.newSendTrigger = newSendTrigger
    }

    private var filteredSends: [SendSummary] {
        let tokens = VaultStore.searchTokens(from: searchQuery)
        return store.sends.filter { send in
            switch filter {
            case .all: break
            case .text: if send.type != .text { return false }
            case .file: if send.type != .file { return false }
            }
            guard !tokens.isEmpty else { return true }
            return VaultStore.matchesText([send.name, send.notes, send.fileName], tokens: tokens)
        }
    }

    private func count(for tab: SendFilterTab) -> Int {
        switch tab {
        case .all: store.sends.count
        case .text: store.sends.count { $0.type == .text }
        case .file: store.sends.count { $0.type == .file }
        }
    }

    public var body: some View {
        Group {
            #if os(macOS)
            macSendSplit
            #else
            if horizontalSizeClass == .regular {
                padSendSplit
            } else {
                phoneSendList
            }
            #endif
        }
        .navigationTitle(Text("Send", bundle: .module))
        .sensoryFeedback(.impact(weight: .light), trigger: copyTrigger)
        .sheet(isPresented: $isPresentingNewSend) {
            SendEditSheet(store: store, existing: nil) { created in
                selectedSendID = created.id
                isPresentingNewSend = false
            } onCancel: {
                isPresentingNewSend = false
            }
        }
        .sheet(item: $editingSend) { send in
            SendEditSheet(store: store, existing: send) { updated in
                selectedSendID = updated.id
                editingSend = nil
            } onCancel: {
                editingSend = nil
            }
        }
        #if !os(macOS)
        .sheet(item: $inspectedPhoneSend, onDismiss: {
            phoneDetailSendPendingDelete = nil
            if let pendingEdit = pendingEditAfterPhoneDetailDismiss {
                pendingEditAfterPhoneDetailDismiss = nil
                editingSend = pendingEdit
            }
        }) { token in
            phoneSendDetailSheet(sendID: token.id)
        }
        #endif
        .alert(
            Text("Delete Send?", bundle: .module),
            isPresented: Binding(get: { sendPendingDelete != nil }, set: { if !$0 { sendPendingDelete = nil } })
        ) {
            Button(role: .cancel) { sendPendingDelete = nil } label: { Text("Cancel", bundle: .module) }
            if let send = sendPendingDelete {
                Button(role: .destructive) {
                    sendPendingDelete = nil
                    if inspectedPhoneSend?.id == send.id { inspectedPhoneSend = nil }
                    Task { await store.deleteSend(send) }
                } label: {
                    Text("Delete", bundle: .module)
                }
            }
        } message: {
            Text("The link will stop working immediately and recipients will no longer be able to open it.", bundle: .module)
        }
        .onChange(of: newSendTrigger) { _, _ in
            isPresentingNewSend = true
        }
        .onDisappear { copyTask?.cancel() }
    }

    // MARK: - iPhone (`iPhone-Send.dc.html`)

    #if !os(macOS)
    private var phoneSendList: some View {
        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayed = filteredSends
        let groupShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                if !store.sends.isEmpty {
                    filterChipsRow
                }

                if displayed.isEmpty {
                    sendEmptyStateView(trimmedQuery: trimmedQuery, showCreateButton: true)
                        .padding(.top, 48)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(displayed.enumerated()), id: \.element.id) { idx, send in
                            if idx > 0 { Divider().padding(.leading, 64) }
                            HStack(spacing: 10) {
                                Button {
                                    inspectedPhoneSend = InspectedSendToken(id: send.id)
                                } label: {
                                    sendListRow(send, isSelected: false, inlineBadge: true)
                                }
                                .buttonStyle(.plain)

                                if !send.isExpired && !send.disabled {
                                    Button {
                                        copySendLink(send, announce: true)
                                    } label: {
                                        Image(systemName: copiedSendID == send.id ? "checkmark" : "link")
                                            .font(.system(size: 16, weight: .semibold))
                                            .foregroundStyle(
                                                copiedSendID == send.id
                                                    ? VaultTokens.Colors.accessibleGreen(colorScheme: colorScheme)
                                                    : Color.accentColor
                                            )
                                            .frame(width: 40, height: 40)
                                            .background(VaultTokens.Colors.subtleFill, in: Circle())
                                            .frame(width: 44, height: 44)
                                            .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel(Text("Copy Link", bundle: .module))
                                }
                            }
                            .padding(.trailing, 8)
                            .contextMenu { sendContextMenu(send) }
                        }
                    }
                    .background(VaultTokens.Colors.cardBackground, in: groupShape)
                    .overlay {
                        if contrast == .increased {
                            groupShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                        }
                    }
                    .padding(.horizontal, 16)
                }
            }
            .padding(.top, 12)
            .padding(.bottom, 32)
        }
        .background(VaultTokens.Colors.groupedBackground)
        .searchable(text: $searchQuery, prompt: Text("Search Send", bundle: .module))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { isPresentingNewSend = true } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel(Text("New Send", bundle: .module))
            }
        }
    }

    @ViewBuilder
    private func phoneSendDetailSheet(sendID: String) -> some View {
        if let send = store.sends.first(where: { $0.id == sendID }) {
            let linkUnavailable = send.isExpired || send.disabled
            let actionCardShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
            NavigationStack {
                ScrollView {
                    VStack(spacing: 16) {
                        sendDetailBody(send, showHeader: false)

                        // Quick management actions: Disable/Re-enable and Remove Access Password
                        VStack(spacing: 0) {
                            Button {
                                Task { await store.toggleSendDisabled(send) }
                            } label: {
                                HStack(spacing: 12) {
                                    Image(systemName: send.disabled ? "play.circle" : "pause.circle")
                                        .foregroundStyle(Color.accentColor)
                                    Text(send.disabled ? "Re-enable Send" : "Disable Send", bundle: .module)
                                        .font(.body)
                                        .foregroundStyle(.primary)
                                    Spacer()
                                }
                                .padding(.horizontal, 16)
                                .frame(minHeight: 50)
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)

                            if send.hasPassword {
                                Divider().padding(.leading, 16)
                                Button(role: .destructive) {
                                    Task { await store.removeSendPassword(send) }
                                } label: {
                                    HStack(spacing: 12) {
                                        Image(systemName: "key.slash")
                                            .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                                        Text("Remove Access Password", bundle: .module)
                                            .font(.body)
                                            .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                                        Spacer()
                                    }
                                    .padding(.horizontal, 16)
                                    .frame(minHeight: 50)
                                    .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .background(VaultTokens.Colors.cardBackground, in: actionCardShape)
                        .overlay {
                            if contrast == .increased {
                                actionCardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                            }
                        }

                        HStack(spacing: 12) {
                            if !linkUnavailable, let url = URL(string: send.shareURL) {
                                ShareLink(item: url) {
                                    Label { Text("Share…", bundle: .module) } icon: { Image(systemName: "square.and.arrow.up") }
                                        .font(.body.weight(.semibold))
                                        .foregroundStyle(Color.accentColor)
                                        .frame(maxWidth: .infinity)
                                        .frame(height: 50)
                                        .background(VaultTokens.Colors.cardBackground, in: Capsule())
                                }
                                .buttonStyle(.plain)
                            }

                            Button(role: .destructive) {
                                phoneDetailSendPendingDelete = send
                            } label: {
                                Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
                                    .font(.body.weight(.semibold))
                                    .foregroundStyle(.red)
                                    .frame(maxWidth: .infinity)
                                    .frame(height: 50)
                                    .background(VaultTokens.Colors.cardBackground, in: Capsule())
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.top, 4)
                        .padding(.bottom, 12)
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 16)
                }
                .background(VaultTokens.Colors.groupedBackground)
                .navigationTitle(send.name)
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .cancellationAction) {
                        Button { inspectedPhoneSend = nil } label: {
                            Image(systemName: "xmark")
                        }
                        .accessibilityLabel(Text("Close", bundle: .module))
                    }
                    // Rule 6: standalone "Edit" text button in its own toolbar group (`iPhone-Send.dc.html`)
                    ToolbarItem(placement: .primaryAction) {
                        Button {
                            pendingEditAfterPhoneDetailDismiss = send
                            inspectedPhoneSend = nil
                        } label: {
                            Text("Edit", bundle: .module)
                        }
                    }
                }
                .alert(
                    Text("Delete Send?", bundle: .module),
                    isPresented: Binding(
                        get: { phoneDetailSendPendingDelete != nil },
                        set: { if !$0 { phoneDetailSendPendingDelete = nil } }
                    )
                ) {
                    Button(role: .cancel) { phoneDetailSendPendingDelete = nil } label: { Text("Cancel", bundle: .module) }
                    if let target = phoneDetailSendPendingDelete {
                        Button(role: .destructive) {
                            phoneDetailSendPendingDelete = nil
                            inspectedPhoneSend = nil
                            Task { await store.deleteSend(target) }
                        } label: {
                            Text("Delete", bundle: .module)
                        }
                    }
                } message: {
                    Text("The link will stop working immediately and recipients will no longer be able to open it.", bundle: .module)
                }
            }
            .presentationDetents([.large])
        } else {
            Color.clear
                .onAppear { inspectedPhoneSend = nil }
        }
    }

    // MARK: - iPad 2-Column Split (`iPad-Send.dc.html`)

    private var padSendSplit: some View {
        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayed = filteredSends
        let active = displayed.first(where: { $0.id == selectedSendID }) ?? displayed.first

        return HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                // Independent left-column header: "Send" 28pt Bold + trailing circular glass "+" (`iPad-Send.dc.html:20-22`)
                HStack(alignment: .center) {
                    Text("Send", bundle: .module)
                        .font(.title.bold())
                        .foregroundStyle(.primary)
                    Spacer()
                    Button { isPresentingNewSend = true } label: {
                        Image(systemName: "plus")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(.primary)
                            .frame(width: 40, height: 40)
                            .glassEffect(.regular.interactive(), in: Circle())
                            .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("New Send", bundle: .module))
                }
                .padding(.horizontal, 18)
                .padding(.top, 16)
                .padding(.bottom, 10)

                if !store.sends.isEmpty || !trimmedQuery.isEmpty {
                    HStack(spacing: 8) {
                        Image(systemName: "magnifyingglass")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                        TextField("", text: $searchQuery, prompt: Text("Search Send", bundle: .module))
                            .labelsHidden()
                            .textFieldStyle(.plain)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        if !searchQuery.isEmpty {
                            Button { searchQuery = "" } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                                    .frame(minWidth: VaultTokens.Spacing.minTouchTarget, minHeight: VaultTokens.Spacing.minTouchTarget)
                                    .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .accessibilityLabel(Text("Clear search", bundle: .module))
                        }
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                    .background(VaultTokens.Colors.subtleFill, in: Capsule())
                    .padding(.horizontal, 16)
                    .padding(.bottom, 10)

                    filterChipsRow
                        .padding(.bottom, 8)
                }

                if displayed.isEmpty {
                    sendEmptyStateView(trimmedQuery: trimmedQuery, showCreateButton: store.sends.isEmpty)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(displayed) { send in
                                Button {
                                    selectedSendID = send.id
                                } label: {
                                    sendListRow(send, isSelected: send.id == active?.id, inlineBadge: false)
                                        .background(
                                            send.id == active?.id ? Color.accentColor.opacity(0.14) : Color.clear,
                                            in: RoundedRectangle(cornerRadius: 16, style: .continuous)
                                        )
                                }
                                .buttonStyle(.plain)
                                .contextMenu { sendContextMenu(send) }
                            }
                        }
                        .padding(.horizontal, 8)
                    }
                }
            }
            .frame(width: 380)
            .background(VaultTokens.Colors.cardBackground)

            Divider()

            NavigationStack {
                if let active {
                    ScrollView {
                        sendDetailBody(active)
                            .frame(maxWidth: 540, alignment: .leading)
                            .padding(24)
                            .frame(maxWidth: .infinity)
                    }
                    .background(VaultTokens.Colors.groupedBackground)
                    .toolbar {
                        ToolbarItem(placement: .primaryAction) {
                            Button { editingSend = active } label: {
                                Text("Edit", bundle: .module)
                            }
                        }
                        ToolbarSpacer(.fixed, placement: .primaryAction)
                        ToolbarItemGroup(placement: .primaryAction) {
                            if !active.isExpired && !active.disabled, let url = URL(string: active.shareURL) {
                                ShareLink(item: url) {
                                    Image(systemName: "square.and.arrow.up")
                                }
                                .accessibilityLabel(Text("Share", bundle: .module))
                            }
                            Menu {
                                sendContextMenu(active)
                            } label: {
                                Image(systemName: "ellipsis")
                            }
                            .accessibilityLabel(Text("More Actions", bundle: .module))
                        }
                    }
                } else {
                    VStack {
                        Text("No Send Selected", bundle: .module)
                            .font(.title3.weight(.medium))
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(VaultTokens.Colors.groupedBackground)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .onAppear {
            if selectedSendID == nil { selectedSendID = displayed.first?.id }
        }
    }

    /// Filter chips with PURE WHITE label and PURE WHITE count on selected chip (`CHANGES-2026-12-18.md §8`).
    private var filterChipsRow: some View {
        let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
        return ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                ForEach(SendFilterTab.allCases) { tab in
                    let isSelected = filter == tab
                    Button {
                        filter = tab
                    } label: {
                        HStack(spacing: 6) {
                            Text(tab.titleKey, bundle: .module)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(isSelected ? onFill : Color.primary)
                            Text("\(count(for: tab))")
                                .font(.subheadline)
                                .monospacedDigit()
                                .foregroundStyle(isSelected ? onFill : Color.secondary)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                        .background(
                            isSelected ? Color.accentColor : VaultTokens.Colors.subtleFill,
                            in: Capsule()
                        )
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(isSelected ? .isSelected : [])
                }
            }
            .padding(.horizontal, 16)
        }
    }
    #endif

    // MARK: - macOS Split (`Mac-Send.dc.html`)

    #if os(macOS)
    private var macSendSplit: some View {
        let trimmedQuery = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let displayed = filteredSends
        let active = displayed.first(where: { $0.id == selectedSendID }) ?? displayed.first
        let displayedIDs = displayed.map(\.id)

        return Group {
            if store.sends.isEmpty && trimmedQuery.isEmpty {
                ContentUnavailableView {
                    Label { Text("No Sends", bundle: .module) } icon: { Image(systemName: "paperplane.fill") }
                } description: {
                    Text("Use Send to securely share text or files.", bundle: .module)
                } actions: {
                    Button { isPresentingNewSend = true } label: {
                        Label { Text("New Send", bundle: .module) } icon: { Image(systemName: "plus") }
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                HStack(spacing: 0) {
                    VStack(alignment: .leading, spacing: 8) {
                        // Full-width equal-segment filter bar (`Mac-Send.dc.html:69`)
                        HStack(spacing: 2) {
                            ForEach(SendFilterTab.allCases) { tab in
                                let selected = filter == tab
                                Button {
                                    filter = tab
                                } label: {
                                    Text(tab.titleKey, bundle: .module)
                                        .font(.system(size: 12, weight: selected ? .semibold : .regular))
                                        .foregroundStyle(selected ? .primary : .secondary)
                                        .frame(maxWidth: .infinity)
                                        .frame(height: 24)
                                        .background(
                                            selected ? VaultTokens.Colors.cardBackground : Color.clear,
                                            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        )
                                        .shadow(color: selected ? Color.black.opacity(colorScheme == .dark ? 0.25 : 0.08) : .clear, radius: 1.5, y: 0.5)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                            }
                        }
                        .padding(2)
                        .background(VaultTokens.Colors.subtleFill, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                        .padding(.horizontal, 12)
                        .padding(.top, 10)
                        .padding(.bottom, 4)

                        if displayed.isEmpty {
                            sendEmptyStateView(trimmedQuery: trimmedQuery, showCreateButton: false)
                                .frame(maxWidth: .infinity, maxHeight: .infinity)
                        } else {
                            List(displayed, selection: $selectedSendID) { send in
                                sendListRow(send, isSelected: send.id == selectedSendID)
                                    .listRowInsets(EdgeInsets(top: 1, leading: 6, bottom: 1, trailing: 6))
                                    .listRowSeparator(.hidden)
                                    .tag(send.id)
                                    .contextMenu { sendContextMenu(send) }
                            }
                            .listStyle(.inset)
                            .scrollContentBackground(.hidden)
                        }
                    }
                    .frame(width: 300)

                    Divider()

                    if let active {
                        ScrollView {
                            sendDetailBody(active)
                                .frame(maxWidth: 560, alignment: .leading)
                                .padding(.top, 32)
                                .padding(.horizontal, 40)
                                .padding(.bottom, 32)
                                .frame(maxWidth: .infinity)
                        }
                    } else {
                        ContentUnavailableView {
                            Label { Text("No Send Selected", bundle: .module) } icon: { Image(systemName: "paperplane") }
                        }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    }
                }
            }
        }
        .background(VaultTokens.Colors.groupedBackground)
        .searchable(text: $searchQuery, placement: .toolbar, prompt: Text("Search Send", bundle: .module))
        .toolbar {
            ToolbarSpacer(.flexible, placement: .primaryAction)
            ToolbarItem(placement: .primaryAction) {
                Button { isPresentingNewSend = true } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel(Text("New Send", bundle: .module))
                .help(Text("New Send", bundle: .module))
            }
            if let active {
                ToolbarSpacer(.fixed, placement: .primaryAction)
                ToolbarItemGroup(placement: .primaryAction) {
                    Button { editingSend = active } label: {
                        Image(systemName: "pencil")
                    }
                    .accessibilityLabel(Text("Edit Send", bundle: .module))
                    .help(Text("Edit Send", bundle: .module))

                    Button { sendPendingDelete = active } label: {
                        Image(systemName: "trash")
                    }
                    .accessibilityLabel(Text("Delete Send", bundle: .module))
                    .help(Text("Delete Send", bundle: .module))

                    Menu {
                        sendContextMenu(active)
                    } label: {
                        Image(systemName: "ellipsis")
                    }
                    .menuIndicator(.hidden)
                    .accessibilityLabel(Text("More Actions", bundle: .module))
                    .help(Text("More Actions", bundle: .module))
                }
            }
        }
        .onAppear {
            if selectedSendID == nil || !displayedIDs.contains(selectedSendID ?? "") {
                selectedSendID = displayed.first?.id
            }
        }
        .onChange(of: displayedIDs) { _, ids in
            if let current = selectedSendID, ids.contains(current) { return }
            selectedSendID = ids.first
        }
    }
    #endif

    // MARK: - Shared Empty States, List Row & Detail Body

    @ViewBuilder
    private func sendEmptyStateView(trimmedQuery: String, showCreateButton: Bool) -> some View {
        if !trimmedQuery.isEmpty {
            ContentUnavailableView.search(text: trimmedQuery)
        } else if filter != .all && !store.sends.isEmpty {
            ContentUnavailableView {
                Label { Text("No Matching Sends", bundle: .module) } icon: { Image(systemName: "line.3.horizontal.decrease.circle") }
            } description: {
                Text("No Sends match the selected filter.", bundle: .module)
            } actions: {
                Button { filter = .all } label: {
                    Text("Show All", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
            }
        } else {
            ContentUnavailableView {
                Label { Text("No Sends", bundle: .module) } icon: { Image(systemName: "paperplane.fill") }
            } description: {
                Text("Use Send to securely share text or files.", bundle: .module)
            } actions: {
                if showCreateButton {
                    Button { isPresentingNewSend = true } label: {
                        Text("New Send", bundle: .module)
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                }
            }
        }
    }

    private func sendListRow(_ send: SendSummary, isSelected: Bool, inlineBadge: Bool = false) -> some View {
        #if os(macOS)
        let macSelected = isSelected
        let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
        let primaryColor: Color = isSelected ? onFill : .primary
        let secondaryColor: Color = isSelected ? onFill.opacity(0.85) : .secondary
        #else
        let macSelected = false
        let onFill = Color.white
        let primaryColor: Color = .primary
        let secondaryColor: Color = .secondary
        #endif
        let accessibleOrange = VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme)

        return HStack(spacing: 12) {
            #if os(macOS)
            let tileSize: CGFloat = 30
            #else
            let tileSize: CGFloat = 38
            #endif
            let tileShape = RoundedRectangle(cornerRadius: tileSize * VaultTokens.tileCornerFraction, style: .continuous)
            Image(systemName: send.type == .file ? "doc.fill" : "text.alignleft")
                .font(.system(size: tileSize * 0.44, weight: .semibold))
                .foregroundStyle(macSelected ? onFill : Color.secondary)
                .frame(width: tileSize, height: tileSize)
                .background(
                    macSelected ? onFill.opacity(0.18) : VaultTokens.Colors.subtleFill,
                    in: tileShape
                )
                .overlay {
                    if !macSelected && colorScheme == .dark {
                        tileShape.strokeBorder(Color.white.opacity(0.16), lineWidth: 1)
                    }
                }

            VStack(alignment: .leading, spacing: 3) {
                Text(send.name)
                    #if os(macOS)
                    .font(VaultTokens.Typography.macBodySemibold)
                    #else
                    .font(.body)
                    #endif
                    .foregroundStyle(primaryColor)
                    .lineLimit(1)
                sendSubtitleText(send)
                    #if os(macOS)
                    .font(VaultTokens.Typography.macSubheadline)
                    #else
                    .font(.subheadline)
                    #endif
                    .foregroundStyle(secondaryColor)
                    .lineLimit(1)
                if inlineBadge {
                    if send.isExpired {
                        StatusPillBadge(text: Text("Expired", bundle: .module), tint: accessibleOrange)
                    } else if send.disabled {
                        StatusPillBadge(text: Text("Disabled", bundle: .module), tint: accessibleOrange)
                    } else if send.hasPassword {
                        StatusPillBadge(text: Text("Password Protected", bundle: .module), tint: .secondary)
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)

            if !inlineBadge {
                if send.isExpired {
                    if macSelected {
                        Text("Expired", bundle: .module)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(onFill)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(onFill.opacity(0.18), in: Capsule())
                    } else {
                        StatusPillBadge(text: Text("Expired", bundle: .module), tint: accessibleOrange)
                    }
                } else if send.disabled {
                    if macSelected {
                        Text("Disabled", bundle: .module)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(onFill)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(onFill.opacity(0.18), in: Capsule())
                    } else {
                        StatusPillBadge(text: Text("Disabled", bundle: .module), tint: accessibleOrange)
                    }
                } else if send.hasPassword {
                    if macSelected {
                        Text("Password Protected", bundle: .module)
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(onFill)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 3)
                            .background(onFill.opacity(0.18), in: Capsule())
                    } else {
                        StatusPillBadge(text: Text("Password Protected", bundle: .module), tint: .secondary)
                    }
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        #if os(macOS)
        .frame(minHeight: 56)
        #else
        .frame(minHeight: inlineBadge ? 72 : 60)
        #endif
        .contentShape(Rectangle())
    }

    @ViewBuilder
    private func sendDetailBody(_ send: SendSummary, showHeader: Bool = true) -> some View {
        let cardShape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)
        let linkUnavailable = send.isExpired || send.disabled

        VStack(alignment: .leading, spacing: 16) {
            if showHeader {
                let headerTileShape = RoundedRectangle(cornerRadius: 56 * VaultTokens.tileCornerFraction, style: .continuous)
                HStack(spacing: 14) {
                    Image(systemName: send.type == .file ? "doc.fill" : "text.alignleft")
                        .font(.system(size: 24, weight: .semibold))
                        #if os(macOS)
                        .foregroundStyle(Color.secondary)
                        #else
                        .foregroundStyle(Color.accentColor)
                        #endif
                        .frame(width: 56, height: 56)
                        .background(VaultTokens.Colors.subtleFill, in: headerTileShape)
                        .overlay {
                            if colorScheme == .dark {
                                headerTileShape.strokeBorder(Color.white.opacity(0.18), lineWidth: 1)
                            }
                        }
                    VStack(alignment: .leading, spacing: 2) {
                        Text(send.name)
                            #if os(macOS)
                            .font(VaultTokens.Typography.macDetailTitle)
                            #else
                            .font(.title2.weight(.bold))
                            #endif
                        Text(send.type == .file ? "File Send" : "Text Send", bundle: .module)
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }
            }

            if send.isExpired {
                StatusNoticeBannerView(message: String(localized: "This Send has expired. Recipients will see it as unavailable.", bundle: .module))
            } else if send.disabled {
                StatusNoticeBannerView(message: String(localized: "This Send is disabled. The link is temporarily unavailable.", bundle: .module))
            }

            // Share Link card
            VStack(spacing: 0) {
                Button {
                    copySendLink(send)
                } label: {
                    HStack(spacing: 12) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Share Link", bundle: .module)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Text(send.shareURL)
                                .font(.system(.subheadline, design: .monospaced))
                                .foregroundStyle(linkUnavailable ? Color.secondary : Color.accentColor)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .privacySensitive()
                        }
                        Spacer(minLength: 8)
                        InlineCopyBadge(
                            isPresented: Binding(
                                get: { copiedSendID == send.id },
                                set: { if !$0 && copiedSendID == send.id { copiedSendID = nil } }
                            ),
                            trigger: copyTrigger
                        )
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .disabled(linkUnavailable)
                .opacity(linkUnavailable ? 0.6 : 1)

                #if os(macOS)
                Divider().padding(.horizontal, 12)
                HStack(spacing: 10) {
                    if !linkUnavailable, let url = URL(string: send.shareURL) {
                        Button { copySendLink(send) } label: {
                            Label { Text("Copy Link", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
                        }
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)

                        ShareLink(item: url) {
                            Label { Text("Share…", bundle: .module) } icon: { Image(systemName: "square.and.arrow.up") }
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                    }

                    Button {
                        Task { await store.toggleSendDisabled(send) }
                    } label: {
                        Label {
                            Text(send.disabled ? "Re-enable" : "Disable", bundle: .module)
                        } icon: {
                            Image(systemName: send.disabled ? "play.circle" : "pause.circle")
                        }
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)

                    if send.hasPassword {
                        Button {
                            Task { await store.removeSendPassword(send) }
                        } label: {
                            Label { Text("Remove Password", bundle: .module) } icon: { Image(systemName: "key.slash") }
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                    }

                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                #else
                if send.type == .text, let text = send.text, !text.isEmpty {
                    Divider().padding(.leading, 16)
                    Button {
                        store.copyPlaintext(text, label: String(localized: "Text", bundle: .module), isSensitive: true)
                    } label: {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Text", bundle: .module).font(.footnote).foregroundStyle(.secondary)
                            Text(text)
                                .font(.body)
                                .foregroundStyle(.primary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .privacySensitive()
                        }
                        .padding(.horizontal, 16)
                        .padding(.vertical, 12)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                } else if send.type == .file, let fileName = send.fileName, !fileName.isEmpty {
                    Divider().padding(.leading, 16)
                    VStack(alignment: .leading, spacing: 3) {
                        Text("File", bundle: .module).font(.footnote).foregroundStyle(.secondary)
                        let fileLine = send.fileSizeName.map { "\(fileName) · \($0)" } ?? fileName
                        Text(fileLine).font(.body).foregroundStyle(.primary)
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                }
                #endif
            }
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            #if os(macOS)
            .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
            #else
            .overlay {
                if contrast == .increased {
                    cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
            }
            #endif

            // Metadata card (`Mac-Send.dc.html:45-56`: on macOS, Text/File sits as the first row inside the metadata card)
            VStack(spacing: 0) {
                #if os(macOS)
                if send.type == .file, let fileName = send.fileName, !fileName.isEmpty {
                    let fileLine = send.fileSizeName.map { "\(fileName) · \($0)" } ?? fileName
                    sendMetaRow("File", value: Text(fileLine))
                    Divider().padding(.horizontal, 12)
                } else if let text = send.text, !text.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Text("Text", bundle: .module)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button {
                                store.copyPlaintext(text, label: String(localized: "Text", bundle: .module), isSensitive: true)
                            } label: {
                                Label { Text("Copy", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
                                    .font(VaultTokens.Typography.macFootnote.weight(.medium))
                            }
                            .buttonStyle(.bordered)
                            .buttonBorderShape(.capsule)
                            .controlSize(.small)
                        }
                        Text(text)
                            .font(VaultTokens.Typography.macBody)
                            .foregroundStyle(.primary)
                            .multilineTextAlignment(.leading)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .textSelection(.enabled)
                            .privacySensitive()
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 12)
                    Divider().padding(.horizontal, 12)
                }
                #endif

                sendMetaRow("Deletion Date", value: Text(send.deletionDate.formatted(date: .abbreviated, time: .shortened)))
                sendCardDivider
                sendMetaRow(
                    "Expiration Date",
                    value: send.expirationDate.map { Text($0.formatted(date: .abbreviated, time: .shortened)) }
                        ?? Text("Never", bundle: .module)
                )
                sendCardDivider
                sendMetaRow(
                    "Access Count",
                    value: Text(send.maxAccessCount.map { "\(send.accessCount)/\($0)" } ?? "\(send.accessCount)")
                )
                sendCardDivider
                sendMetaRow(
                    "Access Password",
                    value: Text(send.hasPassword ? "Set" : "Not Set", bundle: .module)
                )
                sendCardDivider
                sendMetaRow(
                    "My Email",
                    value: Text(send.hideEmail ? "Hidden from recipients" : "Shown to recipients", bundle: .module)
                )
                if send.type == .text {
                    sendCardDivider
                    sendMetaRow(
                        "Display",
                        value: Text(send.textHidden ? "Recipients must tap to reveal" : "Shown directly", bundle: .module)
                    )
                }
            }
            .background(VaultTokens.Colors.cardBackground, in: cardShape)
            #if os(macOS)
            .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
            #else
            .overlay {
                if contrast == .increased {
                    cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                }
            }
            #endif

            if let notes = send.notes, !notes.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Private Notes", bundle: .module).font(.footnote).foregroundStyle(.secondary)
                    Text(notes)
                        .font(.body)
                        .textSelection(.enabled)
                        .privacySensitive()
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
                #if os(macOS)
                .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
                #endif
            }
        }
    }

    @ViewBuilder
    private var sendCardDivider: some View {
        #if os(macOS)
        Divider().padding(.horizontal, 12)
        #else
        Divider().padding(.leading, 16)
        #endif
    }

    private func sendMetaRow(_ key: LocalizedStringKey, value: Text) -> some View {
        HStack {
            Text(key, bundle: .module)
                #if os(macOS)
                .font(VaultTokens.Typography.macBody)
                .foregroundStyle(.secondary)
                #else
                .font(.body)
                .foregroundStyle(.primary)
                #endif
            Spacer()
            value
                #if os(macOS)
                .font(VaultTokens.Typography.macBody)
                .foregroundStyle(.primary)
                #else
                .font(.body)
                .foregroundStyle(.secondary)
                #endif
                .monospacedDigit()
        }
        .padding(.horizontal, 16)
        #if os(macOS)
        .frame(minHeight: 40)
        #else
        .frame(minHeight: 48)
        #endif
    }

    @ViewBuilder
    private func sendContextMenu(_ send: SendSummary) -> some View {
        if !send.isExpired && !send.disabled {
            Button { copySendLink(send, showToast: true) } label: {
                Label { Text("Copy Link", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
            }
        }
        Button { editingSend = send } label: {
            Label { Text("Edit", bundle: .module) } icon: { Image(systemName: "pencil") }
        }
        if send.hasPassword {
            Button {
                Task { await store.removeSendPassword(send) }
            } label: {
                Label { Text("Remove Access Password", bundle: .module) } icon: { Image(systemName: "key.slash") }
            }
        }
        Button {
            Task { await store.toggleSendDisabled(send) }
        } label: {
            Label {
                Text(send.disabled ? "Re-enable" : "Disable", bundle: .module)
            } icon: {
                Image(systemName: send.disabled ? "play.circle" : "pause.circle")
            }
        }
        Divider()
        Button(role: .destructive) { sendPendingDelete = send } label: {
            Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
        }
    }

    private func sendSubtitleText(_ send: SendSummary) -> Text {
        let relative = send.deletionDate.formatted(.relative(presentation: .named).locale(locale))
        let delText = Text("Deletes \(relative)", bundle: .module)
        let statusText: Text
        if send.isExpired {
            statusText = Text("Link expired", bundle: .module)
        } else if send.disabled {
            statusText = Text("Link disabled", bundle: .module)
        } else if let max = send.maxAccessCount {
            statusText = Text("Accessed \(send.accessCount)/\(max)", bundle: .module)
        } else {
            statusText = Text("Accessed \(send.accessCount)", bundle: .module)
        }
        return Text("\(delText) · \(statusText)")
    }

    private func copySendLink(_ send: SendSummary, showToast: Bool = false, announce: Bool = false) {
        VaultClipboard.shared.copySecret(send.shareURL, lifetime: store.clipboardLifetime)
        copyTrigger &+= 1
        copiedSendID = send.id
        if showToast {
            store.toastCoordinator.show(message: String(localized: "Link copied", bundle: .module))
        } else if announce {
            VaultAccessibility.announce("Link copied", bundle: .module, locale: locale)
        }
        copyTask?.cancel()
        copyTask = Task {
            try? await Task.sleep(for: VaultMotion.copyBadgeDuration)
            guard !Task.isCancelled else { return }
            if copiedSendID == send.id { copiedSendID = nil }
        }
    }
}

// MARK: - New / Edit Send Sheet (`iPhone-SendNew`, `Mac-SendNew`)

public struct SendEditSheet: View {
    private static let maxFileBytes: Int64 = 100 * 1024 * 1024

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase

    private let store: VaultStore
    private let existing: SendSummary?
    private let onSaved: (SendSummary) -> Void
    private let onCancel: () -> Void

    private let initialType: SendType
    private let initialName: String
    private let initialText: String
    private let initialTextHidden: Bool
    private let initialDeletionPresetDays: Int
    private let initialCustomDeletionDate: Date
    private let initialHasExpiration: Bool
    private let initialExpirationDate: Date
    private let initialMaxAccessCountText: String
    private let initialHideEmail: Bool
    private let initialNotes: String
    private let initialDisabled: Bool

    @State private var type: SendType
    @State private var name: String
    @State private var text: String
    @State private var textHidden: Bool
    @State private var selectedFileURL: URL?
    @State private var selectedFileByteCount: Int64?
    @State private var fileName: String
    @State private var deletionPresetDays: Int = 7
    @State private var customDeletionDate: Date
    @State private var minDeletionPickerDate: Date
    @State private var hasExpiration = false
    @State private var expirationDate: Date
    @State private var minExpirationPickerDate: Date
    @State private var maxAccessCountText: String
    @State private var password: String = ""
    @State private var existingHasPassword: Bool
    @State private var isRemovingPassword = false
    @State private var isDisabled: Bool
    @State private var hideEmail: Bool
    @State private var notes: String
    @State private var isPickingFile = false
    @State private var isSaving = false
    @State private var showDiscardAlert = false
    @State private var errorMessage: String?

    public init(
        store: VaultStore,
        existing: SendSummary?,
        onSaved: @escaping (SendSummary) -> Void,
        onCancel: @escaping () -> Void
    ) {
        self.store = store
        self.existing = existing
        self.onSaved = onSaved
        self.onCancel = onCancel
        let now = Date()
        let initialDeletion = existing?.deletionDate ?? now.addingTimeInterval(7 * 86_400)
        let defaultExpiration = min(now.addingTimeInterval(86_400), initialDeletion)
        let initialExpiration = existing?.expirationDate ?? defaultExpiration
        let initialType = existing?.type ?? .text
        let initialName = existing?.name ?? ""
        let initialText = existing?.text ?? ""
        let initialTextHidden = existing?.textHidden ?? true
        let initialPreset = existing == nil ? 7 : -1
        let initialHasExp = existing?.expirationDate != nil
        let initialMaxAccess = existing?.maxAccessCount.map(String.init) ?? ""
        let initialHideEmail = existing?.hideEmail ?? true
        let initialNotes = existing?.notes ?? ""
        let initialDisabled = existing?.disabled ?? false

        self.initialType = initialType
        self.initialName = initialName
        self.initialText = initialText
        self.initialTextHidden = initialTextHidden
        self.initialDeletionPresetDays = initialPreset
        self.initialCustomDeletionDate = initialDeletion
        self.initialHasExpiration = initialHasExp
        self.initialExpirationDate = initialExpiration
        self.initialMaxAccessCountText = initialMaxAccess
        self.initialHideEmail = initialHideEmail
        self.initialNotes = initialNotes
        self.initialDisabled = initialDisabled

        self._type = State(initialValue: initialType)
        self._name = State(initialValue: initialName)
        self._text = State(initialValue: initialText)
        self._textHidden = State(initialValue: initialTextHidden)
        self._fileName = State(initialValue: existing?.fileName ?? "")
        self._deletionPresetDays = State(initialValue: initialPreset)
        self._customDeletionDate = State(initialValue: initialDeletion)
        self._minDeletionPickerDate = State(initialValue: min(now, initialDeletion))
        self._hasExpiration = State(initialValue: initialHasExp)
        self._expirationDate = State(initialValue: initialExpiration)
        self._minExpirationPickerDate = State(initialValue: min(now, initialExpiration))
        self._maxAccessCountText = State(initialValue: initialMaxAccess)
        self._existingHasPassword = State(initialValue: existing?.hasPassword ?? false)
        self._isDisabled = State(initialValue: initialDisabled)
        self._hideEmail = State(initialValue: initialHideEmail)
        self._notes = State(initialValue: initialNotes)
    }

    private var hasUnsavedChanges: Bool {
        type != initialType
            || name != initialName
            || text != initialText
            || textHidden != initialTextHidden
            || selectedFileURL != nil
            || deletionPresetDays != initialDeletionPresetDays
            || (deletionPresetDays == -1 && abs(customDeletionDate.timeIntervalSince(initialCustomDeletionDate)) > 1)
            || hasExpiration != initialHasExpiration
            || (hasExpiration && abs(expirationDate.timeIntervalSince(initialExpirationDate)) > 1)
            || maxAccessCountText != initialMaxAccessCountText
            || !password.isEmpty
            || isDisabled != initialDisabled
            || hideEmail != initialHideEmail
            || notes != initialNotes
    }

    private var canSave: Bool {
        guard !isSaving, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        if existing == nil && type == .file { return selectedFileURL != nil }
        if type == .text { return !text.isEmpty }
        return true
    }

    private var expirationPickerRange: ClosedRange<Date> {
        let upper = resolvedDeletionDate()
        let lower = min(minExpirationPickerDate, upper)
        return lower...upper
    }

    private var formattedFileDisplay: String {
        if fileName.isEmpty {
            return String(localized: "No file selected", bundle: .module)
        }
        if let bytes = selectedFileByteCount {
            let sizeStr = ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
            return "\(fileName) · \(sizeStr)"
        }
        if let existingSize = existing?.fileSizeName, !existingSize.isEmpty {
            return "\(fileName) · \(existingSize)"
        }
        return fileName
    }

    private var passwordPlaceholderKey: LocalizedStringKey {
        existingHasPassword ? "Leave blank to keep current" : "Optional"
    }

    public var body: some View {
        Group {
            #if os(macOS)
            macSendEditBody
            #else
            iosSendEditBody
            #endif
        }
        .interactiveDismissDisabled(hasUnsavedChanges || isSaving)
        .alert(Text("Discard Changes?", bundle: .module), isPresented: $showDiscardAlert) {
            Button(role: .cancel) {} label: { Text("Keep Editing", bundle: .module) }
            Button(role: .destructive) {
                clearSensitiveFields()
                onCancel()
            } label: {
                Text("Discard", bundle: .module)
            }
        } message: {
            Text("Your unsaved changes will be lost.", bundle: .module)
        }
        .fileImporter(isPresented: $isPickingFile, allowedContentTypes: [.item]) { result in
            switch result {
            case .success(let url):
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                do {
                    let values = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey])
                    if values.isRegularFile == false {
                        errorMessage = String(localized: "Only regular files can be sent.", bundle: .module)
                        return
                    }
                    let byteCount = Int64(values.fileSize ?? 0)
                    if byteCount > Self.maxFileBytes {
                        errorMessage = String(localized: "File exceeds the 100 MB limit.", bundle: .module)
                        return
                    }
                    errorMessage = nil
                    selectedFileURL = url
                    selectedFileByteCount = byteCount > 0 ? byteCount : nil
                    fileName = url.lastPathComponent
                    if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        name = url.lastPathComponent
                    }
                } catch {
                    errorMessage = VaultCoreError.map(error).localizedDescription
                }
            case .failure(let error):
                errorMessage = VaultCoreError.map(error).localizedDescription
            }
        }
        .onChange(of: deletionPresetDays) { _, _ in
            clampExpirationDate()
        }
        .onChange(of: customDeletionDate) { _, _ in
            clampExpirationDate()
        }
        .onChange(of: hasExpiration) { _, enabled in
            if enabled {
                clampExpirationDate()
            }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .background {
                password = ""
            }
        }
        .onDisappear {
            clearSensitiveFields()
        }
    }

    private func clampExpirationDate() {
        let upper = resolvedDeletionDate()
        if expirationDate > upper {
            expirationDate = upper
        }
        if minExpirationPickerDate > upper {
            minExpirationPickerDate = upper
        }
    }

    private func clearSensitiveFields() {
        password = ""
        text = ""
        notes = ""
    }

    private func handleCancel() {
        guard !isSaving else { return }
        if hasUnsavedChanges {
            showDiscardAlert = true
        } else {
            clearSensitiveFields()
            onCancel()
        }
    }

    private func removeExistingPassword() async {
        guard let existing, existingHasPassword, !isRemovingPassword else { return }
        isRemovingPassword = true
        errorMessage = nil
        defer { isRemovingPassword = false }
        await store.removeSendPassword(existing)
        if store.sends.first(where: { $0.id == existing.id })?.hasPassword == false {
            existingHasPassword = false
            password = ""
        }
    }

    #if os(macOS)
    private var macSendEditBody: some View {
        let cardShape = RoundedRectangle(cornerRadius: VaultTokens.detailCardCornerRadius, style: .continuous)

        return VStack(spacing: 0) {
            // Header: "New Send" + right-aligned segmented picker (`Mac-SendNew.dc.html:17-22`)
            HStack {
                Text(existing == nil ? "New Send" : "Edit Send", bundle: .module)
                    .font(.system(size: 16, weight: .bold))
                Spacer()
                if existing == nil {
                    Picker("", selection: $type) {
                        Text("Text", bundle: .module).tag(SendType.text)
                        Text("File", bundle: .module).tag(SendType.file)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .fixedSize()
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 18)
            .padding(.bottom, 12)

            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if let errorMessage {
                        ErrorBannerView(message: errorMessage, isInline: true)
                    }

                    // Card 1: Name + Text / File
                    VStack(spacing: 0) {
                        HStack(spacing: 12) {
                            Text("Name", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                                .frame(width: 112, alignment: .leading)
                            TextField("", text: $name)
                                .labelsHidden()
                                .textFieldStyle(.plain)
                                .macPlaceholder(when: name.isEmpty) {
                                    Text("Only visible to you", bundle: .module).font(VaultTokens.Typography.macBody)
                                }
                                .accessibilityLabel(Text("Name", bundle: .module))
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 36)

                        Divider().padding(.horizontal, 12)

                        if type == .text {
                            HStack(alignment: .top, spacing: 12) {
                                Text("Text", bundle: .module)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.primary)
                                    .frame(width: 112, alignment: .leading)
                                    .padding(.top, 2)
                                TextField("", text: $text, axis: .vertical)
                                    .labelsHidden()
                                    .textFieldStyle(.plain)
                                    .lineLimit(3...5)
                                    .macPlaceholder(when: text.isEmpty, alignment: .topLeading, singleLine: false) {
                                        Text("Text to share", bundle: .module).font(VaultTokens.Typography.macBody)
                                    }
                                    .accessibilityLabel(Text("Text", bundle: .module))
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)

                            Divider().padding(.horizontal, 12)

                            HStack {
                                Toggle(isOn: $textHidden) {
                                    Text("Hide text by default", bundle: .module)
                                        .font(VaultTokens.Typography.macBody)
                                        .foregroundStyle(.primary)
                                }
                                .toggleStyle(.checkbox)
                                Spacer()
                            }
                            .padding(.horizontal, 12)
                            .frame(height: 34)
                        } else {
                            HStack(spacing: 12) {
                                Text("File", bundle: .module)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.primary)
                                    .frame(width: 112, alignment: .leading)
                                Text(formattedFileDisplay)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(fileName.isEmpty ? .secondary : .primary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                if existing == nil {
                                    Button { isPickingFile = true } label: {
                                        Text(fileName.isEmpty ? "Choose File…" : "Choose Another File", bundle: .module)
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.small)
                                }
                            }
                            .padding(.horizontal, 12)
                            .frame(height: 36)
                        }
                    }
                    .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

                    if type == .file && existing == nil {
                        Text("Maximum file size: 100 MB", bundle: .module)
                            .font(VaultTokens.Typography.macFootnote)
                            .foregroundStyle(.secondary)
                            .padding(.horizontal, 4)
                    }

                    // Card 2: Validity (`Mac-SendNew.dc.html` compact card without external section header)
                    VStack(spacing: 0) {
                        HStack {
                            Text("Deletion Date", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                            Spacer()
                            Picker("", selection: $deletionPresetDays) {
                                Text("1 hour", bundle: .module).tag(0)
                                Text("1 day", bundle: .module).tag(1)
                                Text("2 days", bundle: .module).tag(2)
                                Text("3 days", bundle: .module).tag(3)
                                Text("7 days", bundle: .module).tag(7)
                                Text("30 days", bundle: .module).tag(30)
                                Text("Custom…", bundle: .module).tag(-1)
                            }
                            .labelsHidden()
                            .fixedSize()
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 36)

                        if deletionPresetDays == -1 {
                            Divider().padding(.horizontal, 12)
                            DatePicker(
                                String(localized: "Delete On", bundle: .module),
                                selection: $customDeletionDate,
                                in: minDeletionPickerDate...
                            )
                            .font(VaultTokens.Typography.macBody)
                            .padding(.horizontal, 12)
                            .frame(height: 36)
                        }

                        Divider().padding(.horizontal, 12)

                        HStack {
                            Text("Expiration Date", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                            Spacer()
                            Toggle("", isOn: $hasExpiration)
                                .labelsHidden()
                                .toggleStyle(.switch)
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 36)

                        if hasExpiration {
                            Divider().padding(.horizontal, 12)
                            DatePicker(
                                String(localized: "Expires On", bundle: .module),
                                selection: $expirationDate,
                                in: expirationPickerRange
                            )
                            .font(VaultTokens.Typography.macBody)
                            .padding(.horizontal, 12)
                            .frame(height: 36)
                        }
                    }
                    .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

                    Text("Expired Sends stop opening; deleted Sends are permanently removed from the server.", bundle: .module)
                        .font(VaultTokens.Typography.macFootnote)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)

                    // Card 3: Access
                    VStack(spacing: 0) {
                        HStack(spacing: 12) {
                            Text("Max Views", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                            Spacer()
                            TextField("", text: $maxAccessCountText)
                                .labelsHidden()
                                .textFieldStyle(.plain)
                                .multilineTextAlignment(.trailing)
                                .macPlaceholder(when: maxAccessCountText.isEmpty, alignment: .trailing) {
                                    Text("Unlimited", bundle: .module).font(VaultTokens.Typography.macBody)
                                }
                                .accessibilityLabel(Text("Max Views", bundle: .module))
                                .frame(width: 220)
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 36)

                        Divider().padding(.horizontal, 12)

                        HStack(spacing: 12) {
                            Text("Access Password", bundle: .module)
                                .font(VaultTokens.Typography.macBody)
                                .foregroundStyle(.primary)
                            Spacer()
                            SecureField("", text: $password)
                                .labelsHidden()
                                .textFieldStyle(.plain)
                                .multilineTextAlignment(.trailing)
                                .disablePasswordAutoFill()
                                .privacySensitive()
                                .macPlaceholder(when: password.isEmpty, alignment: .trailing) {
                                    Text(passwordPlaceholderKey, bundle: .module).font(VaultTokens.Typography.macBody)
                                }
                                .accessibilityLabel(Text("Access Password", bundle: .module))
                                .frame(width: 220)
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 36)

                        if existing != nil && existingHasPassword {
                            Divider().padding(.horizontal, 12)
                            HStack {
                                Text("Current password is set", bundle: .module)
                                    .font(VaultTokens.Typography.macFootnote)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button {
                                    Task { await removeExistingPassword() }
                                } label: {
                                    Text("Remove Access Password", bundle: .module)
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                                .disabled(isRemovingPassword || isSaving)
                            }
                            .padding(.horizontal, 12)
                            .frame(height: 36)
                        }

                        Divider().padding(.horizontal, 12)

                        HStack {
                            Toggle(isOn: $hideEmail) {
                                Text("Hide my email", bundle: .module)
                                    .font(VaultTokens.Typography.macBody)
                                    .foregroundStyle(.primary)
                            }
                            .toggleStyle(.checkbox)
                            Spacer()
                        }
                        .padding(.horizontal, 12)
                        .frame(height: 34)

                        if existing != nil {
                            Divider().padding(.horizontal, 12)
                            HStack {
                                Toggle(isOn: $isDisabled) {
                                    Text("Disable Send", bundle: .module)
                                        .font(VaultTokens.Typography.macBody)
                                        .foregroundStyle(.primary)
                                }
                                .toggleStyle(.checkbox)
                                Spacer()
                            }
                            .padding(.horizontal, 12)
                            .frame(height: 34)
                        }
                    }
                    .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))

                    // Card 4: Private Notes (label inside card, fits cleanly in 600×616 without clipping)
                    HStack(alignment: .top, spacing: 12) {
                        Text("Private Notes", bundle: .module)
                            .font(VaultTokens.Typography.macBody)
                            .foregroundStyle(.primary)
                            .frame(width: 112, alignment: .leading)
                            .padding(.top, 2)
                        TextEditor(text: $notes)
                            .scrollContentBackground(.hidden)
                            .font(VaultTokens.Typography.macBody)
                            .frame(minHeight: 38, maxHeight: 54)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(VaultTokens.Colors.cardBackground, in: cardShape)
                    .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: 0.5))
                }
                .padding(.horizontal, 20)
                .padding(.bottom, 12)
            }

            Divider()

            // Footer: [Cancel] [Create and Copy Link] (`Mac-SendNew.dc.html:71-75`)
            HStack {
                Spacer()
                Button(role: .cancel, action: handleCancel) {
                    Text("Cancel", bundle: .module)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
                .disabled(isSaving)
                .keyboardShortcut(.cancelAction)

                Button { Task { await save() } } label: {
                    if isSaving { ProgressView().controlSize(.small) }
                    else { Text(existing == nil ? "Create and Copy Link" : "Save", bundle: .module) }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .disabled(!canSave)
                .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 20)
            .padding(.vertical, 14)
        }
        .frame(width: 600, height: 616)
        .background(VaultTokens.Colors.groupedBackground)
    }
    #endif

    private var iosSendEditBody: some View {
        NavigationStack {
            Form {
                if let errorMessage {
                    Section { ErrorBannerView(message: errorMessage, isInline: true) }
                }

                if existing == nil {
                    Section {
                        Picker(String(localized: "Send Type", bundle: .module), selection: $type) {
                            Text("Text", bundle: .module).tag(SendType.text)
                            Text("File", bundle: .module).tag(SendType.file)
                        }
                        .pickerStyle(.segmented)
                        .labelsHidden()
                        .listRowInsets(EdgeInsets(top: 0, leading: 0, bottom: 0, trailing: 0))
                        .listRowBackground(Color.clear)
                    }
                }

                Section {
                    HStack(spacing: 12) {
                        Text("Name", bundle: .module)
                            .foregroundStyle(.primary)
                            .frame(width: 88, alignment: .leading)
                        TextField("", text: $name, prompt: Text("Only visible to you", bundle: .module))
                            .labelsHidden()
                    }
                    if type == .text {
                        HStack(alignment: .top, spacing: 12) {
                            Text("Text", bundle: .module)
                                .foregroundStyle(.primary)
                                .frame(width: 88, alignment: .leading)
                                .padding(.top, 2)
                            TextField("", text: $text, prompt: Text("Text to share", bundle: .module), axis: .vertical)
                                .labelsHidden()
                                .lineLimit(3...8)
                        }
                        Toggle(isOn: $textHidden) {
                            Text("Hide text by default", bundle: .module)
                        }
                    } else {
                        HStack {
                            Text(formattedFileDisplay)
                                .foregroundStyle(fileName.isEmpty ? .secondary : .primary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            if existing == nil {
                                Button { isPickingFile = true } label: {
                                    Text(fileName.isEmpty ? "Choose File…" : "Choose Another File", bundle: .module)
                                }
                            }
                        }
                    }
                } footer: {
                    if type == .file && existing == nil {
                        Text("Maximum file size: 100 MB", bundle: .module)
                    }
                }

                Section {
                    Picker(String(localized: "Deletion Date", bundle: .module), selection: $deletionPresetDays) {
                        Text("1 hour", bundle: .module).tag(0)
                        Text("1 day", bundle: .module).tag(1)
                        Text("2 days", bundle: .module).tag(2)
                        Text("3 days", bundle: .module).tag(3)
                        Text("7 days", bundle: .module).tag(7)
                        Text("30 days", bundle: .module).tag(30)
                        Text("Custom…", bundle: .module).tag(-1)
                    }
                    if deletionPresetDays == -1 {
                        DatePicker(
                            String(localized: "Delete On", bundle: .module),
                            selection: $customDeletionDate,
                            in: minDeletionPickerDate...
                        )
                    }
                    Toggle(isOn: $hasExpiration) {
                        Text("Expiration Date", bundle: .module)
                    }
                    if hasExpiration {
                        DatePicker(
                            String(localized: "Expires On", bundle: .module),
                            selection: $expirationDate,
                            in: expirationPickerRange
                        )
                    }
                } header: {
                    Text("Validity", bundle: .module)
                } footer: {
                    Text("Expired Sends stop opening; deleted Sends are permanently removed from the server.", bundle: .module)
                }

                Section {
                    HStack(spacing: 12) {
                        Text("Max Views", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        TextField("", text: $maxAccessCountText, prompt: Text("Unlimited", bundle: .module))
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            #if os(iOS)
                            .keyboardType(.numberPad)
                            #endif
                    }
                    HStack(spacing: 12) {
                        Text("Access Password", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        SecureField("", text: $password, prompt: Text(passwordPlaceholderKey, bundle: .module))
                            .labelsHidden()
                            .multilineTextAlignment(.trailing)
                            .disablePasswordAutoFill()
                            .privacySensitive()
                    }
                    if existing != nil && existingHasPassword {
                        Button(role: .destructive) {
                            Task { await removeExistingPassword() }
                        } label: {
                            Label {
                                Text("Remove Access Password", bundle: .module)
                            } icon: {
                                Image(systemName: "key.slash")
                            }
                            .foregroundStyle(VaultTokens.Colors.accessibleOrange(colorScheme: colorScheme))
                        }
                        .disabled(isRemovingPassword || isSaving)
                    }
                    Toggle(isOn: $hideEmail) {
                        Text("Hide my email", bundle: .module)
                    }
                    if existing != nil {
                        Toggle(isOn: $isDisabled) {
                            Text("Disable Send", bundle: .module)
                        }
                    }
                } header: {
                    Text("Access", bundle: .module)
                }

                Section {
                    TextEditor(text: $notes)
                        .frame(minHeight: 60)
                } header: {
                    Text("Private Notes", bundle: .module)
                }
            }
            .formStyle(.grouped)
            .navigationTitle(Text(existing == nil ? "New Send" : "Edit Send", bundle: .module))
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(role: .cancel, action: handleCancel) {
                        Image(systemName: "xmark")
                    }
                    .disabled(isSaving)
                    .accessibilityLabel(Text("Cancel", bundle: .module))
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button { Task { await save() } } label: {
                        if isSaving { ProgressView().controlSize(.small) }
                        else { Image(systemName: "checkmark") }
                    }
                    .buttonStyle(.glassProminent)
                    .disabled(!canSave)
                    .accessibilityLabel(Text(existing == nil ? "Create and Copy Link" : "Save", bundle: .module))
                }
            }
        }
        .presentationSizing(.form)
    }

    private func resolvedDeletionDate() -> Date {
        switch deletionPresetDays {
        case 0: return Date().addingTimeInterval(3600)
        case -1: return customDeletionDate
        default: return Date().addingTimeInterval(TimeInterval(deletionPresetDays) * 86_400)
        }
    }

    private func save() async {
        errorMessage = nil

        let trimmedMaxAccess = maxAccessCountText.trimmingCharacters(in: .whitespacesAndNewlines)
        let maxCount: Int?
        if trimmedMaxAccess.isEmpty {
            maxCount = nil
        } else if let parsed = Int(trimmedMaxAccess), parsed > 0 {
            maxCount = parsed
        } else {
            errorMessage = String(localized: "Max views must be a positive whole number.", bundle: .module)
            return
        }

        let deletionDate = resolvedDeletionDate()
        let resolvedExpiration = hasExpiration ? expirationDate : nil
        if let resolvedExpiration, resolvedExpiration > deletionDate {
            errorMessage = String(localized: "Expiration date must be on or before the deletion date.", bundle: .module)
            return
        }

        let capturedPassword = password
        isSaving = true
        defer { isSaving = false }

        let draft = SendDraft(
            id: existing?.id,
            type: type,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            text: text,
            textHidden: textHidden,
            fileName: fileName.isEmpty ? nil : fileName,
            notes: notes,
            deletionDate: deletionDate,
            expirationDate: resolvedExpiration,
            maxAccessCount: maxCount,
            password: capturedPassword.isEmpty ? nil : capturedPassword,
            disabled: isDisabled,
            hideEmail: hideEmail
        )
        do {
            let result: SendSummary
            if let existing {
                result = try await store.updateSend(id: existing.id, draft: draft)
            } else if type == .file, let url = selectedFileURL {
                result = try await store.createFileSend(draft, fileURL: url)
            } else {
                result = try await store.createTextSend(draft)
            }
            clearSensitiveFields()
            onSaved(result)
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}
