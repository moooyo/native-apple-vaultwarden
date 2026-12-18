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
    #if !os(macOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    private let store: VaultStore
    @State private var filter: SendFilterTab = .all
    @State private var searchQuery = ""
    @State private var selectedSendID: String?
    @State private var inspectedPhoneSend: SendSummary?
    @State private var isPresentingNewSend = false
    @State private var editingSend: SendSummary?
    @State private var sendPendingDelete: SendSummary?
    @State private var copiedSendID: String?
    @State private var copyTrigger = 0
    @State private var copyTask: Task<Void, Never>?

    public init(store: VaultStore) {
        self.store = store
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
                if inspectedPhoneSend?.id == updated.id { inspectedPhoneSend = updated }
                editingSend = nil
            } onCancel: {
                editingSend = nil
            }
        }
        #if !os(macOS)
        .sheet(item: $inspectedPhoneSend) { send in
            phoneSendDetailSheet(send)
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
        .onDisappear { copyTask?.cancel() }
    }

    // MARK: - iPhone (`iPhone-Send.dc.html`)

    #if !os(macOS)
    private var phoneSendList: some View {
        let displayed = filteredSends
        let groupShape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)

        return ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                filterChipsRow

                if displayed.isEmpty {
                    ContentUnavailableView {
                        Label { Text("No Sends", bundle: .module) } icon: { Image(systemName: "paperplane.fill") }
                    } description: {
                        Text("Use Send to securely share text or files.", bundle: .module)
                    } actions: {
                        Button { isPresentingNewSend = true } label: {
                            Text("New Send", bundle: .module)
                        }
                        .buttonStyle(.borderedProminent)
                        .buttonBorderShape(.capsule)
                    }
                    .padding(.top, 48)
                } else {
                    VStack(spacing: 0) {
                        ForEach(Array(displayed.enumerated()), id: \.element.id) { idx, send in
                            if idx > 0 { Divider().padding(.leading, 64) }
                            HStack(spacing: 10) {
                                Button {
                                    inspectedPhoneSend = send
                                } label: {
                                    sendListRow(send, isSelected: false, inlineBadge: true)
                                }
                                .buttonStyle(.plain)

                                if !send.isExpired {
                                    Button {
                                        copySendLink(send)
                                    } label: {
                                        Image(systemName: copiedSendID == send.id ? "checkmark" : "link")
                                            .font(.system(size: 16, weight: .semibold))
                                            .foregroundStyle(copiedSendID == send.id ? VaultTokens.Colors.strong : Color.accentColor)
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
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { isPresentingNewSend = true } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel(Text("New Send", bundle: .module))
            }
        }
    }

    private func phoneSendDetailSheet(_ send: SendSummary) -> some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    sendDetailBody(send, showHeader: false)

                    HStack(spacing: 12) {
                        if let url = URL(string: send.shareURL) {
                            ShareLink(item: url) {
                                Label { Text("Share…", bundle: .module) } icon: { Image(systemName: "square.and.arrow.up") }
                                    .font(.body.weight(.semibold))
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .buttonBorderShape(.capsule)
                            .controlSize(.large)
                        }

                        Button(role: .destructive) {
                            sendPendingDelete = send
                        } label: {
                            Label { Text("Delete", bundle: .module) } icon: { Image(systemName: "trash") }
                                .font(.body.weight(.semibold))
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .buttonBorderShape(.capsule)
                        .controlSize(.large)
                    }
                    .padding(.top, 4)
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
                        inspectedPhoneSend = nil
                        editingSend = send
                    } label: {
                        Text("Edit", bundle: .module)
                    }
                }
            }
        }
        .presentationDetents([.fraction(0.82), .large])
    }

    // MARK: - iPad 2-Column Split (`iPad-Send.dc.html`)

    private var padSendSplit: some View {
        let displayed = filteredSends
        let active = displayed.first(where: { $0.id == selectedSendID }) ?? displayed.first

        return HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 0) {
                // Independent left-column header: "Send" 28pt Bold + trailing circular glass "+" (`iPad-Send.dc.html:20-22`)
                HStack(alignment: .center) {
                    Text("Send", bundle: .module)
                        .font(.system(size: 28, weight: .bold))
                        .foregroundStyle(.primary)
                    Spacer()
                    Button { isPresentingNewSend = true } label: {
                        Image(systemName: "plus")
                            .font(.system(size: 16, weight: .medium))
                            .foregroundStyle(.primary)
                            .frame(width: 40, height: 40)
                            .glassEffect(.regular.interactive(), in: Circle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(Text("New Send", bundle: .module))
                }
                .padding(.horizontal, 18)
                .padding(.top, 16)
                .padding(.bottom, 10)

                filterChipsRow
                    .padding(.bottom, 8)

                if displayed.isEmpty {
                    ContentUnavailableView {
                        Label { Text("No Sends", bundle: .module) } icon: { Image(systemName: "paperplane.fill") }
                    } description: {
                        Text("Use Send to securely share text or files.", bundle: .module)
                    }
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
                            if let url = URL(string: active.shareURL) {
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
                        .frame(height: 36)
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
        let displayed = filteredSends
        let active = displayed.first(where: { $0.id == selectedSendID }) ?? displayed.first

        return HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                Picker(String(localized: "Send Type", bundle: .module), selection: $filter) {
                    ForEach(SendFilterTab.allCases) { tab in
                        Text(tab.titleKey, bundle: .module).tag(tab)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .padding(.horizontal, 12)
                .padding(.top, 10)
                .padding(.bottom, 4)

                if displayed.isEmpty {
                    ContentUnavailableView {
                        Label { Text("No Sends", bundle: .module) } icon: { Image(systemName: "paperplane") }
                    } description: {
                        Text("Use Send to securely share text or files.", bundle: .module)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(spacing: 2) {
                            ForEach(displayed) { send in
                                Button {
                                    selectedSendID = send.id
                                } label: {
                                    sendListRow(send, isSelected: send.id == active?.id)
                                        .background(
                                            send.id == active?.id ? VaultTokens.Colors.macSelectedContentBackground : Color.clear,
                                            in: RoundedRectangle(cornerRadius: 10, style: .continuous)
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
        .searchable(text: $searchQuery, placement: .toolbar, prompt: Text("Search Send", bundle: .module))
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button { isPresentingNewSend = true } label: {
                    Image(systemName: "plus")
                }
                .accessibilityLabel(Text("New Send", bundle: .module))
            }
            if let active {
                ToolbarSpacer(.fixed, placement: .primaryAction)
                ToolbarItemGroup(placement: .primaryAction) {
                    Button { editingSend = active } label: {
                        Image(systemName: "pencil")
                    }
                    .accessibilityLabel(Text("Edit Send", bundle: .module))
                    Button { sendPendingDelete = active } label: {
                        Image(systemName: "trash")
                    }
                    .accessibilityLabel(Text("Delete Send", bundle: .module))
                }
            }
        }
        .onAppear {
            if selectedSendID == nil { selectedSendID = displayed.first?.id }
        }
    }
    #endif

    // MARK: - Shared List Row & Detail Body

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

        return HStack(spacing: 12) {
            #if os(macOS)
            let tileSize: CGFloat = 30
            #else
            let tileSize: CGFloat = 38
            #endif
            Image(systemName: send.type == .file ? "doc.fill" : "text.alignleft")
                .font(.system(size: tileSize * 0.44, weight: .semibold))
                .foregroundStyle(macSelected ? onFill : Color.secondary)
                .frame(width: tileSize, height: tileSize)
                .background(
                    macSelected ? onFill.opacity(0.18) : VaultTokens.Colors.subtleFill,
                    in: RoundedRectangle(cornerRadius: tileSize * VaultTokens.tileCornerFraction, style: .continuous)
                )

            VStack(alignment: .leading, spacing: 3) {
                Text(send.name)
                    #if os(macOS)
                    .font(VaultTokens.Typography.macBodySemibold)
                    #else
                    .font(.body)
                    #endif
                    .foregroundStyle(primaryColor)
                    .lineLimit(1)
                Text(sendSubtitle(send))
                    #if os(macOS)
                    .font(VaultTokens.Typography.macSubheadline)
                    #else
                    .font(.subheadline)
                    #endif
                    .foregroundStyle(secondaryColor)
                    .lineLimit(1)
                if inlineBadge {
                    if send.isExpired {
                        StatusPillBadge(text: Text("Expired", bundle: .module), tint: .orange)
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
                        StatusPillBadge(text: Text("Expired", bundle: .module), tint: .orange)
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

        VStack(alignment: .leading, spacing: 16) {
            if showHeader {
                HStack(spacing: 14) {
                    Image(systemName: send.type == .file ? "doc.fill" : "text.alignleft")
                        .font(.system(size: 24, weight: .semibold))
                        .foregroundStyle(Color.accentColor)
                        .frame(width: 56, height: 56)
                        .background(
                            VaultTokens.Colors.subtleFill,
                            in: RoundedRectangle(cornerRadius: 56 * VaultTokens.tileCornerFraction, style: .continuous)
                        )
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
                                .foregroundStyle(Color.accentColor)
                                .lineLimit(1)
                                .truncationMode(.middle)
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

                #if os(macOS)
                if let url = URL(string: send.shareURL) {
                    Divider().padding(.leading, 16)
                    HStack(spacing: 12) {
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

                        Spacer()
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                }
                #else
                if send.type == .text, let text = send.text, !text.isEmpty {
                    Divider().padding(.leading, 16)
                    Button {
                        store.copyPlaintext(text, label: String(localized: "Text", bundle: .module), isSensitive: send.textHidden)
                    } label: {
                        VStack(alignment: .leading, spacing: 3) {
                            Text("Text", bundle: .module).font(.footnote).foregroundStyle(.secondary)
                            Text(text).font(.body).foregroundStyle(.primary).frame(maxWidth: .infinity, alignment: .leading)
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

            // Metadata card
            VStack(spacing: 0) {
                sendMetaRow("Deletion Date", value: send.deletionDate.formatted(date: .abbreviated, time: .shortened))
                Divider().padding(.leading, 16)
                sendMetaRow(
                    "Expiration Date",
                    value: send.expirationDate.map { $0.formatted(date: .abbreviated, time: .shortened) } ?? String(localized: "Never", bundle: .module)
                )
                Divider().padding(.leading, 16)
                sendMetaRow(
                    "Access Count",
                    value: send.maxAccessCount.map { "\(send.accessCount)/\($0)" } ?? "\(send.accessCount)"
                )
                Divider().padding(.leading, 16)
                sendMetaRow(
                    "Access Password",
                    value: send.hasPassword ? String(localized: "Set", bundle: .module) : String(localized: "Not Set", bundle: .module)
                )
                Divider().padding(.leading, 16)
                sendMetaRow(
                    "My Email",
                    value: send.hideEmail ? String(localized: "Hidden from recipients", bundle: .module) : String(localized: "Shown to recipients", bundle: .module)
                )
                if send.type == .text {
                    Divider().padding(.leading, 16)
                    sendMetaRow(
                        "Display",
                        value: send.textHidden ? String(localized: "Recipients must tap to reveal", bundle: .module) : String(localized: "Shown directly", bundle: .module)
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

            #if os(macOS)
            if send.type == .file, let fileName = send.fileName, !fileName.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("File", bundle: .module).font(.footnote).foregroundStyle(.secondary)
                    let fileLine = send.fileSizeName.map { "\(fileName) · \($0)" } ?? fileName
                    Text(fileLine).font(.body).textSelection(.enabled)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
                .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
            } else if let text = send.text, !text.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Text", bundle: .module).font(.footnote).foregroundStyle(.secondary)
                    Text(text).font(.body).textSelection(.enabled)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
                .overlay(cardShape.strokeBorder(VaultTokens.Colors.separator, lineWidth: contrast == .increased ? 1 : 0.5))
            }
            #endif

            if let notes = send.notes, !notes.isEmpty {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Private Notes", bundle: .module).font(.footnote).foregroundStyle(.secondary)
                    Text(notes).font(.body).textSelection(.enabled)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(16)
                .background(VaultTokens.Colors.cardBackground, in: cardShape)
            }
        }
    }

    private func sendMetaRow(_ key: LocalizedStringKey, value: String) -> some View {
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
            Text(value)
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
        .frame(minHeight: 48)
    }

    @ViewBuilder
    private func sendContextMenu(_ send: SendSummary) -> some View {
        Button { copySendLink(send) } label: {
            Label { Text("Copy Link", bundle: .module) } icon: { Image(systemName: "doc.on.doc") }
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

    private func sendSubtitle(_ send: SendSummary) -> String {
        let relative = send.deletionDate.formatted(.relative(presentation: .named))
        let delPart = String(localized: "Deletes \(relative)", bundle: .module)
        if send.isExpired {
            return "\(delPart) · " + String(localized: "Link expired", bundle: .module)
        }
        if send.disabled {
            return "\(delPart) · " + String(localized: "Link disabled", bundle: .module)
        }
        if let max = send.maxAccessCount {
            return "\(delPart) · " + String(localized: "Accessed \(send.accessCount)/\(max)", bundle: .module)
        }
        return "\(delPart) · " + String(localized: "Accessed \(send.accessCount)", bundle: .module)
    }

    private func copySendLink(_ send: SendSummary) {
        VaultClipboard.shared.copyPlaintext(send.shareURL)
        copyTrigger &+= 1
        copiedSendID = send.id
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
    private let store: VaultStore
    private let existing: SendSummary?
    private let onSaved: (SendSummary) -> Void
    private let onCancel: () -> Void

    @State private var type: SendType
    @State private var name: String
    @State private var text: String
    @State private var textHidden: Bool
    @State private var selectedFileURL: URL?
    @State private var fileName: String
    @State private var deletionPresetDays: Int = 7
    @State private var customDeletionDate: Date
    @State private var hasExpiration = false
    @State private var expirationDate: Date
    @State private var maxAccessCountText: String
    @State private var password: String = ""
    @State private var hideEmail: Bool
    @State private var notes: String
    @State private var isPickingFile = false
    @State private var isSaving = false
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
        self._type = State(initialValue: existing?.type ?? .text)
        self._name = State(initialValue: existing?.name ?? "")
        self._text = State(initialValue: existing?.text ?? "")
        self._textHidden = State(initialValue: existing?.textHidden ?? true)
        self._fileName = State(initialValue: existing?.fileName ?? "")
        self._customDeletionDate = State(initialValue: existing?.deletionDate ?? Date().addingTimeInterval(7 * 86_400))
        self._hasExpiration = State(initialValue: existing?.expirationDate != nil)
        self._expirationDate = State(initialValue: existing?.expirationDate ?? Date().addingTimeInterval(86_400))
        self._maxAccessCountText = State(initialValue: existing?.maxAccessCount.map(String.init) ?? "")
        self._hideEmail = State(initialValue: existing?.hideEmail ?? true)
        self._notes = State(initialValue: existing?.notes ?? "")
    }

    private var canSave: Bool {
        guard !isSaving, !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        if existing == nil && type == .file { return selectedFileURL != nil }
        if type == .text { return !text.isEmpty }
        return true
    }

    public var body: some View {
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
                        TextField(String(localized: "Only visible to you", bundle: .module), text: $name)
                    }
                    if type == .text {
                        HStack(alignment: .top, spacing: 12) {
                            Text("Text", bundle: .module)
                                .foregroundStyle(.primary)
                                .frame(width: 88, alignment: .leading)
                                .padding(.top, 2)
                            TextField(String(localized: "Text to share", bundle: .module), text: $text, axis: .vertical)
                                .lineLimit(3...8)
                        }
                        Toggle(isOn: $textHidden) {
                            Text("Hide text by default", bundle: .module)
                        }
                    } else {
                        HStack {
                            Text(fileName.isEmpty ? String(localized: "No file selected", bundle: .module) : fileName)
                                .foregroundStyle(fileName.isEmpty ? .secondary : .primary)
                                .lineLimit(1)
                            Spacer()
                            if existing == nil {
                                Button { isPickingFile = true } label: {
                                    Text(fileName.isEmpty ? "Choose File…" : "Choose Another File", bundle: .module)
                                }
                            }
                        }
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
                        DatePicker(String(localized: "Deletion Date", bundle: .module), selection: $customDeletionDate, in: Date()...)
                    }
                    Toggle(isOn: $hasExpiration) {
                        Text("Expiration Date", bundle: .module)
                    }
                    if hasExpiration {
                        DatePicker(String(localized: "Expiration Date", bundle: .module), selection: $expirationDate, in: Date()...)
                    }
                } header: {
                    Text("Validity", bundle: .module)
                }

                Section {
                    HStack(spacing: 12) {
                        Text("Max Views", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        TextField(String(localized: "Unlimited", bundle: .module), text: $maxAccessCountText)
                            .multilineTextAlignment(.trailing)
                            #if os(iOS)
                            .keyboardType(.numberPad)
                            #endif
                    }
                    HStack(spacing: 12) {
                        Text("Access Password", bundle: .module)
                            .foregroundStyle(.primary)
                        Spacer()
                        SecureField(String(localized: "Optional", bundle: .module), text: $password)
                            .multilineTextAlignment(.trailing)
                    }
                    Toggle(isOn: $hideEmail) {
                        Text("Hide my email", bundle: .module)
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
                    Button(role: .cancel, action: onCancel) {
                        #if os(macOS)
                        Text("Cancel", bundle: .module)
                        #else
                        Image(systemName: "xmark")
                        #endif
                    }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button { Task { await save() } } label: {
                        if isSaving {
                            ProgressView().controlSize(.small)
                        } else {
                            #if os(macOS)
                            Text(existing == nil ? "Create and Copy Link" : "Save", bundle: .module)
                            #else
                            Image(systemName: "checkmark")
                            #endif
                        }
                    }
                    #if os(macOS)
                    .buttonStyle(.borderedProminent)
                    #else
                    .buttonStyle(.glassProminent)
                    #endif
                    .disabled(!canSave)
                    .accessibilityLabel(Text(existing == nil ? "Create and Copy Link" : "Save", bundle: .module))
                }
            }
        }
        #if os(macOS)
        .frame(width: 600, height: 616)
        .macScreenCaptureProtected()
        #else
        .presentationSizing(.form)
        #endif
        .fileImporter(isPresented: $isPickingFile, allowedContentTypes: [.item]) { result in
            if case .success(let url) = result {
                selectedFileURL = url
                fileName = url.lastPathComponent
                if name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    name = url.lastPathComponent
                }
            }
        }
    }

    private func resolvedDeletionDate() -> Date {
        switch deletionPresetDays {
        case 0: return Date().addingTimeInterval(3600)
        case -1: return customDeletionDate
        default: return Date().addingTimeInterval(TimeInterval(deletionPresetDays) * 86_400)
        }
    }

    private func save() async {
        isSaving = true
        errorMessage = nil
        defer { isSaving = false }

        let maxCount = Int(maxAccessCountText.trimmingCharacters(in: .whitespacesAndNewlines))
        let draft = SendDraft(
            id: existing?.id,
            type: type,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            text: text,
            textHidden: textHidden,
            fileName: fileName.isEmpty ? nil : fileName,
            notes: notes,
            deletionDate: resolvedDeletionDate(),
            expirationDate: hasExpiration ? expirationDate : nil,
            maxAccessCount: maxCount,
            password: password.isEmpty ? nil : password,
            disabled: existing?.disabled ?? false,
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
            onSaved(result)
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }
}
