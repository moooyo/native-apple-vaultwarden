import SwiftUI
import VaultBase
import VaultCore
import VaultUI

/// Vault Search screen launched from the Vault toolbar Search button (`iPhone-Search` & `iPad-Search`).
/// Shows a 6-chip wrapping "Browse by Type" strip (icons, no counts) and lists all active items when empty.
struct IOSSearchScreen: View {
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let store: VaultStore
    let onActivity: () -> Void
    var onClose: (() -> Void)? = nil

    private enum SearchTypeChip: Hashable, Identifiable, CaseIterable {
        case login, totp, card, identity, secureNote, sshKey
        var id: Self { self }

        var titleKey: LocalizedStringKey {
            switch self {
            case .login: "Login"
            case .totp: "Codes"
            case .card: "Card"
            case .identity: "Identity"
            case .secureNote: "Secure Note"
            case .sshKey: "SSH Key"
            }
        }

        var localizedTitle: String {
            switch self {
            case .login: String(localized: "Login", bundle: .vaultUI)
            case .totp: String(localized: "Codes", bundle: .vaultUI)
            case .card: String(localized: "Card", bundle: .vaultUI)
            case .identity: String(localized: "Identity", bundle: .vaultUI)
            case .secureNote: String(localized: "Secure Note", bundle: .vaultUI)
            case .sshKey: String(localized: "SSH Key", bundle: .vaultUI)
            }
        }

        var icon: String {
            switch self {
            case .login: "key.fill"
            case .totp: "clock.fill"
            case .card: "creditcard.fill"
            case .identity: "person.text.rectangle.fill"
            case .secureNote: "note.text"
            case .sshKey: "terminal.fill"
            }
        }
    }

    @State private var searchText = ""
    @State private var selectedChip: SearchTypeChip?
    @State private var isSearchPresented = false
    @State private var didAutoFocusSearch = false

    private var hasActiveFilter: Bool {
        !searchText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || selectedChip != nil
    }

    private var results: [VaultItemIndex] {
        var query = VaultQuery(scope: .active, searchQuery: searchText, sortOrder: store.sortOrder)
        switch selectedChip {
        case .none: break
        case .login: query.type = .login
        case .totp: query.totpOnly = true
        case .card: query.type = .card
        case .identity: query.type = .identity
        case .secureNote: query.type = .secureNote
        case .sshKey: query.type = .sshKey
        }
        return store.items(matching: query)
    }

    var body: some View {
        let items = results

        Group {
            if horizontalSizeClass == .regular {
                padSearchBody(items: items)
            } else {
                phoneSearchBody(items: items)
            }
        }
        .navigationTitle(Text("Search", bundle: .vaultUI))
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if let onClose {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        onActivity()
                        onClose()
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .accessibilityLabel(Text("Close", bundle: .vaultUI))
                }
            }
        }
        .searchable(
            text: $searchText,
            isPresented: $isSearchPresented,
            placement: .navigationBarDrawer(displayMode: .always),
            prompt: Text("Name, username, or website", bundle: .vaultUI)
        )
        .onAppear {
            if !didAutoFocusSearch {
                didAutoFocusSearch = true
                isSearchPresented = true
            }
        }
        .onChange(of: searchText) { _, _ in onActivity() }
    }

    private func phoneSearchBody(items: [VaultItemIndex]) -> some View {
        List {
            Section {
                browseByTypeChips
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            } header: {
                Text("Browse by Type", bundle: .vaultUI)
                    .font(.subheadline.weight(.semibold))
                    .foregroundStyle(Color(uiColor: .secondaryLabel))
                    .textCase(nil)
            }

            Section {
                if items.isEmpty {
                    emptySearchView
                        .listRowBackground(Color.clear)
                } else {
                    ForEach(items) { item in
                        NavigationLink(value: IOSVaultRoute.item(item.id)) {
                            VaultItemRow(
                                summary: item,
                                showUsername: store.policy.showUsernamesInList,
                                showWebsiteIcons: store.policy.showWebsiteIcons
                            )
                            .equatable()
                        }
                        .swipeActions(edge: .leading, allowsFullSwipe: true) {
                            if item.hasPassword {
                                Button {
                                    onActivity()
                                    store.copyPassword(for: item)
                                } label: {
                                    Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
                                }
                                .tint(.blue)
                            }
                        }
                        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
                            Button(role: .destructive) {
                                onActivity()
                                store.softDelete(item: item)
                            } label: {
                                Label { Text("Delete", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
                            }
                        }
                        .contextMenu {
                            itemContextMenu(for: item)
                        }
                    }
                }
            } header: {
                resultsHeader(count: items.count)
            }
        }
        .listStyle(.insetGrouped)
        .scrollDismissesKeyboard(.interactively)
    }

    /// iPad centered 680pt search layout (`iPad-Search.dc.html`).
    private func padSearchBody(items: [VaultItemIndex]) -> some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
        let firstID = items.first?.id
        return ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                VStack(alignment: .leading, spacing: 10) {
                    Text("Browse by Type", bundle: .vaultUI)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 4)
                    browseByTypeChips
                }

                VStack(alignment: .leading, spacing: 10) {
                    resultsHeader(count: items.count)
                        .padding(.horizontal, 4)

                    if items.isEmpty {
                        emptySearchView
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 32)
                    } else {
                        LazyVStack(spacing: 0) {
                            ForEach(items) { item in
                                if item.id != firstID { Divider().padding(.leading, 68) }
                                NavigationLink(value: IOSVaultRoute.item(item.id)) {
                                    VaultItemRow(
                                        summary: item,
                                        showUsername: store.policy.showUsernamesInList,
                                        showWebsiteIcons: store.policy.showWebsiteIcons
                                    )
                                    .equatable()
                                    .padding(.horizontal, 16)
                                }
                                .buttonStyle(.plain)
                                .contextMenu {
                                    itemContextMenu(for: item)
                                }
                            }
                        }
                        .background(VaultTokens.Colors.cardBackground, in: shape)
                    }
                }
            }
            .frame(maxWidth: 680, alignment: .leading)
            .padding(.horizontal, 28)
            .padding(.top, 16)
            .padding(.bottom, 40)
            .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }

    @ViewBuilder
    private func itemContextMenu(for item: VaultItemIndex) -> some View {
        if item.hasPassword {
            Button {
                onActivity()
                store.copyPassword(for: item)
            } label: {
                Label { Text("Copy Password", bundle: .vaultUI) } icon: { Image(systemName: "key.fill") }
            }
        }
        Button {
            onActivity()
            Task { await store.toggleFavorite(id: item.id) }
        } label: {
            Label {
                Text(item.favorite ? "Unpin" : "Pin", bundle: .vaultUI)
            } icon: {
                Image(systemName: item.favorite ? "star.slash" : "star")
            }
        }
        Button {
            onActivity()
            Task { await store.archive(id: item.id) }
        } label: {
            Label { Text("Archive", bundle: .vaultUI) } icon: { Image(systemName: "archivebox") }
        }
        Button(role: .destructive) {
            onActivity()
            store.softDelete(item: item)
        } label: {
            Label { Text("Move to Trash", bundle: .vaultUI) } icon: { Image(systemName: "trash") }
        }
    }

    private var browseByTypeChips: some View {
        FlowLayout(spacing: 8) {
            ForEach(SearchTypeChip.allCases) { chip in
                let isSelected = selectedChip == chip
                let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
                Button {
                    onActivity()
                    selectedChip = isSelected ? nil : chip
                } label: {
                    HStack(spacing: 6) {
                        Image(systemName: chip.icon)
                            .font(.footnote.weight(.semibold))
                            .foregroundStyle(isSelected ? onFill : Color.accentColor)
                        Text(chip.titleKey, bundle: .vaultUI)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(isSelected ? onFill : Color.primary)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                    .background(
                        isSelected ? Color.accentColor : VaultTokens.Colors.subtleFill,
                        in: Capsule()
                    )
                    .overlay {
                        if !isSelected && contrast == .increased {
                            Capsule().strokeBorder(VaultTokens.Colors.separator, lineWidth: 1)
                        }
                    }
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(isSelected ? .isSelected : [])
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func resultsHeader(count: Int) -> some View {
        Group {
            if hasActiveFilter {
                if count == 1 {
                    Text("1 result", bundle: .vaultUI)
                } else {
                    Text("\(count) results", bundle: .vaultUI)
                }
            } else {
                Text("All Items", bundle: .vaultUI)
            }
        }
        .font(.subheadline.weight(.semibold))
        .foregroundStyle(Color(uiColor: .secondaryLabel))
        .textCase(nil)
    }

    private var emptySearchView: some View {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        return ContentUnavailableView {
            Label { Text("No Results", bundle: .vaultUI) } icon: { Image(systemName: "magnifyingglass") }
        } description: {
            if let chip = selectedChip, !q.isEmpty {
                let chipName = chip.localizedTitle
                Text("No \(chipName) items match \"\(q)\".", bundle: .vaultUI)
            } else if let chip = selectedChip {
                let chipName = chip.localizedTitle
                Text("No items match the \(chipName) filter.", bundle: .vaultUI)
            } else if !q.isEmpty {
                Text("No items have a name, username, or website containing \"\(q)\".", bundle: .vaultUI)
            }
        } actions: {
            if selectedChip != nil {
                Button {
                    onActivity()
                    selectedChip = nil
                } label: {
                    Text("Clear Filter", bundle: .vaultUI)
                }
                .buttonStyle(.bordered)
                .buttonBorderShape(.capsule)
            }
        }
    }
}
