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
    let onPresentEdit: (IOSEditPresentation) -> Void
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
                    Button(action: onClose) {
                        Image(systemName: "xmark")
                    }
                    .accessibilityLabel(Text("Close", bundle: .vaultUI))
                }
            }
        }
        .searchable(
            text: $searchText,
            placement: .navigationBarDrawer(displayMode: .always),
            prompt: Text("Name, username, or website", bundle: .vaultUI)
        )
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
                        NavigationLink {
                            ItemDetailScreen(
                                store: store,
                                cipherID: item.id,
                                dismissOnDelete: true,
                                onEdit: { cipher, pw in onPresentEdit(.edit(cipher: cipher, repromptPassword: pw)) }
                            )
                            .vaultToastHost(coordinator: store.toastCoordinator)
                        } label: {
                            VaultItemRow(
                                summary: item,
                                showUsername: store.policy.showUsernamesInList,
                                showWebsiteIcons: store.policy.showWebsiteIcons
                            )
                        }
                    }
                }
            } header: {
                resultsHeader(count: items.count)
            }
        }
        .listStyle(.insetGrouped)
    }

    /// iPad centered 680pt search layout (`iPad-Search.dc.html`).
    private func padSearchBody(items: [VaultItemIndex]) -> some View {
        let shape = RoundedRectangle(cornerRadius: VaultTokens.cardCornerRadius, style: .continuous)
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
                        VStack(spacing: 0) {
                            ForEach(Array(items.enumerated()), id: \.element.id) { idx, item in
                                if idx > 0 { Divider().padding(.leading, 68) }
                                NavigationLink {
                                    ItemDetailScreen(
                                        store: store,
                                        cipherID: item.id,
                                        dismissOnDelete: true,
                                        onEdit: { cipher, pw in onPresentEdit(.edit(cipher: cipher, repromptPassword: pw)) }
                                    )
                                    .vaultToastHost(coordinator: store.toastCoordinator)
                                } label: {
                                    VaultItemRow(
                                        summary: item,
                                        showUsername: store.policy.showUsernamesInList,
                                        showWebsiteIcons: store.policy.showWebsiteIcons
                                    )
                                    .padding(.horizontal, 16)
                                }
                                .buttonStyle(.plain)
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
        .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
    }

    private var browseByTypeChips: some View {
        FlowLayout(spacing: 8) {
            ForEach(SearchTypeChip.allCases) { chip in
                let isSelected = selectedChip == chip
                let onFill = VaultTokens.Colors.onFill(colorScheme: colorScheme, contrast: contrast)
                Button {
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
                    .frame(height: 36)
                    .background(
                        isSelected ? Color.accentColor : VaultTokens.Colors.subtleFill,
                        in: Capsule()
                    )
                }
                .buttonStyle(.plain)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func resultsHeader(count: Int) -> some View {
        Group {
            if hasActiveFilter {
                Text("\(count) results", bundle: .vaultUI)
            } else {
                Text("All Items", bundle: .vaultUI)
            }
        }
        .font(.subheadline.weight(.semibold))
        .foregroundStyle(Color(uiColor: .secondaryLabel))
        .textCase(nil)
    }

    private var emptySearchView: some View {
        ContentUnavailableView {
            Label { Text("No Results", bundle: .vaultUI) } icon: { Image(systemName: "magnifyingglass") }
        } description: {
            let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
            if !q.isEmpty {
                Text("No items have a name, username, or website containing \"\(q)\".", bundle: .vaultUI)
            }
        }
    }
}
