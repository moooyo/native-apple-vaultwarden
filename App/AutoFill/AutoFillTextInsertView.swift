#if os(iOS)
import SwiftUI
import VaultDesignSystem
import VaultReader

/// Two-stage iOS `ProvidesTextToInsert` picker:
/// Stage 1 browses display-only summaries across Logins, Cards, Identities, and Secure Notes.
/// Stage 2 JIT-decrypts a single chosen item and lets the user tap any field to insert.
struct AutoFillTextInsertView: View {
    let onLoadItems: (String, TextInsertableItemCategory?) async throws -> [TextInsertableItemSummary]
    let onLoadFields: (String) async throws -> [TextInsertableField]
    let onInsertText: (String) -> Void
    let onCancel: () -> Void

    @State private var selectedCategory: TextInsertableItemCategory?
    @State private var searchText: String = ""
    @State private var items: [TextInsertableItemSummary] = []
    @State private var isLoading: Bool = true
    @State private var errorMessage: String?

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                categoryBar
                    .padding(.horizontal, VaultTokens.Spacing.lg)
                    .padding(.vertical, VaultTokens.Spacing.sm)

                List {
                    if isLoading {
                        HStack(spacing: VaultTokens.Spacing.sm) {
                            ProgressView()
                            Text("Unlocking OpenVault…")
                                .foregroundStyle(.secondary)
                        }
                    } else if let errorMessage {
                        ContentUnavailableView(
                            "Unable to Load Vault",
                            systemImage: "lock.slash",
                            description: Text(errorMessage)
                        )
                    } else if items.isEmpty {
                        ContentUnavailableView(
                            "No Matching Items",
                            systemImage: "doc.text.magnifyingglass",
                            description: Text("Try a different search term or category.")
                        )
                    } else {
                        ForEach(items) { item in
                            NavigationLink {
                                AutoFillTextInsertFieldListView(
                                    item: item,
                                    onLoadFields: onLoadFields,
                                    onInsertText: onInsertText
                                )
                            } label: {
                                HStack(spacing: VaultTokens.Spacing.md) {
                                    ItemTileBadge(
                                        symbolName: symbolName(for: item.category),
                                        accentColor: accentColor(for: item.category)
                                    )
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text(item.title)
                                            .font(VaultTokens.Typography.headline)
                                            .foregroundStyle(.primary)
                                            .lineLimit(1)
                                        if let subtitle = item.subtitle, !subtitle.isEmpty {
                                            Text(subtitle)
                                                .font(VaultTokens.Typography.subheadline)
                                                .foregroundStyle(.secondary)
                                                .lineLimit(1)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: Text("Search vault"))
            .navigationTitle("Insert from OpenVault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        onCancel()
                    } label: {
                        Image(systemName: "xmark")
                            .font(.body.weight(.semibold))
                    }
                    .accessibilityLabel("Close")
                }
            }
            .task(id: "\(searchText)|\(selectedCategory?.rawValue ?? "all")") {
                await reloadItems()
            }
        }
    }

    private var categoryBar: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: VaultTokens.Spacing.xs) {
                categoryChip(title: "All", category: nil)
                categoryChip(title: "Cards", category: .card)
                categoryChip(title: "Identities", category: .identity)
                categoryChip(title: "Logins", category: .login)
                categoryChip(title: "Notes", category: .secureNote)
            }
        }
    }

    private func categoryChip(title: LocalizedStringKey, category: TextInsertableItemCategory?) -> some View {
        let isSelected = selectedCategory == category
        return Button {
            selectedCategory = category
        } label: {
            Text(title)
                .font(VaultTokens.Typography.footnote.weight(.medium))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .foregroundStyle(isSelected ? Color.white : .primary)
                .background(
                    isSelected ? Color.accentColor : VaultTokens.Colors.subtleFill,
                    in: Capsule()
                )
        }
        .buttonStyle(.plain)
    }

    private func reloadItems() async {
        isLoading = items.isEmpty && errorMessage == nil
        do {
            items = try await onLoadItems(searchText, selectedCategory)
            errorMessage = nil
        } catch {
            items = []
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }

    private func symbolName(for category: TextInsertableItemCategory) -> String {
        switch category {
        case .login: "key.fill"
        case .card: "creditcard.fill"
        case .identity: "person.text.rectangle.fill"
        case .secureNote: "note.text"
        }
    }

    private func accentColor(for category: TextInsertableItemCategory) -> Color {
        switch category {
        case .login: .blue
        case .card: .green
        case .identity: .purple
        case .secureNote: .orange
        }
    }
}

private struct AutoFillTextInsertFieldListView: View {
    let item: TextInsertableItemSummary
    let onLoadFields: (String) async throws -> [TextInsertableField]
    let onInsertText: (String) -> Void

    @State private var fields: [TextInsertableField] = []
    @State private var isLoading = true
    @State private var errorMessage: String?

    var body: some View {
        List {
            if isLoading {
                ProgressView()
            } else if let errorMessage {
                ContentUnavailableView(
                    "Unable to Decrypt Item",
                    systemImage: "exclamationmark.triangle",
                    description: Text(errorMessage)
                )
            } else if fields.isEmpty {
                ContentUnavailableView(
                    "No Insertable Fields",
                    systemImage: "text.badge.xmark",
                    description: Text("This item has no text fields available to insert.")
                )
            } else {
                Section("Tap a field to insert") {
                    ForEach(fields) { field in
                        Button {
                            onInsertText(field.value)
                        } label: {
                            HStack(spacing: VaultTokens.Spacing.md) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(field.label)
                                        .font(VaultTokens.Typography.caption.weight(.medium))
                                        .foregroundStyle(.secondary)
                                    Text(field.displayValue)
                                        .font(field.isSensitive ? .body.monospaced() : VaultTokens.Typography.body)
                                        .foregroundStyle(.primary)
                                        .lineLimit(2)
                                }
                                Spacer(minLength: 0)
                                Image(systemName: "text.insert")
                                    .foregroundStyle(Color.accentColor)
                                    .accessibilityHidden(true)
                            }
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .navigationTitle(item.title)
        .navigationBarTitleDisplayMode(.inline)
        .task {
            do {
                fields = try await onLoadFields(item.cipherID)
                errorMessage = nil
            } catch {
                errorMessage = error.localizedDescription
            }
            isLoading = false
        }
    }
}
#endif
