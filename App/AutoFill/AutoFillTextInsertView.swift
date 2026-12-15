#if os(iOS)
import SwiftUI
import VaultDesignSystem
import VaultAutoFillEngine

/// Two-stage iOS `ProvidesTextToInsert` picker:
/// Stage 1 browses display-only summaries across Logins, Cards, Identities, and Secure Notes.
/// Stage 2 JIT-decrypts a single chosen item and lets the user tap any field to insert.
struct AutoFillTextInsertView: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast

    let onLoadItems: (String, TextInsertableItemCategory?) async throws -> [TextInsertableItemSummary]
    let onLoadFields: (String) async throws -> [TextInsertableField]
    let onInsertText: (String) -> Void
    let onCancel: () -> Void

    @State private var selectedCategory: TextInsertableItemCategory?
    @State private var searchText: String = ""
    @State private var items: [TextInsertableItemSummary] = []
    @State private var isLoading: Bool = true
    @State private var errorMessage: String?
    @State private var categoryHapticTrigger: Int = 0
    @State private var reloadTrigger: Int = 0

    var body: some View {
        NavigationStack {
            List {
                Section {
                    categoryBar
                        .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                        .listRowBackground(Color.clear)
                }

                if isLoading {
                    HStack(spacing: VaultTokens.Spacing.sm) {
                        ProgressView()
                        Text("Unlocking OpenVault…")
                            .foregroundStyle(.secondary)
                    }
                } else if let errorMessage {
                    ContentUnavailableView {
                        Label("Unable to Load Vault", systemImage: "lock.slash")
                    } description: {
                        Text(errorMessage)
                    } actions: {
                        Button("Try Again") {
                            reloadTrigger &+= 1
                        }
                        .buttonStyle(.borderedProminent)
                    }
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
            .listStyle(.insetGrouped)
            .searchable(text: $searchText, prompt: Text("Search vault"))
            .navigationTitle("Insert from OpenVault")
            .navigationBarTitleDisplayMode(.inline)
            .vaultHaptic(.selection, trigger: categoryHapticTrigger)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button(role: .close, action: onCancel)
                }
            }
            .task(id: "\(searchText)|\(selectedCategory?.rawValue ?? "all")|\(reloadTrigger)") {
                let trimmed = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    do {
                        try await Task.sleep(for: .milliseconds(120))
                    } catch {
                        return
                    }
                    guard !Task.isCancelled else { return }
                }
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
            .padding(.horizontal, VaultTokens.Spacing.lg)
        }
        .scrollEdgeEffectStyle(.soft, for: .horizontal)
    }

    private func categoryChip(title: LocalizedStringKey, category: TextInsertableItemCategory?) -> some View {
        let isSelected = selectedCategory == category
        let selectedFg = VaultTokens.Colors.onAccentForeground(
            colorScheme: colorScheme,
            contrast: contrast
        )
        let unselectedFill: Color = colorScheme == .dark
            ? VaultTokens.Colors.subtleFill
            : VaultTokens.Colors.cardBackground

        return Button {
            selectedCategory = category
            categoryHapticTrigger &+= 1
        } label: {
            Text(title)
                .font(VaultTokens.Typography.footnote.weight(.semibold))
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .foregroundStyle(isSelected ? selectedFg : .primary)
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
                .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                .contentShape(Capsule())
        }
        .buttonStyle(VaultPressButtonStyle(pressedScale: 0.94))
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private func reloadItems() async {
        isLoading = items.isEmpty && errorMessage == nil
        do {
            let loaded = try await onLoadItems(searchText, selectedCategory)
            guard !Task.isCancelled else { return }
            items = loaded
            errorMessage = nil
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled else { return }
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
    @State private var insertHapticTrigger = 0
    @State private var reloadTrigger = 0

    var body: some View {
        List {
            if isLoading {
                ProgressView()
            } else if let errorMessage {
                ContentUnavailableView {
                    Label("Unable to Decrypt Item", systemImage: "exclamationmark.triangle")
                } description: {
                    Text(errorMessage)
                } actions: {
                    Button("Try Again") {
                        reloadTrigger &+= 1
                    }
                    .buttonStyle(.borderedProminent)
                }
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
                            insertHapticTrigger &+= 1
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
                                        .privacySensitive(field.isSensitive)
                                }
                                Spacer(minLength: 0)
                                Image(systemName: "text.insert")
                                    .foregroundStyle(Color.accentColor)
                                    .accessibilityHidden(true)
                            }
                            .frame(minHeight: VaultTokens.Spacing.minTouchTarget)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
        .vaultHaptic(.lightImpact, trigger: insertHapticTrigger)
        .navigationTitle(item.title)
        .navigationBarTitleDisplayMode(.inline)
        .task(id: reloadTrigger) {
            await loadFields()
        }
    }

    private func loadFields() async {
        isLoading = true
        do {
            let loaded = try await onLoadFields(item.cipherID)
            guard !Task.isCancelled else { return }
            fields = loaded
            errorMessage = nil
        } catch is CancellationError {
            return
        } catch {
            guard !Task.isCancelled else { return }
            errorMessage = error.localizedDescription
        }
        isLoading = false
    }
}
#endif
