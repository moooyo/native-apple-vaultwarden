import Observation
import SwiftUI
import VaultCore
import VaultUI

@MainActor
@Observable
final class AutoFillPickerModel {
    enum StatusKind: Equatable { case loading, info, error }

    var domainLabel: String = ""
    var kind: CredentialKind = .password
    var candidates: [CredentialCandidate] = []
    var statusMessage: String?
    var statusKind: StatusKind = .loading
    var searchText: String = ""
    var canRetryUnlock: Bool = false

    var onSelect: (CredentialCandidate) -> Void = { _ in }
    var onSearch: (String) -> Void = { _ in }
    var onRetryUnlock: () -> Void = {}
    var onCancel: () -> Void = {}
}

/// Clean native SwiftUI AutoFill picker backed by `@Observable` state and `.searchable`.
struct AutoFillPickerView: View {
    @Bindable var model: AutoFillPickerModel
    @State private var selectionTrigger = 0

    var body: some View {
        NavigationStack {
            Group {
                if let status = model.statusMessage, model.candidates.isEmpty {
                    statusPlaceholder(message: status)
                } else if model.candidates.isEmpty {
                    ContentUnavailableView {
                        Label { Text("No Matching Items", bundle: .vaultUI) } icon: { Image(systemName: emptySymbol) }
                    } description: {
                        if model.searchText.isEmpty {
                            Text("Search your vault to pick a credential.", bundle: .vaultUI)
                        } else {
                            Text("No items match \"\(model.searchText)\".", bundle: .vaultUI)
                        }
                    }
                } else {
                    List(model.candidates) { candidate in
                        Button {
                            selectionTrigger &+= 1
                            model.onSelect(candidate)
                        } label: {
                            candidateRow(candidate)
                        }
                        .buttonStyle(.plain)
                    }
                    #if os(iOS)
                    .listStyle(.insetGrouped)
                    #else
                    .listStyle(.inset)
                    #endif
                }
            }
            .navigationTitle(navigationTitle)
            #if os(iOS)
            .navigationBarTitleDisplayMode(.inline)
            #endif
            .searchable(text: $model.searchText, prompt: Text("Search vault…", bundle: .vaultUI))
            .task(id: model.searchText) {
                let trimmed = model.searchText.trimmingCharacters(in: .whitespacesAndNewlines)
                if !trimmed.isEmpty {
                    try? await Task.sleep(for: .milliseconds(120))
                    guard !Task.isCancelled else { return }
                }
                model.onSearch(trimmed)
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(action: model.onCancel) { Text("Cancel", bundle: .vaultUI) }
                }
            }
            .sensoryFeedback(.selection, trigger: selectionTrigger)
        }
        #if os(macOS)
        .frame(minWidth: 380, idealWidth: 420, minHeight: 420, idealHeight: 480)
        #endif
    }

    private var navigationTitle: String {
        model.domainLabel.isEmpty ? "OpenVault" : model.domainLabel
    }

    private var emptySymbol: String {
        switch model.kind {
        case .password: "key.fill"
        case .oneTimeCode: "timer"
        case .passkey: "person.badge.key.fill"
        }
    }

    @ViewBuilder
    private func statusPlaceholder(message: String) -> some View {
        VStack(spacing: VaultTokens.Spacing.md) {
            if model.statusKind == .loading {
                ProgressView()
            } else {
                Image(systemName: model.statusKind == .error ? "exclamationmark.triangle.fill" : "lock.fill")
                    .font(.largeTitle)
                    .foregroundStyle(model.statusKind == .error ? VaultTokens.Colors.expiring : .secondary)
            }
            Text(message)
                .font(VaultTokens.Typography.subheadline)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, VaultTokens.Spacing.xl)
            if model.canRetryUnlock {
                Button(action: model.onRetryUnlock) {
                    Text("Unlock with Biometrics", bundle: .vaultUI)
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func candidateRow(_ candidate: CredentialCandidate) -> some View {
        HStack(spacing: VaultTokens.Spacing.md) {
            ItemTileBadge(
                symbolName: candidate.kind == .passkey ? "person.badge.key.fill" : (candidate.kind == .oneTimeCode ? "timer" : "key.fill"),
                monogram: String(candidate.title.prefix(2)),
                accentColor: candidate.kind == .passkey ? .blue : (candidate.kind == .oneTimeCode ? .orange : .accentColor),
                size: 34
            )
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(candidate.title).font(VaultTokens.Typography.headline).lineLimit(1)
                    if candidate.favorite {
                        Image(systemName: "star.fill").font(.caption2).foregroundStyle(VaultTokens.Colors.pinned)
                    }
                }
                if let sub = candidate.subtitle ?? candidate.username, !sub.isEmpty {
                    Text(sub).font(VaultTokens.Typography.caption).foregroundStyle(.secondary).lineLimit(1)
                }
            }
            Spacer(minLength: 8)
            if candidate.reprompt != 0 {
                Image(systemName: "lock.fill").font(.caption).foregroundStyle(VaultTokens.Colors.expiring)
            }
        }
        .contentShape(Rectangle())
    }
}
