import SwiftUI
import VaultDesignSystem
import VaultReader

/// Compact, privacy-preserving AutoFill credential picker shared by iOS and signed macOS.
/// Displays only domain/username/passkey metadata — never plaintext secrets.
struct AutoFillPickerView: View {
    let requestingDomain: String
    let candidates: [CredentialCandidate]
    let statusMessage: String?
    let onSearch: (String) -> Void
    let onSelect: (CredentialCandidate) -> Void
    let onCancel: () -> Void

    @State private var searchText = ""

    var body: some View {
        NavigationStack {
            List {
                if let statusMessage {
                    Section {
                        Label(statusMessage, systemImage: "lock.shield")
                            .font(VaultTokens.Typography.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }

                if candidates.isEmpty {
                    ContentUnavailableView(
                        "No Matching Credentials",
                        systemImage: "key.slash",
                        description: Text(
                            requestingDomain.isEmpty
                                ? "Search your vault or unlock OpenVault."
                                : "No saved credentials matched \(requestingDomain)."
                        )
                    )
                } else {
                    Section(requestingDomain.isEmpty ? "Credentials" : requestingDomain) {
                        ForEach(candidates) { candidate in
                            Button {
                                onSelect(candidate)
                            } label: {
                                HStack(spacing: VaultTokens.Spacing.md) {
                                    ItemTileBadge(
                                        symbolName: symbolName(for: candidate.kind),
                                        accentColor: accentColor(for: candidate.kind)
                                    )
                                    VStack(alignment: .leading, spacing: 2) {
                                        HStack(spacing: VaultTokens.Spacing.xs) {
                                            Text(candidate.title)
                                                .font(VaultTokens.Typography.headline)
                                                .foregroundStyle(.primary)
                                            if candidate.recentlyUsed {
                                                Text("Recent")
                                                    .font(VaultTokens.Typography.caption)
                                                    .padding(.horizontal, 6)
                                                    .padding(.vertical, 2)
                                                    .background(VaultTokens.Colors.subtleFill, in: Capsule())
                                            }
                                        }
                                        if let username = candidate.username, !username.isEmpty {
                                            Text(username)
                                                .font(VaultTokens.Typography.subheadline)
                                                .foregroundStyle(.secondary)
                                        }
                                    }
                                    Spacer()
                                    if candidate.kind == .passkey {
                                        Image(systemName: "person.badge.key.fill")
                                            .foregroundStyle(.secondary)
                                    } else if candidate.hasTOTP {
                                        Image(systemName: "timer")
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
            }
            .searchable(text: $searchText, prompt: "Search Vault")
            .onChange(of: searchText) { _, newValue in
                onSearch(newValue)
            }
            .navigationTitle("OpenVault")
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel", action: onCancel)
                }
            }
        }
    }

    private func symbolName(for kind: CredentialCandidateKind) -> String {
        switch kind {
        case .password: "key.fill"
        case .oneTimeCode: "clock.badge.checkmark.fill"
        case .passkey: "person.badge.key.fill"
        }
    }

    private func accentColor(for kind: CredentialCandidateKind) -> Color {
        switch kind {
        case .password: .blue
        case .oneTimeCode: .orange
        case .passkey: .indigo
        }
    }
}
