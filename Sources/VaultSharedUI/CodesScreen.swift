import SwiftUI
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol
import VaultViewModels

/// Live authenticator verification codes screen with 1-second `TimelineView` ticking,
/// grouped-in-threes monospaced digits, 3 pt `OTPCountdownBar`, and tap-to-copy.
public struct CodesScreen: View {
    @Environment(\.platformBridge) private var platformBridge

    private let viewModel: CodesViewModel
    private let accountID: String
    private let clipboardLifetime: TimeInterval?

    public init(
        viewModel: CodesViewModel,
        accountID: String,
        clipboardLifetime: TimeInterval?
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.clipboardLifetime = clipboardLifetime
    }

    public var body: some View {
        @Bindable var viewModel = viewModel

        TimelineView(.periodic(from: .now, by: 1)) { context in
            let tickSecond = Int(context.date.timeIntervalSince1970)
            let entries = viewModel.filteredEntries

            Group {
                if viewModel.isLoading && viewModel.entries.isEmpty {
                    ProgressView()
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if entries.isEmpty {
                    emptyStateView
                } else {
                    ScrollView {
                        VStack(spacing: VaultTokens.Spacing.md) {
                            if let error = viewModel.errorMessage {
                                ErrorBannerView(message: error) {
                                    Task {
                                        await viewModel.load(accountID: accountID, at: context.date)
                                    }
                                }
                            }

                            LazyVGrid(
                                columns: [GridItem(.adaptive(minimum: 280), spacing: VaultTokens.Spacing.md)],
                                spacing: VaultTokens.Spacing.md
                            ) {
                                ForEach(entries) { entry in
                                    codeCard(for: entry)
                                }
                            }
                        }
                        .padding(VaultTokens.Spacing.lg)
                    }
                }
            }
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
            .searchable(
                text: $viewModel.searchQuery,
                prompt: Text("Search verification codes", bundle: .module)
            )
            .navigationTitle(Text("Codes", bundle: .module))
            .task(id: accountID) {
                await viewModel.load(accountID: accountID, at: Date())
            }
            .task(id: tickSecond) {
                guard !viewModel.entries.isEmpty else { return }
                await viewModel.tick(accountID: accountID, at: context.date)
            }
        }
    }

    // MARK: - Subviews

    private var emptyStateView: some View {
        Group {
            if !viewModel.searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                ContentUnavailableView {
                    Label {
                        Text("No Matching Codes", bundle: .module)
                    } icon: {
                        Image(systemName: "magnifyingglass")
                    }
                } description: {
                    Text("No authenticator codes match your search.", bundle: .module)
                }
            } else {
                ContentUnavailableView {
                    Label {
                        Text("No Verification Codes", bundle: .module)
                    } icon: {
                        Image(systemName: "timer")
                    }
                } description: {
                    Text("Add an authenticator key to a login item to generate live verification codes.", bundle: .module)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func codeCard(for entry: TOTPEntry) -> some View {
        ConcentricRectangleCard {
            VStack(alignment: .leading, spacing: VaultTokens.Spacing.md) {
                HStack(spacing: VaultTokens.Spacing.md) {
                    ItemTileBadge(
                        symbolName: entry.summary.type.symbolName,
                        monogram: entry.summary.name,
                        accentColor: entry.summary.type.accentColor,
                        size: 36
                    )

                    VStack(alignment: .leading, spacing: VaultTokens.Spacing.xxs) {
                        Text(entry.summary.name)
                            .font(VaultTokens.Typography.headline)
                            .lineLimit(1)

                        if let subtitle = entry.summary.subtitle, !subtitle.isEmpty {
                            Text(subtitle)
                                .font(VaultTokens.Typography.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                    }

                    Spacer()
                }

                VerificationCodeField(
                    code: entry.snapshot.code,
                    secondsRemaining: TimeInterval(entry.snapshot.secondsRemaining),
                    period: TimeInterval(entry.snapshot.period),
                    font: VaultTokens.Typography.monospacedCode,
                    onCopy: {
                        platformBridge.copySecret(entry.snapshot.code, lifetime: clipboardLifetime)
                    }
                )
            }
        }
    }
}
