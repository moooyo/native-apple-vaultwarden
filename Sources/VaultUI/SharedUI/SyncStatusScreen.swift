import SwiftUI
import VaultCore
import VaultPrimitives

/// Concise synchronization status screen with manual sync and AutoFill handoff draining.
public struct SyncStatusScreen: View {
    @Environment(\.scenePhase) private var scenePhase

    private let viewModel: SyncStatusViewModel
    private let accountID: String
    private let showsNavigationTitle: Bool
    @State private var syncHapticTrigger = 0

    public init(
        viewModel: SyncStatusViewModel,
        accountID: String,
        showsNavigationTitle: Bool = true
    ) {
        self.viewModel = viewModel
        self.accountID = accountID
        self.showsNavigationTitle = showsNavigationTitle
    }

    public var body: some View {
        Form {
            if let error = viewModel.errorMessage {
                Section {
                    ErrorBannerView(message: error) { Task { await viewModel.loadStatus() } }
                }
            }

            Section {
                LabeledContent {
                    if let lastSync = viewModel.lastSuccessfulPullAt {
                        Text(lastSync, format: .dateTime).foregroundStyle(.secondary)
                    } else {
                        Text("Never", bundle: .module).foregroundStyle(.secondary)
                    }
                } label: { Text("Last Sync", bundle: .module) }

                LabeledContent {
                    Text("\(viewModel.statusReport.totalCiphers)").foregroundStyle(.secondary)
                } label: { Text("Items", bundle: .module) }

                LabeledContent {
                    Text("\(viewModel.statusReport.totalFolders)").foregroundStyle(.secondary)
                } label: { Text("Folders", bundle: .module) }

                if let err = viewModel.statusReport.lastError, !err.isEmpty {
                    Text(err).font(VaultTokens.Typography.footnote).foregroundStyle(.red)
                }

                HStack(spacing: VaultTokens.Spacing.md) {
                    Button {
                        Task {
                            if (try? await viewModel.sync(forceFullSync: false)) != nil {
                                syncHapticTrigger &+= 1
                            }
                        }
                    } label: {
                        if viewModel.isSyncing {
                            ProgressView().controlSize(.small)
                        } else {
                            Label { Text("Sync Now", bundle: .module) } icon: { Image(systemName: "arrow.triangle.2.circlepath") }
                        }
                    }
                    .disabled(viewModel.isSyncing)

                    Button {
                        Task {
                            if (try? await viewModel.sync(forceFullSync: true)) != nil {
                                syncHapticTrigger &+= 1
                            }
                        }
                    } label: { Text("Full Sync", bundle: .module) }
                    .disabled(viewModel.isSyncing)
                }
            } header: { Text("Vault Sync", bundle: .module) }

            Section {
                let pending = viewModel.pendingAutoFillStatus
                LabeledContent {
                    Text("\(pending.totalPendingCount)").foregroundStyle(.secondary)
                } label: { Text("Staged AutoFill Items", bundle: .module) }

                if pending.hasPendingEvents {
                    Button {
                        Task { _ = await viewModel.drainAutoFillHandoffs() }
                    } label: {
                        Label { Text("Upload Staged AutoFill Items", bundle: .module) } icon: { Image(systemName: "icloud.and.arrow.up") }
                    }
                }
            } header: { Text("AutoFill Handoff", bundle: .module) }
        }
        .formStyle(.grouped)
        .navigationTitle(showsNavigationTitle ? Text("Sync Status", bundle: .module) : Text(""))
        .task(id: accountID) { await viewModel.loadStatus() }
        .onChange(of: scenePhase) { _, phase in if phase == .active { Task { await viewModel.loadStatus() } } }
        .sensoryFeedback(.success, trigger: syncHapticTrigger)
    }
}
