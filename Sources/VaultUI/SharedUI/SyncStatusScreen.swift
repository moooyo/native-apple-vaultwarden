import SwiftUI
import VaultCore
import VaultPrimitives

/// Store-first synchronization, offline Outbox, and AutoFill handoff diagnostics screen.
public struct SyncStatusScreen: View {
    @Environment(\.scenePhase) private var scenePhase

    private let store: VaultStore
    private let accountID: String
    private let showsNavigationTitle: Bool
    @State private var syncHapticTrigger = 0

    public init(
        store: VaultStore,
        accountID: String,
        showsNavigationTitle: Bool = true
    ) {
        self.store = store
        self.accountID = accountID
        self.showsNavigationTitle = showsNavigationTitle
    }

    public var body: some View {
        Form {
            if let error = store.syncErrorMessage {
                Section {
                    ErrorBannerView(message: error) { Task { await store.refreshAll() } }
                }
            }

            Section {
                LabeledContent {
                    if let lastSync = store.syncStatus.lastSyncDate {
                        Text(lastSync, format: .dateTime).foregroundStyle(.secondary)
                    } else {
                        Text("Never", bundle: .module).foregroundStyle(.secondary)
                    }
                } label: { Text("Last Sync", bundle: .module) }

                LabeledContent {
                    Text("\(store.syncStatus.totalCiphers)").foregroundStyle(.secondary)
                } label: { Text("Items", bundle: .module) }

                LabeledContent {
                    Text("\(store.syncStatus.totalFolders)").foregroundStyle(.secondary)
                } label: { Text("Folders", bundle: .module) }

                if let err = store.syncStatus.lastError, !err.isEmpty {
                    Text(err).font(VaultTokens.Typography.footnote).foregroundStyle(.red)
                }

                HStack(spacing: VaultTokens.Spacing.md) {
                    Button {
                        Task {
                            if (try? await store.sync(forceFullSync: false)) != nil {
                                syncHapticTrigger &+= 1
                            }
                        }
                    } label: {
                        if store.isSyncing {
                            ProgressView().controlSize(.small)
                        } else {
                            Label { Text("Sync Now", bundle: .module) } icon: { Image(systemName: "arrow.triangle.2.circlepath") }
                        }
                    }
                    .disabled(store.isSyncing)

                    Button {
                        Task {
                            if (try? await store.sync(forceFullSync: true)) != nil {
                                syncHapticTrigger &+= 1
                            }
                        }
                    } label: { Text("Full Sync", bundle: .module) }
                    .disabled(store.isSyncing)
                }
            } header: { Text("Vault Sync", bundle: .module) }

            Section {
                LabeledContent {
                    Text("\(store.pendingOutboxCount)").foregroundStyle(.secondary)
                } label: { Text("Pending Offline Changes", bundle: .module) }

                if store.pendingOutboxCount > 0 {
                    Button {
                        Task {
                            let uploaded = await store.drainOfflineOutbox()
                            if uploaded > 0 { syncHapticTrigger &+= 1 }
                        }
                    } label: {
                        Label { Text("Upload Offline Changes", bundle: .module) } icon: { Image(systemName: "icloud.and.arrow.up") }
                    }
                    .disabled(store.isSyncing)
                }

                let pending = store.pendingAutoFillStatus
                LabeledContent {
                    Text("\(pending.totalPendingCount)").foregroundStyle(.secondary)
                } label: { Text("Staged AutoFill Items", bundle: .module) }

                if pending.hasPendingEvents {
                    Button {
                        Task { _ = await store.drainAutoFillHandoffs() }
                    } label: {
                        Label { Text("Upload Staged AutoFill Items", bundle: .module) } icon: { Image(systemName: "icloud.and.arrow.up") }
                    }
                    .disabled(store.isDrainingAutoFill)
                }
            } header: { Text("Offline Queue & AutoFill", bundle: .module) }
        }
        .formStyle(.grouped)
        .navigationTitle(showsNavigationTitle ? Text("Sync Status", bundle: .module) : Text(""))
        .task(id: accountID) { await store.refreshAll() }
        .onChange(of: scenePhase) { _, phase in if phase == .active { Task { await store.refreshAll() } } }
        .sensoryFeedback(.success, trigger: syncHapticTrigger)
    }
}
