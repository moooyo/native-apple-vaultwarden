import SwiftUI
import VaultBase
import VaultCore

/// Store-first synchronization status screen.
public struct SyncStatusScreen: View {
    @Environment(\.scenePhase) private var scenePhase

    private let store: VaultStore
    private let showsNavigationTitle: Bool
    @State private var syncHapticTrigger = 0

    public init(store: VaultStore, showsNavigationTitle: Bool = true) {
        self.store = store
        self.showsNavigationTitle = showsNavigationTitle
    }

    public var body: some View {
        Form {
            if let err = store.syncStatus.lastError, !err.isEmpty {
                Section {
                    ErrorBannerView(message: err) { Task { await store.refreshAll() } }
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
                    Text("\(store.allItems.count)").foregroundStyle(.secondary)
                } label: { Text("Items", bundle: .module) }

                LabeledContent {
                    Text("\(store.folders.count)").foregroundStyle(.secondary)
                } label: { Text("Folders", bundle: .module) }

                HStack(spacing: VaultTokens.Spacing.md) {
                    Button {
                        Task {
                            if await store.sync(forceFullSync: false) != nil {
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
                            if await store.sync(forceFullSync: true) != nil {
                                syncHapticTrigger &+= 1
                            }
                        }
                    } label: { Text("Full Sync", bundle: .module) }
                    .disabled(store.isSyncing)
                }
            } header: { Text("Vault Sync", bundle: .module) }
        }
        .formStyle(.grouped)
        .navigationTitle(showsNavigationTitle ? Text("Sync Status", bundle: .module) : Text(""))
        .task { await store.refreshAll() }
        .onChange(of: scenePhase) { _, phase in if phase == .active { Task { await store.refreshAll() } } }
        .sensoryFeedback(.success, trigger: syncHapticTrigger)
    }
}
