import SwiftUI
import VaultBase
import VaultCore

/// Store-first synchronization status screen.
public struct SyncStatusScreen: View {
    private let store: VaultStore
    private let showsNavigationTitle: Bool
    @State private var syncHapticTrigger = 0

    public init(store: VaultStore, showsNavigationTitle: Bool = true) {
        self.store = store
        self.showsNavigationTitle = showsNavigationTitle
    }

    public var body: some View {
        if showsNavigationTitle {
            syncForm.navigationTitle(String(localized: "Sync Status", bundle: .module))
        } else {
            syncForm
        }
    }

    private var syncForm: some View {
        Form {
            if let err = store.syncStatus.lastError, !err.isEmpty {
                Section {
                    ErrorBannerView(message: err, isInline: true) { Task { _ = await store.sync(forceFullSync: false) } }
                }
            }

            Section {
                LabeledContent {
                    if let lastSync = store.syncStatus.lastSyncDate {
                        Text(lastSync, format: .dateTime).foregroundStyle(.secondary)
                    } else {
                        Text("Never synced", bundle: .module).foregroundStyle(.secondary)
                    }
                } label: { Text("Last Sync", bundle: .module) }

                LabeledContent {
                    Text(store.allItems.count, format: .number).monospacedDigit()
                } label: { Text("Items", bundle: .module) }

                LabeledContent {
                    Text(store.folders.count, format: .number).monospacedDigit()
                } label: { Text("Folders", bundle: .module) }

                Button {
                    Task {
                        if await store.sync(forceFullSync: false) != nil { syncHapticTrigger &+= 1 }
                    }
                } label: {
                    HStack {
                        Label { Text("Sync Now", bundle: .module) } icon: { Image(systemName: "arrow.triangle.2.circlepath") }
                        if store.isSyncing {
                            Spacer()
                            ProgressView().controlSize(.small)
                        }
                    }
                }
                .disabled(store.isSyncing)

                Button {
                    Task {
                        if await store.sync(forceFullSync: true) != nil { syncHapticTrigger &+= 1 }
                    }
                } label: { Text("Full Sync", bundle: .module) }
                .disabled(store.isSyncing)
            } header: { Text("Vault Sync", bundle: .module) }
        }
        .formStyle(.grouped)
        .sensoryFeedback(.success, trigger: syncHapticTrigger)
    }
}
