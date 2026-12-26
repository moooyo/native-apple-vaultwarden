import SwiftUI
import VaultBase
import VaultCore

/// Store-first synchronization status screen.
public struct SyncStatusScreen: View {
    private enum SyncKind {
        case incremental
        case full
    }

    private let store: VaultStore
    private let showsNavigationTitle: Bool
    @State private var activeSyncKind: SyncKind?
    @State private var syncHapticTrigger = 0

    public init(store: VaultStore, showsNavigationTitle: Bool = true) {
        self.store = store
        self.showsNavigationTitle = showsNavigationTitle
    }

    public var body: some View {
        if showsNavigationTitle {
            syncForm.navigationTitle(Text("Sync Status", bundle: .module))
        } else {
            syncForm
        }
    }

    private var syncForm: some View {
        Form {
            if let err = store.syncStatus.lastError, !err.isEmpty {
                Section {
                    ErrorBannerView(message: err, isInline: true) {
                        runSync(forceFullSync: false)
                    }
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
                    Text(store.activeCount(), format: .number).monospacedDigit()
                } label: { Text("Items", bundle: .module) }

                LabeledContent {
                    Text(store.folders.count, format: .number).monospacedDigit()
                } label: { Text("Folders", bundle: .module) }

                HStack(spacing: 10) {
                    Button {
                        runSync(forceFullSync: false)
                    } label: {
                        HStack(spacing: 6) {
                            if store.isSyncing && activeSyncKind != .full {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "arrow.triangle.2.circlepath")
                            }
                            Text("Sync Now", bundle: .module)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .buttonBorderShape(.capsule)
                    .disabled(store.isSyncing)

                    Button {
                        runSync(forceFullSync: true)
                    } label: {
                        HStack(spacing: 6) {
                            if store.isSyncing && activeSyncKind == .full {
                                ProgressView().controlSize(.small)
                            }
                            Text("Full Sync", bundle: .module)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .disabled(store.isSyncing)
                }
                .padding(.vertical, 4)
            } header: {
                Text("Vault Sync", bundle: .module)
            } footer: {
                Text("Sync Now checks for recent server changes. Full Sync re-downloads your entire vault.", bundle: .module)
            }
        }
        .formStyle(.grouped)
        .sensoryFeedback(.success, trigger: syncHapticTrigger)
    }

    private func runSync(forceFullSync: Bool) {
        activeSyncKind = forceFullSync ? .full : .incremental
        Task {
            defer { activeSyncKind = nil }
            if await store.sync(forceFullSync: forceFullSync) != nil {
                syncHapticTrigger &+= 1
            }
        }
    }
}
