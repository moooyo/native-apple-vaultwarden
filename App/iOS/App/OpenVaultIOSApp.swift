import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - App Entry Point

@main
struct OpenVaultIOSApp: App {
    @State private var root = IOSCompositionRoot()

    var body: some Scene {
        WindowGroup("OpenVault") {
            IOSRootView(root: root)
                .preferredColorScheme(root.store?.colorSchemeOverride)
        }
    }
}

// MARK: - Root Scene Lifecycle & Privacy Shield

private struct IOSRootView: View {
    let root: IOSCompositionRoot

    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var screenCaptureMonitor = IOSScreenCaptureMonitor()

    private var showPrivacyShield: Bool {
        scenePhase != .active || !root.foregroundReady || screenCaptureMonitor.isScreenCaptured
    }

    var body: some View {
        content
            .allowsHitTesting(!showPrivacyShield)
            .accessibilityHidden(showPrivacyShield)
            .background(IOSWindowPrivacyShieldOverlay(isVisible: showPrivacyShield).allowsHitTesting(false))
            .onAppear { screenCaptureMonitor.refresh() }
            .onChange(of: scenePhase, initial: true) { _, newPhase in
                if newPhase == .active { screenCaptureMonitor.refresh() }
                root.updateScenePhase(newPhase)
            }
    }

    @ViewBuilder
    private var content: some View {
        if let error = root.bootstrapError {
            VStack(spacing: VaultTokens.Spacing.lg) {
                OpenVaultAppIconTile(size: 64)
                Text("Unable to Open Vault")
                    .font(VaultTokens.Typography.title)
                    .accessibilityAddTraits(.isHeader)
                Text(error)
                    .font(VaultTokens.Typography.body)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 360)
                Button {
                    Task { await root.retryBootstrap() }
                } label: {
                    Label("Retry", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
            .padding(VaultTokens.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        } else if let store = root.store, let generatorModel = root.generatorModel {
            VaultSessionRouterView(
                store: store,
                isBiometricAutoTriggerPaused: !root.foregroundReady,
                onAuthenticated: {
                    root.recordUserActivity()
                    Task { await store.refreshAll() }
                },
                onSignOut: { Task { await store.signOut() } }
            ) { _ in
                IOSUnlockedWorkspace(
                    root: root,
                    store: store,
                    generatorModel: generatorModel
                )
                .id(store.contentGeneration)
            }
            .animation(VaultMotion.smooth(reduceMotion: reduceMotion), value: store.isUnlocked)
            .onChange(of: store.phase) { oldPhase, newPhase in
                if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
                   oldAccount.id == newAccount.id {
                    return
                }
                if case .unlocked(let account) = newPhase {
                    root.recordUserActivity()
                    if account.lastSyncDate == nil {
                        Task { _ = await store.sync(forceFullSync: false) }
                    }
                }
            }
            .onChange(of: store.contentGeneration) { _, _ in
                root.clearUnlockedViewModels()
            }
        } else {
            VStack(spacing: VaultTokens.Spacing.lg) {
                OpenVaultAppIconTile(size: 72)
                ProgressView().accessibilityLabel("Loading OpenVault")
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        }
    }
}
