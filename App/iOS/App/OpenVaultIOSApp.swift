import SwiftUI
import VaultBase
import VaultCore
import VaultUI

// MARK: - App Entry Point

@main
struct OpenVaultIOSApp: App {
    @State private var root = IOSCompositionRoot()

    init() {
        ProcessHardening.disableCoreDumps()
    }

    var body: some Scene {
        WindowGroup("OpenVault") {
            IOSRootView(root: root)
        }
    }
}

// MARK: - Root Scene Lifecycle & Privacy Shield

private struct IOSRootView: View {
    let root: IOSCompositionRoot

    @Environment(\.scenePhase) private var scenePhase
    @State private var isScreenCaptured = false

    private var isUnlocked: Bool {
        root.store?.isUnlocked == true
    }

    private var isLocked: Bool {
        if case .locked = root.store?.phase { return true }
        return false
    }

    private var showPrivacyShield: Bool {
        guard root.store != nil, !isLocked else { return false }
        return scenePhase != .active || !root.foregroundReady || (isUnlocked && isScreenCaptured)
    }

    var body: some View {
        content
            .allowsHitTesting(!showPrivacyShield)
            .accessibilityHidden(showPrivacyShield)
            .background(
                IOSWindowPrivacyShieldOverlay(
                    isVisible: showPrivacyShield,
                    protectScreenCapture: isUnlocked,
                    dismissKeyboard: scenePhase == .background,
                    onScreenCaptureChanged: { isScreenCaptured = $0 }
                )
                .allowsHitTesting(false)
            )
            .onChange(of: scenePhase, initial: true) { _, newPhase in
                root.updateScenePhase(newPhase)
            }
    }

    @ViewBuilder
    private var content: some View {
        if let error = root.bootstrapError {
            VStack(spacing: VaultTokens.Spacing.lg) {
                OpenVaultAppIconTile(size: 64)
                Text("Unable to Open Vault", bundle: .vaultUI)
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
                    Label { Text("Retry", bundle: .vaultUI) } icon: { Image(systemName: "arrow.clockwise") }
                }
                .buttonStyle(.borderedProminent)
                .buttonBorderShape(.capsule)
                .controlSize(.large)
            }
            .padding(VaultTokens.Spacing.xl)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        } else if let store = root.store {
            VaultSessionRouterView(
                store: store,
                isBiometricAutoTriggerPaused: !root.foregroundReady,
                animatePhaseTransitions: scenePhase == .active && root.foregroundReady,
                onAuthenticated: { root.recordUserActivity() },
                onSignOut: { Task { await store.signOut() } }
            ) { _ in
                IOSUnlockedWorkspace(store: store, onActivity: { root.recordUserActivity() })
                    .id(store.contentGeneration)
            }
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
                ProgressView().accessibilityLabel(Text("Loading OpenVault", bundle: .vaultUI))
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(VaultTokens.Colors.groupedBackground.ignoresSafeArea())
        }
    }
}
