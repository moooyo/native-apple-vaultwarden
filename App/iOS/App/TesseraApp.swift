import SwiftUI
import BackgroundTasks
import UIShared
import DesignSystem
import VaultRepository
import AppShared

@available(iOS 27.0, *)
@main
struct TesseraApp: App {
    @State private var environment = AppEnvironment(platform: .iOS)
    @Environment(\.scenePhase) private var scenePhase
    @State private var needsForegroundPreparation = true
    @State private var foregroundVisit: UInt64 = 0

    init() {
        AppEnvironment.registerBackgroundRefreshHandler(identifier: BackgroundIdentifiers.sync)
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if environment.didSeedSession {
                    RootView(
                        auth: environment.auth,
                        vault: environment.vault,
                        settings: environment.settings,
                        dataRevision: environment.dataRevision
                    )
                    .id(environment.authStateGeneration)
                    .environment(\.vaultSecurityTools, environment.vaultSecurityTools)
                    .environment(\.deviceApprovalLogin, environment.deviceApproval)
                } else {
                    VStack(spacing: Spacing.xl) {
                        OpenVaultMark(size: 72)
                        ProgressView("正在恢复保险库…")
                            .controlSize(.large)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background(Palette.groupedBackground)
                }
            }
            .task {
                await environment.seedSessionIfPresent()
            }
            .onChange(of: environment.settings.serverURL) { _, _ in
                environment.persistSettings()
            }
            .onChange(of: environment.settings.autoLockTimeout) { _, _ in
                environment.persistSettings()
            }
            .onChange(of: environment.settings.biometricUnlockEnabled) { _, _ in
                environment.handleBiometricSettingChanged()
            }
            .modifier(OpenVaultWindowPrivacy(foregroundPrepared: !needsForegroundPreparation))
            .task(id: scenePhase == .active ? foregroundVisit : nil) {
                guard scenePhase == .active, needsForegroundPreparation else { return }
                await environment.prepareIOSForeground()
                guard !Task.isCancelled else { return }
                needsForegroundPreparation = false
            }
            .task(id: !needsForegroundPreparation && environment.didSeedSession ? foregroundVisit : nil) {
                guard !needsForegroundPreparation, environment.didSeedSession, scenePhase == .active,
                      await environment.auth.isUnlocked(), !Task.isCancelled else { return }
                await environment.performSync()
            }
        }
        .onChange(of: scenePhase) { _, newPhase in
            guard newPhase == .background else { return }
            needsForegroundPreparation = true
            foregroundVisit &+= 1
            environment.handleEnterBackground()
            environment.scheduleBackgroundRefresh(identifier: BackgroundIdentifiers.sync)
        }
    }
}

@available(iOS 27.0, *)
private struct OpenVaultWindowPrivacy: ViewModifier {
    // The app-level scene phase is aggregated across windows; snapshots are per window.
    @Environment(\.scenePhase) private var scenePhase
    let foregroundPrepared: Bool

    func body(content: Content) -> some View {
        let ready = scenePhase == .active && foregroundPrepared
        content
            .environment(\.unlockForegroundReady, ready)
            .accessibilityHidden(!ready)
            .allowsHitTesting(ready)
            .overlay {
                if !ready { OpenVaultPrivacyShield().transition(.identity) }
            }
    }
}

@available(iOS 27.0, *)
private struct OpenVaultPrivacyShield: View {
    var body: some View {
        ZStack {
            Palette.groupedBackground.ignoresSafeArea()
            VStack(spacing: 14) {
                OpenVaultMark(size: 64)
                Label("OpenVault 已隐藏", systemImage: "lock.fill")
                    .font(.headline)
                    .foregroundStyle(Palette.secondaryText)
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("OpenVault 内容已隐藏")
    }
}

enum BackgroundIdentifiers {
    static let sync = "dev.moooyo.tessera.sync"
}
