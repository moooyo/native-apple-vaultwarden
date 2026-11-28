// Xcode-only target (UI-iOS / UI-mac). Not part of the SPM build.
//
// RootView — the top-level iOS scene router. It switches between the login flow,
// the unlock screen, and the main tab UI based on the auth/unlock lifecycle.
//
// Auth/unlock state lives outside the view models in UIShared (those drive a single
// screen each), so this view keeps a small `Phase` of its own and asks `AuthService`
// whether the vault is unlocked on appear and after each login/unlock transition.

import SwiftUI
import UIShared
import DesignSystem
import VaultRepository

@available(iOS 27.0, *)
public struct RootView: View {
    /// The high-level screen the app should show.
    enum Phase: Equatable {
        case loading
        case login
        case unlock
        case main
    }

    /// The service container the app builds at launch (real repositories behind the
    /// VM-facing protocols). Injected so the App target owns construction.
    private let auth: AuthService
    private let vault: VaultService
    /// The persisted server URL, used to seed the login + settings screens.
    private let settings: SettingsModel
    private let dataRevision: UInt64
    private let syncAccess: VaultSyncAccess?

    @State private var phase: Phase = .loading
    @State private var animatesUnlock = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(OpenVaultPreferenceKey.theme) private var themeRawValue = OpenVaultTheme.system.rawValue

    private var unlockRemoval: AnyTransition {
        guard !reduceMotion else { return .opacity.animation(.easeInOut(duration: 0.2)) }
        return .modifier(
            active: UnlockExitEffect(scale: 1.08, blur: 12, opacity: 0),
            identity: UnlockExitEffect(scale: 1, blur: 0, opacity: 1)
        ).animation(.easeIn(duration: 0.42))
    }

    private var vaultInsertion: AnyTransition {
        if reduceMotion { return .opacity.animation(.easeInOut(duration: 0.2)) }
        return .opacity.combined(with: .scale(scale: 0.96))
            .animation(.smooth(duration: 0.34).delay(0.30))
    }

    public init(auth: AuthService, vault: VaultService, settings: SettingsModel,
                dataRevision: UInt64 = 0, syncAccess: VaultSyncAccess? = nil) {
        self.auth = auth
        self.vault = vault
        self.settings = settings
        self.dataRevision = dataRevision
        self.syncAccess = syncAccess ?? vault.syncAccess
    }

    public var body: some View {
        ZStack {
            Palette.groupedBackground.ignoresSafeArea()
            if phase == .loading {
                VStack(spacing: Spacing.xl) {
                    OpenVaultMark(size: 72)
                    ProgressView("正在打开保险库…")
                        .controlSize(.large)
                        .foregroundStyle(Palette.secondaryText)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            if phase == .login {
                LoginView(model: LoginModel(auth: auth, serverURL: settings.serverURL)) { serverURL in
                    settings.serverURL = serverURL
                    phase = .main
                }
                .transition(.identity)
            }
            if phase == .main {
                MainTabView(auth: auth, vault: vault, settings: settings,
                            dataRevision: dataRevision, syncAccess: syncAccess) {
                    // Locking does not animate decrypted content out.
                    await resolvePhase()
                }
                .transition(animatesUnlock ? .asymmetric(insertion: vaultInsertion, removal: .identity) : .identity)
                .zIndex(1)
            }
            if phase == .unlock {
                UnlockView(model: UnlockModel(auth: auth),
                           biometricsEnabled: settings.biometricUnlockEnabled,
                           allowVaultEntry: { lease in await auth.transferSession() == lease },
                           onLoggedOut: { phase = .login }) {
                    guard phase == .unlock else { return }
                    withAnimation(reduceMotion ? .easeInOut(duration: 0.2) : .smooth(duration: 0.34)) {
                        animatesUnlock = true
                        phase = .main
                    }
                }
                .transition(.asymmetric(insertion: .identity, removal: unlockRemoval))
                .zIndex(2)
            }
        }
        .preferredColorScheme(OpenVaultTheme(rawValue: themeRawValue)?.colorScheme)
        .task { await resolvePhase() }
        .task { await monitorLockState() }
    }

    /// Decide the initial phase: if there's no session we show login; if there is a
    /// session but the vault is locked we show unlock; otherwise main.
    ///
    private func resolvePhase() async {
        let resolved: Phase
        if await auth.requiresNewLogin() {
            resolved = .login
        } else if await auth.isUnlocked() {
            resolved = .main
        } else if await auth.hasSession() {
            resolved = .unlock
        } else {
            resolved = .login
        }
        guard !Task.isCancelled else { return }
        animatesUnlock = false
        phase = resolved
    }

    private func monitorLockState() async {
        while !Task.isCancelled {
            try? await Task.sleep(for: .seconds(1))
            guard phase == .main else { continue }
            if !(await auth.isUnlocked()) {
                // Replacing MainTabView promptly releases decrypted list/detail state.
                await resolvePhase()
            }
        }
    }
}
