import Networking
import SwiftUI
import DesignSystem
import UIShared
import VaultRepository

@MainActor @Observable
final class MacWindowSession {
    let environment: AppEnvironment
    @ObservationIgnored let sshAgent: MacSSHAgentController
    private(set) var syncModel: SyncStatusModel
    private(set) var syncRevision: UInt64 = 0
    private(set) var websiteIcons: MacWebsiteIcons?
    private(set) var contentGeneration: UInt64 = 0
    private var refreshRequest: UInt64 = 0
    private var presentedPhase: MacVaultPhase = .loading
    private var presentedAuthGeneration: UInt64 = 0
    private(set) var workspaceLease: AccountSessionLease?
    private var websiteIconServer: ServerEnvironment?
    private var showsWebsiteIcons = false
    @ObservationIgnored private var monitorTask: Task<Void, Never>?

    var phase: MacVaultPhase {
        presentedPhase == .main && presentedAuthGeneration != environment.authStateGeneration ? .unlock : presentedPhase
    }

    init(environment: AppEnvironment) {
        self.environment = environment
        sshAgent = environment.makeMacSSHAgent()
        syncModel = SyncStatusModel(vault: environment.vault)
    }

    func refresh() async {
        guard environment.didSeedSession else { return }
        refreshRequest &+= 1
        let request = refreshRequest
        if environment.sessionRestoreFailed {
            presentedPhase = .loading
            sshAgent.sessionDidChange(to: nil, unlocked: false)
            return
        }
        let authGeneration = environment.authStateGeneration
        let lease = await environment.auth.transferSession()
        let server = await environment.authenticatedServerURL()
        if let lease {
            guard server != nil, await environment.auth.transferSession() == lease else { return }
        }
        let mustSignIn = await environment.auth.requiresNewLogin()
        let authenticatedLease = await environment.currentMacTimeoutLease()
        guard request == refreshRequest, authGeneration == environment.authStateGeneration,
              lease == nil || lease == authenticatedLease else { return }
        guard await environment.refreshMacTouchIDState(for: authenticatedLease),
              request == refreshRequest, authGeneration == environment.authStateGeneration else { return }
        environment.updateMacTimeoutLease(lease, authenticated: authenticatedLease)
        let next: MacVaultPhase = mustSignIn ? .login : lease != nil ? .main : server != nil ? .unlock : .login
        sshAgent.sessionDidChange(to: mustSignIn || server == nil ? nil : authenticatedLease, unlocked: next == .main)
        let workspaceChanged = lease != workspaceLease
        if (next != presentedPhase || workspaceChanged), let server {
            if environment.settings.serverURL != server {
                environment.settings.serverURL = server
                environment.persistSettings()
            }
            if next == .main {
                if workspaceChanged { resetWebsiteIcons() }
                websiteIconServer = ServerEnvironment(string: server)
            }
        }
        if presentedPhase == .main && (next != .main || workspaceChanged) {
            MacToolbarFocusGuard.endEditingBeforeLock()
        }
        if next != .main {
            websiteIconServer = nil
            resetWebsiteIcons()
        }
        if workspaceChanged || (next != presentedPhase && (next == .main || presentedPhase == .main)) {
            workspaceLease = lease
            contentGeneration &+= 1
            syncModel = SyncStatusModel(vault: environment.vault, onSuccess: { [weak self] in
                await self?.didSync()
            })
        }
        updateWebsiteIcons()
        presentedAuthGeneration = authGeneration
        if presentedPhase != next { presentedPhase = next }
    }

    func setWebsiteIconPreference(_ enabled: Bool) {
        guard showsWebsiteIcons != enabled else { return }
        showsWebsiteIcons = enabled
        updateWebsiteIcons()
    }

    private func updateWebsiteIcons() {
        guard showsWebsiteIcons, environment.allowsWebsiteIconRequests, let websiteIconServer, let workspaceLease else {
            resetWebsiteIcons()
            return
        }
        if websiteIcons == nil {
            let auth = environment.auth
            websiteIcons = MacWebsiteIcons(server: websiteIconServer) { [weak self] in
                guard await auth.transferSession() == workspaceLease else { return false }
                return await self?.allowsWebsiteIcons(for: workspaceLease) == true
            }
        }
    }

    private func allowsWebsiteIcons(for lease: AccountSessionLease) -> Bool {
        showsWebsiteIcons && workspaceLease == lease
    }

    private func resetWebsiteIcons() {
        guard let websiteIcons else { return }
        websiteIcons.invalidate()
        self.websiteIcons = nil
    }

    private func didSync() { syncRevision &+= 1 }

    func startMonitoring() {
        guard monitorTask == nil else { return }
        sshAgent.start()
        environment.startMacBackgroundActivity()
        monitorTask = Task { [weak self] in
            await self?.environment.seedSessionIfPresent()
            while !Task.isCancelled {
                guard self != nil else { return }
                await self?.refresh()
                do { try await Task.sleep(for: .milliseconds(500)) } catch { return }
            }
        }
    }

    deinit { monitorTask?.cancel() }

    func lock() async {
        await environment.lock()
        await refresh()
    }
}

struct MacRootView: View {
    let session: MacWindowSession
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var holdsWorkspaceFor: UInt64?

    var body: some View {
        let generation = session.environment.authStateGeneration
        ZStack {
            switch session.phase {
            case .loading, .login:
                if session.environment.sessionRestoreFailed {
                    ContentUnavailableView {
                        Label("Could Not Restore the Session", systemImage: "exclamationmark.triangle")
                    } description: {
                        Text("The encrypted vault was kept unchanged.")
                    } actions: {
                        Button("Retry") { Task { await session.environment.retrySessionRestore(); await session.refresh() } }
                    }
                } else {
                    VStack(spacing: 14) {
                        OpenVaultMark(size: 58)
                        ProgressView("Opening OpenVault…").controlSize(.small)
                    }
                }
            case .main where holdsWorkspaceFor != generation:
                MacMainView(auth: session.environment.auth, vault: session.environment.vault, syncModel: session.syncModel,
                            dataRevision: session.environment.dataRevision &+ session.syncRevision,
                            workspaceLease: session.workspaceLease, onLock: session.lock)
                    .id(session.contentGeneration)
                    // A revocation must remove the workspace immediately, even during its entry animation.
                    .transition(.asymmetric(insertion: .opacity, removal: .identity))
                    .zIndex(0)
            case .unlock, .main:
                MacUnlockView(auth: session.environment.auth,
                              biometricsEnabled: session.environment.settings.biometricUnlockEnabled,
                              timeoutSignOutFailed: session.environment.macTimeoutSignOutFailed,
                              onCredentialActivity: session.environment.cancelMacLockedRelaunch,
                              onVerificationChanged: { active in
                                  if active { holdsWorkspaceFor = generation }
                                  else if holdsWorkspaceFor == generation { holdsWorkspaceFor = nil }
                              }, onLoggedOut: { Task { await session.refresh() } },
                              authenticateTouchID: { request, reason, beforeInstallingKeys in
                                  try await session.environment.unlockMacWithTouchID(request, reason: reason, generation: generation,
                                                                                     beforeInstallingKeys: beforeInstallingKeys)
                              }, authenticatePassword: { password in
                                  try await session.environment.unlockMacWithPassword(password, generation: generation)
                              }, touchIDCoordinator: session.environment.macUnlockTouchID) {
                    Task {
                        await session.refresh()
                        guard holdsWorkspaceFor == generation else { return }
                        withAnimation(reduceMotion ? .easeInOut(duration: 0.2) : .easeIn(duration: 0.3)) {
                            holdsWorkspaceFor = nil
                        }
                    }
                }
                .id(generation)
                .transition(.asymmetric(insertion: .identity, removal: reduceMotion ? .opacity : .opacity.combined(with: .scale(scale: 1.02))))
                .zIndex(1)
            }
        }
        .frame(minWidth: MacWindowSize.vaultMinimum.width, minHeight: MacWindowSize.vaultMinimum.height)
        .onChange(of: session.phase, initial: true) { _, phase in
            if phase == .login {
                openWindow(id: "login")
                dismissWindow(id: "vault")
            }
        }
    }
}

struct MacLoginWindow: View {
    let session: MacWindowSession
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow

    var body: some View {
        Group {
            if session.phase == .login {
                MacLoginView(model: LoginModel(auth: session.environment.auth, serverURL: session.environment.settings.serverURL)) { _ in
                    Task { await session.refresh() }
                }
            } else {
                ProgressView("Opening OpenVault…")
            }
        }
        .frame(width: MacWindowSize.credentialsContent.width, height: MacWindowSize.credentialsContent.height)
        .onChange(of: session.phase, initial: true) { _, phase in
            if phase == .main || phase == .unlock {
                openWindow(id: "vault", value: MacVaultWindowID.workspace)
                dismissWindow(id: "login")
            }
        }
    }
}

struct MacSettingsWindow: View {
    let session: MacWindowSession
    @Environment(\.openWindow) private var openWindow
    @State private var signOutFailed = false

    var body: some View {
        MacSettingsView(auth: session.environment.auth, syncModel: session.syncModel, settings: session.environment.settings,
                        timeoutSettings: session.environment.macSessionTimeoutSettings, isVaultUnlocked: session.phase == .main,
                        onSetTouchID: touchIDAction,
                        onSync: {}, onAuthChange: {
                            await session.refresh()
                            openVault()
                        }, onLock: session.lock, onSignOutIntent: {
                            session.environment.cancelMacLockedRelaunch()
                            session.sshAgent.invalidateApprovals()
                        }, onSignOutFailure: {
                            signOutFailed = true
                            Task { await session.refresh() }
                        }, onOpenVault: openVault)
        .id(session.contentGeneration)
        .alert("Could Not Sign Out", isPresented: $signOutFailed) {
            Button("OK", role: .cancel) {}
        } message: {
            Text("OpenVault could not remove the local session. Try again.")
        }
    }

    private var touchIDAction: ((Bool) async throws -> Void)? {
        guard session.environment.supportsMacTouchID, let lease = session.workspaceLease else { return nil }
        return { enabled in try await session.environment.setMacTouchIDEnabled(enabled, for: lease) }
    }

    private func openVault() {
        if session.phase == .login { openWindow(id: "login") }
        else { openWindow(id: "vault", value: MacVaultWindowID.workspace) }
    }
}
