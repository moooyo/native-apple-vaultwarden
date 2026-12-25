import AppKit
import Observation
import SwiftUI
import VaultCore
import VaultSSHAgent
import VaultUI

@MainActor
@Observable
private final class SSHApprovalPanelFocusState {
    var isKey = false
}

private struct MacSSHApprovalPanelHostView: View {
    let focusState: SSHApprovalPanelFocusState
    let prompt: MacSSHApprovalPrompt
    let canUseBiometrics: Bool
    let onRequestFocus: @MainActor () -> Void
    let onAuthenticateUnlocked: @MainActor (BiometricContextBox?) async -> MacSSHApprovalAuthResult
    let onUnlockWithBiometrics: @MainActor (BiometricContextBox?) async -> MacSSHApprovalAuthResult
    let onUnlockWithPassword: @MainActor (String) async -> String?
    let onApprove: @MainActor (SSHApprovalPolicyPreference) -> Void
    let onCancel: @MainActor () -> Void

    var body: some View {
        MacSSHApprovalPanelContent(
            prompt: prompt,
            canUseBiometrics: canUseBiometrics,
            isPanelKey: focusState.isKey,
            onRequestFocus: onRequestFocus,
            onAuthenticateUnlocked: onAuthenticateUnlocked,
            onUnlockWithBiometrics: onUnlockWithBiometrics,
            onUnlockWithPassword: onUnlockWithPassword,
            onApprove: onApprove,
            onCancel: onCancel
        )
    }
}

/// Coordinates displaying the floating SSH Agent Approval NSPanel on macOS
/// aligned with `Mac-SSHApprove.dc.html` and `Mac-SSHApprove-Locked.dc.html` (400 × 444 pt).
@MainActor
final class MacSSHApprovalCoordinator {
    static let shared = MacSSHApprovalCoordinator()

    private var activePanel: NSPanel?
    private var activeRequestID: UUID?
    private var activeFinish: (@MainActor (SSHApprovalDecision) -> Void)?
    private var activeObservers: [NSObjectProtocol] = []

    private init() {}

    func cancelActivePrompt() {
        activeFinish?(SSHApprovalDecision(approved: false))
    }

    private func observeStoreLifecycleForActivePrompt(
        requestID: UUID,
        store: VaultStore,
        initialGeneration: UInt64,
        wasInitiallyLocked: Bool,
        hasUnlockedDuringPrompt: Bool
    ) {
        guard activeRequestID == requestID else { return }

        var observedPhase: VaultStore.Phase = store.phase
        var observedGeneration: UInt64 = store.contentGeneration

        withObservationTracking {
            observedPhase = store.phase
            observedGeneration = store.contentGeneration
        } onChange: { [weak self, weak store] in
            Task { @MainActor [weak self, weak store] in
                guard let self, let store, self.activeRequestID == requestID else { return }
                let unlockedNow = store.isUnlocked
                let updatedUnlockedDuringPrompt = hasUnlockedDuringPrompt || unlockedNow
                self.observeStoreLifecycleForActivePrompt(
                    requestID: requestID,
                    store: store,
                    initialGeneration: initialGeneration,
                    wasInitiallyLocked: wasInitiallyLocked,
                    hasUnlockedDuringPrompt: updatedUnlockedDuringPrompt
                )
            }
        }

        let isSignedOut: Bool
        let isUnlocked: Bool
        switch observedPhase {
        case .signedOut:
            isSignedOut = true
            isUnlocked = false
        case .locked:
            isSignedOut = false
            isUnlocked = false
        case .unlocked:
            isSignedOut = false
            isUnlocked = true
        }

        // Cancel immediately on sign-out, or if an unlocked prompt's vault locks/rotates session,
        // or if a locked prompt unlocked and then re-locked before approval completed.
        let unlockedPromptInvalidated = !wasInitiallyLocked && (!isUnlocked || observedGeneration != initialGeneration)
        let relockedAfterUnlock = wasInitiallyLocked && hasUnlockedDuringPrompt && !isUnlocked
        if isSignedOut || unlockedPromptInvalidated || relockedAfterUnlock {
            activeFinish?(SSHApprovalDecision(approved: false))
        }
    }

    func requestApproval(_ request: SSHApprovalRequest, store: VaultStore) async -> SSHApprovalDecision {
        // Safely deny any superseded request so its continuation never leaks.
        cancelActivePrompt()
        let requestID = UUID()
        let initialGeneration = store.contentGeneration

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                var hasResumed = false
                var verifiedRepromptPassword: String?
                let finish: @MainActor (SSHApprovalDecision) -> Void = { [weak self] decision in
                    guard !hasResumed else { return }
                    hasResumed = true
                    verifiedRepromptPassword = nil
                    if self?.activeRequestID == requestID {
                        if let observers = self?.activeObservers {
                            for observer in observers {
                                NotificationCenter.default.removeObserver(observer)
                            }
                            self?.activeObservers.removeAll()
                        }
                        self?.activePanel?.contentViewController = nil
                        self?.activePanel?.close()
                        self?.activePanel = nil
                        self?.activeFinish = nil
                        self?.activeRequestID = nil
                    }
                    continuation.resume(returning: decision)
                }

                let commandLine: String = {
                    if let cmd = request.peer.commandDescription, !cmd.isEmpty {
                        return "\(cmd) · \(request.operationSummary)"
                    }
                    return request.operationSummary
                }()

                let prompt = MacSSHApprovalPrompt(
                    callingAppName: request.peer.displayName,
                    callingAppBundlePath: request.peer.callingAppBundlePath,
                    commandDescription: commandLine,
                    keyName: request.keyName,
                    keyAlgorithm: request.keyAlgorithm,
                    fingerprint: request.fingerprint,
                    isVaultLocked: request.isVaultLocked,
                    requiresReprompt: request.requiresReprompt,
                    defaultPolicy: request.defaultPolicy
                )
                let canBioUnlock: Bool
                if request.requiresReprompt {
                    canBioUnlock = false
                } else {
                    canBioUnlock = request.isVaultLocked
                        ? (store.activeAccount?.biometricUnlockEnabled == true && store.biometricAvailable)
                        : SSHDeviceOwnerAuth.canEvaluateEmbeddedBiometrics()
                }

                let panel = NSPanel(
                    contentRect: NSRect(x: 0, y: 0, width: 400, height: 444),
                    styleMask: [.titled, .fullSizeContentView, .nonactivatingPanel],
                    backing: .buffered,
                    defer: false
                )
                panel.isReleasedWhenClosed = false
                panel.sharingType = .none
                panel.titleVisibility = .hidden
                panel.titlebarAppearsTransparent = true
                panel.isMovableByWindowBackground = true
                panel.level = .modalPanel
                panel.isFloatingPanel = true
                panel.hidesOnDeactivate = false
                panel.becomesKeyOnlyIfNeeded = false
                panel.canHide = false
                panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

                let focusState = SSHApprovalPanelFocusState()
                let bringPanelToFront: @MainActor () -> Void = { [weak panel, weak focusState] in
                    guard let panel, !hasResumed else { return }
                    panel.orderFrontRegardless()
                    panel.makeKey()
                    focusState?.isKey = panel.isKeyWindow && NSApp.isActive
                }

                let rootView = MacSSHApprovalPanelHostView(
                    focusState: focusState,
                    prompt: prompt,
                    canUseBiometrics: canBioUnlock,
                    onRequestFocus: bringPanelToFront,
                    onAuthenticateUnlocked: { context in
                        let reason = String(localized: "Allow \(prompt.callingAppName) to sign with \(prompt.keyName)", bundle: .vaultUI)
                        switch await SSHDeviceOwnerAuth.evaluatePresence(reason: reason, context: context) {
                        case .approved:
                            return .approved
                        case .cancelled:
                            return .cancelled
                        case .embeddedPresentationUnavailable:
                            return .embeddedPresentationUnavailable
                        case .failed:
                            return .failed("Touch ID not recognized")
                        }
                    },
                    onUnlockWithBiometrics: { context in
                        do {
                            try await store.unlockWithBiometrics(
                                reason: String(localized: "Unlock OpenVault to sign with \(prompt.keyName)", bundle: .vaultUI),
                                context: context
                            )
                            return .approved
                        } catch let error as VaultCoreError {
                            switch error {
                            case .securityBridge(.embeddedPresentationUnavailable):
                                return .embeddedPresentationUnavailable
                            case .cancelled, .securityBridge(.userCancelled):
                                return .cancelled
                            default:
                                return .failed(error.localizedDescription)
                            }
                        } catch {
                            return .failed(VaultCoreError.map(error).localizedDescription)
                        }
                    },
                    onUnlockWithPassword: { pw in
                        do {
                            if request.isVaultLocked || !store.isUnlocked {
                                try await store.unlockWithPassword(pw)
                            } else {
                                let valid = try await store.engine.verifyMasterPassword(pw)
                                guard valid else {
                                    return String(localized: "Incorrect master password.", bundle: .vaultUI)
                                }
                            }
                            if request.requiresReprompt {
                                verifiedRepromptPassword = pw
                            }
                            return nil
                        } catch {
                            return VaultCoreError.map(error).localizedDescription
                        }
                    },
                    onApprove: { ttl in
                        Task { @MainActor in
                            let effectiveTTL: SSHApprovalPolicyPreference = request.requiresReprompt ? .askEveryTime : ttl
                            if !request.requiresReprompt && effectiveTTL != request.defaultPolicy {
                                await store.setSSHApprovalPolicy(effectiveTTL)
                            }
                            let forwardedPassword = request.requiresReprompt ? verifiedRepromptPassword : nil
                            finish(SSHApprovalDecision(
                                approved: true,
                                ttl: effectiveTTL,
                                repromptPassword: forwardedPassword
                            ))
                        }
                    },
                    onCancel: {
                        finish(SSHApprovalDecision(approved: false))
                    }
                )

                let hosting = NSHostingController(rootView: rootView)
                panel.contentViewController = hosting
                panel.setContentSize(NSSize(width: 400, height: 444))
                panel.center()

                let center = NotificationCenter.default
                let didBecomeKey = center.addObserver(
                    forName: NSWindow.didBecomeKeyNotification,
                    object: panel,
                    queue: .main
                ) { [weak panel, weak focusState] _ in
                    MainActor.assumeIsolated {
                        guard let panel else { return }
                        focusState?.isKey = panel.isKeyWindow && NSApp.isActive
                    }
                }
                let didResignKey = center.addObserver(
                    forName: NSWindow.didResignKeyNotification,
                    object: panel,
                    queue: .main
                ) { [weak focusState] _ in
                    MainActor.assumeIsolated {
                        focusState?.isKey = false
                    }
                }
                let appDidResignActive = center.addObserver(
                    forName: NSApplication.didResignActiveNotification,
                    object: NSApp,
                    queue: .main
                ) { [weak focusState] _ in
                    MainActor.assumeIsolated {
                        focusState?.isKey = false
                    }
                }
                let appDidBecomeActive = center.addObserver(
                    forName: NSApplication.didBecomeActiveNotification,
                    object: NSApp,
                    queue: .main
                ) { [weak panel, weak focusState] _ in
                    MainActor.assumeIsolated {
                        guard let panel, panel.isVisible else { return }
                        panel.orderFrontRegardless()
                        panel.makeKey()
                        focusState?.isKey = panel.isKeyWindow && NSApp.isActive
                    }
                }
                let willClose = center.addObserver(
                    forName: NSWindow.willCloseNotification,
                    object: panel,
                    queue: .main
                ) { _ in
                    MainActor.assumeIsolated {
                        finish(SSHApprovalDecision(approved: false))
                    }
                }

                self.activeRequestID = requestID
                self.activePanel = panel
                self.activeFinish = finish
                self.activeObservers = [didBecomeKey, didResignKey, appDidResignActive, appDidBecomeActive, willClose]

                if Task.isCancelled {
                    finish(SSHApprovalDecision(approved: false))
                    return
                }

                self.observeStoreLifecycleForActivePrompt(
                    requestID: requestID,
                    store: store,
                    initialGeneration: initialGeneration,
                    wasInitiallyLocked: request.isVaultLocked,
                    hasUnlockedDuringPrompt: !request.isVaultLocked && store.isUnlocked
                )
                guard !hasResumed else { return }

                bringPanelToFront()
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                guard self?.activeRequestID == requestID else { return }
                self?.activeFinish?(SSHApprovalDecision(approved: false))
            }
        }
    }
}
