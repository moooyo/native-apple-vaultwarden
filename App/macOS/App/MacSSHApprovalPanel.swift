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
    private var isPromptSlotOccupied = false
    private var promptWaiters: [(id: UUID, continuation: CheckedContinuation<Bool, Never>)] = []
    private var savedPreviousApp: NSRunningApplication?

    private init() {}

    func cancelActivePrompt() {
        let queued = promptWaiters
        promptWaiters.removeAll()
        for waiter in queued {
            waiter.continuation.resume(returning: false)
        }
        activeFinish?(SSHApprovalDecision(approved: false))
    }

    private func acquirePromptSlot() async -> Bool {
        if !isPromptSlotOccupied {
            if Task.isCancelled { return false }
            isPromptSlotOccupied = true
            return true
        }
        let waiterID = UUID()
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                if Task.isCancelled {
                    continuation.resume(returning: false)
                    return
                }
                if !isPromptSlotOccupied {
                    isPromptSlotOccupied = true
                    continuation.resume(returning: true)
                    return
                }
                promptWaiters.append((id: waiterID, continuation: continuation))
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.cancelWaiter(id: waiterID)
            }
        }
    }

    private func cancelWaiter(id: UUID) {
        guard let index = promptWaiters.firstIndex(where: { $0.id == id }) else { return }
        let waiter = promptWaiters.remove(at: index)
        waiter.continuation.resume(returning: false)
    }

    private func releasePromptSlot() {
        if !promptWaiters.isEmpty {
            let next = promptWaiters.removeFirst()
            next.continuation.resume(returning: true)
            return
        }
        isPromptSlotOccupied = false
        if let previousApp = savedPreviousApp {
            savedPreviousApp = nil
            let hasVisibleNormalWindow = NSApp.windows.contains { $0.isVisible && !($0 is NSPanel) }
            if !hasVisibleNormalWindow {
                previousApp.activate()
            }
        }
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
        // Serialize concurrent approval requests in FIFO order instead of cancelling earlier prompts.
        guard await acquirePromptSlot() else {
            return SSHApprovalDecision(approved: false)
        }
        defer { releasePromptSlot() }

        let requestID = UUID()
        let initialGeneration = store.contentGeneration
        let effectiveIsVaultLocked = request.isVaultLocked && !store.isUnlocked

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
                    isVaultLocked: effectiveIsVaultLocked,
                    requiresReprompt: request.requiresReprompt,
                    defaultPolicy: request.defaultPolicy
                )
                let canBioUnlock: Bool
                if request.requiresReprompt {
                    canBioUnlock = false
                } else {
                    canBioUnlock = effectiveIsVaultLocked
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

                let hasNoOtherVisibleNormalWindow = NSApp.windows.filter {
                    $0 !== panel && $0.isVisible && !($0 is NSPanel)
                }.isEmpty
                if hasNoOtherVisibleNormalWindow,
                   self.savedPreviousApp == nil,
                   let frontmost = NSWorkspace.shared.frontmostApplication,
                   frontmost.processIdentifier != ProcessInfo.processInfo.processIdentifier {
                    self.savedPreviousApp = frontmost
                }

                let focusState = SSHApprovalPanelFocusState()
                let bringPanelToFront: @MainActor () -> Void = { [weak panel, weak focusState] in
                    guard let panel, !hasResumed else { return }
                    let noOtherVisibleNormalWindow = NSApp.windows.filter {
                        $0 !== panel && $0.isVisible && !($0 is NSPanel)
                    }.isEmpty
                    if noOtherVisibleNormalWindow {
                        NSApp.activate(ignoringOtherApps: true)
                        panel.makeKeyAndOrderFront(nil)
                    } else {
                        panel.orderFrontRegardless()
                        panel.makeKey()
                    }
                    focusState?.isKey = panel.isKeyWindow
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
                            case .securityBridge(.userFallback):
                                return .userFallback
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
                            if effectiveIsVaultLocked || !store.isUnlocked {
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
                        let effectiveTTL: SSHApprovalPolicyPreference = request.requiresReprompt ? .askEveryTime : ttl
                        let forwardedPassword = request.requiresReprompt ? verifiedRepromptPassword : nil
                        finish(SSHApprovalDecision(
                            approved: true,
                            ttl: effectiveTTL,
                            repromptPassword: forwardedPassword
                        ))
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
                        focusState?.isKey = panel.isKeyWindow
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
                let appDidBecomeActive = center.addObserver(
                    forName: NSApplication.didBecomeActiveNotification,
                    object: NSApp,
                    queue: .main
                ) { [weak panel, weak focusState] _ in
                    MainActor.assumeIsolated {
                        guard let panel, panel.isVisible else { return }
                        panel.orderFrontRegardless()
                        panel.makeKey()
                        focusState?.isKey = panel.isKeyWindow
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
                self.activeObservers = [didBecomeKey, didResignKey, appDidBecomeActive, willClose]

                if Task.isCancelled {
                    finish(SSHApprovalDecision(approved: false))
                    return
                }

                self.observeStoreLifecycleForActivePrompt(
                    requestID: requestID,
                    store: store,
                    initialGeneration: initialGeneration,
                    wasInitiallyLocked: effectiveIsVaultLocked,
                    hasUnlockedDuringPrompt: !effectiveIsVaultLocked && store.isUnlocked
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
