import AppKit
import SwiftUI
import VaultCore
import VaultSSHAgent
import VaultUI

/// Coordinates displaying the floating SSH Agent Approval NSPanel on macOS
/// aligned with `Mac-SSHApprove.dc.html` and `Mac-SSHApprove-Locked.dc.html` (400 × 444 pt).
@MainActor
final class MacSSHApprovalCoordinator {
    static let shared = MacSSHApprovalCoordinator()

    private var activePanel: NSPanel?
    private var activeFinish: (@MainActor (SSHApprovalDecision) -> Void)?

    private init() {}

    func requestApproval(_ request: SSHApprovalRequest, store: VaultStore) async -> SSHApprovalDecision {
        // Safely deny any superseded request so its continuation never leaks.
        activeFinish?(SSHApprovalDecision(approved: false))

        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                var hasResumed = false
                let finish: @MainActor (SSHApprovalDecision) -> Void = { [weak self] decision in
                    guard !hasResumed else { return }
                    hasResumed = true
                    self?.activePanel?.close()
                    self?.activePanel = nil
                    self?.activeFinish = nil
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
                    defaultPolicy: request.defaultPolicy
                )
                let canBioUnlock = request.isVaultLocked
                    ? (store.activeAccount?.biometricUnlockEnabled == true && store.biometricAvailable)
                    : SSHDeviceOwnerAuth.canEvaluateEmbeddedBiometrics()

                let rootView = MacSSHApprovalPanelContent(
                    prompt: prompt,
                    canUseBiometrics: canBioUnlock,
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
                            try await store.unlockWithPassword(pw)
                            return nil
                        } catch {
                            return VaultCoreError.map(error).localizedDescription
                        }
                    },
                    onApprove: { ttl in
                        Task { @MainActor in
                            if ttl != request.defaultPolicy {
                                await store.setSSHApprovalPolicy(ttl)
                            }
                            finish(SSHApprovalDecision(approved: true, ttl: ttl))
                        }
                    },
                    onCancel: {
                        finish(SSHApprovalDecision(approved: false))
                    }
                )

                let hosting = NSHostingController(rootView: rootView)
                let panel = NSPanel(
                    contentRect: NSRect(x: 0, y: 0, width: 400, height: 444),
                    styleMask: [.titled, .fullSizeContentView],
                    backing: .buffered,
                    defer: false
                )
                panel.isReleasedWhenClosed = false
                panel.titleVisibility = .hidden
                panel.titlebarAppearsTransparent = true
                panel.isMovableByWindowBackground = true
                panel.level = .floating
                panel.isFloatingPanel = true
                panel.hidesOnDeactivate = false
                panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
                panel.contentViewController = hosting
                panel.setContentSize(NSSize(width: 400, height: 444))
                panel.center()

                self.activePanel = panel
                self.activeFinish = finish

                if Task.isCancelled {
                    finish(SSHApprovalDecision(approved: false))
                    return
                }

                NSApp.activate(ignoringOtherApps: true)
                panel.makeKeyAndOrderFront(nil)
            }
        } onCancel: {
            Task { @MainActor [weak self] in
                self?.activeFinish?(SSHApprovalDecision(approved: false))
            }
        }
    }
}
