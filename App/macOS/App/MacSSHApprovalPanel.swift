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

        return await withCheckedContinuation { continuation in
            var hasResumed = false
            let finish: @MainActor (SSHApprovalDecision) -> Void = { [weak self] decision in
                guard !hasResumed else { return }
                hasResumed = true
                self?.activePanel?.close()
                self?.activePanel = nil
                self?.activeFinish = nil
                continuation.resume(returning: decision)
            }

            let prompt = MacSSHApprovalPrompt(
                callingAppName: request.peer.displayName,
                callingAppBundlePath: request.peer.callingAppBundlePath,
                commandDescription: request.peer.commandDescription ?? request.operationSummary,
                keyName: request.keyName,
                keyAlgorithm: request.keyAlgorithm,
                fingerprint: request.fingerprint,
                isVaultLocked: request.isVaultLocked,
                defaultPolicy: request.defaultPolicy
            )
            let canBioUnlock = !request.isVaultLocked || (store.activeAccount?.biometricUnlockEnabled == true && store.biometricAvailable)

            let rootView = MacSSHApprovalPanelContent(
                prompt: prompt,
                canUseBiometrics: canBioUnlock,
                onAuthenticateUnlocked: { ttl in
                    let reason = String(localized: "Allow \(prompt.callingAppName) to sign with \(prompt.keyName)", bundle: .vaultUI)
                    let ok = await SSHDeviceOwnerAuth.evaluatePresence(reason: reason)
                    if ok {
                        finish(SSHApprovalDecision(approved: true, ttl: ttl))
                        return nil
                    }
                    return "Authentication canceled."
                },
                onUnlockWithBiometrics: { ttl in
                    do {
                        try await store.unlockWithBiometrics(
                            reason: String(localized: "Unlock OpenVault to sign with \(prompt.keyName)", bundle: .vaultUI)
                        )
                        finish(SSHApprovalDecision(approved: true, ttl: ttl))
                        return nil
                    } catch {
                        return VaultCoreError.map(error).localizedDescription
                    }
                },
                onUnlockWithPassword: { pw, ttl in
                    do {
                        try await store.unlockWithPassword(pw)
                        finish(SSHApprovalDecision(approved: true, ttl: ttl))
                        return nil
                    } catch {
                        return VaultCoreError.map(error).localizedDescription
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

            NSApp.activate(ignoringOtherApps: true)
            panel.makeKeyAndOrderFront(nil)
        }
    }
}
