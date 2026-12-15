import Foundation
import LocalAuthentication
import os
import VaultCore
import VaultCoreAPI

/// In-process macOS `SSHApprovalPrompter` bridging `SSHAgentServer` directly to `LAContext`
/// Touch ID and `MacSSHApprovalPresenter` with zero cross-process IPC hops.
final class MacInProcessSSHPrompter: SSHApprovalPrompter, Sendable {
    private let presenter: MacSSHApprovalPresenter
    private let containerProviderLock = OSAllocatedUnfairLock<(@Sendable () -> VaultContainer?)?>(initialState: nil)

    init(presenter: MacSSHApprovalPresenter) {
        self.presenter = presenter
    }

    func attach(container: VaultContainer) {
        containerProviderLock.withLock { $0 = { [weak container] in container } }
    }

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        guard let container = containerProviderLock.withLock({ $0 })?() else {
            return .denied
        }

        let defaultPolicy: SSHApprovalPolicyPreference =
            (try? await container.corePolicyPreferences().sshApprovalPolicy) ?? .askEveryTime

        // Case 1: Vault is unlocked -> collect user approval duration via Glass NSPanel,
        // then require fresh hardware Touch ID / device-owner presence before returning.
        if !request.isVaultLocked {
            let panelDecision = await presenter.present(request, defaultPolicy: defaultPolicy)
            guard case .approved(let duration) = panelDecision else {
                return .denied
            }
            let verified = await Self.evaluateFreshHardwarePresence(for: request)
            return verified ? .approved(duration: duration) : .denied
        }

        // Case 2: Vault is locked & biometric unlock is enabled -> attempt headless Touch ID
        // unlock directly in-process. `SSHAgentServer` re-locks ephemerally right after signing
        // because `.once` is returned for locked-vault headless approvals.
        let accounts = (try? await container.accounts()) ?? []
        let targetAccount = accounts.first(where: { $0.id == request.accountID })
        if targetAccount?.biometricEnabled == true {
            let reason = Self.localizedReason(for: request)
            do {
                _ = try await container.unlockWithBiometrics(
                    accountID: request.accountID,
                    reason: reason
                )
                return .approved(duration: .once)
            } catch let coreError as VaultCoreError {
                switch coreError {
                case .biometricCanceled:
                    return .denied
                case .biometricFallbackToPassword, .biometricUnavailable, .biometricFailed:
                    // Fall through to interactive panel for master-password unlock.
                    break
                default:
                    return .denied
                }
            } catch {
                return .denied
            }
        }

        // Case 3: Vault is locked without biometrics (or user tapped "Use Master Password") ->
        // present the interactive approval panel directly in-process. The panel invokes
        // `onUnlockWithMasterPassword` or `onUnlockWithBiometrics` on `container`, so no
        // secondary Touch ID prompt is needed once unlocked.
        let panelDecision = await presenter.present(request, defaultPolicy: defaultPolicy)
        guard case .approved(let duration) = panelDecision else {
            return .denied
        }
        let refreshedAccounts = (try? await container.accounts()) ?? []
        guard refreshedAccounts.first(where: { $0.id == request.accountID })?.isUnlocked == true else {
            return .denied
        }
        return .approved(duration: duration)
    }

    private static func localizedReason(for request: SSHApprovalRequest) -> String {
        let hostSuffix: String
        if let host = request.verifiedHostName, !host.isEmpty {
            hostSuffix = " (\(host))"
        } else if let fp = request.verifiedHostKeyFingerprint, !fp.isEmpty {
            hostSuffix = " (\(fp))"
        } else {
            hostSuffix = ""
        }
        return "Sign SSH request for \(request.peer.displayName)\(hostSuffix) using \"\(request.itemName)\""
    }

    private final class SendableLAContext: @unchecked Sendable {
        let raw: LAContext

        init() {
            let ctx = LAContext()
            ctx.touchIDAuthenticationAllowableReuseDuration = 0
            self.raw = ctx
        }
    }

    private static func evaluateFreshHardwarePresence(for request: SSHApprovalRequest) async -> Bool {
        let contextBox = SendableLAContext()
        let reason = localizedReason(for: request)

        var error: NSError?
        let policy: LAPolicy
        if contextBox.raw.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            policy = .deviceOwnerAuthenticationWithBiometrics
        } else if contextBox.raw.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            policy = .deviceOwnerAuthentication
        } else {
            return false
        }

        return await withTaskCancellationHandler {
            do {
                return try await contextBox.raw.evaluatePolicy(policy, localizedReason: reason)
            } catch {
                return false
            }
        } onCancel: {
            contextBox.raw.invalidate()
        }
    }
}
