import Foundation
import LocalAuthentication
import os
import VaultCore

/// In-process macOS `SSHApprovalPrompter` bridging `SSHAgentServer` directly to `LAContext`
/// Touch ID and `MacSSHApprovalPresenter`.
final class MacInProcessSSHPrompter: SSHApprovalPrompter, Sendable {
    private let presenter: MacSSHApprovalPresenter
    private let sessionProviderLock = OSAllocatedUnfairLock<(@Sendable () -> VaultSession?)?>(initialState: nil)

    init(presenter: MacSSHApprovalPresenter) {
        self.presenter = presenter
    }

    func attach(session: VaultSession) {
        sessionProviderLock.withLock { $0 = { [weak session] in session } }
    }

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        guard let session = sessionProviderLock.withLock({ $0 })?() else {
            return .denied
        }

        let defaultPolicy = await session.policy().sshApprovalPolicy

        // Case 1: Vault is unlocked -> collect user approval duration via panel, then verify Touch ID.
        if !request.isVaultLocked {
            let panelDecision = await presenter.present(request, defaultPolicy: defaultPolicy)
            guard case .approved(let duration) = panelDecision else {
                return .denied
            }
            let verified = await Self.evaluateFreshHardwarePresence(for: request)
            return verified ? .approved(duration: duration) : .denied
        }

        // Case 2: Vault is locked, biometrics enabled, signed peer, verified host key -> headless Touch ID.
        let accounts = (try? await session.accounts()) ?? []
        let targetAccount = accounts.first(where: { $0.id == request.accountID })
        if targetAccount?.biometricEnabled == true,
           request.peer.canCacheApproval,
           let hostKeyFingerprint = request.verifiedHostKeyFingerprint,
           !hostKeyFingerprint.isEmpty {
            let reason = Self.localizedReason(for: request)
            do {
                _ = try await session.unlockWithBiometrics(accountID: request.accountID, reason: reason)
                return .approved(duration: .once)
            } catch let coreError as VaultCoreError {
                switch coreError {
                case .biometricCancelled:
                    return .denied
                case .biometricUnavailable:
                    break
                default:
                    return .denied
                }
            } catch {
                return .denied
            }
        }

        // Case 3: Interactive approval panel.
        let panelDecision = await presenter.present(request, defaultPolicy: defaultPolicy)
        guard case .approved(let duration) = panelDecision else {
            return .denied
        }
        let isUnlocked = await session.isUnlocked(accountID: request.accountID)
        return isUnlocked ? .approved(duration: duration) : .denied
    }

    static func localizedReason(for request: SSHApprovalRequest) -> String {
        let peerDescription: String
        if let executablePath = request.peer.executablePath, !executablePath.isEmpty {
            peerDescription = "\(request.peer.displayName) (\(executablePath))"
        } else {
            peerDescription = request.peer.displayName
        }

        let hostSuffix = (request.verifiedHostKeyFingerprint?.isEmpty == false)
            ? " on \(request.verifiedHostKeyFingerprint!)"
            : ""
        return "Sign SSH request for \(peerDescription)\(hostSuffix) using \"\(request.itemName)\" (\(request.publicKeyFingerprint))"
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
