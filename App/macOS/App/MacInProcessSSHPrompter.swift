import Foundation
import LocalAuthentication
import os
import VaultCore
import VaultSSHAgent

/// Headless macOS `SSHApprovalPrompter` backed directly by system `LAContext`
/// (Touch ID / Apple Watch / macOS login password).
final class MacInProcessSSHPrompter: SSHApprovalPrompter, Sendable {
    private let sessionProviderLock = OSAllocatedUnfairLock<(@Sendable () -> VaultSession?)?>(initialState: nil)

    init() {}

    func attach(session: VaultSession) {
        sessionProviderLock.withLock { $0 = { [weak session] in session } }
    }

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        guard let session = sessionProviderLock.withLock({ $0 })?() else {
            return .denied
        }

        let policy = await session.policy().sshApprovalPolicy
        let desiredDuration = Self.duration(for: policy)
        let reason = Self.localizedReason(for: request)

        if !request.isVaultLocked {
            let verified = await Self.evaluateFreshHardwarePresence(reason: reason)
            return verified ? .approved(duration: desiredDuration) : .denied
        }

        let accounts = (try? await session.accounts()) ?? []
        let targetAccount = accounts.first(where: { $0.id == request.accountID })
        guard targetAccount?.biometricEnabled == true else {
            return .denied
        }

        do {
            _ = try await session.unlockWithBiometrics(accountID: request.accountID, reason: reason)
            return .approved(duration: desiredDuration)
        } catch {
            return .denied
        }
    }

    static func duration(for policy: SSHApprovalPolicyPreference) -> SSHApprovalDuration {
        switch policy {
        case .askEveryTime:
            return .once
        case .cache15Minutes:
            return .minutes(15)
        case .untilVaultLocks:
            return .untilLock
        }
    }

    static func localizedReason(for request: SSHApprovalRequest) -> String {
        let peerDescription: String
        if let executablePath = request.peer.executablePath, !executablePath.isEmpty {
            peerDescription = "\(request.peer.displayName) (\(executablePath))"
        } else {
            peerDescription = request.peer.displayName
        }
        return "Sign SSH request for \(peerDescription) using \"\(request.itemName)\" (\(request.publicKeyFingerprint))"
    }

    private final class SendableLAContext: @unchecked Sendable {
        let raw: LAContext
        init() {
            let ctx = LAContext()
            ctx.touchIDAuthenticationAllowableReuseDuration = 0
            self.raw = ctx
        }
    }

    private static func evaluateFreshHardwarePresence(reason: String) async -> Bool {
        let contextBox = SendableLAContext()

        var error: NSError?
        let policy: LAPolicy
        if contextBox.raw.canEvaluatePolicy(.deviceOwnerAuthentication, error: &error) {
            policy = .deviceOwnerAuthentication
        } else if contextBox.raw.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) {
            policy = .deviceOwnerAuthenticationWithBiometrics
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
