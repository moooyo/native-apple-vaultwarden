import Foundation
import os
import VaultCore
import VaultSSHAgent

/// Headless macOS in-process `SSHApprovalPrompter` backed by system `LAContext`
/// (Touch ID / Apple Watch / macOS login password in clamshell mode).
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
        let reason = request.localizedPromptReason

        if !request.isVaultLocked {
            let verified = await SSHDeviceOwnerAuth.evaluatePresence(reason: reason)
            return verified ? .approved(duration: desiredDuration) : .denied
        }

        let accounts = (try? await session.accounts()) ?? []
        let targetAccount = accounts.first(where: { $0.id == request.accountID })
        guard targetAccount?.biometricEnabled == true else {
            return .denied
        }

        // Locked vault: unwrap a single-use UserKey directly via Keychain biometrics without
        // unlocking the host VaultSession, GUI, full-vault projections, or background sync.
        do {
            let ephemeralUserKey = try await session.keychain.unlockWithBiometrics(
                reason: reason,
                accountID: request.accountID
            )
            if Task.isCancelled {
                ephemeralUserKey.erase()
                return .denied
            }
            return .approvedWithEphemeralKey(ephemeralUserKey)
        } catch {
            return .denied
        }
    }

    static func duration(for policy: SSHApprovalPolicyPreference) -> SSHApprovalDuration {
        switch policy {
        case .askEveryTime: return .once
        case .cache15Minutes: return .minutes(15)
        case .untilVaultLocks: return .untilLock
        }
    }
}
