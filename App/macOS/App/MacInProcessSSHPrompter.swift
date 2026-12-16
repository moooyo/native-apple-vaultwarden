import Foundation
import os
import VaultBase
import VaultCore
import VaultSSHAgent

/// Headless macOS in-process `SSHApprovalPrompter` backed by system `LAContext`
/// (Touch ID / Apple Watch / macOS login password in clamshell mode).
final class MacInProcessSSHPrompter: SSHApprovalPrompter, Sendable {
    private let engineProviderLock = OSAllocatedUnfairLock<(@Sendable () -> VaultEngine?)?>(initialState: nil)

    init() {}

    func attach(engine: VaultEngine) {
        engineProviderLock.withLock { $0 = { [weak engine] in engine } }
    }

    func requestApproval(_ request: SSHApprovalRequest) async -> SSHApprovalDecision {
        guard let engine = engineProviderLock.withLock({ $0 })?() else {
            return .denied
        }

        let policy = await engine.policy().sshApprovalPolicy
        let desiredDuration = Self.duration(for: policy)
        let reason = request.localizedPromptReason

        if !request.isVaultLocked {
            let verified = await SSHDeviceOwnerAuth.evaluatePresence(reason: reason)
            return verified ? .approved(duration: desiredDuration) : .denied
        }

        guard let account = await engine.accountInfo(), account.biometricUnlockEnabled else {
            return .denied
        }

        // Locked vault: unwrap a single-use UserKey directly via Keychain biometrics without
        // unlocking the host VaultEngine, GUI, full-vault projections, or background sync.
        do {
            let ephemeralUserKey = try await engine.keychain.unlockWithBiometrics(reason: reason)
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
