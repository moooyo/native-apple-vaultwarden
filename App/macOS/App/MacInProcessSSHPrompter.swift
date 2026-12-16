import Foundation
import LocalAuthentication
import os
import VaultCore

/// Pure headless macOS `SSHApprovalPrompter` backed directly by system `LAContext`
/// (Touch ID / Apple Watch / macOS login password).
///
/// Eliminates custom floating approval panels and double-prompting: each uncached SSH signing
/// request triggers a single out-of-process system authentication sheet whose caching duration
/// follows `CorePolicySnapshot.sshApprovalPolicy` (clamped to `.once` for untrusted/unbound peers).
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
        let desiredDuration = Self.duration(for: policy, peer: request.peer, request: request)
        let reason = Self.localizedReason(for: request)

        // Unlocked vault -> single native macOS LAContext prompt.
        if !request.isVaultLocked {
            let verified = await Self.evaluateFreshHardwarePresence(reason: reason)
            return verified ? .approved(duration: desiredDuration) : .denied
        }

        // Locked vault -> headless biometric unlock when enabled; fail closed otherwise.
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

    static func duration(
        for policy: SSHApprovalPolicyPreference,
        peer: SSHPeerIdentity,
        request: SSHApprovalRequest
    ) -> SSHApprovalDuration {
        guard peer.canCacheApproval,
              let hostFP = request.verifiedHostKeyFingerprint,
              !hostFP.isEmpty else {
            return .once
        }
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
        let trustPrefix = request.peer.canCacheApproval ? "" : "[UNSIGNED] "
        let peerDescription: String
        if let executablePath = request.peer.executablePath, !executablePath.isEmpty {
            peerDescription = "\(request.peer.displayName) (\(executablePath))"
        } else {
            peerDescription = request.peer.displayName
        }

        let hostSuffix = (request.verifiedHostKeyFingerprint?.isEmpty == false)
            ? " on \(request.verifiedHostKeyFingerprint!)"
            : ""
        return "\(trustPrefix)Sign SSH request for \(peerDescription)\(hostSuffix) using \"\(request.itemName)\" (\(request.publicKeyFingerprint))"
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
