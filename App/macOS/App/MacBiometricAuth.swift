import Foundation
import LocalAuthentication
import VaultCoreAPI

/// Thread-safe box for forwarding `LAContext.invalidate()` from a Swift cancellation handler.
private final class SendableLAContextBox: @unchecked Sendable {
    let context: LAContext
    init(_ context: LAContext) { self.context = context }
}

/// Option A macOS UI authentication helper.
///
/// Under Option A, `OpenVault.app` holds zero Keychain entitlements and never unwraps vault
/// keys: vault biometric unlock runs exclusively inside `OpenVaultCore.xpc`. This helper is
/// used strictly for interactive user-presence confirmation on unlocked-vault SSH approvals.
enum MacBiometricAuth {
    /// Creates a fresh `LAContext` configured for non-reused Touch ID evaluation.
    static func makeFreshContext() -> LAContext {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        return context
    }

    /// Evaluates fresh Touch ID (with macOS login password fallback) for interactive
    /// SSH signing approval prompts when the vault is already unlocked.
    static func evaluateForSSHApproval(reason: String) async throws {
        let box = SendableLAContextBox(makeFreshContext())

        var availabilityError: NSError?
        guard box.context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &availabilityError) else {
            throw mapLocalAuthenticationError(availabilityError, defaultError: .biometricUnavailable)
        }

        try await withTaskCancellationHandler {
            do {
                let succeeded = try await box.context.evaluatePolicy(
                    .deviceOwnerAuthentication,
                    localizedReason: reason
                )
                guard succeeded else {
                    throw VaultCoreError.biometricFailed
                }
            } catch let coreError as VaultCoreError {
                throw coreError
            } catch {
                throw mapLocalAuthenticationError(error, defaultError: .biometricFailed)
            }
        } onCancel: {
            box.context.invalidate()
        }
    }

    private static func mapLocalAuthenticationError(
        _ error: (any Error)?,
        defaultError: VaultCoreError
    ) -> VaultCoreError {
        guard let nsError = error as NSError?,
              nsError.domain == LAError.errorDomain,
              let code = LAError.Code(rawValue: nsError.code) else {
            return defaultError
        }

        switch code {
        case .userCancel, .appCancel, .systemCancel:
            return .biometricCanceled
        case .userFallback:
            return .biometricFallbackToPassword
        case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet:
            return .biometricUnavailable
        case .authenticationFailed, .invalidContext, .notInteractive:
            return .biometricFailed
        default:
            return defaultError
        }
    }
}
