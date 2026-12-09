import Foundation
import LocalAuthentication
import VaultCoreAPI
import VaultProtocol

/// Fresh-context Touch ID / device-owner authentication helper for macOS.
///
/// Always creates a new `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0`
/// so prior system unlock gestures are never reused and returns `externalizedContext`
/// for cross-XPC Secure Enclave unwrapping inside `OpenVaultCore.xpc`.
/// Thread-safe box for forwarding `LAContext.invalidate()` from a Swift cancellation handler.
private final class SendableLAContextBox: @unchecked Sendable {
    let context: LAContext
    init(_ context: LAContext) { self.context = context }
}

enum MacBiometricAuth {
    /// Evaluates Touch ID for vault unlock and returns the `LAContext.externalizedContext`
    /// token for Secure Enclave unwrapping across the XPC boundary.
    /// Automatically invalidates `LAContext` if the enclosing Swift `Task` is cancelled (§3.5).
    static func evaluateForUnlock(reason: String) async throws -> Data? {
        let box = SendableLAContextBox(LAContext())
        box.context.touchIDAuthenticationAllowableReuseDuration = 0

        var availabilityError: NSError?
        guard box.context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availabilityError) else {
            throw mapLocalAuthenticationError(availabilityError, defaultError: .biometricUnavailable)
        }

        return try await withTaskCancellationHandler {
            do {
                let succeeded = try await box.context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: reason
                )
                guard succeeded else {
                    throw VaultCoreError.biometricFailed
                }
                return readExternalizedContext(box.context)
            } catch let coreError as VaultCoreError {
                throw coreError
            } catch {
                throw mapLocalAuthenticationError(error, defaultError: .biometricFailed)
            }
        } onCancel: {
            box.context.invalidate()
        }
    }

    /// Evaluates fresh Touch ID (with macOS login password fallback) for interactive
    /// SSH signing approval prompts, returning `externalizedContext` for optional vault unlock.
    /// Automatically invalidates `LAContext` when cancelled or timed out (§7.14).
    @discardableResult
    static func evaluateForSSHApproval(reason: String) async throws -> Data? {
        let box = SendableLAContextBox(LAContext())
        box.context.touchIDAuthenticationAllowableReuseDuration = 0

        var availabilityError: NSError?
        guard box.context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &availabilityError) else {
            throw mapLocalAuthenticationError(availabilityError, defaultError: .biometricUnavailable)
        }

        return try await withTaskCancellationHandler {
            do {
                let succeeded = try await box.context.evaluatePolicy(
                    .deviceOwnerAuthentication,
                    localizedReason: reason
                )
                guard succeeded else {
                    throw VaultCoreError.biometricFailed
                }
                return readExternalizedContext(box.context)
            } catch let coreError as VaultCoreError {
                throw coreError
            } catch {
                throw mapLocalAuthenticationError(error, defaultError: .biometricFailed)
            }
        } onCancel: {
            box.context.invalidate()
        }
    }

    private static func readExternalizedContext(_ context: LAContext) -> Data? {
        let selector = NSSelectorFromString("externalizedContext")
        guard context.responds(to: selector),
              let value = context.perform(selector)?.takeUnretainedValue() as? Data,
              !value.isEmpty else {
            return nil
        }
        return value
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
        case .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .passcodeNotSet:
            return .biometricUnavailable
        case .authenticationFailed, .userFallback, .invalidContext, .notInteractive:
            return .biometricFailed
        default:
            return defaultError
        }
    }
}
