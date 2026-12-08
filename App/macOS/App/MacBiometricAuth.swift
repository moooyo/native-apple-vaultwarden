import Foundation
import LocalAuthentication
import VaultCoreAPI
import VaultProtocol

/// Fresh-context Touch ID / device-owner authentication helper for macOS.
///
/// Always creates a new `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0`
/// so prior system unlock gestures are never reused and returns `externalizedContext`
/// for cross-XPC Secure Enclave unwrapping inside `OpenVaultCore.xpc`.
enum MacBiometricAuth {
    /// Evaluates Touch ID for vault unlock and returns the `LAContext.externalizedContext`
    /// token for Secure Enclave unwrapping across the XPC boundary.
    static func evaluateForUnlock(reason: String) async throws -> Data? {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0

        var availabilityError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availabilityError) else {
            throw mapLocalAuthenticationError(availabilityError, defaultError: .biometricUnavailable)
        }

        do {
            let succeeded = try await context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: reason
            )
            guard succeeded else {
                throw VaultCoreError.biometricFailed
            }
            return readExternalizedContext(context)
        } catch let coreError as VaultCoreError {
            throw coreError
        } catch {
            throw mapLocalAuthenticationError(error, defaultError: .biometricFailed)
        }
    }

    /// Evaluates fresh Touch ID (with macOS login password fallback) for interactive
    /// SSH signing approval prompts.
    static func evaluateForSSHApproval(reason: String) async throws {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0

        var availabilityError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &availabilityError) else {
            throw mapLocalAuthenticationError(availabilityError, defaultError: .biometricUnavailable)
        }

        do {
            let succeeded = try await context.evaluatePolicy(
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
