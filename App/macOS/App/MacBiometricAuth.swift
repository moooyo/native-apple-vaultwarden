import Foundation
import LocalAuthentication
import VaultCoreAPI
import VaultDesignSystem
import VaultProtocol

/// Fresh-context Touch ID / device-owner authentication helper for macOS.
///
/// Always creates a new `LAContext` with `touchIDAuthenticationAllowableReuseDuration = 0`
/// so prior system unlock gestures are never reused and returns `externalizedContext`
/// for cross-XPC Secure Enclave unwrapping inside `OpenVaultCore.xpc`.
///
/// Supports native embedded `LAAuthenticationView` contexts with automatic fallback to
/// standard system dialogs whenever macOS reports `LAErrorDomain -1007` or `invalidDimensions` (§3.7, §12).
/// Thread-safe box for forwarding `LAContext.invalidate()` from a Swift cancellation handler.
private final class SendableLAContextBox: @unchecked Sendable {
    let context: LAContext
    init(_ context: LAContext) { self.context = context }
}

enum MacBiometricAuth {
    /// Creates a fresh `LAContext` configured for non-reused Touch ID evaluation.
    static func makeFreshContext() -> LAContext {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        return context
    }

    /// Returns `true` when Touch ID or Apple Watch authentication is available for embedded `LAAuthenticationView`.
    static func canEvaluateEmbeddedBiometrics(for policy: LAPolicy = .deviceOwnerAuthenticationWithBiometrics) -> Bool {
        let context = makeFreshContext()
        var error: NSError?
        return context.canEvaluatePolicy(policy, error: &error)
    }

    /// Evaluates Touch ID for vault unlock using an `LAContext` attached to `LAAuthenticationView`.
    /// Falls back automatically to a fresh unattached system dialog on `-1007` / `invalidDimensions` (§3.7, §12).
    @MainActor
    static func evaluateForUnlock(
        embeddedContext: LAContext,
        reason: String,
        onFallbackToSystemDialog: (@MainActor () -> Void)? = nil
    ) async throws -> Data? {
        embeddedContext.touchIDAuthenticationAllowableReuseDuration = 0

        var availabilityError: NSError?
        guard embeddedContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &availabilityError) else {
            throw mapLocalAuthenticationError(availabilityError, defaultError: .biometricUnavailable)
        }

        let box = SendableLAContextBox(embeddedContext)
        do {
            return try await withTaskCancellationHandler {
                let succeeded = try await box.context.evaluatePolicy(
                    .deviceOwnerAuthenticationWithBiometrics,
                    localizedReason: reason
                )
                guard succeeded else {
                    throw VaultCoreError.biometricFailed
                }
                return readExternalizedContext(box.context)
            } onCancel: {
                box.context.invalidate()
            }
        } catch let coreError as VaultCoreError {
            throw coreError
        } catch {
            if Task.isCancelled {
                throw VaultCoreError.biometricCanceled
            }
            if MacEmbeddedTouchIDCompatibility.isIncompatiblePresentationError(error) {
                box.context.invalidate()
                if let onFallbackToSystemDialog {
                    await onFallbackToSystemDialog()
                }
                return try await evaluateForUnlock(reason: reason)
            }
            throw mapLocalAuthenticationError(error, defaultError: .biometricFailed)
        }
    }

    /// Evaluates Touch ID for vault unlock and returns the `LAContext.externalizedContext`
    /// token for Secure Enclave unwrapping across the XPC boundary.
    /// Automatically invalidates `LAContext` if the enclosing Swift `Task` is cancelled (§3.5).
    static func evaluateForUnlock(reason: String) async throws -> Data? {
        let box = SendableLAContextBox(makeFreshContext())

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

    /// Evaluates fresh Touch ID using an `LAContext` attached to `LAAuthenticationView` for
    /// interactive SSH signing approval prompts. Falls back automatically to a standard system
    /// dialog on `-1007` / `invalidDimensions` (§3.7, §7.14).
    @MainActor
    @discardableResult
    static func evaluateForSSHApproval(
        embeddedContext: LAContext,
        reason: String,
        onFallbackToSystemDialog: (@MainActor () -> Void)? = nil
    ) async throws -> Data? {
        embeddedContext.touchIDAuthenticationAllowableReuseDuration = 0

        let policy: LAPolicy = .deviceOwnerAuthenticationWithBiometricsOrCompanion
        var availabilityError: NSError?
        guard embeddedContext.canEvaluatePolicy(policy, error: &availabilityError) else {
            // Fall back to standard device-owner auth when neither Touch ID nor Apple Watch is enrolled.
            if let onFallbackToSystemDialog {
                await onFallbackToSystemDialog()
            }
            return try await evaluateForSSHApproval(reason: reason)
        }

        let box = SendableLAContextBox(embeddedContext)
        do {
            return try await withTaskCancellationHandler {
                let succeeded = try await box.context.evaluatePolicy(
                    policy,
                    localizedReason: reason
                )
                guard succeeded else {
                    throw VaultCoreError.biometricFailed
                }
                return readExternalizedContext(box.context)
            } onCancel: {
                box.context.invalidate()
            }
        } catch let coreError as VaultCoreError {
            throw coreError
        } catch {
            if Task.isCancelled {
                throw VaultCoreError.biometricCanceled
            }
            if MacEmbeddedTouchIDCompatibility.isIncompatiblePresentationError(error) {
                box.context.invalidate()
                if let onFallbackToSystemDialog {
                    await onFallbackToSystemDialog()
                }
                return try await evaluateForSSHApproval(reason: reason)
            }
            throw mapLocalAuthenticationError(error, defaultError: .biometricFailed)
        }
    }

    /// Evaluates fresh Touch ID (with macOS login password fallback) for interactive
    /// SSH signing approval prompts, returning `externalizedContext` for optional vault unlock.
    /// Automatically invalidates `LAContext` when cancelled or timed out (§7.14).
    @discardableResult
    static func evaluateForSSHApproval(reason: String) async throws -> Data? {
        let box = SendableLAContextBox(makeFreshContext())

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
