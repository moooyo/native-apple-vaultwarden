import Darwin
import Foundation
import LocalAuthentication
import os
import Security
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
    #if OPENVAULT_SIGNED_PROFILE
    /// Single-use in-process registry holding the live evaluated `LAContext` between
    /// `evaluateForUnlock` and `XPCVaultCoreClient.unlockWithBiometrics` so Secure Enclave
    /// decryption runs in the exact same PID that evaluated `LAAuthenticationView`.
    private static let evaluatedContexts = OSAllocatedUnfairLock<[Data: SendableLAContextBox]>(
        initialState: [:]
    )
    private static let seAlgorithm: SecKeyAlgorithm = .eciesEncryptionStandardVariableIVX963SHA256AESGCM
    #endif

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
                return captureContextToken(box.context)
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
                return captureContextToken(box.context)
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
                return captureContextToken(box.context)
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
                return captureContextToken(box.context)
            } catch let coreError as VaultCoreError {
                throw coreError
            } catch {
                throw mapLocalAuthenticationError(error, defaultError: .biometricFailed)
            }
        } onCancel: {
            box.context.invalidate()
        }
    }

    private static func captureContextToken(_ context: LAContext) -> Data? {
        #if OPENVAULT_SIGNED_PROFILE
        var uuid = UUID().uuid
        let token = withUnsafeBytes(of: &uuid) { Data($0) }
        let box = SendableLAContextBox(context)
        evaluatedContexts.withLock { map in
            map[token] = box
        }
        // Automatically expire unconsumed contexts after 15 seconds.
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + .seconds(15)) {
            let expired = evaluatedContexts.withLock { $0.removeValue(forKey: token) }
            expired?.context.invalidate()
        }
        return token
        #else
        return readExternalizedContext(context)
        #endif
    }

    #if OPENVAULT_SIGNED_PROFILE
    /// Unwraps the 64-byte vault user key from the shared Data Protection Keychain's
    /// Secure Enclave biometric key inside the SAME process (`OpenVault.app`) that
    /// evaluated the live `LAContext` (zero cross-PID rejection, zero second prompt).
    static func unwrapSignedBiometricUserKey(
        accountID: String,
        token: Data?
    ) async throws -> Data? {
        guard let token,
              let box = evaluatedContexts.withLock({ $0.removeValue(forKey: token) }) else {
            return nil
        }
        defer { box.context.invalidate() }
        box.context.interactionNotAllowed = true

        let accessGroup = OpenVaultConstants.keychainAccessGroup
        let service = OpenVaultConstants.keychainService
        let wrappedAccount = "\(service).biometric-userkey.\(accountID)"
        let keyTag = "\(service).biometric-sekey.\(accountID)"

        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                continuation.resume(with: Result {
                    // 1. Load wrapped ciphertext from shared Data Protection Keychain.
                    let itemQuery: [String: Any] = [
                        kSecClass as String: kSecClassGenericPassword,
                        kSecAttrService as String: service,
                        kSecAttrAccount as String: wrappedAccount,
                        kSecAttrAccessGroup as String: accessGroup,
                        kSecUseDataProtectionKeychain as String: true,
                        kSecReturnData as String: true,
                        kSecMatchLimit as String: kSecMatchLimitOne,
                    ]
                    var itemResult: CFTypeRef?
                    let itemStatus = SecItemCopyMatching(itemQuery as CFDictionary, &itemResult)
                    if itemStatus == errSecItemNotFound {
                        return nil
                    }
                    guard itemStatus == errSecSuccess, let ciphertext = itemResult as? Data else {
                        throw mapSecurityStatus(itemStatus)
                    }

                    // 2. Fetch Secure Enclave private key bound to the ALREADY-EVALUATED live LAContext.
                    let keyQuery: [String: Any] = [
                        kSecClass as String: kSecClassKey,
                        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                        kSecAttrApplicationTag as String: Data(keyTag.utf8),
                        kSecAttrAccessGroup as String: accessGroup,
                        kSecUseDataProtectionKeychain as String: true,
                        kSecUseAuthenticationContext as String: box.context,
                        kSecReturnRef as String: true,
                    ]
                    var keyResult: CFTypeRef?
                    let keyStatus = SecItemCopyMatching(keyQuery as CFDictionary, &keyResult)
                    if keyStatus == errSecItemNotFound {
                        return nil
                    }
                    guard keyStatus == errSecSuccess, let keyRef = keyResult else {
                        throw mapSecurityStatus(keyStatus)
                    }
                    let privateKey = keyRef as! SecKey

                    guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, seAlgorithm) else {
                        throw VaultCoreError.biometricUnavailable
                    }

                    var decryptError: Unmanaged<CFError>?
                    guard let decrypted = SecKeyCreateDecryptedData(
                        privateKey,
                        seAlgorithm,
                        ciphertext as CFData,
                        &decryptError
                    ) else {
                        if let cfErr = decryptError?.takeRetainedValue() {
                            throw mapLocalAuthenticationError(cfErr as Error, defaultError: .biometricFailed)
                        }
                        throw VaultCoreError.biometricFailed
                    }

                    let rawKey = decrypted as Data
                    guard rawKey.count == 64, !rawKey.allSatisfy({ $0 == 0 }) else {
                        throw VaultCoreError.biometricFailed
                    }
                    return rawKey
                })
            }
        }
    }

    private static func mapSecurityStatus(_ status: OSStatus) -> VaultCoreError {
        switch status {
        case errSecUserCanceled:
            return .biometricCanceled
        case errSecAuthFailed:
            return .biometricFailed
        default:
            return .biometricUnavailable
        }
    }
    #endif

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
