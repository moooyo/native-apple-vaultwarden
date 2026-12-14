import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Shared unlock ViewModel used by iOS, macOS, and macOS Menu Bar unlock surfaces.
///
/// Tracks `passwordRevision` so stale async unlock failures never overwrite newer user typing,
/// and enforces `maxBiometricRetries` before falling back to master password input.
@MainActor
@Observable
public final class UnlockViewModel {
    public var account: AccountInfo
    public var password: String = "" {
        didSet {
            if oldValue != password {
                passwordRevision &+= 1
                if !password.isEmpty {
                    errorMessage = nil
                }
            }
        }
    }
    public private(set) var isVerifying: Bool = false
    public private(set) var biometricRetryCount: Int = 0
    public private(set) var biometricUnavailable: Bool = false
    public let maxBiometricRetries: Int
    public var showPasswordInput: Bool
    public var errorMessage: String?
    public private(set) var passwordRevision: UInt64 = 0
    public private(set) var biometricFailureCount: Int = 0
    public private(set) var passwordFailureCount: Int = 0
    public private(set) var unlockSuccessCount: Int = 0
    public private(set) var didUnlock: Bool = false

    public var canRetryBiometrics: Bool {
        account.biometricEnabled && !biometricUnavailable && biometricRetryCount < maxBiometricRetries
    }

    private let service: any VaultUnlockServicing
    private var activeAttemptID: UInt64 = 0

    public init(
        service: any VaultUnlockServicing,
        account: AccountInfo,
        maxBiometricRetries: Int = 2
    ) {
        self.service = service
        self.account = account
        self.maxBiometricRetries = max(maxBiometricRetries, 1)
        self.showPasswordInput = !account.biometricEnabled
    }

    public convenience init(
        core: any VaultSessionServicing,
        account: AccountInfo,
        maxBiometricRetries: Int = 2
    ) {
        if let direct = core as? any VaultUnlockServicing {
            self.init(service: direct, account: account, maxBiometricRetries: maxBiometricRetries)
        } else {
            self.init(
                service: VaultSessionUnlockServiceAdapter(session: core),
                account: account,
                maxBiometricRetries: maxBiometricRetries
            )
        }
    }

    /// Attempts to unlock the account using the current `password`.
    ///
    /// Clears `password` on successful unlock or on non-wrong-password errors when
    /// `passwordRevision` still matches the submitted revision.
    @discardableResult
    public func unlockWithPassword() async -> AccountInfo? {
        let attemptPassword = password
        guard !attemptPassword.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Master password is required.").localizedDescription
            return nil
        }

        let submittedRevision = passwordRevision
        activeAttemptID &+= 1
        let attemptID = activeAttemptID

        isVerifying = true
        errorMessage = nil

        do {
            let unlocked = try await service.unlockWithMasterPassword(
                accountID: account.id,
                password: attemptPassword
            )
            if attemptID == activeAttemptID {
                isVerifying = false
            }
            account = unlocked
            password = ""
            biometricRetryCount = 0
            errorMessage = nil
            didUnlock = true
            unlockSuccessCount &+= 1
            return unlocked
        } catch {
            if attemptID == activeAttemptID {
                isVerifying = false
            }

            // Discard stale response side-effects when the user has already edited the password
            // or started a newer unlock attempt.
            guard attemptID == activeAttemptID, passwordRevision == submittedRevision else {
                return nil
            }

            passwordFailureCount &+= 1
            if let coreError = error as? VaultCoreError, coreError == .invalidCredentials {
                // Keep the password text synchronously; the UI clears it after the 0.5s error shake.
                errorMessage = coreError.localizedDescription
            } else {
                // Non-wrong-password error: clear the password immediately.
                password = ""
                errorMessage = error.localizedDescription
            }
            return nil
        }
    }

    /// Attempts biometric unlock, enforcing `maxBiometricRetries` before switching
    /// to master password input.
    @discardableResult
    public func unlockWithBiometrics(reason: String) async -> AccountInfo? {
        guard account.biometricEnabled else {
            showPasswordInput = true
            return nil
        }
        guard biometricRetryCount < maxBiometricRetries else {
            showPasswordInput = true
            return nil
        }
        guard !isVerifying else { return nil }

        activeAttemptID &+= 1
        let attemptID = activeAttemptID

        isVerifying = true
        errorMessage = nil

        do {
            let unlocked = try await service.unlockWithBiometrics(
                accountID: account.id,
                reason: reason
            )
            if attemptID == activeAttemptID {
                isVerifying = false
            }
            account = unlocked
            password = ""
            biometricRetryCount = 0
            errorMessage = nil
            didUnlock = true
            unlockSuccessCount &+= 1
            return unlocked
        } catch {
            if attemptID == activeAttemptID {
                isVerifying = false
            }

            if let coreError = error as? VaultCoreError {
                switch coreError {
                case .biometricFailed:
                    biometricRetryCount += 1
                    biometricFailureCount &+= 1
                    if biometricRetryCount >= maxBiometricRetries {
                        showPasswordInput = true
                        // Do not leak biometric errors into the master password error slot (§3.4).
                        errorMessage = nil
                    } else {
                        errorMessage = coreError.localizedDescription
                    }
                case .biometricCanceled:
                    // Silent cancel per handoff §3.4: remain on lock screen without error text.
                    errorMessage = nil
                case .biometricFallbackToPassword:
                    // User tapped "Enter Password" on the system biometric sheet: switch silently
                    // to master password entry without shaking or firing an error haptic.
                    showPasswordInput = true
                    errorMessage = nil
                case .biometricUnavailable:
                    // Biometry locked out or unavailable: show password entry only (§3.4).
                    biometricUnavailable = true
                    showPasswordInput = true
                    errorMessage = nil
                default:
                    biometricFailureCount &+= 1
                    showPasswordInput = true
                    errorMessage = nil
                }
            } else {
                biometricFailureCount &+= 1
                showPasswordInput = true
                errorMessage = nil
            }
            return nil
        }
    }

    /// Records a biometric failure reported directly by the local platform authentication sheet.
    public func recordLocalBiometricFailure(message: String) {
        biometricRetryCount += 1
        biometricFailureCount &+= 1
        if biometricRetryCount >= maxBiometricRetries {
            showPasswordInput = true
            errorMessage = nil
        } else {
            errorMessage = message
        }
    }

    /// Marks biometrics as unavailable / locked out and switches directly to password entry (§3.4).
    public func markBiometricsUnavailable() {
        activeAttemptID &+= 1
        isVerifying = false
        biometricUnavailable = true
        showPasswordInput = true
        errorMessage = nil
    }

    /// Reveals the master password input field manually and releases any pending biometric wait.
    public func switchToPasswordInput() {
        activeAttemptID &+= 1
        isVerifying = false
        showPasswordInput = true
        errorMessage = nil
    }

    /// Switches back to biometric mode (when biometrics are available and retries remain) and clears password errors.
    public func switchToBiometricInput() {
        guard account.biometricEnabled, !biometricUnavailable, canRetryBiometrics else { return }
        showPasswordInput = false
        errorMessage = nil
    }

    /// Resets transient biometric retry count on a fresh foreground return while preserving
    /// hard `biometricUnavailable` lockout state.
    public func resetBiometricRetries() {
        biometricRetryCount = 0
        if !showPasswordInput {
            errorMessage = nil
        }
    }

    /// Resets transient unlock state when switching to a different account.
    public func reset(for account: AccountInfo) {
        activeAttemptID &+= 1
        self.account = account
        self.password = ""
        self.isVerifying = false
        self.biometricRetryCount = 0
        self.biometricUnavailable = false
        self.biometricFailureCount = 0
        self.passwordFailureCount = 0
        self.unlockSuccessCount = 0
        self.didUnlock = false
        self.showPasswordInput = !account.biometricEnabled
        self.errorMessage = nil
    }
}
