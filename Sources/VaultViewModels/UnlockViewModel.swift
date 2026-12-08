import Foundation
import Observation
import VaultCoreAPI
import VaultProtocol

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
            }
        }
    }
    public private(set) var isVerifying: Bool = false
    public private(set) var biometricRetryCount: Int = 0
    public let maxBiometricRetries: Int
    public var showPasswordInput: Bool
    public var errorMessage: String?
    public private(set) var passwordRevision: UInt64 = 0

    public var canRetryBiometrics: Bool {
        account.biometricEnabled && biometricRetryCount < maxBiometricRetries
    }

    private let core: any VaultCoreServicing
    private var activeAttemptID: UInt64 = 0

    public init(
        core: any VaultCoreServicing,
        account: AccountInfo,
        maxBiometricRetries: Int = 2
    ) {
        self.core = core
        self.account = account
        self.maxBiometricRetries = max(maxBiometricRetries, 1)
        self.showPasswordInput = !account.biometricEnabled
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
            let unlocked = try await core.unlockWithMasterPassword(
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

            if let coreError = error as? VaultCoreError, coreError == .invalidCredentials {
                // Keep the password text for wrong-password correction; only surface the error.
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
    public func unlockWithBiometrics(
        reason: String,
        externalizedContext: Data? = nil
    ) async -> AccountInfo? {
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
            let unlocked = try await core.unlockWithBiometrics(
                accountID: account.id,
                reason: reason,
                externalizedContext: externalizedContext
            )
            if attemptID == activeAttemptID {
                isVerifying = false
            }
            account = unlocked
            password = ""
            biometricRetryCount = 0
            errorMessage = nil
            return unlocked
        } catch {
            if attemptID == activeAttemptID {
                isVerifying = false
            }

            if let coreError = error as? VaultCoreError {
                switch coreError {
                case .biometricFailed, .biometricCanceled:
                    biometricRetryCount += 1
                    if biometricRetryCount >= maxBiometricRetries {
                        showPasswordInput = true
                    }
                    errorMessage = coreError.localizedDescription
                case .biometricUnavailable:
                    showPasswordInput = true
                    errorMessage = coreError.localizedDescription
                default:
                    showPasswordInput = true
                    errorMessage = coreError.localizedDescription
                }
            } else {
                showPasswordInput = true
                errorMessage = error.localizedDescription
            }
            return nil
        }
    }

    /// Reveals the master password input field manually.
    public func switchToPasswordInput() {
        showPasswordInput = true
        errorMessage = nil
    }

    /// Resets transient unlock state when switching to a different account.
    public func reset(for account: AccountInfo) {
        activeAttemptID &+= 1
        self.account = account
        self.password = ""
        self.isVerifying = false
        self.biometricRetryCount = 0
        self.showPasswordInput = !account.biometricEnabled
        self.errorMessage = nil
    }
}
