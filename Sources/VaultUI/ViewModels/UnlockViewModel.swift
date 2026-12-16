import Foundation
import Observation
import VaultCore
import VaultPrimitives

/// Shared unlock ViewModel used by iOS, macOS, and macOS Menu Bar unlock surfaces.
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
        account.biometricUnlockEnabled && !biometricUnavailable && biometricRetryCount < maxBiometricRetries
    }

    @ObservationIgnored private let session: VaultSession
    @ObservationIgnored private var activeAttemptID: UInt64 = 0

    public init(
        session: VaultSession,
        account: AccountInfo,
        maxBiometricRetries: Int = 2
    ) {
        self.session = session
        self.account = account
        self.maxBiometricRetries = max(maxBiometricRetries, 1)
        self.showPasswordInput = !account.biometricUnlockEnabled
    }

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
            let unlocked = try await session.unlockWithPassword(attemptPassword, accountID: account.id)
            if attemptID == activeAttemptID { isVerifying = false }
            account = unlocked
            password = ""
            biometricRetryCount = 0
            errorMessage = nil
            didUnlock = true
            unlockSuccessCount &+= 1
            return unlocked
        } catch {
            if attemptID == activeAttemptID { isVerifying = false }
            guard attemptID == activeAttemptID, passwordRevision == submittedRevision else {
                return nil
            }
            passwordFailureCount &+= 1
            if let coreError = error as? VaultCoreError,
               coreError == .invalidMasterPassword || coreError == .invalidCredentials {
                errorMessage = coreError.localizedDescription
            } else {
                password = ""
                errorMessage = error.localizedDescription
            }
            return nil
        }
    }

    @discardableResult
    public func unlockWithBiometrics(reason: String) async -> AccountInfo? {
        guard account.biometricUnlockEnabled else {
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
            let unlocked = try await session.unlockWithBiometrics(accountID: account.id, reason: reason)
            if attemptID == activeAttemptID { isVerifying = false }
            account = unlocked
            password = ""
            biometricRetryCount = 0
            errorMessage = nil
            didUnlock = true
            unlockSuccessCount &+= 1
            return unlocked
        } catch {
            if attemptID == activeAttemptID { isVerifying = false }
            if let coreError = error as? VaultCoreError {
                switch coreError {
                case .biometricCancelled:
                    errorMessage = nil
                case .biometricUnavailable:
                    biometricUnavailable = true
                    showPasswordInput = true
                    errorMessage = nil
                default:
                    biometricRetryCount += 1
                    biometricFailureCount &+= 1
                    if biometricRetryCount >= maxBiometricRetries {
                        showPasswordInput = true
                        errorMessage = nil
                    } else {
                        errorMessage = coreError.localizedDescription
                    }
                }
            } else {
                biometricFailureCount &+= 1
                showPasswordInput = true
                errorMessage = nil
            }
            return nil
        }
    }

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

    public func markBiometricsUnavailable() {
        activeAttemptID &+= 1
        isVerifying = false
        biometricUnavailable = true
        showPasswordInput = true
        errorMessage = nil
    }

    public func switchToPasswordInput() {
        activeAttemptID &+= 1
        isVerifying = false
        showPasswordInput = true
        errorMessage = nil
    }

    public func switchToBiometricInput() {
        guard account.biometricUnlockEnabled, !biometricUnavailable, canRetryBiometrics else { return }
        showPasswordInput = false
        errorMessage = nil
    }

    public func resetBiometricRetries() {
        biometricRetryCount = 0
        if !showPasswordInput { errorMessage = nil }
    }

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
        self.showPasswordInput = !account.biometricUnlockEnabled
        self.errorMessage = nil
    }
}
