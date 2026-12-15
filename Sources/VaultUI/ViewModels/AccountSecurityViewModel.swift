import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Focused `@MainActor @Observable` ViewModel owning account credential rotation
/// (master password & KDF upgrade with bounds validation) and in-app two-factor
/// authentication management.
@MainActor
@Observable
public final class AccountSecurityViewModel {
    // MARK: - KDF Bounds & Validation

    public static let maximumArgon2WorkMiBPasses: Int = KDF.maximumArgon2WorkMiBPasses
    public static let pbkdf2Range: ClosedRange<Int> = 600_000...2_000_000
    public static let argon2IterationsRange: ClosedRange<Int> = 1...10
    public static let argon2MemoryRange: ClosedRange<Int> = 16...512
    public static let argon2ParallelismRange: ClosedRange<Int> = 1...16

    public enum KDFValidationError: Error, Equatable, Sendable, LocalizedError {
        case pbkdf2IterationsOutOfRange(ClosedRange<Int>)
        case argon2IterationsOutOfRange(ClosedRange<Int>)
        case argon2MemoryOutOfRange(ClosedRange<Int>)
        case argon2ParallelismOutOfRange(ClosedRange<Int>)
        case exceedsArgon2WorkFactor(maximumMiBPasses: Int)

        public var errorDescription: String? {
            switch self {
            case .pbkdf2IterationsOutOfRange(let range):
                return "PBKDF2 iterations must be between \(range.lowerBound) and \(range.upperBound)."
            case .argon2IterationsOutOfRange(let range):
                return "Argon2id iterations must be between \(range.lowerBound) and \(range.upperBound)."
            case .argon2MemoryOutOfRange(let range):
                return "Argon2id memory must be between \(range.lowerBound) and \(range.upperBound) MiB."
            case .argon2ParallelismOutOfRange(let range):
                return "Argon2id parallelism must be between \(range.lowerBound) and \(range.upperBound)."
            case .exceedsArgon2WorkFactor(let maximumMiBPasses):
                return "Iterations × Memory must not exceed \(maximumMiBPasses) MiB-passes."
            }
        }
    }

    /// Returns `true` when `iterations × memoryMiB` exceeds `maximumArgon2WorkMiBPasses` (or overflows).
    public static func exceedsArgon2WorkFactor(iterations: Int, memoryMiB: Int) -> Bool {
        guard iterations > 0, memoryMiB > 0 else { return false }
        let (product, overflow) = iterations.multipliedReportingOverflow(by: memoryMiB)
        return overflow || product > maximumArgon2WorkMiBPasses
    }

    /// Validates `parameters` against OpenVault's UI-safe KDF bounds and Argon2id work ceiling.
    public static func validateKDF(_ parameters: KdfParameters) throws {
        switch parameters {
        case .pbkdf2(let iterations):
            guard pbkdf2Range.contains(iterations) else {
                throw KDFValidationError.pbkdf2IterationsOutOfRange(pbkdf2Range)
            }
        case .argon2id(let iterations, let memoryMiB, let parallelism):
            guard argon2IterationsRange.contains(iterations) else {
                throw KDFValidationError.argon2IterationsOutOfRange(argon2IterationsRange)
            }
            guard argon2MemoryRange.contains(memoryMiB) else {
                throw KDFValidationError.argon2MemoryOutOfRange(argon2MemoryRange)
            }
            guard argon2ParallelismRange.contains(parallelism) else {
                throw KDFValidationError.argon2ParallelismOutOfRange(argon2ParallelismRange)
            }
            if exceedsArgon2WorkFactor(iterations: iterations, memoryMiB: memoryMiB) {
                throw KDFValidationError.exceedsArgon2WorkFactor(
                    maximumMiBPasses: maximumArgon2WorkMiBPasses
                )
            }
        }
    }

    // MARK: - Observable State

    public private(set) var twoFactorProviders: [TwoFactorProviderStatus] = []
    public private(set) var isLoadingTwoFactorProviders: Bool = false
    public private(set) var isMutatingTwoFactor: Bool = false
    public private(set) var activeAuthenticatorSetup: AuthenticatorTwoFactorSetup?
    public private(set) var revealedRecoveryCode: String?
    public var twoFactorErrorMessage: String?

    public private(set) var isUpdatingAccountCredentials: Bool = false
    public var credentialChangeErrorMessage: String?

    /// True when at least one two-factor authentication provider is enabled on the active account.
    public var hasEnabledTwoFactorProvider: Bool {
        twoFactorProviders.contains { $0.enabled }
    }

    @ObservationIgnored private let core: any VaultToolsServicing
    @ObservationIgnored private var sessionGeneration: UInt64 = 0
    @ObservationIgnored private var twoFactorLoadGeneration: UInt64 = 0
    @ObservationIgnored private var twoFactorSecretGeneration: UInt64 = 0

    public init(core: any VaultToolsServicing) {
        self.core = core
    }

    // MARK: - Session Teardown & Secret Wiping

    /// Purges all transient account security state (2FA providers, ephemeral setup/recovery secrets,
    /// in-flight status, and errors) and advances generation fences so late responses cannot backfill.
    public func clear() {
        sessionGeneration &+= 1
        twoFactorLoadGeneration &+= 1
        twoFactorSecretGeneration &+= 1
        twoFactorProviders = []
        isLoadingTwoFactorProviders = false
        isMutatingTwoFactor = false
        activeAuthenticatorSetup = nil
        revealedRecoveryCode = nil
        twoFactorErrorMessage = nil
        isUpdatingAccountCredentials = false
        credentialChangeErrorMessage = nil
    }

    /// Wipes ephemeral 2FA setup secrets (TOTP Base32 key / otpauth URI) and recovery code from memory,
    /// fencing any in-flight setup/recovery responses so backgrounding or dismissal cannot backfill them.
    public func clearTwoFactorSecrets() {
        twoFactorSecretGeneration &+= 1
        activeAuthenticatorSetup = nil
        revealedRecoveryCode = nil
        twoFactorErrorMessage = nil
    }

    /// Hides only the revealed recovery code without disturbing an active Authenticator setup card.
    public func clearRecoveryCode() {
        twoFactorSecretGeneration &+= 1
        revealedRecoveryCode = nil
    }

    // MARK: - Master Password & KDF Management

    /// Changes the account master password on the server and updates local wrapped keys.
    @discardableResult
    public func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult {
        let capturedSession = sessionGeneration
        isUpdatingAccountCredentials = true
        credentialChangeErrorMessage = nil
        defer {
            if sessionGeneration == capturedSession {
                isUpdatingAccountCredentials = false
            }
        }
        do {
            let result = try await core.changeMasterPassword(
                accountID: accountID,
                currentPassword: currentPassword,
                newPassword: newPassword,
                hint: hint
            )
            guard sessionGeneration == capturedSession else {
                throw VaultCoreError.locked
            }
            return result
        } catch {
            if sessionGeneration == capturedSession {
                credentialChangeErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Validates `newParameters` and updates the account KDF algorithm/parameters.
    @discardableResult
    public func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        let capturedSession = sessionGeneration
        credentialChangeErrorMessage = nil
        do {
            try Self.validateKDF(newParameters)
        } catch {
            credentialChangeErrorMessage = error.localizedDescription
            throw error
        }
        isUpdatingAccountCredentials = true
        defer {
            if sessionGeneration == capturedSession {
                isUpdatingAccountCredentials = false
            }
        }
        do {
            let result = try await core.changeKDF(
                accountID: accountID,
                masterPassword: masterPassword,
                newParameters: newParameters
            )
            guard sessionGeneration == capturedSession else {
                throw VaultCoreError.locked
            }
            return result
        } catch {
            if sessionGeneration == capturedSession {
                credentialChangeErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    // MARK: - In-App Two-Factor Management

    /// Refreshes configured two-factor provider statuses from Core (`GET /api/two-factor`).
    public func loadTwoFactorProviders(accountID: String) async {
        twoFactorLoadGeneration &+= 1
        let capturedSession = sessionGeneration
        let capturedLoad = twoFactorLoadGeneration
        isLoadingTwoFactorProviders = true
        twoFactorErrorMessage = nil
        defer {
            if sessionGeneration == capturedSession && twoFactorLoadGeneration == capturedLoad {
                isLoadingTwoFactorProviders = false
            }
        }
        do {
            let statuses = try await core.twoFactorProviderStatuses(accountID: accountID)
            guard sessionGeneration == capturedSession && twoFactorLoadGeneration == capturedLoad else {
                return
            }
            twoFactorProviders = statuses
        } catch {
            guard sessionGeneration == capturedSession && twoFactorLoadGeneration == capturedLoad else {
                return
            }
            twoFactorErrorMessage = error.localizedDescription
        }
    }

    /// Verifies `masterPassword` and loads the ephemeral TOTP setup secret & `otpauth://` URI.
    @discardableResult
    public func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        let capturedSession = sessionGeneration
        let capturedSecret = twoFactorSecretGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if sessionGeneration == capturedSession {
                isMutatingTwoFactor = false
            }
        }
        do {
            let setup = try await core.beginAuthenticatorTwoFactorSetup(
                accountID: accountID,
                masterPassword: masterPassword
            )
            guard sessionGeneration == capturedSession,
                  twoFactorSecretGeneration == capturedSecret else {
                throw VaultCoreError.locked
            }
            activeAuthenticatorSetup = setup
            return setup
        } catch {
            if sessionGeneration == capturedSession && twoFactorSecretGeneration == capturedSecret {
                twoFactorErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Verifies the 6-digit TOTP `verificationCode` and enables Authenticator 2FA on the server.
    public func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        verificationCode: String
    ) async throws {
        guard let setup = activeAuthenticatorSetup else {
            throw VaultCoreError.invalidInput("Start authenticator setup before verifying a code.")
        }
        let capturedSession = sessionGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if sessionGeneration == capturedSession {
                isMutatingTwoFactor = false
            }
        }
        do {
            try await core.enableAuthenticatorTwoFactor(
                accountID: accountID,
                masterPassword: masterPassword,
                secretKey: setup.secretKey,
                verificationCode: verificationCode
            )
            guard sessionGeneration == capturedSession else { return }
            activeAuthenticatorSetup = nil
            await loadTwoFactorProviders(accountID: accountID)
        } catch {
            if sessionGeneration == capturedSession {
                twoFactorErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Disables a configured two-factor provider and refreshes provider statuses.
    public func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {
        let capturedSession = sessionGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if sessionGeneration == capturedSession {
                isMutatingTwoFactor = false
            }
        }
        do {
            try await core.disableTwoFactorProvider(
                accountID: accountID,
                provider: provider,
                masterPassword: masterPassword
            )
            guard sessionGeneration == capturedSession else { return }
            if provider == .authenticator {
                activeAuthenticatorSetup = nil
            }
            await loadTwoFactorProviders(accountID: accountID)
        } catch {
            if sessionGeneration == capturedSession {
                twoFactorErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Fetches and temporarily displays the account's two-factor recovery code.
    @discardableResult
    public func loadTwoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> String {
        let capturedSession = sessionGeneration
        let capturedSecret = twoFactorSecretGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if sessionGeneration == capturedSession {
                isMutatingTwoFactor = false
            }
        }
        do {
            let result = try await core.twoFactorRecoveryCode(
                accountID: accountID,
                masterPassword: masterPassword
            )
            guard sessionGeneration == capturedSession,
                  twoFactorSecretGeneration == capturedSecret else {
                throw VaultCoreError.locked
            }
            revealedRecoveryCode = result.code
            return result.code
        } catch {
            if sessionGeneration == capturedSession && twoFactorSecretGeneration == capturedSecret {
                twoFactorErrorMessage = error.localizedDescription
            }
            throw error
        }
    }
}
