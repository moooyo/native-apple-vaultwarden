import Foundation
import Observation
import KeychainBridge
import VaultRepository

/// Drives offline unlock of an already-signed-in account. The view owns presentation and
/// binds the secure input; the authentication service owns verification and key installation.
@MainActor
@Observable
public final class UnlockModel {
    public enum State: Equatable, Sendable {
        case locked
        case unlocking
        case unlocked
        case biometricFailed
        case biometricUnavailable
        case passwordFallback
        case passwordWrong
        case logoutFailed
        case error(String)
    }

    public var password = "" {
        didSet {
            passwordRevision &+= 1
            if password != oldValue, state == .passwordWrong { state = .locked }
        }
    }
    public private(set) var email: String?
    public private(set) var state: State = .locked
    public private(set) var unlockedSession: AccountSessionLease?

    private let auth: AuthService
    @ObservationIgnored private var passwordRevision: UInt64 = 0

    public init(auth: AuthService) {
        self.auth = auth
    }

    public func loadAccount() async {
        let email = await auth.accountEmail()
        guard !Task.isCancelled else { return }
        self.email = email
    }

    @discardableResult
    public func logout() async -> Bool {
        guard canAttemptUnlock, !Task.isCancelled else { return false }
        state = .unlocking
        password = ""
        guard await auth.logout() else {
            state = .logoutFailed
            return false
        }
        email = nil
        state = .locked
        return true
    }

    /// Keep a rejected password in the secure field only while its original entry is still
    /// present. Clearing that field on backgrounding or dismissal cannot restore the secret.
    public func unlockWithPassword() async {
        guard canAttemptUnlock, !password.isEmpty else { return }
        state = .unlocking
        let revision = passwordRevision
        defer {
            if state == .unlocked || (revision == passwordRevision && state != .passwordWrong) { password = "" }
        }
        do {
            try Task.checkCancellation()
            // The repository actor performs the KDF; the main actor remains available to render.
            let lease = try await auth.unlockWithMasterPassword(password)
            recordUnlock(lease)
        } catch {
            if Task.isCancelled || error is CancellationError {
                state = .locked
            } else if error as? RepositoryError == .authenticationFailed {
                state = revision == passwordRevision ? .passwordWrong : .locked
            } else {
                state = .error(Self.message(for: error))
            }
        }
    }

    public func unlockWithBiometrics(reason: String = "Unlock OpenVault") async {
        guard canAttemptUnlock else { return }
        state = .unlocking
        password = ""
        do {
            try Task.checkCancellation()
            let lease = try await auth.unlockWithBiometrics(reason: reason)
            recordUnlock(lease)
        } catch {
            if Task.isCancelled || error is CancellationError {
                state = .locked
                return
            }
            switch error as? KeychainError {
            case .userCanceled: state = .locked
            case .authenticationFailed: state = .biometricFailed
            case .passwordFallback: state = .passwordFallback
            case .unavailable, .notFound, .invalidUserKey: state = .biometricUnavailable
            default: state = .error(Self.message(for: error))
            }
        }
    }

    /// A timeout or account change can revoke an unlock while the screen animates its exit.
    public func discardUnlockResult() {
        guard state == .unlocked else { return }
        unlockedSession = nil
        state = .locked
    }

    public var errorMessage: String? {
        switch state {
        case .error(let message): message
        case .biometricFailed, .passwordWrong: Self.message(for: RepositoryError.authenticationFailed)
        case .logoutFailed: String(localized: "OpenVault could not remove the local session. Try again.")
        default: nil
        }
    }

    private var canAttemptUnlock: Bool { state != .unlocking && state != .unlocked }

    private func recordUnlock(_ lease: AccountSessionLease) {
        // Only this attempt's lease may drive presentation. The view revalidates it before
        // the animation and again before routing, including after a foreground interruption.
        unlockedSession = lease
        state = .unlocked
    }
}
