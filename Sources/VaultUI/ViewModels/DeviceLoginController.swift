import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Focused `@MainActor @Observable` controller managing the passwordless
/// "Login with Device" request, polling, two-factor completion, and cancellation lifecycle.
@MainActor
@Observable
public final class DeviceLoginController {
    public private(set) var pendingDeviceLogin: PendingDeviceLoginRequest?
    public private(set) var isRequestingDeviceLogin: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let core: any VaultSessionServicing
    @ObservationIgnored private var generation: UInt64 = 0

    public init(core: any VaultSessionServicing) {
        self.core = core
    }

    /// Initiates a Login with Device request for `email` on `serverURL` and returns the
    /// redacted handle + 5-word fingerprint phrase.
    @discardableResult
    public func startDeviceLogin(
        serverURL: String,
        identityURL: String?,
        apiURL: String?,
        email: String,
        homelabConfig: HomelabNetworkConfigPatch?
    ) async -> PendingDeviceLoginRequest? {
        guard !isRequestingDeviceLogin else { return nil }
        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        errorMessage = nil

        guard !trimmedServer.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Server URL is required.").localizedDescription
            return nil
        }
        guard !trimmedEmail.isEmpty, trimmedEmail.contains("@") else {
            errorMessage = VaultCoreError.invalidInput(
                "Enter your email address first to log in with a device."
            ).localizedDescription
            return nil
        }

        generation &+= 1
        let capturedGeneration = generation
        isRequestingDeviceLogin = true
        defer { isRequestingDeviceLogin = false }

        do {
            let pending = try await core.requestDeviceLogin(
                serverURL: trimmedServer,
                identityURL: identityURL,
                apiURL: apiURL,
                email: trimmedEmail,
                homelabConfig: homelabConfig
            )
            guard generation == capturedGeneration else {
                await core.cancelDeviceLogin(requestID: pending.requestID)
                return nil
            }
            pendingDeviceLogin = pending
            return pending
        } catch {
            guard generation == capturedGeneration else { return nil }
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Polls the currently active Login with Device request once without a two-factor token.
    @discardableResult
    public func pollPendingDeviceLogin(rememberTwoFactor: Bool) async -> DeviceLoginPollOutcome? {
        guard let pending = pendingDeviceLogin else { return nil }
        do {
            let outcome = try await core.pollDeviceLogin(
                requestID: pending.requestID,
                twoFactorProvider: nil,
                twoFactorToken: nil,
                rememberTwoFactor: rememberTwoFactor
            )
            guard pendingDeviceLogin?.requestID == pending.requestID else { return nil }
            switch outcome {
            case .pending:
                return .pending
            case .denied:
                pendingDeviceLogin = nil
                errorMessage = VaultCoreError.invalidInput(
                    "Login request was denied on the approving device."
                ).localizedDescription
                return .denied
            case .expired:
                pendingDeviceLogin = nil
                errorMessage = VaultCoreError.invalidInput(
                    "Login request expired. Please request again."
                ).localizedDescription
                return .expired
            case .authenticated:
                pendingDeviceLogin = nil
                errorMessage = nil
                return outcome
            case .twoFactorRequired:
                errorMessage = nil
                return outcome
            }
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Completes a two-factor challenge for the currently pending Login with Device request.
    @discardableResult
    public func submitTwoFactor(
        provider: TwoFactorProvider?,
        token: String,
        rememberTwoFactor: Bool
    ) async -> DeviceLoginPollOutcome? {
        guard let pending = pendingDeviceLogin else { return nil }
        errorMessage = nil
        do {
            let outcome = try await core.pollDeviceLogin(
                requestID: pending.requestID,
                twoFactorProvider: provider,
                twoFactorToken: token,
                rememberTwoFactor: rememberTwoFactor
            )
            guard pendingDeviceLogin?.requestID == pending.requestID else { return nil }
            switch outcome {
            case .authenticated:
                pendingDeviceLogin = nil
                errorMessage = nil
                return outcome
            case .twoFactorRequired:
                errorMessage = nil
                return outcome
            case .denied:
                pendingDeviceLogin = nil
                errorMessage = VaultCoreError.invalidInput(
                    "Login request was denied."
                ).localizedDescription
                return .denied
            case .expired:
                pendingDeviceLogin = nil
                errorMessage = VaultCoreError.invalidInput(
                    "Login request expired. Please try again."
                ).localizedDescription
                return .expired
            case .pending:
                return .pending
            }
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Cancels the active Login with Device request and erases its Core-side ephemeral RSA key.
    public func cancelDeviceLogin() async {
        generation &+= 1
        guard let pending = pendingDeviceLogin else { return }
        pendingDeviceLogin = nil
        await core.cancelDeviceLogin(requestID: pending.requestID)
    }

    /// Synchronously fences and clears pending device login state, cancelling the Core request in a detached task.
    public func cancelDeviceLoginInBackground() {
        generation &+= 1
        guard let stale = pendingDeviceLogin else { return }
        pendingDeviceLogin = nil
        let service = core
        Task {
            await service.cancelDeviceLogin(requestID: stale.requestID)
        }
    }
}
