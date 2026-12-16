import Foundation
import Observation
import VaultBase
import VaultCore

/// Lean sign-in + 2FA form state backed directly by `VaultStore` and `VaultEngine`.
/// Uses the single unified `HomelabNetworkValidation` and clears passwords on backgrounding.
@MainActor
@Observable
public final class LoginViewModel {
    private static let recentServersKey = "openvault.login.recentServers"
    private static let maxRecentServers = 8

    public var serverURL: String
    public var email: String = ""
    public var password: String = ""
    public var customIdentityURL: String = ""
    public var customAPIURL: String = ""
    public var customHeadersText: String = ""

    public private(set) var recentServers: [String]
    public private(set) var twoFactorChallenge: TwoFactorChallenge?
    public var twoFactorProvider: TwoFactorProvider?
    public var twoFactorCode: String = ""
    public var rememberTwoFactor: Bool = false
    public private(set) var isSubmitting: Bool = false
    public private(set) var isRequestingEmailCode: Bool = false
    public private(set) var isRequestingPasswordHint: Bool = false
    public var errorMessage: String?
    public private(set) var emailCodeSentMessage: String?
    public private(set) var passwordHintMessage: String?
    public private(set) var authenticatedAccount: AccountInfo?
    public private(set) var hasPendingTwoFactorPassword: Bool = false

    @ObservationIgnored private let store: VaultStore
    @ObservationIgnored private let preferences: UserDefaults
    @ObservationIgnored private var pendingTwoFactorPassword: String? {
        didSet { hasPendingTwoFactorPassword = pendingTwoFactorPassword != nil }
    }
    @ObservationIgnored private var pendingCustomHeaders: [String: String] = [:]

    public var hasHomelabOverrides: Bool {
        !customIdentityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !customAPIURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !customHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !pendingCustomHeaders.isEmpty
    }

    public var canSubmit: Bool {
        guard !isSubmitting else { return false }
        guard !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            return false
        }
        if twoFactorChallenge != nil {
            let hasPassword = !password.isEmpty || hasPendingTwoFactorPassword
            guard hasPassword, let provider = twoFactorProvider else { return false }
            let code = Self.normalizedTwoFactorCode(twoFactorCode, provider: provider)
            if provider == .authenticator || provider == .email {
                return code.count == 6 && code.allSatisfy { $0.isASCII && $0.isNumber }
            }
            return !code.isEmpty
        }
        return !password.isEmpty
    }

    public var isWebAuthnTwoFactorActive: Bool {
        twoFactorChallenge != nil && twoFactorProvider == .webAuthn
    }

    public var activeWebAuthnChallenge: WebAuthnTwoFactorChallenge? {
        guard isWebAuthnTwoFactorActive, let details = twoFactorChallenge?.details else { return nil }
        return WebAuthnTwoFactorChallenge(
            fromTwoFactorDetails: details,
            fallbackServerURL: serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    public init(
        store: VaultStore,
        preferences: UserDefaults = OpenVaultConstants.Preference.defaults,
        initialServerURL: String = OpenVaultConstants.defaultServerURL
    ) {
        self.store = store
        self.preferences = preferences
        let stored = preferences.stringArray(forKey: Self.recentServersKey) ?? []
        self.recentServers = stored
        self.serverURL = initialServerURL.isEmpty ? (stored.first ?? "") : initialServerURL
        self.customIdentityURL = preferences.string(forKey: OpenVaultConstants.Preference.customIdentityURL) ?? ""
        self.customAPIURL = preferences.string(forKey: OpenVaultConstants.Preference.customAPIURL) ?? ""
    }

    /// Wipes plaintext master password & headers from memory on backgrounding / teardown.
    public func clearSecretsOnBackground() {
        password = ""
        pendingTwoFactorPassword = nil
        customHeadersText = ""
        pendingCustomHeaders = [:]
        twoFactorCode = ""
    }

    public func cancelTwoFactor() {
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        pendingTwoFactorPassword = nil
        pendingCustomHeaders = [:]
        errorMessage = nil
    }

    @discardableResult
    public func submitWebAuthnAssertion(_ tokenJSON: String) async -> AccountInfo? {
        guard twoFactorChallenge != nil else { return nil }
        twoFactorProvider = .webAuthn
        twoFactorCode = tokenJSON
        let result = await submit()
        twoFactorCode = ""
        return result
    }

    @discardableResult
    public func submit() async -> AccountInfo? {
        guard !isSubmitting else { return nil }
        errorMessage = nil
        emailCodeSentMessage = nil
        passwordHintMessage = nil

        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let is2FA = twoFactorChallenge != nil
        let capturedPassword = !password.isEmpty ? password : (is2FA ? (pendingTwoFactorPassword ?? "") : "")

        guard HomelabNetworkValidation.isValidOptionalEndpointURL(customIdentityURL),
              HomelabNetworkValidation.isValidOptionalEndpointURL(customAPIURL) else {
            errorMessage = HomelabNetworkValidationError.invalidEndpointURL.localizedDescription
            return nil
        }

        let headers: [String: String]
        do {
            if !customHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                headers = try HomelabNetworkValidation.validateCustomHeadersText(customHeadersText)
            } else if is2FA {
                headers = pendingCustomHeaders
            } else {
                headers = [:]
            }
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }

        password = ""
        customHeadersText = ""

        guard !trimmedServer.isEmpty, !trimmedEmail.isEmpty, !capturedPassword.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Server URL, email, and master password are required.").localizedDescription
            return nil
        }

        var twoFactorRequest: TwoFactorLoginRequest?
        if is2FA {
            guard let provider = twoFactorProvider else { return nil }
            let code = Self.normalizedTwoFactorCode(twoFactorCode, provider: provider)
            twoFactorRequest = TwoFactorLoginRequest(provider: provider, token: code, remember: rememberTwoFactor)
        }

        let trimmedIdentity = customIdentityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedAPI = customAPIURL.trimmingCharacters(in: .whitespacesAndNewlines)

        isSubmitting = true
        defer { isSubmitting = false }

        do {
            let account = try await store.engine.signIn(
                serverURL: trimmedServer,
                email: trimmedEmail,
                password: capturedPassword,
                identityURL: trimmedIdentity.isEmpty ? nil : trimmedIdentity,
                apiURL: trimmedAPI.isEmpty ? nil : trimmedAPI,
                customHeaders: headers,
                twoFactor: twoFactorRequest
            )
            recordRecentServer(trimmedServer)
            preferences.set(trimmedIdentity.isEmpty ? nil : trimmedIdentity, forKey: OpenVaultConstants.Preference.customIdentityURL)
            preferences.set(trimmedAPI.isEmpty ? nil : trimmedAPI, forKey: OpenVaultConstants.Preference.customAPIURL)

            pendingTwoFactorPassword = nil
            pendingCustomHeaders = [:]
            twoFactorChallenge = nil
            twoFactorProvider = nil
            twoFactorCode = ""
            authenticatedAccount = account
            await store.refreshAll()
            _ = await store.sync(forceFullSync: true)
            return account
        } catch VaultCoreError.twoFactorRequired(let challenge) {
            pendingTwoFactorPassword = capturedPassword
            pendingCustomHeaders = headers
            twoFactorChallenge = challenge
            if let cur = twoFactorProvider, challenge.providers.contains(cur) {
                twoFactorProvider = cur
            } else {
                twoFactorProvider = Self.preferredProvider(from: challenge.providers)
            }
            twoFactorCode = ""
            return nil
        } catch {
            if !is2FA {
                pendingTwoFactorPassword = nil
                pendingCustomHeaders = [:]
            }
            errorMessage = VaultFeedbackFormatter.message(for: error)
            return nil
        }
    }

    public func requestEmailCode() async {
        guard !isRequestingEmailCode else { return }
        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let pw = !password.isEmpty ? password : (pendingTwoFactorPassword ?? "")
        guard !trimmedServer.isEmpty, !trimmedEmail.isEmpty, !pw.isEmpty else { return }

        isRequestingEmailCode = true
        defer { isRequestingEmailCode = false }
        errorMessage = nil
        emailCodeSentMessage = nil

        let headers = (try? HomelabNetworkValidation.validateCustomHeadersText(customHeadersText)) ?? pendingCustomHeaders
        do {
            try await store.engine.sendTwoFactorEmail(
                serverURL: trimmedServer,
                email: trimmedEmail,
                password: pw,
                identityURL: customIdentityURL.isEmpty ? nil : customIdentityURL,
                apiURL: customAPIURL.isEmpty ? nil : customAPIURL,
                customHeaders: headers
            )
            emailCodeSentMessage = String(localized: "Verification code sent to your email.")
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }

    public func requestPasswordHint() async {
        guard !isRequestingPasswordHint else { return }
        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedServer.isEmpty, !trimmedEmail.isEmpty else { return }

        isRequestingPasswordHint = true
        defer { isRequestingPasswordHint = false }
        errorMessage = nil
        passwordHintMessage = nil

        let headers = (try? HomelabNetworkValidation.validateCustomHeadersText(customHeadersText)) ?? pendingCustomHeaders
        do {
            try await store.engine.requestPasswordHint(
                serverURL: trimmedServer,
                email: trimmedEmail,
                identityURL: customIdentityURL.isEmpty ? nil : customIdentityURL,
                apiURL: customAPIURL.isEmpty ? nil : customAPIURL,
                customHeaders: headers
            )
            passwordHintMessage = String(localized: "If a hint exists for this account, it has been emailed.")
        } catch {
            errorMessage = VaultFeedbackFormatter.message(for: error)
        }
    }

    private func recordRecentServer(_ server: String) {
        var next = recentServers.filter { $0.caseInsensitiveCompare(server) != .orderedSame }
        next.insert(server, at: 0)
        if next.count > Self.maxRecentServers { next = Array(next.prefix(Self.maxRecentServers)) }
        recentServers = next
        preferences.set(next, forKey: Self.recentServersKey)
    }

    private static func preferredProvider(from providers: [TwoFactorProvider]) -> TwoFactorProvider? {
        for preferred in [TwoFactorProvider.authenticator, .webAuthn, .email, .yubikey, .duo] {
            if providers.contains(preferred) { return preferred }
        }
        return providers.first
    }

    private static func normalizedTwoFactorCode(_ raw: String, provider: TwoFactorProvider?) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if provider == .authenticator || provider == .email {
            return trimmed.filter { !$0.isWhitespace && $0 != "-" }
        }
        return trimmed
    }
}
