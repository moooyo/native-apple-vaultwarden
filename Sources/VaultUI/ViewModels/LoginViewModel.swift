import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

/// Two-factor authentication challenge metadata surfaced during sign-in.
public struct TwoFactorChallenge: Equatable, Sendable {
    public let providers: [TwoFactorProvider]
    public let details: [String: String]

    public var emailHint: String? {
        details["Email"] ?? details["email"]
    }

    public func webAuthnChallenge(fallbackServerURL: String? = nil) -> WebAuthnTwoFactorChallenge? {
        WebAuthnTwoFactorChallenge(
            fromTwoFactorDetails: details,
            fallbackServerURL: fallbackServerURL
        )
    }

    public init(providers: [TwoFactorProvider], details: [String: String] = [:]) {
        self.providers = providers
        self.details = details
    }
}

/// Single-page sign-in ViewModel supporting self-hosted servers, optional split
/// identity/API endpoints, recent servers, and two-factor authentication flows.
///
/// Composes `DeviceLoginController` for passwordless Login with Device flows and
/// `HomelabNetworkViewModel` for pre-login split-endpoint & Homelab TLS/header/mTLS overrides.
@MainActor
@Observable
public final class LoginViewModel {
    private static let recentServersKey = "openvault.login.recentServers"
    private static let maxRecentServers = 8

    // MARK: - Composed Sub-Models

    public let homelab: HomelabNetworkViewModel
    public let deviceLogin: DeviceLoginController

    // MARK: - Form & Session State

    public var serverURL: String
    public var email: String = ""
    public var password: String = ""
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

    /// True when the form has the minimum non-empty fields needed to attempt sign-in.
    public var canSubmit: Bool {
        guard !isSubmitting else { return false }
        let hasEmail = !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasServer = !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard hasEmail, hasServer else { return false }

        if twoFactorChallenge != nil {
            let hasPassword = !password.isEmpty
                || hasPendingTwoFactorPassword
                || deviceLogin.pendingDeviceLogin != nil
            let hasProvider = twoFactorProvider != nil
            let normalizedCode = Self.normalizedTwoFactorCode(twoFactorCode, provider: twoFactorProvider)
            let hasValidCode: Bool
            if twoFactorProvider == .authenticator || twoFactorProvider == .email {
                hasValidCode = normalizedCode.count == 6
                    && normalizedCode.allSatisfy(\.isASCII)
                    && normalizedCode.allSatisfy(\.isNumber)
            } else {
                hasValidCode = !normalizedCode.isEmpty
            }
            return hasPassword && hasProvider && hasValidCode
        }
        return !password.isEmpty
    }

    @ObservationIgnored private let core: any VaultSessionServicing
    @ObservationIgnored private let preferences: (any PreferencesStoring)?
    /// Ephemeral password retained privately only while completing an active 2FA challenge
    /// so the observable `password` text field remains cleared immediately on submit.
    @ObservationIgnored private var pendingTwoFactorPassword: String? {
        didSet {
            let next = pendingTwoFactorPassword != nil
            if hasPendingTwoFactorPassword != next {
                hasPendingTwoFactorPassword = next
            }
        }
    }

    public init(
        core: any VaultSessionServicing,
        preferences: (any PreferencesStoring)? = UserDefaultsPreferencesStore(),
        initialServerURL: String = OpenVaultConstants.defaultServerURL
    ) {
        self.core = core
        self.preferences = preferences
        self.homelab = HomelabNetworkViewModel(core: nil)
        self.deviceLogin = DeviceLoginController(core: core)
        let stored = preferences?.stringArray(forKey: Self.recentServersKey) ?? []
        self.recentServers = stored
        self.serverURL = initialServerURL.isEmpty ? (stored.first ?? "") : initialServerURL
    }

    public convenience init(
        core: any VaultSessionServicing,
        defaults: UserDefaults?,
        initialServerURL: String = OpenVaultConstants.defaultServerURL
    ) {
        self.init(
            core: core,
            preferences: defaults.map { UserDefaultsPreferencesStore(defaults: $0) },
            initialServerURL: initialServerURL
        )
    }

    // MARK: - Forwarded Homelab & Device Login Projections

    public var identityURL: String {
        get { homelab.identityURL }
        set { homelab.identityURL = newValue }
    }
    public var apiURL: String {
        get { homelab.apiURL }
        set { homelab.apiURL = newValue }
    }
    public var pinnedSPKISHA256Text: String {
        get { homelab.pinnedSPKISHA256Text }
        set { homelab.pinnedSPKISHA256Text = newValue }
    }
    public var customRootCADER: [Data] {
        get { homelab.customRootCADER }
        set { homelab.customRootCADER = newValue }
    }
    public var customHeadersText: String {
        get { homelab.customHeadersText }
        set { homelab.customHeadersText = newValue }
    }
    public var configuredCustomHeaderNames: [String] {
        homelab.configuredCustomHeaderNames
    }
    public var hasClientCertificate: Bool {
        homelab.hasClientCertificate
    }
    public var homelabNetworkConfig: HomelabNetworkConfig {
        homelab.stagedNetworkConfig
    }
    public var hasCustomNetworkConfiguration: Bool {
        homelab.hasCustomNetworkConfiguration
    }

    public var pendingDeviceLogin: PendingDeviceLoginRequest? {
        deviceLogin.pendingDeviceLogin
    }
    public var isRequestingDeviceLogin: Bool {
        deviceLogin.isRequestingDeviceLogin
    }

    public var isWebAuthnTwoFactorActive: Bool {
        twoFactorChallenge != nil && twoFactorProvider == .webAuthn
    }

    public func applyHomelabNetworkConfiguration(
        identityURL: String? = nil,
        apiURL: String? = nil,
        patch: HomelabNetworkConfigPatch
    ) {
        homelab.applyHomelabNetworkConfiguration(
            identityURL: identityURL,
            apiURL: apiURL,
            patch: patch
        )
    }

    public func clearHomelabNetworkConfiguration() {
        homelab.clearHomelabNetworkConfiguration()
    }

    /// Parsed WebAuthn 2FA challenge for the active sign-in flow, if available.
    public var activeWebAuthnChallenge: WebAuthnTwoFactorChallenge? {
        guard isWebAuthnTwoFactorActive else { return nil }
        let fallbackURL = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        return twoFactorChallenge?.webAuthnChallenge(
            fallbackServerURL: fallbackURL
        )
    }

    /// Submits a completed Bitwarden WebAuthn 2FA assertion token JSON string.
    @discardableResult
    public func submitWebAuthnAssertion(_ tokenJSON: String) async -> LoginOutcome? {
        guard twoFactorChallenge != nil else { return nil }
        twoFactorProvider = .webAuthn
        twoFactorCode = tokenJSON
        let outcome = await submit()
        // Never leave raw WebAuthn JSON in the observable code field if user switches methods.
        twoFactorCode = ""
        return outcome
    }

    // MARK: - Device Login Delegation

    @discardableResult
    public func startDeviceLogin() async -> PendingDeviceLoginRequest? {
        guard !deviceLogin.isRequestingDeviceLogin, !isSubmitting else { return nil }
        let effectiveIdentity = homelab.resolvedIdentityURL(fallbackPreferences: preferences)
        let effectiveAPI = homelab.resolvedAPIURL(fallbackPreferences: preferences)
        let capturedHomelabConfig = homelab.effectiveHomelabConfigPatch(forTwoFactorContinuation: false)
        password = ""
        homelab.customHeadersText = ""
        errorMessage = nil
        emailCodeSentMessage = nil
        passwordHintMessage = nil

        let pending = await deviceLogin.startDeviceLogin(
            serverURL: serverURL,
            identityURL: effectiveIdentity,
            apiURL: effectiveAPI,
            email: email,
            homelabConfig: capturedHomelabConfig
        )
        if pending == nil {
            errorMessage = deviceLogin.errorMessage
        }
        return pending
    }

    @discardableResult
    public func pollPendingDeviceLogin() async -> DeviceLoginPollOutcome? {
        let outcome = await deviceLogin.pollPendingDeviceLogin(rememberTwoFactor: rememberTwoFactor)
        guard let outcome else {
            if let deviceError = deviceLogin.errorMessage {
                errorMessage = deviceError
            }
            return nil
        }
        switch outcome {
        case .pending:
            return .pending
        case .denied, .expired:
            errorMessage = deviceLogin.errorMessage
            return outcome
        case .authenticated(let account):
            recordRecentServer(serverURL.trimmingCharacters(in: .whitespacesAndNewlines))
            pendingTwoFactorPassword = nil
            homelab.clearPendingTwoFactorConfig()
            homelab.wipeStagedHomelabSecrets()
            authenticatedAccount = account
            errorMessage = nil
            return .authenticated(account)
        case .twoFactorRequired(let providers, let details):
            let challenge = TwoFactorChallenge(providers: providers, details: details)
            twoFactorChallenge = challenge
            twoFactorProvider = Self.preferredProvider(from: providers)
            twoFactorCode = ""
            errorMessage = nil
            return .twoFactorRequired(providers: providers, details: details)
        }
    }

    public func cancelDeviceLogin() async {
        await deviceLogin.cancelDeviceLogin()
    }

    // MARK: - Primary Sign-In & Two-Factor Submission

    /// Submits credentials (or the active two-factor response) to `core.signIn(_:)`.
    ///
    /// Clears `password = ""` immediately before any async suspension point.
    @discardableResult
    public func submit() async -> LoginOutcome? {
        guard !isSubmitting else { return nil }

        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveIdentity = homelab.resolvedIdentityURL(fallbackPreferences: preferences)
        let effectiveAPI = homelab.resolvedAPIURL(fallbackPreferences: preferences)
        let isTwoFactorStep = twoFactorChallenge != nil

        let capturedPassword: String
        if !password.isEmpty {
            capturedPassword = password
        } else if isTwoFactorStep, let retained = pendingTwoFactorPassword {
            capturedPassword = retained
        } else {
            capturedPassword = ""
        }

        let capturedHomelabConfig = homelab.effectiveHomelabConfigPatch(
            forTwoFactorContinuation: isTwoFactorStep
        )

        // Clear observable password and custom header secrets immediately before any suspension point.
        password = ""
        homelab.customHeadersText = ""
        errorMessage = nil
        emailCodeSentMessage = nil
        passwordHintMessage = nil

        guard !trimmedServer.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Server URL is required.").localizedDescription
            return nil
        }
        guard !trimmedEmail.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Email address is required.").localizedDescription
            return nil
        }
        let isCompletingDeviceLogin2FA = isTwoFactorStep && deviceLogin.pendingDeviceLogin != nil
        if !isCompletingDeviceLogin2FA {
            guard !capturedPassword.isEmpty else {
                errorMessage = VaultCoreError.invalidInput("Master password is required.").localizedDescription
                return nil
            }
        }

        let trimmedCode = Self.normalizedTwoFactorCode(twoFactorCode, provider: twoFactorProvider)
        if isTwoFactorStep {
            guard twoFactorProvider != nil else {
                errorMessage = VaultCoreError.invalidInput("Select a two-factor provider.").localizedDescription
                return nil
            }
            guard !trimmedCode.isEmpty else {
                errorMessage = VaultCoreError.invalidInput("Verification code is required.").localizedDescription
                return nil
            }
            if (twoFactorProvider == .authenticator || twoFactorProvider == .email)
                && (trimmedCode.count != 6 || !trimmedCode.allSatisfy(\.isASCII) || !trimmedCode.allSatisfy(\.isNumber)) {
                errorMessage = VaultCoreError.invalidInput("Enter a 6-digit verification code.").localizedDescription
                return nil
            }
        }

        if isCompletingDeviceLogin2FA {
            isSubmitting = true
            defer { isSubmitting = false }
            let pollOutcome = await deviceLogin.submitTwoFactor(
                provider: twoFactorProvider,
                token: trimmedCode,
                rememberTwoFactor: rememberTwoFactor
            )
            guard let pollOutcome else {
                errorMessage = deviceLogin.errorMessage
                return nil
            }
            switch pollOutcome {
            case .authenticated(let account):
                recordRecentServer(trimmedServer)
                pendingTwoFactorPassword = nil
                homelab.clearPendingTwoFactorConfig()
                homelab.wipeStagedHomelabSecrets()
                twoFactorChallenge = nil
                twoFactorProvider = nil
                twoFactorCode = ""
                authenticatedAccount = account
                errorMessage = nil
                return .authenticated(account)
            case .twoFactorRequired(let providers, let details):
                twoFactorChallenge = TwoFactorChallenge(providers: providers, details: details)
                twoFactorCode = ""
                return .twoFactorRequired(providers: providers, details: details)
            case .denied, .expired:
                twoFactorChallenge = nil
                errorMessage = deviceLogin.errorMessage
                return nil
            case .pending:
                return nil
            }
        }

        let request = LoginRequest(
            serverURL: trimmedServer,
            identityURL: effectiveIdentity,
            apiURL: effectiveAPI,
            email: trimmedEmail,
            password: capturedPassword,
            twoFactorProvider: isTwoFactorStep ? twoFactorProvider : nil,
            twoFactorToken: isTwoFactorStep ? trimmedCode : nil,
            rememberTwoFactor: rememberTwoFactor,
            homelabConfig: capturedHomelabConfig
        )

        isSubmitting = true
        defer { isSubmitting = false }

        do {
            let outcome = try await core.signIn(request)
            switch outcome {
            case .authenticated(let account):
                recordRecentServer(trimmedServer)
                pendingTwoFactorPassword = nil
                homelab.clearPendingTwoFactorConfig()
                homelab.wipeStagedHomelabSecrets()
                twoFactorChallenge = nil
                twoFactorProvider = nil
                twoFactorCode = ""
                authenticatedAccount = account
                errorMessage = nil
                return outcome

            case .twoFactorRequired(let providers, let details):
                pendingTwoFactorPassword = capturedPassword
                homelab.retainPendingTwoFactorConfig(capturedHomelabConfig)
                let challenge = TwoFactorChallenge(providers: providers, details: details)
                twoFactorChallenge = challenge
                if let current = twoFactorProvider, providers.contains(current) {
                    twoFactorProvider = current
                } else {
                    twoFactorProvider = Self.preferredProvider(from: providers)
                }
                twoFactorCode = ""
                errorMessage = nil
                return outcome
            }
        } catch {
            if !isTwoFactorStep {
                pendingTwoFactorPassword = nil
                homelab.clearPendingTwoFactorConfig()
            }
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Requests a two-factor verification email code from the server.
    public func requestEmailCode() async {
        guard !isRequestingEmailCode else { return }

        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveIdentity = homelab.resolvedIdentityURL(fallbackPreferences: preferences)
        let effectiveAPI = homelab.resolvedAPIURL(fallbackPreferences: preferences)

        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectivePassword = !password.isEmpty ? password : (pendingTwoFactorPassword ?? "")
        let capturedHomelabConfig = homelab.effectiveHomelabConfigPatch(
            forTwoFactorContinuation: twoFactorChallenge != nil
        )

        // Never leave password or inline header secrets in observable state across suspension.
        password = ""
        homelab.customHeadersText = ""
        errorMessage = nil
        emailCodeSentMessage = nil

        guard !trimmedServer.isEmpty, !trimmedEmail.isEmpty, !effectivePassword.isEmpty else {
            errorMessage = VaultCoreError.invalidInput(
                "Server URL, email, and master password are required."
            ).localizedDescription
            return
        }

        isRequestingEmailCode = true
        defer { isRequestingEmailCode = false }

        do {
            try await core.sendTwoFactorEmailCode(
                serverURL: trimmedServer,
                identityURL: effectiveIdentity,
                apiURL: effectiveAPI,
                email: trimmedEmail,
                password: effectivePassword,
                homelabConfig: capturedHomelabConfig
            )
            emailCodeSentMessage = "Verification code sent to your email."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    /// Requests the server to email the account's master password hint (§5.1, §6.1, §7.1).
    @discardableResult
    public func requestPasswordHint(email overrideEmail: String? = nil) async -> Bool {
        guard !isRequestingPasswordHint else { return false }

        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveIdentity = homelab.resolvedIdentityURL(fallbackPreferences: preferences)
        let effectiveAPI = homelab.resolvedAPIURL(fallbackPreferences: preferences)
        let trimmedEmail = (overrideEmail ?? email).trimmingCharacters(in: .whitespacesAndNewlines)
        let capturedHomelabConfig = homelab.effectiveHomelabConfigPatch(
            forTwoFactorContinuation: twoFactorChallenge != nil
        )

        homelab.customHeadersText = ""
        errorMessage = nil
        passwordHintMessage = nil

        guard !trimmedServer.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Server URL is required.").localizedDescription
            return false
        }
        guard !trimmedEmail.isEmpty, trimmedEmail.contains("@") else {
            errorMessage = VaultCoreError.invalidInput("A valid email address is required.").localizedDescription
            return false
        }

        isRequestingPasswordHint = true
        defer { isRequestingPasswordHint = false }

        do {
            try await core.requestPasswordHint(
                serverURL: trimmedServer,
                identityURL: effectiveIdentity,
                apiURL: effectiveAPI,
                email: trimmedEmail,
                homelabConfig: capturedHomelabConfig
            )
            if email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                email = trimmedEmail
            }
            passwordHintMessage = "If an account exists for \(trimmedEmail) with a hint configured, it has been sent to your email."
            return true
        } catch {
            errorMessage = error.localizedDescription
            return false
        }
    }

    /// Exits the two-factor step and wipes any ephemeral password or pending device-login state.
    public func cancelTwoFactor() {
        deviceLogin.cancelDeviceLoginInBackground()
        pendingTwoFactorPassword = nil
        homelab.clearPendingTwoFactorConfig()
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        emailCodeSentMessage = nil
        passwordHintMessage = nil
        errorMessage = nil
    }

    /// Selects a server URL from `recentServers`.
    /// Switching to a different server clears staged Homelab overrides and credentials so one
    /// server's trust policy, headers, or mTLS certificate is never sent to another host.
    public func selectRecentServer(_ url: String) {
        let currentTrimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let nextTrimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if !currentTrimmed.isEmpty && currentTrimmed.caseInsensitiveCompare(nextTrimmed) != .orderedSame {
            clearHomelabNetworkConfiguration()
        }
        serverURL = url
    }

    /// Removes a server URL from `recentServers`.
    public func removeRecentServer(_ url: String) {
        recentServers.removeAll { $0 == url }
        persistRecentServers()
    }

    /// Resets transient form credentials, staged Homelab overrides, and error state.
    public func reset() {
        deviceLogin.cancelDeviceLoginInBackground()
        password = ""
        pendingTwoFactorPassword = nil
        clearHomelabNetworkConfiguration()
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        rememberTwoFactor = false
        errorMessage = nil
        emailCodeSentMessage = nil
        passwordHintMessage = nil
        authenticatedAccount = nil
    }

    // MARK: - Helpers

    public static func parseSPKIPins(_ raw: String) -> [String] {
        HomelabNetworkViewModel.parseSPKIPins(raw)
    }

    public static func parseCustomHeaders(_ raw: String) -> [String: String] {
        HomelabNetworkViewModel.parseCustomHeaders(raw)
    }

    private func recordRecentServer(_ url: String) {
        var updated = recentServers.filter { $0.caseInsensitiveCompare(url) != .orderedSame }
        updated.insert(url, at: 0)
        if updated.count > Self.maxRecentServers {
            updated = Array(updated.prefix(Self.maxRecentServers))
        }
        recentServers = updated
        persistRecentServers()
    }

    private func persistRecentServers() {
        preferences?.set(recentServers, forKey: Self.recentServersKey)
    }

    private static func normalizedTwoFactorCode(_ raw: String, provider: TwoFactorProvider?) -> String {
        if provider == .authenticator || provider == .email {
            return String(raw.filter { !$0.isWhitespace })
        }
        return raw.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func preferredProvider(from providers: [TwoFactorProvider]) -> TwoFactorProvider? {
        let priority: [TwoFactorProvider] = [.authenticator, .email, .webAuthn, .yubikey, .duo, .organizationDuo]
        for candidate in priority where providers.contains(candidate) {
            return candidate
        }
        return providers.first
    }
}
