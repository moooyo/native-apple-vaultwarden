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
@MainActor
@Observable
public final class LoginViewModel {
    private static let recentServersKey = "openvault.login.recentServers"
    private static let maxRecentServers = 8

    public var serverURL: String
    public var identityURL: String = ""
    public var apiURL: String = ""
    public var notificationsURL: String = ""
    public var iconsURL: String = ""
    public var pinnedSPKISHA256Text: String = ""
    public var customRootCADER: [Data] = []
    public var customHeadersText: String = ""
    /// Sorted names of staged custom HTTP headers (values are stored privately and never exposed back).
    public private(set) var configuredCustomHeaderNames: [String] = []
    /// `true` when an mTLS PKCS#12 client certificate has been staged for first login.
    public private(set) var hasClientCertificate: Bool = false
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
    public private(set) var pendingDeviceLogin: PendingDeviceLoginRequest?
    public private(set) var isRequestingDeviceLogin: Bool = false
    public var errorMessage: String?
    public private(set) var emailCodeSentMessage: String?
    public private(set) var passwordHintMessage: String?
    public private(set) var authenticatedAccount: AccountInfo?

    /// True when the form has the minimum non-empty fields needed to attempt sign-in.
    public var canSubmit: Bool {
        guard !isSubmitting else { return false }
        let hasServer = !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasEmail = !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard hasServer, hasEmail else { return false }

        if twoFactorChallenge != nil {
            let hasPassword = !password.isEmpty || pendingTwoFactorPassword != nil || pendingDeviceLogin != nil
            let hasProvider = twoFactorProvider != nil
            let normalizedCode = Self.normalizedTwoFactorCode(twoFactorCode, provider: twoFactorProvider)
            let hasValidCode: Bool
            if twoFactorProvider == .authenticator || twoFactorProvider == .email {
                hasValidCode = normalizedCode.count == 6 && normalizedCode.allSatisfy(\.isASCII) && normalizedCode.allSatisfy(\.isNumber)
            } else {
                hasValidCode = !normalizedCode.isEmpty
            }
            return hasPassword && hasProvider && hasValidCode
        }
        return !password.isEmpty
    }

    private let core: any VaultCoreServicing
    private let defaults: UserDefaults?
    /// Ephemeral password retained privately only while completing an active 2FA challenge
    /// so the observable `password` text field remains cleared immediately on submit.
    private var pendingTwoFactorPassword: String?
    /// Ephemeral Homelab patch retained privately while completing an active 2FA challenge
    /// so sensitive custom header values and mTLS credentials do not remain in observable text state.
    @ObservationIgnored private var pendingTwoFactorHomelabConfig: HomelabNetworkConfigPatch?
    /// Private pre-login custom HTTP headers staged through the Homelab networking sheet.
    @ObservationIgnored private var stagedCustomHeaders: [String: String] = [:]
    /// Private pre-login mTLS PKCS#12 archive staged through the Homelab networking sheet.
    @ObservationIgnored private var stagedClientCertificatePKCS12: Data?
    /// Private optional passphrase unlocking `stagedClientCertificatePKCS12`.
    @ObservationIgnored private var stagedClientCertificatePassword: String?
    /// Monotonic token incremented whenever device-login flow is started, cancelled, or reset
    /// so late `requestDeviceLogin()` / `pollDeviceLogin()` completions cannot resurrect stale state.
    private var deviceLoginGeneration: UInt64 = 0

    public init(
        core: any VaultCoreServicing,
        defaults: UserDefaults? = OpenVaultConstants.Preference.defaults,
        initialServerURL: String = OpenVaultConstants.defaultServerURL
    ) {
        self.core = core
        self.defaults = defaults
        let stored = defaults?.stringArray(forKey: Self.recentServersKey) ?? []
        self.recentServers = stored
        self.serverURL = initialServerURL.isEmpty ? (stored.first ?? "") : initialServerURL
    }

    public var isWebAuthnTwoFactorActive: Bool {
        twoFactorChallenge != nil && twoFactorProvider == .webAuthn
    }

    /// Redacted view of the staged pre-login Homelab networking overrides safe for UI display.
    /// Sensitive custom HTTP header values, PKCS#12 bytes, and passphrases are never exposed back.
    public var homelabNetworkConfig: HomelabNetworkConfig {
        let trimmedNotif = notificationsURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedIcons = iconsURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let pins = Self.parseSPKIPins(pinnedSPKISHA256Text)
        let inlineHeaderNames = Self.parseCustomHeaders(customHeadersText).keys.sorted()
        let headerNames = inlineHeaderNames.isEmpty ? configuredCustomHeaderNames : inlineHeaderNames
        return HomelabNetworkConfig(
            notificationsURL: trimmedNotif.isEmpty ? nil : trimmedNotif,
            iconsURL: trimmedIcons.isEmpty ? nil : trimmedIcons,
            pinnedSPKISHA256: pins,
            customRootCADER: customRootCADER,
            customHeaderNames: headerNames,
            hasClientCertificate: hasClientCertificate
        )
    }

    /// `true` when any pre-login split endpoint or Homelab TLS/header/mTLS override is staged.
    public var hasCustomNetworkConfiguration: Bool {
        !identityURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || !apiURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || homelabNetworkConfig.hasCustomConfiguration
    }

    /// Applies pre-login split-endpoint and Homelab networking overrides staged by the UI sheet.
    /// Omitted (`nil`) properties on `patch` preserve existing staged values.
    /// Sensitive custom header values and mTLS credentials are stored privately and never exposed back.
    public func applyHomelabNetworkConfiguration(
        identityURL: String? = nil,
        apiURL: String? = nil,
        patch: HomelabNetworkConfigPatch
    ) {
        if let identityURL {
            self.identityURL = identityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let apiURL {
            self.apiURL = apiURL.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        if let nextNotif = patch.notificationsURL {
            self.notificationsURL = nextNotif?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        }
        if let nextIcons = patch.iconsURL {
            self.iconsURL = nextIcons?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        }
        if let nextPins = patch.pinnedSPKISHA256 {
            let cleaned = nextPins
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            self.pinnedSPKISHA256Text = cleaned.joined(separator: "\n")
        }
        if let nextCAs = patch.customRootCADER {
            self.customRootCADER = nextCAs.filter { !$0.isEmpty }
        }
        if let nextHeaders = patch.customHeaders {
            var sanitized: [String: String] = [:]
            for (rawKey, rawValue) in nextHeaders {
                let key = rawKey.trimmingCharacters(in: .whitespacesAndNewlines)
                let value = rawValue.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !key.isEmpty else { continue }
                sanitized[key] = value
            }
            self.stagedCustomHeaders = sanitized
            self.configuredCustomHeaderNames = sanitized.keys.sorted()
            self.customHeadersText = ""
        }
        if let nextP12 = patch.clientCertificatePKCS12 {
            if let data = nextP12, !data.isEmpty {
                self.stagedClientCertificatePKCS12 = data
                self.hasClientCertificate = true
            } else {
                self.stagedClientCertificatePKCS12 = nil
                self.stagedClientCertificatePassword = nil
                self.hasClientCertificate = false
            }
        }
        if let nextP12Password = patch.clientCertificatePassword {
            if self.stagedClientCertificatePKCS12 != nil {
                self.stagedClientCertificatePassword = nextP12Password.flatMap { $0.isEmpty ? nil : $0 }
            } else {
                self.stagedClientCertificatePassword = nil
            }
        }
        if patch.customHeaders != nil || patch.clientCertificatePKCS12 != nil || patch.clientCertificatePassword != nil {
            pendingTwoFactorHomelabConfig = effectiveHomelabConfigPatch(forTwoFactorContinuation: false)
        }
    }

    /// Clears all pre-login split-endpoint and Homelab networking overrides, including staged secrets.
    public func clearHomelabNetworkConfiguration() {
        identityURL = ""
        apiURL = ""
        notificationsURL = ""
        iconsURL = ""
        pinnedSPKISHA256Text = ""
        customRootCADER = []
        wipeStagedHomelabSecrets()
        pendingTwoFactorHomelabConfig = nil
    }

    /// Parsed WebAuthn 2FA challenge for the active sign-in flow, if available.
    public var activeWebAuthnChallenge: WebAuthnTwoFactorChallenge? {
        guard isWebAuthnTwoFactorActive else { return nil }
        return twoFactorChallenge?.webAuthnChallenge(
            fallbackServerURL: serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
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

    /// Initiates a Login with Device request for `email` on `serverURL` and returns the
    /// redacted handle + 5-word fingerprint phrase.
    @discardableResult
    public func startDeviceLogin() async -> PendingDeviceLoginRequest? {
        guard !isRequestingDeviceLogin, !isSubmitting else { return nil }
        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveIdentity = resolvedIdentityURL()
        let effectiveAPI = resolvedAPIURL()
        let capturedHomelabConfig = effectiveHomelabConfigPatch(forTwoFactorContinuation: false)
        password = ""
        customHeadersText = ""
        errorMessage = nil
        emailCodeSentMessage = nil
        passwordHintMessage = nil

        guard !trimmedServer.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Server URL is required.").localizedDescription
            return nil
        }
        guard !trimmedEmail.isEmpty, trimmedEmail.contains("@") else {
            errorMessage = VaultCoreError.invalidInput("Enter your email address first to log in with a device.").localizedDescription
            return nil
        }

        deviceLoginGeneration &+= 1
        let capturedGeneration = deviceLoginGeneration
        isRequestingDeviceLogin = true
        defer { isRequestingDeviceLogin = false }

        do {
            let pending = try await core.requestDeviceLogin(
                serverURL: trimmedServer,
                identityURL: effectiveIdentity,
                apiURL: effectiveAPI,
                email: trimmedEmail,
                homelabConfig: capturedHomelabConfig
            )
            guard deviceLoginGeneration == capturedGeneration else {
                await core.cancelDeviceLogin(requestID: pending.requestID)
                return nil
            }
            pendingDeviceLogin = pending
            return pending
        } catch {
            guard deviceLoginGeneration == capturedGeneration else { return nil }
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Polls the currently active Login with Device request once.
    @discardableResult
    public func pollPendingDeviceLogin() async -> DeviceLoginPollOutcome? {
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
                errorMessage = VaultCoreError.invalidInput("Login request was denied on the approving device.").localizedDescription
                return .denied
            case .expired:
                pendingDeviceLogin = nil
                errorMessage = VaultCoreError.invalidInput("Login request expired. Please request again.").localizedDescription
                return .expired
            case .authenticated(let account):
                recordRecentServer(serverURL.trimmingCharacters(in: .whitespacesAndNewlines))
                pendingDeviceLogin = nil
                pendingTwoFactorPassword = nil
                pendingTwoFactorHomelabConfig = nil
                wipeStagedHomelabSecrets()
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
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Cancels the active Login with Device request and erases its Core-side ephemeral RSA key.
    public func cancelDeviceLogin() async {
        deviceLoginGeneration &+= 1
        guard let pending = pendingDeviceLogin else { return }
        pendingDeviceLogin = nil
        await core.cancelDeviceLogin(requestID: pending.requestID)
    }

    /// Submits credentials (or the active two-factor response) to `core.signIn(_:)`.
    ///
    /// Clears `password = ""` immediately before any async suspension point.
    @discardableResult
    public func submit() async -> LoginOutcome? {
        guard !isSubmitting else { return nil }

        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveIdentity = resolvedIdentityURL()
        let effectiveAPI = resolvedAPIURL()
        let isTwoFactorStep = twoFactorChallenge != nil

        let capturedPassword: String
        if !password.isEmpty {
            capturedPassword = password
        } else if isTwoFactorStep, let retained = pendingTwoFactorPassword {
            capturedPassword = retained
        } else {
            capturedPassword = ""
        }

        let capturedHomelabConfig = effectiveHomelabConfigPatch(
            forTwoFactorContinuation: isTwoFactorStep
        )

        // Clear observable password and custom header secrets immediately before any suspension point.
        password = ""
        customHeadersText = ""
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
        let activeDeviceLoginID = isTwoFactorStep ? pendingDeviceLogin?.requestID : nil
        if activeDeviceLoginID == nil {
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

        if let deviceRequestID = activeDeviceLoginID {
            isSubmitting = true
            defer { isSubmitting = false }
            do {
                let pollOutcome = try await core.pollDeviceLogin(
                    requestID: deviceRequestID,
                    twoFactorProvider: twoFactorProvider,
                    twoFactorToken: trimmedCode,
                    rememberTwoFactor: rememberTwoFactor
                )
                switch pollOutcome {
                case .authenticated(let account):
                    recordRecentServer(trimmedServer)
                    pendingDeviceLogin = nil
                    pendingTwoFactorPassword = nil
                    pendingTwoFactorHomelabConfig = nil
                    wipeStagedHomelabSecrets()
                    twoFactorChallenge = nil
                    twoFactorProvider = nil
                    twoFactorCode = ""
                    authenticatedAccount = account
                    errorMessage = nil
                    return .authenticated(account)
                case .twoFactorRequired(let providers, let details):
                    let challenge = TwoFactorChallenge(providers: providers, details: details)
                    twoFactorChallenge = challenge
                    twoFactorCode = ""
                    return .twoFactorRequired(providers: providers, details: details)
                case .denied:
                    pendingDeviceLogin = nil
                    twoFactorChallenge = nil
                    errorMessage = VaultCoreError.invalidInput("Login request was denied.").localizedDescription
                    return nil
                case .expired:
                    pendingDeviceLogin = nil
                    twoFactorChallenge = nil
                    errorMessage = VaultCoreError.invalidInput("Login request expired. Please try again.").localizedDescription
                    return nil
                case .pending:
                    return nil
                }
            } catch {
                errorMessage = error.localizedDescription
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
                pendingTwoFactorHomelabConfig = nil
                wipeStagedHomelabSecrets()
                twoFactorChallenge = nil
                twoFactorProvider = nil
                twoFactorCode = ""
                authenticatedAccount = account
                errorMessage = nil
                return outcome

            case .twoFactorRequired(let providers, let details):
                pendingTwoFactorPassword = capturedPassword
                pendingTwoFactorHomelabConfig = capturedHomelabConfig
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
                pendingTwoFactorHomelabConfig = nil
            }
            errorMessage = error.localizedDescription
            return nil
        }
    }

    /// Requests a two-factor verification email code from the server.
    public func requestEmailCode() async {
        guard !isRequestingEmailCode else { return }

        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectiveIdentity = resolvedIdentityURL()
        let effectiveAPI = resolvedAPIURL()
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectivePassword = !password.isEmpty ? password : (pendingTwoFactorPassword ?? "")
        let capturedHomelabConfig = effectiveHomelabConfigPatch(
            forTwoFactorContinuation: twoFactorChallenge != nil
        )

        // Never leave password or inline header secrets in observable state across suspension.
        password = ""
        customHeadersText = ""
        errorMessage = nil
        emailCodeSentMessage = nil

        guard !trimmedServer.isEmpty, !trimmedEmail.isEmpty, !effectivePassword.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Server URL, email, and master password are required.").localizedDescription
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
        let effectiveIdentity = resolvedIdentityURL()
        let effectiveAPI = resolvedAPIURL()
        let trimmedEmail = (overrideEmail ?? email).trimmingCharacters(in: .whitespacesAndNewlines)
        let capturedHomelabConfig = effectiveHomelabConfigPatch(
            forTwoFactorContinuation: twoFactorChallenge != nil
        )

        customHeadersText = ""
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
        deviceLoginGeneration &+= 1
        if let staleDeviceLogin = pendingDeviceLogin {
            pendingDeviceLogin = nil
            let service = core
            Task {
                await service.cancelDeviceLogin(requestID: staleDeviceLogin.requestID)
            }
        }
        pendingTwoFactorPassword = nil
        pendingTwoFactorHomelabConfig = nil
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
        deviceLoginGeneration &+= 1
        if let staleDeviceLogin = pendingDeviceLogin {
            pendingDeviceLogin = nil
            let service = core
            Task {
                await service.cancelDeviceLogin(requestID: staleDeviceLogin.requestID)
            }
        }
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

    private func wipeStagedHomelabSecrets() {
        customHeadersText = ""
        stagedCustomHeaders = [:]
        configuredCustomHeaderNames = []
        stagedClientCertificatePKCS12 = nil
        stagedClientCertificatePassword = nil
        hasClientCertificate = false
    }

    private func resolvedIdentityURL() -> String? {
        let explicit = identityURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !explicit.isEmpty {
            return explicit
        }
        let configured = defaults?.string(forKey: OpenVaultConstants.Preference.customIdentityURL)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return configured.isEmpty ? nil : configured
    }

    private func effectiveHomelabConfigPatch(forTwoFactorContinuation: Bool) -> HomelabNetworkConfigPatch? {
        let trimmedNotif = notificationsURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedIcons = iconsURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let pins = Self.parseSPKIPins(pinnedSPKISHA256Text)
        let rootCAs = customRootCADER.filter { !$0.isEmpty }

        let inlineHeaders = Self.parseCustomHeaders(customHeadersText)
        let effectiveHeaders: [String: String]
        if !inlineHeaders.isEmpty {
            effectiveHeaders = inlineHeaders
        } else if !stagedCustomHeaders.isEmpty {
            effectiveHeaders = stagedCustomHeaders
        } else if forTwoFactorContinuation,
                  let retainedHeaders = pendingTwoFactorHomelabConfig?.customHeaders,
                  !retainedHeaders.isEmpty {
            effectiveHeaders = retainedHeaders
        } else {
            effectiveHeaders = [:]
        }

        let effectiveClientCert: Data??
        let effectiveClientCertPassword: String??
        if let p12 = stagedClientCertificatePKCS12, !p12.isEmpty {
            effectiveClientCert = .some(p12)
            effectiveClientCertPassword = .some(stagedClientCertificatePassword)
        } else if forTwoFactorContinuation,
                  let retainedP12 = pendingTwoFactorHomelabConfig?.clientCertificatePKCS12 {
            effectiveClientCert = retainedP12
            effectiveClientCertPassword = pendingTwoFactorHomelabConfig?.clientCertificatePassword
        } else {
            effectiveClientCert = nil
            effectiveClientCertPassword = nil
        }

        let hasClientCert: Bool
        if case .some(.some) = effectiveClientCert {
            hasClientCert = true
        } else {
            hasClientCert = false
        }

        guard !trimmedNotif.isEmpty
            || !trimmedIcons.isEmpty
            || !pins.isEmpty
            || !rootCAs.isEmpty
            || !effectiveHeaders.isEmpty
            || hasClientCert else {
            return nil
        }
        return HomelabNetworkConfigPatch(
            notificationsURL: trimmedNotif.isEmpty ? nil : .some(trimmedNotif),
            iconsURL: trimmedIcons.isEmpty ? nil : .some(trimmedIcons),
            pinnedSPKISHA256: pins.isEmpty ? nil : pins,
            customRootCADER: rootCAs.isEmpty ? nil : rootCAs,
            customHeaders: effectiveHeaders.isEmpty ? nil : effectiveHeaders,
            clientCertificatePKCS12: effectiveClientCert,
            clientCertificatePassword: effectiveClientCertPassword
        )
    }

    public static func parseSPKIPins(_ raw: String) -> [String] {
        raw
            .components(separatedBy: CharacterSet.newlines.union(CharacterSet(charactersIn: ",")))
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    public static func parseCustomHeaders(_ raw: String) -> [String: String] {
        var parsed: [String: String] = [:]
        for line in raw.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty, let colon = trimmed.firstIndex(of: ":") else { continue }
            let key = String(trimmed[..<colon]).trimmingCharacters(in: .whitespacesAndNewlines)
            let value = String(trimmed[trimmed.index(after: colon)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            guard !key.isEmpty else { continue }
            parsed[key] = value
        }
        return parsed
    }

    private func resolvedAPIURL() -> String? {
        let explicit = apiURL.trimmingCharacters(in: .whitespacesAndNewlines)
        if !explicit.isEmpty {
            return explicit
        }
        let configured = defaults?.string(forKey: OpenVaultConstants.Preference.customAPIURL)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return configured.isEmpty ? nil : configured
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
        defaults?.set(recentServers, forKey: Self.recentServersKey)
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
