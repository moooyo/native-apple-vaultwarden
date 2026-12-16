import Foundation
import Observation
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives

/// Single-page sign-in ViewModel backed directly by `VaultSession`.
@MainActor
@Observable
public final class LoginViewModel {
    private static let recentServersKey = "openvault.login.recentServers"
    private static let maxRecentServers = 8

    public let homelab: HomelabNetworkViewModel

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

    public var canSubmit: Bool {
        guard !isSubmitting else { return false }
        let hasEmail = !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        let hasServer = !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard hasEmail, hasServer else { return false }

        if twoFactorChallenge != nil {
            let hasPassword = !password.isEmpty || hasPendingTwoFactorPassword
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

    public var isWebAuthnTwoFactorActive: Bool {
        twoFactorChallenge != nil && twoFactorProvider == .webAuthn
    }

    public var activeWebAuthnChallenge: WebAuthnTwoFactorChallenge? {
        guard isWebAuthnTwoFactorActive else { return nil }
        return twoFactorChallenge?.webAuthnChallenge(
            fallbackServerURL: serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        )
    }

    @ObservationIgnored private let session: VaultSession
    @ObservationIgnored private let preferences: UserDefaults?
    @ObservationIgnored private var pendingTwoFactorPassword: String? {
        didSet {
            let next = pendingTwoFactorPassword != nil
            if hasPendingTwoFactorPassword != next { hasPendingTwoFactorPassword = next }
        }
    }

    public init(
        session: VaultSession,
        preferences: UserDefaults? = OpenVaultConstants.Preference.defaults,
        initialServerURL: String = OpenVaultConstants.defaultServerURL
    ) {
        self.session = session
        self.preferences = preferences
        self.homelab = HomelabNetworkViewModel(session: nil)
        let stored = preferences?.stringArray(forKey: Self.recentServersKey) ?? []
        self.recentServers = stored
        self.serverURL = initialServerURL.isEmpty ? (stored.first ?? "") : initialServerURL
    }

    @discardableResult
    public func submitWebAuthnAssertion(_ tokenJSON: String) async -> SignInOutcome? {
        guard twoFactorChallenge != nil else { return nil }
        twoFactorProvider = .webAuthn
        twoFactorCode = tokenJSON
        let outcome = await submit()
        twoFactorCode = ""
        return outcome
    }

    @discardableResult
    public func submit() async -> SignInOutcome? {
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

        let capturedHomelabPatch = homelab.effectiveHomelabConfigPatch(
            forTwoFactorContinuation: isTwoFactorStep
        )
        let customHeaders = capturedHomelabPatch?.customHeaders ?? [:]

        // Clear observable password & inline secrets immediately before suspending.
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
        guard !capturedPassword.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Master password is required.").localizedDescription
            return nil
        }

        var twoFactorRequest: TwoFactorLoginRequest?
        if isTwoFactorStep {
            guard let provider = twoFactorProvider else {
                errorMessage = VaultCoreError.invalidInput("Select a two-factor provider.").localizedDescription
                return nil
            }
            let code = Self.normalizedTwoFactorCode(twoFactorCode, provider: provider)
            guard !code.isEmpty else {
                errorMessage = VaultCoreError.invalidInput("Verification code is required.").localizedDescription
                return nil
            }
            if (provider == .authenticator || provider == .email)
                && (code.count != 6 || !code.allSatisfy(\.isASCII) || !code.allSatisfy(\.isNumber)) {
                errorMessage = VaultCoreError.invalidInput("Enter a 6-digit verification code.").localizedDescription
                return nil
            }
            twoFactorRequest = TwoFactorLoginRequest(
                provider: provider,
                token: code,
                remember: rememberTwoFactor
            )
        }

        isSubmitting = true
        defer { isSubmitting = false }

        do {
            let outcome = try await session.signIn(
                serverURL: trimmedServer,
                identityURL: effectiveIdentity,
                apiURL: effectiveAPI,
                email: trimmedEmail,
                masterPassword: capturedPassword,
                twoFactor: twoFactorRequest,
                customHeaders: customHeaders
            )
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

            case .twoFactorRequired(let challenge):
                pendingTwoFactorPassword = capturedPassword
                homelab.retainPendingTwoFactorConfig(capturedHomelabPatch)
                twoFactorChallenge = challenge
                if let current = twoFactorProvider, challenge.providers.contains(current) {
                    twoFactorProvider = current
                } else {
                    twoFactorProvider = Self.preferredProvider(from: challenge.providers)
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

    public func requestEmailCode() async {
        guard !isRequestingEmailCode else { return }
        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = email.trimmingCharacters(in: .whitespacesAndNewlines)
        let effectivePassword = !password.isEmpty ? password : (pendingTwoFactorPassword ?? "")
        let headers = homelab.effectiveHomelabConfigPatch(
            forTwoFactorContinuation: twoFactorChallenge != nil
        )?.customHeaders ?? [:]

        password = ""
        homelab.customHeadersText = ""
        errorMessage = nil
        emailCodeSentMessage = nil

        guard !trimmedServer.isEmpty, !trimmedEmail.isEmpty, !effectivePassword.isEmpty else {
            errorMessage = VaultCoreError.invalidInput("Server URL, email, and master password are required.").localizedDescription
            return
        }

        isRequestingEmailCode = true
        defer { isRequestingEmailCode = false }

        do {
            try await session.sendTwoFactorEmail(
                serverURL: trimmedServer,
                identityURL: homelab.resolvedIdentityURL(fallbackPreferences: preferences),
                apiURL: homelab.resolvedAPIURL(fallbackPreferences: preferences),
                email: trimmedEmail,
                masterPassword: effectivePassword,
                customHeaders: headers
            )
            emailCodeSentMessage = "Verification code sent to your email."
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    @discardableResult
    public func requestPasswordHint(email overrideEmail: String? = nil) async -> Bool {
        guard !isRequestingPasswordHint else { return false }
        let trimmedServer = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedEmail = (overrideEmail ?? email).trimmingCharacters(in: .whitespacesAndNewlines)
        let headers = homelab.effectiveHomelabConfigPatch(
            forTwoFactorContinuation: twoFactorChallenge != nil
        )?.customHeaders ?? [:]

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
            try await session.requestPasswordHint(
                serverURL: trimmedServer,
                email: trimmedEmail,
                customHeaders: headers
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

    public func cancelTwoFactor() {
        pendingTwoFactorPassword = nil
        homelab.clearPendingTwoFactorConfig()
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        emailCodeSentMessage = nil
        errorMessage = nil
    }

    public func reset() {
        password = ""
        cancelTwoFactor()
        passwordHintMessage = nil
        homelab.customHeadersText = ""
    }

    public func selectRecentServer(_ url: String) {
        serverURL = url
        errorMessage = nil
    }

    public func recordRecentServer(_ url: String) {
        let trimmed = url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        var list = recentServers.filter { $0.caseInsensitiveCompare(trimmed) != .orderedSame }
        list.insert(trimmed, at: 0)
        if list.count > Self.maxRecentServers {
            list = Array(list.prefix(Self.maxRecentServers))
        }
        recentServers = list
        preferences?.set(list, forKey: Self.recentServersKey)
    }

    public static func preferredProvider(from providers: [TwoFactorProvider]) -> TwoFactorProvider? {
        let order: [TwoFactorProvider] = [.authenticator, .webAuthn, .email, .yubikey, .duo, .organizationDuo]
        for candidate in order where providers.contains(candidate) {
            return candidate
        }
        return providers.first
    }

    public static func normalizedTwoFactorCode(_ raw: String, provider: TwoFactorProvider?) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if provider == .authenticator || provider == .email {
            return trimmed.filter { !$0.isWhitespace && $0 != "-" }
        }
        return trimmed
    }
}
