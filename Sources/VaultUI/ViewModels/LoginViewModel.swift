import Foundation
import Observation
import VaultBase
import VaultCore

/// Lean single-server Vaultwarden sign-in + 2FA form state backed by `VaultStore`.
@MainActor
@Observable
public final class LoginViewModel {
    private static let lastServerURLKey = "openvault.login.lastServerURL"

    public var serverURL: String
    public var email: String = ""
    public var password: String = ""
    public var customHeadersText: String = ""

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
    public private(set) var hasPendingTwoFactorPassword: Bool = false
    public private(set) var hasPendingCustomHeaders: Bool = false

    @ObservationIgnored private let store: VaultStore
    @ObservationIgnored private let preferences: UserDefaults
    @ObservationIgnored private let twoFactorBackgroundGraceDuration: Duration
    @ObservationIgnored private let now: @Sendable () -> ContinuousClock.Instant
    @ObservationIgnored private var twoFactorBackgroundGraceTask: Task<Void, Never>?
    @ObservationIgnored private var twoFactorBackgroundDeadline: ContinuousClock.Instant?
    @ObservationIgnored private var pendingTwoFactorPassword: String? {
        didSet { hasPendingTwoFactorPassword = pendingTwoFactorPassword != nil }
    }
    @ObservationIgnored private var pendingCustomHeaders: [String: String] = [:] {
        didSet { hasPendingCustomHeaders = !pendingCustomHeaders.isEmpty }
    }

    public var isEmailValid: Bool {
        let trimmed = email.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let at = trimmed.firstIndex(of: "@"), at > trimmed.startIndex else { return false }
        let domain = trimmed[trimmed.index(after: at)...]
        return domain.contains(".") && !domain.hasPrefix(".") && !domain.hasSuffix(".") && !trimmed.contains(where: \.isWhitespace)
    }

    public var serverHostDisplay: String {
        let trimmed = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        if let comps = URLComponents(string: candidate), let host = comps.host, !host.isEmpty {
            if let port = comps.port { return "\(host):\(port)" }
            return host
        }
        return trimmed.replacingOccurrences(of: "https://", with: "").replacingOccurrences(of: "http://", with: "")
    }

    public var recentServers: [RecentServerRecord] {
        var items = store.recentServers
        let currentURL = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let currentHost = serverHostDisplay
        if !currentHost.isEmpty && !items.contains(where: { $0.host.caseInsensitiveCompare(currentHost) == .orderedSame }) {
            let normalized = currentURL.contains("://") ? currentURL : "https://\(currentURL)"
            items.insert(RecentServerRecord(url: normalized, host: currentHost), at: 0)
        }
        return items
    }

    public func loadRecentServers() async {
        await store.loadRecentServers()
        if serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           let first = store.recentServers.first {
            serverURL = first.url
        }
    }

    public func selectServer(url raw: String) {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else { return }
        let normalized = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        serverURL = normalized
        preferences.set(normalized, forKey: Self.lastServerURLKey)
        Task { await store.recordRecentServer(url: normalized) }
    }

    public var hasHomelabOverrides: Bool {
        !customHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || hasPendingCustomHeaders
    }

    public var canSubmit: Bool {
        guard !isSubmitting else { return false }
        guard !email.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !serverURL.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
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
        guard isWebAuthnTwoFactorActive else { return nil }
        return twoFactorChallenge?.webAuthnChallenge
    }

    public init(
        store: VaultStore,
        preferences: UserDefaults = OpenVaultConstants.Preference.defaults,
        initialServerURL: String = OpenVaultConstants.defaultServerURL,
        twoFactorBackgroundGraceDuration: Duration = .seconds(120),
        now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }
    ) {
        self.store = store
        self.preferences = preferences
        self.twoFactorBackgroundGraceDuration = twoFactorBackgroundGraceDuration
        self.now = now
        self.serverURL = initialServerURL.isEmpty ? (preferences.string(forKey: Self.lastServerURLKey) ?? "") : initialServerURL
    }

    isolated deinit {
        twoFactorBackgroundGraceTask?.cancel()
    }

    /// Immediately clears all transient authentication secrets and exits any active 2FA step
    /// so the form never remains on a deadlocked 2FA screen without a pending password.
    public func clearSecretsOnBackground() {
        cancelTwoFactorBackgroundGracePeriod()
        password = ""
        pendingTwoFactorPassword = nil
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        customHeadersText = ""
        pendingCustomHeaders = [:]
        emailCodeSentMessage = nil
    }

    /// Scene-phase-aware secret hygiene supporting a 2-minute background grace period during 2FA
    /// so users can briefly switch to an authenticator/mail app or present a system WebAuthn sheet.
    public func handleScenePhaseChange(isActive: Bool, isBackground: Bool) {
        if isActive {
            if twoFactorChallenge != nil,
               let deadline = twoFactorBackgroundDeadline,
               now() >= deadline {
                expireTwoFactorBackgroundGracePeriod()
                return
            }
            cancelTwoFactorBackgroundGracePeriod()
            return
        }
        if twoFactorChallenge == nil {
            password = ""
            pendingTwoFactorPassword = nil
            customHeadersText = ""
            pendingCustomHeaders = [:]
            return
        }
        password = ""
        #if os(macOS)
        beginTwoFactorBackgroundGracePeriod()
        #else
        if isBackground {
            beginTwoFactorBackgroundGracePeriod()
        }
        #endif
    }

    public func beginTwoFactorBackgroundGracePeriod() {
        guard twoFactorChallenge != nil, twoFactorBackgroundDeadline == nil else { return }
        let grace = twoFactorBackgroundGraceDuration
        twoFactorBackgroundDeadline = now().advanced(by: grace)
        twoFactorBackgroundGraceTask = Task { [weak self] in
            do {
                try await Task.sleep(for: grace)
            } catch {
                return
            }
            guard let self, !Task.isCancelled, self.twoFactorChallenge != nil else { return }
            self.expireTwoFactorBackgroundGracePeriod()
        }
    }

    public func cancelTwoFactorBackgroundGracePeriod() {
        twoFactorBackgroundGraceTask?.cancel()
        twoFactorBackgroundGraceTask = nil
        twoFactorBackgroundDeadline = nil
    }

    private func expireTwoFactorBackgroundGracePeriod() {
        clearSecretsOnBackground()
        errorMessage = String(
            localized: "Two-factor verification timed out while the app was in the background. Please enter your master password again.",
            bundle: .module
        )
    }

    public func cancelTwoFactor() {
        cancelTwoFactorBackgroundGracePeriod()
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        pendingTwoFactorPassword = nil
        pendingCustomHeaders = [:]
        emailCodeSentMessage = nil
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

        let headers: [String: String]
        do {
            if !customHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                headers = try parseCustomHeadersText(customHeadersText)
            } else if is2FA {
                headers = pendingCustomHeaders
            } else {
                headers = [:]
            }
        } catch {
            errorMessage = error.localizedDescription
            return nil
        }

        guard !trimmedServer.isEmpty, !trimmedEmail.isEmpty, !capturedPassword.isEmpty else {
            password = ""
            errorMessage = VaultCoreError.invalidInput("Server URL, email, and master password are required.").localizedDescription
            return nil
        }

        var twoFactorRequest: TwoFactorLoginRequest?
        if is2FA {
            guard let provider = twoFactorProvider else {
                errorMessage = VaultCoreError.invalidInput("Please choose a two-factor verification method.").localizedDescription
                return nil
            }
            let code = Self.normalizedTwoFactorCode(twoFactorCode, provider: provider)
            twoFactorRequest = TwoFactorLoginRequest(provider: provider, token: code, remember: rememberTwoFactor)
        }

        password = ""
        isSubmitting = true
        defer { isSubmitting = false }

        do {
            let account = try await store.engine.signIn(
                serverURL: trimmedServer,
                email: trimmedEmail,
                password: capturedPassword,
                customHeaders: headers,
                twoFactor: twoFactorRequest
            )
            cancelTwoFactorBackgroundGracePeriod()
            serverURL = account.serverURL
            preferences.set(account.serverURL, forKey: Self.lastServerURLKey)
            customHeadersText = ""
            pendingTwoFactorPassword = nil
            pendingCustomHeaders = [:]
            twoFactorChallenge = nil
            twoFactorProvider = nil
            twoFactorCode = ""
            await store.refreshAll()
            _ = await store.sync(forceFullSync: true)
            return account
        } catch VaultCoreError.twoFactorRequired(let challenge) {
            pendingTwoFactorPassword = capturedPassword
            pendingCustomHeaders = headers
            customHeadersText = ""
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
            }
            errorMessage = VaultCoreError.map(error).localizedDescription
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

        do {
            let headers = try resolvedActiveCustomHeaders()
            try await store.engine.sendTwoFactorEmail(
                serverURL: trimmedServer,
                email: trimmedEmail,
                password: pw,
                customHeaders: headers
            )
            emailCodeSentMessage = String(localized: "Verification code sent to your email.", bundle: .module)
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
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

        do {
            let headers = try resolvedActiveCustomHeaders()
            try await store.engine.requestPasswordHint(
                serverURL: trimmedServer,
                email: trimmedEmail,
                customHeaders: headers
            )
            passwordHintMessage = String(localized: "If a hint exists for this account, it has been emailed.", bundle: .module)
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
        }
    }

    private func resolvedActiveCustomHeaders() throws -> [String: String] {
        if !customHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return try parseCustomHeadersText(customHeadersText)
        }
        return pendingCustomHeaders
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
