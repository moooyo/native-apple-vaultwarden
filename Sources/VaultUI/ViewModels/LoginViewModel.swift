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
    public private(set) var hasSentInitialEmailCode: Bool = false

    @ObservationIgnored private let store: VaultStore
    @ObservationIgnored private let preferences: UserDefaults
    @ObservationIgnored private let twoFactorBackgroundGraceDuration: Duration
    @ObservationIgnored private let now: @Sendable () -> ContinuousClock.Instant
    @ObservationIgnored private var twoFactorBackgroundGraceTask: Task<Void, Never>?
    @ObservationIgnored private var twoFactorBackgroundDeadline: ContinuousClock.Instant?
    @ObservationIgnored private var preLoginBackgroundGraceTask: Task<Void, Never>?
    @ObservationIgnored private var preLoginBackgroundDeadline: ContinuousClock.Instant?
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
        Self.displayAddress(for: serverURL)
    }

    public static func displayAddress(for rawURL: String) -> String {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        if let comps = URLComponents(string: candidate), let host = comps.host, !host.isEmpty {
            var base = host
            if let port = comps.port { base += ":\(port)" }
            let path = comps.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !path.isEmpty { base += "/\(path)" }
            return base
        }
        return trimmed.replacingOccurrences(of: "https://", with: "").replacingOccurrences(of: "http://", with: "")
    }

    private static func normalizedServerKey(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let withScheme = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        return withScheme.lowercased()
    }

    public var recentServers: [RecentServerRecord] {
        var items: [RecentServerRecord] = []
        var seen = Set<String>()
        for rec in store.recentServers {
            let key = Self.normalizedServerKey(rec.url)
            if seen.insert(key).inserted {
                items.append(RecentServerRecord(url: rec.url, host: Self.displayAddress(for: rec.url)))
            }
        }
        let currentURL = serverURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let currentDisplay = serverHostDisplay
        if !currentDisplay.isEmpty {
            let key = Self.normalizedServerKey(currentURL)
            if !seen.contains(key) {
                let normalized = currentURL.contains("://") ? currentURL : "https://\(currentURL)"
                items.insert(RecentServerRecord(url: normalized, host: currentDisplay), at: 0)
            }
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

    @discardableResult
    public func selectServer(url raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard !trimmed.isEmpty else { return false }
        guard let parsed = ServerEnvironment.parseServerURL(trimmed) else {
            errorMessage = NetworkingError.invalidServerURL.localizedDescription
            return false
        }
        do {
            let env = try ServerEnvironment(baseURL: parsed)
            let normalized = env.baseURL.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            serverURL = normalized
            errorMessage = nil
            preferences.set(normalized, forKey: Self.lastServerURLKey)
            return true
        } catch {
            errorMessage = VaultCoreError.map(error).localizedDescription
            return false
        }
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
        preLoginBackgroundGraceTask?.cancel()
    }

    /// Immediately clears all transient authentication secrets and exits any active 2FA step
    /// so the form never remains on a deadlocked 2FA screen without a pending password.
    public func clearSecretsOnBackground() {
        cancelTwoFactorBackgroundGracePeriod()
        cancelPreLoginBackgroundGracePeriod()
        password = ""
        pendingTwoFactorPassword = nil
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        customHeadersText = ""
        pendingCustomHeaders = [:]
        emailCodeSentMessage = nil
        hasSentInitialEmailCode = false
    }

    /// Scene-phase-aware secret hygiene supporting a 2-minute background grace period during both
    /// pre-login credential/header entry and 2FA so users can briefly switch apps to copy Homelab
    /// headers, passwords, or authenticator/email codes.
    public func handleScenePhaseChange(isActive: Bool, isBackground: Bool) {
        if isActive {
            if twoFactorChallenge != nil,
               let deadline = twoFactorBackgroundDeadline,
               now() >= deadline {
                expireTwoFactorBackgroundGracePeriod()
                return
            }
            if twoFactorChallenge == nil,
               let deadline = preLoginBackgroundDeadline,
               now() >= deadline {
                expirePreLoginBackgroundGracePeriod()
                return
            }
            cancelTwoFactorBackgroundGracePeriod()
            cancelPreLoginBackgroundGracePeriod()
            return
        }
        if twoFactorChallenge == nil {
            if isBackground {
                beginPreLoginBackgroundGracePeriod()
            }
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

    private func beginPreLoginBackgroundGracePeriod() {
        let hasSensitiveDraft = !password.isEmpty || !customHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard hasSensitiveDraft, preLoginBackgroundDeadline == nil else { return }
        let grace = twoFactorBackgroundGraceDuration
        preLoginBackgroundDeadline = now().advanced(by: grace)
        preLoginBackgroundGraceTask = Task { [weak self] in
            do {
                try await Task.sleep(for: grace)
            } catch {
                return
            }
            guard let self, !Task.isCancelled, self.twoFactorChallenge == nil else { return }
            self.expirePreLoginBackgroundGracePeriod()
        }
    }

    private func cancelPreLoginBackgroundGracePeriod() {
        preLoginBackgroundGraceTask?.cancel()
        preLoginBackgroundGraceTask = nil
        preLoginBackgroundDeadline = nil
    }

    private func expirePreLoginBackgroundGracePeriod() {
        cancelPreLoginBackgroundGracePeriod()
        password = ""
        pendingTwoFactorPassword = nil
        customHeadersText = ""
        pendingCustomHeaders = [:]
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
        if customHeadersText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
           !pendingCustomHeaders.isEmpty {
            customHeadersText = pendingCustomHeaders
                .sorted(by: { $0.key < $1.key })
                .map { "\($0.key): \($0.value)" }
                .joined(separator: "\n")
        }
        twoFactorChallenge = nil
        twoFactorProvider = nil
        twoFactorCode = ""
        pendingTwoFactorPassword = nil
        pendingCustomHeaders = [:]
        emailCodeSentMessage = nil
        hasSentInitialEmailCode = false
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
            cancelPreLoginBackgroundGracePeriod()
            serverURL = account.serverURL
            preferences.set(account.serverURL, forKey: Self.lastServerURLKey)
            customHeadersText = ""
            pendingTwoFactorPassword = nil
            pendingCustomHeaders = [:]
            twoFactorChallenge = nil
            twoFactorProvider = nil
            twoFactorCode = ""
            hasSentInitialEmailCode = false
            await store.refreshAll()
            _ = await store.sync(forceFullSync: true, isUserInitiated: false)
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
            if is2FA {
                errorMessage = String(localized: "Invalid verification code. Please try again.", bundle: .module)
            }
            return nil
        } catch {
            if is2FA {
                twoFactorCode = ""
            } else {
                pendingTwoFactorPassword = nil
            }
            errorMessage = VaultCoreError.map(error).localizedDescription
            return nil
        }
    }

    public func requestInitialEmailCodeIfNeeded() async {
        guard twoFactorChallenge != nil,
              twoFactorProvider == .email,
              !hasSentInitialEmailCode,
              !isRequestingEmailCode else { return }
        hasSentInitialEmailCode = true
        await requestEmailCode()
        if emailCodeSentMessage == nil {
            hasSentInitialEmailCode = false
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
