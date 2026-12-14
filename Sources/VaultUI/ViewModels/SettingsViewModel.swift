import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

// MARK: - Settings & Monotonic Session Timeout

/// Supported clipboard auto-clear lifetimes (in seconds, or `0` for never).
public enum ClipboardLifetime: Int, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case tenSeconds = 10
    case twentySeconds = 20
    case thirtySeconds = 30
    case oneMinute = 60
    case twoMinutes = 120
    case fiveMinutes = 300
    case never = 0

    public var timeInterval: TimeInterval? {
        rawValue == 0 ? nil : TimeInterval(rawValue)
    }

    public init(seconds: Int) {
        self = ClipboardLifetime(rawValue: seconds) ?? .oneMinute
    }
}

/// Default approval policy before signing with an SSH key in Settings › SSH (§7.11).
public enum SSHApprovalPolicy: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case askEveryTime
    case cache15Minutes
    case untilVaultLocks

    public var corePreference: SSHApprovalPolicyPreference {
        switch self {
        case .askEveryTime: return .askEveryTime
        case .cache15Minutes: return .cache15Minutes
        case .untilVaultLocks: return .untilVaultLocks
        }
    }

    public init(corePreference: SSHApprovalPolicyPreference) {
        switch corePreference {
        case .askEveryTime: self = .askEveryTime
        case .cache15Minutes: self = .cache15Minutes
        case .untilVaultLocks: self = .untilVaultLocks
        }
    }
}

/// User-selected app language override.
public enum AppLanguage: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case system
    case english = "en"
    case simplifiedChinese = "zh-Hans"
}

/// User-selected app appearance override.
public enum AppAppearance: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case system
    case light
    case dark
}

/// System lifecycle events that can trigger an immediate auto-lock policy evaluation.
public enum AutoLockSystemEvent: Sendable, Equatable, Hashable {
    case background
    case sleep
    case screenLock
    case restart
}

/// Application preferences, security/SSH agent toggles, and per-account monotonic
/// `ContinuousClock.Instant` session timeout management.
@MainActor
@Observable
public final class SettingsViewModel {
    private static let showWebsiteIconsKey = "openvault.privacy.showWebsiteIcons"
    private static let showUsernamesInListKey = "openvault.privacy.showUsernamesInList"
    private static let showInMenuBarKey = "openvault.macos.showInMenuBar"
    private static let lockOnSleepOrScreenLockKey = "openvault.security.lockOnSleepOrScreenLock"
    private static let sshApprovalPolicyKey = "openvault.ssh.approvalPolicy"
    private static let languageKey = "openvault.appearance.language"
    private static let appearanceKey = "openvault.appearance.mode"

    /// Optional hook invoked whenever `autoLockPolicy` changes, allowing app-lifetime
    /// timeout monitors to recompute deadlines even when the main window is closed.
    @ObservationIgnored public var onAutoLockPolicyChanged: (@MainActor (AutoLockPolicy) -> Void)?

    public var autoLockPolicy: AutoLockPolicy {
        didSet {
            if oldValue != autoLockPolicy {
                persistAutoLockPolicy()
                if timeoutDuration(for: autoLockPolicy) == nil {
                    timeoutDeadlines.removeAll()
                } else {
                    let now = ContinuousClock().now
                    for accountID in Array(timeoutDeadlines.keys) {
                        recordActivity(for: accountID, at: now)
                    }
                }
                onAutoLockPolicyChanged?(autoLockPolicy)
            }
        }
    }

    public var timeoutAction: TimeoutAction {
        didSet {
            if oldValue != timeoutAction {
                defaults.set(timeoutAction.rawValue, forKey: OpenVaultConstants.Preference.timeoutAction)
            }
        }
    }

    public var clipboardLifetime: ClipboardLifetime {
        didSet {
            if oldValue != clipboardLifetime {
                defaults.set(clipboardLifetime.rawValue, forKey: OpenVaultConstants.Preference.clipboardTimeout)
            }
        }
    }

    public var copyCodeAfterFill: Bool {
        didSet {
            if oldValue != copyCodeAfterFill {
                defaults.set(copyCodeAfterFill, forKey: OpenVaultConstants.Preference.copyCodeAfterFill)
                syncCorePolicyIfNeeded(CorePolicyPatch(copyCodeAfterFill: copyCodeAfterFill))
            }
        }
    }

    public var autoFillConditionalPasskeyUpgrade: Bool {
        didSet {
            if oldValue != autoFillConditionalPasskeyUpgrade {
                defaults.set(
                    autoFillConditionalPasskeyUpgrade,
                    forKey: OpenVaultConstants.Preference.autoFillConditionalPasskeyUpgrade
                )
                syncCorePolicyIfNeeded(
                    CorePolicyPatch(conditionalPasskeyUpgradeEnabled: autoFillConditionalPasskeyUpgrade)
                )
            }
        }
    }

    public private(set) var autoFillIndependentBiometric: Bool = false
    public private(set) var isUpdatingAutoFillAccessMode: Bool = false

    public var showWebsiteIcons: Bool {
        didSet {
            if oldValue != showWebsiteIcons {
                defaults.set(showWebsiteIcons, forKey: Self.showWebsiteIconsKey)
                onShowWebsiteIconsChanged?(showWebsiteIcons)
            }
        }
    }

    public var showUsernamesInList: Bool {
        didSet {
            if oldValue != showUsernamesInList {
                defaults.set(showUsernamesInList, forKey: Self.showUsernamesInListKey)
            }
        }
    }

    public var showInMenuBar: Bool {
        didSet {
            if oldValue != showInMenuBar {
                defaults.set(showInMenuBar, forKey: Self.showInMenuBarKey)
            }
        }
    }

    public var lockOnSleepOrScreenLock: Bool {
        didSet {
            if oldValue != lockOnSleepOrScreenLock {
                defaults.set(lockOnSleepOrScreenLock, forKey: Self.lockOnSleepOrScreenLockKey)
            }
        }
    }

    public var sshApprovalPolicy: SSHApprovalPolicy {
        didSet {
            if oldValue != sshApprovalPolicy {
                defaults.set(sshApprovalPolicy.rawValue, forKey: Self.sshApprovalPolicyKey)
                syncCorePolicyIfNeeded(CorePolicyPatch(sshApprovalPolicy: sshApprovalPolicy.corePreference))
            }
        }
    }

    public var language: AppLanguage {
        didSet {
            if oldValue != language {
                defaults.set(language.rawValue, forKey: Self.languageKey)
            }
        }
    }

    public var appearance: AppAppearance {
        didSet {
            if oldValue != appearance {
                defaults.set(appearance.rawValue, forKey: Self.appearanceKey)
            }
        }
    }

    /// Returns `true` when `raw` is empty (no override) or a valid `https://` URL with a host
    /// and without embedded credentials, query strings, or fragments.
    public static func isValidCustomEndpointURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return true }
        guard let components = URLComponents(string: trimmed),
              components.scheme?.lowercased() == "https",
              let host = components.host,
              !host.isEmpty,
              components.user == nil,
              components.password == nil,
              components.query == nil,
              components.fragment == nil else {
            return false
        }
        return true
    }

    public var customIdentityURL: String {
        didSet {
            if oldValue != customIdentityURL {
                let trimmed = customIdentityURL.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    defaults.removeObject(forKey: OpenVaultConstants.Preference.customIdentityURL)
                } else if Self.isValidCustomEndpointURL(trimmed) {
                    defaults.set(trimmed, forKey: OpenVaultConstants.Preference.customIdentityURL)
                }
            }
        }
    }

    public var customAPIURL: String {
        didSet {
            if oldValue != customAPIURL {
                let trimmed = customAPIURL.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    defaults.removeObject(forKey: OpenVaultConstants.Preference.customAPIURL)
                } else if Self.isValidCustomEndpointURL(trimmed) {
                    defaults.set(trimmed, forKey: OpenVaultConstants.Preference.customAPIURL)
                }
            }
        }
    }

    public private(set) var biometricEnabled: Bool = false
    public private(set) var sshAgentStatus: SSHAgentStatus?
    public private(set) var isUpdatingBiometrics: Bool = false
    public private(set) var isUpdatingSSHAgent: Bool = false
    public private(set) var pendingDeviceApprovals: [PendingDeviceApproval] = []
    public private(set) var isLoadingDeviceApprovals: Bool = false
    public private(set) var respondingDeviceApprovalID: String?
    public private(set) var twoFactorProviders: [TwoFactorProviderStatus] = []
    public private(set) var isLoadingTwoFactorProviders: Bool = false
    public private(set) var isMutatingTwoFactor: Bool = false
    public private(set) var activeAuthenticatorSetup: AuthenticatorTwoFactorSetup?
    public private(set) var revealedRecoveryCode: String?
    public var twoFactorErrorMessage: String?
    public private(set) var isUpdatingAccountCredentials: Bool = false
    public var credentialChangeErrorMessage: String?
    public private(set) var homelabConfig: HomelabNetworkConfig = HomelabNetworkConfig()
    public private(set) var isUpdatingHomelabConfig: Bool = false
    public var homelabConfigErrorMessage: String?
    public var errorMessage: String?

    private let core: any VaultCoreServicing
    private let defaults: UserDefaults
    private var timeoutDeadlines: [String: ContinuousClock.Instant] = [:]
    private var isHydratingCorePolicy: Bool = false
    private var deviceApprovalGeneration: UInt64 = 0
    private var twoFactorSessionGeneration: UInt64 = 0
    private var twoFactorLoadGeneration: UInt64 = 0
    private var twoFactorSecretGeneration: UInt64 = 0
    public var onShowWebsiteIconsChanged: ((Bool) -> Void)?

    public init(
        core: any VaultCoreServicing,
        defaults: UserDefaults = OpenVaultConstants.Preference.defaults
    ) {
        self.core = core
        self.defaults = defaults

        if let data = defaults.data(forKey: OpenVaultConstants.Preference.autoLockPolicy),
           let decoded = try? JSONDecoder().decode(AutoLockPolicy.self, from: data) {
            self.autoLockPolicy = decoded
        } else {
            self.autoLockPolicy = .minutes(15)
        }

        if let rawAction = defaults.string(forKey: OpenVaultConstants.Preference.timeoutAction),
           let parsedAction = TimeoutAction(rawValue: rawAction) {
            self.timeoutAction = parsedAction
        } else {
            self.timeoutAction = .lock
        }

        if let storedTimeout = defaults.object(forKey: OpenVaultConstants.Preference.clipboardTimeout) as? NSNumber {
            self.clipboardLifetime = ClipboardLifetime(seconds: storedTimeout.intValue)
        } else {
            self.clipboardLifetime = .oneMinute
        }

        if defaults.object(forKey: OpenVaultConstants.Preference.copyCodeAfterFill) != nil {
            self.copyCodeAfterFill = defaults.bool(forKey: OpenVaultConstants.Preference.copyCodeAfterFill)
        } else {
            self.copyCodeAfterFill = true
        }

        self.autoFillConditionalPasskeyUpgrade =
            OpenVaultConstants.Preference.isConditionalPasskeyUpgradeEnabled(in: defaults)
        self.autoFillIndependentBiometric =
            OpenVaultConstants.Preference.isIndependentBiometricAutoFillEnabled(in: defaults)

        if defaults.object(forKey: Self.showWebsiteIconsKey) != nil {
            self.showWebsiteIcons = defaults.bool(forKey: Self.showWebsiteIconsKey)
        } else {
            self.showWebsiteIcons = false
        }

        if defaults.object(forKey: Self.showUsernamesInListKey) != nil {
            self.showUsernamesInList = defaults.bool(forKey: Self.showUsernamesInListKey)
        } else {
            self.showUsernamesInList = true
        }

        if defaults.object(forKey: Self.showInMenuBarKey) != nil {
            self.showInMenuBar = defaults.bool(forKey: Self.showInMenuBarKey)
        } else {
            self.showInMenuBar = true
        }

        if defaults.object(forKey: Self.lockOnSleepOrScreenLockKey) != nil {
            self.lockOnSleepOrScreenLock = defaults.bool(forKey: Self.lockOnSleepOrScreenLockKey)
        } else {
            self.lockOnSleepOrScreenLock = true
        }

        if let rawSSHPolicy = defaults.string(forKey: Self.sshApprovalPolicyKey),
           let parsedSSHPolicy = SSHApprovalPolicy(rawValue: rawSSHPolicy) {
            self.sshApprovalPolicy = parsedSSHPolicy
        } else {
            self.sshApprovalPolicy = .askEveryTime
        }

        if let rawLang = defaults.string(forKey: Self.languageKey),
           let parsedLang = AppLanguage(rawValue: rawLang) {
            self.language = parsedLang
        } else {
            self.language = .system
        }

        if let rawAppearance = defaults.string(forKey: Self.appearanceKey),
           let parsedAppearance = AppAppearance(rawValue: rawAppearance) {
            self.appearance = parsedAppearance
        } else {
            self.appearance = .system
        }

        self.customIdentityURL = defaults.string(forKey: OpenVaultConstants.Preference.customIdentityURL) ?? ""
        self.customAPIURL = defaults.string(forKey: OpenVaultConstants.Preference.customAPIURL) ?? ""
    }

    // MARK: - Core-Backed Security Toggles

    /// Loads current biometric state (from `account`), SSH agent status, and core policy preferences from `core`.
    public func loadStatus(for account: AccountInfo?) async {
        biometricEnabled = account?.biometricEnabled ?? false
        sshAgentStatus = await core.sshAgentStatus()
        if let accountID = account?.id {
            await loadHomelabConfig(accountID: accountID)
        } else {
            homelabConfig = HomelabNetworkConfig()
            homelabConfigErrorMessage = nil
        }
        if let policy = try? await core.corePolicyPreferences() {
            isHydratingCorePolicy = true
            defer { isHydratingCorePolicy = false }
            copyCodeAfterFill = policy.copyCodeAfterFill
            autoFillConditionalPasskeyUpgrade = policy.conditionalPasskeyUpgradeEnabled
            autoFillIndependentBiometric = policy.autoFillIndependentBiometric
            sshApprovalPolicy = SSHApprovalPolicy(corePreference: policy.sshApprovalPolicy)
            defaults.set(policy.copyCodeAfterFill, forKey: OpenVaultConstants.Preference.copyCodeAfterFill)
            defaults.set(
                policy.conditionalPasskeyUpgradeEnabled,
                forKey: OpenVaultConstants.Preference.autoFillConditionalPasskeyUpgrade
            )
            defaults.set(
                policy.autoFillIndependentBiometric,
                forKey: OpenVaultConstants.Preference.autoFillIndependentBiometric
            )
            defaults.set(sshApprovalPolicy.rawValue, forKey: Self.sshApprovalPolicyKey)
            if let rawAutoLock = policy.autoLockPolicyJSON,
               let data = rawAutoLock.data(using: .utf8),
               let decoded = try? JSONDecoder().decode(AutoLockPolicy.self, from: data) {
                autoLockPolicy = decoded
                defaults.set(data, forKey: OpenVaultConstants.Preference.autoLockPolicy)
            }
        }
    }

    private func syncCorePolicyIfNeeded(_ patch: CorePolicyPatch) {
        guard !isHydratingCorePolicy else { return }
        let service = core
        Task {
            _ = try? await service.updateCorePolicyPreferences(patch)
        }
    }

    /// Enables or disables biometric unlock for `accountID`.
    public func setBiometricEnabled(_ enabled: Bool, accountID: String) async throws {
        isUpdatingBiometrics = true
        errorMessage = nil
        defer { isUpdatingBiometrics = false }

        do {
            if enabled {
                try await core.enableBiometricUnlock(accountID: accountID)
            } else {
                try await core.disableBiometricUnlock(accountID: accountID)
            }
            biometricEnabled = enabled
            if !enabled, autoFillIndependentBiometric {
                autoFillIndependentBiometric = false
                defaults.set(false, forKey: OpenVaultConstants.Preference.autoFillIndependentBiometric)
            }
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Enables or disables independent biometric AutoFill (`AutoFillAccessMode.independentBiometric`),
    /// updating the shared Keychain AutoFill lease immediately.
    public func setAutoFillIndependentBiometric(_ enabled: Bool, accountID: String?) async throws {
        isUpdatingAutoFillAccessMode = true
        errorMessage = nil
        defer { isUpdatingAutoFillAccessMode = false }

        do {
            try await core.setAutoFillIndependentBiometric(enabled, accountID: accountID)
            autoFillIndependentBiometric = enabled
            defaults.set(enabled, forKey: OpenVaultConstants.Preference.autoFillIndependentBiometric)
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Enables or disables the embedded SSH agent and updates `sshAgentStatus`.
    @discardableResult
    public func setSSHAgentEnabled(
        _ enabled: Bool,
        useBitwardenCompatPath: Bool? = nil
    ) async throws -> SSHAgentStatus {
        isUpdatingSSHAgent = true
        errorMessage = nil
        defer { isUpdatingSSHAgent = false }

        let compatPath = useBitwardenCompatPath ?? sshAgentStatus?.useBitwardenCompatPath ?? false
        do {
            let status = try await core.setSSHAgentEnabled(
                enabled,
                useBitwardenCompatPath: compatPath
            )
            sshAgentStatus = status
            return status
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    // MARK: - Monotonic Per-Account Session Timeout (ContinuousClock)

    /// Returns the monotonic timeout duration for `policy` (or the current `autoLockPolicy`),
    /// or `nil` for event-driven / `.never` policies.
    public func timeoutDuration(for policy: AutoLockPolicy? = nil) -> Duration? {
        switch policy ?? autoLockPolicy {
        case .immediately:
            return .zero
        case .minutes(let minutes), .onSystemIdle(let minutes):
            return .seconds(Int64(max(minutes, 0)) * 60)
        case .onSleep, .onScreenLock, .onRestart, .never:
            return nil
        }
    }

    /// Calculates a monotonic deadline from `now` using `ContinuousClock.Instant`.
    public func timeoutDeadline(
        from now: ContinuousClock.Instant,
        policy: AutoLockPolicy? = nil
    ) -> ContinuousClock.Instant? {
        guard let duration = timeoutDuration(for: policy) else {
            return nil
        }
        return now.advanced(by: duration)
    }

    /// Records activity for `accountID` at monotonic instant `now` and returns the new deadline.
    @discardableResult
    public func recordActivity(
        for accountID: String,
        at now: ContinuousClock.Instant = ContinuousClock().now
    ) -> ContinuousClock.Instant? {
        if let deadline = timeoutDeadline(from: now) {
            timeoutDeadlines[accountID] = deadline
            return deadline
        } else {
            timeoutDeadlines.removeValue(forKey: accountID)
            return nil
        }
    }

    /// Returns the currently recorded monotonic deadline for `accountID`, if any.
    public func timeoutDeadline(for accountID: String) -> ContinuousClock.Instant? {
        timeoutDeadlines[accountID]
    }

    /// Evaluates whether `accountID`'s session timeout has elapsed at monotonic instant `now`.
    public func isSessionExpired(
        for accountID: String,
        at now: ContinuousClock.Instant = ContinuousClock().now
    ) -> Bool {
        guard timeoutDuration() != nil, let deadline = timeoutDeadlines[accountID] else {
            return false
        }
        return now >= deadline
    }

    // MARK: - Login with Device Approvals

    /// Purges transient account-scoped session state (pending device approvals, 2FA providers &
    /// ephemeral setup/recovery secrets, in-flight status, and errors) on lock, sign-out, or
    /// account switch so Account A's secrets never leak into Account B's Settings sheet.
    public func clearTransientSessionState() {
        deviceApprovalGeneration &+= 1
        twoFactorSessionGeneration &+= 1
        twoFactorLoadGeneration &+= 1
        twoFactorSecretGeneration &+= 1
        pendingDeviceApprovals = []
        isLoadingDeviceApprovals = false
        respondingDeviceApprovalID = nil
        twoFactorProviders = []
        isLoadingTwoFactorProviders = false
        isMutatingTwoFactor = false
        activeAuthenticatorSetup = nil
        revealedRecoveryCode = nil
        twoFactorErrorMessage = nil
        isUpdatingAccountCredentials = false
        credentialChangeErrorMessage = nil
        errorMessage = nil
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
        let capturedSession = twoFactorSessionGeneration
        isUpdatingAccountCredentials = true
        credentialChangeErrorMessage = nil
        defer {
            if twoFactorSessionGeneration == capturedSession {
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
            guard twoFactorSessionGeneration == capturedSession else {
                throw VaultCoreError.locked
            }
            return result
        } catch {
            if twoFactorSessionGeneration == capturedSession {
                credentialChangeErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Updates the account KDF algorithm/parameters (e.g. upgrading PBKDF2 to Argon2id).
    @discardableResult
    public func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        let capturedSession = twoFactorSessionGeneration
        isUpdatingAccountCredentials = true
        credentialChangeErrorMessage = nil
        defer {
            if twoFactorSessionGeneration == capturedSession {
                isUpdatingAccountCredentials = false
            }
        }
        do {
            let result = try await core.changeKDF(
                accountID: accountID,
                masterPassword: masterPassword,
                newParameters: newParameters
            )
            guard twoFactorSessionGeneration == capturedSession else {
                throw VaultCoreError.locked
            }
            return result
        } catch {
            if twoFactorSessionGeneration == capturedSession {
                credentialChangeErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    // MARK: - In-App Two-Factor Management

    /// True when at least one two-factor authentication provider is enabled on the active account.
    public var hasEnabledTwoFactorProvider: Bool {
        twoFactorProviders.contains { $0.enabled }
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

    /// Refreshes configured two-factor provider statuses from Core (`GET /api/two-factor`).
    public func loadTwoFactorProviders(accountID: String) async {
        twoFactorLoadGeneration &+= 1
        let capturedSession = twoFactorSessionGeneration
        let capturedLoad = twoFactorLoadGeneration
        isLoadingTwoFactorProviders = true
        twoFactorErrorMessage = nil
        defer {
            if twoFactorSessionGeneration == capturedSession && twoFactorLoadGeneration == capturedLoad {
                isLoadingTwoFactorProviders = false
            }
        }
        do {
            let statuses = try await core.twoFactorProviderStatuses(accountID: accountID)
            guard twoFactorSessionGeneration == capturedSession && twoFactorLoadGeneration == capturedLoad else { return }
            twoFactorProviders = statuses
        } catch {
            guard twoFactorSessionGeneration == capturedSession && twoFactorLoadGeneration == capturedLoad else { return }
            twoFactorErrorMessage = error.localizedDescription
        }
    }

    /// Verifies `masterPassword` and loads the ephemeral TOTP setup secret & `otpauth://` URI.
    @discardableResult
    public func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        let capturedSession = twoFactorSessionGeneration
        let capturedSecret = twoFactorSecretGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if twoFactorSessionGeneration == capturedSession {
                isMutatingTwoFactor = false
            }
        }
        do {
            let setup = try await core.beginAuthenticatorTwoFactorSetup(
                accountID: accountID,
                masterPassword: masterPassword
            )
            guard twoFactorSessionGeneration == capturedSession,
                  twoFactorSecretGeneration == capturedSecret else {
                throw VaultCoreError.locked
            }
            activeAuthenticatorSetup = setup
            return setup
        } catch {
            if twoFactorSessionGeneration == capturedSession && twoFactorSecretGeneration == capturedSecret {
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
        let capturedSession = twoFactorSessionGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if twoFactorSessionGeneration == capturedSession {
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
            guard twoFactorSessionGeneration == capturedSession else { return }
            activeAuthenticatorSetup = nil
            await loadTwoFactorProviders(accountID: accountID)
        } catch {
            if twoFactorSessionGeneration == capturedSession {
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
        let capturedSession = twoFactorSessionGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if twoFactorSessionGeneration == capturedSession {
                isMutatingTwoFactor = false
            }
        }
        do {
            try await core.disableTwoFactorProvider(
                accountID: accountID,
                provider: provider,
                masterPassword: masterPassword
            )
            guard twoFactorSessionGeneration == capturedSession else { return }
            if provider == .authenticator {
                activeAuthenticatorSetup = nil
            }
            await loadTwoFactorProviders(accountID: accountID)
        } catch {
            if twoFactorSessionGeneration == capturedSession {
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
        let capturedSession = twoFactorSessionGeneration
        let capturedSecret = twoFactorSecretGeneration
        isMutatingTwoFactor = true
        twoFactorErrorMessage = nil
        defer {
            if twoFactorSessionGeneration == capturedSession {
                isMutatingTwoFactor = false
            }
        }
        do {
            let result = try await core.twoFactorRecoveryCode(
                accountID: accountID,
                masterPassword: masterPassword
            )
            guard twoFactorSessionGeneration == capturedSession,
                  twoFactorSecretGeneration == capturedSecret else {
                throw VaultCoreError.locked
            }
            revealedRecoveryCode = result.code
            return result.code
        } catch {
            if twoFactorSessionGeneration == capturedSession && twoFactorSecretGeneration == capturedSecret {
                twoFactorErrorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Loads the redacted per-account Homelab networking configuration from Core.
    public func loadHomelabConfig(accountID: String) async {
        do {
            homelabConfig = try await core.homelabNetworkConfig(accountID: accountID)
            homelabConfigErrorMessage = nil
        } catch {
            homelabConfigErrorMessage = error.localizedDescription
        }
    }

    /// Validates, persists, and live-applies per-account Homelab networking overrides.
    @discardableResult
    public func updateHomelabConfig(
        accountID: String,
        patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig {
        isUpdatingHomelabConfig = true
        homelabConfigErrorMessage = nil
        defer { isUpdatingHomelabConfig = false }
        do {
            let updated = try await core.updateHomelabNetworkConfig(accountID: accountID, patch: patch)
            homelabConfig = updated
            return updated
        } catch {
            homelabConfigErrorMessage = error.localizedDescription
            throw error
        }
    }

    /// Refreshes pending Login with Device requests awaiting approval on `accountID`.
    public func loadPendingDeviceApprovals(accountID: String) async {
        deviceApprovalGeneration &+= 1
        let capturedGeneration = deviceApprovalGeneration
        isLoadingDeviceApprovals = true
        errorMessage = nil
        defer {
            if deviceApprovalGeneration == capturedGeneration {
                isLoadingDeviceApprovals = false
            }
        }
        do {
            let approvals = try await core.pendingDeviceApprovals(accountID: accountID)
            guard deviceApprovalGeneration == capturedGeneration else { return }
            pendingDeviceApprovals = approvals
        } catch {
            guard deviceApprovalGeneration == capturedGeneration else { return }
            errorMessage = error.localizedDescription
        }
    }

    /// Approves or denies a pending Login with Device request and updates `pendingDeviceApprovals`.
    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String? = nil
    ) async throws {
        let capturedGeneration = deviceApprovalGeneration
        respondingDeviceApprovalID = requestID
        errorMessage = nil
        defer {
            if deviceApprovalGeneration == capturedGeneration, respondingDeviceApprovalID == requestID {
                respondingDeviceApprovalID = nil
            }
        }
        do {
            try await core.respondToDeviceApproval(
                accountID: accountID,
                requestID: requestID,
                approve: approve,
                expectedFingerprintPhrase: expectedFingerprintPhrase
            )
            guard deviceApprovalGeneration == capturedGeneration else { return }
            pendingDeviceApprovals.removeAll { $0.id == requestID }
        } catch {
            guard deviceApprovalGeneration == capturedGeneration else { throw error }
            errorMessage = error.localizedDescription
            throw error
        }
    }

    /// Returns the remaining monotonic duration before `accountID`'s session expires,
    /// or `nil` if no time-based deadline is active.
    public func remainingTime(
        for accountID: String,
        at now: ContinuousClock.Instant = ContinuousClock().now
    ) -> Duration? {
        guard let deadline = timeoutDeadlines[accountID] else {
            return nil
        }
        if now >= deadline {
            return .zero
        }
        return now.duration(to: deadline)
    }

    /// Returns `true` when `event` should immediately trigger `timeoutAction` under `autoLockPolicy`.
    public func shouldTriggerTimeout(for event: AutoLockSystemEvent) -> Bool {
        switch (autoLockPolicy, event) {
        case (.immediately, .background),
             (.immediately, .sleep),
             (.immediately, .screenLock),
             (.immediately, .restart):
            return true
        case (.onSleep, .sleep),
             (.onScreenLock, .screenLock),
             (.onRestart, .restart):
            return true
        default:
            return false
        }
    }

    /// Returns `true` when `event` should lock the vault taking both `autoLockPolicy`
    /// and the dedicated `lockOnSleepOrScreenLock` toggle into account (§7.11).
    public func shouldLock(for event: AutoLockSystemEvent) -> Bool {
        effectiveTimeoutAction(for: event) != nil
    }

    /// Resolves the concrete timeout action to run for `event`, or `nil` if no action applies.
    /// When triggered solely by `lockOnSleepOrScreenLock` (and not by `autoLockPolicy`),
    /// always returns `.lock` rather than `.signOut`.
    public func effectiveTimeoutAction(for event: AutoLockSystemEvent) -> TimeoutAction? {
        if shouldTriggerTimeout(for: event) {
            return timeoutAction
        }
        if lockOnSleepOrScreenLock && (event == .sleep || event == .screenLock) {
            return .lock
        }
        return nil
    }

    public func clearTimeout(for accountID: String) {
        timeoutDeadlines.removeValue(forKey: accountID)
    }

    public func clearAllTimeouts() {
        timeoutDeadlines.removeAll()
    }

    // MARK: - Private Helpers

    private func persistAutoLockPolicy() {
        if let data = try? JSONEncoder().encode(autoLockPolicy) {
            defaults.set(data, forKey: OpenVaultConstants.Preference.autoLockPolicy)
            if let json = String(data: data, encoding: .utf8) {
                syncCorePolicyIfNeeded(CorePolicyPatch(autoLockPolicyJSON: json))
            }
        }
    }
}
