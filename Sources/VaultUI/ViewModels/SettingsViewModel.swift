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
///
/// Composes focused sub-models for account credential/2FA security (`accountSecurity`),
/// Login with Device approvals (`deviceApprovals`), and Homelab networking (`homelab`).
@MainActor
@Observable
public final class SettingsViewModel {
    private static let showUsernamesInListKey = "openvault.privacy.showUsernamesInList"
    private static let showInMenuBarKey = "openvault.macos.showInMenuBar"
    private static let lockOnSleepOrScreenLockKey = "openvault.security.lockOnSleepOrScreenLock"
    private static let languageKey = "openvault.appearance.language"
    private static let appearanceKey = "openvault.appearance.mode"

    // MARK: - Composed Sub-Models

    public let accountSecurity: AccountSecurityViewModel
    public let deviceApprovals: DeviceApprovalViewModel
    public let homelab: HomelabNetworkViewModel

    // MARK: - Preferences & Policy State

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
                dispatcher?.publish(.autoLockPolicyChanged(autoLockPolicy))
            }
        }
    }

    public var timeoutAction: TimeoutAction {
        didSet {
            if oldValue != timeoutAction {
                preferences.set(timeoutAction.rawValue, forKey: OpenVaultConstants.Preference.timeoutAction)
            }
        }
    }

    public var clipboardLifetime: ClipboardLifetime {
        didSet {
            if oldValue != clipboardLifetime {
                preferences.set(clipboardLifetime.rawValue, forKey: OpenVaultConstants.Preference.clipboardTimeout)
            }
        }
    }

    public var copyCodeAfterFill: Bool {
        didSet {
            if oldValue != copyCodeAfterFill {
                syncCorePolicyIfNeeded(CorePolicyPatch(copyCodeAfterFill: copyCodeAfterFill))
            }
        }
    }

    public var autoFillConditionalPasskeyUpgrade: Bool {
        didSet {
            if oldValue != autoFillConditionalPasskeyUpgrade {
                syncCorePolicyIfNeeded(
                    CorePolicyPatch(conditionalPasskeyUpgradeEnabled: autoFillConditionalPasskeyUpgrade)
                )
            }
        }
    }

    public private(set) var autoFillIndependentBiometric: Bool = false
    public private(set) var isUpdatingAutoFillAccessMode: Bool = false

    public var showUsernamesInList: Bool {
        didSet {
            if oldValue != showUsernamesInList {
                preferences.set(showUsernamesInList, forKey: Self.showUsernamesInListKey)
            }
        }
    }

    public var showInMenuBar: Bool {
        didSet {
            if oldValue != showInMenuBar {
                preferences.set(showInMenuBar, forKey: Self.showInMenuBarKey)
            }
        }
    }

    public var lockOnSleepOrScreenLock: Bool {
        didSet {
            if oldValue != lockOnSleepOrScreenLock {
                preferences.set(lockOnSleepOrScreenLock, forKey: Self.lockOnSleepOrScreenLockKey)
            }
        }
    }

    public var sshApprovalPolicy: SSHApprovalPolicy {
        didSet {
            if oldValue != sshApprovalPolicy {
                syncCorePolicyIfNeeded(CorePolicyPatch(sshApprovalPolicy: sshApprovalPolicy.corePreference))
            }
        }
    }

    public var language: AppLanguage {
        didSet {
            if oldValue != language {
                preferences.set(language.rawValue, forKey: Self.languageKey)
            }
        }
    }

    public var appearance: AppAppearance {
        didSet {
            if oldValue != appearance {
                preferences.set(appearance.rawValue, forKey: Self.appearanceKey)
            }
        }
    }

    /// Returns `true` when `raw` is empty (no override) or a valid `https://` URL with a host
    /// and without embedded credentials, query strings, or fragments.
    public static func isValidCustomEndpointURL(_ raw: String) -> Bool {
        HomelabNetworkViewModel.isValidCustomEndpointURL(raw)
    }

    public var customIdentityURL: String {
        didSet {
            if oldValue != customIdentityURL {
                let trimmed = customIdentityURL.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    preferences.removeObject(forKey: OpenVaultConstants.Preference.customIdentityURL)
                } else if Self.isValidCustomEndpointURL(trimmed) {
                    preferences.set(trimmed, forKey: OpenVaultConstants.Preference.customIdentityURL)
                }
            }
        }
    }

    public var customAPIURL: String {
        didSet {
            if oldValue != customAPIURL {
                let trimmed = customAPIURL.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    preferences.removeObject(forKey: OpenVaultConstants.Preference.customAPIURL)
                } else if Self.isValidCustomEndpointURL(trimmed) {
                    preferences.set(trimmed, forKey: OpenVaultConstants.Preference.customAPIURL)
                }
            }
        }
    }

    public private(set) var biometricEnabled: Bool = false
    public private(set) var sshAgentStatus: SSHAgentStatus?
    public private(set) var isUpdatingBiometrics: Bool = false
    public private(set) var isUpdatingSSHAgent: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let core: any VaultCoreServicing
    @ObservationIgnored private let preferences: any PreferencesStoring
    @ObservationIgnored private let dispatcher: VaultEventDispatcher?
    @ObservationIgnored private var timeoutDeadlines: [String: ContinuousClock.Instant] = [:]
    @ObservationIgnored private var isHydratingCorePolicy: Bool = false
    @ObservationIgnored private var policyWrite: Task<Void, Never>?
    @ObservationIgnored private var committedPolicyVersion: UInt64?
    @ObservationIgnored private var policyGeneration: UInt64 = 0

    public init(
        core: any VaultCoreServicing,
        preferences: any PreferencesStoring = UserDefaultsPreferencesStore(),
        dispatcher: VaultEventDispatcher? = nil
    ) {
        self.core = core
        self.preferences = preferences
        self.dispatcher = dispatcher
        self.accountSecurity = AccountSecurityViewModel(core: core)
        self.deviceApprovals = DeviceApprovalViewModel(core: core, dispatcher: dispatcher)
        self.homelab = HomelabNetworkViewModel(core: core)

        self.autoLockPolicy = .minutes(15)

        if let rawAction = preferences.string(forKey: OpenVaultConstants.Preference.timeoutAction),
           let parsedAction = TimeoutAction(rawValue: rawAction) {
            self.timeoutAction = parsedAction
        } else {
            self.timeoutAction = .lock
        }

        if preferences.object(forKey: OpenVaultConstants.Preference.clipboardTimeout) != nil {
            self.clipboardLifetime = ClipboardLifetime(
                seconds: preferences.integer(forKey: OpenVaultConstants.Preference.clipboardTimeout)
            )
        } else {
            self.clipboardLifetime = .oneMinute
        }

        self.copyCodeAfterFill = true
        self.autoFillConditionalPasskeyUpgrade = true

        if preferences.object(forKey: Self.showUsernamesInListKey) != nil {
            self.showUsernamesInList = preferences.bool(forKey: Self.showUsernamesInListKey)
        } else {
            self.showUsernamesInList = true
        }

        if preferences.object(forKey: Self.showInMenuBarKey) != nil {
            self.showInMenuBar = preferences.bool(forKey: Self.showInMenuBarKey)
        } else {
            self.showInMenuBar = true
        }

        if preferences.object(forKey: Self.lockOnSleepOrScreenLockKey) != nil {
            self.lockOnSleepOrScreenLock = preferences.bool(forKey: Self.lockOnSleepOrScreenLockKey)
        } else {
            self.lockOnSleepOrScreenLock = true
        }

        self.sshApprovalPolicy = .askEveryTime

        if let rawLang = preferences.string(forKey: Self.languageKey),
           let parsedLang = AppLanguage(rawValue: rawLang) {
            self.language = parsedLang
        } else {
            self.language = .system
        }

        if let rawAppearance = preferences.string(forKey: Self.appearanceKey),
           let parsedAppearance = AppAppearance(rawValue: rawAppearance) {
            self.appearance = parsedAppearance
        } else {
            self.appearance = .system
        }

        self.customIdentityURL = preferences.string(forKey: OpenVaultConstants.Preference.customIdentityURL) ?? ""
        self.customAPIURL = preferences.string(forKey: OpenVaultConstants.Preference.customAPIURL) ?? ""
    }

    public convenience init(
        core: any VaultCoreServicing,
        defaults: UserDefaults,
        dispatcher: VaultEventDispatcher? = nil
    ) {
        self.init(
            core: core,
            preferences: UserDefaultsPreferencesStore(defaults: defaults),
            dispatcher: dispatcher
        )
    }

    // MARK: - Forwarded Sub-Model Projections

    public var pendingDeviceApprovals: [PendingDeviceApproval] {
        deviceApprovals.pendingDeviceApprovals
    }
    public var isLoadingDeviceApprovals: Bool {
        deviceApprovals.isLoadingDeviceApprovals
    }
    public var respondingDeviceApprovalID: String? {
        deviceApprovals.respondingDeviceApprovalID
    }

    public var twoFactorProviders: [TwoFactorProviderStatus] {
        accountSecurity.twoFactorProviders
    }
    public var isLoadingTwoFactorProviders: Bool {
        accountSecurity.isLoadingTwoFactorProviders
    }
    public var isMutatingTwoFactor: Bool {
        accountSecurity.isMutatingTwoFactor
    }
    public var activeAuthenticatorSetup: AuthenticatorTwoFactorSetup? {
        accountSecurity.activeAuthenticatorSetup
    }
    public var revealedRecoveryCode: String? {
        accountSecurity.revealedRecoveryCode
    }
    public var twoFactorErrorMessage: String? {
        get { accountSecurity.twoFactorErrorMessage }
        set { accountSecurity.twoFactorErrorMessage = newValue }
    }
    public var hasEnabledTwoFactorProvider: Bool {
        accountSecurity.hasEnabledTwoFactorProvider
    }
    public var isUpdatingAccountCredentials: Bool {
        accountSecurity.isUpdatingAccountCredentials
    }
    public var credentialChangeErrorMessage: String? {
        get { accountSecurity.credentialChangeErrorMessage }
        set { accountSecurity.credentialChangeErrorMessage = newValue }
    }

    public var homelabConfig: HomelabNetworkConfig {
        homelab.homelabConfig
    }
    public var isUpdatingHomelabConfig: Bool {
        homelab.isUpdatingHomelabConfig
    }
    public var homelabConfigErrorMessage: String? {
        get { homelab.homelabConfigErrorMessage }
        set { homelab.homelabConfigErrorMessage = newValue }
    }

    // MARK: - Core-Backed Security Toggles

    /// Loads current biometric state (from `account`), SSH agent status, and core policy preferences from `core`.
    public func loadStatus(for account: AccountInfo?) async {
        biometricEnabled = account?.biometricEnabled ?? false
        sshAgentStatus = await core.sshAgentStatus()
        if let accountID = account?.id {
            await homelab.loadHomelabConfig(accountID: accountID)
        } else {
            homelab.resetLoadedConfig()
        }
        await waitForPolicyWrites()
        let version = policyGeneration
        do {
            let snapshot = try await core.corePolicyPreferences()
            if version == policyGeneration { applyPolicy(snapshot) }
        } catch { errorMessage = error.localizedDescription }
    }

    private func applyPolicy(_ policy: CorePolicySnapshot) {
        committedPolicyVersion = policy.version
        isHydratingCorePolicy = true
        defer { isHydratingCorePolicy = false }
        copyCodeAfterFill = policy.copyCodeAfterFill
        autoFillConditionalPasskeyUpgrade = policy.conditionalPasskeyUpgradeEnabled
        autoFillIndependentBiometric = policy.autoFillIndependentBiometric
        sshApprovalPolicy = SSHApprovalPolicy(corePreference: policy.sshApprovalPolicy)
        if let raw = policy.autoLockPolicyJSON {
            autoLockPolicy = (try? JSONDecoder().decode(AutoLockPolicy.self, from: Data(raw.utf8))) ?? .immediately
        } else {
            autoLockPolicy = .minutes(15)
        }
    }

    package func waitForPolicyWrites() async {
        await policyWrite?.value
    }

    private func syncCorePolicyIfNeeded(_ patch: CorePolicyPatch) {
        guard !isHydratingCorePolicy else { return }
        policyGeneration &+= 1
        let version = policyGeneration
        let previous = policyWrite
        let service = core
        policyWrite = Task { [weak self] in
            await previous?.value
            do {
                guard let self else { return }
                var patch = patch
                patch.expectedVersion = self.committedPolicyVersion
                let snapshot = try await service.updateCorePolicyPreferences(patch)
                self.committedPolicyVersion = snapshot.version
                guard version == self.policyGeneration else { return }
                self.applyPolicy(snapshot)
            } catch {
                let snapshot = try? await service.corePolicyPreferences()
                guard let self, version == self.policyGeneration else { return }
                self.applyPolicy(snapshot ?? CorePolicySnapshot(conditionalPasskeyUpgradeEnabled: false, copyCodeAfterFill: false))
                self.errorMessage = error.localizedDescription
            }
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
            committedPolicyVersion = try await core.corePolicyPreferences().version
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
            committedPolicyVersion = try await core.corePolicyPreferences().version
            return status
        } catch {
            errorMessage = error.localizedDescription
            throw error
        }
    }

    // MARK: - Monotonic Per-Account Session Timeout (ContinuousClock)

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

    public func timeoutDeadline(
        from now: ContinuousClock.Instant,
        policy: AutoLockPolicy? = nil
    ) -> ContinuousClock.Instant? {
        guard let duration = timeoutDuration(for: policy) else {
            return nil
        }
        return now.advanced(by: duration)
    }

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

    public func timeoutDeadline(for accountID: String) -> ContinuousClock.Instant? {
        timeoutDeadlines[accountID]
    }

    public func isSessionExpired(
        for accountID: String,
        at now: ContinuousClock.Instant = ContinuousClock().now
    ) -> Bool {
        guard timeoutDuration() != nil, let deadline = timeoutDeadlines[accountID] else {
            return false
        }
        return now >= deadline
    }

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

    public func shouldLock(for event: AutoLockSystemEvent) -> Bool {
        effectiveTimeoutAction(for: event) != nil
    }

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

    // MARK: - Transient Session State Cleanup

    /// Purges transient account-scoped session state across composed sub-models on lock,
    /// sign-out, or account switch.
    public func clearTransientSessionState() {
        deviceApprovals.clear()
        accountSecurity.clear()
        errorMessage = nil
    }

    // MARK: - Delegated Account Security, 2FA, Homelab, and Device Approvals

    @discardableResult
    public func changeMasterPassword(
        accountID: String,
        currentPassword: String,
        newPassword: String,
        hint: String?
    ) async throws -> AccountCredentialChangeResult {
        try await accountSecurity.changeMasterPassword(
            accountID: accountID,
            currentPassword: currentPassword,
            newPassword: newPassword,
            hint: hint
        )
    }

    @discardableResult
    public func changeKDF(
        accountID: String,
        masterPassword: String,
        newParameters: KdfParameters
    ) async throws -> AccountCredentialChangeResult {
        try await accountSecurity.changeKDF(
            accountID: accountID,
            masterPassword: masterPassword,
            newParameters: newParameters
        )
    }

    public func clearTwoFactorSecrets() {
        accountSecurity.clearTwoFactorSecrets()
    }

    public func clearRecoveryCode() {
        accountSecurity.clearRecoveryCode()
    }

    public func loadTwoFactorProviders(accountID: String) async {
        await accountSecurity.loadTwoFactorProviders(accountID: accountID)
    }

    @discardableResult
    public func beginAuthenticatorTwoFactorSetup(
        accountID: String,
        masterPassword: String
    ) async throws -> AuthenticatorTwoFactorSetup {
        try await accountSecurity.beginAuthenticatorTwoFactorSetup(
            accountID: accountID,
            masterPassword: masterPassword
        )
    }

    public func enableAuthenticatorTwoFactor(
        accountID: String,
        masterPassword: String,
        verificationCode: String
    ) async throws {
        try await accountSecurity.enableAuthenticatorTwoFactor(
            accountID: accountID,
            masterPassword: masterPassword,
            verificationCode: verificationCode
        )
    }

    public func disableTwoFactorProvider(
        accountID: String,
        provider: TwoFactorProvider,
        masterPassword: String
    ) async throws {
        try await accountSecurity.disableTwoFactorProvider(
            accountID: accountID,
            provider: provider,
            masterPassword: masterPassword
        )
    }

    @discardableResult
    public func loadTwoFactorRecoveryCode(
        accountID: String,
        masterPassword: String
    ) async throws -> String {
        try await accountSecurity.loadTwoFactorRecoveryCode(
            accountID: accountID,
            masterPassword: masterPassword
        )
    }

    public func loadHomelabConfig(accountID: String) async {
        await homelab.loadHomelabConfig(accountID: accountID)
    }

    @discardableResult
    public func updateHomelabConfig(
        accountID: String,
        patch: HomelabNetworkConfigPatch
    ) async throws -> HomelabNetworkConfig {
        try await homelab.updateHomelabConfig(accountID: accountID, patch: patch)
    }

    public func loadPendingDeviceApprovals(accountID: String) async {
        errorMessage = nil
        await deviceApprovals.loadPendingDeviceApprovals(accountID: accountID)
        if let approvalError = deviceApprovals.errorMessage {
            errorMessage = approvalError
        }
    }

    public func respondToDeviceApproval(
        accountID: String,
        requestID: String,
        approve: Bool,
        expectedFingerprintPhrase: String? = nil
    ) async throws {
        errorMessage = nil
        do {
            try await deviceApprovals.respondToDeviceApproval(
                accountID: accountID,
                requestID: requestID,
                approve: approve,
                expectedFingerprintPhrase: expectedFingerprintPhrase
            )
        } catch {
            errorMessage = deviceApprovals.errorMessage ?? error.localizedDescription
            throw error
        }
    }

    // MARK: - Private Helpers

    private func persistAutoLockPolicy() {
        if let data = try? JSONEncoder().encode(autoLockPolicy) {
            if let json = String(data: data, encoding: .utf8) {
                syncCorePolicyIfNeeded(CorePolicyPatch(autoLockPolicyJSON: json))
            }
        }
    }
}
