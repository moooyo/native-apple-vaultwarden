import Foundation
import Observation
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives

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
        self = ClipboardLifetime(rawValue: seconds) ?? .thirtySeconds
    }
}

public extension AutoLockPolicy {
    var minutesValue: Int {
        switch self {
        case .immediately: return 0
        case .minutes(let m), .onSystemIdle(let m): return max(1, m)
        case .onSleep, .onScreenLock, .onRestart, .never: return 0
        }
    }

    init(minutes: Int) {
        if minutes <= 0 {
            self = .never
        } else {
            self = .minutes(minutes)
        }
    }
}

public typealias SSHApprovalPolicy = SSHApprovalPolicyPreference

public enum AppLanguage: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case system
    case english = "en"
    case simplifiedChinese = "zh-Hans"

    public var localeOverride: Locale? {
        switch self {
        case .system: return nil
        case .english: return Locale(identifier: "en")
        case .simplifiedChinese: return Locale(identifier: "zh-Hans")
        }
    }
}

public enum AppAppearance: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case system
    case light
    case dark

    public var coreMode: VaultAppearanceMode {
        switch self {
        case .system: return .system
        case .light: return .light
        case .dark: return .dark
        }
    }

    public init(coreMode: VaultAppearanceMode) {
        switch coreMode {
        case .system: self = .system
        case .light: self = .light
        case .dark: self = .dark
        }
    }
}

public enum AutoLockSystemEvent: Sendable, Equatable, Hashable {
    case background
    case sleep
    case screenLock
    case restart
}

/// Application preferences, security/AutoFill/SSH toggles backed directly by `VaultStore` & `VaultSession`.
@MainActor
@Observable
public final class SettingsViewModel {
    private static let showUsernamesInListKey = "openvault.privacy.showUsernamesInList"
    private static let showInMenuBarKey = "openvault.macos.showInMenuBar"
    private static let languageKey = "openvault.appearance.language"
    private static let timeoutActionKey = "openvault.security.timeoutAction"
    private static let copyCodeAfterFillKey = "openvault.autofill.copyCodeAfterFill"
    private static let conditionalPasskeyUpgradeKey = "openvault.autofill.conditionalPasskeyUpgrade"

    public let store: VaultStore
    public var session: VaultSession { store.session }
    public let homelab: HomelabNetworkViewModel

    public var autoLockPolicy: AutoLockPolicy {
        didSet {
            guard oldValue != autoLockPolicy, !isApplyingPolicy else { return }
            persistCorePatch(CorePolicyPatch(autoLockPolicy: autoLockPolicy))
        }
    }

    public var timeoutAction: TimeoutAction {
        didSet {
            if oldValue != timeoutAction {
                preferences.set(timeoutAction.rawValue, forKey: Self.timeoutActionKey)
            }
        }
    }

    public var clipboardLifetime: ClipboardLifetime {
        didSet {
            guard oldValue != clipboardLifetime, !isApplyingPolicy else { return }
            preferences.set(clipboardLifetime.rawValue, forKey: OpenVaultConstants.Preference.clipboardTimeout)
            persistCorePatch(CorePolicyPatch(clipboardClearSeconds: clipboardLifetime.rawValue))
        }
    }

    public var lockOnSleepOrScreenLock: Bool {
        didSet {
            guard oldValue != lockOnSleepOrScreenLock, !isApplyingPolicy else { return }
            persistCorePatch(CorePolicyPatch(lockOnSleep: lockOnSleepOrScreenLock, lockOnScreenLock: lockOnSleepOrScreenLock))
        }
    }

    public var copyCodeAfterFill: Bool {
        didSet {
            if oldValue != copyCodeAfterFill {
                preferences.set(copyCodeAfterFill, forKey: Self.copyCodeAfterFillKey)
                publishAutoFillProviderPolicy()
            }
        }
    }

    public var autoFillConditionalPasskeyUpgrade: Bool {
        didSet {
            if oldValue != autoFillConditionalPasskeyUpgrade {
                preferences.set(autoFillConditionalPasskeyUpgrade, forKey: Self.conditionalPasskeyUpgradeKey)
                publishAutoFillProviderPolicy()
            }
        }
    }

    public var sshApprovalPolicy: SSHApprovalPolicyPreference {
        didSet {
            guard oldValue != sshApprovalPolicy, !isApplyingPolicy else { return }
            persistCorePatch(CorePolicyPatch(sshApprovalPolicy: sshApprovalPolicy))
        }
    }

    public var appearance: AppAppearance {
        didSet {
            guard oldValue != appearance, !isApplyingPolicy else { return }
            persistCorePatch(CorePolicyPatch(appearanceMode: appearance.coreMode))
        }
    }

    public var language: AppLanguage {
        didSet {
            if oldValue != language {
                preferences.set(language.rawValue, forKey: Self.languageKey)
            }
        }
    }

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

    public var customIdentityURL: String {
        get { homelab.identityURL }
        set {
            homelab.identityURL = newValue
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                preferences.removeObject(forKey: OpenVaultConstants.Preference.customIdentityURL)
            } else {
                preferences.set(trimmed, forKey: OpenVaultConstants.Preference.customIdentityURL)
            }
        }
    }

    public var customAPIURL: String {
        get { homelab.apiURL }
        set {
            homelab.apiURL = newValue
            let trimmed = newValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if trimmed.isEmpty {
                preferences.removeObject(forKey: OpenVaultConstants.Preference.customAPIURL)
            } else {
                preferences.set(trimmed, forKey: OpenVaultConstants.Preference.customAPIURL)
            }
        }
    }

    public var biometricEnabled: Bool {
        store.activeAccount?.biometricUnlockEnabled ?? false
    }

    public var autoFillIndependentBiometric: Bool {
        store.activeAccount?.autoFillAccessMode == .independentBiometric
    }

    public var sshAgentStatus: SSHAgentStatus {
        store.sshAgentStatus
    }

    public private(set) var isUpdatingBiometrics: Bool = false
    public private(set) var isUpdatingAutoFillAccessMode: Bool = false
    public private(set) var isUpdatingSSHAgent: Bool = false
    public var errorMessage: String?

    @ObservationIgnored private let preferences: any PreferencesStoring
    @ObservationIgnored private var isApplyingPolicy = false
    @ObservationIgnored private var providerPolicyRevision: UInt64 = 0

    public init(
        store: VaultStore,
        preferences: any PreferencesStoring = UserDefaultsPreferencesStore()
    ) {
        self.store = store
        self.preferences = preferences
        self.homelab = HomelabNetworkViewModel(session: store.session)
        self.homelab.identityURL = preferences.string(forKey: OpenVaultConstants.Preference.customIdentityURL) ?? ""
        self.homelab.apiURL = preferences.string(forKey: OpenVaultConstants.Preference.customAPIURL) ?? ""

        let p = store.policy
        self.autoLockPolicy = p.autoLockPolicy
        self.timeoutAction = preferences.string(forKey: Self.timeoutActionKey).flatMap(TimeoutAction.init(rawValue:)) ?? .lock
        self.clipboardLifetime = ClipboardLifetime(seconds: p.clipboardClearSeconds)
        self.lockOnSleepOrScreenLock = p.lockOnSleep || p.lockOnScreenLock
        self.copyCodeAfterFill = preferences.object(forKey: Self.copyCodeAfterFillKey) as? Bool ?? true
        self.autoFillConditionalPasskeyUpgrade = preferences.object(forKey: Self.conditionalPasskeyUpgradeKey) as? Bool ?? true
        self.sshApprovalPolicy = p.sshApprovalPolicy
        self.appearance = AppAppearance(coreMode: p.appearanceMode)
        self.language = preferences.string(forKey: Self.languageKey).flatMap(AppLanguage.init(rawValue:)) ?? .system
        self.showUsernamesInList = preferences.object(forKey: Self.showUsernamesInListKey) as? Bool ?? true
        self.showInMenuBar = preferences.object(forKey: Self.showInMenuBarKey) as? Bool ?? true

        publishAutoFillProviderPolicy()
        preferences.set(self.clipboardLifetime.rawValue, forKey: OpenVaultConstants.Preference.clipboardTimeout)
    }

    public func loadFromCore() async {
        let p = await session.policy()
        applyCorePolicy(p)
        if let accountID = store.activeAccountID {
            await homelab.loadHomelabConfig(accountID: accountID)
        }
    }

    public func loadStatus(for account: AccountInfo) async {
        let p = await session.policy()
        applyCorePolicy(p)
        homelab.identityURL = account.identityURL
            ?? preferences.string(forKey: OpenVaultConstants.Preference.customIdentityURL)
            ?? ""
        homelab.apiURL = account.apiURL
            ?? preferences.string(forKey: OpenVaultConstants.Preference.customAPIURL)
            ?? ""
        await homelab.loadHomelabConfig(accountID: account.id)
    }

    public func clearTransientSessionState() {
        homelab.resetLoadedConfig()
        errorMessage = nil
    }

    public func applyCorePolicy(_ policy: CorePolicySnapshot) {
        isApplyingPolicy = true
        defer { isApplyingPolicy = false }
        autoLockPolicy = policy.autoLockPolicy
        clipboardLifetime = ClipboardLifetime(seconds: policy.clipboardClearSeconds)
        lockOnSleepOrScreenLock = policy.lockOnSleep || policy.lockOnScreenLock
        sshApprovalPolicy = policy.sshApprovalPolicy
        appearance = AppAppearance(coreMode: policy.appearanceMode)
        preferences.set(clipboardLifetime.rawValue, forKey: OpenVaultConstants.Preference.clipboardTimeout)
        publishAutoFillProviderPolicy()
    }

    @discardableResult
    public func setBiometricEnabled(_ enabled: Bool) async throws -> AccountInfo {
        isUpdatingBiometrics = true
        defer { isUpdatingBiometrics = false }
        do {
            let updated = try await session.setBiometricUnlock(enabled: enabled)
            await store.refreshAll()
            errorMessage = nil
            return updated
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    @discardableResult
    public func setAutoFillIndependentBiometric(_ enabled: Bool) async throws -> AccountInfo {
        isUpdatingAutoFillAccessMode = true
        defer { isUpdatingAutoFillAccessMode = false }
        let mode: AutoFillAccessMode = enabled ? .independentBiometric : .activeAppSession
        do {
            let updated = try await session.configureAutoFillAccess(mode: mode)
            await store.refreshAll()
            errorMessage = nil
            return updated
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    @discardableResult
    public func setSSHAgentEnabled(_ enabled: Bool) async throws -> SSHAgentStatus {
        isUpdatingSSHAgent = true
        defer { isUpdatingSSHAgent = false }
        do {
            let status = try await session.setSSHAgentEnabled(enabled)
            errorMessage = nil
            return status
        } catch {
            let mapped = VaultCoreError.map(error)
            errorMessage = mapped.localizedDescription
            throw mapped
        }
    }

    public func clearSSHApprovals() async {
        await session.clearSSHApprovals()
    }

    public static func isValidCustomEndpointURL(_ raw: String) -> Bool {
        HomelabNetworkViewModel.isValidCustomEndpointURL(raw)
    }

    private func publishAutoFillProviderPolicy() {
        providerPolicyRevision &+= 1
        if let encoded = try? OpenVaultConstants.Preference.encodeProviderPolicy(
            revision: providerPolicyRevision,
            copyCode: copyCodeAfterFill,
            conditionalUpgrade: autoFillConditionalPasskeyUpgrade
        ) {
            preferences.set(encoded, forKey: OpenVaultConstants.Preference.providerPolicyKey)
        }
    }

    private func persistCorePatch(_ patch: CorePolicyPatch) {
        Task { [weak self] in
            guard let self else { return }
            _ = try? await self.session.updatePolicy(patch)
        }
    }
}
