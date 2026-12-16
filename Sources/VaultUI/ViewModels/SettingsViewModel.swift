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
        CorePolicySnapshot.minutes(for: self)
    }

    init(minutes: Int) {
        self = minutes <= 0 ? .never : .minutes(minutes)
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

/// Application preferences and security/AutoFill/SSH toggles backed directly by `VaultStore.policy`
/// (zero duplicated core policy state) plus device-local UI preferences.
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

    // Core policy properties projected directly from `store.policy` (single source of truth).
    public var autoLockPolicy: AutoLockPolicy {
        get { store.policy.autoLockPolicy }
        set {
            guard newValue != store.policy.autoLockPolicy else { return }
            applyAndPersistCorePatch(CorePolicyPatch(autoLockPolicy: newValue))
        }
    }

    public var clipboardLifetime: ClipboardLifetime {
        get { ClipboardLifetime(seconds: store.policy.clipboardClearSeconds) }
        set {
            guard newValue.rawValue != store.policy.clipboardClearSeconds else { return }
            preferences.set(newValue.rawValue, forKey: OpenVaultConstants.Preference.clipboardTimeout)
            applyAndPersistCorePatch(CorePolicyPatch(clipboardClearSeconds: newValue.rawValue))
        }
    }

    public var lockOnSleepOrScreenLock: Bool {
        get { store.policy.lockOnSleep || store.policy.lockOnScreenLock }
        set {
            guard newValue != lockOnSleepOrScreenLock else { return }
            applyAndPersistCorePatch(CorePolicyPatch(lockOnSleep: newValue, lockOnScreenLock: newValue))
        }
    }

    public var sshApprovalPolicy: SSHApprovalPolicyPreference {
        get { store.policy.sshApprovalPolicy }
        set {
            guard newValue != store.policy.sshApprovalPolicy else { return }
            applyAndPersistCorePatch(CorePolicyPatch(sshApprovalPolicy: newValue))
        }
    }

    public var appearance: AppAppearance {
        get { AppAppearance(coreMode: store.policy.appearanceMode) }
        set {
            guard newValue.coreMode != store.policy.appearanceMode else { return }
            applyAndPersistCorePatch(CorePolicyPatch(appearanceMode: newValue.coreMode))
        }
    }

    // Device-local UI preferences persisted via `PreferencesStoring`.
    public var timeoutAction: TimeoutAction {
        didSet {
            if oldValue != timeoutAction {
                preferences.set(timeoutAction.rawValue, forKey: Self.timeoutActionKey)
            }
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

        self.timeoutAction = preferences.string(forKey: Self.timeoutActionKey).flatMap(TimeoutAction.init(rawValue:)) ?? .lock
        self.copyCodeAfterFill = preferences.object(forKey: Self.copyCodeAfterFillKey) as? Bool ?? true
        self.autoFillConditionalPasskeyUpgrade = preferences.object(forKey: Self.conditionalPasskeyUpgradeKey) as? Bool ?? true
        self.language = preferences.string(forKey: Self.languageKey).flatMap(AppLanguage.init(rawValue:)) ?? .system
        self.showUsernamesInList = preferences.object(forKey: Self.showUsernamesInListKey) as? Bool ?? true
        self.showInMenuBar = preferences.object(forKey: Self.showInMenuBarKey) as? Bool ?? true

        publishAutoFillProviderPolicy()
        preferences.set(clipboardLifetime.rawValue, forKey: OpenVaultConstants.Preference.clipboardTimeout)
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
        store.applyOptimisticPolicyPatch(
            CorePolicyPatch(
                autoLockPolicy: policy.autoLockPolicy,
                lockOnSleep: policy.lockOnSleep,
                lockOnScreenLock: policy.lockOnScreenLock,
                clipboardClearSeconds: policy.clipboardClearSeconds,
                appearanceMode: policy.appearanceMode,
                syncIntervalSeconds: policy.syncIntervalSeconds,
                sshAgentEnabled: policy.sshAgentEnabled,
                sshApprovalPolicy: policy.sshApprovalPolicy
            )
        )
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

    private func applyAndPersistCorePatch(_ patch: CorePolicyPatch) {
        store.applyOptimisticPolicyPatch(patch)
        Task { [weak self] in
            guard let self else { return }
            _ = try? await self.session.updatePolicy(patch)
        }
    }
}
