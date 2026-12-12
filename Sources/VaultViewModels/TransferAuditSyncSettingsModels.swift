import Foundation
import Observation
import VaultCoreAPI
import VaultProtocol

// MARK: - Transfer

/// Vault import and master-password-gated export ViewModel.
@MainActor
@Observable
public final class TransferViewModel {
    public var selectedImportFormat: TransferImportFormat = .bitwardenJSON
    public var importPassword: String = ""
    public var destinationFolderID: String?
    public private(set) var isImporting: Bool = false
    public private(set) var lastImportResult: TransferImportSummary?

    public var selectedExportFormat: TransferExportFormat = .bitwardenJSON
    public var exportMasterPassword: String = ""
    public var exportEncryptionPassword: String = ""
    public private(set) var isExporting: Bool = false
    public private(set) var lastExportPayload: TransferExportPayload?

    public var errorMessage: String?

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Imports vault items from raw file `data` using `selectedImportFormat`.
    /// Clears `importPassword` immediately before suspension.
    @discardableResult
    public func importVault(accountID: String, data: Data) async throws -> TransferImportSummary {
        let capturedPassword = importPassword
        importPassword = ""
        errorMessage = nil

        if selectedImportFormat == .bitwardenEncryptedJSON && capturedPassword.isEmpty {
            let error = VaultCoreError.transfer("A non-empty password is required for encrypted transfers.")
            errorMessage = error.localizedDescription
            throw error
        }

        let opGeneration = generation
        isImporting = true
        defer {
            if generation == opGeneration {
                isImporting = false
            }
        }

        do {
            let result = try await core.importVault(
                accountID: accountID,
                data: data,
                format: selectedImportFormat,
                password: capturedPassword.isEmpty ? nil : capturedPassword,
                destinationFolderID: destinationFolderID
            )
            if generation == opGeneration {
                lastImportResult = result
            }
            return result
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Exports the vault after verifying the master password.
    /// Clears both `exportMasterPassword` and `exportEncryptionPassword` before suspension.
    @discardableResult
    public func exportVault(accountID: String) async throws -> TransferExportPayload {
        let capturedMasterPassword = exportMasterPassword
        let capturedExportPassword = exportEncryptionPassword
        exportMasterPassword = ""
        exportEncryptionPassword = ""
        errorMessage = nil

        guard !capturedMasterPassword.isEmpty else {
            let error = VaultCoreError.invalidInput("Master password is required to export the vault.")
            errorMessage = error.localizedDescription
            throw error
        }
        if selectedExportFormat == .bitwardenEncryptedJSON && capturedExportPassword.isEmpty {
            let error = VaultCoreError.transfer("A non-empty password is required for encrypted transfers.")
            errorMessage = error.localizedDescription
            throw error
        }

        let opGeneration = generation
        isExporting = true
        defer {
            if generation == opGeneration {
                isExporting = false
            }
        }

        do {
            let payload = try await core.exportVault(
                accountID: accountID,
                masterPassword: capturedMasterPassword,
                format: selectedExportFormat,
                exportPassword: capturedExportPassword.isEmpty ? nil : capturedExportPassword
            )
            guard generation == opGeneration else {
                throw VaultCoreError.locked
            }
            lastExportPayload = payload
            return payload
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Releases the in-memory export payload bytes once saved to disk.
    public func clearExportPayload() {
        lastExportPayload = nil
    }

    public func clear() {
        generation &+= 1
        importPassword = ""
        exportMasterPassword = ""
        exportEncryptionPassword = ""
        destinationFolderID = nil
        isImporting = false
        isExporting = false
        lastImportResult = nil
        lastExportPayload = nil
        errorMessage = nil
    }
}

// MARK: - Audit

/// Offline vault security health & legacy cipher-key upgrade ViewModel.
@MainActor
@Observable
public final class AuditViewModel {
    public private(set) var report: VaultHealthReport?
    public private(set) var auditedAccountID: String?
    public private(set) var lastUpgradeSummary: CipherKeyUpgradeSummary?
    public private(set) var isAnalyzing: Bool = false
    public private(set) var isUpgradingKeys: Bool = false
    public var errorMessage: String?

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Runs offline vault health diagnostics for `accountID`.
    @discardableResult
    public func runAudit(accountID: String) async -> VaultHealthReport? {
        let opGeneration = generation
        isAnalyzing = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isAnalyzing = false
            }
        }

        do {
            let generated = try await core.healthReport(accountID: accountID)
            guard generation == opGeneration else {
                return nil
            }
            report = generated
            auditedAccountID = accountID
            return generated
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            return nil
        }
    }

    /// Upgrades legacy user-keyed ciphers to per-item keys and refreshes the health report.
    @discardableResult
    public func upgradeLegacyCipherKeys(accountID: String) async throws -> CipherKeyUpgradeSummary {
        let opGeneration = generation
        isUpgradingKeys = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isUpgradingKeys = false
            }
        }

        do {
            let summary = try await core.upgradeLegacyCipherKeys(accountID: accountID)
            guard generation == opGeneration else {
                return summary
            }
            lastUpgradeSummary = summary
            if report != nil {
                let refreshed = try? await core.healthReport(accountID: accountID)
                if generation == opGeneration {
                    report = refreshed
                    auditedAccountID = refreshed == nil ? nil : accountID
                }
            }
            return summary
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    public func clear() {
        generation &+= 1
        report = nil
        auditedAccountID = nil
        lastUpgradeSummary = nil
        isAnalyzing = false
        isUpgradingKeys = false
        errorMessage = nil
    }
}

// MARK: - Sync & Outbox Status

/// Synchronization, pending outbox inspection/conflict resolution, and passkey handoff ViewModel.
@MainActor
@Observable
public final class SyncStatusViewModel {
    public private(set) var isSyncing: Bool = false
    public private(set) var lastOutcome: SyncOutcome?
    public private(set) var lastSyncedAt: Date?
    public private(set) var pendingOutbox: [OutboxRow] = []
    public private(set) var isResolvingOutbox: Bool = false
    public private(set) var isDrainingPasskeys: Bool = false
    public private(set) var lastDrainedPasskeyCount: Int = 0
    public var errorMessage: String?

    public var conflictedOutbox: [OutboxRow] {
        pendingOutbox.filter { $0.issue != nil }
    }

    public var hasOutboxIssues: Bool {
        !conflictedOutbox.isEmpty
    }

    private let core: any VaultCoreServicing
    private var generation: UInt64 = 0

    public init(core: any VaultCoreServicing) {
        self.core = core
    }

    /// Triggers a vault sync (incremental by default, or full when `forceFullSync` is `true`).
    @discardableResult
    public func sync(accountID: String, forceFullSync: Bool = false) async throws -> SyncOutcome {
        let opGeneration = generation
        isSyncing = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isSyncing = false
            }
        }

        do {
            let outcome = try await core.sync(accountID: accountID, forceFullSync: forceFullSync)
            guard generation == opGeneration else {
                return outcome
            }
            lastOutcome = outcome
            lastSyncedAt = Date()
            await loadOutbox(accountID: accountID)
            return outcome
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Best-effort automatic vault sync that skips overlapping in-flight syncs.
    @discardableResult
    public func syncIfNeeded(accountID: String, forceFullSync: Bool = false) async -> SyncOutcome? {
        guard !isSyncing else { return nil }
        return try? await sync(accountID: accountID, forceFullSync: forceFullSync)
    }

    /// Loads pending and conflicted outbox rows for `accountID`.
    public func loadOutbox(accountID: String) async {
        let opGeneration = generation
        do {
            let rows = try await core.pendingOutbox(accountID: accountID)
            if generation == opGeneration {
                pendingOutbox = rows
            }
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
        }
    }

    /// Resolves a conflicted outbox row using `.useServer` or `.keepLocalCopy`.
    public func resolveOutboxIssue(
        accountID: String,
        outboxID: Int64,
        action: OutboxResolutionAction
    ) async throws {
        let opGeneration = generation
        isResolvingOutbox = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isResolvingOutbox = false
            }
        }

        do {
            try await core.resolveOutboxIssue(
                accountID: accountID,
                outboxID: outboxID,
                action: action
            )
            let rows = try await core.pendingOutbox(accountID: accountID)
            if generation == opGeneration {
                pendingOutbox = rows
            }
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    /// Drains any pending AutoFill passkey registration handoffs into the vault.
    @discardableResult
    public func drainPasskeyHandoffs(accountID: String) async throws -> Int {
        let opGeneration = generation
        isDrainingPasskeys = true
        errorMessage = nil
        defer {
            if generation == opGeneration {
                isDrainingPasskeys = false
            }
        }

        do {
            let count = try await core.drainPasskeyHandoffs(accountID: accountID)
            if generation == opGeneration {
                lastDrainedPasskeyCount = count
            }
            return count
        } catch {
            if generation == opGeneration {
                errorMessage = error.localizedDescription
            }
            throw error
        }
    }

    public func clear() {
        generation &+= 1
        isSyncing = false
        lastOutcome = nil
        lastSyncedAt = nil
        pendingOutbox = []
        isResolvingOutbox = false
        isDrainingPasskeys = false
        lastDrainedPasskeyCount = 0
        errorMessage = nil
    }
}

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

    public var customIdentityURL: String {
        didSet {
            if oldValue != customIdentityURL {
                let trimmed = customIdentityURL.trimmingCharacters(in: .whitespacesAndNewlines)
                if trimmed.isEmpty {
                    defaults.removeObject(forKey: OpenVaultConstants.Preference.customIdentityURL)
                } else {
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
                } else {
                    defaults.set(trimmed, forKey: OpenVaultConstants.Preference.customAPIURL)
                }
            }
        }
    }

    public private(set) var biometricEnabled: Bool = false
    public private(set) var sshAgentStatus: SSHAgentStatus?
    public private(set) var isUpdatingBiometrics: Bool = false
    public private(set) var isUpdatingSSHAgent: Bool = false
    public var errorMessage: String?

    private let core: any VaultCoreServicing
    private let defaults: UserDefaults
    private var timeoutDeadlines: [String: ContinuousClock.Instant] = [:]
    private var isHydratingCorePolicy: Bool = false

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
            self.showWebsiteIcons = true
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
        if shouldTriggerTimeout(for: event) {
            return true
        }
        if lockOnSleepOrScreenLock && (event == .sleep || event == .screenLock) {
            return true
        }
        return false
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
        }
    }
}
