import Foundation
import Observation
import VaultCoreAPI
import VaultPrimitives

public extension AppLanguage {
    /// Explicit `Locale` override for SwiftUI views and localized resources, or `nil` for system default.
    var localeOverride: Locale? {
        switch self {
        case .system:
            return nil
        case .english:
            return Locale(identifier: "en")
        case .simplifiedChinese:
            return Locale(identifier: "zh-Hans")
        }
    }
}

/// Shared `@MainActor @Observable` host lifecycle coordinator composed by both macOS (`MacAppState`)
/// and iOS (`IOSCompositionRoot`).
///
/// Unifies generation-deduplicated auto-sync, AutoFill inbox draining and non-sensitive lock-safe
/// prompt messaging, and monotonic auto-lock timeout evaluation/enforcement using only `VaultCoreAPI`.
@MainActor
@Observable
public final class HostSessionCoordinator {
    public let sessionModel: AppSessionViewModel
    public let settingsModel: SettingsViewModel
    public let syncModel: SyncStatusViewModel

    @ObservationIgnored private var autoSyncTask: Task<Void, Never>?
    @ObservationIgnored private var lastAutoSyncedGeneration: UUID?

    public init(
        sessionModel: AppSessionViewModel,
        settingsModel: SettingsViewModel,
        syncModel: SyncStatusViewModel
    ) {
        self.sessionModel = sessionModel
        self.settingsModel = settingsModel
        self.syncModel = syncModel
    }

    // MARK: - Pending AutoFill Status & Prompt

    public var pendingAutoFillStatus: PendingAutoFillHandoffStatus {
        syncModel.pendingAutoFillStatus
    }

    public var isAutoFillStatusIndeterminate: Bool {
        syncModel.isAutoFillStatusIndeterminate
    }

    public var pendingAutoFillSaveCount: Int {
        syncModel.pendingAutoFillStatus.pendingEventCount
    }

    /// Truthful, non-sensitive next-action prompt for staged AutoFill saves (safe while locked).
    public func pendingAutoFillPromptMessage(locale: Locale? = nil) -> String? {
        if syncModel.isAutoFillStatusIndeterminate {
            return localizedString(
                "Unable to verify staged AutoFill saves. Open and unlock to review.",
                locale: locale
            )
        }
        if syncModel.pendingAutoFillStatus.hasPendingEvents {
            if case .unlocked = sessionModel.phase {
                return localizedString(
                    "Saved by AutoFill on this device. Importing into your vault.",
                    locale: locale
                )
            }
            return localizedString("Open and unlock to finish saving.", locale: locale)
        }
        if syncModel.pendingAutoFillStatus.hasQuarantinedEvents {
            return localizedString("Staged AutoFill data needs attention.", locale: locale)
        }
        return nil
    }

    /// Refreshes non-sensitive AutoFill inbox file counts without requiring unlock.
    @discardableResult
    public func refreshPendingAutoFillStatus(
        for accountID: String,
        isAccountLocked: Bool
    ) async -> PendingAutoFillHandoffStatus? {
        await syncModel.refreshPendingAutoFillHandoffs(
            accountID: accountID,
            isAccountLocked: isAccountLocked
        )
    }

    /// Best-effort drain of AutoFill-staged handoffs for an unlocked account.
    /// Returns `(drainedCount, didFail)` so platform shells can log or present toasts.
    @discardableResult
    public func drainAutoFillHandoffsIfUnlocked(
        accountID: String,
        queueSyncAfterImport: Bool = true
    ) async -> (drainedCount: Int, didFail: Bool) {
        guard case .unlocked(let active) = sessionModel.phase,
              active.id == accountID else {
            return (0, false)
        }
        do {
            let count = try await syncModel.drainPasskeyHandoffs(
                accountID: accountID,
                queueSyncAfterImport: queueSyncAfterImport
            )
            return (count, false)
        } catch {
            return (0, true)
        }
    }

    // MARK: - Generation-Deduplicated Auto-Sync

    /// Schedules at most one best-effort vault sync per unlocked session `generation`.
    public func scheduleAutoSyncIfNeeded(
        for account: AccountInfo,
        generation: UUID,
        drainBeforeSync: Bool = true,
        drainAfterSync: Bool = false,
        onCompleted: (@MainActor (SyncOutcome?) async -> Void)? = nil
    ) {
        guard lastAutoSyncedGeneration != generation else { return }
        lastAutoSyncedGeneration = generation
        autoSyncTask?.cancel()

        let forceFullSync = (account.lastSyncedAt == nil)
        let accountID = account.id
        autoSyncTask = Task { @MainActor [weak self] in
            guard let self else { return }
            if drainBeforeSync {
                _ = await self.drainAutoFillHandoffsIfUnlocked(
                    accountID: accountID,
                    queueSyncAfterImport: false
                )
                guard !Task.isCancelled else { return }
            }
            let outcome = await self.syncModel.syncIfNeeded(
                accountID: accountID,
                forceFullSync: forceFullSync
            )
            guard !Task.isCancelled else { return }
            if drainAfterSync {
                _ = await self.drainAutoFillHandoffsIfUnlocked(
                    accountID: accountID,
                    queueSyncAfterImport: true
                )
                guard !Task.isCancelled else { return }
            }
            await onCompleted?(outcome)
        }
    }

    public func cancelAutoSync() {
        autoSyncTask?.cancel()
        autoSyncTask = nil
        lastAutoSyncedGeneration = nil
    }

    // MARK: - Monotonic Auto-Lock Evaluation & Enforcement

    /// Evaluates whether `accountID`'s unlocked session has expired given an optional
    /// background/sleep entry instant and monotonic current time `now`.
    public func shouldExpireUnlockedSession(
        accountID: String,
        backgroundEnteredAt: ContinuousClock.Instant?,
        now: ContinuousClock.Instant
    ) -> Bool {
        if backgroundEnteredAt != nil, settingsModel.shouldTriggerTimeout(for: .background) {
            return true
        }
        if let limit = settingsModel.timeoutDuration(), let enteredAt = backgroundEnteredAt {
            if enteredAt.duration(to: now) >= limit {
                return true
            }
        }
        if settingsModel.autoLockPolicy != .immediately || backgroundEnteredAt != nil {
            if settingsModel.isSessionExpired(for: accountID, at: now) {
                return true
            }
        }
        return false
    }

    /// Executes the configured (or explicit) timeout action (`.lock` or `.signOut`) after
    /// clearing tracked timeout deadlines and running the platform shell's pre-action hook.
    public func enforceTimeoutAction(
        for accountID: String,
        action: TimeoutAction? = nil,
        clearAllTimeouts: Bool = true,
        onBeforeAction: (@MainActor () -> Void)? = nil
    ) async {
        let resolvedAction = action ?? settingsModel.timeoutAction
        if clearAllTimeouts {
            settingsModel.clearAllTimeouts()
        } else {
            settingsModel.clearTimeout(for: accountID)
        }
        onBeforeAction?()

        switch resolvedAction {
        case .lock:
            await sessionModel.lockAll()
        case .signOut:
            await sessionModel.signOut(accountID: accountID)
        }
    }

    private func localizedString(_ key: String, locale: Locale?) -> String {
        if let locale {
            var resource = LocalizedStringResource(String.LocalizationValue(key), bundle: .atURL(Bundle.module.bundleURL))
            resource.locale = locale
            return String(localized: resource)
        }
        return String(localized: String.LocalizationValue(key), bundle: .module)
    }
}
