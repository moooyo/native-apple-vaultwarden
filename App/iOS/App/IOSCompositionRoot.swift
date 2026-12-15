import BackgroundTasks
import Foundation
import Observation
import os
import SwiftUI
import UIKit
import VaultCore
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine
import VaultUI

/// Signed-only composition root for the iOS/iPadOS application shell.
///
/// Composes `HostContainerBootstrap` and `HostSessionCoordinator`, coordinates SQLCipher
/// lifecycle on background entry (`0xdead10cc` prevention), and schedules `BGProcessingTask`
/// AutoFill inbox draining.
@MainActor
@Observable
final class IOSCompositionRoot {
    private static let deviceIdentifierDefaultsKey = "dev.moooyo.openvault.ios.device-identifier"

    // MARK: - Observable State

    private(set) var container: VaultContainer?
    var coreService: (any VaultCoreServicing)? { container }
    private(set) var eventDispatcher: VaultEventDispatcher?
    private(set) var hostCoordinator: HostSessionCoordinator?
    private(set) var sessionModel: AppSessionViewModel?
    private(set) var overviewStore: VaultOverviewStore?
    private(set) var settingsModel: SettingsViewModel?
    private(set) var generatorModel: GeneratorViewModel?
    private(set) var transferModel: TransferViewModel?
    private(set) var syncModel: SyncStatusViewModel?

    private(set) var bootstrapError: String?
    /// Remains `false` while no app scene is active or while SQLCipher reopen
    /// and monotonic auto-lock evaluation are still running on foreground return.
    private(set) var foregroundReady: Bool = false
    /// Non-sensitive account-level counts of staged AutoFill inbox files awaiting host import.
    var pendingAutoFillStatus: PendingAutoFillHandoffStatus {
        hostCoordinator?.pendingAutoFillStatus ?? PendingAutoFillHandoffStatus()
    }
    var isAutoFillStatusIndeterminate: Bool {
        hostCoordinator?.isAutoFillStatusIndeterminate ?? false
    }
    /// True when background handoff drain or post-import sync was deferred (e.g. locked, expired, or offline).
    private(set) var hasDeferredBackgroundHandoffs: Bool = false

    var pendingAutoFillSaveCount: Int {
        hostCoordinator?.pendingAutoFillSaveCount ?? 0
    }

    /// Truthful, non-sensitive next-action prompt for pending AutoFill saves (safe while locked).
    var pendingAutoFillPromptMessage: String? {
        hostCoordinator?.pendingAutoFillPromptMessage()
    }

    // MARK: - Private Lifecycle State

    @ObservationIgnored private let logger = Logger(subsystem: "dev.moooyo.openvault", category: "IOSCompositionRoot")
    @ObservationIgnored private let clock = ContinuousClock()
    private static let activityThrottle: Duration = .seconds(1)
    let clipboard = IOSClipboard()

    @ObservationIgnored private var databaseKeyProvider: DatabaseKeyProvider?
    @ObservationIgnored private var databaseURL: URL?
    @ObservationIgnored private var backgroundEnteredAt: ContinuousClock.Instant?
    @ObservationIgnored private var lastActivityRecordedAt: ContinuousClock.Instant?
    @ObservationIgnored private var isDatabaseSuspended: Bool = false
    @ObservationIgnored private var pendingScreenLockEnforcement: Bool = false
    @ObservationIgnored private var pendingScreenLockSignOutAccountID: String?
    /// Per-window scene phases so multi-window iPad scenes only suspend SQLCipher or
    /// raise the shared foreground gate when ALL windows leave active/foreground state.
    @ObservationIgnored private var scenePhases: [UUID: ScenePhase] = [:]
    @ObservationIgnored private var bootstrapTask: Task<Void, Never>?
    @ObservationIgnored private var lifecycleTask: Task<Void, Never>?
    @ObservationIgnored private var foregroundTimeoutTask: Task<Void, Never>?
    @ObservationIgnored private var phaseTransitionTask: Task<Void, Never>?
    @ObservationIgnored private var eventSubscriptions: [VaultEventSubscription] = []
    @ObservationIgnored private var notificationObservers: [any NSObjectProtocol] = []
    @ObservationIgnored private var hasRegisteredBackgroundInboxTask: Bool = false

    init() {
        HostContainerBootstrap.cleanupTemporaryStagingDirectories()
        registerBackgroundInboxDrainTaskIfNeeded()
        notificationObservers = [
            NotificationCenter.default.addObserver(
                forName: UIApplication.protectedDataWillBecomeUnavailableNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.handleProtectedDataWillBecomeUnavailable()
                }
            },
            NotificationCenter.default.addObserver(
                forName: UITextField.textDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.recordUserActivity()
                }
            },
            NotificationCenter.default.addObserver(
                forName: UITextView.textDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated {
                    self?.recordUserActivity()
                }
            },
        ]
    }

    isolated deinit {
        for subscription in eventSubscriptions {
            subscription.cancel()
        }
        phaseTransitionTask?.cancel()
        foregroundTimeoutTask?.cancel()
        for observer in notificationObservers {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    /// Creates an isolated `IOSPlatformBridge` for an individual `WindowGroup` scene so
    /// file importers and exporters present only in the window that initiated them, while
    /// sharing `clipboard` ownership tracking across all scenes for lock-time cleanup.
    func makeScenePlatformBridge() -> IOSPlatformBridge {
        let bridge = IOSPlatformBridge(clipboard: clipboard)
        bridge.contentGenerationProvider = { [weak self] in
            self?.sessionModel?.contentGeneration ?? UUID()
        }
        return bridge
    }

    private var hasActiveScene: Bool {
        scenePhases.values.contains(.active)
    }

    private var hasForegroundScene: Bool {
        scenePhases.values.contains { $0 == .active || $0 == .inactive }
    }

    // MARK: - Bootstrap

    /// Initializes SQLCipher, Keychain bridge, AutoFill lease, passkey handoff queue,
    /// `VaultContainer`, and all shared ViewModels once. Safe to call repeatedly.
    func bootstrapIfNeeded() async {
        if container != nil {
            return
        }
        if let existingTask = bootstrapTask {
            await existingTask.value
            return
        }

        let task = Task<Void, Never> { @MainActor [weak self] in
            guard let self else { return }
            await self.performBootstrap()
        }
        bootstrapTask = task
        await task.value
        bootstrapTask = nil
    }

    /// Retries bootstrapping after a recoverable startup error.
    func retryBootstrap() async {
        bootstrapError = nil
        await bootstrapIfNeeded()
        if container != nil, hasActiveScene {
            await prepareForeground()
        }
    }

    // MARK: - Scene Phase Coordination (Multi-Window Safe)

    /// Tracks scene phase transitions per iPad/iOS window scene.
    ///
    /// When multiple windows are open side-by-side on iPad, closing or backgrounding one
    /// window must not lock out or suspend SQLCipher underneath another active window.
    func updateScenePhase(_ phase: ScenePhase, for sceneID: UUID) {
        scenePhases[sceneID] = phase

        switch phase {
        case .active:
            if !foregroundReady || isDatabaseSuspended || container == nil {
                enqueuePrepareForeground()
            }
        case .inactive:
            if !hasActiveScene {
                foregroundReady = false
            }
        case .background:
            if !hasActiveScene {
                foregroundReady = false
                if backgroundEnteredAt == nil {
                    backgroundEnteredAt = clock.now
                }
            }
            if !hasForegroundScene {
                enqueueEnterBackground()
            }
        @unknown default:
            if !hasActiveScene {
                foregroundReady = false
                if backgroundEnteredAt == nil {
                    backgroundEnteredAt = clock.now
                }
            }
        }
    }

    /// Removes a discarded/closed window scene from lifecycle tracking and suspends
    /// SQLCipher if no foreground scenes remain.
    func removeScene(_ sceneID: UUID) {
        scenePhases.removeValue(forKey: sceneID)
        if !hasActiveScene {
            foregroundReady = false
            if backgroundEnteredAt == nil {
                backgroundEnteredAt = clock.now
            }
        }
        if !hasForegroundScene {
            enqueueEnterBackground()
        }
    }

    /// Serializes a background transition onto the lifecycle queue.
    private func enqueueEnterBackground() {
        let previous = lifecycleTask
        lifecycleTask = Task { @MainActor [weak self] in
            await previous?.value
            await self?.handleEnterBackground()
        }
    }

    /// Serializes a foreground transition onto the lifecycle queue.
    private func enqueuePrepareForeground() {
        let previous = lifecycleTask
        lifecycleTask = Task { @MainActor [weak self] in
            await previous?.value
            await self?.prepareForeground()
        }
    }

    /// Records the monotonic background timestamp and immediately checkpoints and closes
    /// SQLCipher inside a bounded UIKit background task so iOS never terminates the process
    /// with `0xdead10cc`.
    func handleEnterBackground() async {
        // Guard against a window returning to foreground before this queued task ran.
        guard !hasForegroundScene else {
            return
        }

        foregroundTimeoutTask?.cancel()
        foregroundTimeoutTask = nil
        foregroundReady = false
        if backgroundEnteredAt == nil {
            backgroundEnteredAt = clock.now
        }

        guard let container, !isDatabaseSuspended else {
            return
        }

        let backgroundToken = BackgroundTaskToken()
        backgroundToken.begin(name: "OpenVault.SuspendSQLCipher")
        defer { backgroundToken.end() }

        // If Auto-Lock is set to `.immediately` on background, enforce lock/sign-out BEFORE
        // suspending SQLCipher so `VaultKeyring` is wiped and any `.activeAppSession` AutoFill
        // lease is revoked immediately instead of surviving in the background.
        if let sessionModel,
           let settingsModel,
           case .unlocked(let account) = sessionModel.phase,
           settingsModel.shouldTriggerTimeout(for: .background) {
            await enforceTimeoutAction(
                for: account.id,
                settingsModel: settingsModel,
                sessionModel: sessionModel
            )
        }

        do {
            try await container.suspendForBackground()
            isDatabaseSuspended = true
            logger.notice("Suspended and closed SQLCipher handle for background entry.")
        } catch {
            logger.error(
                "Failed to suspend SQLCipher on background entry: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
            )
        }

        await updateBackgroundHandoffScheduleAfterBackgroundEntry()
    }

    // MARK: - iOS Background Inbox Drain (`BGProcessingTask`)

    private enum BackgroundScheduleDecision {
        case none
        case periodic
        case soon(requiresNetwork: Bool)
        case cancel
    }

    private func registerBackgroundInboxDrainTaskIfNeeded() {
        guard !hasRegisteredBackgroundInboxTask else { return }
        hasRegisteredBackgroundInboxTask = true
        let identifier = OpenVaultConstants.BackgroundTask.inboxSyncIdentifier
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: nil) { [weak self] task in
            guard let processingTask = task as? BGProcessingTask else {
                task.setTaskCompleted(success: false)
                return
            }
            // Install the expiration handler synchronously before hopping to MainActor so
            // early system expiration never races task startup.
            let handle = BackgroundTaskHandle(task: processingTask)
            Task { @MainActor [weak self] in
                guard let self else {
                    handle.complete(success: false)
                    return
                }
                self.enqueueBackgroundInboxDrain(handle)
            }
        }
    }

    private func scheduleBackgroundInboxDrainTask(
        soon: Bool = false,
        requiresNetwork: Bool = false
    ) {
        let request = BGProcessingTaskRequest(
            identifier: OpenVaultConstants.BackgroundTask.inboxSyncIdentifier
        )
        request.requiresNetworkConnectivity = requiresNetwork
        request.requiresExternalPower = false
        request.earliestBeginDate = Date(timeIntervalSinceNow: soon ? 60 : 15 * 60)
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            logger.warning(
                "Failed to schedule background AutoFill inbox task: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
            )
        }
    }

    private func cancelScheduledBackgroundInboxDrainTask() {
        BGTaskScheduler.shared.cancel(
            taskRequestWithIdentifier: OpenVaultConstants.BackgroundTask.inboxSyncIdentifier
        )
    }

    private func updateBackgroundHandoffScheduleAfterBackgroundEntry() async {
        guard let sessionModel else {
            cancelScheduledBackgroundInboxDrainTask()
            return
        }

        switch sessionModel.phase {
        case .unlocked(let account):
            let status = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: false)
            let hasStaged = (status == nil) || (status?.hasPendingEvents ?? false)
            hasDeferredBackgroundHandoffs = hasStaged
            if hasStaged {
                scheduleBackgroundInboxDrainTask(soon: true, requiresNetwork: true)
            } else {
                scheduleBackgroundInboxDrainTask(soon: false, requiresNetwork: false)
            }

        case .locked(let account):
            let status = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: true)
            hasDeferredBackgroundHandoffs = (status == nil) || (status?.hasPendingEvents ?? false)
            // Never wake background execution in a tight loop while VaultKeyring is locked;
            // recovery runs immediately when the user opens and unlocks the host app.
            cancelScheduledBackgroundInboxDrainTask()

        case .signedOut, .loading:
            hasDeferredBackgroundHandoffs = false
            cancelScheduledBackgroundInboxDrainTask()
        }
    }

    /// Serializes a `BGProcessingTask` onto the shared `lifecycleTask` queue so background
    /// SQLCipher reopen/close can never race `handleEnterBackground()`, `prepareForeground()`,
    /// or screen-lock enforcement.
    private func enqueueBackgroundInboxDrain(_ handle: BackgroundTaskHandle) {
        let previous = lifecycleTask
        let workTask = Task { @MainActor [weak self] in
            await previous?.value
            guard let self else {
                handle.complete(success: false)
                return
            }
            await self.performSerializedBackgroundInboxDrain(handle)
        }
        handle.attachWorkTask(workTask)
        lifecycleTask = workTask
    }

    private func performSerializedBackgroundInboxDrain(_ handle: BackgroundTaskHandle) async {
        var succeeded = false
        var scheduleDecision: BackgroundScheduleDecision = .none

        if handle.isExpired || Task.isCancelled {
            hasDeferredBackgroundHandoffs = true
            scheduleDecision = .soon(requiresNetwork: false)
        } else {
            let result = await executeBackgroundInboxDrainBody(handle)
            succeeded = result.succeeded
            scheduleDecision = result.scheduleDecision
        }

        // Always await SQLCipher suspension BEFORE completing the background task whenever
        // no foreground scene is present so iOS never terminates the process with 0xdead10cc.
        if !hasForegroundScene && !isDatabaseSuspended, let container {
            do {
                try await container.suspendForBackground()
                isDatabaseSuspended = true
                logger.notice("Suspended SQLCipher after background AutoFill inbox drain.")
            } catch {
                succeeded = false
                hasDeferredBackgroundHandoffs = true
                scheduleDecision = .soon(requiresNetwork: false)
                logger.error(
                    "Failed to suspend SQLCipher after background inbox drain: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
                )
            }
        }

        switch scheduleDecision {
        case .none:
            break
        case .periodic:
            scheduleBackgroundInboxDrainTask(soon: false, requiresNetwork: false)
        case .soon(let requiresNetwork):
            scheduleBackgroundInboxDrainTask(soon: true, requiresNetwork: requiresNetwork)
        case .cancel:
            cancelScheduledBackgroundInboxDrainTask()
        }

        handle.complete(success: succeeded)
    }

    private func executeBackgroundInboxDrainBody(
        _ handle: BackgroundTaskHandle
    ) async -> (succeeded: Bool, scheduleDecision: BackgroundScheduleDecision) {
        // Yield cleanly if a foreground scene returned while we were waiting in the lifecycle queue.
        if hasForegroundScene {
            return (true, .none)
        }

        // Cold background launch: never open SQLCipher or bypass locked VaultKeyring state.
        guard let container, let sessionModel else {
            switch Self.stagedInboxFilePresenceInSharedGroup() {
            case .none:
                hasDeferredBackgroundHandoffs = false
                return (true, .none)
            case .present, .indeterminate:
                hasDeferredBackgroundHandoffs = true
                return (false, .none)
            }
        }

        // Enforce auto-lock timeout before touching any unlocked session in the background.
        if case .unlocked(let account) = sessionModel.phase,
           let settingsModel {
            let expired = pendingScreenLockEnforcement
                || pendingScreenLockSignOutAccountID != nil
                || shouldExpireUnlockedSession(
                    accountID: account.id,
                    backgroundEnteredAt: backgroundEnteredAt,
                    now: clock.now,
                    settingsModel: settingsModel
                )
            if expired {
                if isDatabaseSuspended && settingsModel.timeoutAction == .signOut {
                    pendingScreenLockSignOutAccountID = account.id
                    settingsModel.clearAllTimeouts()
                    clearUnlockedViewModels()
                    clipboard.clearIfOwned()
                    await sessionModel.lockAll()
                } else {
                    await enforceTimeoutAction(
                        for: account.id,
                        settingsModel: settingsModel,
                        sessionModel: sessionModel
                    )
                }
                if case .unlocked = sessionModel.phase {
                    // Timeout enforcement did not leave unlocked state; do not drain.
                    hasDeferredBackgroundHandoffs = true
                    return (false, .none)
                }
                pendingScreenLockEnforcement = false
            }
        }

        // Handle locked or signed-out state without unlocking or opening SQLCipher.
        switch sessionModel.phase {
        case .locked(let account):
            let status = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: true)
            if status == nil || status?.hasPendingEvents == true {
                hasDeferredBackgroundHandoffs = true
                return (false, .none)
            }
            hasDeferredBackgroundHandoffs = false
            return (true, .none)

        case .signedOut, .loading:
            hasDeferredBackgroundHandoffs = false
            return (true, .cancel)

        case .unlocked(let account):
            // Inspect non-sensitive inbox file counts before reopening SQLCipher.
            let preStatus = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: false)

            if let preStatus, !preStatus.hasPendingEvents {
                hasDeferredBackgroundHandoffs = false
                return (true, .periodic)
            }

            guard !handle.isExpired, !Task.isCancelled else {
                hasDeferredBackgroundHandoffs = true
                return (false, .soon(requiresNetwork: false))
            }

            if isDatabaseSuspended {
                guard let databaseKeyProvider, let databaseURL else {
                    hasDeferredBackgroundHandoffs = true
                    return (false, .soon(requiresNetwork: false))
                }
                do {
                    var passphrase = try await loadDatabasePassphraseForResume(
                        provider: databaseKeyProvider,
                        databaseURL: databaseURL
                    )
                    defer { passphrase.withUnsafeMutableBytes(SecureBytes.erase) }
                    try await container.resumeFromBackground(passphrase: passphrase)
                    isDatabaseSuspended = false
                } catch {
                    hasDeferredBackgroundHandoffs = true
                    logger.error(
                        "Failed to reopen SQLCipher for background inbox drain: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
                    )
                    return (false, .soon(requiresNetwork: false))
                }
            }

            guard !handle.isExpired, !Task.isCancelled else {
                hasDeferredBackgroundHandoffs = true
                return (false, .soon(requiresNetwork: false))
            }

            let drainedCount: Int
            do {
                if let syncModel {
                    drainedCount = try await syncModel.drainPasskeyHandoffs(
                        accountID: account.id,
                        queueSyncAfterImport: false
                    )
                } else {
                    drainedCount = try await container.drainPasskeyHandoffs(accountID: account.id)
                }
            } catch {
                hasDeferredBackgroundHandoffs = true
                logger.error(
                    "Background AutoFill handoff drain failed: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
                )
                return (false, .soon(requiresNetwork: false))
            }

            if drainedCount > 0 {
                logger.notice("Drained \(drainedCount, privacy: .public) staged AutoFill handoff(s) in background.")
            }

            let postDrainStatus = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: false)

            guard !handle.isExpired, !Task.isCancelled else {
                hasDeferredBackgroundHandoffs = true
                return (false, .soon(requiresNetwork: true))
            }

            if drainedCount > 0, let syncModel {
                _ = await syncModel.syncIfNeeded(accountID: account.id, forceFullSync: false)
            }

            let finalStatus = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: false)
            let stillHasStagedInbox = (finalStatus == nil) || (finalStatus?.hasPendingEvents ?? false)

            if handle.isExpired || Task.isCancelled {
                hasDeferredBackgroundHandoffs = true
                return (false, .soon(requiresNetwork: true))
            }

            if stillHasStagedInbox {
                hasDeferredBackgroundHandoffs = true
                return (false, .soon(requiresNetwork: true))
            }

            hasDeferredBackgroundHandoffs = false
            return (true, .periodic)
        }
    }

    /// Reopens SQLCipher if suspended, evaluates monotonic elapsed background time against
    /// `SettingsViewModel.autoLockPolicy` BEFORE lifting the privacy shield, and drains any
    /// staged AutoFill passkey registrations.
    func prepareForeground() async {
        await bootstrapIfNeeded()

        guard let container,
              let sessionModel,
              let settingsModel else {
            if hasActiveScene {
                foregroundReady = true
            }
            return
        }

        // 1. Reopen SQLCipher before any database read, lock check, or UI presentation.
        if isDatabaseSuspended {
            guard let databaseKeyProvider, let databaseURL else {
                clearUnlockedViewModels()
                if case .unlocked(let account) = sessionModel.phase,
                   shouldExpireUnlockedSession(
                    accountID: account.id,
                    backgroundEnteredAt: backgroundEnteredAt,
                    now: clock.now,
                    settingsModel: settingsModel
                   ) {
                    await enforceTimeoutAction(for: account.id, settingsModel: settingsModel, sessionModel: sessionModel)
                }
                bootstrapError = String(localized: "Vault database configuration is unavailable.")
                if hasActiveScene {
                    foregroundReady = true
                }
                return
            }

            do {
                var passphrase = try await loadDatabasePassphraseForResume(
                    provider: databaseKeyProvider,
                    databaseURL: databaseURL
                )
                defer { passphrase.withUnsafeMutableBytes(SecureBytes.erase) }

                try await container.resumeFromBackground(passphrase: passphrase)
                isDatabaseSuspended = false
                bootstrapError = nil
                logger.notice("Reopened SQLCipher handle on foreground return.")
            } catch {
                logger.error(
                    "Failed to reopen SQLCipher on foreground return: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
                )
                clearUnlockedViewModels()
                if case .unlocked(let account) = sessionModel.phase,
                   shouldExpireUnlockedSession(
                    accountID: account.id,
                    backgroundEnteredAt: backgroundEnteredAt,
                    now: clock.now,
                    settingsModel: settingsModel
                   ) {
                    await enforceTimeoutAction(for: account.id, settingsModel: settingsModel, sessionModel: sessionModel)
                }
                bootstrapError = error.localizedDescription
                if hasActiveScene {
                    foregroundReady = true
                }
                return
            }
        }

        // 2. Evaluate monotonic elapsed time and screen-lock events BEFORE lifting the privacy shield.
        let now = clock.now
        let enteredAt = backgroundEnteredAt
        backgroundEnteredAt = nil
        let screenLocked = pendingScreenLockEnforcement
        pendingScreenLockEnforcement = false
        let deferredSignOutAccountID = pendingScreenLockSignOutAccountID
        pendingScreenLockSignOutAccountID = nil

        if let deferredSignOutAccountID {
            await enforceTimeoutAction(
                for: deferredSignOutAccountID,
                settingsModel: settingsModel,
                sessionModel: sessionModel
            )
        } else if case .unlocked(let account) = sessionModel.phase {
            let expired = screenLocked || shouldExpireUnlockedSession(
                accountID: account.id,
                backgroundEnteredAt: enteredAt,
                now: now,
                settingsModel: settingsModel
            )

            if expired {
                await enforceTimeoutAction(for: account.id, settingsModel: settingsModel, sessionModel: sessionModel)
            } else {
                lastActivityRecordedAt = now
                settingsModel.recordActivity(for: account.id, at: now)
                rescheduleForegroundTimeoutWatchdog()
            }
        }

        // 3. Lift the privacy shield only if at least one scene is still active after lock evaluation.
        guard hasActiveScene else {
            return
        }
        foregroundReady = true

        // 4. Drain staged AutoFill handoffs if unlocked (and queue sync), or publish non-sensitive
        // pending-save counts if locked so the user knows to unlock to finish saving.
        switch sessionModel.phase {
        case .unlocked(let account):
            await drainPasskeyHandoffsIfUnlocked(accountID: account.id, queueSyncAfterImport: true)
        case .locked(let account):
            _ = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: true)
        case .signedOut, .loading:
            hasDeferredBackgroundHandoffs = false
        }
    }

    // MARK: - Unlocked Session Housekeeping

    /// Clears all decrypted/cached shared UI state across ViewModels and wipes any owned
    /// clipboard secrets on lock, sign-out, or account switch.
    func clearUnlockedViewModels() {
        clipboard.clearIfOwned()
        foregroundTimeoutTask?.cancel()
        foregroundTimeoutTask = nil
        lastActivityRecordedAt = nil
        hostCoordinator?.cancelAutoSync()
        overviewStore?.clear()
        generatorModel?.clear()
        transferModel?.clear()
        syncModel?.clear()
        settingsModel?.clearTransientSessionState()
        hasDeferredBackgroundHandoffs = false

        HostContainerBootstrap.cleanupTemporaryStagingDirectories()

        if let sessionModel, case .locked(let lockedAccount) = sessionModel.phase {
            let lockedAccountID = lockedAccount.id
            Task { @MainActor [weak self] in
                _ = await self?.refreshPendingAutoFillStatus(
                    for: lockedAccountID,
                    isAccountLocked: true
                )
            }
        }
    }

    /// Refreshes non-sensitive AutoFill inbox file counts without decrypting or requiring unlock.
    @discardableResult
    func refreshPendingAutoFillStatus(
        for accountID: String,
        isAccountLocked: Bool
    ) async -> PendingAutoFillHandoffStatus? {
        await hostCoordinator?.refreshPendingAutoFillStatus(
            for: accountID,
            isAccountLocked: isAccountLocked
        )
    }

    /// Triggers a single best-effort vault sync whenever an unlocked session generation begins
    /// (draining staged AutoFill handoffs before and after sync).
    func autoSyncIfNeeded(for account: AccountInfo, generation: UUID) {
        hostCoordinator?.scheduleAutoSyncIfNeeded(
            for: account,
            generation: generation,
            drainBeforeSync: true,
            drainAfterSync: true
        ) { [weak self] _ in
            guard let self, let syncModel = self.syncModel else { return }
            self.hasDeferredBackgroundHandoffs = syncModel.hasPendingAutoFillHandoffs
        }
    }

    /// Best-effort drain of AutoFill-staged handoffs for an unlocked account, optionally queueing
    /// a follow-up sync when items were imported.
    func drainPasskeyHandoffsIfUnlocked(
        accountID: String,
        queueSyncAfterImport: Bool = true
    ) async {
        guard let hostCoordinator, let syncModel else { return }
        let (count, failed) = await hostCoordinator.drainAutoFillHandoffsIfUnlocked(
            accountID: accountID,
            queueSyncAfterImport: queueSyncAfterImport
        )
        hasDeferredBackgroundHandoffs = failed || syncModel.hasPendingAutoFillHandoffs
        if failed {
            logger.error("AutoFill handoff drain failed.")
        } else if count > 0 {
            logger.notice("Drained \(count, privacy: .public) staged AutoFill handoff(s).")
        }
    }

    /// Records monotonic user activity for the currently unlocked account and reschedules
    /// the foreground auto-lock watchdog (throttled to avoid timer churn during continuous input).
    func recordUserActivity(force: Bool = false) {
        guard let sessionModel,
              let settingsModel,
              case .unlocked(let account) = sessionModel.phase else {
            return
        }
        let now = clock.now
        if !force,
           let last = lastActivityRecordedAt,
           last.duration(to: now) < Self.activityThrottle {
            return
        }
        lastActivityRecordedAt = now
        settingsModel.recordActivity(for: account.id, at: now)
        rescheduleForegroundTimeoutWatchdog()
    }

    private func handleProtectedDataWillBecomeUnavailable() {
        guard let sessionModel,
              let settingsModel,
              case .unlocked(let account) = sessionModel.phase else {
            return
        }
        let triggersOnScreenLock = settingsModel.shouldLock(for: .screenLock)
            || settingsModel.shouldLock(for: .sleep)
        guard triggersOnScreenLock else { return }

        pendingScreenLockEnforcement = true
        let accountID = account.id
        let previous = lifecycleTask
        lifecycleTask = Task { @MainActor [weak self] in
            await previous?.value
            guard let self else { return }
            let token = BackgroundTaskToken()
            token.begin(name: "OpenVault.ScreenLockTimeout")
            defer { token.end() }

            if self.isDatabaseSuspended && settingsModel.timeoutAction == .signOut {
                // SQLCipher is closed in background; clear in-memory state immediately and
                // record `pendingScreenLockSignOutAccountID` so `prepareForeground()` completes
                // database account deletion right after reopening SQLCipher even though phase is `.locked`.
                self.pendingScreenLockSignOutAccountID = accountID
                settingsModel.clearAllTimeouts()
                self.clearUnlockedViewModels()
                self.clipboard.clearIfOwned()
                await sessionModel.lockAll()
                return
            }

            await self.enforceTimeoutAction(
                for: accountID,
                settingsModel: settingsModel,
                sessionModel: sessionModel
            )
            if case .unlocked = sessionModel.phase {
                // Retain flag so foreground return retries enforcement if sign-out failed.
                self.pendingScreenLockEnforcement = true
            } else {
                self.pendingScreenLockEnforcement = false
            }
        }
    }

    private func rescheduleForegroundTimeoutWatchdog() {
        foregroundTimeoutTask?.cancel()
        foregroundTimeoutTask = nil

        guard hasActiveScene,
              let sessionModel,
              let settingsModel,
              case .unlocked(let account) = sessionModel.phase else {
            return
        }

        switch settingsModel.autoLockPolicy {
        case .minutes, .onSystemIdle:
            break
        case .immediately, .onSleep, .onScreenLock, .onRestart, .never:
            return
        }

        let now = clock.now
        if settingsModel.timeoutDeadline(for: account.id) == nil {
            settingsModel.recordActivity(for: account.id, at: now)
        }
        guard let remaining = settingsModel.remainingTime(for: account.id, at: now) else {
            return
        }

        let accountID = account.id
        foregroundTimeoutTask = Task { @MainActor [weak self] in
            guard let self else { return }
            if remaining > .zero {
                do {
                    try await self.clock.sleep(for: remaining)
                } catch {
                    return
                }
            }
            guard !Task.isCancelled,
                  let currentSession = self.sessionModel,
                  let currentSettings = self.settingsModel,
                  case .unlocked(let currentAccount) = currentSession.phase,
                  currentAccount.id == accountID else {
                return
            }
            if currentSettings.isSessionExpired(for: accountID, at: self.clock.now) {
                await self.enforceTimeoutAction(
                    for: accountID,
                    settingsModel: currentSettings,
                    sessionModel: currentSession
                )
            } else {
                self.rescheduleForegroundTimeoutWatchdog()
            }
        }
    }

    // MARK: - Private Bootstrap Implementation

    private func performBootstrap() async {
        do {
            let model = UIDevice.current.model.trimmingCharacters(in: .whitespacesAndNewlines)
            let deviceName = model.isEmpty ? "OpenVault iOS" : "OpenVault (\(model))"
            let bootstrapped = try await HostContainerBootstrap.bootstrap(
                HostContainerBootstrap.Options(
                    deviceIdentifierDefaultsKey: Self.deviceIdentifierDefaultsKey,
                    deviceType: DeviceMetadata.DeviceType.iOS,
                    deviceName: deviceName,
                    applyCompleteFileProtection: true,
                    appGroupID: OpenVaultConstants.appGroupID,
                    sharedGroupSubdirectory: nil,
                    failWhenConfiguredAppGroupUnavailable: false
                )
            )

            self.databaseKeyProvider = bootstrapped.databaseKeyProvider
            self.databaseURL = bootstrapped.databaseURL
            self.container = bootstrapped.container
            self.isDatabaseSuspended = false

            let dispatcher = VaultEventDispatcher(core: bootstrapped.container)
            let session = AppSessionViewModel(core: bootstrapped.container, dispatcher: dispatcher)
            let overview = VaultOverviewStore(core: bootstrapped.container, dispatcher: dispatcher)
            let settings = SettingsViewModel(core: bootstrapped.container, dispatcher: dispatcher)
            let sync = SyncStatusViewModel(core: bootstrapped.container, dispatcher: dispatcher)

            self.eventDispatcher = dispatcher
            self.sessionModel = session
            self.overviewStore = overview
            self.settingsModel = settings
            self.generatorModel = GeneratorViewModel(core: bootstrapped.container)
            self.transferModel = TransferViewModel(core: bootstrapped.container)
            self.syncModel = sync
            self.hostCoordinator = HostSessionCoordinator(
                sessionModel: session,
                settingsModel: settings,
                syncModel: sync
            )

            self.eventSubscriptions = [
                dispatcher.subscribe { [weak self] event in
                    guard let self else { return }
                    switch event {
                    case .contentGenerationRotated:
                        self.clearUnlockedViewModels()

                    case .autoLockPolicyChanged:
                        self.lastActivityRecordedAt = nil
                        self.rescheduleForegroundTimeoutWatchdog()

                    case .phaseChanged(let oldPhase, let newPhase):
                        self.handleSessionPhaseChanged(from: oldPhase, to: newPhase)

                    default:
                        break
                    }
                }
            ]

            await session.start()
            await settings.loadStatus(for: session.activeAccount)
            switch session.phase {
            case .locked(let account):
                _ = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: true)
            case .unlocked(let account):
                _ = await refreshPendingAutoFillStatus(for: account.id, isAccountLocked: false)
            case .signedOut, .loading:
                break
            }
            self.bootstrapError = nil
            logger.notice("OpenVault iOS composition root initialized.")
        } catch {
            logger.error(
                "OpenVault iOS bootstrap failed: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
            )
            self.bootstrapError = error.localizedDescription
        }
    }

    private func handleSessionPhaseChanged(from oldPhase: SessionPhase, to newPhase: SessionPhase) {
        // Ignore same-account metadata refreshes (e.g. `lastSyncedAt` updated on sync).
        if case (.unlocked(let oldAccount), .unlocked(let newAccount)) = (oldPhase, newPhase),
           oldAccount.id == newAccount.id {
            return
        }

        phaseTransitionTask?.cancel()
        phaseTransitionTask = nil

        switch newPhase {
        case .unlocked(let account):
            recordUserActivity(force: true)
            if let dispatcher = eventDispatcher {
                syncModel?.observe(accountID: account.id, via: dispatcher)
            }
            if let sessionModel {
                autoSyncIfNeeded(for: account, generation: sessionModel.contentGeneration)
            }
            phaseTransitionTask = Task { @MainActor [weak self] in
                await self?.settingsModel?.loadStatus(for: account)
            }

        case .locked(let account):
            phaseTransitionTask = Task { @MainActor [weak self] in
                _ = await self?.refreshPendingAutoFillStatus(
                    for: account.id,
                    isAccountLocked: true
                )
            }

        case .signedOut, .loading:
            break
        }
    }

    private func loadDatabasePassphraseForResume(
        provider: DatabaseKeyProvider,
        databaseURL _: URL
    ) async throws -> Data {
        try await provider.loadExisting()
    }

    private func shouldExpireUnlockedSession(
        accountID: String,
        backgroundEnteredAt: ContinuousClock.Instant?,
        now: ContinuousClock.Instant,
        settingsModel _: SettingsViewModel
    ) -> Bool {
        hostCoordinator?.shouldExpireUnlockedSession(
            accountID: accountID,
            backgroundEnteredAt: backgroundEnteredAt,
            now: now
        ) ?? false
    }

    private func enforceTimeoutAction(
        for accountID: String,
        settingsModel _: SettingsViewModel,
        sessionModel _: AppSessionViewModel
    ) async {
        await hostCoordinator?.enforceTimeoutAction(for: accountID) { [weak self] in
            self?.clearUnlockedViewModels()
        }
    }

    private static func stagedInboxFilePresenceInSharedGroup() -> HostContainerBootstrap.SharedInboxPresence {
        guard let privateDir = try? HostContainerBootstrap.resolvePrivateDatabaseDirectory(applyCompleteFileProtection: true),
              let sharedDir = try? HostContainerBootstrap.resolveSharedGroupDirectory(
                appGroupID: OpenVaultConstants.appGroupID,
                subdirectory: nil,
                failWhenUnavailable: false,
                fallbackPrivateDirectory: privateDir
              ) else {
            return .indeterminate
        }
        return HostContainerBootstrap.stagedInboxFilePresence(in: sharedDir)
    }
}

// MARK: - UIKit Background Task Helpers

/// Thread-safe wrapper coordinating `BGProcessingTask` expiration cancellation and single-shot
/// completion so `setTaskCompleted(success:)` is always called once after cleanup completes.
private final class BackgroundTaskHandle: @unchecked Sendable {
    private struct State {
        var isExpired: Bool = false
        var isCompleted: Bool = false
        var workTask: Task<Void, Never>?
    }

    private let task: BGProcessingTask
    private let state = OSAllocatedUnfairLock(initialState: State())

    init(task: BGProcessingTask) {
        self.task = task
        task.expirationHandler = { [weak self] in
            self?.handleExpiration()
        }
    }

    var isExpired: Bool {
        state.withLock { $0.isExpired }
    }

    func attachWorkTask(_ workTask: Task<Void, Never>) {
        let shouldCancel = state.withLock { state -> Bool in
            state.workTask = workTask
            return state.isExpired
        }
        if shouldCancel {
            workTask.cancel()
        }
    }

    private func handleExpiration() {
        let workToCancel = state.withLock { state -> Task<Void, Never>? in
            state.isExpired = true
            return state.workTask
        }
        workToCancel?.cancel()
    }

    func complete(success: Bool) {
        let shouldComplete = state.withLock { state -> Bool in
            guard !state.isCompleted else { return false }
            state.isCompleted = true
            state.workTask = nil
            return true
        }
        guard shouldComplete else { return }
        task.setTaskCompleted(success: success)
    }
}

@MainActor
private final class BackgroundTaskToken {
    private var identifier: UIBackgroundTaskIdentifier = .invalid

    func begin(name: String) {
        identifier = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            Task { @MainActor in
                self?.end()
            }
        }
    }

    func end() {
        guard identifier != .invalid else { return }
        let id = identifier
        identifier = .invalid
        UIApplication.shared.endBackgroundTask(id)
    }
}
