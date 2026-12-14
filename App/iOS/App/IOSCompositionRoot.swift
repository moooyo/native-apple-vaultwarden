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
/// Composes the in-process `VaultContainer`, coordinates SQLCipher lifecycle on background
/// entry, and evaluates monotonic `ContinuousClock` auto-lock timeouts before lifting the
/// privacy shield on foreground return.
@MainActor
@Observable
final class IOSCompositionRoot {
    private static let databaseFileName = "openvault.sqlite"
    private static let passkeyHandoffDirectoryName = "passkey-handoff"
    private static let deviceIdentifierDefaultsKey = "dev.moooyo.openvault.ios.device-identifier"

    // MARK: - Observable State

    private(set) var container: VaultContainer?
    var coreService: (any VaultCoreServicing)? { container }
    private(set) var sessionModel: AppSessionViewModel?
    private(set) var settingsModel: SettingsViewModel?
    private(set) var generatorModel: GeneratorViewModel?
    private(set) var transferModel: TransferViewModel?
    private(set) var auditModel: AuditViewModel?
    private(set) var syncModel: SyncStatusViewModel?

    private(set) var bootstrapError: String?
    /// Remains `false` while no app scene is active or while SQLCipher reopen
    /// and monotonic auto-lock evaluation are still running on foreground return.
    private(set) var foregroundReady: Bool = false

    // MARK: - Private Lifecycle State

    private let logger = Logger(subsystem: "dev.moooyo.openvault", category: "IOSCompositionRoot")
    private let clock = ContinuousClock()
    private static let activityThrottle: Duration = .seconds(1)
    let clipboard = IOSClipboard()

    private var databaseKeyProvider: DatabaseKeyProvider?
    private var databaseURL: URL?
    private var backgroundEnteredAt: ContinuousClock.Instant?
    private var lastActivityRecordedAt: ContinuousClock.Instant?
    private var isDatabaseSuspended: Bool = false
    private var pendingScreenLockEnforcement: Bool = false
    private var pendingScreenLockSignOutAccountID: String?
    /// Per-window scene phases so multi-window iPad scenes only suspend SQLCipher or
    /// raise the shared foreground gate when ALL windows leave active/foreground state.
    private var scenePhases: [UUID: ScenePhase] = [:]
    private var bootstrapTask: Task<Void, Never>?
    private var lifecycleTask: Task<Void, Never>?
    private var autoSyncTask: Task<Void, Never>?
    private var foregroundTimeoutTask: Task<Void, Never>?
    private var lastAutoSyncedGeneration: UUID?
    private var notificationObservers: [any NSObjectProtocol] = []
    private var hasRegisteredBackgroundInboxTask: Bool = false

    init() {
        Self.cleanupTemporaryStagingDirectories()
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

        if let sessionModel, sessionModel.activeAccount != nil {
            scheduleBackgroundInboxDrainTask()
        }
    }

    // MARK: - iOS Background Inbox Drain (`BGProcessingTask`)

    private func registerBackgroundInboxDrainTaskIfNeeded() {
        guard !hasRegisteredBackgroundInboxTask else { return }
        hasRegisteredBackgroundInboxTask = true
        let identifier = OpenVaultConstants.BackgroundTask.inboxSyncIdentifier
        BGTaskScheduler.shared.register(forTaskWithIdentifier: identifier, using: nil) { [weak self] task in
            guard let processingTask = task as? BGProcessingTask else {
                task.setTaskCompleted(success: false)
                return
            }
            Task { @MainActor [weak self] in
                guard let self else {
                    processingTask.setTaskCompleted(success: false)
                    return
                }
                await self.handleBackgroundInboxDrainTask(processingTask)
            }
        }
    }

    private func scheduleBackgroundInboxDrainTask() {
        let request = BGProcessingTaskRequest(
            identifier: OpenVaultConstants.BackgroundTask.inboxSyncIdentifier
        )
        request.requiresNetworkConnectivity = false
        request.requiresExternalPower = false
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    private func handleBackgroundInboxDrainTask(_ task: BGProcessingTask) async {
        // Schedule the next periodic drain check before doing bounded work.
        scheduleBackgroundInboxDrainTask()

        guard let container,
              let sessionModel,
              case .unlocked(let account) = sessionModel.phase,
              let databaseKeyProvider,
              let databaseURL else {
            // Never bypass lock state when `VaultKeyring` is locked in background.
            task.setTaskCompleted(success: true)
            return
        }

        let drainTask = Task<Bool, Never> { @MainActor [weak self] in
            guard let self else { return false }
            let wasSuspended = self.isDatabaseSuspended
            if wasSuspended {
                do {
                    var passphrase = try await self.loadDatabasePassphraseForResume(
                        provider: databaseKeyProvider,
                        databaseURL: databaseURL
                    )
                    defer { passphrase.withUnsafeMutableBytes(SecureBytes.erase) }
                    try await container.resumeFromBackground(passphrase: passphrase)
                    self.isDatabaseSuspended = false
                } catch {
                    return false
                }
            }

            defer {
                if !self.hasForegroundScene && !self.isDatabaseSuspended {
                    Task { @MainActor [weak self] in
                        guard let self, !self.hasForegroundScene, !self.isDatabaseSuspended else { return }
                        if (try? await container.suspendForBackground()) != nil {
                            self.isDatabaseSuspended = true
                        }
                    }
                }
            }

            guard !Task.isCancelled else { return false }
            _ = try? await container.drainPasskeyHandoffs(accountID: account.id)
            if !self.hasForegroundScene && !self.isDatabaseSuspended {
                if (try? await container.suspendForBackground()) != nil {
                    self.isDatabaseSuspended = true
                }
            }
            return !Task.isCancelled
        }

        task.expirationHandler = {
            drainTask.cancel()
        }

        let succeeded = await drainTask.value
        if !hasForegroundScene && !isDatabaseSuspended {
            if (try? await container.suspendForBackground()) != nil {
                isDatabaseSuspended = true
            }
        }
        task.setTaskCompleted(success: succeeded)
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

        // 4. Drain any passkey registrations staged by the AutoFill extension while unlocked.
        if case .unlocked(let account) = sessionModel.phase {
            await drainPasskeyHandoffsIfUnlocked(accountID: account.id)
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
        autoSyncTask?.cancel()
        autoSyncTask = nil
        lastAutoSyncedGeneration = nil
        generatorModel?.clear()
        transferModel?.clear()
        auditModel?.clear()
        syncModel?.clear()
        settingsModel?.clearTransientSessionState()

        Self.cleanupTemporaryStagingDirectories()
    }

    /// Removes orphaned plaintext Send and export staging directories from `tmp/`.
    private static func cleanupTemporaryStagingDirectories() {
        let tempDir = FileManager.default.temporaryDirectory
        for directoryName in ["openvault-send-staging", "openvault-export-staging"] {
            let directoryURL = tempDir.appendingPathComponent(directoryName, isDirectory: true)
            try? FileManager.default.removeItem(at: directoryURL)
        }
    }

    /// Triggers a single best-effort vault sync whenever an unlocked session generation begins
    /// (full sync on fresh sign-in when `lastSyncedAt == nil`, lightweight revision check on unlock).
    func autoSyncIfNeeded(for account: AccountInfo, generation: UUID) {
        guard lastAutoSyncedGeneration != generation,
              let syncModel else {
            return
        }
        lastAutoSyncedGeneration = generation
        autoSyncTask?.cancel()

        let forceFullSync = (account.lastSyncedAt == nil)
        let accountID = account.id
        autoSyncTask = Task { @MainActor [weak self] in
            guard let self else { return }
            _ = await syncModel.syncIfNeeded(accountID: accountID, forceFullSync: forceFullSync)
            guard !Task.isCancelled else { return }
            await self.drainPasskeyHandoffsIfUnlocked(accountID: accountID)
        }
    }

    /// Best-effort drain of AutoFill-staged passkey registrations for an unlocked account.
    func drainPasskeyHandoffsIfUnlocked(accountID: String) async {
        guard let syncModel,
              let sessionModel,
              case .unlocked(let active) = sessionModel.phase,
              active.id == accountID else {
            return
        }
        do {
            let count = try await syncModel.drainPasskeyHandoffs(accountID: accountID)
            if count > 0 {
                logger.notice("Drained \(count, privacy: .public) staged passkey registration(s).")
            }
        } catch {
            logger.error(
                "Passkey handoff drain failed: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
            )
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
            let privateDataDirectory = try Self.resolvePrivateDatabaseDirectory()
            let sharedGroupDirectory = try Self.resolveSharedGroupDirectory()
            let dbURL = privateDataDirectory.appendingPathComponent(Self.databaseFileName, isDirectory: false)

            let accessGroup = OpenVaultConstants.keychainAccessGroup
            let privateAccessGroup = OpenVaultConstants.privateKeychainAccessGroup
            let service = OpenVaultConstants.keychainService
            let keychain = KeychainBridge(
                configuration: .dataProtection(
                    accessGroup: accessGroup,
                    service: service
                )
            )
            // App-private Keychain bound exclusively to OpenVault-iOS's own application-identifier
            // access group (never granted to OpenVaultAutoFill-iOS).
            let privateKeychain = KeychainBridge(
                configuration: .dataProtection(
                    accessGroup: privateAccessGroup,
                    service: service + ".app-session"
                )
            )
            let sessionTokenStore = KeychainSessionTokenStore(keychain: privateKeychain)
            // SQLCipher master passphrase lives strictly in the host app's private Keychain.
            let keyProvider = DatabaseKeyProvider(
                storage: .shared(accessGroup: privateAccessGroup, service: service + ".app-db")
            )

            var passphrase = try await keyProvider.loadOrCreate(for: dbURL)
            defer { passphrase.withUnsafeMutableBytes(SecureBytes.erase) }

            let database = try VaultDatabase(
                databaseURL: dbURL,
                passphrase: passphrase,
                mode: .readWrite
            )

            let keyring = VaultKeyring()
            let autoFillLease = LockFreeAutoFillLease(keychain: keychain)
            let watermarkStore = SnapshotGenerationWatermarkStore(keychain: keychain)
            let snapshotsDirectory = sharedGroupDirectory.appendingPathComponent("snapshots", isDirectory: true)
            let snapshotStore = AutoFillSnapshotStore(
                directoryURL: snapshotsDirectory,
                watermarkStore: watermarkStore
            )
            let inboxDirectory = sharedGroupDirectory.appendingPathComponent("inbox", isDirectory: true)
            let eventInbox = AutoFillEventInbox(
                directoryURL: inboxDirectory,
                keychain: keychain
            )
            let identityPublisher = ASCredentialIdentityPublisher()
            let initialAutoFillMode: AutoFillAccessMode =
                OpenVaultConstants.Preference.isIndependentBiometricAutoFillEnabled()
                ? .independentBiometric
                : .activeAppSession
            let configuration = VaultContainerConfiguration(
                deviceMetadata: Self.persistentDeviceMetadata(),
                autoFillAccessMode: initialAutoFillMode
            )

            let builtContainer = VaultContainer(
                database: database,
                keyring: keyring,
                keychain: keychain,
                sessionTokenStore: sessionTokenStore,
                autoFillLease: autoFillLease,
                snapshotStore: snapshotStore,
                eventInbox: eventInbox,
                identityPublisher: identityPublisher,
                configuration: configuration
            )

            self.databaseKeyProvider = keyProvider
            self.databaseURL = dbURL
            self.container = builtContainer
            self.isDatabaseSuspended = false

            let session = AppSessionViewModel(core: builtContainer)
            let settings = SettingsViewModel(core: builtContainer)
            session.onContentGenerationRotated = { [weak self] in
                self?.clearUnlockedViewModels()
            }
            settings.onAutoLockPolicyChanged = { [weak self] _ in
                self?.lastActivityRecordedAt = nil
                self?.rescheduleForegroundTimeoutWatchdog()
            }
            self.sessionModel = session
            self.settingsModel = settings
            self.generatorModel = GeneratorViewModel(core: builtContainer)
            self.transferModel = TransferViewModel(core: builtContainer)
            self.auditModel = AuditViewModel(core: builtContainer)
            self.syncModel = SyncStatusViewModel(core: builtContainer)

            await session.start()
            await settings.loadStatus(for: session.activeAccount)
            self.bootstrapError = nil
            logger.notice("OpenVault iOS composition root initialized.")
        } catch {
            logger.error(
                "OpenVault iOS bootstrap failed: \(LogRedaction.redact(error.localizedDescription), privacy: .public)"
            )
            self.bootstrapError = error.localizedDescription
        }
    }

    private func loadDatabasePassphraseForResume(
        provider: DatabaseKeyProvider,
        databaseURL: URL
    ) async throws -> Data {
        do {
            return try await provider.loadExisting()
        } catch SecurityBridgeError.notFound {
            return try await provider.loadOrCreate(for: databaseURL)
        }
    }

    private func shouldExpireUnlockedSession(
        accountID: String,
        backgroundEnteredAt: ContinuousClock.Instant?,
        now: ContinuousClock.Instant,
        settingsModel: SettingsViewModel
    ) -> Bool {
        if backgroundEnteredAt != nil, settingsModel.shouldTriggerTimeout(for: .background) {
            return true
        }

        if let limit = settingsModel.timeoutDuration(), let enteredAt = backgroundEnteredAt {
            let elapsed = enteredAt.duration(to: now)
            if elapsed >= limit {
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

    private func enforceTimeoutAction(
        for accountID: String,
        settingsModel: SettingsViewModel,
        sessionModel: AppSessionViewModel
    ) async {
        settingsModel.clearAllTimeouts()
        clearUnlockedViewModels()

        switch settingsModel.timeoutAction {
        case .lock:
            await sessionModel.lockAll()
        case .signOut:
            await sessionModel.signOut(accountID: accountID)
        }
    }

    private static func resolvePrivateDatabaseDirectory() throws -> URL {
        let appSupportURL = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        let directory = appSupportURL.appendingPathComponent("OpenVault", isDirectory: true)
        try FileManager.default.createDirectory(
            at: directory,
            withIntermediateDirectories: true,
            attributes: [
                .posixPermissions: NSNumber(value: 0o700),
                .protectionKey: FileProtectionType.complete,
            ]
        )
        var mutableDirectory = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableDirectory.setResourceValues(values)
        return directory
    }

    private static func resolveSharedGroupDirectory() throws -> URL {
        if let groupURL = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: OpenVaultConstants.appGroupID
        ) {
            return groupURL
        }
        return try resolvePrivateDatabaseDirectory()
    }

    private static func persistentDeviceMetadata() -> DeviceMetadata {
        let defaults = OpenVaultConstants.Preference.defaults
        let identifier: String
        if let existing = defaults.string(forKey: deviceIdentifierDefaultsKey), !existing.isEmpty {
            identifier = existing
        } else {
            let generated = UUID().uuidString.lowercased()
            defaults.set(generated, forKey: deviceIdentifierDefaultsKey)
            identifier = generated
        }

        let model = UIDevice.current.model.trimmingCharacters(in: .whitespacesAndNewlines)
        let deviceName = model.isEmpty ? "OpenVault iOS" : "OpenVault (\(model))"

        return DeviceMetadata(
            type: DeviceMetadata.DeviceType.iOS,
            identifier: identifier,
            name: deviceName
        )
    }
}

// MARK: - UIKit Background Task Helper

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
