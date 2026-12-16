import BackgroundTasks
import Foundation
import Observation
import os
import SwiftUI
import UIKit
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
import VaultUI

/// Signed-only composition root for the iOS/iPadOS application shell.
///
/// Composes `HostContainerBootstrap` (`VaultSQLiteStore` + `VaultSession`), `VaultStore`,
/// and shared ViewModels. Explicitly closes the shared App Group SQLite handle on background
/// entry and `BGProcessingTask` completion to guarantee zero `0xdead10cc` terminations.
@MainActor
@Observable
final class IOSCompositionRoot {
    private static let deviceIdentifierDefaultsKey = "dev.moooyo.openvault.ios.device-identifier"

    // MARK: - Observable State

    private(set) var session: VaultSession?
    private(set) var store: VaultStore?
    private(set) var timeoutCoordinator: SessionTimeoutCoordinator?
    private(set) var settingsModel: SettingsViewModel?
    private(set) var generatorModel: GeneratorViewModel?

    private(set) var bootstrapError: String?
    /// Remains `false` while no app scene is active or while monotonic auto-lock evaluation
    /// is still running on foreground return.
    private(set) var foregroundReady: Bool = false

    var pendingAutoFillStatus: PendingAutoFillHandoffStatus {
        store?.pendingAutoFillStatus ?? PendingAutoFillHandoffStatus()
    }

    var pendingAutoFillSaveCount: Int {
        store?.pendingAutoFillSaveCount ?? 0
    }

    var pendingAutoFillPromptMessage: String? {
        let count = pendingAutoFillSaveCount
        guard count > 0 else { return nil }
        return String(localized: "Unlock to upload \(count) staged AutoFill item(s) to Vaultwarden.")
    }

    // MARK: - Private Lifecycle State

    @ObservationIgnored private let logger = Logger(subsystem: "dev.moooyo.openvault", category: "IOSCompositionRoot")
    let clipboard = IOSClipboard()

    @ObservationIgnored private var scenePhases: [UUID: ScenePhase] = [:]
    @ObservationIgnored private var bootstrapTask: Task<Void, Never>?
    @ObservationIgnored private var lifecycleTask: Task<Void, Never>?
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
                Task { @MainActor [weak self] in
                    await self?.timeoutCoordinator?.handleSystemEvent(.screenLock)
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
        timeoutCoordinator?.stop()
        for observer in notificationObservers {
            NotificationCenter.default.removeObserver(observer)
        }
    }

    func makeScenePlatformBridge() -> IOSPlatformBridge {
        let bridge = IOSPlatformBridge(clipboard: clipboard)
        bridge.contentGenerationProvider = { [weak self] in
            self?.store?.contentGeneration ?? UUID()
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

    func bootstrapIfNeeded() async {
        if session != nil { return }
        if let existingTask = bootstrapTask {
            await existingTask.value
            return
        }

        let task = Task<Void, Never> { @MainActor [weak self] in
            await self?.performBootstrap()
        }
        bootstrapTask = task
        await task.value
        bootstrapTask = nil
    }

    func retryBootstrap() async {
        bootstrapError = nil
        await bootstrapIfNeeded()
        if session != nil, hasActiveScene {
            let task = enqueuePrepareForeground()
            await task.value
        }
    }

    // MARK: - Scene Phase Coordination

    func updateScenePhase(_ phase: ScenePhase, for sceneID: UUID) {
        scenePhases[sceneID] = phase

        switch phase {
        case .active:
            if !foregroundReady || session == nil {
                enqueuePrepareForeground()
            }
        case .inactive:
            if !hasActiveScene {
                foregroundReady = false
            }
        case .background:
            if !hasActiveScene {
                foregroundReady = false
            }
            if !hasForegroundScene {
                enqueueEnterBackground()
            }
        @unknown default:
            if !hasActiveScene {
                foregroundReady = false
            }
        }
    }

    func removeScene(_ sceneID: UUID) {
        scenePhases.removeValue(forKey: sceneID)
        if !hasActiveScene {
            foregroundReady = false
        }
        if !hasForegroundScene {
            enqueueEnterBackground()
        }
    }

    private func enqueueEnterBackground() {
        let previous = lifecycleTask
        lifecycleTask = Task { @MainActor [weak self] in
            await previous?.value
            await self?.handleEnterBackground()
        }
    }

    @discardableResult
    private func enqueuePrepareForeground() -> Task<Void, Never> {
        let previous = lifecycleTask
        let task = Task { @MainActor [weak self] in
            await previous?.value
            await self?.prepareForeground()
        }
        lifecycleTask = task
        return task
    }

    func handleEnterBackground() async {
        guard !hasForegroundScene else { return }
        foregroundReady = false
        let bgTaskID = UIApplication.shared.beginBackgroundTask(withName: "OpenVault.SQLiteBackgroundClose")
        defer {
            if bgTaskID != .invalid {
                UIApplication.shared.endBackgroundTask(bgTaskID)
            }
        }
        await timeoutCoordinator?.handleSystemEvent(.background)
        scheduleBackgroundInboxDrainIfUnlocked()
        // Close the shared App Group SQLite handle before suspension to prevent iOS `0xdead10cc`.
        await session?.fileStore.closeConnection()
    }

    func prepareForeground() async {
        await bootstrapIfNeeded()

        guard let store, let settingsModel else {
            if hasActiveScene {
                foregroundReady = true
            }
            return
        }

        await timeoutCoordinator?.evaluateIdleTimeout()

        guard hasActiveScene else { return }
        foregroundReady = true

        if case .unlocked(let account) = store.phase {
            await settingsModel.loadStatus(for: account)
            _ = await store.drainAutoFillHandoffs()
        } else if case .locked = store.phase {
            await store.refreshPendingAutoFillStatus()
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
            let work = Task { @MainActor [weak self] in
                if let self, let store = self.store, store.isUnlocked {
                    await self.timeoutCoordinator?.evaluateIdleTimeout()
                    if store.isUnlocked {
                        let drained = await store.drainAutoFillHandoffs()
                        if drained > 0 {
                            _ = await store.syncIfNeeded(forceFullSync: false)
                        }
                    }
                }
                await self?.session?.fileStore.closeConnection()
                processingTask.setTaskCompleted(success: true)
            }
            processingTask.expirationHandler = {
                work.cancel()
            }
        }
    }

    private func scheduleBackgroundInboxDrainIfUnlocked() {
        guard store?.isUnlocked == true else {
            BGTaskScheduler.shared.cancel(
                taskRequestWithIdentifier: OpenVaultConstants.BackgroundTask.inboxSyncIdentifier
            )
            return
        }
        let request = BGProcessingTaskRequest(
            identifier: OpenVaultConstants.BackgroundTask.inboxSyncIdentifier
        )
        request.requiresNetworkConnectivity = true
        request.requiresExternalPower = false
        request.earliestBeginDate = Date(timeIntervalSinceNow: 15 * 60)
        try? BGTaskScheduler.shared.submit(request)
    }

    // MARK: - Unlocked Session Housekeeping

    func clearUnlockedViewModels() {
        clipboard.clearIfOwned()
        generatorModel?.clear()
        store?.clearSyncFeedback()
        settingsModel?.clearTransientSessionState()
        HostContainerBootstrap.cleanupTemporaryStagingDirectories()
    }

    func recordUserActivity(force: Bool = false) {
        _ = force
        timeoutCoordinator?.recordUserActivity()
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
                    appGroupID: OpenVaultConstants.appGroupID,
                    sharedGroupSubdirectory: nil,
                    failWhenConfiguredAppGroupUnavailable: false
                )
            )

            let session = bootstrapped.session
            let store = VaultStore(session: session)
            let settingsModel = SettingsViewModel(store: store)
            let generatorModel = GeneratorViewModel(session: session)
            let timeout = SessionTimeoutCoordinator(store: store, settingsModel: settingsModel)

            self.session = session
            self.store = store
            self.settingsModel = settingsModel
            self.generatorModel = generatorModel
            self.timeoutCoordinator = timeout

            timeout.start()
            await store.bootstrap()
            if let active = store.activeAccount {
                await settingsModel.loadStatus(for: active)
            } else {
                await settingsModel.loadFromCore()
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
}
