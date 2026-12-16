import Foundation
import Observation
import os
import SwiftUI
import UIKit
import VaultBase
import VaultCore
import VaultUI

/// Store-First iOS/iPadOS composition root.
///
/// Guarantees zero iOS `0xdead10cc` terminations by stopping the timeout watchdog, pausing
/// `VaultEngine` background loops, suspending `VaultStore` event consumption, waiting for any
/// `.immediately` lock to settle, and closing the shared App Group GRDB handle inside an
/// expiration-guarded `UIApplication.beginBackgroundTask` on both `.background` and
/// `protectedDataWillBecomeUnavailableNotification`.
@MainActor
@Observable
final class IOSCompositionRoot {
    private static let deviceIdentifierDefaultsKey = "dev.moooyo.openvault.ios.device-identifier"

    private(set) var database: VaultDatabase?
    private(set) var engine: VaultEngine?
    private(set) var store: VaultStore?
    private(set) var timeoutCoordinator: SessionTimeoutCoordinator?
    private(set) var generatorModel: GeneratorViewModel?
    private(set) var loginModel: LoginViewModel?

    private(set) var bootstrapError: String?
    /// Remains `false` while no app scene is active or while monotonic auto-lock evaluation
    /// is still running on foreground return.
    private(set) var foregroundReady: Bool = false

    var pendingHeadlessPromptMessage: String? {
        let count = store?.syncStatus.pendingHeadlessEvents ?? 0
        guard count > 0 else { return nil }
        return String(localized: "Unlock to upload \(count) staged Safari AutoFill update(s) to Vaultwarden.")
    }

    @ObservationIgnored private let logger = Logger(subsystem: "dev.moooyo.openvault", category: "IOSCompositionRoot")
    let clipboard = IOSClipboard()

    @ObservationIgnored private var scenePhases: [UUID: ScenePhase] = [:]
    @ObservationIgnored private var bootstrapTask: Task<Void, Never>?
    @ObservationIgnored private var lifecycleTask: Task<Void, Never>?
    @ObservationIgnored private var notificationObservers: [any NSObjectProtocol] = []

    init() {
        notificationObservers = [
            NotificationCenter.default.addObserver(
                forName: UIApplication.protectedDataWillBecomeUnavailableNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.handleProtectedDataUnavailable()
                }
            },
            NotificationCenter.default.addObserver(
                forName: UITextField.textDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.recordUserActivity() }
            },
            NotificationCenter.default.addObserver(
                forName: UITextView.textDidChangeNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.recordUserActivity() }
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
            self?.store?.contentGeneration ?? 0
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
        if engine != nil { return }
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
        if engine != nil, hasActiveScene {
            let task = enqueuePrepareForeground()
            await task.value
        }
    }

    // MARK: - Scene Phase Coordination

    func updateScenePhase(_ phase: ScenePhase, for sceneID: UUID) {
        scenePhases[sceneID] = phase

        switch phase {
        case .active:
            if !foregroundReady || engine == nil {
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

    private func handleProtectedDataUnavailable() async {
        foregroundReady = false
        await withBackgroundTask(name: "OpenVault.ProtectedDataLock") {
            self.timeoutCoordinator?.stop()
            await self.engine?.pauseBackgroundWork()
            await self.timeoutCoordinator?.handleSystemEvent(.screenLock)
            self.store?.suspendForBackground()
            await self.database?.closeConnection()
        }
    }

    func handleEnterBackground() async {
        guard !hasForegroundScene else { return }
        foregroundReady = false
        await withBackgroundTask(name: "OpenVault.SQLiteBackgroundClose") {
            // Stop every timer/stream BEFORE closing SQLite so nothing can reopen the file handle
            // while iOS suspends the process (`0xdead10cc` prevention).
            self.timeoutCoordinator?.stop()
            await self.engine?.pauseBackgroundWork()
            await self.timeoutCoordinator?.handleSystemEvent(.background)
            self.store?.suspendForBackground()
            await self.database?.closeConnection()
        }
    }

    func prepareForeground() async {
        await bootstrapIfNeeded()

        guard let store, let engine else {
            if hasActiveScene {
                foregroundReady = true
            }
            return
        }

        await store.resumeFromBackground()
        timeoutCoordinator?.start()
        await timeoutCoordinator?.evaluateIdleTimeout()

        guard hasActiveScene else { return }
        foregroundReady = true

        if store.isUnlocked {
            await engine.resumeBackgroundWork()
            _ = await store.drainHeadlessEvents()
        } else if case .locked = store.phase {
            await store.refreshSyncStatus()
        }
    }

    private func withBackgroundTask(
        name: String,
        operation: @MainActor () async -> Void
    ) async {
        var bgTaskID: UIBackgroundTaskIdentifier = .invalid
        bgTaskID = UIApplication.shared.beginBackgroundTask(withName: name) {
            if bgTaskID != .invalid {
                UIApplication.shared.endBackgroundTask(bgTaskID)
                bgTaskID = .invalid
            }
        }
        defer {
            if bgTaskID != .invalid {
                UIApplication.shared.endBackgroundTask(bgTaskID)
                bgTaskID = .invalid
            }
        }
        await operation()
    }

    // MARK: - Unlocked Session Housekeeping

    func clearUnlockedViewModels() {
        clipboard.clearIfOwned()
        generatorModel?.clear()
        loginModel?.clearSecretsOnBackground()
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
            let device = DeviceMetadata(
                type: DeviceMetadata.DeviceType.iOS,
                identifier: OpenVaultConstants.persistentDeviceIdentifier(key: Self.deviceIdentifierDefaultsKey),
                name: deviceName
            )
            let bootstrapped = try HostContainerBootstrap.bootstrap(
                device: device,
                appGroupID: OpenVaultConstants.configuredAppGroupID,
                failWhenConfiguredAppGroupUnavailable: false
            )

            let engine = bootstrapped.engine
            let store = VaultStore(engine: engine)
            let generatorModel = GeneratorViewModel(engine: engine)
            let loginModel = LoginViewModel(store: store)
            let timeout = SessionTimeoutCoordinator(store: store)

            self.database = bootstrapped.database
            self.engine = engine
            self.store = store
            self.generatorModel = generatorModel
            self.loginModel = loginModel
            self.timeoutCoordinator = timeout

            timeout.start()
            await store.bootstrap()
            self.bootstrapError = nil
            logger.notice("OpenVault iOS V9 composition root initialized.")
        } catch {
            logger.error("OpenVault iOS bootstrap failed: \(error.localizedDescription, privacy: .public)")
            self.bootstrapError = error.localizedDescription
        }
    }
}
