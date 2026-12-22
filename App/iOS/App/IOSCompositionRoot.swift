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

    private(set) var bootstrapError: String?
    /// Remains `false` while the app is inactive/backgrounded or while monotonic auto-lock
    /// evaluation is still running on foreground return.
    private(set) var foregroundReady = false

    @ObservationIgnored private let logger = Logger(subsystem: "dev.moooyo.openvault", category: "IOSCompositionRoot")
    @ObservationIgnored private var currentPhase: ScenePhase = .background
    @ObservationIgnored private var bootstrapTask: Task<Void, Never>?
    @ObservationIgnored private var lifecycleTask: Task<Void, Never>?
    @ObservationIgnored private var protectedDataObserver: (any NSObjectProtocol)?

    init() {
        protectedDataObserver = NotificationCenter.default.addObserver(
            forName: UIApplication.protectedDataWillBecomeUnavailableNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.enqueueProtectedDataUnavailable()
            }
        }
    }

    isolated deinit {
        timeoutCoordinator?.stop()
        if let protectedDataObserver {
            NotificationCenter.default.removeObserver(protectedDataObserver)
        }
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
        if engine != nil, currentPhase == .active {
            let task = enqueuePrepareForeground()
            await task.value
        }
    }

    // MARK: - Scene Phase Coordination

    func updateScenePhase(_ phase: ScenePhase) {
        currentPhase = phase
        switch phase {
        case .active:
            if !foregroundReady || engine == nil {
                enqueuePrepareForeground()
            }
        case .inactive:
            foregroundReady = false
        case .background:
            foregroundReady = false
            enqueueEnterBackground()
        @unknown default:
            foregroundReady = false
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

    private func enqueueProtectedDataUnavailable() {
        foregroundReady = false
        let previous = lifecycleTask
        lifecycleTask = Task { @MainActor [weak self] in
            await previous?.value
            await self?.handleProtectedDataUnavailable()
        }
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
        guard currentPhase == .background else { return }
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
            if currentPhase == .active {
                foregroundReady = true
            }
            return
        }

        await store.resumeFromBackground()
        timeoutCoordinator?.start()
        await timeoutCoordinator?.evaluateIdleTimeout()

        guard currentPhase == .active else { return }
        foregroundReady = true

        if store.isUnlocked {
            await engine.resumeBackgroundWork()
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
        VaultClipboard.shared.clearIfOwned()
    }

    func recordUserActivity() {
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
                failWhenConfiguredAppGroupUnavailable: true
            )

            let engine = bootstrapped.engine
            let store = VaultStore(engine: engine)
            let timeout = SessionTimeoutCoordinator(store: store)

            self.database = bootstrapped.database
            self.engine = engine
            self.store = store
            self.timeoutCoordinator = timeout

            timeout.start()
            await store.bootstrap()
            self.bootstrapError = nil
            logger.notice("OpenVault iOS composition root initialized.")
        } catch {
            logger.error("OpenVault iOS bootstrap failed: \(error.localizedDescription, privacy: .public)")
            self.bootstrapError = error.localizedDescription
        }
    }
}
