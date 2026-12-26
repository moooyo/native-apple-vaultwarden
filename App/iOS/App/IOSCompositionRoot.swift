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
/// Guarantees zero iOS `0xdead10cc` terminations by acquiring an expiration-guarded
/// `UIApplication.beginBackgroundTask` synchronously before spawning async teardown, stopping the
/// timeout watchdog, pausing `VaultEngine` background loops, running system-event auto-lock and
/// owned-clipboard cleanup, suspending `VaultStore` event consumption, and engaging
/// `VaultDatabase.suspendForBackground()` on both `.background` and
/// `protectedDataWillBecomeUnavailableNotification`.
@MainActor
@Observable
final class IOSCompositionRoot {
    private static let deviceIdentifierDefaultsKey = "dev.moooyo.openvault.ios.device-identifier"

    @MainActor
    private final class BackgroundTeardownAssertion {
        var taskID: UIBackgroundTaskIdentifier = .invalid
        var task: Task<Void, Never>?
        var expired = false

        func endIfNeeded() {
            guard taskID != .invalid else { return }
            let id = taskID
            taskID = .invalid
            UIApplication.shared.endBackgroundTask(id)
        }
    }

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
    @ObservationIgnored private var didEnterBackground = false
    @ObservationIgnored private var needsEngineResume = false
    @ObservationIgnored private var didJustBootstrap = false
    @ObservationIgnored private var bootstrapTask: Task<Void, Never>?
    @ObservationIgnored private var lifecycleTask: Task<Void, Never>?
    @ObservationIgnored private var protectedDataObserver: (any NSObjectProtocol)?
    @ObservationIgnored private var lastHostSessionRefreshAt: ContinuousClock.Instant?
    @ObservationIgnored private var lastPassiveActivityAt: ContinuousClock.Instant?
    @ObservationIgnored private var hostSessionRefreshTask: Task<Void, Never>?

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
            store?.isForegroundReady = false
            enqueueEnterBackground()
        @unknown default:
            foregroundReady = false
        }
    }

    private func enqueueEnterBackground() {
        enqueueBackgroundTeardown(
            name: "OpenVault.SQLiteBackgroundClose",
            event: .background,
            requireBackgroundPhase: true
        )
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
        store?.isForegroundReady = false
        enqueueBackgroundTeardown(
            name: "OpenVault.ProtectedDataLock",
            event: .screenLock,
            requireBackgroundPhase: false
        )
    }

    /// Acquires `UIApplication.beginBackgroundTask` synchronously before spawning async teardown
    /// so iOS cannot suspend the process before the background assertion is held (`0xdead10cc`).
    private func enqueueBackgroundTeardown(
        name: String,
        event: AutoLockSystemEvent,
        requireBackgroundPhase: Bool
    ) {
        let previous = lifecycleTask
        let assertion = BackgroundTeardownAssertion()

        assertion.taskID = UIApplication.shared.beginBackgroundTask(withName: name) { [weak self] in
            guard assertion.taskID != .invalid else { return }
            assertion.expired = true
            assertion.task?.cancel()
            guard let self, let database = self.database, self.currentPhase != .active else {
                assertion.endIfNeeded()
                return
            }
            self.foregroundReady = false
            self.didEnterBackground = true
            self.needsEngineResume = true
            self.timeoutCoordinator?.stop()
            self.store?.isForegroundReady = false
            self.store?.suspendForBackground()
            let previous = self.lifecycleTask
            let expireTask = Task(priority: .userInitiated) {
                await database.suspendForBackground()
                assertion.endIfNeeded()
            }
            self.lifecycleTask = Task { @MainActor in
                await expireTask.value
                await previous?.value
            }
        }

        let task = Task { @MainActor [weak self] in
            defer {
                if !assertion.expired {
                    assertion.endIfNeeded()
                }
            }
            await previous?.value
            guard !Task.isCancelled, let self else { return }
            if requireBackgroundPhase, self.currentPhase != .background {
                return
            }
            await self.handleBackgroundTeardown(event: event)
        }
        assertion.task = task
        lifecycleTask = task
    }

    private func handleBackgroundTeardown(event: AutoLockSystemEvent) async {
        foregroundReady = false
        store?.isForegroundReady = false
        didEnterBackground = true
        needsEngineResume = true
        // Stop every timer/stream BEFORE suspending SQLite so nothing can reopen the file handle
        // while iOS suspends the process (`0xdead10cc` prevention).
        hostSessionRefreshTask?.cancel()
        hostSessionRefreshTask = nil
        lastHostSessionRefreshAt = nil
        lastPassiveActivityAt = nil
        timeoutCoordinator?.stop()
        await engine?.pauseBackgroundWork()
        await timeoutCoordinator?.handleSystemEvent(event)
        if store?.isUnlocked == true {
            await engine?.refreshAutoFillHostSessionActivity()
        } else {
            VaultClipboard.shared.clearIfOwned()
        }
        store?.suspendForBackground()
        await database?.suspendForBackground()
    }

    private func prepareForeground() async {
        await bootstrapIfNeeded()

        guard let store, let engine else {
            if currentPhase == .active {
                foregroundReady = true
            }
            return
        }

        let justBootstrapped = didJustBootstrap
        didJustBootstrap = false
        let returningFromBackground = didEnterBackground
        didEnterBackground = false

        if returningFromBackground {
            await database?.resumeFromBackground()
            if !justBootstrapped {
                await store.resumeFromBackground()
            }
        }

        // Evaluate monotonic idle timeout BEFORE starting the watchdog so returning after an
        // expired background interval locks immediately without resetting `lastActivityAt`.
        await timeoutCoordinator?.evaluateIdleTimeout()
        timeoutCoordinator?.start()

        guard currentPhase == .active else { return }
        store.isForegroundReady = true
        foregroundReady = true

        if needsEngineResume {
            if store.isUnlocked {
                await engine.refreshAutoFillHostSessionActivity()
                await engine.resumeBackgroundWork()
            } else if case .locked = store.phase {
                await store.refreshSyncStatus()
            }
            needsEngineResume = false
        }
    }

    // MARK: - Unlocked Session Housekeeping

    func clearUnlockedViewModels() {
        hostSessionRefreshTask?.cancel()
        hostSessionRefreshTask = nil
        lastHostSessionRefreshAt = nil
        lastPassiveActivityAt = nil
        VaultClipboard.shared.clearIfOwned()
    }

    func recordPassiveUserActivity() {
        guard currentPhase == .active, foregroundReady, store?.isUnlocked == true else { return }
        let now = ContinuousClock.now
        if let last = lastPassiveActivityAt, now - last < .seconds(2) {
            return
        }
        lastPassiveActivityAt = now
        recordUserActivity()
    }

    func recordUserActivity() {
        lastPassiveActivityAt = ContinuousClock.now
        timeoutCoordinator?.recordUserActivity()
        guard currentPhase == .active, let store, let engine, store.isUnlocked else { return }
        let now = ContinuousClock.now
        if let last = lastHostSessionRefreshAt, now - last < .seconds(30) {
            return
        }
        lastHostSessionRefreshAt = now
        hostSessionRefreshTask?.cancel()
        hostSessionRefreshTask = Task { [weak engine] in
            guard !Task.isCancelled, let engine else { return }
            await engine.refreshAutoFillHostSessionActivity()
        }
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
            store.isForegroundReady = false
            let timeout = SessionTimeoutCoordinator(store: store)

            // Resolve persisted account, policy, and biometric availability before publishing
            // `store` so the root router mounts directly in its real phase without flashing
            // `.signedOut` -> `.locked` on launch.
            await store.bootstrap()
            if !store.isUnlocked {
                await engine.clearAutoFillHostSession()
            }

            self.database = bootstrapped.database
            self.engine = engine
            self.store = store
            self.timeoutCoordinator = timeout
            self.didJustBootstrap = true
            self.bootstrapError = nil
            logger.notice("OpenVault iOS composition root initialized.")
        } catch {
            logger.error("OpenVault iOS bootstrap failed: \(error.localizedDescription, privacy: .public)")
            self.bootstrapError = error.localizedDescription
        }
    }
}
