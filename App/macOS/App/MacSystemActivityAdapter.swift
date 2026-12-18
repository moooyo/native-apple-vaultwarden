import AppKit
import CoreGraphics
import Foundation
import VaultUI

/// Thin macOS AppKit/NSWorkspace signal adapter forwarding local input events, display sleep/wake,
/// fast user switching, resign-active, and screen-lock distributed notifications into the shared
/// `SessionTimeoutCoordinator`.
@MainActor
final class MacSystemActivityAdapter {
    private static let screenLockedNotification = Notification.Name("com.apple.screenIsLocked")

    private let coordinator: SessionTimeoutCoordinator
    private var localEventMonitor: Any?
    private var workspaceObservers: [any NSObjectProtocol] = []
    private var appObservers: [any NSObjectProtocol] = []
    private var distributedObserver: (any NSObjectProtocol)?
    private var isRunning: Bool = false
    private var lastForwardedActivity: ContinuousClock.Instant = .now - .seconds(10)

    init(coordinator: SessionTimeoutCoordinator) {
        self.coordinator = coordinator
    }

    isolated deinit {
        stop()
    }

    nonisolated static func systemIdleSeconds() -> TimeInterval {
        CGEventSource.secondsSinceLastEventType(
            .combinedSessionState,
            eventType: CGEventType(rawValue: ~0)!
        )
    }

    func start() {
        guard !isRunning else { return }
        isRunning = true

        localEventMonitor = NSEvent.addLocalMonitorForEvents(
            matching: [.leftMouseDown, .rightMouseDown, .otherMouseDown, .keyDown, .scrollWheel]
        ) { [weak self] event in
            MainActor.assumeIsolated {
                guard let self else { return }
                let now = ContinuousClock.now
                if now - self.lastForwardedActivity >= .seconds(1) {
                    self.lastForwardedActivity = now
                    self.coordinator.recordUserActivity()
                }
            }
            return event
        }

        let workspaceCenter = NSWorkspace.shared.notificationCenter
        workspaceObservers = [
            workspaceCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.sleep)
                }
            },
            workspaceCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.evaluateIdleTimeout()
                }
            },
            workspaceCenter.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.screenLock)
                }
            },
        ]

        // Map explicit app-hide (not transient resign-active such as Touch ID prompts) to `.background`
        // so `.immediately` auto-lock never locks the vault mid-authentication or menu-bar interaction.
        appObservers = [
            NotificationCenter.default.addObserver(forName: NSApplication.didHideNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.background)
                }
            }
        ]

        distributedObserver = DistributedNotificationCenter.default().addObserver(
            forName: Self.screenLockedNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                await self?.coordinator.handleSystemEvent(.screenLock)
            }
        }

        coordinator.start()
    }

    func stop() {
        guard isRunning else { return }
        isRunning = false

        if let localEventMonitor {
            NSEvent.removeMonitor(localEventMonitor)
            self.localEventMonitor = nil
        }

        let workspaceCenter = NSWorkspace.shared.notificationCenter
        for observer in workspaceObservers { workspaceCenter.removeObserver(observer) }
        workspaceObservers.removeAll()

        for observer in appObservers { NotificationCenter.default.removeObserver(observer) }
        appObservers.removeAll()

        if let distributedObserver {
            DistributedNotificationCenter.default().removeObserver(distributedObserver)
            self.distributedObserver = nil
        }

        coordinator.stop()
    }
}
