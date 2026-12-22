import AppKit
import CoreGraphics
import Foundation
import VaultUI

/// Thin macOS AppKit/NSWorkspace signal adapter forwarding local input events, system/display
/// sleep/wake, fast user switching, window hide/minimize/close, screensaver, and screen-lock
/// distributed notifications into the shared `SessionTimeoutCoordinator`.
@MainActor
final class MacSystemActivityAdapter {
    private static let screenLockedNotification = Notification.Name("com.apple.screenIsLocked")
    private static let screensaverDidStartNotification = Notification.Name("com.apple.screensaver.didstart")

    private let coordinator: SessionTimeoutCoordinator
    private var localEventMonitor: Any?
    private var workspaceObservers: [any NSObjectProtocol] = []
    private var appObservers: [any NSObjectProtocol] = []
    private var distributedObservers: [any NSObjectProtocol] = []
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
            workspaceCenter.addObserver(forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.sleep)
                }
            },
            workspaceCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.evaluateIdleTimeout()
                }
            },
            workspaceCenter.addObserver(forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main) { [weak self] _ in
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

        // Map explicit app-hide and minimizing/closing the last visible standard window to `.background`
        // for `.immediately` auto-lock. Intentionally do NOT observe `didResignActiveNotification` so
        // switching to another app (e.g., Safari) to paste a copied password or completing a Touch ID
        // prompt never unexpectedly locks the vault.
        let defaultCenter = NotificationCenter.default
        appObservers = [
            defaultCenter.addObserver(forName: NSApplication.didHideNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.background)
                }
            },
            defaultCenter.addObserver(forName: NSWindow.willMiniaturizeNotification, object: nil, queue: .main) { [weak self] notification in
                guard let window = notification.object as? NSWindow else { return }
                MainActor.assumeIsolated {
                    guard let self, self.isStandardAppWindow(window), !self.hasOtherVisibleStandardWindow(excluding: window) else {
                        return
                    }
                    Task { @MainActor [weak self] in
                        await self?.coordinator.handleSystemEvent(.background)
                    }
                }
            },
            defaultCenter.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { [weak self] notification in
                guard let window = notification.object as? NSWindow else { return }
                MainActor.assumeIsolated {
                    guard let self, self.isStandardAppWindow(window), !self.hasOtherVisibleStandardWindow(excluding: window) else {
                        return
                    }
                    Task { @MainActor [weak self] in
                        await self?.coordinator.handleSystemEvent(.background)
                    }
                }
            },
        ]

        let distributedCenter = DistributedNotificationCenter.default()
        distributedObservers = [
            distributedCenter.addObserver(
                forName: Self.screenLockedNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.screenLock)
                }
            },
            distributedCenter.addObserver(
                forName: Self.screensaverDidStartNotification,
                object: nil,
                queue: .main
            ) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.screenLock)
                }
            },
        ]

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

        let defaultCenter = NotificationCenter.default
        for observer in appObservers { defaultCenter.removeObserver(observer) }
        appObservers.removeAll()

        let distributedCenter = DistributedNotificationCenter.default()
        for observer in distributedObservers { distributedCenter.removeObserver(observer) }
        distributedObservers.removeAll()

        coordinator.stop()
    }

    private func isStandardAppWindow(_ window: NSWindow) -> Bool {
        !(window is NSPanel) && window.sheetParent == nil && window.canBecomeMain
    }

    private func hasOtherVisibleStandardWindow(excluding window: NSWindow) -> Bool {
        NSApp.windows.contains { other in
            other !== window
                && isStandardAppWindow(other)
                && other.isVisible
                && !other.isMiniaturized
        }
    }
}
