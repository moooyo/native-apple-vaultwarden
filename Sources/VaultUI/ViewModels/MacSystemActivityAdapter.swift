#if os(macOS)
import AppKit
import CoreGraphics
import Foundation

/// Thin macOS AppKit/NSWorkspace signal adapter forwarding local input events, system sleep,
/// system/display wake idle re-evaluation, fast user switching, window hide/minimize/close,
/// and true screen-lock distributed notifications into the shared `SessionTimeoutCoordinator`.
///
/// Intentionally does NOT map `NSWorkspace.screensDidSleepNotification` to `.sleep` (display-only
/// sleep such as `pmset displaysleepnow` or closed-lid awake utilities is neither system sleep nor
/// screen lock) and does NOT map `com.apple.screensaver.didstart` to `.screenLock` (starting a
/// screen saver does not lock the session when macOS's password-after-screensaver delay is non-zero;
/// genuine locks emit `com.apple.screenIsLocked` or `sessionDidResignActiveNotification`).
@MainActor
public final class MacSystemActivityAdapter {
    public static let screenLockedNotification = Notification.Name("com.apple.screenIsLocked")

    private let coordinator: SessionTimeoutCoordinator
    private let workspaceNotificationCenter: NotificationCenter
    private let appNotificationCenter: NotificationCenter
    private let distributedNotificationCenter: NotificationCenter
    private let installLocalEventMonitor: Bool

    private var localEventMonitor: Any?
    private var workspaceObservers: [any NSObjectProtocol] = []
    private var appObservers: [any NSObjectProtocol] = []
    private var distributedObserver: (any NSObjectProtocol)?
    private var isRunning: Bool = false
    private var lastForwardedActivity: ContinuousClock.Instant = .now - .seconds(10)

    public init(
        coordinator: SessionTimeoutCoordinator,
        workspaceNotificationCenter: NotificationCenter = NSWorkspace.shared.notificationCenter,
        appNotificationCenter: NotificationCenter = .default,
        distributedNotificationCenter: NotificationCenter = DistributedNotificationCenter.default(),
        installLocalEventMonitor: Bool = true
    ) {
        self.coordinator = coordinator
        self.workspaceNotificationCenter = workspaceNotificationCenter
        self.appNotificationCenter = appNotificationCenter
        self.distributedNotificationCenter = distributedNotificationCenter
        self.installLocalEventMonitor = installLocalEventMonitor
    }

    isolated deinit {
        stop()
    }

    public nonisolated static func systemIdleSeconds() -> TimeInterval {
        CGEventSource.secondsSinceLastEventType(
            .combinedSessionState,
            eventType: CGEventType(rawValue: ~0)!
        )
    }

    public func start() {
        guard !isRunning else { return }
        isRunning = true

        if installLocalEventMonitor {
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
        }

        workspaceObservers = [
            workspaceNotificationCenter.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.sleep)
                }
            },
            workspaceNotificationCenter.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.evaluateIdleTimeout()
                }
            },
            workspaceNotificationCenter.addObserver(forName: NSWorkspace.screensDidWakeNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.evaluateIdleTimeout()
                }
            },
            workspaceNotificationCenter.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.screenLock)
                }
            },
        ]

        // Map explicit app-hide and minimizing/closing the last visible standard window to `.background`
        // for `.immediately` auto-lock. Intentionally do NOT observe `didResignActiveNotification` so
        // switching to another app (e.g., Safari) to paste a copied password or completing a Touch ID
        // prompt never unexpectedly locks the vault.
        appObservers = [
            appNotificationCenter.addObserver(forName: NSApplication.didHideNotification, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in
                    await self?.coordinator.handleSystemEvent(.background)
                }
            },
            appNotificationCenter.addObserver(forName: NSWindow.willMiniaturizeNotification, object: nil, queue: .main) { [weak self] notification in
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
            appNotificationCenter.addObserver(forName: NSWindow.willCloseNotification, object: nil, queue: .main) { [weak self] notification in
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

        distributedObserver = distributedNotificationCenter.addObserver(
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

    public func stop() {
        guard isRunning else { return }
        isRunning = false

        if let localEventMonitor {
            NSEvent.removeMonitor(localEventMonitor)
            self.localEventMonitor = nil
        }

        for observer in workspaceObservers { workspaceNotificationCenter.removeObserver(observer) }
        workspaceObservers.removeAll()

        for observer in appObservers { appNotificationCenter.removeObserver(observer) }
        appObservers.removeAll()

        if let distributedObserver {
            distributedNotificationCenter.removeObserver(distributedObserver)
            self.distributedObserver = nil
        }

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
#endif
