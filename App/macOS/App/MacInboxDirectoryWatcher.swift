import CoreFoundation
import Foundation
import VaultAutoFillEngine

/// Lightweight Darwin notification listener waking macOS `OpenVault.app` when the AutoFill
/// extension stages a passkey, `signCount` update, password save, or credential update in the
/// shared Data Protection Keychain.
@MainActor
final class MacInboxDirectoryWatcher {
    private var watchedAccountID: String?
    private var debounceTask: Task<Void, Never>?
    private var onEventsDetected: (@MainActor (String) async -> Void)?
    private var isRegistered = false

    init(inboxDirectoryURL: URL = FileManager.default.temporaryDirectory) {
        _ = inboxDirectoryURL
    }

    isolated deinit {
        stop()
    }

    func watch(accountID: String, onEventsDetected: @escaping @MainActor (String) async -> Void) {
        stop()
        guard !accountID.isEmpty else { return }

        self.watchedAccountID = accountID
        self.onEventsDetected = onEventsDetected

        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let observer = Unmanaged.passUnretained(self).toOpaque()
        CFNotificationCenterAddObserver(
            center,
            observer,
            { _, observer, _, _, _ in
                guard let observer else { return }
                let watcher = Unmanaged<MacInboxDirectoryWatcher>.fromOpaque(observer).takeUnretainedValue()
                Task { @MainActor [weak watcher] in
                    watcher?.scheduleDebouncedDrain()
                }
            },
            AutoFillEventInbox.darwinNotificationName as CFString,
            nil,
            .deliverImmediately
        )
        isRegistered = true
    }

    func stop() {
        if isRegistered {
            let center = CFNotificationCenterGetDarwinNotifyCenter()
            let observer = Unmanaged.passUnretained(self).toOpaque()
            CFNotificationCenterRemoveObserver(
                center,
                observer,
                CFNotificationName(AutoFillEventInbox.darwinNotificationName as CFString),
                nil
            )
            isRegistered = false
        }
        debounceTask?.cancel()
        debounceTask = nil
        watchedAccountID = nil
        onEventsDetected = nil
    }

    private func scheduleDebouncedDrain() {
        guard let accountID = watchedAccountID else { return }
        debounceTask?.cancel()
        debounceTask = Task { @MainActor [weak self] in
            do {
                try await Task.sleep(for: .milliseconds(250))
            } catch {
                return
            }
            guard let self, !Task.isCancelled, self.watchedAccountID == accountID else { return }
            await self.onEventsDetected?(accountID)
        }
    }
}
