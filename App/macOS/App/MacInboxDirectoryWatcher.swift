import Darwin
import Foundation
import notify
import VaultAutoFillEngine

/// Lightweight Darwin notification listener waking macOS `OpenVault.app` when the AutoFill
/// extension stages a passkey, `signCount` update, password save, or credential update.
///
/// Uses `notify_register_dispatch` on `DispatchQueue.main` so callback delivery and
/// `notify_cancel` teardown are serialized on the main actor with zero raw observer pointers.
@MainActor
final class MacInboxDirectoryWatcher {
    private var watchedAccountID: String?
    private var debounceTask: Task<Void, Never>?
    private var onEventsDetected: (@MainActor (String) async -> Void)?
    private var notifyToken: Int32 = NOTIFY_TOKEN_INVALID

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

        var token: Int32 = NOTIFY_TOKEN_INVALID
        let status = notify_register_dispatch(
            AutoFillOutboxEventStore.darwinNotificationName,
            &token,
            DispatchQueue.main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.scheduleDebouncedDrain()
            }
        }
        if status == NOTIFY_STATUS_OK {
            self.notifyToken = token
        }
    }

    func stop() {
        if notifyToken != NOTIFY_TOKEN_INVALID {
            notify_cancel(notifyToken)
            notifyToken = NOTIFY_TOKEN_INVALID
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
