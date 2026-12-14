import Darwin
import Foundation
import VaultAutoFillEngine

/// Lightweight `DispatchSource` filesystem watcher monitoring the shared App Group
/// `AutoFillEventInbox` directory so macOS `OpenVault.app` drains extension-staged passkeys,
/// `signCount` updates, password saves, and credential update reports within ~250 ms without
/// requiring the user to bring the main window to the foreground.
@MainActor
final class MacInboxDirectoryWatcher {
    private let inboxDirectoryURL: URL
    private let queue = DispatchQueue(label: "dev.moooyo.openvault.macos.inbox-watcher", qos: .utility)

    private var watchedAccountID: String?
    private var parentSource: (any DispatchSourceFileSystemObject)?
    private var accountSource: (any DispatchSourceFileSystemObject)?
    private var debounceTask: Task<Void, Never>?
    private var onEventsDetected: (@MainActor (String) async -> Void)?

    init(inboxDirectoryURL: URL) {
        self.inboxDirectoryURL = inboxDirectoryURL
    }

    isolated deinit {
        stop()
    }

    /// Begins watching `<inboxDirectoryURL>` and `<inboxDirectoryURL>/<accountTag>` for `accountID`.
    func watch(accountID: String, onEventsDetected: @escaping @MainActor (String) async -> Void) {
        stop()
        guard !accountID.isEmpty else { return }

        self.watchedAccountID = accountID
        self.onEventsDetected = onEventsDetected

        try? FileManager.default.createDirectory(
            at: inboxDirectoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )

        parentSource = makeSource(for: inboxDirectoryURL) { [weak self] in
            Task { @MainActor [weak self] in
                self?.attachAccountWatcherIfNeeded()
                self?.scheduleDebouncedDrain()
            }
        }
        attachAccountWatcherIfNeeded()
    }

    /// Cancels all `DispatchSource` monitors and pending debounce tasks.
    func stop() {
        debounceTask?.cancel()
        debounceTask = nil
        accountSource?.cancel()
        accountSource = nil
        parentSource?.cancel()
        parentSource = nil
        watchedAccountID = nil
        onEventsDetected = nil
    }

    private func attachAccountWatcherIfNeeded() {
        guard accountSource == nil, let accountID = watchedAccountID else { return }
        let accountDir = inboxDirectoryURL.appendingPathComponent(
            AutoFillEventInbox.accountTag(for: accountID),
            isDirectory: true
        )
        guard FileManager.default.fileExists(atPath: accountDir.path) else { return }
        accountSource = makeSource(for: accountDir) { [weak self] in
            Task { @MainActor [weak self] in
                self?.scheduleDebouncedDrain()
            }
        }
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

    private func makeSource(
        for directoryURL: URL,
        handler: @escaping @Sendable () -> Void
    ) -> (any DispatchSourceFileSystemObject)? {
        let fd = Darwin.open(directoryURL.path, O_EVTONLY)
        guard fd >= 0 else { return nil }
        let source = DispatchSource.makeFileSystemObjectSource(
            fileDescriptor: fd,
            eventMask: [.write, .extend, .rename, .attrib],
            queue: queue
        )
        source.setEventHandler(handler: handler)
        source.setCancelHandler {
            _ = Darwin.close(fd)
        }
        source.resume()
        return source
    }
}
