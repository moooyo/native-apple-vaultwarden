import CDarwinIO
import Darwin
import Foundation

/// Shared durable atomic filesystem I/O helpers used by `AutoFillSnapshotStore` and
/// `AutoFillEventInbox`.
///
/// Guarantees:
/// - On iOS, creates temporary files via `open_dprotected_np` with `PROTECTION_CLASS_COMPLETE (1)`
///   before writing a single byte.
/// - Sets `isExcludedFromBackup = true` on the temp file prior to atomic rename.
/// - Calls `fsync(fd)` before closing, uses `renamex_np(..., RENAME_EXCL)` for exclusive
///   write-once `.ovevt` files (throwing `SecurityBridgeError.duplicate` on `EEXIST`) or
///   `rename` for atomic snapshot swaps, and `fsync`s the parent directory.
/// - Sweeps orphan `.tmp` files older than `maxAge` (default 60 seconds) during host publish/drain.
package enum DurableAtomicFileIO {
    /// Darwin `PROTECTION_CLASS_A` / `NSFileProtectionComplete` numeric class constant.
    private static let protectionClassComplete: Int32 = 1

    package static func isSymlink(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    package static func isRegularFile(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFREG
    }

    /// Writes `data` atomically to `destinationURL` inside `directory`.
    ///
    /// - Parameters:
    ///   - data: File bytes to write.
    ///   - destinationURL: Final target file path.
    ///   - directory: Parent directory (must already exist and not be a symlink).
    ///   - exclusive: When `true`, uses `renamex_np(..., RENAME_EXCL)` and throws
    ///     `SecurityBridgeError.duplicate` if `destinationURL` already exists.
    package static func writeAtomically(
        _ data: Data,
        to destinationURL: URL,
        in directory: URL,
        exclusive: Bool
    ) throws {
        if isSymlink(directory) || isSymlink(destinationURL) {
            throw SecurityBridgeError.storageUnavailable
        }

        let tempURL = directory.appendingPathComponent(
            ".\(destinationURL.lastPathComponent).\(UUID().uuidString.lowercased()).tmp",
            isDirectory: false
        )

        let fd = openProtectedTempFile(at: tempURL)
        guard fd >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }

        var closed = false
        defer {
            if !closed {
                _ = Darwin.close(fd)
            }
        }

        do {
            try data.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let count = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if count < 0 {
                        if errno == EINTR { continue }
                        throw SecurityBridgeError.storageUnavailable
                    }
                    if count == 0 {
                        throw SecurityBridgeError.storageUnavailable
                    }
                    written += count
                }
            }

            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var mutableTemp = tempURL
            try? mutableTemp.setResourceValues(values)

            try fsyncFD(fd, allowUnsupported: false)
            _ = Darwin.close(fd)
            closed = true

            if exclusive {
                if Darwin.renamex_np(tempURL.path, destinationURL.path, UInt32(RENAME_EXCL)) != 0 {
                    let err = errno
                    _ = Darwin.unlink(tempURL.path)
                    if err == EEXIST {
                        throw SecurityBridgeError.duplicate
                    }
                    throw SecurityBridgeError.storageUnavailable
                }
            } else {
                if Darwin.rename(tempURL.path, destinationURL.path) != 0 {
                    _ = Darwin.unlink(tempURL.path)
                    throw SecurityBridgeError.storageUnavailable
                }
            }

            try fsyncDirectory(directory)
        } catch {
            _ = Darwin.unlink(tempURL.path)
            throw error
        }
    }

    /// Removes stale orphan `.tmp` files (strictly regular dotfiles, never symlinks) in `directory`
    /// whose modification timestamp is strictly older than `maxAge` relative to `now`.
    @discardableResult
    package static func sweepStaleTempFiles(
        in directory: URL,
        olderThan maxAge: TimeInterval = 60,
        now: Date = Date()
    ) -> Int {
        guard !isSymlink(directory) else { return 0 }
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: nil,
            options: [.skipsSubdirectoryDescendants]
        ) else {
            return 0
        }

        let cutoffEpoch = now.timeIntervalSince1970 - max(0, maxAge)
        var removed = 0
        for url in entries {
            let name = url.lastPathComponent
            guard name.hasPrefix("."),
                  (name.hasSuffix(".tmp") || name.contains(".tmp-")) else {
                continue
            }
            var st = stat()
            guard Darwin.lstat(url.path, &st) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG else {
                continue
            }
            let mtime = TimeInterval(st.st_mtimespec.tv_sec)
                + TimeInterval(st.st_mtimespec.tv_nsec) / 1_000_000_000.0
            if mtime < cutoffEpoch {
                if Darwin.unlink(url.path) == 0 {
                    removed += 1
                }
            }
        }
        return removed
    }

    // MARK: - Private Platform Helpers

    private static func openProtectedTempFile(at url: URL) -> Int32 {
        let flags = O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC
        #if os(iOS)
        var fd = openvault_open_dprotected(
            url.path,
            flags,
            protectionClassComplete,
            0,
            0o600
        )
        #if targetEnvironment(simulator)
        if fd < 0 && (errno == ENOTSUP || errno == ENOSYS || errno == EINVAL) {
            fd = Darwin.open(url.path, flags, 0o600)
        }
        #endif
        return fd
        #else
        return Darwin.open(url.path, flags, 0o600)
        #endif
    }

    private static func fsyncFD(_ fd: Int32, allowUnsupported: Bool) throws {
        while true {
            if Darwin.fsync(fd) == 0 {
                return
            }
            let err = errno
            if err == EINTR {
                continue
            }
            if allowUnsupported && (err == EINVAL || err == ENOTSUP) {
                return
            }
            throw SecurityBridgeError.storageUnavailable
        }
    }

    private static func fsyncDirectory(_ directory: URL) throws {
        let dirFD = Darwin.open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }
        defer { _ = Darwin.close(dirFD) }
        try fsyncFD(dirFD, allowUnsupported: true)
    }
}
