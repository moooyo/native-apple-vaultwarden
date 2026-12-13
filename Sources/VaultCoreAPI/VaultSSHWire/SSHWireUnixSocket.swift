#if os(macOS)
import Darwin
import Dispatch
import Foundation
import os

/// POSIX `(st_dev, st_ino)` identity for verifying ownership and target stability
/// of Unix-domain sockets and compatibility symlinks.
public struct SSHWireFileIdentity: Equatable, Hashable, Sendable {
    public let dev: dev_t
    public let ino: ino_t

    public init(dev: dev_t, ino: ino_t) {
        self.dev = dev
        self.ino = ino
    }
}

/// Non-blocking async Unix-domain socket I/O helper built on `DispatchSource` read/write
/// sources and `DispatchSourceTimer`, avoiding any blocking calls on Swift's cooperative
/// thread pool.
///
/// The caller must configure `fd` with `SSHWireSocketLifecycle.configureNonBlockingAndSafeFlags(_:)`
/// (setting `O_NONBLOCK`, `SO_NOSIGPIPE`, and `FD_CLOEXEC`) prior to performing I/O.
public final class SSHWireAsyncUnixSocket: @unchecked Sendable {
    public static let defaultIdleTimeout: Duration = .seconds(30)
    public static let defaultIOTimeout: Duration = .seconds(3)
    public static let maxPacketBytes: Int = SSHWireCodec.maxPacketBytes

    private enum EventKind {
        case read
        case write
    }

    private enum WaitOutcome: Sendable {
        case ready
        case timedOut
        case cancelled
    }

    private struct SendableDispatchSource: @unchecked Sendable {
        let raw: any DispatchSourceProtocol
        func cancel() { raw.cancel() }
    }

    private struct WaitState: @unchecked Sendable {
        var outcome: WaitOutcome?
        var source: SendableDispatchSource?
        var timer: SendableDispatchSource?
        var earlyCancelled = false
    }

    private let fdLock = OSAllocatedUnfairLock<Int32>(initialState: -1)
    private let queue: DispatchQueue

    public init(fd: Int32, queue: DispatchQueue) {
        self.queue = queue
        self.fdLock.withLock { $0 = fd }
    }

    deinit {
        close()
    }

    /// Idempotently closes the underlying file descriptor.
    public func close() {
        let fd = fdLock.withLock { current -> Int32 in
            let old = current
            current = -1
            return old
        }
        if fd >= 0 {
            _ = Darwin.close(fd)
        }
    }

    private func currentFD() throws -> Int32 {
        let fd = fdLock.withLock { $0 }
        guard fd >= 0 else {
            throw POSIXError(.EBADF)
        }
        return fd
    }

    /// Reads exactly `count` bytes without blocking the cooperative pool.
    ///
    /// When `allowEOFAtStart` is `true` and the peer closes cleanly before sending any byte
    /// of this read, returns an empty `Data`.
    public func readExact(
        _ count: Int,
        timeout: Duration = SSHWireAsyncUnixSocket.defaultIOTimeout,
        allowEOFAtStart: Bool = false
    ) async throws -> Data {
        guard count > 0 else { return Data() }
        var buffer = [UInt8](repeating: 0, count: count)
        var totalRead = 0
        let deadline = ContinuousClock.now.advanced(by: timeout)

        while totalRead < count {
            try Task.checkCancellation()
            let fd = try currentFD()

            let n: Int = buffer.withUnsafeMutableBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: totalRead), count - totalRead)
            }

            if n > 0 {
                totalRead += n
                continue
            }
            if n == 0 {
                if totalRead == 0 && allowEOFAtStart {
                    return Data()
                }
                throw POSIXError(.ECONNRESET)
            }

            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else {
                    throw POSIXError(.ETIMEDOUT)
                }
                let outcome = await waitForEvent(fd: fd, kind: .read, timeout: remaining)
                switch outcome {
                case .ready:
                    continue
                case .timedOut:
                    throw POSIXError(.ETIMEDOUT)
                case .cancelled:
                    throw CancellationError()
                }
            }
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }

        return Data(buffer)
    }

    /// Writes all bytes of `data` without blocking the cooperative pool.
    public func writeAll(
        _ data: Data,
        timeout: Duration = SSHWireAsyncUnixSocket.defaultIOTimeout
    ) async throws {
        guard !data.isEmpty else { return }
        let bytes = Array(data)
        var totalWritten = 0
        let deadline = ContinuousClock.now.advanced(by: timeout)

        while totalWritten < bytes.count {
            try Task.checkCancellation()
            let fd = try currentFD()

            let n: Int = bytes.withUnsafeBytes { rawBuf in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: totalWritten), bytes.count - totalWritten)
            }

            if n > 0 {
                totalWritten += n
                continue
            }

            let err = errno
            if err == EINTR { continue }
            if err == EAGAIN || err == EWOULDBLOCK {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else {
                    throw POSIXError(.ETIMEDOUT)
                }
                let outcome = await waitForEvent(fd: fd, kind: .write, timeout: remaining)
                switch outcome {
                case .ready:
                    continue
                case .timedOut:
                    throw POSIXError(.ETIMEDOUT)
                case .cancelled:
                    throw CancellationError()
                }
            }
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EIO)
        }
    }

    /// Reads one length-prefixed OpenSSH agent wire frame.
    ///
    /// Returns `nil` on clean peer EOF before the 4-byte length header.
    /// Throws `SSHWireError.malformed` or `SSHWireError.packetTooLarge` if the header
    /// declares an invalid or oversized frame length (`> maxPacketBytes`).
    public func readFrame(
        idleTimeout: Duration = SSHWireAsyncUnixSocket.defaultIdleTimeout,
        ioTimeout: Duration = SSHWireAsyncUnixSocket.defaultIOTimeout,
        maxPacketBytes: Int = SSHWireAsyncUnixSocket.maxPacketBytes
    ) async throws -> Data? {
        let header = try await readExact(4, timeout: idleTimeout, allowEOFAtStart: true)
        if header.isEmpty {
            return nil
        }
        let payloadLength = try SSHWireCodec.decodeFrameLength(
            from: header,
            maxPacketBytes: maxPacketBytes
        )
        return try await readExact(payloadLength, timeout: ioTimeout, allowEOFAtStart: false)
    }

    /// Encodes and writes one length-prefixed OpenSSH agent wire frame.
    public func writeFrame(
        payload: Data,
        timeout: Duration = SSHWireAsyncUnixSocket.defaultIOTimeout,
        maxPacketBytes: Int = SSHWireAsyncUnixSocket.maxPacketBytes
    ) async throws {
        let frame = try SSHWireCodec.frame(payload: payload, maxPacketBytes: maxPacketBytes)
        try await writeAll(frame, timeout: timeout)
    }

    private func waitForEvent(
        fd: Int32,
        kind: EventKind,
        timeout: Duration
    ) async -> WaitOutcome {
        if Task.isCancelled {
            return .cancelled
        }

        let state = OSAllocatedUnfairLock<WaitState>(initialState: WaitState())

        @Sendable func finish(_ outcome: WaitOutcome) {
            let sourceToCancel: SendableDispatchSource? = state.withLock { s in
                guard s.outcome == nil else { return nil }
                if let src = s.source {
                    s.outcome = outcome
                    return src
                } else {
                    if outcome == .cancelled {
                        s.earlyCancelled = true
                    }
                    return nil
                }
            }
            sourceToCancel?.cancel()
        }

        return await withTaskCancellationHandler {
            await withCheckedContinuation { (continuation: CheckedContinuation<WaitOutcome, Never>) in
                let rawSource: any DispatchSourceProtocol = switch kind {
                case .read:
                    DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
                case .write:
                    DispatchSource.makeWriteSource(fileDescriptor: fd, queue: queue)
                }
                let rawTimer = DispatchSource.makeTimerSource(queue: queue)
                let wrappedSource = SendableDispatchSource(raw: rawSource)
                let wrappedTimer = SendableDispatchSource(raw: rawTimer)

                rawSource.setEventHandler {
                    finish(.ready)
                }
                rawTimer.setEventHandler {
                    finish(.timedOut)
                }
                // Resume continuation ONLY inside cancelHandler so libdispatch has fully
                // unregistered the kevent before the caller can close `fd`.
                rawSource.setCancelHandler {
                    wrappedTimer.cancel()
                    let finalOutcome = state.withLock { s -> WaitOutcome in
                        s.source = nil
                        s.timer = nil
                        return s.outcome ?? .cancelled
                    }
                    continuation.resume(returning: finalOutcome)
                }

                let nanos = Self.nanoseconds(from: timeout)
                rawTimer.schedule(deadline: .now() + .nanoseconds(nanos), leeway: .milliseconds(5))

                let wasEarlyCancelled = state.withLock { s -> Bool in
                    s.source = wrappedSource
                    s.timer = wrappedTimer
                    return s.earlyCancelled
                }

                rawTimer.resume()
                rawSource.resume()

                if wasEarlyCancelled {
                    finish(.cancelled)
                }
            }
        } onCancel: {
            finish(.cancelled)
        }
    }

    private static func nanoseconds(from duration: Duration) -> Int {
        let components = duration.components
        let secNanos = components.seconds.multipliedReportingOverflow(by: 1_000_000_000)
        if secNanos.overflow { return Int.max }
        let attoNanos = components.attoseconds / 1_000_000_000
        let total = secNanos.partialValue.addingReportingOverflow(attoNanos)
        if total.overflow || total.partialValue <= 0 {
            return total.overflow ? Int.max : 1
        }
        return Int(min(total.partialValue, Int64(Int.max)))
    }
}

/// Hardened Unix-domain socket binding, stale-socket probing, and compatibility
/// symlink reconciliation helpers shared across macOS SSH agent listeners.
public enum SSHWireSocketLifecycle {
    /// Applies `SO_NOSIGPIPE`, `FD_CLOEXEC`, and `O_NONBLOCK` to a socket file descriptor.
    public static func configureNonBlockingAndSafeFlags(_ fd: Int32) throws {
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )

        let fdFlags = Darwin.fcntl(fd, F_GETFD, 0)
        if fdFlags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC)
        }

        let statusFlags = Darwin.fcntl(fd, F_GETFL, 0)
        guard statusFlags >= 0,
              Darwin.fcntl(fd, F_SETFL, statusFlags | O_NONBLOCK) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    /// Validates that `path` fits inside `sockaddr_un.sun_path` with a NUL terminator.
    public static func validateSocketPathLength(_ path: String) throws {
        let maxLen = MemoryLayout.size(ofValue: sockaddr_un().sun_path)
        let utf8Count = path.utf8.count
        guard utf8Count > 0, utf8Count < maxLen else {
            throw POSIXError(.ENAMETOOLONG)
        }
    }

    /// Builds a NUL-terminated `sockaddr_un` structure for `path`.
    public static func makeSockAddrUn(path: String) throws -> sockaddr_un {
        try validateSocketPathLength(path)
        var addr = sockaddr_un()
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, byte) in utf8.enumerated() {
                raw[idx] = byte
            }
        }
        return addr
    }

    /// Ensures the parent directory of `socketPath` exists, is a real directory owned by
    /// `geteuid()`, and has `0o700` permissions (no group/other access).
    public static func prepareSecureParentDirectory(for socketPath: String) throws {
        let dirPath = URL(fileURLWithPath: socketPath).deletingLastPathComponent().path
        var st = stat()
        if Darwin.lstat(dirPath, &st) != 0 {
            guard errno == ENOENT else {
                throw CocoaError(.fileWriteNoPermission)
            }
            try FileManager.default.createDirectory(
                atPath: dirPath,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
            )
            guard Darwin.lstat(dirPath, &st) == 0 else {
                throw CocoaError(.fileWriteNoPermission)
            }
        }
        guard (st.st_mode & S_IFMT) == S_IFDIR, st.st_uid == Darwin.geteuid() else {
            throw CocoaError(.fileWriteNoPermission)
        }
        if (st.st_mode & 0o077) != 0 {
            guard Darwin.chmod(dirPath, 0o700) == 0 else {
                throw CocoaError(.fileWriteNoPermission)
            }
        }
    }

    /// Removes an existing Unix-domain socket at `socketPath` ONLY when:
    /// - `lstat` confirms `S_IFSOCK` and `st_uid == geteuid()`, AND
    /// - an active `connect()` probe fails with `ECONNREFUSED` (proving no live listener).
    public static func removeStaleSocketIfOwned(at socketPath: String) throws {
        var st = stat()
        guard Darwin.lstat(socketPath, &st) == 0 else {
            if errno == ENOENT { return }
            throw CocoaError(.fileWriteFileExists)
        }

        guard (st.st_mode & S_IFMT) == S_IFSOCK, st.st_uid == Darwin.geteuid() else {
            throw CocoaError(.fileWriteFileExists)
        }

        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        defer { _ = Darwin.close(probeFD) }

        var addr = try makeSockAddrUn(path: socketPath)
        let connectResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(probeFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if connectResult == 0 || errno != ECONNREFUSED {
            throw CocoaError(.fileWriteFileExists)
        }

        guard Darwin.unlink(socketPath) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }

    /// Safely binds and listens on a non-blocking `0o600` Unix-domain socket at `path`.
    public static func bindUnixSocket(at path: String, backlog: Int32 = 16) throws -> Int32 {
        try validateSocketPathLength(path)
        try prepareSecureParentDirectory(for: path)
        try removeStaleSocketIfOwned(at: path)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        var didBind = false
        do {
            try configureNonBlockingAndSafeFlags(fd)

            var addr = try makeSockAddrUn(path: path)
            let bindRC = withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            guard bindRC == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            didBind = true

            guard Darwin.chmod(path, 0o600) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }

            guard Darwin.listen(fd, backlog) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            return fd
        } catch {
            _ = Darwin.close(fd)
            if didBind {
                unlinkSocketIfOwned(at: path)
            }
            throw error
        }
    }

    /// Returns `(st_dev, st_ino)` if `path` is a Unix-domain socket owned by `geteuid()`.
    public static func statOwnedSocketIdentity(at path: String) -> SSHWireFileIdentity? {
        var st = stat()
        guard Darwin.lstat(path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_uid == Darwin.geteuid() else {
            return nil
        }
        return SSHWireFileIdentity(dev: st.st_dev, ino: st.st_ino)
    }

    /// Unlinks `socketPath` only if it is an owned `S_IFSOCK` matching `expectedIdentity` (when provided).
    public static func unlinkSocketIfOwned(
        at socketPath: String,
        expectedIdentity: SSHWireFileIdentity? = nil
    ) {
        var st = stat()
        guard Darwin.lstat(socketPath, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_uid == Darwin.geteuid() else {
            return
        }
        if let expectedIdentity,
           st.st_dev != expectedIdentity.dev || st.st_ino != expectedIdentity.ino {
            return
        }
        _ = Darwin.unlink(socketPath)
    }

    /// Checks whether `symlinkPath` resolves to `expectedTargetIdentity` (`dev:ino`) or
    /// literally targets `expectedTargetPath` via `readlink`.
    public static func symlinkPointsToSocket(
        at symlinkPath: String,
        expectedTargetPath: String,
        expectedTargetIdentity: SSHWireFileIdentity?
    ) -> Bool {
        if let expectedTargetIdentity {
            var targetStat = stat()
            if Darwin.fstatat(AT_FDCWD, symlinkPath, &targetStat, 0) == 0,
               targetStat.st_dev == expectedTargetIdentity.dev,
               targetStat.st_ino == expectedTargetIdentity.ino {
                return true
            }
        }
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX))
        let len = Darwin.readlink(symlinkPath, &buffer, buffer.count - 1)
        if len > 0 {
            let targetBytes = buffer.prefix(len).map { UInt8(bitPattern: $0) }
            if String(bytes: targetBytes, encoding: .utf8) == expectedTargetPath {
                return true
            }
        }
        return false
    }

    /// Safely installs or removes a compatibility symlink at `symlinkPath` pointing to `socketPath`.
    ///
    /// Security invariants:
    /// - Never overwrites or removes a non-symlink or another user's filesystem entry.
    /// - Verifies `S_IFLNK`, `st_uid == geteuid()`, and resolved target `(dev, ino)` after creation.
    /// - When removing (`shouldLink == false`), unlinks ONLY if the symlink actually targets our socket.
    public static func reconcileCompatSymlink(
        at symlinkPath: String,
        socketPath: String,
        shouldLink: Bool,
        expectedTargetIdentity: SSHWireFileIdentity? = nil
    ) {
        let expectedIdentity = expectedTargetIdentity ?? statOwnedSocketIdentity(at: socketPath)

        var st = stat()
        let exists = Darwin.lstat(symlinkPath, &st) == 0
        let lstatErrno = exists ? 0 : errno
        let isOwnedSymlink = exists
            && ((st.st_mode & S_IFMT) == S_IFLNK)
            && (st.st_uid == Darwin.geteuid())

        if shouldLink {
            if exists {
                guard isOwnedSymlink else {
                    return
                }
                if symlinkPointsToSocket(
                    at: symlinkPath,
                    expectedTargetPath: socketPath,
                    expectedTargetIdentity: expectedIdentity
                ) {
                    return
                }
                guard Darwin.unlink(symlinkPath) == 0 else {
                    return
                }
            } else if lstatErrno != ENOENT {
                return
            }

            guard Darwin.symlink(socketPath, symlinkPath) == 0 else {
                return
            }

            // Post-creation verification: confirm symlink metadata (S_IFLNK + UID) and resolved target.
            var linkStat = stat()
            guard Darwin.lstat(symlinkPath, &linkStat) == 0,
                  (linkStat.st_mode & S_IFMT) == S_IFLNK,
                  linkStat.st_uid == Darwin.geteuid() else {
                _ = Darwin.unlink(symlinkPath)
                return
            }
            if let expectedIdentity {
                var targetStat = stat()
                guard Darwin.fstatat(AT_FDCWD, symlinkPath, &targetStat, 0) == 0,
                      targetStat.st_dev == expectedIdentity.dev,
                      targetStat.st_ino == expectedIdentity.ino else {
                    _ = Darwin.unlink(symlinkPath)
                    return
                }
            }
        } else if isOwnedSymlink {
            if symlinkPointsToSocket(
                at: symlinkPath,
                expectedTargetPath: socketPath,
                expectedTargetIdentity: expectedIdentity
            ) {
                _ = Darwin.unlink(symlinkPath)
            }
        }
    }
}
#endif
