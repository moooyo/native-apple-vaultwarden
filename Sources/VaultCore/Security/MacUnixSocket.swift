#if os(macOS)
import Darwin
import Foundation

/// Verified filesystem identity of a bound Unix-domain socket so teardown only unlinks
/// the exact socket inode created by this listener.
package struct BoundUnixSocketIdentity: Equatable, Sendable {
    package let path: String
    package let dev: dev_t
    package let ino: ino_t

    package init(path: String, dev: dev_t, ino: ino_t) {
        self.path = path
        self.dev = dev
        self.ino = ino
    }
}

package enum ExistingUnixSocketState: Equatable, Sendable {
    case absent
    case staleSocket
    case activeListener
    case occupiedByOther
}

package enum MacUnixSocketError: Error, Equatable, Sendable {
    case pathTooLong(Int)
    case activeListener(String)
    case occupiedPath(String)
    case setupFailed(String)
}

/// Shared hardened Darwin Unix-domain socket utilities for `MacAutoFillSessionBridge`
/// and `SSHAgentServer`.
package enum MacUnixSocket {
    package struct ListeningOptions: Sendable {
        package let createParentDirectory: Bool
        package let restrictParentDirectoryPermissions: Bool
        package let allowStickyParentDirectory: Bool
        package let allowSymlinksToSockets: Bool
        package let backlog: Int32

        package init(
            createParentDirectory: Bool,
            restrictParentDirectoryPermissions: Bool,
            allowStickyParentDirectory: Bool,
            allowSymlinksToSockets: Bool,
            backlog: Int32
        ) {
            self.createParentDirectory = createParentDirectory
            self.restrictParentDirectoryPermissions = restrictParentDirectoryPermissions
            self.allowStickyParentDirectory = allowStickyParentDirectory
            self.allowSymlinksToSockets = allowSymlinksToSockets
            self.backlog = backlog
        }
    }

    package static func makeAddress(for path: String) -> sockaddr_un? {
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard !utf8.isEmpty, utf8.count < maxLen else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (index, byte) in utf8.enumerated() {
                buf[index] = byte
            }
        }
        return addr
    }

    package static func probeExisting(
        at path: String,
        allowSymlinksToSockets: Bool = false
    ) -> ExistingUnixSocketState {
        var st = stat()
        if Darwin.lstat(path, &st) != 0 {
            return errno == ENOENT ? .absent : .occupiedByOther
        }
        let fileType = st.st_mode & S_IFMT
        if allowSymlinksToSockets {
            guard fileType == S_IFSOCK || fileType == S_IFLNK else {
                return .occupiedByOther
            }
            // For symlinks, refuse to replace links pointing to non-sockets; only dangling
            // symlinks (ENOENT) or links pointing to stale sockets may be replaced.
            if fileType == S_IFLNK {
                var targetSt = stat()
                if Darwin.fstatat(AT_FDCWD, path, &targetSt, 0) == 0 {
                    guard (targetSt.st_mode & S_IFMT) == S_IFSOCK else {
                        return .occupiedByOther
                    }
                } else if errno != ENOENT {
                    return .occupiedByOther
                }
            }
        } else {
            guard fileType == S_IFSOCK, st.st_uid == geteuid() else {
                return .occupiedByOther
            }
        }

        guard var addr = makeAddress(for: path) else { return .occupiedByOther }

        let probeFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard probeFD >= 0 else { return .occupiedByOther }
        defer { Darwin.close(probeFD) }
        _ = fcntl(probeFD, F_SETFD, FD_CLOEXEC)
        let flags = fcntl(probeFD, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(probeFD, F_SETFL, flags | O_NONBLOCK) }

        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(probeFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if rc == 0 { return .activeListener }
        switch errno {
        case EINPROGRESS, EAGAIN, EISCONN:
            return .activeListener
        case ECONNREFUSED, ENOENT:
            return .staleSocket
        default:
            return .occupiedByOther
        }
    }

    package static func unlinkIfMatching(_ identity: BoundUnixSocketIdentity?) {
        guard let identity else { return }
        var st = stat()
        guard Darwin.lstat(identity.path, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFSOCK,
              st.st_dev == identity.dev,
              st.st_ino == identity.ino else {
            return
        }
        _ = Darwin.unlink(identity.path)
    }

    package static func createListeningSocket(
        at path: String,
        options: ListeningOptions
    ) throws(MacUnixSocketError) -> (fd: Int32, identity: BoundUnixSocketIdentity) {
        let dir = URL(fileURLWithPath: path).deletingLastPathComponent()
        if options.createParentDirectory {
            do {
                if options.restrictParentDirectoryPermissions {
                    try FileManager.default.createDirectory(
                        at: dir,
                        withIntermediateDirectories: true,
                        attributes: [.posixPermissions: 0o700]
                    )
                } else {
                    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
                }
            } catch {
                throw .setupFailed("Failed to create socket parent directory: \(error.localizedDescription)")
            }
        }

        let dirFD = Darwin.open(dir.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            throw .setupFailed("Invalid socket parent directory (errno=\(errno))")
        }
        defer { Darwin.close(dirFD) }

        var dirSt = stat()
        guard Darwin.fstat(dirFD, &dirSt) == 0,
              (dirSt.st_mode & S_IFMT) == S_IFDIR else {
            throw .setupFailed("fstat() failed on socket parent directory (errno=\(errno))")
        }

        let currentUID = geteuid()
        if options.restrictParentDirectoryPermissions {
            guard dirSt.st_uid == currentUID else {
                throw .setupFailed("Socket parent directory is not owned by current user")
            }
            guard Darwin.fchmod(dirFD, 0o700) == 0 else {
                throw .setupFailed("fchmod(0700) on socket parent directory failed (errno=\(errno))")
            }
        } else if options.allowStickyParentDirectory {
            guard dirSt.st_uid == currentUID || (dirSt.st_mode & S_ISVTX) != 0 else {
                throw .setupFailed("Socket parent directory is not owned by current user")
            }
        } else {
            guard dirSt.st_uid == currentUID else {
                throw .setupFailed("Socket parent directory is not owned by current user")
            }
        }

        guard var addr = makeAddress(for: path) else {
            throw .pathTooLong(path.utf8.count)
        }

        switch probeExisting(at: path, allowSymlinksToSockets: options.allowSymlinksToSockets) {
        case .absent:
            break
        case .staleSocket:
            _ = Darwin.unlink(path)
        case .activeListener:
            throw .activeListener(path)
        case .occupiedByOther:
            throw .occupiedPath(path)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw .setupFailed("socket() failed (errno=\(errno))")
        }
        _ = fcntl(fd, F_SETFD, FD_CLOEXEC)

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(fd)
            throw .setupFailed("bind() failed (errno=\(err))")
        }

        var sockSt = stat()
        guard Darwin.lstat(path, &sockSt) == 0,
              (sockSt.st_mode & S_IFMT) == S_IFSOCK,
              sockSt.st_uid == currentUID else {
            let err = errno
            Darwin.close(fd)
            throw .setupFailed("Bound socket verification failed (errno=\(err))")
        }
        let identity = BoundUnixSocketIdentity(path: path, dev: sockSt.st_dev, ino: sockSt.st_ino)

        guard Darwin.chmod(path, 0o600) == 0 else {
            let err = errno
            Darwin.close(fd)
            unlinkIfMatching(identity)
            throw .setupFailed("chmod(0600) failed (errno=\(err))")
        }

        guard Darwin.listen(fd, options.backlog) == 0 else {
            let err = errno
            Darwin.close(fd)
            unlinkIfMatching(identity)
            throw .setupFailed("listen() failed (errno=\(err))")
        }

        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        return (fd, identity)
    }
}
#endif
