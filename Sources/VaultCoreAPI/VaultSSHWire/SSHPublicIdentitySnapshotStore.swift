import Darwin
import Foundation
import VaultPrimitives

/// Lock-free atomic publisher/reader for `<directoryURL>/identities.bin` shared between
/// `OpenVaultCore.app` (sole writer) and `OpenVaultSSHBridge` (read-only listener).
public actor SSHPublicIdentitySnapshotStore {
    public static let fileName = "identities.bin"

    public let directoryURL: URL

    public init(directoryURL: URL) {
        self.directoryURL = directoryURL
    }

    public var fileURL: URL {
        directoryURL.appendingPathComponent(Self.fileName, isDirectory: false)
    }

    /// Reads the latest published snapshot, or `nil` if absent or malformed.
    public func read() -> SSHPublicIdentitySnapshot? {
        Self.readSynchronously(from: fileURL)
    }

    /// Maximum accepted size of `identities.bin` (4 MiB).
    private static let maximumSnapshotBytes = 4 * 1024 * 1024

    /// Synchronous read helper for low-latency non-actor callers inside `OpenVaultSSHBridge`.
    /// Opens with `O_NOFOLLOW | O_CLOEXEC`, verifies `S_IFREG` + size cap on the open `fd`,
    /// and reads directly from `fd` to eliminate symlink/FIFO/OOM TOCTOU races.
    public static func readSynchronously(from url: URL) -> SSHPublicIdentitySnapshot? {
        guard let data = readRegularFileNoFollow(at: url, maxBytes: maximumSnapshotBytes),
              let snapshot = try? JSONDecoder().decode(SSHPublicIdentitySnapshot.self, from: data),
              snapshot.version == SSHPublicIdentitySnapshot.currentVersion else {
            return nil
        }
        return snapshot
    }

    private static func readRegularFileNoFollow(at url: URL, maxBytes: Int) -> Data? {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0,
              st.st_size <= Int64(maxBytes) else {
            return nil
        }

        let expectedSize = Int(st.st_size)
        var buffer = Data(capacity: expectedSize)
        var chunk = [UInt8](repeating: 0, count: min(65_536, max(1024, expectedSize)))
        while true {
            let count = chunk.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if count == 0 { break }
            if buffer.count + count > maxBytes { return nil }
            buffer.append(contentsOf: chunk.prefix(count))
        }
        return buffer.isEmpty ? nil : buffer
    }

    /// Atomically publishes an updated snapshot, advancing `generation` monotonically
    /// and optionally advancing `lockEpoch`.
    @discardableResult
    public func publish(
        isEnabled: Bool,
        useBitwardenCompatPath: Bool,
        activeAccountID: String?,
        identities: [SSHPublicIdentityEntry],
        bumpLockEpoch: Bool = false,
        isVaultUnlocked: Bool = false
    ) throws -> SSHPublicIdentitySnapshot {
        let existing = read()
        let nextGeneration = (existing?.generation ?? 0) + 1
        let nextLockEpoch = (existing?.lockEpoch ?? 0) + (bumpLockEpoch ? 1 : 0)

        let snapshot = SSHPublicIdentitySnapshot(
            generation: nextGeneration,
            lockEpoch: nextLockEpoch,
            isEnabled: isEnabled,
            useBitwardenCompatPath: useBitwardenCompatPath,
            activeAccountID: activeAccountID,
            identities: identities,
            isVaultUnlocked: bumpLockEpoch ? false : isVaultUnlocked
        )
        try writeAtomically(snapshot)
        return snapshot
    }

    /// Increments `lockEpoch`, marks `isVaultUnlocked = false`, and strips plaintext `itemName`
    /// titles from disk while preserving published public key blobs so `OpenVaultSSHBridge` keeps
    /// answering `ssh-add -l` with empty comments after Core locks and exits.
    @discardableResult
    public func bumpLockEpoch() throws -> SSHPublicIdentitySnapshot? {
        guard let existing = read() else { return nil }
        let scrubbedIdentities = existing.identities.map { entry in
            SSHPublicIdentityEntry(
                accountID: entry.accountID,
                cipherID: entry.cipherID,
                itemName: "",
                publicKey: entry.publicKey,
                publicKeyBlob: entry.publicKeyBlob,
                fingerprint: entry.fingerprint
            )
        }
        let updated = SSHPublicIdentitySnapshot(
            generation: existing.generation + 1,
            lockEpoch: existing.lockEpoch + 1,
            isEnabled: existing.isEnabled,
            useBitwardenCompatPath: existing.useBitwardenCompatPath,
            activeAccountID: existing.activeAccountID,
            identities: scrubbedIdentities,
            isVaultUnlocked: false
        )
        try writeAtomically(updated)
        return updated
    }

    /// Removes all identities belonging to `accountID` (called on sign-out) and bumps `lockEpoch`.
    public func clearAccount(accountID: String) throws {
        guard let existing = read() else { return }
        let remaining = existing.identities.filter { $0.accountID != accountID }
        let clearedActiveAccount = existing.activeAccountID == accountID
        let updated = SSHPublicIdentitySnapshot(
            generation: existing.generation + 1,
            lockEpoch: existing.lockEpoch + 1,
            isEnabled: existing.isEnabled,
            useBitwardenCompatPath: existing.useBitwardenCompatPath,
            activeAccountID: clearedActiveAccount ? nil : existing.activeAccountID,
            identities: remaining,
            isVaultUnlocked: clearedActiveAccount ? false : existing.isVaultUnlocked
        )
        try writeAtomically(updated)
    }

    // MARK: - Private Atomic Filesystem Helpers

    private func writeAtomically(_ snapshot: SSHPublicIdentitySnapshot) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: directoryURL.path), Self.isSymlink(directoryURL) {
            throw CocoaError(.fileWriteNoPermission)
        }
        try fm.createDirectory(
            at: directoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        var mutableDirURL = directoryURL
        var dirValues = URLResourceValues()
        dirValues.isExcludedFromBackup = true
        try? mutableDirURL.setResourceValues(dirValues)

        let targetURL = fileURL
        if Self.isSymlink(targetURL) {
            throw CocoaError(.fileWriteNoPermission)
        }

        let bytes = try JSONEncoder().encode(snapshot)
        let tempURL = directoryURL.appendingPathComponent(
            ".\(Self.fileName).\(UUID().uuidString.lowercased()).tmp",
            isDirectory: false
        )
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw CocoaError(.fileWriteUnknown)
        }
        do {
            try bytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress else { return }
                var written = 0
                while written < raw.count {
                    let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if n <= 0 {
                        throw CocoaError(.fileWriteUnknown)
                    }
                    written += n
                }
            }
            _ = Darwin.fsync(fd)
            _ = Darwin.close(fd)
        } catch {
            _ = Darwin.close(fd)
            _ = Darwin.unlink(tempURL.path)
            throw error
        }

        if Darwin.rename(tempURL.path, targetURL.path) != 0 {
            _ = Darwin.unlink(tempURL.path)
            throw CocoaError(.fileWriteUnknown)
        }
        var mutableTargetURL = targetURL
        var targetValues = URLResourceValues()
        targetValues.isExcludedFromBackup = true
        try? mutableTargetURL.setResourceValues(targetValues)
    }

    private static func isSymlink(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }
}
