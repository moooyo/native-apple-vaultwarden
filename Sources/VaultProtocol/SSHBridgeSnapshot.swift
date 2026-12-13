import Darwin
import Foundation

/// Single non-secret SSH public identity published into `<AppGroup>/ssh/identities.bin`
/// so `OpenVaultSSHBridge` can answer `SSH_AGENTC_REQUEST_IDENTITIES` (`ssh-add -l`)
/// in < 1 ms without waking `OpenVaultCore.xpc` or opening SQLCipher.
public struct SSHPublicIdentityEntry: Codable, Sendable, Equatable, Hashable {
    public let accountID: String
    public let cipherID: String
    public let itemName: String
    public let publicKey: String
    public let publicKeyBlob: Data
    public let fingerprint: String

    public init(
        accountID: String,
        cipherID: String,
        itemName: String,
        publicKey: String,
        publicKeyBlob: Data,
        fingerprint: String
    ) {
        self.accountID = accountID
        self.cipherID = cipherID
        self.itemName = itemName
        self.publicKey = publicKey
        self.publicKeyBlob = publicKeyBlob
        self.fingerprint = fingerprint
    }
}

/// Atomic snapshot of public SSH key identities and listener policy published by Core
/// into the shared App Group for the zero-privilege `OpenVaultSSHBridge` LaunchAgent.
public struct SSHPublicIdentitySnapshot: Codable, Sendable, Equatable {
    public static let currentVersion = 1

    public let version: Int
    public let generation: UInt64
    /// Monotonically incremented whenever Core locks or signs out an account so
    /// `OpenVaultSSHBridge` immediately invalidates any cached signing approvals.
    public let lockEpoch: UInt64
    public let isEnabled: Bool
    public let useBitwardenCompatPath: Bool
    public let activeAccountID: String?
    public let identities: [SSHPublicIdentityEntry]
    public let updatedAtEpochSeconds: Int64

    public init(
        version: Int = Self.currentVersion,
        generation: UInt64,
        lockEpoch: UInt64,
        isEnabled: Bool,
        useBitwardenCompatPath: Bool,
        activeAccountID: String?,
        identities: [SSHPublicIdentityEntry],
        updatedAtEpochSeconds: Int64 = Int64(Date().timeIntervalSince1970)
    ) {
        self.version = version
        self.generation = generation
        self.lockEpoch = lockEpoch
        self.isEnabled = isEnabled
        self.useBitwardenCompatPath = useBitwardenCompatPath
        self.activeAccountID = activeAccountID
        self.identities = identities
        self.updatedAtEpochSeconds = updatedAtEpochSeconds
    }
}

/// Lock-free atomic publisher/reader for `<directoryURL>/identities.bin` shared between
/// `OpenVaultCore.xpc` (sole writer) and `OpenVaultSSHBridge` (read-only listener).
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

    /// Synchronous read helper for low-latency non-actor callers inside `OpenVaultSSHBridge`.
    public static func readSynchronously(from url: URL) -> SSHPublicIdentitySnapshot? {
        guard !isSymlink(url),
              let data = try? Data(contentsOf: url),
              let snapshot = try? JSONDecoder().decode(SSHPublicIdentitySnapshot.self, from: data),
              snapshot.version == SSHPublicIdentitySnapshot.currentVersion else {
            return nil
        }
        return snapshot
    }

    /// Atomically publishes an updated snapshot, advancing `generation` monotonically
    /// and optionally advancing `lockEpoch`.
    @discardableResult
    public func publish(
        isEnabled: Bool,
        useBitwardenCompatPath: Bool,
        activeAccountID: String?,
        identities: [SSHPublicIdentityEntry],
        bumpLockEpoch: Bool = false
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
            identities: identities
        )
        try writeAtomically(snapshot)
        return snapshot
    }

    /// Increments `lockEpoch` while preserving published public identities and enabled policy
    /// so `OpenVaultSSHBridge` keeps answering `ssh-add -l` after Core locks and exits.
    @discardableResult
    public func bumpLockEpoch() throws -> SSHPublicIdentitySnapshot? {
        guard let existing = read() else { return nil }
        let updated = SSHPublicIdentitySnapshot(
            generation: existing.generation + 1,
            lockEpoch: existing.lockEpoch + 1,
            isEnabled: existing.isEnabled,
            useBitwardenCompatPath: existing.useBitwardenCompatPath,
            activeAccountID: existing.activeAccountID,
            identities: existing.identities
        )
        try writeAtomically(updated)
        return updated
    }

    /// Removes all identities belonging to `accountID` (called on sign-out) and bumps `lockEpoch`.
    public func clearAccount(accountID: String) throws {
        guard let existing = read() else { return }
        let remaining = existing.identities.filter { $0.accountID != accountID }
        let updated = SSHPublicIdentitySnapshot(
            generation: existing.generation + 1,
            lockEpoch: existing.lockEpoch + 1,
            isEnabled: existing.isEnabled,
            useBitwardenCompatPath: existing.useBitwardenCompatPath,
            activeAccountID: existing.activeAccountID == accountID ? nil : existing.activeAccountID,
            identities: remaining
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
    }

    private static func isSymlink(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }
}
