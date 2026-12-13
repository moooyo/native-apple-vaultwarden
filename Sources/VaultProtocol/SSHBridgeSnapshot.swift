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
    /// Whether the active vault account was unlocked when this snapshot was written.
    /// When `false`, `OpenVaultSSHBridge` must emit empty comments in `IDENTITIES_ANSWER`
    /// so vault item titles (`itemName`) are never disclosed while the vault is locked.
    public var isVaultUnlocked: Bool
    public let useBitwardenCompatPath: Bool
    public let activeAccountID: String?
    public let identities: [SSHPublicIdentityEntry]
    public let updatedAtEpochSeconds: Int64

    private enum CodingKeys: String, CodingKey {
        case version
        case generation
        case lockEpoch
        case isEnabled
        case isVaultUnlocked
        case useBitwardenCompatPath
        case activeAccountID
        case identities
        case updatedAtEpochSeconds
    }

    public init(
        version: Int = Self.currentVersion,
        generation: UInt64,
        lockEpoch: UInt64,
        isEnabled: Bool,
        useBitwardenCompatPath: Bool,
        activeAccountID: String?,
        identities: [SSHPublicIdentityEntry],
        updatedAtEpochSeconds: Int64 = Int64(Date().timeIntervalSince1970),
        isVaultUnlocked: Bool = false
    ) {
        self.version = version
        self.generation = generation
        self.lockEpoch = lockEpoch
        self.isEnabled = isEnabled
        self.isVaultUnlocked = isVaultUnlocked
        self.useBitwardenCompatPath = useBitwardenCompatPath
        self.activeAccountID = activeAccountID
        self.identities = identities
        self.updatedAtEpochSeconds = updatedAtEpochSeconds
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try container.decode(Int.self, forKey: .version)
        self.generation = try container.decode(UInt64.self, forKey: .generation)
        self.lockEpoch = try container.decode(UInt64.self, forKey: .lockEpoch)
        self.isEnabled = try container.decode(Bool.self, forKey: .isEnabled)
        self.isVaultUnlocked = try container.decodeIfPresent(Bool.self, forKey: .isVaultUnlocked) ?? false
        self.useBitwardenCompatPath = try container.decode(Bool.self, forKey: .useBitwardenCompatPath)
        self.activeAccountID = try container.decodeIfPresent(String.self, forKey: .activeAccountID)
        self.identities = try container.decode([SSHPublicIdentityEntry].self, forKey: .identities)
        self.updatedAtEpochSeconds = try container.decode(Int64.self, forKey: .updatedAtEpochSeconds)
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

    /// Increments `lockEpoch` and marks `isVaultUnlocked = false` while preserving published
    /// public identities and enabled policy so `OpenVaultSSHBridge` keeps answering `ssh-add -l`
    /// with empty comments after Core locks and exits.
    @discardableResult
    public func bumpLockEpoch() throws -> SSHPublicIdentitySnapshot? {
        guard let existing = read() else { return nil }
        let updated = SSHPublicIdentitySnapshot(
            generation: existing.generation + 1,
            lockEpoch: existing.lockEpoch + 1,
            isEnabled: existing.isEnabled,
            useBitwardenCompatPath: existing.useBitwardenCompatPath,
            activeAccountID: existing.activeAccountID,
            identities: existing.identities,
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
