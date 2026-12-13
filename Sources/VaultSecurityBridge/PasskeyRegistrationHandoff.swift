import CryptoKit
import Darwin
import Foundation
import VaultCrypto
import VaultKeyring
import VaultProtocol

/// Monotonic WebAuthn `signCount` update staged by the read-only AutoFill extension so
/// consecutive assertions never reuse an old counter before the host app drains into SQLCipher.
public struct StagedPasskeySignCount: Codable, Sendable, Equatable {
    public let accountTag: String
    public let cipherID: String
    public let credentialID: Data
    public let signCount: UInt32
    public let updatedAt: Date

    public init(
        accountTag: String,
        cipherID: String,
        credentialID: Data,
        signCount: UInt32,
        updatedAt: Date = Date()
    ) {
        self.accountTag = accountTag
        self.cipherID = cipherID
        self.credentialID = credentialID
        self.signCount = signCount
        self.updatedAt = updatedAt
    }

    public var credentialIDBase64URL: String {
        Base64URL.encode(credentialID)
    }
}

/// Plaintext FIDO2/WebAuthn passkey registration staged by the AutoFill extension for
/// asynchronous durable import by the main app (and immediate merging by `VaultReader`).
public struct StagedPasskeyRegistration: Codable, Sendable, Equatable {
    fileprivate static let currentVersion = 3
    fileprivate static let maximumBytes = 24_576

    private var version: Int
    public let id: String
    public let accountID: String
    public let cipherID: String?
    public let rpId: String
    public let rpName: String?
    public let userName: String
    public let userHandle: Data
    public let userDisplayName: String?
    public let credentialID: Data
    public let algorithm: Int
    public let pkcs8PrivateKeyBase64URL: String
    public let creationDate: Date

    public init(
        id: String = UUID().uuidString.lowercased(),
        accountID: String,
        cipherID: String? = nil,
        rpId: String,
        rpName: String? = nil,
        userName: String,
        userHandle: Data,
        userDisplayName: String? = nil,
        credentialID: Data,
        algorithm: Int = -7,
        pkcs8PrivateKeyBase64URL: String,
        creationDate: Date = Date()
    ) {
        self.version = Self.currentVersion
        self.id = id
        self.accountID = accountID
        self.cipherID = cipherID
        self.rpId = rpId
        self.rpName = rpName
        self.userName = userName
        self.userHandle = userHandle
        self.userDisplayName = userDisplayName
        self.credentialID = credentialID
        self.algorithm = algorithm
        self.pkcs8PrivateKeyBase64URL = pkcs8PrivateKeyBase64URL
        self.creationDate = creationDate
    }

    public var credentialIDBase64URL: String {
        Base64URL.encode(credentialID)
    }

    public var userHandleBase64URL: String {
        Base64URL.encode(userHandle)
    }

    public var pkcs8PrivateKeyDER: Data? {
        Base64URL.decode(pkcs8PrivateKeyBase64URL)
    }

    public var isValid: Bool {
        PasskeyRegistrationHandoff.isValidID(id)
            && !accountID.isEmpty
            && !rpId.isEmpty
            && !userName.isEmpty
            && !userHandle.isEmpty
            && !credentialID.isEmpty
            && !pkcs8PrivateKeyBase64URL.isEmpty
            && (Base64URL.decode(pkcs8PrivateKeyBase64URL)?.isEmpty == false)
    }

    package func encoded() throws -> Data {
        guard isValid, version == Self.currentVersion else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let bytes = try encoder.encode(self)
        guard bytes.count <= Self.maximumBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return bytes
    }

    fileprivate static func decode(
        _ bytes: Data,
        expectedID: String,
        expectedAccountID: String
    ) throws -> Self {
        guard bytes.count <= maximumBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let value = try? decoder.decode(Self.self, from: bytes),
              value.version == currentVersion,
              value.id == expectedID,
              value.accountID == expectedAccountID,
              value.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return value
    }
}

/// Snapshot of decrypted, pending staged passkey registrations for an account, together
/// with self-healing quarantine metrics.
public struct PendingPasskeySnapshot: Sendable, Equatable {
    public let registrations: [StagedPasskeyRegistration]
    public let quarantinedCount: Int
    public let newlyQuarantinedIDs: [String]
    public let unreadableCount: Int

    public init(
        registrations: [StagedPasskeyRegistration] = [],
        quarantinedCount: Int = 0,
        newlyQuarantinedIDs: [String] = [],
        unreadableCount: Int = 0
    ) {
        self.registrations = registrations
        self.quarantinedCount = quarantinedCount
        self.newlyQuarantinedIDs = newlyQuarantinedIDs
        self.unreadableCount = unreadableCount
    }
}

/// Lock-free, crash-durable directory operations for passkey handoff markers.
///
/// Every method opens its directory descriptor synchronously, completes an atomic POSIX
/// operation with explicit `fsync` on both the temp file and the parent directory, and closes
/// the descriptor before returning. No file lock or file descriptor is ever held across an `await`.
public struct HandoffQueueFiles: Sendable {
    private static let maximumMarkerBytes = 512

    public let directoryURL: URL

    public init(directoryURL: URL) {
        self.directoryURL = directoryURL
    }

    public func names() throws -> [String] {
        guard let result: [String] = try withDirectory(create: false, { dirFD in
            let dupFD = Darwin.dup(dirFD)
            guard dupFD >= 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
            _ = fcntl(dupFD, F_SETFD, FD_CLOEXEC)
            guard let dirStream = Darwin.fdopendir(dupFD) else {
                Darwin.close(dupFD)
                throw SecurityBridgeError.storageUnavailable
            }
            defer { Darwin.closedir(dirStream) }

            var entries: [String] = []
            while true {
                errno = 0
                guard let entryPtr = Darwin.readdir(dirStream) else {
                    if errno != 0 {
                        throw SecurityBridgeError.storageUnavailable
                    }
                    break
                }
                var entry = entryPtr.pointee
                let nameCapacity = MemoryLayout.size(ofValue: entry.d_name)
                let name: String = withUnsafePointer(to: &entry.d_name) { namePtr in
                    namePtr.withMemoryRebound(
                        to: CChar.self,
                        capacity: nameCapacity
                    ) { cStr in
                        String(cString: cStr)
                    }
                }
                if name == "." || name == ".." {
                    continue
                }
                entries.append(name)
            }
            return entries.sorted()
        }) else {
            return []
        }
        return result
    }

    public func exists(_ name: String) throws -> Bool {
        try Self.validateFileName(name)
        guard let result: Bool = try withDirectory(create: false, { dirFD in
            var info = stat()
            if fstatat(dirFD, name, &info, AT_SYMLINK_NOFOLLOW) == 0 {
                return true
            }
            if errno == ENOENT {
                return false
            }
            throw SecurityBridgeError.storageUnavailable
        }) else {
            return false
        }
        return result
    }

    public func modificationDate(_ name: String) throws -> Date? {
        try Self.validateFileName(name)
        return try withDirectory(create: false, { dirFD -> Date? in
            var info = stat()
            guard fstatat(dirFD, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
                if errno == ENOENT { return nil }
                throw SecurityBridgeError.storageUnavailable
            }
            let seconds = TimeInterval(info.st_mtimespec.tv_sec)
                + TimeInterval(info.st_mtimespec.tv_nsec) / 1_000_000_000
            return Date(timeIntervalSince1970: seconds)
        }) ?? nil
    }

    public func read(_ name: String) throws -> Data? {
        try Self.validateFileName(name)
        return try withDirectory(create: false, { dirFD -> Data? in
            let descriptor = openat(dirFD, name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard descriptor >= 0 else {
                if errno == ENOENT { return nil }
                throw SecurityBridgeError.storageUnavailable
            }
            defer { Darwin.close(descriptor) }

            var info = stat()
            guard fstat(descriptor, &info) == 0,
                  Self.isOwnedRegularFile(info),
                  info.st_size >= 0,
                  info.st_size <= Self.maximumMarkerBytes else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            let expectedSize = Int(info.st_size)
            var data = Data(count: expectedSize)
            if expectedSize > 0 {
                let bytesRead = data.withUnsafeMutableBytes { buffer -> Int in
                    guard let base = buffer.baseAddress else { return -1 }
                    var total = 0
                    while total < expectedSize {
                        let n = Darwin.read(descriptor, base.advanced(by: total), expectedSize - total)
                        if n <= 0 { return -1 }
                        total += n
                    }
                    return total
                }
                guard bytesRead == expectedSize else {
                    throw SecurityBridgeError.storageUnavailable
                }
            }
            return data
        }) ?? nil
    }

    /// Writes `marker` to a temp file, calls `fsync` on the file, atomically publishes it to
    /// `name` with `renameatx_np(..., RENAME_EXCL)`, and calls `fsync` on the parent directory.
    public func writeMarker(_ marker: Data, named name: String) throws {
        try Self.validateFileName(name)
        guard marker.count <= Self.maximumMarkerBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        _ = try withDirectory(create: true) { dirFD in
            try requireLiveDirectory(dirFD)

            let temp = ".tmp.\(UUID().uuidString.lowercased())"
            let fd = openat(
                dirFD,
                temp,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0o600
            )
            guard fd >= 0 else {
                throw SecurityBridgeError.storageUnavailable
            }

            var closed = false
            var published = false
            defer {
                if !closed { Darwin.close(fd) }
                if !published { _ = unlinkat(dirFD, temp, 0) }
            }

            guard fchmod(fd, 0o600) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }

            #if os(iOS)
            // Set NSFileProtectionComplete (PROTECTION_CLASS_A == 1) on the open descriptor
            // before writing bytes so marker bytes never land under a weaker protection class.
            guard fcntl(fd, F_SETPROTECTIONCLASS, Int32(1)) == 0 || errno == ENOTSUP else {
                throw SecurityBridgeError.storageUnavailable
            }
            #endif

            let written = marker.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return 0 }
                var total = 0
                while total < buffer.count {
                    let n = Darwin.write(fd, base.advanced(by: total), buffer.count - total)
                    if n <= 0 { return -1 }
                    total += n
                }
                return total
            }
            guard written == marker.count else {
                throw SecurityBridgeError.storageUnavailable
            }

            // Flush file data and metadata to durable storage before publishing.
            guard Darwin.fsync(fd) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }

            guard Darwin.close(fd) == 0 else {
                closed = true
                throw SecurityBridgeError.storageUnavailable
            }
            closed = true

            try requireLiveDirectory(dirFD)
            guard renameatx_np(dirFD, temp, dirFD, name, UInt32(RENAME_EXCL)) == 0 else {
                if errno == EEXIST {
                    throw SecurityBridgeError.duplicate
                }
                throw SecurityBridgeError.storageUnavailable
            }
            published = true

            // Flush the directory entry rename to durable storage.
            guard Darwin.fsync(dirFD) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
        }
    }

    /// Atomically writes `marker` to a temp file, calls `fsync`, and replaces `name` via `renameat`
    /// followed by directory `fsync`.
    public func replaceMarker(_ marker: Data, named name: String) throws {
        try Self.validateFileName(name)
        guard marker.count <= Self.maximumMarkerBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        _ = try withDirectory(create: true) { dirFD in
            try requireLiveDirectory(dirFD)

            let temp = ".tmp.\(UUID().uuidString.lowercased())"
            let fd = openat(
                dirFD,
                temp,
                O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                0o600
            )
            guard fd >= 0 else {
                throw SecurityBridgeError.storageUnavailable
            }

            var closed = false
            var published = false
            defer {
                if !closed { Darwin.close(fd) }
                if !published { _ = unlinkat(dirFD, temp, 0) }
            }

            guard fchmod(fd, 0o600) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }

            #if os(iOS)
            // Set NSFileProtectionComplete (PROTECTION_CLASS_A == 1) on the open descriptor
            // before writing bytes so marker bytes never land under a weaker protection class.
            guard fcntl(fd, F_SETPROTECTIONCLASS, Int32(1)) == 0 || errno == ENOTSUP else {
                throw SecurityBridgeError.storageUnavailable
            }
            #endif

            let written = marker.withUnsafeBytes { buffer -> Int in
                guard let base = buffer.baseAddress else { return 0 }
                var total = 0
                while total < buffer.count {
                    let n = Darwin.write(fd, base.advanced(by: total), buffer.count - total)
                    if n <= 0 { return -1 }
                    total += n
                }
                return total
            }
            guard written == marker.count else {
                throw SecurityBridgeError.storageUnavailable
            }
            guard Darwin.fsync(fd) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
            guard Darwin.close(fd) == 0 else {
                closed = true
                throw SecurityBridgeError.storageUnavailable
            }
            closed = true

            try requireLiveDirectory(dirFD)
            guard renameat(dirFD, temp, dirFD, name) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
            published = true

            guard Darwin.fsync(dirFD) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
        }
    }

    /// Atomically promotes `stagingName` to `pendingName` using `renameatx_np(..., RENAME_EXCL)`
    /// followed by `fsync` on the parent directory.
    public func promote(_ stagingName: String, to pendingName: String) throws {
        try Self.validateFileName(stagingName)
        try Self.validateFileName(pendingName)
        let promoted: Bool = try withDirectory(create: false) { dirFD in
            try requireLiveDirectory(dirFD)
            guard renameatx_np(dirFD, stagingName, dirFD, pendingName, UInt32(RENAME_EXCL)) == 0 else {
                if errno == EEXIST {
                    throw SecurityBridgeError.duplicate
                }
                throw SecurityBridgeError.storageUnavailable
            }
            guard Darwin.fsync(dirFD) == 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
            return true
        } ?? false
        guard promoted else {
            throw SecurityBridgeError.storageUnavailable
        }
    }

    /// Moves a corrupt or permanently undecryptable marker to `.quarantine` and calls `fsync`
    /// on the parent directory. Never overwrites an existing quarantine artifact.
    public func quarantine(_ sourceName: String, to baseQuarantineName: String) throws {
        try Self.validateFileName(sourceName)
        try Self.validateFileName(baseQuarantineName)
        _ = try withDirectory(create: false) { dirFD in
            try requireLiveDirectory(dirFD)
            if renameatx_np(dirFD, sourceName, dirFD, baseQuarantineName, UInt32(RENAME_EXCL)) == 0 {
                _ = Darwin.fsync(dirFD)
                return
            }
            if errno == ENOENT {
                return
            }
            if errno == EEXIST {
                let disambiguated = "\(baseQuarantineName).\(UUID().uuidString.lowercased().prefix(8))"
                if renameatx_np(dirFD, sourceName, dirFD, disambiguated, UInt32(RENAME_EXCL)) == 0 {
                    _ = Darwin.fsync(dirFD)
                    return
                }
                if errno == ENOENT {
                    return
                }
            }
            throw SecurityBridgeError.storageUnavailable
        }
    }

    /// Unlinks `name` from the queue directory (ignoring `ENOENT`) and calls `fsync` on the directory.
    public func remove(_ name: String) throws {
        try Self.validateFileName(name)
        _ = try withDirectory(create: false) { dirFD in
            guard unlinkat(dirFD, name, 0) == 0 || errno == ENOENT else {
                throw SecurityBridgeError.storageUnavailable
            }
            _ = Darwin.fsync(dirFD)
        }
    }

    private static func validateFileName(_ name: String) throws {
        guard !name.isEmpty,
              name != ".",
              name != "..",
              !name.utf8.contains(UInt8(ascii: "/")),
              !name.utf8.contains(0) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    // MARK: - Directory FD Scoping

    private func withDirectory<R>(
        create: Bool,
        _ body: (Int32) throws -> R
    ) throws -> R? {
        if create {
            do {
                try FileManager.default.createDirectory(
                    at: directoryURL,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: NSNumber(value: 0o700)]
                )
            } catch {
                throw SecurityBridgeError.storageUnavailable
            }
        }

        let dirFD = Darwin.open(directoryURL.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard dirFD >= 0 else {
            if !create, errno == ENOENT {
                return nil
            }
            throw SecurityBridgeError.storageUnavailable
        }
        defer { Darwin.close(dirFD) }

        var info = stat()
        guard fstat(dirFD, &info) == 0, info.st_uid == geteuid() else {
            throw SecurityBridgeError.storageUnavailable
        }

        return try body(dirFD)
    }

    private func requireLiveDirectory(_ dirFD: Int32) throws {
        var opened = stat()
        var current = stat()
        guard fstat(dirFD, &opened) == 0,
              lstat(directoryURL.path, &current) == 0,
              opened.st_dev == current.st_dev,
              opened.st_ino == current.st_ino else {
            throw SecurityBridgeError.storageUnavailable
        }
    }

    private static func isOwnedRegularFile(_ info: stat) -> Bool {
        (info.st_mode & S_IFMT) == S_IFREG
            && info.st_nlink == 1
            && info.st_uid == geteuid()
    }
}

/// Durable, lock-free cross-process queue for passkey registrations created in the AutoFill
/// extension and drained by the main app.
///
/// Key guarantees:
/// 1. **Zero `flock` / zero `0xdead10cc` risk**: never holds file locks or directory descriptors
///    across `await` boundaries.
/// 2. **Atomic crash durability**: `.staging` marker written via temp file + `fsync(file)` +
///    `renameatx_np(RENAME_EXCL)` + `fsync(dir)`, ciphertext written with create-only Keychain
///    `addSecret`, then `.staging` -> `.pending` promoted via `renameatx_np(RENAME_EXCL)` + `fsync(dir)`.
/// 3. **Self-healing quarantine**: corrupt markers, undecryptable ciphertexts (e.g. rotated keys),
///    and missing Keychain secrets (after threshold) are moved to `.quarantine` so they never
///    deadlock future `excludeCredentials` registrations.
/// 4. **Multi-account safe**: markers carry a SHA-256 `accountTag`, so scanning for Account A never
///    misclassifies or quarantines Account B's entries.
public actor PasskeyRegistrationHandoff {
    private struct Marker: Codable {
        let version: Int
        let id: String
        let accountTag: String
        let createdAt: Date
    }

    private static let currentVersion = StagedPasskeyRegistration.currentVersion
    private static let maximumEnvelopeBytes = 2 * StagedPasskeyRegistration.maximumBytes
    public static let writeOnlyPurpose = "passkey-registration"

    private let files: HandoffQueueFiles
    private let keychain: KeychainBridge
    private let writeOnlyBox: AutoFillWriteOnlyBox
    private let now: @Sendable () -> Date
    private let staleStagingGracePeriod: TimeInterval
    private let missingSecretQuarantineThreshold: Int
    private let corruptQuarantineThreshold: Int
    private let beforeReadyPromotion: @Sendable () async -> Void
    private let afterReadyPromotion: @Sendable () async -> Void

    private var failureCounts: [String: Int] = [:]

    public init(
        directoryURL: URL,
        keychain: KeychainBridge,
        writeOnlyBox: AutoFillWriteOnlyBox? = nil,
        staleStagingGracePeriod: TimeInterval = 30,
        missingSecretQuarantineThreshold: Int = 2,
        corruptQuarantineThreshold: Int = 1,
        now: @escaping @Sendable () -> Date = { Date() },
        beforeReadyPromotion: @escaping @Sendable () async -> Void = {},
        afterReadyPromotion: @escaping @Sendable () async -> Void = {}
    ) {
        self.files = HandoffQueueFiles(directoryURL: directoryURL)
        self.keychain = keychain
        self.writeOnlyBox = writeOnlyBox ?? AutoFillWriteOnlyBox(keychain: keychain)
        self.staleStagingGracePeriod = max(0, staleStagingGracePeriod)
        self.missingSecretQuarantineThreshold = max(1, missingSecretQuarantineThreshold)
        self.corruptQuarantineThreshold = max(1, corruptQuarantineThreshold)
        self.now = now
        self.beforeReadyPromotion = beforeReadyPromotion
        self.afterReadyPromotion = afterReadyPromotion
    }

    // MARK: - Staging

    /// Encrypts `registration` under `accountID`'s scoped passkey handoff key in `keyring`
    /// and durably stages it into the queue, optionally fencing on an active `LockFreeAutoFillLease`.
    public func stage(
        _ registration: StagedPasskeyRegistration,
        keyring: VaultKeyring,
        lease: LockFreeAutoFillLease? = nil,
        expectedSessionID: UUID? = nil
    ) async throws {
        guard registration.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let validateLease: @Sendable () async throws -> Void = {
            guard let lease else { return }
            let active = try await lease.activeLease(
                expectedAccountID: registration.accountID,
                expectedSessionID: expectedSessionID
            )
            guard active != nil else {
                throw SecurityBridgeError.authenticationFailed
            }
        }

        try await validateLease()

        var plaintext = try registration.encoded()
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let envelope = try await keyring.sealPasskeyHandoff(plaintext, accountID: registration.accountID)

        try await stage(
            id: registration.id,
            accountID: registration.accountID,
            envelope: envelope,
            validate: validateLease
        )
    }

    /// Encrypts `registration` using ONLY the account's write-only P-256 public key (zero
    /// biometrics, zero `VaultKeyring`) and durably stages it into the exact same lock-free
    /// queue. Used by non-UI `SupportsConditionalPasskeyRegistration` callbacks.
    public func stageWriteOnly(
        _ registration: StagedPasskeyRegistration,
        lease: LockFreeAutoFillLease? = nil,
        expectedSessionID: UUID? = nil
    ) async throws {
        guard registration.isValid else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let validateLease: @Sendable () async throws -> Void = {
            guard let lease else { return }
            let active = try await lease.activeLease(
                expectedAccountID: registration.accountID,
                expectedSessionID: expectedSessionID
            )
            guard active != nil else {
                throw SecurityBridgeError.authenticationFailed
            }
        }

        try await validateLease()

        var plaintext = try registration.encoded()
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealedBytes = try await writeOnlyBox.seal(
            plaintext,
            accountID: registration.accountID,
            purpose: Self.writeOnlyPurpose,
            entryID: registration.id
        )

        try await stageRawSecret(
            id: registration.id,
            accountID: registration.accountID,
            secretBytes: sealedBytes,
            validate: validateLease
        )
    }

    /// Lower-level staging entry point accepting an already-sealed `EncString` envelope.
    public func stage(
        id: String,
        accountID: String,
        envelope: EncString,
        validate: @escaping @Sendable () async throws -> Void = {}
    ) async throws {
        guard Self.isValidID(id),
              !accountID.isEmpty,
              Self.isSupportedEnvelope(envelope) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let wire = Data(envelope.stringValue.utf8)
        guard wire.count <= Self.maximumEnvelopeBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        try await stageRawSecret(
            id: id,
            accountID: accountID,
            secretBytes: wire,
            validate: validate
        )
    }

    private func stageRawSecret(
        id: String,
        accountID: String,
        secretBytes: Data,
        validate: @escaping @Sendable () async throws -> Void
    ) async throws {
        guard Self.isValidID(id),
              !accountID.isEmpty,
              !secretBytes.isEmpty,
              secretBytes.count <= Self.maximumEnvelopeBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        try await validate()

        let staging = Self.stagingName(id)
        let pending = Self.pendingName(id)
        let accountKey = Self.sealedAccount(id)

        guard try !files.exists(pending), try !files.exists(staging) else {
            throw SecurityBridgeError.duplicate
        }

        let marker = Marker(
            version: Self.currentVersion,
            id: id,
            accountTag: Self.accountTag(for: accountID),
            createdAt: now()
        )
        let markerData: Data
        do {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            markerData = try encoder.encode(marker)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        // Step 1: Atomically publish the .staging marker (fsync file + fsync dir).
        // No FD or lock is held after this call returns.
        try files.writeMarker(markerData, named: staging)

        // Step 2: Persist authenticated ciphertext in Keychain using create-only add.
        do {
            try await keychain.addSecret(secretBytes, account: accountKey, biometryGated: false)
        } catch SecurityBridgeError.duplicate {
            // An earlier record already owns this identifier in Keychain; keep it intact
            // and remove only our staging marker.
            try? files.remove(staging)
            throw SecurityBridgeError.duplicate
        } catch {
            // Retain the staging marker unless Keychain confirms the secret was removed,
            // allowing later stale-staging cleanup to reap any partially committed entry.
            if (try? await keychain.removeSecret(account: accountKey)) != nil {
                try? files.remove(staging)
            }
            throw error
        }

        // Step 3: Re-validate fence before committing the .staging -> .pending promotion.
        do {
            await beforeReadyPromotion()
            try Task.checkCancellation()
            try await validate()
            try Task.checkCancellation()
            try files.promote(staging, to: pending)
        } catch {
            if (try? await keychain.removeSecret(account: accountKey)) != nil {
                try? files.remove(staging)
            }
            throw error
        }

        // The rename transferred durable ownership; never roll back past this commit point.
        await afterReadyPromotion()
    }

    // MARK: - Reading & Self-Healing Drain

    /// Returns all decrypted pending passkey registrations for `accountID`, cleaning up
    /// abandoned `.staging` crash artifacts and quarantining corrupt/undecryptable entries
    /// instead of blocking future registrations.
    ///
    /// Used by both the main-app drainer and `VaultReader` (to merge un-drained passkeys into
    /// direct assertion, the manual passkey picker, and `excludeCredentials` checks).
    public func pendingRegistrations(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> PendingPasskeySnapshot {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let expectedTag = Self.accountTag(for: accountID)
        let allNames = try files.names()

        var registrations: [StagedPasskeyRegistration] = []
        var newlyQuarantined: [String] = []
        var unreadableCount = 0

        for name in allNames {
            try Task.checkCancellation()

            if name.hasSuffix(".staging") {
                let id = String(name.dropLast(".staging".count))
                guard Self.isValidID(id) else { continue }
                try await cleanupStagingIfStale(name: name, id: id)
                continue
            }

            if name.hasSuffix(".acked") {
                let id = String(name.dropLast(".acked".count))
                guard Self.isValidID(id) else { continue }
                if (try? await keychain.removeSecret(account: Self.sealedAccount(id))) != nil {
                    try? files.remove(name)
                }
                continue
            }

            guard name.hasSuffix(".pending") else { continue }
            let id = String(name.dropLast(".pending".count))
            guard Self.isValidID(id) else { continue }

            // 1. Read & validate marker.
            let marker: Marker
            do {
                guard let parsed = try readMarker(name, expectedID: id) else {
                    continue
                }
                marker = parsed
            } catch SecurityBridgeError.storageUnavailable {
                // Transient I/O failure (e.g. iOS Data Protection file inaccessible while locked):
                // skip without quarantining so valid pending passkeys survive.
                continue
            } catch {
                try quarantineEntry(
                    id: id,
                    sourceName: name,
                    removeKeychainSecret: false
                )
                newlyQuarantined.append(id)
                continue
            }

            // 2. Multi-account isolation: skip entries belonging to other accounts untouched.
            guard marker.accountTag == expectedTag else {
                continue
            }

            // 3. Load sealed ciphertext from Keychain.
            let secretData: Data?
            do {
                secretData = try await keychain.getSecret(account: Self.sealedAccount(id))
            } catch {
                // Transient Keychain error (e.g. locked device): do not quarantine.
                unreadableCount += 1
                continue
            }

            guard let secretData else {
                // Confirm the marker wasn't concurrently acknowledged by another process.
                if (try? files.exists(name)) == false {
                    failureCounts.removeValue(forKey: id)
                    continue
                }
                let attempts = incrementFailure(for: id)
                if attempts >= missingSecretQuarantineThreshold {
                    try quarantineEntry(id: id, sourceName: name, removeKeychainSecret: false)
                    newlyQuarantined.append(id)
                } else {
                    unreadableCount += 1
                }
                continue
            }

            // 4 & 5. Decrypt either a write-only ECIES envelope or a symmetric EncString envelope.
            var decryptedBytes: Data
            if AutoFillWriteOnlyBox.looksLikeWriteOnlyEnvelope(secretData) {
                do {
                    decryptedBytes = try await writeOnlyBox.open(
                        secretData,
                        accountID: accountID,
                        purpose: Self.writeOnlyPurpose,
                        entryID: id,
                        keyring: keyring
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch SecurityBridgeError.invalidHandoffEnvelope {
                    let attempts = incrementFailure(for: id)
                    if attempts >= corruptQuarantineThreshold {
                        try await quarantineEntryAndCleanupSecret(id: id, sourceName: name)
                        newlyQuarantined.append(id)
                    } else {
                        unreadableCount += 1
                    }
                    continue
                } catch {
                    // Transient Keychain/storage error (e.g. locked device) or temporarily missing key:
                    // never quarantine or delete a valid staged passkey.
                    unreadableCount += 1
                    continue
                }
            } else {
                let envelope: EncString
                do {
                    envelope = try Self.parseEnvelope(secretData)
                } catch {
                    let attempts = incrementFailure(for: id)
                    if attempts >= corruptQuarantineThreshold {
                        try await quarantineEntryAndCleanupSecret(id: id, sourceName: name)
                        newlyQuarantined.append(id)
                    } else {
                        unreadableCount += 1
                    }
                    continue
                }

                do {
                    decryptedBytes = try await keyring.openPasskeyHandoff(envelope, accountID: accountID)
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    // MAC mismatch / rotated key / corrupted ciphertext.
                    let attempts = incrementFailure(for: id)
                    if attempts >= corruptQuarantineThreshold {
                        try await quarantineEntryAndCleanupSecret(id: id, sourceName: name)
                        newlyQuarantined.append(id)
                    } else {
                        unreadableCount += 1
                    }
                    continue
                }
            }

            let registration: StagedPasskeyRegistration
            do {
                defer { decryptedBytes.withUnsafeMutableBytes(SecureBytes.erase) }
                registration = try StagedPasskeyRegistration.decode(
                    decryptedBytes,
                    expectedID: id,
                    expectedAccountID: accountID
                )
            } catch {
                let attempts = incrementFailure(for: id)
                if attempts >= corruptQuarantineThreshold {
                    try await quarantineEntryAndCleanupSecret(id: id, sourceName: name)
                    newlyQuarantined.append(id)
                } else {
                    unreadableCount += 1
                }
                continue
            }

            failureCounts.removeValue(forKey: id)
            registrations.append(registration)
        }

        registrations.sort { lhs, rhs in
            if lhs.creationDate != rhs.creationDate {
                return lhs.creationDate < rhs.creationDate
            }
            return lhs.id < rhs.id
        }

        let totalQuarantined = try quarantinedCount()
        return PendingPasskeySnapshot(
            registrations: registrations,
            quarantinedCount: totalQuarantined,
            newlyQuarantinedIDs: newlyQuarantined,
            unreadableCount: unreadableCount
        )
    }

    // MARK: - Sign-Count Write-Back (Read-Only Extension -> Host App)

    private struct SignCountMarker: Codable {
        let version: Int
        let accountTag: String
        let credHash: String
        let signCount: UInt32
        let updatedAt: Date
    }

    private struct ParsedSignCountFileName {
        let accountTag: String
        let credHash: String
        let signCount: UInt32
    }

    private static let signCountVersion = 2

    /// Returns the highest staged `signCount` recorded by the AutoFill extension for
    /// `(accountID, credentialID)`, or `0` if none is pending.
    public func pendingSignCount(accountID: String, credentialID: Data) async -> UInt32 {
        guard !accountID.isEmpty, !credentialID.isEmpty else { return 0 }
        let accountTag = Self.accountTag(for: accountID)
        let credHash = Self.signCountCredHash(accountTag: accountTag, credentialID: credentialID)
        guard let allNames = try? files.names() else { return 0 }

        let matching = allNames.compactMap { name -> (name: String, parsed: ParsedSignCountFileName)? in
            guard let parsed = Self.parseSignCountFileName(name),
                  parsed.accountTag == accountTag,
                  parsed.credHash == credHash else {
                return nil
            }
            return (name, parsed)
        }
        .sorted { $0.parsed.signCount > $1.parsed.signCount }

        for candidate in matching {
            if let record = await loadValidatedSignCount(
                fileName: candidate.name,
                parsed: candidate.parsed,
                expectedCredentialID: credentialID
            ) {
                return record.signCount
            }
        }
        return 0
    }

    /// Monotonically records a non-zero `signCount` update for `(accountID, cipherID, credentialID)`
    /// using versioned `.signcount` markers (containing zero plaintext `cipherID`/`credentialID`)
    /// paired with Keychain-stored `StagedPasskeySignCount` payloads so concurrent drain never
    /// races with a newer assertion.
    public func recordSignCount(
        accountID: String,
        cipherID: String,
        credentialID: Data,
        signCount: UInt32
    ) async throws {
        guard !accountID.isEmpty, !cipherID.isEmpty, !credentialID.isEmpty, signCount > 0 else {
            return
        }
        let accountTag = Self.accountTag(for: accountID)
        let credHash = Self.signCountCredHash(accountTag: accountTag, credentialID: credentialID)

        let existing = await pendingSignCount(accountID: accountID, credentialID: credentialID)
        guard signCount > existing else {
            return
        }

        let timestamp = now()
        let record = StagedPasskeySignCount(
            accountTag: accountTag,
            cipherID: cipherID,
            credentialID: credentialID,
            signCount: signCount,
            updatedAt: timestamp
        )
        let marker = SignCountMarker(
            version: Self.signCountVersion,
            accountTag: accountTag,
            credHash: credHash,
            signCount: signCount,
            updatedAt: timestamp
        )

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let recordData = try encoder.encode(record)
        let markerData = try encoder.encode(marker)

        let secretAccount = Self.signCountSecretAccount(
            accountTag: accountTag,
            credHash: credHash,
            signCount: signCount
        )
        let fileName = Self.signCountFileName(
            accountTag: accountTag,
            credHash: credHash,
            signCount: signCount
        )

        // Persist the Keychain payload before publishing the versioned marker file so
        // concurrent readers never observe a marker without its backing Keychain record.
        try await keychain.setSecret(recordData, account: secretAccount, biometryGated: false)
        do {
            try files.writeMarker(markerData, named: fileName)
        } catch SecurityBridgeError.duplicate {
            // A concurrent producer already published this exact monotonic version.
        } catch {
            try? await keychain.removeSecret(account: secretAccount)
            throw error
        }

        // Best-effort cleanup of strictly older versions for this (accountTag, credHash).
        if let allNames = try? files.names() {
            for name in allNames {
                guard let parsed = Self.parseSignCountFileName(name),
                      parsed.accountTag == accountTag,
                      parsed.credHash == credHash,
                      parsed.signCount < signCount else {
                    continue
                }
                try? files.remove(name)
                try? await keychain.removeSecret(
                    account: Self.signCountSecretAccount(
                        accountTag: accountTag,
                        credHash: credHash,
                        signCount: parsed.signCount
                    )
                )
            }
        }
    }

    /// Lists the highest valid pending `signCount` update per credential belonging to `accountID`
    /// for host-app drain.
    public func pendingSignCounts(accountID: String) async throws -> [StagedPasskeySignCount] {
        guard !accountID.isEmpty else { return [] }
        let expectedTag = Self.accountTag(for: accountID)
        let allNames = try files.names()

        var grouped: [String: [(name: String, parsed: ParsedSignCountFileName)]] = [:]
        for name in allNames {
            guard let parsed = Self.parseSignCountFileName(name),
                  parsed.accountTag == expectedTag else {
                continue
            }
            grouped[parsed.credHash, default: []].append((name, parsed))
        }

        var results: [StagedPasskeySignCount] = []
        for credHash in grouped.keys.sorted() {
            let candidates = (grouped[credHash] ?? []).sorted {
                $0.parsed.signCount > $1.parsed.signCount
            }
            for candidate in candidates {
                if let record = await loadValidatedSignCount(
                    fileName: candidate.name,
                    parsed: candidate.parsed,
                    expectedCredentialID: nil
                ) {
                    results.append(record)
                    break
                }
            }
        }
        return results
    }

    /// Removes only versioned `.signcount` markers (and their Keychain entries) for
    /// `(accountID, credentialID)` whose `signCount <= drainedSignCount`. Any concurrent higher
    /// `signCount` has a distinct versioned filename and Keychain entry and is never touched.
    public func acknowledgeSignCount(
        accountID: String,
        credentialID: Data,
        drainedSignCount: UInt32
    ) async throws {
        guard !accountID.isEmpty, !credentialID.isEmpty else { return }
        let accountTag = Self.accountTag(for: accountID)
        let credHash = Self.signCountCredHash(accountTag: accountTag, credentialID: credentialID)

        let allNames = try files.names()
        for name in allNames {
            guard let parsed = Self.parseSignCountFileName(name),
                  parsed.accountTag == accountTag,
                  parsed.credHash == credHash,
                  parsed.signCount <= drainedSignCount else {
                continue
            }
            try files.remove(name)
            try await keychain.removeSecret(
                account: Self.signCountSecretAccount(
                    accountTag: accountTag,
                    credHash: credHash,
                    signCount: parsed.signCount
                )
            )
        }
    }

    private func loadValidatedSignCount(
        fileName: String,
        parsed: ParsedSignCountFileName,
        expectedCredentialID: Data?
    ) async -> StagedPasskeySignCount? {
        guard let markerData = try? files.read(fileName),
              let marker = try? Self.decodeSignCountMarker(markerData),
              marker.version == Self.signCountVersion,
              marker.accountTag == parsed.accountTag,
              marker.credHash == parsed.credHash,
              marker.signCount == parsed.signCount else {
            return nil
        }
        let secretAccount = Self.signCountSecretAccount(
            accountTag: parsed.accountTag,
            credHash: parsed.credHash,
            signCount: parsed.signCount
        )
        guard let secretData = try? await keychain.getSecret(account: secretAccount),
              let record = try? Self.decodeSignCount(secretData),
              record.accountTag == parsed.accountTag,
              !record.cipherID.isEmpty,
              !record.credentialID.isEmpty,
              record.signCount == parsed.signCount,
              Self.signCountCredHash(accountTag: parsed.accountTag, credentialID: record.credentialID) == parsed.credHash else {
            return nil
        }
        if let expectedCredentialID, record.credentialID != expectedCredentialID {
            return nil
        }
        return record
    }

    private static func signCountCredHash(accountTag: String, credentialID: Data) -> String {
        var input = Data("openvault.passkey-handoff.signcount.cred.v2:".utf8)
        input.append(contentsOf: accountTag.utf8)
        input.append(0x3A) // ':'
        input.append(credentialID)
        let digest = SHA256.hash(data: input)
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private static func signCountFileName(
        accountTag: String,
        credHash: String,
        signCount: UInt32
    ) -> String {
        "sc.\(accountTag).\(credHash).\(signCount).signcount"
    }

    private static func signCountSecretAccount(
        accountTag: String,
        credHash: String,
        signCount: UInt32
    ) -> String {
        OpenVaultConstants.KeychainAccount.passkeyRegistrationPrefix
            + "signcount.v2.\(accountTag).\(credHash).\(signCount)"
    }

    private static func parseSignCountFileName(_ name: String) -> ParsedSignCountFileName? {
        let parts = name.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 5,
              parts[0] == "sc",
              parts[4] == "signcount" else {
            return nil
        }
        let accountTag = String(parts[1])
        let credHash = String(parts[2])
        let signCountStr = String(parts[3])
        guard isLowercaseHex64(accountTag),
              isLowercaseHex64(credHash),
              let signCount = UInt32(signCountStr),
              signCount > 0,
              String(signCount) == signCountStr else {
            return nil
        }
        return ParsedSignCountFileName(
            accountTag: accountTag,
            credHash: credHash,
            signCount: signCount
        )
    }

    private static func isLowercaseHex64(_ value: String) -> Bool {
        value.utf8.count == 64 && value.utf8.allSatisfy { byte in
            (byte >= 48 && byte <= 57) || (byte >= 97 && byte <= 102)
        }
    }

    private static func decodeSignCountMarker(_ data: Data) throws -> SignCountMarker {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(SignCountMarker.self, from: data)
    }

    private static func decodeSignCount(_ data: Data) throws -> StagedPasskeySignCount {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return try decoder.decode(StagedPasskeySignCount.self, from: data)
    }

    // MARK: - Acknowledgement & Quarantine Maintenance

    /// Atomically transitions `.pending` -> `.acked` before deleting the Keychain ciphertext so
    /// concurrent scanners never observe a `.pending` marker with a missing Keychain secret and
    /// falsely self-quarantine it. Retains `.acked` if Keychain deletion fails so retry completes cleanup.
    public func acknowledge(id: String) async throws {
        guard Self.isValidID(id) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let pending = Self.pendingName(id)
        let acked = "\(id).acked"
        if try files.exists(pending) {
            try files.promote(pending, to: acked)
        } else if try !files.exists(acked) {
            failureCounts.removeValue(forKey: id)
            return
        }
        try await keychain.removeSecret(account: Self.sealedAccount(id))
        try files.remove(acked)
        failureCounts.removeValue(forKey: id)
    }

    /// Returns the number of quarantined passkey markers currently stored on disk.
    public func quarantinedCount() throws -> Int {
        try files.names().filter(Self.isQuarantineFileName).count
    }

    /// Explicitly removes all `.quarantine` markers AND their preserved Keychain ciphertexts.
    @discardableResult
    public func purgeQuarantine() async throws -> Int {
        let quarantined = try files.names().filter(Self.isQuarantineFileName)
        for name in quarantined {
            if let dotRange = name.range(of: ".quarantine") {
                let id = String(name[..<dotRange.lowerBound])
                if Self.isValidID(id) {
                    try? await keychain.removeSecret(account: Self.sealedAccount(id))
                }
            }
            try files.remove(name)
        }
        return quarantined.count
    }

    private static func isQuarantineFileName(_ name: String) -> Bool {
        name.hasSuffix(".quarantine") || name.contains(".quarantine.")
    }

    // MARK: - Private Helpers

    private func cleanupStagingIfStale(name: String, id: String) async throws {
        let referenceDate: Date?
        if let marker = try? readMarker(name, expectedID: id) {
            referenceDate = marker.createdAt
        } else {
            referenceDate = try? files.modificationDate(name)
        }

        let currentTime = now()
        let age: TimeInterval
        if let referenceDate {
            age = currentTime.timeIntervalSince(referenceDate)
        } else {
            age = staleStagingGracePeriod
        }

        guard age >= staleStagingGracePeriod else {
            return
        }

        // Remove any orphaned Keychain ciphertext first; only unlink .staging if Keychain succeeded.
        if (try? await keychain.removeSecret(account: Self.sealedAccount(id))) != nil {
            try? files.remove(name)
        }
    }

    private func incrementFailure(for id: String) -> Int {
        let next = (failureCounts[id] ?? 0) + 1
        failureCounts[id] = next
        return next
    }

    private func quarantineEntry(
        id: String,
        sourceName: String,
        removeKeychainSecret: Bool
    ) throws {
        try files.quarantine(sourceName, to: Self.quarantineName(id))
        failureCounts.removeValue(forKey: id)
        _ = removeKeychainSecret
    }

    /// Moves an unreadable marker to `.quarantine` while PRESERVING its Keychain ciphertext so an
    /// already-attested passkey private key is never permanently destroyed by a key/decoding mismatch.
    /// Keychain ciphertexts are removed only upon explicit `purgeQuarantine()`.
    private func quarantineEntryAndCleanupSecret(id: String, sourceName: String) async throws {
        try files.quarantine(sourceName, to: Self.quarantineName(id))
        failureCounts.removeValue(forKey: id)
    }

    private func readMarker(_ name: String, expectedID: String) throws -> Marker? {
        guard let data = try files.read(name) else {
            return nil
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let marker = try? decoder.decode(Marker.self, from: data),
              marker.version == Self.currentVersion,
              marker.id == expectedID,
              !marker.accountTag.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return marker
    }

    private static func parseEnvelope(_ data: Data) throws -> EncString {
        guard data.count <= maximumEnvelopeBytes,
              let wire = String(data: data, encoding: .utf8),
              let envelope = try? EncString(parsing: wire),
              isSupportedEnvelope(envelope) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return envelope
    }

    private static func isSupportedEnvelope(_ envelope: EncString) -> Bool {
        envelope.type == .aesCbc256_HmacSha256_B64
            && envelope.iv?.count == 16
            && envelope.mac?.count == 32
            && !envelope.ciphertext.isEmpty
            && envelope.ciphertext.count.isMultiple(of: 16)
            && envelope.ciphertext.count <= StagedPasskeyRegistration.maximumBytes + 16
    }

    package static func accountTag(for accountID: String) -> String {
        let digest = SHA256.hash(data: Data("openvault.passkey-handoff.account.v1:\(accountID)".utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    package static func stagingName(_ id: String) -> String { "\(id).staging" }
    package static func pendingName(_ id: String) -> String { "\(id).pending" }
    package static func quarantineName(_ id: String) -> String { "\(id).quarantine" }
    package static func sealedAccount(_ id: String) -> String {
        OpenVaultConstants.KeychainAccount.passkeyRegistrationPrefix + "v3." + id
    }

    package static func isValidID(_ id: String) -> Bool {
        UUID(uuidString: id)?.uuidString.lowercased() == id
    }
}
