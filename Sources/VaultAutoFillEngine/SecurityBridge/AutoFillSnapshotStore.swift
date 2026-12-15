import CryptoKit
import Darwin
import Foundation
import os
import VaultPrimitives

// MARK: - Snapshot Domain Models (Zero SQLCipher / Zero VaultStorage)

/// Enabled organization key record embedded in an immutable AutoFill snapshot.
public struct AutoFillSnapshotOrganization: Codable, Sendable, Equatable {
    public let id: String
    public let encOrgKey: String

    public init(id: String, encOrgKey: String) {
        self.id = id
        self.encOrgKey = encOrgKey
    }
}

/// Minimal active cipher ciphertext record stored inside an encrypted `.ovsnap` snapshot.
/// Strictly excludes trashed items, archived items, SSH keys, folders, attachments, and sends.
public struct AutoFillSnapshotCipher: Codable, Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let type: Int
    public let organizationID: String?
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let revisionDate: String
    public let encName: String?
    public let encNotes: String?
    public let encBlob: String?
    public let encCipherKey: String?

    public init(
        id: String,
        accountID: String,
        type: Int,
        organizationID: String? = nil,
        reprompt: Int = 0,
        edit: Bool = true,
        viewPassword: Bool = true,
        revisionDate: String,
        encName: String? = nil,
        encNotes: String? = nil,
        encBlob: String? = nil,
        encCipherKey: String? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.type = type
        self.organizationID = organizationID
        self.reprompt = reprompt
        self.edit = edit
        self.viewPassword = viewPassword
        self.revisionDate = revisionDate
        self.encName = encName
        self.encNotes = encNotes
        self.encBlob = encBlob
        self.encCipherKey = encCipherKey
    }
}

/// Complete input assembled by the host Core process to atomically publish an encrypted
/// single-file `.ovsnap` snapshot for one account.
public struct AutoFillSnapshotBuildInput: Sendable {
    public let accountID: String
    public let encPrivateKey: String?
    public let organizations: [AutoFillSnapshotOrganization]
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let ciphers: [AutoFillSnapshotCipher]
    public let publishedAt: Date

    public init(
        accountID: String,
        encPrivateKey: String? = nil,
        organizations: [AutoFillSnapshotOrganization] = [],
        equivalentDomains: [[String]] = [],
        recentCipherIDs: [String] = [],
        ciphers: [AutoFillSnapshotCipher] = [],
        publishedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.encPrivateKey = encPrivateKey
        self.organizations = organizations
        self.equivalentDomains = equivalentDomains
        self.recentCipherIDs = recentCipherIDs
        self.ciphers = ciphers
        self.publishedAt = publishedAt
    }
}

/// Decrypted snapshot metadata section.
public struct AutoFillSnapshotMetadata: Codable, Sendable, Equatable {
    public let accountID: String
    public let generation: UInt64
    public let encPrivateKey: String?
    public let organizations: [AutoFillSnapshotOrganization]
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let publishedAtEpochSeconds: Int64

    public init(
        accountID: String,
        generation: UInt64,
        encPrivateKey: String?,
        organizations: [AutoFillSnapshotOrganization],
        equivalentDomains: [[String]] = [],
        recentCipherIDs: [String],
        publishedAtEpochSeconds: Int64
    ) {
        self.accountID = accountID
        self.generation = generation
        self.encPrivateKey = encPrivateKey
        self.organizations = organizations
        self.equivalentDomains = equivalentDomains
        self.recentCipherIDs = recentCipherIDs
        self.publishedAtEpochSeconds = publishedAtEpochSeconds
    }
}

// MARK: - Single-File `.ovsnap v4` Format Helpers

private struct AutoFillSnapshotPayload: Codable, Sendable {
    let metadata: AutoFillSnapshotMetadata
    let ciphers: [AutoFillSnapshotCipher]
}

private enum OVSnapFormat {
    static let magic: UInt32 = 0x4E53_564F // "OVSN" little-endian
    static let magicBytes: [UInt8] = [0x4F, 0x56, 0x53, 0x4E]
    static let version: UInt16 = 4
    static let saltBytes = 32
    static let headerBytes = 64 // 4B magic + 2B version + 2B reserved + 8B generation + 16B accountTag + 32B salt
    static let gcmOverheadBytes = 28 // 12B nonce + 16B tag
    static let maxSnapshotBytes = 64 * 1_024 * 1_024
    static let fileKeyHKDFInfo = Data("OpenVault.OVSnap.FileKey.v4".utf8)

    static func accountTagBytes(for accountID: String) -> Data {
        let digest = SHA256.hash(data: Data("OpenVault.AutoFillSnapshot.AccountTag.v1:\(accountID)".utf8))
        return Data(digest.prefix(16))
    }

    static func accountTagHex(for accountID: String) -> String {
        accountTagBytes(for: accountID).map { String(format: "%02x", $0) }.joined()
    }

    static func deriveFileSubkey(from masterKey: ErasableBuffer, salt: Data) throws -> ErasableBuffer {
        guard salt.count == saltBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return try masterKey.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let derived = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: raw),
                salt: salt,
                info: fileKeyHKDFInfo,
                outputByteCount: 32
            )
            return derived.withUnsafeBytes { bytes in
                var copy = Array(bytes)
                defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
                return ErasableBuffer(copying: copy)
            }
        }
    }

    static func seal(_ plaintext: Data, key: ErasableBuffer, aad: Data) throws -> Data {
        try key.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: raw), authenticating: aad)
            guard let combined = sealed.combined else {
                throw SecurityBridgeError.storageUnavailable
            }
            return combined
        }
    }

    static func open(_ combined: Data, key: ErasableBuffer, aad: Data) throws -> Data {
        guard combined.count >= gcmOverheadBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        do {
            return try key.withLiveBytes { raw in
                guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
                let box = try AES.GCM.SealedBox(combined: combined)
                return try AES.GCM.open(box, using: SymmetricKey(data: raw), authenticating: aad)
            }
        } catch let error as SecurityBridgeError {
            throw error
        } catch {
            throw SecurityBridgeError.authenticationFailed
        }
    }

    static func appendLE(_ value: UInt16, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func appendLE(_ value: UInt64, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func readUInt16(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    static func readUInt32(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    static func readUInt64(_ data: Data, at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for idx in 0..<8 {
            value |= UInt64(data[offset + idx]) << UInt64(idx * 8)
        }
        return value
    }

    static func isSymlink(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }

    static func isRegularFile(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFREG
    }
}

// MARK: - Immutable Single-File Snapshot Reader

/// In-memory view of an authenticated single-file AES-256-GCM AutoFill snapshot.
/// Cipher secret payloads remain Bitwarden-encrypted (`encBlob`) until decrypted JIT for a single chosen item.
public final class AutoFillSnapshotReader: @unchecked Sendable {
    private struct MutableState {
        var isClosed: Bool = false
        var ciphers: [AutoFillSnapshotCipher]
        var ciphersByID: [String: AutoFillSnapshotCipher]
    }

    public let metadata: AutoFillSnapshotMetadata
    public let generation: UInt64
    public let cipherCount: Int

    private let state: OSAllocatedUnfairLock<MutableState>

    init(metadata: AutoFillSnapshotMetadata, ciphers: [AutoFillSnapshotCipher]) {
        self.metadata = metadata
        self.generation = metadata.generation
        self.cipherCount = ciphers.count
        var byID: [String: AutoFillSnapshotCipher] = [:]
        byID.reserveCapacity(ciphers.count)
        for cipher in ciphers {
            byID[cipher.id] = cipher
        }
        self.state = OSAllocatedUnfairLock(
            initialState: MutableState(ciphers: ciphers, ciphersByID: byID)
        )
    }

    deinit {
        close()
    }

    /// Releases all in-memory snapshot cipher records.
    public func close() {
        state.withLock { s in
            s.isClosed = true
            s.ciphers.removeAll(keepingCapacity: false)
            s.ciphersByID.removeAll(keepingCapacity: false)
        }
    }

    /// Returns all active snapshot ciphers (empty after `close()`).
    public func allCiphers() throws -> [AutoFillSnapshotCipher] {
        try state.withLock { s in
            guard !s.isClosed else { throw SecurityBridgeError.storageUnavailable }
            return s.ciphers
        }
    }

    /// O(1) direct lookup by `cipherID`.
    public func cipher(id: String) throws -> AutoFillSnapshotCipher? {
        try state.withLock { s in
            guard !s.isClosed else { throw SecurityBridgeError.storageUnavailable }
            return s.ciphersByID[id]
        }
    }

    /// Returns active login ciphers ordered by `recentCipherIDs` first, then remaining active
    /// logins sorted by `revisionDate DESC, id ASC` up to `limit`.
    public func recentLoginCiphers(limit: Int) throws -> [AutoFillSnapshotCipher] {
        guard limit > 0 else { return [] }
        return try state.withLock { s in
            guard !s.isClosed else { throw SecurityBridgeError.storageUnavailable }
            var results: [AutoFillSnapshotCipher] = []
            var seen = Set<String>()
            results.reserveCapacity(min(limit, s.ciphers.count))

            for recentID in metadata.recentCipherIDs {
                if results.count >= limit { break }
                if seen.insert(recentID).inserted,
                   let row = s.ciphersByID[recentID],
                   row.type == CipherType.login.rawValue {
                    results.append(row)
                }
            }

            let needed = limit - results.count
            if needed > 0 {
                let remaining = s.ciphers
                    .filter { $0.type == CipherType.login.rawValue && !seen.contains($0.id) }
                    .sorted { lhs, rhs in
                        if lhs.revisionDate != rhs.revisionDate {
                            return lhs.revisionDate > rhs.revisionDate
                        }
                        return lhs.id < rhs.id
                    }
                results.append(contentsOf: remaining.prefix(needed))
            }
            return results
        }
    }
}

// MARK: - Atomic Single-File Snapshot Store

/// Manages atomic publishing and reading of single-file AES-256-GCM `.ovsnap` snapshots
/// inside `<directoryURL>/<accountTag>/snapshot.ovsnap`, with optional Keychain-backed
/// monotonic anti-rollback generation enforcement.
public actor AutoFillSnapshotStore {
    public static let fileExtension = "ovsnap"
    public static let snapshotFileName = "snapshot.ovsnap"

    public let directoryURL: URL
    private let watermarkStore: SnapshotGenerationWatermarkStore?

    public init(
        directoryURL: URL,
        watermarkStore: SnapshotGenerationWatermarkStore? = nil
    ) {
        self.directoryURL = directoryURL
        self.watermarkStore = watermarkStore
    }

    /// Atomically encrypts, writes, `fsync`s, and swaps `snapshot.ovsnap` for `input.accountID`.
    @discardableResult
    public func publish(
        _ input: AutoFillSnapshotBuildInput,
        snapshotKey: ErasableBuffer
    ) async throws -> UInt64 {
        guard !input.accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let tagHex = OVSnapFormat.accountTagHex(for: input.accountID)
        let tagBytes = OVSnapFormat.accountTagBytes(for: input.accountID)
        let accountDir = try prepareAccountDirectory(accountTagHex: tagHex)
        let snapshotURL = accountDir.appendingPathComponent(Self.snapshotFileName, isDirectory: false)

        let existingGeneration = readExistingGeneration(at: snapshotURL, expectedAccountTag: tagBytes)
        let watermarkMinGeneration: UInt64 = if let watermarkStore {
            try await watermarkStore.minimumGeneration(for: input.accountID)
        } else {
            0
        }
        let priorGeneration = max(existingGeneration, watermarkMinGeneration)
        guard priorGeneration < UInt64.max else {
            throw SecurityBridgeError.storageUnavailable
        }
        let nextGeneration = priorGeneration + 1

        let fileSalt: Data
        do {
            fileSalt = try SecureRandom.bytes(OVSnapFormat.saltBytes)
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }
        let fileKey = try OVSnapFormat.deriveFileSubkey(from: snapshotKey, salt: fileSalt)
        defer { fileKey.erase() }

        // Strictly exclude SSH keys from AutoFill snapshots.
        let eligibleCiphers = input.ciphers
            .filter { $0.type != CipherType.sshKey.rawValue }
            .sorted { $0.id < $1.id }

        let metadata = AutoFillSnapshotMetadata(
            accountID: input.accountID,
            generation: nextGeneration,
            encPrivateKey: input.encPrivateKey,
            organizations: input.organizations,
            equivalentDomains: input.equivalentDomains,
            recentCipherIDs: Array(input.recentCipherIDs.prefix(100)),
            publishedAtEpochSeconds: Int64(input.publishedAt.timeIntervalSince1970)
        )
        let payload = AutoFillSnapshotPayload(metadata: metadata, ciphers: eligibleCiphers)
        var plaintext = try JSONEncoder().encode(payload)
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        var header = Data()
        header.reserveCapacity(OVSnapFormat.headerBytes)
        header.append(contentsOf: OVSnapFormat.magicBytes)
        OVSnapFormat.appendLE(OVSnapFormat.version, to: &header)
        OVSnapFormat.appendLE(UInt16(0), to: &header)
        OVSnapFormat.appendLE(nextGeneration, to: &header)
        header.append(tagBytes)
        header.append(fileSalt)
        precondition(header.count == OVSnapFormat.headerBytes)

        let sealed = try OVSnapFormat.seal(plaintext, key: fileKey, aad: header)
        var output = Data()
        output.reserveCapacity(header.count + sealed.count)
        output.append(header)
        output.append(sealed)
        guard output.count <= OVSnapFormat.maxSnapshotBytes else {
            throw SecurityBridgeError.storageUnavailable
        }

        try writeAtomically(output, to: snapshotURL, in: accountDir)

        if let watermarkStore {
            try await watermarkStore.advanceMinimumGeneration(nextGeneration, for: input.accountID)
        }
        return nextGeneration
    }

    /// Opens and authenticates `snapshot.ovsnap` strictly `O_RDONLY | O_NOFOLLOW`, enforcing
    /// optional Keychain monotonic anti-rollback generation verification.
    public func openSnapshot(
        accountID: String,
        snapshotKey: ErasableBuffer
    ) async throws -> AutoFillSnapshotReader {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let expectedTag = OVSnapFormat.accountTagBytes(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        let snapshotURL = accountDir.appendingPathComponent(Self.snapshotFileName, isDirectory: false)
        guard !OVSnapFormat.isSymlink(accountDir),
              !OVSnapFormat.isSymlink(snapshotURL) else {
            throw SecurityBridgeError.notFound
        }

        let rawBytes = try Self.readRegularFileNoFollow(at: snapshotURL, maxBytes: OVSnapFormat.maxSnapshotBytes)
        guard rawBytes.count >= OVSnapFormat.headerBytes + OVSnapFormat.gcmOverheadBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let header = rawBytes.subdata(in: 0..<OVSnapFormat.headerBytes)
        guard OVSnapFormat.readUInt32(header, at: 0) == OVSnapFormat.magic,
              OVSnapFormat.readUInt16(header, at: 4) == OVSnapFormat.version,
              OVSnapFormat.readUInt16(header, at: 6) == 0 else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let generation = OVSnapFormat.readUInt64(header, at: 8)
        let fileTag = header.subdata(in: 16..<32)
        guard generation > 0, fileTag == expectedTag else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let minGeneration: UInt64 = if let watermarkStore {
            try await watermarkStore.minimumGeneration(for: accountID)
        } else {
            0
        }
        guard generation >= minGeneration else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let fileSalt = header.subdata(in: 32..<OVSnapFormat.headerBytes)
        let fileKey = try OVSnapFormat.deriveFileSubkey(from: snapshotKey, salt: fileSalt)
        defer { fileKey.erase() }

        let sealedBody = rawBytes.subdata(in: OVSnapFormat.headerBytes..<rawBytes.count)
        var plaintext = try OVSnapFormat.open(sealedBody, key: fileKey, aad: header)
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let payload: AutoFillSnapshotPayload
        do {
            payload = try JSONDecoder().decode(AutoFillSnapshotPayload.self, from: plaintext)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard payload.metadata.accountID == accountID,
              payload.metadata.generation == generation else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        return AutoFillSnapshotReader(metadata: payload.metadata, ciphers: payload.ciphers)
    }

    /// Returns `true` if a `snapshot.ovsnap` file currently exists for `accountID`.
    public func hasSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        let snapshotURL = accountDir.appendingPathComponent(Self.snapshotFileName, isDirectory: false)
        return !OVSnapFormat.isSymlink(accountDir) && OVSnapFormat.isRegularFile(snapshotURL)
    }

    /// Removes the snapshot file, directory, and anti-rollback watermark for `accountID`.
    public func deleteSnapshot(accountID: String) async {
        guard !accountID.isEmpty else { return }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        if !OVSnapFormat.isSymlink(accountDir) {
            try? FileManager.default.removeItem(at: accountDir)
        }
        await watermarkStore?.clear(accountID: accountID)
    }

    // MARK: - Private Filesystem Helpers

    private func readExistingGeneration(at snapshotURL: URL, expectedAccountTag: Data) -> UInt64 {
        guard !OVSnapFormat.isSymlink(snapshotURL) else { return 0 }
        let fd = Darwin.open(snapshotURL.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { return 0 }
        defer { _ = Darwin.close(fd) }

        var header = Data(count: 32)
        let readCount = header.withUnsafeMutableBytes { raw -> Int in
            guard let base = raw.baseAddress else { return -1 }
            return Darwin.read(fd, base, 32)
        }
        guard readCount == 32,
              OVSnapFormat.readUInt32(header, at: 0) == OVSnapFormat.magic,
              OVSnapFormat.readUInt16(header, at: 4) == OVSnapFormat.version,
              OVSnapFormat.readUInt16(header, at: 6) == 0,
              header.subdata(in: 16..<32) == expectedAccountTag else {
            return 0
        }
        return OVSnapFormat.readUInt64(header, at: 8)
    }

    private func prepareAccountDirectory(accountTagHex: String) throws -> URL {
        let fm = FileManager.default
        if OVSnapFormat.isSymlink(directoryURL) {
            throw SecurityBridgeError.storageUnavailable
        }
        try fm.createDirectory(
            at: directoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        var rootValues = URLResourceValues()
        rootValues.isExcludedFromBackup = true
        var mutableRoot = directoryURL
        try? mutableRoot.setResourceValues(rootValues)

        let accountDir = directoryURL.appendingPathComponent(accountTagHex, isDirectory: true)
        if OVSnapFormat.isSymlink(accountDir) {
            throw SecurityBridgeError.storageUnavailable
        }
        try fm.createDirectory(
            at: accountDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        var acctValues = URLResourceValues()
        acctValues.isExcludedFromBackup = true
        var mutableAcct = accountDir
        try? mutableAcct.setResourceValues(acctValues)
        return accountDir
    }

    private func writeAtomically(_ data: Data, to destinationURL: URL, in directory: URL) throws {
        let tempURL = directory.appendingPathComponent(
            ".\(destinationURL.lastPathComponent).tmp-\(UUID().uuidString.lowercased())",
            isDirectory: false
        )
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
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
                    let n = Darwin.write(fd, base.advanced(by: written), raw.count - written)
                    if n < 0 {
                        if errno == EINTR { continue }
                        throw SecurityBridgeError.storageUnavailable
                    }
                    written += n
                }
            }
            if Darwin.fsync(fd) != 0 {
                throw SecurityBridgeError.storageUnavailable
            }
            _ = Darwin.close(fd)
            closed = true

            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var mutableTemp = tempURL
            try? mutableTemp.setResourceValues(values)

            if Darwin.rename(tempURL.path, destinationURL.path) != 0 {
                throw SecurityBridgeError.storageUnavailable
            }
        } catch {
            _ = Darwin.unlink(tempURL.path)
            throw error
        }
    }

    private static func readRegularFileNoFollow(at url: URL, maxBytes: Int) throws -> Data {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW)
        if fd < 0 {
            if errno == ENOENT || errno == ELOOP {
                throw SecurityBridgeError.notFound
            }
            throw SecurityBridgeError.storageUnavailable
        }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size > 0,
              st.st_size <= Int64(maxBytes) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let length = Int(st.st_size)
        var buffer = Data(count: length)
        try buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { throw SecurityBridgeError.storageUnavailable }
            var totalRead = 0
            while totalRead < length {
                let n = Darwin.read(fd, base.advanced(by: totalRead), length - totalRead)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                if n == 0 {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                totalRead += n
            }
        }
        return buffer
    }
}
