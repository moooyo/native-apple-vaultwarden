import CryptoKit
import Darwin
import Foundation
import VaultPrimitives

// MARK: - Snapshot Domain Models

/// Minimal active personal cipher ciphertext record stored in an `OVS1` AutoFill snapshot.
/// Strictly excludes trashed items, archived items, SSH keys, folders, attachments, and sends.
public struct AutoFillSnapshotCipher: Codable, Sendable, Equatable {
    public let id: String
    public let type: Int
    public let reprompt: Int
    public let revisionDate: String
    public let encName: String?
    public let encNotes: String?
    public let encBlob: String?
    public let encCipherKey: String?

    public init(
        id: String,
        type: Int,
        reprompt: Int = 0,
        revisionDate: String,
        encName: String? = nil,
        encNotes: String? = nil,
        encBlob: String? = nil,
        encCipherKey: String? = nil
    ) {
        self.id = id
        self.type = type
        self.reprompt = reprompt
        self.revisionDate = revisionDate
        self.encName = encName
        self.encNotes = encNotes
        self.encBlob = encBlob
        self.encCipherKey = encCipherKey
    }

    /// Converts to a `CipherRecordInput` for JIT decryption via `VaultKeyring.decryptDetail`.
    public func toRecordInput(accountID: String) -> CipherRecordInput? {
        guard let cipherType = CipherType(rawValue: type),
              let rawName = encName,
              let parsedName = try? EncString(parsing: rawName) else {
            return nil
        }
        let parsedNotes: EncString?
        if let rawNotes = encNotes {
            guard let n = try? EncString(parsing: rawNotes) else { return nil }
            parsedNotes = n
        } else {
            parsedNotes = nil
        }
        let parsedCipherKey: EncString?
        if let rawKey = encCipherKey {
            guard let k = try? EncString(parsing: rawKey) else { return nil }
            parsedCipherKey = k
        } else {
            parsedCipherKey = nil
        }
        let revDate = BitwardenJSON.parseISO8601Date(revisionDate) ?? Date(timeIntervalSince1970: 0)
        return CipherRecordInput(
            id: id,
            accountID: accountID,
            type: cipherType,
            reprompt: reprompt,
            revisionDate: revDate,
            encName: parsedName,
            encNotes: parsedNotes,
            encBlob: encBlob,
            encCipherKey: parsedCipherKey
        )
    }
}

/// Precomputed zero-secret display metadata produced by host single-pass vault decryption so
/// `AutoFillSnapshotStore.publish` never re-decrypts ciphers or materializes plaintext secrets.
public struct AutoFillDisplayRecordInput: Sendable, Equatable {
    public let title: String
    public let subtitle: String?
    public let username: String?
    public let uris: [AutoFillDisplayURI]
    public let domains: [String]
    public let hasPassword: Bool
    public let hasTOTP: Bool
    public let passkeys: [AutoFillDisplayPasskey]

    public init(
        title: String,
        subtitle: String?,
        username: String?,
        uris: [AutoFillDisplayURI],
        domains: [String],
        hasPassword: Bool,
        hasTOTP: Bool,
        passkeys: [AutoFillDisplayPasskey]
    ) {
        self.title = title
        self.subtitle = subtitle
        self.username = username
        self.uris = uris
        self.domains = domains
        self.hasPassword = hasPassword
        self.hasTOTP = hasTOTP
        self.passkeys = passkeys
    }
}

/// Complete input assembled by the host process to atomically publish an `OVS1` snapshot.
public struct AutoFillSnapshotBuildInput: Sendable {
    public let accountID: String
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let ciphers: [AutoFillSnapshotCipher]
    public let precomputedDisplays: [String: AutoFillDisplayRecordInput]?
    public let publishedAt: Date

    public init(
        accountID: String,
        equivalentDomains: [[String]] = [],
        recentCipherIDs: [String] = [],
        ciphers: [AutoFillSnapshotCipher] = [],
        precomputedDisplays: [String: AutoFillDisplayRecordInput]? = nil,
        publishedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.equivalentDomains = equivalentDomains
        self.recentCipherIDs = recentCipherIDs
        self.ciphers = ciphers
        self.precomputedDisplays = precomputedDisplays
        self.publishedAt = publishedAt
    }
}

/// Non-secret URI descriptor stored in the sealed `OVS1` index.
public struct AutoFillDisplayURI: Codable, Sendable, Equatable {
    public let rawURI: String
    public let host: String?
    public let registrableDomain: String?
    public let matchType: Int?

    public init(rawURI: String, host: String?, registrableDomain: String?, matchType: Int?) {
        self.rawURI = rawURI
        self.host = host
        self.registrableDomain = registrableDomain
        self.matchType = matchType
    }
}

/// Non-secret passkey descriptor stored in the sealed `OVS1` index.
/// Strictly excludes private key (`keyValue`) and `userHandle`.
public struct AutoFillDisplayPasskey: Codable, Sendable, Equatable {
    public let credentialID: Data
    public let rpID: String
    public let rpName: String?
    public let userName: String?
    public let userDisplayName: String?
    public let isDiscoverable: Bool

    public init(
        credentialID: Data,
        rpID: String,
        rpName: String?,
        userName: String?,
        userDisplayName: String?,
        isDiscoverable: Bool
    ) {
        self.credentialID = credentialID
        self.rpID = rpID
        self.rpName = rpName
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.isDiscoverable = isDiscoverable
    }
}

/// Zero-secret display metadata record stored in the sealed `OVS1` index.
///
/// Security invariant: NEVER contains passwords, TOTP seeds, notes, card numbers, CVVs,
/// identity secrets, custom fields, or passkey private keys.
public struct AutoFillDisplayRecord: Codable, Sendable, Equatable {
    public let id: String
    public let type: Int
    public let reprompt: Int
    public let revisionDate: String
    public let title: String
    public let subtitle: String?
    public let username: String?
    public let uris: [AutoFillDisplayURI]
    public let domains: [String]
    public let hasPassword: Bool
    public let hasTOTP: Bool
    public let passkeys: [AutoFillDisplayPasskey]
    public let blobOffset: UInt64
    public let blobLength: UInt32

    public init(
        id: String,
        type: Int,
        reprompt: Int,
        revisionDate: String,
        title: String,
        subtitle: String?,
        username: String?,
        uris: [AutoFillDisplayURI],
        domains: [String],
        hasPassword: Bool,
        hasTOTP: Bool,
        passkeys: [AutoFillDisplayPasskey],
        blobOffset: UInt64,
        blobLength: UInt32
    ) {
        self.id = id
        self.type = type
        self.reprompt = reprompt
        self.revisionDate = revisionDate
        self.title = title
        self.subtitle = subtitle
        self.username = username
        self.uris = uris
        self.domains = domains
        self.hasPassword = hasPassword
        self.hasTOTP = hasTOTP
        self.passkeys = passkeys
        self.blobOffset = blobOffset
        self.blobLength = blobLength
    }
}

/// Special URI rule (`.regex` or unnormalizable `.startsWith`/`.exact`) indexed on open.
public struct AutoFillSpecialURIRule: Sendable, Equatable {
    public let recordIndex: Int
    public let rawURI: String
    public let matchType: Int
}

/// Sealed Part 1 index payload for `OVS1`.
public struct AutoFillSnapshotIndex: Codable, Sendable, Equatable {
    public let accountID: String
    public let publishedAtEpochSeconds: Int64
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let records: [AutoFillDisplayRecord]
}

// MARK: - Format Constants

private enum OVS1Format {
    static let magic = Data("OVS1".utf8) // 4 bytes
    static let headerLength = 8 // 4B magic + 4B UInt32 LE indexLength
    static let maximumCipherBlobBytes = 2 * 1024 * 1024
    static let maximumIndexBytes = 32 * 1024 * 1024

    static func makeAAD(prefix8: Data, totalBytes: UInt64, accountID: String) -> Data {
        var aad = Data(capacity: headerLength + 8 + accountID.utf8.count)
        aad.append(prefix8)
        var leTotal = totalBytes.littleEndian
        withUnsafeBytes(of: &leTotal) { aad.append(contentsOf: $0) }
        aad.append(contentsOf: accountID.utf8)
        return aad
    }
}

// MARK: - OVS1 Snapshot Reader (Actor-Serialized On-Demand `pread`)

/// Read-only handle to an immutable `OVS1` AutoFill snapshot.
///
/// Decrypted zero-secret display metadata and in-memory lookup maps live in `index`,
/// while individual Bitwarden E2EE cipher blobs are read strictly on demand via `Darwin.pread`.
public actor AutoFillSnapshotReader {
    public nonisolated let accountID: String
    public nonisolated let equivalentDomains: [[String]]
    public nonisolated let publishedAt: Date

    private var fd: Int32
    private let cipherSectionOffset: UInt64
    private let cipherSectionLength: UInt64

    private var records: [AutoFillDisplayRecord]
    private var byCipherID: [String: Int]
    private var byBaseDomain: [String: [Int]]
    private var byHost: [String: [Int]]
    private var byRPID: [String: [Int]]
    private var byCredentialID: [Data: [Int]]
    private var specialURIRules: [AutoFillSpecialURIRule]
    private var recentLoginIndices: [Int]

    init(
        fd: Int32,
        index: AutoFillSnapshotIndex,
        cipherSectionOffset: UInt64,
        cipherSectionLength: UInt64
    ) throws {
        // Validate every record's blob range up front against the file's CipherSection.
        for record in index.records {
            let length = UInt64(record.blobLength)
            guard length > 0,
                  length <= UInt64(OVS1Format.maximumCipherBlobBytes),
                  record.blobOffset <= cipherSectionLength,
                  length <= cipherSectionLength - record.blobOffset else {
                _ = Darwin.close(fd)
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
        }

        self.fd = fd
        self.accountID = index.accountID
        self.equivalentDomains = index.equivalentDomains
        self.publishedAt = Date(timeIntervalSince1970: TimeInterval(index.publishedAtEpochSeconds))
        self.cipherSectionOffset = cipherSectionOffset
        self.cipherSectionLength = cipherSectionLength
        self.records = index.records

        var byID: [String: Int] = Dictionary(minimumCapacity: index.records.count)
        var byBase: [String: [Int]] = [:]
        var byHostMap: [String: [Int]] = [:]
        var byRP: [String: [Int]] = [:]
        var byCred: [Data: [Int]] = [:]
        var special: [AutoFillSpecialURIRule] = []

        for (idx, record) in index.records.enumerated() {
            byID[record.id] = idx

            var seenBase = Set<String>()
            var seenHost = Set<String>()
            for uri in record.uris {
                let match = uri.matchType.flatMap(UriMatchType.init(rawValue:)) ?? .domain
                if match == .never { continue }
                if match == .regex {
                    special.append(AutoFillSpecialURIRule(recordIndex: idx, rawURI: uri.rawURI, matchType: match.rawValue))
                    continue
                }
                if let host = uri.host, !host.isEmpty, seenHost.insert(host).inserted {
                    byHostMap[host, default: []].append(idx)
                }
                if let base = uri.registrableDomain, !base.isEmpty, seenBase.insert(base).inserted {
                    byBase[base, default: []].append(idx)
                } else if uri.host == nil, (match == .startsWith || match == .exact) {
                    special.append(AutoFillSpecialURIRule(recordIndex: idx, rawURI: uri.rawURI, matchType: match.rawValue))
                }
            }

            var seenRP = Set<String>()
            var seenCred = Set<Data>()
            for passkey in record.passkeys {
                if !passkey.rpID.isEmpty, seenRP.insert(passkey.rpID).inserted {
                    byRP[passkey.rpID, default: []].append(idx)
                }
                if !passkey.credentialID.isEmpty, seenCred.insert(passkey.credentialID).inserted {
                    byCred[passkey.credentialID, default: []].append(idx)
                }
            }
        }

        var recents: [Int] = []
        var seenRecents = Set<Int>()
        for recentID in index.recentCipherIDs {
            if let idx = byID[recentID],
               index.records[idx].type == CipherType.login.rawValue,
               seenRecents.insert(idx).inserted {
                recents.append(idx)
            }
        }

        self.byCipherID = byID
        self.byBaseDomain = byBase
        self.byHost = byHostMap
        self.byRPID = byRP
        self.byCredentialID = byCred
        self.specialURIRules = special
        self.recentLoginIndices = recents
    }

    deinit {
        if fd >= 0 {
            _ = Darwin.close(fd)
        }
    }

    /// Closes the underlying file descriptor and clears in-memory metadata.
    public func close() {
        if fd >= 0 {
            _ = Darwin.close(fd)
            fd = -1
        }
        records.removeAll()
        byCipherID.removeAll()
        byBaseDomain.removeAll()
        byHost.removeAll()
        byRPID.removeAll()
        byCredentialID.removeAll()
        specialURIRules.removeAll()
        recentLoginIndices.removeAll()
    }

    // MARK: - In-Memory Metadata Queries

    public func allRecords() -> [AutoFillDisplayRecord] { records }

    public func record(forCipherID id: String) -> AutoFillDisplayRecord? {
        guard let idx = byCipherID[id] else { return nil }
        return records[idx]
    }

    public func record(at index: Int) -> AutoFillDisplayRecord? {
        guard index >= 0, index < records.count else { return nil }
        return records[index]
    }

    public func records(forBaseDomain domain: String) -> [AutoFillDisplayRecord] {
        (byBaseDomain[domain] ?? []).map { records[$0] }
    }

    public func records(forHost host: String) -> [AutoFillDisplayRecord] {
        (byHost[host] ?? []).map { records[$0] }
    }

    public func records(forRPID rpID: String) -> [AutoFillDisplayRecord] {
        (byRPID[rpID] ?? []).map { records[$0] }
    }

    public func records(forCredentialID credentialID: Data) -> [AutoFillDisplayRecord] {
        (byCredentialID[credentialID] ?? []).map { records[$0] }
    }

    public func allSpecialURIRules() -> [AutoFillSpecialURIRule] { specialURIRules }

    public func recentLoginRecords(limit: Int) -> [AutoFillDisplayRecord] {
        guard limit > 0 else { return [] }
        return recentLoginIndices.prefix(limit).map { records[$0] }
    }

    // MARK: - On-Demand Single-Cipher `pread`

    /// Reads and decodes the single Bitwarden E2EE ciphertext blob for `cipherID` via `Darwin.pread`.
    public func loadCipher(id cipherID: String) throws -> AutoFillSnapshotCipher? {
        guard let record = record(forCipherID: cipherID) else { return nil }
        return try loadCipher(for: record)
    }

    /// Reads and decodes the single Bitwarden E2EE ciphertext blob referenced by `record`.
    public func loadCipher(for record: AutoFillDisplayRecord) throws -> AutoFillSnapshotCipher {
        guard fd >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }
        let length = Int(record.blobLength)
        guard length > 0, length <= OVS1Format.maximumCipherBlobBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let absoluteOffset = cipherSectionOffset + record.blobOffset
        let raw = try Self.preadExact(fd: fd, offset: off_t(absoluteOffset), length: length)
        guard let cipher = try? JSONDecoder().decode(AutoFillSnapshotCipher.self, from: raw),
              cipher.id == record.id,
              cipher.type == record.type,
              cipher.reprompt == record.reprompt else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return cipher
    }

    fileprivate static func preadExact(fd: Int32, offset: off_t, length: Int) throws -> Data {
        var data = Data(count: length)
        try data.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else {
                throw SecurityBridgeError.storageUnavailable
            }
            var total = 0
            while total < length {
                let n = Darwin.pread(fd, base.advanced(by: total), length - total, offset + off_t(total))
                if n > 0 {
                    total += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
            }
        }
        return data
    }
}

// MARK: - OVS1 Snapshot Store

/// Atomic publisher and opener for `OVS1` AutoFill snapshots under `<AppGroup>/snapshots/<accountTag>.ovsnap`.
public actor AutoFillSnapshotStore {
    public let directoryURL: URL

    public init(directoryURL: URL) {
        self.directoryURL = directoryURL
    }

    public static func snapshotURL(in directoryURL: URL, accountID: String) -> URL {
        directoryURL.appendingPathComponent(
            "\(CredentialRecordIdentifier.accountTag(for: accountID)).ovsnap",
            isDirectory: false
        )
    }

    /// Atomically publishes an `OVS1` snapshot for `input.accountID`.
    public func publish(
        _ input: AutoFillSnapshotBuildInput,
        keyring: VaultKeyring
    ) async throws {
        guard !input.accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let keyBuffer = try await keyring.deriveAutoFillSnapshotKey(accountID: input.accountID)
        defer { keyBuffer.erase() }

        let symmetricKey: SymmetricKey = try keyBuffer.withLiveBytes { bytes in
            SymmetricKey(data: Data(bytes))
        }

        let encoder = JSONEncoder()
        var displayRecords: [AutoFillDisplayRecord] = []
        displayRecords.reserveCapacity(input.ciphers.count)
        var cipherSection = Data()

        for cipher in input.ciphers {
            guard cipher.type != CipherType.sshKey.rawValue else { continue }

            let precomputed = input.precomputedDisplays?[cipher.id]
            let detail: PlaintextCipher?
            if precomputed != nil {
                detail = nil
            } else if input.precomputedDisplays != nil {
                // Host already ran single-pass zero-secret projection and skipped unreadable ciphers.
                continue
            } else {
                guard let recordInput = cipher.toRecordInput(accountID: input.accountID) else {
                    continue
                }
                do {
                    detail = try await keyring.decryptDetail(
                        accountID: input.accountID,
                        record: recordInput
                    )
                } catch VaultKeyringError.locked {
                    throw VaultKeyringError.locked
                } catch {
                    continue
                }
            }

            let blobData = try encoder.encode(cipher)
            guard blobData.count <= OVS1Format.maximumCipherBlobBytes else { continue }
            let blobOffset = UInt64(cipherSection.count)
            let blobLength = UInt32(blobData.count)
            cipherSection.append(blobData)

            if let precomputed {
                displayRecords.append(
                    AutoFillDisplayRecord(
                        id: cipher.id,
                        type: cipher.type,
                        reprompt: cipher.reprompt,
                        revisionDate: cipher.revisionDate,
                        title: precomputed.title,
                        subtitle: precomputed.subtitle,
                        username: precomputed.username,
                        uris: precomputed.uris,
                        domains: precomputed.domains,
                        hasPassword: precomputed.hasPassword,
                        hasTOTP: precomputed.hasTOTP,
                        passkeys: precomputed.passkeys,
                        blobOffset: blobOffset,
                        blobLength: blobLength
                    )
                )
            } else if let detail {
                displayRecords.append(
                    Self.buildDisplayRecord(
                        cipher: cipher,
                        detail: detail,
                        blobOffset: blobOffset,
                        blobLength: blobLength
                    )
                )
            }
        }

        let index = AutoFillSnapshotIndex(
            accountID: input.accountID,
            publishedAtEpochSeconds: Int64(input.publishedAt.timeIntervalSince1970),
            equivalentDomains: input.equivalentDomains,
            recentCipherIDs: input.recentCipherIDs,
            records: displayRecords
        )
        let indexPlaintext = try encoder.encode(index)

        // Reserve space for nonce (12) + ciphertext + tag (16) = plaintext + 28 bytes.
        let sealedIndexLength = UInt32(indexPlaintext.count + 28)
        var header = Data(capacity: OVS1Format.headerLength)
        header.append(OVS1Format.magic)
        var leLen = sealedIndexLength.littleEndian
        withUnsafeBytes(of: &leLen) { header.append(contentsOf: $0) }

        let totalBytes = UInt64(header.count) + UInt64(sealedIndexLength) + UInt64(cipherSection.count)
        let aad = OVS1Format.makeAAD(prefix8: header, totalBytes: totalBytes, accountID: input.accountID)
        let sealedBox = try AES.GCM.seal(indexPlaintext, using: symmetricKey, authenticating: aad)
        guard let sealedIndex = sealedBox.combined,
              sealedIndex.count == Int(sealedIndexLength) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var fileBytes = Data(capacity: header.count + sealedIndex.count + cipherSection.count)
        fileBytes.append(header)
        fileBytes.append(sealedIndex)
        fileBytes.append(cipherSection)

        try FileManager.default.createDirectory(
            at: directoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: 0o700)]
        )
        var targetURL = Self.snapshotURL(in: directoryURL, accountID: input.accountID)
        var writeOptions: Data.WritingOptions = [.atomic]
        #if os(iOS)
        writeOptions.insert(.completeFileProtection)
        #endif
        try fileBytes.write(to: targetURL, options: writeOptions)
        try? FileManager.default.setAttributes(
            [.posixPermissions: NSNumber(value: 0o600)],
            ofItemAtPath: targetURL.path
        )
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        try? targetURL.setResourceValues(resourceValues)
    }

    /// Opens and authenticates `accountID`'s `OVS1` snapshot for zero-lock on-demand reads.
    public func openSnapshot(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> AutoFillSnapshotReader {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let fileURL = Self.snapshotURL(in: directoryURL, accountID: accountID)
        let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT {
                throw SecurityBridgeError.notFound
            }
            throw SecurityBridgeError.storageUnavailable
        }

        var fileStat = stat()
        guard Darwin.fstat(fd, &fileStat) == 0,
              (fileStat.st_mode & S_IFMT) == S_IFREG else {
            _ = Darwin.close(fd)
            throw SecurityBridgeError.storageUnavailable
        }

        let totalBytes = UInt64(max(0, fileStat.st_size))
        guard totalBytes >= UInt64(OVS1Format.headerLength) else {
            _ = Darwin.close(fd)
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let header: Data
        do {
            header = try AutoFillSnapshotReader.preadExact(fd: fd, offset: 0, length: OVS1Format.headerLength)
        } catch {
            _ = Darwin.close(fd)
            throw error
        }

        guard header.prefix(4) == OVS1Format.magic else {
            _ = Darwin.close(fd)
            throw SecurityBridgeError.unsupportedSnapshotVersion
        }

        let indexLength = UInt32(header[4])
            | (UInt32(header[5]) << 8)
            | (UInt32(header[6]) << 16)
            | (UInt32(header[7]) << 24)
        let indexLen64 = UInt64(indexLength)
        guard indexLength >= 28,
              indexLength <= UInt32(OVS1Format.maximumIndexBytes),
              UInt64(OVS1Format.headerLength) + indexLen64 <= totalBytes else {
            _ = Darwin.close(fd)
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let sealedIndex: Data
        do {
            sealedIndex = try AutoFillSnapshotReader.preadExact(
                fd: fd,
                offset: off_t(OVS1Format.headerLength),
                length: Int(indexLength)
            )
        } catch {
            _ = Darwin.close(fd)
            throw error
        }

        let keyBuffer: ErasableBuffer
        do {
            keyBuffer = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        } catch {
            _ = Darwin.close(fd)
            throw error
        }
        defer { keyBuffer.erase() }

        let index: AutoFillSnapshotIndex
        do {
            let symmetricKey: SymmetricKey = try keyBuffer.withLiveBytes { bytes in
                SymmetricKey(data: Data(bytes))
            }
            let box = try AES.GCM.SealedBox(combined: sealedIndex)
            let aad = OVS1Format.makeAAD(prefix8: header, totalBytes: totalBytes, accountID: accountID)
            let plaintext = try AES.GCM.open(box, using: symmetricKey, authenticating: aad)
            index = try JSONDecoder().decode(AutoFillSnapshotIndex.self, from: plaintext)
            guard index.accountID == accountID else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
        } catch {
            _ = Darwin.close(fd)
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let cipherOffset = UInt64(OVS1Format.headerLength) + indexLen64
        let cipherLength = totalBytes - cipherOffset
        return try AutoFillSnapshotReader(
            fd: fd,
            index: index,
            cipherSectionOffset: cipherOffset,
            cipherSectionLength: cipherLength
        )
    }

    /// Returns `true` when an `OVS1` snapshot file currently exists on disk for `accountID`.
    public func hasSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let fileURL = Self.snapshotURL(in: directoryURL, accountID: accountID)
        let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { _ = Darwin.close(fd) }
        guard let magic = try? AutoFillSnapshotReader.preadExact(fd: fd, offset: 0, length: 4) else {
            return false
        }
        return magic == OVS1Format.magic
    }

    /// Deletes `accountID`'s snapshot file if present.
    public func deleteSnapshot(accountID: String) {
        guard !accountID.isEmpty else { return }
        let fileURL = Self.snapshotURL(in: directoryURL, accountID: accountID)
        try? FileManager.default.removeItem(at: fileURL)
    }

    // MARK: - Zero-Secret Display Record Builder

    private static func buildDisplayRecord(
        cipher: AutoFillSnapshotCipher,
        detail: PlaintextCipher,
        blobOffset: UInt64,
        blobLength: UInt32
    ) -> AutoFillDisplayRecord {
        let trimmedTitle = detail.name.trimmingCharacters(in: .whitespacesAndNewlines)
        let title = trimmedTitle.isEmpty ? "Untitled" : trimmedTitle

        var uris: [AutoFillDisplayURI] = []
        var domains: [String] = []
        var seenDomains = Set<String>()
        var passkeys: [AutoFillDisplayPasskey] = []
        var username: String?
        var hasPassword = false
        var hasTOTP = false

        if let login = detail.login {
            let trimmedUser = login.username?.trimmingCharacters(in: .whitespacesAndNewlines)
            username = (trimmedUser?.isEmpty == false) ? trimmedUser : nil
            hasPassword = !(login.password?.isEmpty ?? true)
            hasTOTP = !(login.totp?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true)

            for uri in login.uris {
                let raw = uri.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !raw.isEmpty else { continue }
                let normalized = BlindIndex.normalizeDomain(raw)
                uris.append(
                    AutoFillDisplayURI(
                        rawURI: raw,
                        host: normalized?.host,
                        registrableDomain: normalized?.registrableDomain,
                        matchType: uri.match?.rawValue
                    )
                )
                if let host = normalized?.host, seenDomains.insert(host).inserted {
                    domains.append(host)
                }
            }

            for pk in login.passkeys {
                guard let rawRP = pk.rpID,
                      let rpID = BlindIndex.normalizeRPID(rawRP),
                      let credID = pk.credentialID.flatMap(Self.decodeCredentialIDBytes),
                      !credID.isEmpty else {
                    continue
                }
                let isDiscoverable = pk.discoverable.map { $0.lowercased() != "false" } ?? true
                passkeys.append(
                    AutoFillDisplayPasskey(
                        credentialID: credID,
                        rpID: rpID,
                        rpName: pk.rpName,
                        userName: pk.userName,
                        userDisplayName: pk.userDisplayName,
                        isDiscoverable: isDiscoverable
                    )
                )
                if seenDomains.insert(rpID).inserted {
                    domains.append(rpID)
                }
            }
        }

        let subtitle: String? = switch detail.type {
        case .login:
            username ?? domains.first
        case .card:
            [detail.card?.brand, detail.card?.cardholderName]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty }
                .joined(separator: " · ")
                .nilIfEmpty
        case .identity:
            [detail.identity?.firstName, detail.identity?.lastName]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty }
                .joined(separator: " ")
                .nilIfEmpty
                ?? detail.identity?.company?.trimmingCharacters(in: .whitespacesAndNewlines).nilIfEmpty
        case .secureNote, .sshKey:
            nil
        }

        return AutoFillDisplayRecord(
            id: cipher.id,
            type: cipher.type,
            reprompt: cipher.reprompt,
            revisionDate: cipher.revisionDate,
            title: title,
            subtitle: subtitle,
            username: username,
            uris: uris,
            domains: domains,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            passkeys: passkeys,
            blobOffset: blobOffset,
            blobLength: blobLength
        )
    }

    public static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if let decoded = Base64URL.decode(trimmed), !decoded.isEmpty {
            return decoded
        }
        if let decoded = Data(base64Encoded: trimmed), !decoded.isEmpty {
            return decoded
        }
        if let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return nil
    }
}

private extension String {
    var nilIfEmpty: String? { isEmpty ? nil : self }
}
