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

/// Minimal active cipher ciphertext record stored inside 64 KiB `.ovsnap` data pages.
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

/// Blind-index token entry associated with an active cipher in an AutoFill snapshot.
public struct AutoFillSnapshotBlindEntry: Sendable, Equatable, Hashable {
    public let cipherID: String
    public let scope: BlindIndexScope
    public let tokenHash: Data

    public init(cipherID: String, scope: BlindIndexScope, tokenHash: Data) {
        self.cipherID = cipherID
        self.scope = scope
        self.tokenHash = tokenHash
    }
}

/// Complete input assembled by the host Core process to atomically build and publish
/// an immutable `.ovsnap` base snapshot file for one account.
public struct AutoFillSnapshotBuildInput: Sendable {
    public let accountID: String
    public let encPrivateKey: String?
    public let organizations: [AutoFillSnapshotOrganization]
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let idAliases: [String: String]
    public let ciphers: [AutoFillSnapshotCipher]
    public let blindEntries: [AutoFillSnapshotBlindEntry]
    public let publishedAt: Date

    public init(
        accountID: String,
        encPrivateKey: String? = nil,
        organizations: [AutoFillSnapshotOrganization] = [],
        equivalentDomains: [[String]] = [],
        recentCipherIDs: [String] = [],
        idAliases: [String: String] = [:],
        ciphers: [AutoFillSnapshotCipher] = [],
        blindEntries: [AutoFillSnapshotBlindEntry] = [],
        publishedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.encPrivateKey = encPrivateKey
        self.organizations = organizations
        self.equivalentDomains = equivalentDomains
        self.recentCipherIDs = recentCipherIDs
        self.idAliases = idAliases
        self.ciphers = ciphers
        self.blindEntries = blindEntries
        self.publishedAt = publishedAt
    }
}

/// Incremental mutation input appended as an encrypted `.ovdel` delta segment on top of the
/// current `.ovsnap v3` base snapshot without rewriting unchanged vault pages.
public struct AutoFillSnapshotDeltaInput: Sendable {
    public let accountID: String
    public let upserts: [AutoFillSnapshotCipher]
    public let tombstones: [String]
    public let blindEntriesByCipherID: [String: [AutoFillSnapshotBlindEntry]]
    public let idAliasesUpdate: [String: String]
    public let organizationsOverride: [AutoFillSnapshotOrganization]?
    public let equivalentDomainsOverride: [[String]]?
    public let publishedAt: Date

    public init(
        accountID: String,
        upserts: [AutoFillSnapshotCipher] = [],
        tombstones: [String] = [],
        blindEntriesByCipherID: [String: [AutoFillSnapshotBlindEntry]] = [:],
        idAliasesUpdate: [String: String] = [:],
        organizationsOverride: [AutoFillSnapshotOrganization]? = nil,
        equivalentDomainsOverride: [[String]]? = nil,
        publishedAt: Date = Date()
    ) {
        self.accountID = accountID
        self.upserts = upserts
        self.tombstones = tombstones
        self.blindEntriesByCipherID = blindEntriesByCipherID
        self.idAliasesUpdate = idAliasesUpdate
        self.organizationsOverride = organizationsOverride
        self.equivalentDomainsOverride = equivalentDomainsOverride
        self.publishedAt = publishedAt
    }
}

/// Compaction thresholds governing when `AutoFillSnapshotStore.publishDelta` requests a full
/// compacted `.ovsnap v3` base rewrite instead of appending another `.ovdel` segment.
public struct AutoFillSnapshotCompactionPolicy: Sendable, Equatable {
    public let maxDeltaCount: Int
    public let maxDeltaTotalBytes: Int
    public let maxDeltaBaseRatio: Double
    public let minimumBaseBytesForRatio: Int
    public let maxTotalChangedEntries: Int

    public init(
        maxDeltaCount: Int = 16,
        maxDeltaTotalBytes: Int = 512 * 1_024,
        maxDeltaBaseRatio: Double = 0.15,
        minimumBaseBytesForRatio: Int = 64 * 1_024,
        maxTotalChangedEntries: Int = 256
    ) {
        self.maxDeltaCount = max(1, maxDeltaCount)
        self.maxDeltaTotalBytes = max(1_024, maxDeltaTotalBytes)
        self.maxDeltaBaseRatio = max(0.01, maxDeltaBaseRatio)
        self.minimumBaseBytesForRatio = max(1, minimumBaseBytesForRatio)
        self.maxTotalChangedEntries = max(1, maxTotalChangedEntries)
    }

    public static let `default` = AutoFillSnapshotCompactionPolicy()
}

/// Result of attempting an incremental delta publish via `AutoFillSnapshotStore.publishDelta`.
public enum AutoFillDeltaPublishResult: Sendable, Equatable {
    /// Delta segment was durably written, manifest swapped, and anti-rollback watermark advanced.
    case appended(generation: UInt64, deltaCount: Int)
    /// Either no base snapshot exists yet or appending this delta would exceed compaction thresholds;
    /// caller should build and publish a fresh compacted full base via `publish(_:snapshotKey:)`.
    case compactionRequired
}

/// Decrypted snapshot metadata section (`sectionID = 1`).
public struct AutoFillSnapshotMetadata: Codable, Sendable, Equatable {
    public let accountID: String
    public let generation: UInt64
    public let encPrivateKey: String?
    public let organizations: [AutoFillSnapshotOrganization]
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let idAliases: [String: String]
    public let publishedAtEpochSeconds: Int64

    public init(
        accountID: String,
        generation: UInt64,
        encPrivateKey: String?,
        organizations: [AutoFillSnapshotOrganization],
        equivalentDomains: [[String]] = [],
        recentCipherIDs: [String],
        idAliases: [String: String],
        publishedAtEpochSeconds: Int64
    ) {
        self.accountID = accountID
        self.generation = generation
        self.encPrivateKey = encPrivateKey
        self.organizations = organizations
        self.equivalentDomains = equivalentDomains
        self.recentCipherIDs = recentCipherIDs
        self.idAliases = idAliases
        self.publishedAtEpochSeconds = publishedAtEpochSeconds
    }
}

/// Internal Codable blind-index entry serialized inside encrypted `.ovdel` delta segments.
struct AutoFillDeltaBlindEntryWire: Codable, Sendable, Equatable {
    let cipherID: String
    let scopeCode: UInt8
    let tokenHash: Data
}

/// Encrypted payload inside each `.ovdel` delta segment.
struct AutoFillDeltaPayload: Codable, Sendable, Equatable {
    let accountID: String
    let baseGeneration: UInt64
    let generation: UInt64
    let upserts: [AutoFillSnapshotCipher]
    let tombstones: [String]
    let blindEntries: [AutoFillDeltaBlindEntryWire]
    let idAliasesUpdate: [String: String]
    let organizationsOverride: [AutoFillSnapshotOrganization]?
    let equivalentDomainsOverride: [[String]]?
    let publishedAtEpochSeconds: Int64
}

/// Finalized in-memory overlay constructed from all `.ovdel` segments on top of a base `.ovsnap`.
package struct AutoFillSnapshotDeltaOverlay: Sendable {
    let effectiveGeneration: UInt64
    let deltaCount: Int
    let upsertedByCipherID: [String: AutoFillSnapshotCipher]
    let tombstonedCipherIDs: Set<String>
    let overriddenCipherIDs: Set<String>
    /// `scopeCode -> tokenHash(16B) -> Set<cipherID>` for live upserted ciphers only.
    let blindLookup: [UInt8: [Data: Set<String>]]
    let mergedIDAliases: [String: String]
    let organizationsOverride: [AutoFillSnapshotOrganization]?
    let equivalentDomainsOverride: [[String]]?
    let latestPublishedAtEpochSeconds: Int64?

    var isEmpty: Bool {
        deltaCount == 0
    }
}

// MARK: - `.ovsnap v3` & `.ovdel v3` Binary Format Constants & Helpers

private enum OVSnapFormat {
    static let magic: UInt32 = 0x4E53_564F // "OVSN" little-endian
    static let magicBytes: [UInt8] = [0x4F, 0x56, 0x53, 0x4E]
    static let deltaMagic: UInt32 = 0x4C44_564F // "OVDL" little-endian
    static let deltaMagicBytes: [UInt8] = [0x4F, 0x56, 0x44, 0x4C] // "OVDL"
    static let recentsMagic: UInt32 = 0x4352_564F // "OVRC" little-endian
    static let recentsMagicBytes: [UInt8] = [0x4F, 0x56, 0x52, 0x43] // "OVRC"
    static let version: UInt16 = 3
    static let deltaVersion: UInt16 = 3
    static let recentsVersion: UInt16 = 2
    static let saltBytes = 32
    static let headerBytes = 96 // 64B fixed fields + 32B per-snapshot CSPRNG salt
    static let deltaHeaderBytes = 72 // 4B magic + 2B ver + 2B rsv + 8B baseGen + 8B gen + 16B tag + 32B salt
    static let recentsHeaderBytes = 56 // 4B magic + 2B version + 2B reserved + 8B baseGen + 8B seq + 32B salt
    static let gcmOverheadBytes = 28 // 12B nonce + 16B tag
    static let blindEntryBytes = 21 // 1B scope + 16B tokenHash + 4B slot
    static let slotDescriptorBytes = 16 // 4B pageIndex + 4B offset + 4B len + 1B type + 1B flags + 2B reserved
    static let idHashEntryBytes = 20 // 16B sha256Prefix + 4B slot
    static let pageTableEntryBytes = 16 // 8B fileOffset + 4B byteLength + 4B reserved
    static let targetPageBytes = 64 * 1_024
    static let maxHeaderSectionBytes = 32 * 1_024 * 1_024
    static let maxPageBytes = 4 * 1_024 * 1_024
    static let maxDeltaBytes = 2 * 1_024 * 1_024
    static let maxRecentsBytes = 64 * 1_024

    static let fileKeyHKDFInfo = Data("OpenVault.OVSnap.FileKey.v3".utf8)
    static let deltaKeyHKDFInfo = Data("OpenVault.OVDel.FileKey.v3".utf8)
    static let recentsKeyHKDFInfo = Data("OpenVault.OVRec.FileKey.v2".utf8)

    static let sectionMetadata: UInt8 = 1
    static let sectionBlindIndex: UInt8 = 2
    static let sectionDirectory: UInt8 = 3
    static let sectionPageTable: UInt8 = 4
    static let sectionDataPage: UInt8 = 5

    static func accountTagBytes(for accountID: String) -> Data {
        let digest = SHA256.hash(data: Data("OpenVault.AutoFillSnapshot.AccountTag.v1:\(accountID)".utf8))
        return Data(digest.prefix(16))
    }

    static func accountTagHex(for accountID: String) -> String {
        accountTagBytes(for: accountID).map { String(format: "%02x", $0) }.joined()
    }

    static func cipherIDHash16(_ cipherID: String) -> Data {
        let digest = SHA256.hash(data: Data(cipherID.utf8))
        return Data(digest.prefix(16))
    }

    static func scopeCode(_ scope: BlindIndexScope) -> UInt8 {
        switch scope {
        case .domain: 1
        case .etldPlusOne: 2
        case .rpID: 3
        case .credentialID: 4
        case .regexURI: 5
        }
    }

    /// Derives a unique 32-byte AES-256-GCM subkey for a single `.ovsnap` or `recents.ovrec`
    /// file using HKDF-SHA256 keyed by the account's `snapshotKey` and a per-file 32-byte CSPRNG salt.
    static func deriveFileSubkey(
        from masterKey: ErasableBuffer,
        salt: Data,
        info: Data
    ) throws -> ErasableBuffer {
        guard salt.count == saltBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return try masterKey.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let derived = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: SymmetricKey(data: raw),
                salt: salt,
                info: info,
                outputByteCount: 32
            )
            return derived.withUnsafeBytes { bytes in
                var copy = Array(bytes)
                defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
                return ErasableBuffer(copying: copy)
            }
        }
    }

    /// Derives a unique 32-byte AES-256-GCM subkey from raw `Data` snapshot key bytes.
    static func deriveFileSubkey(
        from rawMasterKey: Data,
        salt: Data,
        info: Data
    ) throws -> ErasableBuffer {
        guard rawMasterKey.count == 32 else {
            throw SecurityBridgeError.invalidUserKey
        }
        guard salt.count == saltBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let derived = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: rawMasterKey),
            salt: salt,
            info: info,
            outputByteCount: 32
        )
        return derived.withUnsafeBytes { bytes in
            var copy = Array(bytes)
            defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
            return ErasableBuffer(copying: copy)
        }
    }

    /// Authenticates all 96 bytes of the plaintext `.ovsnap` header (including magic, version,
    /// reserved flags, generation, account tag, section offsets/lengths, and per-file salt)
    /// alongside the section ID and page index.
    static func makeHeaderAuthenticatedAAD(
        headerBytes: Data,
        sectionID: UInt8,
        pageIndex: UInt32
    ) -> Data {
        var aad = Data()
        aad.reserveCapacity(headerBytes.count + 1 + 4)
        aad.append(headerBytes)
        aad.append(sectionID)
        appendLE(pageIndex, to: &aad)
        return aad
    }

    /// Authenticates data pages with account tag, generation, per-file salt, section ID, and page index.
    static func makeDataPageAAD(
        accountTag: Data,
        generation: UInt64,
        fileSalt: Data,
        pageIndex: UInt32
    ) -> Data {
        var aad = Data()
        aad.reserveCapacity(4 + 2 + 16 + 8 + saltBytes + 1 + 4)
        aad.append(contentsOf: magicBytes)
        appendLE(version, to: &aad)
        aad.append(accountTag)
        appendLE(generation, to: &aad)
        aad.append(fileSalt)
        aad.append(sectionDataPage)
        appendLE(pageIndex, to: &aad)
        return aad
    }

    /// Authenticates all 56 bytes of the `recents.ovrec` header prefix (magic, version, reserved,
    /// baseGeneration, sequence, per-write salt) together with `accountTag`.
    static func makeRecentsAAD(headerPrefix: Data, accountTag: Data) -> Data {
        var aad = Data()
        aad.reserveCapacity(headerPrefix.count + accountTag.count)
        aad.append(headerPrefix)
        aad.append(accountTag)
        return aad
    }

    static func seal(
        _ plaintext: Data,
        key: ErasableBuffer,
        aad: Data
    ) throws -> Data {
        try key.withLiveBytes { keyBytes in
            guard keyBytes.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let sealed = try AES.GCM.seal(
                plaintext,
                using: SymmetricKey(data: keyBytes),
                authenticating: aad
            )
            guard let combined = sealed.combined else {
                throw SecurityBridgeError.storageUnavailable
            }
            return combined
        }
    }

    static func seal(
        _ plaintext: Data,
        rawKey: Data,
        aad: Data
    ) throws -> Data {
        guard rawKey.count == 32 else { throw SecurityBridgeError.invalidUserKey }
        let sealed = try AES.GCM.seal(
            plaintext,
            using: SymmetricKey(data: rawKey),
            authenticating: aad
        )
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.storageUnavailable
        }
        return combined
    }

    static func open(
        _ combined: Data,
        key: ErasableBuffer,
        aad: Data
    ) throws -> Data {
        try key.withLiveBytes { keyBytes in
            guard keyBytes.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let box = try AES.GCM.SealedBox(combined: combined)
            return try AES.GCM.open(
                box,
                using: SymmetricKey(data: keyBytes),
                authenticating: aad
            )
        }
    }

    static func open(
        _ combined: Data,
        rawKey: Data,
        aad: Data
    ) throws -> Data {
        guard rawKey.count == 32 else { throw SecurityBridgeError.invalidUserKey }
        let box = try AES.GCM.SealedBox(combined: combined)
        return try AES.GCM.open(
            box,
            using: SymmetricKey(data: rawKey),
            authenticating: aad
        )
    }

    static func appendLE(_ v: UInt16, to data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func appendLE(_ v: UInt32, to data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func appendLE(_ v: UInt64, to data: inout Data) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func readUInt16(_ data: Data, at offset: Int) -> UInt16 {
        data.withUnsafeBytes { raw in
            let p = raw.baseAddress!.advanced(by: offset).assumingMemoryBound(to: UInt8.self)
            return UInt16(p[0]) | (UInt16(p[1]) << 8)
        }
    }

    static func readUInt32(_ data: Data, at offset: Int) -> UInt32 {
        data.withUnsafeBytes { raw in
            readUInt32(raw, at: offset)
        }
    }

    static func readUInt32(_ raw: UnsafeRawBufferPointer, at offset: Int) -> UInt32 {
        let p = raw.baseAddress!.advanced(by: offset).assumingMemoryBound(to: UInt8.self)
        return UInt32(p[0])
            | (UInt32(p[1]) << 8)
            | (UInt32(p[2]) << 16)
            | (UInt32(p[3]) << 24)
    }

    static func readUInt64(_ data: Data, at offset: Int) -> UInt64 {
        let lo = UInt64(readUInt32(data, at: offset))
        let hi = UInt64(readUInt32(data, at: offset + 4))
        return lo | (hi << 32)
    }

    static func isSymlink(_ url: URL) -> Bool {
        var st = stat()
        guard Darwin.lstat(url.path, &st) == 0 else { return false }
        return (st.st_mode & S_IFMT) == S_IFLNK
    }
}

// MARK: - Zero-Lock `.ovsnap` Reader

/// Read-only, zero-lock paged reader for an immutable `.ovsnap` AutoFill snapshot.
///
/// Opens the file descriptor strictly `O_RDONLY | O_NOFOLLOW` (no POSIX locks, no WAL, no SHM),
/// performs O(log N) zero-allocation binary search over the sorted blind-index array, and
/// decrypts only the 64 KiB data page(s) touched by each query.
public final class AutoFillSnapshotReader: @unchecked Sendable {
    private struct SlotDescriptor {
        let pageIndex: UInt32
        let offsetInPage: UInt32
        let byteLength: UInt32
        let cipherType: UInt8
        let flags: UInt8
    }

    private struct PageTableEntry {
        let fileOffset: UInt64
        let byteLength: UInt32
    }

    private struct MutableState {
        var fd: Int32
        var isClosed: Bool = false
        var blindIndexBytes: Data
        var idHashTableBytes: Data
        var cachedPageOrder: [UInt32] = []
        var cachedPages: [UInt32: ErasableBuffer] = [:]
        var deltaOverlay: AutoFillSnapshotDeltaOverlay?
    }

    public let metadata: AutoFillSnapshotMetadata
    /// Effective snapshot generation (`baseGeneration` when no deltas are applied, or the
    /// latest `.ovdel` segment generation when delta segments are overlaid).
    public let generation: UInt64
    /// Underlying immutable base `.ovsnap` generation.
    public let baseGeneration: UInt64
    /// Number of encrypted `.ovdel` delta segments overlaid on top of the base snapshot.
    public let deltaCount: Int
    /// Exact live active cipher count after applying all delta upserts and tombstones.
    public private(set) var cipherCount: Int
    public let pageCount: Int

    private let accountTag: Data
    private let fileSalt: Data
    private let fileKey: ErasableBuffer
    private let slots: [SlotDescriptor]
    private let pageTable: [PageTableEntry]
    private let state: OSAllocatedUnfairLock<MutableState>

    private static let maximumCachedPages = 2
    private static let deltaStreamChunkSize = 64

    public convenience init(
        fileURL: URL,
        expectedAccountID: String,
        snapshotKey: ErasableBuffer
    ) throws {
        try self.init(
            fileURL: fileURL,
            expectedAccountID: expectedAccountID,
            snapshotKey: snapshotKey,
            recentCipherIDsOverride: nil,
            deltaOverlay: nil
        )
    }

    package init(
        fileURL: URL,
        expectedAccountID: String,
        snapshotKey: ErasableBuffer,
        recentCipherIDsOverride: [String]?,
        deltaOverlay: AutoFillSnapshotDeltaOverlay? = nil
    ) throws {
        guard !expectedAccountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard !OVSnapFormat.isSymlink(fileURL) else {
            throw SecurityBridgeError.storageUnavailable
        }

        let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else {
            throw SecurityBridgeError.notFound
        }

        var derivedFileKey: ErasableBuffer?
        do {
            var st = stat()
            guard Darwin.fstat(fd, &st) == 0,
                  (st.st_mode & S_IFMT) == S_IFREG,
                  st.st_size >= Int64(OVSnapFormat.headerBytes) else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let fileSize = UInt64(st.st_size)

            let header = try Self.preadExact(fd: fd, offset: 0, length: OVSnapFormat.headerBytes)
            guard OVSnapFormat.readUInt32(header, at: 0) == OVSnapFormat.magic,
                  OVSnapFormat.readUInt16(header, at: 4) == OVSnapFormat.version,
                  OVSnapFormat.readUInt16(header, at: 6) == 0 else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            let generation = OVSnapFormat.readUInt64(header, at: 8)
            let headerTag = header.subdata(in: 16..<32)
            let expectedTag = OVSnapFormat.accountTagBytes(for: expectedAccountID)
            guard headerTag == expectedTag else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            let metaOffset = UInt64(OVSnapFormat.readUInt32(header, at: 32))
            let metaLen = Int(OVSnapFormat.readUInt32(header, at: 36))
            let indexOffset = UInt64(OVSnapFormat.readUInt32(header, at: 40))
            let indexLen = Int(OVSnapFormat.readUInt32(header, at: 44))
            let dirOffset = UInt64(OVSnapFormat.readUInt32(header, at: 48))
            let dirLen = Int(OVSnapFormat.readUInt32(header, at: 52))
            let ptOffset = UInt64(OVSnapFormat.readUInt32(header, at: 56))
            let ptLen = Int(OVSnapFormat.readUInt32(header, at: 60))
            let fileSalt = header.subdata(in: 64..<OVSnapFormat.headerBytes)

            for (off, len) in [(metaOffset, metaLen), (indexOffset, indexLen), (dirOffset, dirLen), (ptOffset, ptLen)] {
                guard len > 0,
                      len <= OVSnapFormat.maxHeaderSectionBytes,
                      off >= UInt64(OVSnapFormat.headerBytes) else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                let (end, overflow) = off.addingReportingOverflow(UInt64(len))
                guard !overflow,
                      end <= fileSize,
                      end <= UInt64(Int64.max) else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
            }

            let perFileKey = try OVSnapFormat.deriveFileSubkey(
                from: snapshotKey,
                salt: fileSalt,
                info: OVSnapFormat.fileKeyHKDFInfo
            )
            derivedFileKey = perFileKey

            // Section 1: Metadata (authenticates all 96 header bytes including offsets & fileSalt)
            let metaSealed = try Self.preadExact(fd: fd, offset: metaOffset, length: metaLen)
            var metaPlain = try OVSnapFormat.open(
                metaSealed,
                key: perFileKey,
                aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                    headerBytes: header,
                    sectionID: OVSnapFormat.sectionMetadata,
                    pageIndex: 0
                )
            )
            defer { metaPlain.withUnsafeMutableBytes(SecureBytes.erase) }
            let decodedMeta = try JSONDecoder().decode(AutoFillSnapshotMetadata.self, from: metaPlain)
            guard decodedMeta.accountID == expectedAccountID,
                  decodedMeta.generation == generation else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            let effectiveGeneration = deltaOverlay?.effectiveGeneration ?? generation
            let effectiveOrganizations = deltaOverlay?.organizationsOverride ?? decodedMeta.organizations
            let effectiveEquivalentDomains = deltaOverlay?.equivalentDomainsOverride ?? decodedMeta.equivalentDomains
            let effectiveRecents = recentCipherIDsOverride.map { Array($0.prefix(100)) } ?? decodedMeta.recentCipherIDs
            var mergedAliases = decodedMeta.idAliases
            if let overlayAliases = deltaOverlay?.mergedIDAliases {
                for (k, v) in overlayAliases {
                    mergedAliases[k] = v
                }
            }
            let effectivePublishedAt = deltaOverlay?.latestPublishedAtEpochSeconds ?? decodedMeta.publishedAtEpochSeconds

            let effectiveMeta = AutoFillSnapshotMetadata(
                accountID: decodedMeta.accountID,
                generation: effectiveGeneration,
                encPrivateKey: decodedMeta.encPrivateKey,
                organizations: effectiveOrganizations,
                equivalentDomains: effectiveEquivalentDomains,
                recentCipherIDs: effectiveRecents,
                idAliases: mergedAliases,
                publishedAtEpochSeconds: effectivePublishedAt
            )

            // Section 2: Sorted Blind-Index Array
            let indexSealed = try Self.preadExact(fd: fd, offset: indexOffset, length: indexLen)
            var indexPlain = try OVSnapFormat.open(
                indexSealed,
                key: perFileKey,
                aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                    headerBytes: header,
                    sectionID: OVSnapFormat.sectionBlindIndex,
                    pageIndex: 0
                )
            )
            var indexCommitted = false
            defer {
                if !indexCommitted {
                    indexPlain.withUnsafeMutableBytes(SecureBytes.erase)
                }
            }
            guard indexPlain.count % OVSnapFormat.blindEntryBytes == 0 else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            // Section 3: Cipher Directory
            let dirSealed = try Self.preadExact(fd: fd, offset: dirOffset, length: dirLen)
            var dirPlain = try OVSnapFormat.open(
                dirSealed,
                key: perFileKey,
                aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                    headerBytes: header,
                    sectionID: OVSnapFormat.sectionDirectory,
                    pageIndex: 0
                )
            )
            defer { dirPlain.withUnsafeMutableBytes(SecureBytes.erase) }
            guard dirPlain.count >= 4 else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let slotCount = Int(OVSnapFormat.readUInt32(dirPlain, at: 0))
            let entryStride = OVSnapFormat.slotDescriptorBytes + OVSnapFormat.idHashEntryBytes
            let (entriesBytes, dirMulOverflow) = slotCount.multipliedReportingOverflow(by: entryStride)
            let (expectedDirLen, dirAddOverflow) = entriesBytes.addingReportingOverflow(4)
            guard !dirMulOverflow, !dirAddOverflow, dirPlain.count == expectedDirLen else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            var parsedSlots: [SlotDescriptor] = []
            parsedSlots.reserveCapacity(slotCount)
            var cursor = 4
            for _ in 0..<slotCount {
                let pageIndex = OVSnapFormat.readUInt32(dirPlain, at: cursor)
                let offsetInPage = OVSnapFormat.readUInt32(dirPlain, at: cursor + 4)
                let byteLength = OVSnapFormat.readUInt32(dirPlain, at: cursor + 8)
                let cipherType = dirPlain[cursor + 12]
                let flags = dirPlain[cursor + 13]
                parsedSlots.append(SlotDescriptor(
                    pageIndex: pageIndex,
                    offsetInPage: offsetInPage,
                    byteLength: byteLength,
                    cipherType: cipherType,
                    flags: flags
                ))
                cursor += OVSnapFormat.slotDescriptorBytes
            }
            var idHashTable = dirPlain.subdata(in: cursor..<dirPlain.count)
            var idHashCommitted = false
            defer {
                if !idHashCommitted {
                    idHashTable.withUnsafeMutableBytes(SecureBytes.erase)
                }
            }

            // Section 4: Page Table
            let ptSealed = try Self.preadExact(fd: fd, offset: ptOffset, length: ptLen)
            var ptPlain = try OVSnapFormat.open(
                ptSealed,
                key: perFileKey,
                aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                    headerBytes: header,
                    sectionID: OVSnapFormat.sectionPageTable,
                    pageIndex: 0
                )
            )
            defer { ptPlain.withUnsafeMutableBytes(SecureBytes.erase) }
            guard ptPlain.count >= 4 else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let pageCount = Int(OVSnapFormat.readUInt32(ptPlain, at: 0))
            let (ptEntriesBytes, ptMulOverflow) = pageCount.multipliedReportingOverflow(by: OVSnapFormat.pageTableEntryBytes)
            let (expectedPTLen, ptAddOverflow) = ptEntriesBytes.addingReportingOverflow(4)
            guard !ptMulOverflow, !ptAddOverflow, ptPlain.count == expectedPTLen else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            var parsedPages: [PageTableEntry] = []
            parsedPages.reserveCapacity(pageCount)
            var ptCursor = 4
            for _ in 0..<pageCount {
                let off = OVSnapFormat.readUInt64(ptPlain, at: ptCursor)
                let len = OVSnapFormat.readUInt32(ptPlain, at: ptCursor + 8)
                let (end, endOverflow) = off.addingReportingOverflow(UInt64(len))
                guard Int(len) > 0,
                      Int(len) <= OVSnapFormat.maxPageBytes,
                      off >= UInt64(OVSnapFormat.headerBytes),
                      !endOverflow,
                      end <= fileSize,
                      end <= UInt64(Int64.max) else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                parsedPages.append(PageTableEntry(fileOffset: off, byteLength: len))
                ptCursor += OVSnapFormat.pageTableEntryBytes
            }

            // Reject trailing unauthenticated bytes appended after the final section/page.
            let expectedFileEnd: UInt64 = if let lastPage = parsedPages.last {
                lastPage.fileOffset + UInt64(lastPage.byteLength)
            } else {
                ptOffset + UInt64(ptLen)
            }
            guard expectedFileEnd == fileSize else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            // Compute exact live cipherCount accounting for delta tombstones and new upserts.
            let initialState = MutableState(
                fd: fd,
                blindIndexBytes: indexPlain,
                idHashTableBytes: idHashTable,
                deltaOverlay: deltaOverlay
            )
            self.metadata = effectiveMeta
            self.generation = effectiveGeneration
            self.baseGeneration = generation
            self.deltaCount = deltaOverlay?.deltaCount ?? 0
            self.cipherCount = slotCount
            self.pageCount = pageCount
            self.accountTag = expectedTag
            self.fileSalt = fileSalt
            self.fileKey = perFileKey
            self.slots = parsedSlots
            self.pageTable = parsedPages
            self.state = OSAllocatedUnfairLock(initialState: initialState)
            indexCommitted = true
            idHashCommitted = true

            if let deltaOverlay, !deltaOverlay.overriddenCipherIDs.isEmpty {
                var removedFromBaseCount = 0
                var replacedInBaseCount = 0
                for tombID in deltaOverlay.tombstonedCipherIDs {
                    if try baseContainsCipher(id: tombID) {
                        removedFromBaseCount += 1
                    }
                }
                for upsertID in deltaOverlay.upsertedByCipherID.keys {
                    if try baseContainsCipher(id: upsertID) {
                        replacedInBaseCount += 1
                    }
                }
                let addedNotInBase = deltaOverlay.upsertedByCipherID.count - replacedInBaseCount
                self.cipherCount = max(0, slotCount - removedFromBaseCount + addedNotInBase)
            }
        } catch {
            _ = Darwin.close(fd)
            derivedFileKey?.erase()
            throw error
        }
    }

    deinit {
        close()
    }

    /// Closes the read-only file descriptor and erases all in-memory decrypted index/page buffers.
    public func close() {
        fileKey.erase()
        state.withLock { s in
            if !s.isClosed {
                s.isClosed = true
                if s.fd >= 0 {
                    _ = Darwin.close(s.fd)
                    s.fd = -1
                }
            }
            s.blindIndexBytes.withUnsafeMutableBytes(SecureBytes.erase)
            s.blindIndexBytes = Data()
            s.idHashTableBytes.withUnsafeMutableBytes(SecureBytes.erase)
            s.idHashTableBytes = Data()
            for buffer in s.cachedPages.values {
                buffer.erase()
            }
            s.cachedPages.removeAll(keepingCapacity: false)
            s.cachedPageOrder.removeAll(keepingCapacity: false)
            s.deltaOverlay = nil
        }
    }

    private func currentOverlay() -> AutoFillSnapshotDeltaOverlay? {
        state.withLock { $0.deltaOverlay }
    }

    private func baseContainsCipher(id: String) throws -> Bool {
        let targetHash = OVSnapFormat.cipherIDHash16(id)
        let candidateSlots = findSlots(forCipherIDHash16: targetHash)
        for slotIndex in candidateSlots {
            let cipher = try readCipher(atSlot: slotIndex)
            if cipher.id == id {
                return true
            }
        }
        return false
    }

    // MARK: - Queries

    /// Resolves an offline-created placeholder cipher ID through snapshot aliases (cycle-safe).
    public func resolveCipherID(_ id: String) -> String {
        var current = id
        var visited = Set<String>()
        for _ in 0..<8 {
            guard visited.insert(current).inserted,
                  let next = metadata.idAliases[current],
                  !next.isEmpty else {
                return current
            }
            current = next
        }
        return current
    }

    /// O(log N) direct lookup by `cipherID` (checks delta overlay first, then decrypts ONLY the
    /// single 64 KiB base page containing the item).
    public func cipher(id: String) throws -> AutoFillSnapshotCipher? {
        if let overlay = currentOverlay() {
            if overlay.tombstonedCipherIDs.contains(id) {
                return nil
            }
            if let updated = overlay.upsertedByCipherID[id] {
                return updated
            }
        }
        let targetHash = OVSnapFormat.cipherIDHash16(id)
        let candidateSlots = findSlots(forCipherIDHash16: targetHash)
        for slotIndex in candidateSlots {
            let cipher = try readCipher(atSlot: slotIndex)
            if cipher.id == id {
                return cipher
            }
        }
        return nil
    }

    /// O(log N) blind-index lookup over the sorted 21-byte base array merged with the encrypted
    /// delta overlay, strictly suppressing overridden/tombstoned base entries so stale domains
    /// never produce ghost matches.
    public func ciphersMatchingBlindTokens(
        scope: BlindIndexScope,
        tokenHashes: [Data]
    ) throws -> [AutoFillSnapshotCipher] {
        guard !tokenHashes.isEmpty else { return [] }
        let code = OVSnapFormat.scopeCode(scope)
        let overlay = currentOverlay()

        var results: [AutoFillSnapshotCipher] = []
        var seenIDs = Set<String>()

        if !slots.isEmpty {
            var matchedSlots = Set<UInt32>()
            for token in tokenHashes where token.count == 16 {
                let hits = findSlots(scopeCode: code, tokenHash: token)
                matchedSlots.formUnion(hits)
            }

            if !matchedSlots.isEmpty {
                // Group by pageIndex so each touched 64 KiB page is decrypted at most once.
                let orderedSlots = matchedSlots.sorted { lhs, rhs in
                    let lSlot = slots[Int(lhs)]
                    let rSlot = slots[Int(rhs)]
                    if lSlot.pageIndex != rSlot.pageIndex {
                        return lSlot.pageIndex < rSlot.pageIndex
                    }
                    return lhs < rhs
                }

                results.reserveCapacity(orderedSlots.count)
                for slotIndex in orderedSlots {
                    let item = try readCipher(atSlot: Int(slotIndex))
                    // Suppress any base entry overridden or tombstoned by a later delta segment.
                    if let overlay, overlay.overriddenCipherIDs.contains(item.id) {
                        continue
                    }
                    if seenIDs.insert(item.id).inserted {
                        results.append(item)
                    }
                }
            }
        }

        if let overlay, let scopeMap = overlay.blindLookup[code] {
            for token in tokenHashes where token.count == 16 {
                guard let cipherIDs = scopeMap[token] else { continue }
                for id in cipherIDs {
                    if seenIDs.insert(id).inserted,
                       let updated = overlay.upsertedByCipherID[id] {
                        results.append(updated)
                    }
                }
            }
        }

        results.sort { lhs, rhs in
            if lhs.revisionDate != rhs.revisionDate {
                return lhs.revisionDate > rhs.revisionDate
            }
            return lhs.id < rhs.id
        }
        return results
    }

    /// Returns active login ciphers ordered by `recentCipherIDs` first, then remaining active
    /// logins sorted by `revisionDate DESC` up to `limit` (matching `VaultDatabase.recentLoginCiphers`).
    public func recentLoginCiphers(limit: Int) throws -> [AutoFillSnapshotCipher] {
        guard limit > 0 else { return [] }
        var results: [AutoFillSnapshotCipher] = []
        var seen = Set<String>()
        results.reserveCapacity(min(limit, slots.count))

        for rawID in metadata.recentCipherIDs {
            if results.count >= limit { break }
            let resolved = resolveCipherID(rawID)
            if seen.insert(resolved).inserted,
               let row = try cipher(id: resolved),
               row.type == CipherType.login.rawValue {
                results.append(row)
            }
        }

        let needed = limit - results.count
        if needed > 0 {
            // Stream 64 KiB pages and retain only a bounded Top-K of size `needed` sorted by
            // `(revisionDate DESC, id ASC)` so memory stays O(limit) instead of O(totalCiphers).
            let precedes: (AutoFillSnapshotCipher, AutoFillSnapshotCipher) -> Bool = { lhs, rhs in
                if lhs.revisionDate != rhs.revisionDate {
                    return lhs.revisionDate > rhs.revisionDate
                }
                return lhs.id < rhs.id
            }
            var topK: [AutoFillSnapshotCipher] = []
            topK.reserveCapacity(needed + 1)

            try forEachCipherPage { pageCiphers in
                for row in pageCiphers where row.type == CipherType.login.rawValue && !seen.contains(row.id) {
                    if topK.count == needed, let worst = topK.last, !precedes(row, worst) {
                        continue
                    }
                    var low = 0
                    var high = topK.count
                    while low < high {
                        let mid = low + ((high - low) >> 1)
                        if precedes(topK[mid], row) {
                            low = mid + 1
                        } else {
                            high = mid
                        }
                    }
                    topK.insert(row, at: low)
                    if topK.count > needed {
                        topK.removeLast()
                    }
                }
                return true
            }
            results.append(contentsOf: topK)
        }
        return results
    }

    /// Streams decoded 64 KiB base pages (filtering out delta-overridden/tombstoned rows)
    /// followed by chunked delta upserts without retaining earlier pages in memory.
    /// Return `false` from `body` to stop early.
    public func forEachCipherPage(
        _ body: ([AutoFillSnapshotCipher]) throws -> Bool
    ) throws {
        let overlay = currentOverlay()
        let decoder = JSONDecoder()

        if !slots.isEmpty {
            for pageIndex in 0..<UInt32(pageCount) {
                var items = try decodePage(at: pageIndex, decoder: decoder)
                if let overlay, !overlay.overriddenCipherIDs.isEmpty {
                    items.removeAll { overlay.overriddenCipherIDs.contains($0.id) }
                }
                if items.isEmpty { continue }
                let keepGoing = try body(items)
                if !keepGoing {
                    return
                }
            }
        }

        if let overlay, !overlay.upsertedByCipherID.isEmpty {
            let sortedUpserts = overlay.upsertedByCipherID.values.sorted { $0.id < $1.id }
            var offset = 0
            while offset < sortedUpserts.count {
                let end = min(offset + Self.deltaStreamChunkSize, sortedUpserts.count)
                let keepGoing = try body(Array(sortedUpserts[offset..<end]))
                if !keepGoing {
                    return
                }
                offset = end
            }
        }
    }

    /// Asynchronously streams decoded 64 KiB base pages (filtering out delta-overridden/tombstoned
    /// rows) followed by chunked delta upserts without retaining earlier pages in memory,
    /// inheriting the caller's actor isolation. Return `false` from `body` to stop early.
    public func forEachCipherPage(
        isolation: isolated (any Actor)? = #isolation,
        _ body: ([AutoFillSnapshotCipher]) async throws -> Bool
    ) async throws {
        let overlay = currentOverlay()
        let decoder = JSONDecoder()

        if !slots.isEmpty {
            for pageIndex in 0..<UInt32(pageCount) {
                try Task.checkCancellation()
                var items = try decodePage(at: pageIndex, decoder: decoder)
                if let overlay, !overlay.overriddenCipherIDs.isEmpty {
                    items.removeAll { overlay.overriddenCipherIDs.contains($0.id) }
                }
                if items.isEmpty { continue }
                let keepGoing = try await body(items)
                if !keepGoing {
                    return
                }
            }
        }

        if let overlay, !overlay.upsertedByCipherID.isEmpty {
            let sortedUpserts = overlay.upsertedByCipherID.values.sorted { $0.id < $1.id }
            var offset = 0
            while offset < sortedUpserts.count {
                try Task.checkCancellation()
                let end = min(offset + Self.deltaStreamChunkSize, sortedUpserts.count)
                let keepGoing = try await body(Array(sortedUpserts[offset..<end]))
                if !keepGoing {
                    return
                }
                offset = end
            }
        }
    }

    private func decodePage(
        at pageIndex: UInt32,
        decoder: JSONDecoder
    ) throws -> [AutoFillSnapshotCipher] {
        let pageBuffer = try loadDecryptedPage(pageIndex: pageIndex)
        do {
            return try pageBuffer.withLiveBytes { raw in
                guard let base = raw.baseAddress else { return [] }
                let totalBytes = raw.count
                var items: [AutoFillSnapshotCipher] = []
                var offset = 0
                while offset <= totalBytes - 4 {
                    let len = Int(OVSnapFormat.readUInt32(raw, at: offset))
                    offset += 4
                    let (end, overflow) = offset.addingReportingOverflow(len)
                    guard len > 0, !overflow, end <= totalBytes else {
                        throw SecurityBridgeError.invalidHandoffEnvelope
                    }
                    var slice = Data(bytes: base.advanced(by: offset), count: len)
                    defer { slice.withUnsafeMutableBytes(SecureBytes.erase) }
                    items.append(try decoder.decode(AutoFillSnapshotCipher.self, from: slice))
                    offset = end
                }
                return items
            }
        } catch let error as SecurityBridgeError {
            throw error
        } catch CryptoError.keyErased {
            throw SecurityBridgeError.storageUnavailable
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    // MARK: - Private Binary Search & Paged I/O

    private func findSlots(scopeCode: UInt8, tokenHash: Data) -> [UInt32] {
        state.withLock { s in
            let count = s.blindIndexBytes.count / OVSnapFormat.blindEntryBytes
            guard count > 0 else { return [] }

            return s.blindIndexBytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return [] }
                return tokenHash.withUnsafeBytes { tokRaw in
                    guard let tokPtr = tokRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return [] }

                    func compareKey(at entryIndex: Int) -> Int {
                        let entryPtr = base.advanced(by: entryIndex * OVSnapFormat.blindEntryBytes)
                        let c = entryPtr[0]
                        if c != scopeCode {
                            return c < scopeCode ? -1 : 1
                        }
                        for i in 0..<16 {
                            let a = entryPtr[1 + i]
                            let b = tokPtr[i]
                            if a != b {
                                return a < b ? -1 : 1
                            }
                        }
                        return 0
                    }

                    // Lower-bound binary search.
                    var low = 0
                    var high = count
                    while low < high {
                        let mid = low + ((high - low) >> 1)
                        if compareKey(at: mid) < 0 {
                            low = mid + 1
                        } else {
                            high = mid
                        }
                    }

                    var matched: [UInt32] = []
                    var idx = low
                    while idx < count, compareKey(at: idx) == 0 {
                        let entryPtr = base.advanced(by: idx * OVSnapFormat.blindEntryBytes)
                        let slot = UInt32(entryPtr[17])
                            | (UInt32(entryPtr[18]) << 8)
                            | (UInt32(entryPtr[19]) << 16)
                            | (UInt32(entryPtr[20]) << 24)
                        if Int(slot) < slots.count {
                            matched.append(slot)
                        }
                        idx += 1
                    }
                    return matched
                }
            }
        }
    }

    private func findSlots(forCipherIDHash16 hash16: Data) -> [Int] {
        state.withLock { s in
            let count = s.idHashTableBytes.count / OVSnapFormat.idHashEntryBytes
            guard count > 0 else { return [] }

            return s.idHashTableBytes.withUnsafeBytes { raw in
                guard let base = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return [] }
                return hash16.withUnsafeBytes { hRaw in
                    guard let hPtr = hRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return [] }

                    func compareHash(at entryIndex: Int) -> Int {
                        let ptr = base.advanced(by: entryIndex * OVSnapFormat.idHashEntryBytes)
                        for i in 0..<16 {
                            let a = ptr[i]
                            let b = hPtr[i]
                            if a != b {
                                return a < b ? -1 : 1
                            }
                        }
                        return 0
                    }

                    var low = 0
                    var high = count
                    while low < high {
                        let mid = low + ((high - low) >> 1)
                        if compareHash(at: mid) < 0 {
                            low = mid + 1
                        } else {
                            high = mid
                        }
                    }

                    var matched: [Int] = []
                    var idx = low
                    while idx < count, compareHash(at: idx) == 0 {
                        let ptr = base.advanced(by: idx * OVSnapFormat.idHashEntryBytes)
                        let slot = Int(
                            UInt32(ptr[16])
                                | (UInt32(ptr[17]) << 8)
                                | (UInt32(ptr[18]) << 16)
                                | (UInt32(ptr[19]) << 24)
                        )
                        if slot < slots.count {
                            matched.append(slot)
                        }
                        idx += 1
                    }
                    return matched
                }
            }
        }
    }

    private func readCipher(atSlot slotIndex: Int) throws -> AutoFillSnapshotCipher {
        guard slotIndex >= 0, slotIndex < slots.count else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let slot = slots[slotIndex]
        let pageBuffer = try loadDecryptedPage(pageIndex: slot.pageIndex)
        let start = Int(slot.offsetInPage)
        let length = Int(slot.byteLength)
        let (end, overflow) = start.addingReportingOverflow(length)
        guard start >= 0, length > 0, !overflow else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        do {
            return try pageBuffer.withLiveBytes { raw in
                guard let base = raw.baseAddress, end <= raw.count else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                var slice = Data(bytes: base.advanced(by: start), count: length)
                defer { slice.withUnsafeMutableBytes(SecureBytes.erase) }
                return try JSONDecoder().decode(AutoFillSnapshotCipher.self, from: slice)
            }
        } catch let error as SecurityBridgeError {
            throw error
        } catch CryptoError.keyErased {
            throw SecurityBridgeError.storageUnavailable
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    private func loadDecryptedPage(pageIndex: UInt32) throws -> ErasableBuffer {
        guard Int(pageIndex) < pageTable.count else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let cachedOrFD: (cached: ErasableBuffer?, fd: Int32) = state.withLock { s in
            if let hit = s.cachedPages[pageIndex], !hit.isErased {
                return (hit, -1)
            }
            return (nil, s.isClosed ? -1 : s.fd)
        }
        if let cached = cachedOrFD.cached {
            return cached
        }
        guard cachedOrFD.fd >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }

        let entry = pageTable[Int(pageIndex)]
        let sealed = try Self.preadExact(
            fd: cachedOrFD.fd,
            offset: entry.fileOffset,
            length: Int(entry.byteLength)
        )
        var plain = try OVSnapFormat.open(
            sealed,
            key: fileKey,
            aad: OVSnapFormat.makeDataPageAAD(
                accountTag: accountTag,
                generation: baseGeneration,
                fileSalt: fileSalt,
                pageIndex: pageIndex
            )
        )
        defer { plain.withUnsafeMutableBytes(SecureBytes.erase) }
        let pageBuffer = ErasableBuffer(copying: plain)

        let resolvedBuffer: ErasableBuffer? = state.withLock { s in
            guard !s.isClosed else { return nil }
            if let existing = s.cachedPages[pageIndex], !existing.isErased {
                return existing
            }
            s.cachedPages[pageIndex] = pageBuffer
            s.cachedPageOrder.append(pageIndex)
            while s.cachedPageOrder.count > Self.maximumCachedPages {
                let evicted = s.cachedPageOrder.removeFirst()
                s.cachedPages.removeValue(forKey: evicted)?.erase()
            }
            return pageBuffer
        }

        guard let resolvedBuffer else {
            pageBuffer.erase()
            throw SecurityBridgeError.storageUnavailable
        }
        if resolvedBuffer !== pageBuffer {
            pageBuffer.erase()
        }
        return resolvedBuffer
    }

    private static func preadExact(fd: Int32, offset: UInt64, length: Int) throws -> Data {
        guard length >= 0 else { throw SecurityBridgeError.invalidHandoffEnvelope }
        if length == 0 { return Data() }
        let (endOffset, endOverflow) = offset.addingReportingOverflow(UInt64(length))
        guard !endOverflow, endOffset <= UInt64(Int64.max) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        var buffer = Data(count: length)
        try buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { throw SecurityBridgeError.storageUnavailable }
            var totalRead = 0
            while totalRead < length {
                let (curOffset, curOverflow) = offset.addingReportingOverflow(UInt64(totalRead))
                guard !curOverflow, curOffset <= UInt64(Int64.max) else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                let n = Darwin.pread(
                    fd,
                    base.advanced(by: totalRead),
                    length - totalRead,
                    off_t(curOffset)
                )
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

// MARK: - Atomic Publisher & Store

/// Manages atomic zero-lock publishing and reading of `.ovsnap v3` immutable base snapshots,
/// append-only encrypted `.ovdel v3` delta segments, and hot `recents.ovrec` sidecar files
/// inside `<directoryURL>/<accountTag>/`, with optional Keychain-backed monotonic anti-rollback
/// generation enforcement and two-generation lock-free garbage collection.
public actor AutoFillSnapshotStore {
    private struct DeltaSegmentEntry: Codable, Sendable, Equatable {
        let generation: UInt64
        let filename: String
        let byteLength: Int
        let changeCount: Int
    }

    private struct SnapshotManifest: Codable, Sendable, Equatable {
        static let currentVersion = 3
        let version: Int
        let baseGeneration: UInt64
        let generation: UInt64
        let baseFilename: String
        let baseByteLength: Int
        let deltas: [DeltaSegmentEntry]
        let retainedBaseFilename: String?
        let retainedDeltaFilenames: [String]
    }

    private struct RecentsRecord: Codable, Sendable {
        static let currentVersion = 2
        let version: Int
        let baseGeneration: UInt64
        let sequence: UInt64
        let recentCipherIDs: [String]
    }

    public static let fileExtension = "ovsnap"
    public static let deltaFileExtension = "ovdel"
    public static let manifestFileName = "manifest.json"
    public static let recentsFileName = "recents.ovrec"

    public let directoryURL: URL
    public let compactionPolicy: AutoFillSnapshotCompactionPolicy
    private let watermarkStore: SnapshotGenerationWatermarkStore?

    public init(
        directoryURL: URL,
        watermarkStore: SnapshotGenerationWatermarkStore? = nil,
        compactionPolicy: AutoFillSnapshotCompactionPolicy = .default
    ) {
        self.directoryURL = directoryURL
        self.watermarkStore = watermarkStore
        self.compactionPolicy = compactionPolicy
    }

    /// Atomically builds, encrypts, streams to disk, `fsync`s, and swaps `manifest.json` to
    /// a fresh compacted `base-<gen>.ovsnap` file for `input.accountID`, retaining the current + 1
    /// previous generation (base + its deltas) so in-flight readers complete cleanly with zero
    /// POSIX file locks.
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

        let existingManifest = readManifest(in: accountDir)
        let manifestGeneration = existingManifest?.generation ?? 0
        let watermarkMinGeneration: UInt64 = if let watermarkStore {
            try await watermarkStore.minimumGeneration(for: input.accountID)
        } else {
            0
        }
        let priorGeneration = max(manifestGeneration, watermarkMinGeneration)
        guard priorGeneration < UInt64.max else {
            throw SecurityBridgeError.storageUnavailable
        }
        let nextGeneration = priorGeneration + 1

        // Derive a fresh per-snapshot 32-byte AES-256-GCM subkey using a 32-byte CSPRNG salt
        // so AES-GCM keys are never reused across snapshot generations.
        let fileSalt: Data
        do {
            fileSalt = try SecureRandom.bytes(OVSnapFormat.saltBytes)
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }
        let fileKey = try OVSnapFormat.deriveFileSubkey(
            from: snapshotKey,
            salt: fileSalt,
            info: OVSnapFormat.fileKeyHKDFInfo
        )
        defer { fileKey.erase() }

        // Filter out SSH keys strictly (AutoFill never needs SSH private keys).
        let eligibleCiphers = input.ciphers
            .filter { $0.type != CipherType.sshKey.rawValue }
            .sorted { $0.id < $1.id }

        var slotByCipherID: [String: UInt32] = [:]
        slotByCipherID.reserveCapacity(eligibleCiphers.count)
        for (idx, cipher) in eligibleCiphers.enumerated() {
            slotByCipherID[cipher.id] = UInt32(idx)
        }

        // Pack active ciphers into <= 64 KiB pages, sealing and erasing each page as soon as
        // it fills so peak plaintext memory stays bounded to a single 64 KiB page.
        let encoder = JSONEncoder()
        var pagesSealed: [Data] = []
        var currentPage = Data()
        currentPage.reserveCapacity(OVSnapFormat.targetPageBytes)
        var slotDescriptors: [(pageIndex: UInt32, offset: UInt32, length: UInt32, type: UInt8, flags: UInt8)] = []
        slotDescriptors.reserveCapacity(eligibleCiphers.count)

        func flushCurrentPage() throws {
            guard !currentPage.isEmpty else { return }
            let pageIndex = UInt32(pagesSealed.count)
            defer {
                currentPage.withUnsafeMutableBytes(SecureBytes.erase)
                currentPage = Data()
            }
            let sealed = try OVSnapFormat.seal(
                currentPage,
                key: fileKey,
                aad: OVSnapFormat.makeDataPageAAD(
                    accountTag: tagBytes,
                    generation: nextGeneration,
                    fileSalt: fileSalt,
                    pageIndex: pageIndex
                )
            )
            pagesSealed.append(sealed)
        }

        for cipher in eligibleCiphers {
            var recordBytes = try encoder.encode(cipher)
            defer { recordBytes.withUnsafeMutableBytes(SecureBytes.erase) }
            let needed = 4 + recordBytes.count
            if !currentPage.isEmpty && currentPage.count + needed > OVSnapFormat.targetPageBytes {
                try flushCurrentPage()
                currentPage.reserveCapacity(OVSnapFormat.targetPageBytes)
            }
            let pageIndex = UInt32(pagesSealed.count)
            OVSnapFormat.appendLE(UInt32(recordBytes.count), to: &currentPage)
            let recordOffset = UInt32(currentPage.count)
            currentPage.append(recordBytes)

            var flags: UInt8 = 0
            if cipher.reprompt != 0 { flags |= 0x01 }
            if cipher.viewPassword { flags |= 0x02 }

            slotDescriptors.append((
                pageIndex: pageIndex,
                offset: recordOffset,
                length: UInt32(recordBytes.count),
                type: UInt8(clamping: cipher.type),
                flags: flags
            ))
        }
        try flushCurrentPage()

        // Section 1 plaintext: Metadata
        let meta = AutoFillSnapshotMetadata(
            accountID: input.accountID,
            generation: nextGeneration,
            encPrivateKey: input.encPrivateKey,
            organizations: input.organizations,
            equivalentDomains: input.equivalentDomains,
            recentCipherIDs: Array(input.recentCipherIDs.prefix(100)),
            idAliases: input.idAliases,
            publishedAtEpochSeconds: Int64(input.publishedAt.timeIntervalSince1970)
        )
        var metaPlain = try encoder.encode(meta)
        defer { metaPlain.withUnsafeMutableBytes(SecureBytes.erase) }

        // Section 2 plaintext: Sorted Blind-Index Array
        var packedBlind: [(scopeCode: UInt8, tokenHash: Data, slot: UInt32)] = []
        packedBlind.reserveCapacity(input.blindEntries.count)
        var seenBlind = Set<AutoFillSnapshotBlindEntry>()
        for entry in input.blindEntries where entry.tokenHash.count == 16 {
            guard let slot = slotByCipherID[entry.cipherID],
                  seenBlind.insert(entry).inserted else {
                continue
            }
            packedBlind.append((OVSnapFormat.scopeCode(entry.scope), entry.tokenHash, slot))
        }
        packedBlind.sort { lhs, rhs in
            if lhs.scopeCode != rhs.scopeCode { return lhs.scopeCode < rhs.scopeCode }
            let cmp = lhs.tokenHash.lexicographicallyPrecedes(rhs.tokenHash)
            if cmp { return true }
            if rhs.tokenHash.lexicographicallyPrecedes(lhs.tokenHash) { return false }
            return lhs.slot < rhs.slot
        }
        var indexPlain = Data()
        indexPlain.reserveCapacity(packedBlind.count * OVSnapFormat.blindEntryBytes)
        for item in packedBlind {
            indexPlain.append(item.scopeCode)
            indexPlain.append(item.tokenHash)
            OVSnapFormat.appendLE(item.slot, to: &indexPlain)
        }
        defer { indexPlain.withUnsafeMutableBytes(SecureBytes.erase) }

        // Section 3 plaintext: Cipher Directory (slots + sorted cipherIDHash16 -> slot)
        var dirPlain = Data()
        dirPlain.reserveCapacity(
            4 + (slotDescriptors.count * OVSnapFormat.slotDescriptorBytes)
                + (eligibleCiphers.count * OVSnapFormat.idHashEntryBytes)
        )
        OVSnapFormat.appendLE(UInt32(slotDescriptors.count), to: &dirPlain)
        for desc in slotDescriptors {
            OVSnapFormat.appendLE(desc.pageIndex, to: &dirPlain)
            OVSnapFormat.appendLE(desc.offset, to: &dirPlain)
            OVSnapFormat.appendLE(desc.length, to: &dirPlain)
            dirPlain.append(desc.type)
            dirPlain.append(desc.flags)
            OVSnapFormat.appendLE(UInt16(0), to: &dirPlain)
        }
        var idHashRows: [(hash16: Data, slot: UInt32)] = eligibleCiphers.enumerated().map { idx, c in
            (OVSnapFormat.cipherIDHash16(c.id), UInt32(idx))
        }
        idHashRows.sort { lhs, rhs in
            if lhs.hash16.lexicographicallyPrecedes(rhs.hash16) { return true }
            if rhs.hash16.lexicographicallyPrecedes(lhs.hash16) { return false }
            return lhs.slot < rhs.slot
        }
        for row in idHashRows {
            dirPlain.append(row.hash16)
            OVSnapFormat.appendLE(row.slot, to: &dirPlain)
        }
        defer { dirPlain.withUnsafeMutableBytes(SecureBytes.erase) }

        // Compute deterministic sealed section lengths & offsets BEFORE sealing sections 1–4
        // so the complete 96-byte header (including offsets, lengths, and fileSalt) is
        // cryptographically authenticated as AAD for all four header sections.
        let metaOffset = UInt32(OVSnapFormat.headerBytes)
        guard let metaLenU32 = UInt32(exactly: metaPlain.count + OVSnapFormat.gcmOverheadBytes),
              let indexLenU32 = UInt32(exactly: indexPlain.count + OVSnapFormat.gcmOverheadBytes),
              let dirLenU32 = UInt32(exactly: dirPlain.count + OVSnapFormat.gcmOverheadBytes) else {
            throw SecurityBridgeError.storageUnavailable
        }
        let (indexOffset, indexOverflow) = metaOffset.addingReportingOverflow(metaLenU32)
        let (dirOffset, dirOverflow) = indexOffset.addingReportingOverflow(indexLenU32)
        let (ptOffset, ptOverflow) = dirOffset.addingReportingOverflow(dirLenU32)
        guard !indexOverflow, !dirOverflow, !ptOverflow else {
            throw SecurityBridgeError.storageUnavailable
        }

        // Page table ciphertext size = 12 (nonce) + plaintext + 16 (tag).
        let ptPlainLen = 4 + (pagesSealed.count * OVSnapFormat.pageTableEntryBytes)
        let ptSealedLen = ptPlainLen + OVSnapFormat.gcmOverheadBytes
        guard let ptSealedLenU32 = UInt32(exactly: ptSealedLen) else {
            throw SecurityBridgeError.storageUnavailable
        }
        var (pageCursor, cursorOverflow) = UInt64(ptOffset).addingReportingOverflow(UInt64(ptSealedLenU32))
        guard !cursorOverflow, pageCursor <= UInt64(Int64.max) else {
            throw SecurityBridgeError.storageUnavailable
        }

        var ptPlain = Data()
        ptPlain.reserveCapacity(ptPlainLen)
        OVSnapFormat.appendLE(UInt32(pagesSealed.count), to: &ptPlain)
        for sealedPage in pagesSealed {
            guard let pageLenU32 = UInt32(exactly: sealedPage.count) else {
                throw SecurityBridgeError.storageUnavailable
            }
            OVSnapFormat.appendLE(pageCursor, to: &ptPlain)
            OVSnapFormat.appendLE(pageLenU32, to: &ptPlain)
            OVSnapFormat.appendLE(UInt32(0), to: &ptPlain)
            let (nextCursor, nextOverflow) = pageCursor.addingReportingOverflow(UInt64(pageLenU32))
            guard !nextOverflow, nextCursor <= UInt64(Int64.max) else {
                throw SecurityBridgeError.storageUnavailable
            }
            pageCursor = nextCursor
        }
        defer { ptPlain.withUnsafeMutableBytes(SecureBytes.erase) }

        // Build complete 96-byte header (64B fixed fields + 32B per-snapshot salt).
        var headerData = Data()
        headerData.reserveCapacity(OVSnapFormat.headerBytes)
        headerData.append(contentsOf: OVSnapFormat.magicBytes)
        OVSnapFormat.appendLE(OVSnapFormat.version, to: &headerData)
        OVSnapFormat.appendLE(UInt16(0), to: &headerData)
        OVSnapFormat.appendLE(nextGeneration, to: &headerData)
        headerData.append(tagBytes)
        OVSnapFormat.appendLE(metaOffset, to: &headerData)
        OVSnapFormat.appendLE(metaLenU32, to: &headerData)
        OVSnapFormat.appendLE(indexOffset, to: &headerData)
        OVSnapFormat.appendLE(indexLenU32, to: &headerData)
        OVSnapFormat.appendLE(dirOffset, to: &headerData)
        OVSnapFormat.appendLE(dirLenU32, to: &headerData)
        OVSnapFormat.appendLE(ptOffset, to: &headerData)
        OVSnapFormat.appendLE(ptSealedLenU32, to: &headerData)
        headerData.append(fileSalt)
        precondition(headerData.count == OVSnapFormat.headerBytes)

        // Seal Sections 1–4 with full 96-byte header bound as AAD.
        let metaSealed = try OVSnapFormat.seal(
            metaPlain,
            key: fileKey,
            aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                headerBytes: headerData,
                sectionID: OVSnapFormat.sectionMetadata,
                pageIndex: 0
            )
        )
        let indexSealed = try OVSnapFormat.seal(
            indexPlain,
            key: fileKey,
            aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                headerBytes: headerData,
                sectionID: OVSnapFormat.sectionBlindIndex,
                pageIndex: 0
            )
        )
        let dirSealed = try OVSnapFormat.seal(
            dirPlain,
            key: fileKey,
            aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                headerBytes: headerData,
                sectionID: OVSnapFormat.sectionDirectory,
                pageIndex: 0
            )
        )
        let ptSealed = try OVSnapFormat.seal(
            ptPlain,
            key: fileKey,
            aad: OVSnapFormat.makeHeaderAuthenticatedAAD(
                headerBytes: headerData,
                sectionID: OVSnapFormat.sectionPageTable,
                pageIndex: 0
            )
        )
        precondition(
            metaSealed.count == Int(metaLenU32)
                && indexSealed.count == Int(indexLenU32)
                && dirSealed.count == Int(dirLenU32)
                && ptSealed.count == ptSealedLen,
            "Unexpected AES-GCM overhead for snapshot header sections"
        )

        let filename = "base-\(nextGeneration).\(Self.fileExtension)"
        let snapshotURL = accountDir.appendingPathComponent(filename, isDirectory: false)
        var writtenByteLength = 0
        try writeAtomicallyStreaming(to: snapshotURL, in: accountDir) { writeChunk in
            for chunk in [headerData, metaSealed, indexSealed, dirSealed, ptSealed] {
                try writeChunk(chunk)
                writtenByteLength += chunk.count
            }
            for sealedPage in pagesSealed {
                try writeChunk(sealedPage)
                writtenByteLength += sealedPage.count
            }
        }

        let retainedBase = existingManifest?.baseFilename
        let retainedDeltas = existingManifest?.deltas.map(\.filename) ?? []
        let manifest = SnapshotManifest(
            version: SnapshotManifest.currentVersion,
            baseGeneration: nextGeneration,
            generation: nextGeneration,
            baseFilename: filename,
            baseByteLength: writtenByteLength,
            deltas: [],
            retainedBaseFilename: retainedBase,
            retainedDeltaFilenames: retainedDeltas
        )
        let manifestBytes = try encoder.encode(manifest)
        let manifestURL = accountDir.appendingPathComponent(Self.manifestFileName, isDirectory: false)
        try writeAtomically(manifestBytes, to: manifestURL, in: accountDir)

        // Advance anti-rollback watermark immediately after atomic manifest swap.
        if let watermarkStore {
            try await watermarkStore.advanceMinimumGeneration(nextGeneration, for: input.accountID)
        }

        // Remove any prior hot recents sidecar superseded by this authoritative compacted base.
        let recentsURL = accountDir.appendingPathComponent(Self.recentsFileName, isDirectory: false)
        _ = Darwin.unlink(recentsURL.path)

        // Retain current base + 1 previous generation (prior base + its deltas) for lock-free readers.
        var keepNames = Set<String>([filename])
        if let retainedBase {
            keepNames.insert(retainedBase)
        }
        keepNames.formUnion(retainedDeltas)
        cleanupOldSnapshots(in: accountDir, keeping: keepNames)

        return nextGeneration
    }

    /// Appends an encrypted `.ovdel v3` delta segment on top of the current base snapshot without
    /// rewriting unchanged base pages, returning `.compactionRequired` whenever no base exists
    /// or appending the delta would exceed `compactionPolicy`.
    public func publishDelta(
        _ input: AutoFillSnapshotDeltaInput,
        snapshotKey: ErasableBuffer
    ) async throws -> AutoFillDeltaPublishResult {
        guard !input.accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let tagHex = OVSnapFormat.accountTagHex(for: input.accountID)
        let tagBytes = OVSnapFormat.accountTagBytes(for: input.accountID)
        let accountDir = try prepareAccountDirectory(accountTagHex: tagHex)

        guard let existingManifest = readManifest(in: accountDir),
              existingManifest.baseGeneration > 0,
              existingManifest.generation >= existingManifest.baseGeneration else {
            return .compactionRequired
        }

        let baseURL = accountDir.appendingPathComponent(existingManifest.baseFilename, isDirectory: false)
        guard FileManager.default.fileExists(atPath: baseURL.path) else {
            return .compactionRequired
        }

        let watermarkMinGeneration: UInt64 = if let watermarkStore {
            try await watermarkStore.minimumGeneration(for: input.accountID)
        } else {
            0
        }
        let priorGeneration = max(existingManifest.generation, watermarkMinGeneration)
        guard priorGeneration < UInt64.max else {
            throw SecurityBridgeError.storageUnavailable
        }
        let nextGeneration = priorGeneration + 1

        // Filter out SSH keys strictly from upserts; SSH IDs remain tombstoned if listed.
        let eligibleUpserts = input.upserts
            .filter { $0.type != CipherType.sshKey.rawValue }
            .sorted { $0.id < $1.id }
        let upsertedIDs = Set(eligibleUpserts.map(\.id))
        let uniqueTombstones = Array(Set(input.tombstones).subtracting(upsertedIDs)).sorted()

        var wireBlinds: [AutoFillDeltaBlindEntryWire] = []
        var seenWire = Set<AutoFillSnapshotBlindEntry>()
        for cipher in eligibleUpserts {
            let entries = input.blindEntriesByCipherID[cipher.id] ?? []
            for entry in entries where entry.cipherID == cipher.id && entry.tokenHash.count == 16 {
                if seenWire.insert(entry).inserted {
                    wireBlinds.append(AutoFillDeltaBlindEntryWire(
                        cipherID: entry.cipherID,
                        scopeCode: OVSnapFormat.scopeCode(entry.scope),
                        tokenHash: entry.tokenHash
                    ))
                }
            }
        }

        let thisChangeCount = eligibleUpserts.count + uniqueTombstones.count
        let projectedDeltaCount = existingManifest.deltas.count + 1
        let projectedChangedEntries = existingManifest.deltas.reduce(0) { $0 + $1.changeCount } + thisChangeCount

        if projectedDeltaCount > compactionPolicy.maxDeltaCount
            || projectedChangedEntries > compactionPolicy.maxTotalChangedEntries {
            return .compactionRequired
        }

        let deltaSalt: Data
        do {
            deltaSalt = try SecureRandom.bytes(OVSnapFormat.saltBytes)
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }
        let deltaKey = try OVSnapFormat.deriveFileSubkey(
            from: snapshotKey,
            salt: deltaSalt,
            info: OVSnapFormat.deltaKeyHKDFInfo
        )
        defer { deltaKey.erase() }

        // Build full 72-byte authenticated header.
        var headerData = Data()
        headerData.reserveCapacity(OVSnapFormat.deltaHeaderBytes)
        headerData.append(contentsOf: OVSnapFormat.deltaMagicBytes)
        OVSnapFormat.appendLE(OVSnapFormat.deltaVersion, to: &headerData)
        OVSnapFormat.appendLE(UInt16(0), to: &headerData)
        OVSnapFormat.appendLE(existingManifest.baseGeneration, to: &headerData)
        OVSnapFormat.appendLE(nextGeneration, to: &headerData)
        headerData.append(tagBytes)
        headerData.append(deltaSalt)
        precondition(headerData.count == OVSnapFormat.deltaHeaderBytes)

        let payload = AutoFillDeltaPayload(
            accountID: input.accountID,
            baseGeneration: existingManifest.baseGeneration,
            generation: nextGeneration,
            upserts: eligibleUpserts,
            tombstones: uniqueTombstones,
            blindEntries: wireBlinds,
            idAliasesUpdate: input.idAliasesUpdate,
            organizationsOverride: input.organizationsOverride,
            equivalentDomainsOverride: input.equivalentDomainsOverride,
            publishedAtEpochSeconds: Int64(input.publishedAt.timeIntervalSince1970)
        )
        let encoder = JSONEncoder()
        var plaintext = try encoder.encode(payload)
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealed = try OVSnapFormat.seal(plaintext, key: deltaKey, aad: headerData)
        let deltaByteLength = headerData.count + sealed.count
        guard deltaByteLength <= OVSnapFormat.maxDeltaBytes else {
            return .compactionRequired
        }

        let projectedDeltaBytes = existingManifest.deltas.reduce(0) { $0 + $1.byteLength } + deltaByteLength
        if projectedDeltaBytes > compactionPolicy.maxDeltaTotalBytes {
            return .compactionRequired
        }
        if existingManifest.baseByteLength >= compactionPolicy.minimumBaseBytesForRatio,
           Double(projectedDeltaBytes) > Double(existingManifest.baseByteLength) * compactionPolicy.maxDeltaBaseRatio {
            return .compactionRequired
        }

        let deltaFilename = "delta-\(existingManifest.baseGeneration)-\(nextGeneration).\(Self.deltaFileExtension)"
        let deltaURL = accountDir.appendingPathComponent(deltaFilename, isDirectory: false)
        try writeAtomicallyStreaming(to: deltaURL, in: accountDir) { writeChunk in
            try writeChunk(headerData)
            try writeChunk(sealed)
        }

        var nextDeltas = existingManifest.deltas
        nextDeltas.append(DeltaSegmentEntry(
            generation: nextGeneration,
            filename: deltaFilename,
            byteLength: deltaByteLength,
            changeCount: thisChangeCount
        ))
        let updatedManifest = SnapshotManifest(
            version: SnapshotManifest.currentVersion,
            baseGeneration: existingManifest.baseGeneration,
            generation: nextGeneration,
            baseFilename: existingManifest.baseFilename,
            baseByteLength: existingManifest.baseByteLength,
            deltas: nextDeltas,
            retainedBaseFilename: existingManifest.retainedBaseFilename,
            retainedDeltaFilenames: existingManifest.retainedDeltaFilenames
        )
        let manifestBytes = try encoder.encode(updatedManifest)
        let manifestURL = accountDir.appendingPathComponent(Self.manifestFileName, isDirectory: false)
        try writeAtomically(manifestBytes, to: manifestURL, in: accountDir)

        if let watermarkStore {
            try await watermarkStore.advanceMinimumGeneration(nextGeneration, for: input.accountID)
        }

        return .appended(generation: nextGeneration, deltaCount: nextDeltas.count)
    }

    /// Atomically writes up to 100 `recentCipherIDs` into an AES-256-GCM-sealed
    /// `<directoryURL>/<accountTag>/recents.ovrec` file without rewriting full `.ovsnap` pages.
    ///
    /// Uses a fresh per-write 32-byte CSPRNG salt + HKDF subkey and authenticates the full
    /// 56-byte header prefix (`magic`, `version`, `reserved`, `baseGeneration`, `sequence`, `salt`)
    /// alongside `accountTag` in GCM AAD.
    public func publishRecents(
        accountID: String,
        recentCipherIDs: [String],
        snapshotKey: Data
    ) throws {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard snapshotKey.count == 32 else {
            throw SecurityBridgeError.invalidUserKey
        }

        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let tagBytes = OVSnapFormat.accountTagBytes(for: accountID)
        let accountDir = try prepareAccountDirectory(accountTagHex: tagHex)
        guard let currentBaseGen = readManifest(in: accountDir)?.baseGeneration, currentBaseGen > 0 else {
            throw SecurityBridgeError.notFound
        }

        let existingSeq: UInt64
        if let existing = try? readRecentsRecord(in: accountDir, accountTag: tagBytes, rawKey: snapshotKey),
           existing.baseGeneration == currentBaseGen {
            existingSeq = existing.sequence
        } else {
            existingSeq = 0
        }
        guard existingSeq < UInt64.max else {
            throw SecurityBridgeError.storageUnavailable
        }
        let nextSequence = existingSeq + 1

        let recentsSalt: Data
        do {
            recentsSalt = try SecureRandom.bytes(OVSnapFormat.saltBytes)
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }
        let recentsKey = try OVSnapFormat.deriveFileSubkey(
            from: snapshotKey,
            salt: recentsSalt,
            info: OVSnapFormat.recentsKeyHKDFInfo
        )
        defer { recentsKey.erase() }

        var headerPrefix = Data()
        headerPrefix.reserveCapacity(OVSnapFormat.recentsHeaderBytes)
        headerPrefix.append(contentsOf: OVSnapFormat.recentsMagicBytes)
        OVSnapFormat.appendLE(OVSnapFormat.recentsVersion, to: &headerPrefix)
        OVSnapFormat.appendLE(UInt16(0), to: &headerPrefix)
        OVSnapFormat.appendLE(currentBaseGen, to: &headerPrefix)
        OVSnapFormat.appendLE(nextSequence, to: &headerPrefix)
        headerPrefix.append(recentsSalt)
        precondition(headerPrefix.count == OVSnapFormat.recentsHeaderBytes)

        let record = RecentsRecord(
            version: RecentsRecord.currentVersion,
            baseGeneration: currentBaseGen,
            sequence: nextSequence,
            recentCipherIDs: Array(recentCipherIDs.prefix(100))
        )
        var plaintext = try JSONEncoder().encode(record)
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let sealed = try OVSnapFormat.seal(
            plaintext,
            key: recentsKey,
            aad: OVSnapFormat.makeRecentsAAD(headerPrefix: headerPrefix, accountTag: tagBytes)
        )
        var output = Data()
        output.reserveCapacity(headerPrefix.count + sealed.count)
        output.append(headerPrefix)
        output.append(sealed)
        guard output.count <= OVSnapFormat.maxRecentsBytes else {
            throw SecurityBridgeError.storageUnavailable
        }

        let recentsURL = accountDir.appendingPathComponent(Self.recentsFileName, isDirectory: false)
        try writeAtomically(output, to: recentsURL, in: accountDir)
    }

    /// Convenience overload accepting an `ErasableBuffer` snapshot key.
    public func publishRecents(
        accountID: String,
        recentCipherIDs: [String],
        snapshotKey: ErasableBuffer
    ) throws {
        try snapshotKey.withLiveBytes { raw in
            var copy = Data(raw)
            defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
            try publishRecents(accountID: accountID, recentCipherIDs: recentCipherIDs, snapshotKey: copy)
        }
    }

    /// Reads and decrypts the hot `<directoryURL>/<accountTag>/recents.ovrec` file if present.
    public func readRecents(
        accountID: String,
        snapshotKey: Data
    ) throws -> [String]? {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard snapshotKey.count == 32 else {
            throw SecurityBridgeError.invalidUserKey
        }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let tagBytes = OVSnapFormat.accountTagBytes(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        return try readRecentsRecord(in: accountDir, accountTag: tagBytes, rawKey: snapshotKey)?.recentCipherIDs
    }

    /// Convenience overload accepting an `ErasableBuffer` snapshot key.
    public func readRecents(
        accountID: String,
        snapshotKey: ErasableBuffer
    ) throws -> [String]? {
        try snapshotKey.withLiveBytes { raw in
            var copy = Data(raw)
            defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
            return try readRecents(accountID: accountID, snapshotKey: copy)
        }
    }

    /// Opens the latest immutable `.ovsnap v3` base snapshot and overlays all authenticated
    /// `.ovdel v3` delta segments + `recents.ovrec` strictly `O_RDONLY`, enforcing Keychain
    /// monotonic anti-rollback generation verification across the full manifest chain.
    public func openSnapshot(
        accountID: String,
        snapshotKey: ErasableBuffer
    ) async throws -> AutoFillSnapshotReader {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let tagBytes = OVSnapFormat.accountTagBytes(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        guard !OVSnapFormat.isSymlink(accountDir),
              let manifest = readManifest(in: accountDir),
              !manifest.baseFilename.contains("/"),
              !manifest.baseFilename.contains("..") else {
            throw SecurityBridgeError.notFound
        }

        let minGeneration: UInt64 = if let watermarkStore {
            try await watermarkStore.minimumGeneration(for: accountID)
        } else {
            0
        }
        guard manifest.baseGeneration > 0,
              manifest.generation >= manifest.baseGeneration,
              manifest.generation >= minGeneration else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        if manifest.deltas.isEmpty {
            guard manifest.generation == manifest.baseGeneration else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
        } else {
            guard manifest.deltas.last?.generation == manifest.generation else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
        }

        // Load, authenticate, and fold all `.ovdel v3` delta segments in strictly increasing order.
        let deltaOverlay: AutoFillSnapshotDeltaOverlay?
        if manifest.deltas.isEmpty {
            deltaOverlay = nil
        } else {
            deltaOverlay = try loadDeltaOverlay(
                manifest: manifest,
                accountID: accountID,
                accountTag: tagBytes,
                accountDir: accountDir,
                snapshotKey: snapshotKey
            )
        }

        // Overlay valid hot `recents.ovrec` strictly when bound to this exact base generation.
        let recentsOverride: [String]? = (try? snapshotKey.withLiveBytes { raw -> [String]? in
            var copy = Data(raw)
            defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
            guard let record = try readRecentsRecord(in: accountDir, accountTag: tagBytes, rawKey: copy) else {
                return nil
            }
            guard record.baseGeneration == manifest.baseGeneration else {
                return nil
            }
            return record.recentCipherIDs
        }) ?? nil

        let fileURL = accountDir.appendingPathComponent(manifest.baseFilename, isDirectory: false)
        let reader = try AutoFillSnapshotReader(
            fileURL: fileURL,
            expectedAccountID: accountID,
            snapshotKey: snapshotKey,
            recentCipherIDsOverride: recentsOverride,
            deltaOverlay: deltaOverlay
        )

        guard reader.baseGeneration == manifest.baseGeneration,
              reader.generation == manifest.generation,
              reader.generation >= minGeneration else {
            reader.close()
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return reader
    }

    /// Returns `true` if a `manifest.json` snapshot manifest currently exists for `accountID`.
    public func hasSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        return readManifest(in: accountDir) != nil
    }

    /// Removes all snapshot files, recents sidecar, pointer, and anti-rollback watermark
    /// for `accountID` (called on sign-out).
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

    private func readRecentsRecord(
        in accountDir: URL,
        accountTag: Data,
        rawKey: Data
    ) throws -> RecentsRecord? {
        let recentsURL = accountDir.appendingPathComponent(Self.recentsFileName, isDirectory: false)
        guard !OVSnapFormat.isSymlink(accountDir),
              !OVSnapFormat.isSymlink(recentsURL) else {
            return nil
        }

        let rawBytes: Data
        do {
            guard let bytes = try Self.readRegularFileNoFollow(
                at: recentsURL,
                maxBytes: OVSnapFormat.maxRecentsBytes,
                allowMissing: true
            ) else {
                return nil
            }
            rawBytes = bytes
        } catch SecurityBridgeError.invalidHandoffEnvelope {
            throw SecurityBridgeError.invalidHandoffEnvelope
        } catch {
            throw SecurityBridgeError.storageUnavailable
        }

        guard rawBytes.count >= OVSnapFormat.recentsHeaderBytes + OVSnapFormat.gcmOverheadBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let headerPrefix = rawBytes.subdata(in: 0..<OVSnapFormat.recentsHeaderBytes)
        guard OVSnapFormat.readUInt32(headerPrefix, at: 0) == OVSnapFormat.recentsMagic,
              OVSnapFormat.readUInt16(headerPrefix, at: 4) == OVSnapFormat.recentsVersion,
              OVSnapFormat.readUInt16(headerPrefix, at: 6) == 0 else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let headerBaseGeneration = OVSnapFormat.readUInt64(headerPrefix, at: 8)
        let headerSequence = OVSnapFormat.readUInt64(headerPrefix, at: 16)
        guard headerBaseGeneration > 0, headerSequence > 0 else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let recentsSalt = headerPrefix.subdata(in: 24..<OVSnapFormat.recentsHeaderBytes)
        let recentsKey = try OVSnapFormat.deriveFileSubkey(
            from: rawKey,
            salt: recentsSalt,
            info: OVSnapFormat.recentsKeyHKDFInfo
        )
        defer { recentsKey.erase() }

        let sealed = rawBytes.subdata(in: OVSnapFormat.recentsHeaderBytes..<rawBytes.count)
        var plaintext = try OVSnapFormat.open(
            sealed,
            key: recentsKey,
            aad: OVSnapFormat.makeRecentsAAD(headerPrefix: headerPrefix, accountTag: accountTag)
        )
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let decoded = try JSONDecoder().decode(RecentsRecord.self, from: plaintext)
        guard decoded.version == RecentsRecord.currentVersion,
              decoded.baseGeneration == headerBaseGeneration,
              decoded.sequence == headerSequence else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return RecentsRecord(
            version: decoded.version,
            baseGeneration: decoded.baseGeneration,
            sequence: decoded.sequence,
            recentCipherIDs: Array(decoded.recentCipherIDs.prefix(100))
        )
    }

    private func loadDeltaOverlay(
        manifest: SnapshotManifest,
        accountID: String,
        accountTag: Data,
        accountDir: URL,
        snapshotKey: ErasableBuffer
    ) throws -> AutoFillSnapshotDeltaOverlay {
        var upsertedByCipherID: [String: AutoFillSnapshotCipher] = [:]
        var tombstonedCipherIDs = Set<String>()
        var blindsByCipherID: [String: [AutoFillDeltaBlindEntryWire]] = [:]
        var mergedAliases: [String: String] = [:]
        var orgsOverride: [AutoFillSnapshotOrganization]?
        var equivOverride: [[String]]?
        var latestPublishedAt: Int64?

        let decoder = JSONDecoder()
        var previousGen = manifest.baseGeneration

        for entry in manifest.deltas {
            guard entry.generation > previousGen,
                  entry.generation <= manifest.generation,
                  !entry.filename.isEmpty,
                  !entry.filename.contains("/"),
                  !entry.filename.contains("..") else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            let deltaURL = accountDir.appendingPathComponent(entry.filename, isDirectory: false)
            guard !OVSnapFormat.isSymlink(deltaURL),
                  let rawBytes = try Self.readRegularFileNoFollow(
                    at: deltaURL,
                    maxBytes: OVSnapFormat.maxDeltaBytes,
                    allowMissing: true
                  ) else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            guard rawBytes.count >= OVSnapFormat.deltaHeaderBytes + OVSnapFormat.gcmOverheadBytes else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let header = rawBytes.subdata(in: 0..<OVSnapFormat.deltaHeaderBytes)
            guard OVSnapFormat.readUInt32(header, at: 0) == OVSnapFormat.deltaMagic,
                  OVSnapFormat.readUInt16(header, at: 4) == OVSnapFormat.deltaVersion,
                  OVSnapFormat.readUInt16(header, at: 6) == 0 else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let headerBaseGen = OVSnapFormat.readUInt64(header, at: 8)
            let headerGen = OVSnapFormat.readUInt64(header, at: 16)
            let headerTag = header.subdata(in: 24..<40)
            let deltaSalt = header.subdata(in: 40..<OVSnapFormat.deltaHeaderBytes)

            guard headerBaseGen == manifest.baseGeneration,
                  headerGen == entry.generation,
                  headerTag == accountTag else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            let deltaKey = try OVSnapFormat.deriveFileSubkey(
                from: snapshotKey,
                salt: deltaSalt,
                info: OVSnapFormat.deltaKeyHKDFInfo
            )
            defer { deltaKey.erase() }

            let sealed = rawBytes.subdata(in: OVSnapFormat.deltaHeaderBytes..<rawBytes.count)
            var plaintext = try OVSnapFormat.open(sealed, key: deltaKey, aad: header)
            defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

            let payload = try decoder.decode(AutoFillDeltaPayload.self, from: plaintext)
            guard payload.accountID == accountID,
                  payload.baseGeneration == manifest.baseGeneration,
                  payload.generation == entry.generation else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            for tombID in payload.tombstones {
                upsertedByCipherID.removeValue(forKey: tombID)
                blindsByCipherID.removeValue(forKey: tombID)
                tombstonedCipherIDs.insert(tombID)
            }

            var groupedBlinds: [String: [AutoFillDeltaBlindEntryWire]] = [:]
            for wire in payload.blindEntries where wire.tokenHash.count == 16 {
                groupedBlinds[wire.cipherID, default: []].append(wire)
            }

            for cipher in payload.upserts where cipher.type != CipherType.sshKey.rawValue {
                tombstonedCipherIDs.remove(cipher.id)
                upsertedByCipherID[cipher.id] = cipher
                blindsByCipherID[cipher.id] = groupedBlinds[cipher.id] ?? []
            }

            for (k, v) in payload.idAliasesUpdate {
                mergedAliases[k] = v
            }
            if let orgs = payload.organizationsOverride {
                orgsOverride = orgs
            }
            if let equiv = payload.equivalentDomainsOverride {
                equivOverride = equiv
            }
            latestPublishedAt = payload.publishedAtEpochSeconds
            previousGen = entry.generation
        }

        guard previousGen == manifest.generation else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var blindLookup: [UInt8: [Data: Set<String>]] = [:]
        for (cipherID, entries) in blindsByCipherID where upsertedByCipherID[cipherID] != nil {
            for wire in entries {
                var scopeMap = blindLookup[wire.scopeCode] ?? [:]
                scopeMap[wire.tokenHash, default: []].insert(cipherID)
                blindLookup[wire.scopeCode] = scopeMap
            }
        }

        let overridden = Set(upsertedByCipherID.keys).union(tombstonedCipherIDs)
        return AutoFillSnapshotDeltaOverlay(
            effectiveGeneration: manifest.generation,
            deltaCount: manifest.deltas.count,
            upsertedByCipherID: upsertedByCipherID,
            tombstonedCipherIDs: tombstonedCipherIDs,
            overriddenCipherIDs: overridden,
            blindLookup: blindLookup,
            mergedIDAliases: mergedAliases,
            organizationsOverride: orgsOverride,
            equivalentDomainsOverride: equivOverride,
            latestPublishedAtEpochSeconds: latestPublishedAt
        )
    }

    private func readManifest(in accountDir: URL) -> SnapshotManifest? {
        let manifestURL = accountDir.appendingPathComponent(Self.manifestFileName, isDirectory: false)
        guard let bytes = try? Self.readRegularFileNoFollow(
                at: manifestURL,
                maxBytes: 64 * 1_024,
                allowMissing: true
              ),
              let manifest = try? JSONDecoder().decode(SnapshotManifest.self, from: bytes),
              manifest.version == SnapshotManifest.currentVersion,
              !manifest.baseFilename.isEmpty else {
            return nil
        }
        return manifest
    }

    private static func readRegularFileNoFollow(
        at url: URL,
        maxBytes: Int,
        allowMissing: Bool
    ) throws -> Data? {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else {
            if allowMissing && errno == ENOENT { return nil }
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

        let expectedSize = Int(st.st_size)
        var buffer = Data(capacity: expectedSize)
        var chunk = [UInt8](repeating: 0, count: min(65_536, max(1024, expectedSize)))
        while true {
            let count = chunk.withUnsafeMutableBytes { raw in
                Darwin.read(fd, raw.baseAddress, raw.count)
            }
            if count < 0 {
                if errno == EINTR { continue }
                throw SecurityBridgeError.storageUnavailable
            }
            if count == 0 {
                break
            }
            if buffer.count + count > maxBytes {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            buffer.append(contentsOf: chunk.prefix(count))
        }
        guard !buffer.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return buffer
    }

    private static func applyBackupExclusionAndProtection(to url: URL) {
        var mutableURL = url
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? mutableURL.setResourceValues(values)
        #if os(iOS)
        try? FileManager.default.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: url.path
        )
        #endif
    }

    private func prepareAccountDirectory(accountTagHex: String) throws -> URL {
        let fm = FileManager.default
        if fm.fileExists(atPath: directoryURL.path), OVSnapFormat.isSymlink(directoryURL) {
            throw SecurityBridgeError.storageUnavailable
        }
        try fm.createDirectory(
            at: directoryURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        Self.applyBackupExclusionAndProtection(to: directoryURL)
        let accountDir = directoryURL.appendingPathComponent(accountTagHex, isDirectory: true)
        if fm.fileExists(atPath: accountDir.path), OVSnapFormat.isSymlink(accountDir) {
            throw SecurityBridgeError.storageUnavailable
        }
        try fm.createDirectory(
            at: accountDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: NSNumber(value: Int(0o700))]
        )
        Self.applyBackupExclusionAndProtection(to: accountDir)
        return accountDir
    }

    private func writeAtomically(_ bytes: Data, to targetURL: URL, in directory: URL) throws {
        try writeAtomicallyStreaming(to: targetURL, in: directory) { writeChunk in
            try writeChunk(bytes)
        }
    }

    private func writeAtomicallyStreaming(
        to targetURL: URL,
        in directory: URL,
        _ producer: ((_ chunk: Data) throws -> Void) throws -> Void
    ) throws {
        if OVSnapFormat.isSymlink(targetURL) {
            throw SecurityBridgeError.storageUnavailable
        }
        let tempURL = directory.appendingPathComponent(
            ".\(targetURL.lastPathComponent).\(UUID().uuidString.lowercased()).tmp",
            isDirectory: false
        )
        let fd = Darwin.open(tempURL.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else {
            throw SecurityBridgeError.storageUnavailable
        }
        do {
            try producer { chunk in
                try Self.writeAll(fd: fd, data: chunk)
            }
            if Darwin.fsync(fd) != 0 {
                throw SecurityBridgeError.storageUnavailable
            }
            _ = Darwin.close(fd)
        } catch {
            _ = Darwin.close(fd)
            _ = Darwin.unlink(tempURL.path)
            throw error
        }

        if Darwin.rename(tempURL.path, targetURL.path) != 0 {
            _ = Darwin.unlink(tempURL.path)
            throw SecurityBridgeError.storageUnavailable
        }
        Self.applyBackupExclusionAndProtection(to: targetURL)
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        guard !data.isEmpty else { return }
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
    }

    private func cleanupOldSnapshots(in accountDir: URL, keeping: Set<String>) {
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: accountDir,
            includingPropertiesForKeys: nil,
            options: [.skipsSubdirectoryDescendants]
        ) else {
            return
        }
        for item in items {
            let name = item.lastPathComponent
            if name == Self.manifestFileName
                || name == Self.recentsFileName
                || name.hasPrefix(".")
                || keeping.contains(name) {
                continue
            }
            if item.pathExtension == Self.fileExtension || item.pathExtension == Self.deltaFileExtension {
                _ = Darwin.unlink(item.path)
            }
        }
    }
}
