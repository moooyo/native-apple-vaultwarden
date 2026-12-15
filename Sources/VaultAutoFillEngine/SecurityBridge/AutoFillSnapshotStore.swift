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
/// paged `.ovsnap` v5 snapshot for one account.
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

/// Decrypted snapshot metadata section (`0x0001`).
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

// MARK: - `.ovsnap` v5 Public Index & Display Metadata Records

/// Blind-indexed section identifiers in `.ovsnap` v5.
public enum OVSnapBlindIndexSection: UInt16, Sendable, CaseIterable {
    case cipherID = 0x0010
    case baseDomain = 0x0011
    case host = 0x0012
    case rpID = 0x0013
    case credentialID = 0x0014

    var tokenPrefix: String {
        switch self {
        case .cipherID: "cid:"
        case .baseDomain: "etld1:"
        case .host: "host:"
        case .rpID: "rpid:"
        case .credentialID: "cred:"
        }
    }
}

/// Compact 12-byte locator addressing a cipher's display record (`0x0020`) and encrypted blob (`0x0030`).
public struct OVSnapRecordLocator: Codable, Sendable, Equatable, Hashable {
    public let recordIndex: UInt32
    public let metaPage: UInt16
    public let metaSlot: UInt16
    public let blobPage: UInt16
    public let blobSlot: UInt16

    public init(
        recordIndex: UInt32,
        metaPage: UInt16,
        metaSlot: UInt16,
        blobPage: UInt16,
        blobSlot: UInt16
    ) {
        self.recordIndex = recordIndex
        self.metaPage = metaPage
        self.metaSlot = metaSlot
        self.blobPage = blobPage
        self.blobSlot = blobSlot
    }
}

/// Non-secret URI descriptor stored in section `0x0020` display-metadata pages.
public struct OVSnapDisplayURI: Codable, Sendable, Equatable {
    public let rawURI: String
    public let host: String?
    public let registrableDomain: String?
    public let matchType: Int?

    public init(
        rawURI: String,
        host: String?,
        registrableDomain: String?,
        matchType: Int?
    ) {
        self.rawURI = rawURI
        self.host = host
        self.registrableDomain = registrableDomain
        self.matchType = matchType
    }
}

/// Non-secret passkey descriptor stored in section `0x0020` display-metadata pages.
/// Strictly excludes private key (`keyValue`) and `userHandle`.
public struct OVSnapDisplayPasskey: Codable, Sendable, Equatable {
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

/// Zero-secret display metadata record stored in `.ovsnap` v5 section `0x0020`.
///
/// Security invariant: NEVER contains passwords, TOTP seeds, notes, card numbers, CVVs,
/// identity secrets (SSN/passport/license/address/phone), custom fields, or passkey private keys.
public struct OVSnapDisplayRecord: Codable, Sendable, Equatable {
    public let recordIndex: UInt32
    public let id: String
    public let type: Int
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let revisionDate: String
    public let title: String
    public let subtitle: String?
    public let username: String?
    public let uris: [OVSnapDisplayURI]
    public let domains: [String]
    public let hasPassword: Bool
    public let hasTOTP: Bool
    public let passkeys: [OVSnapDisplayPasskey]
    public let blobPage: UInt16
    public let blobSlot: UInt16

    public init(
        recordIndex: UInt32,
        id: String,
        type: Int,
        reprompt: Int,
        edit: Bool,
        viewPassword: Bool,
        revisionDate: String,
        title: String,
        subtitle: String?,
        username: String?,
        uris: [OVSnapDisplayURI],
        domains: [String],
        hasPassword: Bool,
        hasTOTP: Bool,
        passkeys: [OVSnapDisplayPasskey],
        blobPage: UInt16,
        blobSlot: UInt16
    ) {
        self.recordIndex = recordIndex
        self.id = id
        self.type = type
        self.reprompt = reprompt
        self.edit = edit
        self.viewPassword = viewPassword
        self.revisionDate = revisionDate
        self.title = title
        self.subtitle = subtitle
        self.username = username
        self.uris = uris
        self.domains = domains
        self.hasPassword = hasPassword
        self.hasTOTP = hasTOTP
        self.passkeys = passkeys
        self.blobPage = blobPage
        self.blobSlot = blobSlot
    }

    public var locator: OVSnapRecordLocator {
        // Note: `metaPage`/`metaSlot` are only known by the page containing this record;
        // callers needing full locator should prefer the index locator.
        OVSnapRecordLocator(
            recordIndex: recordIndex,
            metaPage: 0,
            metaSlot: 0,
            blobPage: blobPage,
            blobSlot: blobSlot
        )
    }
}

/// Packed special URI rule stored in section `0x0015` (`.regex` and unnormalizable `.startsWith`/`.exact`).
public struct OVSnapSpecialURIRule: Codable, Sendable, Equatable {
    public let locator: OVSnapRecordLocator
    public let rawURI: String
    public let matchType: Int

    public init(locator: OVSnapRecordLocator, rawURI: String, matchType: Int) {
        self.locator = locator
        self.rawURI = rawURI
        self.matchType = matchType
    }
}

/// Contiguous page range inside section `0x0020` owned by a single `TextInsertableItemCategory`.
public struct OVSnapCategoryPageRange: Codable, Sendable, Equatable {
    public let startPage: UInt32
    public let pageCount: UInt32
    public let recordCount: UInt32

    public init(startPage: UInt32, pageCount: UInt32, recordCount: UInt32) {
        self.startPage = startPage
        self.pageCount = pageCount
        self.recordCount = recordCount
    }
}

// MARK: - `.ovsnap` v5 Binary Format Specification & Crypto Primitives

private enum OVSnapSectionID: UInt16, CaseIterable, Sendable {
    case directory = 0x0000
    case metadata = 0x0001
    case idxCipherID = 0x0010
    case idxBaseDomain = 0x0011
    case idxHost = 0x0012
    case idxRPID = 0x0013
    case idxCredID = 0x0014
    case specialURIRules = 0x0015
    case displayMeta = 0x0020
    case encryptedBlobs = 0x0030

    var isBlindIndex: Bool {
        switch self {
        case .idxCipherID, .idxBaseDomain, .idxHost, .idxRPID, .idxCredID:
            return true
        default:
            return false
        }
    }
}

private struct OVSnapMetadataPage: Codable, Sendable {
    let metadata: AutoFillSnapshotMetadata
    let recentLoginLocators: [OVSnapRecordLocator]
    let categoryMetaPageRanges: [String: OVSnapCategoryPageRange]
}

private struct OVSnapSectionDescriptor: Sendable {
    let sectionID: UInt16
    let flags: UInt16
    let fileOffset: UInt64
    let byteLength: UInt64
    let pageCount: UInt32
    let entryCount: UInt32
    let relativePageOffsets: [UInt32]
    let fenceKeys: [Data] // 16-byte first token per page (non-empty only for blind-index sections)
}

private struct OVSnapDirectory: Sendable {
    let totalFileBytes: UInt64
    let cipherCount: UInt32
    let metaPageSize: UInt32
    let blobPageSize: UInt32
    let sections: [UInt16: OVSnapSectionDescriptor]
}

private struct OVSnapDerivedKeys: Sendable {
    let fileEncKey: ErasableBuffer
    let blindIndexKey: ErasableBuffer
    let nonceBase12: ErasableBuffer

    func erase() {
        fileEncKey.erase()
        blindIndexKey.erase()
        nonceBase12.erase()
    }
}

private struct BlindIndexEntry: Sendable {
    let token: Data // 16 bytes
    let locator: OVSnapRecordLocator
}

private enum OVSnapFormat {
    static let magic: UInt32 = 0x4E53_564F // "OVSN" little-endian
    static let magicBytes: [UInt8] = [0x4F, 0x56, 0x53, 0x4E]
    static let priorLegacyVersion: UInt16 = 4
    static let version: UInt16 = 5
    static let flags: UInt16 = 0
    static let saltBytes = 32
    static let accountTagBytesCount = 16
    static let headerBytes = 64 // 4B magic + 2B version + 2B flags + 8B generation + 16B accountTag + 32B salt
    static let prefixBytes = 68 // 64B header + 4B dirCiphertextLen
    static let aadBytes = 46 // 4 + 2 + 2 + 8 + 16 + 2 + 4 + 4 + 4
    static let gcmTagBytes = 16
    static let maxDirectoryCiphertextBytes = 65_536
    static let maxSnapshotBytes = 128 * 1_024 * 1_024
    static let metaPageSize: UInt32 = 32_768
    static let blobPageSize: UInt32 = 65_536
    static let maxSingleCipherBlobBytes = 2 * 1_024 * 1_024
    static let blindIndexEntryBytes = 28
    static let blindTokenBytes = 16
    static let maxBlindEntriesPerPage = Int(metaPageSize) / blindIndexEntryBytes // 1_170
    static let maxCachedPages = 4

    static let orderedCategories: [TextInsertableItemCategory] = [
        .login, .card, .identity, .secureNote,
    ]

    static func categoryBucketOrder(for cipherType: Int) -> Int? {
        guard let type = CipherType(rawValue: cipherType) else { return nil }
        switch type {
        case .login: return 0
        case .card: return 1
        case .identity: return 2
        case .secureNote: return 3
        case .sshKey: return nil
        }
    }

    static func category(for cipherType: Int) -> TextInsertableItemCategory? {
        guard let type = CipherType(rawValue: cipherType) else { return nil }
        switch type {
        case .login: return .login
        case .card: return .card
        case .identity: return .identity
        case .secureNote: return .secureNote
        case .sshKey: return nil
        }
    }

    static func accountTagBytes(for accountID: String) -> Data {
        let digest = SHA256.hash(data: Data("OpenVault.AutoFillSnapshot.AccountTag.v1:\(accountID)".utf8))
        return Data(digest.prefix(accountTagBytesCount))
    }

    static func accountTagHex(for accountID: String) -> String {
        accountTagBytes(for: accountID).map { String(format: "%02x", $0) }.joined()
    }

    static func deriveKeys(
        from snapshotKey: ErasableBuffer,
        fileSalt: Data,
        accountTag: Data,
        generation: UInt64
    ) throws -> OVSnapDerivedKeys {
        guard fileSalt.count == saltBytes, accountTag.count == accountTagBytesCount else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var ctx = Data()
        ctx.reserveCapacity(accountTagBytesCount + 8)
        ctx.append(accountTag)
        appendLE(generation, to: &ctx)

        func deriveBuffer(label: String, byteCount: Int, ikm: SymmetricKey) -> ErasableBuffer {
            var info = Data(label.utf8)
            info.append(ctx)
            let derived = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: ikm,
                salt: fileSalt,
                info: info,
                outputByteCount: byteCount
            )
            return derived.withUnsafeBytes { bytes in
                var copy = Array(bytes)
                defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
                return ErasableBuffer(copying: copy)
            }
        }

        return try snapshotKey.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let ikm = SymmetricKey(data: raw)
            let encKey = deriveBuffer(label: "OpenVault.OVSnap.v5.FileEncKey", byteCount: 32, ikm: ikm)
            let idxKey = deriveBuffer(label: "OpenVault.OVSnap.v5.BlindIndexKey", byteCount: 32, ikm: ikm)
            let nonceBase = deriveBuffer(label: "OpenVault.OVSnap.v5.NonceBase12", byteCount: 12, ikm: ikm)
            return OVSnapDerivedKeys(
                fileEncKey: encKey,
                blindIndexKey: idxKey,
                nonceBase12: nonceBase
            )
        }
    }

    /// Computes deterministic 12-byte GCM nonce:
    /// `nonceBase12 XOR (6 zero bytes || le16(sectionID) || le32(pageIndex))`.
    static func makePageNonce(
        nonceBase12: ErasableBuffer,
        sectionID: UInt16,
        pageIndex: UInt32
    ) throws -> AES.GCM.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }

        try nonceBase12.withLiveBytes { raw in
            guard raw.count == 12 else { throw SecurityBridgeError.invalidUserKey }
            for i in 0..<12 {
                bytes[i] = raw[i]
            }
        }
        bytes[6] ^= UInt8(truncatingIfNeeded: sectionID)
        bytes[7] ^= UInt8(truncatingIfNeeded: sectionID >> 8)
        bytes[8] ^= UInt8(truncatingIfNeeded: pageIndex)
        bytes[9] ^= UInt8(truncatingIfNeeded: pageIndex >> 8)
        bytes[10] ^= UInt8(truncatingIfNeeded: pageIndex >> 16)
        bytes[11] ^= UInt8(truncatingIfNeeded: pageIndex >> 24)

        do {
            return try AES.GCM.Nonce(data: bytes)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    /// Fixed 46-byte little-endian AAD for all non-directory pages:
    /// `magic | version(5) | flags | generation | accountTag | sectionID | pageIndex | pageCount | plaintextLen`.
    static func makePageAAD(
        generation: UInt64,
        accountTag: Data,
        sectionID: UInt16,
        pageIndex: UInt32,
        pageCount: UInt32,
        plaintextLen: UInt32
    ) -> Data {
        var aad = Data()
        aad.reserveCapacity(aadBytes)
        appendLE(magic, to: &aad)
        appendLE(version, to: &aad)
        appendLE(flags, to: &aad)
        appendLE(generation, to: &aad)
        aad.append(accountTag)
        appendLE(sectionID, to: &aad)
        appendLE(pageIndex, to: &aad)
        appendLE(pageCount, to: &aad)
        appendLE(plaintextLen, to: &aad)
        precondition(aad.count == aadBytes)
        return aad
    }

    /// Encrypts `plaintext` with deterministic per-page nonce and returns `ciphertext || tag16`.
    static func sealPage(
        _ plaintext: Data,
        fileEncKey: ErasableBuffer,
        nonceBase12: ErasableBuffer,
        sectionID: UInt16,
        pageIndex: UInt32,
        aad: Data
    ) throws -> Data {
        let nonce = try makePageNonce(nonceBase12: nonceBase12, sectionID: sectionID, pageIndex: pageIndex)
        return try fileEncKey.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let sealed = try AES.GCM.seal(
                plaintext,
                using: SymmetricKey(data: raw),
                nonce: nonce,
                authenticating: aad
            )
            var out = Data()
            out.reserveCapacity(sealed.ciphertext.count + gcmTagBytes)
            out.append(sealed.ciphertext)
            out.append(sealed.tag)
            return out
        }
    }

    /// Decrypts `ciphertext || tag16` with deterministic per-page nonce and returns plaintext.
    static func openPage(
        _ ciphertextAndTag: Data,
        fileEncKey: ErasableBuffer,
        nonceBase12: ErasableBuffer,
        sectionID: UInt16,
        pageIndex: UInt32,
        aad: Data
    ) throws -> Data {
        guard ciphertextAndTag.count > gcmTagBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let nonce = try makePageNonce(nonceBase12: nonceBase12, sectionID: sectionID, pageIndex: pageIndex)
        let splitIndex = ciphertextAndTag.count - gcmTagBytes
        let ciphertext = ciphertextAndTag.prefix(splitIndex)
        let tag = ciphertextAndTag.suffix(gcmTagBytes)

        do {
            return try fileEncKey.withLiveBytes { raw in
                guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
                let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
                return try AES.GCM.open(box, using: SymmetricKey(data: raw), authenticating: aad)
            }
        } catch let error as SecurityBridgeError {
            throw error
        } catch {
            throw SecurityBridgeError.authenticationFailed
        }
    }

    /// Computes 16-byte HMAC-SHA256 blind index token with domain-separation prefix.
    static func blindToken(
        section: OVSnapBlindIndexSection,
        keyBytes: Data,
        blindIndexKey: ErasableBuffer
    ) throws -> Data {
        var input = Data(section.tokenPrefix.utf8)
        input.append(keyBytes)
        return try blindIndexKey.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let mac = HMAC<SHA256>.authenticationCode(for: input, using: SymmetricKey(data: raw))
            return Data(mac.prefix(blindTokenBytes))
        }
    }

    /// Lexicographic unsigned byte comparison for 16-byte blind tokens.
    static func compareTokens(_ lhs: Data, _ rhs: Data) -> Int {
        let count = min(lhs.count, rhs.count)
        for i in 0..<count {
            let a = lhs[lhs.startIndex + i]
            let b = rhs[rhs.startIndex + i]
            if a != b {
                return a < b ? -1 : 1
            }
        }
        if lhs.count != rhs.count {
            return lhs.count < rhs.count ? -1 : 1
        }
        return 0
    }

    // MARK: - Slotted Page Framing (`0x0020` & `0x0030`)

    /// Encodes a slotted page: `le16(slotCount) || (slotCount + 1) * le32(relativeOffset) || slotBytes...`.
    static func encodeSlottedPage(_ slots: [Data]) throws -> Data {
        guard !slots.isEmpty, slots.count <= Int(UInt16.max) else {
            throw SecurityBridgeError.storageUnavailable
        }
        let headerLen = 2 + (slots.count + 1) * 4
        var totalPayload = 0
        for slot in slots {
            totalPayload += slot.count
        }
        guard totalPayload <= Int(UInt32.max) else {
            throw SecurityBridgeError.storageUnavailable
        }

        var out = Data()
        out.reserveCapacity(headerLen + totalPayload)
        appendLE(UInt16(slots.count), to: &out)
        var offset: UInt32 = 0
        appendLE(offset, to: &out)
        for slot in slots {
            offset += UInt32(slot.count)
            appendLE(offset, to: &out)
        }
        for slot in slots {
            out.append(slot)
        }
        return out
    }

    /// Extracts a single slot slice in O(1) directly from an `ErasableBuffer` page without decoding siblings.
    static func extractSlot(at slotIndex: UInt16, from pageBuffer: ErasableBuffer) throws -> Data {
        try pageBuffer.withLiveBytes { raw in
            guard raw.count >= 6 else { throw SecurityBridgeError.invalidHandoffEnvelope }
            let slotCount = readUInt16(raw, at: 0)
            guard slotCount > 0, slotIndex < slotCount else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let offsetsEnd = 2 + (Int(slotCount) + 1) * 4
            guard raw.count >= offsetsEnd else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let startRel = Int(readUInt32(raw, at: 2 + Int(slotIndex) * 4))
            let endRel = Int(readUInt32(raw, at: 2 + (Int(slotIndex) + 1) * 4))
            let absStart = offsetsEnd + startRel
            let absEnd = offsetsEnd + endRel
            guard startRel <= endRel, absEnd <= raw.count else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            return Data(raw[absStart..<absEnd])
        }
    }

    /// Extracts all slot slices from a slotted `ErasableBuffer` page.
    static func extractAllSlots(from pageBuffer: ErasableBuffer) throws -> [Data] {
        try pageBuffer.withLiveBytes { raw in
            guard raw.count >= 6 else { throw SecurityBridgeError.invalidHandoffEnvelope }
            let slotCount = Int(readUInt16(raw, at: 0))
            guard slotCount > 0 else { throw SecurityBridgeError.invalidHandoffEnvelope }
            let offsetsEnd = 2 + (slotCount + 1) * 4
            guard raw.count >= offsetsEnd else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let payloadLen = raw.count - offsetsEnd
            var slots: [Data] = []
            slots.reserveCapacity(slotCount)
            var prevOffset = Int(readUInt32(raw, at: 2))
            guard prevOffset == 0 else { throw SecurityBridgeError.invalidHandoffEnvelope }
            for i in 0..<slotCount {
                let nextOffset = Int(readUInt32(raw, at: 2 + (i + 1) * 4))
                guard nextOffset >= prevOffset, nextOffset <= payloadLen else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                slots.append(Data(raw[(offsetsEnd + prevOffset)..<(offsetsEnd + nextOffset)]))
                prevOffset = nextOffset
            }
            guard prevOffset == payloadLen else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            return slots
        }
    }

    // MARK: - Section Directory Binary Codec (`0x0000`)

    static func encodeDirectory(_ dir: OVSnapDirectory, orderedSectionIDs: [UInt16]) -> Data {
        var out = Data()
        appendLE(dir.totalFileBytes, to: &out)
        appendLE(dir.cipherCount, to: &out)
        appendLE(dir.metaPageSize, to: &out)
        appendLE(dir.blobPageSize, to: &out)
        appendLE(UInt16(orderedSectionIDs.count), to: &out)

        for sid in orderedSectionIDs {
            guard let desc = dir.sections[sid] else { continue }
            appendLE(desc.sectionID, to: &out)
            appendLE(desc.flags, to: &out)
            appendLE(desc.fileOffset, to: &out)
            appendLE(desc.byteLength, to: &out)
            appendLE(desc.pageCount, to: &out)
            appendLE(desc.entryCount, to: &out)
            for relOffset in desc.relativePageOffsets {
                appendLE(relOffset, to: &out)
            }
            appendLE(UInt32(desc.fenceKeys.count), to: &out)
            for fence in desc.fenceKeys {
                precondition(fence.count == blindTokenBytes)
                out.append(fence)
            }
        }
        return out
    }

    static func decodeDirectory(
        _ data: Data,
        expectedTotalFileBytes: UInt64,
        sectionsStartOffset: UInt64
    ) throws -> OVSnapDirectory {
        var cursor = 0
        func requireBytes(_ count: Int) throws {
            guard count >= 0, cursor <= data.count - count else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
        }

        try requireBytes(8 + 4 + 4 + 4 + 2)
        let totalFileBytes = readUInt64(data, at: cursor); cursor += 8
        let cipherCount = readUInt32(data, at: cursor); cursor += 4
        let decodedMetaPageSize = readUInt32(data, at: cursor); cursor += 4
        let decodedBlobPageSize = readUInt32(data, at: cursor); cursor += 4
        let sectionCount = Int(readUInt16(data, at: cursor)); cursor += 2

        guard totalFileBytes == expectedTotalFileBytes,
              totalFileBytes <= UInt64(maxSnapshotBytes),
              decodedMetaPageSize == metaPageSize,
              decodedBlobPageSize == blobPageSize,
              sectionCount > 0,
              sectionCount <= 32 else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var sections: [UInt16: OVSnapSectionDescriptor] = [:]
        sections.reserveCapacity(sectionCount)
        var expectedNextOffset = sectionsStartOffset

        for _ in 0..<sectionCount {
            try requireBytes(2 + 2 + 8 + 8 + 4 + 4)
            let sectionID = readUInt16(data, at: cursor); cursor += 2
            let secFlags = readUInt16(data, at: cursor); cursor += 2
            let fileOffset = readUInt64(data, at: cursor); cursor += 8
            let byteLength = readUInt64(data, at: cursor); cursor += 8
            let pageCount = readUInt32(data, at: cursor); cursor += 4
            let entryCount = readUInt32(data, at: cursor); cursor += 4

            guard secFlags == 0,
                  sections[sectionID] == nil,
                  fileOffset == expectedNextOffset,
                  byteLength <= totalFileBytes - fileOffset,
                  pageCount <= 65_535 else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            let offsetTableCount = Int(pageCount) + 1
            try requireBytes(offsetTableCount * 4)
            var relOffsets: [UInt32] = []
            relOffsets.reserveCapacity(offsetTableCount)
            for i in 0..<offsetTableCount {
                let value = readUInt32(data, at: cursor)
                cursor += 4
                if i == 0 {
                    guard value == 0 else { throw SecurityBridgeError.invalidHandoffEnvelope }
                } else {
                    let prev = relOffsets[i - 1]
                    guard value > prev, value - prev > UInt32(gcmTagBytes) else {
                        throw SecurityBridgeError.invalidHandoffEnvelope
                    }
                }
                relOffsets.append(value)
            }
            guard UInt64(relOffsets[Int(pageCount)]) == byteLength else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }

            try requireBytes(4)
            let fenceCount = readUInt32(data, at: cursor); cursor += 4
            let isIndex = OVSnapSectionID(rawValue: sectionID)?.isBlindIndex == true
            if isIndex {
                guard fenceCount == pageCount else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
            } else {
                guard fenceCount == 0 else {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
            }

            try requireBytes(Int(fenceCount) * blindTokenBytes)
            var fenceKeys: [Data] = []
            fenceKeys.reserveCapacity(Int(fenceCount))
            for i in 0..<Int(fenceCount) {
                let key = data.subdata(in: cursor..<(cursor + blindTokenBytes))
                cursor += blindTokenBytes
                if i > 0 && compareTokens(fenceKeys[i - 1], key) > 0 {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
                fenceKeys.append(key)
            }

            sections[sectionID] = OVSnapSectionDescriptor(
                sectionID: sectionID,
                flags: secFlags,
                fileOffset: fileOffset,
                byteLength: byteLength,
                pageCount: pageCount,
                entryCount: entryCount,
                relativePageOffsets: relOffsets,
                fenceKeys: fenceKeys
            )
            expectedNextOffset += byteLength
        }

        guard cursor == data.count,
              expectedNextOffset == totalFileBytes,
              let metaDesc = sections[OVSnapSectionID.metadata.rawValue],
              metaDesc.pageCount == 1 else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        return OVSnapDirectory(
            totalFileBytes: totalFileBytes,
            cipherCount: cipherCount,
            metaPageSize: decodedMetaPageSize,
            blobPageSize: decodedBlobPageSize,
            sections: sections
        )
    }

    // MARK: - Little-Endian Integer Helpers

    static func appendLE(_ value: UInt16, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func appendLE(_ value: UInt32, to data: inout Data) {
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

    static func readUInt16(_ raw: UnsafeRawBufferPointer, at offset: Int) -> UInt16 {
        UInt16(raw[offset]) | (UInt16(raw[offset + 1]) << 8)
    }

    static func readUInt32(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }

    static func readUInt32(_ raw: UnsafeRawBufferPointer, at offset: Int) -> UInt32 {
        UInt32(raw[offset])
            | (UInt32(raw[offset + 1]) << 8)
            | (UInt32(raw[offset + 2]) << 16)
            | (UInt32(raw[offset + 3]) << 24)
    }

    static func readUInt64(_ data: Data, at offset: Int) -> UInt64 {
        var value: UInt64 = 0
        for idx in 0..<8 {
            value |= UInt64(data[offset + idx]) << UInt64(idx * 8)
        }
        return value
    }

    static func preadExact(fd: Int32, offset: UInt64, length: Int) throws -> Data {
        guard length >= 0, offset <= UInt64(Int64.max) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        if length == 0 { return Data() }
        var buffer = Data(count: length)
        try buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { throw SecurityBridgeError.storageUnavailable }
            var totalRead = 0
            while totalRead < length {
                let n = Darwin.pread(
                    fd,
                    base.advanced(by: totalRead),
                    length - totalRead,
                    off_t(offset) + off_t(totalRead)
                )
                if n < 0 {
                    if errno == EINTR { continue }
                    throw SecurityBridgeError.storageUnavailable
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

// MARK: - Paged Random-Access `.ovsnap` v5 Reader

/// Random-access `pread`-backed reader for an authenticated `.ovsnap` v5 snapshot.
///
/// Memory & security guarantees:
/// - Keeps only the file descriptor (`O_RDONLY | O_NOFOLLOW | O_CLOEXEC`), derived keys,
///   directory, metadata, and a strictly bounded 4-page `ErasableBuffer` LRU cache in memory.
/// - Every `evictPageCache()` and `close()` wipes cached decrypted pages via `memset_s`.
/// - POSIX inode stability guarantees in-flight readers remain valid across concurrent atomic
///   snapshot republishes.
public final class AutoFillSnapshotReader: @unchecked Sendable {
    private struct PageCacheKey: Hashable, Sendable {
        let sectionID: UInt16
        let pageIndex: UInt32
    }

    private struct MutableState {
        var isClosed: Bool = false
        var didEraseKeys: Bool = false
        var fd: Int32
        var activeReads: Int = 0
        var lruPages: [(key: PageCacheKey, buffer: ErasableBuffer)] = []
        var physicalPreadCount: Int = 0
    }

    public let metadata: AutoFillSnapshotMetadata
    public let generation: UInt64
    public let cipherCount: Int

    public var hasSpecialURIRules: Bool {
        (directory.sections[OVSnapSectionID.specialURIRules.rawValue]?.pageCount ?? 0) > 0
    }

    private let accountTag: Data
    private let keys: OVSnapDerivedKeys
    private let directory: OVSnapDirectory
    private let metadataPage: OVSnapMetadataPage
    private let state: OSAllocatedUnfairLock<MutableState>

    fileprivate init(
        fd: Int32,
        accountTag: Data,
        keys: OVSnapDerivedKeys,
        directory: OVSnapDirectory,
        metadataPage: OVSnapMetadataPage
    ) {
        self.metadata = metadataPage.metadata
        self.generation = metadataPage.metadata.generation
        self.cipherCount = Int(directory.cipherCount)
        self.accountTag = accountTag
        self.keys = keys
        self.directory = directory
        self.metadataPage = metadataPage
        self.state = OSAllocatedUnfairLock(initialState: MutableState(fd: fd))
    }

    deinit {
        close()
    }

    /// Evicts all cached decrypted pages without closing the snapshot handle.
    /// Does not explicitly call `.erase()` while concurrent readers may still hold a page
    /// reference; `ErasableBuffer.deinit` wipes each evicted page as soon as its last reader drops.
    public func evictPageCache() {
        let evicted: [(key: PageCacheKey, buffer: ErasableBuffer)] = state.withLock { s in
            let old = s.lruPages
            s.lruPages.removeAll(keepingCapacity: false)
            return old
        }
        _ = evicted
    }

    /// Marks the snapshot closed and erases cached pages, derived keys, and the file descriptor
    /// immediately if no reads are active — or automatically when the last in-flight read exits.
    public func close() {
        let cleanup: (
            fdToClose: Int32,
            shouldEraseKeys: Bool,
            buffersToErase: [ErasableBuffer],
            droppedWhileBusy: [(key: PageCacheKey, buffer: ErasableBuffer)]
        ) = state.withLock { s in
            s.isClosed = true
            if s.activeReads == 0 {
                let toErase = s.lruPages.map(\.buffer)
                s.lruPages.removeAll(keepingCapacity: false)
                let fdToClose = s.fd
                s.fd = -1
                let shouldEraseKeys: Bool
                if !s.didEraseKeys {
                    s.didEraseKeys = true
                    shouldEraseKeys = true
                } else {
                    shouldEraseKeys = false
                }
                return (fdToClose, shouldEraseKeys, toErase, [])
            } else {
                let dropped = s.lruPages
                s.lruPages.removeAll(keepingCapacity: false)
                return (-1, false, [], dropped)
            }
        }
        _ = cleanup.droppedWhileBusy
        for buffer in cleanup.buffersToErase {
            buffer.erase()
        }
        if cleanup.fdToClose >= 0 {
            _ = Darwin.close(cleanup.fdToClose)
        }
        if cleanup.shouldEraseKeys {
            keys.erase()
        }
    }

    package var cachedPageCount: Int {
        state.withLock { $0.lruPages.count }
    }

    package var preadCount: Int {
        state.withLock { $0.physicalPreadCount }
    }

    package func sectionPageCount(_ sectionID: UInt16) -> Int {
        Int(directory.sections[sectionID]?.pageCount ?? 0)
    }

    package func pageFileRange(sectionID: UInt16, pageIndex: UInt32) -> Range<Int>? {
        guard let desc = directory.sections[sectionID],
              pageIndex < desc.pageCount else {
            return nil
        }
        let start = Int(desc.fileOffset) + Int(desc.relativePageOffsets[Int(pageIndex)])
        let end = Int(desc.fileOffset) + Int(desc.relativePageOffsets[Int(pageIndex) + 1])
        return start..<end
    }

    // MARK: - Two-Level Fence-Pointer Blind Index Lookup

    /// Performs O(log N) two-level fence-pointer binary search over a blind-index section
    /// (`0x0010`..`0x0014`), correctly collecting all duplicate tokens even when they span
    /// multiple index page boundaries.
    public func lookupBlindIndex(
        _ section: OVSnapBlindIndexSection,
        key: String
    ) throws -> [OVSnapRecordLocator] {
        try lookupBlindIndex(section, key: Data(key.utf8))
    }

    /// Binary-key overload for `lookupBlindIndex` (used for raw WebAuthn `credentialID` bytes).
    public func lookupBlindIndex(
        _ section: OVSnapBlindIndexSection,
        key: Data
    ) throws -> [OVSnapRecordLocator] {
        _ = try beginActiveRead()
        defer { finishActiveRead() }

        guard let desc = directory.sections[section.rawValue], desc.pageCount > 0 else {
            return []
        }

        let targetToken = try OVSnapFormat.blindToken(
            section: section,
            keyBytes: key,
            blindIndexKey: keys.blindIndexKey
        )

        let fences = desc.fenceKeys
        guard !fences.isEmpty else { return [] }

        // If targetToken < fence[0], no entry in the entire section can match (0 page reads).
        if OVSnapFormat.compareTokens(targetToken, fences[0]) < 0 {
            return []
        }

        // Binary search for the largest page index `p` with `fences[p] < targetToken`.
        // Duplicate tokens equal to `targetToken` may begin at the tail of page `p` and
        // continue into `p + 1`, `p + 2`, ... where `fences[q] == targetToken`.
        var lo = 0
        var hi = fences.count
        while lo < hi {
            let mid = lo + (hi - lo) / 2
            if OVSnapFormat.compareTokens(fences[mid], targetToken) < 0 {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        let startPage = lo > 0 ? (lo - 1) : 0

        var matches: [OVSnapRecordLocator] = []

        for pageIdx in startPage..<Int(desc.pageCount) {
            if pageIdx > startPage && OVSnapFormat.compareTokens(fences[pageIdx], targetToken) > 0 {
                break
            }

            let reachedGreater: Bool = try withPage(sectionID: section.rawValue, pageIndex: UInt32(pageIdx)) { pageBuffer in
                try pageBuffer.withLiveBytes { raw in
                    guard raw.count % OVSnapFormat.blindIndexEntryBytes == 0 else {
                        throw SecurityBridgeError.invalidHandoffEnvelope
                    }
                    let count = raw.count / OVSnapFormat.blindIndexEntryBytes
                    guard count > 0 else { return false }

                    func tokenAt(_ idx: Int) -> Data {
                        let base = idx * OVSnapFormat.blindIndexEntryBytes
                        return Data(raw[base..<(base + OVSnapFormat.blindTokenBytes)])
                    }

                    // Binary search lowerBound for targetToken within this page.
                    var pLo = 0
                    var pHi = count
                    while pLo < pHi {
                        let mid = pLo + (pHi - pLo) / 2
                        if OVSnapFormat.compareTokens(tokenAt(mid), targetToken) < 0 {
                            pLo = mid + 1
                        } else {
                            pHi = mid
                        }
                    }

                    var scan = pLo
                    while scan < count {
                        let cmp = OVSnapFormat.compareTokens(tokenAt(scan), targetToken)
                        if cmp == 0 {
                            let base = scan * OVSnapFormat.blindIndexEntryBytes
                            let recordIndex = OVSnapFormat.readUInt32(raw, at: base + 16)
                            let metaPage = OVSnapFormat.readUInt16(raw, at: base + 20)
                            let metaSlot = OVSnapFormat.readUInt16(raw, at: base + 22)
                            let blobPage = OVSnapFormat.readUInt16(raw, at: base + 24)
                            let blobSlot = OVSnapFormat.readUInt16(raw, at: base + 26)
                            matches.append(
                                OVSnapRecordLocator(
                                    recordIndex: recordIndex,
                                    metaPage: metaPage,
                                    metaSlot: metaSlot,
                                    blobPage: blobPage,
                                    blobSlot: blobSlot
                                )
                            )
                            scan += 1
                        } else {
                            return true // encountered token > targetToken
                        }
                    }
                    return false
                }
            }

            if reachedGreater {
                break
            }
        }

        return matches
    }

    // MARK: - Direct Record Reads & Streaming

    /// Reads a single zero-secret display record from section `0x0020` using `locator`.
    public func displayRecord(at locator: OVSnapRecordLocator) throws -> OVSnapDisplayRecord {
        let slotData = try withPage(
            sectionID: OVSnapSectionID.displayMeta.rawValue,
            pageIndex: UInt32(locator.metaPage)
        ) { pageBuffer in
            try OVSnapFormat.extractSlot(at: locator.metaSlot, from: pageBuffer)
        }
        do {
            return try JSONDecoder().decode(OVSnapDisplayRecord.self, from: slotData)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    /// O(log N) display-record lookup by `cipherID` via `0x0010` -> `0x0020` (zero `0x0030` blob I/O).
    public func displayRecord(cipherID: String) throws -> OVSnapDisplayRecord? {
        let locators = try lookupBlindIndex(.cipherID, key: cipherID)
        for locator in locators {
            let record = try displayRecord(at: locator)
            if record.id == cipherID {
                return record
            }
        }
        return nil
    }

    /// Reads a single encrypted cipher blob from section `0x0030` using `locator`.
    public func blobRecord(at locator: OVSnapRecordLocator) throws -> AutoFillSnapshotCipher {
        let slotData = try withPage(
            sectionID: OVSnapSectionID.encryptedBlobs.rawValue,
            pageIndex: UInt32(locator.blobPage)
        ) { pageBuffer in
            try OVSnapFormat.extractSlot(at: locator.blobSlot, from: pageBuffer)
        }
        do {
            return try JSONDecoder().decode(AutoFillSnapshotCipher.self, from: slotData)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    /// O(log N) direct lookup of a full encrypted cipher record by `cipherID` (`0x0010` -> `0x0030`).
    public func cipher(id: String) throws -> AutoFillSnapshotCipher? {
        let locators = try lookupBlindIndex(.cipherID, key: id)
        for locator in locators {
            let cipher = try blobRecord(at: locator)
            if cipher.id == id {
                return cipher
            }
        }
        return nil
    }

    /// Streams compact zero-secret display-metadata pages (`0x0020`) for `category` (or all
    /// categories in bucket order when `category == nil`). Return `false` from `body` to stop early.
    public func streamDisplayPages(
        category: TextInsertableItemCategory? = nil,
        _ body: ([OVSnapDisplayRecord]) throws -> Bool
    ) throws {
        try requireOpen()
        guard let desc = directory.sections[OVSnapSectionID.displayMeta.rawValue],
              desc.pageCount > 0 else {
            return
        }

        let pageRanges: [Range<UInt32>]
        if let category {
            guard let range = metadataPage.categoryMetaPageRanges[category.rawValue],
                  range.pageCount > 0 else {
                return
            }
            let (end, overflow) = range.startPage.addingReportingOverflow(range.pageCount)
            guard !overflow, end <= desc.pageCount else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            pageRanges = [range.startPage..<end]
        } else {
            pageRanges = [0..<desc.pageCount]
        }

        let decoder = JSONDecoder()
        for range in pageRanges {
            for pageIndex in range {
                let slots = try withPage(
                    sectionID: OVSnapSectionID.displayMeta.rawValue,
                    pageIndex: pageIndex
                ) { pageBuffer in
                    try OVSnapFormat.extractAllSlots(from: pageBuffer)
                }
                var records: [OVSnapDisplayRecord] = []
                records.reserveCapacity(slots.count)
                for slot in slots {
                    do {
                        records.append(try decoder.decode(OVSnapDisplayRecord.self, from: slot))
                    } catch {
                        throw SecurityBridgeError.invalidHandoffEnvelope
                    }
                }
                let shouldContinue = try body(records)
                if !shouldContinue {
                    return
                }
            }
        }
    }

    /// Streams section `0x0015` special URI rules (`.regex` and unnormalizable `.startsWith`/`.exact`).
    /// Performs zero I/O when section `0x0015` has 0 pages.
    public func streamSpecialURIRules(
        _ body: ([OVSnapSpecialURIRule]) throws -> Bool
    ) throws {
        try requireOpen()
        guard let desc = directory.sections[OVSnapSectionID.specialURIRules.rawValue],
              desc.pageCount > 0 else {
            return
        }

        let decoder = JSONDecoder()
        for pageIndex in 0..<desc.pageCount {
            let rules: [OVSnapSpecialURIRule] = try withPage(
                sectionID: OVSnapSectionID.specialURIRules.rawValue,
                pageIndex: pageIndex
            ) { pageBuffer in
                try pageBuffer.withLiveBytes { raw in
                    do {
                        return try decoder.decode([OVSnapSpecialURIRule].self, from: Data(raw))
                    } catch {
                        throw SecurityBridgeError.invalidHandoffEnvelope
                    }
                }
            }
            let shouldContinue = try body(rules)
            if !shouldContinue {
                return
            }
        }
    }

    /// Returns active login display records ordered by `recentLoginLocators` first, then the
    /// start of the `.login` display bucket (already sorted `revisionDate DESC, id ASC`) up to `limit`.
    public func recentLoginDisplayRecords(limit: Int) throws -> [OVSnapDisplayRecord] {
        try requireOpen()
        guard limit > 0 else { return [] }

        var results: [OVSnapDisplayRecord] = []
        var seen = Set<String>()
        results.reserveCapacity(min(limit, cipherCount))

        for locator in metadataPage.recentLoginLocators {
            if results.count >= limit { break }
            let record = try displayRecord(at: locator)
            if record.type == CipherType.login.rawValue, seen.insert(record.id).inserted {
                results.append(record)
            }
        }

        if results.count < limit {
            try streamDisplayPages(category: .login) { pageRecords in
                for record in pageRecords {
                    if results.count >= limit { return false }
                    if seen.insert(record.id).inserted {
                        results.append(record)
                    }
                }
                return results.count < limit
            }
        }

        return results
    }

    /// Returns active login cipher blobs ordered by `recentCipherIDs` first, then remaining active
    /// logins sorted by `revisionDate DESC, id ASC` up to `limit`.
    public func recentLoginCiphers(limit: Int) throws -> [AutoFillSnapshotCipher] {
        let displayRecords = try recentLoginDisplayRecords(limit: limit)
        var ciphers: [AutoFillSnapshotCipher] = []
        ciphers.reserveCapacity(displayRecords.count)
        for record in displayRecords {
            ciphers.append(try blobRecord(at: record.locator))
        }
        return ciphers
    }

    /// Streams all encrypted-blob pages (`0x0030`) and returns all active snapshot ciphers.
    public func allCiphers() throws -> [AutoFillSnapshotCipher] {
        try requireOpen()
        guard let desc = directory.sections[OVSnapSectionID.encryptedBlobs.rawValue],
              desc.pageCount > 0 else {
            return []
        }

        let decoder = JSONDecoder()
        var results: [AutoFillSnapshotCipher] = []
        results.reserveCapacity(cipherCount)
        for pageIndex in 0..<desc.pageCount {
            let slots = try withPage(
                sectionID: OVSnapSectionID.encryptedBlobs.rawValue,
                pageIndex: pageIndex
            ) { pageBuffer in
                try OVSnapFormat.extractAllSlots(from: pageBuffer)
            }
            for slot in slots {
                do {
                    results.append(try decoder.decode(AutoFillSnapshotCipher.self, from: slot))
                } catch {
                    throw SecurityBridgeError.invalidHandoffEnvelope
                }
            }
        }
        return results
    }

    // MARK: - Bounded 4-Page LRU Cache & `pread`

    private func requireOpen() throws {
        try state.withLock { s in
            guard !s.isClosed, s.fd >= 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
        }
    }

    private func beginActiveRead() throws -> Int32 {
        try state.withLock { s in
            guard !s.isClosed, s.fd >= 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
            s.activeReads += 1
            return s.fd
        }
    }

    private func finishActiveRead() {
        let cleanup: (
            fdToClose: Int32,
            shouldEraseKeys: Bool,
            buffersToErase: [ErasableBuffer]
        ) = state.withLock { s in
            precondition(s.activeReads > 0)
            s.activeReads -= 1
            if s.isClosed && s.activeReads == 0 {
                let toErase = s.lruPages.map(\.buffer)
                s.lruPages.removeAll(keepingCapacity: false)
                let fdToClose = s.fd
                s.fd = -1
                let shouldEraseKeys: Bool
                if !s.didEraseKeys {
                    s.didEraseKeys = true
                    shouldEraseKeys = true
                } else {
                    shouldEraseKeys = false
                }
                return (fdToClose, shouldEraseKeys, toErase)
            }
            return (-1, false, [])
        }
        for buffer in cleanup.buffersToErase {
            buffer.erase()
        }
        if cleanup.fdToClose >= 0 {
            _ = Darwin.close(cleanup.fdToClose)
        }
        if cleanup.shouldEraseKeys {
            keys.erase()
        }
    }

    private func withPage<R>(
        sectionID: UInt16,
        pageIndex: UInt32,
        _ body: (ErasableBuffer) throws -> R
    ) throws -> R {
        guard let desc = directory.sections[sectionID],
              pageIndex < desc.pageCount else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let cacheKey = PageCacheKey(sectionID: sectionID, pageIndex: pageIndex)

        // Atomically check open state, increment `activeReads`, and probe the LRU cache.
        let (cachedBuffer, fd): (ErasableBuffer?, Int32) = try state.withLock { s in
            guard !s.isClosed, s.fd >= 0 else {
                throw SecurityBridgeError.storageUnavailable
            }
            s.activeReads += 1
            if let hitIdx = s.lruPages.firstIndex(where: { $0.key == cacheKey }) {
                let hit = s.lruPages.remove(at: hitIdx)
                s.lruPages.append(hit)
                return (hit.buffer, s.fd)
            }
            return (nil, s.fd)
        }
        defer { finishActiveRead() }

        if let cachedBuffer {
            return try body(cachedBuffer)
        }

        let startRel = UInt64(desc.relativePageOffsets[Int(pageIndex)])
        let endRel = UInt64(desc.relativePageOffsets[Int(pageIndex) + 1])
        let byteLen = Int(endRel - startRel)
        guard byteLen > OVSnapFormat.gcmTagBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let absOffset = desc.fileOffset + startRel
        let plaintextLen = UInt32(byteLen - OVSnapFormat.gcmTagBytes)

        let rawCiphertext = try OVSnapFormat.preadExact(fd: fd, offset: absOffset, length: byteLen)
        let aad = OVSnapFormat.makePageAAD(
            generation: generation,
            accountTag: accountTag,
            sectionID: sectionID,
            pageIndex: pageIndex,
            pageCount: desc.pageCount,
            plaintextLen: plaintextLen
        )
        var plaintext = try OVSnapFormat.openPage(
            rawCiphertext,
            fileEncKey: keys.fileEncKey,
            nonceBase12: keys.nonceBase12,
            sectionID: sectionID,
            pageIndex: pageIndex,
            aad: aad
        )
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let pageBuffer = ErasableBuffer(copying: plaintext)

        // Evicted LRU entries are returned and released outside the lock without calling `.erase()`
        // so concurrent readers holding a reference finish safely; `ErasableBuffer.deinit` wipes them.
        let (resolvedBuffer, evicted): (ErasableBuffer, [(key: PageCacheKey, buffer: ErasableBuffer)]) = try state.withLock { s in
            guard !s.isClosed, s.fd >= 0 else {
                pageBuffer.erase()
                throw SecurityBridgeError.storageUnavailable
            }
            s.physicalPreadCount += 1
            if let existingIdx = s.lruPages.firstIndex(where: { $0.key == cacheKey }) {
                let existing = s.lruPages.remove(at: existingIdx)
                s.lruPages.append(existing)
                pageBuffer.erase()
                return (existing.buffer, [])
            }
            var popped: [(key: PageCacheKey, buffer: ErasableBuffer)] = []
            while s.lruPages.count >= OVSnapFormat.maxCachedPages {
                popped.append(s.lruPages.removeFirst())
            }
            s.lruPages.append((key: cacheKey, buffer: pageBuffer))
            return (pageBuffer, popped)
        }
        _ = evicted
        return try body(resolvedBuffer)
    }
}

// MARK: - Atomic `.ovsnap` v5 Snapshot Store

/// Manages atomic publishing and `pread` random-access reading of paged, blind-indexed
/// `.ovsnap` v5 snapshots inside `<directoryURL>/<accountTag>/snapshot.ovsnap`, with optional
/// Keychain-backed monotonic anti-rollback generation enforcement.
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

    /// Host convenience overload: derives the account's snapshot key from `keyring`, extracts
    /// zero-secret display metadata & blind index keys while `keyring` is unlocked, and atomically
    /// publishes a `.ovsnap` v5 snapshot.
    @discardableResult
    public func publish(
        _ input: AutoFillSnapshotBuildInput,
        keyring: VaultKeyring
    ) async throws -> UInt64 {
        let snapshotKey = try await keyring.deriveAutoFillSnapshotKey(accountID: input.accountID)
        defer { snapshotKey.erase() }
        return try await publish(input, snapshotKey: snapshotKey, keyring: keyring)
    }

    /// Atomically encrypts, writes, `fsync`s, and swaps `snapshot.ovsnap` (v5) for `input.accountID`.
    /// When `keyring` is provided (host publish), extracts zero-secret display metadata (`0x0020`),
    /// domain/host/RPID/credID blind indexes (`0x0011`..`0x0014`), and special URI rules (`0x0015`).
    @discardableResult
    public func publish(
        _ input: AutoFillSnapshotBuildInput,
        snapshotKey: ErasableBuffer,
        keyring: VaultKeyring? = nil
    ) async throws -> UInt64 {
        guard !input.accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let tagHex = OVSnapFormat.accountTagHex(for: input.accountID)
        let tagBytes = OVSnapFormat.accountTagBytes(for: input.accountID)
        let accountDir = try prepareAccountDirectory(accountTagHex: tagHex)
        let snapshotURL = accountDir.appendingPathComponent(Self.snapshotFileName, isDirectory: false)

        // Sweep stale orphan `.tmp` files left by any crashed prior host publish.
        DurableAtomicFileIO.sweepStaleTempFiles(in: accountDir, olderThan: 60)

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
        let derivedKeys = try OVSnapFormat.deriveKeys(
            from: snapshotKey,
            fileSalt: fileSalt,
            accountTag: tagBytes,
            generation: nextGeneration
        )
        defer { derivedKeys.erase() }

        // 1. Filter eligible ciphers (strictly excluding SSH keys) and order by category bucket
        //    `[.login, .card, .identity, .secureNote]`, then `revisionDate DESC, id ASC`.
        let sortedCiphers = input.ciphers
            .filter { OVSnapFormat.categoryBucketOrder(for: $0.type) != nil }
            .sorted { lhs, rhs in
                let lb = OVSnapFormat.categoryBucketOrder(for: lhs.type) ?? Int.max
                let rb = OVSnapFormat.categoryBucketOrder(for: rhs.type) ?? Int.max
                if lb != rb { return lb < rb }
                if lhs.revisionDate != rhs.revisionDate { return lhs.revisionDate > rhs.revisionDate }
                return lhs.id < rhs.id
            }

        guard sortedCiphers.count <= Int(UInt32.max) else {
            throw SecurityBridgeError.storageUnavailable
        }
        guard sortedCiphers.allSatisfy({ $0.accountID == input.accountID }) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let encoder = JSONEncoder()

        // 2. Pack `0x0030` encrypted-blob pages (64 KiB target; oversized >64 KiB up to 2 MiB standalone).
        var blobPagePayloads: [Data] = []
        var blobLocations: [(page: UInt16, slot: UInt16)] = []
        blobLocations.reserveCapacity(sortedCiphers.count)

        var currentBlobSlots: [Data] = []
        var currentBlobBytes = 6 // 2B slotCount + 4B initial offset

        func flushBlobPage() throws {
            guard !currentBlobSlots.isEmpty else { return }
            blobPagePayloads.append(try OVSnapFormat.encodeSlottedPage(currentBlobSlots))
            currentBlobSlots.removeAll(keepingCapacity: true)
            currentBlobBytes = 6
        }

        for cipher in sortedCiphers {
            let encodedCipher = try encoder.encode(cipher)
            guard encodedCipher.count <= OVSnapFormat.maxSingleCipherBlobBytes else {
                throw SecurityBridgeError.storageUnavailable
            }
            let slotOverhead = encodedCipher.count + 4
            if encodedCipher.count > Int(OVSnapFormat.blobPageSize) {
                try flushBlobPage()
                guard blobPagePayloads.count <= Int(UInt16.max) else {
                    throw SecurityBridgeError.storageUnavailable
                }
                let pageIdx = UInt16(blobPagePayloads.count)
                blobLocations.append((page: pageIdx, slot: 0))
                blobPagePayloads.append(try OVSnapFormat.encodeSlottedPage([encodedCipher]))
            } else {
                if !currentBlobSlots.isEmpty
                    && (currentBlobBytes + slotOverhead > Int(OVSnapFormat.blobPageSize)
                        || currentBlobSlots.count >= Int(UInt16.max)) {
                    try flushBlobPage()
                }
                guard blobPagePayloads.count <= Int(UInt16.max),
                      currentBlobSlots.count <= Int(UInt16.max) else {
                    throw SecurityBridgeError.storageUnavailable
                }
                let pageIdx = UInt16(blobPagePayloads.count)
                let slotIdx = UInt16(currentBlobSlots.count)
                blobLocations.append((page: pageIdx, slot: slotIdx))
                currentBlobSlots.append(encodedCipher)
                currentBlobBytes += slotOverhead
            }
        }
        try flushBlobPage()

        // 3. Extract zero-secret display metadata and pack `0x0020` pages by category bucket (32 KiB target).
        var metaPagePayloads: [Data] = []
        var categoryRanges: [String: OVSnapCategoryPageRange] = [:]
        var locatorsByIndex: [OVSnapRecordLocator] = []
        locatorsByIndex.reserveCapacity(sortedCiphers.count)
        var locatorByLoginCipherID: [String: OVSnapRecordLocator] = [:]

        var cipherIDEntries: [BlindIndexEntry] = []
        var baseDomainEntries: [BlindIndexEntry] = []
        var hostEntries: [BlindIndexEntry] = []
        var rpIDEntries: [BlindIndexEntry] = []
        var credIDEntries: [BlindIndexEntry] = []
        var specialURIRules: [OVSnapSpecialURIRule] = []

        cipherIDEntries.reserveCapacity(sortedCiphers.count)

        var currentMetaSlots: [Data] = []
        var currentMetaBytes = 6
        var activeCategory: TextInsertableItemCategory?
        var activeCategoryStartPage: UInt32 = 0
        var activeCategoryRecordCount: UInt32 = 0

        func flushMetaPage() throws {
            guard !currentMetaSlots.isEmpty else { return }
            metaPagePayloads.append(try OVSnapFormat.encodeSlottedPage(currentMetaSlots))
            currentMetaSlots.removeAll(keepingCapacity: true)
            currentMetaBytes = 6
        }

        func finishActiveCategory() throws {
            try flushMetaPage()
            if let cat = activeCategory {
                let pageCount = UInt32(metaPagePayloads.count) - activeCategoryStartPage
                categoryRanges[cat.rawValue] = OVSnapCategoryPageRange(
                    startPage: activeCategoryStartPage,
                    pageCount: pageCount,
                    recordCount: activeCategoryRecordCount
                )
            }
            activeCategory = nil
            activeCategoryRecordCount = 0
        }

        for (idx, cipher) in sortedCiphers.enumerated() {
            guard let cat = OVSnapFormat.category(for: cipher.type) else { continue }
            if activeCategory != cat {
                try finishActiveCategory()
                activeCategory = cat
                activeCategoryStartPage = UInt32(metaPagePayloads.count)
                activeCategoryRecordCount = 0
            }

            let recordIndex = UInt32(idx)
            let blobLoc = blobLocations[idx]
            let extracted = await Self.extractDisplayRecord(
                from: cipher,
                accountID: input.accountID,
                recordIndex: recordIndex,
                blobPage: blobLoc.page,
                blobSlot: blobLoc.slot,
                keyring: keyring
            )
            let encodedDisplay = try encoder.encode(extracted)
            guard encodedDisplay.count <= OVSnapFormat.maxSingleCipherBlobBytes else {
                throw SecurityBridgeError.storageUnavailable
            }

            let slotOverhead = encodedDisplay.count + 4
            if !currentMetaSlots.isEmpty
                && (currentMetaBytes + slotOverhead > Int(OVSnapFormat.metaPageSize)
                    || currentMetaSlots.count >= Int(UInt16.max)) {
                try flushMetaPage()
            }
            guard metaPagePayloads.count <= Int(UInt16.max),
                  currentMetaSlots.count <= Int(UInt16.max) else {
                throw SecurityBridgeError.storageUnavailable
            }

            let metaPage = UInt16(metaPagePayloads.count)
            let metaSlot = UInt16(currentMetaSlots.count)
            currentMetaSlots.append(encodedDisplay)
            currentMetaBytes += slotOverhead
            activeCategoryRecordCount += 1

            let locator = OVSnapRecordLocator(
                recordIndex: recordIndex,
                metaPage: metaPage,
                metaSlot: metaSlot,
                blobPage: blobLoc.page,
                blobSlot: blobLoc.slot
            )
            locatorsByIndex.append(locator)

            if cat == .login {
                locatorByLoginCipherID[cipher.id] = locator
            }

            // Always populate `0x0010` idx_cipher_id for every active cipher.
            let cidToken = try OVSnapFormat.blindToken(
                section: .cipherID,
                keyBytes: Data(cipher.id.utf8),
                blindIndexKey: derivedKeys.blindIndexKey
            )
            cipherIDEntries.append(BlindIndexEntry(token: cidToken, locator: locator))

            if cat == .login {
                for uri in extracted.uris {
                    let matchType = uri.matchType.flatMap(UriMatchType.init(rawValue:)) ?? .domain
                    switch matchType {
                    case .never:
                        continue
                    case .domain:
                        if let reg = uri.registrableDomain {
                            let tok = try OVSnapFormat.blindToken(
                                section: .baseDomain,
                                keyBytes: Data(reg.utf8),
                                blindIndexKey: derivedKeys.blindIndexKey
                            )
                            baseDomainEntries.append(BlindIndexEntry(token: tok, locator: locator))
                        }
                        if let host = uri.host {
                            let tok = try OVSnapFormat.blindToken(
                                section: .host,
                                keyBytes: Data(host.utf8),
                                blindIndexKey: derivedKeys.blindIndexKey
                            )
                            hostEntries.append(BlindIndexEntry(token: tok, locator: locator))
                        }
                    case .host:
                        if let host = uri.host {
                            let tok = try OVSnapFormat.blindToken(
                                section: .host,
                                keyBytes: Data(host.utf8),
                                blindIndexKey: derivedKeys.blindIndexKey
                            )
                            hostEntries.append(BlindIndexEntry(token: tok, locator: locator))
                        }
                    case .startsWith, .exact:
                        if let host = uri.host {
                            let tok = try OVSnapFormat.blindToken(
                                section: .host,
                                keyBytes: Data(host.utf8),
                                blindIndexKey: derivedKeys.blindIndexKey
                            )
                            hostEntries.append(BlindIndexEntry(token: tok, locator: locator))
                        } else {
                            specialURIRules.append(
                                OVSnapSpecialURIRule(
                                    locator: locator,
                                    rawURI: uri.rawURI,
                                    matchType: matchType.rawValue
                                )
                            )
                        }
                    case .regex:
                        specialURIRules.append(
                            OVSnapSpecialURIRule(
                                locator: locator,
                                rawURI: uri.rawURI,
                                matchType: matchType.rawValue
                            )
                        )
                    }
                }

                for pk in extracted.passkeys {
                    let rpTok = try OVSnapFormat.blindToken(
                        section: .rpID,
                        keyBytes: Data(pk.rpID.utf8),
                        blindIndexKey: derivedKeys.blindIndexKey
                    )
                    rpIDEntries.append(BlindIndexEntry(token: rpTok, locator: locator))

                    let credTok = try OVSnapFormat.blindToken(
                        section: .credentialID,
                        keyBytes: pk.credentialID,
                        blindIndexKey: derivedKeys.blindIndexKey
                    )
                    credIDEntries.append(BlindIndexEntry(token: credTok, locator: locator))
                }
            }
        }
        try finishActiveCategory()

        // 4. Build `0x0001` metadata page.
        let recentCipherIDs = Array(input.recentCipherIDs.prefix(100))
        var recentLoginLocators: [OVSnapRecordLocator] = []
        var seenRecents = Set<String>()
        for recentID in recentCipherIDs {
            if seenRecents.insert(recentID).inserted,
               let locator = locatorByLoginCipherID[recentID] {
                recentLoginLocators.append(locator)
            }
        }

        let metadata = AutoFillSnapshotMetadata(
            accountID: input.accountID,
            generation: nextGeneration,
            encPrivateKey: input.encPrivateKey,
            organizations: input.organizations,
            equivalentDomains: input.equivalentDomains,
            recentCipherIDs: recentCipherIDs,
            publishedAtEpochSeconds: Int64(input.publishedAt.timeIntervalSince1970)
        )
        let metadataPage = OVSnapMetadataPage(
            metadata: metadata,
            recentLoginLocators: recentLoginLocators,
            categoryMetaPageRanges: categoryRanges
        )
        var metadataPages = [try encoder.encode(metadataPage)]

        // 5. Pack blind index pages (`0x0010`..`0x0014`) and special URI rules (`0x0015`).
        var packedCipherID = Self.packBlindIndexPages(cipherIDEntries)
        var packedBaseDomain = Self.packBlindIndexPages(baseDomainEntries)
        var packedHost = Self.packBlindIndexPages(hostEntries)
        var packedRPID = Self.packBlindIndexPages(rpIDEntries)
        var packedCredID = Self.packBlindIndexPages(credIDEntries)
        var packedSpecialRules = try Self.packSpecialURIRulePages(specialURIRules, encoder: encoder)

        // 6. Encrypt all non-directory sections and record their encrypted pages + relative offsets.
        struct BuiltSection {
            let sectionID: UInt16
            let entryCount: UInt32
            let encryptedData: Data
            let relativePageOffsets: [UInt32]
            let fenceKeys: [Data]
        }

        func encryptSection(
            _ sectionID: OVSnapSectionID,
            plainPages: inout [Data],
            entryCount: UInt32,
            fenceKeys: [Data] = []
        ) throws -> BuiltSection {
            defer {
                for idx in plainPages.indices {
                    plainPages[idx].withUnsafeMutableBytes(SecureBytes.erase)
                }
                plainPages.removeAll(keepingCapacity: false)
            }

            let pageCount = UInt32(plainPages.count)
            var encryptedData = Data()
            var relOffsets: [UInt32] = [0]
            relOffsets.reserveCapacity(plainPages.count + 1)

            for idx in plainPages.indices {
                let aad = OVSnapFormat.makePageAAD(
                    generation: nextGeneration,
                    accountTag: tagBytes,
                    sectionID: sectionID.rawValue,
                    pageIndex: UInt32(idx),
                    pageCount: pageCount,
                    plaintextLen: UInt32(plainPages[idx].count)
                )
                let sealed = try OVSnapFormat.sealPage(
                    plainPages[idx],
                    fileEncKey: derivedKeys.fileEncKey,
                    nonceBase12: derivedKeys.nonceBase12,
                    sectionID: sectionID.rawValue,
                    pageIndex: UInt32(idx),
                    aad: aad
                )
                plainPages[idx].withUnsafeMutableBytes(SecureBytes.erase)
                encryptedData.append(sealed)
                guard encryptedData.count <= Int(UInt32.max) else {
                    throw SecurityBridgeError.storageUnavailable
                }
                relOffsets.append(UInt32(encryptedData.count))
            }

            return BuiltSection(
                sectionID: sectionID.rawValue,
                entryCount: entryCount,
                encryptedData: encryptedData,
                relativePageOffsets: relOffsets,
                fenceKeys: fenceKeys
            )
        }

        let builtSections: [BuiltSection] = [
            try encryptSection(.metadata, plainPages: &metadataPages, entryCount: 1),
            try encryptSection(.idxCipherID, plainPages: &packedCipherID.pages, entryCount: packedCipherID.entryCount, fenceKeys: packedCipherID.fenceKeys),
            try encryptSection(.idxBaseDomain, plainPages: &packedBaseDomain.pages, entryCount: packedBaseDomain.entryCount, fenceKeys: packedBaseDomain.fenceKeys),
            try encryptSection(.idxHost, plainPages: &packedHost.pages, entryCount: packedHost.entryCount, fenceKeys: packedHost.fenceKeys),
            try encryptSection(.idxRPID, plainPages: &packedRPID.pages, entryCount: packedRPID.entryCount, fenceKeys: packedRPID.fenceKeys),
            try encryptSection(.idxCredID, plainPages: &packedCredID.pages, entryCount: packedCredID.entryCount, fenceKeys: packedCredID.fenceKeys),
            try encryptSection(.specialURIRules, plainPages: &packedSpecialRules, entryCount: UInt32(specialURIRules.count)),
            try encryptSection(.displayMeta, plainPages: &metaPagePayloads, entryCount: UInt32(sortedCiphers.count)),
            try encryptSection(.encryptedBlobs, plainPages: &blobPagePayloads, entryCount: UInt32(sortedCiphers.count)),
        ]

        // 7. Compute exact fixed-width directory plaintext size, section offsets, and totalFileBytes.
        let orderedSectionIDs = builtSections.map(\.sectionID)
        var placeholderDescriptors: [UInt16: OVSnapSectionDescriptor] = [:]
        for sec in builtSections {
            placeholderDescriptors[sec.sectionID] = OVSnapSectionDescriptor(
                sectionID: sec.sectionID,
                flags: 0,
                fileOffset: 0,
                byteLength: UInt64(sec.encryptedData.count),
                pageCount: UInt32(sec.relativePageOffsets.count - 1),
                entryCount: sec.entryCount,
                relativePageOffsets: sec.relativePageOffsets,
                fenceKeys: sec.fenceKeys
            )
        }
        let placeholderDir = OVSnapDirectory(
            totalFileBytes: 0,
            cipherCount: UInt32(sortedCiphers.count),
            metaPageSize: OVSnapFormat.metaPageSize,
            blobPageSize: OVSnapFormat.blobPageSize,
            sections: placeholderDescriptors
        )
        let dirPlaintextLen = OVSnapFormat.encodeDirectory(placeholderDir, orderedSectionIDs: orderedSectionIDs).count
        let dirCiphertextLen = dirPlaintextLen + OVSnapFormat.gcmTagBytes
        guard dirCiphertextLen > OVSnapFormat.gcmTagBytes,
              dirCiphertextLen <= OVSnapFormat.maxDirectoryCiphertextBytes else {
            throw SecurityBridgeError.storageUnavailable
        }

        var fileCursor = UInt64(OVSnapFormat.prefixBytes + dirCiphertextLen)
        var finalDescriptors: [UInt16: OVSnapSectionDescriptor] = [:]
        for sec in builtSections {
            let byteLen = UInt64(sec.encryptedData.count)
            finalDescriptors[sec.sectionID] = OVSnapSectionDescriptor(
                sectionID: sec.sectionID,
                flags: 0,
                fileOffset: fileCursor,
                byteLength: byteLen,
                pageCount: UInt32(sec.relativePageOffsets.count - 1),
                entryCount: sec.entryCount,
                relativePageOffsets: sec.relativePageOffsets,
                fenceKeys: sec.fenceKeys
            )
            fileCursor += byteLen
        }
        let totalFileBytes = fileCursor
        guard totalFileBytes <= UInt64(OVSnapFormat.maxSnapshotBytes) else {
            throw SecurityBridgeError.storageUnavailable
        }

        let finalDir = OVSnapDirectory(
            totalFileBytes: totalFileBytes,
            cipherCount: UInt32(sortedCiphers.count),
            metaPageSize: OVSnapFormat.metaPageSize,
            blobPageSize: OVSnapFormat.blobPageSize,
            sections: finalDescriptors
        )
        var dirPlaintext = OVSnapFormat.encodeDirectory(finalDir, orderedSectionIDs: orderedSectionIDs)
        defer { dirPlaintext.withUnsafeMutableBytes(SecureBytes.erase) }
        precondition(dirPlaintext.count == dirPlaintextLen)

        // 8. Build 68-byte prefix (`header64 || le32(dirCiphertextLen)`) and seal directory (`0x0000`).
        var prefix68 = Data()
        prefix68.reserveCapacity(OVSnapFormat.prefixBytes)
        prefix68.append(contentsOf: OVSnapFormat.magicBytes)
        OVSnapFormat.appendLE(OVSnapFormat.version, to: &prefix68)
        OVSnapFormat.appendLE(OVSnapFormat.flags, to: &prefix68)
        OVSnapFormat.appendLE(nextGeneration, to: &prefix68)
        prefix68.append(tagBytes)
        prefix68.append(fileSalt)
        OVSnapFormat.appendLE(UInt32(dirCiphertextLen), to: &prefix68)
        precondition(prefix68.count == OVSnapFormat.prefixBytes)

        let sealedDirectory = try OVSnapFormat.sealPage(
            dirPlaintext,
            fileEncKey: derivedKeys.fileEncKey,
            nonceBase12: derivedKeys.nonceBase12,
            sectionID: OVSnapSectionID.directory.rawValue,
            pageIndex: 0,
            aad: prefix68
        )
        precondition(sealedDirectory.count == dirCiphertextLen)

        var output = Data()
        output.reserveCapacity(Int(totalFileBytes))
        output.append(prefix68)
        output.append(sealedDirectory)
        for sec in builtSections {
            output.append(sec.encryptedData)
        }
        precondition(UInt64(output.count) == totalFileBytes)

        try DurableAtomicFileIO.writeAtomically(
            output,
            to: snapshotURL,
            in: accountDir,
            exclusive: false
        )

        if let watermarkStore {
            try await watermarkStore.advanceMinimumGeneration(nextGeneration, for: input.accountID)
        }
        return nextGeneration
    }

    /// Opens and authenticates `snapshot.ovsnap` strictly `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`,
    /// failing closed with `SecurityBridgeError.unsupportedSnapshotVersion` on `version != 5`,
    /// enforcing Keychain monotonic anti-rollback generation verification, and authenticating
    /// both the Section Directory (`0x0000`) and Metadata (`0x0001`) pages before returning a
    /// random-access `pread`-backed `AutoFillSnapshotReader`.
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
        guard !DurableAtomicFileIO.isSymlink(accountDir),
              !DurableAtomicFileIO.isSymlink(snapshotURL) else {
            throw SecurityBridgeError.notFound
        }

        let fd = Darwin.open(snapshotURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        if fd < 0 {
            if errno == ENOENT || errno == ELOOP {
                throw SecurityBridgeError.notFound
            }
            throw SecurityBridgeError.storageUnavailable
        }

        var transferFD = false
        defer {
            if !transferFD {
                _ = Darwin.close(fd)
            }
        }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= Int64(OVSnapFormat.prefixBytes + OVSnapFormat.gcmTagBytes + 1),
              st.st_size <= Int64(OVSnapFormat.maxSnapshotBytes) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let actualFileBytes = UInt64(st.st_size)

        let prefix68 = try OVSnapFormat.preadExact(fd: fd, offset: 0, length: OVSnapFormat.prefixBytes)
        guard OVSnapFormat.readUInt32(prefix68, at: 0) == OVSnapFormat.magic else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let fileVersion = OVSnapFormat.readUInt16(prefix68, at: 4)
        guard fileVersion == OVSnapFormat.version else {
            throw SecurityBridgeError.unsupportedSnapshotVersion
        }
        guard OVSnapFormat.readUInt16(prefix68, at: 6) == OVSnapFormat.flags else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let generation = OVSnapFormat.readUInt64(prefix68, at: 8)
        let fileTag = prefix68.subdata(in: 16..<32)
        guard generation > 0, fileTag == expectedTag else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let dirCiphertextLen = Int(OVSnapFormat.readUInt32(prefix68, at: 64))
        guard dirCiphertextLen > OVSnapFormat.gcmTagBytes,
              dirCiphertextLen <= OVSnapFormat.maxDirectoryCiphertextBytes,
              UInt64(OVSnapFormat.prefixBytes + dirCiphertextLen) <= actualFileBytes else {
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

        let fileSalt = prefix68.subdata(in: 32..<OVSnapFormat.headerBytes)
        let derivedKeys = try OVSnapFormat.deriveKeys(
            from: snapshotKey,
            fileSalt: fileSalt,
            accountTag: expectedTag,
            generation: generation
        )
        var transferKeys = false
        defer {
            if !transferKeys {
                derivedKeys.erase()
            }
        }

        // Authenticate and decode Section Directory (`0x0000`).
        let dirCiphertext = try OVSnapFormat.preadExact(
            fd: fd,
            offset: UInt64(OVSnapFormat.prefixBytes),
            length: dirCiphertextLen
        )
        var dirPlaintext = try OVSnapFormat.openPage(
            dirCiphertext,
            fileEncKey: derivedKeys.fileEncKey,
            nonceBase12: derivedKeys.nonceBase12,
            sectionID: OVSnapSectionID.directory.rawValue,
            pageIndex: 0,
            aad: prefix68
        )
        defer { dirPlaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let directory = try OVSnapFormat.decodeDirectory(
            dirPlaintext,
            expectedTotalFileBytes: actualFileBytes,
            sectionsStartOffset: UInt64(OVSnapFormat.prefixBytes + dirCiphertextLen)
        )

        // Authenticate and decode Metadata page (`0x0001`, page 0).
        guard let metaDesc = directory.sections[OVSnapSectionID.metadata.rawValue],
              metaDesc.pageCount == 1 else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let metaByteLen = Int(metaDesc.relativePageOffsets[1])
        let metaCiphertext = try OVSnapFormat.preadExact(
            fd: fd,
            offset: metaDesc.fileOffset,
            length: metaByteLen
        )
        let metaAAD = OVSnapFormat.makePageAAD(
            generation: generation,
            accountTag: expectedTag,
            sectionID: OVSnapSectionID.metadata.rawValue,
            pageIndex: 0,
            pageCount: 1,
            plaintextLen: UInt32(metaByteLen - OVSnapFormat.gcmTagBytes)
        )
        var metaPlaintext = try OVSnapFormat.openPage(
            metaCiphertext,
            fileEncKey: derivedKeys.fileEncKey,
            nonceBase12: derivedKeys.nonceBase12,
            sectionID: OVSnapSectionID.metadata.rawValue,
            pageIndex: 0,
            aad: metaAAD
        )
        defer { metaPlaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let metadataPage: OVSnapMetadataPage
        do {
            metadataPage = try JSONDecoder().decode(OVSnapMetadataPage.self, from: metaPlaintext)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard metadataPage.metadata.accountID == accountID,
              metadataPage.metadata.generation == generation else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let reader = AutoFillSnapshotReader(
            fd: fd,
            accountTag: expectedTag,
            keys: derivedKeys,
            directory: directory,
            metadataPage: metadataPage
        )
        transferFD = true
        transferKeys = true
        return reader
    }

    /// Returns `true` if a `snapshot.ovsnap` regular file currently exists for `accountID`.
    public func hasSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        let snapshotURL = accountDir.appendingPathComponent(Self.snapshotFileName, isDirectory: false)
        return !DurableAtomicFileIO.isSymlink(accountDir) && DurableAtomicFileIO.isRegularFile(snapshotURL)
    }

    /// Returns `true` ONLY if a `snapshot.ovsnap` regular file exists for `accountID` AND its
    /// unencrypted header matches `.ovsnap` v5 (`magic == "OVSN"`, `version == 5`, `flags == 0`,
    /// `generation > 0`, and matching `accountTag`).
    public func hasCurrentVersionSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let expectedTag = OVSnapFormat.accountTagBytes(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        let snapshotURL = accountDir.appendingPathComponent(Self.snapshotFileName, isDirectory: false)
        guard !DurableAtomicFileIO.isSymlink(accountDir),
              !DurableAtomicFileIO.isSymlink(snapshotURL) else {
            return false
        }
        let fd = Darwin.open(snapshotURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return false }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= Int64(OVSnapFormat.prefixBytes + OVSnapFormat.gcmTagBytes + 1) else {
            return false
        }

        guard let header = try? OVSnapFormat.preadExact(fd: fd, offset: 0, length: 32),
              OVSnapFormat.readUInt32(header, at: 0) == OVSnapFormat.magic,
              OVSnapFormat.readUInt16(header, at: 4) == OVSnapFormat.version,
              OVSnapFormat.readUInt16(header, at: 6) == OVSnapFormat.flags,
              OVSnapFormat.readUInt64(header, at: 8) > 0,
              header.subdata(in: 16..<32) == expectedTag else {
            return false
        }
        return true
    }

    /// Removes the snapshot file, directory, and anti-rollback watermark for `accountID`.
    public func deleteSnapshot(accountID: String) async {
        guard !accountID.isEmpty else { return }
        let tagHex = OVSnapFormat.accountTagHex(for: accountID)
        let accountDir = directoryURL.appendingPathComponent(tagHex, isDirectory: true)
        if !DurableAtomicFileIO.isSymlink(accountDir) {
            try? FileManager.default.removeItem(at: accountDir)
        }
        await watermarkStore?.clear(accountID: accountID)
    }

    // MARK: - Private Builders & Filesystem Helpers

    /// Reads prior `generation` from a v4 or v5 header so the first v5 publish advances monotonically.
    private func readExistingGeneration(at snapshotURL: URL, expectedAccountTag: Data) -> UInt64 {
        guard !DurableAtomicFileIO.isSymlink(snapshotURL) else { return 0 }
        let fd = Darwin.open(snapshotURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return 0 }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= 32 else {
            return 0
        }

        guard let header = try? OVSnapFormat.preadExact(fd: fd, offset: 0, length: 32) else {
            return 0
        }
        let version = OVSnapFormat.readUInt16(header, at: 4)
        guard OVSnapFormat.readUInt32(header, at: 0) == OVSnapFormat.magic,
              (version == OVSnapFormat.version || version == OVSnapFormat.priorLegacyVersion),
              OVSnapFormat.readUInt16(header, at: 6) == OVSnapFormat.flags,
              header.subdata(in: 16..<32) == expectedAccountTag else {
            return 0
        }
        return OVSnapFormat.readUInt64(header, at: 8)
    }

    private func prepareAccountDirectory(accountTagHex: String) throws -> URL {
        let fm = FileManager.default
        if DurableAtomicFileIO.isSymlink(directoryURL) {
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
        if DurableAtomicFileIO.isSymlink(accountDir) {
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

    private static func packBlindIndexPages(
        _ rawEntries: [BlindIndexEntry]
    ) -> (pages: [Data], fenceKeys: [Data], entryCount: UInt32) {
        guard !rawEntries.isEmpty else {
            return ([], [], 0)
        }

        // Deduplicate `(token, recordIndex)` before sorting.
        struct DedupKey: Hashable {
            let token: Data
            let recordIndex: UInt32
        }
        var seen = Set<DedupKey>()
        seen.reserveCapacity(rawEntries.count)
        var unique: [BlindIndexEntry] = []
        unique.reserveCapacity(rawEntries.count)
        for entry in rawEntries {
            if seen.insert(DedupKey(token: entry.token, recordIndex: entry.locator.recordIndex)).inserted {
                unique.append(entry)
            }
        }

        unique.sort { lhs, rhs in
            let cmp = OVSnapFormat.compareTokens(lhs.token, rhs.token)
            if cmp != 0 { return cmp < 0 }
            return lhs.locator.recordIndex < rhs.locator.recordIndex
        }

        var pages: [Data] = []
        var fenceKeys: [Data] = []
        let perPage = OVSnapFormat.maxBlindEntriesPerPage
        var offset = 0
        while offset < unique.count {
            let end = min(offset + perPage, unique.count)
            let slice = unique[offset..<end]
            fenceKeys.append(unique[offset].token)

            var pageData = Data()
            pageData.reserveCapacity(slice.count * OVSnapFormat.blindIndexEntryBytes)
            for entry in slice {
                pageData.append(entry.token)
                OVSnapFormat.appendLE(entry.locator.recordIndex, to: &pageData)
                OVSnapFormat.appendLE(entry.locator.metaPage, to: &pageData)
                OVSnapFormat.appendLE(entry.locator.metaSlot, to: &pageData)
                OVSnapFormat.appendLE(entry.locator.blobPage, to: &pageData)
                OVSnapFormat.appendLE(entry.locator.blobSlot, to: &pageData)
            }
            pages.append(pageData)
            offset = end
        }

        return (pages, fenceKeys, UInt32(unique.count))
    }

    private static func packSpecialURIRulePages(
        _ rules: [OVSnapSpecialURIRule],
        encoder: JSONEncoder
    ) throws -> [Data] {
        guard !rules.isEmpty else { return [] }
        var pages: [Data] = []
        var currentBatch: [OVSnapSpecialURIRule] = []
        var estimatedBytes = 2

        for rule in rules {
            let ruleBytes = (try? encoder.encode(rule).count) ?? 64
            if !currentBatch.isEmpty && estimatedBytes + ruleBytes + 1 > Int(OVSnapFormat.metaPageSize) {
                pages.append(try encoder.encode(currentBatch))
                currentBatch.removeAll(keepingCapacity: true)
                estimatedBytes = 2
            }
            currentBatch.append(rule)
            estimatedBytes += ruleBytes + 1
        }
        if !currentBatch.isEmpty {
            pages.append(try encoder.encode(currentBatch))
        }
        return pages
    }

    /// Extracts strictly zero-secret display metadata from a cipher using the unlocked host `keyring`.
    /// NEVER decrypts passwords, TOTP seeds, notes, card numbers/CVVs, identity secrets, custom fields,
    /// or FIDO2 passkey private keys.
    private static func extractDisplayRecord(
        from row: AutoFillSnapshotCipher,
        accountID: String,
        recordIndex: UInt32,
        blobPage: UInt16,
        blobSlot: UInt16,
        keyring: VaultKeyring?
    ) async -> OVSnapDisplayRecord {
        func fallbackRecord() -> OVSnapDisplayRecord {
            OVSnapDisplayRecord(
                recordIndex: recordIndex,
                id: row.id,
                type: row.type,
                reprompt: row.reprompt,
                edit: row.edit,
                viewPassword: row.viewPassword,
                revisionDate: row.revisionDate,
                title: "",
                subtitle: nil,
                username: nil,
                uris: [],
                domains: [],
                hasPassword: false,
                hasTOTP: false,
                passkeys: [],
                blobPage: blobPage,
                blobSlot: blobSlot
            )
        }

        guard let keyring,
              let category = OVSnapFormat.category(for: row.type),
              let rawName = row.encName,
              let encName = try? EncString(parsing: rawName) else {
            return fallbackRecord()
        }

        let cipherKey: SymmetricCryptoKey?
        if let rawCipherKey = row.encCipherKey, !rawCipherKey.isEmpty {
            guard let encKey = try? EncString(parsing: rawCipherKey),
                  let unwrapped = try? await keyring.unwrapCipherKey(
                    encKey,
                    accountID: accountID,
                    organizationID: row.organizationID
                  ) else {
                return fallbackRecord()
            }
            cipherKey = unwrapped
        } else {
            cipherKey = nil
        }
        defer { cipherKey?.erase() }

        guard let title = try? await keyring.decryptString(
            encName,
            accountID: accountID,
            organizationID: row.organizationID,
            cipherKey: cipherKey
        ) else {
            return fallbackRecord()
        }

        func decryptOptional(_ enc: EncString?) async -> String? {
            guard let enc else { return nil }
            return try? await keyring.decryptString(
                enc,
                accountID: accountID,
                organizationID: row.organizationID,
                cipherKey: cipherKey
            )
        }

        let payload = row.encBlob.flatMap { $0.isEmpty ? nil : (try? CipherPayload.decode(from: $0)) }

        switch category {
        case .login:
            guard let login = payload?.login else {
                return OVSnapDisplayRecord(
                    recordIndex: recordIndex,
                    id: row.id,
                    type: row.type,
                    reprompt: row.reprompt,
                    edit: row.edit,
                    viewPassword: row.viewPassword,
                    revisionDate: row.revisionDate,
                    title: title,
                    subtitle: nil,
                    username: nil,
                    uris: [],
                    domains: [],
                    hasPassword: false,
                    hasTOTP: false,
                    passkeys: [],
                    blobPage: blobPage,
                    blobSlot: blobSlot
                )
            }

            let rawUsername = await decryptOptional(login.username)
            let username = (rawUsername?.isEmpty == false) ? rawUsername : nil
            let normalizedSubtitle = username?.trimmingCharacters(in: .whitespacesAndNewlines)

            // Presence checks only: strictly NEVER decrypt password or TOTP seed.
            let hasPassword = login.password != nil
            let hasTOTP = login.totp != nil

            var uris: [OVSnapDisplayURI] = []
            var domains: [String] = []
            var seenDomains = Set<String>()
            if let rawURIs = login.uris {
                uris.reserveCapacity(rawURIs.count)
                for uriModel in rawURIs {
                    guard let rawURI = await decryptOptional(uriModel.uri) else { continue }
                    let normalized = BlindIndex.normalizeDomain(rawURI)
                    uris.append(
                        OVSnapDisplayURI(
                            rawURI: rawURI,
                            host: normalized?.host,
                            registrableDomain: normalized?.registrableDomain,
                            matchType: uriModel.match?.rawValue
                        )
                    )
                    if uriModel.match != .never,
                       let host = normalized?.host,
                       seenDomains.insert(host).inserted {
                        domains.append(host)
                    }
                }
            }

            var passkeys: [OVSnapDisplayPasskey] = []
            if let rawPasskeys = login.fido2Credentials {
                passkeys.reserveCapacity(rawPasskeys.count)
                for pk in rawPasskeys {
                    // Strictly NEVER decrypt `pk.keyValue` (private key) or `pk.userHandle`.
                    guard let rawRPID = await decryptOptional(pk.rpId),
                          let normalizedRPID = BlindIndex.normalizeRPID(rawRPID),
                          let rawCredID = await decryptOptional(pk.credentialId),
                          let credID = decodeCredentialIDBytes(rawCredID),
                          !credID.isEmpty else {
                        continue
                    }
                    let rpName = await decryptOptional(pk.rpName)
                    let pkUserName = await decryptOptional(pk.userName)
                    let pkDisplayName = await decryptOptional(pk.userDisplayName)
                    let discoverableRaw = await decryptOptional(pk.discoverable)
                    let isDiscoverable = discoverableRaw?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased() != "false"
                    passkeys.append(
                        OVSnapDisplayPasskey(
                            credentialID: credID,
                            rpID: normalizedRPID,
                            rpName: rpName,
                            userName: pkUserName,
                            userDisplayName: pkDisplayName,
                            isDiscoverable: isDiscoverable
                        )
                    )
                }
            }

            return OVSnapDisplayRecord(
                recordIndex: recordIndex,
                id: row.id,
                type: row.type,
                reprompt: row.reprompt,
                edit: row.edit,
                viewPassword: row.viewPassword,
                revisionDate: row.revisionDate,
                title: title,
                subtitle: (normalizedSubtitle?.isEmpty == false) ? normalizedSubtitle : nil,
                username: username,
                uris: uris,
                domains: domains,
                hasPassword: hasPassword,
                hasTOTP: hasTOTP,
                passkeys: passkeys,
                blobPage: blobPage,
                blobSlot: blobSlot
            )

        case .card:
            // Non-secret metadata only: brand + cardholder name (NEVER card number or CVV).
            let brand = await decryptOptional(payload?.card?.brand)
            let holder = await decryptOptional(payload?.card?.cardholderName)
            let parts = [brand, holder]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            let subtitle = parts.isEmpty ? nil : parts.joined(separator: " · ")
            return OVSnapDisplayRecord(
                recordIndex: recordIndex,
                id: row.id,
                type: row.type,
                reprompt: row.reprompt,
                edit: row.edit,
                viewPassword: row.viewPassword,
                revisionDate: row.revisionDate,
                title: title,
                subtitle: subtitle,
                username: nil,
                uris: [],
                domains: [],
                hasPassword: false,
                hasTOTP: false,
                passkeys: [],
                blobPage: blobPage,
                blobSlot: blobSlot
            )

        case .identity:
            // Non-secret display metadata only: full name or email fallback (NEVER SSN/passport/license/address/phone).
            let first = await decryptOptional(payload?.identity?.firstName)
            let last = await decryptOptional(payload?.identity?.lastName)
            let email = await decryptOptional(payload?.identity?.email)
            let fullName = [first, last]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: " ")
            let chosen = !fullName.isEmpty ? fullName : email?.trimmingCharacters(in: .whitespacesAndNewlines)
            return OVSnapDisplayRecord(
                recordIndex: recordIndex,
                id: row.id,
                type: row.type,
                reprompt: row.reprompt,
                edit: row.edit,
                viewPassword: row.viewPassword,
                revisionDate: row.revisionDate,
                title: title,
                subtitle: (chosen?.isEmpty == false) ? chosen : nil,
                username: nil,
                uris: [],
                domains: [],
                hasPassword: false,
                hasTOTP: false,
                passkeys: [],
                blobPage: blobPage,
                blobSlot: blobSlot
            )

        case .secureNote:
            // Strictly NEVER decrypt secure note body in display metadata.
            return OVSnapDisplayRecord(
                recordIndex: recordIndex,
                id: row.id,
                type: row.type,
                reprompt: row.reprompt,
                edit: row.edit,
                viewPassword: row.viewPassword,
                revisionDate: row.revisionDate,
                title: title,
                subtitle: nil,
                username: nil,
                uris: [],
                domains: [],
                hasPassword: false,
                hasTOTP: false,
                passkeys: [],
                blobPage: blobPage,
                blobSlot: blobSlot
            )
        }
    }

    private static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        if let decoded = Base64URL.decode(trimmed) {
            return decoded
        }
        return Data(base64Encoded: trimmed)
    }
}
