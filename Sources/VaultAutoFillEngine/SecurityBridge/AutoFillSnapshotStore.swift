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
        id: String, accountID: String, type: Int, organizationID: String? = nil,
        reprompt: Int = 0, edit: Bool = true, viewPassword: Bool = true, revisionDate: String,
        encName: String? = nil, encNotes: String? = nil, encBlob: String? = nil, encCipherKey: String? = nil
    ) {
        self.id = id; self.accountID = accountID; self.type = type; self.organizationID = organizationID
        self.reprompt = reprompt; self.edit = edit; self.viewPassword = viewPassword; self.revisionDate = revisionDate
        self.encName = encName; self.encNotes = encNotes; self.encBlob = encBlob; self.encCipherKey = encCipherKey
    }
}

/// Complete input assembled by the host Core process to atomically publish an `.ovsnap` v6 snapshot.
public struct AutoFillSnapshotBuildInput: Sendable {
    public let accountID: String
    public let encPrivateKey: String?
    public let organizations: [AutoFillSnapshotOrganization]
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let ciphers: [AutoFillSnapshotCipher]
    public let publishedAt: Date

    public init(
        accountID: String, encPrivateKey: String? = nil,
        organizations: [AutoFillSnapshotOrganization] = [], equivalentDomains: [[String]] = [],
        recentCipherIDs: [String] = [], ciphers: [AutoFillSnapshotCipher] = [], publishedAt: Date = Date()
    ) {
        self.accountID = accountID; self.encPrivateKey = encPrivateKey; self.organizations = organizations
        self.equivalentDomains = equivalentDomains; self.recentCipherIDs = recentCipherIDs
        self.ciphers = ciphers; self.publishedAt = publishedAt
    }
}

/// Decrypted snapshot metadata stored inside the Part 1 sealed index.
public struct AutoFillSnapshotMetadata: Codable, Sendable, Equatable {
    public let accountID: String
    public let generation: UInt64
    public let encPrivateKey: String?
    public let organizations: [AutoFillSnapshotOrganization]
    public let equivalentDomains: [[String]]
    public let recentCipherIDs: [String]
    public let publishedAtEpochSeconds: Int64

    public init(
        accountID: String, generation: UInt64, encPrivateKey: String?,
        organizations: [AutoFillSnapshotOrganization], equivalentDomains: [[String]] = [],
        recentCipherIDs: [String], publishedAtEpochSeconds: Int64
    ) {
        self.accountID = accountID; self.generation = generation; self.encPrivateKey = encPrivateKey
        self.organizations = organizations; self.equivalentDomains = equivalentDomains
        self.recentCipherIDs = recentCipherIDs; self.publishedAtEpochSeconds = publishedAtEpochSeconds
    }
}

// MARK: - `.ovsnap` v6 Index & Display Metadata Records

/// Logical lookup index identifiers in `.ovsnap` v6.
public enum OVSnapBlindIndexSection: UInt16, Sendable, CaseIterable {
    case cipherID = 0x0010
    case baseDomain = 0x0011
    case host = 0x0012
    case rpID = 0x0013
    case credentialID = 0x0014
}

/// Locator addressing a cipher's Part 1 display record (`recordIndex`) and Part 2 sealed blob (`blobOffset`, `blobLength`).
public struct OVSnapRecordLocator: Codable, Sendable, Equatable, Hashable {
    public let recordIndex: UInt32
    public let blobOffset: UInt64
    public let blobLength: UInt32

    public init(recordIndex: UInt32, blobOffset: UInt64, blobLength: UInt32) {
        self.recordIndex = recordIndex; self.blobOffset = blobOffset; self.blobLength = blobLength
    }
}

/// Non-secret URI descriptor stored in Part 1 display metadata.
public struct OVSnapDisplayURI: Codable, Sendable, Equatable {
    public let rawURI: String
    public let host: String?
    public let registrableDomain: String?
    public let matchType: Int?

    public init(rawURI: String, host: String?, registrableDomain: String?, matchType: Int?) {
        self.rawURI = rawURI; self.host = host; self.registrableDomain = registrableDomain; self.matchType = matchType
    }
}

/// Non-secret passkey descriptor stored in Part 1 display metadata.
/// Strictly excludes private key (`keyValue`) and `userHandle`.
public struct OVSnapDisplayPasskey: Codable, Sendable, Equatable {
    public let credentialID: Data
    public let rpID: String
    public let rpName: String?
    public let userName: String?
    public let userDisplayName: String?
    public let isDiscoverable: Bool

    public init(
        credentialID: Data, rpID: String, rpName: String?,
        userName: String?, userDisplayName: String?, isDiscoverable: Bool
    ) {
        self.credentialID = credentialID; self.rpID = rpID; self.rpName = rpName
        self.userName = userName; self.userDisplayName = userDisplayName; self.isDiscoverable = isDiscoverable
    }
}

/// Zero-secret display metadata record stored in `.ovsnap` v6 Part 1.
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
    public fileprivate(set) var blobOffset: UInt64
    public let blobLength: UInt32

    public init(
        recordIndex: UInt32, id: String, type: Int, reprompt: Int, edit: Bool, viewPassword: Bool,
        revisionDate: String, title: String, subtitle: String?, username: String?,
        uris: [OVSnapDisplayURI], domains: [String], hasPassword: Bool, hasTOTP: Bool,
        passkeys: [OVSnapDisplayPasskey], blobOffset: UInt64, blobLength: UInt32
    ) {
        self.recordIndex = recordIndex; self.id = id; self.type = type; self.reprompt = reprompt
        self.edit = edit; self.viewPassword = viewPassword; self.revisionDate = revisionDate
        self.title = title; self.subtitle = subtitle; self.username = username
        self.uris = uris; self.domains = domains; self.hasPassword = hasPassword
        self.hasTOTP = hasTOTP; self.passkeys = passkeys; self.blobOffset = blobOffset; self.blobLength = blobLength
    }

    public var locator: OVSnapRecordLocator {
        OVSnapRecordLocator(recordIndex: recordIndex, blobOffset: blobOffset, blobLength: blobLength)
    }
}

/// Special URI rule (`.regex` and unnormalizable `.startsWith`/`.exact`) stored in Part 1.
public struct OVSnapSpecialURIRule: Codable, Sendable, Equatable {
    public let locator: OVSnapRecordLocator
    public let rawURI: String
    public let matchType: Int

    public init(locator: OVSnapRecordLocator, rawURI: String, matchType: Int) {
        self.locator = locator; self.rawURI = rawURI; self.matchType = matchType
    }
}

// MARK: - `.ovsnap` v6 Wire & Crypto Primitives

private struct OVSnapV6Index: Codable, Sendable {
    let metadata: AutoFillSnapshotMetadata
    var records: [OVSnapDisplayRecord] // on disk: `blobOffset` relative to Part 2 start; in memory: absolute file offset
    let cipherIDIndex: [String: Int]
    let baseDomainIndex: [String: [Int]]
    let hostIndex: [String: [Int]]
    let rpIDIndex: [String: [Int]]
    let credentialIDIndex: [String: [Int]]
    var specialURIRules: [OVSnapSpecialURIRule]
    let recentLoginIndices: [Int]
}

private struct OVSnapDerivedKeys: Sendable {
    let fileEncKey: ErasableBuffer
    let nonceBase12: ErasableBuffer
    func erase() { fileEncKey.erase(); nonceBase12.erase() }
}

private enum OVSnapFormat {
    static let magic: UInt32 = 0x4E53_564F // "OVSN" little-endian
    static let magicBytes: [UInt8] = [0x4F, 0x56, 0x53, 0x4E]
    static let version: UInt16 = 6
    static let flags: UInt16 = 0
    static let saltBytes = 32
    static let accountTagBytesCount = 16
    static let prefixBytes = 68 // 4B magic + 2B version + 2B flags + 8B gen + 16B accountTag + 32B salt + 4B indexCiphertextLen
    static let gcmTagBytes = 16
    static let indexSectionID: UInt16 = 0
    static let blobSectionID: UInt16 = 1
    static let maxIndexCiphertextBytes = 32 * 1_024 * 1_024
    static let maxSnapshotBytes = 128 * 1_024 * 1_024
    static let maxSingleCipherBlobBytes = 2 * 1_024 * 1_024
    static let orderedCategories: [TextInsertableItemCategory] = [.login, .card, .identity, .secureNote]

    static func category(for cipherType: Int) -> TextInsertableItemCategory? {
        switch CipherType(rawValue: cipherType) {
        case .login: .login
        case .card: .card
        case .identity: .identity
        case .secureNote: .secureNote
        case .sshKey, nil: nil
        }
    }

    static func categoryBucketOrder(for cipherType: Int) -> Int? {
        category(for: cipherType).flatMap { orderedCategories.firstIndex(of: $0) }
    }

    static func accountTagBytes(for accountID: String) -> Data {
        Data(SHA256.hash(data: Data("OpenVault.AutoFillSnapshot.AccountTag.v1:\(accountID)".utf8)).prefix(accountTagBytesCount))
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
            let derived = HKDF<SHA256>.deriveKey(inputKeyMaterial: ikm, salt: fileSalt, info: info, outputByteCount: byteCount)
            return derived.withUnsafeBytes { bytes in
                var copy = Array(bytes)
                defer { copy.withUnsafeMutableBytes(SecureBytes.erase) }
                return ErasableBuffer(copying: copy)
            }
        }

        return try snapshotKey.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let ikm = SymmetricKey(data: raw)
            return OVSnapDerivedKeys(
                fileEncKey: deriveBuffer(label: "OpenVault.OVSnap.v6.FileEncKey", byteCount: 32, ikm: ikm),
                nonceBase12: deriveBuffer(label: "OpenVault.OVSnap.v6.NonceBase12", byteCount: 12, ikm: ikm)
            )
        }
    }

    /// `nonceBase12 XOR (6 zero bytes || le16(sectionID) || le32(index))`.
    static func makeNonce(nonceBase12: ErasableBuffer, sectionID: UInt16, index: UInt32) throws -> AES.GCM.Nonce {
        var bytes = [UInt8](repeating: 0, count: 12)
        defer { bytes.withUnsafeMutableBytes(SecureBytes.erase) }
        try nonceBase12.withLiveBytes { raw in
            guard raw.count == 12 else { throw SecurityBridgeError.invalidUserKey }
            for i in 0..<12 { bytes[i] = raw[i] }
        }
        bytes[6] ^= UInt8(truncatingIfNeeded: sectionID)
        bytes[7] ^= UInt8(truncatingIfNeeded: sectionID >> 8)
        bytes[8] ^= UInt8(truncatingIfNeeded: index)
        bytes[9] ^= UInt8(truncatingIfNeeded: index >> 8)
        bytes[10] ^= UInt8(truncatingIfNeeded: index >> 16)
        bytes[11] ^= UInt8(truncatingIfNeeded: index >> 24)
        do { return try AES.GCM.Nonce(data: bytes) } catch { throw SecurityBridgeError.invalidHandoffEnvelope }
    }

    /// Part 1 AAD: `prefix68 || le64(totalFileBytes)`.
    static func makeIndexAAD(prefix68: Data, totalFileBytes: UInt64) -> Data {
        var aad = Data(capacity: prefixBytes + 8)
        aad.append(prefix68)
        appendLE(totalFileBytes, to: &aad)
        return aad
    }

    /// Part 2 AAD binding each sealed blob to its file, generation, account, index, count, and plaintext length.
    static func makeBlobAAD(
        generation: UInt64, accountTag: Data, recordIndex: UInt32, cipherCount: UInt32, plaintextLen: UInt32
    ) -> Data {
        var aad = Data(capacity: 46)
        appendLE(magic, to: &aad)
        appendLE(version, to: &aad)
        appendLE(flags, to: &aad)
        appendLE(generation, to: &aad)
        aad.append(accountTag)
        appendLE(blobSectionID, to: &aad)
        appendLE(recordIndex, to: &aad)
        appendLE(cipherCount, to: &aad)
        appendLE(plaintextLen, to: &aad)
        return aad
    }

    static func seal(
        _ plaintext: Data, fileEncKey: ErasableBuffer, nonceBase12: ErasableBuffer,
        sectionID: UInt16, index: UInt32, aad: Data
    ) throws -> Data {
        let nonce = try makeNonce(nonceBase12: nonceBase12, sectionID: sectionID, index: index)
        return try fileEncKey.withLiveBytes { raw in
            guard raw.count == 32 else { throw SecurityBridgeError.invalidUserKey }
            let sealed = try AES.GCM.seal(plaintext, using: SymmetricKey(data: raw), nonce: nonce, authenticating: aad)
            var out = Data(capacity: sealed.ciphertext.count + gcmTagBytes)
            out.append(sealed.ciphertext)
            out.append(sealed.tag)
            return out
        }
    }

    static func open(
        _ ciphertextAndTag: Data, fileEncKey: ErasableBuffer, nonceBase12: ErasableBuffer,
        sectionID: UInt16, index: UInt32, aad: Data
    ) throws -> Data {
        guard ciphertextAndTag.count > gcmTagBytes else { throw SecurityBridgeError.invalidHandoffEnvelope }
        let nonce = try makeNonce(nonceBase12: nonceBase12, sectionID: sectionID, index: index)
        let split = ciphertextAndTag.startIndex + (ciphertextAndTag.count - gcmTagBytes)
        let ciphertext = ciphertextAndTag[ciphertextAndTag.startIndex..<split]
        let tag = ciphertextAndTag[split..<ciphertextAndTag.endIndex]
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

    static func appendLE<T: FixedWidthInteger>(_ value: T, to data: inout Data) {
        var le = value.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }

    static func readLE<T: FixedWidthInteger>(_ data: Data, at offset: Int, as _: T.Type = T.self) -> T {
        let base = data.startIndex + offset
        var value: T = 0
        for idx in 0..<MemoryLayout<T>.size {
            value |= T(data[base + idx]) << (idx * 8)
        }
        return value
    }

    static func slice(_ data: Data, at offset: Int, count: Int) -> Data {
        let start = data.startIndex + offset
        return Data(data[start..<(start + count)])
    }

    static func preadExact(fd: Int32, offset: UInt64, length: Int) throws -> Data {
        guard length >= 0, offset <= UInt64(Int64.max) else { throw SecurityBridgeError.invalidHandoffEnvelope }
        if length == 0 { return Data() }
        var buffer = Data(count: length)
        try buffer.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { throw SecurityBridgeError.storageUnavailable }
            var totalRead = 0
            while totalRead < length {
                let n = Darwin.pread(fd, base.advanced(by: totalRead), length - totalRead, off_t(offset) + off_t(totalRead))
                if n < 0 {
                    if errno == EINTR { continue }
                    throw SecurityBridgeError.storageUnavailable
                }
                if n == 0 { throw SecurityBridgeError.invalidHandoffEnvelope }
                totalRead += n
            }
        }
        return buffer
    }
}

// MARK: - `.ovsnap` v6 Snapshot Reader

/// Random-access `pread`-backed reader for an authenticated 2-part `.ovsnap` v6 snapshot.
///
/// - Part 1 (zero-secret display metadata + normalized lookup maps) is decrypted once on open
///   and cleared on `close()`.
/// - Part 2 (per-cipher sealed blobs) is read and decrypted strictly just-in-time via a single
///   `Darwin.pread` at `(locator.blobOffset, locator.blobLength)`.
/// - `activeReads` refcounting defers `Darwin.close(fd)` and key erasure until in-flight reads exit.
public final class AutoFillSnapshotReader: @unchecked Sendable {
    private struct MutableState {
        var isClosed = false
        var didEraseKeys = false
        var fd: Int32
        var activeReads = 0
        var index: OVSnapV6Index?
        var physicalPreadCount = 0
    }

    public let metadata: AutoFillSnapshotMetadata
    public let generation: UInt64
    public let cipherCount: Int
    public let hasSpecialURIRules: Bool

    private let accountTag: Data
    private let keys: OVSnapDerivedKeys
    private let blobsStartOffset: UInt64
    private let totalFileBytes: UInt64
    private let categoryRanges: [TextInsertableItemCategory: Range<Int>]
    private let state: OSAllocatedUnfairLock<MutableState>

    fileprivate init(
        fd: Int32, accountTag: Data, keys: OVSnapDerivedKeys,
        blobsStartOffset: UInt64, totalFileBytes: UInt64,
        index: OVSnapV6Index, categoryRanges: [TextInsertableItemCategory: Range<Int>]
    ) {
        self.metadata = index.metadata
        self.generation = index.metadata.generation
        self.cipherCount = index.records.count
        self.hasSpecialURIRules = !index.specialURIRules.isEmpty
        self.accountTag = accountTag
        self.keys = keys
        self.blobsStartOffset = blobsStartOffset
        self.totalFileBytes = totalFileBytes
        self.categoryRanges = categoryRanges
        self.state = OSAllocatedUnfairLock(initialState: MutableState(fd: fd, index: index))
    }

    deinit { close() }

    /// No-op in v6 (no decrypted blob page cache is retained across calls).
    public func evictPageCache() {}

    /// Marks closed, clears the in-memory index, and closes `fd` + erases keys once `activeReads == 0`.
    public func close() {
        let cleanup: (Int32, Bool) = state.withLock { s in
            s.isClosed = true
            s.index = nil
            guard s.activeReads == 0 else { return (-1, false) }
            return Self.takeCleanupLocked(&s)
        }
        performCleanup(cleanup)
    }

    package var preadCount: Int { state.withLock { $0.physicalPreadCount } }

    // MARK: - Part 1 In-Memory Index Queries (Zero Disk I/O)

    public func lookupBlindIndex(_ section: OVSnapBlindIndexSection, key: String) throws -> [OVSnapRecordLocator] {
        let idx = try requireIndex()
        let positions: [Int] = switch section {
        case .cipherID: idx.cipherIDIndex[key].map { [$0] } ?? []
        case .baseDomain: idx.baseDomainIndex[key] ?? []
        case .host: idx.hostIndex[key] ?? []
        case .rpID: idx.rpIDIndex[key] ?? []
        case .credentialID: idx.credentialIDIndex[Base64URL.encode(Data(key.utf8))] ?? []
        }
        return positions.map { idx.records[$0].locator }
    }

    public func lookupBlindIndex(_ section: OVSnapBlindIndexSection, key: Data) throws -> [OVSnapRecordLocator] {
        let idx = try requireIndex()
        if section == .credentialID {
            return (idx.credentialIDIndex[Base64URL.encode(key)] ?? []).map { idx.records[$0].locator }
        }
        guard let stringKey = String(data: key, encoding: .utf8) else { return [] }
        return try lookupBlindIndex(section, key: stringKey)
    }

    public func displayRecord(at locator: OVSnapRecordLocator) throws -> OVSnapDisplayRecord {
        let idx = try requireIndex()
        let pos = Int(locator.recordIndex)
        guard pos >= 0, pos < idx.records.count else { throw SecurityBridgeError.invalidHandoffEnvelope }
        return idx.records[pos]
    }

    public func displayRecord(cipherID: String) throws -> OVSnapDisplayRecord? {
        let idx = try requireIndex()
        return idx.cipherIDIndex[cipherID].map { idx.records[$0] }
    }

    public func streamDisplayPages(
        category: TextInsertableItemCategory? = nil,
        _ body: ([OVSnapDisplayRecord]) throws -> Bool
    ) throws {
        let idx = try requireIndex()
        if let category {
            guard let range = categoryRanges[category], !range.isEmpty else { return }
            _ = try body(Array(idx.records[range]))
        } else if !idx.records.isEmpty {
            _ = try body(idx.records)
        }
    }

    public func streamSpecialURIRules(_ body: ([OVSnapSpecialURIRule]) throws -> Bool) throws {
        let idx = try requireIndex()
        guard !idx.specialURIRules.isEmpty else { return }
        _ = try body(idx.specialURIRules)
    }

    public func recentLoginDisplayRecords(limit: Int) throws -> [OVSnapDisplayRecord] {
        let idx = try requireIndex()
        guard limit > 0 else { return [] }
        var results: [OVSnapDisplayRecord] = []
        var seen = Set<String>()
        results.reserveCapacity(min(limit, idx.records.count))

        for pos in idx.recentLoginIndices where results.count < limit {
            let record = idx.records[pos]
            if record.type == CipherType.login.rawValue, seen.insert(record.id).inserted { results.append(record) }
        }
        if results.count < limit, let loginRange = categoryRanges[.login] {
            for pos in loginRange where results.count < limit {
                let record = idx.records[pos]
                if seen.insert(record.id).inserted { results.append(record) }
            }
        }
        return results
    }

    // MARK: - Part 2 JIT `pread` Cipher Blob Reads

    public func blobRecord(at locator: OVSnapRecordLocator) throws -> AutoFillSnapshotCipher {
        let fd = try beginActiveRead()
        defer { finishActiveRead() }

        let (endOffset, overflow) = locator.blobOffset.addingReportingOverflow(UInt64(locator.blobLength))
        guard locator.recordIndex < UInt32(cipherCount),
              locator.blobOffset >= blobsStartOffset,
              locator.blobLength > UInt32(OVSnapFormat.gcmTagBytes),
              locator.blobLength <= UInt32(OVSnapFormat.maxSingleCipherBlobBytes + OVSnapFormat.gcmTagBytes),
              !overflow, endOffset <= totalFileBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let rawCiphertext = try OVSnapFormat.preadExact(fd: fd, offset: locator.blobOffset, length: Int(locator.blobLength))
        state.withLock { $0.physicalPreadCount += 1 }

        let aad = OVSnapFormat.makeBlobAAD(
            generation: generation, accountTag: accountTag,
            recordIndex: locator.recordIndex, cipherCount: UInt32(cipherCount),
            plaintextLen: locator.blobLength - UInt32(OVSnapFormat.gcmTagBytes)
        )
        var plaintext = try OVSnapFormat.open(
            rawCiphertext, fileEncKey: keys.fileEncKey, nonceBase12: keys.nonceBase12,
            sectionID: OVSnapFormat.blobSectionID, index: locator.recordIndex, aad: aad
        )
        defer { plaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        do {
            return try JSONDecoder().decode(AutoFillSnapshotCipher.self, from: plaintext)
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
    }

    public func cipher(id: String) throws -> AutoFillSnapshotCipher? {
        let idx = try requireIndex()
        guard let pos = idx.cipherIDIndex[id] else { return nil }
        let cipher = try blobRecord(at: idx.records[pos].locator)
        guard cipher.id == id else { throw SecurityBridgeError.invalidHandoffEnvelope }
        return cipher
    }

    public func recentLoginCiphers(limit: Int) throws -> [AutoFillSnapshotCipher] {
        try recentLoginDisplayRecords(limit: limit).map { try blobRecord(at: $0.locator) }
    }

    public func allCiphers() throws -> [AutoFillSnapshotCipher] {
        try requireIndex().records.map { try blobRecord(at: $0.locator) }
    }

    // MARK: - Refcounted Lifecycle Helpers

    private func requireIndex() throws -> OVSnapV6Index {
        try state.withLock { s in
            guard !s.isClosed, let idx = s.index else { throw SecurityBridgeError.storageUnavailable }
            return idx
        }
    }

    private func beginActiveRead() throws -> Int32 {
        try state.withLock { s in
            guard !s.isClosed, s.fd >= 0 else { throw SecurityBridgeError.storageUnavailable }
            s.activeReads += 1
            return s.fd
        }
    }

    private func finishActiveRead() {
        let cleanup: (Int32, Bool) = state.withLock { s in
            precondition(s.activeReads > 0)
            s.activeReads -= 1
            guard s.isClosed, s.activeReads == 0 else { return (-1, false) }
            return Self.takeCleanupLocked(&s)
        }
        performCleanup(cleanup)
    }

    private static func takeCleanupLocked(_ s: inout MutableState) -> (Int32, Bool) {
        let fdToClose = s.fd
        s.fd = -1
        let shouldEraseKeys = !s.didEraseKeys
        s.didEraseKeys = true
        return (fdToClose, shouldEraseKeys)
    }

    private func performCleanup(_ cleanup: (fdToClose: Int32, shouldEraseKeys: Bool)) {
        if cleanup.fdToClose >= 0 { _ = Darwin.close(cleanup.fdToClose) }
        if cleanup.shouldEraseKeys { keys.erase() }
    }
}

// MARK: - Atomic `.ovsnap` v6 Snapshot Store

/// Manages atomic publishing and `pread` random-access reading of 2-part encrypted `.ovsnap` v6
/// snapshots inside `<directoryURL>/<accountTag>/snapshot.ovsnap`, with optional Keychain-backed
/// monotonic anti-rollback generation enforcement.
public actor AutoFillSnapshotStore {
    public static let fileExtension = "ovsnap"
    public static let snapshotFileName = "snapshot.ovsnap"

    public let directoryURL: URL
    private let watermarkStore: SnapshotGenerationWatermarkStore?

    public init(directoryURL: URL, watermarkStore: SnapshotGenerationWatermarkStore? = nil) {
        self.directoryURL = directoryURL
        self.watermarkStore = watermarkStore
    }

    @discardableResult
    public func publish(_ input: AutoFillSnapshotBuildInput, keyring: VaultKeyring) async throws -> UInt64 {
        let snapshotKey = try await keyring.deriveAutoFillSnapshotKey(accountID: input.accountID)
        defer { snapshotKey.erase() }
        return try await publish(input, snapshotKey: snapshotKey, keyring: keyring)
    }

    /// Atomically encrypts, writes, `fsync`s, and swaps `snapshot.ovsnap` (v6) for `input.accountID`.
    @discardableResult
    public func publish(
        _ input: AutoFillSnapshotBuildInput,
        snapshotKey: ErasableBuffer,
        keyring: VaultKeyring? = nil
    ) async throws -> UInt64 {
        guard !input.accountID.isEmpty else { throw SecurityBridgeError.invalidHandoffEnvelope }

        let tagHex = OVSnapFormat.accountTagHex(for: input.accountID)
        let tagBytes = OVSnapFormat.accountTagBytes(for: input.accountID)
        let accountDir = try prepareAccountDirectory(accountTagHex: tagHex)
        let snapshotURL = accountDir.appendingPathComponent(Self.snapshotFileName, isDirectory: false)
        DurableAtomicFileIO.sweepStaleTempFiles(in: accountDir, olderThan: 60)

        let existingGen = readHeader(at: snapshotURL, expectedAccountTag: tagBytes)?.generation ?? 0
        let watermarkGen = if let watermarkStore { try await watermarkStore.minimumGeneration(for: input.accountID) } else { UInt64(0) }
        let priorGen = max(existingGen, watermarkGen)
        guard priorGen < UInt64.max else { throw SecurityBridgeError.storageUnavailable }
        let nextGeneration = priorGen + 1

        let fileSalt: Data
        do { fileSalt = try SecureRandom.bytes(OVSnapFormat.saltBytes) } catch { throw SecurityBridgeError.storageUnavailable }
        let derivedKeys = try OVSnapFormat.deriveKeys(from: snapshotKey, fileSalt: fileSalt, accountTag: tagBytes, generation: nextGeneration)
        defer { derivedKeys.erase() }

        // 1. Exclude SSH keys and sort by category bucket, then `revisionDate DESC, id ASC`.
        let sortedCiphers = input.ciphers
            .filter { OVSnapFormat.categoryBucketOrder(for: $0.type) != nil }
            .sorted { lhs, rhs in
                let lb = OVSnapFormat.categoryBucketOrder(for: lhs.type) ?? Int.max
                let rb = OVSnapFormat.categoryBucketOrder(for: rhs.type) ?? Int.max
                if lb != rb { return lb < rb }
                if lhs.revisionDate != rhs.revisionDate { return lhs.revisionDate > rhs.revisionDate }
                return lhs.id < rhs.id
            }

        guard sortedCiphers.count <= Int(UInt32.max) else { throw SecurityBridgeError.storageUnavailable }
        guard sortedCiphers.allSatisfy({ $0.accountID == input.accountID }) else { throw SecurityBridgeError.invalidHandoffEnvelope }

        let encoder = JSONEncoder()
        let cipherCount = UInt32(sortedCiphers.count)

        // 2. Seal Part 2 blobs individually and build Part 1 zero-secret records + lookup maps.
        var blobsData = Data()
        var records: [OVSnapDisplayRecord] = []
        records.reserveCapacity(sortedCiphers.count)

        var cipherIDIndex: [String: Int] = [:]
        var baseDomainIndex: [String: [Int]] = [:]
        var hostIndex: [String: [Int]] = [:]
        var rpIDIndex: [String: [Int]] = [:]
        var credentialIDIndex: [String: [Int]] = [:]
        var specialURIRules: [OVSnapSpecialURIRule] = []
        var loginIndexByCipherID: [String: Int] = [:]

        for (idx, cipher) in sortedCiphers.enumerated() {
            var encodedCipher = try encoder.encode(cipher)
            defer { encodedCipher.withUnsafeMutableBytes(SecureBytes.erase) }
            guard encodedCipher.count <= OVSnapFormat.maxSingleCipherBlobBytes else {
                throw SecurityBridgeError.storageUnavailable
            }

            let recordIndex = UInt32(idx)
            let blobAAD = OVSnapFormat.makeBlobAAD(
                generation: nextGeneration, accountTag: tagBytes,
                recordIndex: recordIndex, cipherCount: cipherCount, plaintextLen: UInt32(encodedCipher.count)
            )
            let sealedBlob = try OVSnapFormat.seal(
                encodedCipher, fileEncKey: derivedKeys.fileEncKey, nonceBase12: derivedKeys.nonceBase12,
                sectionID: OVSnapFormat.blobSectionID, index: recordIndex, aad: blobAAD
            )
            let relOffset = UInt64(blobsData.count)
            let blobLen = UInt32(sealedBlob.count)
            blobsData.append(sealedBlob)

            let record = await Self.extractDisplayRecord(
                from: cipher, accountID: input.accountID, recordIndex: recordIndex,
                blobOffset: relOffset, blobLength: blobLen, keyring: keyring
            )
            records.append(record)
            if cipherIDIndex[cipher.id] == nil { cipherIDIndex[cipher.id] = idx }
            guard OVSnapFormat.category(for: cipher.type) == .login else { continue }
            if loginIndexByCipherID[cipher.id] == nil { loginIndexByCipherID[cipher.id] = idx }

            var seenBase = Set<String>()
            var seenHost = Set<String>()
            for uri in record.uris {
                let matchType = uri.matchType.flatMap(UriMatchType.init(rawValue:)) ?? .domain
                switch matchType {
                case .never: continue
                case .domain:
                    if let reg = uri.registrableDomain, seenBase.insert(reg).inserted { baseDomainIndex[reg, default: []].append(idx) }
                    if let host = uri.host, seenHost.insert(host).inserted { hostIndex[host, default: []].append(idx) }
                case .host:
                    if let host = uri.host, seenHost.insert(host).inserted { hostIndex[host, default: []].append(idx) }
                case .startsWith, .exact:
                    if let host = uri.host {
                        if seenHost.insert(host).inserted { hostIndex[host, default: []].append(idx) }
                    } else {
                        specialURIRules.append(OVSnapSpecialURIRule(locator: record.locator, rawURI: uri.rawURI, matchType: matchType.rawValue))
                    }
                case .regex:
                    specialURIRules.append(OVSnapSpecialURIRule(locator: record.locator, rawURI: uri.rawURI, matchType: matchType.rawValue))
                }
            }

            var seenRP = Set<String>()
            var seenCred = Set<String>()
            for pk in record.passkeys {
                if seenRP.insert(pk.rpID).inserted { rpIDIndex[pk.rpID, default: []].append(idx) }
                let credKey = Base64URL.encode(pk.credentialID)
                if seenCred.insert(credKey).inserted { credentialIDIndex[credKey, default: []].append(idx) }
            }
        }

        // 3. Assemble & seal Part 1 index.
        let recentCipherIDs = Array(input.recentCipherIDs.prefix(100))
        var seenRecents = Set<String>()
        let recentLoginIndices = recentCipherIDs.compactMap { id -> Int? in
            seenRecents.insert(id).inserted ? loginIndexByCipherID[id] : nil
        }

        let index = OVSnapV6Index(
            metadata: AutoFillSnapshotMetadata(
                accountID: input.accountID, generation: nextGeneration,
                encPrivateKey: input.encPrivateKey, organizations: input.organizations,
                equivalentDomains: input.equivalentDomains, recentCipherIDs: recentCipherIDs,
                publishedAtEpochSeconds: Int64(input.publishedAt.timeIntervalSince1970)
            ),
            records: records, cipherIDIndex: cipherIDIndex, baseDomainIndex: baseDomainIndex,
            hostIndex: hostIndex, rpIDIndex: rpIDIndex, credentialIDIndex: credentialIDIndex,
            specialURIRules: specialURIRules, recentLoginIndices: recentLoginIndices
        )
        var indexPlaintext = try encoder.encode(index)
        defer { indexPlaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        let indexCiphertextLen = indexPlaintext.count + OVSnapFormat.gcmTagBytes
        guard indexCiphertextLen <= OVSnapFormat.maxIndexCiphertextBytes else { throw SecurityBridgeError.storageUnavailable }
        let totalFileBytes = UInt64(OVSnapFormat.prefixBytes) + UInt64(indexCiphertextLen) + UInt64(blobsData.count)
        guard totalFileBytes <= UInt64(OVSnapFormat.maxSnapshotBytes) else { throw SecurityBridgeError.storageUnavailable }

        var prefix68 = Data(capacity: OVSnapFormat.prefixBytes)
        prefix68.append(contentsOf: OVSnapFormat.magicBytes)
        OVSnapFormat.appendLE(OVSnapFormat.version, to: &prefix68)
        OVSnapFormat.appendLE(OVSnapFormat.flags, to: &prefix68)
        OVSnapFormat.appendLE(nextGeneration, to: &prefix68)
        prefix68.append(tagBytes)
        prefix68.append(fileSalt)
        OVSnapFormat.appendLE(UInt32(indexCiphertextLen), to: &prefix68)
        precondition(prefix68.count == OVSnapFormat.prefixBytes)

        let indexAAD = OVSnapFormat.makeIndexAAD(prefix68: prefix68, totalFileBytes: totalFileBytes)
        let sealedIndex = try OVSnapFormat.seal(
            indexPlaintext, fileEncKey: derivedKeys.fileEncKey, nonceBase12: derivedKeys.nonceBase12,
            sectionID: OVSnapFormat.indexSectionID, index: 0, aad: indexAAD
        )
        precondition(sealedIndex.count == indexCiphertextLen)

        var output = Data(capacity: Int(totalFileBytes))
        output.append(prefix68)
        output.append(sealedIndex)
        output.append(blobsData)
        precondition(UInt64(output.count) == totalFileBytes)

        try DurableAtomicFileIO.writeAtomically(output, to: snapshotURL, in: accountDir, exclusive: false)
        if let watermarkStore {
            try await watermarkStore.advanceMinimumGeneration(nextGeneration, for: input.accountID)
        }
        return nextGeneration
    }

    /// Opens and authenticates `snapshot.ovsnap` (v6) strictly `O_RDONLY | O_NOFOLLOW | O_CLOEXEC`.
    public func openSnapshot(accountID: String, snapshotKey: ErasableBuffer) async throws -> AutoFillSnapshotReader {
        guard !accountID.isEmpty else { throw SecurityBridgeError.invalidHandoffEnvelope }

        let expectedTag = OVSnapFormat.accountTagBytes(for: accountID)
        let (accountDir, snapshotURL) = snapshotPaths(for: accountID)
        guard !DurableAtomicFileIO.isSymlink(accountDir), !DurableAtomicFileIO.isSymlink(snapshotURL) else {
            throw SecurityBridgeError.notFound
        }

        let fd = Darwin.open(snapshotURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        if fd < 0 {
            if errno == ENOENT || errno == ELOOP { throw SecurityBridgeError.notFound }
            throw SecurityBridgeError.storageUnavailable
        }
        var transferFD = false
        defer { if !transferFD { _ = Darwin.close(fd) } }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= Int64(OVSnapFormat.prefixBytes + OVSnapFormat.gcmTagBytes + 1),
              st.st_size <= Int64(OVSnapFormat.maxSnapshotBytes) else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        let actualFileBytes = UInt64(st.st_size)

        let prefix68 = try OVSnapFormat.preadExact(fd: fd, offset: 0, length: OVSnapFormat.prefixBytes)
        guard OVSnapFormat.readLE(prefix68, at: 0, as: UInt32.self) == OVSnapFormat.magic else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard OVSnapFormat.readLE(prefix68, at: 4, as: UInt16.self) == OVSnapFormat.version else {
            throw SecurityBridgeError.unsupportedSnapshotVersion
        }
        guard OVSnapFormat.readLE(prefix68, at: 6, as: UInt16.self) == OVSnapFormat.flags else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let generation = OVSnapFormat.readLE(prefix68, at: 8, as: UInt64.self)
        let fileTag = OVSnapFormat.slice(prefix68, at: 16, count: OVSnapFormat.accountTagBytesCount)
        let indexCiphertextLen = Int(OVSnapFormat.readLE(prefix68, at: 64, as: UInt32.self))
        let blobsStartOffset = UInt64(OVSnapFormat.prefixBytes) + UInt64(indexCiphertextLen)
        guard generation > 0, fileTag == expectedTag,
              indexCiphertextLen > OVSnapFormat.gcmTagBytes,
              indexCiphertextLen <= OVSnapFormat.maxIndexCiphertextBytes,
              blobsStartOffset <= actualFileBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let minGen = if let watermarkStore { try await watermarkStore.minimumGeneration(for: accountID) } else { UInt64(0) }
        guard generation >= minGen else { throw SecurityBridgeError.invalidHandoffEnvelope }

        let fileSalt = OVSnapFormat.slice(prefix68, at: 32, count: OVSnapFormat.saltBytes)
        let derivedKeys = try OVSnapFormat.deriveKeys(from: snapshotKey, fileSalt: fileSalt, accountTag: expectedTag, generation: generation)
        var transferKeys = false
        defer { if !transferKeys { derivedKeys.erase() } }

        let indexCiphertext = try OVSnapFormat.preadExact(fd: fd, offset: UInt64(OVSnapFormat.prefixBytes), length: indexCiphertextLen)
        let indexAAD = OVSnapFormat.makeIndexAAD(prefix68: prefix68, totalFileBytes: actualFileBytes)
        var indexPlaintext = try OVSnapFormat.open(
            indexCiphertext, fileEncKey: derivedKeys.fileEncKey, nonceBase12: derivedKeys.nonceBase12,
            sectionID: OVSnapFormat.indexSectionID, index: 0, aad: indexAAD
        )
        defer { indexPlaintext.withUnsafeMutableBytes(SecureBytes.erase) }

        var decoded: OVSnapV6Index
        do { decoded = try JSONDecoder().decode(OVSnapV6Index.self, from: indexPlaintext) } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let categoryRanges = try Self.resolveAndValidateIndex(
            &decoded, expectedAccountID: accountID, expectedGeneration: generation,
            blobsStartOffset: blobsStartOffset, actualFileBytes: actualFileBytes
        )

        let reader = AutoFillSnapshotReader(
            fd: fd, accountTag: expectedTag, keys: derivedKeys,
            blobsStartOffset: blobsStartOffset, totalFileBytes: actualFileBytes,
            index: decoded, categoryRanges: categoryRanges
        )
        transferFD = true
        transferKeys = true
        return reader
    }

    public func hasSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let (accountDir, snapshotURL) = snapshotPaths(for: accountID)
        return !DurableAtomicFileIO.isSymlink(accountDir) && DurableAtomicFileIO.isRegularFile(snapshotURL)
    }

    /// Returns `true` only if `snapshot.ovsnap` exists and its prefix matches `.ovsnap` v6.
    public func hasCurrentVersionSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let (accountDir, snapshotURL) = snapshotPaths(for: accountID)
        guard !DurableAtomicFileIO.isSymlink(accountDir),
              let hdr = readHeader(at: snapshotURL, expectedAccountTag: OVSnapFormat.accountTagBytes(for: accountID)) else {
            return false
        }
        return hdr.version == OVSnapFormat.version && hdr.generation > 0 && hdr.hasMinBody
    }

    /// Removes the snapshot file, directory, and anti-rollback watermark for `accountID`.
    public func deleteSnapshot(accountID: String) async {
        guard !accountID.isEmpty else { return }
        let (accountDir, _) = snapshotPaths(for: accountID)
        if !DurableAtomicFileIO.isSymlink(accountDir) { try? FileManager.default.removeItem(at: accountDir) }
        await watermarkStore?.clear(accountID: accountID)
    }

    // MARK: - Private Validation, Filesystem & Zero-Secret Extraction

    private func snapshotPaths(for accountID: String) -> (dir: URL, file: URL) {
        let dir = directoryURL.appendingPathComponent(OVSnapFormat.accountTagHex(for: accountID), isDirectory: true)
        return (dir, dir.appendingPathComponent(Self.snapshotFileName, isDirectory: false))
    }

    private func readHeader(
        at snapshotURL: URL, expectedAccountTag: Data
    ) -> (version: UInt16, generation: UInt64, hasMinBody: Bool)? {
        guard !DurableAtomicFileIO.isSymlink(snapshotURL) else { return nil }
        let fd = Darwin.open(snapshotURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard fd >= 0 else { return nil }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG,
              st.st_size >= 32,
              let header = try? OVSnapFormat.preadExact(fd: fd, offset: 0, length: 32) else {
            return nil
        }
        let version = OVSnapFormat.readLE(header, at: 4, as: UInt16.self)
        guard OVSnapFormat.readLE(header, at: 0, as: UInt32.self) == OVSnapFormat.magic,
              version >= 1, version <= OVSnapFormat.version,
              OVSnapFormat.readLE(header, at: 6, as: UInt16.self) == OVSnapFormat.flags,
              OVSnapFormat.slice(header, at: 16, count: OVSnapFormat.accountTagBytesCount) == expectedAccountTag else {
            return nil
        }
        return (version, OVSnapFormat.readLE(header, at: 8, as: UInt64.self),
                st.st_size >= Int64(OVSnapFormat.prefixBytes + OVSnapFormat.gcmTagBytes + 1))
    }

    private func prepareAccountDirectory(accountTagHex: String) throws -> URL {
        let fm = FileManager.default
        let accountDir = directoryURL.appendingPathComponent(accountTagHex, isDirectory: true)
        for dir in [directoryURL, accountDir] {
            if DurableAtomicFileIO.isSymlink(dir) { throw SecurityBridgeError.storageUnavailable }
            try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            var values = URLResourceValues()
            values.isExcludedFromBackup = true
            var mutableDir = dir
            try? mutableDir.setResourceValues(values)
        }
        return accountDir
    }

    private static func resolveAndValidateIndex(
        _ index: inout OVSnapV6Index,
        expectedAccountID: String,
        expectedGeneration: UInt64,
        blobsStartOffset: UInt64,
        actualFileBytes: UInt64
    ) throws -> [TextInsertableItemCategory: Range<Int>] {
        guard index.metadata.accountID == expectedAccountID,
              index.metadata.generation == expectedGeneration else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var categoryRanges: [TextInsertableItemCategory: Range<Int>] = [:]
        var activeCat: TextInsertableItemCategory?
        var activeStart = 0
        var expectedRelOffset: UInt64 = 0

        for idx in index.records.indices {
            let rec = index.records[idx]
            guard rec.recordIndex == UInt32(idx),
                  let cat = OVSnapFormat.category(for: rec.type),
                  rec.blobOffset == expectedRelOffset,
                  rec.blobLength > UInt32(OVSnapFormat.gcmTagBytes),
                  rec.blobLength <= UInt32(OVSnapFormat.maxSingleCipherBlobBytes + OVSnapFormat.gcmTagBytes) else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
            let (absOffset, ov1) = blobsStartOffset.addingReportingOverflow(rec.blobOffset)
            let (endOffset, ov2) = absOffset.addingReportingOverflow(UInt64(rec.blobLength))
            guard !ov1, !ov2, endOffset <= actualFileBytes else { throw SecurityBridgeError.invalidHandoffEnvelope }
            expectedRelOffset += UInt64(rec.blobLength)
            index.records[idx].blobOffset = absOffset

            if activeCat != cat {
                if let prev = activeCat {
                    guard categoryRanges[prev] == nil else { throw SecurityBridgeError.invalidHandoffEnvelope }
                    categoryRanges[prev] = activeStart..<idx
                }
                activeCat = cat
                activeStart = idx
            }
        }
        if let prev = activeCat {
            guard categoryRanges[prev] == nil else { throw SecurityBridgeError.invalidHandoffEnvelope }
            categoryRanges[prev] = activeStart..<index.records.count
        }
        guard blobsStartOffset + expectedRelOffset == actualFileBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let count = index.records.count
        func check(_ positions: some Sequence<Int>) throws {
            for pos in positions where pos < 0 || pos >= count { throw SecurityBridgeError.invalidHandoffEnvelope }
        }
        try check(index.cipherIDIndex.values)
        for list in index.baseDomainIndex.values { try check(list) }
        for list in index.hostIndex.values { try check(list) }
        for list in index.rpIDIndex.values { try check(list) }
        for list in index.credentialIDIndex.values { try check(list) }
        try check(index.recentLoginIndices)

        for i in index.specialURIRules.indices {
            let rule = index.specialURIRules[i]
            let pos = Int(rule.locator.recordIndex)
            guard pos >= 0, pos < count else { throw SecurityBridgeError.invalidHandoffEnvelope }
            index.specialURIRules[i] = OVSnapSpecialURIRule(
                locator: index.records[pos].locator, rawURI: rule.rawURI, matchType: rule.matchType
            )
        }
        return categoryRanges
    }

    /// Extracts strictly zero-secret display metadata using the unlocked host `keyring`.
    /// NEVER decrypts passwords, TOTP seeds, notes, card numbers/CVVs, identity secrets,
    /// custom fields, or FIDO2 passkey private keys.
    private static func extractDisplayRecord(
        from row: AutoFillSnapshotCipher, accountID: String, recordIndex: UInt32,
        blobOffset: UInt64, blobLength: UInt32, keyring: VaultKeyring?
    ) async -> OVSnapDisplayRecord {
        func make(
            title: String = "", subtitle: String? = nil, username: String? = nil,
            uris: [OVSnapDisplayURI] = [], domains: [String] = [],
            hasPassword: Bool = false, hasTOTP: Bool = false, passkeys: [OVSnapDisplayPasskey] = []
        ) -> OVSnapDisplayRecord {
            OVSnapDisplayRecord(
                recordIndex: recordIndex, id: row.id, type: row.type, reprompt: row.reprompt,
                edit: row.edit, viewPassword: row.viewPassword, revisionDate: row.revisionDate,
                title: title, subtitle: subtitle, username: username, uris: uris, domains: domains,
                hasPassword: hasPassword, hasTOTP: hasTOTP, passkeys: passkeys,
                blobOffset: blobOffset, blobLength: blobLength
            )
        }

        guard let keyring, let category = OVSnapFormat.category(for: row.type),
              let rawName = row.encName, let encName = try? EncString(parsing: rawName) else {
            return make()
        }

        let cipherKey: SymmetricCryptoKey?
        if let rawKey = row.encCipherKey, !rawKey.isEmpty {
            guard let encKey = try? EncString(parsing: rawKey),
                  let unwrapped = try? await keyring.unwrapCipherKey(encKey, accountID: accountID, organizationID: row.organizationID) else {
                return make()
            }
            cipherKey = unwrapped
        } else {
            cipherKey = nil
        }
        defer { cipherKey?.erase() }

        func dec(_ enc: EncString?) async -> String? {
            guard let enc else { return nil }
            return try? await keyring.decryptString(enc, accountID: accountID, organizationID: row.organizationID, cipherKey: cipherKey)
        }

        guard let title = await dec(encName) else { return make() }
        let payload = row.encBlob.flatMap { $0.isEmpty ? nil : (try? CipherPayload.decode(from: $0)) }

        switch category {
        case .login:
            guard let login = payload?.login else { return make(title: title) }
            let rawUser = await dec(login.username)
            let username = (rawUser?.isEmpty == false) ? rawUser : nil
            let trimmedSub = username?.trimmingCharacters(in: .whitespacesAndNewlines)

            var uris: [OVSnapDisplayURI] = []
            var domains: [String] = []
            var seenDomains = Set<String>()
            for uriModel in login.uris ?? [] {
                guard let rawURI = await dec(uriModel.uri) else { continue }
                let norm = BlindIndex.normalizeDomain(rawURI)
                uris.append(OVSnapDisplayURI(rawURI: rawURI, host: norm?.host, registrableDomain: norm?.registrableDomain, matchType: uriModel.match?.rawValue))
                if uriModel.match != .never, let host = norm?.host, seenDomains.insert(host).inserted { domains.append(host) }
            }

            var passkeys: [OVSnapDisplayPasskey] = []
            for pk in login.fido2Credentials ?? [] {
                // Strictly NEVER decrypt `pk.keyValue` (private key) or `pk.userHandle`.
                guard let rawRPID = await dec(pk.rpId), let rpID = BlindIndex.normalizeRPID(rawRPID),
                      let rawCredID = await dec(pk.credentialId), let credID = decodeCredentialIDBytes(rawCredID), !credID.isEmpty else {
                    continue
                }
                let disc = await dec(pk.discoverable)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() != "false"
                passkeys.append(OVSnapDisplayPasskey(
                    credentialID: credID, rpID: rpID, rpName: await dec(pk.rpName),
                    userName: await dec(pk.userName), userDisplayName: await dec(pk.userDisplayName), isDiscoverable: disc
                ))
            }
            return make(
                title: title, subtitle: (trimmedSub?.isEmpty == false) ? trimmedSub : nil, username: username,
                uris: uris, domains: domains, hasPassword: login.password != nil, hasTOTP: login.totp != nil, passkeys: passkeys
            )

        case .card:
            let parts = [await dec(payload?.card?.brand), await dec(payload?.card?.cardholderName)]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
            return make(title: title, subtitle: parts.isEmpty ? nil : parts.joined(separator: " · "))

        case .identity:
            let full = [await dec(payload?.identity?.firstName), await dec(payload?.identity?.lastName)]
                .compactMap { $0?.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }.joined(separator: " ")
            let chosen = !full.isEmpty ? full : await dec(payload?.identity?.email)?.trimmingCharacters(in: .whitespacesAndNewlines)
            return make(title: title, subtitle: (chosen?.isEmpty == false) ? chosen : nil)

        case .secureNote:
            return make(title: title)
        }
    }

    private static func decodeCredentialIDBytes(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        return Base64URL.decode(trimmed) ?? Data(base64Encoded: trimmed)
    }
}
