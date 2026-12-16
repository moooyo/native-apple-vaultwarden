import CryptoKit
import Darwin
import Foundation
import VaultPrimitives

// MARK: - Snapshot Domain Models

/// Minimal active personal cipher ciphertext record stored in a sealed `OVS2` AutoFill snapshot.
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

/// Complete input assembled by the host process to atomically publish an `OVS2` snapshot.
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

/// Non-secret URI descriptor stored in the sealed `OVS2` snapshot.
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

/// Non-secret passkey descriptor stored in the sealed `OVS2` snapshot.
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

/// Zero-secret display metadata record stored in the sealed `OVS2` snapshot.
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
        passkeys: [AutoFillDisplayPasskey]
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
    }
}

/// Special URI rule (`.regex` or unnormalizable `.startsWith`/`.exact`) indexed on open.
public struct AutoFillSpecialURIRule: Sendable, Equatable {
    public let recordIndex: Int
    public let rawURI: String
    public let matchType: Int
}

/// Complete GCM-authenticated payload for an `OVS2` AutoFill snapshot.
private struct AutoFillSnapshotEnvelope: Codable, Sendable {
    let accountID: String
    let publishedAtEpochSeconds: Int64
    let equivalentDomains: [[String]]
    let recentCipherIDs: [String]
    let records: [AutoFillDisplayRecord]
    let ciphersByID: [String: AutoFillSnapshotCipher]
}

// MARK: - Format Constants

private enum OVS2Format {
    static let magic = Data("OVS2".utf8) // 4 bytes
    static let headerLength = 4
    static let maximumFileBytes = 64 * 1_024 * 1_024 // 64 MiB

    static func makeAAD(accountID: String) -> Data {
        var aad = Data(capacity: magic.count + accountID.utf8.count)
        aad.append(magic)
        aad.append(contentsOf: accountID.utf8)
        return aad
    }
}

// MARK: - In-Memory Authenticated Snapshot Reader (Zero Open File Descriptors)

/// Read-only in-memory handle for a fully authenticated `OVS2` AutoFill snapshot.
///
/// Holds zero open file descriptors, authenticates both display metadata and ciphertext payloads
/// under a single AES-256-GCM tag, and serves $O(1)$ lookups by cipher ID, domain, host, RP ID,
/// and credential ID.
public actor AutoFillSnapshotReader {
    public let accountID: String
    public let publishedAt: Date
    public let equivalentDomains: [[String]]

    private var records: [AutoFillDisplayRecord]
    private var ciphersByID: [String: AutoFillSnapshotCipher]
    private var byCipherID: [String: Int]
    private var byBaseDomain: [String: [Int]]
    private var byHost: [String: [Int]]
    private var byRPID: [String: [Int]]
    private var byCredentialID: [Data: [Int]]
    private var specialURIRules: [AutoFillSpecialURIRule]
    private var recentLoginIndices: [Int]

    fileprivate init(envelope: AutoFillSnapshotEnvelope) throws {
        self.accountID = envelope.accountID
        self.publishedAt = Date(timeIntervalSince1970: TimeInterval(envelope.publishedAtEpochSeconds))
        self.equivalentDomains = envelope.equivalentDomains
        self.records = envelope.records
        self.ciphersByID = envelope.ciphersByID

        var byID: [String: Int] = Dictionary(minimumCapacity: envelope.records.count)
        var byBase: [String: [Int]] = [:]
        var byHostMap: [String: [Int]] = [:]
        var byRP: [String: [Int]] = [:]
        var byCred: [Data: [Int]] = [:]
        var special: [AutoFillSpecialURIRule] = []

        for (idx, record) in envelope.records.enumerated() {
            guard let cipher = envelope.ciphersByID[record.id],
                  cipher.id == record.id,
                  cipher.type == record.type,
                  cipher.reprompt == record.reprompt else {
                throw SecurityBridgeError.invalidHandoffEnvelope
            }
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
        for recentID in envelope.recentCipherIDs {
            if let idx = byID[recentID],
               envelope.records[idx].type == CipherType.login.rawValue,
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

    /// Clears all in-memory snapshot metadata and ciphertext records.
    public func close() {
        records.removeAll()
        ciphersByID.removeAll()
        byCipherID.removeAll()
        byBaseDomain.removeAll()
        byHost.removeAll()
        byRPID.removeAll()
        byCredentialID.removeAll()
        specialURIRules.removeAll()
        recentLoginIndices.removeAll()
    }

    // MARK: - In-Memory Metadata & Cipher Queries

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

    public func loadCipher(id cipherID: String) throws -> AutoFillSnapshotCipher? {
        guard let record = record(forCipherID: cipherID) else { return nil }
        return try loadCipher(for: record)
    }

    public func loadCipher(for record: AutoFillDisplayRecord) throws -> AutoFillSnapshotCipher {
        guard let cipher = ciphersByID[record.id],
              cipher.id == record.id,
              cipher.type == record.type,
              cipher.reprompt == record.reprompt else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        return cipher
    }
}

// MARK: - OVS2 Snapshot Store

/// Atomic publisher and opener for single-sealed `OVS2` AutoFill snapshots under
/// `<AppGroup>/snapshots/<accountTag>.ovsnap`.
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

    /// Atomically publishes a fully GCM-authenticated `OVS2` snapshot for `input.accountID`.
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
            SymmetricKey(data: bytes)
        }

        var displayRecords: [AutoFillDisplayRecord] = []
        displayRecords.reserveCapacity(input.ciphers.count)
        var ciphersByID: [String: AutoFillSnapshotCipher] = Dictionary(minimumCapacity: input.ciphers.count)

        for cipher in input.ciphers {
            guard cipher.type != CipherType.sshKey.rawValue else { continue }

            let display: AutoFillDisplayRecord
            if let precomputedMap = input.precomputedDisplays {
                guard let precomputed = precomputedMap[cipher.id] else { continue }
                display = AutoFillDisplayRecord(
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
                    passkeys: precomputed.passkeys
                )
            } else {
                guard let recordInput = cipher.toRecordInput(accountID: input.accountID) else {
                    continue
                }
                let detail: PlaintextCipher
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
                display = Self.buildDisplayRecord(cipher: cipher, detail: detail)
            }

            displayRecords.append(display)
            ciphersByID[cipher.id] = cipher
        }

        let envelope = AutoFillSnapshotEnvelope(
            accountID: input.accountID,
            publishedAtEpochSeconds: Int64(input.publishedAt.timeIntervalSince1970),
            equivalentDomains: input.equivalentDomains,
            recentCipherIDs: input.recentCipherIDs,
            records: displayRecords,
            ciphersByID: ciphersByID
        )
        let plaintext = try JSONEncoder().encode(envelope)
        let aad = OVS2Format.makeAAD(accountID: input.accountID)
        let sealedBox = try AES.GCM.seal(plaintext, using: symmetricKey, authenticating: aad)
        guard let combined = sealedBox.combined else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        var fileBytes = Data(capacity: OVS2Format.headerLength + combined.count)
        fileBytes.append(OVS2Format.magic)
        fileBytes.append(combined)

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

    /// Reads, authenticates, and decrypts `accountID`'s `OVS2` snapshot without retaining any open `fd`.
    public func openSnapshot(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> AutoFillSnapshotReader {
        guard !accountID.isEmpty else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let fileURL = Self.snapshotURL(in: directoryURL, accountID: accountID)
        let fileBytes = try Self.readRegularFileNoFollow(at: fileURL, maxBytes: OVS2Format.maximumFileBytes)
        guard fileBytes.count >= OVS2Format.headerLength else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard fileBytes.prefix(OVS2Format.headerLength) == OVS2Format.magic else {
            throw SecurityBridgeError.unsupportedSnapshotVersion
        }
        let sealedPayload = fileBytes.dropFirst(OVS2Format.headerLength)
        guard sealedPayload.count >= 28 else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let keyBuffer = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        defer { keyBuffer.erase() }

        let symmetricKey: SymmetricKey = try keyBuffer.withLiveBytes { bytes in
            SymmetricKey(data: bytes)
        }

        let plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(combined: sealedPayload)
            plaintext = try AES.GCM.open(box, using: symmetricKey, authenticating: OVS2Format.makeAAD(accountID: accountID))
        } catch {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        guard let envelope = try? JSONDecoder().decode(AutoFillSnapshotEnvelope.self, from: plaintext),
              envelope.accountID == accountID else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        return try AutoFillSnapshotReader(envelope: envelope)
    }

    /// Returns `true` when an `OVS2` snapshot file exists for `accountID`.
    public func hasSnapshot(accountID: String) -> Bool {
        guard !accountID.isEmpty else { return false }
        let fileURL = Self.snapshotURL(in: directoryURL, accountID: accountID)
        let fd = Darwin.open(fileURL.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { return false }
        defer { _ = Darwin.close(fd) }
        var magic = Data(count: OVS2Format.headerLength)
        let readCount = magic.withUnsafeMutableBytes { buf -> Int in
            guard let base = buf.baseAddress else { return -1 }
            return Darwin.pread(fd, base, OVS2Format.headerLength, 0)
        }
        return readCount == OVS2Format.headerLength && magic == OVS2Format.magic
    }

    /// Deletes `accountID`'s snapshot file if present.
    public func deleteSnapshot(accountID: String) {
        guard !accountID.isEmpty else { return }
        let fileURL = Self.snapshotURL(in: directoryURL, accountID: accountID)
        try? FileManager.default.removeItem(at: fileURL)
    }

    // MARK: - Private Helpers

    private static func readRegularFileNoFollow(at url: URL, maxBytes: Int) throws -> Data {
        let fd = Darwin.open(url.path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        if fd < 0 {
            if errno == ENOENT {
                throw SecurityBridgeError.notFound
            }
            throw SecurityBridgeError.storageUnavailable
        }
        defer { _ = Darwin.close(fd) }

        var st = stat()
        guard Darwin.fstat(fd, &st) == 0,
              (st.st_mode & S_IFMT) == S_IFREG else {
            throw SecurityBridgeError.storageUnavailable
        }
        let size = Int(st.st_size)
        guard size >= 0, size <= maxBytes else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }
        guard size > 0 else { return Data() }

        var data = Data(count: size)
        try data.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else {
                throw SecurityBridgeError.storageUnavailable
            }
            var total = 0
            while total < size {
                let n = Darwin.read(fd, base.advanced(by: total), size - total)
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

    private static func buildDisplayRecord(
        cipher: AutoFillSnapshotCipher,
        detail: PlaintextCipher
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
            passkeys: passkeys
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
