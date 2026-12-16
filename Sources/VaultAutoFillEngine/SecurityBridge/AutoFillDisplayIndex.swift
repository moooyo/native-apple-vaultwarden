import CryptoKit
import Foundation
import VaultPrimitives
@_exported import VaultStorage

// MARK: - Zero-Secret AutoFill Display Models

/// Bitmask flags stored in SQLite `display_index.kind_flags` for fast modality filtering.
public enum AutoFillDisplayKindFlags {
    public static let password: Int = 1 << 0
    public static let totp: Int = 1 << 1
    public static let passkey: Int = 1 << 2
    public static let textInsert: Int = 1 << 3
}

/// Precomputed zero-secret display metadata produced by host single-pass vault decryption so
/// `AutoFillDisplayIndex` never re-decrypts ciphers or materializes plaintext secrets.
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

/// Non-secret URI descriptor sealed per-row in SQLite `display_index`.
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

/// Non-secret passkey descriptor sealed per-row in SQLite `display_index`.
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

/// Zero-secret display metadata record sealed per-row in SQLite `display_index`.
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

    public var kindFlags: Int {
        var mask = 0
        if hasPassword { mask |= AutoFillDisplayKindFlags.password }
        if hasTOTP { mask |= AutoFillDisplayKindFlags.totp }
        if !passkeys.isEmpty { mask |= AutoFillDisplayKindFlags.passkey }
        if reprompt == 0 && (type == CipherType.login.rawValue || type == CipherType.card.rawValue
            || type == CipherType.identity.rawValue || type == CipherType.secureNote.rawValue) {
            mask |= AutoFillDisplayKindFlags.textInsert
        }
        return mask
    }
}

// MARK: - Sealed SQLite Display Index Codec & Publisher

/// Per-row AES-256-GCM codec and keyed HMAC-SHA256 token indexer for SQLite `display_index`.
///
/// Replaces monolithic `OVS2` snapshot files with O(1) indexed SQLite lookups and ~1–2 MB peak RAM
/// inside the AutoFill Credential Provider Extension.
public enum AutoFillDisplayIndex {
    private static let sealHKDFInfo = "OpenVault.DisplayIndex.v1"
    private static let tokenHKDFInfo = "OpenVault.DisplayIndexTokens.v1"
    private static let specialURITokenPayload = Data("__special_uri_rule__".utf8)

    public struct DerivedKeys: Sendable {
        let sealKey: SymmetricKey
        let tokenKey: SymmetricKey
    }

    public static func deriveKeys(accountID: String, keyring: VaultKeyring) async throws -> DerivedKeys {
        let sealBuf = try await keyring.derivePurposeKey(accountID: accountID, info: sealHKDFInfo)
        defer { sealBuf.erase() }
        let tokenBuf = try await keyring.derivePurposeKey(accountID: accountID, info: tokenHKDFInfo)
        defer { tokenBuf.erase() }
        let sealKey = try sealBuf.withLiveBytes { SymmetricKey(data: $0) }
        let tokenKey = try tokenBuf.withLiveBytes { SymmetricKey(data: $0) }
        return DerivedKeys(sealKey: sealKey, tokenKey: tokenKey)
    }

    /// Computes the keyed HMAC-SHA256 token digest used for O(1) SQLite JOIN lookups.
    public static func tokenHash(
        kind: DisplayIndexTokenKind,
        value: Data,
        keys: DerivedKeys
    ) -> Data {
        var input = Data(capacity: 1 + value.count)
        input.append(UInt8(truncatingIfNeeded: kind.rawValue))
        input.append(value)
        return Data(HMAC<SHA256>.authenticationCode(for: input, using: keys.tokenKey))
    }

    public static func tokenHash(
        kind: DisplayIndexTokenKind,
        string: String,
        keys: DerivedKeys
    ) -> Data {
        tokenHash(kind: kind, value: Data(string.lowercased().utf8), keys: keys)
    }

    public static func specialURIRuleTokenHash(keys: DerivedKeys) -> Data {
        tokenHash(kind: .specialURIRule, value: specialURITokenPayload, keys: keys)
    }

    /// Seals one `AutoFillDisplayRecord` with AES-256-GCM and extracts all O(1) HMAC lookup tokens.
    public static func seal(
        record: AutoFillDisplayRecord,
        accountID: String,
        keys: DerivedKeys
    ) throws -> (row: SealedDisplayIndexRow, tokens: [DisplayIndexToken]) {
        let plaintext = try JSONEncoder().encode(record)
        let aad = Data("OpenVault.DisplayIndex.v1:\(accountID):\(record.id)".utf8)
        let sealed = try AES.GCM.seal(plaintext, using: keys.sealKey, authenticating: aad)
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.invalidHandoffEnvelope
        }

        let row = SealedDisplayIndexRow(
            cipherID: record.id,
            kindFlags: record.kindFlags,
            encIndexBlob: combined,
            updatedAt: Date()
        )
        return (row, extractTokens(from: record, keys: keys))
    }

    /// Opens and authenticates a sealed SQLite `display_index` row.
    public static func open(
        row: SealedDisplayIndexRow,
        accountID: String,
        keys: DerivedKeys
    ) -> AutoFillDisplayRecord? {
        let aad = Data("OpenVault.DisplayIndex.v1:\(accountID):\(row.cipherID)".utf8)
        guard let box = try? AES.GCM.SealedBox(combined: row.encIndexBlob),
              let plaintext = try? AES.GCM.open(box, using: keys.sealKey, authenticating: aad),
              let record = try? JSONDecoder().decode(AutoFillDisplayRecord.self, from: plaintext),
              record.id == row.cipherID else {
            return nil
        }
        return record
    }

    /// Builds a zero-secret `AutoFillDisplayRecord` directly from a `PlaintextCipher`.
    public static func makeRecord(
        id: String,
        revisionDate: Date,
        plaintext: PlaintextCipher
    ) -> AutoFillDisplayRecord {
        var displayURIs: [AutoFillDisplayURI] = []
        var domainSet = Set<String>()
        var domains: [String] = []
        var displayPasskeys: [AutoFillDisplayPasskey] = []
        var hasPassword = false
        var hasTOTP = false
        var username: String?
        var subtitle: String?

        switch plaintext.type {
        case .login:
            if let login = plaintext.login {
                username = nonEmpty(login.username)
                subtitle = username
                hasPassword = nonEmpty(login.password) != nil
                hasTOTP = nonEmpty(login.totp) != nil

                for uri in login.uris {
                    let raw = uri.uri.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !raw.isEmpty else { continue }
                    let normalized = DomainNormalizer.normalizeDomain(raw)
                    displayURIs.append(
                        AutoFillDisplayURI(
                            rawURI: raw,
                            host: normalized?.host,
                            registrableDomain: normalized?.registrableDomain,
                            matchType: uri.match?.rawValue
                        )
                    )
                    if let host = normalized?.host, domainSet.insert(host).inserted {
                        domains.append(host)
                    }
                }

                for pk in login.passkeys {
                    guard let rawRP = pk.rpID,
                          let normalizedRP = DomainNormalizer.normalizeRPID(rawRP),
                          let rawCredID = pk.credentialID,
                          let credBytes = VaultKeyring.decodeCredentialIDBytes(rawCredID),
                          !credBytes.isEmpty else {
                        continue
                    }
                    displayPasskeys.append(
                        AutoFillDisplayPasskey(
                            credentialID: credBytes,
                            rpID: normalizedRP,
                            rpName: nonEmpty(pk.rpName),
                            userName: nonEmpty(pk.userName),
                            userDisplayName: nonEmpty(pk.userDisplayName),
                            isDiscoverable: (pk.discoverable?.lowercased() ?? "true") != "false"
                        )
                    )
                }
            }

        case .card:
            if let card = plaintext.card {
                let parts = [nonEmpty(card.brand), nonEmpty(card.cardholderName)].compactMap { $0 }
                subtitle = parts.isEmpty ? nil : parts.joined(separator: " · ")
            }

        case .identity:
            if let identity = plaintext.identity {
                let fullName = [identity.firstName, identity.lastName]
                    .compactMap(nonEmpty)
                    .joined(separator: " ")
                subtitle = nonEmpty(fullName) ?? nonEmpty(identity.email) ?? nonEmpty(identity.company)
            }

        case .secureNote, .sshKey:
            subtitle = nil
        }

        let title = nonEmpty(plaintext.name) ?? "Untitled"
        return AutoFillDisplayRecord(
            id: id,
            type: plaintext.type.rawValue,
            reprompt: plaintext.reprompt,
            revisionDate: BitwardenJSON.formatISO8601Date(revisionDate),
            title: title,
            subtitle: subtitle,
            username: username,
            uris: displayURIs,
            domains: domains,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            passkeys: displayPasskeys
        )
    }

    /// Atomically replaces all sealed `display_index` rows for `accountID` in SQLite.
    public static func publishAll(
        accountID: String,
        ciphers: [CipherResponse],
        precomputedDisplays: [String: AutoFillDisplayRecordInput]? = nil,
        store: VaultSQLiteStore,
        keyring: VaultKeyring
    ) async throws {
        let keys = try await deriveKeys(accountID: accountID, keyring: keyring)
        var entries: [(row: SealedDisplayIndexRow, tokens: [DisplayIndexToken])] = []
        entries.reserveCapacity(ciphers.count)

        for cipher in ciphers {
            guard cipher.organizationId == nil,
                  cipher.deletedDate == nil,
                  cipher.archivedDate == nil,
                  cipher.type != .sshKey else {
                continue
            }

            let record: AutoFillDisplayRecord
            if let pre = precomputedDisplays?[cipher.id] {
                record = AutoFillDisplayRecord(
                    id: cipher.id,
                    type: cipher.type.rawValue,
                    reprompt: cipher.reprompt,
                    revisionDate: BitwardenJSON.formatISO8601Date(cipher.revisionDate),
                    title: pre.title,
                    subtitle: pre.subtitle,
                    username: pre.username,
                    uris: pre.uris,
                    domains: pre.domains,
                    hasPassword: pre.hasPassword,
                    hasTOTP: pre.hasTOTP,
                    passkeys: pre.passkeys
                )
            } else {
                let input = CipherRecordInput(accountID: accountID, response: cipher)
                guard let detail = try? await keyring.decryptDetail(accountID: accountID, record: input) else {
                    continue
                }
                record = makeRecord(id: cipher.id, revisionDate: cipher.revisionDate, plaintext: detail)
            }

            if let sealed = try? seal(record: record, accountID: accountID, keys: keys) {
                entries.append(sealed)
            }
        }

        try await store.replaceAllDisplayIndex(accountID: accountID, entries: entries)
    }

    /// Upserts (or deletes if inactive/trashed/archived/SSH) one cipher's `display_index` row in O(1).
    public static func publishSingle(
        accountID: String,
        cipher: CipherResponse,
        plaintext: PlaintextCipher? = nil,
        store: VaultSQLiteStore,
        keyring: VaultKeyring
    ) async throws {
        guard cipher.organizationId == nil,
              cipher.deletedDate == nil,
              cipher.archivedDate == nil,
              cipher.type != .sshKey else {
            try await store.deleteDisplayIndexRow(cipherID: cipher.id, accountID: accountID)
            return
        }
        let entry = try await buildEntry(accountID: accountID, cipher: cipher, plaintext: plaintext, keyring: keyring)
        try await store.upsertDisplayIndexRow(entry.row, tokens: entry.tokens, accountID: accountID)
    }

    /// Builds a sealed `(row, tokens)` pair ready for atomic `applyOptimisticCipherMutation` / `completeOutboxMutation`.
    public static func buildEntry(
        accountID: String,
        cipher: CipherResponse,
        plaintext: PlaintextCipher? = nil,
        keyring: VaultKeyring
    ) async throws -> (row: SealedDisplayIndexRow, tokens: [DisplayIndexToken]) {
        let keys = try await deriveKeys(accountID: accountID, keyring: keyring)
        let resolvedDetail: PlaintextCipher
        if let plaintext {
            resolvedDetail = plaintext
        } else {
            resolvedDetail = try await keyring.decryptDetail(
                accountID: accountID,
                record: CipherRecordInput(accountID: accountID, response: cipher)
            )
        }
        let record = makeRecord(id: cipher.id, revisionDate: cipher.revisionDate, plaintext: resolvedDetail)
        return try seal(record: record, accountID: accountID, keys: keys)
    }

    // MARK: - Private Token Extraction

    private static func extractTokens(
        from record: AutoFillDisplayRecord,
        keys: DerivedKeys
    ) -> [DisplayIndexToken] {
        guard record.type == CipherType.login.rawValue else { return [] }
        var seen = Set<DisplayIndexToken>()
        var tokens: [DisplayIndexToken] = []

        func append(_ kind: DisplayIndexTokenKind, hash: Data) {
            let tok = DisplayIndexToken(kind: kind, hash: hash)
            if seen.insert(tok).inserted {
                tokens.append(tok)
            }
        }

        for uri in record.uris {
            let match = uri.matchType.flatMap(UriMatchType.init(rawValue:)) ?? .domain
            guard match != .never else { continue }
            switch match {
            case .regex:
                append(.specialURIRule, hash: specialURIRuleTokenHash(keys: keys))
            case .startsWith, .exact:
                if let host = uri.host {
                    append(.host, hash: tokenHash(kind: .host, string: host, keys: keys))
                }
                if let base = uri.registrableDomain {
                    append(.baseDomain, hash: tokenHash(kind: .baseDomain, string: base, keys: keys))
                }
                if uri.host == nil && uri.registrableDomain == nil {
                    append(.specialURIRule, hash: specialURIRuleTokenHash(keys: keys))
                }
            case .domain, .host:
                if let base = uri.registrableDomain {
                    append(.baseDomain, hash: tokenHash(kind: .baseDomain, string: base, keys: keys))
                }
                if let host = uri.host {
                    append(.host, hash: tokenHash(kind: .host, string: host, keys: keys))
                }
            case .never:
                break
            }
        }

        for pk in record.passkeys {
            append(.rpID, hash: tokenHash(kind: .rpID, string: pk.rpID, keys: keys))
            append(.credentialID, hash: tokenHash(kind: .credentialID, value: pk.credentialID, keys: keys))
        }

        return tokens
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
}
