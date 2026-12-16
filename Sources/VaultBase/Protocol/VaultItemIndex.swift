import Foundation

/// Bitmask flags stored in SQLite `item_index.kind_flags` for fast modality filtering.
public enum VaultItemKindFlags {
    public static let password: Int = 1 << 0
    public static let totp: Int = 1 << 1
    public static let passkey: Int = 1 << 2
    public static let textInsert: Int = 1 << 3
}

/// Canonical passkey `credentialId` codec accepting UUID, Base64URL, or standard Base64.
public enum CredentialIDCodec {
    public static func decode(_ raw: String) -> Data? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.count == 36, trimmed.contains("-"), let uuid = UUID(uuidString: trimmed) {
            return withUnsafeBytes(of: uuid.uuid) { Data($0) }
        }
        if let b64url = Base64URL.decode(trimmed), !b64url.isEmpty {
            return b64url
        }
        if let b64 = Data(base64Encoded: trimmed), !b64.isEmpty {
            return b64
        }
        return nil
    }

    /// Canonicalizes a passkey `credentialId` into unpadded Base64URL over its raw bytes.
    public static func canonicalize(_ raw: String) -> String? {
        guard let bytes = decode(raw) else { return nil }
        return Base64URL.encode(bytes)
    }
}

/// Non-secret URI descriptor stored inside `VaultItemIndex`.
///
/// Normalized with `DomainNormalizer.normalizeURI(_:)` so web URLs, bare hostnames,
/// `iosapp://`, and `androidapp://` schemes are matched consistently across host & AutoFill.
public struct IndexedURI: Codable, Sendable, Equatable, Hashable {
    public let rawURI: String
    public let host: String?
    public let registrableDomain: String?
    public let matchType: UriMatchType?

    public init(
        rawURI: String,
        host: String?,
        registrableDomain: String?,
        matchType: UriMatchType?
    ) {
        self.rawURI = rawURI
        self.host = host
        self.registrableDomain = registrableDomain
        self.matchType = matchType
    }

    public static func from(_ uri: PlaintextUri) -> IndexedURI? {
        let raw = uri.uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.isEmpty else { return nil }
        let normalized = DomainNormalizer.normalizeURI(raw)
        return IndexedURI(
            rawURI: raw,
            host: normalized?.host,
            registrableDomain: normalized?.registrableDomain,
            matchType: uri.match
        )
    }
}

/// Non-secret passkey descriptor stored inside `VaultItemIndex`.
/// Strictly excludes private key material (`keyValue`).
public struct IndexedPasskey: Codable, Sendable, Equatable, Hashable {
    public let credentialID: Data
    public let rawCredentialID: String
    public let rpID: String
    public let rpName: String?
    public let userHandle: String?
    public let userName: String?
    public let userDisplayName: String?
    public let isDiscoverable: Bool
    public let hasValidPrivateKey: Bool

    public init(
        credentialID: Data,
        rawCredentialID: String,
        rpID: String,
        rpName: String? = nil,
        userHandle: String? = nil,
        userName: String? = nil,
        userDisplayName: String? = nil,
        isDiscoverable: Bool = true,
        hasValidPrivateKey: Bool = true
    ) {
        self.credentialID = credentialID
        self.rawCredentialID = rawCredentialID
        self.rpID = rpID
        self.rpName = rpName
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.isDiscoverable = isDiscoverable
        self.hasValidPrivateKey = hasValidPrivateKey
    }
}

/// Unified zero-secret projection of a personal vault cipher.
///
/// Replaces `CipherSummary`, `SearchDocumentCipher`, `LoginIdentityProjection`, and
/// `AutoFillDisplayRecord` with a single canonical representation powering host lists,
/// instant search, OS `ASCredentialIdentityStore` publication, and AutoFill matching.
///
/// Security invariant: NEVER contains passwords, notes, CVVs, SSNs, TOTP seeds,
/// hidden custom fields, passkey private keys, or SSH private keys.
public struct VaultItemIndex: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String
    public let type: CipherType
    public let name: String
    public let subtitle: String?
    public var folderID: String?
    public var favorite: Bool
    public let reprompt: Int
    public let username: String?
    public let uris: [IndexedURI]
    public let domains: [String]
    public let hasPassword: Bool
    public let hasTOTP: Bool
    public let hasValidTOTP: Bool
    public let passkeys: [IndexedPasskey]
    public let hasAttachments: Bool
    /// Pre-lowercased non-secret searchable text tokens.
    public let searchTerms: [String]
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?

    public var isTrashed: Bool { deletedDate != nil }
    public var isArchived: Bool { archivedDate != nil && deletedDate == nil }
    public var isActive: Bool { deletedDate == nil && archivedDate == nil }
    public var hasPasskey: Bool { !passkeys.isEmpty }

    /// Bitmask of AutoFill credential modalities for SQLite `item_index.kind_flags`.
    public var kindFlags: Int {
        guard isActive else { return 0 }
        var mask = 0
        if hasPassword { mask |= VaultItemKindFlags.password }
        if hasTOTP { mask |= VaultItemKindFlags.totp }
        if !passkeys.isEmpty { mask |= VaultItemKindFlags.passkey }
        if reprompt == 0 && (type == .login || type == .card || type == .identity || type == .secureNote) {
            mask |= VaultItemKindFlags.textInsert
        }
        return mask
    }

    public init(
        id: String,
        type: CipherType,
        name: String,
        subtitle: String? = nil,
        folderID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        username: String? = nil,
        uris: [IndexedURI] = [],
        domains: [String] = [],
        hasPassword: Bool = false,
        hasTOTP: Bool = false,
        hasValidTOTP: Bool = false,
        passkeys: [IndexedPasskey] = [],
        hasAttachments: Bool = false,
        searchTerms: [String] = [],
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.subtitle = subtitle
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
        self.username = username
        self.uris = uris
        self.domains = domains
        self.hasPassword = hasPassword
        self.hasTOTP = hasTOTP
        self.hasValidTOTP = hasValidTOTP
        self.passkeys = passkeys
        self.hasAttachments = hasAttachments
        self.searchTerms = searchTerms
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }

    /// Builds a canonical zero-secret `VaultItemIndex` directly from a decrypted `PlaintextCipher`.
    public static func build(
        id: String,
        revisionDate: Date,
        plaintext: PlaintextCipher
    ) -> VaultItemIndex {
        var indexedURIs: [IndexedURI] = []
        var domainSet = Set<String>()
        var domains: [String] = []
        var indexedPasskeys: [IndexedPasskey] = []
        var searchTerms: [String] = []
        var seenTerms = Set<String>()

        func appendTerm(_ value: String?) {
            guard let trimmed = Self.nonEmpty(value) else { return }
            let lowered = trimmed.lowercased()
            if seenTerms.insert(lowered).inserted {
                searchTerms.append(lowered)
            }
        }

        var hasPassword = false
        var hasTOTP = false
        var hasValidTOTP = false
        var username: String?
        var subtitle: String?

        let title = Self.nonEmpty(plaintext.name) ?? "Untitled"
        appendTerm(title)

        switch plaintext.body {
        case .login(let login):
            username = Self.nonEmpty(login.username)
            appendTerm(username)

            hasPassword = Self.nonEmpty(login.password) != nil
            if let totpRaw = Self.nonEmpty(login.totp) {
                hasTOTP = true
                hasValidTOTP = (try? TOTP.parse(totpRaw)) != nil
            }

            for uri in login.uris {
                guard let entry = IndexedURI.from(uri) else { continue }
                indexedURIs.append(entry)
                appendTerm(entry.rawURI)
                if let host = entry.host {
                    appendTerm(host)
                    if domainSet.insert(host).inserted {
                        domains.append(host)
                    }
                }
            }

            for pk in login.passkeys {
                guard let rawRP = pk.rpID,
                      let normalizedRP = DomainNormalizer.normalizeRPID(rawRP),
                      let rawCredID = pk.credentialID,
                      let credBytes = CredentialIDCodec.decode(rawCredID),
                      !credBytes.isEmpty else {
                    continue
                }
                let validKey: Bool
                if let keyVal = Self.nonEmpty(pk.keyValue),
                   let der = Base64URL.decode(keyVal) ?? Data(base64Encoded: keyVal),
                   (try? CredentialKey(pkcs8Representation: der)) != nil {
                    validKey = true
                } else {
                    validKey = false
                }
                indexedPasskeys.append(
                    IndexedPasskey(
                        credentialID: credBytes,
                        rawCredentialID: rawCredID,
                        rpID: normalizedRP,
                        rpName: Self.nonEmpty(pk.rpName),
                        userHandle: Self.nonEmpty(pk.userHandle),
                        userName: Self.nonEmpty(pk.userName),
                        userDisplayName: Self.nonEmpty(pk.userDisplayName),
                        isDiscoverable: (pk.discoverable?.lowercased() ?? "true") != "false",
                        hasValidPrivateKey: validKey
                    )
                )
                appendTerm(normalizedRP)
                appendTerm(pk.rpName)
                appendTerm(pk.userName)
                appendTerm(pk.userDisplayName)
                if domainSet.insert(normalizedRP).inserted {
                    domains.append(normalizedRP)
                }
            }

            subtitle = username ?? domains.first

        case .card(let card):
            let brand = Self.nonEmpty(card.brand)
            let holder = Self.nonEmpty(card.cardholderName)
            let last4 = Self.extractLastFourDigits(card.number)
            let parts = [brand, last4.map { "•••• \($0)" }, holder].compactMap { $0 }
            subtitle = parts.isEmpty ? nil : parts.joined(separator: " · ")
            appendTerm(brand)
            appendTerm(holder)
            appendTerm(last4)

        case .identity(let identity):
            let fullName = [identity.firstName, identity.middleName, identity.lastName]
                .compactMap(Self.nonEmpty)
                .joined(separator: " ")
            subtitle = Self.nonEmpty(fullName) ?? Self.nonEmpty(identity.email) ?? Self.nonEmpty(identity.company)
            appendTerm(fullName)
            appendTerm(identity.email)
            appendTerm(identity.username)
            appendTerm(identity.company)
            appendTerm(identity.city)

        case .secureNote:
            subtitle = nil

        case .sshKey(let ssh):
            let fp = Self.nonEmpty(ssh.keyFingerprint)
            subtitle = fp
            appendTerm(fp)
            if let pub = Self.nonEmpty(ssh.publicKey) {
                let parts = pub.split(whereSeparator: \.isWhitespace)
                if parts.count >= 3 {
                    appendTerm(parts.dropFirst(2).joined(separator: " "))
                }
            }
        }

        // Non-hidden custom field names and values are safe to index for search.
        for field in plaintext.fields {
            appendTerm(field.name)
            if field.type != .hidden {
                appendTerm(field.value)
            }
        }

        return VaultItemIndex(
            id: id,
            type: plaintext.type,
            name: title,
            subtitle: subtitle,
            folderID: plaintext.folderID,
            favorite: plaintext.favorite,
            reprompt: plaintext.reprompt,
            username: username,
            uris: indexedURIs,
            domains: domains,
            hasPassword: hasPassword,
            hasTOTP: hasTOTP,
            hasValidTOTP: hasValidTOTP,
            passkeys: indexedPasskeys,
            hasAttachments: !plaintext.attachments.isEmpty,
            searchTerms: searchTerms,
            revisionDate: revisionDate,
            creationDate: plaintext.creationDate,
            deletedDate: plaintext.deletedDate,
            archivedDate: plaintext.archivedDate
        )
    }

    private static func nonEmpty(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    private static func extractLastFourDigits(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let digits = raw.filter(\.isNumber)
        guard digits.count >= 4 else { return nil }
        return String(digits.suffix(4))
    }
}

/// Lightweight UI-safe projection of a personal vault folder.
public struct FolderSummary: Identifiable, Codable, Sendable, Equatable, Hashable {
    public let id: String
    public let name: String
    public let itemCount: Int
    public let revisionDate: Date?

    public init(
        id: String,
        name: String,
        itemCount: Int = 0,
        revisionDate: Date? = nil
    ) {
        self.id = id
        self.name = name
        self.itemCount = itemCount
        self.revisionDate = revisionDate
    }
}

/// Visibility filter for querying ciphers from local storage.
public enum VaultScope: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case active
    case archived
    case trashed
    case all
}
