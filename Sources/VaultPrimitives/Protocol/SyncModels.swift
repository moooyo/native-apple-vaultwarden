import Foundation

// MARK: - Sync Response

/// Wire evidence survives lossy element decoding. Only a present, unpaged
/// inventory with no dropped members can certify absence in its own scope.
package enum FieldPresence: Sendable, Equatable { case missing, null, present }

/// Full `/api/sync` response.
///
/// `profile` is required (a missing or corrupt profile makes the vault unopenable).
/// `ciphers` and `folders` are decoded element-by-element via `Failable<T>`
/// so one malformed item never drops the rest of the vault.
public struct SyncResponse: Decodable, Sendable, Equatable {
    package enum Scope: String, Sendable, CaseIterable { case ciphers, folders }
    private var observations: [Scope: FieldPresence] = [:]

    package func presence(_ scope: Scope) -> FieldPresence {
        observations[scope] ?? .present
    }

    package func enumerated(_ scope: Scope) -> Bool {
        presence(scope) == .present
    }

    package var hasCompleteCiphers: Bool { enumerated(.ciphers) && droppedCipherErrors.isEmpty }

    public let profile: ProfileResponse
    public let cipherResults: [Failable<CipherResponse>]
    public let folderResults: [Failable<FolderResponse>]
    public let domains: DomainsResponse?

    public var ciphers: [CipherResponse] { cipherResults.compactMap(\.value) }
    public var droppedCipherErrors: [String] { cipherResults.compactMap(\.error) }

    public var folders: [FolderResponse] { folderResults.compactMap(\.value) }
    public var droppedFolderErrors: [String] { folderResults.compactMap(\.error) }

    public init(
        profile: ProfileResponse,
        ciphers: [CipherResponse] = [],
        folders: [FolderResponse] = [],
        domains: DomainsResponse? = nil
    ) {
        self.profile = profile
        self.cipherResults = ciphers.map(Failable.init(value:))
        self.folderResults = folders.map(Failable.init(value:))
        self.domains = domains
    }

    public init(
        profile: ProfileResponse,
        cipherResults: [Failable<CipherResponse>],
        folderResults: [Failable<FolderResponse>],
        domains: DomainsResponse? = nil
    ) {
        self.profile = profile
        self.cipherResults = cipherResults
        self.folderResults = folderResults
        self.domains = domains
    }

    enum CodingKeys: String, CodingKey {
        case profile
        case ciphers
        case folders
        case domains
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        _ = try container.presence(of: CodingKeys.profile)
        self.profile = try container.decode(ProfileResponse.self, forKey: CodingKeys.profile)
        for scope in Scope.allCases {
            guard let key = CodingKeys(rawValue: scope.rawValue) else { continue }
            let evidence = try container.presence(of: key)
            if evidence != .present { observations[scope] = evidence }
        }
        self.cipherResults = try container.decodeIfPresent([Failable<CipherResponse>].self, forKey: CodingKeys.ciphers) ?? []
        self.folderResults = try container.decodeIfPresent([Failable<FolderResponse>].self, forKey: CodingKeys.folders) ?? []
        self.domains = try container.decodeIfPresent(DomainsResponse.self, forKey: CodingKeys.domains)
    }
}

// MARK: - Equivalent Domains

/// Built-in global equivalent domain group returned inside `DomainsResponse`.
public struct GlobalEquivalentDomain: Codable, Sendable, Equatable {
    public let type: Int
    public let domains: [String]
    public let excluded: Bool

    public init(type: Int, domains: [String] = [], excluded: Bool = false) {
        self.type = type
        self.domains = domains
        self.excluded = excluded
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.type = try container.decode(Int.self, forKey: .type)
        self.domains = try container.decodeIfPresent([String].self, forKey: .domains) ?? []
        self.excluded = try container.decodeIfPresent(Bool.self, forKey: .excluded) ?? false
    }
}

/// Equivalent domain configuration returned inside `/api/sync`.
public struct DomainsResponse: Codable, Sendable, Equatable {
    public let equivalentDomains: [[String]]?
    public let globalEquivalentDomains: [GlobalEquivalentDomain]?

    public init(
        equivalentDomains: [[String]]? = nil,
        globalEquivalentDomains: [GlobalEquivalentDomain]? = nil
    ) {
        self.equivalentDomains = equivalentDomains
        self.globalEquivalentDomains = globalEquivalentDomains
    }
}

// MARK: - Profile

/// Account profile returned inside `/api/sync` and `/api/accounts/profile`.
public struct ProfileResponse: Codable, Sendable, Equatable {
    public let id: String
    public let email: String
    public let name: String?
    public let key: EncString?
    public let privateKey: EncString?
    public let securityStamp: String?
    public let emailVerified: Bool?
    public let twoFactorEnabled: Bool?
    public let usesKeyConnector: Bool?

    public init(
        id: String,
        email: String,
        name: String? = nil,
        key: EncString? = nil,
        privateKey: EncString? = nil,
        securityStamp: String? = nil,
        emailVerified: Bool? = nil,
        twoFactorEnabled: Bool? = nil,
        usesKeyConnector: Bool? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.key = key
        self.privateKey = privateKey
        self.securityStamp = securityStamp
        self.emailVerified = emailVerified
        self.twoFactorEnabled = twoFactorEnabled
        self.usesKeyConnector = usesKeyConnector
    }

    enum CodingKeys: String, CodingKey {
        case id
        case email
        case name
        case key
        case privateKey
        case securityStamp
        case emailVerified
        case twoFactorEnabled
        case usesKeyConnector
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decode(String.self, forKey: CodingKeys.id)
        self.email = try container.decode(String.self, forKey: CodingKeys.email)
        self.name = try container.decodeIfPresent(String.self, forKey: CodingKeys.name)
        self.key = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.key)
        self.privateKey = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.privateKey)
        self.securityStamp = try container.decodeIfPresent(String.self, forKey: CodingKeys.securityStamp)
        self.emailVerified = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.emailVerified)
        self.twoFactorEnabled = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.twoFactorEnabled)
        self.usesKeyConnector = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.usesKeyConnector)
    }
}

// MARK: - Folders

/// Vault folder returned by `/api/sync` or `/api/folders`.
public struct FolderResponse: Codable, Sendable, Equatable {
    public package(set) var id: String
    public let name: EncString
    public let revision: RevisionTimestamp
    public var revisionDate: Date { revision.date }

    public init(id: String, name: EncString, revisionDate: Date) {
        self.id = id
        self.name = name
        self.revision = RevisionTimestamp(date: revisionDate)
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case revision = "revisionDate"
    }
}

/// Response from attachment upload step 1 (`POST /api/ciphers/{id}/attachment/v2`).
public struct AttachmentUploadResponse: Codable, Sendable, Equatable {
    public let attachmentId: String
    public let url: URL
    public let fileUploadType: Int

    public init(attachmentId: String, url: URL, fileUploadType: Int) {
        self.attachmentId = attachmentId
        self.url = url
        self.fileUploadType = fileUploadType
    }
}

// MARK: - Auth & Metadata Responses

/// KDF parameters nested inside `MasterPasswordUnlockOption`.
public struct MasterPasswordUnlockKdf: Codable, Sendable, Equatable {
    public let kdfType: Int?
    public let iterations: Int?
    public let memory: Int?
    public let parallelism: Int?

    public init(
        kdfType: Int? = nil,
        iterations: Int? = nil,
        memory: Int? = nil,
        parallelism: Int? = nil
    ) {
        self.kdfType = kdfType
        self.iterations = iterations
        self.memory = memory
        self.parallelism = parallelism
    }
}

/// Master-password unlock metadata nested inside `UserDecryptionOptions`.
public struct MasterPasswordUnlockOption: Codable, Sendable, Equatable {
    public let kdf: MasterPasswordUnlockKdf?
    public let masterKeyEncryptedUserKey: EncString?
    public let salt: String?

    public init(
        kdf: MasterPasswordUnlockKdf? = nil,
        masterKeyEncryptedUserKey: EncString? = nil,
        salt: String? = nil
    ) {
        self.kdf = kdf
        self.masterKeyEncryptedUserKey = masterKeyEncryptedUserKey
        self.salt = salt
    }
}

/// User decryption options returned inside `/identity/connect/token`.
public struct UserDecryptionOptions: Codable, Sendable, Equatable {
    public let hasMasterPassword: Bool?
    public let masterPasswordUnlock: MasterPasswordUnlockOption?

    public init(
        hasMasterPassword: Bool? = nil,
        masterPasswordUnlock: MasterPasswordUnlockOption? = nil
    ) {
        self.hasMasterPassword = hasMasterPassword
        self.masterPasswordUnlock = masterPasswordUnlock
    }
}

/// `/identity/connect/token` response mixing OAuth snake_case keys with Bitwarden keys.
public struct TokenResponse: Codable, Sendable, Equatable {
    public let accessToken: String
    public let expiresIn: Int
    public let refreshToken: String?
    public let twoFactorToken: String?
    public let tokenType: String
    public let key: EncString?
    public let privateKey: EncString?
    public let kdf: Int?
    public let kdfIterations: Int?
    public let kdfMemory: Int?
    public let kdfParallelism: Int?
    public let forcePasswordReset: Bool?
    public let resetMasterPassword: Bool?
    public let scope: String?
    public let userDecryptionOptions: UserDecryptionOptions?

    public init(
        accessToken: String,
        expiresIn: Int,
        refreshToken: String? = nil,
        twoFactorToken: String? = nil,
        tokenType: String,
        key: EncString? = nil,
        privateKey: EncString? = nil,
        kdf: Int? = nil,
        kdfIterations: Int? = nil,
        kdfMemory: Int? = nil,
        kdfParallelism: Int? = nil,
        forcePasswordReset: Bool? = nil,
        resetMasterPassword: Bool? = nil,
        scope: String? = nil,
        userDecryptionOptions: UserDecryptionOptions? = nil
    ) {
        self.accessToken = accessToken
        self.expiresIn = expiresIn
        self.refreshToken = refreshToken
        self.twoFactorToken = twoFactorToken
        self.tokenType = tokenType
        self.key = key
        self.privateKey = privateKey
        self.kdf = kdf
        self.kdfIterations = kdfIterations
        self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
        self.forcePasswordReset = forcePasswordReset
        self.resetMasterPassword = resetMasterPassword
        self.scope = scope
        self.userDecryptionOptions = userDecryptionOptions
    }

    enum CodingKeys: String, CodingKey {
        case accessToken = "access_token"
        case expiresIn = "expires_in"
        case refreshToken = "refresh_token"
        case twoFactorToken
        case tokenType = "token_type"
        case key
        case privateKey
        case kdf
        case kdfIterations
        case kdfMemory
        case kdfParallelism
        case forcePasswordReset
        case resetMasterPassword
        case scope
        case userDecryptionOptions
    }
}

/// Response from `GET /api/accounts/revision-date`.
///
/// Handles Bitwarden/Vaultwarden bare epoch-millisecond numbers, ISO-8601 strings,
/// numeric strings, `null`, or object-wrapped `{ "revisionDate": ... }` forms.
public struct RevisionDateResponse: Codable, Sendable, Equatable {
    public let revisionDate: Date?
    public let wireTimestamp: RevisionTimestamp?
    public let rawMilliseconds: Int64?

    public init(revisionDate: Date?, rawMilliseconds: Int64? = nil) {
        self.wireTimestamp = nil
        self.revisionDate = revisionDate
        if let rawMilliseconds {
            self.rawMilliseconds = rawMilliseconds
        } else if let revisionDate {
            self.rawMilliseconds = Int64((revisionDate.timeIntervalSince1970 * 1000.0).rounded())
        } else {
            self.rawMilliseconds = nil
        }
    }

    public init(milliseconds: Int64) {
        self.wireTimestamp = nil
        self.rawMilliseconds = milliseconds
        self.revisionDate = Date(timeIntervalSince1970: Double(milliseconds) / 1000.0)
    }

    private init(timestamp: RevisionTimestamp) {
        self.wireTimestamp = timestamp
        self.revisionDate = timestamp.date
        self.rawMilliseconds = Int64((timestamp.date.timeIntervalSince1970 * 1000).rounded())
    }

    private enum CodingKeys: String, CodingKey {
        case revisionDate
    }

    public init(from decoder: any Decoder) throws {
        if let single = try? decoder.singleValueContainer() {
            if single.decodeNil() {
                self.init(revisionDate: nil, rawMilliseconds: nil)
                return
            }
            if let ms = try? single.decode(Int64.self) {
                self.init(milliseconds: ms)
                return
            }
            if let string = try? single.decode(String.self) {
                if let ms = Int64(string) {
                    self.init(milliseconds: ms)
                    return
                }
                if let timestamp = RevisionTimestamp(rawValue: string) {
                    self.init(timestamp: timestamp)
                    return
                }
                throw DecodingError.dataCorruptedError(
                    in: single,
                    debugDescription: "Invalid revision date string: \(string)"
                )
            }
        }

        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        if let ms = try? container.decodeIfPresent(Int64.self, forKey: CodingKeys.revisionDate) {
            self.init(milliseconds: ms)
            return
        }
        if let timestamp = try container.decodeIfPresent(RevisionTimestamp.self, forKey: CodingKeys.revisionDate) {
            self.init(timestamp: timestamp)
            return
        }
        self.init(revisionDate: nil, rawMilliseconds: nil)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        if let wireTimestamp {
            try container.encode(wireTimestamp)
        } else if let rawMilliseconds {
            try container.encode(rawMilliseconds)
        } else {
            try container.encodeNil()
        }
    }
}

/// Response from `GET /api/config`.
public struct ServerConfigResponse: Codable, Sendable, Equatable {
    public struct EnvironmentURLs: Codable, Sendable, Equatable {
        public let vault: String?
        public let api: String?
        public let identity: String?
        public let notifications: String?
        public let sso: String?

        public init(
            vault: String? = nil,
            api: String? = nil,
            identity: String? = nil,
            notifications: String? = nil,
            sso: String? = nil
        ) {
            self.vault = vault
            self.api = api
            self.identity = identity
            self.notifications = notifications
            self.sso = sso
        }
    }

    public let version: String?
    public let gitHash: String?
    public let environment: EnvironmentURLs?
    public let featureStates: [String: Bool]?

    public init(
        version: String? = nil,
        gitHash: String? = nil,
        environment: EnvironmentURLs? = nil,
        featureStates: [String: Bool]? = nil
    ) {
        self.version = version
        self.gitHash = gitHash
        self.environment = environment
        self.featureStates = featureStates
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.version = try container.decodeIfPresent(String.self, forKey: .version)
        self.gitHash = try container.decodeIfPresent(String.self, forKey: .gitHash)
        self.environment = try container.decodeIfPresent(EnvironmentURLs.self, forKey: .environment)
        // Tolerate servers emitting non-boolean feature flag values alongside booleans.
        if let rawFlags = try container.decodeIfPresent([String: Failable<Bool>].self, forKey: .featureStates) {
            var parsed: [String: Bool] = [:]
            for (flag, slot) in rawFlags {
                if let boolValue = slot.value {
                    parsed[flag] = boolValue
                }
            }
            self.featureStates = parsed
        } else {
            self.featureStates = nil
        }
    }
}
