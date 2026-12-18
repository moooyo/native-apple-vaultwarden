import Foundation

/// Full `/api/sync` response.
public struct SyncResponse: Decodable, Sendable, Equatable {
    public let profile: ProfileResponse
    public let cipherResults: [Failable<CipherResponse>]
    public let folderResults: [Failable<FolderResponse>]
    public let sendResults: [Failable<SendResponse>]
    public let domains: DomainsResponse?

    public var ciphers: [CipherResponse] { cipherResults.compactMap(\.value) }
    public var droppedCipherErrors: [String] { cipherResults.compactMap(\.error) }
    public var folders: [FolderResponse] { folderResults.compactMap(\.value) }
    public var droppedFolderErrors: [String] { folderResults.compactMap(\.error) }
    public var sends: [SendResponse] { sendResults.compactMap(\.value) }
    public var droppedSendErrors: [String] { sendResults.compactMap(\.error) }
    package var hasCompleteCiphers: Bool { droppedCipherErrors.isEmpty }

    public init(
        profile: ProfileResponse,
        ciphers: [CipherResponse] = [],
        folders: [FolderResponse] = [],
        sends: [SendResponse] = [],
        domains: DomainsResponse? = nil
    ) {
        self.profile = profile
        self.cipherResults = ciphers.map(Failable.init(value:))
        self.folderResults = folders.map(Failable.init(value:))
        self.sendResults = sends.map(Failable.init(value:))
        self.domains = domains
    }

    public init(
        profile: ProfileResponse,
        cipherResults: [Failable<CipherResponse>],
        folderResults: [Failable<FolderResponse>],
        sendResults: [Failable<SendResponse>] = [],
        domains: DomainsResponse? = nil
    ) {
        self.profile = profile
        self.cipherResults = cipherResults
        self.folderResults = folderResults
        self.sendResults = sendResults
        self.domains = domains
    }

    enum CodingKeys: String, CodingKey {
        case profile
        case ciphers
        case folders
        case sends
        case domains
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.profile = try container.decode(ProfileResponse.self, forKey: .profile)
        self.cipherResults = try container.decodeIfPresent([Failable<CipherResponse>].self, forKey: .ciphers) ?? []
        self.folderResults = try container.decodeIfPresent([Failable<FolderResponse>].self, forKey: .folders) ?? []
        self.sendResults = try container.decodeIfPresent([Failable<SendResponse>].self, forKey: .sends) ?? []
        self.domains = try container.decodeIfPresent(DomainsResponse.self, forKey: .domains)
    }
}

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

/// Account profile returned inside `/api/sync` and `/api/accounts/profile`.
public struct ProfileResponse: Codable, Sendable, Equatable {
    public let id: String
    public let email: String
    public let name: String?
    public let key: EncString?
    public let securityStamp: String?
    public let emailVerified: Bool?
    public let twoFactorEnabled: Bool?

    public init(
        id: String,
        email: String,
        name: String? = nil,
        key: EncString? = nil,
        securityStamp: String? = nil,
        emailVerified: Bool? = nil,
        twoFactorEnabled: Bool? = nil
    ) {
        self.id = id
        self.email = email
        self.name = name
        self.key = key
        self.securityStamp = securityStamp
        self.emailVerified = emailVerified
        self.twoFactorEnabled = twoFactorEnabled
    }
}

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
    public let kdf: Int?
    public let kdfIterations: Int?
    public let kdfMemory: Int?
    public let kdfParallelism: Int?
    public let scope: String?
    public let userDecryptionOptions: UserDecryptionOptions?

    public init(
        accessToken: String,
        expiresIn: Int,
        refreshToken: String? = nil,
        twoFactorToken: String? = nil,
        tokenType: String,
        key: EncString? = nil,
        kdf: Int? = nil,
        kdfIterations: Int? = nil,
        kdfMemory: Int? = nil,
        kdfParallelism: Int? = nil,
        scope: String? = nil,
        userDecryptionOptions: UserDecryptionOptions? = nil
    ) {
        self.accessToken = accessToken
        self.expiresIn = expiresIn
        self.refreshToken = refreshToken
        self.twoFactorToken = twoFactorToken
        self.tokenType = tokenType
        self.key = key
        self.kdf = kdf
        self.kdfIterations = kdfIterations
        self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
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
        case kdf
        case kdfIterations
        case kdfMemory
        case kdfParallelism
        case scope
        case userDecryptionOptions
    }
}

/// Response from `GET /api/accounts/revision-date`.
public struct RevisionDateResponse: Codable, Sendable, Equatable {
    public let revisionDate: Date?
    public let wireTimestamp: RevisionTimestamp?
    public let rawMilliseconds: Int64?

    public init(revisionDate: Date?, rawMilliseconds: Int64? = nil) {
        self.wireTimestamp = nil
        self.revisionDate = revisionDate
        self.rawMilliseconds = rawMilliseconds ?? revisionDate.map { Int64(($0.timeIntervalSince1970 * 1000.0).rounded()) }
    }

    public init(milliseconds: Int64) {
        self.wireTimestamp = nil
        self.rawMilliseconds = milliseconds
        self.revisionDate = Date(timeIntervalSince1970: Double(milliseconds) / 1000.0)
    }

    private init(timestamp: RevisionTimestamp) {
        self.wireTimestamp = timestamp
        self.revisionDate = timestamp.date
        self.rawMilliseconds = Int64((timestamp.date.timeIntervalSince1970 * 1000.0).rounded())
    }

    private enum CodingKeys: String, CodingKey { case revisionDate }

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
                throw DecodingError.dataCorruptedError(in: single, debugDescription: "Invalid revision date: \(string)")
            }
        }
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let ms = try? container.decodeIfPresent(Int64.self, forKey: .revisionDate) {
            self.init(milliseconds: ms)
        } else if let ts = try container.decodeIfPresent(RevisionTimestamp.self, forKey: .revisionDate) {
            self.init(timestamp: ts)
        } else {
            self.init(revisionDate: nil, rawMilliseconds: nil)
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        if let wireTimestamp { try container.encode(wireTimestamp) }
        else if let rawMilliseconds { try container.encode(rawMilliseconds) }
        else { try container.encodeNil() }
    }
}
