import Foundation

// MARK: - Sync Response

/// Wire evidence survives lossy element decoding. Only a present, unpaged
/// inventory with no dropped members can certify absence in its own scope.
package enum FieldPresence: Sendable, Equatable { case missing, null, present }

/// Full `/api/sync` response.
///
/// `profile` is required (a missing or corrupt profile makes the vault unopenable).
/// `ciphers`, `folders`, `collections`, and `sends` are decoded element-by-element via
/// `Failable<T>` so one malformed item never drops the rest of the vault.
public struct SyncResponse: Decodable, Sendable, Equatable {
    package enum Scope: String, Sendable, CaseIterable { case ciphers, folders, collections, sends, organizations, policies }
    private var observations: [Scope: FieldPresence] = [:]
    package private(set) var hasContinuation = false
    package private(set) var droppedPolicies = false

    package func presence(_ scope: Scope) -> FieldPresence {
        if scope == .organizations { return profile.organizationPresence }
        return observations[scope] ?? .present
    }

    package func enumerated(_ scope: Scope) -> Bool {
        presence(scope) == .present && !hasContinuation
    }

    package var hasCompleteSends: Bool { enumerated(.sends) && droppedSendErrors.isEmpty }
    package var hasCompleteCiphers: Bool { enumerated(.ciphers) && droppedCipherErrors.isEmpty }

    public let profile: ProfileResponse
    public let cipherResults: [Failable<CipherResponse>]
    public let folderResults: [Failable<FolderResponse>]
    public let collectionResults: [Failable<CollectionResponse>]
    public let sendResults: [Failable<SendResponse>]
    public let domains: DomainsResponse?
    public let policies: [PolicyResponse]?

    public var ciphers: [CipherResponse] { cipherResults.compactMap(\.value) }
    public var droppedCipherErrors: [String] { cipherResults.compactMap(\.error) }

    public var folders: [FolderResponse] { folderResults.compactMap(\.value) }
    public var droppedFolderErrors: [String] { folderResults.compactMap(\.error) }

    public var collections: [CollectionResponse] { collectionResults.compactMap(\.value) }
    public var droppedCollectionErrors: [String] { collectionResults.compactMap(\.error) }

    public var sends: [SendResponse] { sendResults.compactMap(\.value) }
    public var droppedSendErrors: [String] { sendResults.compactMap(\.error) }

    public init(
        profile: ProfileResponse,
        ciphers: [CipherResponse] = [],
        folders: [FolderResponse] = [],
        collections: [CollectionResponse] = [],
        sends: [SendResponse] = [],
        domains: DomainsResponse? = nil,
        policies: [PolicyResponse]? = nil
    ) {
        self.profile = profile
        self.cipherResults = ciphers.map(Failable.init(value:))
        self.folderResults = folders.map(Failable.init(value:))
        self.collectionResults = collections.map(Failable.init(value:))
        self.sendResults = sends.map(Failable.init(value:))
        self.domains = domains
        self.policies = policies
    }

    public init(
        profile: ProfileResponse,
        cipherResults: [Failable<CipherResponse>],
        folderResults: [Failable<FolderResponse>],
        collectionResults: [Failable<CollectionResponse>],
        sendResults: [Failable<SendResponse>],
        domains: DomainsResponse? = nil,
        policies: [PolicyResponse]? = nil
    ) {
        self.profile = profile
        self.cipherResults = cipherResults
        self.folderResults = folderResults
        self.collectionResults = collectionResults
        self.sendResults = sendResults
        self.domains = domains
        self.policies = policies
    }

    enum CodingKeys: String, CodingKey {
        case profile
        case ciphers
        case folders
        case collections
        case sends
        case domains
        case policies
        case continuationToken
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        _ = try container.presence(of: CodingKeys.profile)
        self.profile = try container.decode(ProfileResponse.self, forKey: CodingKeys.profile)
        _ = try container.presence(of: CodingKeys.continuationToken)
        self.hasContinuation = try !(container.decodeIfPresent(String.self, forKey: CodingKeys.continuationToken) ?? "").isEmpty
        for scope in Scope.allCases where scope != .organizations {
            guard let key = CodingKeys(rawValue: scope.rawValue) else { continue }
            let evidence = try container.presence(of: key)
            if evidence != .present { observations[scope] = evidence }
        }
        self.cipherResults = try container.decodeIfPresent([Failable<CipherResponse>].self, forKey: CodingKeys.ciphers) ?? []
        self.folderResults = try container.decodeIfPresent([Failable<FolderResponse>].self, forKey: CodingKeys.folders) ?? []
        self.collectionResults = try container.decodeIfPresent([Failable<CollectionResponse>].self, forKey: CodingKeys.collections) ?? []
        self.sendResults = try container.decodeIfPresent([Failable<SendResponse>].self, forKey: CodingKeys.sends) ?? []
        self.domains = try container.decodeIfPresent(DomainsResponse.self, forKey: CodingKeys.domains)
        if let failablePolicies = try container.decodeIfPresent([Failable<PolicyResponse>].self, forKey: CodingKeys.policies) {
            self.droppedPolicies = failablePolicies.contains { $0.value == nil }
            self.policies = failablePolicies.compactMap(\.value)
        } else {
            self.policies = nil
        }
    }
}

// MARK: - Equivalent Domains & Organization Policies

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

    enum CodingKeys: String, CodingKey {
        case type
        case domains
        case excluded
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.type = try container.decode(Int.self, forKey: CodingKeys.type)
        self.domains = try container.decodeIfPresent([String].self, forKey: CodingKeys.domains) ?? []
        self.excluded = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.excluded) ?? false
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

    enum CodingKeys: String, CodingKey {
        case equivalentDomains
        case globalEquivalentDomains
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.equivalentDomains = try container.decodeIfPresent([[String]].self, forKey: CodingKeys.equivalentDomains)
        self.globalEquivalentDomains = try container.decodeIfPresent([GlobalEquivalentDomain].self, forKey: CodingKeys.globalEquivalentDomains)
    }
}

/// Arbitrary JSON value carried inside `PolicyResponse.data`.
public enum PolicyJSONValue: Codable, Sendable, Equatable, Hashable {
    case string(String)
    case int(Int)
    case double(Double)
    case bool(Bool)
    case array([PolicyJSONValue])
    case object([String: PolicyJSONValue])
    case null

    public init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        if container.decodeNil() {
            self = .null
        } else if let boolValue = try? container.decode(Bool.self) {
            self = .bool(boolValue)
        } else if let intValue = try? container.decode(Int.self) {
            self = .int(intValue)
        } else if let doubleValue = try? container.decode(Double.self) {
            self = .double(doubleValue)
        } else if let stringValue = try? container.decode(String.self) {
            self = .string(stringValue)
        } else if let arrayValue = try? container.decode([PolicyJSONValue].self) {
            self = .array(arrayValue)
        } else if let objectValue = try? container.decode([String: PolicyJSONValue].self) {
            self = .object(objectValue)
        } else {
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Unsupported JSON value in PolicyResponse.data"
            )
        }
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let v): try container.encode(v)
        case .int(let v): try container.encode(v)
        case .double(let v): try container.encode(v)
        case .bool(let v): try container.encode(v)
        case .array(let v): try container.encode(v)
        case .object(let v): try container.encode(v)
        case .null: try container.encodeNil()
        }
    }
}

/// Organization security policy returned inside `/api/sync`.
public struct PolicyResponse: Codable, Sendable, Equatable {
    public let id: String
    public let organizationId: String
    public let type: Int
    public let data: [String: PolicyJSONValue]?
    public let enabled: Bool

    public init(
        id: String,
        organizationId: String,
        type: Int,
        data: [String: PolicyJSONValue]? = nil,
        enabled: Bool = true
    ) {
        self.id = id
        self.organizationId = organizationId
        self.type = type
        self.data = data
        self.enabled = enabled
    }

    enum CodingKeys: String, CodingKey {
        case id
        case organizationId
        case type
        case data
        case enabled
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decode(String.self, forKey: CodingKeys.id)
        self.organizationId = try container.decode(String.self, forKey: CodingKeys.organizationId)
        self.type = try container.decode(Int.self, forKey: CodingKeys.type)
        self.data = try container.decodeIfPresent([String: PolicyJSONValue].self, forKey: CodingKeys.data)
        self.enabled = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.enabled) ?? false
    }
}

// MARK: - Profile & Organizations

/// Account profile returned inside `/api/sync` and `/api/accounts/profile`.
public struct ProfileResponse: Codable, Sendable, Equatable {
    public let id: String
    public let email: String
    public let name: String?
    public let key: EncString?
    public let privateKey: EncString?
    public let organizations: [ProfileOrganization]
    package private(set) var organizationPresence: FieldPresence = .present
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
        organizations: [ProfileOrganization] = [],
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
        self.organizations = organizations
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
        case organizations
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
        self.organizationPresence = try container.presence(of: CodingKeys.organizations)
        self.organizations = try container.decodeIfPresent([ProfileOrganization].self, forKey: CodingKeys.organizations) ?? []
        self.securityStamp = try container.decodeIfPresent(String.self, forKey: CodingKeys.securityStamp)
        self.emailVerified = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.emailVerified)
        self.twoFactorEnabled = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.twoFactorEnabled)
        self.usesKeyConnector = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.usesKeyConnector)
    }
}

/// Organization membership carried inside `ProfileResponse`.
public struct ProfileOrganization: Codable, Sendable, Equatable {
    public let id: String
    public let name: String?
    /// RSA-wrapped organization symmetric key (if confirmed).
    public let key: EncString?
    /// Membership status (0 = Invited, 1 = Accepted, 2 = Confirmed).
    public let status: Int
    public let enabled: Bool
    /// Optional organization role (0 = Owner, 1 = Admin, 2 = User, 3 = Manager, 4 = Custom).
    public let type: Int?
    public let usesKeyConnector: Bool?
    public let useSso: Bool?
    public let usePolicies: Bool?
    public let useTotp: Bool?

    public init(
        id: String,
        name: String? = nil,
        key: EncString? = nil,
        status: Int = 2,
        enabled: Bool = true,
        type: Int? = nil,
        usesKeyConnector: Bool? = nil,
        useSso: Bool? = nil,
        usePolicies: Bool? = nil,
        useTotp: Bool? = nil
    ) {
        self.id = id
        self.name = name
        self.key = key
        self.status = status
        self.enabled = enabled
        self.type = type
        self.usesKeyConnector = usesKeyConnector
        self.useSso = useSso
        self.usePolicies = usePolicies
        self.useTotp = useTotp
    }

    enum CodingKeys: String, CodingKey {
        case id
        case name
        case key
        case status
        case enabled
        case type
        case usesKeyConnector
        case useSso
        case usePolicies
        case useTotp
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decode(String.self, forKey: CodingKeys.id)
        self.name = try container.decodeIfPresent(String.self, forKey: CodingKeys.name)
        self.key = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.key)
        self.status = try container.decodeIfPresent(Int.self, forKey: CodingKeys.status) ?? 2
        self.enabled = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.enabled) ?? true
        self.type = try container.decodeIfPresent(Int.self, forKey: CodingKeys.type)
        self.usesKeyConnector = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.usesKeyConnector)
        self.useSso = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.useSso)
        self.usePolicies = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.usePolicies)
        self.useTotp = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.useTotp)
    }
}

// MARK: - Folders & Collections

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

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decode(String.self, forKey: CodingKeys.id)
        self.name = try container.decode(EncString.self, forKey: CodingKeys.name)
        self.revision = try container.decode(RevisionTimestamp.self, forKey: CodingKeys.revision)
    }
}

/// Organization collection returned by `/api/sync`.
public struct CollectionResponse: Codable, Sendable, Equatable {
    public let id: String
    public let organizationId: String
    public let name: EncString
    public let readOnly: Bool?
    public let hidePasswords: Bool?
    public let externalId: String?

    public init(
        id: String,
        organizationId: String,
        name: EncString,
        readOnly: Bool? = nil,
        hidePasswords: Bool? = nil,
        externalId: String? = nil
    ) {
        self.id = id
        self.organizationId = organizationId
        self.name = name
        self.readOnly = readOnly
        self.hidePasswords = hidePasswords
        self.externalId = externalId
    }

    enum CodingKeys: String, CodingKey {
        case id
        case organizationId
        case name
        case readOnly
        case hidePasswords
        case externalId
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decode(String.self, forKey: CodingKeys.id)
        self.organizationId = try container.decode(String.self, forKey: CodingKeys.organizationId)
        self.name = try container.decode(EncString.self, forKey: CodingKeys.name)
        self.readOnly = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.readOnly)
        self.hidePasswords = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hidePasswords)
        self.externalId = try container.decodeIfPresent(String.self, forKey: CodingKeys.externalId)
    }
}

// MARK: - Sends

/// Text payload for a Bitwarden Send.
public struct SendTextModel: Codable, Sendable, Equatable {
    public var text: EncString?
    public var hidden: Bool

    public init(text: EncString? = nil, hidden: Bool = false) {
        self.text = text
        self.hidden = hidden
    }

    enum CodingKeys: String, CodingKey {
        case text
        case hidden
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.text = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.text)
        self.hidden = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hidden) ?? false
    }
}

/// File metadata for a Bitwarden Send.
public struct SendFileModel: Codable, Sendable, Equatable {
    public var id: String?
    public var fileName: EncString
    public var size: String?
    public var sizeName: String?

    public init(
        id: String? = nil,
        fileName: EncString,
        size: String? = nil,
        sizeName: String? = nil
    ) {
        self.id = id
        self.fileName = fileName
        self.size = size
        self.sizeName = sizeName
    }

    enum CodingKeys: String, CodingKey {
        case id
        case fileName
        case size
        case sizeName
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decodeIfPresent(String.self, forKey: CodingKeys.id)
        self.fileName = try container.decode(EncString.self, forKey: CodingKeys.fileName)
        self.size = try container.decodeLossyString(forKey: CodingKeys.size)
        self.sizeName = try container.decodeIfPresent(String.self, forKey: CodingKeys.sizeName)
    }
}

/// Bitwarden Send returned by `/api/sync` or `/api/sends`.
public struct SendResponse: Codable, Sendable, Equatable {
    public let id: String
    public let accessId: String
    public let type: SendType
    public let key: EncString
    public let name: EncString
    public let notes: EncString?
    public let text: SendTextModel?
    public let file: SendFileModel?
    public let password: String?
    public let authType: Int?
    public let emails: String?
    public let maxAccessCount: Int?
    public let accessCount: Int
    public let disabled: Bool
    public let hideEmail: Bool?
    public let revision: RevisionTimestamp
    public var revisionDate: Date { revision.date }
    public let expirationDate: Date?
    public let deletionDate: Date

    public init(
        id: String,
        accessId: String,
        type: SendType,
        key: EncString,
        name: EncString,
        notes: EncString? = nil,
        text: SendTextModel? = nil,
        file: SendFileModel? = nil,
        password: String? = nil,
        authType: Int? = nil,
        emails: String? = nil,
        maxAccessCount: Int? = nil,
        accessCount: Int = 0,
        disabled: Bool = false,
        hideEmail: Bool? = nil,
        revisionDate: Date,
        expirationDate: Date? = nil,
        deletionDate: Date
    ) {
        self.init(id: id, accessId: accessId, type: type, key: key, name: name, notes: notes, text: text,
                  file: file, password: password, authType: authType, emails: emails, maxAccessCount: maxAccessCount,
                  accessCount: accessCount, disabled: disabled, hideEmail: hideEmail, revision: RevisionTimestamp(date: revisionDate),
                  expirationDate: expirationDate, deletionDate: deletionDate)
    }

    package init(
        id: String,
        accessId: String,
        type: SendType,
        key: EncString,
        name: EncString,
        notes: EncString? = nil,
        text: SendTextModel? = nil,
        file: SendFileModel? = nil,
        password: String? = nil,
        authType: Int? = nil,
        emails: String? = nil,
        maxAccessCount: Int? = nil,
        accessCount: Int = 0,
        disabled: Bool = false,
        hideEmail: Bool? = nil,
        revision: RevisionTimestamp,
        expirationDate: Date? = nil,
        deletionDate: Date
    ) {
        self.id = id
        self.accessId = accessId
        self.type = type
        self.key = key
        self.name = name
        self.notes = notes
        self.text = text
        self.file = file
        self.password = password
        self.authType = authType
        self.emails = emails
        self.maxAccessCount = maxAccessCount
        self.accessCount = accessCount
        self.disabled = disabled
        self.hideEmail = hideEmail
        self.revision = revision
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
    }

    enum CodingKeys: String, CodingKey {
        case id
        case accessId
        case type
        case key
        case name
        case notes
        case text
        case file
        case password
        case authType
        case emails
        case maxAccessCount
        case accessCount
        case disabled
        case hideEmail
        case revision = "revisionDate"
        case expirationDate
        case deletionDate
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decode(String.self, forKey: CodingKeys.id)
        self.accessId = try container.decode(String.self, forKey: CodingKeys.accessId)
        self.type = try container.decode(SendType.self, forKey: CodingKeys.type)
        self.key = try container.decode(EncString.self, forKey: CodingKeys.key)
        self.name = try container.decode(EncString.self, forKey: CodingKeys.name)
        self.notes = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.notes)
        self.text = try container.decodeIfPresent(SendTextModel.self, forKey: CodingKeys.text)
        self.file = try container.decodeIfPresent(SendFileModel.self, forKey: CodingKeys.file)
        self.password = try container.decodeIfPresent(String.self, forKey: CodingKeys.password)
        self.authType = try container.decodeIfPresent(Int.self, forKey: CodingKeys.authType)
        self.emails = try container.decodeIfPresent(String.self, forKey: CodingKeys.emails)
        self.maxAccessCount = try container.decodeIfPresent(Int.self, forKey: CodingKeys.maxAccessCount)
        self.accessCount = try container.decodeIfPresent(Int.self, forKey: CodingKeys.accessCount) ?? 0
        self.disabled = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.disabled) ?? false
        self.hideEmail = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hideEmail)
        self.revision = try container.decode(RevisionTimestamp.self, forKey: CodingKeys.revision)
        self.expirationDate = try container.decodeIfPresent(Date.self, forKey: CodingKeys.expirationDate)
        self.deletionDate = try container.decode(Date.self, forKey: CodingKeys.deletionDate)
    }
}

/// Response from creating a file Send (`POST /api/sends/file/v2`).
public struct SendUploadResponse: Decodable, Sendable, Equatable {
    public let fileUploadType: Int
    public let url: URL?
    public let sendResponse: SendResponse

    public init(fileUploadType: Int, url: URL? = nil, sendResponse: SendResponse) {
        self.fileUploadType = fileUploadType
        self.url = url
        self.sendResponse = sendResponse
    }

    enum CodingKeys: String, CodingKey {
        case fileUploadType
        case url
        case sendResponse
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.fileUploadType = try container.decode(Int.self, forKey: CodingKeys.fileUploadType)
        self.url = try container.decodeIfPresent(URL.self, forKey: CodingKeys.url)
        self.sendResponse = try container.decode(SendResponse.self, forKey: CodingKeys.sendResponse)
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

    enum CodingKeys: String, CodingKey {
        case attachmentId
        case url
        case fileUploadType
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.attachmentId = try container.decode(String.self, forKey: CodingKeys.attachmentId)
        self.url = try container.decode(URL.self, forKey: CodingKeys.url)
        self.fileUploadType = try container.decode(Int.self, forKey: CodingKeys.fileUploadType)
    }
}

// MARK: - Auth & Metadata Responses

/// Key Connector decryption metadata nested inside `UserDecryptionOptions`.
public struct KeyConnectorOption: Codable, Sendable, Equatable {
    public let keyConnectorUrl: String

    public init(keyConnectorUrl: String) {
        self.keyConnectorUrl = keyConnectorUrl
    }

    enum CodingKeys: String, CodingKey {
        case keyConnectorUrl
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.keyConnectorUrl = try container.decode(String.self, forKey: CodingKeys.keyConnectorUrl)
    }
}

/// Trusted-device decryption metadata nested inside `UserDecryptionOptions`.
public struct TrustedDeviceOption: Codable, Sendable, Equatable {
    public let hasAdminApproval: Bool?
    public let hasLoginApprovingDevice: Bool?
    public let hasManageResetPasswordPermission: Bool?
    public let encryptedPrivateKey: EncString?
    public let encryptedUserKey: EncString?

    public init(
        hasAdminApproval: Bool? = nil,
        hasLoginApprovingDevice: Bool? = nil,
        hasManageResetPasswordPermission: Bool? = nil,
        encryptedPrivateKey: EncString? = nil,
        encryptedUserKey: EncString? = nil
    ) {
        self.hasAdminApproval = hasAdminApproval
        self.hasLoginApprovingDevice = hasLoginApprovingDevice
        self.hasManageResetPasswordPermission = hasManageResetPasswordPermission
        self.encryptedPrivateKey = encryptedPrivateKey
        self.encryptedUserKey = encryptedUserKey
    }

    enum CodingKeys: String, CodingKey {
        case hasAdminApproval
        case hasLoginApprovingDevice
        case hasManageResetPasswordPermission
        case encryptedPrivateKey
        case encryptedUserKey
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.hasAdminApproval = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hasAdminApproval)
        self.hasLoginApprovingDevice = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hasLoginApprovingDevice)
        self.hasManageResetPasswordPermission = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hasManageResetPasswordPermission)
        self.encryptedPrivateKey = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.encryptedPrivateKey)
        self.encryptedUserKey = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.encryptedUserKey)
    }
}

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

    enum CodingKeys: String, CodingKey {
        case kdfType
        case iterations
        case memory
        case parallelism
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.kdfType = try container.decodeIfPresent(Int.self, forKey: CodingKeys.kdfType)
        self.iterations = try container.decodeIfPresent(Int.self, forKey: CodingKeys.iterations)
        self.memory = try container.decodeIfPresent(Int.self, forKey: CodingKeys.memory)
        self.parallelism = try container.decodeIfPresent(Int.self, forKey: CodingKeys.parallelism)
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

    enum CodingKeys: String, CodingKey {
        case kdf
        case masterKeyEncryptedUserKey
        case salt
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.kdf = try container.decodeIfPresent(MasterPasswordUnlockKdf.self, forKey: CodingKeys.kdf)
        self.masterKeyEncryptedUserKey = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.masterKeyEncryptedUserKey)
        self.salt = try container.decodeIfPresent(String.self, forKey: CodingKeys.salt)
    }
}

/// User decryption options returned inside `/identity/connect/token`.
public struct UserDecryptionOptions: Codable, Sendable, Equatable {
    public let hasMasterPassword: Bool?
    public let keyConnectorOption: KeyConnectorOption?
    public let trustedDeviceOption: TrustedDeviceOption?
    public let masterPasswordUnlock: MasterPasswordUnlockOption?

    public init(
        hasMasterPassword: Bool? = nil,
        keyConnectorOption: KeyConnectorOption? = nil,
        trustedDeviceOption: TrustedDeviceOption? = nil,
        masterPasswordUnlock: MasterPasswordUnlockOption? = nil
    ) {
        self.hasMasterPassword = hasMasterPassword
        self.keyConnectorOption = keyConnectorOption
        self.trustedDeviceOption = trustedDeviceOption
        self.masterPasswordUnlock = masterPasswordUnlock
    }

    enum CodingKeys: String, CodingKey {
        case hasMasterPassword
        case keyConnectorOption
        case trustedDeviceOption
        case masterPasswordUnlock
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.hasMasterPassword = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hasMasterPassword)
        self.keyConnectorOption = try container.decodeIfPresent(KeyConnectorOption.self, forKey: CodingKeys.keyConnectorOption)
        self.trustedDeviceOption = try container.decodeIfPresent(TrustedDeviceOption.self, forKey: CodingKeys.trustedDeviceOption)
        self.masterPasswordUnlock = try container.decodeIfPresent(MasterPasswordUnlockOption.self, forKey: CodingKeys.masterPasswordUnlock)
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

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.accessToken = try container.decode(String.self, forKey: CodingKeys.accessToken)
        self.expiresIn = try container.decode(Int.self, forKey: CodingKeys.expiresIn)
        self.refreshToken = try container.decodeIfPresent(String.self, forKey: CodingKeys.refreshToken)
        self.twoFactorToken = try container.decodeIfPresent(String.self, forKey: CodingKeys.twoFactorToken)
        self.tokenType = try container.decode(String.self, forKey: CodingKeys.tokenType)
        self.key = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.key)
        self.privateKey = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.privateKey)
        self.kdf = try container.decodeIfPresent(Int.self, forKey: CodingKeys.kdf)
        self.kdfIterations = try container.decodeIfPresent(Int.self, forKey: CodingKeys.kdfIterations)
        self.kdfMemory = try container.decodeIfPresent(Int.self, forKey: CodingKeys.kdfMemory)
        self.kdfParallelism = try container.decodeIfPresent(Int.self, forKey: CodingKeys.kdfParallelism)
        self.forcePasswordReset = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.forcePasswordReset)
        self.resetMasterPassword = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.resetMasterPassword)
        self.scope = try container.decodeIfPresent(String.self, forKey: CodingKeys.scope)
        self.userDecryptionOptions = try container.decodeIfPresent(UserDecryptionOptions.self, forKey: CodingKeys.userDecryptionOptions)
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

        enum CodingKeys: String, CodingKey {
            case vault
            case api
            case identity
            case notifications
            case sso
        }

        public init(from decoder: any Decoder) throws {
            let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
            self.vault = try container.decodeIfPresent(String.self, forKey: CodingKeys.vault)
            self.api = try container.decodeIfPresent(String.self, forKey: CodingKeys.api)
            self.identity = try container.decodeIfPresent(String.self, forKey: CodingKeys.identity)
            self.notifications = try container.decodeIfPresent(String.self, forKey: CodingKeys.notifications)
            self.sso = try container.decodeIfPresent(String.self, forKey: CodingKeys.sso)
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

    enum CodingKeys: String, CodingKey {
        case version
        case gitHash
        case environment
        case featureStates
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.version = try container.decodeIfPresent(String.self, forKey: CodingKeys.version)
        self.gitHash = try container.decodeIfPresent(String.self, forKey: CodingKeys.gitHash)
        self.environment = try container.decodeIfPresent(EnvironmentURLs.self, forKey: CodingKeys.environment)
        // Tolerate servers emitting non-boolean feature flag values alongside booleans.
        if let rawFlags = try container.decodeIfPresent([String: Failable<Bool>].self, forKey: CodingKeys.featureStates) {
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
