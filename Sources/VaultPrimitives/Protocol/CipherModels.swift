import Foundation

/// Wire representation of a Bitwarden/Vaultwarden cipher returned by `/api/sync` or `/api/ciphers`.
public struct CipherResponse: Codable, Sendable, Equatable {
    public package(set) var id: String
    public let organizationId: String?
    public package(set) var folderId: String?
    public let type: CipherType
    public let name: EncString
    public let notes: EncString?
    public let favorite: Bool
    public let reprompt: Int
    public let edit: Bool?
    public let viewPassword: Bool?
    public let login: LoginModel?
    public let card: CardModel?
    public let identity: IdentityModel?
    public let secureNote: SecureNoteModel?
    public let sshKey: SshKeyModel?
    public let fields: [FieldModel]?
    public let attachments: [AttachmentModel]?
    public let collectionIds: [String]?
    public let passwordHistory: [PasswordHistoryModel]?
    public let key: EncString?
    public let revision: RevisionTimestamp
    public var revisionDate: Date { revision.date }
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?

    public init(
        id: String,
        organizationId: String? = nil,
        folderId: String? = nil,
        type: CipherType,
        name: EncString,
        notes: EncString? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        edit: Bool? = nil,
        viewPassword: Bool? = nil,
        login: LoginModel? = nil,
        card: CardModel? = nil,
        identity: IdentityModel? = nil,
        secureNote: SecureNoteModel? = nil,
        sshKey: SshKeyModel? = nil,
        fields: [FieldModel]? = nil,
        attachments: [AttachmentModel]? = nil,
        collectionIds: [String]? = nil,
        passwordHistory: [PasswordHistoryModel]? = nil,
        key: EncString? = nil,
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.organizationId = organizationId
        self.folderId = folderId
        self.type = type
        self.name = name
        self.notes = notes
        self.favorite = favorite
        self.reprompt = reprompt
        self.edit = edit
        self.viewPassword = viewPassword
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
        self.attachments = attachments
        self.collectionIds = collectionIds
        self.passwordHistory = passwordHistory
        self.key = key
        self.revision = RevisionTimestamp(date: revisionDate)
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }

    enum CodingKeys: String, CodingKey, CaseIterable {
        case id
        case organizationId
        case folderId
        case type
        case name
        case notes
        case favorite
        case reprompt
        case edit
        case viewPassword
        case login
        case card
        case identity
        case secureNote
        case sshKey
        case fields
        case attachments
        case collectionIds
        case passwordHistory
        case key
        case revision = "revisionDate"
        case creationDate
        case deletedDate
        case archivedDate
    }

    // These additional keys are server metadata or redundant representations,
    // not mutable fields in CipherRequest. Unknown content stays readable only.
    private static let knownResponseKeys = Set(CodingKeys.allCases.map { $0.rawValue.lowercased() })
        .union(["object", "organizationusetotp", "permissions", "data", "localdata"])

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decode(String.self, forKey: CodingKeys.id)
        self.organizationId = try container.decodeIfPresent(String.self, forKey: CodingKeys.organizationId)
        self.folderId = try container.decodeIfPresent(String.self, forKey: CodingKeys.folderId)
        self.type = try container.decode(CipherType.self, forKey: CodingKeys.type)
        self.name = try container.decode(EncString.self, forKey: CodingKeys.name)
        self.notes = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.notes)
        self.favorite = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.favorite) ?? false
        self.reprompt = try container.decodeIfPresent(Int.self, forKey: CodingKeys.reprompt) ?? 0
        let editable = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.edit)
        self.viewPassword = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.viewPassword)
        self.login = try container.decodeIfPresent(LoginModel.self, forKey: CodingKeys.login)
        let unsupported = try container.hasValuesOutside(Self.knownResponseKeys)
        self.edit = unsupported || login?.hasUnsupportedFields == true ? false : editable
        self.card = try container.decodeIfPresent(CardModel.self, forKey: CodingKeys.card)
        self.identity = try container.decodeIfPresent(IdentityModel.self, forKey: CodingKeys.identity)
        self.secureNote = try container.decodeIfPresent(SecureNoteModel.self, forKey: CodingKeys.secureNote)
        self.sshKey = try container.decodeIfPresent(SshKeyModel.self, forKey: CodingKeys.sshKey)
        self.fields = try container.decodeIfPresent([FieldModel].self, forKey: CodingKeys.fields)
        self.attachments = try container.decodeIfPresent([AttachmentModel].self, forKey: CodingKeys.attachments)
        self.collectionIds = try container.decodeIfPresent([String].self, forKey: CodingKeys.collectionIds)
        self.passwordHistory = try container.decodeIfPresent([PasswordHistoryModel].self, forKey: CodingKeys.passwordHistory)
        self.key = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.key)
        self.revision = try container.decode(RevisionTimestamp.self, forKey: CodingKeys.revision)
        self.creationDate = try container.decodeIfPresent(Date.self, forKey: CodingKeys.creationDate)
        self.deletedDate = try container.decodeIfPresent(Date.self, forKey: CodingKeys.deletedDate)
        self.archivedDate = try container.decodeIfPresent(Date.self, forKey: CodingKeys.archivedDate)
    }
}

/// Encrypted login sub-payload of a cipher.
public struct LoginModel: Codable, Sendable, Equatable {
    public var username: EncString?
    public var password: EncString?
    public var totp: EncString?
    public var uris: [LoginUriModel]?
    public var fido2Credentials: [Fido2CredentialModel]?
    public var passwordRevisionDate: Date?
    fileprivate private(set) var hasUnsupportedFields = false
    private static let knownKeys = Set(CodingKeys.allCases.map { $0.rawValue.lowercased() })
        .union(["uri", "object"])

    public init(
        username: EncString? = nil,
        password: EncString? = nil,
        totp: EncString? = nil,
        uris: [LoginUriModel]? = nil,
        fido2Credentials: [Fido2CredentialModel]? = nil,
        passwordRevisionDate: Date? = nil
    ) {
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
        self.fido2Credentials = fido2Credentials
        self.passwordRevisionDate = passwordRevisionDate
    }

    enum CodingKeys: String, CodingKey, CaseIterable {
        case username
        case password
        case totp
        case uris
        case fido2Credentials
        case passwordRevisionDate
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.hasUnsupportedFields = try container.hasValuesOutside(Self.knownKeys)
        self.username = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.username)
        self.password = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.password)
        self.totp = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.totp)
        self.uris = try container.decodeIfPresent([LoginUriModel].self, forKey: CodingKeys.uris)
        self.fido2Credentials = try container.decodeIfPresent([Fido2CredentialModel].self, forKey: CodingKeys.fido2Credentials)
        self.passwordRevisionDate = try container.decodeIfPresent(Date.self, forKey: CodingKeys.passwordRevisionDate)
    }
}

/// Encrypted login URI entry and plaintext match strategy.
public struct LoginUriModel: Codable, Sendable, Equatable {
    public var uri: EncString?
    public var match: UriMatchType?
    public var uriChecksum: EncString?

    public init(
        uri: EncString? = nil,
        match: UriMatchType? = nil,
        uriChecksum: EncString? = nil
    ) {
        self.uri = uri
        self.match = match
        self.uriChecksum = uriChecksum
    }

    enum CodingKeys: String, CodingKey {
        case uri
        case match
        case uriChecksum
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.uri = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.uri)
        self.match = try container.decodeIfPresent(UriMatchType.self, forKey: CodingKeys.match)
        self.uriChecksum = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.uriChecksum)
    }
}

/// Encrypted FIDO2 / WebAuthn passkey credential attached to a login cipher.
/// Only `creationDate` is plaintext ISO-8601 metadata on the wire.
public struct Fido2CredentialModel: Codable, Sendable, Equatable {
    public var credentialId: EncString?
    public var keyType: EncString?
    public var keyAlgorithm: EncString?
    public var keyCurve: EncString?
    public var keyValue: EncString?
    public var rpId: EncString?
    public var rpName: EncString?
    public var userHandle: EncString?
    public var userName: EncString?
    public var userDisplayName: EncString?
    public var counter: EncString?
    public var discoverable: EncString?
    public var creationDate: Date?

    public init(
        credentialId: EncString? = nil,
        keyType: EncString? = nil,
        keyAlgorithm: EncString? = nil,
        keyCurve: EncString? = nil,
        keyValue: EncString? = nil,
        rpId: EncString? = nil,
        rpName: EncString? = nil,
        userHandle: EncString? = nil,
        userName: EncString? = nil,
        userDisplayName: EncString? = nil,
        counter: EncString? = nil,
        discoverable: EncString? = nil,
        creationDate: Date? = nil
    ) {
        self.credentialId = credentialId
        self.keyType = keyType
        self.keyAlgorithm = keyAlgorithm
        self.keyCurve = keyCurve
        self.keyValue = keyValue
        self.rpId = rpId
        self.rpName = rpName
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.counter = counter
        self.discoverable = discoverable
        self.creationDate = creationDate
    }

    enum CodingKeys: String, CodingKey {
        case credentialId
        case keyType
        case keyAlgorithm
        case keyCurve
        case keyValue
        case rpId
        case rpName
        case userHandle
        case userName
        case userDisplayName
        case counter
        case discoverable
        case creationDate
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.credentialId = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.credentialId)
        self.keyType = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.keyType)
        self.keyAlgorithm = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.keyAlgorithm)
        self.keyCurve = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.keyCurve)
        self.keyValue = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.keyValue)
        self.rpId = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.rpId)
        self.rpName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.rpName)
        self.userHandle = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.userHandle)
        self.userName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.userName)
        self.userDisplayName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.userDisplayName)
        self.counter = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.counter)
        self.discoverable = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.discoverable)
        self.creationDate = try container.decodeIfPresent(Date.self, forKey: CodingKeys.creationDate)
    }
}

/// Encrypted historical password entry on a cipher.
public struct PasswordHistoryModel: Codable, Sendable, Equatable {
    public var password: EncString
    public var lastUsedDate: Date

    public init(password: EncString, lastUsedDate: Date) {
        self.password = password
        self.lastUsedDate = lastUsedDate
    }

    enum CodingKeys: String, CodingKey {
        case password
        case lastUsedDate
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.password = try container.decode(EncString.self, forKey: CodingKeys.password)
        self.lastUsedDate = try container.decode(Date.self, forKey: CodingKeys.lastUsedDate)
    }
}

/// Encrypted payment card sub-payload.
public struct CardModel: Codable, Sendable, Equatable {
    public var cardholderName: EncString?
    public var brand: EncString?
    public var number: EncString?
    public var expMonth: EncString?
    public var expYear: EncString?
    public var code: EncString?

    public init(
        cardholderName: EncString? = nil,
        brand: EncString? = nil,
        number: EncString? = nil,
        expMonth: EncString? = nil,
        expYear: EncString? = nil,
        code: EncString? = nil
    ) {
        self.cardholderName = cardholderName
        self.brand = brand
        self.number = number
        self.expMonth = expMonth
        self.expYear = expYear
        self.code = code
    }

    enum CodingKeys: String, CodingKey {
        case cardholderName
        case brand
        case number
        case expMonth
        case expYear
        case code
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.cardholderName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.cardholderName)
        self.brand = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.brand)
        self.number = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.number)
        self.expMonth = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.expMonth)
        self.expYear = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.expYear)
        self.code = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.code)
    }
}

/// Encrypted identity sub-payload.
public struct IdentityModel: Codable, Sendable, Equatable {
    public var title: EncString?
    public var firstName: EncString?
    public var middleName: EncString?
    public var lastName: EncString?
    public var address1: EncString?
    public var address2: EncString?
    public var address3: EncString?
    public var city: EncString?
    public var state: EncString?
    public var postalCode: EncString?
    public var country: EncString?
    public var company: EncString?
    public var email: EncString?
    public var phone: EncString?
    public var ssn: EncString?
    public var username: EncString?
    public var passportNumber: EncString?
    public var licenseNumber: EncString?

    public init(
        title: EncString? = nil,
        firstName: EncString? = nil,
        middleName: EncString? = nil,
        lastName: EncString? = nil,
        address1: EncString? = nil,
        address2: EncString? = nil,
        address3: EncString? = nil,
        city: EncString? = nil,
        state: EncString? = nil,
        postalCode: EncString? = nil,
        country: EncString? = nil,
        company: EncString? = nil,
        email: EncString? = nil,
        phone: EncString? = nil,
        ssn: EncString? = nil,
        username: EncString? = nil,
        passportNumber: EncString? = nil,
        licenseNumber: EncString? = nil
    ) {
        self.title = title
        self.firstName = firstName
        self.middleName = middleName
        self.lastName = lastName
        self.address1 = address1
        self.address2 = address2
        self.address3 = address3
        self.city = city
        self.state = state
        self.postalCode = postalCode
        self.country = country
        self.company = company
        self.email = email
        self.phone = phone
        self.ssn = ssn
        self.username = username
        self.passportNumber = passportNumber
        self.licenseNumber = licenseNumber
    }

    enum CodingKeys: String, CodingKey {
        case title
        case firstName
        case middleName
        case lastName
        case address1
        case address2
        case address3
        case city
        case state
        case postalCode
        case country
        case company
        case email
        case phone
        case ssn
        case username
        case passportNumber
        case licenseNumber
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.title = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.title)
        self.firstName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.firstName)
        self.middleName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.middleName)
        self.lastName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.lastName)
        self.address1 = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.address1)
        self.address2 = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.address2)
        self.address3 = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.address3)
        self.city = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.city)
        self.state = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.state)
        self.postalCode = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.postalCode)
        self.country = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.country)
        self.company = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.company)
        self.email = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.email)
        self.phone = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.phone)
        self.ssn = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.ssn)
        self.username = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.username)
        self.passportNumber = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.passportNumber)
        self.licenseNumber = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.licenseNumber)
    }
}

/// Secure-note sub-payload.
public struct SecureNoteModel: Codable, Sendable, Equatable {
    public var type: SecureNoteType

    public init(type: SecureNoteType = .generic) {
        self.type = type
    }

    enum CodingKeys: String, CodingKey {
        case type
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.type = try container.decode(SecureNoteType.self, forKey: CodingKeys.type)
    }
}

/// Encrypted SSH key sub-payload.
public struct SshKeyModel: Codable, Sendable, Equatable {
    public var privateKey: EncString?
    public var publicKey: EncString?
    public var keyFingerprint: EncString?

    public init(
        privateKey: EncString? = nil,
        publicKey: EncString? = nil,
        keyFingerprint: EncString? = nil
    ) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
    }

    enum CodingKeys: String, CodingKey {
        case privateKey
        case publicKey
        case keyFingerprint
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.privateKey = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.privateKey)
        self.publicKey = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.publicKey)
        self.keyFingerprint = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.keyFingerprint)
    }
}

/// Encrypted custom field attached to a cipher.
public struct FieldModel: Codable, Sendable, Equatable {
    public var type: FieldType
    public var name: EncString?
    public var value: EncString?
    public var linkedId: Int?

    public init(
        type: FieldType,
        name: EncString? = nil,
        value: EncString? = nil,
        linkedId: Int? = nil
    ) {
        self.type = type
        self.name = name
        self.value = value
        self.linkedId = linkedId
    }

    enum CodingKeys: String, CodingKey {
        case type
        case name
        case value
        case linkedId
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.type = try container.decode(FieldType.self, forKey: CodingKeys.type)
        self.name = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.name)
        self.value = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.value)
        self.linkedId = try container.decodeIfPresent(Int.self, forKey: CodingKeys.linkedId)
    }
}

/// Encrypted file attachment metadata on a cipher.
public struct AttachmentModel: Codable, Sendable, Equatable {
    public var id: String?
    public var url: String?
    public var fileName: EncString?
    public var key: EncString?
    public var size: String?
    public var sizeName: String?

    public init(
        id: String? = nil,
        url: String? = nil,
        fileName: EncString? = nil,
        key: EncString? = nil,
        size: String? = nil,
        sizeName: String? = nil
    ) {
        self.id = id
        self.url = url
        self.fileName = fileName
        self.key = key
        self.size = size
        self.sizeName = sizeName
    }

    enum CodingKeys: String, CodingKey {
        case id
        case url
        case fileName
        case key
        case size
        case sizeName
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.id = try container.decodeIfPresent(String.self, forKey: CodingKeys.id)
        self.url = try container.decodeIfPresent(String.self, forKey: CodingKeys.url)
        self.fileName = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.fileName)
        self.key = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.key)
        self.size = try container.decodeLossyString(forKey: CodingKeys.size)
        self.sizeName = try container.decodeIfPresent(String.self, forKey: CodingKeys.sizeName)
    }
}
