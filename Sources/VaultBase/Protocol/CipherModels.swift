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
    public let login: LoginModel?
    public let card: CardModel?
    public let identity: IdentityModel?
    public let secureNote: SecureNoteModel?
    public let sshKey: SshKeyModel?
    public let fields: [FieldModel]?
    public let attachments: [AttachmentModel]?
    public let passwordHistory: [PasswordHistoryModel]?
    public let key: EncString?
    public let revision: RevisionTimestamp
    public var revisionDate: Date { revision.date }
    public let creationDate: Date?
    public package(set) var deletedDate: Date?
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
        login: LoginModel? = nil,
        card: CardModel? = nil,
        identity: IdentityModel? = nil,
        secureNote: SecureNoteModel? = nil,
        sshKey: SshKeyModel? = nil,
        fields: [FieldModel]? = nil,
        attachments: [AttachmentModel]? = nil,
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
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
        self.attachments = attachments
        self.passwordHistory = passwordHistory
        self.key = key
        self.revision = RevisionTimestamp(date: revisionDate)
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }

    enum CodingKeys: String, CodingKey {
        case id
        case organizationId
        case folderId
        case type
        case name
        case notes
        case favorite
        case reprompt
        case login
        case card
        case identity
        case secureNote
        case sshKey
        case fields
        case attachments
        case passwordHistory
        case key
        case revision = "revisionDate"
        case creationDate
        case deletedDate
        case archivedDate
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.organizationId = try container.decodeIfPresent(String.self, forKey: .organizationId)
        self.folderId = try container.decodeIfPresent(String.self, forKey: .folderId)
        self.type = try container.decode(CipherType.self, forKey: .type)
        self.name = try container.decode(EncString.self, forKey: .name)
        self.notes = try container.decodeIfPresent(EncString.self, forKey: .notes)
        self.favorite = try container.decodeIfPresent(Bool.self, forKey: .favorite) ?? false
        self.reprompt = try container.decodeIfPresent(Int.self, forKey: .reprompt) ?? 0
        self.login = try container.decodeIfPresent(LoginModel.self, forKey: .login)
        self.card = try container.decodeIfPresent(CardModel.self, forKey: .card)
        self.identity = try container.decodeIfPresent(IdentityModel.self, forKey: .identity)
        self.secureNote = try container.decodeIfPresent(SecureNoteModel.self, forKey: .secureNote)
        self.sshKey = try container.decodeIfPresent(SshKeyModel.self, forKey: .sshKey)
        self.fields = try container.decodeIfPresent([FieldModel].self, forKey: .fields)
        self.attachments = try container.decodeIfPresent([AttachmentModel].self, forKey: .attachments)
        self.passwordHistory = try container.decodeIfPresent([PasswordHistoryModel].self, forKey: .passwordHistory)
        self.key = try container.decodeIfPresent(EncString.self, forKey: .key)
        self.revision = try container.decode(RevisionTimestamp.self, forKey: .revision)
        self.creationDate = try container.decodeIfPresent(Date.self, forKey: .creationDate)
        self.deletedDate = try container.decodeIfPresent(Date.self, forKey: .deletedDate)
        self.archivedDate = try container.decodeIfPresent(Date.self, forKey: .archivedDate)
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

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.uri = try container.decodeIfPresent(EncString.self, forKey: .uri)
        if let rawMatch = try container.decodeIfPresent(Int.self, forKey: .match) {
            self.match = UriMatchType(rawValue: rawMatch)
        } else {
            self.match = nil
        }
        self.uriChecksum = try container.decodeIfPresent(EncString.self, forKey: .uriChecksum)
    }
}

// MARK: - Generic Cipher Sub-Payloads (Wire EncString <-> Plaintext String)

/// FIDO2 / WebAuthn passkey credential payload parameterized by field representation (`EncString` on the wire, `String` in memory).
/// Only `creationDate` is plaintext ISO-8601 metadata on the wire.
public struct Fido2CredentialPayload<Field: Sendable & Equatable>: Sendable, Equatable {
    public var credentialID: Field?
    public var keyType: Field?
    public var keyAlgorithm: Field?
    public var keyCurve: Field?
    public var keyValue: Field?
    public var rpID: Field?
    public var rpName: Field?
    public var userHandle: Field?
    public var userName: Field?
    public var userDisplayName: Field?
    public var counter: Field?
    public var discoverable: Field?
    public var creationDate: Date?

    public init(
        credentialID: Field? = nil,
        keyType: Field? = nil,
        keyAlgorithm: Field? = nil,
        keyCurve: Field? = nil,
        keyValue: Field? = nil,
        rpID: Field? = nil,
        rpName: Field? = nil,
        userHandle: Field? = nil,
        userName: Field? = nil,
        userDisplayName: Field? = nil,
        counter: Field? = nil,
        discoverable: Field? = nil,
        creationDate: Date? = nil
    ) {
        self.credentialID = credentialID
        self.keyType = keyType
        self.keyAlgorithm = keyAlgorithm
        self.keyCurve = keyCurve
        self.keyValue = keyValue
        self.rpID = rpID
        self.rpName = rpName
        self.userHandle = userHandle
        self.userName = userName
        self.userDisplayName = userDisplayName
        self.counter = counter
        self.discoverable = discoverable
        self.creationDate = creationDate
    }

    public func mapFields<Out: Sendable & Equatable>(
        _ transform: (Field?) throws -> Out?
    ) rethrows -> Fido2CredentialPayload<Out> {
        Fido2CredentialPayload<Out>(
            credentialID: try transform(credentialID),
            keyType: try transform(keyType),
            keyAlgorithm: try transform(keyAlgorithm),
            keyCurve: try transform(keyCurve),
            keyValue: try transform(keyValue),
            rpID: try transform(rpID),
            rpName: try transform(rpName),
            userHandle: try transform(userHandle),
            userName: try transform(userName),
            userDisplayName: try transform(userDisplayName),
            counter: try transform(counter),
            discoverable: try transform(discoverable),
            creationDate: creationDate
        )
    }

    enum CodingKeys: String, CodingKey {
        case credentialID = "credentialId"
        case keyType
        case keyAlgorithm
        case keyCurve
        case keyValue
        case rpID = "rpId"
        case rpName
        case userHandle
        case userName
        case userDisplayName
        case counter
        case discoverable
        case creationDate
    }
}

extension Fido2CredentialPayload: Codable where Field == EncString {}
extension Fido2CredentialPayload: Hashable where Field: Hashable {}
public typealias Fido2CredentialModel = Fido2CredentialPayload<EncString>

/// Historical password entry parameterized by field representation.
public struct PasswordHistoryPayload<Field: Sendable & Equatable>: Sendable, Equatable {
    public var password: Field
    public var lastUsedDate: Date

    public init(password: Field, lastUsedDate: Date) {
        self.password = password
        self.lastUsedDate = lastUsedDate
    }

    public func mapField<Out: Sendable & Equatable>(
        _ transform: (Field) throws -> Out
    ) rethrows -> PasswordHistoryPayload<Out> {
        PasswordHistoryPayload<Out>(
            password: try transform(password),
            lastUsedDate: lastUsedDate
        )
    }
}

extension PasswordHistoryPayload: Codable where Field == EncString {}
extension PasswordHistoryPayload: Hashable where Field: Hashable {}
public typealias PasswordHistoryModel = PasswordHistoryPayload<EncString>

/// Payment card sub-payload parameterized by field representation.
public struct CardPayload<Field: Sendable & Equatable>: Sendable, Equatable {
    public var cardholderName: Field?
    public var brand: Field?
    public var number: Field?
    public var expMonth: Field?
    public var expYear: Field?
    public var code: Field?

    public init(
        cardholderName: Field? = nil,
        brand: Field? = nil,
        number: Field? = nil,
        expMonth: Field? = nil,
        expYear: Field? = nil,
        code: Field? = nil
    ) {
        self.cardholderName = cardholderName
        self.brand = brand
        self.number = number
        self.expMonth = expMonth
        self.expYear = expYear
        self.code = code
    }

    public func mapFields<Out: Sendable & Equatable>(
        _ transform: (Field?) throws -> Out?
    ) rethrows -> CardPayload<Out> {
        CardPayload<Out>(
            cardholderName: try transform(cardholderName),
            brand: try transform(brand),
            number: try transform(number),
            expMonth: try transform(expMonth),
            expYear: try transform(expYear),
            code: try transform(code)
        )
    }
}

extension CardPayload: Codable where Field == EncString {}
extension CardPayload: Hashable where Field: Hashable {}
public typealias CardModel = CardPayload<EncString>

/// Identity sub-payload parameterized by field representation.
public struct IdentityPayload<Field: Sendable & Equatable>: Sendable, Equatable {
    public var title: Field?
    public var firstName: Field?
    public var middleName: Field?
    public var lastName: Field?
    public var address1: Field?
    public var address2: Field?
    public var address3: Field?
    public var city: Field?
    public var state: Field?
    public var postalCode: Field?
    public var country: Field?
    public var company: Field?
    public var email: Field?
    public var phone: Field?
    public var ssn: Field?
    public var username: Field?
    public var passportNumber: Field?
    public var licenseNumber: Field?

    public init(
        title: Field? = nil,
        firstName: Field? = nil,
        middleName: Field? = nil,
        lastName: Field? = nil,
        address1: Field? = nil,
        address2: Field? = nil,
        address3: Field? = nil,
        city: Field? = nil,
        state: Field? = nil,
        postalCode: Field? = nil,
        country: Field? = nil,
        company: Field? = nil,
        email: Field? = nil,
        phone: Field? = nil,
        ssn: Field? = nil,
        username: Field? = nil,
        passportNumber: Field? = nil,
        licenseNumber: Field? = nil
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

    public func mapFields<Out: Sendable & Equatable>(
        _ transform: (Field?) throws -> Out?
    ) rethrows -> IdentityPayload<Out> {
        IdentityPayload<Out>(
            title: try transform(title),
            firstName: try transform(firstName),
            middleName: try transform(middleName),
            lastName: try transform(lastName),
            address1: try transform(address1),
            address2: try transform(address2),
            address3: try transform(address3),
            city: try transform(city),
            state: try transform(state),
            postalCode: try transform(postalCode),
            country: try transform(country),
            company: try transform(company),
            email: try transform(email),
            phone: try transform(phone),
            ssn: try transform(ssn),
            username: try transform(username),
            passportNumber: try transform(passportNumber),
            licenseNumber: try transform(licenseNumber)
        )
    }
}

extension IdentityPayload: Codable where Field == EncString {}
extension IdentityPayload: Hashable where Field: Hashable {}
public typealias IdentityModel = IdentityPayload<EncString>

/// Secure-note sub-payload (identical on wire and in memory).
public struct SecureNoteModel: Codable, Sendable, Equatable, Hashable {
    public var type: SecureNoteType

    public init(type: SecureNoteType = .generic) {
        self.type = type
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let raw = try container.decodeIfPresent(Int.self, forKey: .type),
           let parsed = SecureNoteType(rawValue: raw) {
            self.type = parsed
        } else {
            self.type = .generic
        }
    }
}

/// SSH key sub-payload parameterized by field representation.
public struct SshKeyPayload<Field: Sendable & Equatable>: Sendable, Equatable {
    public var privateKey: Field?
    public var publicKey: Field?
    public var keyFingerprint: Field?

    public init(
        privateKey: Field? = nil,
        publicKey: Field? = nil,
        keyFingerprint: Field? = nil
    ) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
    }

    public func mapFields<Out: Sendable & Equatable>(
        _ transform: (Field?) throws -> Out?
    ) rethrows -> SshKeyPayload<Out> {
        SshKeyPayload<Out>(
            privateKey: try transform(privateKey),
            publicKey: try transform(publicKey),
            keyFingerprint: try transform(keyFingerprint)
        )
    }
}

extension SshKeyPayload: Codable where Field == EncString {}
extension SshKeyPayload: Hashable where Field: Hashable {}
public typealias SshKeyModel = SshKeyPayload<EncString>

/// Custom field parameterized by field representation.
public struct FieldPayload<Field: Sendable & Equatable>: Sendable, Equatable {
    public var type: FieldType
    public var name: Field?
    public var value: Field?
    public var linkedID: Int?

    public init(
        type: FieldType = .text,
        name: Field? = nil,
        value: Field? = nil,
        linkedID: Int? = nil
    ) {
        self.type = type
        self.name = name
        self.value = value
        self.linkedID = linkedID
    }

    public func mapFields<Out: Sendable & Equatable>(
        _ transform: (Field?) throws -> Out?
    ) rethrows -> FieldPayload<Out> {
        FieldPayload<Out>(
            type: type,
            name: try transform(name),
            value: try transform(value),
            linkedID: linkedID
        )
    }

    enum CodingKeys: String, CodingKey {
        case type
        case name
        case value
        case linkedID = "linkedId"
    }
}

extension FieldPayload: Codable where Field == EncString {
    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        if let rawType = try container.decodeIfPresent(Int.self, forKey: .type),
           let parsed = FieldType(rawValue: rawType) {
            self.type = parsed
        } else {
            self.type = .text
        }
        self.name = try container.decodeIfPresent(EncString.self, forKey: .name)
        self.value = try container.decodeIfPresent(EncString.self, forKey: .value)
        self.linkedID = try container.decodeIfPresent(Int.self, forKey: .linkedID)
    }
}
extension FieldPayload: Hashable where Field: Hashable {}
public typealias FieldModel = FieldPayload<EncString>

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

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decodeIfPresent(String.self, forKey: .id)
        self.url = try container.decodeIfPresent(String.self, forKey: .url)
        self.fileName = try container.decodeIfPresent(EncString.self, forKey: .fileName)
        self.key = try container.decodeIfPresent(EncString.self, forKey: .key)
        self.size = try container.decodeLossyString(forKey: .size)
        self.sizeName = try container.decodeIfPresent(String.self, forKey: .sizeName)
    }
}
