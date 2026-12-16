import Foundation

/// Strongly-typed decrypted payload body for a `PlaintextCipher`.
///
/// Makes `CipherType` vs payload mismatches structurally unrepresentable.
public enum CipherBody: Codable, Sendable, Equatable {
    case login(PlaintextLogin)
    case secureNote(PlaintextSecureNote)
    case card(PlaintextCard)
    case identity(PlaintextIdentity)
    case sshKey(PlaintextSshKey)

    public var cipherType: CipherType {
        switch self {
        case .login: return .login
        case .secureNote: return .secureNote
        case .card: return .card
        case .identity: return .identity
        case .sshKey: return .sshKey
        }
    }

    public static func defaultBody(for type: CipherType) -> CipherBody {
        switch type {
        case .login: return .login(PlaintextLogin())
        case .secureNote: return .secureNote(PlaintextSecureNote())
        case .card: return .card(PlaintextCard())
        case .identity: return .identity(PlaintextIdentity())
        case .sshKey: return .sshKey(PlaintextSshKey())
        }
    }
}

/// Full just-in-time decrypted cipher used for single-item inspection and editing.
///
/// Intentionally carries zero cryptographic wire types (`EncString` is never exposed here);
/// key-envelope status is represented strictly as domain metadata (`usesPerItemKey`).
public struct PlaintextCipher: Codable, Sendable, Equatable {
    public var id: String?
    public var body: CipherBody
    public var name: String
    public var notes: String?
    public var folderID: String?
    public var favorite: Bool
    public var reprompt: Int
    public var usesPerItemKey: Bool
    public var fields: [PlaintextField]
    public var attachments: [PlaintextAttachment]
    public var passwordHistory: [PlaintextPasswordHistory]
    public var revision: RevisionTimestamp?
    public var creationDate: Date?
    public var deletedDate: Date?
    public var archivedDate: Date?

    /// Derived from `body.cipherType`; assigning a different `CipherType` switches `body`
    /// to that type's default payload.
    public var type: CipherType {
        get { body.cipherType }
        set {
            if body.cipherType != newValue {
                body = .defaultBody(for: newValue)
            }
        }
    }

    /// Derived directly from `revision` so the two can never drift out of sync.
    public var revisionDate: Date? { revision?.date }

    public var login: PlaintextLogin? {
        get { if case .login(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .login(v) } }
    }

    public var card: PlaintextCard? {
        get { if case .card(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .card(v) } }
    }

    public var identity: PlaintextIdentity? {
        get { if case .identity(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .identity(v) } }
    }

    public var secureNote: PlaintextSecureNote? {
        get { if case .secureNote(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .secureNote(v) } }
    }

    public var sshKey: PlaintextSshKey? {
        get { if case .sshKey(let v) = body { return v }; return nil }
        set { if let v = newValue { body = .sshKey(v) } }
    }

    public init(
        id: String? = nil,
        body: CipherBody = .login(PlaintextLogin()),
        name: String = "",
        notes: String? = nil,
        folderID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        usesPerItemKey: Bool = false,
        fields: [PlaintextField] = [],
        attachments: [PlaintextAttachment] = [],
        passwordHistory: [PlaintextPasswordHistory] = [],
        revision: RevisionTimestamp? = nil,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.body = body
        self.name = name
        self.notes = notes
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
        self.usesPerItemKey = usesPerItemKey
        self.fields = fields
        self.attachments = attachments
        self.passwordHistory = passwordHistory
        self.revision = revision
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }
}

/// Decrypted login sub-payload.
public struct PlaintextLogin: Codable, Sendable, Equatable {
    public var username: String?
    public var password: String?
    public var totp: String?
    public var uris: [PlaintextUri]
    public var passkeys: [PlaintextPasskey]
    public var passwordRevisionDate: Date?

    public init(
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        uris: [PlaintextUri] = [],
        passkeys: [PlaintextPasskey] = [],
        passwordRevisionDate: Date? = nil
    ) {
        self.username = username
        self.password = password
        self.totp = totp
        self.uris = uris
        self.passkeys = passkeys
        self.passwordRevisionDate = passwordRevisionDate
    }
}

/// Decrypted login URI and optional match strategy.
public struct PlaintextUri: Codable, Sendable, Equatable, Hashable {
    public var uri: String
    public var match: UriMatchType?

    public init(uri: String, match: UriMatchType? = nil) {
        self.uri = uri
        self.match = match
    }
}

/// Decrypted FIDO2 / WebAuthn passkey credential.
public struct PlaintextPasskey: Codable, Sendable, Equatable, Hashable {
    public var credentialID: String?
    public var keyType: String?
    public var keyAlgorithm: String?
    public var keyCurve: String?
    public var keyValue: String?
    public var rpID: String?
    public var rpName: String?
    public var userHandle: String?
    public var userName: String?
    public var userDisplayName: String?
    public var counter: String?
    public var discoverable: String?
    public var creationDate: Date?

    public init(
        credentialID: String? = nil,
        keyType: String? = nil,
        keyAlgorithm: String? = nil,
        keyCurve: String? = nil,
        keyValue: String? = nil,
        rpID: String? = nil,
        rpName: String? = nil,
        userHandle: String? = nil,
        userName: String? = nil,
        userDisplayName: String? = nil,
        counter: String? = nil,
        discoverable: String? = nil,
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
}

/// Decrypted payment card sub-payload.
public struct PlaintextCard: Codable, Sendable, Equatable, Hashable {
    public var cardholderName: String?
    public var brand: String?
    public var number: String?
    public var expMonth: String?
    public var expYear: String?
    public var code: String?

    public init(
        cardholderName: String? = nil,
        brand: String? = nil,
        number: String? = nil,
        expMonth: String? = nil,
        expYear: String? = nil,
        code: String? = nil
    ) {
        self.cardholderName = cardholderName
        self.brand = brand
        self.number = number
        self.expMonth = expMonth
        self.expYear = expYear
        self.code = code
    }
}

/// Decrypted identity sub-payload.
public struct PlaintextIdentity: Codable, Sendable, Equatable, Hashable {
    public var title: String?
    public var firstName: String?
    public var middleName: String?
    public var lastName: String?
    public var address1: String?
    public var address2: String?
    public var address3: String?
    public var city: String?
    public var state: String?
    public var postalCode: String?
    public var country: String?
    public var company: String?
    public var email: String?
    public var phone: String?
    public var ssn: String?
    public var username: String?
    public var passportNumber: String?
    public var licenseNumber: String?

    public init(
        title: String? = nil,
        firstName: String? = nil,
        middleName: String? = nil,
        lastName: String? = nil,
        address1: String? = nil,
        address2: String? = nil,
        address3: String? = nil,
        city: String? = nil,
        state: String? = nil,
        postalCode: String? = nil,
        country: String? = nil,
        company: String? = nil,
        email: String? = nil,
        phone: String? = nil,
        ssn: String? = nil,
        username: String? = nil,
        passportNumber: String? = nil,
        licenseNumber: String? = nil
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
}

/// Decrypted secure-note sub-payload.
public struct PlaintextSecureNote: Codable, Sendable, Equatable, Hashable {
    public var type: SecureNoteType

    public init(type: SecureNoteType = .generic) {
        self.type = type
    }
}

/// Decrypted SSH key sub-payload.
public struct PlaintextSshKey: Codable, Sendable, Equatable, Hashable {
    public var privateKey: String?
    public var publicKey: String?
    public var keyFingerprint: String?

    public var isComplete: Bool {
        [privateKey, publicKey, keyFingerprint].allSatisfy { value in
            value?.contains { !$0.isWhitespace } == true
        }
    }

    public init(
        privateKey: String? = nil,
        publicKey: String? = nil,
        keyFingerprint: String? = nil
    ) {
        self.privateKey = privateKey
        self.publicKey = publicKey
        self.keyFingerprint = keyFingerprint
    }
}

/// Decrypted custom field.
public struct PlaintextField: Codable, Sendable, Equatable, Hashable {
    public var type: FieldType
    public var name: String?
    public var value: String?
    public var linkedID: Int?

    public init(
        type: FieldType = .text,
        name: String? = nil,
        value: String? = nil,
        linkedID: Int? = nil
    ) {
        self.type = type
        self.name = name
        self.value = value
        self.linkedID = linkedID
    }
}

/// Decrypted attachment metadata (encrypted file bytes are downloaded on demand).
public struct PlaintextAttachment: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String
    public var fileName: String
    public var size: String?
    public var sizeName: String?
    public var url: String?
    public var hasEncryptionKey: Bool

    public init(
        id: String,
        fileName: String,
        size: String? = nil,
        sizeName: String? = nil,
        url: String? = nil,
        hasEncryptionKey: Bool = false
    ) {
        self.id = id
        self.fileName = fileName
        self.size = size
        self.sizeName = sizeName
        self.url = url
        self.hasEncryptionKey = hasEncryptionKey
    }
}

/// Decrypted password history entry.
public struct PlaintextPasswordHistory: Codable, Sendable, Equatable, Hashable {
    public var password: String
    public var lastUsedDate: Date

    public init(password: String, lastUsedDate: Date) {
        self.password = password
        self.lastUsedDate = lastUsedDate
    }
}
