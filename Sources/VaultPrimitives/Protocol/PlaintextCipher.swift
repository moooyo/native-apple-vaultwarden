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

/// Publication confirmation state for a Bitwarden Send.
public enum SendPublicationState: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case published
    case publishUncertain

    public var allowsSharing: Bool { self == .published }
}

/// Decrypted Bitwarden Send for UI inspection and management.
public struct PlaintextSend: Identifiable, Codable, Sendable, Equatable, Hashable {
    public var id: String
    public var accessID: String {
        didSet {
            if accessID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                shareURL = nil
            }
        }
    }
    public var type: SendType
    public var name: String
    public var notes: String?
    public var text: String?
    public var textHidden: Bool
    public var fileID: String?
    public var fileName: String?
    public var fileSize: String?
    public var fileSizeName: String?
    public var hasPassword: Bool
    public var maxAccessCount: Int?
    public var accessCount: Int
    public var disabled: Bool
    public var hideEmail: Bool
    public var revisionDate: Date
    public var expirationDate: Date?
    public var deletionDate: Date
    public var shareURL: String? {
        didSet {
            if !publicationState.allowsSharing
                || accessID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                if shareURL != nil {
                    shareURL = nil
                }
            }
        }
    }
    public var publicationState: SendPublicationState {
        didSet {
            if !publicationState.allowsSharing {
                shareURL = nil
            }
        }
    }

    /// Returns `true` strictly when this Send has a server-confirmed `accessID`, a non-empty
    /// `shareURL`, and a publication state that allows sharing.
    public var hasConfirmedShareLink: Bool {
        guard publicationState.allowsSharing else { return false }
        guard !accessID.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else { return false }
        guard let url = shareURL?.trimmingCharacters(in: .whitespacesAndNewlines), !url.isEmpty else {
            return false
        }
        return true
    }

    public init(
        id: String,
        accessID: String,
        type: SendType,
        name: String,
        notes: String? = nil,
        text: String? = nil,
        textHidden: Bool = false,
        fileID: String? = nil,
        fileName: String? = nil,
        fileSize: String? = nil,
        fileSizeName: String? = nil,
        hasPassword: Bool = false,
        maxAccessCount: Int? = nil,
        accessCount: Int = 0,
        disabled: Bool = false,
        hideEmail: Bool = false,
        revisionDate: Date,
        expirationDate: Date? = nil,
        deletionDate: Date,
        shareURL: String? = nil,
        publicationState: SendPublicationState = .published
    ) {
        self.id = id
        self.accessID = accessID
        self.type = type
        self.name = name
        self.notes = notes
        self.text = text
        self.textHidden = textHidden
        self.fileID = fileID
        self.fileName = fileName
        self.fileSize = fileSize
        self.fileSizeName = fileSizeName
        self.hasPassword = hasPassword
        self.maxAccessCount = maxAccessCount
        self.accessCount = accessCount
        self.disabled = disabled
        self.hideEmail = hideEmail
        self.revisionDate = revisionDate
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
        self.publicationState = publicationState
        let trimmedAccessID = accessID.trimmingCharacters(in: .whitespacesAndNewlines)
        if publicationState.allowsSharing, !trimmedAccessID.isEmpty {
            self.shareURL = shareURL
        } else {
            self.shareURL = nil
        }
    }

    enum CodingKeys: String, CodingKey {
        case id
        case accessID
        case type
        case name
        case notes
        case text
        case textHidden
        case fileID
        case fileName
        case fileSize
        case fileSizeName
        case hasPassword
        case maxAccessCount
        case accessCount
        case disabled
        case hideEmail
        case revisionDate
        case expirationDate
        case deletionDate
        case shareURL
        case publicationState
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let id = try container.decode(String.self, forKey: .id)
        let accessID = try container.decode(String.self, forKey: .accessID)
        let type = try container.decode(SendType.self, forKey: .type)
        let name = try container.decode(String.self, forKey: .name)
        let notes = try container.decodeIfPresent(String.self, forKey: .notes)
        let text = try container.decodeIfPresent(String.self, forKey: .text)
        let textHidden = try container.decodeIfPresent(Bool.self, forKey: .textHidden) ?? false
        let fileID = try container.decodeIfPresent(String.self, forKey: .fileID)
        let fileName = try container.decodeIfPresent(String.self, forKey: .fileName)
        let fileSize = try container.decodeIfPresent(String.self, forKey: .fileSize)
        let fileSizeName = try container.decodeIfPresent(String.self, forKey: .fileSizeName)
        let hasPassword = try container.decodeIfPresent(Bool.self, forKey: .hasPassword) ?? false
        let maxAccessCount = try container.decodeIfPresent(Int.self, forKey: .maxAccessCount)
        let accessCount = try container.decodeIfPresent(Int.self, forKey: .accessCount) ?? 0
        let disabled = try container.decodeIfPresent(Bool.self, forKey: .disabled) ?? false
        let hideEmail = try container.decodeIfPresent(Bool.self, forKey: .hideEmail) ?? false
        let revisionDate = try container.decode(Date.self, forKey: .revisionDate)
        let expirationDate = try container.decodeIfPresent(Date.self, forKey: .expirationDate)
        let deletionDate = try container.decode(Date.self, forKey: .deletionDate)
        let rawShareURL = try container.decodeIfPresent(String.self, forKey: .shareURL)
        let publicationState = try container.decodeIfPresent(SendPublicationState.self, forKey: .publicationState)
            ?? .published

        self.init(
            id: id,
            accessID: accessID,
            type: type,
            name: name,
            notes: notes,
            text: text,
            textHidden: textHidden,
            fileID: fileID,
            fileName: fileName,
            fileSize: fileSize,
            fileSizeName: fileSizeName,
            hasPassword: hasPassword,
            maxAccessCount: maxAccessCount,
            accessCount: accessCount,
            disabled: disabled,
            hideEmail: hideEmail,
            revisionDate: revisionDate,
            expirationDate: expirationDate,
            deletionDate: deletionDate,
            shareURL: rawShareURL,
            publicationState: publicationState
        )
    }
}
