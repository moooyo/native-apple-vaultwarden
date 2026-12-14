import Foundation
import VaultPrimitives

/// Strategy controlling how batch summary decryption handles records whose
/// organization key is missing or whose metadata cannot be decrypted.
public enum MissingKeyStrategy: Sendable, Equatable {
    /// Emit a placeholder `CipherSummary` with the supplied display name instead of throwing.
    case placeholder(name: String = "[Unreadable Item]")
    /// Omit unreadable records from the returned summary array.
    case skip
    /// Fail the batch with `VaultKeyringError.organizationKeyUnavailable` or `.decryptionFailed`.
    case fail
}

/// Encrypted outputs produced by `VaultKeyring.encryptCipher(accountID:plaintext:generatePerItemKey:)`.
public struct EncryptedCipherResult: Sendable, Equatable {
    public let encName: EncString
    public let encNotes: EncString?
    public let payload: CipherPayload
    public let encCipherKey: EncString?

    public init(
        encName: EncString,
        encNotes: EncString?,
        payload: CipherPayload,
        encCipherKey: EncString?
    ) {
        self.encName = encName
        self.encNotes = encNotes
        self.payload = payload
        self.encCipherKey = encCipherKey
    }
}

/// Plaintext input for creating or updating a Bitwarden Send via `VaultKeyring.encryptSend`.
public struct SendDraft: Sendable, Equatable {
    public var type: SendType
    public var name: String
    public var notes: String?
    public var text: String?
    public var textHidden: Bool
    public var fileName: String?
    public var fileLength: Int?
    public var password: String?
    public var authType: Int?
    public var emails: String?
    public var maxAccessCount: Int?
    public var expirationDate: Date?
    public var deletionDate: Date
    public var hideEmail: Bool
    public var disabled: Bool

    public init(
        type: SendType,
        name: String,
        notes: String? = nil,
        text: String? = nil,
        textHidden: Bool = false,
        fileName: String? = nil,
        fileLength: Int? = nil,
        password: String? = nil,
        authType: Int? = nil,
        emails: String? = nil,
        maxAccessCount: Int? = nil,
        expirationDate: Date? = nil,
        deletionDate: Date,
        hideEmail: Bool = false,
        disabled: Bool = false
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.text = text
        self.textHidden = textHidden
        self.fileName = fileName
        self.fileLength = fileLength
        self.password = password
        self.authType = authType
        self.emails = emails
        self.maxAccessCount = maxAccessCount
        self.expirationDate = expirationDate
        self.deletionDate = deletionDate
        self.hideEmail = hideEmail
        self.disabled = disabled
    }
}

/// Encrypted Bitwarden Send request paired with its derived content key (for streaming file uploads)
/// and URL-safe share secret fragment.
public struct EncryptedSendResult: Sendable, Equatable {
    public let request: SendRequest
    public let contentKey: SymmetricCryptoKey
    public let shareKeyBase64URL: String

    public init(
        request: SendRequest,
        contentKey: SymmetricCryptoKey,
        shareKeyBase64URL: String
    ) {
        self.request = request
        self.contentKey = contentKey
        self.shareKeyBase64URL = shareKeyBase64URL
    }
}

/// Strictly non-secret plaintext fields extracted by `VaultKeyring.decryptSearchDocument`
/// for encrypted full-field search indexing.
///
/// Security boundary: passwords, TOTP seeds, full card numbers, CVVs, SSNs, passport/license
/// numbers, hidden custom fields, password history, SSH/FIDO2 private keys, and `reprompt != 0`
/// notes/fields are NEVER decrypted when building this structure.
public struct SearchDocumentCipher: Sendable, Equatable {
    public struct CustomField: Sendable, Equatable {
        public let name: String?
        public let value: String?

        public init(name: String?, value: String?) {
            self.name = name
            self.value = value
        }
    }

    public let id: String
    public let type: CipherType
    public let name: String
    public let notes: String?
    public let folderID: String?
    public let organizationID: String?
    public let collectionIDs: [String]
    public let favorite: Bool
    public let reprompt: Int
    public let hasTOTP: Bool
    public let hasPasskey: Bool
    public let hasAttachments: Bool
    public let loginUsername: String?
    public let loginURIs: [String]
    public let passkeyRPIDs: [String]
    public let cardBrand: String?
    public let cardholderName: String?
    public let cardLastFour: String?
    public let identityEmail: String?
    public let identityFirstName: String?
    public let identityMiddleName: String?
    public let identityLastName: String?
    public let identityUsername: String?
    public let identityCompany: String?
    public let identitySearchValues: [String]
    public let sshFingerprint: String?
    public let sshPublicKeyComment: String?
    public let customFields: [CustomField]
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?

    public init(
        id: String,
        type: CipherType,
        name: String,
        notes: String? = nil,
        folderID: String? = nil,
        organizationID: String? = nil,
        collectionIDs: [String] = [],
        favorite: Bool = false,
        reprompt: Int = 0,
        hasTOTP: Bool = false,
        hasPasskey: Bool = false,
        hasAttachments: Bool = false,
        loginUsername: String? = nil,
        loginURIs: [String] = [],
        passkeyRPIDs: [String] = [],
        cardBrand: String? = nil,
        cardholderName: String? = nil,
        cardLastFour: String? = nil,
        identityEmail: String? = nil,
        identityFirstName: String? = nil,
        identityMiddleName: String? = nil,
        identityLastName: String? = nil,
        identityUsername: String? = nil,
        identityCompany: String? = nil,
        identitySearchValues: [String] = [],
        sshFingerprint: String? = nil,
        sshPublicKeyComment: String? = nil,
        customFields: [CustomField] = [],
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) {
        self.id = id
        self.type = type
        self.name = name
        self.notes = notes
        self.folderID = folderID
        self.organizationID = organizationID
        self.collectionIDs = collectionIDs
        self.favorite = favorite
        self.reprompt = reprompt
        self.hasTOTP = hasTOTP
        self.hasPasskey = hasPasskey
        self.hasAttachments = hasAttachments
        self.loginUsername = loginUsername
        self.loginURIs = loginURIs
        self.passkeyRPIDs = passkeyRPIDs
        self.cardBrand = cardBrand
        self.cardholderName = cardholderName
        self.cardLastFour = cardLastFour
        self.identityEmail = identityEmail
        self.identityFirstName = identityFirstName
        self.identityMiddleName = identityMiddleName
        self.identityLastName = identityLastName
        self.identityUsername = identityUsername
        self.identityCompany = identityCompany
        self.identitySearchValues = identitySearchValues
        self.sshFingerprint = sshFingerprint
        self.sshPublicKeyComment = sshPublicKeyComment
        self.customFields = customFields
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
    }
}
