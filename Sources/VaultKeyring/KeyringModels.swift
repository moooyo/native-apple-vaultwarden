import Foundation
import VaultCrypto
import VaultProtocol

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
