import Foundation

// MARK: - Cipher Requests

/// Request body for cipher create (`POST /api/ciphers`) and update (`PUT /api/ciphers/{id}`).
///
/// Reuses canonical `VaultProtocol` sub-payload models directly with zero duplicated DTO structs.
public struct CipherRequest: Codable, Sendable, Equatable {
    public var type: CipherType
    public var name: EncString
    public var notes: EncString?
    public var folderId: String?
    public var organizationId: String?
    public var favorite: Bool
    public var reprompt: Int
    public var key: EncString?
    public var login: LoginModel?
    public var card: CardModel?
    public var identity: IdentityModel?
    public var secureNote: SecureNoteModel?
    public var sshKey: SshKeyModel?
    public var fields: [FieldModel]?
    public var passwordHistory: [PasswordHistoryModel]?
    /// Optimistic-concurrency token sent on updates; the server rejects stale writes.
    public var lastKnownRevision: RevisionTimestamp?
    public var lastKnownRevisionDate: Date? { lastKnownRevision?.date }
    public var encryptedFor: String?

    public init(
        type: CipherType,
        name: EncString,
        notes: EncString? = nil,
        folderId: String? = nil,
        organizationId: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        key: EncString? = nil,
        login: LoginModel? = nil,
        card: CardModel? = nil,
        identity: IdentityModel? = nil,
        secureNote: SecureNoteModel? = nil,
        sshKey: SshKeyModel? = nil,
        fields: [FieldModel]? = nil,
        passwordHistory: [PasswordHistoryModel]? = nil,
        lastKnownRevision: RevisionTimestamp? = nil,
        encryptedFor: String? = nil
    ) {
        self.type = type
        self.name = name
        self.notes = notes
        self.folderId = folderId
        self.organizationId = organizationId
        self.favorite = favorite
        self.reprompt = reprompt
        self.key = key
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
        self.passwordHistory = passwordHistory
        self.lastKnownRevision = lastKnownRevision
        self.encryptedFor = encryptedFor
    }

    public init(
        type: CipherType,
        name: EncString,
        notes: EncString? = nil,
        folderId: String? = nil,
        organizationId: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        key: EncString? = nil,
        payload: CipherPayload,
        lastKnownRevision: RevisionTimestamp? = nil,
        encryptedFor: String? = nil
    ) {
        self.init(
            type: type,
            name: name,
            notes: notes,
            folderId: folderId,
            organizationId: organizationId,
            favorite: favorite,
            reprompt: reprompt,
            key: key,
            login: payload.login,
            card: payload.card,
            identity: payload.identity,
            secureNote: payload.secureNote,
            sshKey: payload.sshKey,
            fields: payload.fields,
            passwordHistory: payload.passwordHistory,
            lastKnownRevision: lastKnownRevision,
            encryptedFor: encryptedFor
        )
    }

    enum CodingKeys: String, CodingKey {
        case type
        case name
        case notes
        case folderId
        case organizationId
        case favorite
        case reprompt
        case key
        case login
        case card
        case identity
        case secureNote
        case sshKey
        case fields
        case passwordHistory
        case lastKnownRevision = "lastKnownRevisionDate"
        case encryptedFor
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.type = try container.decode(CipherType.self, forKey: .type)
        self.name = try container.decode(EncString.self, forKey: .name)
        self.notes = try container.decodeIfPresent(EncString.self, forKey: .notes)
        self.folderId = try container.decodeIfPresent(String.self, forKey: .folderId)
        self.organizationId = try container.decodeIfPresent(String.self, forKey: .organizationId)
        self.favorite = try container.decodeIfPresent(Bool.self, forKey: .favorite) ?? false
        self.reprompt = try container.decodeIfPresent(Int.self, forKey: .reprompt) ?? 0
        self.key = try container.decodeIfPresent(EncString.self, forKey: .key)
        self.login = try container.decodeIfPresent(LoginModel.self, forKey: .login)
        self.card = try container.decodeIfPresent(CardModel.self, forKey: .card)
        self.identity = try container.decodeIfPresent(IdentityModel.self, forKey: .identity)
        self.secureNote = try container.decodeIfPresent(SecureNoteModel.self, forKey: .secureNote)
        self.sshKey = try container.decodeIfPresent(SshKeyModel.self, forKey: .sshKey)
        self.fields = try container.decodeIfPresent([FieldModel].self, forKey: .fields)
        self.passwordHistory = try container.decodeIfPresent([PasswordHistoryModel].self, forKey: .passwordHistory)
        self.lastKnownRevision = try container.decodeIfPresent(RevisionTimestamp.self, forKey: .lastKnownRevision)
        self.encryptedFor = try container.decodeIfPresent(String.self, forKey: .encryptedFor)
    }
}

/// Request body for creating a cipher assigned to organization collections (`POST /api/ciphers/create`).
public struct CipherCreateWithCollectionsRequest: Codable, Sendable, Equatable {
    public var cipher: CipherRequest
    public var collectionIds: [String]

    public init(cipher: CipherRequest, collectionIds: [String]) {
        self.cipher = cipher
        self.collectionIds = collectionIds
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.cipher = try container.decode(CipherRequest.self, forKey: .cipher)
        self.collectionIds = try container.decodeIfPresent([String].self, forKey: .collectionIds) ?? []
    }
}

// MARK: - Folder Requests

/// Request body for folder create/update (`POST/PUT /api/folders`).
public struct FolderRequest: Codable, Sendable, Equatable {
    public var name: EncString

    public init(name: EncString) {
        self.name = name
    }
}

// MARK: - Send Requests

/// File metadata nested inside `SendRequest` for file-based Sends.
public struct SendFileRequest: Codable, Sendable, Equatable {
    public var fileName: EncString

    public init(fileName: EncString) {
        self.fileName = fileName
    }
}

/// Request body for creating or updating a Bitwarden Send (`POST/PUT /api/sends`).
public struct SendRequest: Codable, Sendable, Equatable {
    public var type: SendType
    public var key: EncString
    public var name: EncString
    public var notes: EncString?
    public var text: SendTextModel?
    public var file: SendFileRequest?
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
        key: EncString,
        name: EncString,
        notes: EncString? = nil,
        text: SendTextModel? = nil,
        file: SendFileRequest? = nil,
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
        self.key = key
        self.name = name
        self.notes = notes
        self.text = text
        self.file = file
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

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.type = try container.decode(SendType.self, forKey: .type)
        self.key = try container.decode(EncString.self, forKey: .key)
        self.name = try container.decode(EncString.self, forKey: .name)
        self.notes = try container.decodeIfPresent(EncString.self, forKey: .notes)
        self.text = try container.decodeIfPresent(SendTextModel.self, forKey: .text)
        self.file = try container.decodeIfPresent(SendFileRequest.self, forKey: .file)
        self.fileLength = try container.decodeIfPresent(Int.self, forKey: .fileLength)
        self.password = try container.decodeIfPresent(String.self, forKey: .password)
        self.authType = try container.decodeIfPresent(Int.self, forKey: .authType)
        self.emails = try container.decodeIfPresent(String.self, forKey: .emails)
        self.maxAccessCount = try container.decodeIfPresent(Int.self, forKey: .maxAccessCount)
        self.expirationDate = try container.decodeIfPresent(Date.self, forKey: .expirationDate)
        self.deletionDate = try container.decode(Date.self, forKey: .deletionDate)
        self.hideEmail = try container.decodeIfPresent(Bool.self, forKey: .hideEmail) ?? false
        self.disabled = try container.decodeIfPresent(Bool.self, forKey: .disabled) ?? false
    }
}

// MARK: - Attachment Requests

/// Request body for attachment upload step 1 (`POST /api/ciphers/{id}/attachment/v2`).
public struct AttachmentUploadRequest: Codable, Sendable, Equatable {
    public var key: EncString
    public var fileName: EncString
    public var fileSize: Int

    public init(key: EncString, fileName: EncString, fileSize: Int) {
        self.key = key
        self.fileName = fileName
        self.fileSize = fileSize
    }
}

// MARK: - Two-Factor Requests

/// Structured 2FA credentials attached to an OAuth password-grant token request.
public struct TwoFactorLoginRequest: Codable, Sendable, Equatable {
    public var provider: TwoFactorProvider
    public var token: String
    public var remember: Bool

    public init(provider: TwoFactorProvider, token: String, remember: Bool = false) {
        self.provider = provider
        self.token = token
        self.remember = remember
    }
}

/// Request body for requesting an email login verification code (`POST /api/two-factor/send-email-login`).
public struct TwoFactorEmailLoginRequest: Codable, Sendable, Equatable {
    public var email: String
    public var masterPasswordHash: String
    public var ssoEmail2faSessionToken: String?

    public init(
        email: String,
        masterPasswordHash: String,
        ssoEmail2faSessionToken: String? = nil
    ) {
        self.email = email
        self.masterPasswordHash = masterPasswordHash
        self.ssoEmail2faSessionToken = ssoEmail2faSessionToken
    }
}
