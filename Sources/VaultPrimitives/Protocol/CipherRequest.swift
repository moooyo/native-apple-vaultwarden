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

    enum CodingKeys: String, CodingKey {
        case type
        case name
        case notes
        case folderId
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

// MARK: - Folder Requests

/// Request body for folder create/update (`POST/PUT /api/folders`).
public struct FolderRequest: Codable, Sendable, Equatable {
    public var name: EncString

    public init(name: EncString) {
        self.name = name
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
