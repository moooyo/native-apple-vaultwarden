import Foundation

/// Request body for cipher create (`POST /api/ciphers`) and update (`PUT /api/ciphers/{id}`).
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

    /// Creates an update request preserving all encrypted fields from an existing `CipherResponse`.
    public init(from cipher: CipherResponse) {
        self.init(
            type: cipher.type,
            name: cipher.name,
            notes: cipher.notes,
            folderId: cipher.folderId,
            favorite: cipher.favorite,
            reprompt: cipher.reprompt,
            key: cipher.key,
            login: cipher.login,
            card: cipher.card,
            identity: cipher.identity,
            secureNote: cipher.secureNote,
            sshKey: cipher.sshKey,
            fields: cipher.fields,
            passwordHistory: cipher.passwordHistory,
            lastKnownRevision: cipher.revision
        )
    }

    enum CodingKeys: String, CodingKey {
        case type, name, notes, folderId, favorite, reprompt, key
        case login, card, identity, secureNote, sshKey, fields, passwordHistory
        case lastKnownRevision = "lastKnownRevisionDate"
        case encryptedFor
    }
}

public struct FolderRequest: Codable, Sendable, Equatable {
    public var name: EncString
    public init(name: EncString) { self.name = name }
}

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

extension TwoFactorLoginRequest: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "TwoFactorLoginRequest(provider: \(provider), remember: \(remember), token: <redacted>)"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "provider": provider,
            "remember": remember,
            "token": "<redacted>",
        ])
    }
}

public struct TwoFactorEmailLoginRequest: Codable, Sendable, Equatable {
    public var email: String
    public var masterPasswordHash: String

    public init(email: String, masterPasswordHash: String) {
        self.email = email
        self.masterPasswordHash = masterPasswordHash
    }
}

extension TwoFactorEmailLoginRequest: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "TwoFactorEmailLoginRequest(email: <redacted>, masterPasswordHash: <redacted>)"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: [
            "email": "<redacted>",
            "masterPasswordHash": "<redacted>",
        ])
    }
}
