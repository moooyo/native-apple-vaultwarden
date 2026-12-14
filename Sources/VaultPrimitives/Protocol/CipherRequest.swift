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
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.type = try container.decode(CipherType.self, forKey: CodingKeys.type)
        self.name = try container.decode(EncString.self, forKey: CodingKeys.name)
        self.notes = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.notes)
        self.folderId = try container.decodeIfPresent(String.self, forKey: CodingKeys.folderId)
        self.organizationId = try container.decodeIfPresent(String.self, forKey: CodingKeys.organizationId)
        self.favorite = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.favorite) ?? false
        self.reprompt = try container.decodeIfPresent(Int.self, forKey: CodingKeys.reprompt) ?? 0
        self.key = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.key)
        self.login = try container.decodeIfPresent(LoginModel.self, forKey: CodingKeys.login)
        self.card = try container.decodeIfPresent(CardModel.self, forKey: CodingKeys.card)
        self.identity = try container.decodeIfPresent(IdentityModel.self, forKey: CodingKeys.identity)
        self.secureNote = try container.decodeIfPresent(SecureNoteModel.self, forKey: CodingKeys.secureNote)
        self.sshKey = try container.decodeIfPresent(SshKeyModel.self, forKey: CodingKeys.sshKey)
        self.fields = try container.decodeIfPresent([FieldModel].self, forKey: CodingKeys.fields)
        self.passwordHistory = try container.decodeIfPresent([PasswordHistoryModel].self, forKey: CodingKeys.passwordHistory)
        self.lastKnownRevision = try container.decodeIfPresent(RevisionTimestamp.self, forKey: CodingKeys.lastKnownRevision)
        self.encryptedFor = try container.decodeIfPresent(String.self, forKey: CodingKeys.encryptedFor)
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

    enum CodingKeys: String, CodingKey {
        case cipher
        case collectionIds
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.cipher = try container.decode(CipherRequest.self, forKey: CodingKeys.cipher)
        self.collectionIds = try container.decodeIfPresent([String].self, forKey: CodingKeys.collectionIds) ?? []
    }
}

// MARK: - Folder Requests

/// Request body for folder create/update (`POST/PUT /api/folders`).
public struct FolderRequest: Codable, Sendable, Equatable {
    public var name: EncString

    public init(name: EncString) {
        self.name = name
    }

    enum CodingKeys: String, CodingKey {
        case name
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.name = try container.decode(EncString.self, forKey: CodingKeys.name)
    }
}

// MARK: - Send Requests

/// File metadata nested inside `SendRequest` for file-based Sends.
public struct SendFileRequest: Codable, Sendable, Equatable {
    public var fileName: EncString

    public init(fileName: EncString) {
        self.fileName = fileName
    }

    enum CodingKeys: String, CodingKey {
        case fileName
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.fileName = try container.decode(EncString.self, forKey: CodingKeys.fileName)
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

    enum CodingKeys: String, CodingKey {
        case type
        case key
        case name
        case notes
        case text
        case file
        case fileLength
        case password
        case authType
        case emails
        case maxAccessCount
        case expirationDate
        case deletionDate
        case hideEmail
        case disabled
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.type = try container.decode(SendType.self, forKey: CodingKeys.type)
        self.key = try container.decode(EncString.self, forKey: CodingKeys.key)
        self.name = try container.decode(EncString.self, forKey: CodingKeys.name)
        self.notes = try container.decodeIfPresent(EncString.self, forKey: CodingKeys.notes)
        self.text = try container.decodeIfPresent(SendTextModel.self, forKey: CodingKeys.text)
        self.file = try container.decodeIfPresent(SendFileRequest.self, forKey: CodingKeys.file)
        self.fileLength = try container.decodeIfPresent(Int.self, forKey: CodingKeys.fileLength)
        self.password = try container.decodeIfPresent(String.self, forKey: CodingKeys.password)
        self.authType = try container.decodeIfPresent(Int.self, forKey: CodingKeys.authType)
        self.emails = try container.decodeIfPresent(String.self, forKey: CodingKeys.emails)
        self.maxAccessCount = try container.decodeIfPresent(Int.self, forKey: CodingKeys.maxAccessCount)
        self.expirationDate = try container.decodeIfPresent(Date.self, forKey: CodingKeys.expirationDate)
        self.deletionDate = try container.decode(Date.self, forKey: CodingKeys.deletionDate)
        self.hideEmail = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.hideEmail) ?? false
        self.disabled = try container.decodeIfPresent(Bool.self, forKey: CodingKeys.disabled) ?? false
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

    enum CodingKeys: String, CodingKey {
        case key
        case fileName
        case fileSize
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.key = try container.decode(EncString.self, forKey: CodingKeys.key)
        self.fileName = try container.decode(EncString.self, forKey: CodingKeys.fileName)
        self.fileSize = try container.decode(Int.self, forKey: CodingKeys.fileSize)
    }
}

// MARK: - Device Approval Requests

/// Request body for initiating a login-with-device request (`POST /api/auth-requests`).
public struct DeviceApprovalCreateRequest: Codable, Sendable, Equatable {
    public var email: String
    public var deviceIdentifier: String
    public var publicKey: String
    public var accessCode: String
    public var type: Int

    public init(
        email: String,
        deviceIdentifier: String,
        publicKey: String,
        accessCode: String,
        type: Int = 0
    ) {
        self.email = email
        self.deviceIdentifier = deviceIdentifier
        self.publicKey = publicKey
        self.accessCode = accessCode
        self.type = type
    }
}

/// Request body for approving or denying a login-with-device request (`PUT /api/auth-requests/{id}`).
public struct DeviceApprovalResponseRequest: Codable, Sendable, Equatable {
    public var deviceIdentifier: String
    /// Wrapped user key `EncString.stringValue` when approved, or empty string `""` when denied.
    public var key: String
    public var masterPasswordHash: String?
    public var requestApproved: Bool

    public init(
        deviceIdentifier: String,
        key: String,
        masterPasswordHash: String? = nil,
        requestApproved: Bool
    ) {
        self.deviceIdentifier = deviceIdentifier
        self.key = key
        self.masterPasswordHash = masterPasswordHash
        self.requestApproved = requestApproved
    }

    /// Creates an approval response carrying an RSA-OAEP wrapped user key.
    public static func approve(
        deviceIdentifier: String,
        wrappedKey: EncString,
        masterPasswordHash: String? = nil
    ) -> DeviceApprovalResponseRequest {
        DeviceApprovalResponseRequest(
            deviceIdentifier: deviceIdentifier,
            key: wrappedKey.stringValue,
            masterPasswordHash: masterPasswordHash,
            requestApproved: true
        )
    }

    /// Creates a denial response (Vaultwarden expects an empty string `key` on denial).
    public static func deny(deviceIdentifier: String) -> DeviceApprovalResponseRequest {
        DeviceApprovalResponseRequest(
            deviceIdentifier: deviceIdentifier,
            key: "",
            masterPasswordHash: nil,
            requestApproved: false
        )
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

/// Request body for verifying user identity on two-factor management endpoints.
public struct TwoFactorVerifyRequest: Codable, Sendable, Equatable {
    public var masterPasswordHash: String?
    public var otp: String?

    public init(masterPasswordHash: String? = nil, otp: String? = nil) {
        self.masterPasswordHash = masterPasswordHash
        self.otp = otp
    }
}

/// Request body for disabling a two-factor provider (`DELETE /api/two-factor/<provider>`).
public struct TwoFactorDisableRequest: Codable, Sendable, Equatable {
    public var type: TwoFactorProvider
    public var masterPasswordHash: String?
    public var otp: String?
    public var key: String?
    public var userVerificationToken: String?

    public init(
        type: TwoFactorProvider,
        masterPasswordHash: String? = nil,
        otp: String? = nil,
        key: String? = nil,
        userVerificationToken: String? = nil
    ) {
        self.type = type
        self.masterPasswordHash = masterPasswordHash
        self.otp = otp
        self.key = key
        self.userVerificationToken = userVerificationToken
    }
}

/// Request body for enabling/updating TOTP authenticator 2FA (`PUT /api/two-factor/authenticator`).
public struct TwoFactorAuthenticatorRequest: Codable, Sendable, Equatable {
    public var token: String
    public var key: String
    public var masterPasswordHash: String?
    public var otp: String?
    public var userVerificationToken: String?

    public init(
        token: String,
        key: String,
        masterPasswordHash: String? = nil,
        otp: String? = nil,
        userVerificationToken: String? = nil
    ) {
        self.token = token
        self.key = key
        self.masterPasswordHash = masterPasswordHash
        self.otp = otp
        self.userVerificationToken = userVerificationToken
    }
}

/// Request body for configuring email 2FA (`PUT /api/two-factor/email`).
public struct TwoFactorEmailUpdateRequest: Codable, Sendable, Equatable {
    public var email: String
    public var token: String
    public var masterPasswordHash: String?
    public var otp: String?

    public init(
        email: String,
        token: String,
        masterPasswordHash: String? = nil,
        otp: String? = nil
    ) {
        self.email = email
        self.token = token
        self.masterPasswordHash = masterPasswordHash
        self.otp = otp
    }
}

/// Request body for changing the account master password (`POST /api/accounts/password`).
public struct ChangeMasterPasswordRequest: Codable, Sendable, Equatable {
    public var masterPasswordHash: String
    public var newMasterPasswordHash: String
    public var masterPasswordHint: String?
    public var key: String

    public init(
        masterPasswordHash: String,
        newMasterPasswordHash: String,
        masterPasswordHint: String?,
        key: String
    ) {
        self.masterPasswordHash = masterPasswordHash
        self.newMasterPasswordHash = newMasterPasswordHash
        self.masterPasswordHint = masterPasswordHint
        self.key = key
    }
}

/// Nested KDF specification used by Bitwarden/Vaultwarden 2025+ `POST /api/accounts/kdf`.
public struct KDFSpecPayload: Codable, Sendable, Equatable {
    public var kdfType: Int
    public var iterations: Int
    public var memory: Int?
    public var parallelism: Int?

    public init(kdfType: Int, iterations: Int, memory: Int?, parallelism: Int?) {
        self.kdfType = kdfType
        self.iterations = iterations
        self.memory = memory
        self.parallelism = parallelism
    }
}

/// Authentication portion of `POST /api/accounts/kdf` (`ChangeKdfData.authenticationData`).
public struct KDFAuthenticationDataPayload: Codable, Sendable, Equatable {
    public var kdf: KDFSpecPayload
    public var masterPasswordAuthenticationHash: String
    public var salt: String

    public init(kdf: KDFSpecPayload, masterPasswordAuthenticationHash: String, salt: String) {
        self.kdf = kdf
        self.masterPasswordAuthenticationHash = masterPasswordAuthenticationHash
        self.salt = salt
    }
}

/// Vault unlock portion of `POST /api/accounts/kdf` (`ChangeKdfData.unlockData`).
public struct KDFUnlockDataPayload: Codable, Sendable, Equatable {
    public var kdf: KDFSpecPayload
    public var masterKeyWrappedUserKey: String
    public var salt: String

    public init(kdf: KDFSpecPayload, masterKeyWrappedUserKey: String, salt: String) {
        self.kdf = kdf
        self.masterKeyWrappedUserKey = masterKeyWrappedUserKey
        self.salt = salt
    }
}

/// Request body for changing the account KDF algorithm/parameters (`POST /api/accounts/kdf`).
public struct ChangeKDFRequest: Codable, Sendable, Equatable {
    public var masterPasswordHash: String
    public var authenticationData: KDFAuthenticationDataPayload
    public var unlockData: KDFUnlockDataPayload

    public init(
        masterPasswordHash: String,
        authenticationData: KDFAuthenticationDataPayload,
        unlockData: KDFUnlockDataPayload
    ) {
        self.masterPasswordHash = masterPasswordHash
        self.authenticationData = authenticationData
        self.unlockData = unlockData
    }
}
