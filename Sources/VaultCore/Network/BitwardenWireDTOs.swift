import Foundation
import VaultPrimitives

// MARK: - Additional API Wire DTOs

/// Generic Bitwarden list envelope `{ "data": [...], "continuationToken": ... }`.
public struct ListResponse<Element: Decodable & Sendable>: Decodable, Sendable {
    public let data: [Element]
    public let continuationToken: String?

    public init(data: [Element], continuationToken: String? = nil) {
        self.data = data
        self.continuationToken = continuationToken
    }
}

/// Enabled status for an account two-factor provider (`GET /api/two-factor`).
public struct TwoFactorProviderResponse: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let type: TwoFactorProvider

    public init(enabled: Bool, type: TwoFactorProvider) {
        self.enabled = enabled
        self.type = type
    }

    private enum CodingKeys: String, CodingKey {
        case enabled, Enabled
        case type, TypeKey = "Type"
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.enabled = try container.decodeIfPresent(Bool.self, forKey: .enabled)
            ?? container.decode(Bool.self, forKey: .Enabled)
        self.type = try container.decodeIfPresent(TwoFactorProvider.self, forKey: .type)
            ?? container.decode(TwoFactorProvider.self, forKey: .TypeKey)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(enabled, forKey: .enabled)
        try container.encode(type, forKey: .type)
    }
}

/// Response from two-factor provider setup / verification endpoints
/// (e.g. `POST /api/two-factor/get-authenticator`, `PUT /api/two-factor/authenticator`).
public struct TwoFactorProviderSetupResponse: Codable, Sendable, Equatable {
    public let enabled: Bool
    public let key: String?
    public let email: String?
    public let userVerificationToken: String?

    public init(
        enabled: Bool,
        key: String? = nil,
        email: String? = nil,
        userVerificationToken: String? = nil
    ) {
        self.enabled = enabled
        self.key = key
        self.email = email
        self.userVerificationToken = userVerificationToken
    }

    private struct NestedAuthenticator: Decodable {
        let enabled: Bool?
        let key: String?
    }

    private enum CodingKeys: String, CodingKey {
        case enabled, Enabled
        case key, Key
        case email, Email
        case userVerificationToken, UserVerificationToken
        case authenticator, Authenticator
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let nestedLower = try container.decodeIfPresent(NestedAuthenticator.self, forKey: .authenticator)
        let nestedUpper = try container.decodeIfPresent(NestedAuthenticator.self, forKey: .Authenticator)
        let nested = nestedLower ?? nestedUpper
        let enabledLower = try container.decodeIfPresent(Bool.self, forKey: .enabled)
        let enabledUpper = try container.decodeIfPresent(Bool.self, forKey: .Enabled)
        self.enabled = enabledLower ?? enabledUpper ?? nested?.enabled ?? false
        let keyLower = try container.decodeIfPresent(String.self, forKey: .key)
        let keyUpper = try container.decodeIfPresent(String.self, forKey: .Key)
        self.key = keyLower ?? keyUpper ?? nested?.key
        let emailLower = try container.decodeIfPresent(String.self, forKey: .email)
        let emailUpper = try container.decodeIfPresent(String.self, forKey: .Email)
        self.email = emailLower ?? emailUpper
        let uvtLower = try container.decodeIfPresent(String.self, forKey: .userVerificationToken)
        let uvtUpper = try container.decodeIfPresent(String.self, forKey: .UserVerificationToken)
        self.userVerificationToken = uvtLower ?? uvtUpper
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(enabled, forKey: .enabled)
        try container.encodeIfPresent(key, forKey: .key)
        try container.encodeIfPresent(email, forKey: .email)
        try container.encodeIfPresent(userVerificationToken, forKey: .userVerificationToken)
    }
}

/// Response from `POST /api/two-factor/get-recover`.
public struct TwoFactorRecoveryCodeResponse: Codable, Sendable, Equatable {
    public let code: String?

    public init(code: String?) {
        self.code = code
    }

    private enum CodingKeys: String, CodingKey {
        case code, Code
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.code = try container.decodeIfPresent(String.self, forKey: .code)
            ?? container.decodeIfPresent(String.self, forKey: .Code)
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encodeIfPresent(code, forKey: .code)
    }
}

/// Login-with-device request returned by `GET /api/auth-requests/pending` or `PUT /api/auth-requests/{id}`.
public struct DeviceApprovalResponse: Codable, Sendable, Equatable {
    public let id: String
    public let publicKey: String
    public let requestDeviceType: String?
    public let requestDeviceIdentifier: String?
    public let requestIpAddress: String?
    public let key: String?
    public let masterPasswordHash: String?
    public let creationDate: Date?
    public let responseDate: Date?
    public let requestApproved: Bool?
    public let origin: String?

    public init(
        id: String,
        publicKey: String,
        requestDeviceType: String? = nil,
        requestDeviceIdentifier: String? = nil,
        requestIpAddress: String? = nil,
        key: String? = nil,
        masterPasswordHash: String? = nil,
        creationDate: Date? = nil,
        responseDate: Date? = nil,
        requestApproved: Bool? = nil,
        origin: String? = nil
    ) {
        self.id = id
        self.publicKey = publicKey
        self.requestDeviceType = requestDeviceType
        self.requestDeviceIdentifier = requestDeviceIdentifier
        self.requestIpAddress = requestIpAddress
        self.key = key
        self.masterPasswordHash = masterPasswordHash
        self.creationDate = creationDate
        self.responseDate = responseDate
        self.requestApproved = requestApproved
        self.origin = origin
    }

    enum CodingKeys: String, CodingKey {
        case id
        case publicKey
        case requestDeviceType
        case requestDeviceIdentifier
        case requestIpAddress
        case key
        case masterPasswordHash
        case creationDate
        case responseDate
        case requestApproved
        case origin
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.publicKey = try container.decode(String.self, forKey: .publicKey)
        if let str = try? container.decodeIfPresent(String.self, forKey: .requestDeviceType) {
            self.requestDeviceType = str
        } else if let intVal = try? container.decodeIfPresent(Int.self, forKey: .requestDeviceType) {
            self.requestDeviceType = String(intVal)
        } else {
            self.requestDeviceType = nil
        }
        self.requestDeviceIdentifier = try container.decodeIfPresent(String.self, forKey: .requestDeviceIdentifier)
        self.requestIpAddress = try container.decodeIfPresent(String.self, forKey: .requestIpAddress)
        self.key = try container.decodeIfPresent(String.self, forKey: .key)
        self.masterPasswordHash = try container.decodeIfPresent(String.self, forKey: .masterPasswordHash)
        self.creationDate = try container.decodeIfPresent(Date.self, forKey: .creationDate)
        self.responseDate = try container.decodeIfPresent(Date.self, forKey: .responseDate)
        self.requestApproved = try container.decodeIfPresent(Bool.self, forKey: .requestApproved)
        self.origin = try container.decodeIfPresent(String.self, forKey: .origin)
    }
}

/// Attachment download metadata returned by `GET /api/ciphers/{cipherID}/attachment/{attachmentID}`.
public struct AttachmentDownloadInfo: Codable, Sendable, Equatable {
    public let id: String
    public let url: URL
    public let fileName: EncString?
    public let key: EncString?
    public let size: String?
    public let sizeName: String?

    public init(
        id: String,
        url: URL,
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
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.url = try container.decode(URL.self, forKey: .url)
        self.fileName = try container.decodeIfPresent(EncString.self, forKey: .fileName)
        self.key = try container.decodeIfPresent(EncString.self, forKey: .key)
        if let str = try? container.decodeIfPresent(String.self, forKey: .size) {
            self.size = str
        } else if let intVal = try? container.decodeIfPresent(Int64.self, forKey: .size) {
            self.size = String(intVal)
        } else {
            self.size = nil
        }
        self.sizeName = try container.decodeIfPresent(String.self, forKey: .sizeName)
    }
}

struct PasswordHintRequest: Encodable, Sendable {
    let email: String
}

struct CipherCollectionsRequest: Encodable, Sendable {
    let collectionIds: [String]
}
