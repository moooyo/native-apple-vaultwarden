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
