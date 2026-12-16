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

struct PasswordHintRequest: Encodable, Sendable {
    let email: String
}
