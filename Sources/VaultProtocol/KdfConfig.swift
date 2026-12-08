import Foundation

/// Request payload for `/identity/accounts/prelogin` (or `/api/accounts/prelogin`).
public struct PreloginRequest: Codable, Sendable, Equatable, Hashable {
    public let email: String

    public init(email: String) {
        self.email = email
    }
}

/// Response payload from `/identity/accounts/prelogin` carrying KDF parameters
/// required to derive the user's master key (PBKDF2-SHA256 or Argon2id).
public struct PreloginResponse: Codable, Sendable, Equatable, Hashable {
    public let kdf: Int
    public let kdfIterations: Int
    public let kdfMemory: Int?
    public let kdfParallelism: Int?

    /// Parsed KDF algorithm enum, or `nil` if the server returned an unknown identifier.
    public var kdfType: KdfType? {
        KdfType(rawValue: kdf)
    }

    public init(
        kdf: Int,
        kdfIterations: Int,
        kdfMemory: Int? = nil,
        kdfParallelism: Int? = nil
    ) {
        self.kdf = kdf
        self.kdfIterations = kdfIterations
        self.kdfMemory = kdfMemory
        self.kdfParallelism = kdfParallelism
    }

    enum CodingKeys: String, CodingKey {
        case kdf
        case kdfIterations
        case kdfMemory
        case kdfParallelism
    }

    public init(from decoder: any Decoder) throws {
        let container = try CaseInsensitiveDecodingContainer(decoder: decoder)
        self.kdf = try container.decode(Int.self, forKey: CodingKeys.kdf)
        self.kdfIterations = try container.decode(Int.self, forKey: CodingKeys.kdfIterations)
        self.kdfMemory = try container.decodeIfPresent(Int.self, forKey: CodingKeys.kdfMemory)
        self.kdfParallelism = try container.decodeIfPresent(Int.self, forKey: CodingKeys.kdfParallelism)
    }
}
