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

    /// Parsed canonical `KdfParameters`, or `nil` if the server returned an unknown identifier.
    public var kdfParameters: KdfParameters? {
        KdfParameters.fromWire(
            kdf: kdf,
            iterations: kdfIterations,
            memory: kdfMemory,
            parallelism: kdfParallelism
        )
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
}
