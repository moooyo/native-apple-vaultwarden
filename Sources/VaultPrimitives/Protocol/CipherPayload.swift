import Foundation

/// Canonical encrypted sub-payload stored in `cipher.enc_blob` and shared across
/// `VaultStorage`, `VaultSync`, `VaultCore`, and `VaultReader`.
///
/// Replaces all per-module duplicate `enc_blob` structs so sync, storage, outbox,
/// and AutoFill read/write the exact same wire-compatible representation.
public struct CipherPayload: Codable, Sendable, Equatable {
    public var login: LoginModel?
    public var card: CardModel?
    public var identity: IdentityModel?
    public var secureNote: SecureNoteModel?
    public var sshKey: SshKeyModel?
    public var fields: [FieldModel]?
    public var attachments: [AttachmentModel]?
    public var collectionIds: [String]?
    public var passwordHistory: [PasswordHistoryModel]?

    public init(
        login: LoginModel? = nil,
        card: CardModel? = nil,
        identity: IdentityModel? = nil,
        secureNote: SecureNoteModel? = nil,
        sshKey: SshKeyModel? = nil,
        fields: [FieldModel]? = nil,
        attachments: [AttachmentModel]? = nil,
        collectionIds: [String]? = nil,
        passwordHistory: [PasswordHistoryModel]? = nil
    ) {
        self.login = login
        self.card = card
        self.identity = identity
        self.secureNote = secureNote
        self.sshKey = sshKey
        self.fields = fields
        self.attachments = attachments
        self.collectionIds = collectionIds
        self.passwordHistory = passwordHistory
    }

    public init(from response: CipherResponse) {
        self.login = response.login
        self.card = response.card
        self.identity = response.identity
        self.secureNote = response.secureNote
        self.sshKey = response.sshKey
        self.fields = response.fields
        self.attachments = response.attachments
        self.collectionIds = response.collectionIds
        self.passwordHistory = response.passwordHistory
    }

    /// Encodes the payload as deterministic canonical camelCase JSON for `cipher.enc_blob`.
    public func encodedJSON() throws -> String {
        let data = try BitwardenJSON.encoder(sortedKeys: true).encode(self)
        guard let json = String(data: data, encoding: .utf8) else {
            throw EncodingError.invalidValue(
                self,
                EncodingError.Context(codingPath: [], debugDescription: "Encoded CipherPayload is not valid UTF-8")
            )
        }
        return json
    }

    /// Decodes a `CipherPayload` from a JSON string (accepts both camelCase and PascalCase keys).
    public static func decode(from json: String) throws -> CipherPayload {
        try BitwardenJSON.decoder().decode(CipherPayload.self, from: Data(json.utf8))
    }
}
