import Foundation
import VaultPrimitives

/// Storage-agnostic encrypted personal cipher input passed into `VaultKeyring`
/// summary and single-item detail decryption APIs.
public struct CipherRecordInput: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let type: CipherType
    public let folderID: String?
    public let favorite: Bool
    public let reprompt: Int
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
    public let encName: EncString
    public let encNotes: EncString?
    public let encBlob: String?
    public let encCipherKey: EncString?

    public init(
        id: String,
        accountID: String,
        type: CipherType,
        folderID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        encName: EncString,
        encNotes: EncString? = nil,
        encBlob: String? = nil,
        encCipherKey: EncString? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.type = type
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.encName = encName
        self.encNotes = encNotes
        self.encBlob = encBlob
        self.encCipherKey = encCipherKey
    }

    /// Convenience initializer bridging a wire `CipherResponse` directly into a `CipherRecordInput`.
    public init(
        accountID: String,
        response: CipherResponse
    ) throws {
        let blob = try CipherPayload(from: response).encodedJSON()
        self.init(
            id: response.id,
            accountID: accountID,
            type: response.type,
            folderID: response.folderId,
            favorite: response.favorite,
            reprompt: response.reprompt,
            revisionDate: response.revisionDate,
            creationDate: response.creationDate,
            deletedDate: response.deletedDate,
            archivedDate: response.archivedDate,
            encName: response.name,
            encNotes: response.notes,
            encBlob: blob,
            encCipherKey: response.key
        )
    }
}
