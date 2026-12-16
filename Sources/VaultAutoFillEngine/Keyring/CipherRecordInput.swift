import Foundation
import VaultPrimitives

/// Storage-agnostic encrypted personal cipher input passed into `VaultKeyring`
/// projection and single-item detail decryption APIs.
///
/// Carries either an already-decoded `payload` (zero JSON round-trip on host reads)
/// or an `encBlob` JSON string (used when opening `OVS2` AutoFill snapshots).
public struct CipherRecordInput: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let type: CipherType
    public let folderID: String?
    public let favorite: Bool
    public let reprompt: Int
    public let revision: RevisionTimestamp?
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
    public let encName: EncString
    public let encNotes: EncString?
    public let encBlob: String?
    public let payload: CipherPayload?
    public let encCipherKey: EncString?

    public init(
        id: String,
        accountID: String,
        type: CipherType,
        folderID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        revision: RevisionTimestamp? = nil,
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        encName: EncString,
        encNotes: EncString? = nil,
        encBlob: String? = nil,
        payload: CipherPayload? = nil,
        encCipherKey: EncString? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.type = type
        self.folderID = folderID
        self.favorite = favorite
        self.reprompt = reprompt
        self.revision = revision
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.encName = encName
        self.encNotes = encNotes
        self.encBlob = encBlob
        self.payload = payload
        self.encCipherKey = encCipherKey
    }

    /// Bridges a wire `CipherResponse` directly into a `CipherRecordInput` with zero JSON round-tripping.
    public init(accountID: String, response: CipherResponse) {
        self.init(
            id: response.id,
            accountID: accountID,
            type: response.type,
            folderID: response.folderId,
            favorite: response.favorite,
            reprompt: response.reprompt,
            revision: response.revision,
            revisionDate: response.revisionDate,
            creationDate: response.creationDate,
            deletedDate: response.deletedDate,
            archivedDate: response.archivedDate,
            encName: response.name,
            encNotes: response.notes,
            payload: CipherPayload(from: response),
            encCipherKey: response.key
        )
    }

    /// Returns the already-decoded `payload` or decodes `encBlob` lazily when loaded from an `OVS2` snapshot.
    public func resolvedPayload(using decoder: JSONDecoder? = nil) throws -> CipherPayload? {
        if let payload { return payload }
        guard let blob = encBlob, !blob.isEmpty else { return nil }
        if let decoder {
            return try decoder.decode(CipherPayload.self, from: Data(blob.utf8))
        }
        return try CipherPayload.decode(from: blob)
    }
}
