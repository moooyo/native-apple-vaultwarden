import Foundation
import VaultCrypto
import VaultProtocol

/// Storage-agnostic encrypted cipher row passed into `VaultKeyring` batch summary
/// and single-item detail decryption APIs so `VaultKeyring` has zero dependency on `VaultStorage`.
public struct CipherRecordInput: Sendable, Equatable {
    public let id: String
    public let accountID: String
    public let type: CipherType
    public let folderID: String?
    public let organizationID: String?
    public let favorite: Bool
    public let reprompt: Int
    public let edit: Bool
    public let viewPassword: Bool
    public let revisionDate: Date
    public let creationDate: Date?
    public let deletedDate: Date?
    public let archivedDate: Date?
    public let encName: EncString
    public let encNotes: EncString?
    public let encBlob: String?
    public let encCipherKey: EncString?
    public let hasPendingChanges: Bool
    public let pendingIssue: OutboxIssue?

    public init(
        id: String,
        accountID: String,
        type: CipherType,
        folderID: String? = nil,
        organizationID: String? = nil,
        favorite: Bool = false,
        reprompt: Int = 0,
        edit: Bool = true,
        viewPassword: Bool = true,
        revisionDate: Date,
        creationDate: Date? = nil,
        deletedDate: Date? = nil,
        archivedDate: Date? = nil,
        encName: EncString,
        encNotes: EncString? = nil,
        encBlob: String? = nil,
        encCipherKey: EncString? = nil,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
    ) {
        self.id = id
        self.accountID = accountID
        self.type = type
        self.folderID = folderID
        self.organizationID = organizationID
        self.favorite = favorite
        self.reprompt = reprompt
        self.edit = edit
        self.viewPassword = viewPassword
        self.revisionDate = revisionDate
        self.creationDate = creationDate
        self.deletedDate = deletedDate
        self.archivedDate = archivedDate
        self.encName = encName
        self.encNotes = encNotes
        self.encBlob = encBlob
        self.encCipherKey = encCipherKey
        self.hasPendingChanges = hasPendingChanges
        self.pendingIssue = pendingIssue
    }

    /// Convenience initializer bridging a wire `CipherResponse` directly into a `CipherRecordInput`.
    public init(
        accountID: String,
        response: CipherResponse,
        hasPendingChanges: Bool = false,
        pendingIssue: OutboxIssue? = nil
    ) throws {
        let blob = try CipherPayload(from: response).encodedJSON()
        self.init(
            id: response.id,
            accountID: accountID,
            type: response.type,
            folderID: response.folderId,
            organizationID: response.organizationId,
            favorite: response.favorite,
            reprompt: response.reprompt,
            edit: response.edit ?? true,
            viewPassword: response.viewPassword ?? true,
            revisionDate: response.revisionDate,
            creationDate: response.creationDate,
            deletedDate: response.deletedDate,
            archivedDate: response.archivedDate,
            encName: response.name,
            encNotes: response.notes,
            encBlob: blob,
            encCipherKey: response.key,
            hasPendingChanges: hasPendingChanges,
            pendingIssue: pendingIssue
        )
    }
}
