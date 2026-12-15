import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultDatabase {
    /// Reads all personal-vault inputs required to build an `OVS1` AutoFill snapshot inside a
    /// single synchronous actor turn so concurrent writes cannot interleave metadata and ciphers.
    func snapshotBase(accountID: String, date: Date) throws -> AutoFillSnapshotBuildInput {
        guard try account(id: accountID) != nil else {
            throw VaultStorageError.notFound
        }
        return try AutoFillSnapshotBuildInput(
            accountID: accountID,
            equivalentDomains: equivalentDomains(accountID: accountID),
            recentCipherIDs: recentItemIDs(accountID: accountID, limit: 100),
            ciphers: ciphers(accountID: accountID, scope: .active).compactMap(\.snapshotItem),
            publishedAt: date
        )
    }
}

private extension CipherRow {
    var snapshotItem: AutoFillSnapshotCipher? {
        guard deletedDate == nil,
              archivedDate == nil,
              organizationID == nil,
              type != CipherType.sshKey.rawValue else {
            return nil
        }
        return AutoFillSnapshotCipher(
            id: id,
            type: type,
            reprompt: reprompt,
            revisionDate: revisionDate,
            encName: encName,
            encNotes: encNotes,
            encBlob: encBlob,
            encCipherKey: encCipherKey
        )
    }
}
