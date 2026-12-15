import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultDatabase {
    /// Reads all inputs required to build an AutoFill snapshot inside a single synchronous actor turn
    /// so concurrent writes cannot interleave metadata and ciphers.
    func snapshotBase(accountID: String, date: Date) throws -> AutoFillSnapshotBuildInput {
        guard let owner = try account(id: accountID) else {
            throw VaultStorageError.notFound
        }
        let orgs = try organizations(accountID: accountID).compactMap { row -> AutoFillSnapshotOrganization? in
            guard row.enabled, row.status == 2, let key = row.encOrgKey, !key.isEmpty else { return nil }
            return AutoFillSnapshotOrganization(id: row.id, encOrgKey: key)
        }
        return try AutoFillSnapshotBuildInput(
            accountID: accountID,
            encPrivateKey: owner.encPrivateKey,
            organizations: orgs,
            equivalentDomains: equivalentDomains(accountID: accountID),
            recentCipherIDs: recentItemIDs(accountID: accountID, limit: 100),
            ciphers: ciphers(accountID: accountID, scope: .active).compactMap(\.snapshotItem),
            publishedAt: date
        )
    }
}

private extension CipherRow {
    var snapshotItem: AutoFillSnapshotCipher? {
        guard deletedDate == nil, archivedDate == nil, type != CipherType.sshKey.rawValue else { return nil }
        return AutoFillSnapshotCipher(
            id: id, accountID: accountID, type: type, organizationID: organizationID,
            reprompt: reprompt, edit: edit, viewPassword: viewPassword, revisionDate: revisionDate,
            encName: encName, encNotes: encNotes, encBlob: encBlob, encCipherKey: encCipherKey
        )
    }
}
