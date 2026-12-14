import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultDatabase {
    // One synchronous turn on the sole main database writer. A mutation cannot
    // interleave the cipher read with its blind entries, aliases or metadata.
    func snapshotBase(accountID: String, date: Date) throws -> AutoFillSnapshotBuildInput {
        guard let owner = try account(id: accountID) else { throw VaultStorageError.notFound }
        let orgs = try organizations(accountID: accountID).compactMap { row -> AutoFillSnapshotOrganization? in
            guard row.enabled, let key = row.encOrgKey, !key.isEmpty else { return nil }
            return AutoFillSnapshotOrganization(id: row.id, encOrgKey: key)
        }
        return try AutoFillSnapshotBuildInput(
            accountID: accountID, encPrivateKey: owner.encPrivateKey, organizations: orgs,
            equivalentDomains: equivalentDomains(accountID: accountID),
            recentCipherIDs: recentItemIDs(accountID: accountID, limit: 100),
            idAliases: allCipherIDAliases(accountID: accountID),
            ciphers: ciphers(accountID: accountID, scope: .active).compactMap(\.snapshotItem),
            blindEntries: allActiveBlindIndexes(accountID: accountID).map {
                AutoFillSnapshotBlindEntry(cipherID: $0.cipherID, scope: $0.scope, tokenHash: $0.tokenHash)
            }, publishedAt: date
        )
    }

    func snapshotDelta(accountID: String, changedIDs: [String], date: Date) throws -> AutoFillSnapshotDeltaInput {
        var upserts: [AutoFillSnapshotCipher] = []
        var tombstones: [String] = []
        var entries: [String: [AutoFillSnapshotBlindEntry]] = [:]
        for id in changedIDs {
            guard let item = try cipher(id: id, accountID: accountID)?.snapshotItem else {
                tombstones.append(id)
                continue
            }
            upserts.append(item)
            entries[id] = try blindIndexes(accountID: accountID, cipherID: id).map {
                AutoFillSnapshotBlindEntry(cipherID: $0.cipherID, scope: $0.scope, tokenHash: $0.tokenHash)
            }
        }
        return try AutoFillSnapshotDeltaInput(
            accountID: accountID, upserts: upserts, tombstones: tombstones,
            blindEntriesByCipherID: entries, idAliasesUpdate: allCipherIDAliases(accountID: accountID), publishedAt: date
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
