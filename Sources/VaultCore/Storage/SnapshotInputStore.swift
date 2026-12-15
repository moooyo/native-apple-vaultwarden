import Foundation
import VaultAutoFillEngine
import VaultPrimitives

extension VaultDatabase {
    private static func fetchSnapshotBase(
        accountID: String,
        date: Date,
        prepare: (String) throws -> SQLiteStatement
    ) throws -> AutoFillSnapshotBuildInput {
        guard let owner = try fetchAccount(id: accountID, prepare: prepare) else {
            throw VaultStorageError.notFound
        }
        let orgs = try fetchOrganizations(accountID: accountID, prepare: prepare).compactMap { row -> AutoFillSnapshotOrganization? in
            guard row.enabled, row.status == 2, let key = row.encOrgKey, !key.isEmpty else { return nil }
            return AutoFillSnapshotOrganization(id: row.id, encOrgKey: key)
        }
        return try AutoFillSnapshotBuildInput(
            accountID: accountID, encPrivateKey: owner.encPrivateKey, organizations: orgs,
            equivalentDomains: fetchEquivalentDomains(accountID: accountID, prepare: prepare),
            recentCipherIDs: fetchRecentItemIDs(accountID: accountID, limit: 100, prepare: prepare),
            ciphers: fetchCiphers(accountID: accountID, scope: .active, prepare: prepare).compactMap(\.snapshotItem),
            publishedAt: date
        )
    }

    /// Reads all inputs required to build an AutoFill snapshot inside a single consistent
    /// `BEGIN DEFERRED` WAL read snapshot so concurrent writes cannot interleave metadata and ciphers.
    nonisolated func snapshotBase(accountID: String, date: Date) async throws -> AutoFillSnapshotBuildInput {
        try await performConsistentRead { prepare in
            try Self.fetchSnapshotBase(accountID: accountID, date: date, prepare: prepare)
        }
    }

    @_disfavoredOverload
    func snapshotBase(accountID: String, date: Date) throws -> AutoFillSnapshotBuildInput {
        try Self.fetchSnapshotBase(accountID: accountID, date: date, prepare: prepare)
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
