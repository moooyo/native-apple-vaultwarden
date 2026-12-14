import Foundation
import VaultPrimitives

/// The profile and the versioned SQL pointer to network settings are captured
/// before constructing the client, not looked up afresh on completion.
package struct SyncRoute: Equatable, Sendable {
    let account: LocalAccountID
    let profile: ServerProfileID
    let subject: RemoteUserID
    let version: UUID?
}

enum SyncWritePermit: Sendable, Equatable {
    case host(AccountSessionLease, SyncRoute)
    case session(AccountSessionLease)
    case isolatedStore(String)

    var accountID: String {
        switch self {
        case .host(let lease, _), .session(let lease): lease.accountID
        case .isolatedStore(let id): id
        }
    }
}

extension VaultDatabase {
    func syncRoute(accountID: String) throws -> SyncRoute {
        let stmt = try prepare("SELECT profile_id, remote_id FROM account_binding WHERE local_id = ?;")
        try stmt.bind(accountID, at: 1)
        guard try stmt.step() == .row, let profile = stmt.text(at: 0), let subject = stmt.text(at: 1) else {
            throw VaultStorageError.notFound
        }
        struct Pointer: Decodable { let version: UUID? }
        let raw = try preferenceJSON(forKey: VaultContainer.homelabConfigPreferenceKey(for: accountID))
        let pointer = try raw.map { try JSONDecoder().decode(Pointer.self, from: Data($0.utf8)) }
        return SyncRoute(account: LocalAccountID(rawValue: accountID), profile: ServerProfileID(rawValue: profile),
                         subject: RemoteUserID(rawValue: subject), version: pointer?.version)
    }

    func requireSyncPermit(_ permit: SyncWritePermit) throws {
        switch permit {
        case .host(let lease, let route):
            guard try accepts(lease), route.account.rawValue == lease.accountID,
                  try syncRoute(accountID: lease.accountID) == route else { throw VaultCoreError.locked }
        case .session(let lease):
            guard try accepts(lease) else { throw VaultCoreError.locked }
        case .isolatedStore(let accountID):
            guard activeWriterLeases[accountID] == nil, try session(accountID: accountID) == nil else {
                throw VaultCoreError.locked
            }
        }
    }

    func withSyncPermit<T: Sendable>(
        _ permit: SyncWritePermit, _ body: @Sendable (isolated VaultDatabase) throws -> T
    ) throws -> T {
        try transaction {
            try requireSyncPermit(permit)
            return try body(self)
        }
    }
}
