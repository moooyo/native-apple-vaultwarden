import Foundation
import VaultPrimitives

/// Protocol seam abstracting the Bitwarden/Vaultwarden read-sync REST endpoints consumed by `SyncEngine`.
public protocol VaultSyncAPI: Sendable {
    func revisionDate(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> RevisionDateResponse

    func sync(
        accountID: String,
        lease: AccountSessionLease,
        excludeDomains: Bool
    ) async throws -> SyncResponse
}

extension VaultSyncAPI {
    /// Convenience overload defaulting `excludeDomains` to `false` so Bitwarden equivalent domains
    /// are synchronized into local storage and `.ovsnap v3` AutoFill snapshots.
    public func sync(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SyncResponse {
        try await sync(accountID: accountID, lease: lease, excludeDomains: false)
    }
}

extension BitwardenAPIClient: VaultSyncAPI {}
