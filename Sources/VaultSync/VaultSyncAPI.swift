import Foundation
import VaultNetwork
import VaultProtocol

/// Protocol seam abstracting the Bitwarden/Vaultwarden REST endpoints consumed by `SyncEngine`.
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

    func createCipher(
        _ requestBody: CipherRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse

    func createCipherWithCollections(
        _ requestBody: CipherCreateWithCollectionsRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse

    func updateCipher(
        id: String,
        request requestBody: CipherRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse

    func deleteCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws

    func softDeleteCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws

    func restoreCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse

    func archiveCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse

    func unarchiveCipher(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> CipherResponse

    func createFolder(
        _ requestBody: FolderRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> FolderResponse

    func updateFolder(
        id: String,
        request requestBody: FolderRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> FolderResponse

    func deleteFolder(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws
}

extension VaultSyncAPI {
    /// Convenience overload defaulting `excludeDomains` to `true`.
    public func sync(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SyncResponse {
        try await sync(accountID: accountID, lease: lease, excludeDomains: true)
    }
}

extension BitwardenAPIClient: VaultSyncAPI {}
