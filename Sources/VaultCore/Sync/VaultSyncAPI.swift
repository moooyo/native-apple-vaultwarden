import Foundation
import VaultPrimitives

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

    func updateCipherCollections(
        id: String,
        collectionIDs: [String],
        accountID: String,
        lease: AccountSessionLease
    ) async throws

    func createTextSend(
        _ requestBody: SendRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse

    func updateSend(
        id: String,
        request requestBody: SendRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse

    func removeSendPassword(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse

    func deleteSend(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws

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
    /// Convenience overload defaulting `excludeDomains` to `false` so Bitwarden equivalent domains
    /// are synchronized into local storage and `.ovsnap v3` AutoFill snapshots.
    public func sync(
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SyncResponse {
        try await sync(accountID: accountID, lease: lease, excludeDomains: false)
    }

    public func updateCipherCollections(
        id: String,
        collectionIDs: [String],
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        throw NetworkingError.httpStatus(501, message: "updateCipherCollections not implemented", retryAfter: nil)
    }

    public func createTextSend(
        _ requestBody: SendRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        throw NetworkingError.httpStatus(501, message: "createTextSend not implemented", retryAfter: nil)
    }

    public func updateSend(
        id: String,
        request requestBody: SendRequest,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        throw NetworkingError.httpStatus(501, message: "updateSend not implemented", retryAfter: nil)
    }

    public func removeSendPassword(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws -> SendResponse {
        throw NetworkingError.httpStatus(501, message: "removeSendPassword not implemented", retryAfter: nil)
    }

    public func deleteSend(
        id: String,
        accountID: String,
        lease: AccountSessionLease
    ) async throws {
        throw NetworkingError.httpStatus(501, message: "deleteSend not implemented", retryAfter: nil)
    }
}

extension BitwardenAPIClient: VaultSyncAPI {}
