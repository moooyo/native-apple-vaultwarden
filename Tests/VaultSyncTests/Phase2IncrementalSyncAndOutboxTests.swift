import Foundation
import os
import Testing
import VaultPrimitives
import VaultAutoFillEngine
@testable import VaultCore

@Suite("Incremental Single-Cipher Sync")
struct Phase2IncrementalSyncAndOutboxTests {

    private actor SingleCipherCapableAPI: VaultSyncAPI, SingleCipherFetchingAPI {
        let base = FakeVaultSyncAPI()
        private(set) var fetchedCipherIDs: [String] = []
        var fetchCipherHandler: @Sendable (String, String, AccountSessionLease) async throws -> CipherResponse = { id, _, _ in
            throw NetworkingError.httpStatus(404, message: "Not found: \(id)", retryAfter: nil)
        }

        func setFetchCipherHandler(
            _ handler: @escaping @Sendable (String, String, AccountSessionLease) async throws -> CipherResponse
        ) {
            self.fetchCipherHandler = handler
        }

        func fetchCipher(
            id: String,
            accountID: String,
            lease: AccountSessionLease
        ) async throws -> CipherResponse {
            fetchedCipherIDs.append(id)
            return try await fetchCipherHandler(id, accountID, lease)
        }

        func revisionDate(accountID: String, lease: AccountSessionLease) async throws -> RevisionDateResponse {
            try await base.revisionDate(accountID: accountID, lease: lease)
        }

        func sync(accountID: String, lease: AccountSessionLease, excludeDomains: Bool) async throws -> SyncResponse {
            try await base.sync(accountID: accountID, lease: lease, excludeDomains: excludeDomains)
        }

        func createCipher(_ requestBody: CipherRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.createCipher(requestBody, accountID: accountID, lease: lease)
        }

        func createCipherWithCollections(_ requestBody: CipherCreateWithCollectionsRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.createCipherWithCollections(requestBody, accountID: accountID, lease: lease)
        }

        func updateCipher(id: String, request requestBody: CipherRequest, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.updateCipher(id: id, request: requestBody, accountID: accountID, lease: lease)
        }

        func deleteCipher(id: String, accountID: String, lease: AccountSessionLease) async throws {
            try await base.deleteCipher(id: id, accountID: accountID, lease: lease)
        }

        func softDeleteCipher(id: String, accountID: String, lease: AccountSessionLease) async throws {
            try await base.softDeleteCipher(id: id, accountID: accountID, lease: lease)
        }

        func restoreCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.restoreCipher(id: id, accountID: accountID, lease: lease)
        }

        func archiveCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.archiveCipher(id: id, accountID: accountID, lease: lease)
        }

        func unarchiveCipher(id: String, accountID: String, lease: AccountSessionLease) async throws -> CipherResponse {
            try await base.unarchiveCipher(id: id, accountID: accountID, lease: lease)
        }

        func createFolder(_ requestBody: FolderRequest, accountID: String, lease: AccountSessionLease) async throws -> FolderResponse {
            try await base.createFolder(requestBody, accountID: accountID, lease: lease)
        }

        func updateFolder(id: String, request requestBody: FolderRequest, accountID: String, lease: AccountSessionLease) async throws -> FolderResponse {
            try await base.updateFolder(id: id, request: requestBody, accountID: accountID, lease: lease)
        }

        func deleteFolder(id: String, accountID: String, lease: AccountSessionLease) async throws {
            try await base.deleteFolder(id: id, accountID: accountID, lease: lease)
        }
    }

    @Test("syncSingleCipher fetches single cipher, commits attachments and blind indexes atomically, and publishes incremental AutoFill diff")
    func syncSingleCipherIncrementalCommitAndAutoFillDiff() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let api = SingleCipherCapableAPI()
        let engine = SyncEngine(
            api: api,
            database: harness.database,
            keyring: harness.keyring,
            mutationCoordinator: harness.coordinator,
            identityPublisher: harness.publisher
        )

        try await harness.database.upsertAccount(AccountRow(id: harness.accountID, email: "user@example.com"))

        let t1 = Date(timeIntervalSince1970: 1_767_225_700)
        let encFileName = try SymmetricCrypto.encrypt("recovery.txt", using: harness.userKey)
        let baseCipher = try await harness.makeEncryptedLoginCipher(
            id: "c-inc-1",
            name: "GitHub Incremental",
            username: "octocat",
            password: "pw-1",
            uris: ["https://github.com/login"],
            revisionDate: t1
        )
        let cipherWithAttachment = CipherResponse(
            id: baseCipher.id,
            organizationId: baseCipher.organizationId,
            folderId: "wire-folder",
            type: baseCipher.type,
            name: baseCipher.name,
            notes: baseCipher.notes,
            favorite: true,
            reprompt: 0,
            edit: true,
            viewPassword: true,
            login: baseCipher.login,
            attachments: [
                AttachmentModel(
                    id: "att-1",
                    url: "https://vault.example.com/att/1",
                    fileName: encFileName,
                    size: "128",
                    sizeName: "128 B"
                ),
            ],
            revisionDate: t1,
            creationDate: t1
        )

        await api.setFetchCipherHandler { id, _, _ in
            #expect(id == "c-inc-1")
            return cipherWithAttachment
        }

        let applied = try await engine.syncSingleCipher(
            accountID: harness.accountID,
            lease: harness.lease,
            cipherID: "c-inc-1"
        )
        #expect(applied == true)
        #expect(await api.fetchedCipherIDs == ["c-inc-1"])
        #expect(await api.base.syncCallCount() == 0)

        let persisted = try #require(try await harness.database.cipher(id: "c-inc-1", accountID: harness.accountID))
        #expect(persisted.favorite == true)
        #expect(persisted.folderID == "wire-folder")

        let attachments = try await harness.database.attachments(accountID: harness.accountID, cipherID: "c-inc-1")
        #expect(attachments.count == 1)
        #expect(attachments[0].id == "att-1")

        let activeBlind = try await harness.database.allActiveBlindIndexes(accountID: harness.accountID)
        #expect(activeBlind.contains(where: { $0.cipherID == "c-inc-1" }))

        let events = await harness.publisher.events
        #expect(events.count == 1)
        if case .applyIncremental(let added, let removed) = events[0] {
            #expect(added.count == 1)
            #expect(added[0].serviceIdentifier == "github.com")
            #expect(added[0].user == "octocat")
            #expect(removed.isEmpty)
        } else {
            Issue.record("Expected .applyIncremental event, got \(events[0])")
        }
    }
}
