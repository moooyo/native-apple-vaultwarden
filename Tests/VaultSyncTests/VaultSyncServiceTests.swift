import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("VaultSyncService & CredentialIdentityPublisher")
struct VaultSyncServiceTests {
    private actor RecordingIdentityPublisher: CredentialIdentityPublishing {
        var identities: [PublishedCredentialIdentity] = []
        var replaceCalls = 0
        var removeCalls = 0

        func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
            self.identities = identities
            self.replaceCalls += 1
        }

        func removeAll() async {
            self.identities = []
            self.removeCalls += 1
        }
    }

    private final class StubURLProtocol: URLProtocol, @unchecked Sendable {
        typealias Handler = @Sendable (URLRequest) -> (Int, Data)
        private static let handlers = OSAllocatedUnfairLock<[String: Handler]>(initialState: [:])

        static func register(host: String, handler: @escaping Handler) {
            handlers.withLock { $0[host] = handler }
        }

        static func unregister(host: String) {
            handlers.withLock { _ = $0.removeValue(forKey: host) }
        }

        static func makeConfig() -> URLSessionConfiguration {
            let config = URLSessionConfiguration.ephemeral
            config.protocolClasses = [StubURLProtocol.self]
            return config
        }

        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            guard let url = request.url, let host = url.host,
                  let handler = Self.handlers.withLock({ $0[host] }) else {
                client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
                return
            }
            let (status, data) = handler(request)
            let response = HTTPURLResponse(
                url: url,
                statusCode: status,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        }

        override func stopLoading() {}
    }

    @Test("Personal-only sync stores personal ciphers, skips organization ciphers, and short-circuits unchanged revisions")
    func syncSkipsOrganizationsAndShortCircuitsUnchanged() async throws {
        let host = "sync-\(UUID().uuidString.prefix(8)).example.test"
        defer { StubURLProtocol.unregister(host: host) }

        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-sync-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fileStore = try VaultSQLiteStore(rootDirectory: root)
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let encUserKey = try SymmetricCrypto.encrypt(try userKey.withLiveCombinedBytes { Data($0) }, using: userKey)
        let encPersonalName = try SymmetricCrypto.encrypt("Personal Login", using: userKey)
        let encOrgName = try SymmetricCrypto.encrypt("Enterprise Shared", using: userKey)
        let encFolderName = try SymmetricCrypto.encrypt("Personal Folder", using: userKey)

        let account = StoredAccount(
            id: "acct-sync",
            email: "alice@example.com",
            serverURL: "https://\(host)",
            protectedUserKey: encUserKey.stringValue
        )
        try await fileStore.upsertAccount(account, setActive: true)

        let syncCalls = OSAllocatedUnfairLock<Int>(initialState: 0)
        let revision = "2026-12-10T00:00:00.000Z"

        StubURLProtocol.register(host: host) { req in
            let path = req.url?.path ?? ""
            if path == "/api/accounts/revision-date" {
                return (200, Data("\"\(revision)\"".utf8))
            }
            if path == "/api/sync" {
                syncCalls.withLock { $0 += 1 }
                let json = """
                {
                    "Profile": {
                        "Id": "acct-sync",
                        "Email": "alice@example.com",
                        "Key": "\(encUserKey.stringValue)",
                        "SecurityStamp": "stamp-v1"
                    },
                    "Folders": [
                        { "Id": "f-1", "Name": "\(encFolderName.stringValue)", "RevisionDate": "\(revision)" }
                    ],
                    "Ciphers": [
                        {
                            "Id": "c-personal",
                            "FolderId": "f-1",
                            "Type": 1,
                            "Name": "\(encPersonalName.stringValue)",
                            "Favorite": true,
                            "Reprompt": 0,
                            "RevisionDate": "\(revision)"
                        },
                        {
                            "Id": "c-org",
                            "OrganizationId": "org-enterprise-1",
                            "Type": 1,
                            "Name": "\(encOrgName.stringValue)",
                            "Favorite": false,
                            "Reprompt": 0,
                            "RevisionDate": "\(revision)"
                        }
                    ],
                    "Sends": []
                }
                """
                return (200, Data(json.utf8))
            }
            return (404, Data())
        }

        let env = try ServerEnvironment(baseURL: URL(string: "https://\(host)")!)
        let transport = HTTPTransport(baseConfiguration: StubURLProtocol.makeConfig())
        let auth = AuthMiddleware()
        await auth.installGrant(
            accountID: "acct-sync",
            generation: 1,
            grant: AccessGrant(token: "bearer-sync", expiresIn: 3600)
        )
        let client = BitwardenAPIClient(environment: env, transport: transport, authMiddleware: auth)
        let syncService = VaultSyncService(fileStore: fileStore)

        // 1. First sync performs full pull, persists personal cipher, skips org cipher
        let outcome1 = try await syncService.syncIfNeeded(
            account: account,
            generation: 1,
            apiClient: client,
            forceFullSync: false
        )
        #expect(outcome1.fullSyncPerformed == true)
        #expect(outcome1.skippedUnchanged == false)
        #expect(outcome1.cipherCount == 1)
        #expect(outcome1.folderCount == 1)
        #expect(outcome1.skippedOrganizationCipherCount == 1)
        #expect(outcome1.accountKeyChanged == false)

        let cache = try await fileStore.loadVaultCache(accountID: "acct-sync")
        #expect(cache.ciphers.keys.sorted() == ["c-personal"])
        #expect(cache.folders.keys.sorted() == ["f-1"])

        // 2. Second sync with unchanged revisionDate short-circuits without hitting /api/sync
        let outcome2 = try await syncService.syncIfNeeded(
            account: account,
            generation: 1,
            apiClient: client,
            forceFullSync: false
        )
        #expect(outcome2.skippedUnchanged == true)
        #expect(outcome2.fullSyncPerformed == false)
        #expect(syncCalls.withLock { $0 } == 1)

        // 3. Clearing the rebuildable SQLite mirror forces a fresh /api/sync rebuild
        try await fileStore.clearVaultCache(accountID: account.id)
        await fileStore.evictMemoryCaches()

        let outcome3 = try await syncService.syncIfNeeded(
            account: account,
            generation: 1,
            apiClient: client,
            forceFullSync: false
        )
        #expect(outcome3.fullSyncPerformed == true)
        #expect(outcome3.cipherCount == 1)
        #expect(syncCalls.withLock { $0 } == 2)

        // 4. Regression (B2): full sync preserves un-drained optimistic `offline-*` ciphers still in outbox.
        let offlineCipher = CipherResponse(
            id: "offline-pending-1",
            type: .login,
            name: encPersonalName,
            revisionDate: Date()
        )
        let pendingOutbox = OutboxMutation(
            mutationID: "mut-pending-1",
            accountID: account.id,
            entityType: .cipher,
            entityID: "offline-pending-1",
            operation: .create,
            encPayload: Data("sealed".utf8)
        )
        try await fileStore.applyOptimisticCipherMutation(
            accountID: account.id,
            upsertedCipher: offlineCipher,
            mutation: pendingOutbox
        )
        let outcome4 = try await syncService.syncIfNeeded(
            account: account,
            generation: 1,
            apiClient: client,
            forceFullSync: true
        )
        #expect(outcome4.fullSyncPerformed == true)
        let cacheAfterFullSync = try await fileStore.loadVaultCache(accountID: account.id)
        #expect(cacheAfterFullSync.ciphers["offline-pending-1"] != nil)
        #expect(cacheAfterFullSync.ciphers["c-personal"] != nil)
    }

    @Test("Full-replacement identity publisher replaces active set cleanly and wipes on lock")
    func fullReplacementIdentityPublisher() async {
        let publisher = RecordingIdentityPublisher()
        let entry1 = PublishedCredentialIdentity(
            recordIdentifier: "acct-1:c-1:0",
            kind: .password,
            serviceIdentifier: "github.com",
            user: "alice"
        )
        let entry2 = PublishedCredentialIdentity(
            recordIdentifier: "acct-1:c-2:pk-1",
            kind: .passkey,
            serviceIdentifier: "apple.com",
            user: "alice@icloud.com",
            rpID: "apple.com",
            credentialID: Data([1, 2, 3, 4]),
            userHandle: Data([5, 6, 7, 8])
        )

        await publisher.replaceAll([entry1, entry2])
        #expect(await publisher.identities.count == 2)

        let entry3 = PublishedCredentialIdentity(
            recordIdentifier: "acct-2:c-9:0",
            kind: .password,
            serviceIdentifier: "example.com",
            user: "bob"
        )
        await publisher.replaceAll([entry3])
        #expect(await publisher.identities == [entry3])

        await publisher.removeAll()
        #expect(await publisher.identities.isEmpty)
        #expect(await publisher.removeCalls == 1)
    }
}
