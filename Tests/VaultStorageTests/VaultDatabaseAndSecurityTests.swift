import Foundation
import Testing
import VaultBase
import VaultCore

@Suite("VaultDatabase (GRDB) & Security Primitives")
struct VaultDatabaseAndSecurityTests {
    private func makeTempDB() throws -> (URL, VaultDatabase) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov9-db-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return (dir, VaultDatabase(directoryURL: dir))
    }

    @Test("Single-account GRDB persistence, atomic sync+index, recentUse pruning, and closeConnection")
    func grdbSingleAccountRoundTrip() async throws {
        let (dir, db) = try makeTempDB()
        defer { try? FileManager.default.removeItem(at: dir) }

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let sealKey = try ItemIndexCodec.deriveSealKey(from: userKey)

        let account = StoredAccount(
            id: "u-1",
            email: "alice@example.com",
            serverURL: "https://vault.example.com",
            kdfConfig: .pbkdf2(iterations: 600_000),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj"
        )
        try await db.saveAccount(account)
        #expect(try await db.loadAccount()?.email == "alice@example.com")

        // Preferences round-trip (unified single source of truth including timeoutAction).
        let policy = CorePolicySnapshot(
            autoLockPolicy: .minutes(5),
            timeoutAction: .signOut,
            sshAgentEnabled: true
        )
        try await db.savePolicy(policy)
        let loadedPolicy = try await db.loadPolicy()
        #expect(loadedPolicy.timeoutAction == .signOut)
        #expect(loadedPolicy.sshAgentEnabled == true)

        // Atomic sync replaces ciphers + item_index + prunes deleted IDs from recentUse.
        _ = try await db.mutateLocalState { state in
            state.recentUse["stale-id"] = Date()
            state.recentUse["c1"] = Date()
        }

        let encName = try SymmetricCrypto.encrypt("GitHub", using: userKey)
        let encUser = try SymmetricCrypto.encrypt("alice", using: userKey)
        let encPass = try SymmetricCrypto.encrypt("s3cr3t", using: userKey)
        let encURI = try SymmetricCrypto.encrypt("iosapp://com.github.storm", using: userKey)
        let cipher = CipherResponse(
            id: "c1",
            type: .login,
            name: encName,
            login: LoginModel(username: encUser, password: encPass, uris: [LoginUriModel(uri: encURI)]),
            revisionDate: Date()
        )
        let item = try #require(try VaultCrypto.buildItemIndex(from: cipher, using: userKey))
        #expect(item.domains.contains("com.github.storm"))
        let sealedRow = try ItemIndexCodec.seal(item, using: sealKey)

        try await db.saveVaultSync(
            ciphers: [cipher],
            folders: [],
            indexRows: [sealedRow],
            equivalentDomains: [["apple.com", "icloud.com"]],
            syncState: VaultSyncState(lastSyncDate: Date(), lastRevisionDate: "rev-1")
        )

        let indexed = try await db.itemIndexRows(matchingKindMask: VaultItemKindFlags.password)
        #expect(indexed.count == 1)
        let opened = try #require(ItemIndexCodec.open(indexed[0], using: sealKey))
        #expect(opened.name == "GitHub")
        #expect(opened.domains == ["com.github.storm"])

        let local = try await db.loadLocalState()
        #expect(local.recentUse["stale-id"] == nil)
        #expect(local.recentUse["c1"] != nil)
        #expect(local.equivalentDomains == [["apple.com", "icloud.com"]])

        // Explicit closeConnection() + transparent reopen on next query.
        await db.closeConnection()
        #expect(try await db.loadAccount()?.lastRevisionDate == "rev-1")

        // Delete cipher atomically cleans up item_index and recentUse.
        try await db.deleteCipher(id: "c1")
        #expect(try await db.itemIndexRows().isEmpty)
        #expect(try await db.loadLocalState().recentUse["c1"] == nil)
    }

    @Test("HeadlessEventQueue write-only X25519 sealing and corrupt row surfacing")
    func headlessEventQueueRoundTripAndCorruptPruning() async throws {
        let (dir, db) = try makeTempDB()
        defer { try? FileManager.default.removeItem(at: dir) }

        final class SimpleStore: KeychainItemStore, @unchecked Sendable {
            let lock = NSLock()
            var map: [String: Data] = [:]
            func set(_ data: Data, account: String, accessGroup: String) async throws {
                lock.withLock { map[account] = data }
            }
            func get(account: String, accessGroup: String) async throws -> Data? {
                lock.withLock { map[account] }
            }
            func remove(account: String, accessGroup: String) async throws {
                _ = lock.withLock { map.removeValue(forKey: account) }
            }
        }

        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: SimpleStore()
        )
        let queue = HeadlessEventQueue(keychain: keychain, database: db)
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        try await queue.publishPublicKey(from: userKey)

        let event = HeadlessAutoFillEvent.credentialUpdate(
            .unknownCredential(rpID: "example.com", credentialIDBase64URL: "AQID")
        )
        let id = try await queue.enqueue(event)
        // Inject a corrupt poison row directly into SQLite.
        try await db.enqueueHeadlessEvent(
            HeadlessEventRow(id: "poison-1", kind: "credential_update", sealedBlob: Data("bad-blob".utf8))
        )

        let opened = try await queue.openPending(using: userKey)
        #expect(opened.events.count == 1)
        #expect(opened.events[0].id == id)
        #expect(opened.events[0].event == event)
        #expect(opened.corruptEventIDs == ["poison-1"])

        try await queue.acknowledge(ids: [id, "poison-1"])
        #expect(await queue.pendingCount() == 0)
    }

    @Test("ConditionalPasskeyTicketStore matches usernames case-insensitively and enforces single-use")
    func conditionalTicketCaseInsensitiveAndSingleUse() async throws {
        final class SimpleStore: KeychainItemStore, @unchecked Sendable {
            let lock = NSLock()
            var map: [String: Data] = [:]
            func set(_ data: Data, account: String, accessGroup: String) async throws {
                lock.withLock { map[account] = data }
            }
            func get(account: String, accessGroup: String) async throws -> Data? {
                lock.withLock { map[account] }
            }
            func remove(account: String, accessGroup: String) async throws {
                _ = lock.withLock { map.removeValue(forKey: account) }
            }
        }
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: SimpleStore()
        )
        let store = ConditionalPasskeyTicketStore(keychain: keychain)
        _ = try await store.issue(
            cipherID: "c1",
            domain: "https://login.example.com/signin",
            username: "Alice@Example.com",
            existingCredentialIDs: [Data([1, 2, 3])]
        )

        let first = await store.claimMatching(
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        if case .matched(let ticket) = first {
            #expect(ticket.cipherID == "c1")
        } else {
            Issue.record("Expected case-insensitive username match")
        }

        // Second claim must be rejected (single-use).
        let second = await store.claimMatching(
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        #expect(second == .rejected)
    }
}
