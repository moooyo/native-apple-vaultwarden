import Foundation
import Testing
import VaultPrimitives
@testable import VaultStorage

@Suite("VaultSQLiteStore (System libsqlite3 + Offline Outbox + Display Index)")
struct VaultSQLiteStoreTests {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-sqlitestore-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func sampleEnc(_ byte: UInt8 = 1) -> EncString {
        EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: Data(repeating: byte, count: 16),
            ciphertext: Data(repeating: byte &+ 1, count: 16),
            mac: Data(repeating: byte &+ 2, count: 32)
        )
    }

    @Test("Accounts registry, POSIX 0o700/0o600 permissions, backup exclusion, and DELETE journal mode")
    func accountsPermissionsAndJournalMode() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultSQLiteStore(rootDirectory: root)
        let acct1 = StoredAccount(
            id: "acct-1",
            email: "alice@example.com",
            name: "Alice",
            serverURL: "https://vault.example.com",
            kdfConfig: .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4),
            kdfSalt: "custom-salt-v2",
            protectedUserKey: "2.iv|ct|mac"
        )
        let acct2 = StoredAccount(
            id: "acct-2",
            email: "bob@example.com",
            serverURL: "https://vault2.example.com",
            protectedUserKey: "2.iv2|ct2|mac2"
        )

        try await store.upsertAccount(acct1, setActive: true)
        try await store.upsertAccount(acct2, setActive: false)

        let registry = try await store.loadRegistry()
        #expect(registry.activeAccountID == "acct-1")
        #expect(registry.accounts.count == 2)
        #expect(registry.accounts["acct-1"]?.email == "alice@example.com")
        #expect(registry.accounts["acct-1"]?.effectiveKdfSalt == "custom-salt-v2")
        #expect(
            registry.accounts["acct-1"]?.kdfConfig
                == KdfParameters.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
        )

        // Verify directory permissions 0o700, DB file permissions 0o600, iCloud exclusion, and zero WAL files
        let dirAttrs = try FileManager.default.attributesOfItem(atPath: root.path)
        #expect((((dirAttrs[.posixPermissions] as? NSNumber)?.intValue ?? 0) & 0o777) == 0o700)

        let dbURL = store.databaseURL
        let fileAttrs = try FileManager.default.attributesOfItem(atPath: dbURL.path)
        #expect((((fileAttrs[.posixPermissions] as? NSNumber)?.intValue ?? 0) & 0o777) == 0o600)

        let resourceValues = try dbURL.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(resourceValues.isExcludedFromBackup == true)
        #expect(!FileManager.default.fileExists(atPath: dbURL.path + "-wal"))
        #expect(!FileManager.default.fileExists(atPath: dbURL.path + "-shm"))

        // Explicit closeConnection + reopen preserves all data cleanly (iOS 0xdead10cc lifecycle)
        await store.closeConnection()
        try await store.setActiveAccount(id: "acct-2")
        #expect(try await store.activeAccountID() == "acct-2")

        try await store.deleteAccount(id: "acct-1")
        let afterDelete = try await store.loadRegistry()
        #expect(afterDelete.accounts.count == 1)
        #expect(afterDelete.accounts["acct-1"] == nil)
        #expect(afterDelete.activeAccountID == "acct-2")
    }

    @Test("O(1) granular cipher/folder ops, atomic touchLastSyncDate, and per-account isolation")
    func granularCipherFolderAndLocalStateIsolation() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultSQLiteStore(rootDirectory: root)
        try await store.upsertAccount(
            StoredAccount(id: "acct-a", email: "a@example.com", serverURL: "https://v.example", protectedUserKey: "2.a|b|c"),
            setActive: true
        )

        let encName = sampleEnc(1)
        let folder = FolderResponse(id: "f-1", name: encName, revisionDate: Date(timeIntervalSince1970: 1_700_000_000))
        let loginCipher = CipherResponse(
            id: "c-login",
            folderId: "f-1",
            type: .login,
            name: encName,
            revisionDate: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let sshCipher = CipherResponse(
            id: "c-ssh",
            type: .sshKey,
            name: sampleEnc(5),
            revisionDate: Date(timeIntervalSince1970: 1_700_000_010)
        )

        try await store.upsertFolder(folder, accountID: "acct-a")
        try await store.upsertCipher(loginCipher, accountID: "acct-a")
        try await store.upsertCipher(sshCipher, accountID: "acct-a")

        #expect(try await store.cipherCount(accountID: "acct-a") == 2)
        #expect(try await store.folderCount(accountID: "acct-a") == 1)
        #expect(try await store.cipher(accountID: "acct-a", id: "c-login")?.folderId == "f-1")
        #expect(try await store.ciphers(accountID: "acct-a", type: .sshKey).map(\.id) == ["c-ssh"])
        #expect(try await store.cipherCount(accountID: "acct-b") == 0)

        // Deleting folder atomically clears folderId on referencing ciphers only
        try await store.deleteFolder(id: "f-1", accountID: "acct-a")
        #expect(try await store.folderCount(accountID: "acct-a") == 0)
        #expect(try await store.cipher(accountID: "acct-a", id: "c-login")?.folderId == nil)

        // Atomic touchLastSyncDate keeps accounts.last_sync_date and local_state.sync_state_json in sync
        let syncNow = Date(timeIntervalSince1970: 1_760_000_123)
        try await store.touchLastSyncDate(syncNow, accountID: "acct-a")
        #expect(try await store.account(id: "acct-a")?.lastSyncDate == syncNow)
        #expect(try await store.loadSyncMetadata(accountID: "acct-a").syncState.lastSyncDate == syncNow)

        // Local state isolation & generator history encryption
        let encItem = try EncString(parsing: "2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        _ = try await store.mutateLocalState(accountID: "acct-a") { state in
            state.recentUse["c-login"] = syncNow
            state.autoFillIndexPublishedAt = syncNow
            state.generatorHistory.append(
                EncryptedGeneratorHistoryItem(id: "g-1", encryptedValue: encItem, createdAt: syncNow)
            )
        }
        let stateA = try await store.loadLocalState(accountID: "acct-a")
        #expect(stateA.recentUse["c-login"] == syncNow)
        #expect(stateA.autoFillIndexPublishedAt == syncNow)
        #expect(stateA.generatorHistory.first?.encryptedValue == encItem)

        // Deleting account atomically removes all per-account rows
        try await store.deleteAccount(id: "acct-a")
        #expect(try await store.cipherCount(accountID: "acct-a") == 0)
        #expect(try await store.loadLocalState(accountID: "acct-a").recentUse.isEmpty)
    }

    @Test("Atomic offline Outbox mutations: optimistic commit, retry tracking, and server reconciliation")
    func offlineOutboxLifecycle() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultSQLiteStore(rootDirectory: root)
        let tempCipher = CipherResponse(
            id: "local-tmp-1",
            type: .login,
            name: sampleEnc(7),
            revisionDate: Date(timeIntervalSince1970: 1_760_000_000)
        )
        let mutation = OutboxMutation(
            mutationID: "mut-1",
            accountID: "acct-1",
            entityType: .cipher,
            entityID: "local-tmp-1",
            operation: .create,
            openedRevision: nil,
            encPayload: Data("sealed-cipher-request".utf8),
            createdAt: Date(timeIntervalSince1970: 1_760_000_001)
        )

        try await store.applyOptimisticCipherMutation(
            accountID: "acct-1",
            upsertedCipher: tempCipher,
            mutation: mutation
        )

        #expect(try await store.cipher(accountID: "acct-1", id: "local-tmp-1") != nil)
        #expect(try await store.pendingOutboxCount(accountID: "acct-1") == 1)

        try await store.recordOutboxAttempt(mutationID: "mut-1", error: "Offline")
        let pending = try await store.pendingOutboxMutations(accountID: "acct-1")
        #expect(pending.count == 1)
        #expect(pending[0].attempts == 1)
        #expect(pending[0].lastError == "Offline")

        // Authoritative server response replaces temporary ID and deletes outbox row atomically
        let serverCipher = CipherResponse(
            id: "server-uuid-42",
            type: .login,
            name: sampleEnc(7),
            revisionDate: Date(timeIntervalSince1970: 1_760_000_050)
        )
        try await store.completeOutboxMutation(
            mutationID: "mut-1",
            committedCipher: serverCipher,
            replacedTemporaryCipherID: "local-tmp-1",
            accountID: "acct-1"
        )

        #expect(try await store.pendingOutboxCount(accountID: "acct-1") == 0)
        #expect(try await store.cipher(accountID: "acct-1", id: "local-tmp-1") == nil)
        #expect(try await store.cipher(accountID: "acct-1", id: "server-uuid-42")?.id == "server-uuid-42")
    }

    @Test("Sealed AutoFill display_index supports O(1) token lookup and cascades on cipher delete")
    func sealedDisplayIndexLookupAndCascade() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultSQLiteStore(rootDirectory: root)
        let row = SealedDisplayIndexRow(
            cipherID: "c-github",
            kindFlags: 0b111,
            encIndexBlob: Data("gcm-sealed-display".utf8)
        )
        let domainHash = Data(repeating: 0xAB, count: 32)
        let rpHash = Data(repeating: 0xCD, count: 32)
        try await store.upsertDisplayIndexRow(
            row,
            tokens: [
                DisplayIndexToken(kind: .baseDomain, hash: domainHash),
                DisplayIndexToken(kind: .rpID, hash: rpHash),
            ],
            accountID: "acct-1"
        )

        let byDomain = try await store.lookupDisplayIndexRows(accountID: "acct-1", tokenKind: .baseDomain, tokenHash: domainHash)
        #expect(byDomain.map(\.cipherID) == ["c-github"])
        #expect(byDomain.first?.encIndexBlob == Data("gcm-sealed-display".utf8))

        let byRP = try await store.lookupDisplayIndexRows(accountID: "acct-1", tokenKind: .rpID, tokenHash: rpHash)
        #expect(byRP.map(\.cipherID) == ["c-github"])

        try await store.deleteCipher(id: "c-github", accountID: "acct-1")
        #expect(try await store.lookupDisplayIndexRows(accountID: "acct-1", tokenKind: .baseDomain, tokenHash: domainHash).isEmpty)
    }

    @Test("Preferences persistence round-trips CorePolicySnapshot and corrupt database fails closed")
    func preferencesAndCorruptDatabaseFailClosed() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultSQLiteStore(rootDirectory: root)
        let custom = CorePolicySnapshot(
            autoLockPolicy: .onSystemIdle(15),
            lockOnSleep: false,
            lockOnScreenLock: true,
            clipboardClearSeconds: 20,
            appearanceMode: .dark,
            sshAgentEnabled: true,
            sshApprovalPolicy: .cache15Minutes
        )
        try await store.savePolicy(custom)
        await store.closeConnection()

        let store2 = try VaultSQLiteStore(rootDirectory: root)
        let loaded = try await store2.loadPolicy()
        #expect(loaded == custom)
        await store2.closeConnection()

        // Corrupt database file fails closed without wiping the file
        let corruptPayload = Data("not-a-valid-sqlite-database-header-000000".utf8)
        try corruptPayload.write(to: store.databaseURL, options: .atomic)
        let store3 = try VaultSQLiteStore(rootDirectory: root)
        await #expect(throws: VaultStorageError.self) {
            _ = try await store3.mutatePolicy { $0.clipboardClearSeconds = 10 }
        }
        #expect(try Data(contentsOf: store.databaseURL) == corruptPayload)
    }

    @Test("bindBlob handles empty Data() without SQLITE_CONSTRAINT_NOTNULL and completeOutboxMutation remaps queued entity IDs")
    func emptyBlobBindingAndAtomicOutboxIDRemap() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-sqlite-hardening-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultSQLiteStore(rootDirectory: root)
        defer { Task { await store.closeConnection() } }

        // 1. Empty Data() blob must bind as zero-length BLOB (not SQLITE_NULL) against NOT NULL column
        let emptyDelete = OutboxMutation(
            mutationID: "m-empty-del",
            accountID: "acct-1",
            entityType: .cipher,
            entityID: "c-1",
            operation: .softDelete,
            encPayload: Data()
        )
        try await store.enqueueOutboxMutation(emptyDelete)
        let fetchedEmpty = try await store.pendingOutboxMutations(accountID: "acct-1", entityType: .cipher)
        #expect(fetchedEmpty.count == 1)
        #expect(fetchedEmpty[0].encPayload == Data())
        try await store.completeOutboxMutation(mutationID: "m-empty-del", committedCipher: nil, accountID: "acct-1")

        // 2. Completing a temporary `.create` remaps subsequent `.update` outbox rows referencing tempID -> serverID
        let tempID = "offline-temp-42"
        let serverID = "server-uuid-42"
        let encName = try EncString(
            parsing: "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        )
        let tempCipher = CipherResponse(id: tempID, type: .login, name: encName, revisionDate: Date(timeIntervalSince1970: 100))
        let serverCipher = CipherResponse(id: serverID, type: .login, name: encName, revisionDate: Date(timeIntervalSince1970: 200))

        try await store.upsertCipher(tempCipher, accountID: "acct-1")
        try await store.enqueueOutboxMutation(
            OutboxMutation(
                mutationID: "m-create",
                accountID: "acct-1",
                entityType: .cipher,
                entityID: tempID,
                operation: .create,
                encPayload: Data("create-payload".utf8)
            )
        )
        try await store.enqueueOutboxMutation(
            OutboxMutation(
                mutationID: "m-update",
                accountID: "acct-1",
                entityType: .cipher,
                entityID: tempID,
                operation: .update,
                encPayload: Data("update-payload".utf8)
            )
        )

        try await store.completeOutboxMutation(
            mutationID: "m-create",
            committedCipher: serverCipher,
            replacedTemporaryCipherID: tempID,
            accountID: "acct-1"
        )

        let remaining = try await store.pendingOutboxMutations(accountID: "acct-1", entityType: .cipher)
        #expect(remaining.count == 1)
        #expect(remaining[0].mutationID == "m-update")
        #expect(remaining[0].entityID == serverID)
    }

    @Test("V7 Phase 2: cross-connection atomic mutateLocalState, read-only open upgrade, and closeConnection handle release")
    func crossConnectionAtomicityAndLifecycle() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-sqlite-v7p2-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let writerA = try VaultSQLiteStore(rootDirectory: root)
        let writerB = try VaultSQLiteStore(rootDirectory: root)
        let reader = try VaultSQLiteStore(rootDirectory: root)
        defer {
            Task {
                await writerA.closeConnection()
                await writerB.closeConnection()
                await reader.closeConnection()
            }
        }

        // Initialize DB first
        try await writerA.savePolicy(CorePolicySnapshot(clipboardClearSeconds: 45))

        // Read-only open succeeds without acquiring write lock, then upgrades cleanly on write
        let policy = try await reader.loadPolicy()
        #expect(policy.clipboardClearSeconds == 45)
        #expect(await reader.hasOpenConnection == true)
        try await reader.mutatePolicy { $0.clipboardClearSeconds = 25 }
        #expect(try await reader.loadPolicy().clipboardClearSeconds == 25)

        // Close releases cached statements and handle immediately (`0xdead10cc` safety)
        await reader.closeConnection()
        #expect(await reader.hasOpenConnection == false)
        #expect(try await reader.loadPolicy().clipboardClearSeconds == 25)

        // Concurrent cross-connection mutateLocalState preserves every single update (no lost-update race)
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                for i in 0..<20 {
                    try await writerA.mutateLocalState(accountID: "acct-race") { state in
                        state.recentUse["a-\(i)"] = Date(timeIntervalSince1970: Double(1000 + i))
                    }
                }
            }
            group.addTask {
                for i in 0..<20 {
                    try await writerB.mutateLocalState(accountID: "acct-race") { state in
                        state.recentUse["b-\(i)"] = Date(timeIntervalSince1970: Double(2000 + i))
                    }
                }
            }
            try await group.waitForAll()
        }

        let merged = try await reader.loadLocalState(accountID: "acct-race")
        #expect(merged.recentUse.count == 40)
        for i in 0..<20 {
            #expect(merged.recentUse["a-\(i)"] != nil)
            #expect(merged.recentUse["b-\(i)"] != nil)
        }
    }
}
