import Foundation
import Testing
import VaultAutoFillEngine
import VaultPrimitives
@testable import VaultCore

@Suite("VaultFileStore")
struct VaultFileStoreTests {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-filestore-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("Accounts registry, atomic persistence, POSIX 0o700/0o600 permissions, and backup exclusion")
    func accountsAndPermissions() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultFileStore(rootDirectory: root)
        let acct1 = StoredAccount(
            id: "acct-1",
            email: "alice@example.com",
            name: "Alice",
            serverURL: "https://vault.example.com",
            kdfType: 1,
            kdfIterations: 3,
            kdfMemory: 64,
            kdfParallelism: 4,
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
        #expect(
            registry.accounts["acct-1"]?.kdfConfig
                == KdfParameters.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
        )

        // Verify directory permissions 0o700, file permissions 0o600, and iCloud backup exclusion
        let dirAttrs = try FileManager.default.attributesOfItem(atPath: root.path)
        let dirPerm = (dirAttrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        #expect((dirPerm & 0o777) == 0o700)

        let accountsFile = root.appendingPathComponent("accounts.json")
        let fileAttrs = try FileManager.default.attributesOfItem(atPath: accountsFile.path)
        let filePerm = (fileAttrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
        #expect((filePerm & 0o777) == 0o600)

        let resourceValues = try accountsFile.resourceValues(forKeys: [.isExcludedFromBackupKey])
        #expect(resourceValues.isExcludedFromBackup == true)

        // Switch active account and remove first account
        try await store.setActiveAccount(id: "acct-2")
        #expect(try await store.loadRegistry().activeAccountID == "acct-2")

        try await store.deleteAccount(id: "acct-1")
        let afterDelete = try await store.loadRegistry()
        #expect(afterDelete.accounts.count == 1)
        #expect(afterDelete.accounts["acct-1"] == nil)
        #expect(afterDelete.activeAccountID == "acct-2")
    }

    @Test("Per-account vault-cache.json and local-state.json isolation and atomic mutation")
    func perAccountCacheAndLocalStateIsolation() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultFileStore(rootDirectory: root)
        let encName = EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: Data(repeating: 1, count: 16),
            ciphertext: Data(repeating: 2, count: 16),
            mac: Data(repeating: 3, count: 32)
        )
        let cipher = CipherResponse(
            id: "c-1",
            type: .login,
            name: encName,
            revisionDate: Date(timeIntervalSince1970: 1_700_000_000)
        )
        let folder = FolderResponse(id: "f-1", name: encName, revisionDate: Date(timeIntervalSince1970: 1_700_000_000))

        try await store.saveVaultCache(
            VaultCache(
                ciphers: ["c-1": cipher],
                folders: ["f-1": folder],
                syncState: VaultSyncState(lastSyncDate: Date(), lastRevisionDate: "2026-12-01T00:00:00Z"),
                equivalentDomains: [["example.com", "example.org"]]
            ),
            accountID: "acct-a"
        )

        let loadedA = try await store.loadVaultCache(accountID: "acct-a")
        let loadedB = try await store.loadVaultCache(accountID: "acct-b")
        #expect(loadedA.ciphers["c-1"]?.id == "c-1")
        #expect(loadedA.folders["f-1"]?.id == "f-1")
        #expect(loadedA.equivalentDomains == [["example.com", "example.org"]])
        #expect(loadedB.ciphers.isEmpty)

        let now = Date(timeIntervalSince1970: 1_750_000_000)
        let encItem = try EncString(parsing: "2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        _ = try await store.mutateLocalState(accountID: "acct-a") { state in
            state.recentUse["c-1"] = now
            state.autoFillAccessMode = .independentBiometric
            state.generatorHistory.append(
                EncryptedGeneratorHistoryItem(id: "g-1", encryptedValue: encItem, createdAt: now)
            )
        }

        let stateA = try await store.loadLocalState(accountID: "acct-a")
        #expect(stateA.recentUse["c-1"] == now)
        #expect(stateA.autoFillAccessMode == .independentBiometric)
        #expect(stateA.generatorHistory.count == 1)
        #expect(stateA.generatorHistory.first?.encryptedValue == encItem)

        // Removing account deletes its entire per-account directory
        try await store.deleteAccount(id: "acct-a")
        let reloadedAfterDelete = try await store.loadVaultCache(accountID: "acct-a")
        #expect(reloadedAfterDelete.ciphers.isEmpty)
    }

    @Test("Preferences persistence round-trips CorePolicySnapshot")
    func preferencesPersistence() async throws {
        let root = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: root) }

        let store = try VaultFileStore(rootDirectory: root)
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

        // Re-open fresh VaultFileStore against the same directory
        let store2 = try VaultFileStore(rootDirectory: root)
        let loaded = try await store2.loadPolicy()
        #expect(loaded == custom)
        #expect(loaded.autoLockPolicy == .onSystemIdle(15))
        #expect(loaded.autoLockMinutes == 15)

        // Corrupt preferences.json must fail closed instead of silently resetting user preferences
        let prefURL = root.appendingPathComponent("preferences.json")
        try Data("corrupt-json".utf8).write(to: prefURL, options: .atomic)
        let store3 = try VaultFileStore(rootDirectory: root)
        await #expect(throws: VaultFileStoreError.self) {
            _ = try await store3.mutatePolicy { $0.clipboardClearSeconds = 10 }
        }
        let diskAfter = try Data(contentsOf: prefURL)
        #expect(diskAfter == Data("corrupt-json".utf8))
    }
}
