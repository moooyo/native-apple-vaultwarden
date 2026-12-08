import Foundation
import Security
import Testing
import VaultCrypto
@testable import VaultSecurityBridge

@Suite("DatabaseKeyProvider Safety Guards")
struct DatabaseKeyProviderTests {

    @Test("Creates a 32-byte key when database file does not exist and reuses it on reload")
    func createAndReloadKey() async throws {
        let dir = try TempTestDirectory.make(prefix: "DBKeyProvider")
        defer { TempTestDirectory.remove(dir) }

        let dbURL = dir.appendingPathComponent("vault.sqlite")
        let store = InMemoryKeychainItemStore()
        let provider = DatabaseKeyProvider(
            storage: .shared(accessGroup: "TEAM.dev.moooyo.openvault.shared"),
            itemStore: store
        )

        let created = try await provider.loadOrCreate(for: dbURL)
        #expect(created.count == DatabaseKeyProvider.keyLength)
        #expect(created.contains(where: { $0 != 0 }))

        // Simulate SQLCipher creating the database file on disk.
        try Data("SQLite encrypted bytes".utf8).write(to: dbURL)

        // Reload returns the exact same key even though the file now exists.
        let reloaded = try await provider.loadOrCreate(for: dbURL)
        #expect(reloaded == created)

        let existingOnly = try await provider.loadExisting()
        #expect(existingOnly == created)
    }

    @Test("Existing database file with missing key throws existingDatabaseKeyMissing on shared profile")
    func existingDatabaseGuardSharedProfile() async throws {
        let dir = try TempTestDirectory.make(prefix: "DBKeyProvider-SharedGuard")
        defer { TempTestDirectory.remove(dir) }

        let dbURL = dir.appendingPathComponent("vault.sqlite")
        try Data("existing-encrypted-db".utf8).write(to: dbURL)

        let store = InMemoryKeychainItemStore()
        let provider = DatabaseKeyProvider(
            storage: .shared(accessGroup: "TEAM.dev.moooyo.openvault.shared", service: "dev.moooyo.openvault"),
            itemStore: store
        )

        await #expect(throws: SecurityBridgeError.existingDatabaseKeyMissing) {
            _ = try await provider.loadOrCreate(for: dbURL)
        }

        // Must NEVER have created or stored a replacement key in Keychain.
        #expect(store.itemCount() == 0)
    }

    #if os(macOS)
    @Test("Existing database file with missing key throws existingDatabaseKeyMissing on macLogin profile")
    func existingDatabaseGuardMacLoginProfile() async throws {
        let dir = try TempTestDirectory.make(prefix: "DBKeyProvider-MacLoginGuard")
        defer { TempTestDirectory.remove(dir) }

        let dbURL = dir.appendingPathComponent("vault.sqlite")
        try Data("existing-encrypted-db".utf8).write(to: dbURL)

        let store = InMemoryKeychainItemStore()
        let provider = DatabaseKeyProvider(
            storage: .macLogin(service: "dev.moooyo.openvault.local"),
            itemStore: store
        )

        await #expect(throws: SecurityBridgeError.existingDatabaseKeyMissing) {
            _ = try await provider.loadOrCreate(for: dbURL)
        }
        #expect(store.itemCount() == 0)
    }
    #endif

    @Test("Concurrent duplicate creation race returns the winning Keychain key")
    func concurrentDuplicateRaceReturnsWinner() async throws {
        let dir = try TempTestDirectory.make(prefix: "DBKeyProvider-Race")
        defer { TempTestDirectory.remove(dir) }

        let dbURL = dir.appendingPathComponent("vault.sqlite")
        let store = InMemoryKeychainItemStore()
        let winnerKey = try SecureRandom.bytes(32)
        store.simulateConcurrentInsertOnNextAdd(winnerValue: winnerKey)

        let provider = DatabaseKeyProvider(
            storage: .shared(accessGroup: "group.race"),
            itemStore: store
        )

        let resolved = try await provider.loadOrCreate(for: dbURL)
        #expect(resolved == winnerKey)
    }

    @Test("loadExisting never creates a key and rejects corrupt or all-zero stored keys")
    func loadExistingAndCorruptValidation() async throws {
        let store = InMemoryKeychainItemStore()
        let accessGroup = "group.corrupt"
        let provider = DatabaseKeyProvider(
            storage: .shared(accessGroup: accessGroup),
            itemStore: store
        )

        await #expect(throws: SecurityBridgeError.notFound) {
            _ = try await provider.loadExisting(account: "db.key")
        }
        #expect(store.itemCount() == 0)

        // Wrong length key -> errSecDecode.
        try store.set(Data(repeating: 0x11, count: 16), account: "db.key", accessGroup: accessGroup, biometryGated: false)
        await #expect(throws: SecurityBridgeError.unexpected(errSecDecode)) {
            _ = try await provider.loadExisting(account: "db.key")
        }

        // All-zero 32-byte key -> errSecDecode.
        try store.set(Data(repeating: 0x00, count: 32), account: "db.key", accessGroup: accessGroup, biometryGated: false)
        await #expect(throws: SecurityBridgeError.unexpected(errSecDecode)) {
            _ = try await provider.loadExisting(account: "db.key")
        }

        // Remove cleans up cleanly.
        try provider.remove(account: "db.key")
        #expect(store.itemCount() == 0)
    }
}
