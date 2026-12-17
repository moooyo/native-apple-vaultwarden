import Foundation
import SwiftUI
import VaultBase
import VaultCore
import VaultUI

@main
struct FixtureApp: App {
    @State private var store: VaultStore?
    @State private var setupError: String?

    var body: some Scene {
        WindowGroup {
            Group {
                if let store {
                    VaultSessionRouterView(store: store, onSignOut: { Task { await store.signOut() } }) { _ in
                        IOSUnlockedWorkspace(store: store, onActivity: {})
                            .id(store.contentGeneration)
                    }
                } else if let setupError {
                    Text(setupError)
                        .accessibilityIdentifier("fixture-setup-error")
                } else {
                    ProgressView()
                }
            }
            .task {
                do { store = try await Self.prepareVault() }
                catch { setupError = "Fixture setup failed: \(error)" }
            }
        }
    }

    private static func prepareVault() async throws -> VaultStore {
        let database = VaultDatabase(directoryURL: URL.applicationSupportDirectory)
        if try await database.loadAccount() == nil {
            let email = "simulator@example.invalid"
            let kdf = KdfParameters.pbkdf2(iterations: 5_000)
            let masterKey = try KDF.deriveMasterKey(password: "SimulatorFixture123!", email: email, parameters: kdf)
            defer { masterKey.erase() }
            let stretched = try KeyStretch.stretchMasterKey(masterKey)
            defer { stretched.erase() }
            let userKey = try SymmetricCryptoKey.random()
            defer { userKey.erase() }
            let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }
            let cipher = CipherResponse(
                id: FixtureVaultAPI.itemID,
                type: .secureNote,
                name: try SymmetricCrypto.encrypt("Simulator Note", using: userKey),
                notes: try SymmetricCrypto.encrypt("Synthetic notes for interface testing.", using: userKey),
                secureNote: SecureNoteModel(),
                revisionDate: Date()
            )
            try await database.saveAccount(StoredAccount(
                id: "simulator-account", email: email, serverURL: "https://vault.example.invalid",
                kdfConfig: kdf, protectedUserKey: protectedUserKey.stringValue, lastSyncDate: Date()
            ))
            try await database.upsertCipher(cipher)
        }

        guard let cipher = try await database.cipher(id: FixtureVaultAPI.itemID) else {
            throw VaultCoreError.itemNotFound
        }
        FixtureVaultAPI.seed(cipher)
        let keychain = KeychainStore(configuration: .dataProtection(accessGroup: "fixture", service: "fixture"), itemStore: FixtureKeychain())
        try await keychain.setRefreshToken("fixture-refresh")
        let session = URLSessionConfiguration.ephemeral
        session.protocolClasses = [FixtureVaultAPI.self]
        let engine = VaultEngine(
            database: database, keychain: keychain, identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: .init(urlSessionConfiguration: session, enableAutomaticBackgroundSync: false)
        )
        let store = VaultStore(engine: engine)
        await store.bootstrap()
        return store
    }
}

private actor FixtureKeychain: KeychainItemStore {
    private var data: [String: Data] = [:]

    func set(_ value: Data, account: String, accessGroup: String) { data[account] = value }
    func get(account: String, accessGroup: String) -> Data? { data[account] }
    func remove(account: String, accessGroup: String) { data.removeValue(forKey: account) }
}
