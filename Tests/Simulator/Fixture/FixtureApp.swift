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
        let args = ProcessInfo.processInfo.arguments
        let startSignedOut = args.contains("--walkthrough-signed-out")
        let richSeed = args.contains("--walkthrough-rich-vault")
        let database = VaultDatabase(directoryURL: URL.applicationSupportDirectory)

        if startSignedOut {
            try? await database.clearAccountAndVault()
            let keychain = KeychainStore(configuration: .dataProtection(accessGroup: "fixture", service: "fixture"), itemStore: FixtureKeychain())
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

        let existingGitHub = try await database.cipher(id: "walkthrough-github")
        let needsReseed = richSeed && existingGitHub == nil
        let existingAccount = try await database.loadAccount()
        if existingAccount == nil || needsReseed {
            if needsReseed {
                try? await database.clearAccountAndVault()
            }
            let email = "alex@example.com"
            let kdf = KdfParameters.pbkdf2(iterations: 5_000)
            let masterKey = try KDF.deriveMasterKey(password: "SimulatorFixture123!", email: email, parameters: kdf)
            defer { masterKey.erase() }
            let stretched = try KeyStretch.stretchMasterKey(masterKey)
            defer { stretched.erase() }
            let userKey = try SymmetricCryptoKey.random()
            defer { userKey.erase() }
            let protectedUserKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

            let noteCipher = CipherResponse(
                id: FixtureVaultAPI.itemID,
                type: .secureNote,
                name: try SymmetricCrypto.encrypt("Simulator Note", using: userKey),
                notes: try SymmetricCrypto.encrypt("Synthetic notes for interface testing.", using: userKey),
                secureNote: SecureNoteModel(),
                revisionDate: Date()
            )
            try await database.saveAccount(StoredAccount(
                id: "simulator-account",
                email: email,
                name: "Alex Chen",
                serverURL: "https://vault.example.com",
                kdfConfig: kdf,
                protectedUserKey: protectedUserKey.stringValue,
                lastSyncDate: Date()
            ))
            try await database.upsertCipher(noteCipher)

            if richSeed {
                try await seedRichVault(database: database, userKey: userKey)
            }
        }

        let allCiphers = try await database.allCiphers()
        for c in allCiphers {
            FixtureVaultAPI.seed(c)
        }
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

    private static func seedRichVault(database: VaultDatabase, userKey: SymmetricCryptoKey) async throws {
        func enc(_ s: String) throws -> EncString { try SymmetricCrypto.encrypt(s, using: userKey) }

        let now = Date()
        let workFolderID = "folder-work"
        let personalFolderID = "folder-personal"
        let financeFolderID = "folder-finance"
        try await database.upsertFolder(FolderResponse(id: workFolderID, name: try enc("Work"), revisionDate: now))
        try await database.upsertFolder(FolderResponse(id: personalFolderID, name: try enc("Personal"), revisionDate: now))
        try await database.upsertFolder(FolderResponse(id: financeFolderID, name: try enc("Finance"), revisionDate: now))

        let richCiphers: [CipherResponse] = [
            // 1. Pinned GitHub Login with TOTP + Passkey + Website
            CipherResponse(
                id: "walkthrough-github",
                folderId: workFolderID,
                type: .login,
                name: try enc("GitHub"),
                notes: try enc("Primary engineering account with hardware passkey backup."),
                favorite: true,
                login: LoginModel(
                    username: try enc("alex@company.dev"),
                    password: try enc("K9#mP2$vL8qX!4nR7wZ"),
                    totp: try enc("JBSWY3DPEHPK3PXP"),
                    uris: [LoginUriModel(uri: try enc("https://github.com"))],
                    fido2Credentials: [
                        Fido2CredentialModel(
                            credentialID: try enc("cred-gh-001"),
                            keyType: try enc("public-key"),
                            keyAlgorithm: try enc("ECDSA"),
                            keyCurve: try enc("P-256"),
                            keyValue: try enc("MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg"),
                            rpID: try enc("github.com"),
                            rpName: try enc("GitHub"),
                            userHandle: try enc("dXNlci1hbGV4"),
                            userName: try enc("alex@company.dev"),
                            userDisplayName: try enc("Alex Chen"),
                            counter: try enc("4"),
                            discoverable: try enc("true"),
                            creationDate: now.addingTimeInterval(-86400 * 14)
                        ),
                    ]
                ),
                revisionDate: now.addingTimeInterval(-120)
            ),
            // 2. Pinned Cloudflare Login with TOTP
            CipherResponse(
                id: "walkthrough-cloudflare",
                folderId: workFolderID,
                type: .login,
                name: try enc("Cloudflare"),
                favorite: true,
                login: LoginModel(
                    username: try enc("ops@company.dev"),
                    password: try enc("Cf8!qW3@eR9$tY2#uI"),
                    totp: try enc("GEZDGNBVGY3TQOJQ"),
                    uris: [LoginUriModel(uri: try enc("https://dash.cloudflare.com"))]
                ),
                revisionDate: now.addingTimeInterval(-3600)
            ),
            // 3. Pinned Apple ID Login with TOTP
            CipherResponse(
                id: "walkthrough-apple",
                folderId: personalFolderID,
                type: .login,
                name: try enc("Apple Account"),
                favorite: true,
                login: LoginModel(
                    username: try enc("alex@icloud.com"),
                    password: try enc("Ap7$mN4#bV2!cX9@zL"),
                    totp: try enc("MFRGGZDFMZTWQ2LK"),
                    uris: [LoginUriModel(uri: try enc("https://account.apple.com"))]
                ),
                revisionDate: now.addingTimeInterval(-7200)
            ),
            // 4. Pinned Linear Login
            CipherResponse(
                id: "walkthrough-linear",
                folderId: workFolderID,
                type: .login,
                name: try enc("Linear"),
                favorite: true,
                login: LoginModel(
                    username: try enc("alex@company.dev"),
                    password: try enc("Ln5@pO8#iU3$yT6!rE"),
                    uris: [LoginUriModel(uri: try enc("https://linear.app"))]
                ),
                revisionDate: now.addingTimeInterval(-10800)
            ),
            // 5. Card
            CipherResponse(
                id: "walkthrough-card",
                folderId: financeFolderID,
                type: .card,
                name: try enc("Chase Sapphire"),
                card: CardModel(
                    cardholderName: try enc("Alex Chen"),
                    brand: try enc("Visa"),
                    number: try enc("4111111111114242"),
                    expMonth: try enc("09"),
                    expYear: try enc("2029"),
                    code: try enc("842")
                ),
                revisionDate: now.addingTimeInterval(-86400)
            ),
            // 6. Identity
            CipherResponse(
                id: "walkthrough-identity",
                folderId: personalFolderID,
                type: .identity,
                name: try enc("Alex Chen"),
                identity: IdentityModel(
                    firstName: try enc("Alex"),
                    lastName: try enc("Chen"),
                    address1: try enc("420 Market Street"),
                    city: try enc("San Francisco"),
                    state: try enc("CA"),
                    postalCode: try enc("94105"),
                    country: try enc("United States"),
                    company: try enc("OpenVault Labs"),
                    email: try enc("alex@example.com"),
                    phone: try enc("+1 (415) 555-0192")
                ),
                revisionDate: now.addingTimeInterval(-86400 * 2)
            ),
            // 7. SSH Key
            CipherResponse(
                id: "walkthrough-ssh",
                folderId: workFolderID,
                type: .sshKey,
                name: try enc("Prod Bastion"),
                sshKey: SshKeyModel(
                    privateKey: try enc("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END OPENSSH PRIVATE KEY-----"),
                    publicKey: try enc("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPlaceholderKeyForVisualWalkthrough alex@macbook"),
                    keyFingerprint: try enc("SHA256:9xK3mP2vL8qX4nR7wZ5tY1uI6oP0aS3dF8gH2jK4lM")
                ),
                revisionDate: now.addingTimeInterval(-86400 * 3)
            ),
            // 8. Archived Item
            CipherResponse(
                id: "walkthrough-archived",
                folderId: financeFolderID,
                type: .secureNote,
                name: try enc("2024 Tax Filing"),
                notes: try enc("Archived tax confirmation number: TX-2024-88291."),
                secureNote: SecureNoteModel(),
                revisionDate: now.addingTimeInterval(-86400 * 30),
                archivedDate: now.addingTimeInterval(-86400 * 10)
            ),
            // 9. Trashed Item
            CipherResponse(
                id: "walkthrough-trashed",
                type: .login,
                name: try enc("Old Staging Portal"),
                login: LoginModel(
                    username: try enc("staging@example.com"),
                    password: try enc("OldPassword123!"),
                    uris: [LoginUriModel(uri: try enc("https://old-staging.example.com"))]
                ),
                revisionDate: now.addingTimeInterval(-86400 * 5),
                deletedDate: now.addingTimeInterval(-86400 * 2)
            ),
        ]

        for cipher in richCiphers {
            try await database.upsertCipher(cipher)
        }

        let sendDraft1 = SendDraft(
            type: .text,
            name: "Staging API Token",
            text: "sk_staging_9f2a8c4e1b7d3056",
            textHidden: true,
            notes: "Rotate after QA sign-off",
            deletionDate: now.addingTimeInterval(86400 * 7),
            expirationDate: now.addingTimeInterval(86400 * 3),
            maxAccessCount: 5,
            password: "send-password"
        )
        let built1 = try SendCrypto.encrypt(draft: sendDraft1, using: userKey)
        built1.sendKey.erase()
        built1.symmetricKey.erase()

        let sendDraft2 = SendDraft(
            type: .file,
            name: "Q4 Release Spec.pdf",
            fileName: "Q4-Release-Spec.pdf",
            deletionDate: now.addingTimeInterval(86400 * 14),
            expirationDate: now.addingTimeInterval(86400 * 7)
        )
        let built2 = try SendCrypto.encrypt(draft: sendDraft2, using: userKey)
        built2.sendKey.erase()
        built2.symmetricKey.erase()

        try await database.saveSends([
            SendResponse(
                id: "send-1",
                accessId: "sTagIng92a",
                type: .text,
                name: built1.request.name,
                notes: built1.request.notes,
                key: built1.request.key,
                text: built1.request.text,
                maxAccessCount: 5,
                accessCount: 1,
                hasPassword: true,
                disabled: false,
                hideEmail: true,
                revisionDate: now.addingTimeInterval(-1800),
                expirationDate: now.addingTimeInterval(86400 * 3),
                deletionDate: now.addingTimeInterval(86400 * 7)
            ),
            SendResponse(
                id: "send-2",
                accessId: "rElEasE40b",
                type: .file,
                name: built2.request.name,
                key: built2.request.key,
                file: SendFileModel(id: "file-1", fileName: built2.request.file?.fileName, size: "245760", sizeName: "240 KB"),
                maxAccessCount: nil,
                accessCount: 0,
                hasPassword: false,
                disabled: false,
                hideEmail: false,
                revisionDate: now.addingTimeInterval(-7200),
                expirationDate: now.addingTimeInterval(86400 * 7),
                deletionDate: now.addingTimeInterval(86400 * 14)
            ),
        ])
    }
}

private actor FixtureKeychain: KeychainItemStore {
    private var data: [String: Data] = [:]

    func set(_ value: Data, account: String, accessGroup: String) { data[account] = value }
    func get(account: String, accessGroup: String) -> Data? { data[account] }
    func remove(account: String, accessGroup: String) { data.removeValue(forKey: account) }
}
