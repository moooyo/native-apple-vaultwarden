import Foundation
import Testing
import VaultBase
import VaultCore

@Suite("VaultDatabase (GRDB 3-Table) & Security Primitives")
struct VaultDatabaseAndSecurityTests {
    private func makeTempDB() throws -> (URL, VaultDatabase) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-db-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return (dir, VaultDatabase(directoryURL: dir))
    }

    @Test("Single-account 3-table GRDB persistence, atomic sync, recentUse pruning, and closeConnection")
    func grdbSingleAccountRoundTrip() async throws {
        let (dir, db) = try makeTempDB()
        defer { try? FileManager.default.removeItem(at: dir) }

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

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

        // Atomic sync replaces ciphers + prunes deleted IDs from recentUse.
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

        try await db.saveVaultSync(
            ciphers: [cipher],
            folders: [],
            equivalentDomains: [["apple.com", "icloud.com"]],
            lastSyncDate: Date(),
            lastRevisionDate: "rev-1"
        )

        let logins = try await db.ciphers(ofType: .login)
        #expect(logins.count == 1)
        let targeted = try await db.ciphers(ids: ["c1", "missing-id"])
        #expect(targeted.count == 1)
        #expect(targeted[0].id == "c1")
        let rebuilt = try #require(try VaultCrypto.buildItemIndex(from: logins[0], using: userKey))
        #expect(rebuilt.name == "GitHub")
        #expect(rebuilt.domains == ["com.github.storm"])

        let local = try await db.loadLocalState()
        #expect(local.recentUse["stale-id"] == nil)
        #expect(local.recentUse["c1"] != nil)
        #expect(local.equivalentDomains == [["apple.com", "icloud.com"]])

        // Explicit closeConnection() + transparent reopen on next query.
        await db.closeConnection()
        #expect(try await db.loadAccount()?.lastRevisionDate == "rev-1")

        // Delete cipher atomically cleans up recentUse.
        try await db.deleteCipher(id: "c1")
        #expect(try await db.ciphers(ofType: .login).isEmpty)
        #expect(try await db.loadLocalState().recentUse["c1"] == nil)
    }

    @Test("VaultCrypto.decryptSSHPublicKeyAndName never touches privateKey PEM")
    func sshPublicKeyIndexingAvoidsPrivateKey() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let cipher = CipherResponse(
            id: "ssh-1",
            type: .sshKey,
            name: try SymmetricCrypto.encrypt("Work Key", using: userKey),
            sshKey: SshKeyModel(
                // Intentionally corrupt EncString for privateKey to prove it is never decrypted during indexing.
                privateKey: EncString(type: .aesCbc256_HmacSha256_B64, iv: Data([0]), ciphertext: Data([0]), mac: Data([0])),
                publicKey: try SymmetricCrypto.encrypt("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey", using: userKey),
                keyFingerprint: nil
            ),
            revisionDate: Date()
        )
        let result = try #require(try VaultCrypto.decryptSSHPublicKeyAndName(cipher, using: userKey))
        #expect(result.name == "Work Key")
        #expect(result.publicKey.hasPrefix("ssh-ed25519 "))
    }

    @Test("CredentialIdentityPublisher publishes raw cipherID without opaque wrapping (Bug #1 regression)")
    func credentialIdentityPublisherUsesRawCipherID() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "secret",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [PlaintextUri(uri: "https://example.com")]
            )),
            name: "Example"
        )
        let req = try VaultCrypto.encryptCipher(draft, using: userKey)
        let cipher = CipherResponse(id: "raw-cipher-uuid-42", type: .login, name: req.name, login: req.login, revisionDate: Date())
        let item = try #require(try VaultCrypto.buildItemIndex(from: cipher, using: userKey))

        let identities = SystemCredentialIdentityPublisher.buildIdentities(items: [item], recentUse: [:])
        #expect(identities.count == 2)
        #expect(identities.allSatisfy { $0.recordIdentifier == "raw-cipher-uuid-42" })
        #expect(identities.contains { $0.kind == .password && $0.serviceIdentifier == "example.com" })
        #expect(identities.contains { $0.kind == .oneTimeCode && $0.serviceIdentifier == "example.com" })

        // Reprompt-protected items are excluded from QuickType so AutoFill never offers an unfillable entry.
        let repromptCipher = CipherResponse(id: "reprompt-1", type: .login, name: req.name, reprompt: 1, login: req.login, revisionDate: Date())
        let repromptItem = try #require(try VaultCrypto.buildItemIndex(from: repromptCipher, using: userKey))
        #expect(SystemCredentialIdentityPublisher.buildIdentities(items: [repromptItem], recentUse: [:]).isEmpty)
    }
}
