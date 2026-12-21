import Darwin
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
        let cipher = CipherResponse(id: "raw-cipher-uuid-42", type: .login, name: req.name, login: req.login, key: req.key, revisionDate: Date())
        let item = try #require(try VaultCrypto.buildItemIndex(from: cipher, using: userKey))

        let identities = SystemCredentialIdentityPublisher.buildIdentities(items: [item], recentUse: [:])
        #expect(identities.count == 2)
        #expect(identities.allSatisfy { $0.recordIdentifier == "raw-cipher-uuid-42" })
        #expect(identities.contains { $0.kind == .password && $0.serviceIdentifier == "example.com" })
        #expect(identities.contains { $0.kind == .oneTimeCode && $0.serviceIdentifier == "example.com" })

        // Reprompt-protected items are excluded from QuickType so AutoFill never offers an unfillable entry.
        let repromptCipher = CipherResponse(id: "reprompt-1", type: .login, name: req.name, reprompt: 1, login: req.login, key: req.key, revisionDate: Date())
        let repromptItem = try #require(try VaultCrypto.buildItemIndex(from: repromptCipher, using: userKey))
        #expect(SystemCredentialIdentityPublisher.buildIdentities(items: [repromptItem], recentUse: [:]).isEmpty)
    }

    @Test("Parallel buildItemIndicesOffloaded matches serial ordering and output across 150 ciphers")
    func parallelBuildItemIndicesMatchesSerial() async throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let ciphers: [CipherResponse] = try (0..<150).map { i in
            let draft = PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: "user-\(i)@example.com",
                    password: "pw-\(i)",
                    uris: [PlaintextUri(uri: "https://sub\(i).example.co.uk/login")]
                )),
                name: "Item \(i)",
                favorite: i % 5 == 0
            )
            let req = try VaultCrypto.encryptCipher(draft, using: userKey)
            return CipherResponse(
                id: "c-\(i)",
                type: .login,
                name: req.name,
                favorite: req.favorite,
                login: req.login,
                key: req.key,
                revisionDate: Date(timeIntervalSince1970: 1_700_000_000 + Double(i))
            )
        }

        let serial = try VaultCrypto.buildItemIndices(from: ciphers, using: userKey)
        let parallel = try await VaultCrypto.buildItemIndicesOffloaded(from: ciphers, using: userKey)
        #expect(parallel == serial)
    }

    @Test("Diff-based saveVaultSync preserves unchanged rows, updates modified rows, inserts new rows, and deletes stale rows")
    func diffBasedSaveVaultSync() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-sync-diff")
        defer { TempTestDirectory.remove(dir) }
        let db = VaultDatabase(directoryURL: dir)
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        func makeCipher(id: String, name: String) throws -> CipherResponse {
            CipherResponse(
                id: id,
                type: .secureNote,
                name: try SymmetricCrypto.encrypt(name, using: userKey),
                secureNote: SecureNoteModel(),
                revisionDate: Date(timeIntervalSince1970: 1_700_000_000)
            )
        }
        func makeFolder(id: String, name: String) throws -> FolderResponse {
            FolderResponse(
                id: id,
                name: try SymmetricCrypto.encrypt(name, using: userKey),
                revisionDate: Date(timeIntervalSince1970: 1_700_000_000)
            )
        }

        let c1 = try makeCipher(id: "c-1", name: "Unchanged")
        let c2 = try makeCipher(id: "c-2", name: "Before Edit")
        let c3 = try makeCipher(id: "c-3", name: "To Be Deleted")
        let f1 = try makeFolder(id: "f-1", name: "Work")
        let f2 = try makeFolder(id: "f-2", name: "Old")

        _ = try await db.saveVaultSync(ciphers: [c1, c2, c3], folders: [f1, f2], equivalentDomains: [])

        let c2Edited = try makeCipher(id: "c-2", name: "After Edit")
        let c4Added = try makeCipher(id: "c-4", name: "Newly Added")
        let f1Edited = try makeFolder(id: "f-1", name: "Work Renamed")
        let f3Added = try makeFolder(id: "f-3", name: "Personal")

        _ = try await db.saveVaultSync(ciphers: [c1, c2Edited, c4Added], folders: [f1Edited, f3Added], equivalentDomains: [])

        let storedCiphers = Dictionary(uniqueKeysWithValues: try await db.allCiphers().map { ($0.id, $0) })
        #expect(Set(storedCiphers.keys) == Set(["c-1", "c-2", "c-4"]))
        #expect(try SymmetricCrypto.decryptString(try #require(storedCiphers["c-1"]).name, using: userKey) == "Unchanged")
        #expect(try SymmetricCrypto.decryptString(try #require(storedCiphers["c-2"]).name, using: userKey) == "After Edit")
        #expect(try SymmetricCrypto.decryptString(try #require(storedCiphers["c-4"]).name, using: userKey) == "Newly Added")

        let storedFolders = Dictionary(uniqueKeysWithValues: try await db.allFolders().map { ($0.id, $0) })
        #expect(Set(storedFolders.keys) == Set(["f-1", "f-3"]))
        #expect(try SymmetricCrypto.decryptString(try #require(storedFolders["f-1"]).name, using: userKey) == "Work Renamed")
        #expect(try SymmetricCrypto.decryptString(try #require(storedFolders["f-3"]).name, using: userKey) == "Personal")
    }

    @Test("EncString single-pass canonical Base64 rejects non-zero trailing padding bits and whitespace")
    func encStringCanonicalBase64RejectsNonCanonicalBits() throws {
        // Valid canonical 1-byte (AQ==) and 2-byte (AQE=) encodings parse cleanly.
        let valid = try EncString(parsing: "2.AQ==|AQE=|AQ==")
        #expect(valid.iv == Data([1]))
        #expect(valid.ciphertext == Data([1, 1]))
        #expect(valid.mac == Data([1]))

        // Non-zero trailing bits: 'AR==' has low 4 bits = 1; 'AQF=' has low 2 bits = 1.
        #expect(throws: CryptoError.invalidEncString) {
            _ = try EncString(parsing: "2.AR==|AQE=|AQ==")
        }
        #expect(throws: CryptoError.invalidEncString) {
            _ = try EncString(parsing: "2.AQ==|AQF=|AQ==")
        }
        #expect(throws: CryptoError.invalidEncString) {
            _ = try EncString(parsing: "2.AQ==|AQE= |AQ==")
        }
    }

    @Test("URI checksum verification blocks tampered/stripped URIs while preserving legacy items and default per-item keys")
    func uriChecksumAndDefaultPerItemKey() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        // Newly created PlaintextCipher defaults to per-item key encryption with URI checksums.
        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice@example.com",
                password: "SuperSecretPassword!",
                uris: [PlaintextUri(uri: "https://github.com/login")]
            )),
            name: "GitHub"
        )
        #expect(draft.usesPerItemKey == true)
        let req = try VaultCrypto.encryptCipher(draft, using: userKey)
        let wrappedKey = try #require(req.key)
        let validURI = try #require(req.login?.uris?.first)
        #expect(validURI.uriChecksum != nil)

        // Attack 1: malicious server swaps encrypted password ciphertext into the URI slot.
        let swappedURI = LoginUriModel(uri: req.login?.password, match: nil, uriChecksum: validURI.uriChecksum)
        // Attack 2: malicious server strips uriChecksum from a per-item-key login.
        let strippedURI = LoginUriModel(uri: validURI.uri, match: nil, uriChecksum: nil)

        let perItemCipher = CipherResponse(
            id: "c-per-item",
            type: .login,
            name: req.name,
            login: LoginModel(
                username: req.login?.username,
                password: req.login?.password,
                uris: [validURI, swappedURI, strippedURI]
            ),
            key: wrappedKey,
            revisionDate: Date()
        )

        let decrypted = try VaultCrypto.decryptCipher(perItemCipher, using: userKey)
        #expect(decrypted.usesPerItemKey == true)
        #expect(decrypted.login?.uris.map(\.uri) == ["https://github.com/login"])

        let indexed = try #require(try VaultCrypto.buildItemIndex(from: perItemCipher, using: userKey))
        #expect(indexed.uris.map(\.rawURI) == ["https://github.com/login"])

        // Legacy item without per-item key and without uriChecksum remains readable,
        // while an explicitly mismatched checksum on a legacy item is still rejected.
        let legacyValid = LoginUriModel(uri: try SymmetricCrypto.encrypt("https://legacy.example.com", using: userKey), uriChecksum: nil)
        let legacyTampered = LoginUriModel(
            uri: try SymmetricCrypto.encrypt("LeakedSecret!", using: userKey),
            uriChecksum: try SymmetricCrypto.encrypt(LoginURIChecksum.encoded("https://other.example.com"), using: userKey)
        )
        let legacyCipher = CipherResponse(
            id: "c-legacy",
            type: .login,
            name: try SymmetricCrypto.encrypt("Legacy", using: userKey),
            login: LoginModel(uris: [legacyValid, legacyTampered]),
            key: nil,
            revisionDate: Date()
        )
        let decryptedLegacy = try VaultCrypto.decryptCipher(legacyCipher, using: userKey)
        #expect(decryptedLegacy.login?.uris.map(\.uri) == ["https://legacy.example.com"])
        let indexedLegacy = try #require(try VaultCrypto.buildItemIndex(from: legacyCipher, using: userKey))
        #expect(indexedLegacy.uris.map(\.rawURI) == ["https://legacy.example.com"])
    }

    @Test("ProcessHardening disables core dumps via RLIMIT_CORE = 0")
    func processHardeningDisablesCoreDumps() {
        #expect(ProcessHardening.disableCoreDumps() == true)
        var current = rlimit()
        #expect(getrlimit(RLIMIT_CORE, &current) == 0)
        #expect(current.rlim_cur == 0)
        #expect(current.rlim_max == 0)
    }
}
