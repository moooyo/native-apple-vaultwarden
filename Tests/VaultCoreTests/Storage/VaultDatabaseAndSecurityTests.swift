import Darwin
import Foundation
import Security
import SQLite3
import Testing
import VaultBase
@testable import VaultCore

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
        #expect(identities.contains { $0.kind == .password && $0.serviceIdentifier == "https://example.com" })
        #expect(identities.contains { $0.kind == .oneTimeCode && $0.serviceIdentifier == "https://example.com" })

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

    @Test("ProcessHardening disables core dumps via RLIMIT_CORE = 0 and clears CFNETWORK_DIAGNOSTICS")
    func processHardeningDisablesCoreDumps() {
        setenv("CFNETWORK_DIAGNOSTICS", "3", 1)
        #expect(ProcessHardening.disableCoreDumps() == true)
        #expect(getenv("CFNETWORK_DIAGNOSTICS") == nil)
        var current = rlimit()
        #expect(getrlimit(RLIMIT_CORE, &current) == 0)
        #expect(current.rlim_cur == 0)
        #expect(current.rlim_max == 0)
    }

    @Test("VaultDatabase migrates legacy 3-column ciphers schema to user_version=2 and backfills indexed metadata columns")
    func databaseUserVersionMigrationAndBackfill() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-migrate")
        defer { TempTestDirectory.remove(dir) }
        let dbPath = dir.appendingPathComponent(VaultDatabase.databaseFileName).path

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let activeLogin = CipherResponse(
            id: "c-active",
            folderId: "f-work",
            type: .login,
            name: try SymmetricCrypto.encrypt("Active Login", using: userKey),
            reprompt: 0,
            login: LoginModel(
                username: try SymmetricCrypto.encrypt("alice", using: userKey),
                password: try SymmetricCrypto.encrypt("pw", using: userKey),
                fido2Credentials: [Fido2CredentialModel(
                    credentialID: try SymmetricCrypto.encrypt(Base64URL.encode(Data([1, 2, 3, 4])), using: userKey),
                    rpID: try SymmetricCrypto.encrypt("example.com", using: userKey)
                )]
            ),
            revisionDate: Date()
        )
        let trashedLogin = CipherResponse(
            id: "c-trashed",
            folderId: "f-work",
            type: .login,
            name: try SymmetricCrypto.encrypt("Trashed Login", using: userKey),
            reprompt: 1,
            login: LoginModel(password: try SymmetricCrypto.encrypt("pw", using: userKey)),
            revisionDate: Date(),
            deletedDate: Date()
        )

        // Seed a legacy v0 SQLite database with the old 3-column `ciphers` table.
        var rawDB: OpaquePointer?
        #expect(sqlite3_open(dbPath, &rawDB) == SQLITE_OK)
        let createSQL = """
        PRAGMA journal_mode = DELETE;
        CREATE TABLE kv (key TEXT PRIMARY KEY, value BLOB NOT NULL);
        CREATE TABLE ciphers (id TEXT PRIMARY KEY, type INTEGER NOT NULL, enc_json BLOB NOT NULL);
        CREATE INDEX idx_ciphers_type ON ciphers(type);
        CREATE TABLE folders (id TEXT PRIMARY KEY, revision TEXT, enc_name TEXT NOT NULL);
        """
        #expect(sqlite3_exec(rawDB, createSQL, nil, nil, nil) == SQLITE_OK)

        let encoder = BitwardenJSON.encoder()
        for cipher in [activeLogin, trashedLogin] {
            let blob = try encoder.encode(cipher)
            var stmt: OpaquePointer?
            #expect(sqlite3_prepare_v2(rawDB, "INSERT INTO ciphers (id, type, enc_json) VALUES (?, ?, ?)", -1, &stmt, nil) == SQLITE_OK)
            sqlite3_bind_text(stmt, 1, (cipher.id as NSString).utf8String, -1, nil)
            sqlite3_bind_int(stmt, 2, Int32(cipher.type.rawValue))
            _ = blob.withUnsafeBytes { raw in
                sqlite3_bind_blob(stmt, 3, raw.baseAddress, Int32(raw.count), nil)
            }
            #expect(sqlite3_step(stmt) == SQLITE_DONE)
            sqlite3_finalize(stmt)
        }
        sqlite3_close(rawDB)

        // Opening via VaultDatabase must migrate to user_version = 2 and backfill metadata columns.
        let db = VaultDatabase(directoryURL: dir)
        let activeIDs: [String] = try await db.mapActiveAutoFillLogins(requirePasskeys: true) { $0.id }
        #expect(activeIDs == ["c-active"])

        let allActiveWithReprompt: [String] = try await db.mapActiveAutoFillLogins(includeReprompt: true) { $0.id }
        #expect(allActiveWithReprompt == ["c-active"])

        // Deleting folder updates only ciphers with matching `folder_id` and returns bumped revision.
        let revBefore = try await db.localMutationRevision()
        let revAfter = try await db.deleteFolder(id: "f-work")
        #expect(revAfter == revBefore + 1)
        #expect(try await db.cipher(id: "c-active")?.folderId == nil)
        #expect(try await db.cipher(id: "c-trashed")?.folderId == nil)
        await db.closeConnection()

        // Verify PRAGMA user_version == 2 directly via SQLite3.
        var verifyDB: OpaquePointer?
        #expect(sqlite3_open(dbPath, &verifyDB) == SQLITE_OK)
        defer { sqlite3_close(verifyDB) }
        var verStmt: OpaquePointer?
        #expect(sqlite3_prepare_v2(verifyDB, "PRAGMA user_version", -1, &verStmt, nil) == SQLITE_OK)
        defer { sqlite3_finalize(verStmt) }
        #expect(sqlite3_step(verStmt) == SQLITE_ROW)
        #expect(sqlite3_column_int(verStmt, 0) == 2)
    }

    @Test("VaultDatabase suspendForBackground blocks reopens and recordRecentServer preserves distinct subpaths")
    func databaseSuspendAndRecentServersSubpaths() async throws {
        let (dir, db) = try makeTempDB()
        defer { try? FileManager.default.removeItem(at: dir) }

        _ = try await db.recordRecentServer(url: "https://Proxy.Example.COM:443/vault-a/")
        let list = try await db.recordRecentServer(url: "https://proxy.example.com/vault-b")
        #expect(list.count == 2)
        #expect(list[0].url == "https://proxy.example.com/vault-b")
        #expect(list[1].url == "https://proxy.example.com/vault-a")

        // Suspending for background closes SQLite and rejects late in-flight opens.
        await db.suspendForBackground()
        await #expect(throws: VaultStorageError.databaseSuspended) {
            _ = try await db.recentServers()
        }

        // Resuming lifts the gate cleanly.
        await db.resumeFromBackground()
        #expect(try await db.recentServers().count == 2)

        // Symlinked database file is rejected.
        let symDir = try TempTestDirectory.make(prefix: "ov-symlink")
        defer { TempTestDirectory.remove(symDir) }
        let targetFile = symDir.appendingPathComponent("real.sqlite3")
        FileManager.default.createFile(atPath: targetFile.path, contents: nil)
        let symFile = symDir.appendingPathComponent(VaultDatabase.databaseFileName)
        try FileManager.default.createSymbolicLink(at: symFile, withDestinationURL: targetFile)
        let symDB = VaultDatabase(directoryURL: symDir)
        do {
            _ = try await symDB.loadPolicy()
            Issue.record("Expected VaultDatabase to reject symlinked database file.")
        } catch VaultStorageError.databaseOpenFailed(let msg) {
            #expect(msg.lowercased().contains("symlink"))
        }
    }

    @Test("CredentialIdentityPublisher publishes .URL for https/.host/.startsWith/.exact, excludes androidapp:// and non-discoverable passkeys")
    func credentialIdentityPublisherURLAndPasskeyFiltering() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let ck1 = try CredentialKey.generate(algorithm: .es256)
        let ck2 = try CredentialKey.generate(algorithm: .es256)
        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "secret",
                uris: [
                    PlaintextUri(uri: "https://App.Example.com:8443/portal", match: .startsWith),
                    PlaintextUri(uri: "http://legacy.example.com", match: .domain),
                    PlaintextUri(uri: "androidapp://com.example.android", match: .domain),
                    PlaintextUri(uri: "iosapp://com.example.ios", match: .domain),
                    PlaintextUri(uri: "https://never.example.com", match: .never),
                ],
                passkeys: [
                    PlaintextPasskey(
                        credentialID: Base64URL.encode(try SecureRandom.bytes(16)),
                        keyAlgorithm: "ECDSA",
                        keyCurve: "P-256",
                        keyValue: Base64URL.encode(ck1.pkcs8Representation),
                        rpID: "discoverable.example",
                        userName: "alice",
                        discoverable: "true"
                    ),
                    PlaintextPasskey(
                        credentialID: Base64URL.encode(try SecureRandom.bytes(16)),
                        keyAlgorithm: "ECDSA",
                        keyCurve: "P-256",
                        keyValue: Base64URL.encode(ck2.pkcs8Representation),
                        rpID: "nondiscoverable.example",
                        userName: "alice",
                        discoverable: "false"
                    ),
                ]
            )),
            name: "Multi"
        )
        let req = try VaultCrypto.encryptCipher(draft, using: userKey)
        let cipher = CipherResponse(id: "c-multi", type: .login, name: req.name, login: req.login, key: req.key, revisionDate: Date())
        let item = try #require(try VaultCrypto.buildItemIndex(from: cipher, using: userKey))

        let identities = SystemCredentialIdentityPublisher.buildIdentities(items: [item], recentUse: [:])
        let pwServices = identities.filter { $0.kind == .password }.map(\.serviceIdentifier)
        #expect(pwServices.contains("https://app.example.com:8443/portal"))
        #expect(pwServices.contains("legacy.example.com"))
        #expect(!pwServices.contains { $0.contains("com.example.android") })
        #expect(!pwServices.contains { $0.contains("com.example.ios") })
        #expect(!pwServices.contains { $0.contains("never.example.com") })

        let passkeyRPs = identities.filter { $0.kind == .passkey }.compactMap(\.rpID)
        #expect(passkeyRPs == ["discoverable.example"])
    }

    @Test("Biometric unlock never misclassifies cancellation, transient Keychain errors, or non-OSStatus errors as .biometricInvalidated")
    func biometricUnlockCancellationAndTransientErrorHandling() async throws {
        let items = InMemoryKeychainItemStore()
        let se = InMemorySecureEnclaveKeyStore()
        let store = KeychainStore(
            configuration: .dataProtection(accessGroup: "group.test", service: "svc.test"),
            itemStore: items,
            secureEnclave: se
        )
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        try await store.enableBiometricUnlock(userKey: userKey)

        // 1. Transient `errSecInteractionNotAllowed` (mapped to `.unavailable`) during pre-unwrap key presence check
        // must propagate `.unavailable`, NEVER `.biometricInvalidated`.
        se.injectNextCheckKeyPresenceError(SecurityBridgeError.unavailable)
        await #expect(throws: SecurityBridgeError.unavailable) {
            _ = try await store.unlockWithBiometrics(reason: "Test")
        }

        // 2. CancellationError during key presence check must propagate CancellationError, NEVER `.biometricInvalidated`.
        se.injectNextCheckKeyPresenceError(CancellationError())
        await #expect(throws: CancellationError.self) {
            _ = try await store.unlockWithBiometrics(reason: "Test")
        }

        // 3. Post-unwrap `.authenticationFailed` followed by transient `.unavailable` on key presence probe must NOT throw `.biometricInvalidated`.
        se.injectNextUnwrapError(.authenticationFailed)
        se.setNextUnwrapHook {
            se.injectNextCheckKeyPresenceError(SecurityBridgeError.unavailable)
        }
        await #expect(throws: SecurityBridgeError.unavailable) {
            _ = try await store.unlockWithBiometrics(reason: "Test")
        }

        // 4. Confirmed missing key (errSecItemNotFound -> checkKeyPresence == false) DOES throw `.biometricInvalidated`.
        await se.deleteKey(tag: OpenVaultConstants.KeychainItem.biometricSEKeyTag, accessGroup: "group.test")
        await #expect(throws: SecurityBridgeError.biometricInvalidated) {
            _ = try await store.unlockWithBiometrics(reason: "Test")
        }

        // 5. BiometricContextBox.isInvalidated tracks invalidation atomically.
        let box = BiometricContextBox()
        #expect(box.isInvalidated == false)
        box.invalidate()
        #expect(box.isInvalidated == true)

        // 6. DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError domain + cancellation + OSStatus mapping.
        let interactionNotAllowed = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecInteractionNotAllowed))
        #expect(DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError(interactionNotAllowed, isCancelled: false, contextInvalidated: false) == .unavailable)

        let authFailed = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecAuthFailed))
        #expect(DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError(authFailed, isCancelled: false, contextInvalidated: false) == .biometricInvalidated)
        #expect(DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError(authFailed, isCancelled: true, contextInvalidated: false) == .userCancelled)
        #expect(DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError(authFailed, isCancelled: false, contextInvalidated: true) == .userCancelled)

        let itemNotFound = NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound))
        #expect(DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError(itemNotFound, isCancelled: false, contextInvalidated: false) == .biometricInvalidated)
        #expect(DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError(itemNotFound, isCancelled: false, contextInvalidated: true) == .userCancelled)

        let wrongDomain = NSError(domain: NSCocoaErrorDomain, code: Int(errSecAuthFailed))
        #expect(DataProtectionSecureEnclaveKeyStore.mapUnwrapDecryptionError(wrongDomain, isCancelled: false, contextInvalidated: false) == .unavailable)
    }

    @Test("CredentialIdentityPublisher strips path/query for .domain/.host and preserves query for .startsWith/.exact")
    func credentialIdentityPublisherSymmetricNormalization() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "secret",
                uris: [
                    PlaintextUri(uri: "https://tenant.example.com/secret-org/dashboard?tok=1", match: .domain),
                    PlaintextUri(uri: "https://hostonly.example.com:8443/private/path?k=v", match: .host),
                    PlaintextUri(uri: "https://app.example.com/login?tenant=acme", match: .startsWith),
                    PlaintextUri(uri: "https://Exact.Example.com./", match: .exact),
                    PlaintextUri(uri: "bare.example.com/signin", match: .startsWith),
                ]
            )),
            name: "Symmetric"
        )
        let req = try VaultCrypto.encryptCipher(draft, using: userKey)
        let cipher = CipherResponse(id: "c-sym", type: .login, name: req.name, login: req.login, key: req.key, revisionDate: Date())
        let item = try #require(try VaultCrypto.buildItemIndex(from: cipher, using: userKey))

        let identities = SystemCredentialIdentityPublisher.buildIdentities(items: [item], recentUse: [:])
        let services = Set(identities.filter { $0.kind == .password }.map(\.serviceIdentifier))
        #expect(services.contains("https://tenant.example.com"))
        #expect(services.contains("https://hostonly.example.com:8443"))
        #expect(services.contains("https://app.example.com/login?tenant=acme"))
        #expect(services.contains("https://exact.example.com"))
        #expect(services.contains("https://bare.example.com/signin"))
        // Tenant path and query must NOT leak into OS QuickType store for .domain/.host URIs.
        #expect(!services.contains { $0.contains("secret-org") || $0.contains("private/path") })
    }
}
