import Foundation
import Testing
import VaultBase
import VaultCore

@Suite("AutoFillEngine (Direct Ciphers Query, Direct-Network Writes, iosapp://, Pre-Slice Passkey Filter)", .serialized)
struct AutoFillEngineTests {
    final class MockURLProtocol: URLProtocol, @unchecked Sendable {
        static let lock = NSLock()
        nonisolated(unsafe) static var handler: (@Sendable (URLRequest, Data) -> (Int, Data))?

        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            let body: Data = request.httpBody ?? {
                guard let s = request.httpBodyStream else { return Data() }
                s.open(); defer { s.close() }
                var d = Data(); var buf = [UInt8](repeating: 0, count: 4096)
                while s.hasBytesAvailable {
                    let n = s.read(&buf, maxLength: buf.count)
                    if n > 0 { d.append(buf, count: n) } else { break }
                }
                return d
            }()
            let h = Self.lock.withLock { Self.handler }
            let (status, data) = h?(request, body) ?? (500, Data())
            let resp = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            if !data.isEmpty { client?.urlProtocol(self, didLoad: data) }
            client?.urlProtocolDidFinishLoading(self)
        }
        override func stopLoading() {}
    }

    private func makeFixture() async throws -> (URL, VaultDatabase, KeychainStore, VaultEngine, SymmetricCryptoKey) {
        let dir = try TempTestDirectory.make(prefix: "ov-autofill")
        let db = VaultDatabase(directoryURL: dir)
        let items = InMemoryKeychainItemStore()
        let se = InMemorySecureEnclaveKeyStore()
        let kc = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: items,
            secureEnclave: se
        )
        let userKey = try SymmetricCryptoKey.random()
        try await kc.enableBiometricUnlock(userKey: userKey)

        let account = StoredAccount(
            id: "u-1",
            email: "alice@example.com",
            serverURL: "https://vault.test.example",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj",
            biometricUnlockEnabled: true
        )
        try await db.saveAccount(account)
        try await kc.setRefreshToken("refresh-xyz")

        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockURLProtocol.self]
        let engine = VaultEngine(
            database: db,
            keychain: kc,
            configuration: VaultEngine.Configuration(
                mode: .autoFill,
                urlSessionConfiguration: cfg
            )
        )
        return (dir, db, kc, engine, userKey)
    }

    @Test("Matches iosapp:// URIs and filters passkeys by rpID BEFORE slicing to limit")
    func iosAppMatchingAndPasskeyPreSliceFilter() async throws {
        let (dir, db, _, engine, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        // Create 30 passkeys for "other.example" + 1 passkey for "target.example" (alphabetically last!).
        var ciphers: [CipherResponse] = []

        for i in 0..<30 {
            let ck = try CredentialKey.generate(algorithm: .es256)
            let p = PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: "user\(i)",
                    passkeys: [PlaintextPasskey(
                        credentialID: Base64URL.encode(try SecureRandom.bytes(16)),
                        keyValue: ck.pkcs8Representation.base64EncodedString(),
                        rpID: "other.example",
                        userName: "user\(i)"
                    )]
                )),
                name: String(format: "AAA-%02d", i)
            )
            let req = try VaultCrypto.encryptCipher(p, using: userKey)
            let resp = CipherResponse(id: "pk-\(i)", type: .login, name: req.name, login: req.login, key: req.key, revisionDate: Date())
            ciphers.append(resp)
        }

        let targetCK = try CredentialKey.generate(algorithm: .es256)
        let targetPlain = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "pw",
                uris: [PlaintextUri(uri: "iosapp://com.mybank.mobile")],
                passkeys: [PlaintextPasskey(
                    credentialID: Base64URL.encode(try SecureRandom.bytes(16)),
                    keyValue: targetCK.pkcs8Representation.base64EncodedString(),
                    rpID: "target.example",
                    userName: "alice"
                )]
            )),
            name: "ZZZ-Target"
        )
        let targetReq = try VaultCrypto.encryptCipher(targetPlain, using: userKey)
        let targetResp = CipherResponse(id: "target-1", type: .login, name: targetReq.name, login: targetReq.login, key: targetReq.key, revisionDate: Date())
        ciphers.append(targetResp)

        try await db.saveVaultSync(ciphers: ciphers, folders: [], equivalentDomains: [])
        _ = try await engine.unlockWithBiometrics()

        // 1. Verify iosapp:// matching works!
        let appCandidates = try await engine.candidates(forDomains: ["iosapp://com.mybank.mobile"], kind: .password)
        #expect(appCandidates.count == 1)
        #expect(appCandidates[0].cipherID == "target-1")

        // 2. Verify passkey search filters by rpID BEFORE limit: 25!
        let pkCandidates = try await engine.searchCandidates(query: "", kind: .passkey, rpID: "target.example", limit: 25)
        #expect(pkCandidates.count == 1)
        #expect(pkCandidates[0].cipherID == "target-1")
    }

    @Test("Direct online savePassword preserves passwordHistory and updates passwordRevisionDate")
    func directOnlineSavePasswordPreservesHistory() async throws {
        let (dir, db, _, engine, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        // Seed initial login cipher.
        let initial = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "OldPassword1!",
                uris: [PlaintextUri(uri: "https://example.com")]
            )),
            name: "Example"
        )
        let initReq = try VaultCrypto.encryptCipher(initial, using: userKey)
        let initResp = CipherResponse(id: "c-1", type: .login, name: initReq.name, login: initReq.login, key: initReq.key, revisionDate: Date())
        try await db.upsertCipher(initResp)

        MockURLProtocol.lock.withLock {
            MockURLProtocol.handler = { req, body in
                if req.url?.path.contains("/connect/token") == true {
                    let json = #"{"access_token":"at-1","expires_in":3600,"token_type":"Bearer"}"#
                    return (200, Data(json.utf8))
                }
                if req.httpMethod == "PUT", req.url?.path.hasSuffix("/ciphers/c-1") == true {
                    if let decoded = try? BitwardenJSON.decoder().decode(CipherRequest.self, from: body) {
                        let committed = CipherResponse(
                            id: "c-1",
                            type: decoded.type,
                            name: decoded.name,
                            notes: decoded.notes,
                            favorite: decoded.favorite,
                            reprompt: decoded.reprompt,
                            login: decoded.login,
                            passwordHistory: decoded.passwordHistory,
                            key: decoded.key,
                            revisionDate: Date()
                        )
                        if let out = try? BitwardenJSON.encoder().encode(committed) {
                            return (200, out)
                        }
                    }
                }
                return (404, Data())
            }
        }
        defer { MockURLProtocol.lock.withLock { MockURLProtocol.handler = nil } }

        _ = try await engine.unlockWithBiometrics()
        let savedID = try await engine.savePassword(
            domain: "https://example.com",
            username: "alice",
            password: "NewPassword2!",
            existingCipherID: "c-1"
        )
        #expect(savedID == "c-1")

        let stored = try #require(try await db.cipher(id: "c-1"))
        let decrypted = try VaultCrypto.decryptCipher(stored, using: userKey)
        #expect(decrypted.login?.password == "NewPassword2!")
        #expect(decrypted.login?.passwordRevisionDate != nil)
        #expect(decrypted.passwordHistory.first?.password == "OldPassword1!")
    }

    @Test("Cross-process AutoFill write bumps localMutationRevision so app-mode VaultEngine reloads stale projections")
    func crossProcessStaleReloadDetectsAutoFillSave() async throws {
        let (dir, db, kc, autoFillEngine, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        let appEngine = VaultEngine(database: db, keychain: kc, configuration: VaultEngine.Configuration(mode: .app, enableAutomaticBackgroundSync: false))
        _ = try await appEngine.unlockWithBiometrics()
        #expect(await appEngine.snapshot().items.isEmpty)

        // Simulate AutoFill writing a newly saved cipher directly into shared SQLite.
        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(username: "bob", password: "pw", uris: [PlaintextUri(uri: "https://saved.example")])),
            name: "Saved From AutoFill"
        )
        let req = try VaultCrypto.encryptCipher(draft, using: userKey)
        let created = CipherResponse(id: "af-1", type: .login, name: req.name, login: req.login, key: req.key, revisionDate: Date())
        _ = try await db.upsertCipher(created)

        let reloaded = await appEngine.reloadFromDatabaseIfStale()
        #expect(reloaded == true)
        #expect(await appEngine.snapshot().items.count == 1)
        #expect(await appEngine.snapshot().items.first?.name == "Saved From AutoFill")

        // Second check without new writes is a fast no-op.
        #expect(await appEngine.reloadFromDatabaseIfStale() == false)
        _ = autoFillEngine
    }

    actor RecordingIdentityPublisher: CredentialIdentityPublishing {
        var replaceAllCalls: [[PublishedCredentialIdentity]] = []
        var deltaCalls: [(removed: [PublishedCredentialIdentity], added: [PublishedCredentialIdentity])] = []
        var removeAllCount = 0
        var allowIncremental = true

        func setAllowIncremental(_ allow: Bool) { allowIncremental = allow }

        func replaceAll(_ identities: [PublishedCredentialIdentity]) async {
            replaceAllCalls.append(identities)
        }

        func removeAll() async {
            removeAllCount += 1
        }

        func applyDelta(
            removing removed: [PublishedCredentialIdentity],
            saving added: [PublishedCredentialIdentity]
        ) async -> Bool {
            guard allowIncremental else { return false }
            deltaCalls.append((removed, added))
            return true
        }
    }

    @Test("Single-cipher mutations publish incremental AutoFill deltas and skip non-login items")
    func singleCipherMutationsUseIncrementalIdentityDelta() async throws {
        let (dir, db, kc, _, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        let publisher = RecordingIdentityPublisher()
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockURLProtocol.self]

        MockURLProtocol.lock.withLock {
            MockURLProtocol.handler = { req, body in
                if req.url?.path.contains("/connect/token") == true {
                    return (200, Data(#"{"access_token":"at-delta","expires_in":3600,"token_type":"Bearer"}"#.utf8))
                }
                if req.httpMethod == "POST", req.url?.path.hasSuffix("/ciphers") == true,
                   let decoded = try? BitwardenJSON.decoder().decode(CipherRequest.self, from: body) {
                    let id = decoded.type == .login ? "login-1" : "note-1"
                    let resp = CipherResponse(
                        id: id,
                        type: decoded.type,
                        name: decoded.name,
                        notes: decoded.notes,
                        favorite: decoded.favorite,
                        reprompt: decoded.reprompt,
                        login: decoded.login,
                        secureNote: decoded.secureNote,
                        key: decoded.key,
                        revisionDate: Date()
                    )
                    if let out = try? BitwardenJSON.encoder().encode(resp) { return (200, out) }
                }
                if req.httpMethod == "PUT", let path = req.url?.path,
                   (path.hasSuffix("/ciphers/login-1") || path.hasSuffix("/ciphers/note-1")),
                   let decoded = try? BitwardenJSON.decoder().decode(CipherRequest.self, from: body) {
                    let id = path.hasSuffix("/ciphers/login-1") ? "login-1" : "note-1"
                    let resp = CipherResponse(
                        id: id,
                        type: decoded.type,
                        name: decoded.name,
                        notes: decoded.notes,
                        favorite: decoded.favorite,
                        reprompt: decoded.reprompt,
                        login: decoded.login,
                        secureNote: decoded.secureNote,
                        key: decoded.key,
                        revisionDate: Date()
                    )
                    if let out = try? BitwardenJSON.encoder().encode(resp) { return (200, out) }
                }
                if req.httpMethod == "DELETE", req.url?.path.hasSuffix("/ciphers/login-1") == true {
                    return (200, Data())
                }
                return (404, Data())
            }
        }
        defer { MockURLProtocol.lock.withLock { MockURLProtocol.handler = nil } }

        let appEngine = VaultEngine(
            database: db,
            keychain: kc,
            identityPublisher: publisher,
            configuration: VaultEngine.Configuration(
                mode: .app,
                urlSessionConfiguration: cfg,
                enableAutomaticBackgroundSync: false
            )
        )
        _ = try await appEngine.unlockWithBiometrics()

        // 1. Non-login create & favorite toggle should trigger ZERO AutoFill identity updates.
        _ = try await appEngine.createCipher(PlaintextCipher(body: .secureNote(PlaintextSecureNote()), name: "Private Note", notes: "hello"))
        _ = try await appEngine.toggleFavorite(id: "note-1")
        #expect(await publisher.replaceAllCalls.isEmpty)
        #expect(await publisher.deltaCalls.isEmpty)

        // 2. Login create, favorite toggle, and permanent delete should use incremental applyDelta, never replaceAll.
        _ = try await appEngine.createCipher(
            PlaintextCipher(
                body: .login(PlaintextLogin(username: "alice", password: "pw", uris: [PlaintextUri(uri: "https://delta.example")])),
                name: "Delta Login"
            )
        )
        #expect(await publisher.replaceAllCalls.isEmpty)
        let deltas1 = await publisher.deltaCalls
        #expect(deltas1.count == 1)
        #expect(deltas1[0].removed.isEmpty)
        #expect(deltas1[0].added.count == 1)
        #expect(deltas1[0].added[0].recordIdentifier == "login-1")

        _ = try await appEngine.toggleFavorite(id: "login-1")
        #expect(await publisher.replaceAllCalls.isEmpty)
        let deltas2 = await publisher.deltaCalls
        #expect(deltas2.count == 2)
        #expect(deltas2[1].removed.count == 1)
        #expect(deltas2[1].added.count == 1)
        #expect(deltas2[1].added[0].rank > deltas2[1].removed[0].rank)

        // 3. Fallback to replaceAll when publisher rejects incremental updates.
        await publisher.setAllowIncremental(false)
        try await appEngine.deleteCipherPermanently(id: "login-1")
        let replaces = await publisher.replaceAllCalls
        #expect(replaces.count == 1)
        #expect(replaces[0].isEmpty)
    }

    @Test("AutoFill mode enforces extensionSafeMaximumMemoryKiB cap for Argon2id password unlock")
    func autoFillEnforcesArgon2idMemoryCap() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-af-argon2cap")
        let db = VaultDatabase(directoryURL: dir)
        let kc = KeychainStore.unavailable()
        defer { TempTestDirectory.remove(dir) }

        let account = StoredAccount(
            id: "u-argon2",
            email: "alice@example.com",
            serverURL: "https://vault.test.example",
            kdfConfig: .argon2id(iterations: 3, memoryMiB: 128, parallelism: 4),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj",
            biometricUnlockEnabled: false
        )
        try await db.saveAccount(account)

        let autoFillEngine = VaultEngine(
            database: db,
            keychain: kc,
            configuration: VaultEngine.Configuration(mode: .autoFill)
        )

        do {
            _ = try await autoFillEngine.unlockWithPassword("any-password")
            Issue.record("Expected AutoFill unlockWithPassword to reject 128 MiB Argon2id parameters.")
        } catch VaultCoreError.crypto(let msg) {
            #expect(msg.contains("AutoFill"))
        }
    }

    @Test("AutoFill fillPassword lazily resolves equivalent domains and registerPasskey streams excluded credentials")
    func autoFillLazyEquivalentDomainsAndStreamingPasskeyExclusion() async throws {
        let (dir, db, _, engine, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        let ck = try CredentialKey.generate(algorithm: .es256)
        let excludedID = try SecureRandom.bytes(16)
        let plain = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "secret-password",
                uris: [PlaintextUri(uri: "https://google.com")],
                passkeys: [PlaintextPasskey(
                    credentialID: Base64URL.encode(excludedID),
                    keyValue: ck.pkcs8Representation.base64EncodedString(),
                    rpID: "google.com",
                    userName: "alice"
                )]
            )),
            name: "Google"
        )
        let req = try VaultCrypto.encryptCipher(plain, using: userKey)
        let resp = CipherResponse(id: "g-1", type: .login, name: req.name, login: req.login, key: req.key, revisionDate: Date())
        try await db.saveVaultSync(
            ciphers: [resp],
            folders: [],
            equivalentDomains: [["google.com", "youtube.com"]]
        )

        _ = try await engine.unlockWithBiometrics()

        // Equivalent domain fallback works lazily during direct fill.
        let filled = try await engine.fillPassword(cipherID: "g-1", expectedDomains: ["https://youtube.com"])
        #expect(filled.password == "secret-password")

        // Streaming passkey exclusion check rejects duplicate credential without full login load.
        do {
            _ = try await engine.registerPasskey(
                rpID: "google.com",
                rpName: "Google",
                userHandle: Data("uid".utf8),
                userName: "alice",
                userDisplayName: "Alice",
                clientDataHash: Data(repeating: 0x11, count: 32),
                excludedCredentialIDs: [excludedID]
            )
            Issue.record("Expected excludedCredentialMatch when credentialID is already stored.")
        } catch AutoFillError.excludedCredentialMatch {
            // Expected
        }
    }
}
