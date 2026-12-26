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

    @Test("AutoFillURIMatcher isolates mobile app vs web schemes, rejects ReDoS regexes, and enforces path constraints")
    func uriMatcherCrossSchemeReDoSAndPathConstraints() throws {
        let emptyEq = EquivalentDomainMatcher()
        let bridgedEq = EquivalentDomainMatcher(groups: [["iosapp://com.bank.app", "bank.example.com"]])

        // 1. Cross-scheme spoofing blocked without explicit equivalent-domain bridge.
        let iosURI = try #require(IndexedURI.from(PlaintextUri(uri: "iosapp://bank.example.com")))
        let webQuery = try #require(DomainNormalizer.normalizeURI("https://bank.example.com"))
        #expect(AutoFillURIMatcher.bestMatch(
            in: [iosURI],
            queryRaw: "https://bank.example.com",
            queryNormalized: webQuery,
            equivalentDomains: emptyEq
        ) == nil)

        // Android vs iOS app schemes never cross-match directly.
        let androidURI = try #require(IndexedURI.from(PlaintextUri(uri: "androidapp://com.bank.app")))
        let iosQuery = try #require(DomainNormalizer.normalizeURI("iosapp://com.bank.app"))
        #expect(AutoFillURIMatcher.bestMatch(
            in: [androidURI],
            queryRaw: "iosapp://com.bank.app",
            queryNormalized: iosQuery,
            equivalentDomains: emptyEq
        ) == nil)

        // Explicitly bridged iosapp:// <-> web domain matches.
        let bridgedIOS = try #require(IndexedURI.from(PlaintextUri(uri: "iosapp://com.bank.app")))
        #expect(AutoFillURIMatcher.bestMatch(
            in: [bridgedIOS],
            queryRaw: "https://bank.example.com",
            queryNormalized: webQuery,
            equivalentDomains: bridgedEq
        ) != nil)

        // 2. ReDoS-prone regex patterns are rejected; safe regexes match.
        #expect(AutoFillURIMatcher.isSafeRegexPattern("(a+)+$") == false)
        #expect(AutoFillURIMatcher.isSafeRegexPattern("(a|aa)+$") == false)
        #expect(AutoFillURIMatcher.isSafeRegexPattern("([a-z]+)*") == false)
        #expect(AutoFillURIMatcher.isSafeRegexPattern(#"(foo)\1"#) == false)
        #expect(AutoFillURIMatcher.isSafeRegexPattern(#"^https://sub[0-9]+\.example\.com/app"#) == true)

        let evilRegexURI = IndexedURI(rawURI: "(a+)+$", host: nil, registrableDomain: nil, matchType: .regex)
        let safeRegexURI = IndexedURI(rawURI: #"^https://sub[0-9]+\.example\.com/app"#, host: nil, registrableDomain: nil, matchType: .regex)
        let subQuery = try #require(DomainNormalizer.normalizeURI("https://sub42.example.com/app/home"))
        #expect(AutoFillURIMatcher.bestMatch(
            in: [evilRegexURI],
            queryRaw: "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaa!",
            queryNormalized: subQuery,
            equivalentDomains: emptyEq
        ) == nil)
        #expect(AutoFillURIMatcher.bestMatch(
            in: [safeRegexURI],
            queryRaw: "https://sub42.example.com/app/home",
            queryNormalized: subQuery,
            equivalentDomains: emptyEq
        ) != nil)

        // 3. `.startsWith` / `.exact` with path constraints do not match schemeless bare-host queries
        // and compare scheme+host case-insensitively.
        let pathStartsWith = try #require(IndexedURI.from(PlaintextUri(uri: "https://Portal.Example.com/admin", match: .startsWith)))
        let pathExact = try #require(IndexedURI.from(PlaintextUri(uri: "https://Portal.Example.com/admin/login", match: .exact)))
        let portalNorm = try #require(DomainNormalizer.normalizeURI("portal.example.com"))
        #expect(AutoFillURIMatcher.bestMatch(
            in: [pathStartsWith, pathExact],
            queryRaw: "portal.example.com",
            queryNormalized: portalNorm,
            equivalentDomains: emptyEq
        ) == nil)
        #expect(AutoFillURIMatcher.bestMatch(
            in: [pathStartsWith],
            queryRaw: "HTTPS://portal.example.com/admin/users",
            queryNormalized: portalNorm,
            equivalentDomains: emptyEq
        ) != nil)
        #expect(AutoFillURIMatcher.bestMatch(
            in: [pathExact],
            queryRaw: "https://portal.example.com/admin/login",
            queryNormalized: portalNorm,
            equivalentDomains: emptyEq
        ) != nil)
    }

    @Test("fillTOTP enforces expectedDomains, registerPasskey encodes Base64URL keyValue, and assertPasskey persists local signCount")
    func fillTOTPDomainCheckAndPasskeyBase64URLAndSignCount() async throws {
        let (dir, db, _, engine, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        let totpDraft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "pw",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [PlaintextUri(uri: "https://bank.example.com")]
            )),
            name: "Bank"
        )
        let totpReq = try VaultCrypto.encryptCipher(totpDraft, using: userKey)
        let totpResp = CipherResponse(id: "totp-1", type: .login, name: totpReq.name, login: totpReq.login, key: totpReq.key, revisionDate: Date())
        try await db.upsertCipher(totpResp)

        nonisolated(unsafe) var failPUT = false
        MockURLProtocol.lock.withLock {
            MockURLProtocol.handler = { req, body in
                if req.url?.path.contains("/connect/token") == true {
                    return (200, Data(#"{"access_token":"at-pk","expires_in":3600,"token_type":"Bearer"}"#.utf8))
                }
                if req.httpMethod == "POST", req.url?.path.hasSuffix("/ciphers") == true,
                   let decoded = try? BitwardenJSON.decoder().decode(CipherRequest.self, from: body) {
                    let resp = CipherResponse(
                        id: "pk-created-1",
                        type: decoded.type,
                        name: decoded.name,
                        login: decoded.login,
                        key: decoded.key,
                        revisionDate: Date()
                    )
                    if let out = try? BitwardenJSON.encoder().encode(resp) { return (200, out) }
                }
                if req.httpMethod == "PUT", failPUT {
                    return (503, Data())
                }
                return (404, Data())
            }
        }
        defer { MockURLProtocol.lock.withLock { MockURLProtocol.handler = nil } }

        _ = try await engine.unlockWithBiometrics()

        // 1. fillTOTP validates expectedDomains when provided.
        await #expect(throws: AutoFillError.domainMismatch) {
            _ = try await engine.fillTOTP(cipherID: "totp-1", expectedDomains: ["https://evil.otherdomain.org"])
        }
        let filledTOTP = try await engine.fillTOTP(cipherID: "totp-1", expectedDomains: ["https://bank.example.com"])
        #expect(filledTOTP.code.count == 6)

        // 2. registerPasskey stores canonical unpadded Base64URL keyValue.
        let registered = try await engine.registerPasskey(
            rpID: "passkey.example.com",
            rpName: "Passkey Site",
            userHandle: Data("user-handle".utf8),
            userName: "alice@passkey.example.com",
            userDisplayName: "Alice",
            clientDataHash: Data(repeating: 0x22, count: 32)
        )
        #expect(registered.cipherID == "pk-created-1")

        let storedRaw = try #require(try await db.cipher(id: "pk-created-1"))
        let storedPlain = try VaultCrypto.decryptCipher(storedRaw, using: userKey)
        let storedKeyValue = try #require(storedPlain.login?.passkeys.first?.keyValue)
        #expect(!storedKeyValue.contains("+"))
        #expect(!storedKeyValue.contains("/"))
        #expect(!storedKeyValue.contains("="))
        #expect(Base64URL.decode(storedKeyValue) != nil)

        // 3. findExistingLoginForPasskeyRegistration matches exact RP + username without loading PSL.
        let found = try await engine.findExistingLoginForPasskeyRegistration(
            rpID: "passkey.example.com",
            userName: "ALICE@passkey.example.com"
        )
        #expect(found?.cipherID == "pk-created-1")

        // 4. assertPasskey succeeds using Base64URL keyValue and persists incremented signCount locally
        // when storedSignCount > 0 even if the online PUT fails.
        let counterCK = try CredentialKey.generate(algorithm: .es256)
        let counterCredID = try SecureRandom.bytes(16)
        let counterDraft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "bob",
                passkeys: [PlaintextPasskey(
                    credentialID: Base64URL.encode(counterCredID),
                    keyAlgorithm: "ECDSA",
                    keyCurve: "P-256",
                    keyValue: Base64URL.encode(counterCK.pkcs8Representation),
                    rpID: "counter.example.org",
                    userName: "bob",
                    counter: "5"
                )]
            )),
            name: "Counter Site"
        )
        let counterReq = try VaultCrypto.encryptCipher(counterDraft, using: userKey)
        let counterResp = CipherResponse(id: "pk-counter-1", type: .login, name: counterReq.name, login: counterReq.login, key: counterReq.key, revisionDate: Date())
        try await db.upsertCipher(counterResp)

        failPUT = true
        let assertion = try await engine.assertPasskey(
            cipherID: "pk-counter-1",
            credentialID: counterCredID,
            rpID: "counter.example.org",
            clientDataHash: Data(repeating: 0x33, count: 32)
        )
        #expect(assertion.nextSignCount == 6)

        let afterAssertRaw = try #require(try await db.cipher(id: "pk-counter-1"))
        let afterAssertPlain = try VaultCrypto.decryptCipher(afterAssertRaw, using: userKey)
        #expect(afterAssertPlain.login?.passkeys.first?.counter == "6")
    }

    @Test("QuickType .URL round-trip symmetry for .domain, .host, .startsWith (with query & schemeless), and .exact (root slash & trailing dot)")
    func quickTypeURLRoundTripSymmetry() throws {
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let cases: [(uri: String, match: UriMatchType, expectedPublished: String, shouldMatchQueries: [String], shouldRejectQueries: [String])] = [
            (
                "https://tenant.example.com/secret-org/login?tok=1",
                .domain,
                "https://tenant.example.com",
                ["https://tenant.example.com", "https://sub.tenant.example.com"],
                ["https://other.example.org"]
            ),
            (
                "https://hostonly.example.com:8443/private/path?k=v",
                .host,
                "https://hostonly.example.com:8443",
                ["https://hostonly.example.com:8443"],
                ["https://hostonly.example.com", "https://other.hostonly.example.com:8443"]
            ),
            (
                "https://app.example.com/login?tenant=acme",
                .startsWith,
                "https://app.example.com/login?tenant=acme",
                ["https://app.example.com/login?tenant=acme", "https://app.example.com/login?tenant=acme&next=/"],
                ["https://app.example.com/login", "https://app.example.com/login?tenant=evil"]
            ),
            (
                "https://Exact.Example.com./",
                .exact,
                "https://exact.example.com",
                ["https://exact.example.com", "https://exact.example.com/", "HTTPS://EXACT.EXAMPLE.COM./"],
                ["https://exact.example.com/other"]
            ),
            (
                "bare.example.com/login",
                .startsWith,
                "https://bare.example.com/login",
                ["https://bare.example.com/login", "https://bare.example.com/login/step2"],
                ["http://bare.example.com/login", "https://bare.example.com/other"]
            ),
            (
                "bare-exact.example.com/signin",
                .exact,
                "https://bare-exact.example.com/signin",
                ["https://bare-exact.example.com/signin"],
                ["http://bare-exact.example.com/signin", "https://bare-exact.example.com/signin/2"]
            ),
        ]

        let emptyEq = EquivalentDomainMatcher()
        for c in cases {
            let draft = PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: "alice",
                    password: "secret",
                    uris: [PlaintextUri(uri: c.uri, match: c.match)]
                )),
                name: "Case"
            )
            let req = try VaultCrypto.encryptCipher(draft, using: userKey)
            let cipher = CipherResponse(id: "c-rt", type: .login, name: req.name, login: req.login, key: req.key, revisionDate: Date())
            let item = try #require(try VaultCrypto.buildItemIndex(from: cipher, using: userKey))

            let published = SystemCredentialIdentityPublisher.buildIdentities(items: [item], recentUse: [:])
                .filter { $0.kind == .password }
                .map(\.serviceIdentifier)
            #expect(published == [c.expectedPublished])

            // Every published QuickType service identifier MUST round-trip through AutoFillURIMatcher.bestMatch!
            for query in [c.expectedPublished] + c.shouldMatchQueries {
                let norm = try #require(DomainNormalizer.normalizeURI(query))
                #expect(
                    AutoFillURIMatcher.bestMatch(in: item.uris, queryRaw: query, queryNormalized: norm, equivalentDomains: emptyEq) != nil,
                    "Expected \(c.uri) (\(c.match)) to match \(query)"
                )
            }
            for query in c.shouldRejectQueries {
                let norm = try #require(DomainNormalizer.normalizeURI(query))
                #expect(
                    AutoFillURIMatcher.bestMatch(in: item.uris, queryRaw: query, queryNormalized: norm, equivalentDomains: emptyEq) == nil,
                    "Expected \(c.uri) (\(c.match)) NOT to match \(query)"
                )
            }
        }
    }

    @Test("findExistingLoginForPasskeyRegistration enforces URI checksum, skips .never/.regex, rejects non-web/backslash URIs, and normalizes IDN")
    func findExistingLoginForPasskeyRegistrationHardening() async throws {
        let (dir, db, _, engine, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        func insertLogin(id: String, name: String, uris: [PlaintextUri], tamperChecksum: Bool = false, stripChecksum: Bool = false) async throws {
            let draft = PlaintextCipher(
                body: .login(PlaintextLogin(username: "alice@example.com", password: "pw", uris: uris)),
                name: name
            )
            let req = try VaultCrypto.encryptCipher(draft, using: userKey)
            var login = req.login
            if tamperChecksum || stripChecksum, var encURIs = login?.uris {
                let itemKey = try VaultCrypto.resolveCipherKey(encCipherKey: req.key, userKey: userKey)
                defer { if itemKey.ownsKey { itemKey.key.erase() } }
                for i in encURIs.indices {
                    if stripChecksum {
                        encURIs[i] = LoginUriModel(uri: encURIs[i].uri, match: encURIs[i].match, uriChecksum: nil)
                    } else if tamperChecksum {
                        let bad = try SymmetricCrypto.encrypt(LoginURIChecksum.encoded("https://evil.example"), using: itemKey.key)
                        encURIs[i] = LoginUriModel(uri: encURIs[i].uri, match: encURIs[i].match, uriChecksum: bad)
                    }
                }
                login?.uris = encURIs
            }
            let resp = CipherResponse(id: id, type: .login, name: req.name, login: login, key: req.key, revisionDate: Date())
            try await db.upsertCipher(resp)
        }

        // 1. Missing checksum on per-item-key login must be rejected.
        try await insertLogin(id: "c-strip", name: "Stripped", uris: [PlaintextUri(uri: "https://strip.example.com")], stripChecksum: true)
        // 2. Tampered checksum must be rejected.
        try await insertLogin(id: "c-tamper", name: "Tampered", uris: [PlaintextUri(uri: "https://tamper.example.com")], tamperChecksum: true)
        // 3. .never and .regex match types must be skipped.
        try await insertLogin(id: "c-never", name: "Never", uris: [PlaintextUri(uri: "https://never.example.com", match: .never)])
        try await insertLogin(id: "c-regex", name: "Regex", uris: [PlaintextUri(uri: "https://regex.example.com", match: .regex)])
        // 4. Non-web schemes and backslash authority must be rejected.
        try await insertLogin(id: "c-ssh", name: "SSH", uris: [PlaintextUri(uri: "ssh://nonweb.example.com")])
        try await insertLogin(id: "c-ftp", name: "FTP", uris: [PlaintextUri(uri: "ftp://ftp.example.com")])
        try await insertLogin(id: "c-bs", name: "Backslash", uris: [PlaintextUri(uri: "https://evil.com\\@backslash.example.com")])
        // 5. Valid IDN URI normalizes to Punycode without loading PSL and matches Punycode RP ID.
        try await insertLogin(id: "c-idn", name: "München", uris: [PlaintextUri(uri: "https://münchen.de/login")])

        _ = try await engine.unlockWithBiometrics()

        #expect(try await engine.findExistingLoginForPasskeyRegistration(rpID: "strip.example.com", userName: "alice@example.com") == nil)
        #expect(try await engine.findExistingLoginForPasskeyRegistration(rpID: "tamper.example.com", userName: "alice@example.com") == nil)
        #expect(try await engine.findExistingLoginForPasskeyRegistration(rpID: "never.example.com", userName: "alice@example.com") == nil)
        #expect(try await engine.findExistingLoginForPasskeyRegistration(rpID: "regex.example.com", userName: "alice@example.com") == nil)
        #expect(try await engine.findExistingLoginForPasskeyRegistration(rpID: "nonweb.example.com", userName: "alice@example.com") == nil)
        #expect(try await engine.findExistingLoginForPasskeyRegistration(rpID: "ftp.example.com", userName: "alice@example.com") == nil)
        #expect(try await engine.findExistingLoginForPasskeyRegistration(rpID: "backslash.example.com", userName: "alice@example.com") == nil)

        let idnMatch = try await engine.findExistingLoginForPasskeyRegistration(rpID: "xn--mnchen-3ya.de", userName: "alice@example.com")
        #expect(idnMatch?.cipherID == "c-idn")
        #expect(idnMatch?.title == "München")
    }

    @Test("Passkey candidates and search strictly exclude password-only logins and SSH key items")
    func passkeyQueriesExcludeNonPasskeyAndSSHKeyItems() async throws {
        let (dir, db, _, engine, userKey) = try await makeFixture()
        defer { TempTestDirectory.remove(dir); userKey.erase() }

        let pkKey = try CredentialKey.generate(algorithm: .es256)
        let pkCredID = try SecureRandom.bytes(16)
        let passkeyLogin = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                uris: [PlaintextUri(uri: "https://example.com")],
                passkeys: [PlaintextPasskey(
                    credentialID: Base64URL.encode(pkCredID),
                    keyValue: Base64URL.encode(pkKey.pkcs8Representation),
                    rpID: "example.com",
                    userName: "alice"
                )]
            )),
            name: "Example Passkey"
        )
        let passwordOnlyLogin = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "root",
                password: "ssh-password",
                uris: [PlaintextUri(uri: "https://example.com")]
            )),
            name: "Example SSH Login"
        )
        let sshKeyCipher = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(
                privateKey: "-----BEGIN OPENSSH PRIVATE KEY-----\nmock\n-----END OPENSSH PRIVATE KEY-----",
                publicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKey example",
                keyFingerprint: "SHA256:mock"
            )),
            name: "Example SSH Key"
        )

        let req1 = try VaultCrypto.encryptCipher(passkeyLogin, using: userKey)
        let req2 = try VaultCrypto.encryptCipher(passwordOnlyLogin, using: userKey)
        let req3 = try VaultCrypto.encryptCipher(sshKeyCipher, using: userKey)

        try await db.saveVaultSync(
            ciphers: [
                CipherResponse(id: "pk-only", type: .login, name: req1.name, login: req1.login, key: req1.key, revisionDate: Date()),
                CipherResponse(id: "pw-only", type: .login, name: req2.name, login: req2.login, key: req2.key, revisionDate: Date()),
                CipherResponse(id: "ssh-key", type: .sshKey, name: req3.name, sshKey: req3.sshKey, key: req3.key, revisionDate: Date()),
            ],
            folders: [],
            equivalentDomains: []
        )

        _ = try await engine.unlockWithBiometrics()

        let matched = try await engine.candidates(forDomains: ["example.com"], kind: .passkey)
        #expect(matched.count == 1)
        #expect(matched[0].cipherID == "pk-only")
        #expect(matched[0].kind == .passkey)

        let searched = try await engine.searchCandidates(query: "", kind: .passkey, rpID: "example.com")
        #expect(searched.count == 1)
        #expect(searched[0].cipherID == "pk-only")
        #expect(searched[0].kind == .passkey)
    }

    @Test("Interactive AutoFill exposes reprompt items only when includeReprompt is true, verifies master password, and saves folderID")
    func interactiveRepromptAndFolderSave() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-af-reprompt")
        let db = VaultDatabase(directoryURL: dir)
        let kc = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        defer { TempTestDirectory.remove(dir) }

        let masterPassword = "AutoFillMasterPassword123!"
        let email = "alice@example.com"
        let kdf = KdfParameters.pbkdf2(iterations: 5_000)
        let mk = try KDF.deriveMasterKey(password: masterPassword, email: email, parameters: kdf)
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUK = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        try await db.saveAccount(StoredAccount(
            id: "u-reprompt",
            email: email,
            serverURL: "https://vault.test.example",
            kdfConfig: kdf,
            protectedUserKey: protectedUK.stringValue,
            biometricUnlockEnabled: false
        ))
        try await kc.setRefreshToken("refresh-reprompt")

        let folderEnc = try SymmetricCrypto.encrypt("Finance", using: userKey)
        let folderResp = FolderResponse(id: "folder-fin", name: folderEnc, revisionDate: Date())

        let repromptDraft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice@bank.example",
                password: "bank-password",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [PlaintextUri(uri: "https://bank.example")]
            )),
            name: "Protected Bank",
            reprompt: 1
        )
        let repromptReq = try VaultCrypto.encryptCipher(repromptDraft, using: userKey)
        let repromptResp = CipherResponse(
            id: "reprompt-1",
            type: .login,
            name: repromptReq.name,
            reprompt: 1,
            login: repromptReq.login,
            key: repromptReq.key,
            revisionDate: Date()
        )
        try await db.saveVaultSync(ciphers: [repromptResp], folders: [folderResp], equivalentDomains: [])

        nonisolated(unsafe) var createdFolderID: String?
        MockURLProtocol.lock.withLock {
            MockURLProtocol.handler = { req, body in
                if req.url?.path.contains("/connect/token") == true {
                    return (200, Data(#"{"access_token":"at-rep","expires_in":3600,"token_type":"Bearer"}"#.utf8))
                }
                if req.httpMethod == "POST", req.url?.path.hasSuffix("/ciphers") == true,
                   let decoded = try? BitwardenJSON.decoder().decode(CipherRequest.self, from: body) {
                    createdFolderID = decoded.folderId
                    let resp = CipherResponse(
                        id: "saved-folder-1",
                        folderId: decoded.folderId,
                        type: decoded.type,
                        name: decoded.name,
                        reprompt: decoded.reprompt,
                        login: decoded.login,
                        key: decoded.key,
                        revisionDate: Date()
                    )
                    if let out = try? BitwardenJSON.encoder().encode(resp) { return (200, out) }
                }
                return (404, Data())
            }
        }
        defer { MockURLProtocol.lock.withLock { MockURLProtocol.handler = nil } }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [MockURLProtocol.self]
        let engine = VaultEngine(
            database: db,
            keychain: kc,
            configuration: VaultEngine.Configuration(mode: .autoFill, urlSessionConfiguration: cfg)
        )
        _ = try await engine.unlockWithPassword(masterPassword)

        // Default (silent QuickType) excludes reprompt != 0; interactive picker includes with reprompt == 1.
        #expect(try await engine.candidates(forDomains: ["bank.example"], kind: .password).isEmpty)
        let interactive = try await engine.candidates(forDomains: ["bank.example"], kind: .password, includeReprompt: true)
        #expect(interactive.count == 1)
        #expect(interactive[0].reprompt == 1)
        let searched = try await engine.searchCandidates(query: "bank", kind: .password, includeReprompt: true)
        #expect(searched.count == 1)

        // Fill rejects missing or wrong repromptPassword and succeeds with valid master password.
        await #expect(throws: AutoFillError.repromptRequired) {
            _ = try await engine.fillPassword(cipherID: "reprompt-1")
        }
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await engine.fillPassword(cipherID: "reprompt-1", repromptPassword: "wrong")
        }
        let filled = try await engine.fillPassword(cipherID: "reprompt-1", includeTOTP: true, repromptPassword: masterPassword)
        #expect(filled.password == "bank-password")
        #expect(filled.totpCode?.count == 6)

        // autoFillFolders() decrypts folders and savePassword forwards folderID.
        let folders = try await engine.autoFillFolders()
        #expect(folders.map(\.name) == ["Finance"])
        let createdID = try await engine.savePassword(
            domain: "newsite.example",
            username: "alice",
            password: "new-password",
            title: "New Site",
            folderID: "folder-fin"
        )
        #expect(createdID == "saved-folder-1")
        #expect(createdFolderID == "folder-fin")
    }
}
