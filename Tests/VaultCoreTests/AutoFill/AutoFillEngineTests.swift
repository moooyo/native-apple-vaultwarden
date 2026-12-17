import Foundation
import Testing
import VaultBase
import VaultCore

@Suite("AutoFillEngine (Direct Ciphers Query, Direct-Network Writes, iosapp://, Pre-Slice Passkey Filter)")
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
            let resp = CipherResponse(id: "pk-\(i)", type: .login, name: req.name, login: req.login, revisionDate: Date())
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
        let targetResp = CipherResponse(id: "target-1", type: .login, name: targetReq.name, login: targetReq.login, revisionDate: Date())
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
        let initResp = CipherResponse(id: "c-1", type: .login, name: initReq.name, login: initReq.login, revisionDate: Date())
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
        let created = CipherResponse(id: "af-1", type: .login, name: req.name, login: req.login, revisionDate: Date())
        _ = try await db.upsertCipher(created)

        let reloaded = await appEngine.reloadFromDatabaseIfStale()
        #expect(reloaded == true)
        #expect(await appEngine.snapshot().items.count == 1)
        #expect(await appEngine.snapshot().items.first?.name == "Saved From AutoFill")

        // Second check without new writes is a fast no-op.
        #expect(await appEngine.reloadFromDatabaseIfStale() == false)
        _ = autoFillEngine
    }
}
