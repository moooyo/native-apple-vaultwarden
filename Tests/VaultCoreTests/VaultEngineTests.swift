import Foundation
import Testing
import VaultBase
import VaultCore

@Suite("VaultEngine (Serialized Barrier, TOTP Reprompt, Atomic Attachment Download)")
struct VaultEngineTests {
    final class EngineMockURLProtocol: URLProtocol, @unchecked Sendable {
        static let lock = NSLock()
        nonisolated(unsafe) static var handlers: [String: @Sendable (URLRequest, Data) -> (Int, Data)] = [:]

        static func register(host: String, _ h: @escaping @Sendable (URLRequest, Data) -> (Int, Data)) {
            lock.withLock { handlers[host.lowercased()] = h }
        }
        static func unregister(host: String) {
            lock.withLock { _ = handlers.removeValue(forKey: host.lowercased()) }
        }

        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

        override func startLoading() {
            let host = request.url?.host?.lowercased() ?? ""
            let h = Self.lock.withLock { Self.handlers[host] }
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
            let (status, data) = h?(request, body) ?? (404, Data())
            let resp = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1", headerFields: nil)!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            if !data.isEmpty { client?.urlProtocol(self, didLoad: data) }
            client?.urlProtocolDidFinishLoading(self)
        }
        override func stopLoading() {}
    }

    private func makeEngine(host: String) throws -> (URL, VaultEngine, SymmetricCryptoKey, String) {
        let dir = try TempTestDirectory.make(prefix: "ov-engine")
        let db = VaultDatabase(directoryURL: dir)
        let kc = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [EngineMockURLProtocol.self]
        let engine = VaultEngine(
            database: db,
            keychain: kc,
            configuration: VaultEngine.Configuration(
                urlSessionConfiguration: cfg,
                enableAutomaticBackgroundSync: false
            )
        )
        let password = "MasterPassword123!"
        let mk = try KDF.deriveMasterKey(password: password, email: "alice@example.com", parameters: .pbkdf2(iterations: 5_000))
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        let protected = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt(Data($0), using: stretched) }
        return (dir, engine, userKey, protected.stringValue)
    }

    @Test("TOTP reprompt enforcement hides code for reprompt != 0 and requires password for totpCode()")
    func totpRepromptEnforced() async throws {
        let host = "totp-\(UUID().uuidString.lowercased()).example.com"
        let (dir, engine, userKey, protectedUserKey) = try makeEngine(host: host)
        defer {
            TempTestDirectory.remove(dir)
            userKey.erase()
        }

        let account = StoredAccount(
            id: "u-1",
            email: "alice@example.com",
            serverURL: "https://\(host)",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: protectedUserKey
        )
        try await engine.database.saveAccount(account)

        let normalDraft = PlaintextCipher(
            body: .login(PlaintextLogin(username: "a", password: "p", totp: "JBSWY3DPEHPK3PXP")),
            name: "Normal",
            reprompt: 0
        )
        let protectedDraft = PlaintextCipher(
            body: .login(PlaintextLogin(username: "b", password: "p", totp: "JBSWY3DPEHPK3PXP")),
            name: "Protected",
            reprompt: 1
        )
        let r1 = try VaultCrypto.encryptCipher(normalDraft, using: userKey)
        let r2 = try VaultCrypto.encryptCipher(protectedDraft, using: userKey)
        let c1 = CipherResponse(id: "c-normal", type: .login, name: r1.name, reprompt: 0, login: r1.login, key: r1.key, revisionDate: Date())
        let c2 = CipherResponse(id: "c-reprompt", type: .login, name: r2.name, reprompt: 1, login: r2.login, key: r2.key, revisionDate: Date())
        try await engine.database.saveVaultSync(
            ciphers: [c1, c2],
            folders: [],
            equivalentDomains: []
        )

        _ = try await engine.unlockWithPassword("MasterPassword123!")

        let sampleDate = Date(timeIntervalSince1970: 1_700_000_026) // 4s before rollover
        let list = try await engine.totpCodes(at: sampleDate)
        let normalSnap = try #require(list.first(where: { $0.cipherID == "c-normal" }))
        let protectedSnap = try #require(list.first(where: { $0.cipherID == "c-reprompt" }))
        let expectedCfg = try TOTP.parse("JBSWY3DPEHPK3PXP")
        #expect(normalSnap.code == TOTP.code(for: expectedCfg, at: sampleDate))
        #expect(normalSnap.nextCode == TOTP.code(for: expectedCfg, at: normalSnap.expirationDate))
        #expect(normalSnap.code != normalSnap.nextCode)
        #expect(protectedSnap.reprompt == 1)
        #expect(protectedSnap.code == nil)
        #expect(protectedSnap.nextCode == nil)

        await #expect(throws: VaultCoreError.repromptRequired) {
            _ = try await engine.totpCode(cipherID: "c-reprompt", at: sampleDate)
        }
        let verified = try await engine.totpCode(cipherID: "c-reprompt", at: sampleDate, repromptPassword: "MasterPassword123!")
        #expect(verified?.code == TOTP.code(for: expectedCfg, at: sampleDate))
        #expect(verified?.nextCode == TOTP.code(for: expectedCfg, at: verified!.expirationDate))
    }

    @Test("downloadAttachmentToFile preserves existing destination file when HMAC verification fails")
    func atomicAttachmentDownloadDoesNotClobberOnMACFailure() async throws {
        let host = "att-\(UUID().uuidString.lowercased()).example.com"
        let (dir, engine, userKey, protectedUserKey) = try makeEngine(host: host)
        defer {
            EngineMockURLProtocol.unregister(host: host)
            TempTestDirectory.remove(dir)
            userKey.erase()
        }

        let account = StoredAccount(
            id: "u-1",
            email: "alice@example.com",
            serverURL: "https://\(host)",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: protectedUserKey
        )
        try await engine.database.saveAccount(account)
        try await engine.keychain.setRefreshToken("ref-1")

        let attKey = try SymmetricCryptoKey.random()
        defer { attKey.erase() }
        let wrappedAttKey = try attKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt(Data($0), using: userKey) }
        let encFileName = try SymmetricCrypto.encrypt("secret.txt", using: userKey)
        let cipher = CipherResponse(
            id: "c-att",
            type: .secureNote,
            name: try SymmetricCrypto.encrypt("Note", using: userKey),
            secureNote: SecureNoteModel(),
            attachments: [AttachmentModel(id: "a-1", url: "https://\(host)/files/a-1", fileName: encFileName, key: wrappedAttKey)],
            revisionDate: Date()
        )
        try await engine.database.upsertCipher(cipher)

        EngineMockURLProtocol.register(host: host) { req, _ in
            if req.url?.path.contains("/connect/token") == true {
                return (200, Data(#"{"access_token":"tok","expires_in":3600,"token_type":"Bearer"}"#.utf8))
            }
            if req.url?.path.contains("/attachment/a-1") == true {
                let meta = AttachmentModel(id: "a-1", url: "https://\(host)/files/a-1", fileName: encFileName, key: wrappedAttKey)
                return (200, (try? BitwardenJSON.encoder().encode(meta)) ?? Data())
            }
            if req.url?.path == "/files/a-1" {
                // Corrupt payload (invalid MAC)
                return (200, Data([0x02] + Array(repeating: UInt8(0xAA), count: 80)))
            }
            return (404, Data())
        }

        _ = try await engine.unlockWithPassword("MasterPassword123!")

        let dest = dir.appendingPathComponent("important-existing.txt")
        try Data("DO NOT DESTROY".utf8).write(to: dest)

        await #expect(throws: Error.self) {
            _ = try await engine.downloadAttachmentToFile(cipherID: "c-att", attachmentID: "a-1", destinationURL: dest)
        }
        #expect(try String(contentsOf: dest, encoding: .utf8) == "DO NOT DESTROY")
    }
}
