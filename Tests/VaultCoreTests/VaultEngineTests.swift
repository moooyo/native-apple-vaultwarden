import Compression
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

    @Test("matchingLoginItems matches exact host, registrable domain, and equivalent domains while prioritizing TOTP and excluding non-logins")
    func matchingLoginItemsForActiveWebsite() async throws {
        let host = "match-\(UUID().uuidString.lowercased()).example.com"
        let (dir, engine, userKey, protectedUserKey) = try makeEngine(host: host)
        defer {
            EngineMockURLProtocol.unregister(host: host)
            TempTestDirectory.remove(dir)
            userKey.erase()
        }

        let account = StoredAccount(
            id: "u-match",
            email: "alice@example.com",
            serverURL: "https://\(host)",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: protectedUserKey
        )
        try await engine.database.saveAccount(account)

        func makeLogin(
            id: String,
            name: String,
            uri: String,
            match: UriMatchType? = nil,
            totp: String? = nil,
            favorite: Bool = false,
            archivedDate: Date? = nil
        ) throws -> CipherResponse {
            let draft = PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: "user-\(id)",
                    password: "secret-\(id)",
                    totp: totp,
                    uris: [PlaintextUri(uri: uri, match: match)]
                )),
                name: name,
                favorite: favorite
            )
            let req = try VaultCrypto.encryptCipher(draft, using: userKey)
            return CipherResponse(
                id: id,
                type: .login,
                name: req.name,
                favorite: favorite,
                login: req.login,
                key: req.key,
                revisionDate: Date(),
                archivedDate: archivedDate
            )
        }

        let exactNoTOTP = try makeLogin(id: "exact-no-totp", name: "App Exact", uri: "https://app.github.com/login")
        let exactWithTOTP = try makeLogin(id: "exact-totp", name: "App Exact TOTP", uri: "https://app.github.com", totp: "JBSWY3DPEHPK3PXP")
        let regWithTOTP = try makeLogin(id: "reg-totp", name: "GitHub Root TOTP", uri: "https://github.com", totp: "GEZDGNBVGY3TQOJQ")
        let neverMatch = try makeLogin(id: "never-match", name: "Ignored GitHub", uri: "https://app.github.com", match: .never, totp: "JBSWY3DPEHPK3PXP")
        let archivedMatch = try makeLogin(id: "archived-match", name: "Archived GitHub", uri: "https://app.github.com", totp: "JBSWY3DPEHPK3PXP", archivedDate: Date())
        let equivApple = try makeLogin(id: "apple-equiv", name: "Apple Account", uri: "https://apple.com", totp: "JBSWY3DPEHPK3PXP")

        let sshDraft = PlaintextCipher(
            body: .sshKey(PlaintextSshKey(privateKey: "priv", publicKey: "ssh-ed25519 AAAA", keyFingerprint: "SHA256:abc")),
            name: "github.com SSH"
        )
        let sshReq = try VaultCrypto.encryptCipher(sshDraft, using: userKey)
        let sshCipher = CipherResponse(id: "ssh-1", type: .sshKey, name: sshReq.name, sshKey: sshReq.sshKey, key: sshReq.key, revisionDate: Date())

        try await engine.database.saveVaultSync(
            ciphers: [exactNoTOTP, exactWithTOTP, regWithTOTP, neverMatch, archivedMatch, equivApple, sshCipher],
            folders: [],
            equivalentDomains: [["apple.com", "icloud.com"]]
        )

        _ = try await engine.unlockWithPassword("MasterPassword123!")

        let ghMatches = await engine.matchingLoginItems(forURL: "https://app.github.com/sessions/two-factor")
        #expect(ghMatches.map(\.id) == ["exact-totp", "reg-totp", "exact-no-totp"])

        let icloudMatches = await engine.matchingLoginItems(forURL: "https://www.icloud.com/mail")
        #expect(icloudMatches.map(\.id) == ["apple-equiv"])

        // Non-web schemes must never match.
        #expect(await engine.matchingLoginItems(forURL: "chrome://settings").isEmpty)
        #expect(await engine.matchingLoginItems(forURL: "about:blank").isEmpty)
        #expect(await engine.matchingLoginItems(forURL: "file:///tmp/test.html").isEmpty)
        #expect(await engine.matchingLoginItems(forURL: "iosapp://com.github.app").isEmpty)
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

    @Test("EquivalentDomainMatcher preserves all groups when domains overlap")
    func overlappingEquivalentDomainGroups() {
        let matcher = EquivalentDomainMatcher(groups: [
            ["apple.com", "icloud.com"],
            ["apple.com", "me.com"],
        ])
        #expect(matcher.areEquivalent("apple.com", "icloud.com"))
        #expect(matcher.areEquivalent("apple.com", "me.com"))
        #expect(!matcher.areEquivalent("icloud.com", "me.com"))
    }

    @Test("1PUX ZIP extractor streams high-ratio deflate with uncompSize=0 and handles non-zero Data slices")
    func onePasswordZipHighRatioAndSlice() throws {
        // Highly compressible JSON payload (~25:1 compression ratio) with uncompSize == 0 in central directory
        let repeated = String(repeating: "{\"accounts\":[]}\n", count: 6000)
        let original = Data(repeated.utf8)
        var deflated = Data(count: original.count)
        let compLen: Int = original.withUnsafeBytes { src in
            deflated.withUnsafeMutableBytes { dst in
                compression_encode_buffer(
                    dst.baseAddress!.assumingMemoryBound(to: UInt8.self), original.count,
                    src.baseAddress!.assumingMemoryBound(to: UInt8.self), original.count,
                    nil, COMPRESSION_ZLIB
                )
            }
        }
        #expect(compLen > 0 && compLen * 10 < original.count)
        deflated.count = compLen

        let name = Data("export.data".utf8)
        var zip = Data()
        func appendLE16(_ v: UInt16) { zip.append(UInt8(v & 0xFF)); zip.append(UInt8(v >> 8)) }
        func appendLE32(_ v: UInt32) {
            zip.append(UInt8(v & 0xFF)); zip.append(UInt8((v >> 8) & 0xFF))
            zip.append(UInt8((v >> 16) & 0xFF)); zip.append(UInt8((v >> 24) & 0xFF))
        }
        // Local file header
        appendLE32(0x04034B50); appendLE16(20); appendLE16(0); appendLE16(8)
        appendLE16(0); appendLE16(0); appendLE32(0)
        appendLE32(UInt32(deflated.count)); appendLE32(0) // uncompSize = 0
        appendLE16(UInt16(name.count)); appendLE16(0)
        zip.append(name); zip.append(deflated)
        let cdOffset = UInt32(zip.count)
        // Central directory header
        appendLE32(0x02014B50); appendLE16(20); appendLE16(20); appendLE16(0); appendLE16(8)
        appendLE16(0); appendLE16(0); appendLE32(0)
        appendLE32(UInt32(deflated.count)); appendLE32(0) // uncompSize = 0
        appendLE16(UInt16(name.count)); appendLE16(0); appendLE16(0)
        appendLE16(0); appendLE16(0); appendLE32(0); appendLE32(0)
        zip.append(name)
        let cdSize = UInt32(zip.count) - cdOffset
        // EOCD
        appendLE32(0x06054B50); appendLE16(0); appendLE16(0)
        appendLE16(1); appendLE16(1); appendLE32(cdSize); appendLE32(cdOffset); appendLE16(0)

        // Wrap in a prefix-padded Data slice (startIndex != 0)
        var padded = Data([0xDE, 0xAD, 0xBE, 0xEF])
        padded.append(zip)
        let slice = padded.dropFirst(4)
        #expect(slice.startIndex == 4)
        #expect(VaultEngine.looksLikeZipArchive(slice))
        let extracted = try VaultEngine.extractOnePasswordExportData(fromZip: slice)
        #expect(extracted == original)
    }

    @Test("1PUX ZIP extractor verifies CRC-32, EOCD comment bounds, prefers root export.data, and blocks traversal")
    func onePasswordZipHardeningChecks() throws {
        func buildZip(entries: [(name: String, data: Data, crcOverride: UInt32?)], trailingGarbage: Data = Data()) -> Data {
            var zip = Data()
            func appendLE16(_ v: UInt16) { zip.append(UInt8(v & 0xFF)); zip.append(UInt8(v >> 8)) }
            func appendLE32(_ v: UInt32) {
                zip.append(UInt8(v & 0xFF)); zip.append(UInt8((v >> 8) & 0xFF))
                zip.append(UInt8((v >> 16) & 0xFF)); zip.append(UInt8((v >> 24) & 0xFF))
            }
            var locals: [(name: Data, crc: UInt32, size: UInt32, offset: UInt32)] = []
            for entry in entries {
                let nameBytes = Data(entry.name.utf8)
                let crc = entry.crcOverride ?? VaultEngine.ieeeCRC32(entry.data)
                let offset = UInt32(zip.count)
                appendLE32(0x04034B50); appendLE16(20); appendLE16(0); appendLE16(0)
                appendLE16(0); appendLE16(0); appendLE32(crc)
                appendLE32(UInt32(entry.data.count)); appendLE32(UInt32(entry.data.count))
                appendLE16(UInt16(nameBytes.count)); appendLE16(0)
                zip.append(nameBytes); zip.append(entry.data)
                locals.append((nameBytes, crc, UInt32(entry.data.count), offset))
            }
            let cdOffset = UInt32(zip.count)
            for item in locals {
                appendLE32(0x02014B50); appendLE16(20); appendLE16(20); appendLE16(0); appendLE16(0)
                appendLE16(0); appendLE16(0); appendLE32(item.crc)
                appendLE32(item.size); appendLE32(item.size)
                appendLE16(UInt16(item.name.count)); appendLE16(0); appendLE16(0)
                appendLE16(0); appendLE16(0); appendLE32(0); appendLE32(item.offset)
                zip.append(item.name)
            }
            let cdSize = UInt32(zip.count) - cdOffset
            appendLE32(0x06054B50); appendLE16(0); appendLE16(0)
            appendLE16(UInt16(locals.count)); appendLE16(UInt16(locals.count))
            appendLE32(cdSize); appendLE32(cdOffset); appendLE16(0)
            zip.append(trailingGarbage)
            return zip
        }

        let realData = Data(#"{"accounts":["real"]}"#.utf8)
        let fakeData = Data(#"{"accounts":["evil"]}"#.utf8)

        // 1. Prefers exact root `export.data` even when an earlier nested attachment matches `*/export.data`.
        let shadowedZip = buildZip(entries: [
            (name: "files/att/export.data", data: fakeData, crcOverride: nil),
            (name: "export.data", data: realData, crcOverride: nil),
        ])
        #expect(try VaultEngine.extractOnePasswordExportData(fromZip: shadowedZip) == realData)

        // 2. Rejects CRC-32 mismatch.
        let badCRCZip = buildZip(entries: [
            (name: "export.data", data: realData, crcOverride: 0xDEAD_BEEF),
        ])
        #expect(throws: VaultImportError.self) {
            _ = try VaultEngine.extractOnePasswordExportData(fromZip: badCRCZip)
        }

        // 3. Rejects EOCD with unannounced trailing bytes (commentLen mismatch).
        let trailingZip = buildZip(
            entries: [(name: "export.data", data: realData, crcOverride: nil)],
            trailingGarbage: Data([0x01, 0x02, 0x03])
        )
        #expect(throws: VaultImportError.self) {
            _ = try VaultEngine.extractOnePasswordExportData(fromZip: trailingZip)
        }

        // 4. Rejects path traversal and deeply nested attachment paths when no root export.data exists.
        let traversalZip = buildZip(entries: [
            (name: "../export.data", data: fakeData, crcOverride: nil),
            (name: "files/nested/export.data", data: fakeData, crcOverride: nil),
        ])
        #expect(throws: VaultImportError.self) {
            _ = try VaultEngine.extractOnePasswordExportData(fromZip: traversalZip)
        }
    }

    @Test("signIn isolates remembered 2FA device tokens across servers/accounts and invalidates biometrics on UserKey rotation")
    func signInRememberedTokenIsolationAndUserKeyRotation() async throws {
        let hostA = "srv-a-\(UUID().uuidString.lowercased()).example.com"
        let hostB = "srv-b-\(UUID().uuidString.lowercased()).example.com"
        let (dir, engine, userKey1, protectedKey1) = try makeEngine(host: hostA)
        let userKey2 = try SymmetricCryptoKey.random()
        defer {
            EngineMockURLProtocol.unregister(host: hostA)
            EngineMockURLProtocol.unregister(host: hostB)
            TempTestDirectory.remove(dir)
            userKey1.erase()
            userKey2.erase()
        }

        let password = "MasterPassword123!"
        let mk = try KDF.deriveMasterKey(password: password, email: "alice@example.com", parameters: .pbkdf2(iterations: 5_000))
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let protectedKey2 = try userKey2.withLiveCombinedBytes { try SymmetricCrypto.encrypt(Data($0), using: stretched) }.stringValue

        let seedAccount = StoredAccount(
            id: "u-1",
            email: "alice@example.com",
            serverURL: "https://\(hostA)",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: protectedKey1,
            biometricUnlockEnabled: true
        )
        try await engine.database.saveAccount(seedAccount)
        try await engine.keychain.enableBiometricUnlock(userKey: userKey1)
        try await engine.keychain.setRememberedDevice("secret-2fa-token-hostA")

        let captureLock = NSLock()
        nonisolated(unsafe) var hostBSawRememberedToken = false
        nonisolated(unsafe) var hostASawRememberedToken = false

        EngineMockURLProtocol.register(host: hostB) { req, body in
            if req.url?.path.contains("/accounts/prelogin") == true {
                return (200, Data(#"{"kdf":0,"kdfIterations":5000}"#.utf8))
            }
            if req.url?.path.contains("/connect/token") == true {
                let bodyStr = String(data: body, encoding: .utf8) ?? ""
                if bodyStr.contains("secret-2fa-token-hostA") {
                    captureLock.withLock { hostBSawRememberedToken = true }
                }
                return (400, Data(#"{"TwoFactorProviders":[0]}"#.utf8))
            }
            return (404, Data())
        }

        // 1. Attempting signIn to a DIFFERENT server (hostB) must NOT send hostA's remembered 2FA token!
        await #expect(throws: VaultCoreError.self) {
            _ = try await engine.signIn(serverURL: "https://\(hostB)", email: "alice@example.com", password: password)
        }
        #expect(captureLock.withLock { hostBSawRememberedToken } == false)
        // And hostA's remembered token must NOT have been wiped by hostB's 2FA challenge!
        #expect(try await engine.keychain.rememberedDevice() == "secret-2fa-token-hostA")

        // 2. Same-user re-sign-in to hostA DOES send hostA's remembered token, and rotating `protectedUserKey`
        // disables biometric unlock so the stale SE-wrapped key is purged!
        EngineMockURLProtocol.register(host: hostA) { req, body in
            if req.url?.path.contains("/accounts/prelogin") == true {
                return (200, Data(#"{"kdf":0,"kdfIterations":5000}"#.utf8))
            }
            if req.url?.path.contains("/connect/token") == true {
                let bodyStr = String(data: body, encoding: .utf8) ?? ""
                if bodyStr.contains("secret-2fa-token-hostA") {
                    captureLock.withLock { hostASawRememberedToken = true }
                }
                let json = """
                {"access_token":"tok-rot","expires_in":3600,"token_type":"Bearer","refresh_token":"ref-rot","Key":"\(protectedKey2)"}
                """
                return (200, Data(json.utf8))
            }
            if req.url?.path.contains("/accounts/profile") == true {
                let json = """
                {"id":"u-1","email":"alice@example.com","name":"Alice","key":"\(protectedKey2)"}
                """
                return (200, Data(json.utf8))
            }
            return (404, Data())
        }

        let signedIn = try await engine.signIn(serverURL: "https://\(hostA)", email: "alice@example.com", password: password)
        #expect(captureLock.withLock { hostASawRememberedToken } == true)
        #expect(signedIn.biometricUnlockEnabled == false)
        #expect(await engine.isBiometricUnlockAvailable() == false)
        #expect(await engine.keychain.isBiometricUnlockEnabled() == false)
    }

    @Test("unlockWithBiometrics guards disableBiometricUnlock and account mutation against epoch change or cancellation")
    func unlockWithBiometricsEpochGuardOnInvalidation() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-bio-epoch")
        defer { TempTestDirectory.remove(dir) }
        let db = VaultDatabase(directoryURL: dir)
        let se = InMemorySecureEnclaveKeyStore()
        let kc = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: se
        )
        let engine = VaultEngine(
            database: db,
            keychain: kc,
            configuration: VaultEngine.Configuration(enableAutomaticBackgroundSync: false)
        )

        let password = "MasterPassword123!"
        let mk = try KDF.deriveMasterKey(password: password, email: "alice@example.com", parameters: .pbkdf2(iterations: 5_000))
        defer { mk.erase() }
        let stretched = try KeyStretch.stretchMasterKey(mk)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

        try await db.saveAccount(StoredAccount(
            id: "u-bio",
            email: "alice@example.com",
            serverURL: "https://bio.test.example",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: protectedKey.stringValue,
            biometricUnlockEnabled: true
        ))
        try await kc.enableBiometricUnlock(userKey: userKey)

        // While biometric unwrap is in flight, unlock with password (advancing epoch) AND have unwrap fail with .biometricInvalidated.
        se.injectNextUnwrapError(.biometricInvalidated)
        se.setNextUnwrapHook {
            _ = try? await engine.unlockWithPassword(password)
        }

        await #expect(throws: VaultCoreError.cancelled) {
            _ = try await engine.unlockWithBiometrics()
        }
        // Stale biometric attempt must NOT have disabled biometric unlock or cleared the SE key.
        #expect(await kc.isBiometricUnlockEnabled() == true)
        #expect((try await db.loadAccount())?.biometricUnlockEnabled == true)
    }

    @Test("bulkSoftDeleteCiphers and bulkDeleteCiphersPermanently skip SQLite writes after concurrent signOut")
    func bulkDeletePreDBEpochGuard() async throws {
        // 1. bulkSoftDeleteCiphers racing with signOut() mid-batch must NOT write Account A's cipher back to SQLite.
        do {
            let host = "bulk-soft-\(UUID().uuidString.prefix(8).lowercased()).test.example"
            let (dir, engine, userKey, password) = try makeEngine(host: host)
            defer { TempTestDirectory.remove(dir); userKey.erase(); EngineMockURLProtocol.unregister(host: host) }

            let mk = try KDF.deriveMasterKey(password: password, email: "alice@example.com", parameters: .pbkdf2(iterations: 5_000))
            defer { mk.erase() }
            let stretched = try KeyStretch.stretchMasterKey(mk)
            defer { stretched.erase() }
            let protectedKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

            try await engine.database.saveAccount(StoredAccount(
                id: "u-bulk-1",
                email: "alice@example.com",
                serverURL: "https://\(host)",
                kdfConfig: .pbkdf2(iterations: 5_000),
                protectedUserKey: protectedKey.stringValue
            ))
            try await engine.keychain.setRefreshToken("ref-1")

            let enc1 = try VaultCrypto.encryptCipher(PlaintextCipher(body: .secureNote(.init()), name: "Note 1"), using: userKey)
            let enc2 = try VaultCrypto.encryptCipher(PlaintextCipher(body: .secureNote(.init()), name: "Note 2"), using: userKey)
            _ = try await engine.database.upsertCiphers([
                CipherResponse(id: "c1", type: .secureNote, name: enc1.name, secureNote: enc1.secureNote, key: enc1.key, revisionDate: Date()),
                CipherResponse(id: "c2", type: .secureNote, name: enc2.name, secureNote: enc2.secureNote, key: enc2.key, revisionDate: Date()),
            ])

            let (hitSecondStream, hitSecondCont) = AsyncStream.makeStream(of: Void.self)
            let allowSecondReturn = DispatchSemaphore(value: 0)
            EngineMockURLProtocol.register(host: host) { req, _ in
                if req.url?.path.contains("/connect/token") == true {
                    return (200, Data(#"{"access_token":"at-1","expires_in":3600,"token_type":"Bearer"}"#.utf8))
                }
                if req.httpMethod == "PUT", req.url?.path.hasSuffix("/ciphers/c1/delete") == true {
                    return (200, Data())
                }
                if req.httpMethod == "PUT", req.url?.path.hasSuffix("/ciphers/c2/delete") == true {
                    hitSecondCont.yield()
                    hitSecondCont.finish()
                    _ = allowSecondReturn.wait(timeout: .now() + .seconds(5))
                    return (200, Data())
                }
                return (404, Data())
            }

            _ = try await engine.unlockWithPassword(password)
            let bulkTask = Task {
                try await engine.bulkSoftDeleteCiphers(ids: ["c1", "c2"])
            }
            var hitIter = hitSecondStream.makeAsyncIterator()
            _ = await hitIter.next()
            await engine.signOut()
            allowSecondReturn.signal()

            await #expect(throws: VaultCoreError.self) {
                try await bulkTask.value
            }
            // SQLite must NOT contain resurrected cipher `c1` after signOut() wiped the DB!
            #expect(try await engine.database.cipher(id: "c1") == nil)
            #expect(try await engine.database.cipher(id: "c2") == nil)
        }

        // 2. bulkDeleteCiphersPermanently racing with lock() mid-batch must NOT delete rows after epoch changed.
        do {
            let host = "bulk-perm-\(UUID().uuidString.prefix(8).lowercased()).test.example"
            let (dir, engine, userKey, password) = try makeEngine(host: host)
            defer { TempTestDirectory.remove(dir); userKey.erase(); EngineMockURLProtocol.unregister(host: host) }

            let mk = try KDF.deriveMasterKey(password: password, email: "alice@example.com", parameters: .pbkdf2(iterations: 5_000))
            defer { mk.erase() }
            let stretched = try KeyStretch.stretchMasterKey(mk)
            defer { stretched.erase() }
            let protectedKey = try userKey.withLiveCombinedBytes { try SymmetricCrypto.encrypt($0, using: stretched) }

            try await engine.database.saveAccount(StoredAccount(
                id: "u-bulk-2",
                email: "alice@example.com",
                serverURL: "https://\(host)",
                kdfConfig: .pbkdf2(iterations: 5_000),
                protectedUserKey: protectedKey.stringValue
            ))
            try await engine.keychain.setRefreshToken("ref-2")

            let enc1 = try VaultCrypto.encryptCipher(PlaintextCipher(body: .secureNote(.init()), name: "Note 1"), using: userKey)
            let enc2 = try VaultCrypto.encryptCipher(PlaintextCipher(body: .secureNote(.init()), name: "Note 2"), using: userKey)
            _ = try await engine.database.upsertCiphers([
                CipherResponse(id: "p1", type: .secureNote, name: enc1.name, secureNote: enc1.secureNote, key: enc1.key, revisionDate: Date()),
                CipherResponse(id: "p2", type: .secureNote, name: enc2.name, secureNote: enc2.secureNote, key: enc2.key, revisionDate: Date()),
            ])

            let (hitSecondStream, hitSecondCont) = AsyncStream.makeStream(of: Void.self)
            let allowSecondReturn = DispatchSemaphore(value: 0)
            EngineMockURLProtocol.register(host: host) { req, _ in
                if req.url?.path.contains("/connect/token") == true {
                    return (200, Data(#"{"access_token":"at-2","expires_in":3600,"token_type":"Bearer"}"#.utf8))
                }
                if req.httpMethod == "DELETE", req.url?.path.hasSuffix("/ciphers/p1") == true {
                    return (200, Data())
                }
                if req.httpMethod == "DELETE", req.url?.path.hasSuffix("/ciphers/p2") == true {
                    hitSecondCont.yield()
                    hitSecondCont.finish()
                    _ = allowSecondReturn.wait(timeout: .now() + .seconds(5))
                    return (200, Data())
                }
                return (404, Data())
            }

            _ = try await engine.unlockWithPassword(password)
            let bulkTask = Task {
                try await engine.bulkDeleteCiphersPermanently(ids: ["p1", "p2"])
            }
            var hitIter = hitSecondStream.makeAsyncIterator()
            _ = await hitIter.next()
            await engine.lock()
            allowSecondReturn.signal()

            await #expect(throws: VaultCoreError.self) {
                try await bulkTask.value
            }
            // Because lock() changed epoch before post-loop DB mutation, `p1` was not deleted from local DB post-lock.
            #expect(try await engine.database.cipher(id: "p1") != nil)
        }
    }
}
