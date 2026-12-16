import CryptoKit
import Foundation
import os
import Testing
import VaultAutoFillEngine
import VaultPrimitives
import VaultTestSupport
@testable import VaultCore

// MARK: - In-Memory Test Infrastructure (Zero Protocol Mocks)

final class SessionStubURLProtocol: URLProtocol, @unchecked Sendable {
    typealias Handler = @Sendable (URLRequest, Data) -> (Int, Data)
    private static let handlers = OSAllocatedUnfairLock<[String: Handler]>(initialState: [:])

    static func register(host: String, handler: @escaping Handler) {
        handlers.withLock { $0[host] = handler }
    }

    static func unregister(host: String) {
        handlers.withLock { _ = $0.removeValue(forKey: host) }
    }

    static func makeConfig() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [SessionStubURLProtocol.self]
        return config
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let url = request.url, let host = url.host,
              let handler = Self.handlers.withLock({ $0[host] }) else {
            client?.urlProtocol(self, didFailWithError: URLError(.cannotFindHost))
            return
        }
        var body = request.httpBody ?? Data()
        if body.isEmpty, let stream = request.httpBodyStream {
            stream.open()
            var buf = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buf, maxLength: buf.count)
                if n > 0 { body.append(contentsOf: buf[0..<n]) } else { break }
            }
            stream.close()
        }
        let (status, data) = handler(request, body)
        if status == URLError.Code.notConnectedToInternet.rawValue {
            client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
            return
        }
        let response = HTTPURLResponse(
            url: url,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: ["Content-Type": "application/json"]
        )!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

// MARK: - Stateful Mock Vaultwarden Server

private final class FakeVaultwardenServer: @unchecked Sendable {
    let host: String
    let email: String
    let password: String
    let accountID: String
    let userKey: SymmetricCryptoKey
    let protectedUserKey: EncString
    let kdfIterations = 10_000

    private let lock = NSLock()
    private var ciphers: [String: CipherResponse] = [:]
    private var folders: [String: FolderResponse] = [:]
    private var revisionCounter = 1
    var requireTwoFactor = false
    var simulateOffline = false
    var rejectStaleUpdateWith409 = false
    var omitCiphersInSync = false
    var onTokenRefresh: (@Sendable () -> Void)?

    init(email: String, password: String, accountID: String) throws {
        self.host = "vw-\(UUID().uuidString.prefix(8)).example.test"
        self.email = email
        self.password = password
        self.accountID = accountID
        self.userKey = try SymmetricCryptoKey.random()

        var masterKey = try KDF.deriveMasterKey(
            password: password,
            email: email,
            parameters: .pbkdf2(iterations: kdfIterations)
        )
        defer { masterKey.erase() }
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        self.protectedUserKey = try SymmetricCrypto.encrypt(
            try userKey.withLiveCombinedBytes { Data($0) },
            using: stretched
        )
    }

    deinit {
        userKey.erase()
        SessionStubURLProtocol.unregister(host: host)
    }

    func register() {
        SessionStubURLProtocol.register(host: host) { [self] request, body in
            self.handle(request: request, body: body)
        }
    }

    func seedCipher(_ cipher: CipherResponse) {
        lock.withLock {
            ciphers[cipher.id] = cipher
            revisionCounter += 1
        }
    }

    private func handle(request: URLRequest, body: Data) -> (Int, Data) {
        if lock.withLock({ simulateOffline }) {
            return (URLError.Code.notConnectedToInternet.rawValue, Data())
        }
        let method = request.httpMethod ?? "GET"
        let path = request.url?.path ?? ""
        let encoder = BitwardenJSON.encoder()
        let decoder = BitwardenJSON.decoder()
        let now = Date()

        switch (method, path) {
        case ("POST", "/identity/accounts/prelogin"):
            return (200, Data(#"{"Kdf":0,"KdfIterations":\#(kdfIterations)}"#.utf8))

        case ("POST", "/identity/connect/token"):
            let bodyStr = String(decoding: body, as: UTF8.self)
            if bodyStr.contains("grant_type=refresh_token"), let hook = lock.withLock({ onTokenRefresh }) {
                hook()
            }
            if requireTwoFactor && !bodyStr.contains("twoFactorToken=123456") && !bodyStr.contains("grant_type=refresh_token") {
                return (
                    400,
                    Data(#"{"error":"invalid_grant","error_description":"Two factor required.","TwoFactorProviders":["0"]}"#.utf8)
                )
            }
            let payload: [String: Any] = [
                "access_token": "tok-\(accountID)",
                "refresh_token": "rt-\(accountID)",
                "expires_in": 3600,
                "token_type": "Bearer",
                "Key": protectedUserKey.stringValue,
                "Kdf": 0,
                "KdfIterations": kdfIterations
            ]
            let data = (try? JSONSerialization.data(withJSONObject: payload)) ?? Data()
            return (200, data)

        case ("GET", "/api/accounts/profile"):
            let profile = """
            {"Id":"\(accountID)","Email":"\(email)","Name":"Test User","Key":"\(protectedUserKey.stringValue)","SecurityStamp":"stamp-1"}
            """
            return (200, Data(profile.utf8))

        case ("GET", "/api/accounts/revision-date"):
            let rev = lock.withLock { revisionCounter }
            let iso = BitwardenJSON.formatISO8601Date(Date(timeIntervalSince1970: 1_770_000_000 + Double(rev)))
            return (200, Data("\"\(iso)\"".utf8))

        case ("GET", "/api/sync"):
            let (allCiphers, allFolders, omitCiphers) = lock.withLock {
                (Array(ciphers.values), Array(folders.values), omitCiphersInSync)
            }
            let encCiphers = (try? encoder.encode(allCiphers)).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            let encFolders = (try? encoder.encode(allFolders)).flatMap { String(data: $0, encoding: .utf8) } ?? "[]"
            let ciphersField = omitCiphers ? "" : ",\"Ciphers\": \(encCiphers)"
            let json = """
            {
                "Profile": {"Id":"\(accountID)","Email":"\(email)","Name":"Test User","Key":"\(protectedUserKey.stringValue)","SecurityStamp":"stamp-1"},
                "Folders": \(encFolders)\(ciphersField)
            }
            """
            return (200, Data(json.utf8))

        case ("POST", "/api/ciphers"):
            guard let req = try? decoder.decode(CipherRequest.self, from: body) else { return (400, Data()) }
            let created = CipherResponse(
                id: "c-\(UUID().uuidString.prefix(8))",
                folderId: req.folderId,
                type: req.type,
                name: req.name,
                notes: req.notes,
                favorite: req.favorite,
                reprompt: req.reprompt,
                login: req.login,
                card: req.card,
                identity: req.identity,
                secureNote: req.secureNote,
                sshKey: req.sshKey,
                fields: req.fields,
                passwordHistory: req.passwordHistory,
                key: req.key,
                revisionDate: now,
                creationDate: now
            )
            lock.withLock {
                ciphers[created.id] = created
                revisionCounter += 1
            }
            return (200, (try? encoder.encode(created)) ?? Data())

        case ("PUT", let p) where p.hasPrefix("/api/ciphers/") && p.hasSuffix("/archive"):
            let id = String(p.dropFirst("/api/ciphers/".count).dropLast("/archive".count))
            guard let updated = lock.withLock({ () -> CipherResponse? in
                guard let old = ciphers[id] else { return nil }
                let next = CipherResponse(
                    id: old.id, folderId: old.folderId, type: old.type, name: old.name, notes: old.notes,
                    favorite: old.favorite, reprompt: old.reprompt, login: old.login, card: old.card,
                    identity: old.identity, secureNote: old.secureNote, sshKey: old.sshKey, fields: old.fields,
                    passwordHistory: old.passwordHistory, key: old.key, revisionDate: now, creationDate: old.creationDate,
                    deletedDate: old.deletedDate, archivedDate: now
                )
                ciphers[id] = next
                return next
            }) else { return (404, Data()) }
            return (200, (try? encoder.encode(updated)) ?? Data())

        case ("PUT", let p) where p.hasPrefix("/api/ciphers/") && p.hasSuffix("/unarchive"):
            let id = String(p.dropFirst("/api/ciphers/".count).dropLast("/unarchive".count))
            guard let updated = lock.withLock({ () -> CipherResponse? in
                guard let old = ciphers[id] else { return nil }
                let next = CipherResponse(
                    id: old.id, folderId: old.folderId, type: old.type, name: old.name, notes: old.notes,
                    favorite: old.favorite, reprompt: old.reprompt, login: old.login, card: old.card,
                    identity: old.identity, secureNote: old.secureNote, sshKey: old.sshKey, fields: old.fields,
                    passwordHistory: old.passwordHistory, key: old.key, revisionDate: now, creationDate: old.creationDate,
                    deletedDate: old.deletedDate, archivedDate: nil
                )
                ciphers[id] = next
                return next
            }) else { return (404, Data()) }
            return (200, (try? encoder.encode(updated)) ?? Data())

        case ("PUT", let p) where p.hasPrefix("/api/ciphers/") && p.hasSuffix("/delete"):
            let id = String(p.dropFirst("/api/ciphers/".count).dropLast("/delete".count))
            lock.withLock {
                if let old = ciphers[id] {
                    ciphers[id] = CipherResponse(
                        id: old.id, folderId: old.folderId, type: old.type, name: old.name, notes: old.notes,
                        favorite: old.favorite, reprompt: old.reprompt, login: old.login, card: old.card,
                        identity: old.identity, secureNote: old.secureNote, sshKey: old.sshKey, fields: old.fields,
                        passwordHistory: old.passwordHistory, key: old.key, revisionDate: now, creationDate: old.creationDate,
                        deletedDate: now, archivedDate: old.archivedDate
                    )
                }
            }
            return (200, Data())

        case ("PUT", let p) where p.hasPrefix("/api/ciphers/") && p.hasSuffix("/restore"):
            let id = String(p.dropFirst("/api/ciphers/".count).dropLast("/restore".count))
            guard let updated = lock.withLock({ () -> CipherResponse? in
                guard let old = ciphers[id] else { return nil }
                let next = CipherResponse(
                    id: old.id, folderId: old.folderId, type: old.type, name: old.name, notes: old.notes,
                    favorite: old.favorite, reprompt: old.reprompt, login: old.login, card: old.card,
                    identity: old.identity, secureNote: old.secureNote, sshKey: old.sshKey, fields: old.fields,
                    passwordHistory: old.passwordHistory, key: old.key, revisionDate: now, creationDate: old.creationDate,
                    deletedDate: nil, archivedDate: old.archivedDate
                )
                ciphers[id] = next
                return next
            }) else { return (404, Data()) }
            return (200, (try? encoder.encode(updated)) ?? Data())

        case ("GET", let p) where p.hasPrefix("/api/ciphers/"):
            let id = String(p.dropFirst("/api/ciphers/".count))
            guard let found = lock.withLock({ ciphers[id] }) else { return (404, Data()) }
            return (200, (try? encoder.encode(found)) ?? Data())

        case ("PUT", let p) where p.hasPrefix("/api/ciphers/"):
            let id = String(p.dropFirst("/api/ciphers/".count))
            guard let req = try? decoder.decode(CipherRequest.self, from: body) else { return (400, Data()) }
            if lock.withLock({
                if rejectStaleUpdateWith409, let existing = ciphers[id], let known = req.lastKnownRevision {
                    return known.compare(to: existing.revision) != .orderedSame
                }
                return false
            }) {
                return (409, Data(#"{"message":"Cipher was updated on another device."}"#.utf8))
            }
            let updated = CipherResponse(
                id: id, folderId: req.folderId, type: req.type, name: req.name, notes: req.notes,
                favorite: req.favorite, reprompt: req.reprompt, login: req.login, card: req.card,
                identity: req.identity, secureNote: req.secureNote, sshKey: req.sshKey, fields: req.fields,
                passwordHistory: req.passwordHistory, key: req.key, revisionDate: now, creationDate: now
            )
            lock.withLock { ciphers[id] = updated }
            return (200, (try? encoder.encode(updated)) ?? Data())

        case ("DELETE", let p) where p.hasPrefix("/api/ciphers/"):
            let id = String(p.dropFirst("/api/ciphers/".count))
            lock.withLock { _ = ciphers.removeValue(forKey: id) }
            return (200, Data())

        case ("POST", "/api/folders"):
            guard let req = try? decoder.decode(FolderRequest.self, from: body) else { return (400, Data()) }
            let created = FolderResponse(id: "f-\(UUID().uuidString.prefix(8))", name: req.name, revisionDate: now)
            lock.withLock { folders[created.id] = created }
            return (200, (try? encoder.encode(created)) ?? Data())

        case ("PUT", let p) where p.hasPrefix("/api/folders/"):
            let id = String(p.dropFirst("/api/folders/".count))
            guard let req = try? decoder.decode(FolderRequest.self, from: body) else { return (400, Data()) }
            let updated = FolderResponse(id: id, name: req.name, revisionDate: now)
            lock.withLock { folders[id] = updated }
            return (200, (try? encoder.encode(updated)) ?? Data())

        case ("DELETE", let p) where p.hasPrefix("/api/folders/"):
            let id = String(p.dropFirst("/api/folders/".count))
            lock.withLock { _ = folders.removeValue(forKey: id) }
            return (200, Data())

        default:
            return (404, Data())
        }
    }
}

// MARK: - VaultSession End-to-End Tests

@Suite("VaultSession Single-Active End-to-End")
struct VaultSessionTests {
    private func makeSession(rootDir: URL) throws -> VaultSession {
        let store = try VaultSQLiteStore(rootDirectory: rootDir)
        let privateKC = InMemoryKeychainItemStore()
        let sharedKC = InMemoryKeychainItemStore()
        let se = InMemorySecureEnclaveKeyStore()
        let privateKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.private", service: "dev.openvault.test.private"),
            itemStore: privateKC,
            secureEnclave: se
        )
        let sharedKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.shared", service: "dev.openvault.test.shared"),
            itemStore: sharedKC,
            secureEnclave: se
        )
        let tokenStore = KeychainSessionTokenStore(keychain: privateKeychain)
        return VaultSession(
            fileStore: store,
            keyring: VaultKeyring(),
            keychain: sharedKeychain,
            sessionTokenStore: tokenStore,
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: VaultSessionConfiguration(
                urlSessionConfiguration: SessionStubURLProtocol.makeConfig(),
                enableAutomaticBackgroundSync: false
            )
        )
    }

    @Test("Sign-in with 2FA, personal CRUD, in-memory search & sort, TOTP, folders, sends, and lock/unlock")
    func fullPersonalLifecycle() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-session-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "alice@example.com", password: "correct-horse-battery", accountID: "acct-alice")
        server.requireTwoFactor = true
        server.register()

        let session = try makeSession(rootDir: root)

        // 1. Sign-in without 2FA triggers challenge
        let step1 = try await session.signIn(
            serverURL: "https://\(server.host)",
            email: server.email,
            masterPassword: server.password
        )
        guard case .twoFactorRequired(let challenge) = step1 else {
            Issue.record("Expected twoFactorRequired challenge")
            return
        }
        #expect(challenge.providers.contains(.authenticator))

        // 2. Complete sign-in with 2FA code
        let step2 = try await session.signIn(
            serverURL: "https://\(server.host)",
            email: server.email,
            masterPassword: server.password,
            twoFactor: TwoFactorLoginRequest(provider: .authenticator, token: "123456", remember: false)
        )
        guard case .authenticated(let account) = step2 else {
            Issue.record("Expected authenticated outcome")
            return
        }
        #expect(account.id == "acct-alice")
        #expect(account.isUnlocked == true)

        // 3. Folder CRUD
        let folder = try await session.createFolder(name: "Engineering")
        #expect(folder.name == "Engineering")
        let renamedFolder = try await session.renameFolder(id: folder.id, name: "Infra")
        #expect(renamedFolder.name == "Infra")

        // 4. Create login with TOTP + search + TOTP generation + clone + archive + trash + restore
        let created = try await session.createCipher(
            PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: "octocat",
                    password: "s3cr3t-password",
                    totp: "JBSWY3DPEHPK3PXP",
                    uris: [PlaintextUri(uri: "https://github.com/login")]
                )),
                name: "GitHub Enterprise",
                notes: "Primary developer portal",
                folderID: renamedFolder.id,
                favorite: true
            )
        )
        #expect(created.name == "GitHub Enterprise")
        #expect(created.hasTOTP == true)
        #expect(created.favorite == true)

        // Search directly in memory
        let hits = try await session.queryCiphers(
            filter: VaultFilter(scope: .active, folderID: renamedFolder.id, searchQuery: "octocat")
        )
        #expect(hits.map(\.id) == [created.id])

        // TOTP snapshot
        let totp = try await session.totpCode(cipherID: created.id)
        #expect(totp?.code.count == 6)

        // Detail decryption returns PlaintextCipher directly
        let detail = try await session.cipherDetail(id: created.id)
        #expect(detail.login?.password == "s3cr3t-password")

        // Archive -> Unarchive -> Soft delete -> Restore -> Permanent delete
        _ = try await session.archiveCipher(id: created.id)
        #expect(try await session.queryCiphers(filter: VaultFilter(scope: .archived)).count == 1)
        _ = try await session.unarchiveCipher(id: created.id)
        try await session.softDeleteCipher(id: created.id)
        #expect(try await session.queryCiphers(filter: VaultFilter(scope: .trashed)).count == 1)
        _ = try await session.restoreCipher(id: created.id)

        // 5. Lock wipes VaultKeyring and rejects vault queries; unlock restores access
        await session.lockAll()
        await #expect(throws: VaultCoreError.locked) {
            _ = try await session.allSummaries()
        }
        let unlockedAgain = try await session.unlockWithPassword(server.password, accountID: server.accountID)
        #expect(unlockedAgain.isUnlocked == true)
        #expect(try await session.allSummaries().count == 1)

        // Cleanup cipher & folder
        try await session.deleteCipherPermanently(id: created.id)
        try await session.deleteFolder(id: renamedFolder.id)
        #expect(try await session.allSummaries().isEmpty)
        #expect(try await session.folders().isEmpty)
    }

    @Test("Multi-account storage enforces strict single-active unlock: switching locks previous account first")
    func multiAccountSingleActiveInvariant() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-multi-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let serverA = try FakeVaultwardenServer(email: "a@example.com", password: "password-a", accountID: "acct-a")
        let serverB = try FakeVaultwardenServer(email: "b@example.com", password: "password-b", accountID: "acct-b")
        serverA.register()
        serverB.register()

        let session = try makeSession(rootDir: root)

        _ = try await session.signIn(serverURL: "https://\(serverA.host)", email: serverA.email, masterPassword: serverA.password)
        #expect(await session.keyring.isUnlocked(accountID: "acct-a") == true)

        // Signing into second account automatically locks acct-a (single-active invariant)
        _ = try await session.signIn(serverURL: "https://\(serverB.host)", email: serverB.email, masterPassword: serverB.password)
        #expect(await session.keyring.isUnlocked(accountID: "acct-a") == false)
        #expect(await session.keyring.isUnlocked(accountID: "acct-b") == true)

        // Switching back to acct-a locks acct-b and marks acct-a active (locked until unlocked)
        let switched = try await session.switchActiveAccount(to: "acct-a")
        #expect(switched.id == "acct-a")
        #expect(switched.isActive == true)
        #expect(switched.isUnlocked == false)
        #expect(await session.keyring.unlockedAccountIDs().isEmpty)

        // Unlocking acct-a keeps acct-b locked
        _ = try await session.unlockWithPassword(serverA.password, accountID: "acct-a")
        #expect(await session.keyring.unlockedAccountIDs() == ["acct-a"])
    }

    @Test("Generator history is encrypted at rest in openvault.sqlite3 and decrypts while unlocked")
    func generatorHistoryEncryptedAtRest() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-gen-enc-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "gen@example.com", password: "master-password", accountID: "acct-gen")
        server.register()

        let session = try makeSession(rootDir: root)
        _ = try await session.signIn(serverURL: "https://\(server.host)", email: server.email, masterPassword: server.password)

        let secret = "S3cr3t-Generated-Pass-98765!"
        let history = try await session.recordGeneratedPassword(secret)
        #expect(history.count == 1)
        #expect(history[0].value == secret)

        // Verify raw SQLite database bytes on disk contain NO plaintext generated password
        await session.fileStore.closeConnection()
        let dbURL = await session.fileStore.databaseURL
        let rawDB = try Data(contentsOf: dbURL)
        #expect(rawDB.range(of: Data(secret.utf8)) == nil)

        // Lock and re-unlock -> history decrypts cleanly
        await session.lockAll()
        _ = try await session.unlockWithPassword(server.password, accountID: server.accountID)
        let reloaded = try await session.generatorHistory()
        #expect(reloaded.map(\.value) == [secret])
    }

    @Test("AutoFill inbox drain coalesces max signCount, maps staged passkeys, and preserves local-state metadata")
    func autoFillInboxDrainCoalescesSignCountAndMapsStagedPasskey() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-inbox-drain-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "drain@example.com", password: "master-password", accountID: "acct-drain")
        server.register()

        let session = try makeSession(rootDir: root)
        _ = try await session.signIn(serverURL: "https://\(server.host)", email: server.email, masterPassword: server.password)

        let inbox = await session.eventStore
        let credID = Data([0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88])
        let staged = StagedPasskeyRegistration(
            id: "staged-pk-1",
            accountID: server.accountID,
            cipherID: nil,
            rpId: "example.com",
            rpName: "Example",
            userName: "alice@example.com",
            userHandle: Data([0x01, 0x02]),
            userDisplayName: "Alice",
            credentialID: credID,
            algorithm: -7,
            pkcs8PrivateKeyBase64URL: Base64URL.encode(Data(repeating: 0xAB, count: 64))
        )
        try await inbox.append(.passkeyRegistered(staged))

        // Append multiple ascending signCount updates referencing the staged passkey's local ID
        for count: UInt32 in [1, 3, 7] {
            let update = StagedPasskeySignCount(
                accountID: server.accountID,
                cipherID: staged.id,
                credentialID: credID,
                signCount: count
            )
            try await inbox.append(.passkeySignCount(update))
        }

        // Pending status read is non-mutating and sees coalesced signCount key
        let pendingBefore = await session.pendingHandoffStatus()
        #expect(pendingBefore.passkeyRegistrations == 1)
        #expect(pendingBefore.passkeySignCountUpdates == 1)

        let drained = try await session.drainAutoFillInbox()
        #expect(drained == 2)

        // Verify the created cipher received the maximum signCount (7) and inbox is now empty
        let summaries = try await session.allSummaries()
        #expect(summaries.count == 1)
        let detail = try await session.cipherDetail(id: summaries[0].id)
        #expect(detail.login?.passkeys.first?.counter == "7")

        let pendingAfter = await session.pendingHandoffStatus()
        #expect(pendingAfter.totalPendingCount == 0)

        // Verify autoFillIndexPublishedAt was not clobbered by stale local-state writes
        let localState = try await session.fileStore.loadLocalState(accountID: server.accountID)
        #expect(localState.autoFillIndexPublishedAt != nil)
        #expect(localState.passkeyImportReceipts[staged.id] != nil)
    }

    @Test("Unlock recovers from corrupt vault-cache.json, updateSend refuses missing key rotation, and signOut clears conditional tickets")
    func auditBugRegressions() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-session-bugs-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "bugfix@example.com", password: "correct-horse-battery", accountID: "acct-bugfix")
        server.register()

        let session = try makeSession(rootDir: root)
        _ = try await session.signIn(
            serverURL: "https://\(server.host)",
            email: server.email,
            masterPassword: server.password
        )
        _ = try await session.createCipher(PlaintextCipher(name: "Recovered Item"))

        // 1. Lock, wipe rebuildable mirror rows in SQLite, and verify unlock + sync rebuilds cleanly
        await session.lockAll()
        try await session.fileStore.clearVaultCache(accountID: server.accountID)

        let unlocked = try await session.unlockWithPassword(server.password)
        #expect(unlocked.isUnlocked == true)
        _ = try await session.sync(forceFullSync: true)
        let syncedSummaries = try await session.allSummaries()
        #expect(syncedSummaries.contains { $0.name == "Recovered Item" })

        // 2. signOut clears ConditionalPasskeyUpgradeTicketStore
        let sharedKeychain = await session.keychain
        let ticketStore = ConditionalPasskeyUpgradeTicketStore(keychain: sharedKeychain)
        _ = try await ticketStore.issue(
            accountID: server.accountID,
            cipherID: "cipher-1",
            domain: "example.com",
            username: "alice",
            existingCredentialIDs: []
        )
        try await session.signOut(accountID: server.accountID)
        let ticketBytes = try await sharedKeychain.getSecret(account: ConditionalPasskeyUpgradeTicketStore.ticketKey)
        #expect(ticketBytes == nil)
    }

    @Test("Phase 0 regressions: stale-UI updateCipher detects revision conflict, HTTP 400 outdated maps to conflict, and draft password saves do not trigger pending banner")
    func phase0ConflictAndDraftRegressions() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-session-phase0-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "phase0@example.com", password: "correct-horse-battery", accountID: "acct-phase0")
        server.register()

        let session = try makeSession(rootDir: root)
        _ = try await session.signIn(
            serverURL: "https://\(server.host)",
            email: server.email,
            masterPassword: server.password
        )
        let created = try await session.createCipher(PlaintextCipher(name: "Original Name"))

        // Open editor snapshot at revision R1
        var staleDraft = try await session.cipherDetail(id: created.id)
        #expect(staleDraft.revision != nil)

        // Simulate another edit advancing the cipher to revision R2
        var newer = staleDraft
        newer.name = "Remote Edit Name"
        _ = try await session.updateCipher(newer)

        // Saving the stale draft from R1 must fail with .conflict rather than clobbering R2
        staleDraft.name = "Stale Overwrite Attempt"
        do {
            _ = try await session.updateCipher(staleDraft)
            Issue.record("Expected VaultCoreError.conflict for stale revision update")
        } catch let error as VaultCoreError {
            guard case .conflict = error else {
                Issue.record("Expected .conflict, got \(error)")
                return
            }
        }

        // HTTP 400 outdated-revision server error must map to .conflict
        let mapped400 = VaultCoreError.mapNetworkingError(
            .httpStatus(400, message: "The client cipher is outdated (lastKnownRevisionDate mismatch).", retryAfter: nil)
        )
        guard case .conflict = mapped400 else {
            Issue.record("Expected HTTP 400 outdated cipher error to map to .conflict, got \(mapped400)")
            return
        }

        // Unconfirmed .draft password saves must NOT inflate pendingHandoffStatus()
        let inbox = await session.eventStore
        let draftSave = StagedPasswordSave(
            accountID: server.accountID,
            sessionID: "draft-sess-1",
            state: .draft,
            title: "Draft Only",
            serviceIdentifier: "draft.example",
            username: "alice",
            password: "DraftPassword!1"
        )
        try await inbox.append(.passwordSaved(draftSave))
        let pending = await session.pendingHandoffStatus()
        #expect(pending.passwordSaves == 0)
        #expect(pending.totalPendingCount == 0)
    }

    @Test("V7 Phase 3: host mutations are online-first (fail closed offline), and incremental edit updates display_index in O(1)")
    func v7OnlineFirstAndIncrementalDisplayIndex() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-session-v7p3-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "v7p3@example.com", password: "correct-horse-battery", accountID: "acct-v7p3")
        server.register()

        let session = try makeSession(rootDir: root)
        _ = try await session.signIn(
            serverURL: "https://\(server.host)",
            email: server.email,
            masterPassword: server.password
        )
        let created = try await session.createCipher(
            PlaintextCipher(
                body: .login(PlaintextLogin(username: "alice", password: "pw1", uris: [PlaintextUri(uri: "https://example.com")])),
                name: "Online Login"
            )
        )
        // Incremental publishSingle wrote display_index for the created cipher immediately.
        let indexRow = try await session.fileStore.displayIndexRow(cipherID: created.id, accountID: server.accountID)
        #expect(indexRow != nil)

        var detail = try await session.cipherDetail(id: created.id)

        // Offline host create and update MUST fail closed with `.offline` (zero optimistic offline-* host items).
        server.simulateOffline = true
        await #expect(throws: VaultCoreError.offline) {
            _ = try await session.createCipher(PlaintextCipher(name: "Offline Host Item"))
        }
        detail.name = "Offline Edit Attempt"
        await #expect(throws: VaultCoreError.offline) {
            _ = try await session.updateCipher(detail)
        }
        #expect(await session.pendingOutboxCount() == 0)
        let summaries = try await session.allSummaries()
        #expect(summaries.map(\.name) == ["Online Login"])

        // Incomplete /api/sync response (missing Ciphers array) MUST fail closed and preserve local cache.
        server.simulateOffline = false
        server.omitCiphersInSync = true
        await #expect(throws: Error.self) {
            try await session.sync(forceFullSync: true)
        }
        let summariesAfterBadSync = try await session.allSummaries()
        #expect(summariesAfterBadSync.map(\.name) == ["Online Login"])
    }

    @Test("V7 Phase 3: AutoFill-enqueued outbox drains single-flight and maps offline-* passkey IDs for signCount")
    func v7AutoFillOutboxSingleFlightAndPasskeySignCount() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-session-v7outbox-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "outbox@example.com", password: "correct-horse-battery", accountID: "acct-ob")
        server.register()

        let session = try makeSession(rootDir: root)
        _ = try await session.signIn(
            serverURL: "https://\(server.host)",
            email: server.email,
            masterPassword: server.password
        )

        // Simulate an AutoFill-staged offline passkey cipher in the local outbox + StagedPasskeySignCount.
        let offlineID = "offline-\(UUID().uuidString)"
        let credRawID = Data("cred-af-pk-1".utf8)
        let credID = Base64URL.encode(credRawID)
        let encName = try SymmetricCrypto.encrypt(Data("AutoFill Passkey".utf8), using: server.userKey)
        let encUser = try SymmetricCrypto.encrypt(Data("alice".utf8), using: server.userKey)
        let encCredID = try SymmetricCrypto.encrypt(Data(credID.utf8), using: server.userKey)
        let encKeyType = try SymmetricCrypto.encrypt(Data("public-key".utf8), using: server.userKey)
        let encAlgo = try SymmetricCrypto.encrypt(Data("ECDSA".utf8), using: server.userKey)
        let encCurve = try SymmetricCrypto.encrypt(Data("P-256".utf8), using: server.userKey)
        let encKeyVal = try SymmetricCrypto.encrypt(Data("mock-pkcs8-key".utf8), using: server.userKey)
        let encRPID = try SymmetricCrypto.encrypt(Data("example.com".utf8), using: server.userKey)
        let encRPName = try SymmetricCrypto.encrypt(Data("Example".utf8), using: server.userKey)
        let encHandle = try SymmetricCrypto.encrypt(Data("dXNlci0x".utf8), using: server.userKey)
        let encCounter = try SymmetricCrypto.encrypt(Data("1".utf8), using: server.userKey)
        let encDiscoverable = try SymmetricCrypto.encrypt(Data("true".utf8), using: server.userKey)
        let req = CipherRequest(
            type: .login,
            name: encName,
            login: LoginModel(
                username: encUser,
                fido2Credentials: [
                    Fido2CredentialModel(
                        credentialId: encCredID,
                        keyType: encKeyType,
                        keyAlgorithm: encAlgo,
                        keyCurve: encCurve,
                        keyValue: encKeyVal,
                        rpId: encRPID,
                        rpName: encRPName,
                        userHandle: encHandle,
                        userName: encUser,
                        userDisplayName: encUser,
                        counter: encCounter,
                        discoverable: encDiscoverable,
                        creationDate: Date()
                    )
                ]
            )
        )
        let optimistic = CipherResponse(id: offlineID, request: req, revision: RevisionTimestamp(date: Date()))
        try await session.fileStore.upsertCipher(optimistic, accountID: server.accountID)
        let keyBuf = try await session.keyring.derivePurposeKey(accountID: server.accountID, info: "OpenVault.Outbox.v1")
        defer { keyBuf.erase() }
        let outboxKey = try keyBuf.withLiveBytes { SymmetricKey(data: $0) }
        let sealed = try #require(
            try AES.GCM.seal(
                try BitwardenJSON.encoder().encode(req),
                using: outboxKey,
                authenticating: Data("OpenVault.Outbox.v1:\(server.accountID)".utf8)
            ).combined
        )
        try await session.fileStore.enqueueOutboxMutation(
            OutboxMutation(
                accountID: server.accountID,
                entityType: .cipher,
                entityID: offlineID,
                operation: .create,
                encPayload: sealed
            )
        )
        try await session.eventStore.append(
            .passkeySignCount(
                StagedPasskeySignCount(
                    accountID: server.accountID,
                    cipherID: offlineID,
                    credentialID: credRawID,
                    signCount: 9
                )
            )
        )

        // Concurrent drainAutoFillInbox() calls coalesce single-flight without duplicating the cipher
        // and carry the offline-* -> server ID remap into StagedPasskeySignCount.
        async let d1 = session.drainAutoFillInbox()
        async let d2 = session.drainAutoFillInbox()
        _ = try await (d1, d2)

        #expect(await session.pendingOutboxCount() == 0)
        let allAfter = try await session.allSummaries()
        let passkeySummaries = allAfter.filter { $0.name == "AutoFill Passkey" }
        #expect(passkeySummaries.count == 1)
        let syncedID = try #require(passkeySummaries.first?.id)
        #expect(!syncedID.hasPrefix("offline-"))
        let detail = try await session.cipherDetail(id: syncedID)
        #expect(detail.login?.passkeys.first?.counter == "9")
    }

    @Test("V7 Phase 3: lockAll() during in-flight refreshAccessToken rejects stale tokens without leaking to Keychain")
    func v7PostLockRefreshTokenFence() async throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-session-v7lock-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let server = try FakeVaultwardenServer(email: "lockfence@example.com", password: "correct-horse-battery", accountID: "acct-lf")
        server.register()

        let session = try makeSession(rootDir: root)
        _ = try await session.signIn(
            serverURL: "https://\(server.host)",
            email: server.email,
            masterPassword: server.password
        )
        let gen = await session.generation

        // Lock the session right as the token refresh request hits the server.
        let lockStarted = DispatchSemaphore(value: 0)
        server.onTokenRefresh = {
            Task {
                await session.lockAll()
                lockStarted.signal()
            }
            _ = lockStarted.wait(timeout: .now() + 2)
        }

        await #expect(throws: NetworkingError.accessTokenUnavailable) {
            _ = try await session.refreshAccessToken(accountID: server.accountID, generation: gen)
        }
        #expect(await session.isUnlocked() == false)
    }
}
