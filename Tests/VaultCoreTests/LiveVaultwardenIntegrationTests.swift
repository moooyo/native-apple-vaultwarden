import Foundation
import Testing
import VaultCore
import VaultCrypto
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultSecurityBridge
import VaultStorage
import VaultSync
import VaultTransfer

private enum LiveIntegrationEnv {
    static var serverURL: URL? {
        guard let raw = ProcessInfo.processInfo.environment["OPENVAULT_INTEGRATION_URL"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty,
              let url = URL(string: raw) else {
            return nil
        }
        return url
    }

    static var isConfigured: Bool {
        serverURL != nil
    }
}

/// Live end-to-end integration suite targeting a disposable Vaultwarden server.
///
/// Activated only when `OPENVAULT_INTEGRATION_URL` is set (e.g. via
/// `./Scripts/test-integration.sh --ssh-host test-env`). Skipped cleanly during
/// offline `swift test` runs.
@Suite("Live Vaultwarden Integration", .serialized, .enabled(if: LiveIntegrationEnv.isConfigured))
struct LiveVaultwardenIntegrationTests {

    @Test("PBKDF2 account: register, sign in, sync, revision-date short-circuit, CRUD, folders, Sends, audit, export, relock")
    func fullPBKDF2EndToEndFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-pbkdf2-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-PBKDF2-\(UUID().uuidString.prefix(8))!"
        let kdf: KdfParameters = .pbkdf2(iterations: 600_000)

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: masterPassword,
            kdf: kdf
        )

        let harness = try makeLiveContainer(baseURL: baseURL)
        defer { harness.cleanup() }

        let outcome = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        ))
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected immediate authentication for fresh PBKDF2 account")
            return
        }
        #expect(account.kdfType == .pbkdf2)
        #expect(account.isUnlocked)

        // 1. Initial sync + revision-date unchanged short-circuit.
        let firstSync = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(!firstSync.skippedUnchanged)
        let secondSync = try await harness.container.sync(accountID: account.id, forceFullSync: false)
        #expect(secondSync.skippedUnchanged)

        // 2. Folder create -> rename.
        let folder = try await harness.container.createFolder(accountID: account.id, name: "Engineering")
        let renamedFolder = try await harness.container.renameFolder(
            accountID: account.id,
            folderID: folder.id,
            name: "Platform Eng"
        )
        #expect(renamedFolder.name == "Platform Eng")

        // 3. Create Login (with TOTP + URI), Secure Note, and SSH Key.
        let createdLogin = try await harness.container.createCipher(
            accountID: account.id,
            draft: PlaintextCipher(
                type: .login,
                name: "GitHub Live",
                notes: "Integration login note",
                folderID: renamedFolder.id,
                favorite: true,
                login: PlaintextLogin(
                    username: "live-user@example.test",
                    password: "S3cure!LivePassword#99",
                    totp: "JBSWY3DPEHPK3PXP",
                    uris: [PlaintextUri(uri: "https://github.com/login", match: .domain)]
                )
            )
        )
        #expect(createdLogin.hasTOTP)
        #expect(createdLogin.folderID == renamedFolder.id)

        let createdNote = try await harness.container.createCipher(
            accountID: account.id,
            draft: PlaintextCipher(
                type: .secureNote,
                name: "Recovery Note",
                notes: "BACKUP-CODE-1234",
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )
        #expect(createdNote.type == .secureNote)

        // 4. Summary listing, unified search, JIT reveal, live TOTP.
        let snapshot = try await harness.container.vaultSnapshot(accountID: account.id, scope: .active)
        #expect(snapshot.summaries.count >= 2)
        #expect(snapshot.folders.contains { $0.id == renamedFolder.id })

        let searchHits = try await harness.container.searchSummaries(
            accountID: account.id,
            query: "github",
            scope: .active,
            typeFilter: .login,
            folderID: nil
        )
        #expect(searchHits.map(\.id).contains(createdLogin.id))

        let revealedPassword = try await harness.container.revealSecret(
            accountID: account.id,
            cipherID: createdLogin.id,
            field: .password
        )
        #expect(revealedPassword == "S3cure!LivePassword#99")

        let totp = try await harness.container.totpCode(
            accountID: account.id,
            cipherID: createdLogin.id,
            at: Date()
        )
        #expect(totp.code.count == 6)

        // 5. Update -> Trash -> Restore -> Permanent Delete.
        var loginDetail = try await harness.container.cipherDetail(accountID: account.id, cipherID: createdLogin.id)
        loginDetail.name = "GitHub Live Updated"
        let updatedSummary = try await harness.container.updateCipher(accountID: account.id, cipher: loginDetail)
        #expect(updatedSummary.name == "GitHub Live Updated")

        try await harness.container.trashCipher(accountID: account.id, cipherID: createdNote.id)
        let trashed = try await harness.container.vaultSnapshot(accountID: account.id, scope: .trashed)
        #expect(trashed.summaries.contains { $0.id == createdNote.id })

        try await harness.container.restoreCipher(accountID: account.id, cipherID: createdNote.id)
        try await harness.container.permanentlyDeleteCipher(accountID: account.id, cipherID: createdNote.id)

        // 6. Bitwarden Send (text + streaming encrypted file upload).
        let textSend = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .text,
                name: "Live Text Send",
                text: "Secret text over live Vaultwarden",
                textHidden: true,
                deletionDate: Date().addingTimeInterval(3600),
                password: "send-pass-123"
            ),
            fileURL: nil
        )
        #expect(textSend.hasPassword)
        let clearedPasswordSend = try await harness.container.removeSendPassword(
            accountID: account.id,
            sendID: textSend.id
        )
        #expect(!clearedPasswordSend.hasPassword)

        let tempUpload = harness.tempDir.appendingPathComponent("live-send.txt")
        try Data("Live streaming encrypted file Send payload".utf8).write(to: tempUpload)
        let fileSend = try await harness.container.createSend(
            accountID: account.id,
            draft: SendDraftInput(
                type: .file,
                name: "Live File Send",
                fileName: "live-send.txt",
                deletionDate: Date().addingTimeInterval(3600)
            ),
            fileURL: tempUpload
        )
        #expect(fileSend.type == .file)

        let sends = try await harness.container.listSends(accountID: account.id)
        #expect(sends.contains { $0.id == textSend.id })
        #expect(sends.contains { $0.id == fileSend.id })

        try await harness.container.deleteSend(accountID: account.id, sendID: textSend.id)
        try await harness.container.deleteSend(accountID: account.id, sendID: fileSend.id)

        // 7. Health report & password-protected encrypted export.
        let report = try await harness.container.healthReport(accountID: account.id)
        #expect(report.scannedLoginCount == 1)

        let exportPayload = try await harness.container.exportVault(
            accountID: account.id,
            masterPassword: masterPassword,
            format: .bitwardenEncryptedJSON,
            exportPassword: "ExportPassphrase!42"
        )
        #expect(exportPayload.isEncrypted)
        #expect(!exportPayload.data.isEmpty)

        // 8. Delete folder, lock, unlock with master password, and force re-sync from server.
        try await harness.container.deleteFolder(accountID: account.id, folderID: renamedFolder.id)
        await harness.container.lock(accountID: account.id)

        let unlockedAgain = try await harness.container.unlockWithMasterPassword(
            accountID: account.id,
            password: masterPassword
        )
        #expect(unlockedAgain.isUnlocked)

        let resync = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(resync.syncedCiphers >= 1)
    }

    @Test("Argon2id account: register, sign in, sync, create and verify round-trip")
    func argon2idAccountEndToEndFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-argon2-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-Argon2-\(UUID().uuidString.prefix(8))!"
        let kdf: KdfParameters = .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: masterPassword,
            kdf: kdf
        )

        let harness = try makeLiveContainer(baseURL: baseURL)
        defer { harness.cleanup() }

        let outcome = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        ))
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected immediate authentication for fresh Argon2id account")
            return
        }
        #expect(account.kdfType == .argon2id)
        #expect(account.kdfMemory == 64)
        #expect(account.kdfParallelism == 4)

        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: PlaintextCipher(
                type: .login,
                name: "Argon2id Verified Item",
                login: PlaintextLogin(
                    username: "argon-user",
                    password: "Argon2id-Secret-Password!"
                )
            )
        )
        #expect(created.name == "Argon2id Verified Item")

        // Force fresh sync and confirm server persistence.
        let syncOutcome = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(syncOutcome.syncedCiphers >= 1)

        let secret = try await harness.container.revealSecret(
            accountID: account.id,
            cipherID: created.id,
            field: .password
        )
        #expect(secret == "Argon2id-Secret-Password!")
    }

    @Test("SignalR MessagePack real-time push: remote cipher create auto-syncs another signed-in client")
    func signalRRealtimePushAutoSyncsSecondClient() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-signalr-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-SignalR-\(UUID().uuidString.prefix(8))!"

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: masterPassword,
            kdf: .pbkdf2(iterations: 100_000)
        )

        let clientA = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: true)
        defer { clientA.cleanup() }
        let clientB = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: false)
        defer { clientB.cleanup() }

        let outcomeA = try await clientA.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        ))
        guard case .authenticated(let accountA) = outcomeA else {
            Issue.record("Client A failed to authenticate")
            return
        }
        _ = try await clientA.container.sync(accountID: accountA.id, forceFullSync: true)

        let outcomeB = try await clientB.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        ))
        guard case .authenticated(let accountB) = outcomeB else {
            Issue.record("Client B failed to authenticate")
            return
        }

        // Allow Client A's background SignalR WebSocket handshake to settle before Client B writes.
        try await Task.sleep(for: .milliseconds(800))

        let eventsA = await clientA.container.events()
        let waitForPushSync = Task<Bool, Never> {
            for await event in eventsA {
                if case .syncCompleted(let accID, _) = event, accID == accountA.id {
                    return true
                }
            }
            return false
        }

        // Client B creates a new cipher on Vaultwarden; server pushes SyncCipherCreate via SignalR MessagePack.
        let remoteCreated = try await clientB.container.createCipher(
            accountID: accountB.id,
            draft: PlaintextCipher(
                type: .login,
                name: "Pushed Over SignalR!",
                login: PlaintextLogin(
                    username: "signalr-user",
                    password: "SignalR-Push-Password!"
                )
            )
        )

        // Wait up to 10 seconds for Client A to auto-sync via push without manual sync().
        let deadline = ContinuousClock.now + .seconds(10)
        var syncedViaPush = false
        while ContinuousClock.now < deadline {
            let snap = try await clientA.container.vaultSnapshot(accountID: accountA.id, scope: .active)
            if snap.summaries.contains(where: { $0.id == remoteCreated.id && $0.name == "Pushed Over SignalR!" }) {
                syncedViaPush = true
                break
            }
            try await Task.sleep(for: .milliseconds(150))
        }

        waitForPushSync.cancel()
        await clientA.container.lockAll()
        await clientB.container.lockAll()

        #expect(syncedViaPush, "Client A did not receive real-time SignalR push and auto-sync remote cipher")
    }

    // MARK: - Helpers

    private struct LiveHarness {
        let container: VaultContainer
        let tempDir: URL
        func cleanup() {
            try? FileManager.default.removeItem(at: tempDir)
        }
    }

    private func makeLiveContainer(baseURL: URL, enableRealtimePush: Bool = false) throws -> LiveHarness {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-live-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let dbURL = tempDir.appendingPathComponent("live-vault.sqlite")
        let passphrase = try SecureRandom.bytes(32)
        let database = try VaultDatabase(databaseURL: dbURL, passphrase: passphrase, mode: .readWrite)
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "live.test.group", service: "live.test"),
            itemStore: LiveInMemoryKeychainStore(),
            secureEnclave: nil
        )
        let port = baseURL.port ?? (baseURL.scheme?.lowercased() == "http" ? 80 : nil)
        let allowPort: Int? = (baseURL.scheme?.lowercased() == "http") ? port : nil

        let config = VaultContainerConfiguration(
            runtimeProfile: .local,
            allowLoopbackHTTPPort: allowPort,
            sshAgentSocketPath: tempDir.appendingPathComponent("ssh.sock").path,
            enableRealtimePush: enableRealtimePush
        )
        let container = VaultContainer(
            database: database,
            keychain: keychain,
            configuration: config
        )
        return LiveHarness(container: container, tempDir: tempDir)
    }

    /// Registers a disposable account on Vaultwarden using the modern two-step no-email-verify
    /// flow (`/identity/accounts/register/send-verification-email` -> `finish`), falling back
    /// to legacy `/identity/accounts/register` when running older Vaultwarden images.
    private func registerDisposableAccount(
        baseURL: URL,
        email: String,
        password: String,
        kdf: KdfParameters
    ) async throws {
        let masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        let masterPasswordHash = try KDF.masterPasswordHash(
            masterKey: masterKey,
            password: password,
            purpose: .serverAuthorization
        )
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try userKey.withCombinedBytes { bytes in
            try SymmetricCrypto.encrypt(Data(bytes), using: stretched).stringValue
        }

        let rsaPair = try RSACrypto.generateKeyPair()
        let encryptedPrivateKey = try rsaPair.privateKeyPKCS8.withUnsafeBytes { bytes in
            try SymmetricCrypto.encrypt(Data(bytes), using: userKey).stringValue
        }
        let publicKeyBase64 = rsaPair.publicKeySPKI.base64EncodedString()

        let kdfType: Int
        let kdfIterations: Int
        let kdfMemory: Int?
        let kdfParallelism: Int?
        switch kdf {
        case .pbkdf2(let iterations):
            kdfType = 0
            kdfIterations = iterations
            kdfMemory = nil
            kdfParallelism = nil
        case .argon2id(let iterations, let memoryMiB, let parallelism):
            kdfType = 1
            kdfIterations = iterations
            kdfMemory = memoryMiB
            kdfParallelism = parallelism
        }

        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }

        // Step 1: Request registration token (Vaultwarden returns token string directly when SIGNUPS_VERIFY=false).
        let sendEmailURL = baseURL.appendingPathComponent("identity/accounts/register/send-verification-email")
        var sendReq = URLRequest(url: sendEmailURL)
        sendReq.httpMethod = "POST"
        sendReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        sendReq.httpBody = try JSONSerialization.data(withJSONObject: [
            "email": email,
            "name": "OpenVault Live Test",
            "receiveMarketingEmails": false,
        ])
        let (sendData, sendResp) = try await session.data(for: sendReq)
        let sendStatus = (sendResp as? HTTPURLResponse)?.statusCode ?? 0

        let rawToken = (try? JSONDecoder().decode(String.self, from: sendData))
            ?? String(data: sendData, encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .trimmingCharacters(in: CharacterSet(charactersIn: "\""))

        if (200..<300).contains(sendStatus),
           let token = rawToken,
           !token.isEmpty {
            let finishURL = baseURL.appendingPathComponent("identity/accounts/register/finish")
            var finishPayload: [String: Any] = [
                "email": email,
                "name": "OpenVault Live Test",
                "masterPasswordHash": masterPasswordHash,
                "masterPasswordHint": "",
                "emailVerificationToken": token,
                "kdf": kdfType,
                "kdfIterations": kdfIterations,
                "userSymmetricKey": protectedUserKey,
                "userAsymmetricKeys": [
                    "publicKey": publicKeyBase64,
                    "encryptedPrivateKey": encryptedPrivateKey,
                ],
            ]
            if let kdfMemory { finishPayload["kdfMemory"] = kdfMemory }
            if let kdfParallelism { finishPayload["kdfParallelism"] = kdfParallelism }

            var finishReq = URLRequest(url: finishURL)
            finishReq.httpMethod = "POST"
            finishReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
            finishReq.httpBody = try JSONSerialization.data(withJSONObject: finishPayload)
            let (finishData, finishResp) = try await session.data(for: finishReq)
            let finishStatus = (finishResp as? HTTPURLResponse)?.statusCode ?? 0
            guard (200..<300).contains(finishStatus) else {
                let body = String(data: finishData, encoding: .utf8) ?? ""
                throw VaultCoreError.network(statusCode: finishStatus, message: "register/finish failed: \(body)")
            }
            return
        }

        // Legacy fallback: POST /identity/accounts/register
        let legacyURL = baseURL.appendingPathComponent("identity/accounts/register")
        var legacyPayload: [String: Any] = [
            "email": email,
            "name": "OpenVault Live Test",
            "masterPasswordHash": masterPasswordHash,
            "key": protectedUserKey,
            "kdf": kdfType,
            "kdfIterations": kdfIterations,
            "keys": [
                "publicKey": publicKeyBase64,
                "encryptedPrivateKey": encryptedPrivateKey,
            ],
        ]
        if let kdfMemory { legacyPayload["kdfMemory"] = kdfMemory }
        if let kdfParallelism { legacyPayload["kdfParallelism"] = kdfParallelism }

        var legacyReq = URLRequest(url: legacyURL)
        legacyReq.httpMethod = "POST"
        legacyReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        legacyReq.httpBody = try JSONSerialization.data(withJSONObject: legacyPayload)
        let (legacyData, legacyResp) = try await session.data(for: legacyReq)
        let legacyStatus = (legacyResp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(legacyStatus) else {
            let body = String(data: legacyData, encoding: .utf8) ?? ""
            throw VaultCoreError.network(statusCode: legacyStatus, message: "register failed: \(body)")
        }
    }
}

private final class LiveInMemoryKeychainStore: KeychainItemStore, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: [String: Data] = [:]

    private func key(_ accessGroup: String, _ account: String) -> String {
        "\(accessGroup)::\(account)"
    }

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        lock.withLock { storage[key(accessGroup, account)] = data }
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            let k = key(accessGroup, account)
            if storage[k] != nil { throw SecurityBridgeError.duplicate }
            storage[k] = data
        }
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        lock.withLock { storage[key(accessGroup, account)] }
    }

    func remove(account: String, accessGroup: String) throws {
        _ = lock.withLock { storage.removeValue(forKey: key(accessGroup, account)) }
    }
}
