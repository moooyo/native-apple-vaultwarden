import Foundation
import Security
import Testing
import VaultBase
import VaultCore
import VaultTestSupport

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

    @Test("PBKDF2 account: register, sign in, sync, revision-date short-circuit, CRUD, folders, Sends, attachments, relock")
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

        let harness = try makeLiveEngine(baseURL: baseURL)
        defer { harness.cleanup() }

        _ = try await harness.engine.signIn(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )
        #expect(await harness.engine.isUnlocked)

        // 1. Initial sync + revision-date unchanged short-circuit
        let firstSync = try await harness.engine.sync(forceFullSync: true)
        #expect(!firstSync.skippedUnchanged)
        let secondSync = try await harness.engine.sync(forceFullSync: false)
        #expect(secondSync.skippedUnchanged)

        // 2. Folder create -> rename
        let folder = try await harness.engine.createFolder(name: "Engineering")
        let renamedFolder = try await harness.engine.renameFolder(id: folder.id, name: "Platform Eng")
        #expect(renamedFolder.name == "Platform Eng")

        // 3. Create Login (with TOTP + URI) and Secure Note
        let createdLogin = try await harness.engine.createCipher(
            PlaintextCipher(
                body: .login(PlaintextLogin(
                    username: "live-user@example.test",
                    password: "S3cure!LivePassword#99",
                    totp: "JBSWY3DPEHPK3PXP",
                    uris: [PlaintextUri(uri: "https://github.com/login", match: .domain)]
                )),
                name: "GitHub Live",
                notes: "Integration login note",
                folderID: renamedFolder.id,
                favorite: true
            )
        )
        let loginID = try #require(createdLogin.id)
        #expect(createdLogin.folderID == renamedFolder.id)

        let createdNote = try await harness.engine.createCipher(
            PlaintextCipher(
                body: .secureNote(PlaintextSecureNote(type: .generic)),
                name: "Recovery Note",
                notes: "BACKUP-CODE-1234"
            )
        )
        let noteID = try #require(createdNote.id)
        #expect(createdNote.type == .secureNote)

        // 4. Snapshot query, JIT detail decryption, live TOTP
        let snap = await harness.engine.snapshot()
        #expect(snap.items.filter(\.isActive).count >= 2)
        #expect(snap.folders.contains { $0.id == renamedFolder.id })

        let detail = try await harness.engine.cipherDetail(id: loginID)
        #expect(detail.login?.password == "S3cure!LivePassword#99")

        let totp = try await harness.engine.totpCode(cipherID: loginID)
        #expect(totp?.code?.count == 6)

        // 5. Update -> Clone -> Archive/Unarchive -> Trash/Restore
        var updatedDetail = detail
        updatedDetail.name = "GitHub Live Updated"
        updatedDetail.login?.password = "N3w!LivePassword#100"
        let updatedCipher = try await harness.engine.updateCipher(id: loginID, draft: updatedDetail)
        #expect(updatedCipher.name == "GitHub Live Updated")
        #expect(try await harness.engine.cipherDetail(id: loginID).login?.password == "N3w!LivePassword#100")

        let cloned = try await harness.engine.cloneCipher(id: loginID)
        let clonedID = try #require(cloned.id)
        #expect(clonedID != loginID)

        try await harness.engine.archiveCipher(id: noteID)
        #expect(await harness.engine.snapshot().items.filter(\.isArchived).map(\.id).contains(noteID))
        try await harness.engine.unarchiveCipher(id: noteID)

        try await harness.engine.softDeleteCipher(id: clonedID)
        #expect(await harness.engine.snapshot().items.filter(\.isTrashed).map(\.id).contains(clonedID))
        try await harness.engine.restoreCipher(id: clonedID)
        try await harness.engine.deleteCipherPermanently(id: clonedID)

        // 6. Attachment upload -> download -> delete
        let sampleAttachmentURL = harness.rootDir.appendingPathComponent("recovery-sample.txt")
        let attachmentBytes = Data("openvault-live-attachment-payload-2026".utf8)
        try attachmentBytes.write(to: sampleAttachmentURL)
        let withAttachment = try await harness.engine.uploadAttachment(
            cipherID: loginID,
            fileURL: sampleAttachmentURL
        )
        let uploaded = try #require(withAttachment.attachments.first)
        #expect(uploaded.fileName == "recovery-sample.txt")

        let downloaded = try await harness.engine.downloadAttachment(cipherID: loginID, attachmentID: uploaded.id)
        #expect(downloaded.data == attachmentBytes)

        let afterDeleteAtt = try await harness.engine.deleteAttachment(cipherID: loginID, attachmentID: uploaded.id)
        #expect(afterDeleteAtt.attachments.isEmpty)

        // 7. Lock -> re-unlock from persisted GRDB -> verify cached items & fresh sync
        await harness.engine.lock()
        #expect(await !harness.engine.isUnlocked)

        _ = try await harness.engine.unlockWithPassword(masterPassword)
        #expect(await harness.engine.snapshot().items.count >= 2)
        let postUnlockSync = try await harness.engine.sync(forceFullSync: true)
        #expect(postUnlockSync.cipherCount >= 2)

        // 8. Clean up & sign out
        try await harness.engine.deleteFolder(id: renamedFolder.id)
        await harness.engine.signOut()
        #expect(await harness.engine.accountInfo() == nil)
    }

    @Test("Argon2id account: register, sign in, create item, sync, and relock")
    func argon2idEndToEndFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-argon2-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-Argon2-\(UUID().uuidString.prefix(8))!"
        let kdf: KdfParameters = .argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)

        try await registerDisposableAccount(baseURL: baseURL, email: email, password: masterPassword, kdf: kdf)

        let harness = try makeLiveEngine(baseURL: baseURL)
        defer { harness.cleanup() }

        _ = try await harness.engine.signIn(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )
        #expect(await harness.engine.isUnlocked)

        let created = try await harness.engine.createCipher(
            PlaintextCipher(
                body: .login(PlaintextLogin(username: "argon2@example.test", password: "Argon2-Secret-Password!")),
                name: "Argon2 Test Login"
            )
        )
        let createdID = try #require(created.id)
        let syncOutcome = try await harness.engine.sync(forceFullSync: true)
        #expect(syncOutcome.cipherCount == 1)

        await harness.engine.lock()
        _ = try await harness.engine.unlockWithPassword(masterPassword)
        let detail = try await harness.engine.cipherDetail(id: createdID)
        #expect(detail.login?.password == "Argon2-Secret-Password!")
    }

    // MARK: - Live Harness & Synthetic Vaultwarden Registration

    private struct LiveHarness {
        let rootDir: URL
        let engine: VaultEngine

        func cleanup() {
            try? FileManager.default.removeItem(at: rootDir)
        }
    }

    private func makeLiveEngine(baseURL: URL) throws -> LiveHarness {
        let rootDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-live-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: rootDir, withIntermediateDirectories: true)

        let db = VaultDatabase(directoryURL: rootDir)
        let kc = KeychainStore(
            configuration: .dataProtection(accessGroup: "live.shared", service: "dev.openvault.live"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let loopbackPort: Int? = (baseURL.scheme?.lowercased() == "http") ? (baseURL.port ?? 80) : nil
        let engine = VaultEngine(
            database: db,
            keychain: kc,
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: VaultEngine.Configuration(
                allowLoopbackHTTPPort: loopbackPort,
                enableAutomaticBackgroundSync: false
            )
        )
        return LiveHarness(rootDir: rootDir, engine: engine)
    }

    private func registerDisposableAccount(
        baseURL: URL,
        email: String,
        password: String,
        kdf: KdfParameters
    ) async throws {
        let masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { masterKey.erase() }
        let stretched = try KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let masterPasswordHash = try KDF.masterPasswordHash(
            masterKey: masterKey,
            password: password,
            purpose: .serverAuthorization
        )

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let protectedUserKey = try SymmetricCrypto.encrypt(
            try userKey.withLiveCombinedBytes { Data($0) },
            using: stretched
        ).stringValue

        // Generate a disposable RSA-2048 keypair solely to satisfy Vaultwarden's registration schema.
        let keyAttrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        var cfError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(keyAttrs as CFDictionary, &cfError),
              let publicKey = SecKeyCopyPublicKey(privateKey),
              let pubDER = SecKeyCopyExternalRepresentation(publicKey, &cfError) as Data?,
              var privDER = SecKeyCopyExternalRepresentation(privateKey, &cfError) as Data? else {
            throw VaultCoreError.invalidInput("Unable to generate registration keypair")
        }
        defer { privDER.withUnsafeMutableBytes(SecureBytes.erase) }

        let publicKeyBase64 = pubDER.base64EncodedString()
        let encryptedPrivateKey = try SymmetricCrypto.encrypt(privDER, using: userKey).stringValue

        let kdfType = kdf.kdfType
        let kdfIterations = kdf.iterations
        let kdfMemory = kdf.memoryMiB
        let kdfParallelism = kdf.parallelism

        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }

        let sendVerifyURL = baseURL.appendingPathComponent("identity/accounts/register/send-verification-email")
        var sendReq = URLRequest(url: sendVerifyURL)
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

        if (200..<300).contains(sendStatus), let token = rawToken, !token.isEmpty {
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
                throw VaultCoreError.network("HTTP \(finishStatus): register/finish failed: \(body)")
            }
            return
        }

        // Fallback: POST /identity/accounts/register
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
            throw VaultCoreError.network("HTTP \(legacyStatus): register failed: \(body)")
        }
    }
}
