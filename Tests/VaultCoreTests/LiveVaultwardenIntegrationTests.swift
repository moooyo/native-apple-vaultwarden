import Foundation
import Security
import Testing
import VaultAutoFillEngine
import VaultCore
import VaultPrimitives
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

        let harness = try makeLiveSession(baseURL: baseURL)
        defer { harness.cleanup() }

        let outcome = try await harness.session.signIn(
            serverURL: baseURL.absoluteString,
            email: email,
            masterPassword: masterPassword
        )
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected immediate authentication for fresh PBKDF2 account")
            return
        }
        #expect(account.kdfConfig.kdfType == 0)
        #expect(account.isUnlocked)

        // 1. Initial sync + revision-date unchanged short-circuit
        let firstSync = try await harness.session.sync(forceFullSync: true)
        #expect(!firstSync.skippedUnchanged)
        let secondSync = try await harness.session.sync(forceFullSync: false)
        #expect(secondSync.skippedUnchanged)

        // 2. Folder create -> rename
        let folder = try await harness.session.createFolder(name: "Engineering")
        let renamedFolder = try await harness.session.renameFolder(id: folder.id, name: "Platform Eng")
        #expect(renamedFolder.name == "Platform Eng")

        // 3. Create Login (with TOTP + URI) and Secure Note
        let createdLogin = try await harness.session.createCipher(
            PlaintextCipher(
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

        let createdNote = try await harness.session.createCipher(
            PlaintextCipher(
                type: .secureNote,
                name: "Recovery Note",
                notes: "BACKUP-CODE-1234",
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )
        #expect(createdNote.type == .secureNote)

        // 4. In-memory query, search, JIT detail decryption, live TOTP
        let allActive = try await harness.session.queryCiphers(filter: VaultFilter(scope: .active))
        #expect(allActive.count >= 2)
        #expect(try await harness.session.folders().contains { $0.id == renamedFolder.id })

        let searchHits = try await harness.session.queryCiphers(
            filter: VaultFilter(scope: .active, type: .login, searchQuery: "github")
        )
        #expect(searchHits.map(\.id).contains(createdLogin.id))

        let detail = try await harness.session.cipherDetail(id: createdLogin.id)
        #expect(detail.login?.password == "S3cure!LivePassword#99")

        let totp = try await harness.session.totpCode(cipherID: createdLogin.id)
        #expect(totp?.code.count == 6)

        // 5. Update -> Clone -> Archive/Unarchive -> Trash/Restore
        var updatedDetail = detail
        updatedDetail.name = "GitHub Live Updated"
        updatedDetail.login?.password = "N3w!LivePassword#100"
        let updatedSummary = try await harness.session.updateCipher(updatedDetail)
        #expect(updatedSummary.name == "GitHub Live Updated")
        #expect(try await harness.session.cipherDetail(id: createdLogin.id).login?.password == "N3w!LivePassword#100")

        let cloned = try await harness.session.cloneCipher(id: createdLogin.id)
        #expect(cloned.id != createdLogin.id)

        _ = try await harness.session.archiveCipher(id: createdNote.id)
        #expect(try await harness.session.queryCiphers(filter: VaultFilter(scope: .archived)).map(\.id).contains(createdNote.id))
        _ = try await harness.session.unarchiveCipher(id: createdNote.id)

        try await harness.session.softDeleteCipher(id: cloned.id)
        #expect(try await harness.session.queryCiphers(filter: VaultFilter(scope: .trashed)).map(\.id).contains(cloned.id))
        _ = try await harness.session.restoreCipher(id: cloned.id)
        try await harness.session.deleteCipherPermanently(id: cloned.id)

        // 6. Attachment upload -> download -> delete
        let sampleAttachmentURL = harness.rootDir.appendingPathComponent("recovery-sample.txt")
        let attachmentBytes = Data("openvault-live-attachment-payload-2026".utf8)
        try attachmentBytes.write(to: sampleAttachmentURL)
        let withAttachment = try await harness.session.uploadAttachment(
            cipherID: createdLogin.id,
            fileURL: sampleAttachmentURL
        )
        let uploaded = try #require(withAttachment.attachments.first)
        #expect(uploaded.fileName == "recovery-sample.txt")

        let downloaded = try await harness.session.downloadAttachment(
            cipherID: createdLogin.id,
            attachmentID: uploaded.id
        )
        #expect(downloaded.data == attachmentBytes)

        let afterDeleteAtt = try await harness.session.deleteAttachment(
            cipherID: createdLogin.id,
            attachmentID: uploaded.id
        )
        #expect(afterDeleteAtt.attachments.isEmpty)

        // 7. Bitwarden Send create -> list -> detail -> delete
        let createdSend = try await harness.session.createSend(
            draft: SendDraftInput(
                type: .text,
                name: "Live Integration Send",
                notes: "Temporary secret",
                text: "one-time-token-9876",
                textHidden: true,
                maxAccessCount: 2,
                deletionDate: Date().addingTimeInterval(86_400),
                hideEmail: true,
                disabled: false
            )
        )
        #expect(createdSend.name == "Live Integration Send")
        let sends = try await harness.session.listSends()
        #expect(sends.map(\.id).contains(createdSend.id))
        let sendDetail = try await harness.session.sendDetail(id: createdSend.id)
        #expect(sendDetail.text == "one-time-token-9876")
        try await harness.session.deleteSend(id: createdSend.id)

        // 8. Lock -> re-unlock from persisted VaultSQLiteStore -> verify cached items & fresh sync
        await harness.session.lockAll()
        await #expect(throws: VaultCoreError.locked) {
            _ = try await harness.session.allSummaries()
        }

        let unlocked = try await harness.session.unlockWithPassword(masterPassword, accountID: account.id)
        #expect(unlocked.isUnlocked)
        #expect(try await harness.session.allSummaries().count >= 2)
        let postUnlockSync = try await harness.session.sync(forceFullSync: true)
        #expect(postUnlockSync.cipherCount >= 2)

        // 9. Clean up & sign out
        try await harness.session.deleteFolder(id: renamedFolder.id)
        try await harness.session.signOut(accountID: account.id)
        #expect(try await harness.session.accounts().isEmpty)
    }

    @Test("Argon2id account: register, sign in, create item, sync, and relock")
    func argon2idEndToEndFlow() async throws {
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

        let harness = try makeLiveSession(baseURL: baseURL)
        defer { harness.cleanup() }

        let outcome = try await harness.session.signIn(
            serverURL: baseURL.absoluteString,
            email: email,
            masterPassword: masterPassword
        )
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected authentication for Argon2id account")
            return
        }
        #expect(account.kdfConfig.kdfType == 1)
        #expect(account.isUnlocked)

        let created = try await harness.session.createCipher(
            PlaintextCipher(
                type: .login,
                name: "Argon2 Test Login",
                login: PlaintextLogin(username: "argon2@example.test", password: "Argon2-Secret-Password!")
            )
        )
        let syncOutcome = try await harness.session.sync(forceFullSync: true)
        #expect(syncOutcome.cipherCount == 1)

        await harness.session.lockAll()
        _ = try await harness.session.unlockWithPassword(masterPassword, accountID: account.id)
        let detail = try await harness.session.cipherDetail(id: created.id)
        #expect(detail.login?.password == "Argon2-Secret-Password!")
    }

    // MARK: - Live Harness & Synthetic Vaultwarden Registration

    private struct LiveHarness {
        let rootDir: URL
        let session: VaultSession

        func cleanup() {
            try? FileManager.default.removeItem(at: rootDir)
        }
    }

    private func makeLiveSession(baseURL: URL) throws -> LiveHarness {
        let rootDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-live-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: rootDir, withIntermediateDirectories: true)

        let fileStore = try VaultSQLiteStore(rootDirectory: rootDir)
        let privateKC = InMemoryKeychainItemStore()
        let sharedKC = InMemoryKeychainItemStore()
        let se = InMemorySecureEnclaveKeyStore()
        let privateKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "live.private", service: "dev.openvault.live.private"),
            itemStore: privateKC,
            secureEnclave: se
        )
        let sharedKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "live.shared", service: "dev.openvault.live.shared"),
            itemStore: sharedKC,
            secureEnclave: se
        )
        let loopbackPort: Int? = (baseURL.scheme?.lowercased() == "http") ? (baseURL.port ?? 80) : nil
        let session = VaultSession(
            fileStore: fileStore,
            keyring: VaultKeyring(),
            keychain: sharedKeychain,
            sessionTokenStore: KeychainSessionTokenStore(keychain: privateKeychain),
            autoFillAccessState: AutoFillAccessStateStore(keychain: sharedKeychain),
            snapshotStore: AutoFillSnapshotStore(directoryURL: rootDir.appendingPathComponent("snapshots", isDirectory: true)),
            eventInbox: AutoFillEventInbox(
                keychain: sharedKeychain,
                directoryURL: rootDir.appendingPathComponent("inbox", isDirectory: true)
            ),
            identityPublisher: NoopCredentialIdentityPublisher(),
            configuration: VaultSessionConfiguration(
                allowLoopbackHTTPPort: loopbackPort,
                enableAutomaticBackgroundSync: false
            )
        )
        return LiveHarness(rootDir: rootDir, session: session)
    }

    private func registerDisposableAccount(
        baseURL: URL,
        email: String,
        password: String,
        kdf: KdfParameters
    ) async throws {
        var masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: kdf)
        defer { masterKey.erase() }
        let stretched = KeyStretch.stretchMasterKey(masterKey)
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
                throw VaultCoreError.serverError(statusCode: finishStatus, message: "register/finish failed: \(body)")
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
            throw VaultCoreError.serverError(statusCode: legacyStatus, message: "register failed: \(body)")
        }
    }
}
