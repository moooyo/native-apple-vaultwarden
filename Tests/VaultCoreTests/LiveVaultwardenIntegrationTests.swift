import Foundation
import Testing
import VaultCore
import VaultPrimitives
import VaultAutoFillEngine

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
            draft: CipherCreateInput(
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
            draft: CipherCreateInput(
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
        let updatedSummary = try await harness.container.patchCipher(
            accountID: account.id,
            patch: CipherPatch(cipherID: createdLogin.id, name: "GitHub Live Updated")
        )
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
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let wireLogin = try await harness.database.resolveCipherID(createdLogin.id, accountID: account.id)
        let wireFolder = try await harness.database.resolveFolderID(renamedFolder.id, accountID: account.id)
        #expect(wireLogin != createdLogin.id && wireFolder != renamedFolder.id)
        #expect(try await harness.database.cipher(id: createdLogin.id, accountID: account.id)?.folderID == renamedFolder.id)
        #expect(try await harness.database.cipher(id: wireLogin, accountID: account.id) == nil)
        #expect(try await harness.database.resolveSendID(textSend.id, accountID: account.id) != textSend.id)
        #expect(try await harness.database.cachedSend(id: textSend.id, accountID: account.id)?.id == textSend.id)
        let published = try #require(try await harness.container.listSends(accountID: account.id).first { $0.id == textSend.id })
        #expect(published.hasConfirmedShareLink)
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
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        #expect(try await harness.container.pendingChanges(accountID: account.id).isEmpty)
        #expect(try await harness.container.listSends(accountID: account.id).isEmpty)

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
            draft: CipherCreateInput(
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

        // Only the disposable runner opts into using a second loopback name.
        if ProcessInfo.processInfo.environment["OPENVAULT_TEST_RELOCATION"] == "1" {
            try #require(baseURL.scheme == "http" && baseURL.host == "127.0.0.1")
            let port = try #require(baseURL.port)
            let destination = "http://localhost:\(port)"
            let preview = try await harness.container.previewServerRelocation(
                accountID: account.id, serverURL: destination, identityURL: nil, apiURL: nil
            )
            try #require(preview.canRelocate)
            let result = try await harness.container.confirmServerRelocation(
                preview, request: LoginRequest(serverURL: destination, email: email, password: masterPassword)
            )
            guard case .authenticated(let moved) = result else {
                Issue.record("Expected a verified move to the loopback alias")
                return
            }
            #expect(moved.id == account.id && moved.serverURL == destination)
            _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
            let detail = try await harness.container.cipherDetail(accountID: account.id, cipherID: created.id)
            #expect(detail.name == created.name)
        }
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
            draft: CipherCreateInput(
                type: .login,
                name: "Pushed Over SignalR!",
                login: PlaintextLogin(
                    username: "signalr-user",
                    password: "SignalR-Push-Password!"
                )
            )
        )

        _ = try await clientB.container.sync(accountID: accountB.id, forceFullSync: true)
        let wireID = try await clientB.database.resolveCipherID(remoteCreated.id, accountID: accountB.id)
        // Wait up to 10 seconds for Client A to auto-sync via push without manual sync().
        let deadline = ContinuousClock.now + .seconds(10)
        var syncedViaPush = false
        while ContinuousClock.now < deadline {
            let snap = try await clientA.container.vaultSnapshot(accountID: accountA.id, scope: .active)
            if snap.summaries.contains(where: { $0.id == wireID && $0.name == "Pushed Over SignalR!" }) {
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

    @Test("Concurrent edit 409/400 conflict detection and resolution (.keepLocalCopy and .useServer)")
    func concurrentEditConflictAndResolutionFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-conflict-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-Conflict-\(UUID().uuidString.prefix(8))!"

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: masterPassword,
            kdf: .pbkdf2(iterations: 100_000)
        )

        let clientA = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: false)
        defer { clientA.cleanup() }
        let clientB = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: false)
        defer { clientB.cleanup() }

        guard case .authenticated(let accountA) = try await clientA.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )) else {
            Issue.record("Client A sign-in failed")
            return
        }
        guard case .authenticated(let accountB) = try await clientB.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )) else {
            Issue.record("Client B sign-in failed")
            return
        }

        // 1. Client A creates v1; Client B syncs so both hold v1.
        let created = try await clientA.container.createCipher(
            accountID: accountA.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Shared Conflict Note v1",
                notes: "Initial body",
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )
        _ = try await clientA.container.sync(accountID: accountA.id, forceFullSync: true)
        let remoteID = try await clientA.database.resolveCipherID(created.id, accountID: accountA.id)
        _ = try await clientB.container.sync(accountID: accountB.id, forceFullSync: true)

        // Ensure revisionDate advances strictly on server clock (1s granularity safety).
        try await Task.sleep(for: .milliseconds(1100))

        // 2. Client B updates online -> "Server Winner v2".
        _ = try await clientB.container.patchCipher(
            accountID: accountB.id,
            patch: CipherPatch(
                cipherID: remoteID,
                name: "Server Winner v2",
                notes: .replace("Updated remotely by Client B")
            )
        )

        // 3. Client A edits OFFLINE (queued into outbox with stale v1 lastKnownRevisionDate)
        //    then syncs -> Vaultwarden rejects stale update and SyncEngine parks `.updateConflict`.
        let staleRowA = try #require(try await clientA.database.cipher(id: created.id, accountID: accountA.id))
        let localEditA = PlaintextCipher(
            id: created.id,
            type: .secureNote,
            name: "Client A Offline Edit",
            notes: "Edited offline on Client A",
            secureNote: PlaintextSecureNote(type: .generic)
        )
        let encryptedA = try await clientA.keyring.encryptCipher(
            accountID: accountA.id,
            plaintext: localEditA,
            generatePerItemKey: true
        )
        let outboxPayloadA = OutboxCipherPayload(
            type: localEditA.type,
            name: encryptedA.encName,
            notes: encryptedA.encNotes,
            folderId: localEditA.folderID,
            organizationId: localEditA.organizationID,
            favorite: localEditA.favorite,
            reprompt: localEditA.reprompt,
            key: encryptedA.encCipherKey,
            payload: encryptedA.payload
        )
        _ = try await clientA.database.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: accountA.id,
            opType: .update,
            entityType: .cipher,
            entityID: created.id,
            payloadJSON: try outboxPayloadA.encodedJSON(),
            lastKnownRevisionDate: staleRowA.revisionDate
        ))

        _ = try await clientA.container.sync(accountID: accountA.id, forceFullSync: true)
        let conflicts1 = try await clientA.container.pendingOutbox(accountID: accountA.id)
        #expect(conflicts1.count == 1)
        #expect(conflicts1.first?.issue == .updateConflict)

        // 4. Resolve with `.keepLocalCopy` -> original adopts "Server Winner v2" and local edit uploads as a new copy!
        let conflictID1 = try #require(conflicts1.first?.id)
        try await clientA.container.resolveOutboxIssue(
            accountID: accountA.id,
            outboxID: conflictID1,
            action: .keepLocalCopy
        )
        _ = try await clientA.container.sync(accountID: accountA.id, forceFullSync: true)

        let afterKeepCopy = try await clientA.container.vaultSnapshot(accountID: accountA.id, scope: .active)
        let namesAfterKeepCopy = Set(afterKeepCopy.summaries.map(\.name))
        #expect(namesAfterKeepCopy.contains("Server Winner v2"))
        #expect(namesAfterKeepCopy.contains("Client A Offline Edit"))
        #expect(try await clientA.container.pendingOutbox(accountID: accountA.id).isEmpty)

        // 5. Induce a second conflict and resolve with `.useServer`.
        try await Task.sleep(for: .milliseconds(1100))
        _ = try await clientB.container.sync(accountID: accountB.id, forceFullSync: true)
        _ = try await clientB.container.patchCipher(
            accountID: accountB.id,
            patch: CipherPatch(cipherID: remoteID, name: "Server Winner v3")
        )

        let staleRowA2 = try #require(try await clientA.database.cipher(id: created.id, accountID: accountA.id))
        let localEditA2 = PlaintextCipher(
            id: created.id,
            type: .secureNote,
            name: "Client A Discarded Edit",
            notes: "Initial body",
            secureNote: PlaintextSecureNote(type: .generic)
        )
        let encryptedA2 = try await clientA.keyring.encryptCipher(
            accountID: accountA.id,
            plaintext: localEditA2,
            generatePerItemKey: true
        )
        let outboxPayloadA2 = OutboxCipherPayload(
            type: localEditA2.type,
            name: encryptedA2.encName,
            notes: encryptedA2.encNotes,
            folderId: localEditA2.folderID,
            organizationId: localEditA2.organizationID,
            favorite: localEditA2.favorite,
            reprompt: localEditA2.reprompt,
            key: encryptedA2.encCipherKey,
            payload: encryptedA2.payload
        )
        _ = try await clientA.database.enqueueAndCoalesceOutbox(OutboxDraft(
            accountID: accountA.id,
            opType: .update,
            entityType: .cipher,
            entityID: created.id,
            payloadJSON: try outboxPayloadA2.encodedJSON(),
            lastKnownRevisionDate: staleRowA2.revisionDate
        ))

        _ = try await clientA.container.sync(accountID: accountA.id, forceFullSync: true)
        let conflicts2 = try await clientA.container.pendingOutbox(accountID: accountA.id)
        #expect(conflicts2.count == 1)
        #expect(conflicts2.first?.issue == .updateConflict)

        let conflictID2 = try #require(conflicts2.first?.id)
        try await clientA.container.resolveOutboxIssue(
            accountID: accountA.id,
            outboxID: conflictID2,
            action: .useServer
        )

        let finalOriginal = try await clientA.container.cipherDetail(accountID: accountA.id, cipherID: created.id)
        #expect(finalOriginal.name == "Server Winner v3")
        #expect(try await clientA.container.pendingOutbox(accountID: accountA.id).isEmpty)
    }

    @Test("Cipher file attachment: encrypt, createAttachment v2, upload, sync, download, decrypt, and delete")
    func attachmentUploadSyncDownloadDecryptDeleteFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-attach-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-Attach-\(UUID().uuidString.prefix(8))!"

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: masterPassword,
            kdf: .pbkdf2(iterations: 100_000)
        )

        let harness = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: false)
        defer { harness.cleanup() }

        guard case .authenticated(let account) = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )) else {
            Issue.record("Attachment test sign-in failed")
            return
        }

        let created = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .secureNote,
                name: "Attachment Host Note",
                notes: "Holds an encrypted file attachment",
                secureNote: PlaintextSecureNote(type: .generic)
            )
        )

        // 1. Encrypt attachment payload with fresh 64-byte attachment key, wrap key under cipher key.
        let originalPlaintext = Data("Confidential Vaultwarden 1.37.5 attachment payload — OpenVault v2".utf8)
        let plainFileURL = harness.tempDir.appendingPathComponent("spec-report.txt")
        let encFileURL = harness.tempDir.appendingPathComponent("spec-report.enc")
        try originalPlaintext.write(to: plainFileURL)
        #expect(FileManager.default.createFile(atPath: encFileURL.path, contents: nil))

        let attachmentKey = try SymmetricCryptoKey.random()
        defer { attachmentKey.erase() }

        let encryptedSize: Int
        do {
            let input = try FileHandle(forReadingFrom: plainFileURL)
            defer { try? input.close() }
            let output = try FileHandle(forWritingTo: encFileURL)
            defer { try? output.close() }
            encryptedSize = try SendCryptography.writeEncryptedFile(
                from: input,
                to: output,
                using: attachmentKey,
                maximumBytes: 10 * 1_024 * 1_024
            )
        }

        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let remoteID = try await harness.database.resolveCipherID(created.id, accountID: account.id)
        let cipherRow = try #require(try await harness.database.cipher(id: created.id, accountID: account.id))
        let itemKey: SymmetricCryptoKey?
        if let rawEncKey = cipherRow.encCipherKey, let parsedEncKey = try? EncString(parsing: rawEncKey) {
            itemKey = try await harness.keyring.unwrapCipherKey(parsedEncKey, accountID: account.id)
        } else {
            itemKey = nil
        }
        defer { itemKey?.erase() }

        var rawAttachmentKey = attachmentKey.withCombinedBytes { Data($0) }
        defer { rawAttachmentKey.withUnsafeMutableBytes(SecureBytes.erase) }
        let wrappedAttachmentKey = try await harness.keyring.encrypt(
            rawAttachmentKey,
            accountID: account.id,
            cipherKey: itemKey
        )
        let encryptedFileName = try await harness.keyring.encryptString(
            "spec-report.txt",
            accountID: account.id,
            cipherKey: itemKey
        )

        // 2. Upload via BitwardenAPIClient (`POST /api/ciphers/{id}/attachment/v2` + direct upload).
        let port = baseURL.port ?? (baseURL.scheme?.lowercased() == "http" ? 80 : nil)
        let env = try ServerEnvironment(
            baseURL: baseURL,
            allowLoopbackHTTPPort: baseURL.scheme?.lowercased() == "http" ? port : nil
        )
        let client = BitwardenAPIClient(environment: env, authMiddleware: harness.authMiddleware)
        let lease = try #require(await harness.authMiddleware.currentLease(accountID: account.id))

        let uploadInit = try await client.createAttachment(
            cipherID: remoteID,
            request: AttachmentUploadRequest(
                key: wrappedAttachmentKey,
                fileName: encryptedFileName,
                fileSize: encryptedSize
            ),
            accountID: account.id,
            lease: lease
        )
        #expect(!uploadInit.attachmentId.isEmpty)

        let uploadType = FileUploadType(rawValue: uploadInit.fileUploadType) ?? .direct
        try await client.uploadAttachment(
            cipherID: remoteID,
            attachmentID: uploadInit.attachmentId,
            fileURL: encFileURL,
            uploadURL: uploadInit.url,
            uploadType: uploadType,
            accountID: account.id,
            lease: lease
        )

        // 3. Full sync from Vaultwarden and verify attachment metadata appears on cipherDetail.
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let syncedDetail = try await harness.container.cipherDetail(accountID: account.id, cipherID: created.id)
        #expect(syncedDetail.attachments.count == 1)
        #expect(syncedDetail.attachments.first?.id == uploadInit.attachmentId)
        #expect(syncedDetail.attachments.first?.fileName == "spec-report.txt")

        // 4. Fetch download info, download encrypted bytes, decrypt with unwrapped attachment key, and verify byte-exact match.
        let downloadInfo = try await client.attachmentDownloadInfo(
            cipherID: remoteID,
            attachmentID: uploadInit.attachmentId,
            accountID: account.id,
            lease: lease
        )
        let downloadURL: URL
        if downloadInfo.url.scheme == nil {
            downloadURL = try #require(URL(string: downloadInfo.url.absoluteString, relativeTo: baseURL)?.absoluteURL)
        } else {
            downloadURL = downloadInfo.url
        }

        let session = URLSession(configuration: .ephemeral)
        defer { session.invalidateAndCancel() }
        let (downloadedCiphertext, downloadResp) = try await session.data(from: downloadURL)
        #expect((downloadResp as? HTTPURLResponse)?.statusCode == 200)

        let downloadedEncURL = harness.tempDir.appendingPathComponent("downloaded.enc")
        let decryptedOutURL = harness.tempDir.appendingPathComponent("downloaded.plain")
        try downloadedCiphertext.write(to: downloadedEncURL)
        #expect(FileManager.default.createFile(atPath: decryptedOutURL.path, contents: nil))

        let unwrappedKey: SymmetricCryptoKey
        if let serverEncKey = downloadInfo.key {
            let rawKeyBytes = try await harness.keyring.decrypt(
                serverEncKey,
                accountID: account.id,
                cipherKey: itemKey
            )
            unwrappedKey = try SymmetricCryptoKey(combined: rawKeyBytes)
        } else {
            unwrappedKey = attachmentKey.isolatedCopy()
        }
        defer { unwrappedKey.erase() }

        do {
            let input = try FileHandle(forReadingFrom: downloadedEncURL)
            defer { try? input.close() }
            let output = try FileHandle(forWritingTo: decryptedOutURL)
            defer { try? output.close() }
            _ = try SendCryptography.readDecryptedFile(
                from: input,
                to: output,
                using: unwrappedKey,
                maximumBytes: 10 * 1_024 * 1_024
            )
        }
        let recoveredPlaintext = try Data(contentsOf: decryptedOutURL)
        #expect(recoveredPlaintext == originalPlaintext)

        // 5. Delete attachment, re-sync, and verify removal.
        try await client.deleteAttachment(
            cipherID: remoteID,
            attachmentID: uploadInit.attachmentId,
            accountID: account.id,
            lease: lease
        )
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let detailAfterDelete = try await harness.container.cipherDetail(accountID: account.id, cipherID: created.id)
        #expect(detailAfterDelete.attachments.isEmpty)

        // Exercise the host's durable staging and finalization, not only the wire client.
        let staged = try await harness.container.uploadAttachment(
            accountID: account.id, cipherID: created.id, fileURL: plainFileURL,
            fileName: "staged.txt", repromptPassword: nil
        )
        let stagedID = try #require(staged.attachments.first?.id)
        #expect(try await harness.container.pendingFileUploads(accountID: account.id).isEmpty)
        let roundTrip = try await harness.container.downloadAttachment(
            accountID: account.id, cipherID: created.id, attachmentID: stagedID, repromptPassword: nil
        )
        #expect(roundTrip.data == originalPlaintext)
        _ = try await harness.container.deleteAttachment(
            accountID: account.id, cipherID: created.id, attachmentID: stagedID, repromptPassword: nil
        )
    }

    @Test("Login with Device: live Vaultwarden requester/approver approve, decrypt without master password, TOCTOU rejection, and deny")
    func loginWithDeviceApproveAndDenyLiveFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-device-login-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-DeviceLogin-\(UUID().uuidString.prefix(8))!"

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: masterPassword,
            kdf: .pbkdf2(iterations: 100_000)
        )

        let approver = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: false)
        let requester = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: false)
        defer {
            approver.cleanup()
            requester.cleanup()
        }

        // 1. Device A (approver) signs in with master password and creates a secret Login item.
        guard case .authenticated(let approverAccount) = try await approver.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )) else {
            Issue.record("Approver sign-in failed")
            return
        }

        let secretPassword = "LiveDeviceApprovalSecret!\(UUID().uuidString.prefix(8))"
        let createdItem = try await approver.container.createCipher(
            accountID: approverAccount.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Live Device Login Test Item",
                login: PlaintextLogin(
                    username: "device-user@example.test",
                    password: secretPassword,
                    uris: [PlaintextUri(uri: "https://vault.example.test", match: .domain)]
                )
            )
        )

        // 1b. Register Device B once as a known device on Vaultwarden, then sign out completely
        // (matching Bitwarden/Vaultwarden's security policy that Login with Device is only allowed
        // from a previously authenticated device identifier).
        guard case .authenticated(let initialB) = try await requester.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )) else {
            Issue.record("Requester initial known-device sign-in failed")
            return
        }
        try await requester.container.signOut(accountID: initialB.id)
        #expect(try await requester.container.accounts().isEmpty)

        // 2. Device B (now completely signed out) initiates Login with Device (no master password).
        let pendingReq = try await requester.container.requestDeviceLogin(
            serverURL: baseURL.absoluteString,
            identityURL: nil,
            apiURL: nil,
            email: email
        )
        let fingerprintWords = try #require(try parseEFFFingerprintWords(pendingReq.fingerprintPhrase))
        #expect(fingerprintWords.count == 5)

        // Polling before approval returns `.pending`.
        let beforePoll = try await requester.container.pollDeviceLogin(
            requestID: pendingReq.requestID,
            twoFactorProvider: nil,
            twoFactorToken: nil,
            rememberTwoFactor: false
        )
        #expect(beforePoll == .pending)

        // 3. Device A fetches pending requests from Vaultwarden and matches the 5-word fingerprint phrase.
        let pendingOnA = try await approver.container.pendingDeviceApprovals(accountID: approverAccount.id)
        let matchingApproval = try #require(pendingOnA.first { $0.id == pendingReq.requestID })
        #expect(matchingApproval.fingerprintPhrase == pendingReq.fingerprintPhrase)

        // 4. TOCTOU protection: approving with a mismatched phrase MUST fail locally before approving on server.
        await #expect(throws: VaultCoreError.self) {
            try await approver.container.respondToDeviceApproval(
                accountID: approverAccount.id,
                requestID: pendingReq.requestID,
                approve: true,
                expectedFingerprintPhrase: "wrong-phrase-must-never-approve-request"
            )
        }

        // 5. Device A approves with the verified 5-word fingerprint phrase.
        try await approver.container.respondToDeviceApproval(
            accountID: approverAccount.id,
            requestID: pendingReq.requestID,
            approve: true,
            expectedFingerprintPhrase: matchingApproval.fingerprintPhrase
        )

        // 6. Device B polls Vaultwarden, unwraps UserKey with its ephemeral RSA-2048 private key, and signs in.
        let approvedPoll = try await requester.container.pollDeviceLogin(
            requestID: pendingReq.requestID,
            twoFactorProvider: nil,
            twoFactorToken: nil,
            rememberTwoFactor: false
        )
        guard case .authenticated(let requesterAccount) = approvedPoll else {
            Issue.record("Expected .authenticated after live Vaultwarden approval, got \(approvedPoll)")
            return
        }
        #expect(requesterAccount.id != approverAccount.id)
        #expect(requesterAccount.email == approverAccount.email)
        #expect(requesterAccount.isUnlocked)

        // 7. Device B syncs from Vaultwarden and decrypts Device A's secret password without ever seeing the master password.
        _ = try await requester.container.sync(accountID: requesterAccount.id, forceFullSync: true)
        let decryptedPassword = try await requester.container.revealSecret(
            accountID: requesterAccount.id,
            cipherID: try await approver.database.resolveCipherID(createdItem.id, accountID: approverAccount.id),
            field: .password,
            repromptPassword: nil
        )
        #expect(decryptedPassword == secretPassword)

        // 8. Deny flow against live Vaultwarden (sign out Device B and request again with its known device ID).
        try await requester.container.signOut(accountID: requesterAccount.id)

        let denyReq = try await requester.container.requestDeviceLogin(
            serverURL: baseURL.absoluteString,
            identityURL: nil,
            apiURL: nil,
            email: email
        )
        try await approver.container.respondToDeviceApproval(
            accountID: approverAccount.id,
            requestID: denyReq.requestID,
            approve: false,
            expectedFingerprintPhrase: nil
        )
        let deniedPoll = try await requester.container.pollDeviceLogin(
            requestID: denyReq.requestID,
            twoFactorProvider: nil,
            twoFactorToken: nil,
            rememberTwoFactor: false
        )
        #expect(deniedPoll == .denied)
        let afterDenyPoll = try await requester.container.pollDeviceLogin(
            requestID: denyReq.requestID,
            twoFactorProvider: nil,
            twoFactorToken: nil,
            rememberTwoFactor: false
        )
        #expect(afterDenyPoll == .expired)
    }

    @Test("In-app 2FA management: live Vaultwarden enroll Authenticator TOTP, recovery code, sign in with 2FA, and disable")
    func inAppTwoFactorManagementLiveFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)
        let email = "ov-twofa-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let masterPassword = "OpenVault-TwoFA-\(UUID().uuidString.prefix(8))!"

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: masterPassword,
            kdf: .pbkdf2(iterations: 100_000)
        )

        let harness = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: false)
        defer { harness.cleanup() }

        guard case .authenticated(let account) = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        )) else {
            Issue.record("Initial sign-in failed")
            return
        }

        // 1. Verify Authenticator is initially disabled.
        let initial = try await harness.container.twoFactorProviderStatuses(accountID: account.id)
        #expect(initial.first(where: { $0.provider == .authenticator })?.enabled == false)

        // 2. Begin setup and confirm with live RFC 6238 TOTP code.
        let setup = try await harness.container.beginAuthenticatorTwoFactorSetup(
            accountID: account.id,
            masterPassword: masterPassword
        )
        #expect(!setup.secretKey.isEmpty)
        let totpConfig = try TOTP.parse(setup.otpauthURI)
        // Use the previous 30s window (T-1, accepted within Vaultwarden's +/-1 step tolerance)
        // for enrollment so Step 4's immediate TOTP login in window T does not trip RFC 6238 replay protection.
        let enrollCode = TOTP.code(for: totpConfig, at: Date().addingTimeInterval(-30))
        try await harness.container.enableAuthenticatorTwoFactor(
            accountID: account.id,
            masterPassword: masterPassword,
            secretKey: setup.secretKey,
            verificationCode: enrollCode
        )

        let afterEnable = try await harness.container.twoFactorProviderStatuses(accountID: account.id)
        #expect(afterEnable.first(where: { $0.provider == .authenticator })?.enabled == true)

        // 3. Fetch recovery code from live Vaultwarden.
        let recovery = try await harness.container.twoFactorRecoveryCode(
            accountID: account.id,
            masterPassword: masterPassword
        )
        #expect(!recovery.code.isEmpty)

        // 4. Sign out and verify fresh sign-in challenges for Authenticator 2FA, then succeeds with TOTP code.
        try await harness.container.signOut(accountID: account.id)
        let challengeOutcome = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword
        ))
        guard case .twoFactorRequired(let providers, _) = challengeOutcome else {
            Issue.record("Expected .twoFactorRequired after enabling Authenticator 2FA, got \(challengeOutcome)")
            return
        }
        #expect(providers.contains(.authenticator))

        let loginCode = TOTP.code(for: totpConfig, at: Date())
        let verifiedOutcome = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: masterPassword,
            twoFactorProvider: .authenticator,
            twoFactorToken: loginCode
        ))
        guard case .authenticated(let reauthedAccount) = verifiedOutcome else {
            Issue.record("Expected .authenticated with TOTP 2FA code, got \(verifiedOutcome)")
            return
        }

        // 5. Disable Authenticator 2FA and verify it returns to disabled.
        try await harness.container.disableTwoFactorProvider(
            accountID: reauthedAccount.id,
            provider: .authenticator,
            masterPassword: masterPassword
        )
        let afterDisable = try await harness.container.twoFactorProviderStatuses(accountID: reauthedAccount.id)
        #expect(afterDisable.first(where: { $0.provider == .authenticator })?.enabled == false)
    }

    @Test("Master password change & PBKDF2-to-Argon2id KDF upgrade against live Vaultwarden")
    func liveMasterPasswordAndKDFUpgradeFlow() async throws {
        let baseURL = try #require(LiveIntegrationEnv.serverURL)

        let email = "ov-kdf-pwd-\(UUID().uuidString.prefix(8).lowercased())@example.test"
        let initialPassword = "InitialLivePassword!2026"
        let updatedPassword = "RotatedLivePassword#2027"
        let initialKdf = KdfParameters.pbkdf2(iterations: 600_000)

        try await registerDisposableAccount(
            baseURL: baseURL,
            email: email,
            password: initialPassword,
            kdf: initialKdf
        )

        let harness = try makeLiveContainer(baseURL: baseURL, enableRealtimePush: true)
        defer { harness.cleanup() }

        guard case .authenticated(let account) = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: initialPassword
        )) else {
            Issue.record("Initial sign-in failed")
            return
        }
        #expect(account.kdfType == KdfType.pbkdf2)

        // Create a cipher before KDF/password rotation to verify UserKey preservation.
        let saved = try await harness.container.createCipher(
            accountID: account.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Pre-Rotation Secret",
                login: PlaintextLogin(username: "rotate-user", password: "PreserveMe!99")
            )
        )

        // 1. Upgrade KDF from PBKDF2-SHA256 to Argon2id on live Vaultwarden.
        let targetArgon2 = KdfParameters.argon2id(iterations: 3, memoryMiB: 64, parallelism: 4)
        let kdfResult = try await harness.container.changeKDF(
            accountID: account.id,
            masterPassword: initialPassword,
            newParameters: targetArgon2
        )
        #expect(kdfResult.account.kdfType == KdfType.argon2id)
        #expect(kdfResult.account.kdfIterations == 3)
        #expect(kdfResult.account.kdfMemory == 64)
        #expect(kdfResult.account.kdfParallelism == 4)
        #expect(!kdfResult.sessionRequiresReauth)

        // Verify local lock + unlock works with the new Argon2id KDF, and server sync still succeeds.
        _ = await harness.container.lock(accountID: account.id)
        _ = try await harness.container.unlockWithMasterPassword(
            accountID: account.id,
            password: initialPassword
        )
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)

        // 2. Change master password on live Vaultwarden.
        let pwdResult = try await harness.container.changeMasterPassword(
            accountID: account.id,
            currentPassword: initialPassword,
            newPassword: updatedPassword,
            hint: "rotated-hint"
        )
        #expect(!pwdResult.sessionRequiresReauth)

        // Old password must fail local unlock; new password must unlock and decrypt the original cipher.
        _ = await harness.container.lock(accountID: account.id)
        await #expect(throws: VaultCoreError.invalidCredentials) {
            _ = try await harness.container.unlockWithMasterPassword(
                accountID: account.id,
                password: initialPassword
            )
        }
        _ = try await harness.container.unlockWithMasterPassword(
            accountID: account.id,
            password: updatedPassword
        )

        // Fresh sign-out + sign-in with the new password and Argon2id KDF must succeed and decrypt the cipher.
        try await harness.container.signOut(accountID: account.id)
        guard case .authenticated(let reauthed) = try await harness.container.signIn(LoginRequest(
            serverURL: baseURL.absoluteString,
            email: email,
            password: updatedPassword
        )) else {
            Issue.record("Sign-in with rotated master password failed")
            return
        }
        #expect(reauthed.kdfType == KdfType.argon2id)
        _ = try await harness.container.sync(accountID: reauthed.id, forceFullSync: true)
        let revealed = try await harness.container.revealSecret(
            accountID: reauthed.id,
            cipherID: saved.id,
            field: .password
        )
        #expect(revealed == "PreserveMe!99")
    }

    // MARK: - Helpers

    private struct LiveHarness {
        let container: VaultContainer
        let database: VaultDatabase
        let keyring: VaultKeyring
        let authMiddleware: AuthMiddleware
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
        let keyring = VaultKeyring()
        let authMiddleware = AuthMiddleware()
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "live.test.group", service: "live.test"),
            itemStore: LiveInMemoryKeychainStore(),
            secureEnclave: nil
        )
        let port = baseURL.port ?? (baseURL.scheme?.lowercased() == "http" ? 80 : nil)
        let allowPort: Int? = (baseURL.scheme?.lowercased() == "http") ? port : nil

        let config = VaultContainerConfiguration(
            allowLoopbackHTTPPort: allowPort,
            sshAgentSocketPath: tempDir.appendingPathComponent("ssh.sock").path,
            enableRealtimePush: enableRealtimePush
        )
        let container = VaultContainer(
            database: database,
            keyring: keyring,
            keychain: keychain,
            authMiddleware: authMiddleware,
            configuration: config
        )
        return LiveHarness(
            container: container,
            database: database,
            keyring: keyring,
            authMiddleware: authMiddleware,
            tempDir: tempDir
        )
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
