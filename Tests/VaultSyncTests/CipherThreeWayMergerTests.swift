import Foundation
import Testing
import VaultCrypto
import VaultKeyring
import VaultNetwork
import VaultProtocol
import VaultStorage
import VaultSync

@Suite("Field-Level 3-Way Cipher Sync Merge")
struct CipherThreeWayMergerTests {

    // MARK: - Pure Merger Unit Tests

    @Test("Disjoint scalar and collection edits across login, URIs, passkeys, custom fields, and history merge cleanly")
    func disjointLoginEditsMergeCleanly() {
        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        let t1 = t0.addingTimeInterval(60)
        let t2 = t0.addingTimeInterval(120)

        let basePasskey = PlaintextPasskey(
            credentialID: "cred-base",
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: "base-key",
            rpID: "example.com",
            userName: "alice",
            counter: "2"
        )
        let localNewPasskey = PlaintextPasskey(
            credentialID: "cred-local",
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: "local-key",
            rpID: "example.com",
            userName: "alice",
            counter: "0"
        )
        let remoteNewPasskey = PlaintextPasskey(
            credentialID: "cred-remote",
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: "remote-key",
            rpID: "example.com",
            userName: "alice",
            counter: "0"
        )

        let base = PlaintextCipher(
            id: "c-1",
            type: .login,
            name: "Example",
            notes: "Original note",
            folderID: "folder-a",
            collectionIDs: ["col-1", "col-2"],
            favorite: false,
            reprompt: 0,
            login: PlaintextLogin(
                username: "alice@example.com",
                password: "old-password",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [
                    PlaintextUri(uri: "https://example.com", match: .domain),
                    PlaintextUri(uri: "https://legacy.example.com", match: .host),
                ],
                passkeys: [basePasskey],
                passwordRevisionDate: t0
            ),
            fields: [
                PlaintextField(type: .text, name: "PIN", value: "1234"),
                PlaintextField(type: .text, name: "Legacy", value: "drop-me"),
            ],
            passwordHistory: [
                PlaintextPasswordHistory(password: "very-old", lastUsedDate: t0.addingTimeInterval(-600))
            ],
            revisionDate: t0
        )

        // Local device offline: edits notes, toggles favorite, removes legacy URI, adds local URI,
        // adds local passkey, removes Legacy custom field, adds Recovery custom field, updates PIN.
        var local = base
        local.notes = "Updated offline note"
        local.favorite = true
        local.collectionIDs = ["col-1", "col-local"]
        local.login?.uris = [
            PlaintextUri(uri: "https://example.com", match: .domain),
            PlaintextUri(uri: "https://local.example.com", match: .host),
        ]
        var localBasePasskey = basePasskey
        localBasePasskey.counter = "4"
        local.login?.passkeys = [localBasePasskey, localNewPasskey]
        local.fields = [
            PlaintextField(type: .text, name: "PIN", value: "5678"),
            PlaintextField(type: .hidden, name: "Recovery", value: "ABCD-1234"),
        ]

        // Remote device: rotates password + passwordHistory, moves folder, edits username,
        // adds remote URI, adds remote passkey, advances base passkey counter to 9, adds Support field.
        var remote = base
        remote.folderID = "folder-b"
        remote.collectionIDs = ["col-1", "col-2", "col-remote"]
        remote.login?.username = "alice+new@example.com"
        remote.login?.password = "rotated-remote-password"
        remote.login?.passwordRevisionDate = t2
        remote.login?.uris = [
            PlaintextUri(uri: "https://example.com", match: .domain),
            PlaintextUri(uri: "https://legacy.example.com", match: .host),
            PlaintextUri(uri: "https://remote.example.com", match: .startsWith),
        ]
        var remoteBasePasskey = basePasskey
        remoteBasePasskey.counter = "9"
        remote.login?.passkeys = [remoteBasePasskey, remoteNewPasskey]
        remote.fields = [
            PlaintextField(type: .text, name: "PIN", value: "1234"),
            PlaintextField(type: .text, name: "Legacy", value: "drop-me"),
            PlaintextField(type: .text, name: "Support", value: "tier-1"),
        ]
        remote.passwordHistory = [
            PlaintextPasswordHistory(password: "old-password", lastUsedDate: t1),
            PlaintextPasswordHistory(password: "very-old", lastUsedDate: t0.addingTimeInterval(-600)),
        ]
        remote.revisionDate = t2

        let result = CipherThreeWayMerger.merge(base: base, local: local, remote: remote)
        guard case .merged(let merged) = result else {
            Issue.record("Expected clean 3-way merge, got \(result)")
            return
        }

        #expect(merged.name == "Example")
        #expect(merged.notes == "Updated offline note")
        #expect(merged.folderID == "folder-b")
        #expect(merged.favorite == true)
        #expect(merged.collectionIDs == ["col-1", "col-remote", "col-local"])
        #expect(merged.login?.username == "alice+new@example.com")
        #expect(merged.login?.password == "rotated-remote-password")
        #expect(merged.login?.passwordRevisionDate == t2)
        #expect(merged.login?.totp == "JBSWY3DPEHPK3PXP")

        // URIs: legacy removed by local, both remote and local additions preserved.
        #expect(merged.login?.uris == [
            PlaintextUri(uri: "https://example.com", match: .domain),
            PlaintextUri(uri: "https://remote.example.com", match: .startsWith),
            PlaintextUri(uri: "https://local.example.com", match: .host),
        ])

        // Passkeys: base counter resolved monotonically to max(4, 9) == "9", both new passkeys preserved.
        let passkeysByID = Dictionary(uniqueKeysWithValues: (merged.login?.passkeys ?? []).compactMap { pk in
            pk.credentialID.map { ($0, pk) }
        })
        #expect(passkeysByID.count == 3)
        #expect(passkeysByID["cred-base"]?.counter == "9")
        #expect(passkeysByID["cred-local"] == localNewPasskey)
        #expect(passkeysByID["cred-remote"] == remoteNewPasskey)

        // Custom fields: Legacy removed, PIN updated to 5678, Support and Recovery both kept.
        #expect(merged.fields == [
            PlaintextField(type: .text, name: "PIN", value: "5678"),
            PlaintextField(type: .text, name: "Support", value: "tier-1"),
            PlaintextField(type: .hidden, name: "Recovery", value: "ABCD-1234"),
        ])

        // Password history union sorted newest-first without duplicates.
        #expect(merged.passwordHistory.map(\.password) == ["old-password", "very-old"])
    }

    @Test("Identical convergent edits on both devices resolve without conflict")
    func convergentEditsMergeCleanly() {
        let base = PlaintextCipher(
            id: "c-conv",
            type: .login,
            name: "GitHub",
            notes: "old",
            login: PlaintextLogin(username: "u1", password: "p1")
        )
        var local = base
        local.notes = "same-new-note"
        local.login?.password = "same-rotated-pass"

        var remote = base
        remote.notes = "same-new-note"
        remote.login?.password = "same-rotated-pass"

        let result = CipherThreeWayMerger.merge(base: base, local: local, remote: remote)
        guard case .merged(let merged) = result else {
            Issue.record("Expected convergent merge, got \(result)")
            return
        }
        #expect(merged.notes == "same-new-note")
        #expect(merged.login?.password == "same-rotated-pass")
    }

    @Test("Same-field divergent edits, passkey key divergence, and structural changes report conflicts")
    func conflictingEditsReportExactFields() {
        let base = PlaintextCipher(
            id: "c-conf",
            type: .login,
            name: "Bank",
            notes: "base-note",
            login: PlaintextLogin(
                username: "alice",
                password: "p0",
                passkeys: [PlaintextPasskey(credentialID: "pk-1", keyValue: "k0", counter: "1")]
            ),
            fields: [PlaintextField(type: .text, name: "Code", value: "111")]
        )

        var local = base
        local.login?.password = "local-pass"
        local.fields = [PlaintextField(type: .text, name: "Code", value: "222")]

        var remote = base
        remote.login?.password = "remote-pass"
        remote.fields = [PlaintextField(type: .text, name: "Code", value: "333")]

        let scalarConflict = CipherThreeWayMerger.merge(base: base, local: local, remote: remote)
        guard case .conflict(let fields) = scalarConflict else {
            Issue.record("Expected conflict, got \(scalarConflict)")
            return
        }
        #expect(fields.contains("login.password"))
        #expect(fields.contains("fields.Code"))

        // Non-counter passkey mutation conflict on the same credentialID.
        var localPK = base
        localPK.login?.passkeys = [PlaintextPasskey(credentialID: "pk-1", keyValue: "k-local", counter: "2")]
        var remotePK = base
        remotePK.login?.passkeys = [PlaintextPasskey(credentialID: "pk-1", keyValue: "k-remote", counter: "3")]
        let pkConflict = CipherThreeWayMerger.merge(base: base, local: localPK, remote: remotePK)
        #expect(pkConflict == .conflict(fields: ["login.passkeys"]))

        // Remote trash must never auto-merge.
        var remoteTrashed = base
        remoteTrashed.deletedDate = Date(timeIntervalSince1970: 1_767_226_000)
        #expect(CipherThreeWayMerger.merge(base: base, local: local, remote: remoteTrashed) == .conflict(fields: ["deletedDate"]))

        // Remote archive must never auto-merge.
        var remoteArchived = base
        remoteArchived.archivedDate = Date(timeIntervalSince1970: 1_767_226_000)
        #expect(CipherThreeWayMerger.merge(base: base, local: local, remote: remoteArchived) == .conflict(fields: ["archivedDate"]))

        // Type mismatch must never auto-merge.
        var wrongType = base
        wrongType.type = .secureNote
        #expect(CipherThreeWayMerger.merge(base: base, local: wrongType, remote: base) == .conflict(fields: ["type"]))
    }

    @Test("Card, Identity, SecureNote, and SSHKey disjoint edits merge cleanly")
    func nonLoginCipherTypesMergeCleanly() {
        // Card: local updates expYear, remote updates cardholderName.
        let cardBase = PlaintextCipher(
            id: "card-1",
            type: .card,
            name: "Corp Card",
            card: PlaintextCard(cardholderName: "Alice", brand: "Visa", number: "4111", expMonth: "01", expYear: "2026", code: "123")
        )
        var cardLocal = cardBase
        cardLocal.card?.expYear = "2029"
        var cardRemote = cardBase
        cardRemote.card?.cardholderName = "Alice Smith"
        if case .merged(let mergedCard) = CipherThreeWayMerger.merge(base: cardBase, local: cardLocal, remote: cardRemote) {
            #expect(mergedCard.card?.expYear == "2029")
            #expect(mergedCard.card?.cardholderName == "Alice Smith")
            #expect(mergedCard.card?.code == "123")
        } else {
            Issue.record("Expected clean Card 3-way merge")
        }

        // Identity: local updates phone, remote updates city + postalCode.
        let idBase = PlaintextCipher(
            id: "id-1",
            type: .identity,
            name: "Home",
            identity: PlaintextIdentity(firstName: "Alice", city: "OldCity", postalCode: "10001", phone: "555-0100")
        )
        var idLocal = idBase
        idLocal.identity?.phone = "555-0199"
        var idRemote = idBase
        idRemote.identity?.city = "NewCity"
        idRemote.identity?.postalCode = "94107"
        if case .merged(let mergedID) = CipherThreeWayMerger.merge(base: idBase, local: idLocal, remote: idRemote) {
            #expect(mergedID.identity?.phone == "555-0199")
            #expect(mergedID.identity?.city == "NewCity")
            #expect(mergedID.identity?.postalCode == "94107")
        } else {
            Issue.record("Expected clean Identity 3-way merge")
        }

        // SSH Key: local updates name + notes, remote updates keyFingerprint.
        let sshBase = PlaintextCipher(
            id: "ssh-1",
            type: .sshKey,
            name: "Prod Key",
            notes: "v1",
            sshKey: PlaintextSshKey(privateKey: "priv", publicKey: "pub", keyFingerprint: "SHA256:old")
        )
        var sshLocal = sshBase
        sshLocal.notes = "v2-local"
        var sshRemote = sshBase
        sshRemote.sshKey?.keyFingerprint = "SHA256:new"
        if case .merged(let mergedSSH) = CipherThreeWayMerger.merge(base: sshBase, local: sshLocal, remote: sshRemote) {
            #expect(mergedSSH.notes == "v2-local")
            #expect(mergedSSH.sshKey?.keyFingerprint == "SHA256:new")
        } else {
            Issue.record("Expected clean SSHKey 3-way merge")
        }
    }

    // MARK: - End-to-End SyncEngine Integration Tests

    @Test("SyncEngine automatically 3-way merges disjoint offline edits across coalesced updates and flushes merged cipher")
    func syncEngineAutoMergesDisjointOfflineConflictAndFlushes() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        let t1 = t0.addingTimeInterval(300)
        let t2 = t0.addingTimeInterval(600)
        let t0ISO = BitwardenJSON.formatISO8601Date(t0)

        // 1. Initial sync downloads base cipher (with per-item key and an attachment).
        let basePlaintext = PlaintextCipher(
            id: "c-merge-1",
            type: .login,
            name: "Portal",
            notes: "base notes",
            favorite: false,
            login: PlaintextLogin(
                username: "alice",
                password: "password-v1",
                uris: [PlaintextUri(uri: "https://portal.example.com", match: .domain)]
            )
        )
        let baseEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: basePlaintext,
            generatePerItemKey: true
        )
        let itemKey = try await harness.keyring.unwrapCipherKey(
            try #require(baseEnc.encCipherKey),
            accountID: harness.accountID
        )
        defer { itemKey.erase() }
        let serverAttachment = AttachmentModel(
            id: "att-keep-1",
            url: "https://files.example.com/att-keep-1",
            fileName: try await harness.keyring.encryptString("backup.txt", accountID: harness.accountID, cipherKey: itemKey),
            key: nil,
            size: "128",
            sizeName: "128 B"
        )
        let baseResponse = CipherResponse(
            id: "c-merge-1",
            type: .login,
            name: baseEnc.encName,
            notes: baseEnc.encNotes,
            favorite: false,
            reprompt: 0,
            login: baseEnc.payload.login,
            attachments: [serverAttachment],
            key: baseEnc.encCipherKey,
            revisionDate: t0,
            creationDate: t0
        )

        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [baseResponse]
            )
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease, forceFullSync: true)

        // 2. Capture base OutboxCipherPayload from the synced local row, then enqueue TWO coalesced
        // offline edits (edit 1: notes, edit 2: favorite + new URI) verifying basePayloadJSON stays at t0.
        let baseOutboxPayload = OutboxCipherPayload(
            type: .login,
            name: baseResponse.name,
            notes: baseResponse.notes,
            favorite: false,
            reprompt: 0,
            key: baseResponse.key,
            payload: CipherPayload(from: baseResponse)
        )
        let basePayloadJSON = try baseOutboxPayload.encodedJSON()

        var localEdit1 = basePlaintext
        localEdit1.notes = "offline note step 1"
        let enc1 = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: localEdit1,
            existingEncCipherKey: baseResponse.key,
            existingAttachments: [serverAttachment]
        )
        let payload1JSON = try OutboxCipherPayload(
            type: .login,
            name: enc1.encName,
            notes: enc1.encNotes,
            favorite: false,
            reprompt: 0,
            key: enc1.encCipherKey,
            payload: enc1.payload
        ).encodedJSON()
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-merge-1",
                payloadJSON: payload1JSON,
                lastKnownRevisionDate: t0ISO,
                basePayloadJSON: basePayloadJSON
            )
        )

        var localEdit2 = localEdit1
        localEdit2.notes = "offline note final"
        localEdit2.favorite = true
        localEdit2.login?.uris.append(PlaintextUri(uri: "https://alt.example.com", match: .host))
        let enc2 = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: localEdit2,
            existingEncCipherKey: baseResponse.key,
            existingAttachments: [serverAttachment]
        )
        let payload2JSON = try OutboxCipherPayload(
            type: .login,
            name: enc2.encName,
            notes: enc2.encNotes,
            favorite: true,
            reprompt: 0,
            key: enc2.encCipherKey,
            payload: enc2.payload
        ).encodedJSON()
        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-merge-1",
                payloadJSON: payload2JSON,
                lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(t0.addingTimeInterval(10)),
                basePayloadJSON: "{\"should-be-ignored\":true}"
            )
        )

        // Confirm coalesced outbox row retained the ORIGINAL t0 basePayloadJSON and lastKnownRevisionDate.
        let coalescedOutbox = try await harness.database.outbox(accountID: harness.accountID)
        #expect(coalescedOutbox.count == 1)
        #expect(coalescedOutbox[0].lastKnownRevisionDate == t0ISO)
        #expect(coalescedOutbox[0].basePayloadJSON == basePayloadJSON)

        // 3. Meanwhile another device rotated the password on the server (t1 > t0).
        var remotePlaintext = basePlaintext
        remotePlaintext.login?.password = "rotated-on-other-device"
        remotePlaintext.login?.username = "alice.updated"
        let remoteEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: remotePlaintext,
            existingEncCipherKey: baseResponse.key,
            existingAttachments: [serverAttachment]
        )
        let remoteResponse = CipherResponse(
            id: "c-merge-1",
            type: .login,
            name: remoteEnc.encName,
            notes: remoteEnc.encNotes,
            favorite: false,
            reprompt: 0,
            login: remoteEnc.payload.login,
            attachments: [serverAttachment],
            key: remoteEnc.encCipherKey,
            revisionDate: t1,
            creationDate: t0
        )

        actor Capture {
            var request: CipherRequest?
            func store(_ req: CipherRequest) { request = req }
        }
        let capture = Capture()

        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t1.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [remoteResponse]
            )
        }
        await harness.api.setUpdateCipherHandler { id, request, _, _ in
            await capture.store(request)
            return CipherResponse(
                id: id,
                organizationId: request.organizationId,
                folderId: request.folderId,
                type: request.type,
                name: request.name,
                notes: request.notes,
                favorite: request.favorite,
                reprompt: request.reprompt,
                login: request.login,
                attachments: [serverAttachment],
                key: request.key,
                revisionDate: t2,
                creationDate: t0
            )
        }

        // 4. Reconnect and sync -> should auto-merge AND flush in one pass!
        let outcome = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        #expect(outcome.mergedConflicts == 1)
        #expect(outcome.flushedOutboxOperations == 1)
        #expect(try await harness.database.outbox(accountID: harness.accountID).isEmpty)

        // Verify the PUT request sent to the server used remote revisionDate t1, preserved per-item key & attachments,
        // and carried BOTH local and remote edits!
        let sentRequest = try #require(await capture.request)
        #expect(sentRequest.lastKnownRevisionDate == t1)
        #expect(sentRequest.key == remoteResponse.key)
        #expect(sentRequest.favorite == true)

        let storedRow = try #require(try await harness.database.cipher(id: "c-merge-1", accountID: harness.accountID))
        let decryptedFinal = try await harness.keyring.decryptDetail(
            accountID: harness.accountID,
            record: CipherRecordInput(
                id: storedRow.id,
                accountID: storedRow.accountID,
                type: try #require(CipherType(rawValue: storedRow.type)),
                folderID: storedRow.folderID,
                organizationID: storedRow.organizationID,
                favorite: storedRow.favorite,
                reprompt: storedRow.reprompt,
                revisionDate: t2,
                encName: try EncString(parsing: try #require(storedRow.encName)),
                encNotes: try storedRow.encNotes.map { try EncString(parsing: $0) },
                encBlob: storedRow.encBlob,
                encCipherKey: try storedRow.encCipherKey.map { try EncString(parsing: $0) }
            )
        )
        #expect(decryptedFinal.notes == "offline note final")
        #expect(decryptedFinal.favorite == true)
        #expect(decryptedFinal.login?.username == "alice.updated")
        #expect(decryptedFinal.login?.password == "rotated-on-other-device")
        #expect(decryptedFinal.login?.uris.map(\.uri) == ["https://portal.example.com", "https://alt.example.com"])
        #expect(decryptedFinal.attachments.map(\.id) == ["att-keep-1"])
    }

    @Test("SyncEngine parks true same-field conflicts and locked-keyring conflicts as .updateConflict without overwriting")
    func syncEngineParksTrueConflictAndLockedFallback() async throws {
        let harness = try await SyncTestHarness()
        defer { Task { await harness.cleanup() } }

        let t0 = Date(timeIntervalSince1970: 1_767_225_600)
        let t1 = t0.addingTimeInterval(300)
        let t0ISO = BitwardenJSON.formatISO8601Date(t0)

        let basePlaintext = PlaintextCipher(
            id: "c-true-conflict",
            type: .login,
            name: "Email",
            login: PlaintextLogin(username: "alice", password: "base-password")
        )
        let baseEnc = try await harness.keyring.encryptCipher(accountID: harness.accountID, plaintext: basePlaintext)
        let baseResponse = CipherResponse(
            id: "c-true-conflict",
            type: .login,
            name: baseEnc.encName,
            login: baseEnc.payload.login,
            key: baseEnc.encCipherKey,
            revisionDate: t0
        )

        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [baseResponse]
            )
        }
        _ = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease, forceFullSync: true)

        let basePayloadJSON = try OutboxCipherPayload(
            type: .login,
            name: baseResponse.name,
            key: baseResponse.key,
            payload: CipherPayload(from: baseResponse)
        ).encodedJSON()

        // Local edits password -> "local-password"
        var localPlain = basePlaintext
        localPlain.login?.password = "local-password"
        let localEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: localPlain,
            existingEncCipherKey: baseResponse.key
        )
        let localPayloadJSON = try OutboxCipherPayload(
            type: .login,
            name: localEnc.encName,
            key: localEnc.encCipherKey,
            payload: localEnc.payload
        ).encodedJSON()

        try await harness.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-true-conflict",
                payloadJSON: localPayloadJSON,
                lastKnownRevisionDate: t0ISO,
                basePayloadJSON: basePayloadJSON
            )
        )

        // Remote ALSO edits password -> "remote-password"
        var remotePlain = basePlaintext
        remotePlain.login?.password = "remote-password"
        let remoteEnc = try await harness.keyring.encryptCipher(
            accountID: harness.accountID,
            plaintext: remotePlain,
            existingEncCipherKey: baseResponse.key
        )
        let remoteResponse = CipherResponse(
            id: "c-true-conflict",
            type: .login,
            name: remoteEnc.encName,
            login: remoteEnc.payload.login,
            key: remoteEnc.encCipherKey,
            revisionDate: t1
        )

        await harness.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t1.timeIntervalSince1970 * 1000))
        }
        await harness.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "alice@example.com", key: harness.protectedUserKey),
                ciphers: [remoteResponse]
            )
        }

        let outcome = try await harness.engine.syncIfNeeded(accountID: harness.accountID, lease: harness.lease)
        #expect(outcome.mergedConflicts == 0)
        #expect(outcome.flushedOutboxOperations == 0)

        let parkedRows = try await harness.database.outbox(accountID: harness.accountID)
        #expect(parkedRows.count == 1)
        #expect(parkedRows[0].issue == .updateConflict)

        // Locked keyring fallback: even a disjoint edit must safely park as `.updateConflict` when locked.
        let harness2 = try await SyncTestHarness(accountID: "acct-locked-merge")
        defer { Task { await harness2.cleanup() } }
        let bEnc2 = try await harness2.keyring.encryptCipher(accountID: harness2.accountID, plaintext: basePlaintext)
        let bResp2 = CipherResponse(
            id: "c-locked-1",
            type: .login,
            name: bEnc2.encName,
            login: bEnc2.payload.login,
            key: bEnc2.encCipherKey,
            revisionDate: t0
        )
        await harness2.api.setSyncHandler { accountID, _, _ in
            SyncResponse(
                profile: ProfileResponse(id: accountID, email: "a@example.com", key: harness2.protectedUserKey),
                ciphers: [bResp2]
            )
        }
        _ = try await harness2.engine.syncIfNeeded(accountID: harness2.accountID, lease: harness2.lease, forceFullSync: true)

        var localDisjoint = basePlaintext
        localDisjoint.notes = "local-disjoint"
        let lEnc2 = try await harness2.keyring.encryptCipher(accountID: harness2.accountID, plaintext: localDisjoint, existingEncCipherKey: bResp2.key)
        try await harness2.database.enqueueAndCoalesceOutbox(
            OutboxDraft(
                accountID: harness2.accountID,
                opType: .update,
                entityType: .cipher,
                entityID: "c-locked-1",
                payloadJSON: try OutboxCipherPayload(type: .login, name: lEnc2.encName, notes: lEnc2.encNotes, key: lEnc2.encCipherKey, payload: lEnc2.payload).encodedJSON(),
                lastKnownRevisionDate: t0ISO,
                basePayloadJSON: try OutboxCipherPayload(type: .login, name: bResp2.name, key: bResp2.key, payload: CipherPayload(from: bResp2)).encodedJSON()
            )
        )

        var remoteDisjoint = basePlaintext
        remoteDisjoint.login?.username = "remote-user"
        let rEnc2 = try await harness2.keyring.encryptCipher(accountID: harness2.accountID, plaintext: remoteDisjoint, existingEncCipherKey: bResp2.key)
        let rResp2 = CipherResponse(id: "c-locked-1", type: .login, name: rEnc2.encName, login: rEnc2.payload.login, key: rEnc2.encCipherKey, revisionDate: t1)
        await harness2.api.setRevisionDateHandler { _, _ in
            RevisionDateResponse(milliseconds: Int64(t1.timeIntervalSince1970 * 1000))
        }
        await harness2.api.setSyncHandler { accountID, _, _ in
            SyncResponse(profile: ProfileResponse(id: accountID, email: "a@example.com", key: harness2.protectedUserKey), ciphers: [rResp2])
        }

        // Lock keyring before sync.
        await harness2.keyring.lock(accountID: harness2.accountID)
        let lockedOutcome = try await harness2.engine.syncIfNeeded(accountID: harness2.accountID, lease: harness2.lease)
        #expect(lockedOutcome.mergedConflicts == 0)
        #expect(lockedOutcome.flushedOutboxOperations == 0)
        let lockedRows = try await harness2.database.outbox(accountID: harness2.accountID)
        #expect(lockedRows.count == 1)
        #expect(lockedRows[0].issue == .updateConflict)
    }
}
