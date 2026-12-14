import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("V5Convergence: scope and writer authority")
struct V5ConvergenceAuthorityTests {
    private func managed(_ h: SyncTestHarness) async throws -> SyncEngine {
        try await h.database.upsertAccount(AccountRow(id: h.accountID, encUserKey: h.protectedUserKey.stringValue))
        try await h.database.upsertSession(AccountSessionRow(accountID: h.accountID, sessionID: h.lease.sessionID))
        try await h.database.activateWriter(h.lease)
        return SyncEngine(api: h.api, database: h.database, keyring: h.keyring,
                          managedProjections: true, boundSubject: h.accountID)
    }

    @Test(arguments: ["missing", "null", "empty", "invalid"])
    func r8OmissionRequiresEvidence(_ mode: String) async throws {
        let h = try await SyncTestHarness()
        do {
            let engine = try await managed(h)
            let profile = ProfileResponse(id: h.accountID, email: "fixture@example.test", key: h.protectedUserKey)
            let item = try await h.makeEncryptedLoginCipher(id: "initial", name: "fixture")
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [item]) }
            _ = try await engine.syncIfNeeded(accountID: h.accountID, lease: h.lease, forceFullSync: true)
            var body: [String: Any] = [
                "profile": ["id": h.accountID, "email": profile.email, "key": h.protectedUserKey.stringValue, "organizations": []] as [String: Any],
                "folders": [], "collections": [], "sends": []
            ]
            switch mode {
            case "null": body["Ciphers"] = NSNull()
            case "empty": body["Ciphers"] = [String]()
            case "invalid": body["Ciphers"] = [["type": 1]]
            default: break
            }
            let decoded = try BitwardenJSON.decoder(preservingSyncScopes: true).decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: body))
            await h.api.setSyncHandler { _, _, _ in decoded }
            let result = try await engine.syncIfNeeded(accountID: h.accountID, lease: h.lease, forceFullSync: true)
            let empty = mode == "empty"
            #expect(result.deletedCiphers == (empty ? 1 : 0))
            #expect(result.droppedMessages.isEmpty == empty)
            #expect(try await h.database.ciphers(accountID: h.accountID).count == (empty ? 0 : 1))
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile) }
            let next = try await engine.syncIfNeeded(accountID: h.accountID, lease: h.lease, forceFullSync: false)
            #expect(next.skippedUnchanged == empty)
            #expect(try await h.database.ciphers(accountID: h.accountID).isEmpty)
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test(arguments: ["folders", "collections", "organizations", "sends", "page", "policies"])
    func r8IndependentScopesAndReopen(_ mode: String) async throws {
        let h = try await SyncTestHarness()
        do {
            let engine = try await managed(h)
            let id = h.accountID, db = h.database
            try await db.upsertOrganizations([OrganizationRow(id: "org", accountID: id)])
            try await db.upsertCollections([CollectionRow(id: "collection", accountID: id, organizationID: "org")])
            try await db.upsertFolders([FolderRow(id: "folder", accountID: id, revisionDate: "2026-01-01T00:00:00Z")])
            var profile: [String: Any] = ["id": id, "email": "fixture@example.test", "key": h.protectedUserKey.stringValue,
                                          "organizations": [["id": "org"]]]
            if mode == "organizations" { profile[mode] = NSNull() }
            var body: [String: Any] = ["profile": profile, "ciphers": [], "folders": [], "collections": [], "sends": []]
            switch mode {
            case "page": body["ContinuationToken"] = "another-page"
            case "policies": body["policies"] = [["enabled": true]]
            case "organizations": break
            default: body[mode] = nil
            }
            let response = try BitwardenJSON.decoder(preservingSyncScopes: true).decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject: body))
            await h.api.setSyncHandler { _, _, _ in response }
            let partial = try await engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: true)
            #expect(partial.partialPull)
            #expect(try await db.organizations(accountID: id).count == 1)
            if ["collections", "organizations", "page"].contains(mode) {
                #expect(try await db.collections(accountID: id).count == 1)
            }
            if ["folders", "page"].contains(mode) { #expect(try await db.folders(accountID: id).count == 1) }
            try await db.suspendAndClose()
            try await db.reopen(passphrase: Data(repeating: 0x5A, count: 32))
            try await db.activateWriter(h.lease)
            #expect(try await db.syncState(accountID: id)?.lastRevisionDate == nil)
            let complete = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: complete) }
            let next = try await engine.syncIfNeeded(accountID: id, lease: h.lease)
            #expect(!next.skippedUnchanged && !next.partialPull)
            #expect(try await db.organizations(accountID: id).isEmpty)
            #expect(try await db.collections(accountID: id).isEmpty)
            #expect(try await db.folders(accountID: id).isEmpty)
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test func r8RejectDuplicateThenRescan() async throws {
        let h = try await SyncTestHarness()
        do {
            let engine = try await managed(h)
            let id = h.accountID
            let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
            let item = try await h.makeEncryptedLoginCipher(id: "confirmed", name: "fixture")
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [item]) }
            _ = try await engine.syncIfNeeded(accountID: id, lease: h.lease)
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [item, item]) }
            await #expect(throws: VaultStorageError.self) {
                _ = try await engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: true)
            }
            #expect(try await h.database.ciphers(accountID: id).count == 1)
            #expect(try await h.database.syncState(accountID: id)?.lastRevisionDate == nil)
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile) }
            let next = try await engine.syncIfNeeded(accountID: id, lease: h.lease)
            #expect(next.deletedCiphers == 1)
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test func revokedOrganizationParksPendingEditWithoutDroppingInput() async throws {
        let h = try await SyncTestHarness()
        do {
            let engine = try await managed(h)
            let db = h.database, id = h.accountID
            let item = try await h.makeEncryptedLoginCipher(id: "pending", name: "edited", organizationID: "org")
            let row = try VaultContainer.makeCipherRow(from: item, accountID: id)
            try await db.upsertOrganizations([OrganizationRow(id: "org", accountID: id)])
            try await db.upsertCiphers([row])
            _ = try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: .update, entityType: .cipher,
                                                       entityID: row.id, payloadJSON: "{}"))
            let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey,
                                          organizations: [ProfileOrganization(id: "org", enabled: false)])
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [item]) }
            let outcome = try await engine.syncIfNeeded(accountID: id, lease: h.lease)
            #expect(outcome.partialPull && outcome.flushedOutboxOperations == 0)
            #expect(try await db.organizations(accountID: id).first?.enabled == false)
            #expect(try await db.outbox(accountID: id).first?.issue == .validationRejected)
            #expect(try await db.cipher(id: row.id, accountID: id) == row)
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test func successfulPullAndInterruptedDelivery() async throws {
        let h = try await SyncTestHarness()
        do {
            let engine = try await managed(h)
            let id = h.accountID
            let item = try await h.makeEncryptedLoginCipher(id: "incoming", name: "fixture")
            let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
            let outgoing = try await h.makeEncryptedLoginCipher(id: "outgoing", name: "fixture")
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [item, outgoing]) }
            _ = try await h.database.enqueueOutbox(OutboxDraft(accountID: id, opType: .delete, entityType: .cipher,
                                                               entityID: "outgoing", payloadJSON: "{}",
                                                               lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(outgoing.revisionDate)))
            await h.api.setDeleteCipherHandler { _, _, _ in throw NetworkingError.offline }
            let result = try await engine.syncIfNeeded(accountID: id, lease: h.lease)
            #expect(!result.partialPull && result.deliveryInterrupted)
            #expect(result.syncedCiphers == 1 && result.flushedOutboxOperations == 0)
            #expect(try await h.database.syncState(accountID: id)?.lastRevisionDate != nil)
            #expect(try await h.database.pendingChangeSummaries(accountID: id).first?.retryAt != nil)
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test func r8StorageRejectsUnsupportedDelete() async throws {
        let h = try await SyncTestHarness()
        do {
            _ = try await managed(h)
            let profile = ProfileResponse(id: h.accountID, email: "fixture@example.test")
            let evidence = InventoryCoverage(accountID: h.accountID, response: SyncResponse(profile: profile),
                                             itemsReady: false, collectionsReady: false)
            let invalid = SyncBatch(accountID: h.accountID, deleteCipherIDs: ["fixture"])
            await #expect(throws: VaultStorageError.self) {
                try await h.database.applySyncBatch(invalid, permit: .session(h.lease), coverage: evidence)
            }
            await #expect(throws: VaultCoreError.locked) { try await h.database.applySyncBatch(invalid) }
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test(arguments: ["cipher", "login", "metadata"])
    func unsupportedReplacementIsReadOnly(_ mode: String) async throws {
        let h = try await SyncTestHarness()
        do {
            let engine = try await managed(h)
            let item = try await h.makeEncryptedLoginCipher(id: "confirmed", name: "fixture")
            let data = try BitwardenJSON.encoder().encode(item)
            var body = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
            switch mode {
            case "cipher": body["futureField"] = ["opaque": true]
            case "login": body["login"] = ["futureField": true]
            default: body["object"] = "cipher"
            }
            let remote = try BitwardenJSON.decoder().decode(CipherResponse.self, from: JSONSerialization.data(withJSONObject: body))
            let profile = ProfileResponse(id: h.accountID, email: "fixture@example.test", key: h.protectedUserKey)
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [remote]) }
            _ = try await engine.syncIfNeeded(accountID: h.accountID, lease: h.lease)
            let stored = try #require(try await h.database.cipher(id: item.id, accountID: h.accountID))
            #expect(stored.edit == (mode == "metadata"))
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    @Test func r8RejectAmbiguousScope() throws {
        let data = Data(#"{"profile":{"id":"id","email":"fixture@example.test"},"ciphers":[],"Ciphers":null}"#.utf8)
        #expect(throws: DecodingError.self) { try BitwardenJSON.decoder(preservingSyncScopes: true).decode(SyncResponse.self, from: data) }
    }

    @Test(arguments: [false, true])
    func r9ChangedKeyRequiresCurrentWriter(_ retire: Bool) async throws {
        let h = try await SyncTestHarness()
        do {
            let engine = try await managed(h)
            let db = h.database, id = h.accountID
            _ = try await db.enqueueOutbox(OutboxDraft(accountID: id, opType: .update, entityType: .cipher,
                                                       entityID: "fixture", payloadJSON: "{}"))
            let profile = ProfileResponse(id: id, email: "fixture@example.test",
                                          key: try SymmetricCrypto.encrypt("fixture", using: h.userKey))
            await h.api.setSyncHandler { _, _, _ in
                if retire { await db.fenceWriter(accountID: id) }
                return SyncResponse(profile: profile)
            }
            do {
                let result = try await engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: true)
                #expect(!retire && result.accountKeyChanged)
            } catch VaultCoreError.locked { #expect(retire) }
            let row = try #require(try await db.outbox(accountID: id).first)
            #expect(row.issue == (retire ? nil : .accountKeyChanged))
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }
}
