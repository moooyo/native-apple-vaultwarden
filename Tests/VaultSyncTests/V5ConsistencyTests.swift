import Foundation
import Testing
import VaultPrimitives
@testable import VaultCore

@Suite("V5Consistency: ordered intents and operation evidence", .timeLimit(.minutes(1)))
struct V5ConsistencyTests {
    private func fixture(_ run: (SyncTestHarness, SyncEngine) async throws -> Void) async throws {
        let h = try await SyncTestHarness()
        do {
            let db = h.database, id = h.accountID
            try await db.upsertAccount(AccountRow(id: id, encUserKey: h.protectedUserKey.stringValue))
            try await db.upsertSession(AccountSessionRow(accountID: id, sessionID: h.lease.sessionID))
            try await db.activateWriter(h.lease)
            let engine = SyncEngine(api: h.api, database: db, keyring: h.keyring, managedProjections: true, boundSubject: id)
            try await run(h, engine)
        } catch { await h.cleanup(); throw error }
        await h.cleanup()
    }

    private func accept(_ item: CipherResponse, _ operation: OutboxOpType, in h: SyncTestHarness) async throws {
        let row = try VaultContainer.makeCipherRow(from: item, accountID: h.accountID)
        let payload = try OutboxCipherPayload(type: .login, name: item.name, payload: CipherPayload(from: item)).encodedJSON()
        let command = OutboxDraft(accountID: h.accountID, opType: operation, entityType: .cipher,
                                  entityID: item.id, payloadJSON: operation == .update ? payload : "{}",
                                  lastKnownRevisionDate: row.revisionDate)
        try await h.database.enqueueAndCoalesceOutbox(command, localCipher: row)
    }

    @Test func revisionFidelityAcrossCipherReceiptAndReopen() async throws {
        try await fixture { h, engine in
            let id = h.accountID, db = h.database
            let source = try await h.makeEncryptedLoginCipher(id: "item", name: "first")
            let edit = try await h.makeEncryptedLoginCipher(id: "item", name: "second")
            let first = "2026-12-15T01:01:01.0050001Z"
            let next = "2026-12-15T01:01:01.0050002Z"
            let encoded = try BitwardenJSON.encoder().encode(source)
            var object = try #require(try JSONSerialization.jsonObject(with: encoded) as? [String: Any])
            func response(_ token: String) throws -> CipherResponse {
                object["revisionDate"] = token
                return try BitwardenJSON.decoder().decode(CipherResponse.self, from: JSONSerialization.data(withJSONObject: object))
            }
            let original = try response(first), confirmed = try response(next)
            #expect(SyncEngine.isRemoteAdvanced(lastKnownRevisionDate: first, remoteRevision: confirmed.revision))
            #expect(!SyncEngine.isRemoteAdvanced(lastKnownRevisionDate: next, remoteRevision: original.revision))
            try await accept(original, .update, in: h)
            await h.api.setUpdateCipherHandler { _, request, _, _ in
                #expect(request.lastKnownRevision?.rawValue == first)
                try await accept(edit, .update, in: h)
                return confirmed
            }
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
            try await db.reopen(passphrase: Data(repeating: 0x5a, count: 32))
            try await db.activateWriter(h.lease)
            #expect(try await db.outbox(accountID: id).first?.lastKnownRevisionDate == next)
            await h.api.setUpdateCipherHandler { _, request, _, _ in
                let bytes = try BitwardenJSON.encoder().encode(request)
                let body = try #require(try JSONSerialization.jsonObject(with: bytes) as? [String: Any])
                #expect(body["lastKnownRevisionDate"] as? String == next)
                return confirmed
            }
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
        }
    }

    @Test func r11EditDuringPUT() async throws {
        try await fixture { h, engine in
            let id = h.accountID, db = h.database
            let a = try await h.makeEncryptedLoginCipher(id: "item", name: "a")
            let b = try await h.makeEncryptedLoginCipher(id: "item", name: "b")
            let c = try await h.makeEncryptedLoginCipher(id: "item", name: "c")
            try await accept(a, .update, in: h)
            let original = try #require(try await db.outbox(accountID: id).first)
            await h.api.setUpdateCipherHandler { _, req, _, _ in
                #expect(req.name == a.name)
                try await accept(b, .update, in: h)
                try await accept(c, .update, in: h)
                let chain = try await db.outbox(accountID: id)
                #expect(chain.first == original && chain.count == 2)
                return a
            }
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
            let successor = try #require(try await db.pendingChangeSummaries(accountID: id).first)
            #expect(successor.id != original.id && successor.attemptCount == 0)
            #expect(successor.status == .queued)
            #expect(try await db.cipher(id: a.id, accountID: id)?.encName == c.name.stringValue)
            try await db.suspendAndClose()
            try await db.reopen(passphrase: Data(repeating: 0x5a, count: 32))
            try await db.activateWriter(h.lease)
            await h.api.setUpdateCipherHandler { _, req, _, _ in
                #expect(req.name == c.name && req.lastKnownRevisionDate == a.revisionDate)
                return c
            }
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
            #expect(try await db.outbox(accountID: id).isEmpty)
        }
    }

    @Test(arguments: [false, true]) func r12ReverseAfterDispatch(_ archive: Bool) async throws {
        try await fixture { h, engine in
            let id = h.accountID, db = h.database
            let active = try await h.makeEncryptedLoginCipher(id: "item", name: "a")
            let hidden = try await h.makeEncryptedLoginCipher(id: "item", name: "a", deletedDate: archive ? nil : Date(), archivedDate: archive ? Date() : nil)
            let first: OutboxOpType = archive ? .archive : .trash
            let reverse: OutboxOpType = archive ? .unarchive : .restore
            try await accept(hidden, first, in: h)
            await h.api.setVisibilityHandler { op, _ in
                if op == first {
                    try await accept(active, reverse, in: h)
                    #expect(try await db.outbox(accountID: id).map(\.opType) == [first, reverse])
                    return hidden
                }
                #expect(op == reverse)
                return active
            }
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
            #expect(try await db.outbox(accountID: id).map(\.opType) == [reverse])
            let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
            await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: profile, ciphers: [hidden]) }
            let result = try await engine.syncIfNeeded(accountID: id, lease: h.lease, forceFullSync: true)
            #expect(result.flushedOutboxOperations == 1)
            #expect(try await db.ciphers(accountID: id).map(\.id) == [active.id])
            #expect(try await db.outbox(accountID: id).isEmpty)
        }
    }

    /// The oracle applies user choices to the confirmed state, independently
    /// of the production queue. The transport advances only the remote state.
    private actor VisibilityModel {
        var decisions = [Bool]()
        var requests = [Bool]()
        var remote = false
        var desired: Bool { decisions.last ?? false }
        func accept(hidden: Bool) { decisions.append(hidden) }
        func apply(hidden: Bool) { requests.append(hidden); remote = hidden }
    }

    @Test(arguments: [false, true]) func lostTrashReply(_ reverseBeforeEffect: Bool) async throws {
        try await fixture { h, engine in
            let model = VisibilityModel(), id = h.accountID, db = h.database
            let active = try await h.makeEncryptedLoginCipher(id: "item", name: "a")
            let hidden = try await h.makeEncryptedLoginCipher(id: "item", name: "a", deletedDate: active.revisionDate)
            try await accept(hidden, .trash, in: h)
            await model.accept(hidden: true)
            await h.api.setVisibilityHandler { op, _ in
                if op == .trash {
                    if !reverseBeforeEffect { await model.apply(hidden: true) }
                    try await accept(active, .restore, in: h)
                    await model.accept(hidden: false)
                    if reverseBeforeEffect { await model.apply(hidden: true) }
                    throw NetworkingError.transport(code: URLError.timedOut.rawValue, description: "withheld")
                }
                #expect(op == .restore)
                await model.apply(hidden: false)
                return active
            }
            let interrupted = try await engine.deliverOutbox(accountID: id, lease: h.lease, publishIdentities: false)
            #expect(interrupted.interrupted && interrupted.flushedCount == 0)
            let chain = try await db.outbox(accountID: id)
            #expect(chain.map(\.opType) == [.trash, .restore])
            let head = try #require(chain.first)
            #expect(head.issue != nil)
            #expect(try await !db.hasActiveAttempt(commandID: head.id))
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 0)
            #expect(await model.requests == [true])
            // An explicit review of the lost request must not discard restore.
            let remote = try VaultContainer.makeCipherRow(from: hidden, accountID: id)
            try await db.resolveCipherOutbox(expected: head, serverCipher: remote)
            #expect(try await db.ciphers(accountID: id).count == 1)
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
            let desired = await model.desired
            #expect(await model.remote == desired)
            #expect(await model.requests == [true, false])
            #expect(try await db.outbox(accountID: id).isEmpty)
        }
    }

    @Test(arguments: ["confirmed", "cancelled", "rejected"])
    func deleteDuringEdit(_ result: String) async throws {
        try await fixture { h, engine in
            let id = h.accountID, db = h.database
            let a = try await h.makeEncryptedLoginCipher(id: "item", name: "a")
            let reply = try await h.makeEncryptedLoginCipher(id: a.id, name: "a", revisionDate: a.revisionDate.addingTimeInterval(1))
            try await accept(a, .update, in: h)
            await h.api.setUpdateCipherHandler { _, _, _, _ in
                try await db.enqueueAndCoalesceOutbox(OutboxDraft(
                    accountID: id, opType: .delete, entityType: .cipher, entityID: a.id,
                    payloadJSON: "{}", lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(a.revisionDate)
                ))
                switch result {
                case "cancelled": throw CancellationError()
                case "rejected": throw NetworkingError.httpStatus(409, message: nil, retryAfter: nil)
                default: return reply
                }
            }
            do {
                _ = try await engine.flushOutbox(accountID: id, lease: h.lease)
                #expect(result != "cancelled")
            } catch is CancellationError { #expect(result == "cancelled") }
            let pending = try await db.outbox(accountID: id)
            #expect(try await db.cipher(id: a.id, accountID: id) == nil)
            #expect(pending.last?.opType == .delete)
            #expect(try await db.pendingChangeSummaries(accountID: id).allSatisfy { $0.status != .inFlight })
            if result == "confirmed" {
                #expect(pending.count == 1)
                #expect(pending.last?.lastKnownRevisionDate == BitwardenJSON.formatISO8601Date(reply.revisionDate))
                #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
                #expect(try await db.outbox(accountID: id).isEmpty)
            } else {
                let head = try #require(pending.first)
                #expect(pending.count == 2 && head.issue != nil)
                try await db.resolveCipherOutbox(expected: head, serverCipher: VaultContainer.makeCipherRow(from: reply, accountID: id))
                let next = try #require(try await db.outbox(accountID: id).first)
                #expect(next.id == pending.last?.id && next.issue == .deleteConflict)
                #expect(try await db.cipher(id: a.id, accountID: id) == nil)
                #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 0)
            }
        }
    }

    @Test(arguments: [false, true]) func missingDeleteTarget(_ partial: Bool) async throws {
        try await fixture { h, engine in
            let id = h.accountID, db = h.database
            let item = try await h.makeEncryptedLoginCipher(id: "gone", name: "fixture")
            try await db.enqueueAndCoalesceOutbox(OutboxDraft(
                accountID: id, opType: .delete, entityType: .cipher, entityID: item.id, payloadJSON: "{}",
                lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(item.revisionDate)
            ))
            let profile = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
            await h.api.setSyncHandler { _, _, _ in
                SyncResponse(profile: profile, cipherResults: [], folderResults: [], collectionResults: [],
                             sendResults: partial ? [Failable(error: "omitted")] : [])
            }
            let report = try await engine.syncIfNeeded(accountID: id, lease: h.lease)
            #expect(report.flushedOutboxOperations == 0 && report.partialPull == partial)
            #expect(await h.api.calls.allSatisfy { if case .deleteCipher = $0 { false } else { true } })
            #expect(try await db.pendingChangeSummaries(accountID: id).first?.attemptCount == 0)
        }
    }

    @Test(arguments: ["allowed", "readOnly", "foreign", "missing", "noKey", "disabled"])
    func collectionChangeEvidence(_ mode: String) async throws {
        try await fixture { h, _ in
            let id = h.accountID, db = h.database
            let target = try await h.makeEncryptedLoginCipher(id: "item", name: "a", organizationID: "org", collectionIDs: ["old"])
            try await db.upsertCiphers([VaultContainer.makeCipherRow(from: target, accountID: id)])
            let action = OutboxDraft(accountID: id, opType: .updateCollections, entityType: .cipher, entityID: target.id,
                                     payloadJSON: try OutboxCollectionsPayload(collectionIDs: ["new"]).encodedJSON(),
                                     lastKnownRevisionDate: BitwardenJSON.formatISO8601Date(target.revisionDate))
            _ = try await db.enqueueOutbox(action)
            let row = try #require(try await db.outbox(accountID: id).first)
            let membership = OrganizationRow(id: "org", accountID: id, encOrgKey: mode == "noKey" ? nil : target.name.stringValue,
                                             enabled: mode != "disabled")
            let source = CollectionResponse(id: "old", organizationId: "org", name: target.name, readOnly: false)
            let destination = CollectionResponse(id: "new", organizationId: mode == "foreign" ? "other" : "org",
                                                 name: target.name, readOnly: mode == "readOnly")
            let permitted = try await db.validateCollectionChange(row, target: target, memberships: [membership],
                                                                 collections: mode == "missing" ? [source] : [source, destination])
            #expect(permitted == (mode == "allowed"))
            guard case .skipped(.insufficientCoverage) = try await db.claimAttempt(row, permit: .session(h.lease)) else {
                Issue.record("Direct save bypassed collection evidence")
                return
            }
            #expect(try await !db.hasAttempt(commandID: row.id))
        }
    }

    @Test func folderRenameDuringPUT() async throws {
        try await fixture { h, engine in
            let id = h.accountID, db = h.database
            let a = try await h.makeEncryptedLoginCipher(id: "item", name: "a")
            let b = try await h.makeEncryptedLoginCipher(id: "item", name: "b")
            @Sendable func rename(_ item: CipherResponse) async throws {
                let draft = OutboxDraft(accountID: id, opType: .update, entityType: .folder, entityID: "folder",
                                        payloadJSON: try OutboxFolderPayload(name: item.name).encodedJSON())
                try await db.inTransaction { writer in
                    try writer.upsertFolders([FolderRow(id: "folder", accountID: id, encName: item.name.stringValue,
                                                        revisionDate: BitwardenJSON.formatISO8601Date(item.revisionDate))])
                    try writer.enqueueAndCoalesceOutbox(draft)
                }
            }
            try await rename(a)
            let confirmed = a.revisionDate.addingTimeInterval(30)
            await h.api.setUpdateFolderHandler { target, request, _, _ in
                if request.name == a.name { try await rename(b) } else { #expect(request.name == b.name) }
                return FolderResponse(id: target, name: request.name, revisionDate: confirmed)
            }
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
            #expect(try await db.folder(id: "folder", accountID: id)?.encName == b.name.stringValue)
            let next = try #require(try await db.outbox(accountID: id).first)
            #expect(next.lastKnownRevisionDate == BitwardenJSON.formatISO8601Date(confirmed))
            #expect(try await !db.hasAttempt(commandID: next.id))
            #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 1)
            #expect(try await db.outbox(accountID: id).isEmpty)
        }
    }

    @Test(arguments: ["sends", "ciphers", "folders", "organizations", "page", "badItem", "noItem", "unsupported", "missingParent", "missingKey"])
    func r15IndependentScope(_ mode: String) async throws {
        try await fixture { h, engine in
            let id = h.accountID, db = h.database
            let a = try await h.makeEncryptedLoginCipher(id: "item", name: "a", folderID: mode == "missingParent" ? "p" : nil)
            try await accept(a, .update, in: h)
            let array = try JSONSerialization.jsonObject(with: BitwardenJSON.encoder().encode([a]))
            var profile: [String: Any] = ["id":id,"email":"fixture@example.test","key":h.protectedUserKey.stringValue,"organizations":[]]
            if mode == "organizations" { profile[mode] = nil }
            var body: [String:Any] = ["profile":profile,"folders":[],"collections":[],"ciphers":array,"sends":[]]
            switch mode {
            case "page": body["continuationToken"] = "more"
            case "noItem": body["ciphers"] = []; body["sends"] = nil
            case "missingParent": body["folders"] = nil
            case "missingKey": profile["key"] = nil; body["profile"] = profile
            case "unsupported":
                var items = try #require(array as? [[String: Any]])
                items[0]["unsupportedField"] = "x"
                body["ciphers"] = items
                body["sends"] = nil
            case "badItem": body["ciphers"] = [["type":1]]
            default: body[mode] = nil
            }
            let response = try BitwardenJSON.decoder(preservingSyncScopes: true).decode(SyncResponse.self, from: JSONSerialization.data(withJSONObject:body))
            await h.api.setSyncHandler { _,_,_ in response }
            await h.api.setUpdateCipherHandler { _,_,_,_ in a }
            let send = SendResponse(id: "unverified", accessId: "fixture", type: .text, key: a.name, name: a.name,
                                    revisionDate: a.revisionDate, deletionDate: a.revisionDate.addingTimeInterval(86400))
            if mode == "sends" {
                _ = try await db.cacheSends([send], accountID: id, update: .completeListing)
                _ = try await db.enqueueOutbox(OutboxDraft(accountID:id, opType:.delete, entityType:.send, entityID:"unverified", payloadJSON:"{}"))
            }
            for _ in 0..<3 {
                let report = try await engine.syncIfNeeded(accountID:id,lease:h.lease)
                #expect(report.partialPull && report.revisionDate == nil)
                if mode == "sends" { #expect(report.deferredForCoverage == 1) }
            }
            let calls = await h.api.calls.filter { if case .updateCipher = $0 { true } else { false } }
            let expected = ["sends", "folders", "organizations"].contains(mode) ? 1 : 0
            #expect(calls.count == expected)
            #expect(await h.api.syncCallCount() == 3)
            #expect(try await db.pendingChangeSummaries(accountID:id).allSatisfy { $0.attemptCount == 0 })
            if mode == "sends" {
                try await db.suspendAndClose()
                try await db.reopen(passphrase: Data(repeating: 0x5a, count: 32))
                try await db.activateWriter(h.lease)
                #expect(try await engine.flushOutbox(accountID: id, lease: h.lease) == 0)
                #expect(try await db.outbox(accountID: id).map(\.entityType) == [.send])
                let verified = ProfileResponse(id: id, email: "fixture@example.test", key: h.protectedUserKey)
                await h.api.setSyncHandler { _, _, _ in SyncResponse(profile: verified, ciphers: [a], sends: [send]) }
                let result = try await engine.syncIfNeeded(accountID: id, lease: h.lease)
                #expect(!result.partialPull && result.flushedOutboxOperations == 1)
                #expect(await h.api.calls.filter { if case .deleteSend = $0 { true } else { false } }.count == 1)
                #expect(try await db.outbox(accountID: id).isEmpty)
            }
        }
    }
}
