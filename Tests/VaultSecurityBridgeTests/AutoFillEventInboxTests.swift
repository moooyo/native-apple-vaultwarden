import Foundation
import os
import Testing
import VaultPrimitives
import VaultStorage
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillOutboxEventStore (SQLite Encrypted Event Outbox)")
struct AutoFillEventInboxTests {
    private func makeBridge(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    @Test("Stages all 4 event kinds in SQLite outbox_mutations, coalesces signCount, supersedes drafts, and seals on disk")
    func roundTripCoalescingAndAcknowledge() async throws {
        let dir = try TempTestDirectory.make(prefix: "OutboxEvent-RoundTrip")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let sqlite = try VaultSQLiteStore(rootDirectory: dir)
        let eventStore = AutoFillOutboxEventStore(keychain: keychain, store: sqlite)

        let now = Date()
        let passkey = StagedPasskeyRegistration(
            accountID: "acct-1",
            cipherID: "cipher-1",
            rpId: "example.com",
            rpName: "Example",
            userName: "alice@example.com",
            userHandle: Data("uh-1".utf8),
            credentialID: Data("cred-1".utf8),
            algorithm: -7,
            pkcs8PrivateKeyBase64URL: Base64URL.encode(Data("pkcs8-secret-bytes".utf8)),
            creationDate: now
        )
        let sc1 = StagedPasskeySignCount(
            accountID: "acct-1", cipherID: "cipher-1", credentialID: Data("cred-1".utf8), signCount: 3, updatedAt: now
        )
        let sc2 = StagedPasskeySignCount(
            accountID: "acct-1", cipherID: "cipher-1", credentialID: Data("cred-1".utf8), signCount: 7, updatedAt: now.addingTimeInterval(5)
        )
        let draft = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-1", state: .draft,
            title: "Example", serviceIdentifier: "example.com", username: "alice", password: "DraftPassword!1",
            createdAt: now, updatedAt: now
        )
        let confirmed = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-1", state: .confirmed,
            title: "Example", serviceIdentifier: "example.com", username: "alice", password: "FinalPassword!2",
            createdAt: now, updatedAt: now.addingTimeInterval(2)
        )
        let standaloneDraft = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-2", state: .draft,
            title: "Other", serviceIdentifier: "other.example", username: "alice", password: "OtherDraft!3",
            createdAt: now, updatedAt: now
        )
        let update = StagedCredentialUpdate(
            accountID: "acct-1",
            event: .unknownPasskey(rpID: "example.com", credentialID: Data("stale".utf8), reportedAt: now),
            createdAt: now
        )

        try await eventStore.append(.passkeyRegistered(passkey))
        try await eventStore.append(.passkeySignCount(sc1))
        try await eventStore.append(.passkeySignCount(sc2))
        try await eventStore.append(.passwordSaved(draft))
        try await eventStore.append(.passwordSaved(confirmed))
        try await eventStore.append(.passwordSaved(standaloneDraft))
        try await eventStore.append(.credentialUpdated(update))

        // Verify SQLite DB file contains NO plaintext passwords or private keys
        await sqlite.closeConnection()
        let rawDB = try Data(contentsOf: dir.appendingPathComponent("openvault.sqlite3"))
        #expect(rawDB.range(of: Data("FinalPassword!2".utf8)) == nil)
        #expect(rawDB.range(of: Data("OtherDraft!3".utf8)) == nil)
        #expect(rawDB.range(of: Data(passkey.pkcs8PrivateKeyBase64URL.utf8)) == nil)

        // Drain returns coalesced max signCount (7), confirmed save, and superseded draft ID
        let drained = try await eventStore.drainSnapshot(accountID: "acct-1")
        #expect(drained.passkeyRegistrations == [passkey])
        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: "cipher-1", credentialID: Data("cred-1".utf8))
        #expect(drained.passkeySignCounts[scKey] == 7)
        #expect(drained.confirmedPasswordSaves == [confirmed])
        #expect(drained.draftPasswordSaves == [standaloneDraft])
        #expect(drained.supersededDraftEventIDs == [draft.id])
        #expect(drained.credentialUpdates == [update])

        // Account isolation
        #expect(try await eventStore.inspectPendingSnapshot(accountID: "acct-2").isEmpty == true)

        // Acknowledge & purge
        try await eventStore.acknowledge(id: passkey.id, accountID: "acct-1")
        await eventStore.acknowledge(ids: [sc1.id, sc2.id], accountID: "acct-1")
        let afterAck = try await eventStore.inspectPendingSnapshot(accountID: "acct-1")
        #expect(afterAck.passkeyRegistrations.isEmpty)
        #expect(afterAck.passkeySignCounts.isEmpty)

        await eventStore.purgeAccount(accountID: "acct-1")
        #expect(try await eventStore.inspectPendingSnapshot(accountID: "acct-1").isEmpty == true)
    }

    @Test("Rejects invalid event payloads and ignores tampered SQLite outbox blobs")
    func rejectsInvalidAndTamperedRows() async throws {
        let dir = try TempTestDirectory.make(prefix: "OutboxEvent-Tamper")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let sqlite = try VaultSQLiteStore(rootDirectory: dir)
        let eventStore = AutoFillOutboxEventStore(keychain: keychain, store: sqlite)

        let invalid = StagedPasswordSave(
            accountID: "acct-1", sessionID: "s1", state: .confirmed,
            title: "Bad", serviceIdentifier: "", username: "a", password: ""
        )
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            try await eventStore.append(.passwordSaved(invalid))
        }

        // Insert a tampered row directly into SQLite outbox_mutations
        let corrupt = OutboxMutation(
            mutationID: "corrupt-1",
            accountID: "acct-1",
            entityType: .autoFillEvent,
            entityID: "corrupt-1",
            operation: .create,
            encPayload: Data("tampered-garbage-bytes-000000000000000".utf8)
        )
        try await sqlite.enqueueOutboxMutation(corrupt)

        let snap = try await eventStore.drainSnapshot(accountID: "acct-1")
        #expect(snap.isEmpty == true)
    }
}

