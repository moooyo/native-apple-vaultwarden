import Foundation
import os
import Testing
import VaultPrimitives
import VaultStorage
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillOutboxEventStore (Write-Only Asymmetric SQLite Event Outbox)")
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

    @Test("Write-only asymmetric sealing: headless append succeeds while locked, locked keyring cannot decrypt, and expired drafts are flagged")
    func roundTripWriteOnlyAsymmetricAndDraftExpiry() async throws {
        let dir = try TempTestDirectory.make(prefix: "OutboxEvent-RoundTrip")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let sqlite = try VaultSQLiteStore(rootDirectory: dir)
        let eventStore = AutoFillOutboxEventStore(keychain: keychain, store: sqlite)

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let keyring = VaultKeyring()
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        try await eventStore.publishRecipientPublicKey(accountID: "acct-1", keyring: keyring)

        // Lock keyring before non-UI headless appends to prove write-only sealing needs no UserKey.
        await keyring.lockAll()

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
        let freshDraft = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-1", state: .draft,
            title: "Example", serviceIdentifier: "example.com", username: "alice", password: "FreshDraftPassword!1",
            createdAt: now, updatedAt: now
        )
        let staleDraft = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-old", state: .draft,
            title: "Old", serviceIdentifier: "old.example", username: "alice", password: "StaleDraftPassword!2",
            createdAt: now.addingTimeInterval(-90_000), updatedAt: now.addingTimeInterval(-90_000)
        )
        let update = StagedCredentialUpdate(
            accountID: "acct-1",
            event: .unknownPasskey(rpID: "example.com", credentialID: Data("stale".utf8), reportedAt: now),
            createdAt: now
        )

        try await eventStore.append(.passkeyRegistered(passkey))
        try await eventStore.append(.passkeySignCount(sc1))
        try await eventStore.append(.passkeySignCount(sc2))
        try await eventStore.append(.passwordSaved(freshDraft))
        try await eventStore.append(.passwordSaved(staleDraft))
        try await eventStore.append(.credentialUpdated(update))

        // Locked keyring MUST NOT be able to decrypt any staged secret (write-only invariant).
        let lockedSnap = try await eventStore.inspectPendingSnapshot(accountID: "acct-1", keyring: keyring, now: now)
        #expect(lockedSnap.isEmpty == true)

        // Verify SQLite DB file contains NO plaintext passwords or private keys
        await sqlite.closeConnection()
        let rawDB = try Data(contentsOf: dir.appendingPathComponent("openvault.sqlite3"))
        #expect(rawDB.range(of: Data("FreshDraftPassword!1".utf8)) == nil)
        #expect(rawDB.range(of: Data("StaleDraftPassword!2".utf8)) == nil)
        #expect(rawDB.range(of: Data(passkey.pkcs8PrivateKeyBase64URL.utf8)) == nil)

        // Unlock keyring to decrypt and verify coalesced signCount, fresh draft, and expired draft cleanup.
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        let drained = try await eventStore.drainSnapshot(accountID: "acct-1", keyring: keyring, now: now)
        #expect(drained.passkeyRegistrations == [passkey])
        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: "cipher-1", credentialID: Data("cred-1".utf8))
        #expect(drained.passkeySignCounts[scKey] == 7)
        #expect(drained.draftPasswordSaves == [freshDraft])
        #expect(drained.expiredDraftEventIDs == [staleDraft.id])
        #expect(drained.credentialUpdates == [update])

        // Account isolation
        #expect(try await eventStore.inspectPendingSnapshot(accountID: "acct-2", keyring: keyring).isEmpty == true)

        // Acknowledge & purge
        try await eventStore.acknowledge(id: passkey.id, accountID: "acct-1")
        await eventStore.acknowledge(ids: [sc1.id, sc2.id], accountID: "acct-1")
        let afterAck = try await eventStore.inspectPendingSnapshot(accountID: "acct-1", keyring: keyring, now: now)
        #expect(afterAck.passkeyRegistrations.isEmpty)
        #expect(afterAck.passkeySignCounts.isEmpty)

        await eventStore.purgeAccount(accountID: "acct-1")
        #expect(try await eventStore.inspectPendingSnapshot(accountID: "acct-1", keyring: keyring).isEmpty == true)
    }

    @Test("Rejects invalid event payloads and ignores tampered SQLite outbox blobs")
    func rejectsInvalidAndTamperedRows() async throws {
        let dir = try TempTestDirectory.make(prefix: "OutboxEvent-Tamper")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let sqlite = try VaultSQLiteStore(rootDirectory: dir)
        let eventStore = AutoFillOutboxEventStore(keychain: keychain, store: sqlite)

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let keyring = VaultKeyring()
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        try await eventStore.publishRecipientPublicKey(accountID: "acct-1", keyring: keyring)

        let invalid = StagedPasswordSave(
            accountID: "acct-1", sessionID: "s1", state: .draft,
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
            encPayload: Data("tampered-garbage-bytes-00000000000000000000000000000".utf8)
        )
        try await sqlite.enqueueOutboxMutation(corrupt)

        let snap = try await eventStore.drainSnapshot(accountID: "acct-1", keyring: keyring)
        #expect(snap.isEmpty == true)
    }
}
