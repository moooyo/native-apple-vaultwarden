import Foundation
import os
import Testing
import VaultPrimitives
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillEventInbox (Encrypted File Queue)")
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

    @Test("Stages all 4 event kinds, coalesces signCount in-place, supersedes drafts, encrypts on disk, and fires notifications")
    func roundTripCoalescingAndAcknowledge() async throws {
        let dir = try TempTestDirectory.make(prefix: "Inbox-RoundTrip")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let notifiedCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let inbox = AutoFillEventInbox(keychain: keychain, directoryURL: dir) {
            notifiedCount.withLock { $0 += 1 }
        }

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
        let expiredDraft = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-expired", state: .draft,
            title: "Old", serviceIdentifier: "old.example", username: "alice", password: "OldDraftPassword!9",
            createdAt: now.addingTimeInterval(-30 * 3600),
            updatedAt: now.addingTimeInterval(-30 * 3600)
        )
        let update = StagedCredentialUpdate(
            accountID: "acct-1",
            event: .unknownPasskey(rpID: "example.com", credentialID: Data("stale".utf8), reportedAt: now),
            createdAt: now
        )

        try await inbox.append(.passkeyRegistered(passkey))
        try await inbox.append(.passkeySignCount(sc1))
        try await inbox.append(.passkeySignCount(sc2)) // coalesced in-place over sc1
        try await inbox.append(.passwordSaved(draft))
        try await inbox.append(.passwordSaved(confirmed)) // supersedes draft in-place
        try await inbox.append(.passwordSaved(standaloneDraft))
        try await inbox.append(.passwordSaved(expiredDraft))
        try await inbox.append(.credentialUpdated(update)) // prunes expiredDraft (>24h)

        #expect(notifiedCount.withLock { $0 } == 8)
        // passkey + coalesced sc2 + confirmed + standaloneDraft + update = 5
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 5)
        #expect(try await inbox.pendingCount(accountID: "acct-2") == 0)
        #expect(try await inbox.hasAnyPendingEvents() == true)

        // Verify encrypted `.ovbox` file on disk contains NO plaintext passwords or private keys
        let fileURL = AutoFillEventInbox.inboxFileURL(in: dir, accountID: "acct-1")
        let rawBytes = try Data(contentsOf: fileURL)
        #expect(rawBytes.range(of: Data("FinalPassword!2".utf8)) == nil)
        #expect(rawBytes.range(of: Data("OtherDraft!3".utf8)) == nil)
        #expect(rawBytes.range(of: Data(passkey.pkcs8PrivateKeyBase64URL.utf8)) == nil)

        // Host drain returns coalesced signCount (7) and valid events.
        let drained = try await inbox.drainSnapshot(accountID: "acct-1")
        #expect(drained.passkeyRegistrations == [passkey])
        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: "cipher-1", credentialID: Data("cred-1".utf8))
        #expect(drained.passkeySignCounts[scKey] == 7)
        #expect(drained.passkeySignCountUpdates.map(\.signCount) == [7])
        #expect(drained.signCountEventIDsByKey[scKey] == [sc2.id])
        #expect(drained.confirmedPasswordSaves == [confirmed])
        #expect(drained.draftPasswordSaves == [standaloneDraft])
        #expect(drained.credentialUpdates == [update])

        // Idempotent acknowledge and batch acknowledge.
        try await inbox.acknowledge(id: passkey.id, accountID: "acct-1")
        try await inbox.acknowledge(id: passkey.id, accountID: "acct-1")
        await inbox.acknowledge(ids: [sc2.id], accountID: "acct-1")
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 3)

        await inbox.clearAccount(accountID: "acct-1")
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 0)
        #expect(try await inbox.hasAnyPendingEvents() == false)
    }

    @Test("Quarantines corrupt encrypted inbox file on drain instead of silently deleting it")
    func quarantinesCorruptInboxFileOnDrain() async throws {
        let dir = try TempTestDirectory.make(prefix: "Inbox-Corrupt")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let inbox = AutoFillEventInbox(keychain: keychain, directoryURL: dir) {}

        let valid = StagedCredentialUpdate(
            accountID: "acct-1",
            event: .unusedPassword(domain: "example.com", userName: "alice", reportedAt: Date())
        )
        try await inbox.append(.credentialUpdated(valid))

        let fileURL = AutoFillEventInbox.inboxFileURL(in: dir, accountID: "acct-1")
        let corruptPayload = Data("OVB1corrupt-ciphertext-payload-bytes-0000000000".utf8)
        try corruptPayload.write(to: fileURL)

        let snap = try await inbox.drainSnapshot(accountID: "acct-1")
        #expect(snap.isEmpty == true)
        #expect(FileManager.default.fileExists(atPath: fileURL.path) == false)

        let quarantined = try FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent.hasPrefix("\(fileURL.lastPathComponent).corrupt-") }
        #expect(quarantined.count == 1)
        #expect(try Data(contentsOf: quarantined[0]) == corruptPayload)
    }
}
