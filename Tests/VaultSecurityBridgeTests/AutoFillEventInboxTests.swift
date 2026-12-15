import Foundation
import os
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("AutoFillEventInbox (Keychain Queue)")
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

    @Test("Stages all 4 event kinds, batches signCount event IDs, supersedes drafts, and fires notifications")
    func roundTripCoalescingAndAcknowledge() async throws {
        let keychain = makeBridge()
        let notifiedCount = OSAllocatedUnfairLock<Int>(initialState: 0)
        let inbox = AutoFillEventInbox(keychain: keychain) {
            notifiedCount.withLock { $0 += 1 }
        }

        let t0 = Date(timeIntervalSince1970: 1_700_000_000)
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
            creationDate: t0
        )
        let sc1 = StagedPasskeySignCount(
            accountID: "acct-1", cipherID: "cipher-1", credentialID: Data("cred-1".utf8), signCount: 3, updatedAt: t0
        )
        let sc2 = StagedPasskeySignCount(
            accountID: "acct-1", cipherID: "cipher-1", credentialID: Data("cred-1".utf8), signCount: 7, updatedAt: t0.addingTimeInterval(5)
        )
        let draft = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-1", state: .draft,
            title: "Example", serviceIdentifier: "example.com", username: "alice", password: "DraftPassword!1",
            createdAt: t0, updatedAt: t0
        )
        let confirmed = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-1", state: .confirmed,
            title: "Example", serviceIdentifier: "example.com", username: "alice", password: "FinalPassword!2",
            createdAt: t0, updatedAt: t0.addingTimeInterval(2)
        )
        let standaloneDraft = StagedPasswordSave(
            accountID: "acct-1", sessionID: "sess-2", state: .draft,
            title: "Other", serviceIdentifier: "other.example", username: "alice", password: "OtherDraft!3",
            createdAt: t0, updatedAt: t0
        )
        let update = StagedCredentialUpdate(
            accountID: "acct-1",
            event: .unknownPasskey(rpID: "example.com", credentialID: Data("stale".utf8), reportedAt: t0),
            createdAt: t0
        )

        try await inbox.append(.passkeyRegistered(passkey))
        try await inbox.append(.passkeySignCount(sc1))
        try await inbox.append(.passkeySignCount(sc2))
        try await inbox.append(.passwordSaved(draft))
        try await inbox.append(.passwordSaved(confirmed))
        try await inbox.append(.passwordSaved(standaloneDraft))
        try await inbox.append(.credentialUpdated(update))

        #expect(notifiedCount.withLock { $0 } == 7)
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 7)
        #expect(try await inbox.pendingCount(accountID: "acct-2") == 0)
        #expect(try await inbox.hasAnyPendingEvents() == true)

        // Extension read-only inspect leaves superseded draft intact.
        let inspected = try await inbox.inspectPendingSnapshot(accountID: "acct-1")
        #expect(inspected.supersededDraftEventIDs == [draft.id])
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 7)

        // Host drain removes superseded draft and returns batched signCount event IDs.
        let drained = try await inbox.drainSnapshot(accountID: "acct-1")
        #expect(drained.passkeyRegistrations == [passkey])
        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: "cipher-1", credentialID: Data("cred-1".utf8))
        #expect(drained.passkeySignCounts[scKey] == 7)
        #expect(drained.passkeySignCountUpdates.map(\.signCount) == [3, 7])
        #expect(drained.signCountEventIDsByKey[scKey] == [sc1.id, sc2.id])
        #expect(drained.confirmedPasswordSaves == [confirmed])
        #expect(drained.draftPasswordSaves == [standaloneDraft])
        #expect(drained.credentialUpdates == [update])
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 6)

        // Idempotent acknowledge and batch acknowledge.
        try await inbox.acknowledge(id: passkey.id, accountID: "acct-1")
        try await inbox.acknowledge(id: passkey.id, accountID: "acct-1")
        await inbox.acknowledge(ids: [sc1.id, sc2.id], accountID: "acct-1")
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 3)

        await inbox.clearAccount(accountID: "acct-1")
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 0)
        #expect(try await inbox.hasAnyPendingEvents() == false)
    }

    @Test("Discards corrupt Keychain entries during host drain without affecting valid events")
    func discardsCorruptEntriesOnDrain() async throws {
        let keychain = makeBridge()
        let inbox = AutoFillEventInbox(keychain: keychain) {}

        let valid = StagedCredentialUpdate(
            accountID: "acct-1",
            event: .unusedPassword(domain: "example.com", userName: "alice", reportedAt: Date())
        )
        try await inbox.append(.credentialUpdated(valid))
        try await keychain.setSecret(
            Data("not-json".utf8),
            account: AutoFillEventInbox.itemKey(accountID: "acct-1", eventID: "corrupt-1"),
            biometryGated: false
        )

        let snap = try await inbox.drainSnapshot(accountID: "acct-1")
        #expect(snap.credentialUpdates == [valid])
        #expect(try await inbox.pendingCount(accountID: "acct-1") == 1)
    }
}
