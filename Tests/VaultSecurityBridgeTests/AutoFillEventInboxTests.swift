import CryptoKit
import Darwin
import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("AutoFillEventInbox & AutoFillControlPlane")
struct AutoFillEventInboxTests {
    private func makeBridge(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.group",
                service: "test.openvault"
            ),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    @Test("Unified ECIES inbox stages and reads all 4 event kinds, preserves signCount order, and supersedes drafts")
    func unifiedEventRoundTripAndCoalescing() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillEventInbox-All")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            monotonicUptime: { 200 },
            bootSessionID: { "boot-inbox-1" }
        )
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        try await box.ensureKeyPair(accountID: "acct-1", keyring: keyring)
        let activeLease = try await lease.publish(accountID: "acct-1", mode: .independentBiometric)

        // Lock keyring so non-UI writes prove pure write-only ECIES public-key sealing.
        await keyring.lockAll()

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
        try await inbox.append(
            .passkeyRegistered(passkey),
            lease: lease,
            expectedSessionID: activeLease.sessionID
        )

        // Stage two monotonic signCount updates; max value must win and both event IDs must be grouped for batched drain.
        let signCountFirst = StagedPasskeySignCount(
            accountID: "acct-1",
            cipherID: "cipher-1",
            credentialID: Data("cred-1".utf8),
            signCount: 3,
            updatedAt: t0
        )
        let signCountSecond = StagedPasskeySignCount(
            accountID: "acct-1",
            cipherID: "cipher-1",
            credentialID: Data("cred-1".utf8),
            signCount: 7,
            updatedAt: t0.addingTimeInterval(5)
        )
        try await inbox.append(.passkeySignCount(signCountFirst))
        try await inbox.append(.passkeySignCount(signCountSecond))

        // Stage draft + confirmed save for the same sessionID -> confirmed supersedes draft.
        let draftSave = StagedPasswordSave(
            accountID: "acct-1",
            sessionID: "form-sess-1",
            state: .draft,
            title: "Example",
            serviceIdentifier: "example.com",
            username: "alice",
            password: "DraftPassword!1",
            createdAt: t0,
            updatedAt: t0
        )
        let confirmedSave = StagedPasswordSave(
            accountID: "acct-1",
            sessionID: "form-sess-1",
            state: .confirmed,
            title: "Example",
            serviceIdentifier: "example.com",
            username: "alice",
            password: "FinalPassword!2",
            createdAt: t0,
            updatedAt: t0.addingTimeInterval(2)
        )
        let standaloneDraft = StagedPasswordSave(
            accountID: "acct-1",
            sessionID: "form-sess-2",
            state: .draft,
            title: "Other",
            serviceIdentifier: "other.example",
            username: "alice",
            password: "OtherDraft!3",
            createdAt: t0,
            updatedAt: t0
        )
        try await inbox.append(.passwordSaved(draftSave), lease: lease, expectedSessionID: activeLease.sessionID)
        try await inbox.append(.passwordSaved(confirmedSave), lease: lease, expectedSessionID: activeLease.sessionID)
        try await inbox.append(.passwordSaved(standaloneDraft), lease: lease, expectedSessionID: activeLease.sessionID)

        let update = StagedCredentialUpdate(
            accountID: "acct-1",
            event: .unknownPasskey(rpID: "example.com", credentialID: Data("stale".utf8), reportedAt: t0),
            createdAt: t0
        )
        try await inbox.append(.credentialUpdated(update))

        // Verify zero plaintext secret leakage on disk across all `.ovevt` files.
        let accountDir = dir.appendingPathComponent(AutoFillEventInbox.accountTag(for: "acct-1"))
        let files = try FileManager.default.contentsOfDirectory(at: accountDir, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == AutoFillEventInbox.fileExtension }
        // Every event — including both passkeySignCount events — is stored under its own unique UUID filename.
        #expect(files.count == 7)
        for file in files {
            let raw = try Data(contentsOf: file)
            #expect(raw.range(of: Data("pkcs8-secret-bytes".utf8)) == nil)
            #expect(raw.range(of: Data("FinalPassword!2".utf8)) == nil)
            #expect(raw.range(of: Data("DraftPassword!1".utf8)) == nil)
        }

        // Unlock keyring and run host drainAndCompact (drains signCount events in timestamp order and supersedes drafts).
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        let snap = try await inbox.drainAndCompact(accountID: "acct-1", keyring: keyring)
        #expect(snap.passkeyRegistrations == [passkey])
        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: "cipher-1", credentialID: Data("cred-1".utf8))
        #expect(snap.passkeySignCounts[scKey] == 7)
        #expect(snap.passkeySignCountUpdates.map(\.signCount) == [3, 7])
        #expect(snap.signCountEventIDsByKey[scKey] == [signCountFirst.id, signCountSecond.id])
        #expect(snap.confirmedPasswordSaves == [confirmedSave])
        #expect(snap.draftPasswordSaves == [standaloneDraft])
        #expect(snap.supersededDraftEventIDs == [draftSave.id])
        #expect(snap.credentialUpdates == [update])
        #expect(snap.quarantinedCount == 0)
        #expect(snap.unreadableCount == 0)

        // Acknowledge and verify idempotence.
        try await inbox.acknowledge(id: passkey.id, accountID: "acct-1")
        try await inbox.acknowledge(id: passkey.id, accountID: "acct-1")
        let afterAck = try await inbox.inspectPendingSnapshot(accountID: "acct-1", keyring: keyring)
        #expect(afterAck.passkeyRegistrations.isEmpty)
    }

    @Test("Revoked lease blocks append; corrupt or tampered files quarantine cleanly without blocking valid events")
    func leaseEnforcementAndQuarantine() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillEventInbox-Quarantine")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            monotonicUptime: { 50 },
            bootSessionID: { "boot-q" }
        )
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-q", userKey: userKey)
        try await box.ensureKeyPair(accountID: "acct-q", keyring: keyring)

        let activeLease = try await lease.publish(accountID: "acct-q", mode: .activeAppSession, lifetime: 60)
        try await lease.revoke()

        let blocked = StagedCredentialUpdate(
            accountID: "acct-q",
            event: .unusedPassword(domain: "blocked.example", userName: "u", reportedAt: Date())
        )
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            try await inbox.append(
                .credentialUpdated(blocked),
                lease: lease,
                expectedSessionID: activeLease.sessionID
            )
        }

        // Write one valid event and one corrupted/tampered `.ovevt` file in the same account directory.
        let t1 = Date(timeIntervalSince1970: 1_700_000_100)
        let valid = StagedCredentialUpdate(
            accountID: "acct-q",
            event: .unusedPassword(domain: "ok.example", userName: "u", reportedAt: t1),
            createdAt: t1
        )
        try await inbox.append(.credentialUpdated(valid))

        let accountDir = dir.appendingPathComponent(AutoFillEventInbox.accountTag(for: "acct-q"))
        let corruptURL = accountDir.appendingPathComponent("corrupt-entry-1.ovevt")
        try Data("not-valid-json".utf8).write(to: corruptURL)

        let snap = try await inbox.drainAndCompact(accountID: "acct-q", keyring: keyring)
        #expect(snap.credentialUpdates == [valid])
        #expect(snap.quarantinedCount == 1)
        #expect(!FileManager.default.fileExists(atPath: corruptURL.path))
        #expect(!FileManager.default.fileExists(atPath: accountDir.appendingPathComponent(".quarantine").path))
    }

    @Test("B9: inspectPendingSnapshot and drainAndCompact perform strictly 1 Keychain read for write-only private key across N events")
    func singleKeychainReadPerScanAndDrainPass() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillEventInbox-B9")
        defer { TempTestDirectory.remove(dir) }

        let countingStore = CountingKeychainItemStore()
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: countingStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)

        let accountID = "acct-b9"
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        try await box.ensureKeyPair(accountID: accountID, keyring: keyring)

        let baseTime = Date(timeIntervalSince1970: 1_760_000_000)
        for i in 1...10 {
            try await inbox.append(.credentialUpdated(StagedCredentialUpdate(
                accountID: accountID,
                event: .unusedPassword(domain: "site-\(i).example", userName: "u\(i)", reportedAt: baseTime),
                createdAt: baseTime.addingTimeInterval(TimeInterval(i))
            )))
        }

        let privateKeyAccount = OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: accountID)

        countingStore.resetCounts()
        let inspected = try await inbox.inspectPendingSnapshot(accountID: accountID, keyring: keyring)
        #expect(inspected.credentialUpdates.count == 10)
        #expect(countingStore.getCount(for: privateKeyAccount) == 1)

        countingStore.resetCounts()
        let drained = try await inbox.drainAndCompact(accountID: accountID, keyring: keyring)
        #expect(drained.credentialUpdates.count == 10)
        #expect(countingStore.getCount(for: privateKeyAccount) == 1)
    }

    @Test("MonotonicSessionFence validates account, session, boot session, and monotonic expiry")
    func monotonicSessionFenceEvaluation() {
        let sid = UUID()
        let fence = MonotonicSessionFence(
            accountID: "acct-1",
            sessionID: sid,
            bootSessionID: "boot-A",
            issuedAtMonotonicUptime: 100,
            expiresAtMonotonicUptime: 200
        )

        #expect(fence.evaluate(expectedAccountID: "acct-1", expectedSessionID: sid, currentBootSessionID: "boot-A", nowMonotonicUptime: 150) == .valid)
        #expect(fence.evaluate(expectedAccountID: "acct-2", expectedSessionID: sid, currentBootSessionID: "boot-A", nowMonotonicUptime: 150) == .accountMismatch)
        #expect(fence.evaluate(expectedAccountID: "acct-1", expectedSessionID: UUID(), currentBootSessionID: "boot-A", nowMonotonicUptime: 150) == .sessionMismatch)
        #expect(fence.evaluate(expectedAccountID: "acct-1", expectedSessionID: sid, currentBootSessionID: "boot-B", nowMonotonicUptime: 150) == .bootSessionChanged)
        #expect(fence.evaluate(expectedAccountID: "acct-1", expectedSessionID: sid, currentBootSessionID: "boot-A", nowMonotonicUptime: 200) == .expired)
        #expect(fence.evaluate(expectedAccountID: "acct-1", expectedSessionID: sid, currentBootSessionID: "boot-A", nowMonotonicUptime: 99) == .expired)
    }
}

private final class CountingKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private let inner = InMemoryKeychainItemStore()
    private let lock = NSLock()
    private var getCounts: [String: Int] = [:]

    func resetCounts() {
        lock.withLock { getCounts.removeAll() }
    }

    func getCount(for account: String) -> Int {
        lock.withLock { getCounts[account, default: 0] }
    }

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try inner.set(data, account: account, accessGroup: accessGroup, biometryGated: biometryGated)
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try inner.add(data, account: account, accessGroup: accessGroup, biometryGated: biometryGated)
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        lock.withLock { getCounts[account, default: 0] += 1 }
        return try await inner.get(account: account, accessGroup: accessGroup)
    }

    func remove(account: String, accessGroup: String) throws {
        try inner.remove(account: account, accessGroup: accessGroup)
    }

    func listAccounts(prefix: String, accessGroup: String) throws -> [String] {
        try inner.listAccounts(prefix: prefix, accessGroup: accessGroup)
    }
}
