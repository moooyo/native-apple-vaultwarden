import CryptoKit
import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("Architecture v4 Phase 3 — .ovsnap v3 Deltas, Compaction, Multi-Account Leases & Tickets")
struct AutoFillV3DeltaAndMultiAccountTests {
    private func makeKeychain(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.group",
                service: "test.openvault.v4phase3"
            ),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    private func makeCipher(
        id: String,
        accountID: String,
        revisionDate: String = "2026-12-14T00:00:00Z",
        tag: String = "v1"
    ) -> AutoFillSnapshotCipher {
        AutoFillSnapshotCipher(
            id: id,
            accountID: accountID,
            type: CipherType.login.rawValue,
            revisionDate: revisionDate,
            encName: "2.iv|\(id)-\(tag)|mac",
            encBlob: "{\"login\":{\"username\":\"2.iv|u-\(id)-\(tag)|mac\",\"password\":\"2.iv|p-\(id)-\(tag)|mac\"}}"
        )
    }

    private func token16(_ label: String) -> Data {
        Data(SHA256.hash(data: Data(label.utf8)).prefix(16))
    }

    @Test("Single-file .ovsnap atomic publish replaces snapshot cleanly and advances anti-rollback watermark")
    func atomicFullSnapshotUpdateAndWatermark() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillV4-Atomic")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-gc-1"
        let keychain = makeKeychain()
        let watermark = SnapshotGenerationWatermarkStore(keychain: keychain)
        let store = AutoFillSnapshotStore(directoryURL: dir, watermarkStore: watermark)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        defer { snapKey.erase() }

        // Gen 1: 3 logins.
        #expect(try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                equivalentDomains: [["apple.com", "icloud.com"]],
                ciphers: [
                    makeCipher(id: "c-keep", accountID: accountID, revisionDate: "2026-12-14T00:01:00Z", tag: "base"),
                    makeCipher(id: "c-edit", accountID: accountID, revisionDate: "2026-12-14T00:02:00Z", tag: "base"),
                    makeCipher(id: "c-del", accountID: accountID, revisionDate: "2026-12-14T00:03:00Z", tag: "base"),
                ]
            ),
            snapshotKey: snapKey
        ) == 1)

        // Gen 2: edit c-edit, remove c-del, add c-add.
        #expect(try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                equivalentDomains: [["apple.com", "icloud.com"]],
                ciphers: [
                    makeCipher(id: "c-keep", accountID: accountID, revisionDate: "2026-12-14T00:01:00Z", tag: "base"),
                    makeCipher(id: "c-edit", accountID: accountID, revisionDate: "2026-12-14T01:00:00Z", tag: "edited"),
                    makeCipher(id: "c-add", accountID: accountID, revisionDate: "2026-12-14T01:05:00Z", tag: "added"),
                ]
            ),
            snapshotKey: snapKey
        ) == 2)
        #expect(try await watermark.minimumGeneration(for: accountID) == 2)

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }
        #expect(reader.generation == 2)
        #expect(reader.cipherCount == 3)
        #expect(reader.metadata.equivalentDomains == [["apple.com", "icloud.com"]])
        #expect(try reader.cipher(id: "c-del") == nil)
        #expect(try reader.cipher(id: "c-edit")?.encName == "2.iv|c-edit-edited|mac")
        #expect(try reader.cipher(id: "c-add")?.encName == "2.iv|c-add-added|mac")

        let acctDir = try #require(try FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ).first)
        let files = try FileManager.default.contentsOfDirectory(
            at: acctDir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        #expect(files.map(\.lastPathComponent) == [AutoFillSnapshotStore.snapshotFileName])

        // Gen 3 atomically overwrites the single snapshot file and advances generation.
        #expect(try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [makeCipher(id: "c-keep", accountID: accountID)]),
            snapshotKey: snapKey
        ) == 3)
        #expect(try await watermark.minimumGeneration(for: accountID) == 3)
    }

    @Test("Multi-account LockFreeAutoFillLease isolates revocations and resolves v4 recordIdentifier target account")
    func multiAccountLeaseAndTargetResolution() async throws {
        let keychain = makeKeychain()
        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            monotonicUptime: { 100 },
            bootSessionID: { "boot-multi-1" }
        )

        let leaseA = try await lease.publish(accountID: "acct-A", mode: .independentBiometric)
        let leaseB = try await lease.publish(accountID: "acct-B", mode: .activeAppSession, lifetime: 300)

        // Active default is B, but both A and B are valid.
        #expect(try await lease.activeLease()?.accountID == "acct-B")
        #expect(try await lease.activeLease(expectedAccountID: "acct-A") == leaseA)
        #expect(try await lease.activeLease(expectedAccountID: "acct-B") == leaseB)
        #expect(try await lease.allActiveLeases().map(\.accountID) == ["acct-B", "acct-A"])

        // Resolve target account from an opaque v4 recordIdentifier belonging to Account A while B is active.
        let recIDForA = CredentialRecordIdentifier.encode(
            accountID: "acct-A",
            cipherID: "cipher-a-1",
            kind: .password,
            serviceIdentifier: "example.com",
            user: "alice@example.com"
        )
        let resolved = await lease.resolveTargetLease(
            recordIdentifier: recIDForA,
            kind: .password,
            serviceIdentifier: "example.com",
            user: "alice@example.com"
        )
        #expect(resolved?.accountID == "acct-A")

        // Revoking B leaves A intact!
        try await lease.revokeIfMatching(accountID: "acct-B")
        #expect(try await lease.activeLease(expectedAccountID: "acct-B") == nil)
        #expect(try await lease.activeLease(expectedAccountID: "acct-A") == leaseA)
    }

    @Test("ConditionalPasskeyUpgradeTicketStore supports 4 concurrent tickets and deferred post-append consumption")
    func multiTicketDeferredConsumption() async throws {
        let keychain = makeKeychain()
        let store = ConditionalPasskeyUpgradeTicketStore(
            keychain: keychain,
            monotonicUptime: { 500 },
            bootSessionID: { "boot-ticket-1" }
        )
        let sidA = UUID()
        let sidB = UUID()

        let t1 = try await store.issue(accountID: "acct-A", sessionID: sidA, cipherID: "c1", domain: "one.example", username: "u1", existingCredentialIDs: [])
        let t2 = try await store.issue(accountID: "acct-A", sessionID: sidA, cipherID: "c2", domain: "two.example", username: "u2", existingCredentialIDs: [])
        let t3 = try await store.issue(accountID: "acct-B", sessionID: sidB, cipherID: "c3", domain: "three.example", username: "u3", existingCredentialIDs: [])
        let t4 = try await store.issue(accountID: "acct-B", sessionID: sidB, cipherID: "c4", domain: "four.example", username: "u4", existingCredentialIDs: [])

        // Claiming and releasing preserves t1 if inbox staging transiently fails.
        let firstClaim = await store.claimMatching(accountID: "acct-A", sessionID: sidA, rpID: "one.example", userName: "u1", excludedCredentialIDs: [])
        #expect(firstClaim == .matched(t1))
        await store.releaseClaim(ticketID: t1.id)
        let secondClaim = await store.claimMatching(accountID: "acct-A", sessionID: sidA, rpID: "one.example", userName: "u1", excludedCredentialIDs: [])
        #expect(secondClaim == .matched(t1))

        // Finalizing t1 burns only t1 while t2, t3, t4 remain active.
        await store.finalizeClaim(ticket: t1)
        #expect(await store.claimMatching(accountID: "acct-A", sessionID: sidA, rpID: "one.example", userName: "u1", excludedCredentialIDs: []) == .rejected)
        #expect(await store.claimMatching(accountID: "acct-A", sessionID: sidA, rpID: "two.example", userName: "u2", excludedCredentialIDs: []) == .matched(t2))
        await store.releaseClaim(ticketID: t2.id)
        #expect(await store.claimMatching(accountID: "acct-B", sessionID: sidB, rpID: "three.example", userName: "u3", excludedCredentialIDs: []) == .matched(t3))
        await store.releaseClaim(ticketID: t3.id)
        #expect(await store.claimMatching(accountID: "acct-B", sessionID: sidB, rpID: "four.example", userName: "u4", excludedCredentialIDs: []) == .matched(t4))
        await store.releaseClaim(ticketID: t4.id)

        // Clearing account B removes t3 & t4 without touching account A's t2.
        await store.clear(accountID: "acct-B")
        #expect(await store.claimMatching(accountID: "acct-B", sessionID: sidB, rpID: "three.example", userName: "u3", excludedCredentialIDs: []) == .rejected)
        #expect(await store.claimMatching(accountID: "acct-A", sessionID: sidA, rpID: "two.example", userName: "u2", excludedCredentialIDs: []) == .matched(t2))
    }
}
