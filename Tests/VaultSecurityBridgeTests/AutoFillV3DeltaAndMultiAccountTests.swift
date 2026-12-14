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

    @Test(".ovsnap v3 Base + Delta overlay supports upserts, edits with zero ghost domains, tombstones, and streaming")
    func basePlusDeltaOverlayAndZeroGhostMatches() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillV3-DeltaOverlay")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-delta-1"
        let keychain = makeKeychain()
        let watermark = SnapshotGenerationWatermarkStore(keychain: keychain)
        let store = AutoFillSnapshotStore(directoryURL: dir, watermarkStore: watermark)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        defer { snapKey.erase() }

        let tokOld = token16("old.example.com")
        let tokNew = token16("new.example.com")
        let tokDeleted = token16("deleted.example.com")
        let tokAdded = token16("added.example.com")

        // Publish Base (gen 1) with 3 logins.
        let baseGen = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                equivalentDomains: [["apple.com", "icloud.com"]],
                ciphers: [
                    makeCipher(id: "c-keep", accountID: accountID, revisionDate: "2026-12-14T00:01:00Z", tag: "base"),
                    makeCipher(id: "c-edit", accountID: accountID, revisionDate: "2026-12-14T00:02:00Z", tag: "base"),
                    makeCipher(id: "c-del", accountID: accountID, revisionDate: "2026-12-14T00:03:00Z", tag: "base"),
                ],
                blindEntries: [
                    AutoFillSnapshotBlindEntry(cipherID: "c-edit", scope: .domain, tokenHash: tokOld),
                    AutoFillSnapshotBlindEntry(cipherID: "c-del", scope: .domain, tokenHash: tokDeleted),
                ]
            ),
            snapshotKey: snapKey
        )
        #expect(baseGen == 1)

        // Delta 1 (gen 2): edit `c-edit` from old.example.com -> new.example.com, tombstone `c-del`, add `c-add`.
        let deltaResult = try await store.publishDelta(
            AutoFillSnapshotDeltaInput(
                accountID: accountID,
                upserts: [
                    makeCipher(id: "c-edit", accountID: accountID, revisionDate: "2026-12-14T01:00:00Z", tag: "edited"),
                    makeCipher(id: "c-add", accountID: accountID, revisionDate: "2026-12-14T01:05:00Z", tag: "added"),
                ],
                tombstones: ["c-del"],
                blindEntriesByCipherID: [
                    "c-edit": [AutoFillSnapshotBlindEntry(cipherID: "c-edit", scope: .domain, tokenHash: tokNew)],
                    "c-add": [AutoFillSnapshotBlindEntry(cipherID: "c-add", scope: .domain, tokenHash: tokAdded)],
                ],
                idAliasesUpdate: ["offline-placeholder-1": "c-add"]
            ),
            snapshotKey: snapKey
        )
        #expect(deltaResult == .appended(generation: 2, deltaCount: 1))
        #expect(try await watermark.minimumGeneration(for: accountID) == 2)

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }

        #expect(reader.baseGeneration == 1)
        #expect(reader.generation == 2)
        #expect(reader.deltaCount == 1)
        #expect(reader.cipherCount == 3) // 3 base - 1 deleted + 1 added
        #expect(reader.metadata.equivalentDomains == [["apple.com", "icloud.com"]])
        #expect(reader.resolveCipherID("offline-placeholder-1") == "c-add")

        // Direct ID lookup reflects edited, added, kept, and tombstoned items.
        #expect(try reader.cipher(id: "c-del") == nil)
        #expect(try reader.cipher(id: "c-edit")?.encName == "2.iv|c-edit-edited|mac")
        #expect(try reader.cipher(id: "c-add")?.encName == "2.iv|c-add-added|mac")
        #expect(try reader.cipher(id: "c-keep")?.encName == "2.iv|c-keep-base|mac")

        // Blind-index lookup: ZERO ghost matches on old.example.com or deleted.example.com!
        #expect(try reader.ciphersMatchingBlindTokens(scope: .domain, tokenHashes: [tokOld]).isEmpty)
        #expect(try reader.ciphersMatchingBlindTokens(scope: .domain, tokenHashes: [tokDeleted]).isEmpty)
        #expect(try reader.ciphersMatchingBlindTokens(scope: .domain, tokenHashes: [tokNew]).map(\.id) == ["c-edit"])
        #expect(try reader.ciphersMatchingBlindTokens(scope: .domain, tokenHashes: [tokAdded]).map(\.id) == ["c-add"])

        // Streaming forEachCipherPage omits tombstoned & stale base versions, includes delta upserts.
        var streamedIDs: [String] = []
        var streamedEditName: String?
        try reader.forEachCipherPage { page in
            for item in page {
                streamedIDs.append(item.id)
                if item.id == "c-edit" { streamedEditName = item.encName }
            }
            return true
        }
        #expect(Set(streamedIDs) == ["c-keep", "c-edit", "c-add"])
        #expect(streamedEditName == "2.iv|c-edit-edited|mac")
    }

    @Test(".ovdel v3 tampering fails closed, compaction thresholds trigger, and 2-gen GC retains previous base + deltas")
    func deltaTamperCompactionAndTwoGenerationGC() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillV3-Compaction")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-compact-1"
        let keychain = makeKeychain()
        let watermark = SnapshotGenerationWatermarkStore(keychain: keychain)
        let store = AutoFillSnapshotStore(
            directoryURL: dir,
            watermarkStore: watermark,
            compactionPolicy: AutoFillSnapshotCompactionPolicy(maxDeltaCount: 2)
        )

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        defer { snapKey.erase() }

        // Delta before any base exists -> compactionRequired.
        let beforeBase = try await store.publishDelta(
            AutoFillSnapshotDeltaInput(accountID: accountID, upserts: [makeCipher(id: "c-0", accountID: accountID)]),
            snapshotKey: snapKey
        )
        #expect(beforeBase == .compactionRequired)

        // Base gen 1 + 2 deltas (gen 2, gen 3).
        #expect(try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [makeCipher(id: "c-0", accountID: accountID)]),
            snapshotKey: snapKey
        ) == 1)
        #expect(try await store.publishDelta(
            AutoFillSnapshotDeltaInput(accountID: accountID, upserts: [makeCipher(id: "c-1", accountID: accountID)]),
            snapshotKey: snapKey
        ) == .appended(generation: 2, deltaCount: 1))
        #expect(try await store.publishDelta(
            AutoFillSnapshotDeltaInput(accountID: accountID, upserts: [makeCipher(id: "c-2", accountID: accountID)]),
            snapshotKey: snapKey
        ) == .appended(generation: 3, deltaCount: 2))

        // 3rd delta crosses maxDeltaCount=2 -> compactionRequired without writing a 3rd delta.
        #expect(try await store.publishDelta(
            AutoFillSnapshotDeltaInput(accountID: accountID, upserts: [makeCipher(id: "c-3", accountID: accountID)]),
            snapshotKey: snapKey
        ) == .compactionRequired)

        // Tampering with delta-1-3.ovdel header MUST fail closed on openSnapshot.
        let acctDir = try #require(try FileManager.default.contentsOfDirectory(
            at: dir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ).first)
        let delta3URL = acctDir.appendingPathComponent("delta-1-3.ovdel")
        let originalDelta3 = try Data(contentsOf: delta3URL)
        var tamperedDelta3 = originalDelta3
        tamperedDelta3[6] ^= 0x01 // reserved header byte covered by GCM AAD
        try tamperedDelta3.write(to: delta3URL, options: .atomic)
        await #expect(throws: (any Error).self) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }
        try originalDelta3.write(to: delta3URL, options: .atomic)

        // Compact into Base gen 4 -> retains base-4.ovsnap + previous gen (base-1.ovsnap, delta-1-2.ovdel, delta-1-3.ovdel).
        let gen4 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                ciphers: (0...3).map { makeCipher(id: "c-\($0)", accountID: accountID) }
            ),
            snapshotKey: snapKey
        )
        #expect(gen4 == 4)
        #expect(FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("base-4.ovsnap").path))
        #expect(FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("base-1.ovsnap").path))
        #expect(FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("delta-1-2.ovdel").path))
        #expect(FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("delta-1-3.ovdel").path))

        // Next Base gen 5 cleans up gen 1 base & deltas while retaining gen 4.
        let gen5 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                ciphers: (0...3).map { makeCipher(id: "c-\($0)", accountID: accountID) }
            ),
            snapshotKey: snapKey
        )
        #expect(gen5 == 5)
        #expect(FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("base-5.ovsnap").path))
        #expect(FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("base-4.ovsnap").path))
        #expect(!FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("base-1.ovsnap").path))
        #expect(!FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("delta-1-2.ovdel").path))
        #expect(!FileManager.default.fileExists(atPath: acctDir.appendingPathComponent("delta-1-3.ovdel").path))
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

        // validateMatching does NOT consume the ticket prematurely (preserving it if inbox.append fails).
        let firstCheck = await store.validateMatching(accountID: "acct-A", sessionID: sidA, rpID: "one.example", userName: "u1", excludedCredentialIDs: [])
        #expect(firstCheck == .matched(t1))
        let secondCheck = await store.validateMatching(accountID: "acct-A", sessionID: sidA, rpID: "one.example", userName: "u1", excludedCredentialIDs: [])
        #expect(secondCheck == .matched(t1))

        // Explicit consume(ticketID:) burns only t1 while t2, t3, t4 remain active.
        await store.consume(ticketID: t1.id)
        #expect(await store.validateMatching(accountID: "acct-A", sessionID: sidA, rpID: "one.example", userName: "u1", excludedCredentialIDs: []) == .rejected)
        #expect(await store.validateMatching(accountID: "acct-A", sessionID: sidA, rpID: "two.example", userName: "u2", excludedCredentialIDs: []) == .matched(t2))
        #expect(await store.validateMatching(accountID: "acct-B", sessionID: sidB, rpID: "three.example", userName: "u3", excludedCredentialIDs: []) == .matched(t3))
        #expect(await store.validateMatching(accountID: "acct-B", sessionID: sidB, rpID: "four.example", userName: "u4", excludedCredentialIDs: []) == .matched(t4))

        // Clearing account B removes t3 & t4 without touching account A's t2.
        await store.clear(accountID: "acct-B")
        #expect(await store.validateMatching(accountID: "acct-B", sessionID: sidB, rpID: "three.example", userName: "u3", excludedCredentialIDs: []) == .rejected)
        #expect(await store.validateMatching(accountID: "acct-A", sessionID: sidA, rpID: "two.example", userName: "u2", excludedCredentialIDs: []) == .matched(t2))
    }
}
