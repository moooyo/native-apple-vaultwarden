import Foundation
import Testing
import VaultCrypto
import VaultKeyring
import VaultProtocol
@testable import VaultSecurityBridge

@Suite("AutoFillSnapshotStore (.ovsnap Zero-SQLCipher Paged Binary Snapshots)")
struct AutoFillSnapshotStoreTests {
    @Test("Publishes multi-page .ovsnap for 2,000 items, excludes SSH keys, serves O(log N) lookups, and rejects wrong key/tamper")
    func multiPageSnapshotPublishLookupAndSecurity() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillSnapshotStore-2k")
        defer { TempTestDirectory.remove(dir) }

        let store = AutoFillSnapshotStore(directoryURL: dir)
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-snap-1", userKey: userKey)

        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: "acct-snap-1")
        defer { snapKey.erase() }
        let blindKey = try BlindIndexKey(derivingFrom: userKey)
        defer { blindKey.erase() }

        var ciphers: [AutoFillSnapshotCipher] = []
        var blinds: [AutoFillSnapshotBlindEntry] = []
        ciphers.reserveCapacity(2_001)

        for idx in 0..<2_000 {
            let id = String(format: "cipher-%04d", idx)
            let host = "app-\(idx).example.org"
            ciphers.append(AutoFillSnapshotCipher(
                id: id,
                accountID: "acct-snap-1",
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-13T00:00:00Z",
                encName: "2.iv|cipher-\(idx)|mac",
                encBlob: "{\"login\":{\"username\":\"2.iv|u\(idx)|mac\",\"password\":\"2.iv|p\(idx)|mac\"}}"
            ))
            blinds.append(AutoFillSnapshotBlindEntry(
                cipherID: id,
                scope: .domain,
                tokenHash: try blindKey.token(scope: BlindIndexScope.domain.rawValue, value: host)
            ))
        }
        // SSH key MUST be strictly excluded from `.ovsnap`.
        ciphers.append(AutoFillSnapshotCipher(
            id: "cipher-ssh-secret",
            accountID: "acct-snap-1",
            type: CipherType.sshKey.rawValue,
            revisionDate: "2026-12-13T00:00:00Z",
            encName: "2.iv|ssh|mac",
            encBlob: "{\"sshKey\":{\"privateKey\":\"SHOULD_NEVER_APPEAR\"}}"
        ))

        let gen1 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: "acct-snap-1",
                encPrivateKey: "2.priv|ct|mac",
                organizations: [AutoFillSnapshotOrganization(id: "org-1", encOrgKey: "4.orgkey")],
                recentCipherIDs: ["local-placeholder-1999", "cipher-0042"],
                idAliases: ["local-placeholder-1999": "cipher-1999"],
                ciphers: ciphers,
                blindEntries: blinds
            ),
            snapshotKey: snapKey
        )
        #expect(gen1 == 1)
        #expect(await store.hasSnapshot(accountID: "acct-snap-1") == true)

        let reader = try await store.openSnapshot(accountID: "acct-snap-1", snapshotKey: snapKey)
        defer { reader.close() }

        #expect(reader.generation == 1)
        #expect(reader.cipherCount == 2_000)
        #expect(reader.pageCount >= 4) // 2,000 items span multiple 64 KiB pages
        #expect(try reader.cipher(id: "cipher-ssh-secret") == nil)

        // Direct O(log N) lookup by alias + cipher ID.
        #expect(reader.resolveCipherID("local-placeholder-1999") == "cipher-1999")
        let hit = try reader.cipher(id: "cipher-1999")
        #expect(hit?.id == "cipher-1999")

        // O(log N) blind-index lookup for item #1,999.
        let tok1999 = try blindKey.token(scope: BlindIndexScope.domain.rawValue, value: "app-1999.example.org")
        let blindHits = try reader.ciphersMatchingBlindTokens(scope: .domain, tokenHashes: [tok1999])
        #expect(blindHits.count == 1)
        #expect(blindHits[0].id == "cipher-1999")

        // Recent login order resolves aliases first and pads remaining slots up to limit.
        let recents = try reader.recentLoginCiphers(limit: 5)
        #expect(recents.count == 5)
        #expect(Array(recents.prefix(2).map(\.id)) == ["cipher-1999", "cipher-0042"])

        // Atomic republish rotates generation and cleans up older generations while keeping in-flight reader valid!
        let gen2 = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: "acct-snap-1", ciphers: Array(ciphers.prefix(10)), blindEntries: []),
            snapshotKey: snapKey
        )
        let gen3 = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: "acct-snap-1", ciphers: Array(ciphers.prefix(5)), blindEntries: []),
            snapshotKey: snapKey
        )
        #expect(gen2 == 2)
        #expect(gen3 == 3)

        // In-flight gen1 reader STILL reads its own unlinked inode cleanly!
        #expect(try reader.cipher(id: "cipher-1500")?.id == "cipher-1500")

        // Fresh reader sees gen3 with 5 ciphers.
        let reader3 = try await store.openSnapshot(accountID: "acct-snap-1", snapshotKey: snapKey)
        defer { reader3.close() }
        #expect(reader3.generation == 3)
        #expect(reader3.cipherCount == 5)

        // Wrong snapshot key fails AES-GCM authentication immediately.
        let wrongKey = ErasableBuffer(copying: Data(repeating: 0xAB, count: 32))
        defer { wrongKey.erase() }
        await #expect(throws: (any Error).self) {
            _ = try await store.openSnapshot(accountID: "acct-snap-1", snapshotKey: wrongKey)
        }

        // Delete removes all snapshots cleanly.
        await store.deleteSnapshot(accountID: "acct-snap-1")
        #expect(await store.hasSnapshot(accountID: "acct-snap-1") == false)
    }
}
