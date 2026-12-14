import CryptoKit
import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("Phase 3 Anti-Rollback .ovsnap, recents.ovrec, Coalesced signCount & Multi-Gen WriteOnlyBox")
struct Phase3SnapshotAndInboxTests {
    private func makeKeychain(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.group",
                service: "test.openvault.phase3"
            ),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    private func makeSnapshotKey(
        accountID: String,
        keyring: VaultKeyring
    ) async throws -> (buffer: ErasableBuffer, rawData: Data) {
        let keyBuffer = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        let rawData: Data = try keyBuffer.withLiveBytes { Data($0) }
        return (keyBuffer, rawData)
    }

    private func makeLoginCipher(
        id: String,
        accountID: String,
        revisionDate: String = "2026-12-13T00:00:00Z"
    ) -> AutoFillSnapshotCipher {
        AutoFillSnapshotCipher(
            id: id,
            accountID: accountID,
            type: CipherType.login.rawValue,
            revisionDate: revisionDate,
            encName: "2.iv|\(id)|mac",
            encBlob: "{\"login\":{\"username\":\"2.iv|u-\(id)|mac\",\"password\":\"2.iv|p-\(id)|mac\"}}"
        )
    }

    private func accountDirectory(in rootDir: URL) throws -> URL {
        let subdirs = try FileManager.default.contentsOfDirectory(
            at: rootDir,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        )
        return try #require(subdirs.first)
    }

    @Test("Anti-rollback rejects pointer downgrade and prevents generation reset when current is deleted")
    func antiRollbackEnforcementAndDeleteCurrentRecovery() async throws {
        let dir = try TempTestDirectory.make(prefix: "Phase3-AntiRollback")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-rollback-1"
        let keychain = makeKeychain()
        let watermarkStore = SnapshotGenerationWatermarkStore(keychain: keychain)
        let store = AutoFillSnapshotStore(directoryURL: dir, watermarkStore: watermarkStore)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)

        let (snapKey, _) = try await makeSnapshotKey(accountID: accountID, keyring: keyring)
        defer { snapKey.erase() }

        let gen1 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                ciphers: [makeLoginCipher(id: "c-1", accountID: accountID)]
            ),
            snapshotKey: snapKey
        )
        #expect(gen1 == 1)
        #expect(try await watermarkStore.minimumGeneration(for: accountID) == 1)

        let gen2 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                ciphers: [
                    makeLoginCipher(id: "c-1", accountID: accountID),
                    makeLoginCipher(id: "c-2", accountID: accountID),
                ]
            ),
            snapshotKey: snapKey
        )
        #expect(gen2 == 2)
        #expect(try await watermarkStore.minimumGeneration(for: accountID) == 2)

        // Verify base-1.ovsnap is still retained (current + 1 previous), then rewrite `manifest.json` back to gen 1.
        let acctDir = try accountDirectory(in: dir)
        let manifestURL = acctDir.appendingPathComponent("manifest.json")
        let snap1URL = acctDir.appendingPathComponent("base-1.ovsnap")
        #expect(FileManager.default.fileExists(atPath: snap1URL.path))

        let rolledBackManifest = Data(
            """
            {"version":3,"baseGeneration":1,"generation":1,"baseFilename":"base-1.ovsnap","baseByteLength":1024,"deltas":[],"retainedDeltaFilenames":[]}
            """.utf8
        )
        try rolledBackManifest.write(to: manifestURL, options: .atomic)

        // openSnapshot MUST reject rolled-back generation 1 when watermark is 2.
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // Even if the attacker lies in `manifest.json` claiming generation 2 while pointing to base-1.ovsnap,
        // authenticated header generation (1) != manifest baseGeneration (2) MUST be rejected.
        let spoofedManifest = Data(
            """
            {"version":3,"baseGeneration":2,"generation":2,"baseFilename":"base-1.ovsnap","baseByteLength":1024,"deltas":[],"retainedDeltaFilenames":[]}
            """.utf8
        )
        try spoofedManifest.write(to: manifestURL, options: .atomic)

        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // Deleting `manifest.json` must NEVER reset generation back to 1; next publish MUST advance to 3.
        try FileManager.default.removeItem(at: manifestURL)
        #expect(await store.hasSnapshot(accountID: accountID) == false)

        let gen3 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                ciphers: [
                    makeLoginCipher(id: "c-1", accountID: accountID),
                    makeLoginCipher(id: "c-2", accountID: accountID),
                    makeLoginCipher(id: "c-3", accountID: accountID),
                ]
            ),
            snapshotKey: snapKey
        )
        #expect(gen3 == 3)
        #expect(try await watermarkStore.minimumGeneration(for: accountID) == 3)

        let reader3 = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader3.close() }
        #expect(reader3.generation == 3)
        #expect(reader3.cipherCount == 3)
    }

    @Test("Watermark store fails closed on Keychain errors and corrupt payloads")
    func watermarkStoreFailsClosedOnErrorsAndCorruption() async throws {
        let dir = try TempTestDirectory.make(prefix: "Step1-WatermarkFailClosed")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-wm-failclosed"
        let backing = InMemoryKeychainItemStore()
        let keychain = makeKeychain(itemStore: backing)
        let watermarkStore = SnapshotGenerationWatermarkStore(keychain: keychain)
        let store = AutoFillSnapshotStore(directoryURL: dir, watermarkStore: watermarkStore)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)

        let (snapKey, _) = try await makeSnapshotKey(accountID: accountID, keyring: keyring)
        defer { snapKey.erase() }

        _ = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                ciphers: [makeLoginCipher(id: "c-1", accountID: accountID)]
            ),
            snapshotKey: snapKey
        )

        // Simulate a cold AutoFill extension with a transient Keychain read error:
        // openSnapshot MUST fail closed rather than silently falling back to generation 0.
        let coldWatermark = SnapshotGenerationWatermarkStore(keychain: makeKeychain(itemStore: backing))
        let coldStore = AutoFillSnapshotStore(directoryURL: dir, watermarkStore: coldWatermark)

        backing.injectNextGetError(.unavailable)
        await #expect(throws: SecurityBridgeError.unavailable) {
            _ = try await coldWatermark.minimumGeneration(for: accountID)
        }
        backing.injectNextGetError(.unavailable)
        await #expect(throws: SecurityBridgeError.unavailable) {
            _ = try await coldStore.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // Corrupt the stored watermark payload in Keychain: both read & advance must fail closed.
        try await keychain.setSecret(
            Data("not-valid-json".utf8),
            account: "openvault.autofill-snapshot.watermark|\(accountID)",
            biometryGated: false
        )
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await coldWatermark.minimumGeneration(for: accountID)
        }
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            try await coldWatermark.advanceMinimumGeneration(5, for: accountID)
        }
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await coldStore.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }
    }

    @Test(".ovsnap v2 uses distinct per-generation salts and authenticates the full 96-byte header")
    func snapshotV2PerGenerationSaltAndAuthenticatedHeader() async throws {
        let dir = try TempTestDirectory.make(prefix: "Step1-OVSnapV2Salt")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-salt-v2"
        let store = AutoFillSnapshotStore(directoryURL: dir)
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)

        let (snapKey, _) = try await makeSnapshotKey(accountID: accountID, keyring: keyring)
        defer { snapKey.erase() }

        let input = AutoFillSnapshotBuildInput(
            accountID: accountID,
            ciphers: [makeLoginCipher(id: "c-salt-1", accountID: accountID)]
        )
        let gen1 = try await store.publish(input, snapshotKey: snapKey)
        let gen2 = try await store.publish(input, snapshotKey: snapKey)
        #expect(gen1 == 1)
        #expect(gen2 == 2)

        let acctDir = try accountDirectory(in: dir)
        let snap1Data = try Data(contentsOf: acctDir.appendingPathComponent("base-1.ovsnap"))
        let snap2URL = acctDir.appendingPathComponent("base-2.ovsnap")
        let snap2Data = try Data(contentsOf: snap2URL)

        #expect(snap1Data.count >= 96)
        #expect(snap2Data.count >= 96)
        let salt1 = snap1Data.subdata(in: 64..<96)
        let salt2 = snap2Data.subdata(in: 64..<96)
        #expect(salt1 != salt2)

        // Tampering with reserved header bytes (offset 6) MUST fail header authentication.
        var tamperedReserved = snap2Data
        tamperedReserved[6] ^= 0x01
        try tamperedReserved.write(to: snap2URL, options: .atomic)
        await #expect(throws: (any Error).self) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // Tampering with file salt byte (offset 64) MUST fail derived subkey/AAD authentication.
        var tamperedSalt = snap2Data
        tamperedSalt[64] ^= 0x80
        try tamperedSalt.write(to: snap2URL, options: .atomic)
        await #expect(throws: (any Error).self) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // Restoring original bytes succeeds cleanly.
        try snap2Data.write(to: snap2URL, options: .atomic)
        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }
        #expect(reader.generation == 2)
    }

    @Test("recents.ovrec v2 authenticates header prefix and rejects cross-generation replay")
    func recentsV2HeaderAuthenticationAndReplayRejection() async throws {
        let dir = try TempTestDirectory.make(prefix: "Step1-RecentsV2")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-recents-v2"
        let store = AutoFillSnapshotStore(directoryURL: dir)
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)

        let (snapKey, rawKeyData) = try await makeSnapshotKey(accountID: accountID, keyring: keyring)
        defer { snapKey.erase() }

        // Publishing recents before any snapshot exists must fail (no baseGeneration == 0 loophole).
        await #expect(throws: SecurityBridgeError.notFound) {
            try await store.publishRecents(accountID: accountID, recentCipherIDs: ["c-1"], snapshotKey: rawKeyData)
        }

        _ = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                recentCipherIDs: ["c-0"],
                ciphers: [
                    makeLoginCipher(id: "c-0", accountID: accountID),
                    makeLoginCipher(id: "c-1", accountID: accountID),
                ]
            ),
            snapshotKey: snapKey
        )

        try await store.publishRecents(accountID: accountID, recentCipherIDs: ["c-1"], snapshotKey: rawKeyData)
        let acctDir = try accountDirectory(in: dir)
        let recentsURL = acctDir.appendingPathComponent("recents.ovrec")
        let gen1RecentsBytes = try Data(contentsOf: recentsURL)
        #expect(gen1RecentsBytes.count >= 56 + 28)

        // Tampering with baseGeneration in the 56-byte recents header prefix MUST fail GCM AAD check.
        var tamperedRecents = gen1RecentsBytes
        tamperedRecents[8] ^= 0x02
        try tamperedRecents.write(to: recentsURL, options: .atomic)
        await #expect(throws: (any Error).self) {
            _ = try await store.readRecents(accountID: accountID, snapshotKey: rawKeyData)
        }

        // Publish generation 2, then replay the authentic gen-1 recents.ovrec file onto gen 2:
        // openSnapshot MUST ignore the stale gen-1 recents sidecar!
        _ = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                recentCipherIDs: ["c-0"],
                ciphers: [
                    makeLoginCipher(id: "c-0", accountID: accountID),
                    makeLoginCipher(id: "c-1", accountID: accountID),
                ]
            ),
            snapshotKey: snapKey
        )
        try gen1RecentsBytes.write(to: recentsURL, options: .atomic)

        let reader2 = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader2.close() }
        #expect(reader2.generation == 2)
        #expect(reader2.metadata.recentCipherIDs == ["c-0"])
    }

    @Test("publishRecents updates recent order via recents.ovrec without changing .ovsnap generation")
    func recentsFastUpdateWithoutChangingSnapshotGeneration() async throws {
        let dir = try TempTestDirectory.make(prefix: "Phase3-Recents")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-recents-1"
        let store = AutoFillSnapshotStore(directoryURL: dir)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)

        let (snapKey, rawKeyData) = try await makeSnapshotKey(accountID: accountID, keyring: keyring)
        defer { snapKey.erase() }

        let gen1 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                recentCipherIDs: ["cipher-00"],
                ciphers: [
                    makeLoginCipher(id: "cipher-00", accountID: accountID, revisionDate: "2026-12-13T00:00:00Z"),
                    makeLoginCipher(id: "cipher-01", accountID: accountID, revisionDate: "2026-12-13T00:01:00Z"),
                    makeLoginCipher(id: "cipher-02", accountID: accountID, revisionDate: "2026-12-13T00:02:00Z"),
                    makeLoginCipher(id: "cipher-03", accountID: accountID, revisionDate: "2026-12-13T00:03:00Z"),
                ]
            ),
            snapshotKey: snapKey
        )
        #expect(gen1 == 1)

        // Initially there is no sidecar recents file.
        #expect(try await store.readRecents(accountID: accountID, snapshotKey: rawKeyData) == nil)

        // Update recents via hot `recents.ovrec` path without republishing `.ovsnap`.
        try await store.publishRecents(
            accountID: accountID,
            recentCipherIDs: ["cipher-02", "cipher-01"],
            snapshotKey: rawKeyData
        )
        let persistedRecents = try await store.readRecents(accountID: accountID, snapshotKey: rawKeyData)
        #expect(persistedRecents == ["cipher-02", "cipher-01"])

        // Wrong key must fail AES-GCM authentication on `recents.ovrec`.
        let wrongKey = Data(repeating: 0xEE, count: 32)
        await #expect(throws: (any Error).self) {
            _ = try await store.readRecents(accountID: accountID, snapshotKey: wrongKey)
        }

        // Opening the snapshot overlays `recents.ovrec` while keeping `.ovsnap` generation unchanged at 1.
        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }
        #expect(reader.generation == 1)
        #expect(reader.metadata.recentCipherIDs == ["cipher-02", "cipher-01"])

        let ordered = try reader.recentLoginCiphers(limit: 4)
        #expect(ordered.map(\.id) == ["cipher-02", "cipher-01", "cipher-03", "cipher-00"])
    }

    @Test("600 consecutive passkeySignCount writes coalesce into 1 sc-*.ovevt file and never hit the 512 cap")
    func coalescedSignCountNeverHitsInboxLimit() async throws {
        let dir = try TempTestDirectory.make(prefix: "Phase3-SignCountCoalesce")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-sc-600"
        let keychain = makeKeychain()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let inbox = AutoFillEventInbox(
            directoryURL: dir,
            keychain: keychain,
            writeOnlyBox: box,
            maximumPendingEntries: 512
        )

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        try await box.ensureKeyPair(accountID: accountID, keyring: keyring)

        let credentialID = Data("cred-coalesce-0123456789".utf8)
        let baseTime = Date(timeIntervalSince1970: 1_767_225_600)

        for count in UInt32(1)...UInt32(600) {
            try await inbox.append(
                .passkeySignCount(StagedPasskeySignCount(
                    accountID: accountID,
                    cipherID: "cipher-passkey-1",
                    credentialID: credentialID,
                    signCount: count,
                    updatedAt: baseTime.addingTimeInterval(TimeInterval(count))
                )),
                keyring: keyring
            )
        }

        // An out-of-order lower write must not regress the coalesced max counter.
        try await inbox.append(
            .passkeySignCount(StagedPasskeySignCount(
                accountID: accountID,
                cipherID: "cipher-passkey-1",
                credentialID: credentialID,
                signCount: 42,
                updatedAt: baseTime
            )),
            keyring: keyring
        )

        let snap = try await inbox.pendingSnapshot(accountID: accountID, keyring: keyring)
        let key = AutoFillInboxSnapshot.signCountKey(cipherID: "cipher-passkey-1", credentialID: credentialID)
        #expect(snap.passkeySignCounts[key] == 600)
        #expect(snap.passkeySignCountUpdates.count == 1)
        #expect(snap.passkeySignCountUpdates[0].signCount == 600)
        #expect(snap.quarantinedCount == 0)
        #expect(snap.unreadableCount == 0)

        // Opportunistic compaction leaves strictly 1 surviving unique-UUID file (the max=600 winner).
        let accountDir = dir.appendingPathComponent(AutoFillEventInbox.accountTag(for: accountID), isDirectory: true)
        let eventFiles = try FileManager.default.contentsOfDirectory(
            at: accountDir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        ).filter { $0.pathExtension == AutoFillEventInbox.fileExtension }
        #expect(eventFiles.count == 1)
        #expect(!eventFiles[0].lastPathComponent.hasPrefix("sc-"))

        // Concurrent append of signCount=601 while host app holds snapshot(600) and then
        // acknowledges snapshot(600)'s event IDs MUST NOT delete signCount=601.
        try await inbox.append(
            .passkeySignCount(StagedPasskeySignCount(
                accountID: accountID,
                cipherID: "cipher-passkey-1",
                credentialID: credentialID,
                signCount: 601,
                updatedAt: baseTime.addingTimeInterval(601)
            )),
            keyring: keyring
        )

        // Acknowledging snapshot(600)'s event IDs removes only 600, preserving 601.
        let ackIDs = try #require(snap.signCountEventIDsByKey[key])
        await inbox.acknowledge(ids: ackIDs, accountID: accountID)
        let afterAck = try await inbox.pendingSnapshot(accountID: accountID, keyring: keyring)
        #expect(afterAck.passkeySignCounts[key] == 601)
        #expect(afterAck.passkeySignCountUpdates.count == 1)

        // Acknowledging 601's event ID leaves the inbox completely empty.
        let ackIDs601 = try #require(afterAck.signCountEventIDsByKey[key])
        await inbox.acknowledge(ids: ackIDs601, accountID: accountID)
        let afterFinalAck = try await inbox.pendingSnapshot(accountID: accountID, keyring: keyring)
        #expect(afterFinalAck.passkeySignCountUpdates.isEmpty)
        #expect(afterFinalAck.passkeySignCounts.isEmpty)
    }

    @Test("Multi-generation AutoFillWriteOnlyBox retains prior private keys across rotations and rejects transient overwrite")
    func multiGenerationWriteOnlyBoxRotationAndTransientProtection() async throws {
        let dir = try TempTestDirectory.make(prefix: "Phase3-WriteOnlyMultiGen")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-multigen-1"
        let itemStore = InMemoryKeychainItemStore()
        let keychain = makeKeychain(itemStore: itemStore)
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)

        // Provision keygen 1 and seal event #1 under keygen 1.
        let keyID1 = try await box.ensureKeyPair(accountID: accountID, keyring: keyring)
        let event1 = StagedCredentialUpdate(
            id: "evt-gen1",
            accountID: accountID,
            event: .unknownPasskey(rpID: "example.com", credentialID: Data("c-gen1".utf8), reportedAt: Date())
        )
        try await inbox.append(.credentialUpdated(event1))

        // Rotate to keygen 2 and seal event #2 under keygen 2.
        let keyID2 = try await box.rotateKeyPair(accountID: accountID, keyring: keyring)
        #expect(keyID2 != keyID1)

        let event2 = StagedCredentialUpdate(
            id: "evt-gen2",
            accountID: accountID,
            event: .unknownPasskey(rpID: "example.org", credentialID: Data("c-gen2".utf8), reportedAt: Date())
        )
        try await inbox.append(.credentialUpdated(event2))

        // Both keygen 1 and keygen 2 private keys are retained, so both events open cleanly without quarantine.
        let retained = try await box.retainedPrivateKeyIDs(accountID: accountID)
        #expect(retained == [keyID2, keyID1])

        let snapshot = try await inbox.pendingSnapshot(accountID: accountID, keyring: keyring)
        #expect(snapshot.quarantinedCount == 0)
        #expect(snapshot.unreadableCount == 0)
        #expect(Set(snapshot.credentialUpdates.map(\.id)) == ["evt-gen1", "evt-gen2"])

        // Transient Keychain error during ensureKeyPair must NEVER overwrite the existing keypair.
        itemStore.injectNextGetError(.unexpected(-25308))
        await #expect(throws: SecurityBridgeError.unexpected(-25308)) {
            _ = try await box.ensureKeyPair(accountID: accountID, keyring: keyring)
        }

        // After transient error clears, keyID2 remains active and both events still open cleanly.
        let activeAfterRecovery = try await box.ensureKeyPair(accountID: accountID, keyring: keyring)
        #expect(activeAfterRecovery == keyID2)

        let recoveredSnapshot = try await inbox.pendingSnapshot(accountID: accountID, keyring: keyring)
        #expect(recoveredSnapshot.quarantinedCount == 0)
        #expect(Set(recoveredSnapshot.credentialUpdates.map(\.id)) == ["evt-gen1", "evt-gen2"])
    }
}
