import Foundation
import Testing
import VaultCrypto
import VaultKeyring
@testable import VaultSecurityBridge

@Suite("PasskeyRegistrationHandoff")
struct PasskeyRegistrationHandoffTests {

    private static func makeUnlockedKeyring(accountID: String = "acct-1") async throws -> (VaultKeyring, SymmetricCryptoKey) {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        try await keyring.unlock(accountID: accountID, userKey: userKey)
        return (keyring, userKey)
    }

    private static func makeBridge(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> (KeychainBridge, InMemoryKeychainItemStore) {
        let bridge = KeychainBridge(
            configuration: .dataProtection(accessGroup: "group.handoff", service: "svc.handoff"),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        return (bridge, itemStore)
    }

    private static func makeRegistration(
        id: String = UUID().uuidString.lowercased(),
        accountID: String = "acct-1",
        cipherID: String? = nil,
        rpId: String = "github.com",
        rpName: String? = "GitHub",
        userName: String = "alice@example.com",
        userDisplayName: String? = "Alice",
        creationDate: Date = Date(timeIntervalSince1970: 1_750_000_100)
    ) -> StagedPasskeyRegistration {
        let pkcs8 = Base64URL.encode(Data("fake-pkcs8-private-key-der-\(id)".utf8))
        return StagedPasskeyRegistration(
            id: id,
            accountID: accountID,
            cipherID: cipherID,
            rpId: rpId,
            rpName: rpName,
            userName: userName,
            userHandle: Data("handle-\(userName)".utf8),
            userDisplayName: userDisplayName,
            credentialID: Data("cred-\(id)".utf8),
            algorithm: -7,
            pkcs8PrivateKeyBase64URL: pkcs8,
            creationDate: creationDate
        )
    }

    // MARK: - Atomic Stage / Drain / Acknowledge

    @Test("Atomic stage, pendingRegistrations drain, and acknowledge roundtrip")
    func stageDrainAcknowledgeRoundtrip() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-Roundtrip")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { userKey.erase() }

        let (bridge, itemStore) = Self.makeBridge()
        let clock = TestClockState()
        let lease = LockFreeAutoFillLease(
            keychain: bridge,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSessionID }
        )
        let sessionID = UUID()
        _ = try await lease.publish(
            accountID: "acct-1",
            sessionID: sessionID,
            mode: .activeAppSession,
            lifetime: 600
        )

        let handoff = PasskeyRegistrationHandoff(
            directoryURL: dir,
            keychain: bridge,
            now: { clock.date }
        )

        let reg = Self.makeRegistration(
            accountID: "acct-1",
            cipherID: "cipher-existing-1",
            rpId: "example.com",
            rpName: "Example",
            userName: "alice",
            userDisplayName: "Alice Example"
        )

        try await handoff.stage(reg, keyring: keyring, lease: lease, expectedSessionID: sessionID)

        // Marker promoted to .pending and no .staging left behind.
        let filesOnDisk = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(filesOnDisk == ["\(reg.id).pending"])

        let snapshot = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(snapshot.registrations == [reg])
        #expect(snapshot.quarantinedCount == 0)
        #expect(snapshot.newlyQuarantinedIDs.isEmpty)
        #expect(snapshot.unreadableCount == 0)

        // Acknowledge deletes Keychain ciphertext and .pending marker.
        try await handoff.acknowledge(id: reg.id)
        let remaining = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(remaining.registrations.isEmpty)
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
        #expect(itemStore.rawValue(account: PasskeyRegistrationHandoff.sealedAccount(reg.id), accessGroup: "group.handoff") == nil)
    }

    @Test("Revoking lease before ready promotion rolls back staging marker and Keychain ciphertext")
    func revokedLeaseBeforePromotionRollsBack() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-LeaseRevoke")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { userKey.erase() }

        let (bridge, itemStore) = Self.makeBridge()
        let clock = TestClockState()
        let lease = LockFreeAutoFillLease(
            keychain: bridge,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSessionID }
        )
        let sessionID = UUID()
        _ = try await lease.publish(accountID: "acct-1", sessionID: sessionID, mode: .activeAppSession, lifetime: 600)

        let handoff = PasskeyRegistrationHandoff(
            directoryURL: dir,
            keychain: bridge,
            now: { clock.date },
            beforeReadyPromotion: {
                // Main app locks right before the extension promotes .staging -> .pending.
                try? await lease.revoke()
            }
        )

        let reg = Self.makeRegistration(accountID: "acct-1")
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            try await handoff.stage(reg, keyring: keyring, lease: lease, expectedSessionID: sessionID)
        }

        // Neither .staging nor .pending nor Keychain secret should remain.
        #expect(try FileManager.default.contentsOfDirectory(atPath: dir.path).isEmpty)
        #expect(itemStore.rawValue(account: PasskeyRegistrationHandoff.sealedAccount(reg.id), accessGroup: "group.handoff") == nil)
    }

    // MARK: - Crash .staging Cleanup

    @Test("Abandoned crash .staging markers and orphaned Keychain secrets are reaped after grace period")
    func crashStagingCleanup() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-CrashStaging")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { userKey.erase() }

        let (bridge, itemStore) = Self.makeBridge()
        let clock = TestClockState()

        let handoff = PasskeyRegistrationHandoff(
            directoryURL: dir,
            keychain: bridge,
            staleStagingGracePeriod: 30,
            now: { clock.date }
        )

        // Simulate a crashed producer that left a .staging marker + Keychain ciphertext behind.
        let crashedID = UUID().uuidString.lowercased()
        let crashedAccountKey = PasskeyRegistrationHandoff.sealedAccount(crashedID)
        try await bridge.addSecret(Data("orphaned-ciphertext".utf8), account: crashedAccountKey)

        let stagingJSON = """
        {"version":3,"id":"\(crashedID)","accountTag":"\(PasskeyRegistrationHandoff.accountTag(for: "acct-1"))","createdAt":"\(ISO8601DateFormatter().string(from: clock.date))"}
        """
        let files = HandoffQueueFiles(directoryURL: dir)
        try files.writeMarker(Data(stagingJSON.utf8), named: "\(crashedID).staging")

        // Within grace period (t + 10s): treated as potentially in-flight, NOT deleted yet.
        clock.advance(by: 10)
        _ = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(try files.exists("\(crashedID).staging") == true)
        #expect(itemStore.rawValue(account: crashedAccountKey, accessGroup: "group.handoff") != nil)

        // Past grace period (t + 35s): reaped cleanly (both Keychain secret and .staging file).
        clock.advance(by: 25)
        let snapshot = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(snapshot.registrations.isEmpty)
        #expect(try files.exists("\(crashedID).staging") == false)
        #expect(itemStore.rawValue(account: crashedAccountKey, accessGroup: "group.handoff") == nil)
    }

    // MARK: - Self-Healing Quarantine

    @Test("Corrupt markers, undecryptable rotated-key ciphertexts, and missing secrets quarantine without blocking valid registrations")
    func selfHealingQuarantinePreservesHealthyRegistrations() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-Quarantine")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, currentKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { currentKey.erase() }

        let (oldKeyring, oldKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { oldKey.erase() }

        let (bridge, itemStore) = Self.makeBridge()
        let clock = TestClockState()
        let handoff = PasskeyRegistrationHandoff(
            directoryURL: dir,
            keychain: bridge,
            missingSecretQuarantineThreshold: 2,
            corruptQuarantineThreshold: 1,
            now: { clock.date }
        )

        // 1. Valid registration under current key.
        let healthy = Self.makeRegistration(accountID: "acct-1", rpId: "apple.com", userName: "healthy@example.com")
        try await handoff.stage(healthy, keyring: keyring)

        // 2. Registration encrypted under a rotated (old) user key -> undecryptable under currentKey.
        let rotated = Self.makeRegistration(accountID: "acct-1", rpId: "old.example", userName: "rotated@example.com")
        try await handoff.stage(rotated, keyring: oldKeyring)

        // 3. Corrupt .pending marker JSON directly on disk.
        let corruptID = UUID().uuidString.lowercased()
        let files = HandoffQueueFiles(directoryURL: dir)
        try files.writeMarker(Data("{not valid json".utf8), named: "\(corruptID).pending")

        // 4. Pending marker whose Keychain secret was wiped externally.
        let missingSecretReg = Self.makeRegistration(accountID: "acct-1", rpId: "lost.example", userName: "lost@example.com")
        try await handoff.stage(missingSecretReg, keyring: keyring)
        try await bridge.removeSecret(account: PasskeyRegistrationHandoff.sealedAccount(missingSecretReg.id))

        // First scan:
        // - corruptID quarantined immediately
        // - rotated quarantined immediately (MAC failure under matching accountTag)
        // - missingSecretReg hits failure count 1 (< threshold 2) -> unreadableCount == 1
        // - healthy registration is STILL returned!
        let first = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(first.registrations == [healthy])
        #expect(Set(first.newlyQuarantinedIDs) == Set([corruptID, rotated.id]))
        #expect(first.quarantinedCount == 2)
        #expect(first.unreadableCount == 1)

        // Rotated entry's Keychain ciphertext is PRESERVED on quarantine so an already-attested
        // passkey private key is never permanently destroyed until explicit purgeQuarantine().
        #expect(itemStore.rawValue(account: PasskeyRegistrationHandoff.sealedAccount(rotated.id), accessGroup: "group.handoff") != nil)

        // Second scan: missingSecretReg reaches threshold (2) and self-heals into .quarantine!
        let second = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(second.registrations == [healthy])
        #expect(second.newlyQuarantinedIDs == [missingSecretReg.id])
        #expect(second.quarantinedCount == 3)
        #expect(second.unreadableCount == 0)
        #expect(try await handoff.quarantinedCount() == 3)

        // Explicit purgeQuarantine cleans up all 3 .quarantine files AND their preserved Keychain
        // ciphertexts while leaving healthy .pending intact.
        let purged = try await handoff.purgeQuarantine()
        #expect(purged == 3)
        #expect(try await handoff.quarantinedCount() == 0)
        #expect(itemStore.rawValue(account: PasskeyRegistrationHandoff.sealedAccount(rotated.id), accessGroup: "group.handoff") == nil)
        let afterPurge = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(afterPurge.registrations == [healthy])
    }

    // MARK: - Multi-Account Isolation & AutoFill Picker Listing

    @Test("Multi-account pendingRegistrations isolates accounts and lists passkeys in creation order for AutoFill picker")
    func multiAccountIsolationAndAutoFillPickerListing() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-MultiAccount")
        defer { TempTestDirectory.remove(dir) }

        let keyring = VaultKeyring()
        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer {
            keyA.erase()
            keyB.erase()
        }
        try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        let (bridge, _) = Self.makeBridge()
        let handoff = PasskeyRegistrationHandoff(directoryURL: dir, keychain: bridge)

        let regA2 = Self.makeRegistration(
            accountID: "acct-a",
            rpId: "github.com",
            rpName: "GitHub",
            userName: "alice-work",
            userDisplayName: "Alice (Work)",
            creationDate: Date(timeIntervalSince1970: 1_750_000_200)
        )
        let regA1 = Self.makeRegistration(
            accountID: "acct-a",
            rpId: "github.com",
            rpName: "GitHub",
            userName: "alice-personal",
            userDisplayName: "Alice (Personal)",
            creationDate: Date(timeIntervalSince1970: 1_750_000_100)
        )
        let regB1 = Self.makeRegistration(
            accountID: "acct-b",
            rpId: "github.com",
            rpName: "GitHub",
            userName: "bob",
            userDisplayName: "Bob",
            creationDate: Date(timeIntervalSince1970: 1_750_000_150)
        )

        try await handoff.stage(regA2, keyring: keyring)
        try await handoff.stage(regB1, keyring: keyring)
        try await handoff.stage(regA1, keyring: keyring)

        // Account A sees only A's registrations sorted by creationDate, and NEVER quarantines Account B's entry.
        let snapshotA = try await handoff.pendingRegistrations(accountID: "acct-a", keyring: keyring)
        #expect(snapshotA.registrations == [regA1, regA2])
        #expect(snapshotA.quarantinedCount == 0)
        #expect(snapshotA.unreadableCount == 0)

        // Account B still sees its own registration completely intact.
        let snapshotB = try await handoff.pendingRegistrations(accountID: "acct-b", keyring: keyring)
        #expect(snapshotB.registrations == [regB1])
        #expect(snapshotB.quarantinedCount == 0)
        #expect(snapshotB.unreadableCount == 0)
    }

    @Test("acknowledge retains marker when Keychain delete fails and finishes cleanup on retry")
    func acknowledgeRetrySafety() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-AckRetry")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { userKey.erase() }

        let (bridge, itemStore) = Self.makeBridge()
        let handoff = PasskeyRegistrationHandoff(directoryURL: dir, keychain: bridge)
        let reg = Self.makeRegistration(accountID: "acct-1")

        try await handoff.stage(reg, keyring: keyring)

        // First acknowledge atomically promotes .pending -> .acked before Keychain delete;
        // when Keychain delete fails, .acked remains for retry and concurrent scanners never see
        // an orphaned .pending marker to falsely self-quarantine.
        itemStore.injectNextRemoveError(.unavailable)
        await #expect(throws: SecurityBridgeError.unavailable) {
            try await handoff.acknowledge(id: reg.id)
        }
        let files = HandoffQueueFiles(directoryURL: dir)
        #expect(try files.exists("\(reg.id).pending") == false)
        #expect(try files.exists("\(reg.id).acked") == true)

        // Retry succeeds -> both Keychain secret and .acked marker are removed.
        try await handoff.acknowledge(id: reg.id)
        #expect(try files.exists("\(reg.id).pending") == false)
        #expect(try files.exists("\(reg.id).acked") == false)
        #expect(itemStore.rawValue(account: PasskeyRegistrationHandoff.sealedAccount(reg.id), accessGroup: "group.handoff") == nil)
    }

    @Test("Locked keyring and transient Keychain failures never quarantine valid pending passkeys")
    func lockedKeyringAndTransientKeychainErrorsDoNotQuarantine() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-NoFalseQuarantine")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { userKey.erase() }

        let (bridge, itemStore) = Self.makeBridge()
        let handoff = PasskeyRegistrationHandoff(directoryURL: dir, keychain: bridge)
        let reg = Self.makeRegistration(accountID: "acct-1")
        try await handoff.stage(reg, keyring: keyring)

        // 1. Transient Keychain unavailability increments unreadableCount without quarantining.
        itemStore.injectNextGetError(.unavailable)
        let transient = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(transient.registrations.isEmpty)
        #expect(transient.unreadableCount == 1)
        #expect(transient.quarantinedCount == 0)

        // 2. Locked keyring throws VaultKeyringError.locked without quarantining.
        await keyring.lock(accountID: "acct-1")
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        }
        #expect(try await handoff.quarantinedCount() == 0)

        // 3. Re-unlocking recovers the pending passkey intact.
        try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        let recovered = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(recovered.registrations == [reg])
        #expect(recovered.quarantinedCount == 0)
    }

    @Test("Rejects invalid registration identifiers, invalid Base64URL keys, and duplicate IDs")
    func invalidInputsAndDuplicateIDRejection() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-Validation")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, userKey) = try await Self.makeUnlockedKeyring(accountID: "acct-1")
        defer { userKey.erase() }

        let (bridge, _) = Self.makeBridge()
        let handoff = PasskeyRegistrationHandoff(directoryURL: dir, keychain: bridge)

        // Path-traversal ID rejected.
        let badID = Self.makeRegistration(id: "../escape", accountID: "acct-1")
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            try await handoff.stage(badID, keyring: keyring)
        }

        // Invalid Base64URL private key rejected.
        let badKey = StagedPasskeyRegistration(
            accountID: "acct-1",
            rpId: "example.com",
            userName: "alice",
            userHandle: Data("h".utf8),
            credentialID: Data("c".utf8),
            pkcs8PrivateKeyBase64URL: "not+valid/base64="
        )
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            try await handoff.stage(badKey, keyring: keyring)
        }

        // Duplicate ID rejected without clobbering original.
        let original = Self.makeRegistration(accountID: "acct-1", userName: "original")
        try await handoff.stage(original, keyring: keyring)

        let duplicate = Self.makeRegistration(id: original.id, accountID: "acct-1", userName: "duplicate")
        await #expect(throws: SecurityBridgeError.duplicate) {
            try await handoff.stage(duplicate, keyring: keyring)
        }

        let snapshot = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(snapshot.registrations == [original])
    }

    @Test("Sign-count write-back enforces monotonicity, account isolation, and CAS acknowledgement")
    func signCountWriteBackMonotonicityAndCAS() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-signcount-test-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let (keychain, _) = Self.makeBridge()
        let handoff = PasskeyRegistrationHandoff(directoryURL: dir, keychain: keychain)

        let credA = Data("cred-a".utf8)
        let credB = Data("cred-b".utf8)

        try await handoff.recordSignCount(accountID: "acct-1", cipherID: "c-1", credentialID: credA, signCount: 6)
        // Lower values never regress the persisted counter.
        try await handoff.recordSignCount(accountID: "acct-1", cipherID: "c-1", credentialID: credA, signCount: 4)
        #expect(await handoff.pendingSignCount(accountID: "acct-1", credentialID: credA) == 6)

        // Account isolation: acct-2 cannot see acct-1's counters.
        try await handoff.recordSignCount(accountID: "acct-2", cipherID: "c-2", credentialID: credB, signCount: 10)
        #expect(try await handoff.pendingSignCounts(accountID: "acct-1").map { $0.signCount } == [6])
        #expect(try await handoff.pendingSignCounts(accountID: "acct-2").map { $0.signCount } == [10])

        // Concurrent bump to 7 before host app acknowledges 6: CAS retains 7!
        try await handoff.recordSignCount(accountID: "acct-1", cipherID: "c-1", credentialID: credA, signCount: 7)
        try await handoff.acknowledgeSignCount(accountID: "acct-1", credentialID: credA, drainedSignCount: 6)
        #expect(await handoff.pendingSignCount(accountID: "acct-1", credentialID: credA) == 7)

        // Acknowledging 7 cleans up the staged file while leaving acct-2 untouched.
        try await handoff.acknowledgeSignCount(accountID: "acct-1", credentialID: credA, drainedSignCount: 7)
        #expect(await handoff.pendingSignCount(accountID: "acct-1", credentialID: credA) == 0)
        #expect(await handoff.pendingSignCount(accountID: "acct-2", credentialID: credB) == 10)
    }

    @Test("Versioned sign-count CAS preserves concurrent recordSignCount(11) during acknowledge(10) and leaks zero plaintext IDs on disk")
    func versionedSignCountCASConcurrencyAndOpaqueDiskMarkers() async throws {
        let dir = try TempTestDirectory.make(prefix: "PasskeyHandoff-SignCountV2")
        defer { TempTestDirectory.remove(dir) }

        let (keychain, _) = Self.makeBridge()
        let handoffA = PasskeyRegistrationHandoff(directoryURL: dir, keychain: keychain)
        let handoffB = PasskeyRegistrationHandoff(directoryURL: dir, keychain: keychain)

        let secretCipherID = "cipher-sensitive-uuid-98765"
        let secretCredID = Data("raw-passkey-credential-id-secret-xyz".utf8)

        try await handoffA.recordSignCount(
            accountID: "acct-1",
            cipherID: secretCipherID,
            credentialID: secretCredID,
            signCount: 10
        )

        // Verify App Group marker files NEVER contain plaintext cipherID or credentialID.
        let diskFiles = try FileManager.default.contentsOfDirectory(atPath: dir.path)
        #expect(diskFiles.count == 1)
        #expect(diskFiles[0].hasPrefix("sc."))
        #expect(diskFiles[0].hasSuffix(".10.signcount"))

        let rawMarkerBytes = try Data(contentsOf: dir.appendingPathComponent(diskFiles[0]))
        #expect(rawMarkerBytes.range(of: Data(secretCipherID.utf8)) == nil)
        #expect(rawMarkerBytes.range(of: secretCredID) == nil)
        #expect(rawMarkerBytes.range(of: Data(Base64URL.encode(secretCredID).utf8)) == nil)
        #expect(rawMarkerBytes.range(of: Data(secretCredID.base64EncodedString().utf8)) == nil)

        // Run concurrent recordSignCount(11) and acknowledgeSignCount(drainedSignCount: 10)
        // across two separate actor instances (simulating extension + host app processes).
        try await withThrowingTaskGroup(of: Void.self) { group in
            group.addTask {
                try await handoffA.recordSignCount(
                    accountID: "acct-1",
                    cipherID: secretCipherID,
                    credentialID: secretCredID,
                    signCount: 11
                )
            }
            group.addTask {
                try await handoffB.acknowledgeSignCount(
                    accountID: "acct-1",
                    credentialID: secretCredID,
                    drainedSignCount: 10
                )
            }
            try await group.waitForAll()
        }

        // Version 11 must ALWAYS survive acknowledging 10 regardless of scheduling order!
        #expect(await handoffA.pendingSignCount(accountID: "acct-1", credentialID: secretCredID) == 11)
        let pending = try await handoffB.pendingSignCounts(accountID: "acct-1")
        #expect(pending.count == 1)
        #expect(pending[0].signCount == 11)
        #expect(pending[0].cipherID == secretCipherID)
        #expect(pending[0].credentialID == secretCredID)

        // A forged higher version marker without a matching Keychain payload is rejected.
        let files = HandoffQueueFiles(directoryURL: dir)
        let currentName = try #require(try files.names().first(where: { $0.hasSuffix(".11.signcount") }))
        let forgedName = currentName.replacingOccurrences(of: ".11.signcount", with: ".99.signcount")
        let parts = forgedName.split(separator: ".")
        let forgedMarker = """
        {"version":2,"accountTag":"\(parts[1])","credHash":"\(parts[2])","signCount":99,"updatedAt":"2026-12-13T00:00:00Z"}
        """
        try files.writeMarker(Data(forgedMarker.utf8), named: forgedName)
        #expect(await handoffA.pendingSignCount(accountID: "acct-1", credentialID: secretCredID) == 11)
    }

    @Test("HandoffQueueFiles rejects path traversal, slashes, dots, NUL, and empty filenames across all operations")
    func handoffQueueFilesRejectsUnsafeFileNames() throws {
        let dir = try TempTestDirectory.make(prefix: "HandoffQueueFiles-Validation")
        defer { TempTestDirectory.remove(dir) }

        let files = HandoffQueueFiles(directoryURL: dir)
        try files.writeMarker(Data("ok".utf8), named: "valid.marker")
        #expect(try files.names() == ["valid.marker"])

        let invalidNames = ["", ".", "..", "../escape", "/etc/passwd", "sub/file", "bad\0name"]
        for bad in invalidNames {
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                _ = try files.exists(bad)
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                _ = try files.read(bad)
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                _ = try files.modificationDate(bad)
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                try files.writeMarker(Data("x".utf8), named: bad)
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                try files.replaceMarker(Data("x".utf8), named: bad)
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                try files.promote(bad, to: "valid2.marker")
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                try files.promote("valid.marker", to: bad)
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                try files.quarantine(bad, to: "valid.quarantine")
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                try files.quarantine("valid.marker", to: bad)
            }
            #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
                try files.remove(bad)
            }
        }
    }
}
