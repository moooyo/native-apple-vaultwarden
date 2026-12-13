import Foundation
import Testing
import VaultCrypto
import VaultKeyring
import VaultProtocol
@testable import VaultSecurityBridge

@Suite("AutoFill Batch 2: Write-Only Box, Conditional Upgrade Tickets & Credential Update Queue")
struct AutoFillBatch2BridgeTests {
    private func makeBridge() -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    private func makeTempDir(_ prefix: String) throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(prefix)-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("AutoFillWriteOnlyBox seals with public key while keyring is locked and binds account/purpose/entryID")
    func writeOnlyBoxRoundTripAndAADBinding() async throws {
        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let keyring = VaultKeyring()

        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer {
            keyA.erase()
            keyB.erase()
        }
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        _ = try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        let keyID1 = try await box.ensureKeyPair(accountID: "acct-a", keyring: keyring)
        let keyID2 = try await box.ensureKeyPair(accountID: "acct-a", keyring: keyring)
        #expect(keyID1 == keyID2) // Idempotent
        #expect(await box.hasPublicKey(accountID: "acct-a") == true)

        // Lock keyring completely: non-UI extension must still be able to seal using ONLY public key.
        await keyring.lockAll()
        let secret = Data("sensitive-conditional-passkey-payload".utf8)
        let sealed = try await box.seal(
            secret,
            accountID: "acct-a",
            purpose: "passkey-registration",
            entryID: "entry-1"
        )
        #expect(AutoFillWriteOnlyBox.looksLikeWriteOnlyEnvelope(sealed) == true)

        // Opening while keyring is locked fails with VaultKeyringError.locked.
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await box.open(
                sealed,
                accountID: "acct-a",
                purpose: "passkey-registration",
                entryID: "entry-1",
                keyring: keyring
            )
        }

        // Unlock and verify exact match opens cleanly.
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        _ = try await keyring.unlock(accountID: "acct-b", userKey: keyB)
        let opened = try await box.open(
            sealed,
            accountID: "acct-a",
            purpose: "passkey-registration",
            entryID: "entry-1",
            keyring: keyring
        )
        #expect(opened == secret)

        // Wrong purpose / entryID / account must be rejected.
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await box.open(
                sealed,
                accountID: "acct-a",
                purpose: "credential-update",
                entryID: "entry-1",
                keyring: keyring
            )
        }
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await box.open(
                sealed,
                accountID: "acct-a",
                purpose: "passkey-registration",
                entryID: "entry-2",
                keyring: keyring
            )
        }
        // Account without a provisioned write-only keypair throws `.notFound`;
        // a different account with its own keypair throws `.invalidHandoffEnvelope` (keyID/AAD mismatch).
        await #expect(throws: SecurityBridgeError.notFound) {
            _ = try await box.open(
                sealed,
                accountID: "acct-b",
                purpose: "passkey-registration",
                entryID: "entry-1",
                keyring: keyring
            )
        }
        try await box.ensureKeyPair(accountID: "acct-b", keyring: keyring)
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await box.open(
                sealed,
                accountID: "acct-b",
                purpose: "passkey-registration",
                entryID: "entry-1",
                keyring: keyring
            )
        }

        // Delete removes both halves.
        await box.deleteKeyPair(accountID: "acct-a")
        #expect(await box.hasPublicKey(accountID: "acct-a") == false)
    }

    @Test("AutoFillWriteOnlyBox length-prefixed AAD prevents delimiter confusion between purpose and entryID")
    func writeOnlyBoxRejectsDelimiterConfusion() async throws {
        let aad1 = AutoFillWriteOnlyBox.associatedData(
            accountID: "acct-a",
            purpose: "a|b",
            entryID: "c",
            keyID: "k1"
        )
        let aad2 = AutoFillWriteOnlyBox.associatedData(
            accountID: "acct-a",
            purpose: "a",
            entryID: "b|c",
            keyID: "k1"
        )
        #expect(aad1 != aad2)

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let keyring = VaultKeyring()
        let keyA = try SymmetricCryptoKey.random()
        defer { keyA.erase() }
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        _ = try await box.ensureKeyPair(accountID: "acct-a", keyring: keyring)

        let plaintext = Data("delimiter-separation-payload".utf8)
        let sealed = try await box.seal(
            plaintext,
            accountID: "acct-a",
            purpose: "a|b",
            entryID: "c"
        )

        // Confused boundary ("a", "b|c") must NOT decrypt ("a|b", "c").
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await box.open(
                sealed,
                accountID: "acct-a",
                purpose: "a",
                entryID: "b|c",
                keyring: keyring
            )
        }

        // Exact boundary opens cleanly.
        let opened = try await box.open(
            sealed,
            accountID: "acct-a",
            purpose: "a|b",
            entryID: "c",
            keyring: keyring
        )
        #expect(opened == plaintext)
    }

    @Test("PasskeyRegistrationHandoff.stageWriteOnly coexists with v3 symmetric registrations")
    func passkeyHandoffWriteOnlyCoexistence() async throws {
        let dir = try makeTempDir("handoff-wo")
        defer { try? FileManager.default.removeItem(at: dir) }

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            monotonicUptime: { 100 },
            bootSessionID: { "boot-1" }
        )
        let handoff = PasskeyRegistrationHandoff(
            directoryURL: dir,
            keychain: keychain,
            writeOnlyBox: box
        )

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        try await box.ensureKeyPair(accountID: "acct-1", keyring: keyring)
        let leaseRecord = try await lease.publish(
            accountID: "acct-1",
            mode: .independentBiometric
        )

        // 1. Stage interactive v3 symmetric passkey while unlocked.
        let symmetricReg = StagedPasskeyRegistration(
            accountID: "acct-1",
            rpId: "interactive.example.com",
            userName: "alice",
            userHandle: Data("uh-1".utf8),
            credentialID: Data("cred-sym".utf8),
            pkcs8PrivateKeyBase64URL: Base64URL.encode(Data("pkcs8-sym".utf8)),
            creationDate: Date(timeIntervalSince1970: 1_700_000_000)
        )
        try await handoff.stage(
            symmetricReg,
            keyring: keyring,
            lease: lease,
            expectedSessionID: leaseRecord.sessionID
        )

        // 2. Lock keyring and stage conditional write-only passkey with ZERO biometrics / ZERO keyring.
        await keyring.lockAll()
        let writeOnlyReg = StagedPasskeyRegistration(
            accountID: "acct-1",
            cipherID: "cipher-login-42",
            rpId: "conditional.example.com",
            userName: "alice@conditional.example.com",
            userHandle: Data("uh-2".utf8),
            credentialID: Data("cred-wo".utf8),
            pkcs8PrivateKeyBase64URL: Base64URL.encode(Data("pkcs8-wo".utf8)),
            creationDate: Date(timeIntervalSince1970: 1_700_000_010)
        )
        try await handoff.stageWriteOnly(
            writeOnlyReg,
            lease: lease,
            expectedSessionID: leaseRecord.sessionID
        )

        // 3. Unlock keyring and verify BOTH entries decrypt in chronological order.
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        let snapshot = try await handoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(snapshot.registrations.count == 2)
        #expect(snapshot.quarantinedCount == 0)
        #expect(snapshot.registrations[0].credentialID == Data("cred-sym".utf8))
        #expect(snapshot.registrations[1].credentialID == Data("cred-wo".utf8))
        #expect(snapshot.registrations[1].cipherID == "cipher-login-42")
    }

    @Test("ConditionalPasskeyUpgradeTicketStore enforces single-use, RP hierarchy, TTL, boot session, and excludeCredentials")
    func conditionalUpgradeTicketInvariants() async throws {
        let keychain = makeBridge()
        let clock = MutableTestClock(uptime: 500, bootSession: "boot-A")
        let store = ConditionalPasskeyUpgradeTicketStore(
            keychain: keychain,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSession }
        )
        let sessionID = UUID()
        let existingCred = Data("existing-cred-id".utf8)

        // Issue ticket for subdomain fill `login.corp.example.com`.
        _ = try await store.issue(
            accountID: "acct-1",
            sessionID: sessionID,
            cipherID: "cipher-1",
            domain: "https://login.corp.example.com/signin",
            username: "Alice@Example.com",
            existingCredentialIDs: [existingCred],
            lifetime: 180
        )

        // Unrelated RP or sibling subdomain must be rejected without consuming valid ticket.
        #expect(
            await store.consumeMatching(
                accountID: "acct-1",
                sessionID: sessionID,
                rpID: "evil.example.com",
                userName: "alice@example.com",
                excludedCredentialIDs: []
            ) == .rejected
        )
        #expect(
            await store.consumeMatching(
                accountID: "acct-1",
                sessionID: sessionID,
                rpID: "other.corp.example.com",
                userName: "alice@example.com",
                excludedCredentialIDs: []
            ) == .rejected
        )

        // Valid parent RP (`corp.example.com`) and case-insensitive username succeeds once.
        let first = await store.consumeMatching(
            accountID: "acct-1",
            sessionID: sessionID,
            rpID: "corp.example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: [Data("unrelated-cred".utf8)]
        )
        guard case .matched(let ticket) = first else {
            Issue.record("Expected matched ticket")
            return
        }
        #expect(ticket.cipherID == "cipher-1")

        // Single-use: second attempt is rejected.
        #expect(
            await store.consumeMatching(
                accountID: "acct-1",
                sessionID: sessionID,
                rpID: "corp.example.com",
                userName: "alice@example.com",
                excludedCredentialIDs: []
            ) == .rejected
        )

        // Excluded credential intersection returns `.matchedExcludedCredential` and consumes ticket.
        _ = try await store.issue(
            accountID: "acct-1",
            sessionID: sessionID,
            cipherID: "cipher-1",
            domain: "login.corp.example.com",
            username: "alice@example.com",
            existingCredentialIDs: [existingCred],
            lifetime: 180
        )
        #expect(
            await store.consumeMatching(
                accountID: "acct-1",
                sessionID: sessionID,
                rpID: "example.com",
                userName: "alice@example.com",
                excludedCredentialIDs: [existingCred]
            ) == .matchedExcludedCredential
        )

        // Monotonic TTL expiry rejects & evicts.
        _ = try await store.issue(
            accountID: "acct-1",
            sessionID: sessionID,
            cipherID: "cipher-1",
            domain: "example.com",
            username: "alice",
            existingCredentialIDs: [],
            lifetime: 60
        )
        clock.advance(by: 60)
        #expect(
            await store.consumeMatching(
                accountID: "acct-1",
                sessionID: sessionID,
                rpID: "example.com",
                userName: "alice",
                excludedCredentialIDs: []
            ) == .rejected
        )

        // Kernel reboot invalidates ticket.
        _ = try await store.issue(
            accountID: "acct-1",
            sessionID: sessionID,
            cipherID: "cipher-1",
            domain: "example.com",
            username: "alice",
            existingCredentialIDs: [],
            lifetime: 180
        )
        clock.setBootSession("boot-B")
        #expect(
            await store.consumeMatching(
                accountID: "acct-1",
                sessionID: sessionID,
                rpID: "example.com",
                userName: "alice",
                excludedCredentialIDs: []
            ) == .rejected
        )
    }

    @Test("AutoFillCredentialUpdateQueue enqueues write-only while locked, isolates accounts, enforces cap, and drains cleanly")
    func credentialUpdateQueueRoundTripAndBounds() async throws {
        let dir = try makeTempDir("cred-updates")
        defer { try? FileManager.default.removeItem(at: dir) }

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let queue = AutoFillCredentialUpdateQueue(
            directoryURL: dir,
            keychain: keychain,
            writeOnlyBox: box,
            maximumPendingEntries: 4
        )
        let keyring = VaultKeyring()
        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer {
            keyA.erase()
            keyB.erase()
        }
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        _ = try await keyring.unlock(accountID: "acct-b", userKey: keyB)
        try await box.ensureKeyPair(accountID: "acct-a", keyring: keyring)
        try await box.ensureKeyPair(accountID: "acct-b", keyring: keyring)

        // Lock keyring: non-UI extension enqueues all 4 event types using ONLY public keys.
        await keyring.lockAll()
        let now = Date(timeIntervalSince1970: 1_700_000_000)
        let id1 = try await queue.enqueue(
            .passkeyUserNameUpdated(rpID: "example.com", userHandle: Data("uh1".utf8), newName: "new@example.com", reportedAt: now),
            accountID: "acct-a"
        )
        let id2 = try await queue.enqueue(
            .unknownPasskey(rpID: "example.com", credentialID: Data("bad-cred".utf8), reportedAt: now),
            accountID: "acct-a"
        )
        let id3 = try await queue.enqueue(
            .allAcceptedPasskeys(rpID: "example.com", userHandle: Data("uh1".utf8), acceptedCredentialIDs: [Data("good-cred".utf8)], reportedAt: now),
            accountID: "acct-a"
        )
        _ = try await queue.enqueue(
            .unusedPassword(domain: "other.example", userName: "bob", reportedAt: now),
            accountID: "acct-b"
        )

        // Queue cap (4) blocks a 5th pending entry.
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            _ = try await queue.enqueue(
                .unusedPassword(domain: "overflow.example", userName: "bob", reportedAt: now),
                accountID: "acct-a"
            )
        }

        // Unlock and verify account isolation.
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        _ = try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        let snapA = try await queue.pendingEvents(accountID: "acct-a", keyring: keyring)
        #expect(snapA.updates.count == 3)
        #expect(Set(snapA.updates.map(\.id)) == Set([id1, id2, id3]))

        let snapB = try await queue.pendingEvents(accountID: "acct-b", keyring: keyring)
        #expect(snapB.updates.count == 1)

        try await queue.acknowledge(id: id1)
        let snapAAfterAck = try await queue.pendingEvents(accountID: "acct-a", keyring: keyring)
        #expect(snapAAfterAck.updates.count == 2)

        await queue.clearAccount(accountID: "acct-a")
        #expect((try await queue.pendingEvents(accountID: "acct-a", keyring: keyring)).updates.isEmpty)
        #expect((try await queue.pendingEvents(accountID: "acct-b", keyring: keyring)).updates.count == 1)
    }

    @Test("Transient Keychain errors during writeOnlyBox.open never quarantine or delete staged passkeys, passwords, or updates")
    func transientKeychainErrorsPreserveStagedWriteOnlyEntries() async throws {
        let dir = try makeTempDir("transient-kc")
        defer { try? FileManager.default.removeItem(at: dir) }

        let store = FlakyKeychainItemStore()
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: store,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let passkeyHandoff = PasskeyRegistrationHandoff(
            directoryURL: dir.appendingPathComponent("pk"),
            keychain: keychain,
            writeOnlyBox: box
        )
        let passwordHandoff = PasswordSaveHandoff(
            directoryURL: dir.appendingPathComponent("pw"),
            keychain: keychain,
            writeOnlyBox: box
        )
        let updateQueue = AutoFillCredentialUpdateQueue(
            directoryURL: dir.appendingPathComponent("upd"),
            keychain: keychain,
            writeOnlyBox: box
        )

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        try await box.ensureKeyPair(accountID: "acct-1", keyring: keyring)

        try await passkeyHandoff.stageWriteOnly(
            StagedPasskeyRegistration(
                accountID: "acct-1",
                rpId: "example.com",
                userName: "alice",
                userHandle: Data("uh".utf8),
                credentialID: Data("cred-transient".utf8),
                pkcs8PrivateKeyBase64URL: Base64URL.encode(Data("pkcs8-bytes".utf8))
            )
        )
        try await passwordHandoff.stageDraftWriteOnly(
            StagedPasswordSave(
                accountID: "acct-1",
                sessionID: "sess-transient",
                state: .draft,
                title: "example.com",
                serviceIdentifier: "example.com",
                username: "alice",
                password: "GeneratedTransient!1"
            )
        )
        _ = try await updateQueue.enqueue(
            .unknownPasskey(rpID: "example.com", credentialID: Data("c1".utf8), reportedAt: Date()),
            accountID: "acct-1"
        )

        // Simulate transient locked-device Keychain error when reading the write-only private key!
        store.failAccount = OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: "acct-1")

        let pkDuringOutage = try await passkeyHandoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(pkDuringOutage.registrations.isEmpty)
        #expect(pkDuringOutage.quarantinedCount == 0)
        #expect(pkDuringOutage.unreadableCount == 1)

        let pwDuringOutage = try await passwordHandoff.pendingEntries(accountID: "acct-1", keyring: keyring)
        #expect(pwDuringOutage.drafts.isEmpty)
        #expect(pwDuringOutage.quarantinedCount == 0)
        #expect(pwDuringOutage.unreadableCount == 1)

        let updDuringOutage = try await updateQueue.pendingEvents(accountID: "acct-1", keyring: keyring)
        #expect(updDuringOutage.updates.isEmpty)
        #expect(updDuringOutage.quarantinedCount == 0)
        #expect(updDuringOutage.unreadableCount == 1)

        // Once Keychain recovers, ALL THREE staged items must decrypt intact!
        store.failAccount = nil

        let pkRecovered = try await passkeyHandoff.pendingRegistrations(accountID: "acct-1", keyring: keyring)
        #expect(pkRecovered.registrations.count == 1)
        #expect(pkRecovered.quarantinedCount == 0)

        let pwRecovered = try await passwordHandoff.pendingEntries(accountID: "acct-1", keyring: keyring)
        #expect(pwRecovered.drafts.count == 1)
        #expect(pwRecovered.quarantinedCount == 0)

        let updRecovered = try await updateQueue.pendingEvents(accountID: "acct-1", keyring: keyring)
        #expect(updRecovered.updates.count == 1)
        #expect(updRecovered.quarantinedCount == 0)
    }
}

private final class FlakyKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private let inner = InMemoryKeychainItemStore()
    private let lock = NSLock()
    private var _failAccount: String?

    var failAccount: String? {
        get { lock.withLock { _failAccount } }
        set { lock.withLock { _failAccount = newValue } }
    }

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try inner.set(data, account: account, accessGroup: accessGroup, biometryGated: biometryGated)
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try inner.add(data, account: account, accessGroup: accessGroup, biometryGated: biometryGated)
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        if failAccount == account {
            throw SecurityBridgeError.unexpected(-25308) // errSecInteractionNotAllowed
        }
        return try await inner.get(account: account, accessGroup: accessGroup)
    }

    func remove(account: String, accessGroup: String) throws {
        try inner.remove(account: account, accessGroup: accessGroup)
    }
}

private final class MutableTestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var _uptime: TimeInterval
    private var _bootSession: String

    init(uptime: TimeInterval, bootSession: String) {
        self._uptime = uptime
        self._bootSession = bootSession
    }

    var uptime: TimeInterval {
        lock.withLock { _uptime }
    }

    var bootSession: String {
        lock.withLock { _bootSession }
    }

    func advance(by seconds: TimeInterval) {
        lock.withLock { _uptime += seconds }
    }

    func setBootSession(_ value: String) {
        lock.withLock { _bootSession = value }
    }
}
