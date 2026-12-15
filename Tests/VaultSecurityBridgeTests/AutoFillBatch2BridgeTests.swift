import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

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

    @Test("AutoFillEventInbox stages both interactive and background write-only passkey registrations")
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
        let inbox = AutoFillEventInbox(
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

        // 1. Stage interactive passkey while unlocked.
        let interactiveReg = StagedPasskeyRegistration(
            accountID: "acct-1",
            rpId: "interactive.example.com",
            userName: "alice",
            userHandle: Data("uh-1".utf8),
            credentialID: Data("cred-sym".utf8),
            pkcs8PrivateKeyBase64URL: Base64URL.encode(Data("pkcs8-sym".utf8)),
            creationDate: Date(timeIntervalSince1970: 1_700_000_000)
        )
        try await inbox.append(
            .passkeyRegistered(interactiveReg),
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
        try await inbox.append(
            .passkeyRegistered(writeOnlyReg),
            lease: lease,
            expectedSessionID: leaseRecord.sessionID
        )

        // 3. Unlock keyring and verify BOTH entries decrypt in chronological order.
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        let snapshot = try await inbox.inspectPendingSnapshot(accountID: "acct-1", keyring: keyring)
        #expect(snapshot.passkeyRegistrations.count == 2)
        #expect(snapshot.quarantinedCount == 0)
        #expect(snapshot.passkeyRegistrations[0].credentialID == Data("cred-sym".utf8))
        #expect(snapshot.passkeyRegistrations[1].credentialID == Data("cred-wo".utf8))
        #expect(snapshot.passkeyRegistrations[1].cipherID == "cipher-login-42")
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

    @Test("AutoFillEventInbox enqueues credential updates write-only while locked, isolates accounts, enforces cap, and drains cleanly")
    func credentialUpdateQueueRoundTripAndBounds() async throws {
        let dir = try makeTempDir("cred-updates")
        defer { try? FileManager.default.removeItem(at: dir) }

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let inbox = AutoFillEventInbox(
            directoryURL: dir,
            keychain: keychain,
            writeOnlyBox: box,
            maximumPendingEntries: 3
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
        let u1 = StagedCredentialUpdate(accountID: "acct-a", event: .passkeyUserNameUpdated(rpID: "example.com", userHandle: Data("uh1".utf8), newName: "new@example.com", reportedAt: now))
        let u2 = StagedCredentialUpdate(accountID: "acct-a", event: .unknownPasskey(rpID: "example.com", credentialID: Data("bad-cred".utf8), reportedAt: now))
        let u3 = StagedCredentialUpdate(accountID: "acct-a", event: .allAcceptedPasskeys(rpID: "example.com", userHandle: Data("uh1".utf8), acceptedCredentialIDs: [Data("good-cred".utf8)], reportedAt: now))
        let uB = StagedCredentialUpdate(accountID: "acct-b", event: .unusedPassword(domain: "other.example", userName: "bob", reportedAt: now))

        try await inbox.append(.credentialUpdated(u1))
        try await inbox.append(.credentialUpdated(u2))
        try await inbox.append(.credentialUpdated(u3))
        try await inbox.append(.credentialUpdated(uB))

        // Per-account cap (3) blocks a 4th pending entry for acct-a.
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            try await inbox.append(.credentialUpdated(
                StagedCredentialUpdate(accountID: "acct-a", event: .unusedPassword(domain: "overflow.example", userName: "bob", reportedAt: now))
            ))
        }

        // Unlock and verify account isolation.
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        _ = try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        let snapA = try await inbox.inspectPendingSnapshot(accountID: "acct-a", keyring: keyring)
        #expect(snapA.credentialUpdates.count == 3)
        #expect(Set(snapA.credentialUpdates.map(\.id)) == Set([u1.id, u2.id, u3.id]))

        let snapB = try await inbox.inspectPendingSnapshot(accountID: "acct-b", keyring: keyring)
        #expect(snapB.credentialUpdates.count == 1)

        try await inbox.acknowledge(id: u1.id, accountID: "acct-a")
        let snapAAfterAck = try await inbox.inspectPendingSnapshot(accountID: "acct-a", keyring: keyring)
        #expect(snapAAfterAck.credentialUpdates.count == 2)

        await inbox.clearAccount(accountID: "acct-a")
        #expect((try await inbox.inspectPendingSnapshot(accountID: "acct-a", keyring: keyring)).credentialUpdates.isEmpty)
        #expect((try await inbox.inspectPendingSnapshot(accountID: "acct-b", keyring: keyring)).credentialUpdates.count == 1)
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
        let inbox = AutoFillEventInbox(
            directoryURL: dir.appendingPathComponent("inbox"),
            keychain: keychain,
            writeOnlyBox: box
        )

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        try await box.ensureKeyPair(accountID: "acct-1", keyring: keyring)

        try await inbox.append(.passkeyRegistered(
            StagedPasskeyRegistration(
                accountID: "acct-1",
                rpId: "example.com",
                userName: "alice",
                userHandle: Data("uh".utf8),
                credentialID: Data("cred-transient".utf8),
                pkcs8PrivateKeyBase64URL: Base64URL.encode(Data("pkcs8-bytes".utf8))
            )
        ))
        try await inbox.append(.passwordSaved(
            StagedPasswordSave(
                accountID: "acct-1",
                sessionID: "sess-transient",
                state: .draft,
                title: "example.com",
                serviceIdentifier: "example.com",
                username: "alice",
                password: "GeneratedTransient!1"
            )
        ))
        try await inbox.append(.credentialUpdated(
            StagedCredentialUpdate(
                accountID: "acct-1",
                event: .unknownPasskey(rpID: "example.com", credentialID: Data("c1".utf8), reportedAt: Date())
            )
        ))

        // Simulate transient locked-device Keychain error when reading the write-only private key!
        store.failAccount = OpenVaultConstants.KeychainAccount.autoFillWriteOnlyPrivateKey(accountID: "acct-1")

        let duringOutage = try await inbox.drainAndCompact(accountID: "acct-1", keyring: keyring)
        #expect(duringOutage.passkeyRegistrations.isEmpty)
        #expect(duringOutage.draftPasswordSaves.isEmpty)
        #expect(duringOutage.credentialUpdates.isEmpty)
        #expect(duringOutage.quarantinedCount == 0)
        #expect(duringOutage.unreadableCount == 3)

        // Once Keychain recovers, ALL THREE staged items must decrypt intact!
        store.failAccount = nil

        let recovered = try await inbox.drainAndCompact(accountID: "acct-1", keyring: keyring)
        #expect(recovered.passkeyRegistrations.count == 1)
        #expect(recovered.draftPasswordSaves.count == 1)
        #expect(recovered.credentialUpdates.count == 1)
        #expect(recovered.quarantinedCount == 0)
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

    func listAccounts(prefix: String, accessGroup: String) throws -> [String] {
        try inner.listAccounts(prefix: prefix, accessGroup: accessGroup)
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
