import CryptoKit
import Foundation
import os
import VaultCore
import Testing
import VaultCoreAPI
import VaultPrimitives
import VaultAutoFillEngine

// MARK: - Local Test Helpers

private enum Phase2TestError: Error, Equatable {
    case boom(Int)
    case keychainWriteFailed
}

private final class FailingRotationTokenStore: SessionTokenStoring, Sendable {
    private struct State: Sendable {
        var refreshTokens: [String: (sessionID: UUID, token: String)] = [:]
        var rememberedDevices: [String: String] = [:]
        var rotationAttempts: Int = 0
        var failRotationsRemaining: Int = 0
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    func configureRotationFailures(_ count: Int) {
        state.withLock { $0.failRotationsRemaining = count }
    }

    var rotationAttempts: Int {
        state.withLock { $0.rotationAttempts }
    }

    func setRefreshToken(_ token: String, accountID: String, sessionID: UUID) async throws {
        state.withLock { $0.refreshTokens[accountID] = (sessionID, token) }
    }

    func refreshToken(accountID: String, sessionID: UUID) async throws -> String? {
        state.withLock { s in
            guard let entry = s.refreshTokens[accountID], entry.sessionID == sessionID else {
                return nil
            }
            return entry.token
        }
    }

    func rotateRefreshToken(
        _ newToken: String,
        accountID: String,
        sessionID: UUID,
        expectedToken: String
    ) async throws -> Bool {
        try state.withLock { s in
            s.rotationAttempts += 1
            if s.failRotationsRemaining > 0 {
                s.failRotationsRemaining -= 1
                throw SecurityBridgeError.storageUnavailable
            }
            guard let entry = s.refreshTokens[accountID],
                  entry.sessionID == sessionID,
                  entry.token == expectedToken else {
                return false
            }
            s.refreshTokens[accountID] = (sessionID, newToken)
            return true
        }
    }

    func removeRefreshToken(accountID: String) async throws {
        _ = state.withLock { $0.refreshTokens.removeValue(forKey: accountID) }
    }

    func setRememberedDevice(_ token: String?, accountID: String) async throws {
        state.withLock { s in
            if let token {
                s.rememberedDevices[accountID] = token
            } else {
                s.rememberedDevices.removeValue(forKey: accountID)
            }
        }
    }

    func rememberedDevice(accountID: String) async throws -> String? {
        state.withLock { $0.rememberedDevices[accountID] }
    }

    func clearAccount(accountID: String) async {
        state.withLock { s in
            s.refreshTokens.removeValue(forKey: accountID)
            s.rememberedDevices.removeValue(forKey: accountID)
        }
    }
}

private struct Phase2TestEd25519Key {
    let pkcs8PEM: String
    let publicKeyBlob: Data
    let authorizedPublicKey: String
    let fingerprint: String

    static func generate(comment: String) throws -> Phase2TestEd25519Key {
        let key = Curve25519.Signing.PrivateKey()
        let pkcs8Prefix = Data([
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
            0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
        ])
        let pkcs8DER = pkcs8Prefix + key.rawRepresentation
        let pem = "-----BEGIN PRIVATE KEY-----\n\(pkcs8DER.base64EncodedString())\n-----END PRIVATE KEY-----\n"
        let pubBlob = try SSHKeyEncoding.encodeEd25519PublicKey(key.publicKey.rawRepresentation)
        let authLine = try SSHKeyEncoding.formatAuthorizedPublicKey(blob: pubBlob, comment: comment)
        return Phase2TestEd25519Key(
            pkcs8PEM: pem,
            publicKeyBlob: pubBlob,
            authorizedPublicKey: authLine,
            fingerprint: SSHKeyEncoding.fingerprint(forPublicKeyBlob: pubBlob)
        )
    }
}

private struct Phase2MultiAccountHarness {
    let tempDir: URL
    let database: VaultDatabase
    let keyring: VaultKeyring
    let keychain: KeychainBridge
    let sessionTokenStore: any SessionTokenStoring
    let autoFillLease: LockFreeAutoFillLease
    let conditionalTicketStore: ConditionalPasskeyUpgradeTicketStore
    let server: MockBitwardenServer
    let container: VaultContainer

    init(
        sessionTokenStore: (any SessionTokenStoring)? = nil
    ) throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("openvault-phase2-fsm-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)

        let db = try VaultDatabase(
            databaseURL: tempDir.appendingPathComponent("vault.sqlite"),
            passphrase: Data("phase2-fsm-test-passphrase-32by!".utf8),
            mode: .readWrite
        )
        let itemStore = InMemoryKeychainItemStore()
        let seStore = InMemorySecureEnclaveKeyStore()
        let keychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.phase2.group", service: "test.phase2.vault"),
            itemStore: itemStore,
            secureEnclave: seStore
        )
        let privateKeychain = KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.phase2.private", service: "test.phase2.session"),
            itemStore: itemStore,
            secureEnclave: seStore
        )
        let tokenStore: any SessionTokenStoring = sessionTokenStore
            ?? KeychainSessionTokenStore(keychain: privateKeychain)

        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            bootSessionID: { "phase2-boot-session-1" }
        )
        let ticketStore = ConditionalPasskeyUpgradeTicketStore(
            keychain: keychain,
            monotonicUptime: { 1_000.0 },
            bootSessionID: { "phase2-boot-session-1" }
        )
        let keyring = VaultKeyring()
        let server = MockBitwardenServer()

        let apiFactory: VaultAPIClientFactory = { env, auth in
            let sessionConfig = URLSessionConfiguration.ephemeral
            sessionConfig.protocolClasses = [VaultCoreStubURLProtocol.self]
            return BitwardenAPIClient(
                environment: env,
                transport: HTTPTransport(
                    environment: env,
                    baseConfiguration: sessionConfig
                ),
                authMiddleware: auth
            )
        }

        let sshSocketDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ov-p2-\(UUID().uuidString.prefix(8))", isDirectory: true)
        let config = VaultContainerConfiguration(
            sshAgentSocketPath: sshSocketDir.appendingPathComponent("a.sock").path
        )

        let container = VaultContainer(
            database: db,
            keyring: keyring,
            keychain: keychain,
            sessionTokenStore: tokenStore,
            autoFillLease: lease,
            conditionalTicketStore: ticketStore,
            configuration: config,
            apiClientFactory: apiFactory
        )

        self.tempDir = tempDir
        self.database = db
        self.keyring = keyring
        self.keychain = keychain
        self.sessionTokenStore = tokenStore
        self.autoFillLease = lease
        self.conditionalTicketStore = ticketStore
        self.server = server
        self.container = container
    }

    func cleanup() {
        try? FileManager.default.removeItem(at: tempDir)
    }
}

// MARK: - Phase 2 Track 2A Tests

@Suite("Phase 2 Track 2A: AccountSessionActor FSM, Epoch Fencing, Multi-Account Isolation & Compute Pool")
struct Phase2AccountSessionFSMTests {

    // MARK: - 1. AccountSessionActor FIFO Serialization & Monotonic Epoch Invalidation

    @Test("AccountSessionActor serializes concurrent transitions in FIFO order with strictly monotonic sessionEpoch")
    func accountSessionActorFIFOAndEpochInvalidation() async throws {
        let actor = AccountSessionActor(accountID: "acct-fifo")
        #expect(await actor.currentState() == .signedOut)
        #expect(await actor.currentEpoch() == 0)

        struct TrackerState: Sendable {
            var activeCount: Int = 0
            var maxActiveCount: Int = 0
            var events: [String] = []
            var epochs: [UInt64] = []
        }
        let tracker = OSAllocatedUnfairLock(initialState: TrackerState())

        // Start transition 1 first and hold the slot across an async suspension so
        // transitions 2, 3, 4 queue strictly behind it in FIFO order.
        let gate1 = AsyncStream<Void>.makeStream()

        let task1 = Task {
            try await actor.runSerializedTransition { epoch in
                tracker.withLock { s in
                    s.activeCount += 1
                    s.maxActiveCount = max(s.maxActiveCount, s.activeCount)
                    s.events.append("start-1")
                    s.epochs.append(epoch)
                }
                let stateEpoch = await actor.setState(.unlocking)
                #expect(stateEpoch > epoch)
                #expect(await actor.isCurrent(epoch: epoch) == false)
                #expect(await actor.isCurrent(epoch: stateEpoch) == true)

                gate1.continuation.yield()
                try await Task.sleep(for: .milliseconds(40))

                let unlockedEpoch = await actor.setState(.unlocked)
                #expect(unlockedEpoch > stateEpoch)
                #expect(await actor.isCurrent(epoch: stateEpoch) == false)
                #expect(await actor.isCurrent(epoch: unlockedEpoch) == true)

                tracker.withLock { s in
                    s.events.append("end-1")
                    s.activeCount -= 1
                }
                return unlockedEpoch
            }
        }

        // Wait until task 1 has definitively acquired the slot.
        for await _ in gate1.stream {
            break
        }

        let task2 = Task {
            try await actor.runSerializedTransition { epoch in
                tracker.withLock { s in
                    s.activeCount += 1
                    s.maxActiveCount = max(s.maxActiveCount, s.activeCount)
                    s.events.append("start-2")
                    s.epochs.append(epoch)
                }
                #expect(await actor.isCurrent(epoch: epoch) == true)
                try await Task.sleep(for: .milliseconds(15))
                let lockedEpoch = await actor.setState(.locked)
                tracker.withLock { s in
                    s.events.append("end-2")
                    s.activeCount -= 1
                }
                return lockedEpoch
            }
        }
        try await Task.sleep(for: .milliseconds(5))

        let task3 = Task {
            try await actor.runSerializedTransition { epoch in
                tracker.withLock { s in
                    s.activeCount += 1
                    s.maxActiveCount = max(s.maxActiveCount, s.activeCount)
                    s.events.append("start-3")
                    s.epochs.append(epoch)
                }
                #expect(await actor.isCurrent(epoch: epoch) == true)
                let signedOutEpoch = await actor.setState(.signedOut)
                tracker.withLock { s in
                    s.events.append("end-3")
                    s.activeCount -= 1
                }
                return signedOutEpoch
            }
        }

        let e1 = try await task1.value
        let e2 = try await task2.value
        let e3 = try await task3.value

        let snapshot = tracker.withLock { $0 }
        #expect(snapshot.maxActiveCount == 1)
        #expect(snapshot.events == ["start-1", "end-1", "start-2", "end-2", "start-3", "end-3"])
        #expect(snapshot.epochs.count == 3)
        #expect(snapshot.epochs[0] < snapshot.epochs[1])
        #expect(snapshot.epochs[1] < snapshot.epochs[2])
        #expect(e1 < e2 && e2 < e3)
        #expect(await actor.currentEpoch() == e3)
        #expect(await actor.currentState() == .signedOut)
        #expect(await actor.isCurrent(epoch: e1) == false)
        #expect(await actor.isCurrent(epoch: e2) == false)
        #expect(await actor.isCurrent(epoch: e3) == true)
    }

    // MARK: - 2. Concurrent Unlock + Lock Invariant

    @Test("Concurrent unlock and lock never emit .unlocked after .locked while locked or leave an active AutoFill lease")
    func concurrentUnlockAndLockMaintainsConsistentStateAndEventOrder() async throws {
        let harness = try Phase2MultiAccountHarness()
        defer { harness.cleanup() }

        // Use a realistic PBKDF2 iteration count so unlock suspends on computePool while lock arrives.
        let fixture = try harness.server.addAccount(
            email: "race-fsm@example.com",
            password: "RaceConditionPassword!2026",
            kdfParameters: .pbkdf2(iterations: 40_000)
        )
        let signInOutcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let account) = signInOutcome else {
            Issue.record("Expected authenticated sign-in outcome")
            return
        }
        await harness.container.lock(accountID: account.id)

        let collected = OSAllocatedUnfairLock<[VaultSessionEvent]>(initialState: [])
        let stream = await harness.container.events()
        let collectorTask = Task {
            for await event in stream {
                collected.withLock { $0.append(event) }
            }
        }
        defer { collectorTask.cancel() }

        for round in 0..<5 {
            collected.withLock { $0.removeAll() }

            let unlockTask = Task {
                try await harness.container.unlockWithMasterPassword(
                    accountID: account.id,
                    password: fixture.password
                )
            }
            // Stagger slightly so lock races unlock mid-KDF on most rounds.
            if round % 2 == 0 {
                try await Task.sleep(for: .milliseconds(2))
            }
            let lockTask = Task {
                await harness.container.lock(accountID: account.id)
            }

            _ = try? await unlockTask.value
            _ = await lockTask.value
            // Yield briefly so the event collector drains buffered AsyncStream events.
            try await Task.sleep(for: .milliseconds(10))

            let isUnlocked = await harness.container.isAccountUnlocked(accountID: account.id)
            let activeLease = try await harness.autoFillLease.activeLease(expectedAccountID: account.id)
            let fsmState = await harness.container.sessionActor(for: account.id).currentState()
            let lifecycleEvents = collected.withLock { events in
                events.compactMap { event -> String? in
                    switch event {
                    case .unlocked(let id) where id == account.id:
                        return "unlocked"
                    case .locked(let id) where id == account.id:
                        return "locked"
                    default:
                        return nil
                    }
                }
            }

            if isUnlocked {
                #expect(fsmState == .unlocked)
                #expect(activeLease != nil)
                #expect(lifecycleEvents.last == "unlocked")
            } else {
                #expect(fsmState == .locked)
                #expect(activeLease == nil, "Locked keyring must NEVER leave an active AutoFill lease")
                #expect(lifecycleEvents.last == "locked", "Must NEVER emit .unlocked after .locked when locked")
            }

            // Ensure account starts locked for the next round.
            if isUnlocked {
                await harness.container.lock(accountID: account.id)
            }
        }
    }

    // MARK: - 3. Multi-Account Isolation (AutoFillAccessMode, ConditionalTicket, SSH Snapshot)

    @Test("Disabling biometrics on Account B never downgrades Account A's independentBiometric AutoFill mode")
    func multiAccountAutoFillAccessModeIsolation() async throws {
        let harness = try Phase2MultiAccountHarness()
        defer { harness.cleanup() }

        let fixtureA = try harness.server.addAccount(
            email: "alice-mode@example.com",
            password: "AliceStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let fixtureB = try harness.server.addAccount(
            email: "bob-mode@example.com",
            password: "BobStrongPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        guard case .authenticated(let accountA) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureA.email, password: fixtureA.password)
        ),
        case .authenticated(let accountB) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureB.email, password: fixtureB.password)
        ) else {
            Issue.record("Expected both accounts to authenticate")
            return
        }

        // Enable biometrics + independentBiometric AutoFill on Account A and Account B.
        try await harness.container.enableBiometricUnlock(accountID: accountA.id)
        try await harness.container.setAutoFillIndependentBiometric(true, accountID: accountA.id)
        try await harness.container.enableBiometricUnlock(accountID: accountB.id)
        try await harness.container.setAutoFillIndependentBiometric(true, accountID: accountB.id)

        #expect(await harness.container.autoFillAccessMode(for: accountA.id) == .independentBiometric)
        #expect(await harness.container.autoFillAccessMode(for: accountB.id) == .independentBiometric)

        // Switch active account to A so A's independentBiometric lease is live.
        _ = try await harness.container.switchActiveAccount(accountID: accountA.id)
        #expect(try await harness.autoFillLease.activeLease(expectedAccountID: accountA.id)?.mode == .independentBiometric)

        // Disable biometric unlock on Account B: MUST NOT downgrade Account A or revoke Account A's lease!
        try await harness.container.disableBiometricUnlock(accountID: accountB.id)

        #expect(await harness.container.autoFillAccessMode(for: accountB.id) == .activeAppSession)
        #expect(await harness.container.autoFillAccessMode(for: accountA.id) == .independentBiometric)
        #expect(try await harness.autoFillLease.activeLease(expectedAccountID: accountA.id)?.mode == .independentBiometric)

        // Locking Account A must still preserve Account A's independentBiometric lease.
        await harness.container.lock(accountID: accountA.id)
        let leaseAfterLockA = try #require(
            try await harness.autoFillLease.activeLease(expectedAccountID: accountA.id)
        )
        #expect(leaseAfterLockA.mode == .independentBiometric)
        #expect(leaseAfterLockA.expiresAtMonotonicUptime == nil)
    }

    @Test("Locking, disabling biometrics, or signing out Account B never wipes Account A's ConditionalPasskeyUpgradeTicket")
    func multiAccountConditionalTicketIsolation() async throws {
        let harness = try Phase2MultiAccountHarness()
        defer { harness.cleanup() }

        let fixtureA = try harness.server.addAccount(
            email: "alice-ticket@example.com",
            password: "AliceTicketPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let fixtureB = try harness.server.addAccount(
            email: "bob-ticket@example.com",
            password: "BobTicketPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        guard case .authenticated(let accountA) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureA.email, password: fixtureA.password)
        ),
        case .authenticated(let accountB) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureB.email, password: fixtureB.password)
        ) else {
            Issue.record("Expected both accounts to authenticate")
            return
        }

        let sessionA = try #require(try await harness.database.session(accountID: accountA.id))
        try await harness.container.enableBiometricUnlock(accountID: accountB.id)

        // Issue a conditional passkey upgrade ticket owned by Account A.
        _ = try await harness.conditionalTicketStore.issue(
            accountID: accountA.id,
            sessionID: sessionA.sessionID,
            cipherID: "cipher-alice-1",
            domain: "https://login.example.com",
            username: "alice@example.com",
            existingCredentialIDs: []
        )

        // 1. Disabling biometrics on Account B leaves Account A's ticket untouched.
        try await harness.container.disableBiometricUnlock(accountID: accountB.id)

        // 2. Locking Account B leaves Account A's ticket untouched.
        await harness.container.lock(accountID: accountB.id)

        // 3. Signing out Account B leaves Account A's ticket untouched.
        try await harness.container.signOut(accountID: accountB.id)

        // Account A can still claim and consume its ticket!
        let consumed = await harness.conditionalTicketStore.claimMatching(
            accountID: accountA.id,
            sessionID: sessionA.sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        guard case .matched(let matchedTicket) = consumed else {
            Issue.record("Expected Account A's ticket to survive Account B's disableBiometric/lock/signOut")
            return
        }
        await harness.conditionalTicketStore.finalizeClaim(ticket: matchedTicket)
        #expect(matchedTicket.accountID == accountA.id)

        // 4. Locking Account A itself MUST clear Account A's ticket.
        _ = try await harness.conditionalTicketStore.issue(
            accountID: accountA.id,
            sessionID: sessionA.sessionID,
            cipherID: "cipher-alice-2",
            domain: "https://login.example.com",
            username: "alice@example.com",
            existingCredentialIDs: []
        )
        await harness.container.lock(accountID: accountA.id)
        let afterLockA = await harness.conditionalTicketStore.claimMatching(
            accountID: accountA.id,
            sessionID: sessionA.sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        #expect(afterLockA == .rejected)

        // 5. lockAll() clears globally.
        _ = try await harness.conditionalTicketStore.issue(
            accountID: accountA.id,
            sessionID: sessionA.sessionID,
            cipherID: "cipher-alice-3",
            domain: "https://login.example.com",
            username: "alice@example.com",
            existingCredentialIDs: []
        )
        await harness.container.lockAll()
        let afterLockAll = await harness.conditionalTicketStore.claimMatching(
            accountID: accountA.id,
            sessionID: sessionA.sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        #expect(afterLockAll == .rejected)
    }

    @Test("switchActiveAccount to a locked account stops advertising Account A's SSH keys and revokes AutoFill lease")
    func switchActiveAccountToLockedAccountRefreshesSSHSnapshot() async throws {
        let harness = try Phase2MultiAccountHarness()
        defer { harness.cleanup() }

        let fixtureA = try harness.server.addAccount(
            email: "alice-ssh@example.com",
            password: "AliceSSHPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let fixtureB = try harness.server.addAccount(
            email: "bob-ssh@example.com",
            password: "BobSSHPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        guard case .authenticated(let accountA) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureA.email, password: fixtureA.password)
        ),
        case .authenticated(let accountB) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureB.email, password: fixtureB.password)
        ) else {
            Issue.record("Expected both accounts to authenticate")
            return
        }

        // Switch to Account A, add an SSH key, and enable in-process SSH agent.
        _ = try await harness.container.switchActiveAccount(accountID: accountA.id)
        let keyA = try Phase2TestEd25519Key.generate(comment: "alice-prod")
        _ = try await harness.container.createCipher(
            accountID: accountA.id,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Alice Prod Key",
                sshKey: PlaintextSshKey(
                    privateKey: keyA.pkcs8PEM,
                    publicKey: keyA.authorizedPublicKey,
                    keyFingerprint: keyA.fingerprint
                )
            )
        )
        let statusA = try await harness.container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)
        #expect(statusA.isRunning == true)
        #expect(statusA.indexedKeyCount == 1)

        // Lock Account B (which has zero SSH keys), then switch active account to locked Account B.
        await harness.container.lock(accountID: accountB.id)
        _ = try await harness.container.switchActiveAccount(accountID: accountB.id)

        let statusB = await harness.container.sshAgentStatus()
        #expect(statusB.indexedKeyCount == 0, "Switching to locked Account B must NOT keep advertising Account A's SSH keys")
        #expect(try await harness.autoFillLease.activeLease() == nil)
        await harness.container.stopSSHAgentForTeardown()
    }

    @Test("signOut of active Account A refreshes SSH identities and AutoFill lease for remaining Account B")
    func signOutActiveAccountRefreshesSSHAndLeaseForNextAccount() async throws {
        let harness = try Phase2MultiAccountHarness()
        defer { harness.cleanup() }

        let fixtureA = try harness.server.addAccount(
            email: "alice-signout@example.com",
            password: "AliceSignOutPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let fixtureB = try harness.server.addAccount(
            email: "bob-signout@example.com",
            password: "BobSignOutPassword!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )

        guard case .authenticated(let accountA) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureA.email, password: fixtureA.password)
        ),
        case .authenticated(let accountB) = try await harness.container.signIn(
            LoginRequest(serverURL: harness.server.baseURLString, email: fixtureB.email, password: fixtureB.password)
        ) else {
            Issue.record("Expected both accounts to authenticate")
            return
        }

        let keyA = try Phase2TestEd25519Key.generate(comment: "alice-key")
        let keyB = try Phase2TestEd25519Key.generate(comment: "bob-key")

        _ = try await harness.container.createCipher(
            accountID: accountA.id,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Alice Key",
                sshKey: PlaintextSshKey(
                    privateKey: keyA.pkcs8PEM,
                    publicKey: keyA.authorizedPublicKey,
                    keyFingerprint: keyA.fingerprint
                )
            )
        )
        _ = try await harness.container.createCipher(
            accountID: accountB.id,
            draft: CipherCreateInput(
                type: .sshKey,
                name: "Bob Key",
                sshKey: PlaintextSshKey(
                    privateKey: keyB.pkcs8PEM,
                    publicKey: keyB.authorizedPublicKey,
                    keyFingerprint: keyB.fingerprint
                )
            )
        )
        _ = try await harness.container.setSSHAgentEnabled(true, useBitwardenCompatPath: false)

        // Make Account A active so indexed public identities reflect Account A.
        _ = try await harness.container.switchActiveAccount(accountID: accountA.id)
        let rowsA = try await harness.database.sshPublicIdentities(accountID: accountA.id)
        #expect(rowsA.map(\.publicKey) == [keyA.authorizedPublicKey])

        // Sign out active Account A -> Account B becomes active with refreshed SSH index & AutoFill lease.
        try await harness.container.signOut(accountID: accountA.id)

        let activeAfter = try #require(try await harness.container.activeAccount())
        #expect(activeAfter.id == accountB.id)

        let leaseB = try #require(try await harness.autoFillLease.activeLease(expectedAccountID: accountB.id))
        #expect(leaseB.accountID == accountB.id)

        let rowsB = try await harness.database.sshPublicIdentities(accountID: accountB.id)
        #expect(rowsB.map(\.publicKey) == [keyB.authorizedPublicKey])
        await harness.container.stopSSHAgentForTeardown()
    }

    // MARK: - 4. NonCooperativeWorkerPool Bounded Concurrency & Error Propagation

    @Test("NonCooperativeWorkerPool enforces concurrency bound, avoids deadlock, and propagates thrown errors cleanly")
    func nonCooperativeWorkerPoolConcurrencyAndErrors() async throws {
        let pool = NonCooperativeWorkerPool(maxConcurrency: 2, label: "dev.moooyo.openvault.compute.test")
        #expect(pool.maxConcurrency == 2)

        struct PoolStats: Sendable {
            var active: Int = 0
            var maxObservedActive: Int = 0
        }
        let stats = OSAllocatedUnfairLock(initialState: PoolStats())

        let results = try await withThrowingTaskGroup(of: Int.self) { group in
            for idx in 0..<8 {
                group.addTask {
                    try await pool.run {
                        stats.withLock { s in
                            s.active += 1
                            s.maxObservedActive = max(s.maxObservedActive, s.active)
                        }
                        defer {
                            stats.withLock { s in
                                s.active -= 1
                            }
                        }
                        Thread.sleep(forTimeInterval: 0.02)
                        return idx * idx
                    }
                }
            }
            var values: [Int] = []
            for try await value in group {
                values.append(value)
            }
            return values.sorted()
        }

        let finalStats = stats.withLock { $0 }
        #expect(results == [0, 1, 4, 9, 16, 25, 36, 49])
        #expect(finalStats.active == 0)
        #expect(finalStats.maxObservedActive <= 2)
        #expect(finalStats.maxObservedActive >= 1)

        // Verify thrown errors propagate cleanly and NEVER leak semaphore permits.
        for i in 0..<4 {
            await #expect(throws: Phase2TestError.boom(i)) {
                try await pool.run { () throws -> Int in
                    throw Phase2TestError.boom(i)
                }
            }
        }

        // Subsequent jobs still run to completion after errors.
        let recovered = try await pool.run { 42 }
        #expect(recovered == 42)
    }

    // MARK: - 5. Rotated Refresh Token Persistence Propagation

    @Test("Rotated refresh token persistence failure is retried once and explicitly propagated instead of silently dropped")
    func rotatedRefreshTokenPersistenceFailurePropagates() async throws {
        let failingStore = FailingRotationTokenStore()
        let harness = try Phase2MultiAccountHarness(sessionTokenStore: failingStore)
        defer { harness.cleanup() }

        let email = "rotate-fail@example.com"
        let password = "RotateFailPassword!2026"
        let accountID = "acct-rotate-\(UUID().uuidString.lowercased().prefix(8))"
        let kdfParams: KdfParameters = .pbkdf2(iterations: 5_000)
        let masterKey = try KDF.deriveMasterKey(password: password, email: email, parameters: kdfParams)
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        let rawUserKey = try userKey.withLiveCombinedBytes { Data($0) }
        let protectedUserKey = try SymmetricCrypto.encrypt(rawUserKey, using: stretched)

        let host = "rotate-\(UUID().uuidString.lowercased()).mock.test"
        let baseURLString = "https://\(host)"
        let initialAccess = "access-initial"
        let refreshedAccess = "access-refreshed"
        let initialRefresh = "refresh-v1"
        let rotatedRefresh = "refresh-v2-single-use"

        let rejectInitialAccess = OSAllocatedUnfairLock<Bool>(initialState: false)

        VaultCoreStubURLProtocol.register(host: host) { request, body in
            let path = request.url?.path ?? ""
            do {
                if path.hasSuffix("/prelogin") {
                    let resp = PreloginResponse(kdf: 0, kdfIterations: 5_000, kdfMemory: nil, kdfParallelism: nil)
                    return .success((200, try BitwardenJSON.encoder().encode(resp)))
                }
                if path.hasSuffix("/connect/token") {
                    let bodyStr = String(decoding: body ?? Data(), as: UTF8.self)
                    if bodyStr.contains("grant_type=refresh_token") {
                        let resp = TokenResponse(
                            accessToken: refreshedAccess,
                            expiresIn: 3600,
                            refreshToken: rotatedRefresh,
                            tokenType: "Bearer"
                        )
                        return .success((200, try BitwardenJSON.encoder().encode(resp)))
                    }
                    let resp = TokenResponse(
                        accessToken: initialAccess,
                        expiresIn: 3600,
                        refreshToken: initialRefresh,
                        tokenType: "Bearer",
                        key: protectedUserKey,
                        privateKey: nil,
                        kdf: 0,
                        kdfIterations: 5_000,
                        kdfMemory: nil,
                        kdfParallelism: nil
                    )
                    return .success((200, try BitwardenJSON.encoder().encode(resp)))
                }
                if path.hasSuffix("/accounts/profile") {
                    let profile = ProfileResponse(
                        id: accountID,
                        email: email,
                        name: email,
                        key: protectedUserKey,
                        privateKey: nil,
                        organizations: [],
                        securityStamp: "stamp-rotate"
                    )
                    return .success((200, try BitwardenJSON.encoder().encode(profile)))
                }
                if path.hasSuffix("/sync") {
                    let auth = request.value(forHTTPHeaderField: "Authorization") ?? ""
                    if rejectInitialAccess.withLock({ $0 }) && auth == "Bearer \(initialAccess)" {
                        return .success((401, Data("{\"message\":\"token expired\"}".utf8)))
                    }
                    let profile = ProfileResponse(
                        id: accountID,
                        email: email,
                        name: email,
                        key: protectedUserKey,
                        privateKey: nil,
                        organizations: [],
                        securityStamp: "stamp-rotate"
                    )
                    struct SyncEnvelope: Encodable {
                        let profile: ProfileResponse
                        let ciphers: [CipherResponse]
                        let folders: [FolderResponse]
                        let collections: [CollectionResponse]
                        let sends: [SendResponse]
                    }
                    let envelope = SyncEnvelope(
                        profile: profile,
                        ciphers: [],
                        folders: [],
                        collections: [],
                        sends: []
                    )
                    return .success((200, try BitwardenJSON.encoder().encode(envelope)))
                }
                return .success((404, Data()))
            } catch {
                return .failure(error)
            }
        }
        defer { VaultCoreStubURLProtocol.unregister(host: host) }

        guard case .authenticated(let account) = try await harness.container.signIn(
            LoginRequest(serverURL: baseURLString, email: email, password: password)
        ) else {
            Issue.record("Expected authenticated sign-in outcome")
            return
        }

        // Force 401 on initial access token and fail both initial rotation write + retry.
        rejectInitialAccess.withLock { $0 = true }
        failingStore.configureRotationFailures(2)

        await #expect(throws: VaultCoreError.self) {
            _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        }
        #expect(failingStore.rotationAttempts == 2)

        // Now allow the single retry to succeed after 1 transient failure: sync succeeds and rotated token persists.
        failingStore.configureRotationFailures(1)
        _ = try await harness.container.sync(accountID: account.id, forceFullSync: true)
        let session = try #require(try await harness.database.session(accountID: account.id))
        let storedRefresh = try await failingStore.refreshToken(accountID: account.id, sessionID: session.sessionID)
        #expect(storedRefresh == rotatedRefresh)
        #expect(failingStore.rotationAttempts == 4)
    }

    // MARK: - 6. Atomic Lease Shadow, Epoch Fencing & Priority Preemption

    @Test("AccountSessionActor atomic lease shadow enforces epoch-fenced install/revoke and idle sign-out detection")
    func accountSessionActorAtomicLeaseShadowAndEpochFencing() async throws {
        let actor = AccountSessionActor(accountID: "acct-shadow")
        #expect(actor.currentLeaseSync() == nil)
        #expect(actor.isSignedOutAndIdleSync() == true)

        let lease1 = AccountSessionLease(
            accountID: "acct-shadow",
            sessionID: UUID(),
            generation: 1,
            issuedAt: Date(timeIntervalSince1970: 100)
        )
        let lease1DifferentIssuedAt = AccountSessionLease(
            accountID: "acct-shadow",
            sessionID: lease1.sessionID,
            generation: 1,
            issuedAt: Date(timeIntervalSince1970: 5_000)
        )
        #expect(lease1 == lease1DifferentIssuedAt)
        #expect(lease1.hashValue == lease1DifferentIssuedAt.hashValue)

        // Cannot install a lease while signedOut.
        let initialEpoch = await actor.currentEpoch()
        await #expect(throws: VaultCoreError.locked) {
            try await actor.installLease(lease1, epoch: initialEpoch)
        }
        #expect(actor.currentLeaseSync() == nil)

        // Install inside a serialized transition during .unlocking, then move to .unlocked.
        try await actor.runSerializedTransition(priority: .normal) { _ in
            #expect(actor.isSignedOutAndIdleSync() == false)
            let unlockEpoch = await actor.setState(.unlocking)
            try await actor.installLease(lease1, epoch: unlockEpoch)
            #expect(actor.currentLeaseSync() == lease1)
            #expect(actor.matchesActiveLease(lease1DifferentIssuedAt) == true)

            // Stale epoch must not revoke or overwrite the installed lease.
            await actor.revokeLease(epoch: unlockEpoch - 1)
            #expect(actor.currentLeaseSync() == lease1)

            _ = await actor.setState(.unlocked)
            #expect(actor.currentLeaseSync() == lease1)
        }
        #expect(actor.isSignedOutAndIdleSync() == false)
        #expect(actor.matchesActiveLease(lease1) == true)

        // Transitioning to .locking / .locked / .signedOut automatically clears the lease shadow.
        await actor.runSerializedNonThrowingTransition(priority: .signOut) { epoch in
            await actor.revokeLease(epoch: epoch)
            #expect(actor.currentLeaseSync() == nil)
            _ = await actor.setState(.signedOut)
        }
        #expect(actor.currentLeaseSync() == nil)
        #expect(actor.isSignedOutAndIdleSync() == true)
    }
}
