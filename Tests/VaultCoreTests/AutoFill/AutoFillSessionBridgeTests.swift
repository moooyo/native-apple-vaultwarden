import CryptoKit
import Darwin
import Foundation
import Synchronization
import Testing
import VaultBase
@testable import VaultCore

@Suite("AutoFillSessionBridge (macOS In-Memory Socket IPC & iOS Bounded Keychain Session)", .serialized)
struct AutoFillSessionBridgeTests {
    private func makeEncryptedPasskeyFixture(
        dir: URL,
        keychain: KeychainStore,
        userKey: SymmetricCryptoKey,
        policy: CorePolicySnapshot = CorePolicySnapshot(autoLockPolicy: .minutes(15))
    ) async throws -> (db: VaultDatabase, account: StoredAccount, cipherID: String, credentialID: Data) {
        let db = VaultDatabase(directoryURL: dir)
        try await keychain.enableBiometricUnlock(userKey: userKey)

        let account = StoredAccount(
            id: "acct-bridge-1",
            email: "alice@example.com",
            serverURL: "https://vault.test.example",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj",
            biometricUnlockEnabled: true
        )
        try await db.saveAccount(account)
        try await db.savePolicy(policy)

        let credID = try SecureRandom.bytes(16)
        let ck = try CredentialKey.generate(algorithm: .es256)
        let draft = PlaintextCipher(
            body: .login(PlaintextLogin(
                username: "alice",
                password: "super-secret-password",
                uris: [PlaintextUri(uri: "https://example.com")],
                passkeys: [PlaintextPasskey(
                    credentialID: Base64URL.encode(credID),
                    keyValue: Base64URL.encode(ck.pkcs8Representation),
                    rpID: "example.com",
                    userHandle: Data("user-handle".utf8).base64EncodedString(),
                    userName: "alice"
                )]
            )),
            name: "Example"
        )
        let req = try VaultCrypto.encryptCipher(draft, using: userKey)
        let resp = CipherResponse(
            id: "cipher-pk-1",
            type: .login,
            name: req.name,
            login: req.login,
            key: req.key,
            revisionDate: Date()
        )
        try await db.saveVaultSync(ciphers: [resp], folders: [], equivalentDomains: [])
        return (db, account, resp.id, credID)
    }

    // MARK: - macOS In-Memory Socket IPC Bridge

    #if os(macOS)
    @Test("macOS bridge unlocks AutoFill over in-memory socket, signs passkey without Keychain storage, and revokes immediately on lock")
    func macOSInMemorySocketRoundTripAndLockRevocation() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-mac-af")
        defer { TempTestDirectory.remove(dir) }

        let items = InMemoryKeychainItemStore()
        let se = InMemorySecureEnclaveKeyStore()
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: items,
            secureEnclave: se
        )
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let (db, _, cipherID, credID) = try await makeEncryptedPasskeyFixture(
            dir: dir,
            keychain: keychain,
            userKey: userKey
        )

        let socketPath = dir.appendingPathComponent("af.sock").path
        let hostBridge = MacAutoFillSessionBridge(socketPath: socketPath, peerAuthorizer: { _ in true })
        let clientBridge = MacAutoFillSessionBridge(socketPath: socketPath, peerAuthorizer: { _ in true })

        let hostEngine = VaultEngine(
            database: db,
            keychain: keychain,
            autoFillSessionBridge: hostBridge,
            configuration: VaultEngine.Configuration(mode: .app, enableAutomaticBackgroundSync: false)
        )
        let autoFillEngine = VaultEngine(
            database: db,
            keychain: keychain,
            autoFillSessionBridge: clientBridge,
            configuration: VaultEngine.Configuration(mode: .autoFill)
        )

        // While host is locked, AutoFill cannot unlock from host session.
        #expect(await autoFillEngine.unlockFromHostSession() == false)
        #expect(await autoFillEngine.isUnlocked == false)

        // Unlock host app -> publishes in-memory socket, zero Keychain session writes.
        _ = try await hostEngine.unlockWithBiometrics()
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") == nil)
        #expect(FileManager.default.fileExists(atPath: socketPath))

        // Verify socket permissions are strictly 0600.
        var st = stat()
        #expect(Darwin.lstat(socketPath, &st) == 0)
        #expect((st.st_mode & 0o777) == 0o600)

        // AutoFill unlocks silently without triggering Secure Enclave unwrap!
        let unwrapCountBefore = se.unwrapCount
        #expect(await autoFillEngine.unlockFromHostSession() == true)
        #expect(await autoFillEngine.isUnlocked == true)
        #expect(se.unwrapCount == unwrapCountBefore)

        // Complete a real Passkey assertion using the host-bridged key.
        let clientDataHash = Data(SHA256.hash(data: Data("{\"challenge\":\"abc\"}".utf8)))
        let assertion = try await autoFillEngine.assertPasskey(
            cipherID: cipherID,
            credentialID: credID,
            rpID: "example.com",
            clientDataHash: clientDataHash
        )
        #expect(assertion.credentialID == credID)
        #expect(!assertion.signature.isEmpty)

        // Host lock immediately closes & unlinks socket; subsequent AutoFill requests fail closed.
        await autoFillEngine.lock()
        await hostEngine.lock()
        #expect(!FileManager.default.fileExists(atPath: socketPath))
        #expect(await autoFillEngine.unlockFromHostSession() == false)
    }

    @Test("macOS bridge rejects unauthorized peers, account/key mismatches, stale epochs, and symlinks")
    func macOSBridgeSecurityBoundaries() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-s")
        defer { TempTestDirectory.remove(dir) }

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let account = StoredAccount(
            id: "acct-1",
            email: "alice@example.com",
            serverURL: "https://vault.test.example",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj"
        )
        let policy = CorePolicySnapshot()

        // 1. Peer authorizer denial blocks key disclosure.
        let deniedSocket = dir.appendingPathComponent("d.sock").path
        let deniedServer = MacAutoFillSessionBridge(socketPath: deniedSocket, peerAuthorizer: { _ in false })
        let client = MacAutoFillSessionBridge(socketPath: deniedSocket, peerAuthorizer: { _ in true })
        await deniedServer.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 1)
        #expect(await client.fetchUnlockedUserKey(for: account, policy: policy) == nil)
        await deniedServer.stopForTeardown()

        // 2. Account ID and protectedUserKey mismatch rejected; stale epoch publish ignored after clear.
        let okSocket = dir.appendingPathComponent("o.sock").path
        let server = MacAutoFillSessionBridge(socketPath: okSocket, peerAuthorizer: { _ in true })
        let okClient = MacAutoFillSessionBridge(socketPath: okSocket, peerAuthorizer: { _ in true })
        await server.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 5)

        let wrongAccount = StoredAccount(
            id: "acct-other",
            email: account.email,
            serverURL: account.serverURL,
            kdfConfig: account.kdfConfig,
            protectedUserKey: account.protectedUserKey
        )
        #expect(await okClient.fetchUnlockedUserKey(for: wrongAccount, policy: policy) == nil)

        var rotatedAccount = account
        rotatedAccount.protectedUserKey = "2.cm90YXRlZA==|Y3Q=|bWFj"
        #expect(await okClient.fetchUnlockedUserKey(for: rotatedAccount, policy: policy) == nil)

        await server.clearUnlockedSession(epoch: 6)
        await server.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 5)
        #expect(await okClient.fetchUnlockedUserKey(for: account, policy: policy) == nil)
        await server.stopForTeardown()

        // 3. Symlink at socket path is never overwritten or followed.
        let targetFile = dir.appendingPathComponent("real-file.txt")
        try Data("keep".utf8).write(to: targetFile)
        let linkPath = dir.appendingPathComponent("l.sock").path
        try FileManager.default.createSymbolicLink(atPath: linkPath, withDestinationPath: targetFile.path)
        let linkBridge = MacAutoFillSessionBridge(socketPath: linkPath, peerAuthorizer: { _ in true })
        await linkBridge.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 1)
        #expect(try Data(contentsOf: targetFile) == Data("keep".utf8))
        #expect(await linkBridge.fetchUnlockedUserKey(for: account, policy: policy) == nil)
        await linkBridge.stopForTeardown()
    }

    @Test("macOS bridge hands off AutoFill clipboard auto-clear to unlocked host app and rejects unauthorized peers")
    func macOSBridgeClipboardClearHandoff() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-c")
        defer { TempTestDirectory.remove(dir) }

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let account = StoredAccount(
            id: "acct-clip",
            email: "alice@example.com",
            serverURL: "https://vault.test.example",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj"
        )
        let policy = CorePolicySnapshot()

        let recorded = Mutex<(changeCount: Int, lifetime: TimeInterval)?>(nil)
        let socketPath = dir.appendingPathComponent("c.sock").path
        let hostBridge = MacAutoFillSessionBridge(socketPath: socketPath, peerAuthorizer: { _ in true })
        hostBridge.setClipboardClearHandler { changeCount, lifetime in
            recorded.withLock { $0 = (changeCount, lifetime) }
        }
        let clientBridge = MacAutoFillSessionBridge(socketPath: socketPath, peerAuthorizer: { _ in true })

        // While host is locked, clipboard handoff returns false.
        #expect(await clientBridge.scheduleClipboardClear(changeCount: 42, lifetimeSeconds: 30) == false)
        #expect(recorded.withLock { $0 } == nil)

        // When host is unlocked, authorized AutoFill client schedules cleanup cleanly.
        await hostBridge.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 1)
        #expect(await clientBridge.scheduleClipboardClear(changeCount: 42, lifetimeSeconds: 30) == true)
        let received = try #require(recorded.withLock { $0 })
        #expect(received.changeCount == 42)
        #expect(received.lifetime == 30)

        await hostBridge.clearUnlockedSession(epoch: 2)
        #expect(await clientBridge.scheduleClipboardClear(changeCount: 43, lifetimeSeconds: 30) == false)
        await hostBridge.stopForTeardown()

        // Unauthorized peer is rejected before invoking the clipboard clear handler.
        let deniedRecorded = Mutex<Bool>(false)
        let deniedPath = dir.appendingPathComponent("d.sock").path
        let deniedHost = MacAutoFillSessionBridge(socketPath: deniedPath, peerAuthorizer: { _ in false })
        deniedHost.setClipboardClearHandler { _, _ in deniedRecorded.withLock { $0 = true } }
        let deniedClient = MacAutoFillSessionBridge(socketPath: deniedPath, peerAuthorizer: { _ in true })
        await deniedHost.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 1)
        #expect(await deniedClient.scheduleClipboardClear(changeCount: 99, lifetimeSeconds: 30) == false)
        #expect(deniedRecorded.withLock { $0 } == false)
        await deniedHost.stopForTeardown()
    }

    @Test("macOS bridge reports recent AutoFill domain to unlocked host app and rejects invalid or locked calls")
    func macOSBridgeRecentDomainReporting() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-dom")
        defer { TempTestDirectory.remove(dir) }

        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let account = StoredAccount(
            id: "acct-dom",
            email: "alice@example.com",
            serverURL: "https://vault.test.example",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj"
        )
        let policy = CorePolicySnapshot()

        let receivedDomains = Mutex<[String]>([])
        let socketPath = dir.appendingPathComponent("dom.sock").path
        let hostBridge = MacAutoFillSessionBridge(socketPath: socketPath, peerAuthorizer: { _ in true })
        hostBridge.setRecentDomainHandler { domain in
            receivedDomains.withLock { $0.append(domain) }
        }
        let clientBridge = MacAutoFillSessionBridge(socketPath: socketPath, peerAuthorizer: { _ in true })

        // Locked host rejects reporting.
        #expect(await clientBridge.reportRecentDomain("https://github.com/login") == false)
        #expect(receivedDomains.withLock { $0 }.isEmpty)

        // Unlocked host receives valid trimmed domain.
        await hostBridge.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 1)
        #expect(await clientBridge.reportRecentDomain("  https://github.com/login  ") == true)
        #expect(receivedDomains.withLock { $0 } == ["https://github.com/login"])

        // Blank and oversized domains are rejected without invoking the handler.
        #expect(await clientBridge.reportRecentDomain("   ") == false)
        #expect(await clientBridge.reportRecentDomain(String(repeating: "a", count: 600)) == false)
        #expect(receivedDomains.withLock { $0 }.count == 1)

        // Locking tears down socket and rejects subsequent reports.
        await hostBridge.clearUnlockedSession(epoch: 2)
        #expect(await clientBridge.reportRecentDomain("github.com") == false)
        await hostBridge.stopForTeardown()
    }
    #endif

    // MARK: - iOS / iPadOS Bounded Keychain Session Bridge

    @Test("Keychain session bridge unlocks AutoFill within timeout, extends on activity refresh, and purges on expiry/reboot/policy change")
    func keychainBridgeLifecycleAndTimeoutEnforcement() async throws {
        let dir = try TempTestDirectory.make(prefix: "ov-ios-af")
        defer { TempTestDirectory.remove(dir) }

        let items = InMemoryKeychainItemStore()
        let se = InMemorySecureEnclaveKeyStore()
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: items,
            secureEnclave: se
        )
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let clockState = Mutex(KeychainAutoFillSessionBridge.ClockSnapshot(
            bootTimeSec: 1_700_000_000,
            monotonicNanos: 1_000 * 1_000_000_000
        ))
        let clockProvider: @Sendable () -> KeychainAutoFillSessionBridge.ClockSnapshot? = {
            clockState.withLock { $0 }
        }

        let (db, _, cipherID, credID) = try await makeEncryptedPasskeyFixture(
            dir: dir,
            keychain: keychain,
            userKey: userKey,
            policy: CorePolicySnapshot(autoLockPolicy: .minutes(5))
        )

        let hostBridge = KeychainAutoFillSessionBridge(keychain: keychain, clock: clockProvider)
        let autoFillBridge = KeychainAutoFillSessionBridge(keychain: keychain, clock: clockProvider)

        let hostEngine = VaultEngine(
            database: db,
            keychain: keychain,
            autoFillSessionBridge: hostBridge,
            configuration: VaultEngine.Configuration(mode: .app, enableAutomaticBackgroundSync: false)
        )
        let autoFillEngine = VaultEngine(
            database: db,
            keychain: keychain,
            autoFillSessionBridge: autoFillBridge,
            configuration: VaultEngine.Configuration(mode: .autoFill)
        )

        // 1. Unlock host -> writes bounded Keychain session -> AutoFill unlocks with 0 SE unwraps.
        _ = try await hostEngine.unlockWithBiometrics()
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") != nil)

        let seBefore = se.unwrapCount
        #expect(await autoFillEngine.unlockFromHostSession() == true)
        #expect(se.unwrapCount == seBefore)
        let filled = try await autoFillEngine.fillPassword(cipherID: cipherID, expectedDomains: ["https://example.com"])
        #expect(filled.password == "super-secret-password")
        let assertion = try await autoFillEngine.assertPasskey(
            cipherID: cipherID,
            credentialID: credID,
            rpID: "example.com",
            clientDataHash: Data(SHA256.hash(data: Data("challenge".utf8)))
        )
        #expect(assertion.credentialID == credID)
        await autoFillEngine.lock()

        // 2. Advance 4 minutes -> still valid; refresh activity -> extends deadline by another 5 minutes.
        clockState.withLock {
            $0 = .init(bootTimeSec: $0.bootTimeSec, monotonicNanos: $0.monotonicNanos + 240 * 1_000_000_000)
        }
        await hostEngine.refreshAutoFillHostSessionActivity()
        clockState.withLock {
            $0 = .init(bootTimeSec: $0.bootTimeSec, monotonicNanos: $0.monotonicNanos + 240 * 1_000_000_000)
        }
        #expect(await autoFillEngine.unlockFromHostSession() == true)
        await autoFillEngine.lock()

        // 3. Advance past 5 minutes -> AutoFill rejects AND purges the expired Keychain item.
        clockState.withLock {
            $0 = .init(bootTimeSec: $0.bootTimeSec, monotonicNanos: $0.monotonicNanos + 61 * 1_000_000_000)
        }
        #expect(await autoFillEngine.unlockFromHostSession() == false)
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") == nil)

        // 4. Re-refresh and verify reboot detection (boot time shift & monotonic reset) purges stale session.
        await hostEngine.refreshAutoFillHostSessionActivity()
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") != nil)
        clockState.withLock {
            $0 = .init(bootTimeSec: $0.bootTimeSec + 3600, monotonicNanos: 50 * 1_000_000_000)
        }
        #expect(await autoFillEngine.unlockFromHostSession() == false)
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") == nil)

        // 5. Updating policy to `.immediately` immediately deletes the Keychain session and prevents publication.
        await hostEngine.refreshAutoFillHostSessionActivity()
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") != nil)
        _ = try await hostEngine.updatePolicy { $0.autoLockPolicy = .immediately }
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") == nil)
        #expect(await autoFillEngine.unlockFromHostSession() == false)

        // 6. Changing policy back to `.minutes(15)` re-publishes; host `lock()` immediately clears it.
        _ = try await hostEngine.updatePolicy { $0.autoLockPolicy = .minutes(15) }
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") != nil)
        await hostEngine.lock()
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") == nil)
    }

    @Test("Keychain session bridge rejects account mismatch, UserKey rotation, and out-of-order stale epochs")
    func keychainBridgeMismatchAndEpochOrdering() async throws {
        let items = InMemoryKeychainItemStore()
        let keychain = KeychainStore(
            configuration: .dataProtection(accessGroup: "test.shared", service: "test"),
            itemStore: items,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let clock = KeychainAutoFillSessionBridge.ClockSnapshot(
            bootTimeSec: 1_700_000_000,
            monotonicNanos: 500 * 1_000_000_000
        )
        let bridge = KeychainAutoFillSessionBridge(keychain: keychain, clock: { clock })

        let account = StoredAccount(
            id: "acct-A",
            email: "alice@example.com",
            serverURL: "https://vault.test.example",
            kdfConfig: .pbkdf2(iterations: 5_000),
            protectedUserKey: "2.aXY=|Y3Q=|bWFj"
        )
        let policy = CorePolicySnapshot(autoLockPolicy: .minutes(15))

        await bridge.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 10)
        var rotated = account
        rotated.protectedUserKey = "2.bmV3|Y3Q=|bWFj"
        #expect(await bridge.fetchUnlockedUserKey(for: rotated, policy: policy) == nil)
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") == nil)

        // Stale epoch publish after newer clear is dropped.
        await bridge.clearUnlockedSession(epoch: 20)
        await bridge.publishUnlockedSession(account: account, userKey: userKey, policy: policy, epoch: 19)
        #expect(items.rawValue(account: OpenVaultConstants.KeychainItem.autoFillSessionKey, accessGroup: "test.shared") == nil)
        #expect(await bridge.fetchUnlockedUserKey(for: account, policy: policy) == nil)
    }
}
