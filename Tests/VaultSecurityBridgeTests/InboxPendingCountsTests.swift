import Darwin
import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("Phase 7 — AutoFillEventInbox Non-Sensitive File Counts")
struct Phase7InboxPendingCountsTests {
    private func makeBridge(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.group",
                service: "test.openvault.phase7"
            ),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    @Test("Counts staged .ovevt files and quarantined files while VaultKeyring is locked, ignoring dotfiles and isolating accounts")
    func countsWhileLockedAndIsolatesAccounts() async throws {
        let dir = try TempTestDirectory.make(prefix: "Phase7InboxCounts")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)

        // Empty account ID and nonexistent inbox directory return zero.
        #expect(try await inbox.pendingEventFileCount(accountID: "") == 0)
        #expect(try await inbox.pendingFileCounts(accountID: "acct-a") == AutoFillInboxPendingCounts())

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

        // Lock keyring before staging and counting to prove zero decryption / zero unlock requirement.
        await keyring.lockAll()

        let saveA1 = StagedPasswordSave(
            accountID: "acct-a",
            sessionID: "sess-a1",
            state: .confirmed,
            title: "SecretBank",
            serviceIdentifier: "bank.example",
            username: "alice@bank.example",
            password: "UltraSecretPassword!1"
        )
        let saveA2 = StagedPasswordSave(
            accountID: "acct-a",
            sessionID: "sess-a2",
            state: .draft,
            title: "OtherSite",
            serviceIdentifier: "other.example",
            username: "alice",
            password: "DraftPassword!2"
        )
        let saveB1 = StagedPasswordSave(
            accountID: "acct-b",
            sessionID: "sess-b1",
            state: .confirmed,
            title: "AccountB",
            serviceIdentifier: "b.example",
            username: "bob",
            password: "BobPassword!3"
        )
        try await inbox.append(.passwordSaved(saveA1))
        try await inbox.append(.passwordSaved(saveA2))
        try await inbox.append(.passwordSaved(saveB1))

        // Drop a hidden temporary file and a non-.ovevt file into acct-a's directory; neither should be counted.
        let accountADir = dir.appendingPathComponent(AutoFillEventInbox.accountTag(for: "acct-a"), isDirectory: true)
        try Data("in-progress".utf8).write(to: accountADir.appendingPathComponent(".temp.ovevt.tmp"))
        try Data("notes".utf8).write(to: accountADir.appendingPathComponent("readme.txt"))

        #expect(try await inbox.pendingEventFileCount(accountID: "acct-a") == 2)
        #expect(try await inbox.pendingEventFileCount(accountID: "acct-b") == 1)
        #expect(try await inbox.pendingEventFileCount(accountID: "acct-c") == 0)

        // Inject a malformed .ovevt file and trigger direct unlink during unlocked drain.
        try Data("corrupt-wire-json".utf8).write(
            to: accountADir.appendingPathComponent("corrupt-entry.\(AutoFillEventInbox.fileExtension)")
        )
        #expect(try await inbox.pendingEventFileCount(accountID: "acct-a") == 3)

        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        let snapshot = try await inbox.drainAndCompact(accountID: "acct-a", keyring: keyring)
        #expect(snapshot.quarantinedCount == 1)
        await keyring.lockAll()

        let countsAfterDrain = try await inbox.pendingFileCounts(accountID: "acct-a")
        #expect(countsAfterDrain.pendingEventCount == 2)
        #expect(countsAfterDrain.quarantinedEventCount == 0)
        #expect(countsAfterDrain.hasPendingEvents == true)
        #expect(countsAfterDrain.hasQuarantinedEvents == false)
        #expect(!FileManager.default.fileExists(atPath: accountADir.appendingPathComponent(".quarantine").path))

        // Acknowledge both active events; pending count drops to zero.
        await inbox.acknowledge(ids: [saveA1.id, saveA2.id], accountID: "acct-a")
        let countsAfterAck = try await inbox.pendingFileCounts(accountID: "acct-a")
        #expect(countsAfterAck.pendingEventCount == 0)
        #expect(countsAfterAck.quarantinedEventCount == 0)
    }

    @Test("Throws storageUnavailable for symlinked or unreadable account inbox directory instead of returning zero")
    func throwsForSymlinkOrUnreadableDirectory() async throws {
        let dir = try TempTestDirectory.make(prefix: "Phase7InboxErrors")
        defer { TempTestDirectory.remove(dir) }

        let keychain = makeBridge()
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain)

        // 1. Symlinked account directory must throw storageUnavailable.
        let decoyDir = dir.appendingPathComponent("decoy", isDirectory: true)
        try FileManager.default.createDirectory(at: decoyDir, withIntermediateDirectories: true)
        let symlinkAccountDir = dir.appendingPathComponent(
            AutoFillEventInbox.accountTag(for: "acct-symlink"),
            isDirectory: true
        )
        try FileManager.default.createSymbolicLink(at: symlinkAccountDir, withDestinationURL: decoyDir)

        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            _ = try await inbox.pendingFileCounts(accountID: "acct-symlink")
        }

        // 2. Unreadable (chmod 000) account directory must throw storageUnavailable (never zero).
        let unreadableAccountDir = dir.appendingPathComponent(
            AutoFillEventInbox.accountTag(for: "acct-unreadable"),
            isDirectory: true
        )
        try FileManager.default.createDirectory(at: unreadableAccountDir, withIntermediateDirectories: true)
        try Data("x".utf8).write(
            to: unreadableAccountDir.appendingPathComponent("e1.\(AutoFillEventInbox.fileExtension)")
        )
        guard Darwin.chmod(unreadableAccountDir.path, 0o000) == 0 else {
            Issue.record("Failed to chmod unreadable test directory")
            return
        }
        defer {
            _ = Darwin.chmod(unreadableAccountDir.path, 0o700)
        }

        // Root user bypasses POSIX 000 permissions; assert only when running unprivileged.
        if Darwin.geteuid() != 0 {
            await #expect(throws: SecurityBridgeError.storageUnavailable) {
                _ = try await inbox.pendingEventFileCount(accountID: "acct-unreadable")
            }
        }
    }
}
