import Foundation
import Testing
import VaultCrypto
import VaultKeyring
import VaultProtocol
@testable import VaultSecurityBridge

@Suite("PasswordSaveHandoff (iOS SupportsSavePasswordCredentials)")
struct PasswordSaveHandoffTests {
    private func makeBridge() -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(accessGroup: "test.group", service: "test.openvault"),
            itemStore: InMemoryKeychainItemStore(),
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("pw-save-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    @Test("Write-only draft coalesces per sessionID and is superseded when confirmed save is staged")
    func draftCoalescingAndConfirmationSuperseding() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let keychain = makeBridge()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            monotonicUptime: { 200 },
            bootSessionID: { "boot-pw" }
        )
        let handoff = PasswordSaveHandoff(
            directoryURL: dir,
            keychain: keychain,
            writeOnlyBox: box
        )

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        try await box.ensureKeyPair(accountID: "acct-1", keyring: keyring)
        let activeLease = try await lease.publish(accountID: "acct-1", mode: .independentBiometric)

        // Lock keyring: non-UI `.generatedPasswordFilled` stages drafts strictly via write-only public key.
        await keyring.lockAll()

        let draft1 = StagedPasswordSave(
            accountID: "acct-1",
            sessionID: "form-session-A",
            state: .draft,
            title: "shop.example.com",
            serviceIdentifier: "shop.example.com",
            username: "alice",
            password: "GeneratedPassword-1!"
        )
        try await handoff.stageDraftWriteOnly(draft1, lease: lease, expectedSessionID: activeLease.sessionID)

        let draft2 = StagedPasswordSave(
            accountID: "acct-1",
            sessionID: "form-session-A",
            state: .draft,
            title: "shop.example.com",
            serviceIdentifier: "shop.example.com",
            username: "alice",
            password: "GeneratedPassword-2!"
        )
        try await handoff.stageDraftWriteOnly(draft2, lease: lease, expectedSessionID: activeLease.sessionID)

        // Separate session draft remains untouched.
        let otherDraft = StagedPasswordSave(
            accountID: "acct-1",
            sessionID: "form-session-B",
            state: .draft,
            title: "other.example.com",
            serviceIdentifier: "other.example.com",
            username: "alice",
            password: "OtherPassword-9!"
        )
        try await handoff.stageDraftWriteOnly(otherDraft, lease: lease, expectedSessionID: activeLease.sessionID)

        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)
        let snapDrafts = try await handoff.pendingEntries(accountID: "acct-1", keyring: keyring)
        #expect(snapDrafts.confirmed.isEmpty)
        #expect(snapDrafts.drafts.count == 2)
        #expect(snapDrafts.drafts.contains { $0.sessionID == "form-session-A" && $0.password == "GeneratedPassword-2!" })
        #expect(!snapDrafts.drafts.contains { $0.password == "GeneratedPassword-1!" })

        // User confirms save for `form-session-A` -> supersedes `draft2`, leaves `otherDraft` intact.
        let confirmed = StagedPasswordSave(
            accountID: "acct-1",
            sessionID: "form-session-A",
            state: .confirmed,
            targetCipherID: "cipher-existing-1",
            title: "My Shop",
            serviceIdentifier: "shop.example.com",
            username: "alice@shop.example.com",
            password: "GeneratedPassword-2!"
        )
        try await handoff.stageConfirmed(
            confirmed,
            keyring: keyring,
            lease: lease,
            expectedSessionID: activeLease.sessionID
        )

        let snapAfterConfirm = try await handoff.pendingEntries(accountID: "acct-1", keyring: keyring)
        #expect(snapAfterConfirm.confirmed.count == 1)
        #expect(snapAfterConfirm.confirmed[0].id == confirmed.id)
        #expect(snapAfterConfirm.confirmed[0].targetCipherID == "cipher-existing-1")
        #expect(snapAfterConfirm.drafts.count == 1)
        #expect(snapAfterConfirm.drafts[0].sessionID == "form-session-B")

        try await handoff.acknowledge(id: confirmed.id)
        let snapAfterAck = try await handoff.pendingEntries(accountID: "acct-1", keyring: keyring)
        #expect(snapAfterAck.confirmed.isEmpty)

        await handoff.clearAccount(accountID: "acct-1")
        let snapCleared = try await handoff.pendingEntries(accountID: "acct-1", keyring: keyring)
        #expect(snapCleared.drafts.isEmpty)
    }
}
