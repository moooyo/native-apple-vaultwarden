import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("Hybrid SQLite VaultReader Indexed Lookups, Direct Upload & Passkey SignCount")
struct OVS1ReaderTests {
    @Test("All 6 URI match types (.domain, .host, .startsWith, .exact, .regex, .never) + equivalent domains work via SQLite display_index")
    func allSixURIMatchTypesAndEquivalentDomains() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-uri-all6")
        defer { Task { await fixture.cleanup() } }

        try await fixture.builder.setEquivalentDomains([["apple.com", "icloud.com"]])

        try await fixture.insertLogin(
            id: "uri-domain", name: "Domain Match", username: "u1", password: "p1",
            uris: [PlaintextUri(uri: "https://apple.com/signin", match: .domain)]
        )
        try await fixture.insertLogin(
            id: "uri-host", name: "Host Match", username: "u2", password: "p2",
            uris: [PlaintextUri(uri: "https://admin.corp.example:8443", match: .host)]
        )
        try await fixture.insertLogin(
            id: "uri-starts-with", name: "StartsWith Match", username: "u3", password: "p3",
            uris: [PlaintextUri(uri: "https://portal.example/app/", match: .startsWith)]
        )
        try await fixture.insertLogin(
            id: "uri-exact", name: "Exact Match", username: "u4", password: "p4",
            uris: [PlaintextUri(uri: "https://exact.example/v1/auth", match: .exact)]
        )
        try await fixture.insertLogin(
            id: "uri-regex", name: "Regex Match", username: "u5", password: "p5",
            uris: [PlaintextUri(uri: "^https://tenant-[0-9]+\\.saas\\.example", match: .regex)]
        )
        try await fixture.insertLogin(
            id: "uri-never", name: "Never Match", username: "u6", password: "p6",
            uris: [PlaintextUri(uri: "https://never.example", match: .never)]
        )

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test all 6 URI match types")

        let eqHits = try await fixture.reader.candidates(forDomain: "https://www.icloud.com/mail", kind: .password)
        #expect(eqHits.map(\.cipherID) == ["uri-domain"])

        let hostMatch = try await fixture.reader.candidates(forDomain: "https://admin.corp.example:8443/dash", kind: .password)
        #expect(hostMatch.map(\.cipherID) == ["uri-host"])
        let hostWrongPort = try await fixture.reader.candidates(forDomain: "https://admin.corp.example/dash", kind: .password)
        #expect(hostWrongPort.isEmpty)

        let swMatch = try await fixture.reader.candidates(forDomain: "https://portal.example/app/settings", kind: .password)
        #expect(swMatch.map(\.cipherID) == ["uri-starts-with"])
        let swMiss = try await fixture.reader.candidates(forDomain: "https://portal.example/other", kind: .password)
        #expect(swMiss.isEmpty)

        let exactMatch = try await fixture.reader.candidates(forDomain: "https://exact.example/v1/auth", kind: .password)
        #expect(exactMatch.map(\.cipherID) == ["uri-exact"])
        let exactMiss = try await fixture.reader.candidates(forDomain: "https://exact.example/v1/auth/extra", kind: .password)
        #expect(exactMiss.isEmpty)

        let regexMatch = try await fixture.reader.candidates(forDomain: "https://tenant-42.saas.example/login", kind: .password)
        #expect(regexMatch.map(\.cipherID) == ["uri-regex"])
        let regexMiss = try await fixture.reader.candidates(forDomain: "https://tenant-abc.saas.example/login", kind: .password)
        #expect(regexMiss.isEmpty)

        let neverHits = try await fixture.reader.candidates(forDomain: "https://never.example", kind: .password)
        #expect(neverHits.isEmpty)
    }

    @Test("Hybrid AutoFill writes upload directly when online and fall back atomically to SQLite Outbox when offline")
    func hybridDirectUploadAndOfflineOutboxFallback() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-hybrid-write", onlineDirectUpload: true)
        defer { Task { await fixture.cleanup() } }

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test hybrid writes")

        // 1. Online passkey registration uploads directly and leaves zero pending Outbox rows
        let onlinePK = try await fixture.reader.registerPasskey(
            rpID: "direct.example.com",
            rpName: "Direct RP",
            userName: "alice@direct.example.com",
            userHandle: Data("uh-direct".utf8),
            userDisplayName: "Alice",
            clientDataHash: Data(repeating: 0x11, count: 32)
        )
        #expect(fixture.directUploader.createdCount == 1)
        #expect(try await fixture.store.pendingOutboxCount(accountID: fixture.accountID) == 0)
        let directID = try #require(CredentialRecordIdentifier.decode(onlinePK.recordIdentifier, expectedAccountID: fixture.accountID))
        #expect(directID == "srv-1")
        #expect(try await fixture.store.cipher(accountID: fixture.accountID, id: "srv-1") != nil)

        // 2. Offline password save commits optimistically to SQLite ciphers + display_index + outbox_mutations
        fixture.directUploader.isOnline = false
        let (_, offlineRecID, _) = try await fixture.reader.stageConfirmedPasswordSave(
            sessionID: "sess-off-1",
            targetCipherID: nil,
            title: "Offline Site",
            serviceIdentifier: "offline.example.com",
            username: "bob",
            password: "OfflinePassword!9"
        )
        #expect(try await fixture.store.pendingOutboxCount(accountID: fixture.accountID) == 1)
        let offlineFilled = try await fixture.reader.fillPassword(
            recordIdentifier: offlineRecID,
            serviceIdentifier: "offline.example.com",
            user: "bob"
        )
        #expect(offlineFilled.password == "OfflinePassword!9")
    }

    @Test("VaultReader.handleMemoryWarning releases SQLite handles while keeping active unlocked session functional")
    func handleMemoryWarningKeepsSessionUsable() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-memwarn")
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "mw-1", name: "Memory Test", username: "alice", password: "SecretPassword!1",
            uris: [PlaintextUri(uri: "https://mem.example", match: .domain)]
        )

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test memory warning")
        let before = try await fixture.reader.candidates(forDomain: "mem.example", kind: .password)
        #expect(before.count == 1)

        await fixture.reader.handleMemoryWarning()
        #expect(await fixture.reader.isUnlocked == true)

        let after = try await fixture.reader.fillPassword(cipherID: "mw-1")
        #expect(after.password == "SecretPassword!1")
    }

    @Test("VaultReader.assertPasskey monotonically advances signCount across repeated assertions via SQLite Outbox")
    func assertPasskeyMonotonicSignCount() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-sc-mono")
        defer { Task { await fixture.cleanup() } }

        let credID = Data("cred-monotonic-12345".utf8)
        let (passkey, _) = try VaultReaderTestFixture.makePasskey(
            rpID: "strict-sc.example",
            userName: "alice@strict-sc.example",
            credentialID: credID,
            counter: 5
        )
        try await fixture.insertLogin(
            id: "cipher-sc-mono",
            name: "Strict Counter",
            username: "alice@strict-sc.example",
            passkeys: [passkey]
        )

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test signCount")
        let challenge = Data(repeating: 0x42, count: 32)
        let first = try await fixture.reader.assertPasskey(
            recordIdentifier: nil, rpID: "strict-sc.example", credentialID: credID, clientDataHash: challenge
        )
        #expect(first.nextSignCount == 6)

        let second = try await fixture.reader.assertPasskey(
            recordIdentifier: nil, rpID: "strict-sc.example", credentialID: credID, clientDataHash: challenge
        )
        #expect(second.nextSignCount == 7)

        // Optimistic cipher in SQLite already holds counter == "7" AND outbox has pending updates
        let storedCipher = try #require(try await fixture.store.cipher(accountID: fixture.accountID, id: "cipher-sc-mono"))
        let detail = try await fixture.keyring.decryptDetail(
            accountID: fixture.accountID,
            record: CipherRecordInput(accountID: fixture.accountID, response: storedCipher)
        )
        #expect(detail.login?.passkeys.first?.counter == "7")
        #expect(try await fixture.store.pendingOutboxMutations(accountID: fixture.accountID, entityType: .cipher).count == 2)
    }
}
