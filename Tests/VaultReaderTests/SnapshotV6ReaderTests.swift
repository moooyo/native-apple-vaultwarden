import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("OVS1 VaultReader Indexed Lookups, Memory Warning & Passkey SignCount")
struct OVS1ReaderTests {
    @Test("All 6 URI match types (.domain, .host, .startsWith, .exact, .regex, .never) + equivalent domains work through OVS1")
    func allSixURIMatchTypesAndEquivalentDomains() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-uri-all6")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        try await fixture.snapshotBuilder.setEquivalentDomains([["apple.com", "icloud.com"]])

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

    @Test("VaultReader maps legacy OVSN snapshots to VaultReaderError.snapshotUpgradeRequired")
    func legacySnapshotMapsToSnapshotUpgradeRequired() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-legacy-reader")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        let snapURL = AutoFillSnapshotStore.snapshotURL(in: fixture.snapshotsDir, accountID: fixture.accountID)
        var legacyBytes = try Data(contentsOf: snapURL)
        legacyBytes.replaceSubrange(0..<4, with: Data("OVSN".utf8))
        try legacyBytes.write(to: snapURL, options: .atomic)

        await #expect(throws: VaultReaderError.snapshotUpgradeRequired) {
            _ = try await fixture.reader.unlockWithBiometrics(reason: "Test legacy magic rejection")
        }
    }

    @Test("VaultReader.handleMemoryWarning clears inbox cache while keeping active unlocked session functional")
    func handleMemoryWarningKeepsSessionUsable() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-memwarn")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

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

    @Test("VaultReader.assertPasskey monotonically advances signCount across repeated assertions via Keychain inbox")
    func assertPasskeyMonotonicSignCount() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-sc-mono")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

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

        let snap = try await fixture.eventInbox.drainSnapshot(accountID: fixture.accountID)
        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: "cipher-sc-mono", credentialID: credID)
        #expect(snap.passkeySignCounts[scKey] == 7)
        #expect(snap.signCountEventIDsByKey[scKey]?.count == 2)
    }
}
