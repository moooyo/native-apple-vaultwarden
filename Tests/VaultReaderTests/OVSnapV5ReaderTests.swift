import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite(".ovsnap v5 VaultReader Indexed Lookups, Memory Warning & Fail-Closed signCount")
struct OVSnapV5ReaderTests {
    @Test("All 6 URI match types (.domain, .host, .startsWith, .exact, .regex, .never) + equivalent domains work through v5 blind indexes")
    func allSixURIMatchTypesAndEquivalentDomains() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-uri-all6")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        try await fixture.snapshotBuilder.setEquivalentDomains([
            ["apple.com", "icloud.com"],
        ])

        try await fixture.insertLogin(
            id: "uri-domain",
            name: "Domain Match",
            username: "u1",
            password: "p1",
            uris: [PlaintextUri(uri: "https://apple.com/signin", match: .domain)]
        )
        try await fixture.insertLogin(
            id: "uri-host",
            name: "Host Match",
            username: "u2",
            password: "p2",
            uris: [PlaintextUri(uri: "https://admin.corp.example:8443", match: .host)]
        )
        try await fixture.insertLogin(
            id: "uri-starts-with",
            name: "StartsWith Match",
            username: "u3",
            password: "p3",
            uris: [PlaintextUri(uri: "https://portal.example/app/", match: .startsWith)]
        )
        try await fixture.insertLogin(
            id: "uri-exact",
            name: "Exact Match",
            username: "u4",
            password: "p4",
            uris: [PlaintextUri(uri: "https://exact.example/v1/auth", match: .exact)]
        )
        try await fixture.insertLogin(
            id: "uri-regex",
            name: "Regex Match",
            username: "u5",
            password: "p5",
            uris: [PlaintextUri(uri: "^https://tenant-[0-9]+\\.saas\\.example", match: .regex)]
        )
        try await fixture.insertLogin(
            id: "uri-never",
            name: "Never Match",
            username: "u6",
            password: "p6",
            uris: [PlaintextUri(uri: "https://never.example", match: .never)]
        )

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test all 6 URI match types")

        // .domain + equivalent domain
        let eqHits = try await fixture.reader.candidates(forDomain: "https://www.icloud.com/mail", kind: .password)
        #expect(eqHits.map(\.cipherID) == ["uri-domain"])

        // .host with matching port vs mismatched port
        let hostMatch = try await fixture.reader.candidates(forDomain: "https://admin.corp.example:8443/dash", kind: .password)
        #expect(hostMatch.map(\.cipherID) == ["uri-host"])
        let hostWrongPort = try await fixture.reader.candidates(forDomain: "https://admin.corp.example/dash", kind: .password)
        #expect(hostWrongPort.isEmpty)

        // .startsWith
        let swMatch = try await fixture.reader.candidates(forDomain: "https://portal.example/app/settings", kind: .password)
        #expect(swMatch.map(\.cipherID) == ["uri-starts-with"])
        let swMiss = try await fixture.reader.candidates(forDomain: "https://portal.example/other", kind: .password)
        #expect(swMiss.isEmpty)

        // .exact
        let exactMatch = try await fixture.reader.candidates(forDomain: "https://exact.example/v1/auth", kind: .password)
        #expect(exactMatch.map(\.cipherID) == ["uri-exact"])
        let exactMiss = try await fixture.reader.candidates(forDomain: "https://exact.example/v1/auth/extra", kind: .password)
        #expect(exactMiss.isEmpty)

        // .regex (routed via section 0x0015)
        let regexMatch = try await fixture.reader.candidates(forDomain: "https://tenant-42.saas.example/login", kind: .password)
        #expect(regexMatch.map(\.cipherID) == ["uri-regex"])
        let regexMiss = try await fixture.reader.candidates(forDomain: "https://tenant-abc.saas.example/login", kind: .password)
        #expect(regexMiss.isEmpty)

        // .never
        let neverHits = try await fixture.reader.candidates(forDomain: "https://never.example", kind: .password)
        #expect(neverHits.isEmpty)
    }

    @Test("VaultReader maps legacy v4 snapshot to VaultReaderError.snapshotUpgradeRequired")
    func legacyV4MapsToSnapshotUpgradeRequired() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-v4-reader")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        // Overwrite snapshot.ovsnap with a synthetic v4 header.
        let subdirs = try FileManager.default.contentsOfDirectory(
            at: fixture.snapshotsDir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        let snapURL = try #require(subdirs.first).appendingPathComponent(AutoFillSnapshotStore.snapshotFileName)
        var v4Bytes = try Data(contentsOf: snapURL)
        v4Bytes[4] = 4 // version = 4
        v4Bytes[5] = 0
        try v4Bytes.write(to: snapURL, options: .atomic)

        await #expect(throws: VaultReaderError.snapshotUpgradeRequired) {
            _ = try await fixture.reader.unlockWithBiometrics(reason: "Test v4 rejection")
        }
    }

    @Test("VaultReader.handleMemoryWarning evicts caches while keeping active unlocked session functional")
    func handleMemoryWarningKeepsSessionUsable() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-memwarn")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        try await fixture.insertLogin(
            id: "mw-1",
            name: "Memory Test",
            username: "alice",
            password: "SecretPassword!1",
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

    @Test("VaultReader.assertPasskey fails closed when reading pending signCount (dbSignCount > 0) or staging nextSignCount > 0 fails")
    func assertPasskeyFailsClosedOnSignCountReadAndStageFailure() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-sc-failclosed")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        let credID = Data("cred-failclosed-12345".utf8)
        let (passkey, _) = try VaultReaderTestFixture.makePasskey(
            rpID: "strict-sc.example",
            userName: "alice@strict-sc.example",
            credentialID: credID,
            counter: 5 // dbSignCount > 0!
        )
        try await fixture.insertLogin(
            id: "cipher-sc-fc",
            name: "Strict Counter",
            username: "alice@strict-sc.example",
            passkeys: [passkey]
        )

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test fail-closed signCount")

        // 1. Delete write-only public key so staging `nextSignCount = 6` fails with `.notFound`:
        //    assertPasskey MUST throw instead of returning an assertion whose counter wasn't persisted!
        let box = AutoFillWriteOnlyBox(keychain: fixture.keychain)
        await box.retirePublicKey(accountID: fixture.accountID)

        let challenge = Data(repeating: 0x42, count: 32)
        await #expect(throws: (any Error).self) {
            _ = try await fixture.reader.assertPasskey(
                recordIdentifier: nil,
                rpID: "strict-sc.example",
                credentialID: credID,
                clientDataHash: challenge
            )
        }

        // 2. Re-provision public key via host, verify assertion succeeds and advances counter to 6.
        let hostKeyring = VaultKeyring()
        _ = try await hostKeyring.unlock(accountID: fixture.accountID, userKey: fixture.userKey)
        _ = try await box.ensureKeyPair(accountID: fixture.accountID, keyring: hostKeyring)
        await hostKeyring.lockAll()

        let ok = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "strict-sc.example",
            credentialID: credID,
            clientDataHash: challenge
        )
        #expect(ok.nextSignCount == 6)

        // 3. Make inbox directory unreadable (chmod 000) and evict inbox cache so reading pending
        //    signCount for `dbSignCount > 0` fails: assertPasskey MUST fail closed!
        if Darwin.geteuid() != 0 {
            let acctInboxDir = fixture.handoffDir.appendingPathComponent(
                AutoFillEventInbox.accountTag(for: fixture.accountID),
                isDirectory: true
            )
            await fixture.reader.handleMemoryWarning() // clears cachedInboxSnapshot
            guard Darwin.chmod(acctInboxDir.path, 0o000) == 0 else {
                Issue.record("Failed to chmod inbox directory")
                return
            }
            defer { _ = Darwin.chmod(acctInboxDir.path, 0o700) }

            await #expect(throws: (any Error).self) {
                _ = try await fixture.reader.assertPasskey(
                    recordIdentifier: nil,
                    rpID: "strict-sc.example",
                    credentialID: credID,
                    clientDataHash: challenge
                )
            }
        }
    }
}
