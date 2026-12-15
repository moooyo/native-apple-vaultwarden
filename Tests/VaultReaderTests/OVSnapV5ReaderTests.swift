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

    @Test("VaultReader maps legacy v4 and v5 snapshots to VaultReaderError.snapshotUpgradeRequired")
    func legacyV4MapsToSnapshotUpgradeRequired() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-v4-reader")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        // Overwrite snapshot.ovsnap with synthetic v4 and v5 headers.
        let subdirs = try FileManager.default.contentsOfDirectory(
            at: fixture.snapshotsDir,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        let snapURL = try #require(subdirs.first).appendingPathComponent(AutoFillSnapshotStore.snapshotFileName)
        let originalBytes = try Data(contentsOf: snapURL)

        for legacyVersion: UInt8 in [4, 5] {
            var legacyBytes = originalBytes
            legacyBytes[4] = legacyVersion
            legacyBytes[5] = 0
            try legacyBytes.write(to: snapURL, options: .atomic)

            await #expect(throws: VaultReaderError.snapshotUpgradeRequired) {
                _ = try await fixture.reader.unlockWithBiometrics(reason: "Test v\(legacyVersion) rejection")
            }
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

        // 1. Delete write-only keypair so staging `nextSignCount = 6` fails with `.notFound`:
        //    assertPasskey MUST throw instead of returning an assertion whose counter wasn't persisted!
        let box = AutoFillWriteOnlyBox(keychain: fixture.keychain)
        await box.deleteKeyPair(accountID: fixture.accountID)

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

    // MARK: - Adversarial Security Audit Regression Tests

    @Test("C6 & H7: unreadableCount > 0 fails closed in assertPasskey, enforceExcludeCredentials, and conditionalPasskeyUpgradeContext without poisoning cache")
    func unreadableInboxEntriesFailClosed() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-unreadable-failclosed")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        let dbCredID = Data("db-cred-unreadable".utf8)
        let (dbPasskey, _) = try VaultReaderTestFixture.makePasskey(
            rpID: "unreadable.example",
            userName: "alice@unreadable.example",
            credentialID: dbCredID,
            counter: 3
        )

        try await fixture.insertLogin(
            id: "pk-db-cipher",
            name: "Counter Login",
            username: "alice@unreadable.example",
            password: "pw",
            uris: [PlaintextUri(uri: "https://unreadable.example", match: .domain)],
            passkeys: [dbPasskey]
        )
        try await fixture.insertLogin(
            id: "pw-upgrade-cipher",
            name: "Upgrade Candidate",
            username: "bob@upgrade.example",
            password: "pw2",
            uris: [PlaintextUri(uri: "https://upgrade.example", match: .domain)]
        )

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Test unreadable inbox fail-closed")

        // Stage a valid passkey registration in the inbox so staged-passkey assertion is exercised too.
        let regChallenge = Data(repeating: 0x33, count: 32)
        let registered = try await fixture.reader.registerPasskey(
            rpID: "staged-rp.example",
            rpName: "Staged RP",
            userName: "carol@staged-rp.example",
            userHandle: Data("carol-handle".utf8),
            userDisplayName: "Carol",
            clientDataHash: regChallenge
        )

        // Drop a corrupt `.ovevt` file into the account inbox so `inspectPendingSnapshot` yields `unreadableCount == 1`.
        let acctInboxDir = fixture.handoffDir.appendingPathComponent(
            AutoFillEventInbox.accountTag(for: fixture.accountID),
            isDirectory: true
        )
        let corruptURL = acctInboxDir.appendingPathComponent("corrupt-unreadable.ovevt")
        try Data("corrupted-envelope".utf8).write(to: corruptURL)
        await fixture.reader.handleMemoryWarning()

        let assertChallenge = Data(repeating: 0x44, count: 32)

        // 1. `assertPasskey` with `dbSignCount > 0` MUST fail closed with `.storageError`.
        do {
            _ = try await fixture.reader.assertPasskey(
                recordIdentifier: nil,
                rpID: "unreadable.example",
                credentialID: dbCredID,
                clientDataHash: assertChallenge
            )
            Issue.record("Expected assertPasskey (dbSignCount > 0) to fail closed when unreadableCount > 0")
        } catch let error as VaultReaderError {
            if case .storageError = error {
                // Expected fail-closed error.
            } else {
                Issue.record("Unexpected VaultReaderError: \(error)")
            }
        }

        // 2. `assertPasskey` for a staged passkey MUST fail closed with `.storageError`.
        do {
            _ = try await fixture.reader.assertPasskey(
                recordIdentifier: nil,
                rpID: "staged-rp.example",
                credentialID: registered.credentialID,
                clientDataHash: assertChallenge
            )
            Issue.record("Expected assertPasskey (staged passkey) to fail closed when unreadableCount > 0")
        } catch let error as VaultReaderError {
            if case .storageError = error {
                // Expected fail-closed error.
            } else {
                Issue.record("Unexpected VaultReaderError: \(error)")
            }
        }

        // 3. `enforceExcludeCredentials` during `registerPasskey` MUST fail closed with `.storageError`.
        do {
            _ = try await fixture.reader.registerPasskey(
                rpID: "staged-rp.example",
                rpName: "Staged RP",
                userName: "dave@staged-rp.example",
                userHandle: Data("dave-handle".utf8),
                userDisplayName: "Dave",
                clientDataHash: regChallenge,
                excludedCredentialIDs: [Data("some-other-cred".utf8)]
            )
            Issue.record("Expected registerPasskey with excludedCredentialIDs to fail closed when unreadableCount > 0")
        } catch let error as VaultReaderError {
            if case .storageError = error {
                // Expected fail-closed error.
            } else {
                Issue.record("Unexpected VaultReaderError: \(error)")
            }
        }

        // 4. H7: `conditionalPasskeyUpgradeContext` MUST return `nil` when `unreadableCount > 0`.
        let upgradeCtxWhileUnreadable = try await fixture.reader.conditionalPasskeyUpgradeContext(
            cipherID: "pw-upgrade-cipher",
            domain: "upgrade.example",
            username: "bob@upgrade.example"
        )
        #expect(upgradeCtxWhileUnreadable == nil)

        // 5. Removing the corrupt file MUST allow immediate recovery WITHOUT a manual cache clear
        //    (verifies `cachedPendingInboxSnapshot` never cached the `unreadableCount > 0` snapshot).
        try FileManager.default.removeItem(at: corruptURL)
        let recovered = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "unreadable.example",
            credentialID: dbCredID,
            clientDataHash: assertChallenge
        )
        #expect(recovered.nextSignCount == 4)

        let upgradeCtxRecovered = try await fixture.reader.conditionalPasskeyUpgradeContext(
            cipherID: "pw-upgrade-cipher",
            domain: "upgrade.example",
            username: "bob@upgrade.example"
        )
        #expect(upgradeCtxRecovered?.cipherID == "pw-upgrade-cipher")
    }

    @Test("H2: VaultReader.ensureUnlocked stale task cannot clobber newer unlocked session and sole-waiter cancel cancels unlock")
    func ensureUnlockedStaleTaskNonClobberingAndCancelPropagation() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-A")
        defer { Task { await fixture.cleanup() } }

        // Provision a second account `acct-B` in the same test environment.
        let accountB = "acct-B"
        let userKeyB = try SymmetricCryptoKey.random()
        defer { userKeyB.erase() }
        let builderB = try await SnapshotFixtureBuilder(
            accountID: accountB,
            userKey: userKeyB,
            snapshotStore: fixture.snapshotStore
        )
        try await builderB.republish()
        try await fixture.keychain.enableBiometricUnlock(userKey: userKeyB, accountID: accountB)

        try await fixture.lease.publish(
            accountID: fixture.accountID,
            sessionID: UUID(),
            mode: .independentBiometric
        )
        try await fixture.lease.publish(
            accountID: accountB,
            sessionID: UUID(),
            mode: .independentBiometric
        )

        // Coordinate pausing Task A inside `keychain.unlockWithBiometrics`.
        actor Gate {
            var enteredContinuation: CheckedContinuation<Void, Never>?
            var releaseContinuation: CheckedContinuation<Void, Never>?
            var didEnter = false
            var didRelease = false

            func signalEnteredAndWaitForRelease() async {
                didEnter = true
                enteredContinuation?.resume()
                enteredContinuation = nil
                if !didRelease {
                    await withCheckedContinuation { cont in
                        releaseContinuation = cont
                    }
                }
            }

            func waitForEntered() async {
                if didEnter { return }
                await withCheckedContinuation { cont in
                    enteredContinuation = cont
                }
            }

            func release() {
                didRelease = true
                releaseContinuation?.resume()
                releaseContinuation = nil
            }
        }

        let gate = Gate()
        fixture.seStore.setNextUnwrapHook {
            await gate.signalEnteredAndWaitForRelease()
        }

        // Start Task A unlocking acct-A; wait until it suspends inside biometrics.
        let taskA = Task {
            try await fixture.reader.ensureUnlocked(reason: "Unlock A", targetAccountID: fixture.accountID)
        }
        await gate.waitForEntered()

        // Supersede Task A with Task B unlocking acct-B (succeeds immediately).
        let unlockedAccount = try await fixture.reader.ensureUnlocked(reason: "Unlock B", targetAccountID: accountB)
        #expect(unlockedAccount == accountB)
        #expect(await fixture.reader.activeAccountID == accountB)
        #expect(await fixture.reader.isUnlocked == true)

        // Release stale Task A; it must fail with cancellation and MUST NOT lock/clobber acct-B!
        await gate.release()
        let taskAResult = await taskA.result
        if case .success = taskAResult {
            Issue.record("Expected superseded stale unlock Task A to fail/cancel")
        }

        #expect(await fixture.reader.activeAccountID == accountB)
        #expect(await fixture.reader.isUnlocked == true)
        #expect(await fixture.keyring.isUnlocked(accountID: accountB) == true)

        // Also verify sole-waiter cancellation propagates to the underlying unlock task.
        await fixture.reader.lock()
        let cancelGate = Gate()
        fixture.seStore.setNextUnwrapHook {
            await cancelGate.signalEnteredAndWaitForRelease()
        }
        let soleWaiter = Task {
            try await fixture.reader.ensureUnlocked(reason: "Sole waiter", targetAccountID: fixture.accountID)
        }
        await cancelGate.waitForEntered()
        soleWaiter.cancel()
        await cancelGate.release()

        do {
            _ = try await soleWaiter.value
            Issue.record("Expected cancelled sole waiter to throw CancellationError")
        } catch is CancellationError {
            // Expected.
        }
        #expect(await fixture.reader.isUnlocked == false)
    }

    @Test("M4: isSafeURIRegex rejects ReDoS alternations, optional-in-repetition, and >2 unbounded quantifiers")
    func isSafeURIRegexRejectsAdversarialReDoS() {
        // Adversarial ReDoS patterns MUST be rejected.
        #expect(VaultReader.isSafeURIRegex(#"(a|a)+$"#) == false)
        #expect(VaultReader.isSafeURIRegex(#".*.*.*.*!$"#) == false)
        #expect(VaultReader.isSafeURIRegex(#"(a?)+$"#) == false)
        #expect(VaultReader.isSafeURIRegex(#"(?:a?)+$"#) == false)
        #expect(VaultReader.isSafeURIRegex(#"((a|b))+$"#) == false)
        #expect(VaultReader.isSafeURIRegex(#"(a|b){2,}$"#) == false)
        #expect(VaultReader.isSafeURIRegex(#"a{1,}b{1,}c{1,}$"#) == false)
        #expect(VaultReader.isSafeURIRegex(#"((a)?)+$"#) == false)

        // Legitimate URI patterns MUST remain accepted.
        #expect(VaultReader.isSafeURIRegex(#"^https://[a-z]+\.example\.com/SSO$"#) == true)
        #expect(VaultReader.isSafeURIRegex(#"^https://(?:www\.)?[a-z0-9-]+\.corp\.example\.com(/login)?$"#) == true)
        #expect(VaultReader.isSafeURIRegex(#"^https://tenant-[0-9]{1,4}\.saas\.example/app/[a-z]+$"#) == true)
    }
}
