import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("AutoFill Coordinator Routing & Single-Flight Unlock Tests")
struct AutoFillCoordinatorSecurityTests {
    // MARK: - Helper Builders

    private func makeLeaseRecord(
        accountID: String,
        sessionID: UUID = UUID()
    ) -> AutoFillLeaseRecord {
        AutoFillLeaseRecord(
            accountID: accountID,
            sessionID: sessionID,
            bootSessionID: "BOOT-TEST-001",
            issuedAtMonotonicUptime: 1_000,
            expiresAtMonotonicUptime: nil,
            mode: .independentBiometric
        )
    }

    // MARK: - CredentialUpdateTargetResolver Tests

    @Test("CredentialUpdateTargetResolver returns empty when there are no active leases")
    func resolverReturnsEmptyWithNoLeases() {
        let event = AutoFillCredentialUpdateEvent.unusedPassword(
            domain: "example.com",
            userName: "alice@example.com",
            reportedAt: Date()
        )
        let targets = CredentialUpdateTargetResolver.resolveTargetLeases(
            for: event,
            activeLeases: [],
            activeAccountLease: nil,
            storedIdentities: []
        )
        #expect(targets.isEmpty)
    }

    @Test("CredentialUpdateTargetResolver routes directly to single active lease")
    func resolverRoutesDirectlyToSingleLease() {
        let personal = makeLeaseRecord(accountID: "acct-personal")
        let event = AutoFillCredentialUpdateEvent.unknownPasskey(
            rpID: "example.com",
            credentialID: Data([0x01, 0x02, 0x03]),
            reportedAt: Date()
        )
        let targets = CredentialUpdateTargetResolver.resolveTargetLeases(
            for: event,
            activeLeases: [personal],
            activeAccountLease: personal,
            storedIdentities: []
        )
        #expect(targets == [personal])
    }

    @Test("CredentialUpdateTargetResolver resolves exact owning account for unknownPasskey across multiple accounts")
    func resolverMatchesExactPasskeyOwnerAcrossAccounts() {
        let personal = makeLeaseRecord(accountID: "acct-personal")
        let work = makeLeaseRecord(accountID: "acct-work")
        let workCredID = Data([0xAA, 0xBB, 0xCC, 0xDD])
        let workUserHandle = Data([0x11, 0x22])

        let workRecordID = CredentialRecordIdentifier.encode(
            accountID: work.accountID,
            cipherID: "cipher-work-1",
            kind: .passkey,
            serviceIdentifier: "corp.example.com",
            user: "alice@corp.example.com"
        )
        let personalRecordID = CredentialRecordIdentifier.encode(
            accountID: personal.accountID,
            cipherID: "cipher-personal-1",
            kind: .passkey,
            serviceIdentifier: "personal.example.com",
            user: "alice@gmail.com"
        )

        let stored = [
            StoredCredentialIdentityDescriptor(
                kind: .passkey,
                serviceIdentifier: "personal.example.com",
                user: "alice@gmail.com",
                recordIdentifier: personalRecordID,
                credentialID: Data([0x99, 0x88]),
                userHandle: Data([0x77])
            ),
            StoredCredentialIdentityDescriptor(
                kind: .passkey,
                serviceIdentifier: "corp.example.com",
                user: "alice@corp.example.com",
                recordIdentifier: workRecordID,
                credentialID: workCredID,
                userHandle: workUserHandle
            ),
        ]

        let event = AutoFillCredentialUpdateEvent.unknownPasskey(
            rpID: "CORP.EXAMPLE.COM",
            credentialID: workCredID,
            reportedAt: Date()
        )
        let targets = CredentialUpdateTargetResolver.resolveTargetLeases(
            for: event,
            activeLeases: [personal, work],
            activeAccountLease: personal,
            storedIdentities: stored
        )
        #expect(targets == [work])
    }

    @Test("CredentialUpdateTargetResolver resolves exact owning account for passkeyUserNameUpdated and allAcceptedPasskeys")
    func resolverMatchesUserHandleAndAcceptedPasskeys() {
        let personal = makeLeaseRecord(accountID: "acct-personal")
        let work = makeLeaseRecord(accountID: "acct-work")
        let workHandle = Data([0x10, 0x20, 0x30])
        let workCredID = Data([0xFE, 0xED])

        let workRecordID = CredentialRecordIdentifier.encode(
            accountID: work.accountID,
            cipherID: "cipher-work-2",
            kind: .passkey,
            serviceIdentifier: "github.com",
            user: "work-alice"
        )
        let stored = [
            StoredCredentialIdentityDescriptor(
                kind: .passkey,
                serviceIdentifier: "github.com",
                user: "work-alice",
                recordIdentifier: workRecordID,
                credentialID: workCredID,
                userHandle: workHandle
            ),
        ]

        let renameEvent = AutoFillCredentialUpdateEvent.passkeyUserNameUpdated(
            rpID: "github.com",
            userHandle: workHandle,
            newName: "work-alice-renamed",
            reportedAt: Date()
        )
        #expect(
            CredentialUpdateTargetResolver.resolveTargetLeases(
                for: renameEvent,
                activeLeases: [personal, work],
                activeAccountLease: personal,
                storedIdentities: stored
            ) == [work]
        )

        let acceptedEvent = AutoFillCredentialUpdateEvent.allAcceptedPasskeys(
            rpID: "github.com",
            userHandle: Data([0xFF]),
            acceptedCredentialIDs: [workCredID],
            reportedAt: Date()
        )
        #expect(
            CredentialUpdateTargetResolver.resolveTargetLeases(
                for: acceptedEvent,
                activeLeases: [personal, work],
                activeAccountLease: personal,
                storedIdentities: stored
            ) == [work]
        )
    }

    @Test("CredentialUpdateTargetResolver resolves unusedPassword for both domain and URL service identifiers")
    func resolverMatchesUnusedPasswordDomainAndURL() {
        let personal = makeLeaseRecord(accountID: "acct-personal")
        let work = makeLeaseRecord(accountID: "acct-work")

        let workURLService = "https://sso.corp.example.com:8443"
        let workRecordID = CredentialRecordIdentifier.encode(
            accountID: work.accountID,
            cipherID: "cipher-work-pw",
            kind: .password,
            serviceIdentifier: workURLService,
            user: "Alice.Work@corp.example.com"
        )
        let stored = [
            StoredCredentialIdentityDescriptor(
                kind: .password,
                serviceIdentifier: workURLService,
                user: "Alice.Work@corp.example.com",
                recordIdentifier: workRecordID
            ),
        ]

        let event = AutoFillCredentialUpdateEvent.unusedPassword(
            domain: "sso.corp.example.com",
            userName: "alice.work@corp.example.com",
            reportedAt: Date()
        )
        let targets = CredentialUpdateTargetResolver.resolveTargetLeases(
            for: event,
            activeLeases: [personal, work],
            activeAccountLease: personal,
            storedIdentities: stored
        )
        #expect(targets == [work])
    }

    @Test("CredentialUpdateTargetResolver falls back strictly to active account without cross-account fan-out")
    func resolverFallsBackStrictlyToActiveAccountOnly() {
        let personal = makeLeaseRecord(accountID: "acct-personal")
        let work = makeLeaseRecord(accountID: "acct-work")
        let staging = makeLeaseRecord(accountID: "acct-staging")

        // Forged/unverifiable recordIdentifier should not match any account.
        let forged = StoredCredentialIdentityDescriptor(
            kind: .passkey,
            serviceIdentifier: "unknown.example.com",
            user: "alice",
            recordIdentifier: "v4.invalid-tag.Y2lwaGVy",
            credentialID: Data([0x01, 0x02]),
            userHandle: Data([0x03])
        )
        let event = AutoFillCredentialUpdateEvent.unknownPasskey(
            rpID: "unknown.example.com",
            credentialID: Data([0x01, 0x02]),
            reportedAt: Date()
        )

        let targetsWithActive = CredentialUpdateTargetResolver.resolveTargetLeases(
            for: event,
            activeLeases: [personal, work, staging],
            activeAccountLease: personal,
            storedIdentities: [forged]
        )
        #expect(targetsWithActive == [personal])

        // When active account has no active lease (locked/unleased) and no stored identity matches,
        // drop rather than leaking to arbitrary sibling accounts.
        let targetsWithoutActive = CredentialUpdateTargetResolver.resolveTargetLeases(
            for: event,
            activeLeases: [work, staging],
            activeAccountLease: nil,
            storedIdentities: []
        )
        #expect(targetsWithoutActive.isEmpty)
    }

    @Test("Credential update inbox write with resolved lease isolates accounts and enforces session fencing")
    func credentialUpdateInboxWriteIsolatesAccounts() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-personal")
        defer { Task { await fixture.cleanup() } }

        let workAccountID = "acct-work"
        let workKey = try SymmetricCryptoKey.random()
        let workKeyring = VaultKeyring()
        _ = try await workKeyring.unlock(accountID: workAccountID, userKey: workKey)
        let writeOnlyBox = AutoFillWriteOnlyBox(keychain: fixture.keychain)
        _ = try await writeOnlyBox.ensureKeyPair(accountID: workAccountID, keyring: workKeyring)

        let personalLease = try await fixture.lease.publish(
            accountID: fixture.accountID,
            mode: .independentBiometric,
            setAsActive: true
        )
        let workLease = try await fixture.lease.publish(
            accountID: workAccountID,
            mode: .independentBiometric,
            setAsActive: false
        )

        let workCredID = Data([0x42, 0x43, 0x44])
        let workRecordID = CredentialRecordIdentifier.encode(
            accountID: workAccountID,
            cipherID: "cipher-work-99",
            kind: .passkey,
            serviceIdentifier: "internal.work.test",
            user: "bob@work.test"
        )
        let event = AutoFillCredentialUpdateEvent.unknownPasskey(
            rpID: "internal.work.test",
            credentialID: workCredID,
            reportedAt: Date(timeIntervalSince1970: 1_767_225_600)
        )

        let targets = CredentialUpdateTargetResolver.resolveTargetLeases(
            for: event,
            activeLeases: try await fixture.lease.allActiveLeases(),
            activeAccountLease: try await fixture.lease.activeLease(),
            storedIdentities: [
                StoredCredentialIdentityDescriptor(
                    kind: .passkey,
                    serviceIdentifier: "internal.work.test",
                    user: "bob@work.test",
                    recordIdentifier: workRecordID,
                    credentialID: workCredID,
                    userHandle: Data([0x05])
                ),
            ]
        )
        #expect(targets == [workLease])

        for target in targets {
            let staged = StagedCredentialUpdate(accountID: target.accountID, event: event)
            try await fixture.eventInbox.append(
                .credentialUpdated(staged),
                lease: fixture.lease,
                expectedSessionID: target.sessionID
            )
        }

        // Verify work account received the update and personal account received nothing.
        let workPending = try await fixture.eventInbox.inspectPendingSnapshot(
            accountID: workAccountID,
            keyring: workKeyring
        )
        #expect(workPending.credentialUpdates.count == 1)
        #expect(workPending.credentialUpdates.first?.event == event)

        let personalKeyring = VaultKeyring()
        _ = try await personalKeyring.unlock(accountID: fixture.accountID, userKey: fixture.userKey)
        let personalPending = try await fixture.eventInbox.inspectPendingSnapshot(
            accountID: fixture.accountID,
            keyring: personalKeyring
        )
        #expect(personalPending.credentialUpdates.isEmpty)

        // Verify stale sessionID is rejected by lease fencing.
        let staleStaged = StagedCredentialUpdate(accountID: personalLease.accountID, event: event)
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            try await fixture.eventInbox.append(
                .credentialUpdated(staleStaged),
                lease: fixture.lease,
                expectedSessionID: UUID()
            )
        }
    }

    // MARK: - VaultReader Single-Flight Unlock Coalescing Tests

    @Test("VaultReader.ensureUnlocked coalesces concurrent callers for the same targetAccountID onto one biometric prompt")
    func ensureUnlockedCoalescesSameTargetAccount() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-coalesce-1")
        defer { Task { await fixture.cleanup() } }
        try await fixture.publishLease()

        // Pause the first unwrap briefly so concurrent callers overlap on the in-flight task.
        fixture.seStore.setNextUnwrapHook {
            try? await Task.sleep(for: .milliseconds(80))
        }

        async let first = fixture.reader.ensureUnlocked(reason: "Prompt 1", targetAccountID: nil)
        async let second = fixture.reader.ensureUnlocked(reason: "Prompt 2", targetAccountID: nil)
        async let third = fixture.reader.ensureUnlocked(reason: "Prompt 3", targetAccountID: nil)

        let results = try await [first, second, third]
        #expect(results == [fixture.accountID, fixture.accountID, fixture.accountID])
        #expect(fixture.seStore.unwrapCount == 1)

        // Already-unlocked fast path should not prompt biometrics again.
        let fourth = try await fixture.reader.ensureUnlocked(
            reason: "Prompt 4",
            targetAccountID: fixture.accountID
        )
        #expect(fourth == fixture.accountID)
        #expect(fixture.seStore.unwrapCount == 1)
    }

    @Test("VaultReader.ensureUnlocked switches cleanly when targetAccountID changes while unlocked or in flight")
    func ensureUnlockedHandlesTargetAccountSwitch() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-primary")
        defer { Task { await fixture.cleanup() } }

        // Configure a second account with its own biometric key, snapshot, and active lease.
        let secondaryID = "acct-secondary"
        let secondaryKey = try SymmetricCryptoKey.random()
        let secondaryBuilder = try await SnapshotFixtureBuilder(
            accountID: secondaryID,
            userKey: secondaryKey,
            snapshotStore: fixture.snapshotStore
        )
        try await secondaryBuilder.republish()
        try await fixture.keychain.enableBiometricUnlock(userKey: secondaryKey, accountID: secondaryID)

        try await fixture.publishLease()
        _ = try await fixture.lease.publish(
            accountID: secondaryID,
            mode: .independentBiometric,
            setAsActive: false
        )

        // Hold the primary unlock in flight so the secondary targeted request supersedes it.
        let startedPrimary = AsyncStream<Void>.makeStream()
        let releasePrimary = AsyncStream<Void>.makeStream()
        fixture.seStore.setNextUnwrapHook {
            startedPrimary.continuation.yield()
            startedPrimary.continuation.finish()
            for await _ in releasePrimary.stream {
                break
            }
        }

        let primaryTask = Task {
            try await fixture.reader.ensureUnlocked(
                reason: "Unlock primary",
                targetAccountID: fixture.accountID
            )
        }

        // Wait until primary unlock has entered biometric unwrap.
        for await _ in startedPrimary.stream { break }

        // Start a targeted unlock for the secondary account, superseding primaryTask.
        let secondaryTask = Task {
            try await fixture.reader.ensureUnlocked(
                reason: "Unlock secondary",
                targetAccountID: secondaryID
            )
        }

        let unlockedSecondary = try await secondaryTask.value
        #expect(unlockedSecondary == secondaryID)
        #expect(await fixture.reader.activeAccountID == secondaryID)

        // Now let the superseded primary unwrap return and verify it cannot clobber secondary.
        releasePrimary.continuation.yield()
        releasePrimary.continuation.finish()
        let primaryOutcome = await primaryTask.result
        if case .success = primaryOutcome {
            Issue.record("Expected superseded primary unlock to fail with CancellationError")
        }

        #expect(await fixture.reader.isUnlocked)
        #expect(await fixture.reader.activeAccountID == secondaryID)
    }
}
