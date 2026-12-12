import Foundation
import Testing
import VaultCore
import VaultCoreAPI
import VaultCrypto
import VaultFido2
import VaultProtocol
import VaultSecurityBridge

@Suite("VaultCore AutoFill Capabilities (Independent Biometric, Conditional Passkey & Credential Updates)")
struct AutoFillCapabilitiesCoreTests {
    @Test("Independent biometric AutoFill requires biometrics, preserves lease across lock/lockAll, and revokes on disable/signOut")
    func independentBiometricAutoFillLifecycle() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "ind-bio@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        // Write-only public key is provisioned automatically on sign-in.
        #expect(await harness.writeOnlyBox.hasPublicKey(accountID: account.id) == true)

        // Enabling independent biometric AutoFill before enabling biometric unlock must fail.
        await #expect(throws: VaultCoreError.biometricUnavailable) {
            try await harness.container.setAutoFillIndependentBiometric(true, accountID: account.id)
        }

        // Enable biometrics, then enable independent biometric AutoFill.
        try await harness.container.enableBiometricUnlock(accountID: account.id)
        try await harness.container.setAutoFillIndependentBiometric(true, accountID: account.id)

        let leaseBeforeLock = try #require(try await harness.autoFillLease.activeLease(expectedAccountID: account.id))
        #expect(leaseBeforeLock.mode == .independentBiometric)
        #expect(leaseBeforeLock.expiresAtMonotonicUptime == nil)

        // Locking single account OR lockAll preserves the independent biometric AutoFill lease.
        await harness.container.lock(accountID: account.id)
        let leaseAfterLock = try #require(try await harness.autoFillLease.activeLease(expectedAccountID: account.id))
        #expect(leaseAfterLock.mode == .independentBiometric)

        await harness.container.lockAll()
        let leaseAfterLockAll = try #require(try await harness.autoFillLease.activeLease(expectedAccountID: account.id))
        #expect(leaseAfterLockAll.mode == .independentBiometric)

        // Disabling independent biometric AutoFill while locked immediately revokes the lease.
        try await harness.container.setAutoFillIndependentBiometric(false, accountID: account.id)
        #expect(try await harness.autoFillLease.activeLease() == nil)

        // Unlock, re-enable independent mode, then verify signOut cleans up lease & write-only keypair.
        _ = try await harness.container.unlockWithMasterPassword(accountID: account.id, password: fixture.password)
        try await harness.container.setAutoFillIndependentBiometric(true, accountID: account.id)
        #expect(try await harness.autoFillLease.activeLease(expectedAccountID: account.id)?.mode == .independentBiometric)

        try await harness.container.signOut(accountID: account.id)
        #expect(try await harness.autoFillLease.activeLease() == nil)
        #expect(await harness.writeOnlyBox.hasPublicKey(accountID: account.id) == false)
    }

    @Test("drainPasskeyHandoffs imports write-only conditional passkeys onto existing login and applies SupportsCredentialUpdate reports safely")
    func drainWriteOnlyConditionalPasskeyAndCredentialUpdateReports() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "updates@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        // Create an existing login item with a password + two existing passkeys (one old, one newer).
        let oldCredID = Data("cred-old-0001".utf8)
        let keepCredID = Data("cred-keep-0002".utf8)
        let newerCredID = Data("cred-newer-0003".utf8)
        let userHandle = Data("user-handle-alice".utf8)
        let dummyKey = try CredentialKey.generate(algorithm: .es256)

        let reportTime = Date(timeIntervalSince1970: 1_700_000_500)
        let createdSummary = try await harness.container.createCipher(
            accountID: account.id,
            draft: PlaintextCipher(
                type: .login,
                name: "Example App",
                login: PlaintextLogin(
                    username: "alice@example.com",
                    password: "OriginalPassword!123",
                    uris: [PlaintextUri(uri: "https://example.com", match: .domain)],
                    passkeys: [
                        PlaintextPasskey(
                            credentialID: Base64URL.encode(oldCredID),
                            keyType: "public-key",
                            keyAlgorithm: "ECDSA",
                            keyCurve: "P-256",
                            keyValue: Base64URL.encode(dummyKey.pkcs8Representation),
                            rpID: "example.com",
                            rpName: "Example",
                            userHandle: Base64URL.encode(userHandle),
                            userName: "old-alice",
                            userDisplayName: "old-alice",
                            counter: "0",
                            discoverable: "true",
                            creationDate: Date(timeIntervalSince1970: 1_700_000_100)
                        ),
                        PlaintextPasskey(
                            credentialID: Base64URL.encode(keepCredID),
                            keyType: "public-key",
                            keyAlgorithm: "ECDSA",
                            keyCurve: "P-256",
                            keyValue: Base64URL.encode(dummyKey.pkcs8Representation),
                            rpID: "example.com",
                            rpName: "Example",
                            userHandle: Base64URL.encode(userHandle),
                            userName: "old-alice",
                            userDisplayName: "old-alice",
                            counter: "0",
                            discoverable: "true",
                            creationDate: Date(timeIntervalSince1970: 1_700_000_200)
                        ),
                        PlaintextPasskey(
                            credentialID: Base64URL.encode(newerCredID),
                            keyType: "public-key",
                            keyAlgorithm: "ECDSA",
                            keyCurve: "P-256",
                            keyValue: Base64URL.encode(dummyKey.pkcs8Representation),
                            rpID: "example.com",
                            rpName: "Example",
                            userHandle: Base64URL.encode(userHandle),
                            userName: "old-alice",
                            userDisplayName: "old-alice",
                            counter: "0",
                            discoverable: "true",
                            creationDate: Date(timeIntervalSince1970: 1_700_000_900) // Strictly after reportTime
                        ),
                    ]
                )
            )
        )

        // Stage a write-only conditional passkey attached to `createdSummary.id` (no keyring access).
        let condKey = try CredentialKey.generate(algorithm: .edDSA)
        let condCredID = Data("cred-cond-0004".utf8)
        let leaseRecord = try #require(try await harness.autoFillLease.activeLease(expectedAccountID: account.id))
        try await harness.passkeyHandoff.stageWriteOnly(
            StagedPasskeyRegistration(
                accountID: account.id,
                cipherID: createdSummary.id,
                rpId: "example.com",
                rpName: "Example",
                userName: "alice@example.com",
                userHandle: Data("cond-uh".utf8),
                credentialID: condCredID,
                algorithm: COSEAlgorithm.edDSA.rawValue,
                pkcs8PrivateKeyBase64URL: Base64URL.encode(condKey.pkcs8Representation),
                creationDate: Date(timeIntervalSince1970: 1_700_000_950)
            ),
            lease: harness.autoFillLease,
            expectedSessionID: leaseRecord.sessionID
        )

        // Enqueue all 4 credential update reports via write-only public key.
        _ = try await harness.credentialUpdateQueue.enqueue(
            .passkeyUserNameUpdated(
                rpID: "example.com",
                userHandle: userHandle,
                newName: "alice-renamed",
                reportedAt: reportTime
            ),
            accountID: account.id
        )
        _ = try await harness.credentialUpdateQueue.enqueue(
            .allAcceptedPasskeys(
                rpID: "example.com",
                userHandle: userHandle,
                acceptedCredentialIDs: [keepCredID],
                reportedAt: reportTime
            ),
            accountID: account.id
        )
        _ = try await harness.credentialUpdateQueue.enqueue(
            .unusedPassword(
                domain: "example.com",
                userName: "alice@example.com",
                reportedAt: reportTime
            ),
            accountID: account.id
        )

        let drained = try await harness.container.drainPasskeyHandoffs(accountID: account.id)
        #expect(drained >= 3)

        let detail = try await harness.container.cipherDetail(accountID: account.id, cipherID: createdSummary.id)
        let login = try #require(detail.login)

        // Original password MUST be preserved despite `.unusedPassword` report and conditional passkey upgrade.
        #expect(login.password == "OriginalPassword!123")

        // Conditional EdDSA passkey was attached to the existing login.
        let addedCond = try #require(login.passkeys.first { $0.credentialID == Base64URL.encode(condCredID) })
        #expect(addedCond.keyAlgorithm == "EdDSA")
        #expect(addedCond.keyCurve == "Ed25519")
        #expect(addedCond.discoverable == "true")

        // Username update applied to matching userHandle passkeys.
        let kept = try #require(login.passkeys.first { $0.credentialID == Base64URL.encode(keepCredID) })
        #expect(kept.userName == "alice-renamed")
        #expect(kept.userDisplayName == "alice-renamed")
        #expect(kept.discoverable == "true")

        // Unaccepted passkey created BEFORE reportTime was hidden (`discoverable == "false"`).
        let hiddenOld = try #require(login.passkeys.first { $0.credentialID == Base64URL.encode(oldCredID) })
        #expect(hiddenOld.discoverable == "false")

        // Passkey created strictly AFTER reportTime was NOT mistakenly hidden.
        let preservedNewer = try #require(login.passkeys.first { $0.credentialID == Base64URL.encode(newerCredID) })
        #expect(preservedNewer.discoverable == "true")

        // Queue is cleanly acknowledged & empty.
        let remaining = try await harness.credentialUpdateQueue.pendingEvents(
            accountID: account.id,
            keyring: harness.keyring
        )
        #expect(remaining.updates.isEmpty)
    }

    @Test("drainPasskeyHandoffs imports confirmed password saves, records passwordHistory on updates, and promotes aged drafts")
    func drainPasswordSaveHandoffsAndHistory() async throws {
        let harness = try VaultCoreTestHarness()
        defer { harness.cleanup() }

        let fixture = try harness.server.addAccount(
            email: "pw-drain@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let outcome = try await harness.container.signIn(
            LoginRequest(
                serverURL: harness.server.baseURLString,
                email: fixture.email,
                password: fixture.password
            )
        )
        guard case .authenticated(let account) = outcome else {
            Issue.record("Expected authenticated outcome")
            return
        }

        let existingSummary = try await harness.container.createCipher(
            accountID: account.id,
            draft: PlaintextCipher(
                type: .login,
                name: "Existing Service",
                login: PlaintextLogin(
                    username: "alice@existing.example",
                    password: "OldPassword!111",
                    uris: [PlaintextUri(uri: "https://existing.example", match: .domain)]
                )
            )
        )

        let leaseRecord = try #require(try await harness.autoFillLease.activeLease(expectedAccountID: account.id))

        // 1. Confirmed update of existing login -> should update password and keep old one in passwordHistory.
        try await harness.passwordSaveHandoff.stageConfirmed(
            StagedPasswordSave(
                accountID: account.id,
                sessionID: "sess-update",
                state: .confirmed,
                targetCipherID: existingSummary.id,
                title: "Existing Service",
                serviceIdentifier: "existing.example",
                username: "alice@existing.example",
                password: "RotatedPassword!222"
            ),
            keyring: harness.keyring,
            lease: harness.autoFillLease,
            expectedSessionID: leaseRecord.sessionID
        )

        // 2. Confirmed creation of a brand-new login.
        try await harness.passwordSaveHandoff.stageConfirmed(
            StagedPasswordSave(
                accountID: account.id,
                sessionID: "sess-new",
                state: .confirmed,
                targetCipherID: nil,
                title: "Brand New Site",
                serviceIdentifier: "brandnew.example",
                username: "alice@brandnew.example",
                password: "CreatedPassword!333"
            ),
            keyring: harness.keyring,
            lease: harness.autoFillLease,
            expectedSessionID: leaseRecord.sessionID
        )

        // 3. Aged unconfirmed draft (10 min old) -> promoted on drain so generated password isn't lost.
        try await harness.passwordSaveHandoff.stageDraftWriteOnly(
            StagedPasswordSave(
                accountID: account.id,
                sessionID: "sess-aged-draft",
                state: .draft,
                title: "Aged Draft Site",
                serviceIdentifier: "aged.example",
                username: "alice@aged.example",
                password: "AgedDraftPassword!444",
                createdAt: Date().addingTimeInterval(-600),
                updatedAt: Date().addingTimeInterval(-600)
            ),
            lease: harness.autoFillLease,
            expectedSessionID: leaseRecord.sessionID
        )

        // 4. Fresh unconfirmed draft (just now) -> NOT promoted yet so imminent confirmation can supersede it.
        try await harness.passwordSaveHandoff.stageDraftWriteOnly(
            StagedPasswordSave(
                accountID: account.id,
                sessionID: "sess-fresh-draft",
                state: .draft,
                title: "Fresh Draft Site",
                serviceIdentifier: "fresh.example",
                username: "alice@fresh.example",
                password: "FreshDraftPassword!555"
            ),
            lease: harness.autoFillLease,
            expectedSessionID: leaseRecord.sessionID
        )

        let drained = try await harness.container.drainPasskeyHandoffs(accountID: account.id)
        #expect(drained == 3)

        // Existing item updated + old password preserved in history.
        let updatedDetail = try await harness.container.cipherDetail(accountID: account.id, cipherID: existingSummary.id)
        #expect(updatedDetail.login?.password == "RotatedPassword!222")
        #expect(updatedDetail.passwordHistory.first?.password == "OldPassword!111")

        // Brand-new login & aged draft created; fresh draft still parked in queue.
        let snapshot = try await harness.container.vaultSnapshot(accountID: account.id, scope: .all)
        #expect(snapshot.summaries.contains { $0.name == "Brand New Site" })
        #expect(snapshot.summaries.contains { $0.name == "Aged Draft Site" })
        #expect(!snapshot.summaries.contains { $0.name == "Fresh Draft Site" })

        let remaining = try await harness.passwordSaveHandoff.pendingEntries(
            accountID: account.id,
            keyring: harness.keyring
        )
        #expect(remaining.confirmed.isEmpty)
        #expect(remaining.drafts.count == 1)
        #expect(remaining.drafts[0].sessionID == "sess-fresh-draft")
    }
}
