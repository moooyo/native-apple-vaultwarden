import Foundation
import Testing
import VaultCore
import VaultCoreAPI
import VaultCrypto
import VaultFido2
import VaultKeyring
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
            draft: CipherCreateInput(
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

        let updatedRow = try #require(try await harness.database.cipher(id: createdSummary.id, accountID: account.id))
        let updatedRecord = CipherRecordInput(
            id: updatedRow.id,
            accountID: updatedRow.accountID,
            type: CipherType(rawValue: updatedRow.type) ?? .login,
            folderID: updatedRow.folderID,
            organizationID: updatedRow.organizationID,
            favorite: updatedRow.favorite,
            reprompt: updatedRow.reprompt,
            edit: updatedRow.edit,
            viewPassword: updatedRow.viewPassword,
            revisionDate: BitwardenJSON.parseISO8601Date(updatedRow.revisionDate) ?? Date(),
            encName: try EncString(parsing: try #require(updatedRow.encName)),
            encNotes: updatedRow.encNotes.flatMap { try? EncString(parsing: $0) },
            encBlob: updatedRow.encBlob,
            encCipherKey: updatedRow.encCipherKey.flatMap { try? EncString(parsing: $0) }
        )
        let detail = try await harness.keyring.decryptDetail(accountID: account.id, record: updatedRecord)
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
            draft: CipherCreateInput(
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

        // 1. Confirmed update of existing login -> should update password AND modified username and keep old password in passwordHistory.
        try await harness.passwordSaveHandoff.stageConfirmed(
            StagedPasswordSave(
                accountID: account.id,
                sessionID: "sess-update",
                state: .confirmed,
                targetCipherID: existingSummary.id,
                title: "Existing Service",
                serviceIdentifier: "existing.example",
                username: "alice-updated@existing.example",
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

        // Existing item updated (both password AND username) + old password preserved in history.
        let updatedDetail = try await harness.container.cipherDetail(accountID: account.id, cipherID: existingSummary.id)
        #expect(updatedDetail.login?.username == "alice-updated@existing.example")
        #expect(try await harness.container.revealSecret(accountID: account.id, cipherID: existingSummary.id, field: .password) == "RotatedPassword!222")
        #expect(try await harness.container.revealSecret(accountID: account.id, cipherID: existingSummary.id, field: .passwordHistory(index: 0)) == "OldPassword!111")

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

    @Test("Independent biometric AutoFill rejects local-only biometricEnvelope without shared Keychain key; passkey drain skips trashed target")
    func independentBiometricRequiresSharedKeychainAndPasskeyDrainSkipsTrashedTarget() async throws {
        // 1. Local profile uses SQLCipher `biometricEnvelope` (no shared Keychain biometric key) -> must reject independent mode.
        let localHarness = try VaultCoreTestHarness(runtimeProfile: .local)
        defer { localHarness.cleanup() }
        let localAccount = try localHarness.server.addAccount(
            email: "local-only@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let localOutcome = try await localHarness.container.signIn(
            LoginRequest(
                serverURL: localHarness.server.baseURLString,
                email: localAccount.email,
                password: localAccount.password
            )
        )
        guard case .authenticated(let localInfo) = localOutcome else {
            Issue.record("Expected authenticated local account")
            return
        }
        try await localHarness.container.enableBiometricUnlock(accountID: localInfo.id)
        await #expect(throws: VaultCoreError.biometricUnavailable) {
            try await localHarness.container.setAutoFillIndependentBiometric(true, accountID: localInfo.id)
        }

        // 2. Signed profile: if a conditional passkey's target cipher was trashed before drain,
        // drain must create a new active login rather than resurrecting the trashed row.
        let signedHarness = try VaultCoreTestHarness(runtimeProfile: .signed)
        defer { signedHarness.cleanup() }
        let signedAccount = try signedHarness.server.addAccount(
            email: "trashed-target@example.com",
            password: "CorrectHorseBatteryStaple!2026",
            kdfParameters: .pbkdf2(iterations: 5_000)
        )
        let signedOutcome = try await signedHarness.container.signIn(
            LoginRequest(
                serverURL: signedHarness.server.baseURLString,
                email: signedAccount.email,
                password: signedAccount.password
            )
        )
        guard case .authenticated(let signedInfo) = signedOutcome else {
            Issue.record("Expected authenticated signed account")
            return
        }

        let target = try await signedHarness.container.createCipher(
            accountID: signedInfo.id,
            draft: CipherCreateInput(
                type: .login,
                name: "Soon Trashed",
                login: PlaintextLogin(
                    username: "alice@trashed.example",
                    password: "pw",
                    uris: [PlaintextUri(uri: "https://trashed.example", match: .domain)]
                )
            )
        )
        try await signedHarness.container.trashCipher(accountID: signedInfo.id, cipherID: target.id)

        let condKey = try CredentialKey.generate(algorithm: .es256)
        let leaseRecord = try #require(try await signedHarness.autoFillLease.activeLease(expectedAccountID: signedInfo.id))
        try await signedHarness.passkeyHandoff.stageWriteOnly(
            StagedPasskeyRegistration(
                accountID: signedInfo.id,
                cipherID: target.id,
                rpId: "trashed.example",
                rpName: "Trashed Example",
                userName: "alice@trashed.example",
                userHandle: Data("uh-trashed".utf8),
                credentialID: Data("cred-trashed-fallback".utf8),
                algorithm: COSEAlgorithm.es256.rawValue,
                pkcs8PrivateKeyBase64URL: Base64URL.encode(condKey.pkcs8Representation)
            ),
            lease: signedHarness.autoFillLease,
            expectedSessionID: leaseRecord.sessionID
        )

        let drained = try await signedHarness.container.drainPasskeyHandoffs(accountID: signedInfo.id)
        #expect(drained == 1)

        // Original trashed row remains trashed; a new active login holds the passkey.
        let trashedSnap = try await signedHarness.container.vaultSnapshot(accountID: signedInfo.id, scope: .trashed)
        #expect(trashedSnap.summaries.contains { $0.id == target.id })

        let activeSnap = try await signedHarness.container.vaultSnapshot(accountID: signedInfo.id, scope: .active)
        #expect(activeSnap.summaries.contains { $0.id != target.id && $0.hasPasskey })
    }
}
