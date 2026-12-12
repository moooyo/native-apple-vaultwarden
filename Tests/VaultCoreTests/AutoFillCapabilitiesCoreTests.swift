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
}
