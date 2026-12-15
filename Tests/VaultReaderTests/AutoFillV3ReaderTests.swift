import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("Architecture v4 Phase 3 — VaultReader Equivalent Domains, Multi-Account Unlock & Inbox Cache")
struct AutoFillV3ReaderTests {
    @Test("Equivalent domains from .ovsnap v3 match passwords across apple.com <-> icloud.com while keeping passkeys strict RP ID")
    func equivalentDomainsEndToEndThroughSnapshotAndVaultReader() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        try await fixture.snapshotBuilder.setEquivalentDomains([
            ["apple.com", "icloud.com"],
        ])

        let credID = Data(repeating: 0xAB, count: 16)
        let reg = try Fido2Authenticator.register(
            RegistrationRequest(
                rpId: "apple.com",
                clientDataHash: Data(repeating: 0x11, count: 32),
                credentialId: credID,
                algorithm: .es256,
                userVerified: true,
                backupEligible: true,
                backupState: true,
                signCount: 0
            )
        )
        let passkey = PlaintextPasskey(
            credentialID: Base64URL.encode(credID),
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: Base64URL.encode(reg.credentialKey.pkcs8Representation),
            rpID: "apple.com",
            rpName: "Apple",
            userHandle: Data("uh-apple".utf8).base64EncodedString(),
            userName: "alice@icloud.com",
            discoverable: "true"
        )

        try await fixture.insertLogin(
            id: "cipher-apple",
            name: "Apple ID",
            username: "alice@icloud.com",
            password: "AppleSecretPassword!1",
            uris: [PlaintextUri(uri: "https://apple.com/signin", match: .domain)],
            passkeys: [passkey]
        )

        _ = try await fixture.publishLease(mode: .independentBiometric)
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Equivalent domain test")

        // Password discovery on icloud.com finds apple.com login via equivalentDomains metadata.
        let icloudPasswords = try await fixture.reader.candidates(forDomain: "icloud.com", kind: .password)
        #expect(icloudPasswords.count == 1)
        #expect(icloudPasswords[0].cipherID == "cipher-apple")

        // Passkey discovery on icloud.com MUST NOT return apple.com's passkey (WebAuthn strict rpId).
        let icloudPasskeys = try await fixture.reader.candidates(forDomain: "icloud.com", kind: .passkey)
        #expect(icloudPasskeys.isEmpty)

        // Passkey discovery on apple.com still finds it.
        let applePasskeys = try await fixture.reader.candidates(forDomain: "apple.com", kind: .passkey)
        #expect(applePasskeys.count == 1)
    }

    @Test("Target-account unlock serves Account A QuickType credential while Account B is the active account")
    func targetAccountUnlockWhileSecondaryIsActive() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-A")
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "cipher-a-1",
            name: "Work Login",
            username: "alice@work.example",
            password: "WorkPassword!1",
            uris: [PlaintextUri(uri: "https://work.example", match: .domain)]
        )

        // Provision a second account B in the same shared snapshot store & keychain and make B active.
        let userKeyB = try SymmetricCryptoKey.random()
        defer { userKeyB.erase() }
        try await fixture.keychain.enableBiometricUnlock(userKey: userKeyB, accountID: "acct-B")
        let builderB = try await SnapshotFixtureBuilder(
            accountID: "acct-B",
            userKey: userKeyB,
            snapshotStore: fixture.snapshotStore
        )
        try await builderB.republish()

        _ = try await fixture.publishLease(accountID: "acct-A", mode: .independentBiometric)
        _ = try await fixture.publishLease(accountID: "acct-B", mode: .independentBiometric)

        // Default active account is B, but QuickType recordIdentifier resolves to Account A.
        let recIDA = CredentialRecordIdentifier.encode(
            accountID: "acct-A",
            cipherID: "cipher-a-1",
            kind: .password,
            serviceIdentifier: "work.example",
            user: "alice@work.example"
        )
        let targetLease = await fixture.lease.resolveTargetLease(
            recordIdentifier: recIDA,
            kind: .password,
            serviceIdentifier: "work.example",
            user: "alice@work.example"
        )
        #expect(targetLease?.accountID == "acct-A")

        let unlockedID = try await fixture.reader.unlockWithBiometrics(
            reason: "Fill Work Login",
            targetAccountID: targetLease?.accountID
        )
        #expect(unlockedID == "acct-A")

        let filled = try await fixture.reader.fillPassword(
            recordIdentifier: recIDA,
            serviceIdentifier: "work.example",
            user: "alice@work.example"
        )
        #expect(filled.password == "WorkPassword!1")
    }
}
