import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("Hybrid AutoFill — Equivalent Domains & Multi-Account Isolation")
struct AutoFillV3ReaderTests {
    @Test("Equivalent domains match passwords across apple.com <-> icloud.com while keeping passkeys strict RP ID")
    func equivalentDomainsEndToEndThroughSQLiteAndVaultReader() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        try await fixture.builder.setEquivalentDomains([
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

        _ = try await fixture.reader.unlockWithBiometrics(reason: "Equivalent domain test")

        let icloudPasswords = try await fixture.reader.candidates(forDomain: "icloud.com", kind: .password)
        #expect(icloudPasswords.count == 1)
        #expect(icloudPasswords[0].cipherID == "cipher-apple")

        let icloudPasskeys = try await fixture.reader.candidates(forDomain: "icloud.com", kind: .passkey)
        #expect(icloudPasskeys.isEmpty)

        let applePasskeys = try await fixture.reader.candidates(forDomain: "apple.com", kind: .passkey)
        #expect(applePasskeys.count == 1)
    }

    @Test("Active-account switch authorizes the newly active account and rejects the previous account's recordIdentifier")
    func activeAccountSwitchIsolatesCredentials() async throws {
        let fixture = try await VaultReaderTestFixture(accountID: "acct-A")
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "cipher-a-1",
            name: "Work Login",
            username: "alice@work.example",
            password: "WorkPassword!1",
            uris: [PlaintextUri(uri: "https://work.example", match: .domain)]
        )

        let recIDA = CredentialRecordIdentifier.encode(accountID: "acct-A", cipherID: "cipher-a-1", kind: .password)

        let unlockedID = try await fixture.reader.unlockWithBiometrics(reason: "Fill Work Login", targetAccountID: "acct-A")
        #expect(unlockedID == "acct-A")

        let filled = try await fixture.reader.fillPassword(
            recordIdentifier: recIDA,
            serviceIdentifier: "work.example",
            user: "alice@work.example"
        )
        #expect(filled.password == "WorkPassword!1")

        // Switching active account in SQLite to B authorizes B and rejects A's recordIdentifier.
        let userKeyB = try SymmetricCryptoKey.random()
        defer { userKeyB.erase() }
        try await fixture.keychain.enableBiometricUnlock(userKey: userKeyB, accountID: "acct-B")
        let builderB = try await SQLiteAutoFillFixtureBuilder(accountID: "acct-B", userKey: userKeyB, store: fixture.store)
        try await builderB.republish()

        let unlockedB = try await fixture.reader.unlockWithBiometrics(reason: "Unlock B")
        #expect(unlockedB == "acct-B")

        await #expect(throws: VaultReaderError.invalidRecordIdentifier) {
            _ = try await fixture.reader.fillPassword(
                recordIdentifier: recIDA,
                serviceIdentifier: "work.example",
                user: "alice@work.example"
            )
        }
    }
}
