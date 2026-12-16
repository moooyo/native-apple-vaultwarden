import Foundation
import Testing
import VaultPrimitives
import VaultStorage
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillDisplayIndex (Sealed SQLite Display Index)")
struct AutoFillDisplayIndexTests {
    @Test("Publishes AES-256-GCM sealed display_index rows + keyed HMAC lookup tokens with zero plaintext secrets on disk")
    func sealedDisplayIndexRoundTripAndTamperRejection() async throws {
        let dir = try TempTestDirectory.make(prefix: "DisplayIndex-RoundTrip")
        defer { TempTestDirectory.remove(dir) }

        let store = try VaultSQLiteStore(rootDirectory: dir)
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let keyring = VaultKeyring()
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)

        let credID = Data("cred-id-display-index-01".utf8)
        let pkKey = try CredentialKey.generate(algorithm: .es256)
        let pk = PlaintextPasskey(
            credentialID: Base64URL.encode(credID),
            keyType: "public-key",
            keyAlgorithm: "ECDSA",
            keyCurve: "P-256",
            keyValue: Base64URL.encode(pkKey.pkcs8Representation),
            rpID: "github.com",
            rpName: "GitHub",
            userHandle: Base64URL.encode(Data("uh-1".utf8)),
            userName: "octocat",
            counter: "0",
            discoverable: "true"
        )
        let plaintext = PlaintextCipher(
            id: "c-gh",
            type: .login,
            name: "GitHub Personal",
            login: PlaintextLogin(
                username: "octocat",
                password: "SuperSecretPassword!99",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [
                    PlaintextUri(uri: "https://gist.github.com/login", match: .domain),
                    PlaintextUri(uri: "^https://.*\\.internal\\.home$", match: .regex),
                ],
                passkeys: [pk]
            )
        )
        let encrypted = try await keyring.encryptCipher(accountID: "acct-1", plaintext: plaintext)
        let response = CipherResponse(
            id: "c-gh",
            type: .login,
            name: encrypted.encName,
            notes: encrypted.encNotes,
            login: encrypted.payload.login,
            key: encrypted.encCipherKey,
            revisionDate: Date()
        )

        try await store.upsertCipher(response, accountID: "acct-1")
        try await AutoFillDisplayIndex.publishAll(
            accountID: "acct-1",
            ciphers: [response],
            store: store,
            keyring: keyring
        )

        // Verify O(1) HMAC token lookups across baseDomain, host, rpID, credentialID, and specialURIRule
        let keys = try await AutoFillDisplayIndex.deriveKeys(accountID: "acct-1", keyring: keyring)
        let byBase = try await store.lookupDisplayIndexRows(
            accountID: "acct-1",
            tokenKind: .baseDomain,
            tokenHash: AutoFillDisplayIndex.tokenHash(kind: .baseDomain, string: "github.com", keys: keys)
        )
        let byHost = try await store.lookupDisplayIndexRows(
            accountID: "acct-1",
            tokenKind: .host,
            tokenHash: AutoFillDisplayIndex.tokenHash(kind: .host, string: "gist.github.com", keys: keys)
        )
        let byRP = try await store.lookupDisplayIndexRows(
            accountID: "acct-1",
            tokenKind: .rpID,
            tokenHash: AutoFillDisplayIndex.tokenHash(kind: .rpID, string: "github.com", keys: keys)
        )
        let byCred = try await store.lookupDisplayIndexRows(
            accountID: "acct-1",
            tokenKind: .credentialID,
            tokenHash: AutoFillDisplayIndex.tokenHash(kind: .credentialID, value: credID, keys: keys)
        )
        let bySpecial = try await store.lookupDisplayIndexRows(
            accountID: "acct-1",
            tokenKind: .specialURIRule,
            tokenHash: AutoFillDisplayIndex.specialURIRuleTokenHash(keys: keys)
        )

        #expect(byBase.map(\.cipherID) == ["c-gh"])
        #expect(byHost.map(\.cipherID) == ["c-gh"])
        #expect(byRP.map(\.cipherID) == ["c-gh"])
        #expect(byCred.map(\.cipherID) == ["c-gh"])
        #expect(bySpecial.map(\.cipherID) == ["c-gh"])

        let opened = try #require(AutoFillDisplayIndex.open(row: byBase[0], accountID: "acct-1", keys: keys))
        #expect(opened.title == "GitHub Personal")
        #expect(opened.username == "octocat")
        #expect(opened.hasPassword == true)
        #expect(opened.hasTOTP == true)
        #expect(opened.passkeys.count == 1)

        // Tampered blob or mismatched account AAD fails closed (returns nil)
        var tamperedBlob = byBase[0].encIndexBlob
        tamperedBlob[tamperedBlob.count - 1] ^= 0xFF
        let tamperedRow = SealedDisplayIndexRow(cipherID: "c-gh", kindFlags: byBase[0].kindFlags, encIndexBlob: tamperedBlob)
        #expect(AutoFillDisplayIndex.open(row: tamperedRow, accountID: "acct-1", keys: keys) == nil)
        #expect(AutoFillDisplayIndex.open(row: byBase[0], accountID: "acct-other", keys: keys) == nil)

        // Close SQLite and verify raw file bytes contain ZERO plaintext secrets or titles
        await store.closeConnection()
        let rawDB = try Data(contentsOf: dir.appendingPathComponent("openvault.sqlite3"))
        #expect(rawDB.range(of: Data("SuperSecretPassword!99".utf8)) == nil)
        #expect(rawDB.range(of: Data("JBSWY3DPEHPK3PXP".utf8)) == nil)
        #expect(rawDB.range(of: Data("GitHub Personal".utf8)) == nil)
    }
}
