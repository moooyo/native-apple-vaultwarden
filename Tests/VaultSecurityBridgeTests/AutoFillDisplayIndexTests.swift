import Foundation
import Testing
import VaultPrimitives
import VaultStorage
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillDisplayIndex (Sealed SQLite Display Index)")
struct AutoFillDisplayIndexTests {
    @Test("Publishes AES-256-GCM sealed display_index rows with zero plaintext secrets on disk and rejects tamper")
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
            body: .login(PlaintextLogin(
                username: "octocat",
                password: "SuperSecretPassword!99",
                totp: "JBSWY3DPEHPK3PXP",
                uris: [
                    PlaintextUri(uri: "https://gist.github.com/login", match: .domain),
                    PlaintextUri(uri: "^https://.*\\.internal\\.home$", match: .regex),
                ],
                passkeys: [pk]
            )),
            name: "GitHub Personal"
        )
        let request = try await keyring.encryptCipher(accountID: "acct-1", plaintext: plaintext)
        let response = CipherResponse(
            id: "c-gh",
            request: request,
            revision: RevisionTimestamp(date: Date())
        )

        try await store.upsertCipher(response, accountID: "acct-1")
        try await AutoFillDisplayIndex.publishAll(
            accountID: "acct-1",
            ciphers: [response],
            store: store,
            keyring: keyring
        )

        let keys = try await AutoFillDisplayIndex.deriveKeys(accountID: "acct-1", keyring: keyring)
        let rows = try await store.allDisplayIndexRows(
            accountID: "acct-1",
            requiredKindMask: AutoFillDisplayKindFlags.passkey
        )
        #expect(rows.map(\.cipherID) == ["c-gh"])

        let opened = try #require(AutoFillDisplayIndex.open(row: rows[0], accountID: "acct-1", keys: keys))
        #expect(opened.title == "GitHub Personal")
        #expect(opened.username == "octocat")
        #expect(opened.hasPassword == true)
        #expect(opened.hasTOTP == true)
        #expect(opened.passkeys.count == 1)

        // Tampered blob or mismatched account AAD fails closed (returns nil)
        var tamperedBlob = rows[0].encIndexBlob
        tamperedBlob[tamperedBlob.count - 1] ^= 0xFF
        let tamperedRow = SealedDisplayIndexRow(cipherID: "c-gh", kindFlags: rows[0].kindFlags, encIndexBlob: tamperedBlob)
        #expect(AutoFillDisplayIndex.open(row: tamperedRow, accountID: "acct-1", keys: keys) == nil)
        #expect(AutoFillDisplayIndex.open(row: rows[0], accountID: "acct-other", keys: keys) == nil)

        // Close SQLite and verify raw file bytes contain ZERO plaintext secrets or titles
        await store.closeConnection()
        let rawDB = try Data(contentsOf: dir.appendingPathComponent("openvault.sqlite3"))
        #expect(rawDB.range(of: Data("SuperSecretPassword!99".utf8)) == nil)
        #expect(rawDB.range(of: Data("JBSWY3DPEHPK3PXP".utf8)) == nil)
        #expect(rawDB.range(of: Data("GitHub Personal".utf8)) == nil)
    }
}
