import Foundation
import Fido2
import VaultModels
import VaultReader
import VaultStore
import AppShared

/// The manual picker reads only bounded display metadata, prioritizes exact service
/// matches, separates password/OTP/passkey kinds, and never crosses the active account.
func checkCredentialCandidates(_ r: inout TestRunner) async {
    let (store, dir): (VaultStore, URL)
    do { (store, dir) = try await Fixtures.freshStore() }
    catch { r.expectTrue(false, "candidates freshStore threw: \(error)"); return }
    defer { Fixtures.cleanup(dir) }

    let otherAccount = "user-2"
    do {
        try await store.upsertAccounts([
            AccountRow(id: otherAccount, email: "other@example.test")
        ])
        let noUsernameBlob = Fixtures.loginBlobJSON(
            username: nil,
            password: "secret-without-user",
            uris: ["https://nouser.example"]
        )
        let noUsername = CipherRow(
            id: "no-user",
            accountID: Fixtures.accountID,
            type: CipherType.login.rawValue,
            revisionDate: Fixtures.iso(Date()),
            creationDate: Fixtures.iso(Date()),
            encName: Fixtures.enc("No Username"),
            encBlob: noUsernameBlob
        )
        let oversizedBase = Fixtures.loginRow(
            id: "oversized",
            name: "Oversized",
            username: "huge",
            password: "secret",
            uris: ["https://login.example/path"]
        )
        let oversized = CipherRow(
            id: oversizedBase.id,
            accountID: oversizedBase.accountID,
            type: oversizedBase.type,
            revisionDate: oversizedBase.revisionDate,
            creationDate: oversizedBase.creationDate,
            encName: oversizedBase.encName,
            encBlob: (oversizedBase.encBlob ?? "") + String(repeating: " ", count: 150_000)
        )
        let deleted = CipherRow(
            id: "deleted-login",
            accountID: Fixtures.accountID,
            type: CipherType.login.rawValue,
            revisionDate: Fixtures.iso(Date()),
            creationDate: Fixtures.iso(Date()),
            deletedDate: Fixtures.iso(Date()),
            encName: Fixtures.enc("Deleted Login"),
            encBlob: Fixtures.loginBlobJSON(
                username: "deleted-user",
                password: "deleted-secret",
                uris: ["https://login.example/path"]
            )
        )
        try await store.upsertCiphers([
            Fixtures.loginRow(
                id: "fallback", name: "Fallback", username: "bob",
                password: "fallback-secret", uris: ["https://other.example"]
            ),
            Fixtures.loginRow(
                id: "matching", name: "Matching", username: "alice",
                password: "matching-secret",
                totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                uris: ["https://login.example/path"]
            ),
            noUsername,
            oversized,
            deleted,
            // The same server UUID under another account must not overwrite or appear
            // in the active account's picker.
            Fixtures.loginRow(
                id: "matching", accountID: otherAccount, name: "Foreign Clone",
                username: "mallory", password: "foreign-secret",
                uris: ["https://login.example/path"]
            ),
            Fixtures.passkeyRow(
                id: "passkey-row",
                name: "Passkeys",
                credentials: [
                    Fixtures.PasskeyRecord(
                        credentialIDValue: "b64.\(Fixtures.base64URL(Data([1, 2, 3])))",
                        rpId: "Login.Example",
                        userName: "passkey-user",
                        userHandle: Data([4, 5, 6]),
                        pkcs8: CredentialKey().exportPKCS8()
                    ),
                    Fixtures.PasskeyRecord(
                        credentialIDValue: "b64.\(Fixtures.base64URL(Data([7, 8, 9])))",
                        rpId: "other-rp.example",
                        userName: "other-user",
                        userHandle: Data([10, 11]),
                        pkcs8: CredentialKey().exportPKCS8()
                    ),
                ]
            ),
        ])
    } catch {
        r.expectTrue(false, "candidates seed threw: \(error)")
        return
    }

    let reader = VaultReader(
        store: store,
        keyVault: await Fixtures.unlockedVault(),
        keychain: makeFakeKeychain()
    )

    do {
        let systemRecord = CredentialRecordIdentifier.encode(
            accountID: Fixtures.accountID,
            cipherID: "matching",
            kind: .password,
            serviceIdentifier: "https://login.example",
            user: "alice"
        )
        r.expect(try await reader.cipherID(
            forRecordIdentifier: systemRecord,
            kind: .password,
            serviceIdentifier: "https://login.example",
            user: "alice"
        ),
                 "matching", "candidates: owning system identity decodes")

        let systemPassword = try await reader.passwordCredential(
            forRecordIdentifier: systemRecord,
            serviceIdentifier: "https://login.example",
            user: "alice"
        )
        r.expect(systemPassword.user, "alice",
                 "candidates: v3 password identity keeps validated row user")
        r.expect(systemPassword.password, "matching-secret",
                 "candidates: v3 password identity vends validated row secret")
        r.expect(systemPassword.oneTimeCode, nil,
                 "candidates: password fulfillment does not include a code by default")
        let optedIn = try await reader.passwordCredential(
            forRecordIdentifier: systemRecord,
            serviceIdentifier: "https://login.example",
            user: "alice", includingOneTimeCode: true
        )
        r.expect(optedIn.oneTimeCode?.count, 6,
                 "candidates: opt-in code comes from the validated password row")

        let otpRecord = CredentialRecordIdentifier.encode(
            accountID: Fixtures.accountID,
            cipherID: "matching",
            kind: .oneTimeCode,
            serviceIdentifier: "https://login.example",
            user: "alice"
        )
        r.expect(try await reader.oneTimeCode(
            forRecordIdentifier: otpRecord,
            serviceIdentifier: "https://login.example",
            user: "alice",
            at: Date(timeIntervalSince1970: 59)
        ), "287082", "candidates: v3 OTP identity vends validated row code")

        let passkeyRecord = CredentialRecordIdentifier.encode(
            accountID: Fixtures.accountID,
            cipherID: "passkey-row",
            kind: .passkey,
            serviceIdentifier: "Login.Example",
            user: "passkey-user"
        )
        let passkeyAssertion = try await reader.passkeyAssertion(
            forRecordIdentifier: passkeyRecord,
            serviceIdentifier: "Login.Example",
            user: "passkey-user",
            credentialID: Data([1, 2, 3]),
            userHandle: Data([4, 5, 6]),
            clientDataHash: Data(repeating: 0xA5, count: 32),
            userVerified: true
        )
        r.expectTrue(passkeyAssertion.authenticatorData.count >= 37,
                     "candidates: v3 passkey identity vends exact credential")
        await r.expectThrowsErrorAsync(
            VaultReaderError.noPasskey,
            "candidates: v3 passkey identity rejects stale user handle"
        ) {
            _ = try await reader.passkeyAssertion(
                forRecordIdentifier: passkeyRecord,
                serviceIdentifier: "Login.Example",
                user: "passkey-user",
                credentialID: Data([1, 2, 3]),
                userHandle: Data([9, 9, 9]),
                clientDataHash: Data(repeating: 0xA5, count: 32),
                userVerified: true
            )
        }
        await r.expectThrowsErrorAsync(
            VaultReaderError.notFound,
            "candidates: cloned-account system identity is rejected"
        ) {
            _ = try await reader.cipherID(forRecordIdentifier:
                CredentialRecordIdentifier.encode(
                    accountID: otherAccount,
                    cipherID: "matching",
                    kind: .password,
                    serviceIdentifier: "https://login.example",
                    user: "mallory"
                ),
                kind: .password,
                serviceIdentifier: "https://login.example",
                user: "mallory"
            )
        }
        await r.expectThrowsErrorAsync(
            VaultReaderError.notFound,
            "candidates: legacy raw record identifier is rejected"
        ) {
            _ = try await reader.cipherID(
                forRecordIdentifier: "matching",
                kind: .password,
                serviceIdentifier: "https://login.example",
                user: "alice"
            )
        }
        await r.expectThrowsErrorAsync(
            VaultReaderError.notFound,
            "candidates: stale service identity cannot vend current secret"
        ) {
            _ = try await reader.cipherID(
                forRecordIdentifier: CredentialRecordIdentifier.encode(
                    accountID: Fixtures.accountID,
                    cipherID: "matching",
                    kind: .password,
                    serviceIdentifier: "https://old.example",
                    user: "alice"
                ),
                kind: .password,
                serviceIdentifier: "https://old.example",
                user: "alice"
            )
        }
        await r.expectThrowsErrorAsync(
            VaultReaderError.notFound,
            "candidates: stale displayed user cannot vend another user's secret"
        ) {
            _ = try await reader.cipherID(
                forRecordIdentifier: CredentialRecordIdentifier.encode(
                    accountID: Fixtures.accountID,
                    cipherID: "matching",
                    kind: .password,
                    serviceIdentifier: "https://login.example",
                    user: "bob"
                ),
                kind: .password,
                serviceIdentifier: "https://login.example",
                user: "bob"
            )
        }
        await r.expectThrowsErrorAsync(
            VaultReaderError.notFound,
            "candidates: deleted system identity cannot vend its old secret"
        ) {
            _ = try await reader.passwordCredential(
                forRecordIdentifier: CredentialRecordIdentifier.encode(
                    accountID: Fixtures.accountID,
                    cipherID: "deleted-login",
                    kind: .password,
                    serviceIdentifier: "https://login.example",
                    user: "deleted-user"
                ),
                serviceIdentifier: "https://login.example",
                user: "deleted-user"
            )
        }

        let passwords = try await reader.credentialCandidates(
            kind: .password,
            serviceIdentifiers: ["login.example"],
            limit: 10
        )
        r.expect(passwords.first?.recordID, "matching",
                 "candidates: exact host match is ordered first")
        r.expectTrue(passwords.allSatisfy { $0.recentUseRank == nil },
                     "candidates: suggestions without a completed fill have no usage badge")
        try await store.recordUse(of: "matching", accountID: Fixtures.accountID, context: "password|login.example")
        let ranked = try await reader.credentialCandidates(kind: .password, serviceIdentifiers: ["login.example"])
        r.expect(ranked.filter { $0.recentUseRank == 0 }.map(\.recordID), ["matching"],
                 "candidates: only the used credential and host have a usage rank")
        r.expect(passwords.first?.name, "Matching",
                 "candidates: cloned foreign UUID cannot overwrite active row")
        r.expectTrue(!passwords.contains { $0.name == "Foreign Clone" },
                     "candidates: foreign account metadata is excluded")
        r.expectTrue(!passwords.contains { $0.name == "Oversized" },
                     "candidates: oversized encrypted blob is excluded before materialization")
        r.expectTrue(!passwords.contains { $0.recordID == "deleted-login" },
                     "candidates: deleted row is excluded from manual AutoFill")
        r.expect(passwords.first { $0.recordID == "no-user" }?.user, "",
                 "candidates: password-only entry without username remains selectable")
        let search = try await reader.credentialCandidates(
            kind: .password, serviceIdentifiers: ["login.example"], searchText: "BoB", limit: 1
        )
        r.expect(search.map(\.recordID), ["fallback"],
                 "candidates: manual search filters metadata before applying its limit")
        if let fallback = search.first {
            let filled = try await reader.passwordCredential(for: fallback, includingOneTimeCode: true)
            r.expect(filled.oneTimeCode, nil, "candidates: opt-in never copies a different login's code")
        }
        let privateURL = CredentialCandidate(
            kind: .password, name: "Workspace", user: "alex", recordID: "record",
            serviceIdentifier: "https://hidden:private@LOGIN.EXAMPLE./sensitive?token=private#fragment"
        )
        r.expect(privateURL.displayHost, "login.example", "candidates: display only the normalized host")
        r.expectTrue(privateURL.matchesSearch("LOGIN.EXAMPLE"), "candidates: hostname is searchable")
        for secret in ["hidden", "private", "sensitive", "token", "fragment"] {
            r.expectTrue(!privateURL.matchesSearch(secret), "candidates: URL private components are not searchable")
        }
        r.expect(try await reader.credentialCandidates(
            kind: .password,
            serviceIdentifiers: [],
            limit: 1
        ).count, 1, "candidates: caller limit is enforced")

        let otp = try await reader.credentialCandidates(
            kind: .oneTimeCode,
            serviceIdentifiers: ["https://login.example"]
        )
        r.expect(otp.map(\.recordID), ["matching"],
                 "candidates: OTP kind returns only logins with a seed")
        r.expect(otp.first?.recentUseRank, nil, "candidates: password history is not shared with one-time codes")

        let passkeys = try await reader.credentialCandidates(
            kind: .passkey,
            relyingPartyIdentifier: "login.example"
        )
        r.expect(passkeys.count, 1,
                 "candidates: passkey RP filter is strict")
        r.expect(passkeys.first?.credentialID, Data([1, 2, 3]),
                 "candidates: passkey credential id is decoded")
        r.expect(passkeys.first?.userHandle, Data([4, 5, 6]),
                 "candidates: passkey user handle is decoded")
        let disallowed = try await reader.credentialCandidates(
            kind: .passkey, relyingPartyIdentifier: "login.example",
            allowedCredentialIDs: [Data([7, 8, 9])], searchText: "Passkeys"
        )
        r.expectTrue(disallowed.isEmpty, "candidates: manual search preserves RP and credential allowlist")

        // The assertion lookup uses the same normalized RP comparison as the picker;
        // capitalization in stored legacy metadata cannot make a displayed row fail.
        _ = try await reader.passkeyAssertion(
            recordID: "passkey-row",
            rpId: "login.example",
            credentialID: Data([1, 2, 3]),
            clientDataHash: Data(repeating: 0xA5, count: 32),
            userVerified: true
        )

        // System-registered identities published past the 16-entry manual-picker scan cap
        // must still validate and fulfill cleanly on single-row lookup.
        let manyURIs = (1...17).map { "https://site\($0).example/login" }
        let manyPasskeys = (1...17).map { index in
            Fixtures.PasskeyRecord(
                credentialIDValue: "b64.\(Fixtures.base64URL(Data([UInt8(index), 0x42])))",
                rpId: "rp\(index).example",
                userName: "user-\(index)",
                userHandle: Data([0x99, UInt8(index)]),
                pkcs8: CredentialKey().exportPKCS8()
            )
        }
        try await store.upsertCiphers([
            Fixtures.loginRow(
                id: "many-uris",
                name: "Enterprise SSO",
                username: "sso-user",
                password: "sso-password",
                totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                uris: manyURIs
            ),
            Fixtures.passkeyRow(
                id: "many-passkeys",
                name: "Many Passkeys",
                credentials: manyPasskeys
            ),
        ])
        let seventeenthPasswordRecord = CredentialRecordIdentifier.encode(
            accountID: Fixtures.accountID,
            cipherID: "many-uris",
            kind: .password,
            serviceIdentifier: "https://site17.example",
            user: "sso-user"
        )
        let seventeenthPassword = try await reader.passwordCredential(
            forRecordIdentifier: seventeenthPasswordRecord,
            serviceIdentifier: "https://site17.example",
            user: "sso-user"
        )
        r.expect(seventeenthPassword.password, "sso-password",
                 "system identity: fulfills 17th published URI for password")
        let seventeenthOTPRecord = CredentialRecordIdentifier.encode(
            accountID: Fixtures.accountID,
            cipherID: "many-uris",
            kind: .oneTimeCode,
            serviceIdentifier: "https://site17.example",
            user: "sso-user"
        )
        let seventeenthOTP = try await reader.oneTimeCode(
            forRecordIdentifier: seventeenthOTPRecord,
            serviceIdentifier: "https://site17.example",
            user: "sso-user"
        )
        r.expect(seventeenthOTP.count, 6,
                 "system identity: fulfills 17th published URI for one-time code")
        let seventeenthPasskeyRecord = CredentialRecordIdentifier.encode(
            accountID: Fixtures.accountID,
            cipherID: "many-passkeys",
            kind: .passkey,
            serviceIdentifier: "rp17.example",
            user: "user-17"
        )
        let seventeenthPasskey = try await reader.passkeyAssertion(
            forRecordIdentifier: seventeenthPasskeyRecord,
            serviceIdentifier: "rp17.example",
            user: "user-17",
            credentialID: Data([17, 0x42]),
            userHandle: Data([0x99, 17]),
            clientDataHash: Data(repeating: 0x5A, count: 32),
            userVerified: true
        )
        r.expectTrue(seventeenthPasskey.authenticatorData.count >= 37,
                     "system identity: fulfills 17th published passkey")

        // Multiple passkeys on the same RP must bind RP, username, credential ID, and
        // user handle to the exact same credential entry.
        try await store.upsertCiphers([
            Fixtures.passkeyRow(
                id: "same-rp-multi-passkey",
                name: "Shared RP Passkeys",
                credentials: [
                    Fixtures.PasskeyRecord(
                        credentialIDValue: "b64.\(Fixtures.base64URL(Data([0xAA, 0x01])))",
                        rpId: "shared-rp.example",
                        userName: "alice",
                        userHandle: Data([0x11, 0x01]),
                        pkcs8: CredentialKey().exportPKCS8()
                    ),
                    Fixtures.PasskeyRecord(
                        credentialIDValue: "b64.\(Fixtures.base64URL(Data([0xBB, 0x02])))",
                        rpId: "shared-rp.example",
                        userName: "bob",
                        userHandle: Data([0x22, 0x02]),
                        pkcs8: CredentialKey().exportPKCS8()
                    ),
                ]
            ),
        ])
        let mismatchedUserRecord = CredentialRecordIdentifier.encode(
            accountID: Fixtures.accountID,
            cipherID: "same-rp-multi-passkey",
            kind: .passkey,
            serviceIdentifier: "shared-rp.example",
            user: "alice"
        )
        await r.expectThrowsErrorAsync(
            VaultReaderError.notFound,
            "system passkey: cannot pair one credential's username with another credential's ID on the same RP"
        ) {
            _ = try await reader.passkeyAssertion(
                forRecordIdentifier: mismatchedUserRecord,
                serviceIdentifier: "shared-rp.example",
                user: "alice",
                credentialID: Data([0xBB, 0x02]),
                userHandle: Data([0x22, 0x02]),
                clientDataHash: Data(repeating: 0x33, count: 32),
                userVerified: true
            )
        }
    } catch {
        r.expectTrue(false, "credentialCandidates flow threw: \(error)")
    }

    let lockedReader = VaultReader(
        store: store,
        keyVault: Fixtures.lockedVault(),
        keychain: makeFakeKeychain()
    )
    await r.expectThrowsErrorAsync(
        VaultReaderError.locked,
        "candidates: locked vault fails before metadata scan"
    ) {
        _ = try await lockedReader.credentialCandidates(kind: .password)
    }
}
