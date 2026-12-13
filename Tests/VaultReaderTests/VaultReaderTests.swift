import CryptoKit
import Foundation
import Testing
import VaultCrypto
import VaultFido2
import VaultGenerators
import VaultKeyring
import VaultProtocol
import VaultReader
import VaultSecurityBridge
import VaultStorage

@Suite("VaultReader L1 AutoFill Facade Tests")
struct VaultReaderTests {
    // MARK: - 1. Unlock, Lock, & Lease Revocation

    @Test("Unlock validates lease, unwraps via biometrics, and lease revocation blocks fill immediately")
    func unlockAndLeaseRevocationBlocksImmediately() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "cipher-1",
            name: "Example",
            username: "alice",
            password: "super-secret-password",
            uris: [PlaintextUri(uri: "https://example.com/login")]
        )

        // Calling before unlock fails with .locked.
        await #expect(throws: VaultReaderError.locked) {
            _ = try await fixture.reader.candidates(forDomain: "example.com")
        }

        // Calling unlock without an active lease fails with .leaseRevoked.
        await #expect(throws: VaultReaderError.leaseRevoked) {
            _ = try await fixture.reader.unlockWithBiometrics(reason: "AutoFill test")
        }

        // Publish lease and unlock.
        _ = try await fixture.publishLease(mode: .activeAppSession, lifetime: 300)
        let unlockedAccount = try await fixture.reader.unlockWithBiometrics(reason: "AutoFill test")
        #expect(unlockedAccount == fixture.accountID)
        #expect(await fixture.reader.isUnlocked == true)
        #expect(await fixture.readerDB.mode == .readOnly)

        // Fill works while lease is valid.
        let filled = try await fixture.reader.fillPassword(cipherID: "cipher-1")
        #expect(filled.username == "alice")
        #expect(filled.password == "super-secret-password")

        // Revoking the lease immediately blocks the very next operation and wipes the keyring.
        try await fixture.lease.revoke()
        await #expect(throws: VaultReaderError.leaseRevoked) {
            _ = try await fixture.reader.fillPassword(cipherID: "cipher-1")
        }
        #expect(await fixture.reader.isUnlocked == false)
        #expect(await fixture.keyring.isUnlocked(accountID: fixture.accountID) == false)

        // Re-publishing and expiring via monotonic clock also immediately revokes access.
        _ = try await fixture.publishLease(mode: .activeAppSession, lifetime: 60)
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Re-unlock")
        fixture.clock.advance(by: 61)
        await #expect(throws: VaultReaderError.leaseRevoked) {
            _ = try await fixture.reader.candidates(forDomain: "example.com")
        }
        #expect(await fixture.keyring.isUnlocked(accountID: fixture.accountID) == false)
    }

    @Test("Cross-process lease revocation or account switch during biometric prompt fails closed")
    func leaseRevokedDuringBiometricPromptFailsClosed() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        _ = try await fixture.publishLease(mode: .independentBiometric)

        // Simulate main app switching accounts / revoking lease while user is viewing Touch ID / Face ID.
        let lease = fixture.lease
        fixture.seStore.setNextUnwrapHook {
            _ = try? await lease.publish(accountID: "acct-other-2", mode: .independentBiometric)
        }

        await #expect(throws: VaultReaderError.leaseRevoked) {
            _ = try await fixture.reader.unlockWithBiometrics(reason: "AutoFill unlock")
        }
        #expect(await fixture.reader.isUnlocked == false)
        #expect(await fixture.keyring.isUnlocked(accountID: fixture.accountID) == false)
    }

    @Test("Explicit lock wipes keyring immediately and blocks subsequent operations")
    func explicitLockWipesKeyring() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Unlock")
        #expect(await fixture.keyring.isUnlocked(accountID: fixture.accountID) == true)

        await fixture.reader.lock()
        #expect(await fixture.reader.isUnlocked == false)
        #expect(await fixture.keyring.isUnlocked(accountID: fixture.accountID) == false)

        await #expect(throws: VaultReaderError.locked) {
            _ = try await fixture.reader.candidates(forDomain: "example.com")
        }
    }

    // MARK: - 2. O(1) Blind-Indexed Discovery Over 1,500+ Synthetic Logins

    @Test("O(1) blind-indexed discovery finds item #1,499 in a 1,500-login vault (zero 200-item cap)")
    func blindIndexedDiscoveryOver1500Logins() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let totalCount = 1_500
        let blindKey = try BlindIndexKey(derivingFrom: fixture.userKey)
        defer { blindKey.erase() }

        let baseDate = Date(timeIntervalSince1970: 1_750_000_000)
        var cipherRows: [CipherRow] = []
        var blindEntriesByCipher: [(String, [BlindIndexEntry])] = []
        cipherRows.reserveCapacity(totalCount)
        blindEntriesByCipher.reserveCapacity(totalCount)

        // Pre-encrypt shared static secret once for fast test fixture setup.
        let sharedPassword = try SymmetricCrypto.encrypt("pw-synthetic-123", using: fixture.userKey)

        for index in 0..<totalCount {
            let cipherID = String(format: "login-%04d", index)
            let domain = index == 1_499 ? "needle.target-1499.example.org" : "site-\(index).bulk-vault.test"
            let title = index == 1_499 ? "Needle Target 1499" : "Bulk Site \(index)"
            let username = "user-\(index)@example.com"

            let encName = try SymmetricCrypto.encrypt(title, using: fixture.userKey)
            let encUser = try SymmetricCrypto.encrypt(username, using: fixture.userKey)
            let encURI = try SymmetricCrypto.encrypt("https://\(domain)/signin", using: fixture.userKey)

            let payload = CipherPayload(
                login: LoginModel(
                    username: encUser,
                    password: sharedPassword,
                    uris: [LoginUriModel(uri: encURI, match: .domain)]
                )
            )
            // Make item #1,499 the OLDEST revisionDate so naive top-200 queries would always miss it.
            let revDate = baseDate.addingTimeInterval(TimeInterval(totalCount - index))
            let row = CipherRow(
                id: cipherID,
                accountID: fixture.accountID,
                type: CipherType.login.rawValue,
                revisionDate: BitwardenJSON.formatISO8601Date(revDate),
                creationDate: BitwardenJSON.formatISO8601Date(revDate),
                encName: encName.stringValue,
                encBlob: try payload.encodedJSON()
            )
            cipherRows.append(row)

            let norm = try #require(BlindIndex.normalizeDomain(domain))
            blindEntriesByCipher.append((
                cipherID,
                [
                    BlindIndexEntry(
                        scope: .domain,
                        tokenHash: blindKey.token(scope: BlindIndexScope.domain.rawValue, value: norm.host)
                    ),
                    BlindIndexEntry(
                        scope: .etldPlusOne,
                        tokenHash: blindKey.token(scope: BlindIndexScope.etldPlusOne.rawValue, value: norm.registrableDomain)
                    ),
                ]
            ))
        }

        // Bulk-insert in a single SQLCipher transaction for fast test execution.
        try await fixture.writerDB.upsertCiphers(cipherRows)
        for (cipherID, entries) in blindEntriesByCipher {
            try await fixture.writerDB.replaceBlindIndexes(
                accountID: fixture.accountID,
                cipherID: cipherID,
                entries: entries
            )
        }

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Discover 1500 items")

        // Exact host lookup finds item #1,499 immediately.
        let exactMatches = try await fixture.reader.candidates(
            forDomain: "https://needle.target-1499.example.org/login",
            kind: .password
        )
        #expect(exactMatches.count == 1)
        #expect(exactMatches[0].cipherID == "login-1499")
        #expect(exactMatches[0].title == "Needle Target 1499")
        #expect(exactMatches[0].username == "user-1499@example.com")
        #expect(exactMatches[0].domain == "needle.target-1499.example.org")

        // Registrable eTLD+1 subdomain lookup also finds item #1,499 via .etldPlusOne blind index.
        let siblingMatches = try await fixture.reader.candidates(
            forDomain: "accounts.target-1499.example.org",
            kind: .password
        )
        #expect(siblingMatches.count == 1)
        #expect(siblingMatches[0].cipherID == "login-1499")

        // Manual picker search also finds item #1,499 by title.
        let searchMatches = try await fixture.reader.searchCandidates(query: "Needle Target 1499")
        #expect(searchMatches.contains { $0.cipherID == "login-1499" })
    }

    @Test("Listing and search never decrypt passwords, TOTP seeds, or FIDO2 private keys")
    func listingDoesNotDecryptSecretMaterial() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        // Encrypt display metadata with valid userKey, but poison password, TOTP, and passkey private key
        // with a different random key so any attempt to decrypt them during listing would fail.
        let poisonKey = try SymmetricCryptoKey.random()
        defer { poisonKey.erase() }

        let credID = Data("cred-poison-test-1234".utf8)
        let encName = try SymmetricCrypto.encrypt("Poisoned Secrets Login", using: fixture.userKey)
        let encUsername = try SymmetricCrypto.encrypt("alice@poison.test", using: fixture.userKey)
        let encURI = try SymmetricCrypto.encrypt("https://poison.test/login", using: fixture.userKey)
        let poisonedPassword = try SymmetricCrypto.encrypt("never-decrypt-on-list", using: poisonKey)
        let poisonedTOTP = try SymmetricCrypto.encrypt("JBSWY3DPEHPK3PXP", using: poisonKey)
        let poisonedPrivateKey = try SymmetricCrypto.encrypt("corrupt-private-key", using: poisonKey)

        let payload = CipherPayload(
            login: LoginModel(
                username: encUsername,
                password: poisonedPassword,
                totp: poisonedTOTP,
                uris: [LoginUriModel(uri: encURI, match: .domain)],
                fido2Credentials: [
                    Fido2CredentialModel(
                        credentialId: try SymmetricCrypto.encrypt(Base64URL.encode(credID), using: fixture.userKey),
                        keyValue: poisonedPrivateKey,
                        rpId: try SymmetricCrypto.encrypt("poison.test", using: fixture.userKey),
                        rpName: try SymmetricCrypto.encrypt("Poison RP", using: fixture.userKey),
                        userName: try SymmetricCrypto.encrypt("alice@poison.test", using: fixture.userKey),
                        discoverable: try SymmetricCrypto.encrypt("true", using: fixture.userKey)
                    ),
                ]
            )
        )

        let nowStr = BitwardenJSON.formatISO8601Date(Date())
        try await fixture.writerDB.upsertCiphers([
            CipherRow(
                id: "cipher-poison",
                accountID: fixture.accountID,
                type: CipherType.login.rawValue,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: encName.stringValue,
                encBlob: try payload.encodedJSON()
            ),
        ])

        let blindKey = try BlindIndexKey(derivingFrom: fixture.userKey)
        defer { blindKey.erase() }
        try await fixture.writerDB.replaceBlindIndexes(
            accountID: fixture.accountID,
            cipherID: "cipher-poison",
            entries: [
                BlindIndexEntry(scope: .domain, tokenHash: blindKey.token(scope: "domain", value: "poison.test")),
                BlindIndexEntry(scope: .etldPlusOne, tokenHash: blindKey.token(scope: "etldPlusOne", value: "poison.test")),
                BlindIndexEntry(scope: .rpID, tokenHash: blindKey.token(scope: "rpID", value: "poison.test")),
            ]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Listing test")

        let allCandidates = try await fixture.reader.candidates(forDomain: "poison.test")
        #expect(allCandidates.count == 3)
        #expect(allCandidates.contains { $0.kind == .password && $0.hasTOTP })
        #expect(allCandidates.contains { $0.kind == .oneTimeCode })
        #expect(allCandidates.contains { $0.kind == .passkey && $0.credentialID == credID })
    }

    // MARK: - 3. CredentialRecordIdentifier v4 Tamper Rejection & JIT Password + TOTP Fill

    @Test("CredentialRecordIdentifier v4 rejects tampered, cross-account, wrong-kind, and stale records")
    func recordIdentifierV4TamperRejection() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "cipher-bank",
            name: "My Bank",
            username: "alice@bank.example",
            password: "correct-horse-battery",
            totp: "JBSWY3DPEHPK3PXP",
            uris: [PlaintextUri(uri: "https://bank.example/signin")]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Fill test")

        let validRecordID = CredentialRecordIdentifier.encode(
            accountID: fixture.accountID,
            cipherID: "cipher-bank",
            kind: .password,
            serviceIdentifier: "bank.example",
            user: "alice@bank.example"
        )

        // Tampered tag character is rejected.
        var tamperedParts = validRecordID.split(separator: ".").map(String.init)
        let firstChar = tamperedParts[1].first == "A" ? "B" : "A"
        tamperedParts[1] = firstChar + String(tamperedParts[1].dropFirst())
        let tamperedRecordID = tamperedParts.joined(separator: ".")

        await #expect(throws: VaultReaderError.invalidRecordIdentifier) {
            _ = try await fixture.reader.fillPassword(
                recordIdentifier: tamperedRecordID,
                serviceIdentifier: "bank.example",
                user: "alice@bank.example"
            )
        }

        // Cross-account record identifier is rejected.
        let wrongAccountRecordID = CredentialRecordIdentifier.encode(
            accountID: "other-account",
            cipherID: "cipher-bank",
            kind: .password,
            serviceIdentifier: "bank.example",
            user: "alice@bank.example"
        )
        await #expect(throws: VaultReaderError.invalidRecordIdentifier) {
            _ = try await fixture.reader.fillPassword(
                recordIdentifier: wrongAccountRecordID,
                serviceIdentifier: "bank.example",
                user: "alice@bank.example"
            )
        }

        // Wrong kind (oneTimeCode record used for password fill) is rejected.
        let otpRecordID = CredentialRecordIdentifier.encode(
            accountID: fixture.accountID,
            cipherID: "cipher-bank",
            kind: .oneTimeCode,
            serviceIdentifier: "bank.example",
            user: "alice@bank.example"
        )
        await #expect(throws: VaultReaderError.invalidRecordIdentifier) {
            _ = try await fixture.reader.fillPassword(
                recordIdentifier: otpRecordID,
                serviceIdentifier: "bank.example",
                user: "alice@bank.example"
            )
        }

        // Replay against a different domain is rejected.
        await #expect(throws: VaultReaderError.invalidRecordIdentifier) {
            _ = try await fixture.reader.fillPassword(
                recordIdentifier: validRecordID,
                serviceIdentifier: "evil.example",
                user: "alice@bank.example"
            )
        }

        // Valid record bound to a domain that no longer exists on the live cipher is rejected.
        let staleDomainRecordID = CredentialRecordIdentifier.encode(
            accountID: fixture.accountID,
            cipherID: "cipher-bank",
            kind: .password,
            serviceIdentifier: "old-bank.example",
            user: "alice@bank.example"
        )
        await #expect(throws: VaultReaderError.invalidRecordIdentifier) {
            _ = try await fixture.reader.fillPassword(
                recordIdentifier: staleDomainRecordID,
                serviceIdentifier: "old-bank.example",
                user: "alice@bank.example"
            )
        }
    }

    @Test("JIT password + optional TOTP fill and standalone one-time code fill")
    func jitPasswordAndTOTPFill() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let totpSecret = "JBSWY3DPEHPK3PXP"
        // 1_700_000_020 % 30 == 10 -> 20 seconds remaining in the 30-second window.
        let fixedDate = Date(timeIntervalSince1970: 1_700_000_020)
        let expectedCode = try TOTP.code(for: totpSecret, at: fixedDate)

        try await fixture.insertLogin(
            id: "cipher-jit",
            name: "GitHub",
            username: "octocat",
            password: "gh-secret-password",
            totp: totpSecret,
            uris: [PlaintextUri(uri: "https://github.com/login")]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "JIT fill")

        let pwCandidates = try await fixture.reader.candidates(forDomain: "github.com", kind: .password)
        #expect(pwCandidates.count == 1)
        let candidate = pwCandidates[0]
        #expect(candidate.hasTOTP == true)

        // Fill without TOTP.
        let pwOnly = try await fixture.reader.fillPassword(
            recordIdentifier: candidate.id,
            serviceIdentifier: try #require(candidate.domain),
            user: try #require(candidate.username),
            includeTOTP: false,
            at: fixedDate
        )
        #expect(pwOnly.cipherID == "cipher-jit")
        #expect(pwOnly.username == "octocat")
        #expect(pwOnly.password == "gh-secret-password")
        #expect(pwOnly.oneTimeCode == nil)

        // Fill with copyCodeAfterFill (includeTOTP: true).
        let pwWithTOTP = try await fixture.reader.fillPassword(
            recordIdentifier: candidate.id,
            serviceIdentifier: try #require(candidate.domain),
            user: try #require(candidate.username),
            includeTOTP: true,
            at: fixedDate
        )
        #expect(pwWithTOTP.oneTimeCode == expectedCode)

        // Standalone one-time code fill.
        let otpCandidates = try await fixture.reader.candidates(forDomain: "github.com", kind: .oneTimeCode)
        #expect(otpCandidates.count == 1)
        let otpFilled = try await fixture.reader.fillOneTimeCode(
            recordIdentifier: otpCandidates[0].id,
            serviceIdentifier: try #require(otpCandidates[0].domain),
            user: try #require(otpCandidates[0].username),
            at: fixedDate
        )
        #expect(otpFilled.cipherID == "cipher-jit")
        #expect(otpFilled.code == expectedCode)
        #expect(otpFilled.secondsRemaining == 20)
    }

    // MARK: - 4. Passkey Registration -> Staged Handoff -> Picker & Direct Assertion Before Drain

    @Test("Registered passkey is staged and immediately usable in manual picker AND direct assertion before main-app drain")
    func passkeyRegistrationHandoffVisibleInPickerAndAssertion() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Register passkey")

        let regClientDataHash = Data(SHA256.hash(data: Data("registration-challenge".utf8)))
        let userHandle = Data("user-handle-42".utf8)

        let registered = try await fixture.reader.registerPasskey(
            rpID: "passkeys.example.com",
            rpName: "Passkeys Example",
            userName: "alice@passkeys.example.com",
            userHandle: userHandle,
            userDisplayName: "Alice Example",
            clientDataHash: regClientDataHash,
            supportedAlgorithms: [.edDSA, .es256]
        )

        #expect(registered.credentialID.count == 32)
        #expect(!registered.attestationObject.isEmpty)

        // Parse attestationObject CBOR to extract the attested COSE public key and verify BE|BS flags.
        let attestationCBOR = try CBOR.decode(registered.attestationObject)
        let attestationMap = try #require(attestationCBOR.mapValue)
        #expect(attestationMap[.text("fmt")] == .text("none"))
        let regAuthDataBytes = try #require(attestationMap[.text("authData")]?.bytesValue)
        let regAuthData = try AuthenticatorData.parse(regAuthDataBytes)
        #expect(regAuthData.flags.contains(.userPresent))
        #expect(regAuthData.flags.contains(.userVerified))
        #expect(regAuthData.flags.contains(.backupEligible))
        #expect(regAuthData.flags.contains(.backupState))
        #expect(regAuthData.flags.contains(.attestedCredentialData))
        let attestedData = try #require(regAuthData.attestedCredentialData)
        #expect(attestedData.credentialId == registered.credentialID)
        #expect(attestedData.cosePublicKey.algorithm == .edDSA)

        // Confirm main-app DB does NOT contain the passkey yet (un-drained).
        let dbRows = try await fixture.readerDB.ciphers(accountID: fixture.accountID)
        #expect(dbRows.isEmpty)

        // 1. Immediately visible in domain-filtered discovery (.passkey).
        let domainCandidates = try await fixture.reader.candidates(
            forDomain: "passkeys.example.com",
            kind: .passkey
        )
        #expect(domainCandidates.count == 1)
        let pendingCandidate = domainCandidates[0]
        #expect(pendingCandidate.isPendingHandoff == true)
        #expect(pendingCandidate.rpID == "passkeys.example.com")
        #expect(pendingCandidate.username == "alice@passkeys.example.com")
        #expect(pendingCandidate.credentialID == registered.credentialID)
        #expect(pendingCandidate.cipherID == registered.stagedEntryID.uuidString.lowercased())

        // 2. Immediately visible in manual picker searchCandidates (both query and empty recent view).
        let searchHits = try await fixture.reader.searchCandidates(query: "passkeys.example")
        #expect(searchHits.contains { $0.credentialID == registered.credentialID && $0.isPendingHandoff })

        let emptySearchHits = try await fixture.reader.searchCandidates(query: "")
        #expect(emptySearchHits.contains { $0.credentialID == registered.credentialID && $0.isPendingHandoff })

        // 3. Immediately usable in direct WebAuthn assertion BEFORE main-app drain!
        let assertClientDataHash = Data(SHA256.hash(data: Data("assertion-challenge".utf8)))
        let assertion = try await fixture.reader.assertPasskey(
            recordIdentifier: pendingCandidate.id,
            rpID: "passkeys.example.com",
            credentialID: registered.credentialID,
            clientDataHash: assertClientDataHash,
            userVerified: true
        )

        #expect(assertion.credentialID == registered.credentialID)
        #expect(assertion.userHandle == userHandle)
        #expect(assertion.nextSignCount == 0)

        let assertAuthData = try AuthenticatorData.parse(assertion.authenticatorData)
        #expect(assertAuthData.flags.contains(.userPresent))
        #expect(assertAuthData.flags.contains(.userVerified))
        #expect(assertAuthData.flags.contains(.backupEligible))
        #expect(assertAuthData.flags.contains(.backupState))

        // Verify cryptographic signature using the COSE public key from registration attestationObject!
        let signedPayload = assertion.authenticatorData + assertClientDataHash
        #expect(try attestedData.cosePublicKey.verify(signature: assertion.signature, for: signedPayload) == true)
    }

    @Test("Passkey assertion on DB-backed passkey increments non-zero signCount and rejects tampered recordIdentifier")
    func dbPasskeyAssertionSignCountAndRecordVerification() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let credID = Data("db-passkey-cred-id-99".utf8)
        let userHandle = Data("db-user-handle-99".utf8)
        let (passkey, key) = try VaultReaderTestFixture.makePasskey(
            rpID: "auth.example.org",
            rpName: "Auth Org",
            userName: "bob@example.org",
            userHandle: userHandle,
            credentialID: credID,
            algorithm: .es256,
            counter: 41
        )

        try await fixture.insertLogin(
            id: "cipher-pk-db",
            name: "Auth Org Login",
            username: "bob@example.org",
            passkeys: [passkey]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Assert DB passkey")

        let challengeHash = Data(SHA256.hash(data: Data("db-assert-challenge".utf8)))

        // Tampered record identifier must be rejected.
        await #expect(throws: VaultReaderError.invalidRecordIdentifier) {
            _ = try await fixture.reader.assertPasskey(
                recordIdentifier: "v4.invalidTag.invalidCipher",
                rpID: "auth.example.org",
                credentialID: credID,
                clientDataHash: challengeHash
            )
        }

        // Valid assertion increments non-zero signCount (41 -> 42) and sets BE|BS flags.
        let assertion = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "auth.example.org",
            credentialID: credID,
            clientDataHash: challengeHash,
            userVerified: true
        )
        #expect(assertion.credentialID == credID)
        #expect(assertion.userHandle == userHandle)
        #expect(assertion.nextSignCount == 42)

        let authData = try AuthenticatorData.parse(assertion.authenticatorData)
        #expect(authData.signCount == 42)
        #expect(authData.flags.contains(.backupEligible))
        #expect(authData.flags.contains(.backupState))
        #expect(try key.verify(signature: assertion.signature, for: assertion.authenticatorData + challengeHash) == true)
    }

    // MARK: - 5. Complete excludeCredentials Check (Item #1,499 in 1,500-Item DB + Pending Handoff)

    @Test("excludeCredentials blocks duplicate registration for item #1,499 in a 1,500-item DB AND for un-drained pending passkey")
    func excludeCredentialsCompleteCoverage() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let totalCount = 1_500
        let blindKey = try BlindIndexKey(derivingFrom: fixture.userKey)
        defer { blindKey.erase() }

        let baseDate = Date(timeIntervalSince1970: 1_750_000_000)
        let sharedPassword = try SymmetricCrypto.encrypt("pw-1500", using: fixture.userKey)

        // Bulk insert 1,499 dummy logins first.
        var rows: [CipherRow] = []
        rows.reserveCapacity(totalCount - 1)
        for index in 0..<(totalCount - 1) {
            let encName = try SymmetricCrypto.encrypt("Dummy \(index)", using: fixture.userKey)
            let payload = CipherPayload(login: LoginModel(password: sharedPassword))
            let revDate = baseDate.addingTimeInterval(TimeInterval(totalCount - index))
            rows.append(
                CipherRow(
                    id: String(format: "bulk-%04d", index),
                    accountID: fixture.accountID,
                    type: CipherType.login.rawValue,
                    revisionDate: BitwardenJSON.formatISO8601Date(revDate),
                    creationDate: BitwardenJSON.formatISO8601Date(revDate),
                    encName: encName.stringValue,
                    encBlob: try payload.encodedJSON()
                )
            )
        }
        try await fixture.writerDB.upsertCiphers(rows)

        // Insert item #1,499 (the oldest item in the 1,500-item DB) with a passkey.
        let item1499CredID = Data("cred-id-item-1499-exact-bytes".utf8)
        let (passkey1499, _) = try VaultReaderTestFixture.makePasskey(
            rpID: "corp.example.com",
            userName: "alice@corp.example.com",
            credentialID: item1499CredID
        )
        try await fixture.insertLogin(
            id: "bulk-1499",
            name: "Corp SSO 1499",
            username: "alice@corp.example.com",
            passkeys: [passkey1499],
            revisionDate: baseDate.addingTimeInterval(-100)
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Exclude credentials test")

        let challengeHash = Data(SHA256.hash(data: Data("exclude-challenge".utf8)))

        // 1. Registering with item #1,499's credentialID in excludeCredentials MUST throw .excludedCredentialExists!
        await #expect(throws: VaultReaderError.excludedCredentialExists) {
            _ = try await fixture.reader.registerPasskey(
                rpID: "corp.example.com",
                rpName: "Corp",
                userName: "alice@corp.example.com",
                userHandle: Data("uh-corp".utf8),
                userDisplayName: "Alice",
                clientDataHash: challengeHash,
                supportedAlgorithms: [.es256],
                excludedCredentialIDs: [item1499CredID]
            )
        }

        // 2. Registering a new passkey (not excluded) succeeds and stages it into pending handoff.
        let freshRegistered = try await fixture.reader.registerPasskey(
            rpID: "corp.example.com",
            rpName: "Corp",
            userName: "alice@corp.example.com",
            userHandle: Data("uh-corp".utf8),
            userDisplayName: "Alice",
            clientDataHash: challengeHash,
            supportedAlgorithms: [.rs256],
            excludedCredentialIDs: [Data("unrelated-cred-id".utf8)]
        )

        // 3. Attempting to register again excluding the un-drained pending passkey MUST throw .excludedCredentialExists!
        await #expect(throws: VaultReaderError.excludedCredentialExists) {
            _ = try await fixture.reader.registerPasskey(
                rpID: "corp.example.com",
                rpName: "Corp",
                userName: "alice@corp.example.com",
                userHandle: Data("uh-corp".utf8),
                userDisplayName: "Alice",
                clientDataHash: challengeHash,
                supportedAlgorithms: [.es256],
                excludedCredentialIDs: [freshRegistered.credentialID]
            )
        }

        // 4. Empty supportedAlgorithms list throws .unsupportedAlgorithm.
        await #expect(throws: VaultReaderError.unsupportedAlgorithm) {
            _ = try await fixture.reader.registerPasskey(
                rpID: "corp.example.com",
                rpName: "Corp",
                userName: "alice@corp.example.com",
                userHandle: Data("uh-corp".utf8),
                userDisplayName: "Alice",
                clientDataHash: challengeHash,
                supportedAlgorithms: []
            )
        }
    }

    // MARK: - 6. Organization Key Unwrapping on Biometric Unlock

    @Test("Biometric unlock installs organization keys from read-only DB for org login discovery and fill")
    func organizationKeysInstalledFromReadOnlyDB() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        // Create RSA-2048 keypair, wrap private key with userKey, wrap orgKey with RSA-OAEP-SHA1.
        let rsaPair = try RSACrypto.generateKeyPair()
        let encPrivateKey = try rsaPair.privateKeyPKCS8.withUnsafeBytes { bytes in
            try SymmetricCrypto.encrypt(Data(bytes), using: fixture.userKey)
        }
        let orgKey = try SymmetricCryptoKey.random()
        defer { orgKey.erase() }
        let encOrgKey = try orgKey.withCombinedBytes { bytes in
            try RSACrypto.encrypt(Data(bytes), publicKeySPKI: rsaPair.publicKeySPKI, type: .rsa2048_OaepSha1_B64)
        }

        let orgID = "org-engineering"
        try await fixture.writerDB.upsertAccount(
            AccountRow(
                id: fixture.accountID,
                email: "alice@example.com",
                encPrivateKey: encPrivateKey.stringValue
            )
        )
        try await fixture.writerDB.upsertOrganizations([
            OrganizationRow(
                id: orgID,
                accountID: fixture.accountID,
                name: "Engineering",
                encOrgKey: encOrgKey.stringValue,
                status: 2,
                enabled: true
            ),
        ])

        try await fixture.insertLogin(
            id: "cipher-org-1",
            name: "Prod Dashboard",
            username: "oncall@corp.example",
            password: "org-secret-password",
            uris: [PlaintextUri(uri: "https://prod.corp.example")],
            organizationID: orgID,
            organizationKey: orgKey
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Unlock org vault")

        let matches = try await fixture.reader.candidates(forDomain: "prod.corp.example", kind: .password)
        #expect(matches.count == 1)
        #expect(matches[0].cipherID == "cipher-org-1")
        #expect(matches[0].title == "Prod Dashboard")

        let filled = try await fixture.reader.fillPassword(cipherID: "cipher-org-1")
        #expect(filled.username == "oncall@corp.example")
        #expect(filled.password == "org-secret-password")
    }

    // MARK: - 7. Read-Only URL Init, URI Match Rules, Recent Use & Reboot Invalidation

    @Test("URL initializer opens SQLCipher strictly read-only, honors URI match rules, recent use, and reboot invalidation")
    func readOnlyURLInitURIMatchAndRebootInvalidation() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "cipher-host-only",
            name: "Host Only",
            username: "hostuser",
            password: "pw1",
            uris: [PlaintextUri(uri: "https://exact.example.net", match: .host)]
        )
        try await fixture.insertLogin(
            id: "cipher-never",
            name: "Never Match",
            username: "neveruser",
            password: "pw2",
            uris: [PlaintextUri(uri: "https://exact.example.net", match: .never)]
        )
        try await fixture.writerDB.recordUse(of: "cipher-host-only", accountID: fixture.accountID, context: "autofill")

        // Construct VaultReader via databaseURL convenience init (opens .readOnly internally).
        let urlReader = try VaultReader(
            databaseURL: fixture.dbURL,
            passphrase: fixture.passphrase,
            keychain: fixture.keychain,
            lease: fixture.lease,
            passkeyHandoff: fixture.handoff
        )

        _ = try await fixture.publishLease(mode: .activeAppSession, lifetime: 600)
        _ = try await urlReader.unlockWithBiometrics(reason: "URL init unlock")

        // Exact host matches .host URI (with recentlyUsed == true) and excludes .never URI.
        let exact = try await urlReader.candidates(forDomain: "exact.example.net", kind: .password)
        #expect(exact.count == 1)
        #expect(exact[0].cipherID == "cipher-host-only")
        #expect(exact[0].recentlyUsed == true)

        // Sibling subdomain must NOT match a .host URI.
        let sibling = try await urlReader.candidates(forDomain: "other.example.net", kind: .password)
        #expect(sibling.isEmpty)

        // Simulating a kernel reboot immediately invalidates the activeAppSession lease.
        fixture.clock.simulateReboot(newBootSessionID: "BOOT-TEST-002")
        await #expect(throws: VaultReaderError.leaseRevoked) {
            _ = try await urlReader.candidates(forDomain: "exact.example.net", kind: .password)
        }
        #expect(await urlReader.isUnlocked == false)
    }

    @Test("Regex URI blind-index discovery matches full URLs and bare hostnames without leaking unrelated items")
    func regexURIDiscoveryAndMatching() async throws {
        let fixture = try await VaultReaderTestFixture()

        try await fixture.insertLogin(
            id: "cipher-regex-corp",
            name: "Corp SSO",
            username: "alice@corp.example.com",
            password: "corp-password",
            uris: [PlaintextUri(uri: #"^https://[a-z]+\.corp\.example\.com(/login)?$"#, match: .regex)]
        )
        try await fixture.insertLogin(
            id: "cipher-other",
            name: "Other Site",
            username: "other",
            password: "other-password",
            uris: [PlaintextUri(uri: "https://unrelated.example.org", match: .domain)]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Regex URI lookup")

        let urlMatches = try await fixture.reader.candidates(
            forDomain: "https://sso.corp.example.com/login",
            kind: .password
        )
        #expect(urlMatches.map(\.cipherID) == ["cipher-regex-corp"])

        let bareHostMatches = try await fixture.reader.candidates(
            forDomain: "sso.corp.example.com",
            kind: .password
        )
        #expect(bareHostMatches.map(\.cipherID) == ["cipher-regex-corp"])

        let nonMatches = try await fixture.reader.candidates(
            forDomain: "https://evil.example.com/login",
            kind: .password
        )
        #expect(nonMatches.isEmpty)
        await fixture.cleanup()
    }

    @Test("Consecutive read-only passkey assertions advance non-zero signCount monotonically via handoff")
    func consecutiveReadOnlyAssertionsAdvanceSignCount() async throws {
        let fixture = try await VaultReaderTestFixture()

        let credID = Data("signcount-cred-1".utf8)
        let userHandle = Data("signcount-user-1".utf8)
        let (passkey, _) = try VaultReaderTestFixture.makePasskey(
            rpID: "strict.example.org",
            rpName: "Strict RP",
            userName: "carol@example.org",
            userHandle: userHandle,
            credentialID: credID,
            algorithm: .es256,
            counter: 5
        )
        try await fixture.insertLogin(
            id: "cipher-pk-counter",
            name: "Strict RP Login",
            username: "carol@example.org",
            passkeys: [passkey]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Monotonic signCount assertions")

        let challenge1 = Data(SHA256.hash(data: Data("challenge-1".utf8)))
        let first = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "strict.example.org",
            credentialID: credID,
            clientDataHash: challenge1
        )
        #expect(first.nextSignCount == 6)

        // Second assertion while SQLCipher is still read-only (still holding counter = 5)
        // must advance to 7 instead of replaying 6.
        let challenge2 = Data(SHA256.hash(data: Data("challenge-2".utf8)))
        let second = try await fixture.reader.assertPasskey(
            recordIdentifier: nil,
            rpID: "strict.example.org",
            credentialID: credID,
            clientDataHash: challenge2
        )
        #expect(second.nextSignCount == 7)

        let staged = try await fixture.handoff.pendingSignCounts(accountID: fixture.accountID)
        #expect(staged.count == 1)
        #expect(staged[0].cipherID == "cipher-pk-counter")
        #expect(staged[0].signCount == 7)
        await fixture.cleanup()
    }

    // MARK: - 8. TOTP Manual Picker, Multi-ServiceIdentifiers & Conditional Passkey Upgrade

    @Test("Multi-domain candidates preserve specificity order, empty domain returns recent OTPs, and searchCandidates emits .oneTimeCode")
    func multiDomainAndOneTimeCodeSearch() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "cipher-mobile-otp",
            name: "Mobile Portal",
            username: "mobile@example.com",
            password: "pw-m",
            totp: "JBSWY3DPEHPK3PXP",
            uris: [PlaintextUri(uri: "https://m.example.com/login", match: .domain)]
        )
        try await fixture.insertLogin(
            id: "cipher-root-otp",
            name: "Root Portal",
            username: "root@example.com",
            password: "pw-r",
            totp: "JBSWY3DPEHPK3PXP",
            uris: [PlaintextUri(uri: "https://example.com/login", match: .domain)]
        )
        try await fixture.writerDB.recordUse(of: "cipher-mobile-otp", accountID: fixture.accountID, context: "autofill")

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Unlock for OTP list")

        // Ordered multi-serviceIdentifier lookup: `m.example.com` exact match ranks first, deduplicated.
        let ordered = try await fixture.reader.candidates(
            forDomains: ["m.example.com", "example.com"],
            kind: .oneTimeCode
        )
        #expect(ordered.count == 2)
        #expect(ordered[0].cipherID == "cipher-mobile-otp")
        #expect(ordered[0].kind == .oneTimeCode)
        #expect(ordered[1].cipherID == "cipher-root-otp")

        // Empty serviceIdentifiers falls back to recent OTP candidates.
        let fallback = try await fixture.reader.candidates(forDomains: [], kind: .oneTimeCode)
        #expect(fallback.count == 2)
        #expect(fallback.allSatisfy { $0.kind == .oneTimeCode })

        // Manual picker search returns `.oneTimeCode` candidates alongside `.password`.
        let searchHits = try await fixture.reader.searchCandidates(query: "Mobile Portal")
        #expect(searchHits.contains { $0.cipherID == "cipher-mobile-otp" && $0.kind == .oneTimeCode })
        #expect(searchHits.contains { $0.cipherID == "cipher-mobile-otp" && $0.kind == .password })
    }

    @Test("conditionalPasskeyUpgradeContext detects eligibility, collects existing RP credentials, and merges write-only staged passkeys")
    func conditionalPasskeyUpgradeContextAndWriteOnlyMerge() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let existingKey = try CredentialKey.generate(algorithm: .es256)
        let siblingCredID = Data("sibling-cred-0001".utf8)

        // Login A: password only (eligible for upgrade).
        try await fixture.insertLogin(
            id: "cipher-upgrade-target",
            name: "Example Login",
            username: "alice@example.com",
            password: "pw-a",
            uris: [PlaintextUri(uri: "https://login.example.com", match: .domain)]
        )
        // Login B: sibling account on same RP that already has a passkey.
        try await fixture.insertLogin(
            id: "cipher-sibling-pk",
            name: "Example Sibling",
            username: "bob@example.com",
            password: "pw-b",
            uris: [PlaintextUri(uri: "https://example.com", match: .domain)],
            passkeys: [
                PlaintextPasskey(
                    credentialID: Base64URL.encode(siblingCredID),
                    keyType: "public-key",
                    keyAlgorithm: "ECDSA",
                    keyCurve: "P-256",
                    keyValue: Base64URL.encode(existingKey.pkcs8Representation),
                    rpID: "example.com",
                    rpName: "Example",
                    userHandle: Base64URL.encode(Data("bob-uh".utf8)),
                    userName: "bob@example.com",
                    discoverable: "true"
                ),
            ]
        )

        let leaseRecord = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Unlock for conditional upgrade")

        // Sibling already has a passkey -> nil.
        let siblingCtx = try await fixture.reader.conditionalPasskeyUpgradeContext(
            cipherID: "cipher-sibling-pk",
            domain: "example.com",
            username: "bob@example.com"
        )
        #expect(siblingCtx == nil)

        // Target has no passkey -> eligible, and carries sibling's credentialID for excludeCredentials.
        let targetCtx = try #require(
            try await fixture.reader.conditionalPasskeyUpgradeContext(
                cipherID: "cipher-upgrade-target",
                domain: "login.example.com",
                username: "alice@example.com"
            )
        )
        #expect(targetCtx.cipherID == "cipher-upgrade-target")
        #expect(targetCtx.existingCredentialIDs.contains(siblingCredID))

        // Provision write-only keypair, lock reader, and stage a conditional passkey write-only.
        let writeOnlyBox = AutoFillWriteOnlyBox(keychain: fixture.keychain)
        let hostKeyring = VaultKeyring()
        _ = try await hostKeyring.unlock(accountID: fixture.accountID, userKey: fixture.userKey)
        try await writeOnlyBox.ensureKeyPair(accountID: fixture.accountID, keyring: hostKeyring)
        await hostKeyring.lockAll()
        await fixture.reader.lock()

        let condKey = try CredentialKey.generate(algorithm: .es256)
        let condCredID = Data("conditional-cred-0002".utf8)
        let staged = StagedPasskeyRegistration(
            accountID: fixture.accountID,
            cipherID: "cipher-upgrade-target",
            rpId: "example.com",
            rpName: "Example",
            userName: "alice@example.com",
            userHandle: Data("alice-uh".utf8),
            credentialID: condCredID,
            algorithm: COSEAlgorithm.es256.rawValue,
            pkcs8PrivateKeyBase64URL: Base64URL.encode(condKey.pkcs8Representation)
        )
        try await fixture.handoff.stageWriteOnly(
            staged,
            lease: fixture.lease,
            expectedSessionID: leaseRecord.sessionID
        )

        // Re-unlock reader: write-only staged passkey is immediately discoverable & target is no longer eligible.
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Re-unlock")
        let passkeys = try await fixture.reader.candidates(forDomain: "example.com", kind: .passkey)
        #expect(passkeys.contains { $0.credentialID == condCredID && $0.isPendingHandoff })

        let postStageCtx = try await fixture.reader.conditionalPasskeyUpgradeContext(
            cipherID: "cipher-upgrade-target",
            domain: "login.example.com",
            username: "alice@example.com"
        )
        #expect(postStageCtx == nil)
    }

    // MARK: - 9. iOS ProvidesTextToInsert & Immediate Password Save Merge

    @Test("textInsertableItems never decrypts secrets, excludes SSH keys, and textInsertableFields enforces viewPassword")
    func textInsertableTwoStageAndViewPasswordEnforcement() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let poisonKey = try SymmetricCryptoKey.random()
        defer { poisonKey.erase() }
        let nowStr = BitwardenJSON.formatISO8601Date(Date())

        // 1. Card with poisoned number & CVV: stage-1 listing must succeed without decrypting them.
        let cardPayload = CipherPayload(
            card: CardModel(
                cardholderName: try SymmetricCrypto.encrypt("Alice Smith", using: fixture.userKey),
                brand: try SymmetricCrypto.encrypt("Visa", using: fixture.userKey),
                number: try SymmetricCrypto.encrypt("4111111111114242", using: poisonKey),
                expMonth: try SymmetricCrypto.encrypt("08", using: fixture.userKey),
                expYear: try SymmetricCrypto.encrypt("2030", using: fixture.userKey),
                code: try SymmetricCrypto.encrypt("999", using: poisonKey)
            )
        )
        // 2. Real card for stage-2 JIT decrypt & masking check.
        let readableCardPayload = CipherPayload(
            card: CardModel(
                cardholderName: try SymmetricCrypto.encrypt("Alice Smith", using: fixture.userKey),
                brand: try SymmetricCrypto.encrypt("Mastercard", using: fixture.userKey),
                number: try SymmetricCrypto.encrypt("5555 4444 3333 1234", using: fixture.userKey),
                expMonth: try SymmetricCrypto.encrypt("9", using: fixture.userKey),
                expYear: try SymmetricCrypto.encrypt("2029", using: fixture.userKey),
                code: try SymmetricCrypto.encrypt("777", using: fixture.userKey)
            )
        )
        // 3. Restricted login (`viewPassword == false`) with hidden custom field.
        let restrictedLoginPayload = CipherPayload(
            login: LoginModel(
                username: try SymmetricCrypto.encrypt("restricted@corp.example", using: fixture.userKey),
                password: try SymmetricCrypto.encrypt("TopSecretOrgPass!", using: fixture.userKey),
                uris: [LoginUriModel(uri: try SymmetricCrypto.encrypt("https://corp.example", using: fixture.userKey), match: .domain)]
            ),
            fields: [
                FieldModel(
                    type: .text,
                    name: try SymmetricCrypto.encrypt("Department", using: fixture.userKey),
                    value: try SymmetricCrypto.encrypt("Security", using: fixture.userKey)
                ),
                FieldModel(
                    type: .hidden,
                    name: try SymmetricCrypto.encrypt("API Secret", using: fixture.userKey),
                    value: try SymmetricCrypto.encrypt("sk-hidden-999", using: fixture.userKey)
                ),
            ]
        )
        // 4. SSH Key (must NEVER appear in ProvidesTextToInsert).
        let sshPayload = CipherPayload(
            sshKey: SshKeyModel(
                privateKey: try SymmetricCrypto.encrypt("-----BEGIN OPENSSH PRIVATE KEY-----", using: fixture.userKey),
                publicKey: try SymmetricCrypto.encrypt("ssh-ed25519 AAAA...", using: fixture.userKey),
                keyFingerprint: try SymmetricCrypto.encrypt("SHA256:abc", using: fixture.userKey)
            )
        )

        try await fixture.writerDB.upsertCiphers([
            CipherRow(
                id: "card-poison",
                accountID: fixture.accountID,
                type: CipherType.card.rawValue,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Poisoned Card", using: fixture.userKey).stringValue,
                encBlob: try cardPayload.encodedJSON()
            ),
            CipherRow(
                id: "card-real",
                accountID: fixture.accountID,
                type: CipherType.card.rawValue,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Corporate Card", using: fixture.userKey).stringValue,
                encBlob: try readableCardPayload.encodedJSON()
            ),
            CipherRow(
                id: "login-restricted",
                accountID: fixture.accountID,
                type: CipherType.login.rawValue,
                viewPassword: false,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Restricted Corp Login", using: fixture.userKey).stringValue,
                encBlob: try restrictedLoginPayload.encodedJSON()
            ),
            CipherRow(
                id: "ssh-never-insert",
                accountID: fixture.accountID,
                type: CipherType.sshKey.rawValue,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Prod SSH Key", using: fixture.userKey).stringValue,
                encBlob: try sshPayload.encodedJSON()
            ),
        ])

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Unlock for text insert")

        // Stage 1: lists cards & login cleanly (even with poisoned card number/CVV) and excludes SSH key.
        let allItems = try await fixture.reader.textInsertableItems(query: "", category: nil, limit: 50)
        #expect(allItems.contains { $0.cipherID == "card-poison" && $0.subtitle == "Visa · Alice Smith" })
        #expect(allItems.contains { $0.cipherID == "card-real" })
        #expect(allItems.contains { $0.cipherID == "login-restricted" })
        #expect(!allItems.contains { $0.cipherID == "ssh-never-insert" })

        let cardsOnly = try await fixture.reader.textInsertableItems(query: "Corporate", category: .card, limit: 50)
        #expect(cardsOnly.count == 1)
        #expect(cardsOnly[0].cipherID == "card-real")

        // Stage 2 (Card): masks card number to last 4 digits and marks CVV sensitive.
        let cardFields = try await fixture.reader.textInsertableFields(cipherID: "card-real")
        let numberField = try #require(cardFields.first { $0.id == "card.number" })
        #expect(numberField.value == "5555 4444 3333 1234")
        #expect(numberField.displayValue == "•••• 1234")
        #expect(numberField.isSensitive == true)
        #expect(cardFields.contains { $0.id == "card.exp" && $0.value == "09/29" })
        #expect(cardFields.contains { $0.id == "card.code" && $0.isSensitive == true })

        // Stage 2 (Restricted Login): viewPassword == false omits password and hidden custom field!
        let restrictedFields = try await fixture.reader.textInsertableFields(cipherID: "login-restricted")
        #expect(restrictedFields.contains { $0.id == "login.username" && $0.value == "restricted@corp.example" })
        #expect(restrictedFields.contains { $0.label == "Department" && $0.value == "Security" })
        #expect(!restrictedFields.contains { $0.id == "login.password" })
        #expect(!restrictedFields.contains { $0.value == "sk-hidden-999" })

        // Stage 2 (SSH key): rejected with .notFound.
        await #expect(throws: VaultReaderError.notFound) {
            _ = try await fixture.reader.textInsertableFields(cipherID: "ssh-never-insert")
        }
    }

    @Test("stageConfirmedPasswordSave makes newly saved credentials immediately AutoFillable before host drain")
    func stagedPasswordSaveImmediatelyFillable() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let pwHandoffDir = fixture.tempDir.appendingPathComponent("password-save-handoff", isDirectory: true)
        let pwHandoff = PasswordSaveHandoff(directoryURL: pwHandoffDir, keychain: fixture.keychain)
        let readerWithSaves = VaultReader(
            database: fixture.readerDB,
            keychain: fixture.keychain,
            lease: fixture.lease,
            passkeyHandoff: fixture.handoff,
            passwordSaveHandoff: pwHandoff
        )

        _ = try await fixture.publishLease()
        _ = try await readerWithSaves.unlockWithBiometrics(reason: "Unlock for save")

        let result = try await readerWithSaves.stageConfirmedPasswordSave(
            sessionID: "ios-form-1",
            targetCipherID: nil,
            title: "Fresh Account",
            serviceIdentifier: "https://newsite.example.org/signup",
            username: "alice@newsite.example.org",
            password: "BrandNewStrongPassword!99"
        )
        #expect(result.normalizedServiceIdentifier == "newsite.example.org")

        // Immediately appears in domain discovery and can be filled by recordIdentifier!
        let candidates = try await readerWithSaves.candidates(forDomain: "newsite.example.org", kind: .password)
        #expect(candidates.count == 1)
        #expect(candidates[0].isPendingHandoff == true)

        let filled = try await readerWithSaves.fillPassword(
            recordIdentifier: result.recordIdentifier,
            serviceIdentifier: result.normalizedServiceIdentifier,
            user: "alice@newsite.example.org"
        )
        #expect(filled.username == "alice@newsite.example.org")
        #expect(filled.password == "BrandNewStrongPassword!99")

        // Also immediately discoverable via manual picker `searchCandidates`!
        let searched = try await readerWithSaves.searchCandidates(query: "Fresh Account")
        #expect(searched.contains { $0.kind == .password && $0.isPendingHandoff && $0.title == "Fresh Account" })
    }

    @Test("Hardening regressions: reprompt & card CVV/TOTP viewPassword guards, cross-domain upgrade rejection, passkey-only save visibility, and staged TOTP copy")
    func reviewHardeningRegressions() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let nowStr = BitwardenJSON.formatISO8601Date(Date())
        let pwHandoffDir = fixture.tempDir.appendingPathComponent("pw-hardening", isDirectory: true)
        let pwHandoff = PasswordSaveHandoff(directoryURL: pwHandoffDir, keychain: fixture.keychain)
        let reader = VaultReader(
            database: fixture.readerDB,
            keychain: fixture.keychain,
            lease: fixture.lease,
            passkeyHandoff: fixture.handoff,
            passwordSaveHandoff: pwHandoff
        )

        // 1. Reprompt-protected login (must be excluded from textInsertableItems/Fields AND conditional upgrade).
        let repromptPayload = CipherPayload(
            login: LoginModel(
                username: try SymmetricCrypto.encrypt("vip@bank.example", using: fixture.userKey),
                password: try SymmetricCrypto.encrypt("VaultSecret!1", using: fixture.userKey),
                uris: [LoginUriModel(uri: try SymmetricCrypto.encrypt("https://bank.example", using: fixture.userKey), match: .domain)]
            )
        )
        // 2. Restricted card (`viewPassword == false`, must hide `card.code`) + restricted login with TOTP (`viewPassword == false`, must hide `login.totp`).
        let restrictedCardPayload = CipherPayload(
            card: CardModel(
                cardholderName: try SymmetricCrypto.encrypt("Org Holder", using: fixture.userKey),
                brand: try SymmetricCrypto.encrypt("Visa", using: fixture.userKey),
                number: try SymmetricCrypto.encrypt("4111222233334444", using: fixture.userKey),
                code: try SymmetricCrypto.encrypt("888", using: fixture.userKey)
            )
        )
        let restrictedTotpPayload = CipherPayload(
            login: LoginModel(
                username: try SymmetricCrypto.encrypt("orguser", using: fixture.userKey),
                password: try SymmetricCrypto.encrypt("OrgPass!", using: fixture.userKey),
                totp: try SymmetricCrypto.encrypt("JBSWY3DPEHPK3PXP", using: fixture.userKey),
                uris: [LoginUriModel(uri: try SymmetricCrypto.encrypt("https://org.example", using: fixture.userKey), match: .domain)]
            )
        )
        // 3. Passkey-only login (no password yet) on `passkeyonly.example` for testing immediate visibility after Save Password.
        let pkOnlyPayload = CipherPayload(
            login: LoginModel(
                username: try SymmetricCrypto.encrypt("pkuser@passkeyonly.example", using: fixture.userKey),
                password: nil,
                totp: try SymmetricCrypto.encrypt("JBSWY3DPEHPK3PXP", using: fixture.userKey),
                uris: [LoginUriModel(uri: try SymmetricCrypto.encrypt("https://passkeyonly.example", using: fixture.userKey), match: .domain)]
            )
        )

        try await fixture.writerDB.upsertCiphers([
            CipherRow(
                id: "login-reprompt",
                accountID: fixture.accountID,
                type: CipherType.login.rawValue,
                reprompt: 1,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Reprompt Bank", using: fixture.userKey).stringValue,
                encBlob: try repromptPayload.encodedJSON()
            ),
            CipherRow(
                id: "card-no-view-pw",
                accountID: fixture.accountID,
                type: CipherType.card.rawValue,
                viewPassword: false,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Org Restricted Card", using: fixture.userKey).stringValue,
                encBlob: try restrictedCardPayload.encodedJSON()
            ),
            CipherRow(
                id: "login-no-view-pw-totp",
                accountID: fixture.accountID,
                type: CipherType.login.rawValue,
                edit: false,
                viewPassword: false,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Org Restricted TOTP", using: fixture.userKey).stringValue,
                encBlob: try restrictedTotpPayload.encodedJSON()
            ),
            CipherRow(
                id: "login-pk-only",
                accountID: fixture.accountID,
                type: CipherType.login.rawValue,
                revisionDate: nowStr,
                creationDate: nowStr,
                encName: try SymmetricCrypto.encrypt("Passkey Only Login", using: fixture.userKey).stringValue,
                encBlob: try pkOnlyPayload.encodedJSON()
            ),
        ])

        let blindKey = try BlindIndexKey(derivingFrom: fixture.userKey)
        defer { blindKey.erase() }
        try await fixture.writerDB.replaceBlindIndexes(
            accountID: fixture.accountID,
            cipherID: "login-pk-only",
            entries: [
                BlindIndexEntry(scope: .domain, tokenHash: blindKey.token(scope: BlindIndexScope.domain.rawValue, value: "passkeyonly.example")),
                BlindIndexEntry(scope: .etldPlusOne, tokenHash: blindKey.token(scope: BlindIndexScope.etldPlusOne.rawValue, value: "passkeyonly.example")),
            ]
        )

        _ = try await fixture.publishLease()
        _ = try await reader.unlockWithBiometrics(reason: "Unlock for hardening test")

        // A. Reprompt items excluded from ProvidesTextToInsert (both stages).
        let insertable = try await reader.textInsertableItems()
        #expect(!insertable.contains { $0.cipherID == "login-reprompt" })
        await #expect(throws: VaultReaderError.notFound) {
            _ = try await reader.textInsertableFields(cipherID: "login-reprompt")
        }

        // B. `viewPassword == false` hides `card.code` (CVV) AND `login.totp`.
        let cardFields = try await reader.textInsertableFields(cipherID: "card-no-view-pw")
        #expect(cardFields.contains { $0.id == "card.holder" })
        #expect(!cardFields.contains { $0.id == "card.code" })

        let orgLoginFields = try await reader.textInsertableFields(cipherID: "login-no-view-pw-totp")
        #expect(!orgLoginFields.contains { $0.id == "login.password" })
        #expect(!orgLoginFields.contains { $0.id == "login.totp" })

        // C. `conditionalPasskeyUpgradeContext` rejects reprompt, read-only (`edit == false`), AND cross-domain mismatch!
        #expect(try await reader.conditionalPasskeyUpgradeContext(cipherID: "login-reprompt", domain: "bank.example", username: "vip@bank.example") == nil)
        #expect(try await reader.conditionalPasskeyUpgradeContext(cipherID: "login-no-view-pw-totp", domain: "org.example", username: "orguser") == nil)
        #expect(try await reader.conditionalPasskeyUpgradeContext(cipherID: "login-pk-only", domain: "unrelated.example", username: "pkuser@passkeyonly.example") == nil)

        // D. Saving a password onto a passkey-only login makes it immediately visible in `candidates(forDomain:)`
        // AND `fillPassword(recordIdentifier:includeTOTP: true)` computes TOTP!
        let saved = try await reader.stageConfirmedPasswordSave(
            sessionID: "sess-pk-only",
            targetCipherID: "login-pk-only",
            title: "Passkey Only Login",
            serviceIdentifier: "passkeyonly.example",
            username: "pkuser@passkeyonly.example",
            password: "AddedPassword!777"
        )
        let domainMatches = try await reader.candidates(forDomain: "passkeyonly.example", kind: .password)
        #expect(domainMatches.count == 1)
        #expect(domainMatches[0].cipherID == "login-pk-only")

        let directFill = try await reader.fillPassword(
            recordIdentifier: saved.recordIdentifier,
            serviceIdentifier: "passkeyonly.example",
            user: "pkuser@passkeyonly.example",
            includeTOTP: true
        )
        #expect(directFill.password == "AddedPassword!777")
        #expect(directFill.oneTimeCode != nil)
        #expect(directFill.oneTimeCode?.count == 6)
    }

    // MARK: - 10. Wave S1-D Security Regressions

    @Test("Passkey discovery requires strict exact rpId match without parent-domain walk-up")
    func passkeyDiscoveryRequiresExactRPIDMatch() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let parentCredID = Data("exact-rp-parent-cred".utf8)
        let (parentPasskey, _) = try VaultReaderTestFixture.makePasskey(
            rpID: "example.com",
            rpName: "Example Root",
            userName: "alice@example.com",
            credentialID: parentCredID
        )
        try await fixture.insertLogin(
            id: "cipher-pk-parent",
            name: "Example Root Passkey",
            username: "alice@example.com",
            passkeys: [parentPasskey]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Exact RP ID test")

        // Also stage a pending handoff passkey for `corp.example.com` to verify pending passkeys
        // follow the same strict exact-rpId rule.
        let challengeHash = Data(SHA256.hash(data: Data("exact-rp-reg".utf8)))
        let staged = try await fixture.reader.registerPasskey(
            rpID: "corp.example.com",
            rpName: "Corp",
            userName: "alice@corp.example.com",
            userHandle: Data("uh-corp-exact".utf8),
            userDisplayName: "Alice Corp",
            clientDataHash: challengeHash
        )

        // Subdomains must NEVER surface parent-domain passkeys.
        let subMatches = try await fixture.reader.candidates(forDomain: "sub.example.com", kind: .passkey)
        #expect(subMatches.isEmpty)

        let deepSubMatches = try await fixture.reader.candidates(forDomain: "login.corp.example.com", kind: .passkey)
        #expect(deepSubMatches.isEmpty)

        // Exact RP IDs match their respective passkeys.
        let rootMatches = try await fixture.reader.candidates(forDomain: "example.com", kind: .passkey)
        #expect(rootMatches.map(\.credentialID) == [parentCredID])

        let corpMatches = try await fixture.reader.candidates(forDomain: "corp.example.com", kind: .passkey)
        #expect(corpMatches.map(\.credentialID) == [staged.credentialID])
    }

    @Test("URI matching blocks HTTPS->HTTP downgrade, enforces path/port on .exact/.startsWith/.host, and rejects ReDoS regexes")
    func uriMatchingHardeningAndRegexReDoSGuard() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        try await fixture.insertLogin(
            id: "cipher-https-domain",
            name: "HTTPS Site",
            username: "u1",
            password: "p1",
            uris: [PlaintextUri(uri: "https://app.secure-test.org/login", match: .domain)]
        )
        try await fixture.insertLogin(
            id: "cipher-exact-path",
            name: "Exact Admin",
            username: "u2",
            password: "p2",
            uris: [PlaintextUri(uri: "https://portal.exact-test.org/admin", match: .exact)]
        )
        try await fixture.insertLogin(
            id: "cipher-exact-root",
            name: "Exact Root",
            username: "u3",
            password: "p3",
            uris: [PlaintextUri(uri: "https://root.root-test.org/", match: .exact)]
        )
        try await fixture.insertLogin(
            id: "cipher-starts-path",
            name: "StartsWith Billing",
            username: "u4",
            password: "p4",
            uris: [PlaintextUri(uri: "https://apps.starts-test.org/billing", match: .startsWith)]
        )
        try await fixture.insertLogin(
            id: "cipher-host-port",
            name: "Host With Port",
            username: "u5",
            password: "p5",
            uris: [PlaintextUri(uri: "https://svc.host-test.org:8443/api", match: .host)]
        )
        try await fixture.insertLogin(
            id: "cipher-redos",
            name: "Evil ReDoS",
            username: "u6",
            password: "p6",
            uris: [
                PlaintextUri(uri: #"(a+)+$"#, match: .regex),
                PlaintextUri(uri: #"([a-z]+)\1"#, match: .regex),
                PlaintextUri(uri: #"(?=(?=a))"#, match: .regex),
                PlaintextUri(uri: String(repeating: "a", count: 257), match: .regex),
            ]
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "URI hardening test")

        // 1. HTTPS-saved credential rejected on explicit `http://` query, allowed on `https://` and bare host.
        let downgrade = try await fixture.reader.candidates(forDomain: "http://app.secure-test.org/login", kind: .password)
        #expect(downgrade.isEmpty)
        let httpsMatch = try await fixture.reader.candidates(forDomain: "https://app.secure-test.org/login", kind: .password)
        #expect(httpsMatch.map(\.cipherID) == ["cipher-https-domain"])
        let bareDomainMatch = try await fixture.reader.candidates(forDomain: "app.secure-test.org", kind: .password)
        #expect(bareDomainMatch.map(\.cipherID) == ["cipher-https-domain"])

        // 2. `.exact` with non-root path is NOT degraded on host-only query; exact URL matches; root-only `.exact` still matches host-only.
        let exactHostOnly = try await fixture.reader.candidates(forDomain: "portal.exact-test.org", kind: .password)
        #expect(exactHostOnly.isEmpty)
        let exactWrongPath = try await fixture.reader.candidates(forDomain: "https://portal.exact-test.org/other", kind: .password)
        #expect(exactWrongPath.isEmpty)
        let exactRightPath = try await fixture.reader.candidates(forDomain: "https://portal.exact-test.org/admin", kind: .password)
        #expect(exactRightPath.map(\.cipherID) == ["cipher-exact-path"])
        let exactRootHostOnly = try await fixture.reader.candidates(forDomain: "root.root-test.org", kind: .password)
        #expect(exactRootHostOnly.map(\.cipherID) == ["cipher-exact-root"])

        // 3. `.startsWith` with non-root path is NOT degraded on host-only query; matching prefix succeeds.
        let startsHostOnly = try await fixture.reader.candidates(forDomain: "apps.starts-test.org", kind: .password)
        #expect(startsHostOnly.isEmpty)
        let startsMatched = try await fixture.reader.candidates(forDomain: "https://apps.starts-test.org/billing/invoices", kind: .password)
        #expect(startsMatched.map(\.cipherID) == ["cipher-starts-path"])

        // 4. `.host` with explicit non-default port requires matching port (rejected without port or with default port).
        let hostWithoutPort = try await fixture.reader.candidates(forDomain: "svc.host-test.org", kind: .password)
        #expect(hostWithoutPort.isEmpty)
        let hostDefaultPort = try await fixture.reader.candidates(forDomain: "https://svc.host-test.org/api", kind: .password)
        #expect(hostDefaultPort.isEmpty)
        let hostMatchingPort = try await fixture.reader.candidates(forDomain: "https://svc.host-test.org:8443/other", kind: .password)
        #expect(hostMatchingPort.map(\.cipherID) == ["cipher-host-port"])

        // 5. ReDoS patterns (`(a+)+$`, backreferences, nested lookaround, >256 chars) are rejected safely
        // even on inputs that would match and trigger backtracking if compiled.
        let redosProbe = try await fixture.reader.candidates(
            forDomain: "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaab.redos-test.org/aaaaaa",
            kind: .password
        )
        #expect(redosProbe.isEmpty)

        // 6. VaultReaderError.storageError scrubs secret-like payloads via LogRedaction.
        let leakedEnc = "2.AAAAAAAAAAAAAAAAAAAAAA==|BBBBBBBBBBBBBBBBBBBBBB==|CCCCCCCCCCCCCCCCCCCCCC=="
        let err = VaultReaderError.storageError("sqlite failed for \(leakedEnc)")
        #expect(err.errorDescription?.contains(leakedEnc) == false)
        #expect(err.errorDescription?.contains("<redacted>") == true)
    }

    @Test("Master Password reprompt items are rejected across fillPassword, fillOneTimeCode, and assertPasskey")
    func repromptEnforcedAcrossAutoFillOperations() async throws {
        let fixture = try await VaultReaderTestFixture()
        defer { Task { await fixture.cleanup() } }

        let credID = Data("reprompt-pk-cred-id".utf8)
        let (passkey, _) = try VaultReaderTestFixture.makePasskey(
            rpID: "vip.example.com",
            rpName: "VIP Bank",
            userName: "vip@example.com",
            credentialID: credID
        )
        try await fixture.insertLogin(
            id: "cipher-reprompt-fill",
            name: "VIP Bank",
            username: "vip@example.com",
            password: "UltraSecretPassword!1",
            totp: "JBSWY3DPEHPK3PXP",
            uris: [PlaintextUri(uri: "https://vip.example.com/login", match: .domain)],
            passkeys: [passkey],
            reprompt: 1
        )

        _ = try await fixture.publishLease()
        _ = try await fixture.reader.unlockWithBiometrics(reason: "Reprompt enforcement test")

        let pwRecordID = CredentialRecordIdentifier.encode(
            accountID: fixture.accountID,
            cipherID: "cipher-reprompt-fill",
            kind: .password,
            serviceIdentifier: "vip.example.com",
            user: "vip@example.com"
        )
        let otpRecordID = CredentialRecordIdentifier.encode(
            accountID: fixture.accountID,
            cipherID: "cipher-reprompt-fill",
            kind: .oneTimeCode,
            serviceIdentifier: "vip.example.com",
            user: "vip@example.com"
        )
        let pkRecordID = CredentialRecordIdentifier.encode(
            accountID: fixture.accountID,
            cipherID: "cipher-reprompt-fill",
            kind: .passkey,
            serviceIdentifier: "vip.example.com",
            user: "vip@example.com"
        )
        let challengeHash = Data(SHA256.hash(data: Data("reprompt-pk-challenge".utf8)))

        await #expect(throws: VaultReaderError.repromptRequired) {
            _ = try await fixture.reader.fillPassword(cipherID: "cipher-reprompt-fill")
        }
        await #expect(throws: VaultReaderError.repromptRequired) {
            _ = try await fixture.reader.fillPassword(
                recordIdentifier: pwRecordID,
                serviceIdentifier: "vip.example.com",
                user: "vip@example.com"
            )
        }
        await #expect(throws: VaultReaderError.repromptRequired) {
            _ = try await fixture.reader.fillOneTimeCode(cipherID: "cipher-reprompt-fill")
        }
        await #expect(throws: VaultReaderError.repromptRequired) {
            _ = try await fixture.reader.fillOneTimeCode(
                recordIdentifier: otpRecordID,
                serviceIdentifier: "vip.example.com",
                user: "vip@example.com"
            )
        }
        await #expect(throws: VaultReaderError.repromptRequired) {
            _ = try await fixture.reader.assertPasskey(
                recordIdentifier: pkRecordID,
                rpID: "vip.example.com",
                credentialID: credID,
                clientDataHash: challengeHash
            )
        }
        await #expect(throws: VaultReaderError.repromptRequired) {
            _ = try await fixture.reader.assertPasskey(
                recordIdentifier: nil,
                rpID: "vip.example.com",
                credentialID: credID,
                clientDataHash: challengeHash
            )
        }
    }
}
