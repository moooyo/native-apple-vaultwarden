import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("VaultKeyring Lifecycle & Core Crypto")
struct VaultKeyringLifecycleTests {
    // MARK: - Helpers

    private static func makeProtectedUserKey(
        password: String,
        email: String,
        parameters: KdfParameters
    ) throws -> (userKey: SymmetricCryptoKey, protectedUserKey: EncString) {
        let masterKey = try KDF.deriveMasterKey(
            password: password,
            email: email,
            parameters: parameters
        )
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }

        let userKey = try SymmetricCryptoKey.random()
        let raw = userKey.withCombinedBytes { Data($0) }
        let protected = try SymmetricCrypto.encrypt(raw, using: stretched)
        return (userKey, protected)
    }

    private static func encryptPrivateKey(
        _ pair: borrowing RSAKeyPair,
        using userKey: SymmetricCryptoKey
    ) throws -> EncString {
        var pkcs8 = pair.privateKeyPKCS8.withUnsafeBytes { Data($0) }
        defer { pkcs8.withUnsafeMutableBytes(SecureBytes.erase) }
        return try SymmetricCrypto.encrypt(pkcs8, using: userKey)
    }

    // MARK: - Password Unlock (PBKDF2 & Argon2id)

    @Test("Unlock with PBKDF2-SHA256 succeeds and rejects wrong password")
    func unlockPBKDF2() async throws {
        let keyring = VaultKeyring()
        let params = KdfParameters.pbkdf2(iterations: KDF.minimumPBKDF2Iterations)
        let (expectedUserKey, protectedUserKey) = try Self.makeProtectedUserKey(
            password: "correct horse battery staple",
            email: "Alice@Example.com",
            parameters: params
        )
        defer { expectedUserKey.erase() }

        // Wrong password fails cleanly.
        await #expect(throws: VaultKeyringError.unlockFailed) {
            try await keyring.unlock(
                accountID: "acct-pbkdf2",
                password: "wrong password",
                email: "alice@example.com",
                parameters: params,
                protectedUserKey: protectedUserKey
            )
        }
        #expect(await !keyring.isUnlocked(accountID: "acct-pbkdf2"))

        // Correct password with whitespace/casing variation succeeds.
        let generation = try await keyring.unlock(
            accountID: "acct-pbkdf2",
            password: "correct horse battery staple",
            email: "  ALICE@example.com  ",
            parameters: params,
            protectedUserKey: protectedUserKey
        )
        #expect(generation >= 1)
        #expect(await keyring.isUnlocked(accountID: "acct-pbkdf2"))
        #expect(await keyring.generation(for: "acct-pbkdf2") == generation)

        let exported = try await keyring.exportUserKeyForWrapping(accountID: "acct-pbkdf2")
        defer { exported.erase() }
        #expect(exported == expectedUserKey)
    }

    @Test("Unlock with Argon2id succeeds and rejects wrong password")
    func unlockArgon2id() async throws {
        let keyring = VaultKeyring()
        let params = KdfParameters.argon2id(iterations: 1, memoryMiB: 16, parallelism: 1)
        let (expectedUserKey, protectedUserKey) = try Self.makeProtectedUserKey(
            password: "argon2-master-password",
            email: "bob@example.com",
            parameters: params
        )
        defer { expectedUserKey.erase() }

        await #expect(throws: VaultKeyringError.unlockFailed) {
            try await keyring.unlock(
                accountID: "acct-argon2",
                password: "not-the-password",
                email: "bob@example.com",
                parameters: params,
                protectedUserKey: protectedUserKey
            )
        }

        let gen = try await keyring.unlock(
            accountID: "acct-argon2",
            password: "argon2-master-password",
            email: "bob@example.com",
            parameters: params,
            protectedUserKey: protectedUserKey
        )
        #expect(gen == 1)
        #expect(await keyring.isUnlocked(accountID: "acct-argon2"))

        let exported = try await keyring.exportUserKeyForWrapping(accountID: "acct-argon2")
        defer { exported.erase() }
        #expect(exported == expectedUserKey)
    }

    @Test("Unlock validates user key length and rejects erased zero keys")
    func unlockValidationErrors() async throws {
        let keyring = VaultKeyring()

        // Erased zero key must be rejected.
        let erasedKey = try SymmetricCryptoKey.random()
        erasedKey.erase()
        await #expect(throws: VaultKeyringError.invalidUserKey) {
            try await keyring.unlock(accountID: "acct-zero", userKey: erasedKey)
        }

        // Non-erased all-zero key must also be rejected.
        let allZeroKey = try SymmetricCryptoKey(combined: Data(count: 64))
        await #expect(throws: VaultKeyringError.invalidUserKey) {
            try await keyring.unlock(accountID: "acct-all-zero", userKey: allZeroKey)
        }

        // Protected payload with wrong byte length (32 instead of 64) fails with .invalidUserKey.
        let params = KdfParameters.pbkdf2(iterations: KDF.minimumPBKDF2Iterations)
        let masterKey = try KDF.deriveMasterKey(password: "pw", email: "a@b.com", parameters: params)
        let stretched = KeyStretch.stretchMasterKey(masterKey)
        defer { stretched.erase() }
        let shortProtected = try SymmetricCrypto.encrypt(Data(repeating: 0xAB, count: 32), using: stretched)

        await #expect(throws: VaultKeyringError.invalidUserKey) {
            try await keyring.unlock(
                accountID: "acct-short",
                password: "pw",
                email: "a@b.com",
                parameters: params,
                protectedUserKey: shortProtected
            )
        }

        // Unsupported encryption type surfaces .unsupportedEncryptionType.
        let unsupported = EncString(
            type: .aesCbc256_B64,
            iv: Data(repeating: 1, count: 16),
            ciphertext: Data(repeating: 2, count: 32),
            mac: nil
        )
        await #expect(throws: VaultKeyringError.unsupportedEncryptionType(0)) {
            try await keyring.unlock(
                accountID: "acct-unsupported",
                password: "pw",
                email: "a@b.com",
                parameters: params,
                protectedUserKey: unsupported
            )
        }
    }

    // MARK: - Multi-Account Isolation & Key Copy Independence

    @Test("Multi-account isolation and isolated user key copies on unlock/export/lock")
    func multiAccountIsolation() async throws {
        let keyring = VaultKeyring()
        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()

        try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        // Erasing the caller's original keys must not affect the keyring's internal copies.
        keyA.erase()
        keyB.erase()

        #expect(await keyring.unlockedAccountIDs() == ["acct-a", "acct-b"])

        let encA = try await keyring.encryptString("secret-for-a", accountID: "acct-a")
        let encB = try await keyring.encryptString("secret-for-b", accountID: "acct-b")

        // Cross-account decryption must fail.
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptString(encA, accountID: "acct-b")
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptString(encB, accountID: "acct-a")
        }

        #expect(try await keyring.decryptString(encA, accountID: "acct-a") == "secret-for-a")
        #expect(try await keyring.decryptString(encB, accountID: "acct-b") == "secret-for-b")

        // Exported key survives locking the keyring.
        let exportedA = try await keyring.exportUserKeyForWrapping(accountID: "acct-a")
        defer { exportedA.erase() }

        await keyring.lock(accountID: "acct-a")
        #expect(await !keyring.isUnlocked(accountID: "acct-a"))
        #expect(await keyring.generation(for: "acct-a") == nil)
        #expect(await keyring.isUnlocked(accountID: "acct-b"))
        #expect(await keyring.unlockedAccountIDs() == ["acct-b"])

        // Exported copy still decrypts encA after acct-a is locked.
        #expect(try SymmetricCrypto.decryptString(encA, using: exportedA) == "secret-for-a")

        // Locked account operations throw .locked while acct-b keeps working.
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await keyring.decryptString(encA, accountID: "acct-a")
        }
        #expect(try await keyring.decryptString(encB, accountID: "acct-b") == "secret-for-b")

        // lockAll clears remaining accounts.
        await keyring.lockAll()
        #expect(await keyring.unlockedAccountIDs().isEmpty)
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await keyring.decryptString(encB, accountID: "acct-b")
        }
    }

    // MARK: - RSA Organization Key Unwrap & Organization Encryption

    @Test("RSA OAEP-SHA1 and OAEP-SHA256 organization key unwrap and org cipher decrypt")
    func rsaOrgKeyUnwrapAndDecrypt() async throws {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }

        let rsaPair = try RSACrypto.generateKeyPair()
        let protectedPrivateKey = try Self.encryptPrivateKey(rsaPair, using: userKey)

        let orgKey1 = try SymmetricCryptoKey.random()
        let orgKey2 = try SymmetricCryptoKey.random()
        defer {
            orgKey1.erase()
            orgKey2.erase()
        }

        let rawOrg1 = orgKey1.withCombinedBytes { Data($0) }
        let rawOrg2 = orgKey2.withCombinedBytes { Data($0) }
        let encOrg1 = try RSACrypto.encrypt(rawOrg1, publicKeySPKI: rsaPair.publicKeySPKI, type: .rsa2048_OaepSha1_B64)
        let encOrg2 = try RSACrypto.encrypt(rawOrg2, publicKeySPKI: rsaPair.publicKeySPKI, type: .rsa2048_OaepSha256_B64)

        // Unlock without private key first -> decryptRSA & installOrganizationKeys without private key fail.
        try await keyring.unlock(accountID: "acct-org", userKey: userKey)
        await #expect(throws: VaultKeyringError.privateKeyUnavailable) {
            _ = try await keyring.decryptRSA(encOrg1, accountID: "acct-org")
        }
        await #expect(throws: VaultKeyringError.privateKeyUnavailable) {
            try await keyring.installOrganizationKeys(
                accountID: "acct-org",
                protectedOrgKeys: ["org-1": encOrg1]
            )
        }

        // Install private key + org-1 (OAEP-SHA1) and org-2 (OAEP-SHA256).
        try await keyring.installOrganizationKeys(
            accountID: "acct-org",
            protectedPrivateKey: protectedPrivateKey,
            protectedOrgKeys: ["org-1": encOrg1, "org-2": encOrg2]
        )

        // Direct decryptRSA works for both SHA1 and SHA256 OAEP.
        #expect(try await keyring.decryptRSA(encOrg1, accountID: "acct-org") == rawOrg1)
        #expect(try await keyring.decryptRSA(encOrg2, accountID: "acct-org") == rawOrg2)

        // Encrypt with org-1 and org-2 keys, verify isolation from userKey and between orgs.
        let org1Ciphertext = try await keyring.encryptString(
            "shared-org-1-secret",
            accountID: "acct-org",
            organizationID: "org-1"
        )
        let org2Ciphertext = try await keyring.encryptString(
            "shared-org-2-secret",
            accountID: "acct-org",
            organizationID: "org-2"
        )

        #expect(try SymmetricCrypto.decryptString(org1Ciphertext, using: orgKey1) == "shared-org-1-secret")
        #expect(try await keyring.decryptString(org1Ciphertext, accountID: "acct-org", organizationID: "org-1") == "shared-org-1-secret")
        #expect(try await keyring.decryptString(org2Ciphertext, accountID: "acct-org", organizationID: "org-2") == "shared-org-2-secret")

        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptString(org1Ciphertext, accountID: "acct-org", organizationID: "org-2")
        }
        await #expect(throws: VaultKeyringError.organizationKeyUnavailable("org-missing")) {
            _ = try await keyring.decryptString(org1Ciphertext, accountID: "acct-org", organizationID: "org-missing")
        }

        // Replacing existing org keys revokes org-2 while retaining org-1.
        try await keyring.installOrganizationKeys(
            accountID: "acct-org",
            protectedOrgKeys: ["org-1": encOrg1],
            replaceExisting: true
        )
        #expect(try await keyring.decryptString(org1Ciphertext, accountID: "acct-org", organizationID: "org-1") == "shared-org-1-secret")
        await #expect(throws: VaultKeyringError.organizationKeyUnavailable("org-2")) {
            _ = try await keyring.decryptString(org2Ciphertext, accountID: "acct-org", organizationID: "org-2")
        }
    }

    // MARK: - Per-Item Cipher Key Wrap / Unwrap

    @Test("Per-item cipher key wrap/unwrap round-trip for personal and organization scopes")
    func perItemCipherKeyWrapUnwrap() async throws {
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        let rsaPair = try RSACrypto.generateKeyPair()
        let orgKey = try SymmetricCryptoKey.random()
        defer {
            userKey.erase()
            orgKey.erase()
        }

        let protectedPriv = try Self.encryptPrivateKey(rsaPair, using: userKey)
        let encOrgKey = try RSACrypto.encrypt(
            orgKey.withCombinedBytes { Data($0) },
            publicKeySPKI: rsaPair.publicKeySPKI,
            type: .rsa2048_OaepSha256_B64
        )
        try await keyring.unlock(
            accountID: "acct-1",
            userKey: userKey,
            protectedPrivateKey: protectedPriv,
            protectedOrgKeys: ["org-a": encOrgKey]
        )

        // Personal per-item key
        let personalItemKey = try SymmetricCryptoKey.random()
        defer { personalItemKey.erase() }
        let wrappedPersonal = try await keyring.wrapCipherKey(personalItemKey, accountID: "acct-1")
        let unwrappedPersonal = try await keyring.unwrapCipherKey(wrappedPersonal, accountID: "acct-1")
        defer { unwrappedPersonal.erase() }
        #expect(unwrappedPersonal == personalItemKey)

        let encrypted = try await keyring.encryptString(
            "per-item-secret",
            accountID: "acct-1",
            cipherKey: unwrappedPersonal
        )
        #expect(try await keyring.decryptString(encrypted, accountID: "acct-1", cipherKey: personalItemKey) == "per-item-secret")
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.decryptString(encrypted, accountID: "acct-1")
        }

        // Organization per-item key
        let orgItemKey = try SymmetricCryptoKey.random()
        defer { orgItemKey.erase() }
        let wrappedOrg = try await keyring.wrapCipherKey(orgItemKey, accountID: "acct-1", organizationID: "org-a")
        let unwrappedOrg = try await keyring.unwrapCipherKey(wrappedOrg, accountID: "acct-1", organizationID: "org-a")
        defer { unwrappedOrg.erase() }
        #expect(unwrappedOrg == orgItemKey)

        // Unwrapping org-wrapped cipher key with userKey must fail.
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.unwrapCipherKey(wrappedOrg, accountID: "acct-1")
        }

        // Wrapping an erased cipher key or wrapping with an erased wrapping key must fail.
        let erasedItemKey = try SymmetricCryptoKey.random()
        erasedItemKey.erase()
        await #expect(throws: VaultKeyringError.encryptionFailed) {
            _ = try await keyring.wrapCipherKey(erasedItemKey, accountID: "acct-1")
        }

        let liveItemKey = try SymmetricCryptoKey.random()
        let erasedWrappingKey = try SymmetricCryptoKey.random()
        erasedWrappingKey.erase()
        defer { liveItemKey.erase() }
        #expect(throws: VaultKeyringError.encryptionFailed) {
            _ = try VaultKeyring.wrapSymmetricKey(liveItemKey, using: erasedWrappingKey)
        }
    }

    // MARK: - Passkey Handoff Seal / Open

    @Test("Passkey handoff seal/open round-trip, purpose domain separation, and cross-account isolation")
    func passkeyHandoffSealOpen() async throws {
        let keyring = VaultKeyring()
        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer {
            keyA.erase()
            keyB.erase()
        }

        try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        let payload = Data("{\"rpId\":\"example.com\",\"credentialId\":\"cred-123\"}".utf8)
        let envelope = try await keyring.sealPasskeyHandoff(payload, accountID: "acct-a")

        // Envelope cannot be decrypted directly with userKey (HKDF domain separation).
        #expect(throws: CryptoError.macMismatch) {
            _ = try SymmetricCrypto.decrypt(envelope, using: keyA)
        }

        // Opens cleanly under acct-a, fails under acct-b.
        #expect(try await keyring.openPasskeyHandoff(envelope, accountID: "acct-a") == payload)
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.openPasskeyHandoff(envelope, accountID: "acct-b")
        }

        // Domain separation across HandoffKeyPurpose cases (.passkeyHandoff, .passwordSave, .writeOnlyBoxKey).
        let passwordSaveEnvelope = try await keyring.sealPasskeyHandoff(
            payload,
            accountID: "acct-a",
            purpose: .passwordSave
        )
        let writeOnlyBoxEnvelope = try await keyring.sealPasskeyHandoff(
            payload,
            accountID: "acct-a",
            purpose: .writeOnlyBoxKey
        )

        #expect(
            try await keyring.openPasskeyHandoff(
                passwordSaveEnvelope,
                accountID: "acct-a",
                purpose: .passwordSave
            ) == payload
        )
        #expect(
            try await keyring.openPasskeyHandoff(
                writeOnlyBoxEnvelope,
                accountID: "acct-a",
                purpose: .writeOnlyBoxKey
            ) == payload
        )

        // Cross-purpose opening must fail for every mismatched pair.
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.openPasskeyHandoff(envelope, accountID: "acct-a", purpose: .passwordSave)
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.openPasskeyHandoff(envelope, accountID: "acct-a", purpose: .writeOnlyBoxKey)
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.openPasskeyHandoff(passwordSaveEnvelope, accountID: "acct-a", purpose: .passkeyHandoff)
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.openPasskeyHandoff(passwordSaveEnvelope, accountID: "acct-a", purpose: .writeOnlyBoxKey)
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.openPasskeyHandoff(writeOnlyBoxEnvelope, accountID: "acct-a", purpose: .passkeyHandoff)
        }
        await #expect(throws: VaultKeyringError.decryptionFailed) {
            _ = try await keyring.openPasskeyHandoff(writeOnlyBoxEnvelope, accountID: "acct-a", purpose: .passwordSave)
        }

        await keyring.lock(accountID: "acct-a")
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await keyring.openPasskeyHandoff(envelope, accountID: "acct-a")
        }
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await keyring.openPasskeyHandoff(passwordSaveEnvelope, accountID: "acct-a", purpose: .passwordSave)
        }
        await #expect(throws: VaultKeyringError.locked) {
            _ = try await keyring.openPasskeyHandoff(writeOnlyBoxEnvelope, accountID: "acct-a", purpose: .writeOnlyBoxKey)
        }
    }

    // MARK: - AsyncStream<VaultLockEvent> Multicast

    @Test("Multicast AsyncStream<VaultLockEvent> delivers unlock, lock, and lockAll to multiple subscribers")
    func lockEventMulticast() async throws {
        let keyring = VaultKeyring()
        let stream1 = await keyring.events()
        let stream2 = await keyring.events()

        let collector1 = Task<[VaultLockEvent], Never> {
            var collected: [VaultLockEvent] = []
            for await event in stream1 {
                collected.append(event)
                if collected.count == 4 { break }
            }
            return collected
        }

        let collector2 = Task<[VaultLockEvent], Never> {
            var collected: [VaultLockEvent] = []
            for await event in stream2 {
                collected.append(event)
                if collected.count == 4 { break }
            }
            return collected
        }

        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer {
            keyA.erase()
            keyB.erase()
        }

        let g1 = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        let g2 = try await keyring.unlock(accountID: "acct-b", userKey: keyB)
        await keyring.lock(accountID: "acct-a")
        await keyring.lockAll()

        let events1 = await collector1.value
        let events2 = await collector2.value

        let expected: [VaultLockEvent] = [
            .unlocked(accountID: "acct-a", generation: g1),
            .unlocked(accountID: "acct-b", generation: g2),
            .locked(accountID: "acct-a", generation: g2 + 1),
            .lockedAll(generation: g2 + 2),
        ]

        #expect(events1 == expected)
        #expect(events2 == expected)
    }

    @Test("Legacy 32-byte UserKey decrypts legacy Type 0 items across all read paths and fails closed on personal writes")
    func legacy32ByteUserKeyReadsLegacyEnvelopesAndBlocksWrites() async throws {
        func makeType0(_ plaintext: Data, encKey32: Data) throws -> EncString {
            let tmp = try SymmetricCryptoKey(encKey: encKey32, macKey: Data(repeating: 0x01, count: 32))
            defer { tmp.erase() }
            let type2 = try SymmetricCrypto.encrypt(plaintext, using: tmp)
            return EncString(type: .aesCbc256_B64, iv: type2.iv, ciphertext: type2.ciphertext, mac: nil)
        }

        let keyring = VaultKeyring()
        let params = KdfParameters.pbkdf2(iterations: KDF.minimumPBKDF2Iterations)
        let masterKey = try KDF.deriveMasterKey(password: "legacy-pass", email: "legacy@example.com", parameters: params)
        let masterBytes = masterKey.withUnsafeBytes { Data($0) }

        let raw32 = try SecureRandom.bytes(32)
        let encLegacyUserKey = try makeType0(raw32, encKey32: masterBytes)

        let encName = try makeType0(Data("Legacy Login".utf8), encKey32: raw32)
        let encUser = try makeType0(Data("legacy@example.com".utf8), encKey32: raw32)
        let encPass = try makeType0(Data("legacy-pass-42".utf8), encKey32: raw32)
        let encURI = try makeType0(Data("https://legacy.example.com".utf8), encKey32: raw32)
        let encFolder = try makeType0(Data("Legacy Folder".utf8), encKey32: raw32)

        _ = try await keyring.unlock(
            accountID: "acct-legacy",
            password: "legacy-pass",
            email: "legacy@example.com",
            parameters: params,
            protectedUserKey: encLegacyUserKey,
            allowLegacyUserKey: true
        )

        let payload = CipherPayload(
            login: LoginModel(
                username: encUser,
                password: encPass,
                uris: [LoginUriModel(uri: encURI, match: .domain)]
            )
        )
        let record = CipherRecordInput(
            id: "c-legacy",
            accountID: "acct-legacy",
            type: .login,
            revisionDate: Date(),
            encName: encName,
            encBlob: try payload.encodedJSON()
        )

        // All read paths MUST decrypt Type 0 legacy items cleanly.
        let summaries = try await keyring.decryptSummaries(accountID: "acct-legacy", records: [record], onMissingKey: .fail)
        #expect(summaries.first?.name == "Legacy Login")
        #expect(summaries.first?.subtitle == "legacy@example.com")

        let searchDoc = try await keyring.decryptSearchDocument(accountID: "acct-legacy", record: record)
        #expect(searchDoc.name == "Legacy Login")
        #expect(searchDoc.loginUsername == "legacy@example.com")

        let detail = try await keyring.decryptDetail(accountID: "acct-legacy", record: record)
        #expect(detail.name == "Legacy Login")
        #expect(detail.login?.password == "legacy-pass-42")

        let folders = try await keyring.decryptFolderNames(
            accountID: "acct-legacy",
            folders: [(id: "f1", encName: encFolder, revisionDate: Date())]
        )
        #expect(folders.first?.name == "Legacy Folder")

        let blindIndexes = try await keyring.computeCipherBlindIndexes(accountID: "acct-legacy", payload: payload)
        #expect(!blindIndexes.isEmpty)

        // Personal write paths MUST fail closed so non-interoperable Type 2 MACs are never emitted.
        await #expect(throws: VaultKeyringError.encryptionFailed) {
            _ = try await keyring.encryptString("forbidden", accountID: "acct-legacy")
        }
        await #expect(throws: VaultKeyringError.encryptionFailed) {
            _ = try await keyring.encryptCipher(
                accountID: "acct-legacy",
                plaintext: detail,
                sourceOrganizationID: nil
            )
        }
    }

    @Test("Extension-capped VaultKeyring enforces KDF.extensionSafeMaximumMemoryKiB against high-memory Argon2id accounts")
    func extensionCappedKeyringRejectsHighMemoryArgon2id() async throws {
        let extKeyring = VaultKeyring(maximumArgon2MemoryKiB: KDF.extensionSafeMaximumMemoryKiB)
        #expect(extKeyring.maximumArgon2MemoryKiB == 64 * 1024)

        let dummyProtected = EncString(
            type: .aesCbc256_HmacSha256_B64,
            iv: Data(repeating: 0x01, count: 16),
            ciphertext: Data(repeating: 0x02, count: 80),
            mac: Data(repeating: 0x03, count: 32)
        )

        // 128 MiB exceeds the 64 MiB extension ceiling -> fails immediately before allocating memory.
        await #expect(throws: VaultKeyringError.unlockFailed) {
            _ = try await extKeyring.unlock(
                accountID: "acct-heavy-argon",
                password: "StrongPassword!123",
                email: "heavy@example.com",
                parameters: .argon2id(iterations: 2, memoryMiB: 128, parallelism: 2),
                protectedUserKey: dummyProtected
            )
        }
    }
}
