import Foundation
import Testing
import VaultPrimitives
import VaultTestSupport
@testable import VaultAutoFillEngine

@Suite("AutoFillSnapshotStore (OVS2)")
struct AutoFillSnapshotStoreTests {
    private func makeEncryptedLoginCipher(
        id: String,
        title: String,
        username: String,
        password: String,
        uri: String,
        totp: String? = nil,
        reprompt: Int = 0,
        key: SymmetricCryptoKey
    ) throws -> AutoFillSnapshotCipher {
        let encName = try SymmetricCrypto.encrypt(title, using: key)
        let encUser = try SymmetricCrypto.encrypt(username, using: key)
        let encPass = try SymmetricCrypto.encrypt(password, using: key)
        let encURI = try SymmetricCrypto.encrypt(uri, using: key)
        let encTOTP = try totp.map { try SymmetricCrypto.encrypt($0, using: key) }
        let payload = CipherPayload(
            login: LoginModel(
                username: encUser,
                password: encPass,
                totp: encTOTP,
                uris: [LoginUriModel(uri: encURI, match: .domain)]
            )
        )
        return AutoFillSnapshotCipher(
            id: id,
            type: CipherType.login.rawValue,
            reprompt: reprompt,
            revisionDate: "2026-06-01T12:00:00Z",
            encName: encName.stringValue,
            encNotes: try SymmetricCrypto.encrypt("top-secret-note-\(id)", using: key).stringValue,
            encBlob: try payload.encodedJSON(),
            encCipherKey: nil
        )
    }

    @Test("Publishes OVS1 for 500 items, excludes SSH keys, indexes in memory, and loads single cipher via pread")
    func publishOpenIndexAndPread() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVS1-Publish")
        defer { TempTestDirectory.remove(dir) }

        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-1", userKey: userKey)

        var ciphers: [AutoFillSnapshotCipher] = []
        ciphers.reserveCapacity(501)
        for i in 0..<500 {
            ciphers.append(try makeEncryptedLoginCipher(
                id: "cipher-\(i)",
                title: "Service \(i)",
                username: "user\(i)@example.com",
                password: "SecretPassword!\(i)",
                uri: "https://app\(i).example.com/login",
                totp: i == 42 ? "JBSWY3DPEHPK3PXP" : nil,
                key: userKey
            ))
        }
        // SSH key must be excluded from AutoFill snapshots.
        let sshCipher = AutoFillSnapshotCipher(
            id: "ssh-1",
            type: CipherType.sshKey.rawValue,
            revisionDate: "2026-06-01T12:00:00Z",
            encName: try SymmetricCrypto.encrypt("My SSH Key", using: userKey).stringValue,
            encBlob: try CipherPayload(sshKey: SshKeyModel(
                privateKey: try SymmetricCrypto.encrypt("PRIVATE-SSH-KEY", using: userKey)
            )).encodedJSON()
        )
        ciphers.append(sshCipher)

        let store = AutoFillSnapshotStore(directoryURL: dir)
        #expect(await store.hasSnapshot(accountID: "acct-1") == false)

        let input = AutoFillSnapshotBuildInput(
            accountID: "acct-1",
            equivalentDomains: [["example.com", "example.org"]],
            recentCipherIDs: ["cipher-42", "cipher-7"],
            ciphers: ciphers
        )
        try await store.publish(input, keyring: keyring)
        #expect(await store.hasSnapshot(accountID: "acct-1") == true)

        // Verify zero plaintext secret leakage on disk.
        let fileURL = AutoFillSnapshotStore.snapshotURL(in: dir, accountID: "acct-1")
        let rawFile = try Data(contentsOf: fileURL)
        #expect(rawFile.prefix(4) == Data("OVS2".utf8))
        #expect(rawFile.range(of: Data("SecretPassword!42".utf8)) == nil)
        #expect(rawFile.range(of: Data("JBSWY3DPEHPK3PXP".utf8)) == nil)
        #expect(rawFile.range(of: Data("top-secret-note-cipher-42".utf8)) == nil)
        #expect(rawFile.range(of: Data("PRIVATE-SSH-KEY".utf8)) == nil)

        let reader = try await store.openSnapshot(accountID: "acct-1", keyring: keyring)
        #expect(await reader.allRecords().count == 500)
        #expect(await reader.record(forCipherID: "ssh-1") == nil)

        let rec42 = try #require(await reader.record(forCipherID: "cipher-42"))
        #expect(rec42.title == "Service 42")
        #expect(rec42.username == "user42@example.com")
        #expect(rec42.hasPassword == true)
        #expect(rec42.hasTOTP == true)

        let hostHits = await reader.records(forHost: "app42.example.com")
        #expect(hostHits.map(\.id) == ["cipher-42"])

        let baseHits = await reader.records(forBaseDomain: "example.com")
        #expect(baseHits.count == 500)

        let recents = await reader.recentLoginRecords(limit: 10)
        #expect(recents.map(\.id) == ["cipher-42", "cipher-7"])

        let blob = try #require(try await reader.loadCipher(id: "cipher-42"))
        let recordInput = try #require(blob.toRecordInput(accountID: "acct-1"))
        let detail = try await keyring.decryptDetail(accountID: "acct-1", record: recordInput)
        #expect(detail.login?.password == "SecretPassword!42")
        #expect(detail.login?.totp == "JBSWY3DPEHPK3PXP")

        await reader.close()
        await store.deleteSnapshot(accountID: "acct-1")
        #expect(await store.hasSnapshot(accountID: "acct-1") == false)
    }

    @Test("Rejects wrong key, tampered index/header, truncation, and legacy OVSN magic")
    func rejectsTamperingAndWrongKey() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVS1-Tamper")
        defer { TempTestDirectory.remove(dir) }

        let keyring = VaultKeyring()
        let keyA = try SymmetricCryptoKey.random()
        let keyB = try SymmetricCryptoKey.random()
        defer { keyA.erase(); keyB.erase() }
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)
        _ = try await keyring.unlock(accountID: "acct-b", userKey: keyB)

        let store = AutoFillSnapshotStore(directoryURL: dir)
        let cipher = try makeEncryptedLoginCipher(
            id: "c1", title: "GitHub", username: "dev", password: "pw", uri: "https://github.com", key: keyA
        )
        try await store.publish(AutoFillSnapshotBuildInput(accountID: "acct-a", ciphers: [cipher]), keyring: keyring)

        let fileURL = AutoFillSnapshotStore.snapshotURL(in: dir, accountID: "acct-a")
        let original = try Data(contentsOf: fileURL)

        // Wrong key (re-unlock acct-a with keyB)
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyB)
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: "acct-a", keyring: keyring)
        }
        _ = try await keyring.unlock(accountID: "acct-a", userKey: keyA)

        // Tampered sealed index byte
        var tampered = original
        tampered[12] ^= 0xFF
        try tampered.write(to: fileURL)
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: "acct-a", keyring: keyring)
        }

        // Legacy OVSN magic -> unsupportedSnapshotVersion
        var legacy = original
        legacy.replaceSubrange(0..<4, with: Data("OVSN".utf8))
        try legacy.write(to: fileURL)
        await #expect(throws: SecurityBridgeError.unsupportedSnapshotVersion) {
            _ = try await store.openSnapshot(accountID: "acct-a", keyring: keyring)
        }

        // Truncated file
        try original.prefix(6).write(to: fileURL)
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: "acct-a", keyring: keyring)
        }
    }

    @Test("Rejects any byte tampering across the fully GCM-authenticated OVS2 snapshot")
    func rejectsTamperedCipherSectionReprompt() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVS2-FullGCMTamper")
        defer { TempTestDirectory.remove(dir) }

        let keyring = VaultKeyring()
        let key = try SymmetricCryptoKey.random()
        defer { key.erase() }
        _ = try await keyring.unlock(accountID: "acct-rep", userKey: key)

        let store = AutoFillSnapshotStore(directoryURL: dir)
        let cipher = try makeEncryptedLoginCipher(
            id: "c-reprompt",
            title: "Bank",
            username: "alice",
            password: "pw",
            uri: "https://bank.example",
            reprompt: 1,
            key: key
        )
        try await store.publish(
            AutoFillSnapshotBuildInput(accountID: "acct-rep", ciphers: [cipher]),
            keyring: keyring
        )

        // Flip a byte near the end of the file (previously unauthenticated cipherSection in OVS1)
        let fileURL = AutoFillSnapshotStore.snapshotURL(in: dir, accountID: "acct-rep")
        var bytes = try Data(contentsOf: fileURL)
        bytes[bytes.count - 20] ^= 0xFF
        try bytes.write(to: fileURL)

        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: "acct-rep", keyring: keyring)
        }
    }

    @Test("Decodes UUID-formatted passkey credentialId identically to 16 bytes across Keyring and SnapshotStore")
    func decodesUUIDPasskeyCredentialIDConsistently() {
        let uuid = UUID()
        let expectedBytes = withUnsafeBytes(of: uuid.uuid) { Data($0) }
        #expect(expectedBytes.count == 16)

        let snapshotBytes = AutoFillSnapshotStore.decodeCredentialIDBytes(uuid.uuidString)
        let keyringCanonical = VaultKeyring.canonicalCredentialID(uuid.uuidString)

        #expect(snapshotBytes == expectedBytes)
        #expect(keyringCanonical == Base64URL.encode(expectedBytes))
    }

    @Test("CredentialCandidate.rowID uniquely identifies password, TOTP, and multiple passkeys on one cipher")
    func credentialCandidateRowIDUniqueness() {
        let recID = CredentialRecordIdentifier.encode(accountID: "acct-1", cipherID: "cipher-1", kind: .password)
        let pw = CredentialCandidate(id: recID, cipherID: "cipher-1", accountID: "acct-1", kind: .password, title: "Ex")
        let otp = CredentialCandidate(id: recID, cipherID: "cipher-1", accountID: "acct-1", kind: .oneTimeCode, title: "Ex")
        let pk1 = CredentialCandidate(id: recID, cipherID: "cipher-1", accountID: "acct-1", kind: .passkey, title: "Ex", credentialID: Data([1, 2, 3]))
        let pk2 = CredentialCandidate(id: recID, cipherID: "cipher-1", accountID: "acct-1", kind: .passkey, title: "Ex", credentialID: Data([4, 5, 6]))

        let rowIDs = Set([pw.rowID, otp.rowID, pk1.rowID, pk2.rowID])
        #expect(rowIDs.count == 4)
    }
}
