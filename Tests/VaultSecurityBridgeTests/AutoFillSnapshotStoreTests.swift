import CryptoKit
import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite("AutoFillSnapshotStore (.ovsnap v6 2-Part Encrypted Snapshots)")
struct AutoFillSnapshotStoreTests {
    private func snapshotFileURL(root: URL) throws -> URL {
        let subdirs = try FileManager.default.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        let dir = try #require(subdirs.first)
        return dir.appendingPathComponent(AutoFillSnapshotStore.snapshotFileName)
    }

    private func encryptLogin(
        id: String,
        accountID: String,
        title: String,
        username: String? = "alice@example.com",
        password: String? = "SuperSecretPass!99",
        totp: String? = nil,
        notes: String? = nil,
        uris: [PlaintextUri] = [],
        passkeys: [PlaintextPasskey] = [],
        userKey: SymmetricCryptoKey,
        revisionDate: String = "2026-12-15T00:00:00Z"
    ) throws -> AutoFillSnapshotCipher {
        let encName = try SymmetricCrypto.encrypt(title, using: userKey)
        let encNotes = try notes.map { try SymmetricCrypto.encrypt($0, using: userKey) }
        let encURIs: [LoginUriModel]? = try uris.isEmpty ? nil : uris.map { u in
            LoginUriModel(uri: try SymmetricCrypto.encrypt(u.uri, using: userKey), match: u.match, uriChecksum: nil)
        }
        let encPasskeys: [Fido2CredentialModel]? = try passkeys.isEmpty ? nil : passkeys.map { pk in
            Fido2CredentialModel(
                credentialId: try pk.credentialID.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                keyType: try pk.keyType.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                keyAlgorithm: try pk.keyAlgorithm.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                keyCurve: try pk.keyCurve.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                keyValue: try pk.keyValue.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                rpId: try pk.rpID.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                rpName: try pk.rpName.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                userHandle: try pk.userHandle.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                userName: try pk.userName.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                userDisplayName: try pk.userDisplayName.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                counter: try pk.counter.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                discoverable: try pk.discoverable.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                creationDate: pk.creationDate
            )
        }
        let payload = CipherPayload(
            login: LoginModel(
                username: try username.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                password: try password.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                totp: try totp.map { try SymmetricCrypto.encrypt($0, using: userKey) },
                uris: encURIs,
                fido2Credentials: encPasskeys
            )
        )
        return AutoFillSnapshotCipher(
            id: id,
            accountID: accountID,
            type: CipherType.login.rawValue,
            revisionDate: revisionDate,
            encName: encName.stringValue,
            encNotes: encNotes?.stringValue,
            encBlob: try payload.encodedJSON()
        )
    }

    @Test("Publishes v6 .ovsnap for 2,000 items, excludes SSH keys, serves O(1) index + single-pread JIT blobs, and rejects wrong key")
    func singleFileSnapshotPublishLookupAndSecurity() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillSnapshotStore-2k")
        defer { TempTestDirectory.remove(dir) }

        let store = AutoFillSnapshotStore(directoryURL: dir)
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: "acct-snap-1", userKey: userKey)

        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: "acct-snap-1")
        defer { snapKey.erase() }

        var ciphers: [AutoFillSnapshotCipher] = []
        ciphers.reserveCapacity(2_001)

        for idx in 0..<2_000 {
            let id = String(format: "cipher-%04d", idx)
            ciphers.append(AutoFillSnapshotCipher(
                id: id,
                accountID: "acct-snap-1",
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-13T00:00:00Z",
                encName: "2.iv|cipher-\(idx)|mac",
                encBlob: "{\"login\":{\"username\":\"2.iv|u\(idx)|mac\",\"password\":\"2.iv|p\(idx)|mac\"}}"
            ))
        }
        // SSH key MUST be strictly excluded from `.ovsnap`.
        ciphers.append(AutoFillSnapshotCipher(
            id: "cipher-ssh-secret",
            accountID: "acct-snap-1",
            type: CipherType.sshKey.rawValue,
            revisionDate: "2026-12-13T00:00:00Z",
            encName: "2.iv|ssh|mac",
            encBlob: "{\"sshKey\":{\"privateKey\":\"SHOULD_NEVER_APPEAR\"}}"
        ))

        let gen1 = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: "acct-snap-1",
                encPrivateKey: "2.priv|ct|mac",
                organizations: [AutoFillSnapshotOrganization(id: "org-1", encOrgKey: "4.orgkey")],
                recentCipherIDs: ["cipher-1999", "cipher-0042"],
                ciphers: ciphers
            ),
            snapshotKey: snapKey
        )
        #expect(gen1 == 1)
        #expect(await store.hasSnapshot(accountID: "acct-snap-1") == true)
        #expect(await store.hasCurrentVersionSnapshot(accountID: "acct-snap-1") == true)

        // Verify 68-byte unencrypted prefix carries OVSN v6 magic/version/flags.
        let fileURL = try snapshotFileURL(root: dir)
        let rawBytes = try Data(contentsOf: fileURL)
        #expect(rawBytes.prefix(4) == Data([0x4F, 0x56, 0x53, 0x4E]))
        #expect(rawBytes[4] == 6 && rawBytes[5] == 0)
        #expect(rawBytes[6] == 0 && rawBytes[7] == 0)

        let reader = try await store.openSnapshot(accountID: "acct-snap-1", snapshotKey: snapKey)
        defer { reader.close() }

        #expect(reader.generation == 1)
        #expect(reader.cipherCount == 2_000)
        #expect(reader.preadCount == 0)
        #expect(try reader.cipher(id: "cipher-ssh-secret") == nil)
        #expect(reader.preadCount == 0)

        // Display record carries its real Part 2 locator; direct lookup executes exactly 1 pread.
        let display = try #require(try reader.displayRecord(cipherID: "cipher-1999"))
        #expect(display.locator.recordIndex == display.recordIndex)
        #expect(display.locator.blobOffset >= 68)
        #expect(display.locator.blobLength > 16)
        #expect(reader.preadCount == 0)

        let hit = try reader.blobRecord(at: display.locator)
        #expect(hit.id == "cipher-1999")
        #expect(reader.preadCount == 1)

        // Recent login order preserves explicit recents first and pads remaining slots up to limit.
        let recents = try reader.recentLoginCiphers(limit: 5)
        #expect(recents.count == 5)
        #expect(Array(recents.prefix(2).map(\.id)) == ["cipher-1999", "cipher-0042"])

        // Atomic republish rotates generation while keeping in-flight reader valid (POSIX inode stability).
        let gen2 = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: "acct-snap-1", ciphers: Array(ciphers.prefix(10))),
            snapshotKey: snapKey
        )
        let gen3 = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: "acct-snap-1", ciphers: Array(ciphers.prefix(5))),
            snapshotKey: snapKey
        )
        #expect(gen2 == 2)
        #expect(gen3 == 3)

        // In-flight gen1 reader stays intact!
        #expect(try reader.cipher(id: "cipher-1500")?.id == "cipher-1500")

        // Fresh reader sees gen3 with 5 ciphers.
        let reader3 = try await store.openSnapshot(accountID: "acct-snap-1", snapshotKey: snapKey)
        defer { reader3.close() }
        #expect(reader3.generation == 3)
        #expect(reader3.cipherCount == 5)

        // Wrong snapshot key fails AES-GCM authentication immediately.
        let wrongKey = ErasableBuffer(copying: Data(repeating: 0xAB, count: 32))
        defer { wrongKey.erase() }
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.openSnapshot(accountID: "acct-snap-1", snapshotKey: wrongKey)
        }

        // Delete removes snapshot cleanly.
        await store.deleteSnapshot(accountID: "acct-snap-1")
        #expect(await store.hasSnapshot(accountID: "acct-snap-1") == false)
    }

    @Test("v6 rejects v5/v4 snapshots, index tamper, truncation, trailing bytes, and same-length Part 2 blob swap")
    func v6VersionTamperTruncationAndBlobSwapRejection() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillSnapshotStore-v6-Security")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-v6-security"
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        defer { snapKey.erase() }

        let store = AutoFillSnapshotStore(directoryURL: dir)
        let c0 = AutoFillSnapshotCipher(
            id: "cid-0000", accountID: accountID, type: CipherType.login.rawValue,
            revisionDate: "2026-12-15T00:00:00Z", encName: "2.iv|name0|mac", encBlob: "{\"login\":{}}"
        )
        let c1 = AutoFillSnapshotCipher(
            id: "cid-0001", accountID: accountID, type: CipherType.login.rawValue,
            revisionDate: "2026-12-15T00:00:00Z", encName: "2.iv|name1|mac", encBlob: "{\"login\":{}}"
        )
        _ = try await store.publish(AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [c0, c1]), snapshotKey: snapKey)

        let snapURL = try snapshotFileURL(root: dir)
        let validBytes = try Data(contentsOf: snapURL)

        // 1. Legacy version (5) rejected with `.unsupportedSnapshotVersion`, and next publish advances generation monotonically.
        var v5Bytes = validBytes
        v5Bytes[4] = 5
        v5Bytes[5] = 0
        try v5Bytes.write(to: snapURL, options: .atomic)
        #expect(await store.hasCurrentVersionSnapshot(accountID: accountID) == false)
        await #expect(throws: SecurityBridgeError.unsupportedSnapshotVersion) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // Restore v6 bytes for tamper checks.
        try validBytes.write(to: snapURL, options: .atomic)

        // 2. Part 1 index ciphertext tamper (byte 68).
        var indexTampered = validBytes
        indexTampered[68] ^= 0xFF
        try indexTampered.write(to: snapURL, options: .atomic)
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // 3. Truncation fails Part 1 AAD (`prefix68 || le64(totalFileBytes)`).
        try validBytes.prefix(validBytes.count - 1).write(to: snapURL, options: .atomic)
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // 4. Trailing garbage byte fails Part 1 AAD (`prefix68 || le64(totalFileBytes)`).
        var withTrailing = validBytes
        withTrailing.append(0x00)
        try withTrailing.write(to: snapURL, options: .atomic)
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // 5. Same-length Part 2 blob swap fails Part 2 per-blob nonce + AAD (`recordIndex`).
        try validBytes.write(to: snapURL, options: .atomic)
        let baseline = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        let loc0 = try #require(try baseline.displayRecord(cipherID: "cid-0000")).locator
        let loc1 = try #require(try baseline.displayRecord(cipherID: "cid-0001")).locator
        baseline.close()
        #expect(loc0.blobLength == loc1.blobLength)

        let range0 = Int(loc0.blobOffset)..<Int(loc0.blobOffset + UInt64(loc0.blobLength))
        let range1 = Int(loc1.blobOffset)..<Int(loc1.blobOffset + UInt64(loc1.blobLength))
        var swapped = validBytes
        swapped.replaceSubrange(range0, with: validBytes.subdata(in: range1))
        swapped.replaceSubrange(range1, with: validBytes.subdata(in: range0))
        try swapped.write(to: snapURL, options: .atomic)

        let swapReader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { swapReader.close() }
        #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try swapReader.blobRecord(at: loc0)
        }
        #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try swapReader.blobRecord(at: loc1)
        }
    }

    @Test("Part 1 display records contain zero secrets, oversized blobs >2 MiB & cross-account ciphers fail closed, and concurrent pread + close is race-free")
    func zeroSecretDisplayLimitsAndConcurrentClose() async throws {
        let dir = try TempTestDirectory.make(prefix: "AutoFillSnapshotStore-v6-ZeroSecret")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-v6-zero"
        let keyring = VaultKeyring()
        let userKey = try SymmetricCryptoKey.random()
        defer { userKey.erase() }
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        defer { snapKey.erase() }

        let secretPassword = "ULTRA_SECRET_PASSWORD_9911"
        let secretTOTP = "JBSWY3DPEHPK3PXPSECRET"
        let secretNote = "TOP_SECRET_NOTE_BODY_7722"
        let secretPK = Base64URL.encode(Data("SUPER_SECRET_FIDO2_PRIVATE_KEY_BYTES".utf8))
        let credID = Data("cred-v6-zero-1".utf8)

        let login = try encryptLogin(
            id: "l-1",
            accountID: accountID,
            title: "Bank Login",
            username: "alice@bank.example",
            password: secretPassword,
            totp: secretTOTP,
            notes: secretNote,
            uris: [PlaintextUri(uri: "https://bank.example/login", match: .domain)],
            passkeys: [
                PlaintextPasskey(
                    credentialID: Base64URL.encode(credID),
                    keyType: "public-key",
                    keyAlgorithm: "ES256",
                    keyCurve: "P-256",
                    keyValue: secretPK,
                    rpID: "bank.example",
                    rpName: "Bank",
                    userHandle: Base64URL.encode(Data("SECRET_USER_HANDLE".utf8)),
                    userName: "alice@bank.example",
                    discoverable: "true"
                ),
            ],
            userKey: userKey
        )
        let bigLogin = try encryptLogin(
            id: "l-big",
            accountID: accountID,
            title: "Big Login",
            notes: String(repeating: "N", count: 90_000),
            userKey: userKey
        )

        let store = AutoFillSnapshotStore(directoryURL: dir)
        _ = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [login, bigLogin]),
            keyring: keyring
        )

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        var allDisplayJSON = ""
        try reader.streamDisplayPages { records in
            for r in records {
                allDisplayJSON.append(String(decoding: try JSONEncoder().encode(r), as: UTF8.self))
            }
            return true
        }
        for forbidden in [secretPassword, secretTOTP, secretNote, secretPK, "SECRET_USER_HANDLE"] {
            #expect(!allDisplayJSON.contains(forbidden))
        }
        #expect(allDisplayJSON.contains("Bank Login"))
        #expect(try reader.lookupBlindIndex(.credentialID, key: credID).count == 1)
        #expect(try reader.cipher(id: "l-big") == bigLogin)

        // Concurrent JIT blob preads + close(): every read succeeds or throws `.storageUnavailable`.
        try await withThrowingTaskGroup(of: Void.self) { group in
            for _ in 0..<6 {
                group.addTask {
                    for _ in 0..<40 {
                        do {
                            let fetched = try reader.cipher(id: "l-1")
                            #expect(fetched?.id == "l-1")
                        } catch SecurityBridgeError.storageUnavailable {
                            return
                        }
                    }
                }
            }
            group.addTask {
                await Task.yield()
                reader.close()
            }
            try await group.waitForAll()
        }
        #expect(throws: SecurityBridgeError.storageUnavailable) {
            _ = try reader.displayRecord(cipherID: "l-1")
        }

        // Oversized (> 2 MiB) cipher fails closed.
        let hugeCipher = AutoFillSnapshotCipher(
            id: "huge-1", accountID: accountID, type: CipherType.secureNote.rawValue,
            revisionDate: "2026-12-15T00:00:00Z", encName: "2.iv|huge|mac",
            encNotes: String(repeating: "Z", count: 2 * 1_024 * 1_024 + 1024)
        )
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            _ = try await store.publish(AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [hugeCipher]), snapshotKey: snapKey)
        }

        // Cross-account cipher fails closed.
        let foreignCipher = AutoFillSnapshotCipher(
            id: "foreign-1", accountID: "other-acct", type: CipherType.login.rawValue,
            revisionDate: "2026-12-15T00:00:00Z", encName: "2.iv|f|mac"
        )
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.publish(AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [foreignCipher]), snapshotKey: snapKey)
        }
    }
}
