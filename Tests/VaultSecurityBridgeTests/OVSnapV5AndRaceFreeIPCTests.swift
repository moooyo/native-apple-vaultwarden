import CryptoKit
import Darwin
import Foundation
import Testing
import VaultPrimitives
@testable import VaultAutoFillEngine

@Suite(".ovsnap v5 Paged Format & Race-Free Cross-Process IPC")
struct OVSnapV5AndRaceFreeIPCTests {
    private func makeKeychain(
        itemStore: InMemoryKeychainItemStore = InMemoryKeychainItemStore()
    ) -> KeychainBridge {
        KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.v5.group",
                service: "test.v5.service"
            ),
            itemStore: itemStore,
            secureEnclave: InMemorySecureEnclaveKeyStore()
        )
    }

    private func makeUnlockedKeyring(
        accountID: String
    ) async throws -> (keyring: VaultKeyring, userKey: SymmetricCryptoKey, snapKey: ErasableBuffer) {
        let userKey = try SymmetricCryptoKey.random()
        let keyring = VaultKeyring()
        _ = try await keyring.unlock(accountID: accountID, userKey: userKey)
        let snapKey = try await keyring.deriveAutoFillSnapshotKey(accountID: accountID)
        return (keyring, userKey, snapKey)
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

    private func snapshotFileURL(root: URL, accountID: String) throws -> URL {
        let subdirs = try FileManager.default.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: nil,
            options: [.skipsHiddenFiles]
        )
        let dir = try #require(subdirs.first)
        return dir.appendingPathComponent(AutoFillSnapshotStore.snapshotFileName)
    }

    // MARK: - 1. v5 Header, Directory, Page-Swap, Truncation & Legacy v4 Rejection

    @Test("v5 rejects legacy v4 snapshot with unsupportedSnapshotVersion while monotonically advancing generation on first v5 publish")
    func v4RejectionAndGenerationContinuity() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-V4Reject")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-v4-upgrade"
        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }

        let store = AutoFillSnapshotStore(directoryURL: dir)

        // Publish once to get the exact account directory path, then replace with a synthetic v4 header at gen=7.
        _ = try await store.publish(AutoFillSnapshotBuildInput(accountID: accountID), keyring: keyring)
        let snapURL = try snapshotFileURL(root: dir, accountID: accountID)
        let v5Bytes = try Data(contentsOf: snapURL)
        let accountTag = v5Bytes.subdata(in: 16..<32)

        var syntheticV4 = Data()
        syntheticV4.append(contentsOf: [0x4F, 0x56, 0x53, 0x4E]) // "OVSN"
        var ver4: UInt16 = UInt16(4).littleEndian
        withUnsafeBytes(of: &ver4) { syntheticV4.append(contentsOf: $0) }
        var flags0: UInt16 = 0
        withUnsafeBytes(of: &flags0) { syntheticV4.append(contentsOf: $0) }
        var gen7: UInt64 = UInt64(7).littleEndian
        withUnsafeBytes(of: &gen7) { syntheticV4.append(contentsOf: $0) }
        syntheticV4.append(accountTag)
        syntheticV4.append(Data(repeating: 0xAA, count: 64)) // salt + dummy body
        try syntheticV4.write(to: snapURL, options: .atomic)

        #expect(await store.hasSnapshot(accountID: accountID) == true)
        #expect(await store.hasCurrentVersionSnapshot(accountID: accountID) == false)

        await #expect(throws: SecurityBridgeError.unsupportedSnapshotVersion) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // First v5 publish MUST read prior v4 generation (7) and advance monotonically to 8.
        let newGen = try await store.publish(AutoFillSnapshotBuildInput(accountID: accountID), keyring: keyring)
        #expect(newGen == 8)
        #expect(await store.hasCurrentVersionSnapshot(accountID: accountID) == true)

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }
        #expect(reader.generation == 8)
    }

    @Test("v5 rejects directory tamper, truncation, trailing bytes, and same-section page-swap via 46-byte AAD")
    func v5TamperTruncationAndPageSwapRejection() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-PageSwap")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-v5-aad"
        let (_, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }

        let store = AutoFillSnapshotStore(directoryURL: dir)

        // Create 2,600 identically-sized logins so `idx_cipher_id` (0x0010) spans >= 3 pages where
        // page 0 and page 1 have the EXACT same encrypted byte length (`1170 * 28 + 16 = 32776` bytes).
        var ciphers: [AutoFillSnapshotCipher] = []
        ciphers.reserveCapacity(2_600)
        for i in 0..<2_600 {
            let id = String(format: "cid-%05d", i)
            ciphers.append(AutoFillSnapshotCipher(
                id: id,
                accountID: accountID,
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-15T00:00:00Z",
                encName: "2.iv|n\(i)|mac",
                encBlob: "{\"login\":{}}"
            ))
        }

        _ = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: ciphers),
            snapshotKey: snapKey
        )
        let snapURL = try snapshotFileURL(root: dir, accountID: accountID)
        let validBytes = try Data(contentsOf: snapURL)

        // 1. Directory ciphertext tamper (byte right after 68-byte prefix).
        var dirTampered = validBytes
        dirTampered[68] ^= 0xFF
        try dirTampered.write(to: snapURL, options: .atomic)
        await #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // 2. Truncation (violates totalFileBytes == fstat.st_size).
        try validBytes.prefix(validBytes.count - 1).write(to: snapURL, options: .atomic)
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // 3. Unauthenticated trailing garbage byte (violates totalFileBytes == fstat.st_size).
        var withTrailing = validBytes
        withTrailing.append(0x00)
        try withTrailing.write(to: snapURL, options: .atomic)
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        }

        // 4. Exact same-section page-swap: swap page 0 and page 1 of `idx_cipher_id` (0x0010),
        //    which have identical encrypted byte lengths (32,776 bytes). Opening header+dir succeeds,
        //    then reading either swapped page MUST fail GCM authentication (pageIndex in AAD + nonce)!
        try validBytes.write(to: snapURL, options: .atomic)
        let baselineReader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        #expect(baselineReader.sectionPageCount(OVSnapBlindIndexSection.cipherID.rawValue) >= 3)
        let range0 = try #require(baselineReader.pageFileRange(sectionID: OVSnapBlindIndexSection.cipherID.rawValue, pageIndex: 0))
        let range1 = try #require(baselineReader.pageFileRange(sectionID: OVSnapBlindIndexSection.cipherID.rawValue, pageIndex: 1))
        #expect(range0.count == range1.count)
        baselineReader.close()

        var swapped = validBytes
        let page0Bytes = validBytes.subdata(in: range0)
        let page1Bytes = validBytes.subdata(in: range1)
        swapped.replaceSubrange(range0, with: page1Bytes)
        swapped.replaceSubrange(range1, with: page0Bytes)
        try swapped.write(to: snapURL, options: .atomic)

        let swapReader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { swapReader.close() }
        var sawAuthFailure = false
        for i in stride(from: 0, to: 2_600, by: 50) {
            do {
                _ = try swapReader.cipher(id: String(format: "cid-%05d", i))
            } catch SecurityBridgeError.authenticationFailed {
                sawAuthFailure = true
                break
            }
        }
        #expect(sawAuthFailure)

        // 5. Corrupt the GCM tag of the final `0x0030` blob page and verify lazy authentication failure.
        var lastPageTampered = validBytes
        lastPageTampered[lastPageTampered.count - 1] ^= 0x01
        try lastPageTampered.write(to: snapURL, options: .atomic)

        let lazyReader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { lazyReader.close() }
        #expect(throws: SecurityBridgeError.authenticationFailed) {
            _ = try lazyReader.allCiphers()
        }
    }

    // MARK: - 2. Oversized (> 64 KiB) Cipher, Zero-Secret 0x0020, Page-Boundary Duplicates & Bounded 4-Page LRU

    @Test("Oversized (>64 KiB) cipher gets standalone blob page and >2 MiB cipher fails closed")
    func oversizedCipherBlobSupportAndLimit() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-Oversized")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-oversized"
        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }

        let store = AutoFillSnapshotStore(directoryURL: dir)
        let bigNotes = String(repeating: "N", count: 90_000) // > 64 KiB blob page target
        let small1 = try encryptLogin(id: "small-1", accountID: accountID, title: "Small 1", userKey: userKey)
        let big = try encryptLogin(id: "big-1", accountID: accountID, title: "Big Login", notes: bigNotes, userKey: userKey)
        let small2 = try encryptLogin(id: "small-2", accountID: accountID, title: "Small 2", userKey: userKey)

        _ = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [small1, big, small2]),
            keyring: keyring
        )

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }

        #expect(reader.cipherCount == 3)
        let fetchedBig = try #require(try reader.cipher(id: "big-1"))
        #expect(fetchedBig == big)
        #expect(try reader.cipher(id: "small-1") == small1)
        #expect(try reader.cipher(id: "small-2") == small2)

        // > 2 MiB single cipher MUST fail closed cleanly.
        let hugeCipher = AutoFillSnapshotCipher(
            id: "huge-1",
            accountID: accountID,
            type: CipherType.secureNote.rawValue,
            revisionDate: "2026-12-15T00:00:00Z",
            encName: "2.iv|huge|mac",
            encNotes: String(repeating: "Z", count: 2 * 1_024 * 1_024 + 1024)
        )
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            _ = try await store.publish(
                AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [hugeCipher]),
                snapshotKey: snapKey
            )
        }
    }

    @Test("Section 0x0020 display pages strictly exclude all passwords, TOTP seeds, notes, card numbers/CVVs, identity secrets, and passkey private keys")
    func displayPagesContainZeroSecrets() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-ZeroSecret")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-zero-secret"
        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }

        let secretPassword = "ULTRA_SECRET_PASSWORD_9911"
        let secretTOTP = "JBSWY3DPEHPK3PXPSECRET"
        let secretNote = "TOP_SECRET_NOTE_BODY_7722"
        let secretPK = Base64URL.encode(Data("SUPER_SECRET_FIDO2_PRIVATE_KEY_BYTES".utf8))
        let secretCardNum = "4111222233339876"
        let secretCVV = "842"
        let secretSSN = "123-45-6789"
        let secretPassport = "P99887766"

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
                    credentialID: Base64URL.encode(Data("cred-zero-1".utf8)),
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

        let cardBlob = try CipherPayload(
            card: CardModel(
                cardholderName: try SymmetricCrypto.encrypt("Alice Example", using: userKey),
                brand: try SymmetricCrypto.encrypt("Visa", using: userKey),
                number: try SymmetricCrypto.encrypt(secretCardNum, using: userKey),
                expMonth: try SymmetricCrypto.encrypt("12", using: userKey),
                expYear: try SymmetricCrypto.encrypt("2030", using: userKey),
                code: try SymmetricCrypto.encrypt(secretCVV, using: userKey)
            )
        ).encodedJSON()
        let card = AutoFillSnapshotCipher(
            id: "c-1",
            accountID: accountID,
            type: CipherType.card.rawValue,
            revisionDate: "2026-12-15T00:00:00Z",
            encName: try SymmetricCrypto.encrypt("Personal Visa", using: userKey).stringValue,
            encBlob: cardBlob
        )

        let idBlob = try CipherPayload(
            identity: IdentityModel(
                firstName: try SymmetricCrypto.encrypt("Alice", using: userKey),
                lastName: try SymmetricCrypto.encrypt("Example", using: userKey),
                email: try SymmetricCrypto.encrypt("alice@example.com", using: userKey),
                ssn: try SymmetricCrypto.encrypt(secretSSN, using: userKey),
                passportNumber: try SymmetricCrypto.encrypt(secretPassport, using: userKey)
            )
        ).encodedJSON()
        let identity = AutoFillSnapshotCipher(
            id: "i-1",
            accountID: accountID,
            type: CipherType.identity.rawValue,
            revisionDate: "2026-12-15T00:00:00Z",
            encName: try SymmetricCrypto.encrypt("My ID", using: userKey).stringValue,
            encBlob: idBlob
        )

        let note = AutoFillSnapshotCipher(
            id: "n-1",
            accountID: accountID,
            type: CipherType.secureNote.rawValue,
            revisionDate: "2026-12-15T00:00:00Z",
            encName: try SymmetricCrypto.encrypt("Recovery Codes", using: userKey).stringValue,
            encNotes: try SymmetricCrypto.encrypt(secretNote, using: userKey).stringValue
        )

        let store = AutoFillSnapshotStore(directoryURL: dir)
        _ = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: [login, card, identity, note]),
            keyring: keyring
        )

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }

        var allDisplayJSON = ""
        try reader.streamDisplayPages { records in
            for r in records {
                let data = try JSONEncoder().encode(r)
                allDisplayJSON.append(String(decoding: data, as: UTF8.self))
            }
            return true
        }

        for forbidden in [secretPassword, secretTOTP, secretNote, secretPK, "SECRET_USER_HANDLE", secretCardNum, secretCVV, secretSSN, secretPassport] {
            #expect(!allDisplayJSON.contains(forbidden))
        }
        #expect(allDisplayJSON.contains("Bank Login"))
        #expect(allDisplayJSON.contains("Visa · Alice Example"))
        #expect(allDisplayJSON.contains("Alice Example"))
        #expect(allDisplayJSON.contains("Recovery Codes"))
        #expect(reader.hasSpecialURIRules == false)
        #expect(reader.sectionPageCount(0x0015) == 0)
    }

    @Test("Page-boundary duplicate blind-index tokens spanning 3+ pages return 100% of matches and enforce 4-page bounded LRU + evictPageCache")
    func pageBoundaryDuplicateTokensAndBoundedLRU() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-DupBoundary")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-dup-boundary"
        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }

        // Pre-encrypt shared URIs so publishing 2,600 authentic ciphers runs fast.
        let sharedURI = try SymmetricCrypto.encrypt("https://shared-boundary.example/login", using: userKey)
        let sharedName = try SymmetricCrypto.encrypt("Shared Entry", using: userKey).stringValue
        let sharedBlob = try CipherPayload(
            login: LoginModel(
                username: nil,
                password: nil,
                totp: nil,
                uris: [LoginUriModel(uri: sharedURI, match: .domain, uriChecksum: nil)],
                fido2Credentials: nil
            )
        ).encodedJSON()

        let noiseCount = 300
        let sharedCount = 2_450 // > 2 * 1,170 so duplicates MUST span >= 3 blind-index pages!
        var ciphers: [AutoFillSnapshotCipher] = []
        ciphers.reserveCapacity(noiseCount + sharedCount)

        for i in 0..<noiseCount {
            let uri = try SymmetricCrypto.encrypt("https://noise-\(i).example", using: userKey)
            let blob = try CipherPayload(
                login: LoginModel(uris: [LoginUriModel(uri: uri, match: .domain, uriChecksum: nil)])
            ).encodedJSON()
            ciphers.append(AutoFillSnapshotCipher(
                id: String(format: "noise-%04d", i),
                accountID: accountID,
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-15T00:00:00Z",
                encName: sharedName,
                encBlob: blob
            ))
        }
        for i in 0..<sharedCount {
            ciphers.append(AutoFillSnapshotCipher(
                id: String(format: "shared-%04d", i),
                accountID: accountID,
                type: CipherType.login.rawValue,
                revisionDate: "2026-12-15T00:00:00Z",
                encName: sharedName,
                encBlob: sharedBlob
            ))
        }

        let store = AutoFillSnapshotStore(directoryURL: dir)
        _ = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: ciphers),
            keyring: keyring
        )

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }

        // Confirm `idx_base_domain` spans at least 3 pages.
        #expect(reader.sectionPageCount(OVSnapBlindIndexSection.baseDomain.rawValue) >= 3)

        // Lookup duplicate token spanning page boundaries MUST find every single one of the 2,450 items.
        let hits = try reader.lookupBlindIndex(.baseDomain, key: "shared-boundary.example")
        #expect(hits.count == sharedCount)
        #expect(Set(hits.map(\.recordIndex)).count == sharedCount)

        // O(1) pread lookup test for single cipher(id:) after evicting cache.
        reader.evictPageCache()
        #expect(reader.cachedPageCount == 0)
        let preadsBefore = reader.preadCount
        let target = try #require(try reader.cipher(id: "shared-2449"))
        #expect(target.id == "shared-2449")
        let preadsDelta = reader.preadCount - preadsBefore
        #expect(preadsDelta <= 2) // 1 index page + 1 blob page!

        // Touch many distinct blob pages and verify LRU cache strictly never exceeds 4 pages.
        for i in stride(from: 0, to: sharedCount, by: 100) {
            _ = try reader.cipher(id: String(format: "shared-%04d", i))
            #expect(reader.cachedPageCount <= 4)
        }

        reader.evictPageCache()
        #expect(reader.cachedPageCount == 0)
        // Reader stays completely usable after evicting page cache.
        #expect(try reader.cipher(id: "noise-0042")?.id == "noise-0042")
    }

    // MARK: - 3. Race-Free Multi-Account Leases & Transient Keychain Isolation

    @Test("Concurrent multi-account LockFreeAutoFillLease publish/revoke preserves all other accounts and isolates transient Keychain errors")
    func concurrentMultiAccountLeaseAndTransientErrorIsolation() async throws {
        let itemStore = InMemoryKeychainItemStore()
        let keychain = makeKeychain(itemStore: itemStore)
        let clock = TestClockState(uptime: 1_000, bootSessionID: "BOOT-CONC")
        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSessionID }
        )

        let accounts = (0..<6).map { "acct-conc-\($0)" }
        try await withThrowingTaskGroup(of: Void.self) { group in
            for acct in accounts {
                group.addTask {
                    _ = try await lease.publish(
                        accountID: acct,
                        mode: .independentBiometric,
                        setAsActive: acct == "acct-conc-0"
                    )
                }
            }
            try await group.waitForAll()
        }

        let activeBefore = try await lease.allActiveLeases()
        #expect(Set(activeBefore.map(\.accountID)) == Set(accounts))

        // Transient error on reading/revoking does NOT wipe or corrupt unrelated accounts.
        itemStore.injectNextGetError(.unexpected(-25308))
        await #expect(throws: SecurityBridgeError.unexpected(-25308)) {
            _ = try await lease.validate(expectedAccountID: "acct-conc-1")
        }
        // All 6 accounts remain intact after transient Keychain outage.
        #expect(try await lease.allActiveLeases().count == 6)

        // Concurrently revoke even-indexed accounts while odd-indexed accounts stay untouched.
        try await withThrowingTaskGroup(of: Void.self) { group in
            for idx in stride(from: 0, to: 6, by: 2) {
                let acct = accounts[idx]
                group.addTask {
                    try await lease.revokeIfMatching(accountID: acct)
                }
            }
            try await group.waitForAll()
        }

        let remaining = try await lease.allActiveLeases()
        #expect(Set(remaining.map(\.accountID)) == Set(["acct-conc-1", "acct-conc-3", "acct-conc-5"]))
    }

    // MARK: - 4. Atomic Single-Claim Conditional Passkey Upgrade Tickets

    @Test("Concurrent claimMatching on ConditionalPasskeyUpgradeTicketStore awards strictly 1 winner and supports releaseClaim vs finalizeClaim")
    func concurrentConditionalTicketAtomicSingleClaim() async throws {
        let itemStore = InMemoryKeychainItemStore()
        let keychain = makeKeychain(itemStore: itemStore)
        let clock = TestClockState(uptime: 2_000, bootSessionID: "BOOT-CLAIM")
        let store = ConditionalPasskeyUpgradeTicketStore(
            keychain: keychain,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSessionID }
        )
        let sessionID = UUID()

        let issued = try await store.issue(
            accountID: "acct-claim",
            sessionID: sessionID,
            cipherID: "cipher-login-1",
            domain: "login.example.com",
            username: "alice@example.com",
            existingCredentialIDs: []
        )

        // Launch 16 concurrent claim attempts on the exact same ticket.
        let results = await withTaskGroup(of: ConditionalPasskeyTicketConsumption.self) { group in
            for _ in 0..<16 {
                group.addTask {
                    await store.claimMatching(
                        accountID: "acct-claim",
                        sessionID: sessionID,
                        rpID: "example.com",
                        userName: "alice@example.com",
                        excludedCredentialIDs: []
                    )
                }
            }
            var collected: [ConditionalPasskeyTicketConsumption] = []
            for await res in group {
                collected.append(res)
            }
            return collected
        }

        let winners = results.filter { if case .matched(let t) = $0 { return t.id == issued.id } else { return false } }
        let rejected = results.filter { $0 == .rejected }
        #expect(winners.count == 1)
        #expect(rejected.count == 15)

        // Simulating transient inbox failure: releaseClaim frees the ticket for a retry!
        await store.releaseClaim(ticketID: issued.id)
        let retry = await store.claimMatching(
            accountID: "acct-claim",
            sessionID: sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        #expect(retry == .matched(issued))

        // Finalizing claim permanently consumes the ticket and cleans up the claim Keychain item.
        await store.finalizeClaim(ticket: issued)
        #expect(
            await store.claimMatching(
                accountID: "acct-claim",
                sessionID: sessionID,
                rpID: "example.com",
                userName: "alice@example.com",
                excludedCredentialIDs: []
            ) == .rejected
        )
        #expect(itemStore.allAccounts(prefix: ConditionalPasskeyUpgradeTicketStore.claimKeyPrefix, accessGroup: "test.v5.group").isEmpty)
    }

    // MARK: - 5. Unidirectional WriteOnlyBox, Read-Only inspectPendingSnapshot vs drainAndCompact, RENAME_EXCL & Reserved signCount Quota

    @Test("AutoFillEventInbox.append enforces unidirectional provisioning, RENAME_EXCL duplicates, and reserved signCount quota")
    func unidirectionalProvisioningRenameExclAndReservedSignCountQuota() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-InboxInvariants")
        defer { TempTestDirectory.remove(dir) }

        let itemStore = InMemoryKeychainItemStore()
        let keychain = makeKeychain(itemStore: itemStore)
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let defaultInbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)
        #expect(defaultInbox.maximumPendingEntries == 512)
        #expect(defaultInbox.reservedSignCountEntries == 64)
        #expect(defaultInbox.maximumGeneralEntries == 448)

        let accountID = "acct-inbox-inv"
        let sampleUpdate = StagedCredentialUpdate(
            id: "fixed-id-001",
            accountID: accountID,
            event: .unusedPassword(domain: "example.com", userName: "alice", reportedAt: Date())
        )

        // 1. Without host provisioning via `ensureKeyPair`, extension `append` MUST fail closed with `.notFound`
        //    and MUST NOT write any Keychain items.
        await #expect(throws: SecurityBridgeError.notFound) {
            try await defaultInbox.append(.credentialUpdated(sampleUpdate))
        }
        #expect(itemStore.itemCount() == 0)

        // Provision keypair on the host side.
        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }
        _ = try await box.ensureKeyPair(accountID: accountID, keyring: keyring)

        // 2. RENAME_EXCL: first append succeeds, duplicate ID throws SecurityBridgeError.duplicate!
        try await defaultInbox.append(.credentialUpdated(sampleUpdate))
        await #expect(throws: SecurityBridgeError.duplicate) {
            try await defaultInbox.append(.credentialUpdated(sampleUpdate))
        }

        // 3. Reserved signCount quota: 16 general + 4 reserved = 20 total.
        let quotaDir = try TempTestDirectory.make(prefix: "OVSnapV5-Quota")
        defer { TempTestDirectory.remove(quotaDir) }
        let quotaInbox = AutoFillEventInbox(
            directoryURL: quotaDir,
            keychain: keychain,
            writeOnlyBox: box,
            maximumPendingEntries: 20,
            reservedSignCountEntries: 4
        )
        #expect(quotaInbox.maximumGeneralEntries == 16)
        #expect(quotaInbox.reservedSignCountEntries == 4)

        for i in 0..<16 {
            try await quotaInbox.append(.credentialUpdated(StagedCredentialUpdate(
                accountID: accountID,
                event: .unusedPassword(domain: "g-\(i).example", userName: "u", reportedAt: Date())
            )))
        }
        // 17th general event is blocked so reserved signCount slots stay protected!
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            try await quotaInbox.append(.credentialUpdated(StagedCredentialUpdate(
                accountID: accountID,
                event: .unusedPassword(domain: "overflow.example", userName: "u", reportedAt: Date())
            )))
        }

        // 4 `.passkeySignCount` events succeed using the 4 reserved slots!
        for c in UInt32(1)...UInt32(4) {
            try await quotaInbox.append(.passkeySignCount(StagedPasskeySignCount(
                accountID: accountID,
                cipherID: "cipher-1",
                credentialID: Data("cred-quota".utf8),
                signCount: c
            )))
        }
        // 5th `.passkeySignCount` hits total cap (20) and fails closed.
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            try await quotaInbox.append(.passkeySignCount(StagedPasskeySignCount(
                accountID: accountID,
                cipherID: "cipher-1",
                credentialID: Data("cred-quota".utf8),
                signCount: 5
            )))
        }
    }

    @Test("inspectPendingSnapshot has zero filesystem side effects while host drainAndCompact quarantines, compacts, and sweeps stale .tmp files")
    func inspectVsDrainAndCompactSideEffectSeparation() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-InspectVsDrain")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-sep"
        let keychain = makeKeychain()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)

        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }
        _ = try await box.ensureKeyPair(accountID: accountID, keyring: keyring)

        let t0 = Date(timeIntervalSince1970: 1_750_000_000)
        let credID = Data("cred-sep".utf8)
        try await inbox.append(.passkeySignCount(StagedPasskeySignCount(
            accountID: accountID, cipherID: "c1", credentialID: credID, signCount: 2, updatedAt: t0
        )))
        try await inbox.append(.passkeySignCount(StagedPasskeySignCount(
            accountID: accountID, cipherID: "c1", credentialID: credID, signCount: 9, updatedAt: t0.addingTimeInterval(5)
        )))
        try await inbox.append(.passwordSaved(StagedPasswordSave(
            accountID: accountID, sessionID: "s1", state: .draft, title: "Ex", serviceIdentifier: "ex.com", username: "u", password: "p1", createdAt: t0, updatedAt: t0
        )))
        try await inbox.append(.passwordSaved(StagedPasswordSave(
            accountID: accountID, sessionID: "s1", state: .confirmed, title: "Ex", serviceIdentifier: "ex.com", username: "u", password: "p2", createdAt: t0, updatedAt: t0.addingTimeInterval(2)
        )))

        let accountDir = dir.appendingPathComponent(AutoFillEventInbox.accountTag(for: accountID), isDirectory: true)
        let corruptURL = accountDir.appendingPathComponent("corrupt-1.ovevt")
        try Data("garbage".utf8).write(to: corruptURL)

        let staleTmpURL = accountDir.appendingPathComponent(".stale.ovevt.1234.tmp")
        try Data("orphan".utf8).write(to: staleTmpURL)
        let staleDate = Date().addingTimeInterval(-120)
        try FileManager.default.setAttributes([.modificationDate: staleDate], ofItemAtPath: staleTmpURL.path)

        let freshTmpURL = accountDir.appendingPathComponent(".fresh.ovevt.5678.tmp")
        try Data("in-flight".utf8).write(to: freshTmpURL)

        // 1. Extension read-only `inspectPendingSnapshot` MUST NOT mutate ANY file on disk.
        let inspected = try await inbox.inspectPendingSnapshot(accountID: accountID, keyring: keyring)
        let scKey = AutoFillInboxSnapshot.signCountKey(cipherID: "c1", credentialID: credID)
        #expect(inspected.passkeySignCounts[scKey] == 9)
        #expect(inspected.confirmedPasswordSaves.count == 1)
        #expect(inspected.draftPasswordSaves.isEmpty)
        #expect(inspected.unreadableCount == 1)
        #expect(inspected.quarantinedCount == 0)

        // Every file (corrupt, superseded signCount, superseded draft, stale & fresh .tmp) is untouched!
        #expect(FileManager.default.fileExists(atPath: corruptURL.path))
        #expect(FileManager.default.fileExists(atPath: staleTmpURL.path))
        #expect(FileManager.default.fileExists(atPath: freshTmpURL.path))
        #expect(try await inbox.pendingEventFileCount(accountID: accountID) == 5)

        // 2. Host `drainAndCompact` quarantines corrupt file, compacts superseded signCount + draft,
        //    sweeps stale .tmp (>60s), and preserves fresh .tmp (<60s).
        let drained = try await inbox.drainAndCompact(accountID: accountID, keyring: keyring)
        #expect(drained.passkeySignCounts[scKey] == 9)
        #expect(drained.quarantinedCount == 1)
        #expect(!FileManager.default.fileExists(atPath: corruptURL.path))
        #expect(!FileManager.default.fileExists(atPath: staleTmpURL.path))
        #expect(FileManager.default.fileExists(atPath: freshTmpURL.path))
        // Surviving active .ovevt files: 1 winning signCount + 1 confirmed password save = 2.
        #expect(try await inbox.pendingEventFileCount(accountID: accountID) == 2)
    }

    // MARK: - Adversarial Security Audit Regression Tests

    @Test("AutoFillSnapshotReader concurrent loadPage + evictPageCache + close has zero UAF or keyErased races")
    func concurrentSnapshotReaderEvictAndClose() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-ConcurrentClose")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-concurrent"
        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }

        // Publish enough logins to span > 6 display pages so LRU eviction constantly churns.
        var ciphers: [AutoFillSnapshotCipher] = []
        ciphers.reserveCapacity(400)
        for i in 0..<400 {
            let padding = String(repeating: "x", count: 400)
            ciphers.append(try encryptLogin(
                id: "cipher-\(String(format: "%04d", i))",
                accountID: accountID,
                title: "Service \(i) \(padding)",
                username: "user\(i)@site\(i % 25).example",
                uris: [PlaintextUri(uri: "https://site\(i % 25).example/login", match: .domain)],
                userKey: userKey
            ))
        }

        let store = AutoFillSnapshotStore(directoryURL: dir)
        _ = try await store.publish(
            AutoFillSnapshotBuildInput(accountID: accountID, ciphers: ciphers),
            snapshotKey: snapKey,
            keyring: keyring
        )

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        #expect(reader.sectionPageCount(0x0020) > 4)

        // Phase 1: Hammer concurrent reads + evictPageCache() — every read must succeed cleanly
        // with zero `CryptoError.keyErased` or `invalidHandoffEnvelope`.
        try await withThrowingTaskGroup(of: Void.self) { group in
            for worker in 0..<6 {
                group.addTask {
                    for iter in 0..<40 {
                        let idx = (worker * 53 + iter * 7) % 400
                        let cid = "cipher-\(String(format: "%04d", idx))"
                        let record = try reader.displayRecord(cipherID: cid)
                        #expect(record?.id == cid)
                    }
                }
            }
            group.addTask {
                for _ in 0..<80 {
                    reader.evictPageCache()
                    await Task.yield()
                }
            }
            try await group.waitForAll()
        }

        // Phase 2: Hammer concurrent reads + evictPageCache() + close(). Every read must either
        // succeed with valid data or throw `SecurityBridgeError.storageUnavailable` (never
        // `CryptoError.keyErased` or `invalidHandoffEnvelope`).
        try await withThrowingTaskGroup(of: Void.self) { group in
            for worker in 0..<6 {
                group.addTask {
                    for iter in 0..<30 {
                        let idx = (worker * 41 + iter * 11) % 400
                        let cid = "cipher-\(String(format: "%04d", idx))"
                        do {
                            let record = try reader.displayRecord(cipherID: cid)
                            #expect(record?.id == cid)
                        } catch SecurityBridgeError.storageUnavailable {
                            return
                        }
                    }
                }
            }
            group.addTask {
                for _ in 0..<10 {
                    reader.evictPageCache()
                    await Task.yield()
                }
                reader.close()
            }
            try await group.waitForAll()
        }

        // Post-close reads must fail closed with `.storageUnavailable`.
        #expect(throws: SecurityBridgeError.storageUnavailable) {
            _ = try reader.displayRecord(cipherID: "cipher-0000")
        }
    }

    @Test("streamDisplayPages rejects UInt32 startPage + pageCount overflow")
    func streamDisplayPagesRejectsUInt32Overflow() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-Overflow")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-overflow"
        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }

        let login = try encryptLogin(
            id: "cipher-overflow-1",
            accountID: accountID,
            title: "Overflow Test",
            uris: [PlaintextUri(uri: "https://overflow.example", match: .domain)],
            userKey: userKey
        )

        let store = AutoFillSnapshotStore(directoryURL: dir)
        _ = try await store.publish(
            AutoFillSnapshotBuildInput(
                accountID: accountID,
                equivalentDomains: [["padding-domain-one.example", "padding-domain-two.example"]],
                ciphers: [login]
            ),
            snapshotKey: snapKey,
            keyring: keyring
        )

        let probeReader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        let metaRange = try #require(probeReader.pageFileRange(sectionID: 0x0001, pageIndex: 0))
        probeReader.close()

        let tagDigest = SHA256.hash(data: Data("OpenVault.AutoFillSnapshot.AccountTag.v1:\(accountID)".utf8))
        let accountTag = Data(tagDigest.prefix(16))
        let tagHex = accountTag.map { String(format: "%02x", $0) }.joined()
        let snapshotURL = dir
            .appendingPathComponent(tagHex, isDirectory: true)
            .appendingPathComponent(AutoFillSnapshotStore.snapshotFileName)

        var fileBytes = try Data(contentsOf: snapshotURL)
        let generation: UInt64 = (0..<8).reduce(UInt64(0)) { acc, idx in
            acc | (UInt64(fileBytes[8 + idx]) << UInt64(idx * 8))
        }
        let fileSalt = fileBytes.subdata(in: 32..<64)

        var ctx = Data()
        ctx.append(accountTag)
        var leGen = generation.littleEndian
        withUnsafeBytes(of: &leGen) { ctx.append(contentsOf: $0) }

        let (fileEncKey, nonceBaseBytes): (SymmetricKey, [UInt8]) = try snapKey.withLiveBytes { raw in
            let ikm = SymmetricKey(data: raw)
            var encInfo = Data("OpenVault.OVSnap.v5.FileEncKey".utf8)
            encInfo.append(ctx)
            let encKey = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: ikm,
                salt: fileSalt,
                info: encInfo,
                outputByteCount: 32
            )
            var nonceInfo = Data("OpenVault.OVSnap.v5.NonceBase12".utf8)
            nonceInfo.append(ctx)
            let nonceKey = HKDF<SHA256>.deriveKey(
                inputKeyMaterial: ikm,
                salt: fileSalt,
                info: nonceInfo,
                outputByteCount: 12
            )
            let nonceBytes = nonceKey.withUnsafeBytes { Array($0) }
            return (encKey, nonceBytes)
        }

        var nonceBytes = nonceBaseBytes
        let sectionID: UInt16 = 0x0001
        nonceBytes[6] ^= UInt8(truncatingIfNeeded: sectionID)
        nonceBytes[7] ^= UInt8(truncatingIfNeeded: sectionID >> 8)
        let nonce = try AES.GCM.Nonce(data: nonceBytes)

        let plaintextLen = UInt32(metaRange.count - 16)
        var aad = Data()
        func appendLE16(_ v: UInt16) { var x = v.littleEndian; withUnsafeBytes(of: &x) { aad.append(contentsOf: $0) } }
        func appendLE32(_ v: UInt32) { var x = v.littleEndian; withUnsafeBytes(of: &x) { aad.append(contentsOf: $0) } }
        func appendLE64(_ v: UInt64) { var x = v.littleEndian; withUnsafeBytes(of: &x) { aad.append(contentsOf: $0) } }
        appendLE32(0x4E53_564F) // magic
        appendLE16(5)           // version
        appendLE16(0)           // flags
        appendLE64(generation)
        aad.append(accountTag)
        appendLE16(sectionID)
        appendLE32(0)           // pageIndex
        appendLE32(1)           // pageCount
        appendLE32(plaintextLen)

        let metaCipherAndTag = fileBytes.subdata(in: metaRange)
        let box = try AES.GCM.SealedBox(
            nonce: nonce,
            ciphertext: metaCipherAndTag.prefix(metaCipherAndTag.count - 16),
            tag: metaCipherAndTag.suffix(16)
        )
        let oldMetaPlaintext = try AES.GCM.open(box, using: fileEncKey, authenticating: aad)

        var jsonObj = try #require(JSONSerialization.jsonObject(with: oldMetaPlaintext) as? [String: Any])
        if var innerMeta = jsonObj["metadata"] as? [String: Any] {
            innerMeta["equivalentDomains"] = []
            jsonObj["metadata"] = innerMeta
        }
        // UInt32.max + 2 overflows UInt32 to 1 (which would bypass `end <= desc.pageCount` without overflow check!).
        jsonObj["categoryMetaPageRanges"] = [
            "login": [
                "startPage": UInt32.max,
                "pageCount": UInt32(2),
                "recordCount": UInt32(1),
            ],
        ]
        var newMetaPlaintext = try JSONSerialization.data(withJSONObject: jsonObj)
        #expect(newMetaPlaintext.count <= oldMetaPlaintext.count)
        if newMetaPlaintext.count < oldMetaPlaintext.count {
            newMetaPlaintext.append(Data(repeating: 0x20, count: oldMetaPlaintext.count - newMetaPlaintext.count))
        }
        #expect(newMetaPlaintext.count == oldMetaPlaintext.count)

        let resealed = try AES.GCM.seal(newMetaPlaintext, using: fileEncKey, nonce: nonce, authenticating: aad)
        var replacement = Data()
        replacement.append(resealed.ciphertext)
        replacement.append(resealed.tag)
        fileBytes.replaceSubrange(metaRange, with: replacement)
        try fileBytes.write(to: snapshotURL)

        let reader = try await store.openSnapshot(accountID: accountID, snapshotKey: snapKey)
        defer { reader.close() }

        #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            try reader.streamDisplayPages(category: .login) { _ in true }
        }
    }

    @Test("AutoFillSnapshotStore.publish rejects cross-account cipher accountID mismatch")
    func publishRejectsCrossAccountCipher() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-CrossAccount")
        defer { TempTestDirectory.remove(dir) }

        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: "acct-A")
        defer { userKey.erase(); snapKey.erase() }

        let foreignCipher = try encryptLogin(
            id: "cipher-foreign",
            accountID: "acct-B",
            title: "Foreign",
            userKey: userKey
        )

        let store = AutoFillSnapshotStore(directoryURL: dir)
        await #expect(throws: SecurityBridgeError.invalidHandoffEnvelope) {
            _ = try await store.publish(
                AutoFillSnapshotBuildInput(accountID: "acct-A", ciphers: [foreignCipher]),
                snapshotKey: snapKey,
                keyring: keyring
            )
        }
    }

    @Test("ConditionalPasskeyUpgradeTicketStore.finalizeClaim preserves claim key on transient Keychain failure")
    func finalizeClaimPreservesClaimKeyOnTransientKeychainFailure() async throws {
        let itemStore = InMemoryKeychainItemStore()
        let keychain = makeKeychain(itemStore: itemStore)
        let clock = TestClockState()
        let store = ConditionalPasskeyUpgradeTicketStore(
            keychain: keychain,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSessionID }
        )

        let accountID = "acct-ticket-h1"
        let sessionID = UUID()
        let existingCred = Data("existing-cred".utf8)
        let ticket = try await store.issue(
            accountID: accountID,
            sessionID: sessionID,
            cipherID: "cipher-1",
            domain: "login.example.com",
            username: "alice@example.com",
            existingCredentialIDs: [existingCred]
        )

        // M3: Non-consuming `validateMatching` must NOT delete ticket on matched excluded credential.
        let validatedExcluded = await store.validateMatching(
            accountID: accountID,
            sessionID: sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: [existingCred]
        )
        #expect(validatedExcluded == .matchedExcludedCredential)
        let stillValid = await store.validateMatching(
            accountID: accountID,
            sessionID: sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        #expect(stillValid == .matched(ticket))

        // Claim the ticket atomically.
        let claimed = await store.claimMatching(
            accountID: accountID,
            sessionID: sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        #expect(claimed == .matched(ticket))

        let claimKey = ConditionalPasskeyUpgradeTicketStore.claimAccountKey(for: ticket.id)
        let ticketKey = ConditionalPasskeyUpgradeTicketStore.ticketAccountKey(
            accountID: accountID,
            registrableDomain: ticket.registrableDomain
        )

        // 1. Transient `getSecret` failure during `finalizeClaim`: claim key MUST remain intact
        //    so a concurrent caller cannot re-claim and double-spend the ticket.
        itemStore.injectNextGetError(.storageUnavailable)
        await store.finalizeClaim(ticket: ticket)
        #expect(itemStore.rawValue(account: claimKey, accessGroup: "test.v5.group") != nil)
        #expect(itemStore.rawValue(account: ticketKey, accessGroup: "test.v5.group") != nil)

        let replayAttempt1 = await store.claimMatching(
            accountID: accountID,
            sessionID: sessionID,
            rpID: "example.com",
            userName: "alice@example.com",
            excludedCredentialIDs: []
        )
        #expect(replayAttempt1 == .rejected)

        // 2. Transient `removeSecret` failure on `ticketAccountKey`: claim key MUST remain intact.
        itemStore.injectNextRemoveError(.storageUnavailable)
        await store.finalizeClaim(ticket: ticket)
        #expect(itemStore.rawValue(account: claimKey, accessGroup: "test.v5.group") != nil)
        #expect(itemStore.rawValue(account: ticketKey, accessGroup: "test.v5.group") != nil)

        // 3. M3: Issuing a replacement ticket for the same domain cleans up the overwritten
        //    ticket's orphaned claim key.
        let replacement = try await store.issue(
            accountID: accountID,
            sessionID: sessionID,
            cipherID: "cipher-1",
            domain: "login.example.com",
            username: "alice@example.com",
            existingCredentialIDs: []
        )
        #expect(replacement.id != ticket.id)
        #expect(itemStore.rawValue(account: claimKey, accessGroup: "test.v5.group") == nil)
    }

    @Test("AutoFillEventInbox rejects dangling symlinks and fails closed on unreadable directory during quota check")
    func inboxDanglingSymlinkAndDirectoryErrorFailClosed() async throws {
        let dir = try TempTestDirectory.make(prefix: "OVSnapV5-InboxHardening")
        defer { TempTestDirectory.remove(dir) }

        let accountID = "acct-inbox-hardening"
        let keychain = makeKeychain()
        let box = AutoFillWriteOnlyBox(keychain: keychain)
        let inbox = AutoFillEventInbox(directoryURL: dir, keychain: keychain, writeOnlyBox: box)

        let (keyring, userKey, snapKey) = try await makeUnlockedKeyring(accountID: accountID)
        defer { userKey.erase(); snapKey.erase() }
        _ = try await box.ensureKeyPair(accountID: accountID, keyring: keyring)

        // M2: Dangling symlink at accountDir must be rejected even though `fileExists` is false.
        let tag = AutoFillEventInbox.accountTag(for: accountID)
        let accountDir = dir.appendingPathComponent(tag, isDirectory: true)
        let danglingTarget = dir.appendingPathComponent("does-not-exist-\(UUID().uuidString)")
        try FileManager.default.createSymbolicLink(at: accountDir, withDestinationURL: danglingTarget)

        let sampleEvent = AutoFillInboxEvent.passkeySignCount(StagedPasskeySignCount(
            accountID: accountID,
            cipherID: "c1",
            credentialID: Data("cred-1".utf8),
            signCount: 1
        ))
        await #expect(throws: SecurityBridgeError.storageUnavailable) {
            try await inbox.append(sampleEvent)
        }
        try FileManager.default.removeItem(at: accountDir)

        // H6: Unreadable account directory during `listActiveEventFiles` must fail closed.
        try await inbox.append(sampleEvent)
        if Darwin.geteuid() != 0 {
            guard Darwin.chmod(accountDir.path, 0o000) == 0 else {
                Issue.record("Failed to chmod account inbox directory")
                return
            }
            defer { _ = Darwin.chmod(accountDir.path, 0o700) }

            let secondEvent = AutoFillInboxEvent.passkeySignCount(StagedPasskeySignCount(
                accountID: accountID,
                cipherID: "c1",
                credentialID: Data("cred-1".utf8),
                signCount: 2
            ))
            await #expect(throws: SecurityBridgeError.storageUnavailable) {
                try await inbox.append(secondEvent)
            }
        }
    }
}
