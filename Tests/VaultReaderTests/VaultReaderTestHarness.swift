import CryptoKit
import Foundation
import VaultCrypto
import VaultFido2
import VaultKeyring
import VaultProtocol
import VaultReader
import VaultSecurityBridge
import VaultStorage

/// Thread-safe in-memory `KeychainItemStore` for isolated `VaultReader` integration tests.
final class TestKeychainItemStore: KeychainItemStore, @unchecked Sendable {
    private struct Key: Hashable {
        let accessGroup: String
        let account: String
    }

    private let lock = NSLock()
    private var storage: [Key: Data] = [:]

    func set(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        lock.withLock {
            storage[Key(accessGroup: accessGroup, account: account)] = data
        }
    }

    func add(_ data: Data, account: String, accessGroup: String, biometryGated: Bool) throws {
        try lock.withLock {
            let key = Key(accessGroup: accessGroup, account: account)
            if storage[key] != nil {
                throw SecurityBridgeError.duplicate
            }
            storage[key] = data
        }
    }

    func get(account: String, accessGroup: String) async throws -> Data? {
        lock.withLock {
            storage[Key(accessGroup: accessGroup, account: account)]
        }
    }

    func remove(account: String, accessGroup: String) throws {
        _ = lock.withLock {
            storage.removeValue(forKey: Key(accessGroup: accessGroup, account: account))
        }
    }
}

/// Thread-safe in-memory `SecureEnclaveKeyStore` with optional async hook during biometric unwrap
/// so tests can deterministically exercise cross-process lease revocation races.
final class TestSecureEnclaveKeyStore: SecureEnclaveKeyStore, @unchecked Sendable {
    private struct KeyID: Hashable {
        let accessGroup: String
        let tag: String
    }

    private let lock = NSLock()
    private var keys: [KeyID: SymmetricKey] = [:]
    private var nextUnwrapError: SecurityBridgeError?
    private var onBeforeUnwrap: (@Sendable () async -> Void)?

    func createBiometricKey(tag: String, accessGroup: String) throws {
        lock.withLock {
            let id = KeyID(accessGroup: accessGroup, tag: tag)
            if keys[id] == nil {
                keys[id] = SymmetricKey(size: .bits256)
            }
        }
    }

    func hasKey(tag: String, accessGroup: String) -> Bool {
        lock.withLock { keys[KeyID(accessGroup: accessGroup, tag: tag)] != nil }
    }

    func deleteKey(tag: String, accessGroup: String) {
        _ = lock.withLock { keys.removeValue(forKey: KeyID(accessGroup: accessGroup, tag: tag)) }
    }

    func wrap(_ plaintext: Data, tag: String, accessGroup: String) throws -> Data {
        let key: SymmetricKey = try lock.withLock {
            guard let existing = keys[KeyID(accessGroup: accessGroup, tag: tag)] else {
                throw SecurityBridgeError.notFound
            }
            return existing
        }
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else {
            throw SecurityBridgeError.unavailable
        }
        return combined
    }

    func unwrap(_ ciphertext: Data, tag: String, accessGroup: String, reason: String) async throws -> Data {
        let (key, error, hook): (SymmetricKey?, SecurityBridgeError?, (@Sendable () async -> Void)?) = lock.withLock {
            let err = nextUnwrapError
            nextUnwrapError = nil
            let h = onBeforeUnwrap
            onBeforeUnwrap = nil
            return (keys[KeyID(accessGroup: accessGroup, tag: tag)], err, h)
        }

        if let hook {
            await hook()
        }
        if let error {
            throw error
        }
        guard let key else {
            throw SecurityBridgeError.notFound
        }
        let box = try AES.GCM.SealedBox(combined: ciphertext)
        return try AES.GCM.open(box, using: key)
    }

    func injectNextUnwrapError(_ error: SecurityBridgeError?) {
        lock.withLock { nextUnwrapError = error }
    }

    func setNextUnwrapHook(_ hook: (@Sendable () async -> Void)?) {
        lock.withLock { onBeforeUnwrap = hook }
    }
}

/// Deterministic monotonic clock & boot session controller for lease expiry/reboot tests.
final class TestClock: @unchecked Sendable {
    private let lock = NSLock()
    private var _uptime: TimeInterval = 5_000
    private var _bootSessionID: String = "BOOT-TEST-001"

    var uptime: TimeInterval {
        get { lock.withLock { _uptime } }
        set { lock.withLock { _uptime = newValue } }
    }

    var bootSessionID: String {
        get { lock.withLock { _bootSessionID } }
        set { lock.withLock { _bootSessionID = newValue } }
    }

    func advance(by seconds: TimeInterval) {
        lock.withLock { _uptime += seconds }
    }

    func simulateReboot(newBootSessionID: String) {
        lock.withLock {
            _bootSessionID = newBootSessionID
            _uptime = 10
        }
    }
}

/// End-to-end test environment wiring a real SQLCipher DB (writer handle for fixture setup
/// and strict `.readOnly` handle inside `VaultReader`), real `VaultKeyring`, real `VaultFido2`,
/// in-memory `KeychainBridge`, `LockFreeAutoFillLease`, and temp-directory `PasskeyRegistrationHandoff`.
struct VaultReaderTestFixture {
    let tempDir: URL
    let dbURL: URL
    let handoffDir: URL
    let passphrase: Data
    let accountID: String
    let userKey: SymmetricCryptoKey
    let writerDB: VaultDatabase
    let readerDB: VaultDatabase
    let keyring: VaultKeyring
    let itemStore: TestKeychainItemStore
    let seStore: TestSecureEnclaveKeyStore
    let keychain: KeychainBridge
    let clock: TestClock
    let lease: LockFreeAutoFillLease
    let handoff: PasskeyRegistrationHandoff
    let reader: VaultReader

    init(accountID: String = "acct-autofill-1") async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("VaultReaderTests-\(UUID().uuidString.lowercased())", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)

        let dbURL = dir.appendingPathComponent("vault.sqlite")
        let handoffDir = dir.appendingPathComponent("passkey-handoff", isDirectory: true)
        let passphrase = try SecureRandom.bytes(32)
        let userKey = try SymmetricCryptoKey.random()

        // Create and migrate DB via .readWrite handle (simulating main app / XPC core).
        let writerDB = try VaultDatabase(databaseURL: dbURL, passphrase: passphrase, mode: .readWrite)
        try await writerDB.upsertAccount(
            AccountRow(
                id: accountID,
                email: "alice@example.com",
                serverURL: "https://vault.example.com"
            )
        )

        // Open a strict .readOnly handle for VaultReader (simulating AutoFill extension).
        let readerDB = try VaultDatabase(databaseURL: dbURL, passphrase: passphrase, mode: .readOnly)

        let itemStore = TestKeychainItemStore()
        let seStore = TestSecureEnclaveKeyStore()
        let keychain = KeychainBridge(
            configuration: .dataProtection(
                accessGroup: "test.group",
                service: "test.service"
            ),
            itemStore: itemStore,
            secureEnclave: seStore
        )
        try await keychain.enableBiometricUnlock(userKey: userKey, accountID: accountID)

        let clock = TestClock()
        let lease = LockFreeAutoFillLease(
            keychain: keychain,
            monotonicUptime: { clock.uptime },
            bootSessionID: { clock.bootSessionID }
        )
        let handoff = PasskeyRegistrationHandoff(
            directoryURL: handoffDir,
            keychain: keychain
        )
        let keyring = VaultKeyring()
        let reader = VaultReader(
            database: readerDB,
            keyring: keyring,
            keychain: keychain,
            lease: lease,
            passkeyHandoff: handoff
        )

        self.tempDir = dir
        self.dbURL = dbURL
        self.handoffDir = handoffDir
        self.passphrase = passphrase
        self.accountID = accountID
        self.userKey = userKey
        self.writerDB = writerDB
        self.readerDB = readerDB
        self.keyring = keyring
        self.itemStore = itemStore
        self.seStore = seStore
        self.keychain = keychain
        self.clock = clock
        self.lease = lease
        self.handoff = handoff
        self.reader = reader
    }

    func cleanup() async {
        await reader.lock()
        try? await readerDB.suspendAndClose()
        try? await writerDB.suspendAndClose()
        userKey.erase()
        try? FileManager.default.removeItem(at: tempDir)
    }

    @discardableResult
    func publishLease(
        accountID: String? = nil,
        mode: AutoFillAccessMode = .independentBiometric,
        lifetime: TimeInterval? = nil
    ) async throws -> AutoFillLeaseRecord {
        try await lease.publish(
            accountID: accountID ?? self.accountID,
            mode: mode,
            lifetime: lifetime
        )
    }

    /// Encrypts and inserts a login cipher with its blind-index entries using a separate
    /// writer keyring so the reader's `VaultKeyring` stays completely untouched before unlock.
    func insertLogin(
        id: String,
        name: String,
        username: String? = nil,
        password: String? = nil,
        totp: String? = nil,
        uris: [PlaintextUri] = [],
        passkeys: [PlaintextPasskey] = [],
        reprompt: Int = 0,
        organizationID: String? = nil,
        organizationKey: SymmetricCryptoKey? = nil,
        revisionDate: Date = Date(),
        deletedDate: Date? = nil,
        archivedDate: Date? = nil
    ) async throws {
        let keyToUse = organizationKey ?? userKey
        let blindKey = try BlindIndexKey(derivingFrom: userKey)
        defer { blindKey.erase() }

        let encName = try SymmetricCrypto.encrypt(name, using: keyToUse)
        let encURIs: [LoginUriModel]? = try uris.isEmpty ? nil : uris.map { entry in
            LoginUriModel(
                uri: try SymmetricCrypto.encrypt(entry.uri, using: keyToUse),
                match: entry.match,
                uriChecksum: nil
            )
        }
        let encPasskeys: [Fido2CredentialModel]? = try passkeys.isEmpty ? nil : passkeys.map { pk in
            Fido2CredentialModel(
                credentialId: try pk.credentialID.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyType: try pk.keyType.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyAlgorithm: try pk.keyAlgorithm.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyCurve: try pk.keyCurve.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                keyValue: try pk.keyValue.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                rpId: try pk.rpID.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                rpName: try pk.rpName.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                userHandle: try pk.userHandle.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                userName: try pk.userName.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                userDisplayName: try pk.userDisplayName.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                counter: try pk.counter.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                discoverable: try pk.discoverable.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                creationDate: pk.creationDate
            )
        }

        let payload = CipherPayload(
            login: LoginModel(
                username: try username.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                password: try password.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                totp: try totp.map { try SymmetricCrypto.encrypt($0, using: keyToUse) },
                uris: encURIs,
                fido2Credentials: encPasskeys
            )
        )
        let encBlob = try payload.encodedJSON()

        let row = CipherRow(
            id: id,
            accountID: accountID,
            type: CipherType.login.rawValue,
            organizationID: organizationID,
            reprompt: reprompt,
            revisionDate: BitwardenJSON.formatISO8601Date(revisionDate),
            creationDate: BitwardenJSON.formatISO8601Date(revisionDate),
            deletedDate: deletedDate.map(BitwardenJSON.formatISO8601Date),
            archivedDate: archivedDate.map(BitwardenJSON.formatISO8601Date),
            encName: encName.stringValue,
            encBlob: encBlob
        )
        try await writerDB.upsertCiphers([row])

        var entries: [BlindIndexEntry] = []
        for uriEntry in uris where uriEntry.match != .never {
            if uriEntry.match == .regex, !uriEntry.uri.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                entries.append(
                    BlindIndexEntry(
                        scope: .regexURI,
                        tokenHash: blindKey.token(
                            scope: BlindIndexScope.regexURI.rawValue,
                            value: BlindIndex.regexSentinelValue
                        )
                    )
                )
            }
            if let norm = BlindIndex.normalizeDomain(uriEntry.uri) {
                entries.append(
                    BlindIndexEntry(
                        scope: .domain,
                        tokenHash: blindKey.token(scope: BlindIndexScope.domain.rawValue, value: norm.host)
                    )
                )
                entries.append(
                    BlindIndexEntry(
                        scope: .etldPlusOne,
                        tokenHash: blindKey.token(scope: BlindIndexScope.etldPlusOne.rawValue, value: norm.registrableDomain)
                    )
                )
            }
        }
        for pk in passkeys {
            if let rpID = pk.rpID, let normRP = BlindIndex.normalizeRPID(rpID) {
                entries.append(
                    BlindIndexEntry(
                        scope: .rpID,
                        tokenHash: blindKey.token(scope: BlindIndexScope.rpID.rawValue, value: normRP)
                    )
                )
            }
            if let credID = pk.credentialID?.trimmingCharacters(in: .whitespacesAndNewlines), !credID.isEmpty {
                entries.append(
                    BlindIndexEntry(
                        scope: .credentialID,
                        tokenHash: blindKey.token(scope: BlindIndexScope.credentialID.rawValue, value: credID)
                    )
                )
            }
        }
        try await writerDB.replaceBlindIndexes(accountID: accountID, cipherID: id, entries: entries)
    }

    /// Generates a real FIDO2 `PlaintextPasskey` backed by a freshly generated `CredentialKey`.
    static func makePasskey(
        rpID: String,
        rpName: String = "Example RP",
        userName: String = "alice@example.com",
        userDisplayName: String = "Alice",
        userHandle: Data = Data("user-handle-alice".utf8),
        credentialID: Data = Data("cred-id-default-0123456789".utf8),
        algorithm: COSEAlgorithm = .es256,
        counter: UInt32 = 0,
        discoverable: Bool = true
    ) throws -> (passkey: PlaintextPasskey, key: CredentialKey) {
        let key = try CredentialKey.generate(algorithm: algorithm)
        let passkey = PlaintextPasskey(
            credentialID: Base64URL.encode(credentialID),
            keyType: "public-key",
            keyAlgorithm: algorithm == .es256 ? "ES256" : (algorithm == .edDSA ? "EdDSA" : "RS256"),
            keyCurve: algorithm == .es256 ? "P-256" : (algorithm == .edDSA ? "Ed25519" : nil),
            keyValue: Base64URL.encode(key.pkcs8Representation),
            rpID: rpID,
            rpName: rpName,
            userHandle: Base64URL.encode(userHandle),
            userName: userName,
            userDisplayName: userDisplayName,
            counter: String(counter),
            discoverable: discoverable ? "true" : "false",
            creationDate: Date()
        )
        return (passkey, key)
    }
}
